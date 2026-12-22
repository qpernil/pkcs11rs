use super::*;

#[test]
fn yubihsm_device_public_key_enrollment_uses_fingerprinted_cbor_entry() {
    use std::sync::atomic::Ordering;

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, _, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );
    let mut pin = *b"0001password";
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let id = NEXT_ENROLLMENT_FILE.fetch_add(1, Ordering::Relaxed);
    let prefix = std::env::temp_dir().join(format!(
        "pkcs11rs-device-enrollment-{}-{id}-",
        std::process::id()
    ));
    let mut fingerprint_len = 0;
    assert_eq!(
        crate::map(crate::yubihsm_enroll_device(
            session,
            ::std::ptr::null_mut(),
            &mut fingerprint_len,
            crate::YubiHsmEnrollment::PublicKey,
            Some(prefix.as_os_str()),
        )),
        CKR_OK as CK_RV
    );
    assert_eq!(fingerprint_len, 32);

    let mut fingerprint = [0; 32];
    assert_eq!(
        crate::map(crate::yubihsm_enroll_device(
            session,
            fingerprint.as_mut_ptr(),
            &mut fingerprint_len,
            crate::YubiHsmEnrollment::PublicKey,
            Some(prefix.as_os_str()),
        )),
        CKR_OK as CK_RV
    );
    let fingerprint_hex: String = fingerprint
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut path = prefix.as_os_str().to_os_string();
    path.push(fingerprint_hex);
    path.push(".cbor");
    let path = std::path::PathBuf::from(path);
    let record = std::fs::read(&path).unwrap();
    let key = crate::yubihsm::trust::decode_trust_record(&record).unwrap();
    let actual: [u8; 32] = crate::MessageDigest::Sha256
        .digest(&key)
        .try_into()
        .unwrap();
    assert_eq!(actual, fingerprint);

    std::fs::remove_file(path).unwrap();
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[cfg(feature = "abi-tests")]
#[test]
fn yubihsm_device_attestation_enrollment_uses_supplied_signer_id() {
    use std::sync::atomic::Ordering;

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            crate::ABI_TEST_YUBIHSM_SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );
    let mut pin = *b"0001password";
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let id = NEXT_ENROLLMENT_FILE.fetch_add(1, Ordering::Relaxed);
    let prefix = std::env::temp_dir().join(format!(
        "pkcs11rs-attestation-enrollment-{}-{id}-",
        std::process::id()
    ));
    let mut fingerprint = [0; 32];
    let mut fingerprint_len = fingerprint.len() as CK_ULONG;
    assert_eq!(
        crate::map(crate::yubihsm_enroll_device(
            session,
            fingerprint.as_mut_ptr(),
            &mut fingerprint_len,
            crate::YubiHsmEnrollment::Attestation {
                key_id: 0,
                validation: crate::yubihsm::trust::AttestationValidation::ExplicitSigner,
            },
            Some(prefix.as_os_str()),
        )),
        CKR_OK as CK_RV
    );

    let fingerprint_hex: String = fingerprint
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut path = prefix.as_os_str().to_os_string();
    path.push(fingerprint_hex);
    path.push(".cbor");
    let path = std::path::PathBuf::from(path);
    let record = std::fs::read(&path).unwrap();
    let key = crate::yubihsm::trust::decode_trust_record(&record).unwrap();
    let actual: [u8; 32] = crate::MessageDigest::Sha256
        .digest(&key)
        .try_into()
        .unwrap();
    assert_eq!(actual, fingerprint);
    std::fs::remove_file(path).unwrap();

    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn yubihsm_abi_operations_emit_authenticated_device_commands() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, corrupt_response_mac, _trust) =
        crate::yubihsm::tests::make_yubihsm_keypair_collision_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );
    let mut public_info = CK_SESSION_INFO {
        slotID: 0,
        state: 0,
        flags: 0,
        ulDeviceError: 0,
    };
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut public_info),
        CKR_OK as CK_RV
    );
    assert_eq!(public_info.state, CKS_RW_PUBLIC_SESSION as CK_STATE);
    assert!(commands.borrow().is_empty());
    let mut mechanism_count = 0;
    assert_eq!(
        crate::C_GetMechanismList(SLOT_ID, ::std::ptr::null_mut(), &mut mechanism_count),
        CKR_OK as CK_RV
    );
    let mut mechanisms = vec![0; mechanism_count as usize];
    assert_eq!(
        crate::C_GetMechanismList(SLOT_ID, mechanisms.as_mut_ptr(), &mut mechanism_count),
        CKR_OK as CK_RV
    );
    assert!(mechanisms.contains(&(CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE)));
    assert!(mechanisms.contains(&(CKM_AES_CBC as CK_MECHANISM_TYPE)));
    assert!(mechanisms.contains(&(CKM_AES_GCM as CK_MECHANISM_TYPE)));
    assert!(!mechanisms.contains(&(CKM_RSA_X_509 as CK_MECHANISM_TYPE)));
    let mut mechanism_info = CK_MECHANISM_INFO {
        ulMinKeySize: 0,
        ulMaxKeySize: 0,
        flags: 0,
    };
    assert_eq!(
        crate::C_GetMechanismInfo(
            SLOT_ID,
            CKM_AES_CBC as CK_MECHANISM_TYPE,
            &mut mechanism_info
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        (mechanism_info.ulMinKeySize, mechanism_info.ulMaxKeySize),
        (16, 32)
    );
    assert_ne!(mechanism_info.flags & CKF_HW as CK_FLAGS, 0);
    let mut pin = *b"0001password";
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let mut class = CKO_PRIVATE_KEY as CK_OBJECT_CLASS;
    let mut find_template = [CK_ATTRIBUTE {
        type_: CKA_CLASS as CK_ATTRIBUTE_TYPE,
        pValue: (&mut class as *mut CK_OBJECT_CLASS).cast(),
        ulValueLen: std::mem::size_of::<CK_OBJECT_CLASS>() as CK_ULONG,
    }];
    assert_eq!(
        crate::api::C_FindObjectsInit(session, find_template.as_mut_ptr(), 1),
        CKR_OK as CK_RV
    );
    let mut private_key = 0;
    let mut found = 0;
    assert_eq!(
        crate::api::C_FindObjects(session, &mut private_key, 1, &mut found),
        CKR_OK as CK_RV
    );
    assert_eq!(found, 1);
    assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);

    let mut encrypt = CK_TRUE as CK_BBOOL;
    let mut public_template = [scalar_attribute(
        CKA_ENCRYPT as CK_ATTRIBUTE_TYPE,
        &mut encrypt,
    )];
    let mut projection_mechanism = CK_MECHANISM {
        mechanism: crate::CKM_PKCS11RS_PROJECT_PUBLIC_KEY,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut public_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut projection_mechanism,
            private_key,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            &mut public_key,
        ),
        CKR_OK as CK_RV
    );

    let mut raw_rsa_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_X_509 as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(session, &mut raw_rsa_mechanism, private_key),
        CKR_MECHANISM_INVALID as CK_RV
    );

    let mut rsa_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut plaintext = *b"secret";
    let mut ciphertext = [0u8; 256];
    let mut ciphertext_len = ciphertext.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptInit(session, &mut rsa_mechanism, public_key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Encrypt(
            session,
            plaintext.as_mut_ptr(),
            plaintext.len() as CK_ULONG,
            ciphertext.as_mut_ptr(),
            &mut ciphertext_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(ciphertext_len, 256);

    let mut multipart_ciphertext = [0u8; 256];
    let mut multipart_ciphertext_len = multipart_ciphertext.len() as CK_ULONG;
    let mut no_output = [0u8; 1];
    let mut update_len = no_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptInit(session, &mut rsa_mechanism, public_key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptUpdate(
            session,
            plaintext.as_mut_ptr(),
            2,
            no_output.as_mut_ptr(),
            &mut update_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(update_len, 0);
    update_len = no_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptUpdate(
            session,
            plaintext[2..].as_mut_ptr(),
            (plaintext.len() - 2) as CK_ULONG,
            no_output.as_mut_ptr(),
            &mut update_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(update_len, 0);
    assert_eq!(
        crate::api::C_EncryptFinal(
            session,
            multipart_ciphertext.as_mut_ptr(),
            &mut multipart_ciphertext_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(multipart_ciphertext_len, 256);

    let mut multipart_plaintext = [0u8; 256];
    let mut multipart_plaintext_len = multipart_plaintext.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut rsa_mechanism, private_key),
        CKR_OK as CK_RV
    );
    for range in [0..100, 100..multipart_ciphertext.len()] {
        update_len = no_output.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_DecryptUpdate(
                session,
                multipart_ciphertext[range.clone()].as_mut_ptr(),
                range.len() as CK_ULONG,
                no_output.as_mut_ptr(),
                &mut update_len,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(update_len, 0);
    }
    assert_eq!(
        crate::api::C_DecryptFinal(
            session,
            multipart_plaintext.as_mut_ptr(),
            &mut multipart_plaintext_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        &multipart_plaintext[..multipart_plaintext_len as usize],
        b"plaintext"
    );

    let decrypt_commands = || {
        commands
            .borrow()
            .iter()
            .filter(|(code, _)| *code == crate::YubiHsmCommandCode::DecryptPkcs1 as u8)
            .count()
    };
    let decrypt_commands_before_retry_test = decrypt_commands();
    let mut too_small = [0u8; 1];
    let mut decrypted_len = too_small.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut rsa_mechanism, private_key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            ciphertext.as_mut_ptr(),
            ciphertext_len,
            too_small.as_mut_ptr(),
            &mut decrypted_len,
        ),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(decrypted_len, b"plaintext".len() as CK_ULONG);
    assert_eq!(decrypt_commands(), decrypt_commands_before_retry_test + 1);
    {
        let debug = with_test_slot_context(SLOT_ID, |context| {
            format!(
                "{:?}",
                context.sessions[&session]
                    .decrypt_operation
                    .as_ref()
                    .unwrap()
            )
        });
        assert!(debug.contains("result_length"));
        assert!(!debug.contains("plaintext"));
    }

    let mut decrypted = [0u8; 32];
    decrypted_len = decrypted.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            ciphertext.as_mut_ptr(),
            ciphertext_len,
            decrypted.as_mut_ptr(),
            &mut decrypted_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(&decrypted[..decrypted_len as usize], b"plaintext");
    assert_eq!(decrypt_commands(), decrypt_commands_before_retry_test + 1);

    let mut sign_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(session, &mut sign_mechanism, private_key),
        CKR_OK as CK_RV
    );
    let mut message = *b"message";
    let mut signature = [0u8; 256];
    let mut signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(signature_len, 256);
    assert!(signature.iter().all(|byte| *byte == 0x5a));

    sign_mechanism.mechanism = CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE;
    assert_eq!(
        crate::api::C_SignInit(session, &mut sign_mechanism, private_key),
        CKR_OK as CK_RV
    );
    let mut hashed_message = *b"oasis authentication";
    signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Sign(
            session,
            hashed_message.as_mut_ptr(),
            hashed_message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    let digest = crate::MessageDigest::Sha256.digest(&hashed_message);
    let digest_info = crate::piv_digest_info(sign_mechanism.mechanism, &digest).unwrap();
    {
        let command_log = commands.borrow();
        let (_, hashed_sign_data) = command_log
            .iter()
            .rev()
            .find(|(command, _)| *command == crate::yubihsm::CommandCode::SignPkcs1 as u8)
            .unwrap();
        assert_eq!(hashed_sign_data.len(), digest_info.len() + 2);
        assert!(hashed_sign_data.ends_with(&digest_info));
    }

    let mut modulus_bits = 2048 as CK_ULONG;
    let mut token = CK_TRUE as CK_BBOOL;
    let mut verify = CK_TRUE as CK_BBOOL;
    let mut generated_id = [0x55];
    let mut generated_public_label = b"generated public".to_vec();
    let mut public_template = [
        CK_ATTRIBUTE {
            type_: CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE,
            pValue: (&mut modulus_bits as *mut CK_ULONG).cast(),
            ulValueLen: std::mem::size_of::<CK_ULONG>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_VERIFY as CK_ATTRIBUTE_TYPE,
            pValue: (&mut verify as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: generated_id.as_mut_ptr().cast(),
            ulValueLen: generated_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: generated_public_label.as_mut_ptr().cast(),
            ulValueLen: generated_public_label.len() as CK_ULONG,
        },
    ];
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut sensitive = CK_TRUE as CK_BBOOL;
    let mut generated_private_label = b"generated private".to_vec();
    let mut private_template = [
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SIGN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut sign as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SENSITIVE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut sensitive as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: generated_id.as_mut_ptr().cast(),
            ulValueLen: generated_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: generated_private_label.as_mut_ptr().cast(),
            ulValueLen: generated_private_label.len() as CK_ULONG,
        },
    ];
    let mut generate_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let list_count = || {
        commands
            .borrow()
            .iter()
            .filter(|(code, _)| *code == crate::yubihsm::CommandCode::ListObjects as u8)
            .count()
    };
    let lists_before = list_count();
    let mut generated_public = 0;
    let mut generated_private = 0;
    assert_eq!(
        crate::api::C_GenerateKeyPair(
            session,
            &mut generate_mechanism,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            private_template.as_mut_ptr(),
            private_template.len() as CK_ULONG,
            &mut generated_public,
            &mut generated_private,
        ),
        CKR_OK as CK_RV
    );
    assert_ne!(generated_public, generated_private);
    assert_eq!(
        list_count() - lists_before,
        6,
        "publication must keep three inventory/storage refreshes without extra handle-resolution scans"
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            &generated_id,
            "generated private",
        ),
        [generated_private]
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            &generated_id,
            "generated public",
        ),
        [generated_public]
    );
    let collision_public = find_yubihsm_object(
        session,
        CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
        &[0, 2],
        "collision public",
    );
    assert!(collision_public.is_empty());
    let metadata_puts = commands
        .borrow()
        .iter()
        .filter(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
        .map(|(_, value)| value.clone())
        .collect::<Vec<_>>();
    assert!(!metadata_puts.is_empty());
    assert!(metadata_puts.iter().any(|value| value[..2] == [0, 0]));
    assert!(metadata_puts.iter().any(|value| value[..2] != [0, 0]));
    with_test_slot_context(SLOT_ID, |context| {
        context.refresh_slot_token_objects(SLOT_ID).unwrap();
    });
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            &generated_id,
            "generated public",
        ),
        [generated_public]
    );
    assert_eq!(
        crate::api::C_DestroyObject(session, generated_public),
        CKR_OK as CK_RV
    );
    assert!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            &generated_id,
            "generated public",
        )
        .is_empty()
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            &generated_id,
            "generated private",
        ),
        [generated_private]
    );
    assert_eq!(
        crate::api::C_DestroyObject(session, generated_private),
        CKR_OK as CK_RV
    );

    let mut info = CK_SESSION_INFO {
        slotID: 0,
        state: 0,
        flags: 0,
        ulDeviceError: 0,
    };
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    let command_codes: Vec<u8> = commands
        .borrow()
        .iter()
        .map(|(command, _)| *command)
        .collect();
    for command in [
        crate::yubihsm::CommandCode::ListObjects as u8,
        crate::yubihsm::CommandCode::GetObjectInfo as u8,
        crate::yubihsm::CommandCode::GetPublicKey as u8,
        crate::yubihsm::CommandCode::SignPkcs1 as u8,
        crate::yubihsm::CommandCode::DecryptPkcs1 as u8,
        crate::yubihsm::CommandCode::GenerateAsymmetricKey as u8,
        crate::yubihsm::CommandCode::PutOpaque as u8,
        crate::yubihsm::CommandCode::DeleteObject as u8,
        crate::yubihsm::CommandCode::GetStorageInfo as u8,
    ] {
        assert!(
            command_codes.contains(&command),
            "missing command {command:#04x}"
        );
    }

    corrupt_response_mac.set(true);
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_DEVICE_ERROR as CK_RV
    );
    assert_eq!(
        crate::api::C_Logout(session),
        CKR_USER_NOT_LOGGED_IN as CK_RV
    );
    finalize_for_test();
}

#[test]
fn yubihsm_session_info_uses_the_retained_backend_session_role() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, peer, commands) = crate::yubihsm::tests::make_yubihsm_metadata_cache_test_slot(true);
    slot.token_objects(SLOT_ID).unwrap();
    assert!(slot.backend_session_is_active());
    assert!(!slot.login_is_active());
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );
    let storage_queries = || {
        commands
            .borrow()
            .iter()
            .filter(|(command, _)| *command == crate::yubihsm::CommandCode::GetStorageInfo as u8)
            .count()
    };
    let mut info = CK_SESSION_INFO::default();
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.state, CKS_RW_PUBLIC_SESSION as CK_STATE);
    assert_eq!(storage_queries(), 1);

    let mut pin = *b"0001password";
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.state, CKS_RW_USER_FUNCTIONS as CK_STATE);
    assert_eq!(storage_queries(), 2);

    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.state, CKS_RW_PUBLIC_SESSION as CK_STATE);
    assert_eq!(storage_queries(), 2);
    assert_eq!(peer.create_session_count(), 2);
    assert_eq!(peer.closed_session_count(), 2);

    let command_count = commands.borrow().len();
    assert_eq!(
        crate::api::C_GenerateRandom(session, std::ptr::null_mut(), 0),
        CKR_OK as CK_RV
    );
    assert_eq!(
        peer.create_session_count(),
        2,
        "empty random output must not reopen discovery"
    );
    assert_eq!(commands.borrow().len(), command_count);
    assert_eq!(
        crate::api::C_GenerateRandom(999999, std::ptr::null_mut(), 0),
        CKR_SESSION_HANDLE_INVALID as CK_RV
    );
    let mut random = [0; 16];
    assert_eq!(
        crate::api::C_GenerateRandom(session, random.as_mut_ptr(), random.len() as CK_ULONG),
        CKR_OK as CK_RV
    );
    assert_eq!(peer.create_session_count(), 3);
    assert_eq!(peer.closed_session_count(), 2);
    assert!(random.iter().any(|byte| *byte != 0));
    finalize_for_test();
}

#[test]
fn pkcs11_tool_style_public_listing_reuses_yubihsm_session_and_object_cache() {
    #[derive(Debug, Eq, PartialEq)]
    struct ReadCounts {
        create_session: usize,
        close_session: usize,
        list_objects: usize,
        get_object_info: usize,
        get_public_key: usize,
        get_opaque: usize,
    }

    fn find_all(session: CK_SESSION_HANDLE) -> Vec<CK_OBJECT_HANDLE> {
        assert_eq!(
            crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
            CKR_OK as CK_RV
        );
        let mut handles = [CK_INVALID_HANDLE as CK_OBJECT_HANDLE; 64];
        let mut count = 0;
        assert_eq!(
            crate::api::C_FindObjects(
                session,
                handles.as_mut_ptr(),
                handles.len() as CK_ULONG,
                &mut count,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);
        handles[..count as usize].to_vec()
    }

    fn read_display_attribute(
        session: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        attribute_type: CK_ATTRIBUTE_TYPE,
    ) {
        let mut attribute = CK_ATTRIBUTE {
            type_: attribute_type,
            pValue: std::ptr::null_mut(),
            ulValueLen: 0,
        };
        let result = crate::api::C_GetAttributeValue(session, object, &mut attribute, 1);
        if result != CKR_OK as CK_RV {
            assert!(
                result == CKR_ATTRIBUTE_TYPE_INVALID as CK_RV
                    || result == CKR_ATTRIBUTE_SENSITIVE as CK_RV
            );
            return;
        }
        let mut value = vec![0; attribute.ulValueLen as usize];
        attribute.pValue = value.as_mut_ptr().cast();
        assert_eq!(
            crate::api::C_GetAttributeValue(session, object, &mut attribute, 1),
            CKR_OK as CK_RV
        );
    }

    fn list_like_pkcs11_tool(session: CK_SESSION_HANDLE) {
        for object in find_all(session) {
            for attribute_type in [
                CKA_CLASS as CK_ATTRIBUTE_TYPE,
                CKA_TOKEN as CK_ATTRIBUTE_TYPE,
                CKA_PRIVATE as CK_ATTRIBUTE_TYPE,
                CKA_LABEL as CK_ATTRIBUTE_TYPE,
                CKA_ID as CK_ATTRIBUTE_TYPE,
                CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE,
                CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE,
                CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE,
                CKA_VALUE as CK_ATTRIBUTE_TYPE,
            ] {
                read_display_attribute(session, object, attribute_type);
            }
        }
    }

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, peer, commands) = crate::yubihsm::tests::make_yubihsm_metadata_cache_test_slot(true);
    install_test_slot_with_backend(SLOT_ID, slot);
    with_test_slot_context(SLOT_ID, |context| {
        context.refresh_slot_token_objects(SLOT_ID).unwrap();
    });
    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            CKF_SERIAL_SESSION as CK_FLAGS,
            std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );

    let counts = || {
        let commands = commands.borrow();
        let count = |expected| {
            commands
                .iter()
                .filter(|(command, _)| *command == expected)
                .count()
        };
        ReadCounts {
            create_session: peer.create_session_count(),
            close_session: peer.closed_session_count(),
            list_objects: count(crate::yubihsm::CommandCode::ListObjects as u8),
            get_object_info: count(crate::yubihsm::CommandCode::GetObjectInfo as u8),
            get_public_key: count(crate::yubihsm::CommandCode::GetPublicKey as u8),
            get_opaque: count(crate::yubihsm::CommandCode::GetOpaque as u8),
        }
    };

    list_like_pkcs11_tool(session);
    let first = counts();
    assert_eq!(first.create_session, 1);
    assert_eq!(first.close_session, 0);
    assert!(first.list_objects > 0);
    assert!(first.get_object_info > 0);
    assert!(first.get_public_key > 0);
    assert!(first.get_opaque > 0);

    list_like_pkcs11_tool(session);
    assert_eq!(counts(), first);

    finalize_for_test();
}
