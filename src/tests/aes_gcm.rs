use super::*;

#[test]
fn aes_gcm_matches_nist_vectors_and_rejects_modified_tags() {
    let zero_key = [0; 16];
    let zero_parameters = crate::GcmParameters {
        iv: vec![0; 12],
        aad: Vec::new(),
        tag_bits: 128,
    };
    let encrypted = crate::aes_gcm(&zero_parameters, &[0; 16], true, |blocks| {
        test_aes_ecb(&zero_key, blocks)
    })
    .unwrap();
    assert_eq!(
        encrypted,
        test_hex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
    );
    assert_eq!(
        crate::aes_gcm(&zero_parameters, &encrypted, false, |blocks| {
            test_aes_ecb(&zero_key, blocks)
        })
        .unwrap(),
        [0; 16]
    );
    let mut modified = encrypted;
    *modified.last_mut().unwrap() ^= 1;
    assert_eq!(
        CK_RV::from(
            crate::aes_gcm(&zero_parameters, &modified, false, |blocks| {
                test_aes_ecb(&zero_key, blocks)
            })
            .unwrap_err()
        ),
        CKR_ENCRYPTED_DATA_INVALID as CK_RV
    );

    let key = test_hex("feffe9928665731c6d6a8f9467308308");
    let plaintext = test_hex(concat!(
        "d9313225f88406e5a55909c5aff5269a",
        "86a7a9531534f7da2e4c303d8a318a72",
        "1c3c0c95956809532fcf0e2449a6b525",
        "b16aedf5aa0de657ba637b39"
    ));
    let parameters = crate::GcmParameters {
        iv: test_hex("cafebabefacedbad"),
        aad: test_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
        tag_bits: 128,
    };
    let encrypted = crate::aes_gcm(&parameters, &plaintext, true, |blocks| {
        test_aes_ecb(&key, blocks)
    })
    .unwrap();
    assert_eq!(
        encrypted,
        test_hex(concat!(
            "61353b4c2806934a777ff51fa22a4755",
            "699b2a714fcdc6f83766e5f97b6c7423",
            "73806900e49f24b22b097544d4896b42",
            "4989b5e1ebac0f07c23f4598",
            "3612d2e79e3b0785561be14aaca2fccb"
        ))
    );
    assert_eq!(
        crate::aes_gcm(&parameters, &encrypted, false, |blocks| {
            test_aes_ecb(&key, blocks)
        })
        .unwrap(),
        plaintext
    );

    let short_tag_parameters = crate::GcmParameters {
        tag_bits: 96,
        ..zero_parameters
    };
    let encrypted = crate::aes_gcm(&short_tag_parameters, &[0; 16], true, |blocks| {
        test_aes_ecb(&zero_key, blocks)
    })
    .unwrap();
    assert_eq!(encrypted.len(), 16 + 12);
    assert_eq!(
        crate::aes_gcm(&short_tag_parameters, &encrypted, false, |blocks| {
            test_aes_ecb(&zero_key, blocks)
        })
        .unwrap(),
        [0; 16]
    );
}

#[test]
fn aes_gcm_matches_rfc_9180_vector() {
    // RFC 9180, Appendix A.1.3.1, sequence number 0 (AEAD_AES_128_GCM).
    let key = test_hex("b062cb2c4dd4bca0ad7c7a12bbc341e6");
    let plaintext = test_hex("4265617574792069732074727574682c20747275746820626561757479");
    let parameters = crate::GcmParameters {
        iv: test_hex("a1bc314c1942ade7051ffed0"),
        aad: test_hex("436f756e742d30"),
        tag_bits: 128,
    };
    let expected = test_hex(concat!(
        "5fd92cc9d46dbf8943e72a07e42f363e",
        "d5f721212cd90bcfd072bfd9f44e06b8",
        "0fd17824947496e21b680c141b"
    ));

    let encrypted = crate::aes_gcm(&parameters, &plaintext, true, |blocks| {
        test_aes_ecb(&key, blocks)
    })
    .unwrap();
    assert_eq!(encrypted, expected);
    assert_eq!(
        crate::aes_gcm(&parameters, &encrypted, false, |blocks| {
            test_aes_ecb(&key, blocks)
        })
        .unwrap(),
        plaintext
    );
}

#[test]
fn aes_gcm_parameters_are_validated_and_copied_at_init() {
    let mut iv = [0x11; 12];
    let mut aad = [0x22; 7];
    let mut parameters = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: 1,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 96,
    };
    let mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_GCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    let parsed = crate::parse_gcm_parameters(&mechanism).unwrap();
    iv.fill(0);
    aad.fill(0);
    assert_eq!(parsed.iv, [0x11; 12]);
    assert_eq!(parsed.aad, [0x22; 7]);
    assert_eq!(parsed.tag_bits, 96);

    let mut invalid_parameters = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: 0,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 129,
    };
    let invalid_mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM as CK_MECHANISM_TYPE,
        pParameter: (&mut invalid_parameters as *mut CK_GCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    assert_eq!(
        CK_RV::from(crate::parse_gcm_parameters(&invalid_mechanism).unwrap_err()),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    let missing = CK_MECHANISM {
        mechanism: CKM_AES_GCM as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    assert_eq!(
        CK_RV::from(crate::parse_gcm_parameters(&missing).unwrap_err()),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
}

#[test]
fn yubihsm_aes_gmac_matches_nist_vector() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, _, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            std::ptr::null_mut(),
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
    let key = insert_yubihsm_aes_test_object(SLOT_ID, crate::yubihsm::tests::NIST_GMAC_AES_KEY_ID);
    let mut iv = test_hex("cafebabefacedbaddecaf888");
    let mut parameters = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: (iv.len() * 8) as CK_ULONG,
        pAAD: std::ptr::null_mut(),
        ulAADLen: 0,
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GMAC as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_GCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    // NIST AES-GCM examples, AES-128 example #3: no plaintext, A is GMAC input.
    let mut data = test_hex(concat!(
        "3ad77bb40d7a3660a89ecaf32466ef97",
        "f5d3d58503b9699de785895a96fdbaaf",
        "43b1cd7f598ece23881b00e3ed030688",
        "7b0c785e27e8ad3f8223207104725dd4"
    ));
    let expected = test_hex("5f91d77123ef5eb9997913849b8dc1e9");
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignUpdate(session, data.as_mut_ptr(), 17),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignUpdate(
            session,
            data[17..].as_mut_ptr(),
            (data.len() - 17) as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let mut tag = [0; 16];
    let mut tag_length = tag.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_SignFinal(session, tag.as_mut_ptr(), &mut tag_length),
        CKR_OK as CK_RV
    );
    assert_eq!(tag.as_slice(), expected);

    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            tag.as_mut_ptr(),
            tag.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    tag[0] ^= 1;
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            tag.as_mut_ptr(),
            tag.len() as CK_ULONG,
        ),
        CKR_SIGNATURE_INVALID as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
fn yubihsm_aes_gcm_round_trip_uses_hardware_ecb() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    const KEY_ID: u16 = 0x1235;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            std::ptr::null_mut(),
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
    let key = insert_yubihsm_aes_test_object(SLOT_ID, KEY_ID);

    let mut iv = [0; 12];
    let mut aad = *b"authenticated data";
    let mut parameters = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: (iv.len() * 8) as CK_ULONG,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_GCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    for tag in [0, 8, 31, 32, 64, 95, 97, 127, 129] {
        parameters.ulTagBits = tag;
        mechanism.pParameter = (&mut parameters as *mut CK_GCM_PARAMS).cast();
        assert_eq!(
            crate::api::C_EncryptInit(session, &mut mechanism, key),
            CKR_MECHANISM_PARAM_INVALID as CK_RV
        );
        assert_eq!(
            crate::api::C_DecryptInit(session, &mut mechanism, key),
            CKR_MECHANISM_PARAM_INVALID as CK_RV
        );
    }
    parameters.ulTagBits = 128;
    mechanism.pParameter = (&mut parameters as *mut CK_GCM_PARAMS).cast();
    let mut plaintext: Vec<u8> = (0..5003).map(|index| index as u8).collect();
    let mut encrypted_len = 0;
    assert_eq!(
        crate::api::C_EncryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Encrypt(
            session,
            plaintext.as_mut_ptr(),
            plaintext.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut encrypted_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(encrypted_len as usize, plaintext.len() + 16);
    let mut encrypted = vec![0; encrypted_len as usize];
    assert_eq!(
        crate::api::C_Encrypt(
            session,
            plaintext.as_mut_ptr(),
            plaintext.len() as CK_ULONG,
            encrypted.as_mut_ptr(),
            &mut encrypted_len,
        ),
        CKR_OK as CK_RV
    );
    encrypted.truncate(encrypted_len as usize);
    assert_eq!(encrypted.len(), plaintext.len() + 16);

    let mut decrypted_len = 0;
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            encrypted.as_mut_ptr(),
            encrypted.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut decrypted_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(decrypted_len as usize, plaintext.len());
    let mut decrypted = vec![0; decrypted_len as usize];
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            encrypted.as_mut_ptr(),
            encrypted.len() as CK_ULONG,
            decrypted.as_mut_ptr(),
            &mut decrypted_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(&decrypted[..decrypted_len as usize], plaintext);

    *encrypted.last_mut().unwrap() ^= 1;
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            encrypted.as_mut_ptr(),
            encrypted.len() as CK_ULONG,
            decrypted.as_mut_ptr(),
            &mut decrypted_len,
        ),
        CKR_ENCRYPTED_DATA_INVALID as CK_RV
    );
    let commands = commands.borrow();
    let ecb_commands: Vec<&Vec<u8>> = commands
        .iter()
        .filter_map(|(command, data)| {
            (*command == crate::yubihsm::CommandCode::EncryptEcb as u8).then_some(data)
        })
        .collect();
    assert!(ecb_commands.len() > 3);
    assert!(
        ecb_commands
            .iter()
            .all(|data| data.len() <= 2018 && crate::is_multiple_of(data.len() - 2, 16))
    );
    drop(ecb_commands);
    drop(commands);

    assert_eq!(
        crate::api::C_Finalize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
fn yubihsm_multipart_gcm_buffers_until_authenticated_final() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    const KEY_ID: u16 = 0x1235;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            std::ptr::null_mut(),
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
    let key = insert_yubihsm_aes_test_object(SLOT_ID, KEY_ID);

    let mut iv = [0x11; 12];
    let mut aad = *b"multipart aad";
    let mut parameters = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: (iv.len() * 8) as CK_ULONG,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_GCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    let mut plaintext: Vec<u8> = (0..79).map(|index| index as u8).collect();
    let ecb_command_count = || {
        commands
            .borrow()
            .iter()
            .filter(|(command, _)| *command == crate::YubiHsmCommandCode::EncryptEcb as u8)
            .count()
    };

    assert_eq!(
        crate::api::C_EncryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    let commands_before_updates = ecb_command_count();
    let mut update_len = 123;
    assert_eq!(
        crate::api::C_EncryptUpdate(
            session,
            plaintext.as_mut_ptr(),
            13,
            std::ptr::null_mut(),
            &mut update_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(update_len, 0);
    let mut no_output = [0u8; 1];
    for range in [0..13, 13..47, 47..plaintext.len()] {
        update_len = no_output.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_EncryptUpdate(
                session,
                plaintext[range.clone()].as_mut_ptr(),
                range.len() as CK_ULONG,
                no_output.as_mut_ptr(),
                &mut update_len,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(update_len, 0);
    }
    let mut encrypted_len = 0;
    assert_eq!(
        crate::api::C_EncryptFinal(session, std::ptr::null_mut(), &mut encrypted_len),
        CKR_OK as CK_RV
    );
    assert_eq!(encrypted_len as usize, plaintext.len() + 16);
    assert_eq!(ecb_command_count(), commands_before_updates);

    let mut too_small = [0u8; 1];
    let mut too_small_len = too_small.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptFinal(session, too_small.as_mut_ptr(), &mut too_small_len),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(too_small_len, encrypted_len);
    let commands_after_encryption = ecb_command_count();
    assert!(commands_after_encryption > commands_before_updates);

    let mut encrypted = vec![0; encrypted_len as usize];
    assert_eq!(
        crate::api::C_EncryptFinal(session, encrypted.as_mut_ptr(), &mut encrypted_len),
        CKR_OK as CK_RV
    );
    assert_eq!(ecb_command_count(), commands_after_encryption);
    assert_eq!(
        crate::api::C_EncryptFinal(session, encrypted.as_mut_ptr(), &mut encrypted_len),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_DecryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    let mut plaintext_len = 99;
    assert_eq!(
        crate::api::C_DecryptUpdate(
            session,
            encrypted.as_mut_ptr(),
            17,
            std::ptr::null_mut(),
            &mut plaintext_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(plaintext_len, 0);
    for range in [0..17, 17..encrypted.len()] {
        update_len = no_output.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_DecryptUpdate(
                session,
                encrypted[range.clone()].as_mut_ptr(),
                range.len() as CK_ULONG,
                no_output.as_mut_ptr(),
                &mut update_len,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(update_len, 0);
    }
    assert_eq!(
        crate::api::C_DecryptFinal(session, std::ptr::null_mut(), &mut plaintext_len),
        CKR_OK as CK_RV
    );
    assert_eq!(plaintext_len as usize, plaintext.len());
    let mut decrypted = vec![0; plaintext_len as usize];
    assert_eq!(
        crate::api::C_DecryptFinal(session, decrypted.as_mut_ptr(), &mut plaintext_len),
        CKR_OK as CK_RV
    );
    assert_eq!(&decrypted[..plaintext_len as usize], plaintext);

    *encrypted.last_mut().unwrap() ^= 1;
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    update_len = no_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptUpdate(
            session,
            encrypted.as_mut_ptr(),
            encrypted.len() as CK_ULONG,
            no_output.as_mut_ptr(),
            &mut update_len,
        ),
        CKR_OK as CK_RV
    );
    plaintext_len = decrypted.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptFinal(session, decrypted.as_mut_ptr(), &mut plaintext_len),
        CKR_ENCRYPTED_DATA_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_DecryptFinal(session, decrypted.as_mut_ptr(), &mut plaintext_len),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_EncryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    update_len = no_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptUpdate(
            session,
            plaintext.as_mut_ptr(),
            plaintext.len() as CK_ULONG,
            no_output.as_mut_ptr(),
            &mut update_len,
        ),
        CKR_OK as CK_RV
    );
    encrypted_len = encrypted.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Encrypt(
            session,
            std::ptr::null_mut(),
            0,
            encrypted.as_mut_ptr(),
            &mut encrypted_len,
        ),
        CKR_OPERATION_ACTIVE as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptFinal(session, encrypted.as_mut_ptr(), &mut encrypted_len),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_EncryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptInit(session, std::ptr::null_mut(), 0),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptFinal(session, encrypted.as_mut_ptr(), &mut encrypted_len),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptInit(session, std::ptr::null_mut(), 0),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_EncryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    update_len = no_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptUpdate(
            session,
            std::ptr::null_mut(),
            1,
            no_output.as_mut_ptr(),
            &mut update_len,
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptFinal(session, encrypted.as_mut_ptr(), &mut encrypted_len),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}
