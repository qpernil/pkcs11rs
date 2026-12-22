use super::*;

#[test]
fn yubihsm_x25519_objects_use_montgomery_key_type() {
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[
            0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
        ])
        .unwrap(),
        crate::YUBIHSM_ALGO_X25519
    );
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[0x06, 0x03, 0x2b, 0x65, 0x6e]).unwrap(),
        crate::YUBIHSM_ALGO_X25519
    );
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[0x06, 0x03, 0x2b, 0x65, 0x70]).unwrap(),
        crate::YUBIHSM_ALGO_ED25519
    );
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[0x06, 0x03, 0x2b, 0x65, 0x6f]).unwrap(),
        crate::YUBIHSM_ALGO_X448
    );
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[0x06, 0x03, 0x2b, 0x65, 0x71]).unwrap(),
        crate::YUBIHSM_ALGO_ED448
    );
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[0x13, 0x07, 0x65, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39])
            .unwrap(),
        crate::YUBIHSM_ALGO_ED25519
    );
    let label = "x25519".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x05, 0x07, 0x0b, 0x17]),
        id: 0x1234,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_X25519,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_X25519,
        key: vec![0x5a; 32],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);

    assert_eq!(objects.len(), 2);
    for object in &objects {
        assert_eq!(object.key_type, CKK_EC_MONTGOMERY as CK_KEY_TYPE);
        assert_eq!(
            object.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
            Some(vec![
                0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
            ])
        );
        assert_eq!(
            object.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
            Some(crate::ulong_attribute(
                CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE
            ))
        );
    }
    let public = objects
        .iter()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        public.attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE),
        Some([0x04, 0x20].into_iter().chain([0x5a; 32]).collect())
    );
    assert!(!public.encrypt);
    assert!(!public.decrypt);
    assert!(!public.sign);
    assert!(!public.verify);
    assert!(!public.derive);
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert!(!private.encrypt);
    assert!(!private.decrypt);
    assert!(!private.sign);
    assert!(!private.verify);
    assert!(private.derive);
}

#[test]
fn yubihsm_x25519_derive_returns_readable_session_object() {
    yubihsm_montgomery_two_way_derive(
        7,
        8,
        &[
            0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
        ],
        32,
        Some((
            crate::yubihsm::tests::RFC7748_ALICE_PUBLIC_KEY.as_slice(),
            crate::yubihsm::tests::RFC7748_BOB_PUBLIC_KEY.as_slice(),
            crate::yubihsm::tests::RFC7748_SHARED_SECRET.as_slice(),
        )),
        false,
    );
}

#[test]
fn yubihsm_x448_objects_use_montgomery_key_type() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x05, 0x07, 0x0b, 0x17]),
        id: 0x1244,
        length: 56,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_X448,
        sequence: 1,
        origin: 1,
        label: "x448".to_owned(),
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_X448,
        key: vec![0x5a; 56],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
    assert_eq!(objects.len(), 2);
    for object in &objects {
        assert_eq!(object.key_type, CKK_EC_MONTGOMERY as CK_KEY_TYPE);
        assert_eq!(
            object.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
            Some(vec![0x06, 0x03, 0x2b, 0x65, 0x6f])
        );
    }
    let public = objects
        .iter()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        public.attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE),
        Some([0x04, 0x38].into_iter().chain([0x5a; 56]).collect())
    );
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert!(private.derive);
    assert!(!private.sign);
}

#[test]
fn yubihsm_x25519_prefixed_derive_is_atomic_and_matches_x963() {
    yubihsm_montgomery_two_way_derive(
        7,
        8,
        &[
            0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
        ],
        32,
        Some((
            crate::yubihsm::tests::RFC7748_ALICE_PUBLIC_KEY.as_slice(),
            crate::yubihsm::tests::RFC7748_BOB_PUBLIC_KEY.as_slice(),
            crate::yubihsm::tests::RFC7748_SHARED_SECRET.as_slice(),
        )),
        true,
    );
}

#[test]
fn yubihsm_asymmetric_authentication_uses_pkcs11_protected_derivation() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SOURCE_SLOT_ID: CK_SLOT_ID = 99;
    let (source_slot, source_commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SOURCE_SLOT_ID, source_slot);
    let mut source_session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SOURCE_SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
            None,
            &mut source_session,
        ),
        CKR_OK as CK_RV
    );
    let mut pin = *b"0001password";
    assert_eq!(
        crate::api::C_Login(
            source_session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let mut ec_parameters: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let mut key_id = 40_u16.to_be_bytes();
    let mut key_label = *b"virtual client";
    let mut token = CK_TRUE as CK_BBOOL;
    let mut derive = CK_TRUE as CK_BBOOL;
    let mut allowed = [crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE];
    let mut public_template = [
        CK_ATTRIBUTE {
            type_: CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE,
            pValue: ec_parameters.as_mut_ptr().cast(),
            ulValueLen: ec_parameters.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: key_id.as_mut_ptr().cast(),
            ulValueLen: key_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: key_label.as_mut_ptr().cast(),
            ulValueLen: key_label.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
    ];
    let mut private_template = [
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: key_id.as_mut_ptr().cast(),
            ulValueLen: key_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: key_label.as_mut_ptr().cast(),
            ulValueLen: key_label.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_DERIVE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut derive as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE,
            pValue: allowed.as_mut_ptr().cast(),
            ulValueLen: std::mem::size_of_val(&allowed) as CK_ULONG,
        },
    ];
    let mut generate = CK_MECHANISM {
        mechanism: CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut source_public = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    let mut source_private = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKeyPair(
            source_session,
            &mut generate,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            private_template.as_mut_ptr(),
            private_template.len() as CK_ULONG,
            &mut source_public,
            &mut source_private,
        ),
        CKR_OK as CK_RV
    );

    let mut source_point_attribute = CK_ATTRIBUTE {
        type_: CKA_EC_POINT as CK_ATTRIBUTE_TYPE,
        pValue: ::std::ptr::null_mut(),
        ulValueLen: 0,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(
            source_session,
            source_public,
            &mut source_point_attribute,
            1,
        ),
        CKR_OK as CK_RV
    );
    let mut source_point = vec![0; source_point_attribute.ulValueLen as usize];
    source_point_attribute.pValue = source_point.as_mut_ptr().cast();
    assert_eq!(
        crate::api::C_GetAttributeValue(
            source_session,
            source_public,
            &mut source_point_attribute,
            1,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(&source_point[..3], &[0x04, 0x41, 0x04]);

    const TARGET_AUTHKEY_ID: u16 = 40;
    let target = std::rc::Rc::new(crate::yubihsm::tests::ProtocolPeer::new());
    target
        .provision_asymmetric_authentication_public_key(TARGET_AUTHKEY_ID, &source_point[2..])
        .unwrap();

    let source_context = test_slot_context(SOURCE_SLOT_ID);
    let mut target_projection = source_context
        .lock()
        .unwrap()
        .resolve_object(source_public)
        .unwrap()
        .unwrap()
        .clone();
    target_projection.slot_id = Some(100);
    target_projection.id = TARGET_AUTHKEY_ID.to_be_bytes().to_vec();
    let auth_slots = std::sync::Arc::new(crate::auth_slots::AuthSlots::default());
    auth_slots.register(&source_context).unwrap();
    let mut target_slot = crate::YubiHsmSlot::with_auth_slots_and_public_discovery(
        target.clone(),
        (2, 4, 1),
        vec![crate::YUBIHSM_ALGO_X25519],
        auth_slots,
        crate::configured_yubihsm_public_discovery_credential(Some("0001password".into())).unwrap(),
    );
    target_slot.recreate_sessions = true;
    crate::Slot::login_user(
        &mut target_slot,
        100,
        b"pkcs11:",
        Some(b""),
        &crate::pinentry::Pinentry::unconfigured(),
        &[target_projection],
    )
    .unwrap();
    let selected = crate::Slot::authenticated_credential_description(&target_slot).unwrap();
    let selected = crate::pkcs11_uri::ClientAuthUri::parse(selected.as_bytes()).unwrap();
    assert_eq!(selected.object.as_deref(), Some(key_label.as_slice()));
    assert_eq!(selected.class, Some(CKO_PRIVATE_KEY as CK_OBJECT_CLASS));
    assert_eq!(selected.authkey_id, Some(TARGET_AUTHKEY_ID));
    assert_eq!(
        crate::send_yubihsm_secure_command(
            target.as_ref(),
            target_slot.session.as_ref(),
            &crate::YubiHsmCommand::get_pseudo_random(16),
        )
        .unwrap()
        .len(),
        16
    );
    target.expire_next_session();
    assert_eq!(
        crate::send_yubihsm_secure_command(
            target.as_ref(),
            target_slot.session.as_ref(),
            &crate::YubiHsmCommand::get_pseudo_random(16),
        )
        .unwrap()
        .len(),
        16
    );
    let source_commands = source_commands.borrow();
    assert_eq!(
        source_commands
            .iter()
            .filter(|(command, _)| { *command == crate::yubihsm::CommandCode::DeriveEcdhKdf as u8 })
            .count(),
        2
    );
    assert!(
        !source_commands
            .iter()
            .any(|(command, _)| { *command == crate::yubihsm::CommandCode::DeriveEcdh as u8 })
    );
    drop(source_commands);
    crate::Slot::logout(&mut target_slot).unwrap();
    assert!(
        source_context
            .lock()
            .unwrap()
            .memory_objects
            .values()
            .all(|object| object.token)
    );

    finalize_for_test();
}

#[test]
fn yubihsm_ed25519_objects_use_edwards_key_type() {
    let label = "ed25519".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x08]),
        id: 0x1236,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_ED25519,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_ED25519,
        key: vec![0x5a; 32],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
    assert_eq!(objects.len(), 2);
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(private.key_type, CKK_EC_EDWARDS as CK_KEY_TYPE);
    assert!(private.sign);
    assert!(!private.verify);
    assert!(!private.derive);
    assert_eq!(
        private.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
        Some(vec![0x06, 0x03, 0x2b, 0x65, 0x70])
    );
    assert_eq!(
        private.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
        Some(crate::ulong_attribute(
            CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE
        ))
    );
    let public = objects
        .iter()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert!(public.verify);
    assert_eq!(
        public.attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE),
        Some([0x04, 0x20].into_iter().chain([0x5a; 32]).collect())
    );
}

#[test]
fn yubihsm_ed448_objects_use_edwards_key_type() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x08]),
        id: 0x1248,
        length: 57,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_ED448,
        sequence: 1,
        origin: 1,
        label: "ed448".to_owned(),
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_ED448,
        key: vec![0x5a; 57],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
    assert_eq!(objects.len(), 2);
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(private.key_type, CKK_EC_EDWARDS as CK_KEY_TYPE);
    assert!(private.sign);
    assert!(!private.derive);
    assert_eq!(
        private.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
        Some(vec![0x06, 0x03, 0x2b, 0x65, 0x71])
    );
    let public = objects
        .iter()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert!(public.verify);
    assert_eq!(
        public.attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE),
        Some([0x04, 0x39].into_iter().chain([0x5a; 57]).collect())
    );
}

#[test]
fn yubihsm_ed448_generation_signing_and_verification_cross_the_provider_path() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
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

    let mut ec_params = [0x06u8, 0x03, 0x2b, 0x65, 0x71];
    let mut key_id = [0, 13];
    let mut token = CK_TRUE as CK_BBOOL;
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut verify = CK_TRUE as CK_BBOOL;
    let mut public_template = [
        CK_ATTRIBUTE {
            type_: CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE,
            pValue: ec_params.as_mut_ptr().cast(),
            ulValueLen: ec_params.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: key_id.as_mut_ptr().cast(),
            ulValueLen: key_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_VERIFY as CK_ATTRIBUTE_TYPE,
            pValue: (&mut verify as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
    ];
    let mut private_template = [
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: key_id.as_mut_ptr().cast(),
            ulValueLen: key_id.len() as CK_ULONG,
        },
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
    ];
    let mut generate = CK_MECHANISM {
        mechanism: CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut public_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    let mut private_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKeyPair(
            session,
            &mut generate,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            private_template.as_mut_ptr(),
            private_template.len() as CK_ULONG,
            &mut public_key,
            &mut private_key,
        ),
        CKR_OK as CK_RV
    );

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_EDDSA as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut message = b"virtual YubiHSM Ed448 provider test".to_vec();
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, private_key),
        CKR_OK as CK_RV
    );
    let mut signature_length = 0;
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            &mut signature_length,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(signature_length, 114);
    let mut signature = vec![0; signature_length as usize];
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_length,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, public_key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature_length,
        ),
        CKR_OK as CK_RV
    );
    assert!(
        commands
            .borrow()
            .iter()
            .any(|(command, _)| { *command == crate::yubihsm::CommandCode::SignEddsa as u8 })
    );
    finalize_for_test();
}

#[test]
fn yubihsm_native_identity_depends_on_device_incarnation() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: [0; 8],
        id: 0x1234,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_AUTHENTICATION_KEY,
        algorithm: crate::YUBIHSM_ALGO_AES128_YUBICO_AUTHENTICATION,
        sequence: 7,
        origin: 1,
        label: "authentication".to_owned(),
        delegated_capabilities: [0; 8],
    };
    let first = crate::yubihsm_token_objects_with_metadata(99, info.clone(), None, None).unwrap();
    let mut replacement = info;
    replacement.sequence += 1;
    let replaced = crate::yubihsm_token_objects_with_metadata(99, replacement, None, None).unwrap();
    assert_ne!(first[0].unique_id, replaced[0].unique_id);
}

#[test]
fn piv_native_identity_changes_with_object_contents() {
    assert_ne!(
        crate::native_object_fingerprint(b"first").unwrap(),
        crate::native_object_fingerprint(b"second").unwrap()
    );
}

#[test]
fn yubihsm_x25519_random_keys_derive_both_directions() {
    yubihsm_montgomery_two_way_derive(
        9,
        10,
        &[
            0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
        ],
        32,
        None,
        false,
    );
}

#[test]
fn yubihsm_x448_random_keys_execute_raw_and_protected_derivation() {
    for protected in [false, true] {
        yubihsm_montgomery_two_way_derive(
            11,
            12,
            &[0x06, 0x03, 0x2b, 0x65, 0x6f],
            56,
            None,
            protected,
        );
    }
}

fn yubihsm_montgomery_two_way_derive(
    first_id: u8,
    second_id: u8,
    curve_parameters: &[u8],
    field_length: usize,
    expected_vectors: Option<(&[u8], &[u8], &[u8])>,
    protected: bool,
) {
    let (expected_first_public, expected_second_public, expected_shared) = expected_vectors
        .map(|(first, second, shared)| (Some(first), Some(second), Some(shared)))
        .unwrap_or((None, None, None));
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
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

    let generate_montgomery = |id: u8| {
        let mut ec_params = curve_parameters.to_vec();
        let mut key_id = [0, id];
        let mut token = CK_TRUE as CK_BBOOL;
        let mut derive = CK_TRUE as CK_BBOOL;
        let mut public_template = [
            CK_ATTRIBUTE {
                type_: CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE,
                pValue: ec_params.as_mut_ptr().cast(),
                ulValueLen: ec_params.len() as CK_ULONG,
            },
            CK_ATTRIBUTE {
                type_: CKA_ID as CK_ATTRIBUTE_TYPE,
                pValue: key_id.as_mut_ptr().cast(),
                ulValueLen: key_id.len() as CK_ULONG,
            },
            CK_ATTRIBUTE {
                type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
                pValue: (&mut token as *mut CK_BBOOL).cast(),
                ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
            },
        ];
        let mut allowed_mechanisms = [crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE];
        let mut private_template = vec![
            CK_ATTRIBUTE {
                type_: CKA_ID as CK_ATTRIBUTE_TYPE,
                pValue: key_id.as_mut_ptr().cast(),
                ulValueLen: key_id.len() as CK_ULONG,
            },
            CK_ATTRIBUTE {
                type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
                pValue: (&mut token as *mut CK_BBOOL).cast(),
                ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
            },
            CK_ATTRIBUTE {
                type_: CKA_DERIVE as CK_ATTRIBUTE_TYPE,
                pValue: (&mut derive as *mut CK_BBOOL).cast(),
                ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
            },
        ];
        if protected {
            private_template.push(CK_ATTRIBUTE {
                type_: CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE,
                pValue: allowed_mechanisms.as_mut_ptr().cast(),
                ulValueLen: std::mem::size_of_val(&allowed_mechanisms) as CK_ULONG,
            });
        }
        let mut public_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        let mut private_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            pParameter: ::std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let rv = crate::api::C_GenerateKeyPair(
            session,
            &mut mechanism,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            private_template.as_mut_ptr(),
            private_template.len() as CK_ULONG,
            &mut public_key,
            &mut private_key,
        );
        assert_eq!(rv, CKR_OK as CK_RV);
        (public_key, private_key)
    };
    let _ = generate_montgomery(first_id);
    let _ = generate_montgomery(second_id);

    let find_key = |id: u8, class: CK_OBJECT_CLASS| {
        let mut key_id = [0, id];
        let mut class_value = class;
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_ID as CK_ATTRIBUTE_TYPE,
                pValue: key_id.as_mut_ptr().cast(),
                ulValueLen: key_id.len() as CK_ULONG,
            },
            CK_ATTRIBUTE {
                type_: CKA_CLASS as CK_ATTRIBUTE_TYPE,
                pValue: (&mut class_value as *mut CK_OBJECT_CLASS).cast(),
                ulValueLen: std::mem::size_of::<CK_OBJECT_CLASS>() as CK_ULONG,
            },
        ];
        assert_eq!(
            crate::api::C_FindObjectsInit(
                session,
                template.as_mut_ptr(),
                template.len() as CK_ULONG,
            ),
            CKR_OK as CK_RV
        );
        let mut object = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        let mut count = 0;
        assert_eq!(
            crate::api::C_FindObjects(session, &mut object, 1, &mut count),
            CKR_OK as CK_RV
        );
        assert_eq!(count, 1);
        assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);
        object
    };
    let public_key_one = find_key(first_id, CKO_PUBLIC_KEY as CK_OBJECT_CLASS);
    let private_handle = find_key(first_id, CKO_PRIVATE_KEY as CK_OBJECT_CLASS);
    let public_key_two = find_key(second_id, CKO_PUBLIC_KEY as CK_OBJECT_CLASS);
    let other_private_handle = find_key(second_id, CKO_PRIVATE_KEY as CK_OBJECT_CLASS);

    let read_ec_point = |object| {
        let mut point = vec![0u8; field_length + 2];
        let mut attribute = CK_ATTRIBUTE {
            type_: CKA_EC_POINT as CK_ATTRIBUTE_TYPE,
            pValue: point.as_mut_ptr().cast(),
            ulValueLen: point.len() as CK_ULONG,
        };
        assert_eq!(
            crate::api::C_GetAttributeValue(session, object, &mut attribute, 1),
            CKR_OK as CK_RV
        );
        point.truncate(attribute.ulValueLen as usize);
        point
    };
    let mut public_data = read_ec_point(public_key_two);
    if let Some(expected) = expected_second_public {
        assert_eq!(&public_data[2..], expected);
    }
    let prefix = [0x11; 32];
    let shared_data = [0x3c, 0x88, 0x10];
    let mut parameters = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL as CK_EC_KDF_TYPE,
        pSharedData: ::std::ptr::null_mut(),
        ulSharedDataLen: 0,
        pPublicData: public_data.as_mut_ptr(),
        ulPublicDataLen: public_data.len() as CK_ULONG,
    };
    let mut protected_parameters = crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS {
        kdf: CKD_SHA256_KDF as CK_EC_KDF_TYPE,
        sharedData: crate::PKCS11RS_BYTE_BUFFER::from_slice(&shared_data),
        publicData: crate::PKCS11RS_BYTE_BUFFER::from_slice(&public_data),
        prefixData: crate::PKCS11RS_BYTE_BUFFER::from_slice(&prefix),
    };
    let mut mechanism = if protected {
        CK_MECHANISM {
            mechanism: crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
            pParameter: (&mut protected_parameters
                as *mut crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS)
                .cast(),
            ulParameterLen: std::mem::size_of::<crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS>()
                as CK_ULONG,
        }
    } else {
        CK_MECHANISM {
            mechanism: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            pParameter: (&mut parameters as *mut CK_ECDH1_DERIVE_PARAMS).cast(),
            ulParameterLen: std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>() as CK_ULONG,
        }
    };
    if protected {
        let mut null_parameters = crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS {
            kdf: CKD_NULL as CK_EC_KDF_TYPE,
            ..protected_parameters
        };
        let mut null_mechanism = CK_MECHANISM {
            mechanism: crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
            pParameter: (&mut null_parameters
                as *mut crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS)
                .cast(),
            ulParameterLen: std::mem::size_of::<crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS>()
                as CK_ULONG,
        };
        let mut invalid = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_DeriveKey(
                session,
                &mut null_mechanism,
                private_handle,
                ::std::ptr::null_mut(),
                0,
                &mut invalid,
            ),
            CKR_MECHANISM_PARAM_INVALID as CK_RV
        );

        let mut raw_mechanism = CK_MECHANISM {
            mechanism: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            pParameter: (&mut parameters as *mut CK_ECDH1_DERIVE_PARAMS).cast(),
            ulParameterLen: std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>() as CK_ULONG,
        };
        assert_eq!(
            crate::api::C_DeriveKey(
                session,
                &mut raw_mechanism,
                private_handle,
                ::std::ptr::null_mut(),
                0,
                &mut invalid,
            ),
            CKR_MECHANISM_INVALID as CK_RV
        );
    }
    let mut token_object = CK_TRUE as CK_BBOOL;
    let mut token_template = CK_ATTRIBUTE {
        type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
        pValue: (&mut token_object as *mut CK_BBOOL).cast(),
        ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
    };
    let command_count = commands.borrow().len();
    let mut invalid_derived_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut mechanism,
            private_handle,
            &mut token_template,
            1,
            &mut invalid_derived_key,
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );
    assert_eq!(commands.borrow().len(), command_count);

    let mut derived_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut mechanism,
            private_handle,
            ::std::ptr::null_mut(),
            0,
            &mut derived_key,
        ),
        CKR_OK as CK_RV
    );

    let mut token = CK_TRUE as CK_BBOOL;
    let mut private = CK_TRUE as CK_BBOOL;
    let mut sensitive = CK_TRUE as CK_BBOOL;
    let mut extractable = CK_FALSE as CK_BBOOL;
    let mut encrypt = CK_TRUE as CK_BBOOL;
    let mut decrypt = CK_TRUE as CK_BBOOL;
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut verify = CK_TRUE as CK_BBOOL;
    let mut derive = CK_TRUE as CK_BBOOL;
    let mut value = vec![0u8; field_length];
    let mut attributes = [
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_PRIVATE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut private as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SENSITIVE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut sensitive as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut extractable as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ENCRYPT as CK_ATTRIBUTE_TYPE,
            pValue: (&mut encrypt as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_DECRYPT as CK_ATTRIBUTE_TYPE,
            pValue: (&mut decrypt as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SIGN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut sign as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_VERIFY as CK_ATTRIBUTE_TYPE,
            pValue: (&mut verify as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_DERIVE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut derive as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_VALUE as CK_ATTRIBUTE_TYPE,
            pValue: value.as_mut_ptr().cast(),
            ulValueLen: value.len() as CK_ULONG,
        },
    ];
    assert_eq!(
        crate::api::C_GetAttributeValue(
            session,
            derived_key,
            attributes.as_mut_ptr(),
            attributes.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(token, CK_FALSE as CK_BBOOL);
    assert_eq!(private, CK_FALSE as CK_BBOOL);
    assert_eq!(sensitive, CK_FALSE as CK_BBOOL);
    assert_eq!(extractable, CK_TRUE as CK_BBOOL);
    assert_eq!(encrypt, CK_FALSE as CK_BBOOL);
    assert_eq!(decrypt, CK_FALSE as CK_BBOOL);
    assert_eq!(sign, CK_FALSE as CK_BBOOL);
    assert_eq!(verify, CK_FALSE as CK_BBOOL);
    assert_eq!(derive, CK_FALSE as CK_BBOOL);

    // Hardware ECDH output is an ordinary copyable software key; hashing
    // its value locally must not issue another hardware command.
    let mut copy = 0;
    assert_eq!(
        crate::api::C_CopyObject(session, derived_key, std::ptr::null_mut(), 0, &mut copy),
        CKR_OK as CK_RV
    );
    let command_count = commands.borrow().len();
    let mut digest_mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256 as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut digest = [0; 32];
    let mut digest_length = 32;
    assert_eq!(
        crate::api::C_DigestInit(session, &mut digest_mechanism),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_DigestKey(session, copy), CKR_OK as CK_RV);
    assert_eq!(
        crate::api::C_DigestFinal(session, digest.as_mut_ptr(), &mut digest_length),
        CKR_OK as CK_RV
    );
    assert_eq!(
        digest.as_slice(),
        crate::hash(crate::MessageDigest::Sha256, &value)
            .unwrap()
            .as_slice()
    );
    assert_eq!(commands.borrow().len(), command_count);

    let mut reverse_public_data = read_ec_point(public_key_one);
    if let Some(expected) = expected_first_public {
        assert_eq!(&reverse_public_data[2..], expected);
    }
    let mut reverse_parameters = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL as CK_EC_KDF_TYPE,
        pSharedData: ::std::ptr::null_mut(),
        ulSharedDataLen: 0,
        pPublicData: reverse_public_data.as_mut_ptr(),
        ulPublicDataLen: reverse_public_data.len() as CK_ULONG,
    };
    let mut reverse_protected_parameters = crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS {
        publicData: crate::PKCS11RS_BYTE_BUFFER::from_slice(&reverse_public_data),
        ..protected_parameters
    };
    let mut reverse_mechanism = if protected {
        CK_MECHANISM {
            mechanism: crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
            pParameter: (&mut reverse_protected_parameters
                as *mut crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS)
                .cast(),
            ulParameterLen: std::mem::size_of::<crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS>()
                as CK_ULONG,
        }
    } else {
        CK_MECHANISM {
            mechanism: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            pParameter: (&mut reverse_parameters as *mut CK_ECDH1_DERIVE_PARAMS).cast(),
            ulParameterLen: std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>() as CK_ULONG,
        }
    };
    let mut reverse_derived_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut reverse_mechanism,
            other_private_handle,
            ::std::ptr::null_mut(),
            0,
            &mut reverse_derived_key,
        ),
        CKR_OK as CK_RV
    );
    let mut reverse_value = vec![0u8; field_length];
    let mut reverse_value_attribute = CK_ATTRIBUTE {
        type_: CKA_VALUE as CK_ATTRIBUTE_TYPE,
        pValue: reverse_value.as_mut_ptr().cast(),
        ulValueLen: reverse_value.len() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(
            session,
            reverse_derived_key,
            &mut reverse_value_attribute,
            1,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(value, reverse_value);
    if let Some(expected) = expected_shared {
        if protected {
            let mut prefixed = prefix.to_vec();
            prefixed.extend_from_slice(expected);
            let expected = software_key_core::digest::x963_kdf(
                software_key_core::digest::HashAlgorithm::Sha256,
                &prefixed,
                &shared_data,
                value.len(),
            )
            .unwrap();
            assert_eq!(value.as_slice(), expected.as_slice());
        } else {
            assert_eq!(&value, expected);
        }
    }
    assert!(commands.borrow().iter().any(|(command, _)| {
        *command
            == if protected {
                crate::yubihsm::CommandCode::DeriveEcdhKdf as u8
            } else {
                crate::yubihsm::CommandCode::DeriveEcdh as u8
            }
    }));

    finalize_for_test();
}
