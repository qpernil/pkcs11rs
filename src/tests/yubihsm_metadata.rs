use super::*;

#[test]
fn yubihsm_opaque_objects_match_reference_pkcs11_classes() {
    let opaque = |id, algorithm, name: &[u8]| {
        let label = std::str::from_utf8(name).unwrap().to_owned();
        crate::yubihsm::ObjectInfo {
            capabilities: [0; 8],
            id,
            length: 12,
            domains: 1,
            object_type: crate::YUBIHSM_OPAQUE,
            algorithm,
            sequence: 1,
            origin: 1,
            label,
            delegated_capabilities: [0; 8],
        }
    };

    let data = crate::yubihsm_token_objects(
        99,
        opaque(5, crate::YUBIHSM_ALGO_OPAQUE_DATA, b"opaque-data"),
        None,
    )
    .unwrap()
    .pop()
    .unwrap();
    assert_eq!(data.class, CKO_DATA as CK_OBJECT_CLASS);
    assert_eq!(
        data.attribute_value(CKA_APPLICATION as CK_ATTRIBUTE_TYPE),
        Some(b"Opaque object".to_vec())
    );
    assert_eq!(
        data.attribute_value(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE),
        Some(Vec::new())
    );
    assert_eq!(data.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE), None);
    assert_eq!(
        data.attribute_value(CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE),
        Some(crate::bool_attribute(true))
    );
    assert_eq!(
        data.attribute_value(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE),
        None
    );
    assert!(
        data.attribute_value(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE)
            .is_none()
    );
    assert!(
        data.attribute_value(CKA_ENCRYPT as CK_ATTRIBUTE_TYPE)
            .is_none()
    );

    let certificate = crate::yubihsm_token_objects(
        99,
        opaque(
            6,
            crate::YUBIHSM_ALGO_OPAQUE_X509_CERTIFICATE,
            b"opaque-cert",
        ),
        None,
    )
    .unwrap()
    .pop()
    .unwrap();
    assert_eq!(certificate.class, CKO_CERTIFICATE as CK_OBJECT_CLASS);
    assert_eq!(
        certificate.attribute_value(CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE),
        Some(crate::ulong_attribute(CKC_X_509 as CK_ULONG))
    );
    for attribute in [CKA_SUBJECT, CKA_ISSUER, CKA_SERIAL_NUMBER] {
        assert!(
            certificate
                .attribute_value(attribute as CK_ATTRIBUTE_TYPE)
                .is_none()
        );
    }
}

#[test]
fn certificate_serial_numbers_are_der_integers() {
    assert_eq!(crate::der_integer(&[]).unwrap(), [0x02, 0x01, 0x00]);
    assert_eq!(crate::der_integer(&[0, 0x7f]).unwrap(), [0x02, 0x01, 0x7f]);
    assert_eq!(
        crate::der_integer(&[0x80]).unwrap(),
        [0x02, 0x02, 0x00, 0x80]
    );
}

#[test]
fn yubihsm_reference_metadata_contents_are_parsed() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: [0; 8],
        id: 7,
        length: 42,
        domains: 1,
        object_type: crate::YUBIHSM_OPAQUE,
        algorithm: crate::YUBIHSM_ALGO_OPAQUE_DATA,
        sequence: 1,
        origin: 1,
        label: "Meta object for 0x01031234".to_owned(),
        delegated_capabilities: [0; 8],
    };
    let mut value = b"MDB1\x03\x12\x34\x01".to_vec();
    value.extend_from_slice(&[1, 0, 2, 0xaa, 0xbb]);
    value.extend_from_slice(&[2, 0, 7]);
    value.extend_from_slice(b"private");
    value.extend_from_slice(&[3, 0, 1, 0xcc]);
    value.extend_from_slice(&[4, 0, 6]);
    value.extend_from_slice(b"public");

    let metadata = crate::parse_yubihsm_pkcs11_metadata(&info, &value).unwrap();
    assert_eq!(metadata.target_type, 3);
    assert_eq!(metadata.target_id, 0x1234);
    assert_eq!(metadata.target_sequence, 1);
    assert_eq!(metadata.id, Some(vec![0xaa, 0xbb]));
    assert_eq!(metadata.label.as_deref(), Some("private"));
    assert_eq!(metadata.public_id, Some(vec![0xcc]));
    assert_eq!(metadata.public_label.as_deref(), Some("public"));
}

#[test]
fn yubihsm_user_opaque_objects_with_metadata_prefix_remain_visible() {
    let object = |label: &str| crate::yubihsm::ObjectInfo {
        capabilities: [0; 8],
        id: 7,
        length: 37,
        domains: 1,
        object_type: crate::YUBIHSM_OPAQUE,
        algorithm: crate::YUBIHSM_ALGO_OPAQUE_DATA,
        sequence: 1,
        origin: 1,
        label: label.to_owned(),
        delegated_capabilities: [0; 8],
    };

    for info in [
        object("Meta object for an application"),
        object("Meta object 0001 extra"),
        object("Meta object G001"),
    ] {
        assert_eq!(
            crate::yubihsm_token_objects(99, info, None).unwrap().len(),
            1
        );
    }
}

#[test]
fn yubihsm_invalid_reference_metadata_remains_an_opaque_object() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: [0; 8],
        id: 7,
        length: 8,
        domains: 1,
        object_type: crate::YUBIHSM_OPAQUE,
        algorithm: crate::YUBIHSM_ALGO_OPAQUE_DATA,
        sequence: 1,
        origin: 1,
        label: "Meta object for 0x01031234".to_owned(),
        delegated_capabilities: [0; 8],
    };
    assert!(crate::parse_yubihsm_pkcs11_metadata(&info, b"not metadata").is_err());
    assert_eq!(
        crate::yubihsm_token_objects(99, info, None).unwrap().len(),
        1
    );
}

#[test]
fn yubihsm_legacy_reference_metadata_does_not_create_a_public_token_object() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x07]),
        id: 0x1234,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_EC_P256,
        sequence: 1,
        origin: 1,
        label: "hardware label".to_owned(),
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_EC_P256,
        key: vec![0x5a; 64],
    };
    let metadata = crate::YubiHsmPkcs11Metadata {
        target_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        target_id: 0x1234,
        target_sequence: 1,
        unique_id: None,
        public_unique_id: None,
        primary_class: None,
        id: Some(b"private-id".to_vec()),
        label: Some("private label".to_owned()),
        public: false,
        public_id: Some(b"public-id".to_vec()),
        public_label: Some("public label".to_owned()),
        public_attributes: crate::key_metadata::KeyAttributes::new(),
        primary_attributes: crate::key_metadata::KeyAttributes::new(),
    };
    let objects =
        crate::yubihsm_token_objects_with_metadata(99, info, Some(public_key), Some(&metadata))
            .unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].id, b"private-id");
    assert_eq!(objects[0].label, "private label");
}

#[test]
fn yubihsm_created_metadata_object_is_applied_during_discovery() {
    let mut slot = crate::yubihsm::tests::make_yubihsm_metadata_test_slot(true);
    login_slot(slot.as_mut(), b"0001password").unwrap();

    let objects = slot.token_objects(99).unwrap();
    let private = objects
        .iter()
        .find(|object| {
            object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS && object.label == "private label"
        })
        .unwrap();
    assert_eq!(private.id, b"private-id");
    assert_eq!(private.label, "private label");
    assert!(!objects.iter().any(|object| {
        object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS && object.id == b"public-id"
    }));
    assert!(
        !objects
            .iter()
            .any(|object| object.label.starts_with("Meta object for "))
    );
}

#[test]
fn yubihsm_created_invalid_metadata_object_is_hidden_and_not_applied() {
    let mut slot = crate::yubihsm::tests::make_yubihsm_metadata_test_slot(false);
    login_slot(slot.as_mut(), b"0001password").unwrap();

    let objects = slot.token_objects(99).unwrap();
    assert!(
        !objects
            .iter()
            .any(|object| object.label == "Meta object for 0x01030001")
    );

    let private = objects
        .iter()
        .find(|object| {
            object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS && object.label == "test-rsa"
        })
        .unwrap();
    assert_eq!(private.id, [0, 1]);
    assert_eq!(private.label, "test-rsa");
    assert!(objects.iter().any(|object| {
        object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS && object.id == [0, 1]
    }));
}

#[test]
fn yubihsm_invalid_stored_metadata_keeps_token_visible_and_blocks_object_access() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, peer, _) = crate::yubihsm::tests::make_yubihsm_metadata_cache_test_slot(true);
    let mut object = crate::default_objects()
        .unwrap()
        .into_values()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    object.token = true;
    object.unique_id = "stored-test-identity".into();
    let valid = crate::backed_object::encode_backed_object(&object)
        .unwrap()
        .object;
    let mut metadata = crate::key_metadata::BackedKeyMetadata::from_cbor(&valid).unwrap();
    let mut attributes = metadata.aspect(u64::from(CKO_PUBLIC_KEY)).unwrap().clone();
    attributes
        .insert(
            u64::from(CKA_UNIQUE_ID),
            crate::key_metadata::KeyAttributeValue::Text(String::new()),
        )
        .unwrap();
    metadata
        .insert_aspect(u64::from(CKO_PUBLIC_KEY), attributes)
        .unwrap();
    let obsolete = metadata.to_cbor().unwrap();
    peer.set_stored_public_metadata(obsolete.clone());
    crate::lock_context()
        .unwrap()
        .as_ref()
        .unwrap()
        .insert_yubihsm_slot(SLOT_ID, slot)
        .unwrap();

    let mut slots = [0; 32];
    let mut count = slots.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_GetSlotList(CK_TRUE as _, slots.as_mut_ptr(), &mut count),
        CKR_OK as CK_RV
    );
    assert!(slots[..count as usize].contains(&SLOT_ID));
    let mut info: CK_TOKEN_INFO = Default::default();
    assert_eq!(
        crate::api::C_GetTokenInfo(SLOT_ID, &mut info),
        CKR_OK as CK_RV
    );
    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            CKF_SERIAL_SESSION as _,
            std::ptr::null_mut(),
            None,
            &mut session
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
        CKR_DEVICE_ERROR as CK_RV
    );

    peer.set_stored_public_metadata(valid);
    with_test_slot_context(SLOT_ID, |context| {
        context.refresh_slot_token_objects(SLOT_ID).unwrap()
    });
    assert_eq!(
        crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);
    let handle = with_test_slot_context(SLOT_ID, |context| {
        context
            .resolved_objects()
            .unwrap()
            .into_iter()
            .find(|(_, found)| found.unique_id == object.unique_id)
            .unwrap()
            .0
    });

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as _,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, handle),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
        CKR_OK as CK_RV
    );
    // A later failure must also prevent use of handles from the previous good view.
    peer.set_stored_public_metadata(obsolete);
    with_test_slot_context(SLOT_ID, |context| {
        assert!(
            matches!(context.refresh_slot_token_objects(SLOT_ID), Err(crate::Error::Generic(rv)) if rv == CKR_DEVICE_ERROR as CK_RV)
        );
        assert!(
            matches!(context.resolve_object(handle), Err(crate::Error::Generic(rv)) if rv == CKR_DEVICE_ERROR as CK_RV)
        );
    });
    assert_eq!(
        crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
        CKR_DEVICE_ERROR as CK_RV
    );
    let mut found = [0; 4];
    let mut found_count = 123;
    assert_eq!(
        crate::api::C_FindObjects(session, found.as_mut_ptr(), 4, &mut found_count),
        CKR_DEVICE_ERROR as CK_RV
    );
    assert_eq!(found_count, 0);
    let mut signature = [0; 256];
    assert_eq!(
        crate::api::C_VerifyFinal(session, signature.as_mut_ptr(), signature.len() as _),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );
    assert_eq!(
        crate::api::C_GetTokenInfo(SLOT_ID, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

fn assert_yubihsm_metadata_attributes_drive_search_and_operations(public_discovery: bool) {
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, peer, commands) =
        crate::yubihsm::tests::make_yubihsm_metadata_cache_test_slot(public_discovery);
    if public_discovery {
        slot.token_objects(SLOT_ID).unwrap();
    }
    install_test_slot_with_backend(SLOT_ID, slot);
    if public_discovery {
        with_test_slot_context(SLOT_ID, |context| {
            context.refresh_slot_token_objects(SLOT_ID).unwrap();
        });
    }

    let mut session = 0;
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
    if public_discovery {
        let certificate = find_yubihsm_object(
            session,
            CKO_CERTIFICATE as CK_OBJECT_CLASS,
            b"shared-id",
            "metadata certificate",
        );
        assert!(
            find_yubihsm_object(
                session,
                CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                b"shared-id",
                "metadata public key",
            )
            .is_empty()
        );
        assert_eq!(certificate.len(), 1);

        let read_policy = |handle| {
            let mut modifiable = CK_FALSE as CK_BBOOL;
            let mut copyable = CK_TRUE as CK_BBOOL;
            let mut destroyable = CK_TRUE as CK_BBOOL;
            let mut attributes = [
                scalar_attribute(CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE, &mut modifiable),
                scalar_attribute(CKA_COPYABLE as CK_ATTRIBUTE_TYPE, &mut copyable),
                scalar_attribute(CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE, &mut destroyable),
            ];
            assert_eq!(
                crate::api::C_GetAttributeValue(
                    session,
                    handle,
                    attributes.as_mut_ptr(),
                    attributes.len() as CK_ULONG,
                ),
                CKR_OK as CK_RV
            );
            (modifiable, copyable, destroyable)
        };
        assert_eq!(
            read_policy(certificate[0]),
            (
                CK_TRUE as CK_BBOOL,
                CK_FALSE as CK_BBOOL,
                CK_TRUE as CK_BBOOL,
            )
        );

        let command_count = commands.borrow().len();
        let mut blocked_label = b"pre-login mutation".to_vec();
        let mut blocked_attribute =
            bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, &mut blocked_label);
        assert_eq!(
            crate::api::C_SetAttributeValue(session, certificate[0], &mut blocked_attribute, 1),
            CKR_USER_NOT_LOGGED_IN as CK_RV
        );
        assert_eq!(
            crate::api::C_DestroyObject(session, certificate[0]),
            CKR_USER_NOT_LOGGED_IN as CK_RV
        );
        assert_eq!(commands.borrow().len(), command_count);
    }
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

    let certificate = find_yubihsm_object(
        session,
        CKO_CERTIFICATE as CK_OBJECT_CLASS,
        b"shared-id",
        "metadata certificate",
    );
    assert_eq!(certificate.len(), 1);
    for attribute_type in [
        CKA_VALUE as CK_ATTRIBUTE_TYPE,
        CKA_CHECK_VALUE as CK_ATTRIBUTE_TYPE,
        CKA_SUBJECT as CK_ATTRIBUTE_TYPE,
        CKA_ISSUER as CK_ATTRIBUTE_TYPE,
        CKA_SERIAL_NUMBER as CK_ATTRIBUTE_TYPE,
        CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE,
    ] {
        let value = read_bytes_attribute(session, certificate[0], attribute_type);
        assert_eq!(
            find_by_bytes_attribute(
                session,
                CKO_CERTIFICATE as CK_OBJECT_CLASS,
                attribute_type,
                &value,
            ),
            certificate
        );
    }

    let initial = find_yubihsm_object(
        session,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        b"shared-id",
        "metadata private key",
    );
    assert_eq!(initial.len(), 1);
    assert!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            b"shared-id",
            "metadata public key"
        )
        .is_empty()
    );
    assert!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            &[0, 1],
            "test-rsa"
        )
        .is_empty()
    );

    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    crate::yubihsm::tests::replace_metadata(
        &peer,
        100,
        crate::YUBIHSM_OPAQUE,
        2,
        1,
        &[(1, b"updated-shared-id"), (2, b"updated certificate")],
    );
    crate::yubihsm::tests::replace_metadata(
        &peer,
        101,
        crate::YUBIHSM_ASYMMETRIC_KEY,
        1,
        1,
        &[
            (1, b"updated-shared-id"),
            (2, b"updated private key"),
            (3, b"updated-shared-id"),
            (4, b"updated public key"),
        ],
    );
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let updated = find_yubihsm_object(
        session,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        b"updated-shared-id",
        "updated private key",
    );
    assert_eq!(updated, initial);
    assert!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            b"shared-id",
            "metadata private key"
        )
        .is_empty()
    );

    let command_start = commands.borrow().len();
    let mut replacement_id = b"set-attribute-id".to_vec();
    let mut replacement_label = b"set attribute label".to_vec();
    let mut replacement = [
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: replacement_id.as_mut_ptr().cast(),
            ulValueLen: replacement_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: replacement_label.as_mut_ptr().cast(),
            ulValueLen: replacement_label.len() as CK_ULONG,
        },
    ];
    assert_eq!(
        crate::api::C_SetAttributeValue(
            session,
            updated[0],
            replacement.as_mut_ptr(),
            replacement.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let mutation_commands = commands.borrow()[command_start..].to_vec();
    let put_index = mutation_commands
        .iter()
        .position(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
        .unwrap();
    assert_eq!(&mutation_commands[put_index].1[..2], &[0, 0]);
    assert!(
        !mutation_commands
            .iter()
            .any(|(command, _)| *command == crate::yubihsm::CommandCode::DeleteObject as u8)
    );

    let updated = find_yubihsm_object(
        session,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        b"set-attribute-id",
        "set attribute label",
    );
    assert_eq!(updated, initial);
    assert!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            b"updated-shared-id",
            "updated public key",
        )
        .is_empty()
    );

    let mut public_id = b"set-public-id".to_vec();
    let mut public_label = b"set public label".to_vec();
    let mut public_token = CK_TRUE as CK_BBOOL;
    let mut public_verify = CK_TRUE as CK_BBOOL;
    let mut public_template = [
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut public_token),
        scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut public_verify),
        bytes_attribute(CKA_ID as CK_ATTRIBUTE_TYPE, &mut public_id),
        bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, &mut public_label),
    ];
    let mut projection_mechanism = CK_MECHANISM {
        mechanism: crate::CKM_PKCS11RS_PROJECT_PUBLIC_KEY,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut public = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    let command_start = commands.borrow().len();
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut projection_mechanism,
            updated[0],
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            &mut public,
        ),
        CKR_OK as CK_RV
    );
    let public_commands = commands.borrow()[command_start..].to_vec();
    let put_index = public_commands
        .iter()
        .position(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
        .unwrap();
    assert_ne!(&public_commands[put_index].1[..2], &[0, 0]);
    assert!(
        !public_commands
            .iter()
            .any(|(command, _)| *command == crate::yubihsm::CommandCode::DeleteObject as u8)
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            b"set-public-id",
            "set public label",
        ),
        [public]
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            b"set-attribute-id",
            "set attribute label",
        ),
        updated
    );
    assert!(
        !read_bytes_attribute(session, public, CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE).is_empty()
    );

    let public_unique_id = with_test_slot_context(SLOT_ID, |context| {
        context.resolve_object(public).unwrap().unwrap().unique_id
    });
    with_test_slot_context(SLOT_ID, |context| {
        context.refresh_slot_token_objects(SLOT_ID).unwrap();
    });
    let public_after_refresh = with_test_slot_context(SLOT_ID, |context| {
        context
            .resolved_objects()
            .unwrap()
            .into_iter()
            .find_map(|(handle, object)| (object.unique_id == public_unique_id).then_some(handle))
            .unwrap()
    });
    assert_eq!(public_after_refresh, public);

    let command_start = commands.borrow().len();
    assert_eq!(
        crate::api::C_DestroyObject(session, public),
        CKR_OK as CK_RV
    );
    let destroy_commands = commands.borrow()[command_start..].to_vec();
    assert!(
        destroy_commands
            .iter()
            .any(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
    );
    assert!(
        !destroy_commands
            .iter()
            .any(|(command, _)| *command == crate::yubihsm::CommandCode::DeleteObject as u8)
    );
    assert!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            b"set-public-id",
            "set public label",
        )
        .is_empty()
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            b"set-attribute-id",
            "set attribute label",
        ),
        updated
    );
    assert!(peer.has_metadata_object(101));

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, updated[0]),
        CKR_OK as CK_RV
    );
    let mut input = *b"metadata search";
    let mut signature = [0u8; 256];
    let mut signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Sign(
            session,
            input.as_mut_ptr(),
            input.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(signature_len, 256);

    assert_eq!(
        crate::api::C_DestroyObject(session, updated[0]),
        CKR_OK as CK_RV
    );
    let deletes = commands
        .borrow()
        .iter()
        .filter(|(command, _)| *command == crate::yubihsm::CommandCode::DeleteObject as u8)
        .map(|(_, payload)| payload.clone())
        .collect::<Vec<_>>();
    assert!(deletes.contains(&vec![0, 1, crate::YUBIHSM_ASYMMETRIC_KEY]));
    assert!(!deletes.contains(&vec![0, 101, crate::YUBIHSM_OPAQUE]));
    assert!(deletes.iter().any(|value| {
        value.len() == 3
            && value[2] == crate::YUBIHSM_OPAQUE
            && value != &[0, 101, crate::YUBIHSM_OPAQUE]
    }));
    assert!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            b"set-attribute-id",
            "set attribute label"
        )
        .is_empty()
    );

    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn yubihsm_metadata_drives_search_and_operations_with_public_discovery_credential() {
    let _guard = TEST_LOCK.lock().unwrap();
    assert_yubihsm_metadata_attributes_drive_search_and_operations(true);
}

#[test]
fn yubihsm_metadata_drives_search_and_operations_without_public_discovery_credential() {
    let _guard = TEST_LOCK.lock().unwrap();
    assert_yubihsm_metadata_attributes_drive_search_and_operations(false);
}

#[test]
fn yubihsm_create_object_uses_auto_allocated_sparse_metadata() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = 0;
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

    let private_key = crate::certificate_builder::rsa_key();
    let mut class = CKO_PRIVATE_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_RSA as CK_KEY_TYPE;
    let mut token = CK_TRUE as CK_BBOOL;
    let mut private = CK_TRUE as CK_BBOOL;
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut id = b"non-native-id".to_vec();
    let mut label = b"created YubiHSM private key with a label longer than forty bytes".to_vec();
    let mut modulus = private_key.n().to_be_bytes_trimmed_vartime().into_vec();
    let mut public_exponent = private_key.e().to_be_bytes_trimmed_vartime().into_vec();
    let mut private_exponent = private_key.d().to_be_bytes_trimmed_vartime().into_vec();
    let mut prime_1 = private_key.primes()[0]
        .to_be_bytes_trimmed_vartime()
        .into_vec();
    let mut prime_2 = private_key.primes()[1]
        .to_be_bytes_trimmed_vartime()
        .into_vec();
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
        scalar_attribute(CKA_PRIVATE as CK_ATTRIBUTE_TYPE, &mut private),
        scalar_attribute(CKA_SIGN as CK_ATTRIBUTE_TYPE, &mut sign),
        bytes_attribute(CKA_ID as CK_ATTRIBUTE_TYPE, id.as_mut_slice()),
        bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, label.as_mut_slice()),
        bytes_attribute(CKA_MODULUS as CK_ATTRIBUTE_TYPE, modulus.as_mut_slice()),
        bytes_attribute(
            CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE,
            public_exponent.as_mut_slice(),
        ),
        bytes_attribute(
            CKA_PRIVATE_EXPONENT as CK_ATTRIBUTE_TYPE,
            private_exponent.as_mut_slice(),
        ),
        bytes_attribute(CKA_PRIME_1 as CK_ATTRIBUTE_TYPE, prime_1.as_mut_slice()),
        bytes_attribute(CKA_PRIME_2 as CK_ATTRIBUTE_TYPE, prime_2.as_mut_slice()),
    ];
    let mut object = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            session,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut object,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            &id,
            std::str::from_utf8(&label).unwrap(),
        ),
        [object]
    );

    let commands = commands.borrow();
    let import = commands
        .iter()
        .find(|(command, _)| *command == crate::yubihsm::CommandCode::PutAsymmetricKey as u8)
        .unwrap();
    assert_eq!(&import.1[..2], &[0, 0]);
    let metadata = commands
        .iter()
        .find(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
        .unwrap();
    assert_eq!(&metadata.1[..2], &[0, 0]);
    drop(commands);

    assert_eq!(
        crate::api::C_DestroyObject(session, object),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn yubihsm_create_object_persists_standalone_ec_public_key() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = 0;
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

    let mut class = CKO_PUBLIC_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_EC as CK_KEY_TYPE;
    let mut token = CK_TRUE as CK_BBOOL;
    let mut id = [0x12, 0x34];
    let mut label = b"pkcs11rs-asymmetric".to_vec();
    let mut parameters = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let mut point = crate::der_octet_string(&HSMAUTH_TEST_PUBLIC_KEY).unwrap();
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
        bytes_attribute(CKA_ID as CK_ATTRIBUTE_TYPE, &mut id),
        bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, &mut label),
        bytes_attribute(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE, &mut parameters),
        bytes_attribute(CKA_EC_POINT as CK_ATTRIBUTE_TYPE, &mut point),
    ];
    let mut public = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            session,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut public,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            &id,
            "pkcs11rs-asymmetric"
        ),
        [public]
    );
    assert_eq!(
        read_bytes_attribute(session, public, CKA_EC_POINT as CK_ATTRIBUTE_TYPE),
        point
    );
    assert!(
        commands
            .borrow()
            .iter()
            .any(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
    );

    with_test_slot_context(SLOT_ID, |context| {
        context.refresh_slot_token_objects(SLOT_ID).unwrap();
    });
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            &id,
            "pkcs11rs-asymmetric"
        ),
        [public]
    );
    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn yubihsm_destroy_leaves_legacy_metadata_companions_untouched() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, peer, commands) =
        crate::yubihsm::tests::make_yubihsm_metadata_cache_test_slot(false);
    crate::yubihsm::tests::insert_metadata(
        &peer,
        102,
        crate::YUBIHSM_ASYMMETRIC_KEY,
        1,
        1,
        0xffff,
        &[(1, b"duplicate-id"), (2, b"duplicate label")],
    );
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = 0;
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
    let private = find_yubihsm_object(
        session,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        &[0, 1],
        "test-rsa",
    );
    assert_eq!(private.len(), 1);
    for metadata_id in [101u16, 102] {
        assert!(
            find_yubihsm_object(
                session,
                CKO_DATA as CK_OBJECT_CLASS,
                &metadata_id.to_be_bytes(),
                "Meta object for 0x01030001",
            )
            .is_empty()
        );
    }

    assert_eq!(
        crate::api::C_DestroyObject(session, private[0]),
        CKR_OK as CK_RV
    );
    let deletes = commands
        .borrow()
        .iter()
        .filter(|(command, _)| *command == crate::yubihsm::CommandCode::DeleteObject as u8)
        .map(|(_, value)| value.clone())
        .collect::<Vec<_>>();
    assert!(deletes.contains(&vec![0, 1, crate::YUBIHSM_ASYMMETRIC_KEY]));
    assert!(!deletes.contains(&vec![0, 101, crate::YUBIHSM_OPAQUE]));
    assert!(!deletes.contains(&vec![0, 102, crate::YUBIHSM_OPAQUE]));
    assert!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            &[0, 1],
            "test-rsa",
        )
        .is_empty()
    );

    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn yubihsm_secret_key_sign_capability_matches_key_type() {
    let label = "hmac-secret".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x16]),
        id: 0x1234,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_HMAC_KEY,
        algorithm: crate::YUBIHSM_ALGO_HMAC_SHA256,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let objects = crate::yubihsm_token_objects(99, info, None).unwrap();

    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].class, CKO_SECRET_KEY as CK_OBJECT_CLASS);
    assert!(objects[0].sign);

    let label = "aes-secret".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x16]),
        id: 0x1235,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_SYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_AES256,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let objects = crate::yubihsm_token_objects(99, info.clone(), None).unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].class, CKO_SECRET_KEY as CK_OBJECT_CLASS);
    assert!(!objects[0].sign);

    let mut gcm_info = info;
    gcm_info.capabilities = crate::yubihsm_capabilities(&[0x33]);
    let objects = crate::yubihsm_token_objects(99, gcm_info.clone(), None).unwrap();
    assert!(objects[0].encrypt);
    assert!(objects[0].sign);
    assert!(objects[0].verify);
    assert!(objects[0].decrypt); // CTR/GCM decrypt use native ECB encryption.
    gcm_info.capabilities = crate::yubihsm_capabilities(&[0x32, 0x33]);
    let objects = crate::yubihsm_token_objects(99, gcm_info, None).unwrap();
    assert!(objects[0].decrypt);
}
