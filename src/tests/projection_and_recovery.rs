use super::*;

#[test]
fn public_key_projection_creates_an_independent_operational_session_object() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE + 1);

    let (base_private, software_private) = with_test_slot_context(TEST_SLOT_ID, |context| {
        let (handle, object) = context
            .memory_objects
            .iter()
            .find(|(_, object)| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
            .unwrap();
        let private = match &object.material {
            crate::KeyMaterial::SoftwarePrivate(crate::SoftwarePrivateKeyMaterial::Signing(
                crate::SoftwareSigningKey::Rsa(private),
            )) => private.as_ref().clone(),
            _ => panic!("default private key must be RSA"),
        };
        (*handle, private)
    });
    let base_public = with_test_slot_context(TEST_SLOT_ID, |context| {
        context
            .memory_objects
            .iter()
            .find_map(|(handle, object)| {
                (object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS).then_some(*handle)
            })
            .unwrap()
    });
    let base_reports_derive = with_test_slot_context(TEST_SLOT_ID, |context| {
        context
            .resolve_object(base_private)
            .unwrap()
            .unwrap()
            .attribute_value(CKA_DERIVE as CK_ATTRIBUTE_TYPE)
            .unwrap()
    });
    assert_eq!(base_reports_derive, [CK_TRUE as CK_BBOOL]);

    let mut mechanism = CK_MECHANISM {
        mechanism: crate::CKM_PKCS11RS_PROJECT_PUBLIC_KEY,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut verify = CK_TRUE as CK_BBOOL;
    let mut encrypt = CK_TRUE as CK_BBOOL;
    let mut template = [
        scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut verify),
        scalar_attribute(CKA_ENCRYPT as CK_ATTRIBUTE_TYPE, &mut encrypt),
    ];
    let mut projected = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    let mut unexpected_parameter = 0u8;
    mechanism.pParameter = (&mut unexpected_parameter as *mut u8).cast();
    mechanism.ulParameterLen = 1;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut projected,
        ),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    mechanism.pParameter = std::ptr::null_mut();
    mechanism.ulParameterLen = 0;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut projected,
        ),
        CKR_OK as CK_RV
    );

    with_test_slot_context(TEST_SLOT_ID, |context| {
        let object = context.resolve_object(projected).unwrap().unwrap();
        assert_eq!(object.class, CKO_PUBLIC_KEY as CK_OBJECT_CLASS);
        assert_eq!(object.key_type, CKK_RSA as CK_KEY_TYPE);
        assert!(!object.token);
        assert!(!object.private);
        assert!(object.encrypt);
        assert!(object.verify);
        assert!(!object.local);
        assert_eq!(object.key_gen_mechanism, None);
        assert!(object.id.is_empty());
        assert!(object.label.is_empty());
        assert!(object.public_key_info().is_some());
    });

    let message = b"projected public keys perform ordinary public operations";
    let mut sign_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut sign_mechanism, base_private),
        CKR_OK as CK_RV
    );
    let mut signature_len = 0;
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    let mut signature = vec![0u8; signature_len as usize];
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut sign_mechanism, projected),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let plaintext = b"public projection";
    let mut encryption_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_EncryptInit(TEST_SESSION_HANDLE, &mut encryption_mechanism, projected,),
        CKR_OK as CK_RV
    );
    let mut ciphertext_len = 0;
    assert_eq!(
        crate::api::C_Encrypt(
            TEST_SESSION_HANDLE,
            plaintext.as_ptr().cast_mut(),
            plaintext.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut ciphertext_len,
        ),
        CKR_OK as CK_RV
    );
    let mut ciphertext = vec![0u8; ciphertext_len as usize];
    assert_eq!(
        crate::api::C_Encrypt(
            TEST_SESSION_HANDLE,
            plaintext.as_ptr().cast_mut(),
            plaintext.len() as CK_ULONG,
            ciphertext.as_mut_ptr(),
            &mut ciphertext_len,
        ),
        CKR_OK as CK_RV
    );
    let recovered = software_private
        .decrypt(Pkcs1v15Encrypt, &ciphertext)
        .unwrap();
    assert_eq!(recovered, plaintext);

    let mut invalid = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_public,
            std::ptr::null_mut(),
            0,
            &mut invalid,
        ),
        CKR_KEY_TYPE_INCONSISTENT as CK_RV
    );
    let mut token = CK_TRUE as CK_BBOOL;
    let mut token_template = [
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
        scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut verify),
        scalar_attribute(CKA_ENCRYPT as CK_ATTRIBUTE_TYPE, &mut encrypt),
    ];
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            token_template.as_mut_ptr(),
            token_template.len() as CK_ULONG,
            &mut invalid,
        ),
        CKR_TOKEN_WRITE_PROTECTED as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        context
            .set_token_storage_provider(Box::new(crate::storage::MemoryStorageProvider::new()))
            .unwrap();
    });
    let mut token_projected = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            token_template.as_mut_ptr(),
            token_template.len() as CK_ULONG,
            &mut token_projected,
        ),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        let object = context.resolve_object(token_projected).unwrap().unwrap();
        assert!(object.token);
        assert_eq!(object.class, CKO_PUBLIC_KEY as CK_OBJECT_CLASS);
        context.refresh_slot_token_objects(TEST_SLOT_ID).unwrap();
        assert!(context.resolve_object(token_projected).unwrap().is_some());
    });
    let mut persisted_label = b"persisted projection".to_vec();
    let mut label_attribute = bytes_attribute(
        CKA_LABEL as CK_ATTRIBUTE_TYPE,
        persisted_label.as_mut_slice(),
    );
    assert_eq!(
        crate::api::C_SetAttributeValue(
            TEST_SESSION_HANDLE,
            token_projected,
            &mut label_attribute,
            1,
        ),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        context.refresh_slot_token_objects(TEST_SLOT_ID).unwrap();
        assert_eq!(
            context
                .resolve_object(token_projected)
                .unwrap()
                .unwrap()
                .label,
            "persisted projection"
        );
    });
    assert_eq!(
        crate::api::C_DestroyObject(TEST_SESSION_HANDLE, token_projected),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        assert!(context.resolve_object(token_projected).unwrap().is_none());
        context
            .set_token_storage_provider(Box::new(crate::storage::UnavailableStorageProvider))
            .unwrap();
    });
    let mut matching_modulus = software_private
        .n()
        .to_be_bytes_trimmed_vartime()
        .into_vec();
    let mut intrinsic_template = bytes_attribute(
        CKA_MODULUS as CK_ATTRIBUTE_TYPE,
        matching_modulus.as_mut_slice(),
    );
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            &mut intrinsic_template,
            1,
            &mut invalid,
        ),
        CKR_OK as CK_RV
    );
    let duplicate_projection = invalid;
    assert_eq!(
        crate::api::C_DestroyObject(TEST_SESSION_HANDLE + 1, duplicate_projection),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        assert!(context.resolve_object(projected).unwrap().is_some());
    });
    let mut shared_label = b"shared projection".to_vec();
    let mut shared_label_attribute =
        bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, shared_label.as_mut_slice());
    assert_eq!(
        crate::api::C_SetAttributeValue(
            TEST_SESSION_HANDLE + 1,
            projected,
            &mut shared_label_attribute,
            1,
        ),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        assert_eq!(
            context.resolve_object(projected).unwrap().unwrap().label,
            "shared projection"
        );
    });
    matching_modulus[0] ^= 1;
    intrinsic_template = bytes_attribute(
        CKA_MODULUS as CK_ATTRIBUTE_TYPE,
        matching_modulus.as_mut_slice(),
    );
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            &mut intrinsic_template,
            1,
            &mut invalid,
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );
    let mut sensitive = CK_TRUE as CK_BBOOL;
    let mut sensitive_template =
        scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut sensitive);
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            &mut sensitive_template,
            1,
            &mut invalid,
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );

    assert_eq!(
        crate::api::C_CloseSession(TEST_SESSION_HANDLE),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        assert!(context.resolve_object(projected).unwrap().is_none());
        assert!(context.resolve_object(base_private).unwrap().is_some());
    });
    assert_eq!(
        crate::api::C_CloseSession(TEST_SESSION_HANDLE + 1),
        CKR_OK as CK_RV
    );
    finalize_for_test();
}

#[test]
fn pkcs11_auth_prepares_an_existing_yubihsm_slot_without_copying_its_credential() {
    use crate::key_scope::{BoundKey, Pkcs11KeyScope};
    use crate::pkcs11_auth::Pkcs11Auth;
    use crate::pkcs11_provider::{Pkcs11Provider, ProviderSession};
    use software_key_core::counter_kdf::{CounterKdfField, IntegerFormat};

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let source_session =
        crate::api::rust::open_session(SLOT_ID, (CKF_SERIAL_SESSION | CKF_RW_SESSION) as _)
            .unwrap();
    let source = insert_yubihsm_aes_test_object(SLOT_ID, crate::yubihsm::tests::NIST_AES_KEY_ID);
    with_test_slot_context(SLOT_ID, |ctx| {
        let key = ctx.memory_objects.get_mut(&source).unwrap();
        key.derive = true;
        key.sign = false;
        key.encrypt = false;
        key.allowed_mechanisms = Some(vec![CKM_SP800_108_COUNTER_KDF as _]);
    });
    let provider = Pkcs11Provider::from_slot(test_slot_context(SLOT_ID)).unwrap();
    let session = ProviderSession::open(provider.clone()).unwrap();
    let fields = [CounterKdfField::Counter(IntegerFormat {
        width_bits: 8,
        little_endian: false,
    })];
    let output = || crate::TokenObjectTemplate {
        class: Some(CKO_SECRET_KEY as _),
        key_type: Some(CKK_AES as _),
        private: true,
        sensitive: Some(false),
        extractable: Some(true),
        ..Default::default()
    };
    // Preparation neither logs in nor changes authorization on the existing slot.
    assert!(
        session
            .derive(
                source,
                crate::pkcs11_auth::Derivation::Counter(&fields),
                output(),
                16
            )
            .is_err()
    );
    crate::api::rust::login(source_session, CKU_USER as _, b"0001password".as_ptr(), 12).unwrap();
    let credential = BoundKey::from_session(session.clone(), source).unwrap();
    let mut scope = Pkcs11KeyScope::for_key(&credential).unwrap();
    let base = scope.bind(&credential).unwrap();
    commands.borrow_mut().clear();
    // This path must not reacquire the public module lock during source crypto.
    let global = crate::lock_context().unwrap();
    let derived = scope.derive_counter(&base, &fields, output(), 16).unwrap();
    let result = scope.read_aes128(&derived).unwrap();
    let expected = crate::software_key_ops::software_aes_cmac(
        &crate::parse_hex("2b7e151628aed2a6abf7158809cf4f3c").unwrap(),
        &[1],
    )
    .unwrap();
    assert_eq!(result.as_slice(), expected.as_slice());
    assert!(!commands.borrow().is_empty());
    assert!(
        commands
            .borrow()
            .iter()
            .all(|(command, _)| *command == crate::YubiHsmCommandCode::EncryptEcb as u8)
    );
    assert!(session.attribute(source, CKA_VALUE).is_err());
    drop(scope);
    drop(credential);
    assert_eq!(
        session.attribute(source, CKA_TOKEN).unwrap().as_slice(),
        &[CK_TRUE as u8]
    );
    drop(session);
    drop(provider);
    drop(global);
    // The public session and token credential survive the temporary auth sessions.
    with_test_slot_context(SLOT_ID, |ctx| {
        assert!(ctx.sessions.contains_key(&source_session));
        assert_eq!(ctx.sessions.len(), 1);
        assert!(ctx.resolve_object(source).unwrap().is_some());
        assert!(
            ctx.memory_objects
                .values()
                .all(|object| object.creator_session.is_none())
        );
    });
    crate::api::rust::close_session(source_session).unwrap();
    finalize_for_test();
}

#[test]
fn failed_backed_replacement_reloads_or_blocks_stale_state() {
    use crate::storage::{ContentReference, MemoryStorageProvider, StorageError, StorageProvider};
    struct FailDelete {
        inner: std::rc::Rc<MemoryStorageProvider>,
        calls: std::cell::Cell<usize>,
        mode: usize,
    }
    impl StorageProvider for FailDelete {
        fn list(&self) -> Result<Vec<ContentReference>, StorageError> {
            self.inner.list()
        }
        fn get(&self, r: &ContentReference) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.get(r)
        }
        fn put(&self, v: &[u8]) -> Result<ContentReference, StorageError> {
            self.inner.put(v)
        }
        fn delete(&self, r: &ContentReference) -> Result<bool, StorageError> {
            let call = self.calls.get();
            self.calls.set(call + 1);
            if call == 0 || self.mode == 1 {
                if self.mode == 2 {
                    self.inner.delete(r)?;
                }
                if self.mode == 3 {
                    return Ok(false);
                }
                return Err(StorageError::Provider("injected deletion failure".into()));
            }
            self.inner.delete(r)
        }
    }
    let _guard = TEST_LOCK.lock().unwrap();
    for mode in 0..4 {
        finalize_for_test();
        assert_eq!(
            crate::api::C_Initialize(std::ptr::null_mut()),
            CKR_OK as CK_RV
        );
        install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
        let storage = std::rc::Rc::new(MemoryStorageProvider::new());
        with_test_slot_context(TEST_SLOT_ID, |context| {
            context
                .set_token_storage_provider(Box::new(FailDelete {
                    inner: storage.clone(),
                    calls: std::cell::Cell::new(0),
                    mode,
                }))
                .unwrap();
            let mut object = context
                .memory_objects
                .values()
                .find(|o| o.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
                .unwrap()
                .clone();
            object.token = true;
            let handle = context
                .store_backed_object(TEST_SESSION_HANDLE, object)
                .unwrap();
            let previous = context.resolve_object(handle).unwrap().unwrap();
            let mut replacement = previous.clone();
            replacement.label = "updated metadata".into();
            assert!(
                context
                    .replace_backed_object(handle, &previous, replacement)
                    .is_err()
            );
            if mode == 1 {
                assert_eq!(storage.list().unwrap().len(), 2);
                assert!(
                    matches!(context.resolve_object(handle), Err(crate::Error::Generic(rv)) if rv == CKR_DEVICE_ERROR as CK_RV)
                );
                // Explicit repair followed by refresh restores the existing handle.
                for (reference, object) in storage.read_all().unwrap() {
                    if crate::backed_object::decode_backed_object(
                        storage.as_ref(),
                        TEST_SLOT_ID,
                        true,
                        &object,
                    )
                    .unwrap()
                    .unwrap()
                    .label
                        == "updated metadata"
                    {
                        storage.delete(&reference).unwrap();
                    }
                }
                context.refresh_slot_token_objects(TEST_SLOT_ID).unwrap();
            } else {
                assert_eq!(storage.list().unwrap().len(), 1);
            }
            let restored = context.resolve_object(handle).unwrap().unwrap();
            assert_eq!(restored.unique_id, previous.unique_id);
            assert_eq!(
                restored.label,
                if mode == 2 {
                    "updated metadata"
                } else {
                    &previous.label
                }
            );
        });
    }
    finalize_for_test();
}
