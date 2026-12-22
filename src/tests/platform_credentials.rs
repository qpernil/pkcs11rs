use super::*;

#[test]
fn yubihsm_platform_provisioning_is_idempotent_and_rejects_policy_conflicts() {
    const SLOT_ID: CK_SLOT_ID = 0x5053;
    const AUTHENTICATION_KEY_ID: u16 = 0x1004;
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (slot, peer, _trust) = crate::yubihsm::tests::make_yubihsm_provisioning_test_slot();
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
    let mut admin = b"0001password".to_vec();
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            admin.as_mut_ptr(),
            admin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let key = crate::SoftwareSigningKey::generate(crate::SignatureScheme::EcdsaP256Sha256)
        .unwrap()
        .public_key();
    let policy = [0xff; 8];
    assert_eq!(
        crate::api::platform_credential::provision_platform_credential(
            session,
            "phone",
            AUTHENTICATION_KEY_ID,
            "iPhone",
            u16::MAX,
            policy,
            policy,
            &key,
        )
        .unwrap(),
        crate::api::platform_credential::PKCS11RS_PLATFORM_PROVISIONED
    );
    peer.expose_provisioned_authentication_key(
        AUTHENTICATION_KEY_ID,
        "iPhone",
        u16::MAX,
        policy,
        policy,
    );
    assert_eq!(
        crate::api::platform_credential::provision_platform_credential(
            session,
            "phone",
            AUTHENTICATION_KEY_ID,
            "iPhone",
            u16::MAX,
            policy,
            policy,
            &key,
        )
        .unwrap(),
        crate::api::platform_credential::PKCS11RS_PLATFORM_ALREADY_PROVISIONED
    );
    assert!(
        crate::api::platform_credential::provision_platform_credential(
            session,
            "phone",
            AUTHENTICATION_KEY_ID,
            "another label",
            u16::MAX,
            policy,
            policy,
            &key,
        )
        .is_err()
    );

    // The normal native-object mutation path must remove both the device key
    // and its cached identity while preserving the public companion.
    crate::with_session_context(session, |ctx| {
        let key = ctx
            .resolved_objects()?
            .into_iter()
            .find_map(|(_, object)| {
                matches!(
                    object.material,
                    crate::KeyMaterial::YubiHsm {
                        id: AUTHENTICATION_KEY_ID,
                        object_type: crate::YUBIHSM_AUTHENTICATION_KEY,
                        ..
                    }
                )
                .then_some(object)
            })
            .ok_or(crate::Error::from(CKR_OBJECT_HANDLE_INVALID))?;
        ctx.get_slot(SLOT_ID)?
            .yubihsm_destroy_native_object(SLOT_ID, &key.unique_id)?;
        Ok(())
    })
    .unwrap();
    crate::with_session_context_mut(session, |ctx| {
        ctx.refresh_slot_token_objects(SLOT_ID)?;
        assert!(
            !ctx.resolved_objects()?.iter().any(|(_, object)| matches!(
                object.material,
                crate::KeyMaterial::YubiHsm {
                    id: AUTHENTICATION_KEY_ID,
                    object_type: crate::YUBIHSM_AUTHENTICATION_KEY,
                    ..
                }
            )),
            "deleted Authentication Key must not survive a refresh in the cache"
        );
        assert!(
            ctx.resolved_objects()?.iter().any(|(_, object)| {
                object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                    && object.id == AUTHENTICATION_KEY_ID.to_be_bytes()
                    && object.label == "iPhone"
            }),
            "native deletion must preserve the separate public companion"
        );
        Ok(())
    })
    .unwrap();

    const REPAIR_KEY_ID: u16 = 0x1005;
    let crate::SoftwarePublicKey::Ec { uncompressed, .. } = &key else {
        panic!("generated P-256 key did not expose an EC public point");
    };
    let mut class = CKO_PUBLIC_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_EC as CK_KEY_TYPE;
    let mut token = CK_TRUE as CK_BBOOL;
    let mut repair_id = REPAIR_KEY_ID.to_be_bytes();
    let mut repair_label = b"repair".to_vec();
    let mut parameters = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let mut point = crate::der_octet_string(uncompressed).unwrap();
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
        bytes_attribute(CKA_ID as CK_ATTRIBUTE_TYPE, &mut repair_id),
        bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, &mut repair_label),
        bytes_attribute(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE, &mut parameters),
        bytes_attribute(CKA_EC_POINT as CK_ATTRIBUTE_TYPE, &mut point),
    ];
    let mut projection = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            session,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut projection,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::platform_credential::provision_platform_credential(
            session,
            "phone",
            REPAIR_KEY_ID,
            "repair",
            u16::MAX,
            policy,
            policy,
            &key,
        )
        .unwrap(),
        crate::api::platform_credential::PKCS11RS_PLATFORM_REPAIRED
    );

    const AUTHENTICATION_KEY_WITHOUT_PROJECTION_ID: u16 = 0x1006;
    peer.expose_provisioned_authentication_key(
        AUTHENTICATION_KEY_WITHOUT_PROJECTION_ID,
        "unverifiable",
        u16::MAX,
        policy,
        policy,
    );
    assert!(
        crate::api::platform_credential::provision_platform_credential(
            session,
            "phone",
            AUTHENTICATION_KEY_WITHOUT_PROJECTION_ID,
            "unverifiable",
            u16::MAX,
            policy,
            policy,
            &key,
        )
        .is_err()
    );

    crate::api::platform_credential::unprovision_platform_credential(
        session,
        AUTHENTICATION_KEY_ID,
        &key,
    )
    .unwrap();
    crate::api::platform_credential::unprovision_platform_credential(
        session,
        AUTHENTICATION_KEY_ID,
        &key,
    )
    .unwrap();
    assert!(peer.deleted_object(AUTHENTICATION_KEY_ID, crate::YUBIHSM_AUTHENTICATION_KEY));

    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[derive(Default)]
struct TestPlatformCredentialStore {
    keys: std::sync::Mutex<std::collections::BTreeMap<String, crate::SoftwarePublicKey>>,
}

impl platform_credential::AuthenticationCredentialStore for TestPlatformCredentialStore {
    fn generate(
        &self,
        name: &str,
    ) -> Result<crate::SoftwarePublicKey, crate::platform_crypto::PlatformCryptoError> {
        use crate::platform_crypto::PlatformCryptoError;
        let mut keys = self.keys.lock().unwrap();
        if keys.contains_key(name) {
            return Err(PlatformCryptoError::AlreadyExists);
        }
        let key = crate::SoftwareSigningKey::generate(crate::SignatureScheme::EcdsaP256Sha256)
            .unwrap()
            .public_key();
        keys.insert(name.to_owned(), key.clone());
        Ok(key)
    }
    fn list(
        &self,
    ) -> Result<
        Vec<platform_credential::PlatformCredentialInfo>,
        crate::platform_crypto::PlatformCryptoError,
    > {
        Ok(self
            .keys
            .lock()
            .unwrap()
            .keys()
            .map(|name| platform_credential::PlatformCredentialInfo {
                name: name.clone(),
                algorithm: crate::platform_crypto::PlatformCredentialAlgorithm::P256,
            })
            .collect())
    }
    fn public_key(
        &self,
        name: &str,
    ) -> Result<crate::SoftwarePublicKey, crate::platform_crypto::PlatformCryptoError> {
        self.keys
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or(crate::platform_crypto::PlatformCryptoError::NotFound)
    }
    fn delete(&self, name: &str) -> Result<(), crate::platform_crypto::PlatformCryptoError> {
        self.keys
            .lock()
            .unwrap()
            .remove(name)
            .map(|_| ())
            .ok_or(crate::platform_crypto::PlatformCryptoError::NotFound)
    }
}

fn assert_platform_credential_export_lifecycle(name: &str) {
    use crate::api::platform_credential::{
        PKCS11RS_PlatformCredentialDelete as delete,
        PKCS11RS_PlatformCredentialGenerate as generate,
        PKCS11RS_PlatformCredentialGetPublicKey as get, PKCS11RS_PlatformCredentialList as list,
    };
    let mut len = 0;
    assert_eq!(
        generate(
            name.as_ptr(),
            name.len() as _,
            std::ptr::null_mut(),
            &mut len
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(len, 65);
    let mut public = [0xa5; 66];
    len = 64;
    assert_eq!(
        generate(
            name.as_ptr(),
            name.len() as _,
            public.as_mut_ptr(),
            &mut len
        ),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(len, 65);
    assert_eq!(public, [0xa5; 66]);
    // Neither a size query nor a short output buffer creates a credential.
    assert_eq!(
        get(
            name.as_ptr(),
            name.len() as _,
            public.as_mut_ptr(),
            &mut len
        ),
        CKR_OBJECT_HANDLE_INVALID as CK_RV
    );
    len = public.len() as _;
    assert_eq!(
        generate(
            name.as_ptr(),
            name.len() as _,
            public.as_mut_ptr(),
            &mut len
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(len, 65);
    assert_eq!(public[65], 0xa5);
    assert_eq!(public[0], 4);
    assert_eq!(
        generate(
            name.as_ptr(),
            name.len() as _,
            public.as_mut_ptr(),
            &mut len
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );
    let mut read = [0xa5; 66];
    let mut read_len = 64;
    assert_eq!(
        get(
            name.as_ptr(),
            name.len() as _,
            read.as_mut_ptr(),
            &mut read_len
        ),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(read_len, 65);
    assert_eq!(read, [0xa5; 66]);
    assert_eq!(
        get(
            name.as_ptr(),
            name.len() as _,
            read.as_mut_ptr(),
            &mut read_len
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(read, public);
    let mut count = 0;
    assert_eq!(list(std::ptr::null_mut(), &mut count), CKR_OK as CK_RV);
    assert!(count > 0);
    let mut entries = vec![
            crate::api::platform_credential::PKCS11RS_PLATFORM_CREDENTIAL_INFO::default();
            count as usize
        ];
    let required = count;
    count -= 1;
    assert_eq!(
        list(entries.as_mut_ptr(), &mut count),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(count, required);
    assert!(entries.iter().all(|entry| entry.ulNameLen == 0));
    assert_eq!(list(entries.as_mut_ptr(), &mut count), CKR_OK as CK_RV);
    let matches = entries
        .iter()
        .filter(|entry| &entry.name[..entry.ulNameLen as usize] == name.as_bytes())
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1);
    assert_eq!(
        matches[0].ulAlgorithm,
        crate::api::platform_credential::PKCS11RS_PLATFORM_CREDENTIAL_ALGORITHM_P256
    );
    assert!(matches[0].name[name.len()..].iter().all(|byte| *byte == 0));
    assert_eq!(delete(name.as_ptr(), name.len() as _), CKR_OK as CK_RV);
    assert_eq!(
        get(
            name.as_ptr(),
            name.len() as _,
            read.as_mut_ptr(),
            &mut read_len
        ),
        CKR_OBJECT_HANDLE_INVALID as CK_RV
    );
    assert_eq!(
        delete(name.as_ptr(), name.len() as _),
        CKR_OBJECT_HANDLE_INVALID as CK_RV
    );
    assert_eq!(list(std::ptr::null_mut(), &mut count), CKR_OK as CK_RV);
    entries.resize(
        count as usize,
        crate::api::platform_credential::PKCS11RS_PLATFORM_CREDENTIAL_INFO::default(),
    );
    assert_eq!(list(entries.as_mut_ptr(), &mut count), CKR_OK as CK_RV);
    assert!(
        entries
            .iter()
            .all(|entry| &entry.name[..entry.ulNameLen as usize] != name.as_bytes())
    );
}

#[test]
fn platform_credential_exports_complete_an_isolated_lifecycle() {
    let store = std::sync::Arc::new(TestPlatformCredentialStore::default());
    crate::platform_crypto::with_test_credential_store(store.clone(), || {
        assert_platform_credential_export_lifecycle("unit-phone-key");
        assert!(store.keys.lock().unwrap().is_empty());
    });
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
#[test]
#[ignore = "creates and deletes one disposable key in the native platform credential store"]
fn platform_credential_exports_complete_a_native_lifecycle() {
    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce).unwrap();
    let name = format!("pkcs11rs-lifecycle-{:x}", u64::from_ne_bytes(nonce));
    struct Cleanup(String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = crate::api::platform_credential::PKCS11RS_PlatformCredentialDelete(
                self.0.as_ptr(),
                self.0.len() as _,
            );
        }
    }
    let _cleanup = Cleanup(name.clone());
    assert_platform_credential_export_lifecycle(&name);
}

#[test]
fn yubihsm_platform_exports_provision_repair_and_unprovision_the_named_identity() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (slot, peer, _trust) = crate::yubihsm::tests::make_yubihsm_provisioning_test_slot();
    install_test_slot_with_backend(0x5053, slot);
    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            0x5053,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as _,
            std::ptr::null_mut(),
            None,
            &mut session
        ),
        CKR_OK as CK_RV
    );
    let store = std::sync::Arc::new(TestPlatformCredentialStore::default());
    crate::platform_crypto::with_test_credential_store(store.clone(), || {
        let name = b"unit-phone-key";
        let policy = [0xff; 8];
        let mut result = 99;
        let provision = |label: &[u8], result| {
            crate::api::platform_credential::PKCS11RS_YubiHsmProvisionPlatformCredential(
                session,
                name.as_ptr(),
                name.len() as _,
                0x1004,
                label.as_ptr(),
                label.len() as _,
                0xffff,
                policy.as_ptr(),
                8,
                policy.as_ptr(),
                8,
                result,
            )
        };
        assert_eq!(
            provision(b"phone", &mut result),
            CKR_USER_NOT_LOGGED_IN as CK_RV
        );
        assert_eq!(result, 0);
        assert!(store.keys.lock().unwrap().is_empty());
        let mut admin = *b"0001password";
        assert_eq!(
            crate::api::C_Login(session, CKU_USER as _, admin.as_mut_ptr(), admin.len() as _),
            CKR_OK as CK_RV
        );
        assert_eq!(provision(b"phone", &mut result), CKR_OK as CK_RV);
        assert_eq!(
            result,
            crate::api::platform_credential::PKCS11RS_PLATFORM_PROVISIONED
        );
        let key = store
            .keys
            .lock()
            .unwrap()
            .get("unit-phone-key")
            .unwrap()
            .clone();
        peer.expose_provisioned_authentication_key(0x1004, "phone", 0xffff, policy, policy);
        assert_eq!(provision(b"phone", &mut result), CKR_OK as CK_RV);
        assert_eq!(
            result,
            crate::api::platform_credential::PKCS11RS_PLATFORM_ALREADY_PROVISIONED
        );
        assert_eq!(
            provision(b"conflicting label", &mut result),
            CKR_TEMPLATE_INCONSISTENT as CK_RV
        );
        assert_eq!(result, 0);
        let unprovision = || {
            crate::api::platform_credential::PKCS11RS_YubiHsmUnprovisionPlatformCredential(
                session,
                name.as_ptr(),
                name.len() as _,
                0x1004,
            )
        };
        // A different local identity must not remove the HSM's authentication key.
        store.keys.lock().unwrap().insert(
            "unit-phone-key".into(),
            crate::SoftwareSigningKey::generate(crate::SignatureScheme::EcdsaP256Sha256)
                .unwrap()
                .public_key(),
        );
        assert_eq!(unprovision(), CKR_TEMPLATE_INCONSISTENT as CK_RV);
        assert!(!peer.deleted_object(0x1004, crate::YUBIHSM_AUTHENTICATION_KEY));
        store
            .keys
            .lock()
            .unwrap()
            .insert("unit-phone-key".into(), key.clone());
        // Removing the device key leaves its projection; provisioning repairs it.
        crate::with_session_context(session, |ctx| {
            let key = ctx
                .resolved_objects()?
                .into_iter()
                .find_map(|(_, object)| {
                    matches!(
                        object.material,
                        crate::KeyMaterial::YubiHsm {
                            id: 0x1004,
                            object_type: crate::YUBIHSM_AUTHENTICATION_KEY,
                            ..
                        }
                    )
                    .then_some(object)
                })
                .ok_or(crate::Error::from(CKR_OBJECT_HANDLE_INVALID))?;
            ctx.get_slot(0x5053)?
                .yubihsm_destroy_native_object(0x5053, &key.unique_id)
        })
        .unwrap();
        assert_eq!(provision(b"phone", &mut result), CKR_OK as CK_RV);
        assert_eq!(
            result,
            crate::api::platform_credential::PKCS11RS_PLATFORM_REPAIRED
        );
        peer.expose_provisioned_authentication_key(0x1004, "phone", 0xffff, policy, policy);
        assert_eq!(unprovision(), CKR_OK as CK_RV);
        assert_eq!(unprovision(), CKR_OK as CK_RV);
        assert!(peer.deleted_object(0x1004, crate::YUBIHSM_AUTHENTICATION_KEY));
        assert_eq!(store.keys.lock().unwrap().get("unit-phone-key"), Some(&key));
        crate::with_session_context_mut(session, |ctx| {
            ctx.refresh_slot_token_objects(0x5053)?;
            assert!(
                !ctx.resolved_objects()?
                    .iter()
                    .any(|(_, object)| object.id == 0x1004_u16.to_be_bytes())
            );
            Ok(())
        })
        .unwrap();
    });
    finalize_for_test();
}
