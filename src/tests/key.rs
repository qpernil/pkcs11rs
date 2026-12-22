use super::*;
use crate::{
    CKK_PKCS11RS_MLKEM768_P256, CKK_PKCS11RS_MLKEM768_X25519, CKK_PKCS11RS_MLKEM1024_P384,
    CKM_PKCS11RS_MLKEM768_P256, CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN,
    CKM_PKCS11RS_MLKEM768_X25519, CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN,
    CKM_PKCS11RS_MLKEM1024_P384, CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN, SHA_HMAC_KEY_GENERATION,
    YubiHsmCommandCode, yubihsm_mechanisms,
};

#[path = "key/counter_kdf.rs"]
mod counter_kdf;
#[path = "key/secret_derive.rs"]
mod secret_derive;

fn generate_software_key_pair(
    session: CK_SESSION_HANDLE,
    mechanism_type: CK_MECHANISM_TYPE,
    parameters: Option<&mut [u8]>,
) -> (CK_OBJECT_HANDLE, CK_OBJECT_HANDLE) {
    let kem_generation = matches!(
        mechanism_type,
        x if x == CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE
            || x == CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN
            || x == CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN
            || x == CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN
    );
    let mut public_template = Vec::new();
    // 2048 bits accommodates the fixed hash-length salt used by the combined
    // SHA-512 RSA-PSS mechanisms.
    let mut modulus_bits = 2048 as CK_ULONG;
    if mechanism_type == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE {
        public_template.push(scalar_attribute(
            CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE,
            &mut modulus_bits,
        ));
    }
    if let Some(parameters) = parameters {
        public_template.push(bytes_attribute(
            if matches!(
                mechanism_type,
                x if x == CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || x == CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE
            ) {
                CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE
            } else {
                CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE
            },
            parameters,
        ));
    }
    let mut public_verify = CK_TRUE as CK_BBOOL;
    let mut public_encrypt = CK_TRUE as CK_BBOOL;
    if mechanism_type != CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE && !kem_generation {
        public_template.push(scalar_attribute(
            CKA_VERIFY as CK_ATTRIBUTE_TYPE,
            &mut public_verify,
        ));
    }
    if mechanism_type == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE {
        public_template.push(scalar_attribute(
            CKA_ENCRYPT as CK_ATTRIBUTE_TYPE,
            &mut public_encrypt,
        ));
    }
    let mut encapsulate = CK_TRUE as CK_BBOOL;
    if kem_generation {
        public_template.push(scalar_attribute(
            CKA_ENCAPSULATE as CK_ATTRIBUTE_TYPE,
            &mut encapsulate,
        ));
    }

    let mut private_template = Vec::new();
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut decrypt = CK_TRUE as CK_BBOOL;
    let mut derive = CK_TRUE as CK_BBOOL;
    if mechanism_type != CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE && !kem_generation {
        private_template.push(scalar_attribute(CKA_SIGN as CK_ATTRIBUTE_TYPE, &mut sign));
    }
    if mechanism_type == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE {
        private_template.push(scalar_attribute(
            CKA_DECRYPT as CK_ATTRIBUTE_TYPE,
            &mut decrypt,
        ));
    }
    if matches!(
        mechanism_type,
        x if x == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE
            || x == CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE
    ) {
        private_template.push(scalar_attribute(
            CKA_DERIVE as CK_ATTRIBUTE_TYPE,
            &mut derive,
        ));
    }
    let mut decapsulate = CK_TRUE as CK_BBOOL;
    if kem_generation {
        private_template.push(scalar_attribute(
            CKA_DECAPSULATE as CK_ATTRIBUTE_TYPE,
            &mut decapsulate,
        ));
    }

    let mut mechanism = CK_MECHANISM {
        mechanism: mechanism_type,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut public = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    let mut private = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKeyPair(
            session,
            &mut mechanism,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            private_template.as_mut_ptr(),
            private_template.len() as CK_ULONG,
            &mut public,
            &mut private,
        ),
        CKR_OK as CK_RV
    );
    (public, private)
}

#[test]
fn hsmauth_sessions_expose_only_native_authentication() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (connector, session) = install_hsmauth_admin_slot();
    let profiles = with_test_slot_context(HSMAUTH_ADMIN_SLOT_ID, |ctx| {
        ctx.slot.profile_objects(HSMAUTH_ADMIN_SLOT_ID)
    });
    let ids: Vec<_> = profiles
        .iter()
        .filter_map(|object| match object.material {
            crate::KeyMaterial::Profile { profile_id } => Some(profile_id),
            _ => None,
        })
        .collect();
    assert_eq!(ids, [CKP_BASELINE_PROVIDER as CK_PROFILE_ID]);
    with_test_slot_context(HSMAUTH_ADMIN_SLOT_ID, |ctx| {
        ctx.set_token_storage_provider(Box::new(crate::storage::MemoryStorageProvider::new()))
            .unwrap();
        assert!(
            ctx.resolved_objects()
                .unwrap()
                .iter()
                .any(|(_, object)| matches!(
            object.material, crate::KeyMaterial::Profile { profile_id }
                if profile_id == CKP_PUBLIC_CERTIFICATES_TOKEN as CK_PROFILE_ID))
        );
        ctx.set_token_storage_provider(Box::new(crate::storage::UnavailableStorageProvider))
            .unwrap();
        assert!(
            !ctx.resolved_objects()
                .unwrap()
                .iter()
                .any(|(_, object)| matches!(
            object.material, crate::KeyMaterial::Profile { profile_id }
                if profile_id == CKP_PUBLIC_CERTIFICATES_TOKEN as CK_PROFILE_ID))
        );
    });
    let mut empty = [0u8];
    let mut named = *b"someone";
    let calls = connector.commands.borrow().len();
    assert_eq!(
        crate::api::C_LoginUser(
            session,
            CKU_USER as _,
            empty.as_mut_ptr(),
            0,
            named.as_mut_ptr(),
            named.len() as _
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert_eq!(connector.commands.borrow().len(), calls);
    assert_eq!(
        crate::api::C_LoginUser(
            session,
            CKU_USER as _,
            empty.as_mut_ptr(),
            0,
            std::ptr::null_mut(),
            0
        ),
        CKR_USER_TYPE_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_Login(session, CKU_USER as _, empty.as_mut_ptr(), 0),
        CKR_USER_TYPE_INVALID as CK_RV
    );
    assert_eq!(connector.commands.borrow().len(), calls);
    with_test_slot_context(HSMAUTH_ADMIN_SLOT_ID, |ctx| {
        assert!(ctx.slot.mechanisms().is_empty());
    });
    assert_eq!(
        crate::api::C_Logout(session),
        CKR_USER_NOT_LOGGED_IN as CK_RV
    );
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

fn sign_and_verify(
    session: CK_SESSION_HANDLE,
    public: CK_OBJECT_HANDLE,
    private: CK_OBJECT_HANDLE,
    mechanism_type: CK_MECHANISM_TYPE,
) {
    let message_storage: Vec<u8> = if crate::piv_hash_mechanism(mechanism_type).is_some() {
        (0..8193).map(|index| (index % 251) as u8).collect()
    } else {
        b"software session private key".to_vec()
    };
    let message = message_storage.as_slice();
    let mut mechanism = CK_MECHANISM {
        mechanism: mechanism_type,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut parameters = CK_RSA_PKCS_PSS_PARAMS {
        hashAlg: crate::pss_hash_mechanism(mechanism_type)
            .unwrap_or(CKM_SHA256 as CK_MECHANISM_TYPE),
        mgf: CKG_MGF1_SHA256 as CK_RSA_PKCS_MGF_TYPE,
        sLen: 17,
    };
    if crate::HASHED_RSA_PSS_MECHANISMS.contains(&mechanism_type) {
        mechanism.pParameter = (&mut parameters as *mut CK_RSA_PKCS_PSS_PARAMS).cast();
        mechanism.ulParameterLen = std::mem::size_of_val(&parameters) as CK_ULONG;
    }
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, private),
        CKR_OK as CK_RV,
        "C_SignInit rejected {}",
        crate::mechanism_name(mechanism_type)
            .and_then(|name| name.to_str().ok())
            .unwrap_or("unknown mechanism")
    );
    let mut signature_length = 0;
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut signature_length,
        ),
        CKR_OK as CK_RV,
        "C_Sign length query rejected {}",
        crate::mechanism_name(mechanism_type)
            .and_then(|name| name.to_str().ok())
            .unwrap_or("unknown mechanism")
    );
    let mut signature = vec![0; signature_length as usize];
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_length,
        ),
        CKR_OK as CK_RV,
        "C_Sign rejected {}",
        crate::mechanism_name(mechanism_type)
            .and_then(|name| name.to_str().ok())
            .unwrap_or("unknown mechanism")
    );
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, public),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            session,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature_length,
        ),
        CKR_OK as CK_RV
    );
    if crate::piv_hash_mechanism(mechanism_type).is_some() {
        let slot_id = crate::lock_context()
            .unwrap()
            .as_ref()
            .unwrap()
            .slot_contexts
            .read()
            .unwrap()
            .session_slot(session)
            .unwrap();
        assert_eq!(
            crate::api::C_VerifyInit(session, &mut mechanism, public),
            CKR_OK as CK_RV
        );
        for chunk in message.chunks(137) {
            assert_eq!(
                crate::api::C_VerifyUpdate(
                    session,
                    chunk.as_ptr().cast_mut(),
                    chunk.len() as CK_ULONG
                ),
                CKR_OK as CK_RV
            );
        }
        with_test_slot_context(slot_id, |context| {
            let operation = context
                .sessions
                .get(&session)
                .unwrap()
                .verify_operation
                .as_ref()
                .unwrap();
            assert!(operation.buffer.is_empty());
            assert!(operation.prehash_state.is_some());
        });
        assert_eq!(
            crate::api::C_VerifyFinal(session, signature.as_mut_ptr(), signature_length),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_SignInit(session, &mut mechanism, private),
            CKR_OK as CK_RV
        );
        for chunk in message.chunks(137) {
            assert_eq!(
                crate::api::C_SignUpdate(
                    session,
                    chunk.as_ptr().cast_mut(),
                    chunk.len() as CK_ULONG
                ),
                CKR_OK as CK_RV
            );
        }
        with_test_slot_context(slot_id, |context| {
            let operation = context
                .sessions
                .get(&session)
                .unwrap()
                .sign_operation
                .as_ref()
                .unwrap();
            assert!(operation.buffer.is_empty());
            assert!(operation.prehash_state.is_some());
        });
        let mut multipart_length = 0;
        assert_eq!(
            crate::api::C_SignFinal(session, std::ptr::null_mut(), &mut multipart_length),
            CKR_OK as CK_RV
        );
        let mut multipart = vec![0; multipart_length as usize];
        let mut short_length = 1;
        assert_eq!(
            crate::api::C_SignFinal(session, multipart.as_mut_ptr(), &mut short_length),
            CKR_BUFFER_TOO_SMALL as CK_RV
        );
        assert_eq!(short_length, multipart_length);
        assert_eq!(
            crate::api::C_SignFinal(session, multipart.as_mut_ptr(), &mut multipart_length),
            CKR_OK as CK_RV
        );
        if crate::HASHED_RSA_PKCS_MECHANISMS.contains(&mechanism_type) {
            assert_eq!(signature, multipart);
        }
        assert_eq!(
            crate::api::C_VerifyInit(session, &mut mechanism, public),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Verify(
                session,
                message.as_ptr().cast_mut(),
                message.len() as CK_ULONG,
                multipart.as_mut_ptr(),
                multipart_length
            ),
            CKR_OK as CK_RV
        );
    }
}

fn ml_dsa_signature(
    session: CK_SESSION_HANDLE,
    private: CK_OBJECT_HANDLE,
    message: &[u8],
    context: &mut [u8],
    hedge_variant: CK_HEDGE_TYPE,
) -> Vec<u8> {
    let mut additional = CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: hedge_variant,
        pContext: context.as_mut_ptr(),
        ulContextLen: context.len() as CK_ULONG,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ML_DSA as CK_MECHANISM_TYPE,
        pParameter: (&mut additional as *mut CK_SIGN_ADDITIONAL_CONTEXT).cast(),
        ulParameterLen: std::mem::size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, private),
        CKR_OK as CK_RV
    );
    let mut signature_length = 0;
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut signature_length,
        ),
        CKR_OK as CK_RV
    );
    let mut signature = vec![0; signature_length as usize];
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_length,
        ),
        CKR_OK as CK_RV
    );
    signature.truncate(signature_length as usize);
    signature
}

#[test]
fn software_ml_dsa_context_and_hedging_follow_pkcs11_3_2() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let mut parameter_set = crate::ulong_attribute(CKP_ML_DSA_44 as CK_ML_DSA_PARAMETER_SET_TYPE);
    let (public, private) = generate_software_key_pair(
        TEST_SESSION_HANDLE,
        CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        Some(&mut parameter_set),
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        let public_object = context.resolve_object(public).unwrap().unwrap();
        let private_object = context.resolve_object(private).unwrap().unwrap();
        for object in [&public_object, &private_object] {
            assert_eq!(
                object.attribute_value(CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE),
                Some(crate::ulong_attribute(
                    CKP_ML_DSA_44 as CK_ML_DSA_PARAMETER_SET_TYPE
                ))
            );
        }
        assert_eq!(
            public_object
                .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
                .unwrap()
                .len(),
            1312
        );
        assert_eq!(
            private_object
                .attribute_value(CKA_SEED as CK_ATTRIBUTE_TYPE)
                .unwrap()
                .len(),
            32
        );
        assert_eq!(
            private_object
                .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
                .unwrap()
                .len(),
            2560
        );
    });
    let message = b"PKCS #11 ML-DSA context test";
    let mut context = b"pkcs11rs-test".to_vec();
    let first = ml_dsa_signature(
        TEST_SESSION_HANDLE,
        private,
        message,
        &mut context,
        CKH_DETERMINISTIC_REQUIRED as CK_HEDGE_TYPE,
    );
    let second = ml_dsa_signature(
        TEST_SESSION_HANDLE,
        private,
        message,
        &mut context,
        CKH_DETERMINISTIC_REQUIRED as CK_HEDGE_TYPE,
    );
    assert_eq!(first, second);
    assert_eq!(first.len(), 2420);

    let mut additional = CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE,
        pContext: context.as_mut_ptr(),
        ulContextLen: context.len() as CK_ULONG,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ML_DSA as CK_MECHANISM_TYPE,
        pParameter: (&mut additional as *mut CK_SIGN_ADDITIONAL_CONTEXT).cast(),
        ulParameterLen: std::mem::size_of::<CK_SIGN_ADDITIONAL_CONTEXT>() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, public),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            first.as_ptr().cast_mut(),
            first.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let mut wrong_context = b"wrong-context".to_vec();
    let mut wrong_additional = CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE,
        pContext: wrong_context.as_mut_ptr(),
        ulContextLen: wrong_context.len() as CK_ULONG,
    };
    mechanism.pParameter = (&mut wrong_additional as *mut CK_SIGN_ADDITIONAL_CONTEXT).cast();
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, public),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            first.as_ptr().cast_mut(),
            first.len() as CK_ULONG,
        ),
        CKR_SIGNATURE_INVALID as CK_RV
    );
    finalize_for_test();
}

#[test]
fn software_ml_kem_keygen_encapsulation_and_decapsulation_cover_all_parameter_sets() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    for (parameter_set, public_length, private_length, ciphertext_length) in [
        (CKP_ML_KEM_512, 800, 1632, 768),
        (CKP_ML_KEM_768, 1184, 2400, 1088),
        (CKP_ML_KEM_1024, 1568, 3168, 1568),
    ] {
        let mut parameter = crate::ulong_attribute(parameter_set as CK_ML_KEM_PARAMETER_SET_TYPE);
        let (public, private) = generate_software_key_pair(
            TEST_SESSION_HANDLE,
            CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            Some(&mut parameter),
        );
        with_test_slot_context(TEST_SLOT_ID, |context| {
            let public_object = context.resolve_object(public).unwrap().unwrap();
            let private_object = context.resolve_object(private).unwrap().unwrap();
            assert!(public_object.encapsulate);
            assert!(private_object.decapsulate);
            assert_eq!(
                public_object
                    .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
                    .unwrap()
                    .len(),
                public_length
            );
            assert_eq!(
                private_object
                    .attribute_value(CKA_SEED as CK_ATTRIBUTE_TYPE)
                    .unwrap()
                    .len(),
                64
            );
            assert_eq!(
                private_object
                    .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
                    .unwrap()
                    .len(),
                private_length
            );
        });

        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_ML_KEM as CK_MECHANISM_TYPE,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut actual_length = 0;
        let mut encapsulated_secret = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_EncapsulateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                public,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut actual_length,
                &mut encapsulated_secret,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(actual_length as usize, ciphertext_length);
        assert_eq!(encapsulated_secret, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);

        let mut too_small = vec![0; ciphertext_length - 1];
        actual_length = too_small.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_EncapsulateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                public,
                std::ptr::null_mut(),
                0,
                too_small.as_mut_ptr(),
                &mut actual_length,
                &mut encapsulated_secret,
            ),
            CKR_BUFFER_TOO_SMALL as CK_RV
        );
        assert_eq!(actual_length as usize, ciphertext_length);
        assert_eq!(encapsulated_secret, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);

        let mut ciphertext = vec![0; ciphertext_length];
        actual_length = ciphertext.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_EncapsulateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                public,
                std::ptr::null_mut(),
                0,
                ciphertext.as_mut_ptr(),
                &mut actual_length,
                &mut encapsulated_secret,
            ),
            CKR_OK as CK_RV
        );
        assert_ne!(encapsulated_secret, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);

        let mut decapsulated_secret = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_DecapsulateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                private,
                std::ptr::null_mut(),
                0,
                ciphertext.as_mut_ptr(),
                ciphertext.len() as CK_ULONG,
                &mut decapsulated_secret,
            ),
            CKR_OK as CK_RV
        );
        with_test_slot_context(TEST_SLOT_ID, |context| {
            let encapsulated = context
                .resolve_object(encapsulated_secret)
                .unwrap()
                .unwrap();
            let decapsulated = context
                .resolve_object(decapsulated_secret)
                .unwrap()
                .unwrap();
            assert_eq!(encapsulated.key_type, CKK_GENERIC_SECRET as CK_KEY_TYPE);
            assert_eq!(
                encapsulated.key_gen_mechanism,
                Some(CKM_ML_KEM as CK_MECHANISM_TYPE)
            );
            assert_eq!(
                encapsulated.attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE),
                decapsulated.attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
            );
            assert_eq!(
                encapsulated
                    .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
                    .unwrap()
                    .len(),
                32
            );
        });

        ciphertext[0] ^= 1;
        let mut rejected_secret = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_DecapsulateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                private,
                std::ptr::null_mut(),
                0,
                ciphertext.as_mut_ptr(),
                ciphertext.len() as CK_ULONG,
                &mut rejected_secret,
            ),
            CKR_OK as CK_RV
        );
        with_test_slot_context(TEST_SLOT_ID, |context| {
            let original = context
                .resolve_object(encapsulated_secret)
                .unwrap()
                .unwrap();
            let rejected = context.resolve_object(rejected_secret).unwrap().unwrap();
            assert_ne!(
                original.attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE),
                rejected.attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
            );
        });
    }
    finalize_for_test();
}

#[test]
fn software_concrete_hybrid_kems_round_trip_and_reject_cross_construction_use() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut keys = Vec::new();
    for (generation, operation, key_type, public_length, ciphertext_length) in [
        (
            CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN,
            CKM_PKCS11RS_MLKEM768_P256,
            CKK_PKCS11RS_MLKEM768_P256,
            1249,
            1153,
        ),
        (
            CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN,
            CKM_PKCS11RS_MLKEM768_X25519,
            CKK_PKCS11RS_MLKEM768_X25519,
            1216,
            1120,
        ),
        (
            CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN,
            CKM_PKCS11RS_MLKEM1024_P384,
            CKK_PKCS11RS_MLKEM1024_P384,
            1665,
            1665,
        ),
    ] {
        let (public, private) = generate_software_key_pair(TEST_SESSION_HANDLE, generation, None);
        with_test_slot_context(TEST_SLOT_ID, |context| {
            let public_object = context.resolve_object(public).unwrap().unwrap();
            let private_object = context.resolve_object(private).unwrap().unwrap();
            assert_eq!(public_object.key_type, key_type);
            assert_eq!(private_object.key_type, key_type);
            assert_eq!(
                public_object.attribute_value(CKA_VALUE as _).unwrap().len(),
                public_length
            );
            assert_eq!(
                private_object.attribute_value(CKA_SEED as _).unwrap().len(),
                32
            );
        });
        let mut mechanism = CK_MECHANISM {
            mechanism: operation,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut ciphertext = vec![0; ciphertext_length];
        let mut ciphertext_len = ciphertext.len() as CK_ULONG;
        let mut encapsulated = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_EncapsulateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                public,
                std::ptr::null_mut(),
                0,
                ciphertext.as_mut_ptr(),
                &mut ciphertext_len,
                &mut encapsulated
            ),
            CKR_OK as CK_RV
        );
        let mut decapsulated = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_DecapsulateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                private,
                std::ptr::null_mut(),
                0,
                ciphertext.as_mut_ptr(),
                ciphertext_len,
                &mut decapsulated
            ),
            CKR_OK as CK_RV
        );
        with_test_slot_context(TEST_SLOT_ID, |context| {
            assert_eq!(
                context
                    .resolve_object(encapsulated)
                    .unwrap()
                    .unwrap()
                    .attribute_value(CKA_VALUE as _),
                context
                    .resolve_object(decapsulated)
                    .unwrap()
                    .unwrap()
                    .attribute_value(CKA_VALUE as _)
            );
        });
        keys.push((public, private, operation));
    }

    let mut wrong = CK_MECHANISM {
        mechanism: keys[1].2,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut length = 1120 as CK_ULONG;
    let mut ciphertext = vec![0; length as usize];
    let mut secret = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_EncapsulateKey(
            TEST_SESSION_HANDLE,
            &mut wrong,
            keys[0].0,
            std::ptr::null_mut(),
            0,
            ciphertext.as_mut_ptr(),
            &mut length,
            &mut secret
        ),
        CKR_KEY_TYPE_INCONSISTENT as CK_RV
    );
    finalize_for_test();
}

#[test]
fn virtual_yubihsm_hmac_token_keys_generate_both_ways() {
    const SLOT: CK_SLOT_ID = 0x484d;
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (slot, _trust) = crate::yubihsm::tests::make_yubihsm_native_hmac_test_slot();
    install_test_slot_with_backend(SLOT, slot);
    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            std::ptr::null_mut(),
            None,
            &mut session
        ),
        CKR_OK as CK_RV
    );
    let mut pin = b"0001password".to_vec();
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG
        ),
        CKR_OK as CK_RV
    );
    for ((specific_generation, key_type, _, native_length), signing) in
        SHA_HMAC_KEY_GENERATION.into_iter().zip([
            CKM_SHA_1_HMAC,
            CKM_SHA256_HMAC,
            CKM_SHA384_HMAC,
            CKM_SHA512_HMAC,
        ])
    {
        for generation in [
            CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
            specific_generation,
        ] {
            let mut key_type = key_type;
            let mut length = native_length;
            let mut yes = CK_TRUE as CK_BBOOL;
            let mut template = [
                scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut yes),
                scalar_attribute(CKA_PRIVATE as CK_ATTRIBUTE_TYPE, &mut yes),
                scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
                scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut length),
                scalar_attribute(CKA_SIGN as CK_ATTRIBUTE_TYPE, &mut yes),
                scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut yes),
            ];
            let mut mechanism = CK_MECHANISM {
                mechanism: generation,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            };
            let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
            assert_eq!(
                crate::api::C_GenerateKey(
                    session,
                    &mut mechanism,
                    template.as_mut_ptr(),
                    template.len() as CK_ULONG,
                    &mut key
                ),
                CKR_OK as CK_RV
            );
            with_test_slot_context(SLOT, |context| {
                let object = context.resolve_object(key).unwrap().unwrap();
                assert_eq!(object.key_type, key_type);
                assert_eq!(object.key_gen_mechanism, Some(generation));
                assert!(matches!(
                    object.material,
                    crate::KeyMaterial::YubiHsm { .. }
                ));
            });
            sign_and_verify(session, key, key, signing as CK_MECHANISM_TYPE);
            assert_eq!(crate::api::C_DestroyObject(session, key), CKR_OK as CK_RV);
        }
    }
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn sha_hmac_generation_validates_templates_and_native_commands() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    for (generation, expected_type, algorithm, native_length) in SHA_HMAC_KEY_GENERATION {
        let mut length = native_length;
        let mut template = [scalar_attribute(
            CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
            &mut length,
        )];
        let mut mechanism = CK_MECHANISM {
            mechanism: generation,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_GenerateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                template.as_mut_ptr(),
                1,
                &mut key
            ),
            CKR_OK as CK_RV
        );
        with_test_slot_context(TEST_SLOT_ID, |context| {
            let object = context.resolve_object(key).unwrap().unwrap();
            assert_eq!(object.key_type, expected_type);
            assert_eq!(object.key_gen_mechanism, Some(generation));
        });
        let (native, command) =
            crate::api::yubihsm_generate_key_command(&mechanism, &template).unwrap();
        assert_eq!(native.key_type, expected_type);
        assert_eq!(native.key_gen_mechanism, Some(generation));
        assert_eq!(command.code(), YubiHsmCommandCode::GenerateHmacKey);
        assert_eq!(*command.data().last().unwrap(), algorithm);
        let advertised = yubihsm_mechanisms(&[algorithm]);
        for (other_generation, _, _, _) in SHA_HMAC_KEY_GENERATION {
            assert_eq!(
                advertised.iter().any(|m| m.type_ == other_generation),
                other_generation == generation
            );
        }
        let details = advertised.iter().find(|m| m.type_ == generation).unwrap();
        assert_eq!(
            (details.min_key_size, details.max_key_size),
            (native_length, native_length)
        );
        assert_eq!(details.flags, (CKF_HW | CKF_GENERATE) as CK_FLAGS);
        let mut wrong_type = CKK_GENERIC_SECRET as CK_KEY_TYPE;
        let mut wrong_template = [
            scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut length),
            scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut wrong_type),
        ];
        assert_eq!(
            crate::api::C_GenerateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                wrong_template.as_mut_ptr(),
                2,
                &mut key
            ),
            CKR_TEMPLATE_INCONSISTENT as CK_RV
        );
        assert_eq!(
            CK_RV::from(
                crate::api::yubihsm_generate_key_command(&mechanism, &wrong_template).unwrap_err()
            ),
            CKR_TEMPLATE_INCONSISTENT as CK_RV
        );
        for invalid_length in [0, 1025] {
            let mut invalid_length = invalid_length as CK_ULONG;
            let mut bad_length = [scalar_attribute(
                CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
                &mut invalid_length,
            )];
            assert_eq!(
                crate::api::C_GenerateKey(
                    TEST_SESSION_HANDLE,
                    &mut mechanism,
                    bad_length.as_mut_ptr(),
                    1,
                    &mut key
                ),
                CKR_KEY_SIZE_RANGE as CK_RV
            );
        }
        assert_eq!(
            crate::api::C_GenerateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                std::ptr::null_mut(),
                0,
                &mut key
            ),
            CKR_TEMPLATE_INCOMPLETE as CK_RV
        );
        mechanism.ulParameterLen = 1;
        assert_eq!(
            crate::api::C_GenerateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                template.as_mut_ptr(),
                1,
                &mut key
            ),
            CKR_MECHANISM_PARAM_INVALID as CK_RV
        );
    }
    finalize_for_test();
}

#[test]
fn software_hmac_session_keys_generate_import_sign_and_verify() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    for (key_type, mechanism_type, length) in [
        (CKK_GENERIC_SECRET, CKM_SHA256_HMAC, 32),
        (CKK_SHA_1_HMAC, CKM_SHA_1_HMAC, 20),
        (CKK_SHA224_HMAC, CKM_SHA224_HMAC, 28),
        (CKK_SHA256_HMAC, CKM_SHA256_HMAC, 32),
        (CKK_SHA384_HMAC, CKM_SHA384_HMAC, 48),
        (CKK_SHA512_HMAC, CKM_SHA512_HMAC, 64),
    ] {
        for generation in std::iter::once(CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE).chain(
            SHA_HMAC_KEY_GENERATION
                .iter()
                .filter_map(|&(generation, generated_type, _, _)| {
                    (generated_type == key_type as CK_KEY_TYPE).then_some(generation)
                }),
        ) {
            let mut key_type = key_type as CK_KEY_TYPE;
            let mut length = length as CK_ULONG;
            let mut sign = CK_TRUE as CK_BBOOL;
            let mut verify = CK_TRUE as CK_BBOOL;
            let mut template = [
                scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
                scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut length),
                scalar_attribute(CKA_SIGN as CK_ATTRIBUTE_TYPE, &mut sign),
                scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut verify),
            ];
            let mut mechanism = CK_MECHANISM {
                mechanism: generation,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            };
            let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
            assert_eq!(
                crate::api::C_GenerateKey(
                    TEST_SESSION_HANDLE,
                    &mut mechanism,
                    template.as_mut_ptr(),
                    template.len() as CK_ULONG,
                    &mut key,
                ),
                CKR_OK as CK_RV
            );
            with_test_slot_context(TEST_SLOT_ID, |context| {
                let object = context.resolve_object(key).unwrap().unwrap();
                assert_eq!(object.key_type, key_type);
                assert_eq!(object.key_gen_mechanism, Some(generation));
                assert!(object.local);
                assert!(matches!(
                    object.material,
                    crate::KeyMaterial::SoftwareSecret(_)
                ));
            });
            sign_and_verify(
                TEST_SESSION_HANDLE,
                key,
                key,
                mechanism_type as CK_MECHANISM_TYPE,
            );
        }
    }

    let mut class = CKO_SECRET_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_GENERIC_SECRET as CK_KEY_TYPE;
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut verify = CK_TRUE as CK_BBOOL;
    let mut sensitive = CK_FALSE as CK_BBOOL;
    let mut extractable = CK_TRUE as CK_BBOOL;
    let mut value = [0x0bu8; 20];
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_SIGN as CK_ATTRIBUTE_TYPE, &mut sign),
        scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut verify),
        scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut sensitive),
        scalar_attribute(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE, &mut extractable),
        bytes_attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut value),
    ];
    let mut imported = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            TEST_SESSION_HANDLE,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut imported,
        ),
        CKR_OK as CK_RV
    );
    let mut value_attribute = CK_ATTRIBUTE {
        type_: CKA_VALUE as CK_ATTRIBUTE_TYPE,
        pValue: std::ptr::null_mut(),
        ulValueLen: 0,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE, imported, &mut value_attribute, 1,),
        CKR_OK as CK_RV
    );
    assert_eq!(value_attribute.ulValueLen, value.len() as CK_ULONG);

    // RFC 2202 test case 1 for SHA-1 and RFC 4231 test case 1 for SHA-2.
    for (mechanism_type, expected) in [
        (
            CKM_SHA_1_HMAC as CK_MECHANISM_TYPE,
            "b617318655057264e28bc0b6fb378c8ef146be00",
        ),
        (
            CKM_SHA224_HMAC as CK_MECHANISM_TYPE,
            "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
        ),
        (
            CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            CKM_SHA384_HMAC as CK_MECHANISM_TYPE,
            concat!(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec6",
                "82aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
            ),
        ),
        (
            CKM_SHA512_HMAC as CK_MECHANISM_TYPE,
            concat!(
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec278",
                "7ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4",
                "be9d914eeb61f1702e696c203a126854"
            ),
        ),
    ] {
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        assert_eq!(
            crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, imported),
            CKR_OK as CK_RV
        );
        let expected = crate::parse_hex(expected).unwrap();
        let mut signature = vec![0; expected.len()];
        let mut signature_length = signature.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_Sign(
                TEST_SESSION_HANDLE,
                b"Hi There".as_ptr().cast_mut(),
                8,
                signature.as_mut_ptr(),
                &mut signature_length,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(signature, expected);
    }

    for (mechanism_type, expected) in [
        (
            CKM_SHA_1_HMAC_GENERAL as CK_MECHANISM_TYPE,
            "b617318655057264e28bc0b6fb378c8ef146be00",
        ),
        (
            CKM_SHA224_HMAC_GENERAL as CK_MECHANISM_TYPE,
            "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
        ),
        (
            CKM_SHA256_HMAC_GENERAL as CK_MECHANISM_TYPE,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            CKM_SHA384_HMAC_GENERAL as CK_MECHANISM_TYPE,
            concat!(
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec6",
                "82aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
            ),
        ),
        (
            CKM_SHA512_HMAC_GENERAL as CK_MECHANISM_TYPE,
            concat!(
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec278",
                "7ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4",
                "be9d914eeb61f1702e696c203a126854"
            ),
        ),
    ] {
        let mut output_length = 12 as CK_ULONG;
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: (&mut output_length as *mut CK_ULONG).cast(),
            ulParameterLen: std::mem::size_of::<CK_ULONG>() as CK_ULONG,
        };
        assert_eq!(
            crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, imported),
            CKR_OK as CK_RV
        );
        let mut signature = [0u8; 12];
        let mut signature_length = signature.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_Sign(
                TEST_SESSION_HANDLE,
                b"Hi There".as_ptr().cast_mut(),
                8,
                signature.as_mut_ptr(),
                &mut signature_length,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(
            signature.as_slice(),
            &crate::parse_hex(expected).unwrap()[..12]
        );
        assert_eq!(
            crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, imported),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Verify(
                TEST_SESSION_HANDLE,
                b"Hi There".as_ptr().cast_mut(),
                8,
                signature.as_mut_ptr(),
                signature.len() as CK_ULONG,
            ),
            CKR_OK as CK_RV
        );
    }

    let mut too_long = 33 as CK_ULONG;
    let mut invalid_general = CK_MECHANISM {
        mechanism: CKM_SHA256_HMAC_GENERAL as CK_MECHANISM_TYPE,
        pParameter: (&mut too_long as *mut CK_ULONG).cast(),
        ulParameterLen: std::mem::size_of::<CK_ULONG>() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut invalid_general, imported),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, imported),
        CKR_OK as CK_RV
    );
    let first = b"Hi ";
    let second = b"There";
    assert_eq!(
        crate::api::C_SignUpdate(
            TEST_SESSION_HANDLE,
            first.as_ptr().cast_mut(),
            first.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignUpdate(
            TEST_SESSION_HANDLE,
            second.as_ptr().cast_mut(),
            second.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let mut signature = [0u8; 32];
    let mut signature_length = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_SignFinal(
            TEST_SESSION_HANDLE,
            signature.as_mut_ptr(),
            &mut signature_length,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        signature,
        [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ]
    );

    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, imported),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyUpdate(
            TEST_SESSION_HANDLE,
            first.as_ptr().cast_mut(),
            first.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyUpdate(
            TEST_SESSION_HANDLE,
            second.as_ptr().cast_mut(),
            second.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyFinal(
            TEST_SESSION_HANDLE,
            signature.as_mut_ptr(),
            signature_length,
        ),
        CKR_OK as CK_RV
    );

    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, imported),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            b"Hi There".as_ptr().cast_mut(),
            8,
            signature.as_mut_ptr(),
            signature_length - 1,
        ),
        CKR_SIGNATURE_LEN_RANGE as CK_RV
    );
    signature[0] ^= 1;
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, imported),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            b"Hi There".as_ptr().cast_mut(),
            8,
            signature.as_mut_ptr(),
            signature_length,
        ),
        CKR_SIGNATURE_INVALID as CK_RV
    );

    let mut token = CK_TRUE as CK_BBOOL;
    let mut private = CK_TRUE as CK_BBOOL;
    let mut token_template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
        scalar_attribute(CKA_PRIVATE as CK_ATTRIBUTE_TYPE, &mut private),
        bytes_attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut value),
    ];
    let mut rejected = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            TEST_SESSION_HANDLE,
            token_template.as_mut_ptr(),
            token_template.len() as CK_ULONG,
            &mut rejected,
        ),
        CKR_TOKEN_WRITE_PROTECTED as CK_RV
    );
    assert_eq!(rejected, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);

    assert_eq!(
        crate::api::C_Finalize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
fn software_keys_enforce_allowed_mechanisms() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut key_type = CKK_GENERIC_SECRET as CK_KEY_TYPE;
    let mut length = 32 as CK_ULONG;
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut verify = CK_TRUE as CK_BBOOL;
    let mut allowed = [
        CKM_SHA512_HMAC as CK_MECHANISM_TYPE,
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
    ];
    let mut template = [
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut length),
        scalar_attribute(CKA_SIGN as CK_ATTRIBUTE_TYPE, &mut sign),
        scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut verify),
        CK_ATTRIBUTE {
            type_: CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE,
            pValue: allowed.as_mut_ptr().cast(),
            ulValueLen: std::mem::size_of_val(&allowed) as CK_ULONG,
        },
    ];
    let mut generate = CK_MECHANISM {
        mechanism: CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut generate,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut key,
        ),
        CKR_OK as CK_RV
    );

    let mut returned = [0 as CK_MECHANISM_TYPE; 2];
    let mut attribute = CK_ATTRIBUTE {
        type_: CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE,
        pValue: returned.as_mut_ptr().cast(),
        ulValueLen: std::mem::size_of_val(&returned) as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE, key, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    let mut expected = allowed;
    expected.sort_unstable();
    assert_eq!(returned, expected);
    sign_and_verify(
        TEST_SESSION_HANDLE,
        key,
        key,
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
    );

    let mut disallowed = CK_MECHANISM {
        mechanism: CKM_SHA384_HMAC as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut disallowed, key),
        CKR_MECHANISM_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut disallowed, key),
        CKR_MECHANISM_INVALID as CK_RV
    );

    template[4].pValue = std::ptr::null_mut();
    template[4].ulValueLen = 0;
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut generate,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut key,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut disallowed, key),
        CKR_MECHANISM_INVALID as CK_RV
    );

    allowed = [
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
    ];
    template[4].pValue = allowed.as_mut_ptr().cast();
    template[4].ulValueLen = std::mem::size_of_val(&allowed) as CK_ULONG;
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut generate,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut key,
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );
    let mut invalid = [0u8; 1];
    template[4].pValue = invalid.as_mut_ptr().cast();
    template[4].ulValueLen = invalid.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut generate,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut key,
        ),
        CKR_ATTRIBUTE_VALUE_INVALID as CK_RV
    );
    finalize_for_test();
}

#[test]
fn software_pbkdf2_supports_every_standard_hmac_prf() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut password = b"password".to_vec();
    let mut salt = b"salt".to_vec();
    let mut sensitive = CK_FALSE as CK_BBOOL;
    let mut extractable = CK_TRUE as CK_BBOOL;
    for (prf, expected) in [
        (
            CKP_PKCS5_PBKD2_HMAC_SHA1,
            "0c60c80f961f0e71f3a9b524af6012062fe037a6",
        ),
        (
            CKP_PKCS5_PBKD2_HMAC_SHA224,
            "3c198cbdb9464b7857966bd05b7bc92bc1cc4e6e63155d4e490557fd",
        ),
        (
            CKP_PKCS5_PBKD2_HMAC_SHA256,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
        ),
        (
            CKP_PKCS5_PBKD2_HMAC_SHA384,
            concat!(
                "c0e14f06e49e32d73f9f52ddf1d0c5c7191609233631dadd",
                "76a567db42b78676b38fc800cc53ddb642f5c74442e62be4"
            ),
        ),
        (
            CKP_PKCS5_PBKD2_HMAC_SHA512,
            concat!(
                "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5",
                "d513554e1c8cf252c02d470a285a0501bad999bfe943c08f",
                "050235d7d68b1da55e63f73b60a57fce"
            ),
        ),
    ] {
        let expected = crate::parse_hex(expected).unwrap();
        let mut parameters = CK_PKCS5_PBKD2_PARAMS2 {
            saltSource: CKZ_SALT_SPECIFIED as CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE,
            pSaltSourceData: salt.as_mut_ptr().cast(),
            ulSaltSourceDataLen: salt.len() as CK_ULONG,
            iterations: 1,
            prf: prf as CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE,
            pPrfData: std::ptr::null_mut(),
            ulPrfDataLen: 0,
            pPassword: password.as_mut_ptr(),
            ulPasswordLen: password.len() as CK_ULONG,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_PKCS5_PBKD2 as CK_MECHANISM_TYPE,
            pParameter: (&mut parameters as *mut CK_PKCS5_PBKD2_PARAMS2).cast(),
            ulParameterLen: std::mem::size_of::<CK_PKCS5_PBKD2_PARAMS2>() as CK_ULONG,
        };
        let mut value_length = expected.len() as CK_ULONG;
        let mut template = [
            scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut value_length),
            scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut sensitive),
            scalar_attribute(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE, &mut extractable),
        ];
        let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_GenerateKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                template.as_mut_ptr(),
                template.len() as CK_ULONG,
                &mut key,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(object_value(TEST_SESSION_HANDLE, key), expected);
        with_test_slot_context(TEST_SLOT_ID, |context| {
            let object = context.resolve_object(key).unwrap().unwrap();
            assert_eq!(
                object.key_gen_mechanism,
                Some(CKM_PKCS5_PBKD2 as CK_MECHANISM_TYPE)
            );
        });
    }

    let mut invalid_parameters = CK_PKCS5_PBKD2_PARAMS2 {
        saltSource: CKZ_SALT_SPECIFIED as CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE,
        pSaltSourceData: salt.as_mut_ptr().cast(),
        ulSaltSourceDataLen: salt.len() as CK_ULONG,
        iterations: 0,
        prf: CKP_PKCS5_PBKD2_HMAC_SHA256 as CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE,
        pPrfData: std::ptr::null_mut(),
        ulPrfDataLen: 0,
        pPassword: password.as_mut_ptr(),
        ulPasswordLen: password.len() as CK_ULONG,
    };
    let mut invalid_mechanism = CK_MECHANISM {
        mechanism: CKM_PKCS5_PBKD2 as CK_MECHANISM_TYPE,
        pParameter: (&mut invalid_parameters as *mut CK_PKCS5_PBKD2_PARAMS2).cast(),
        ulParameterLen: std::mem::size_of::<CK_PKCS5_PBKD2_PARAMS2>() as CK_ULONG,
    };
    let mut value_length = 32 as CK_ULONG;
    let mut template = [scalar_attribute(
        CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
        &mut value_length,
    )];
    let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut invalid_mechanism,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut key,
        ),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    finalize_for_test();
}

#[test]
fn software_des3_key_generation_and_ciphers_match_reference_vectors() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut class = CKO_SECRET_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_DES3 as CK_KEY_TYPE;
    let mut enabled = CK_TRUE as CK_BBOOL;
    let mut key_value =
        crate::parse_hex("0123456789abcdeffedcba987654321089abcdef01234567").unwrap();
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_ENCRYPT as CK_ATTRIBUTE_TYPE, &mut enabled),
        scalar_attribute(CKA_DECRYPT as CK_ATTRIBUTE_TYPE, &mut enabled),
        bytes_attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut key_value),
    ];
    let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            TEST_SESSION_HANDLE,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut key,
        ),
        CKR_OK as CK_RV
    );

    let mut ecb = CK_MECHANISM {
        mechanism: CKM_DES3_ECB as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_pkcs11_aes_mechanism_vector(
        TEST_SESSION_HANDLE,
        key,
        &mut ecb,
        &crate::parse_hex("0123456789abcdef").unwrap(),
        &crate::parse_hex("691747fd88b6d228").unwrap(),
    );

    let mut iv = crate::parse_hex("1234567890abcdef").unwrap();
    let mut cbc = CK_MECHANISM {
        mechanism: CKM_DES3_CBC as CK_MECHANISM_TYPE,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    assert_pkcs11_aes_mechanism_vector(
        TEST_SESSION_HANDLE,
        key,
        &mut cbc,
        &crate::parse_hex("4e6f77206973207468652074696d6520").unwrap(),
        &crate::parse_hex("204011f986e35647199e47af391620c5").unwrap(),
    );

    let mut padded = CK_MECHANISM {
        mechanism: CKM_DES3_CBC_PAD as CK_MECHANISM_TYPE,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    assert_pkcs11_aes_mechanism_vector(
        TEST_SESSION_HANDLE,
        key,
        &mut padded,
        b"legacy 3DES",
        &crate::parse_hex("61550078292c8e3f75d37cbb9e2d344a").unwrap(),
    );

    let mut generate_template = [
        scalar_attribute(CKA_ENCRYPT as CK_ATTRIBUTE_TYPE, &mut enabled),
        scalar_attribute(CKA_DECRYPT as CK_ATTRIBUTE_TYPE, &mut enabled),
    ];
    let mut key_generation = CK_MECHANISM {
        mechanism: CKM_DES3_KEY_GEN as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut generated = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut key_generation,
            generate_template.as_mut_ptr(),
            generate_template.len() as CK_ULONG,
            &mut generated,
        ),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        let object = context.resolve_object(generated).unwrap().unwrap();
        assert_eq!(object.key_type, CKK_DES3 as CK_KEY_TYPE);
        assert!(matches!(
            object.material,
            crate::KeyMaterial::SoftwareSecret(ref value) if value.len() == 24 && value.iter().all(|byte| byte.count_ones() % 2 == 1)
        ));
    });
    // An explicitly supplied length must still agree with the fixed key size.
    for (mut length, expected) in [(16 as CK_ULONG, CKR_KEY_SIZE_RANGE), (24, CKR_OK)] {
        let mut attribute = scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut length);
        let mut handle = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_GenerateKey(
                TEST_SESSION_HANDLE,
                &mut key_generation,
                &mut attribute,
                1,
                &mut handle
            ),
            expected as CK_RV
        );
        if expected != CKR_OK {
            assert_eq!(handle, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);
        }
    }
    let plaintext = crate::parse_hex("0123456789abcdef").unwrap();
    let mut ciphertext = [0u8; 8];
    let mut ciphertext_length = ciphertext.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptInit(TEST_SESSION_HANDLE, &mut ecb, generated),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Encrypt(
            TEST_SESSION_HANDLE,
            plaintext.as_ptr().cast_mut(),
            plaintext.len() as CK_ULONG,
            ciphertext.as_mut_ptr(),
            &mut ciphertext_length,
        ),
        CKR_OK as CK_RV
    );
    let mut recovered = [0u8; 8];
    let mut recovered_length = recovered.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptInit(TEST_SESSION_HANDLE, &mut ecb, generated),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Decrypt(
            TEST_SESSION_HANDLE,
            ciphertext.as_mut_ptr(),
            ciphertext_length,
            recovered.as_mut_ptr(),
            &mut recovered_length,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(recovered.as_slice(), plaintext);
    finalize_for_test();
}

fn object_ec_point(session: CK_SESSION_HANDLE, object: CK_OBJECT_HANDLE) -> Vec<u8> {
    let mut attribute = CK_ATTRIBUTE {
        type_: CKA_EC_POINT as CK_ATTRIBUTE_TYPE,
        pValue: std::ptr::null_mut(),
        ulValueLen: 0,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(session, object, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    let mut point = vec![0; attribute.ulValueLen as usize];
    attribute.pValue = point.as_mut_ptr().cast();
    assert_eq!(
        crate::api::C_GetAttributeValue(session, object, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    point
}

#[test]
fn derive_validates_parameters_before_reading_the_template() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let mut handle = 0x1234;
    for kind in [
        CKM_SP800_108_COUNTER_KDF as CK_MECHANISM_TYPE,
        CKM_CONCATENATE_BASE_AND_DATA as CK_MECHANISM_TYPE,
        CKM_HKDF_DERIVE as CK_MECHANISM_TYPE,
        CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
        crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
    ] {
        let mut mechanism = CK_MECHANISM {
            mechanism: kind,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        // Missing parameters and a missing nonempty template are both invalid.
        assert_eq!(
            crate::api::C_DeriveKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                1,
                std::ptr::null_mut(),
                1,
                &mut handle
            ),
            CKR_MECHANISM_PARAM_INVALID as CK_RV,
            "mechanism {kind:#x}"
        );
        assert_eq!(handle, 0x1234);
    }
    finalize_for_test();
}

fn derive_secret(
    session: CK_SESSION_HANDLE,
    private: CK_OBJECT_HANDLE,
    peer: &mut [u8],
) -> Vec<u8> {
    let object = derive_key_object(session, private, peer, &mut []);
    object_value(session, object)
}

fn object_value(session: CK_SESSION_HANDLE, object: CK_OBJECT_HANDLE) -> Vec<u8> {
    let mut attribute = CK_ATTRIBUTE {
        type_: CKA_VALUE as CK_ATTRIBUTE_TYPE,
        pValue: std::ptr::null_mut(),
        ulValueLen: 0,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(session, object, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    let mut value = vec![0; attribute.ulValueLen as usize];
    attribute.pValue = value.as_mut_ptr().cast();
    assert_eq!(
        crate::api::C_GetAttributeValue(session, object, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    value
}

fn derive_key_object(
    session: CK_SESSION_HANDLE,
    private: CK_OBJECT_HANDLE,
    peer: &mut [u8],
    templ: &mut [CK_ATTRIBUTE],
) -> CK_OBJECT_HANDLE {
    derive_key_object_with_kdf(
        session,
        private,
        peer,
        CKD_NULL as CK_EC_KDF_TYPE,
        &mut [],
        templ,
    )
}

fn derive_key_object_with_kdf(
    session: CK_SESSION_HANDLE,
    private: CK_OBJECT_HANDLE,
    peer: &mut [u8],
    kdf: CK_EC_KDF_TYPE,
    shared_data: &mut [u8],
    templ: &mut [CK_ATTRIBUTE],
) -> CK_OBJECT_HANDLE {
    let mut parameters = CK_ECDH1_DERIVE_PARAMS {
        kdf,
        pSharedData: if shared_data.is_empty() {
            std::ptr::null_mut()
        } else {
            shared_data.as_mut_ptr()
        },
        ulSharedDataLen: shared_data.len() as CK_ULONG,
        pPublicData: peer.as_mut_ptr(),
        ulPublicDataLen: peer.len() as CK_ULONG,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_ECDH1_DERIVE_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>() as CK_ULONG,
    };
    let mut object = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut mechanism,
            private,
            templ.as_mut_ptr(),
            templ.len() as CK_ULONG,
            &mut object,
        ),
        CKR_OK as CK_RV
    );
    object
}

#[test]
fn x963_kdf_matches_nist_ans_x963_2001_vector() {
    let secret = crate::parse_hex("fd17198b89ab39c4ab5d7cca363b82f9fd7e23c3984dc8a2").unwrap();
    let shared_data = crate::parse_hex("856a53f3e36a26bbc5792879f307cce2").unwrap();
    let expected = crate::parse_hex(
        "6e5fad865cb4a51c95209b16df0cc490bc2c9064405c5bccd4ee4832a531fbe7\
         f10cb79e2eab6ab1149fbd5a23cfdabc41242269c9df22f628c4424333855b64\
         e95e2d4fb8469c669f17176c07d103376b10b384ec5763d8b8c610409f19aca8\
         eb31f9d85cc61a8d6d4a03d03e5a506b78d6847e93d295ee548c65afedd2efec",
    )
    .unwrap();
    assert_eq!(
        crate::api::x963_kdf(crate::MessageDigest::Sha1, &secret, &shared_data, 128)
            .unwrap()
            .as_slice(),
        expected
    );
}

#[test]
fn hkdf_matches_rfc5869_sha256_test_case_one_in_all_modes() {
    let input_key = [0x0b; 22];
    let salt = crate::parse_hex("000102030405060708090a0b0c").unwrap();
    let info = crate::parse_hex("f0f1f2f3f4f5f6f7f8f9").unwrap();
    let prk = crate::parse_hex(
        "077709362c2e32df0ddc3f0dc47bba63\
         90b6c73bb50f9c3122ec844ad7c2b3e5",
    )
    .unwrap();
    let output = crate::parse_hex(
        "3cb25f25faacd57a90434f64d0362f2a\
         2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
         34007208d5b887185865",
    )
    .unwrap();
    assert_eq!(
        crate::api::hkdf_key_material(
            crate::MessageDigest::Sha256,
            true,
            false,
            &input_key,
            Some(&salt),
            &[],
            32,
        )
        .unwrap()
        .as_slice(),
        prk
    );
    assert_eq!(
        crate::api::hkdf_key_material(
            crate::MessageDigest::Sha256,
            false,
            true,
            &prk,
            None,
            &info,
            42,
        )
        .unwrap()
        .as_slice(),
        output
    );
    assert_eq!(
        crate::api::hkdf_key_material(
            crate::MessageDigest::Sha256,
            true,
            true,
            &input_key,
            Some(&salt),
            &info,
            42,
        )
        .unwrap()
        .as_slice(),
        output
    );
}

fn create_hkdf_test_key(
    session: CK_SESSION_HANDLE,
    value: &mut [u8],
    derive: bool,
    sensitive: bool,
    extractable: bool,
) -> CK_OBJECT_HANDLE {
    let mut class = CKO_SECRET_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_GENERIC_SECRET as CK_KEY_TYPE;
    let mut derive = CK_BBOOL::from(derive);
    let mut sensitive = CK_BBOOL::from(sensitive);
    let mut extractable = CK_BBOOL::from(extractable);
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        bytes_attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, value),
        scalar_attribute(CKA_DERIVE as CK_ATTRIBUTE_TYPE, &mut derive),
        scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut sensitive),
        scalar_attribute(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE, &mut extractable),
    ];
    let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            session,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut key,
        ),
        CKR_OK as CK_RV
    );
    key
}

#[test]
fn software_hkdf_derives_typed_keys_with_data_null_and_key_salts() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut base_value = [0x0b; 32];
    let base = create_hkdf_test_key(TEST_SESSION_HANDLE, &mut base_value, true, true, false);
    let mut salt_value = *b"software HKDF salt key";
    let salt = create_hkdf_test_key(TEST_SESSION_HANDLE, &mut salt_value, false, false, true);
    let mut info = b"software HKDF output context".to_vec();
    let mut parameters = CK_HKDF_PARAMS {
        bExtract: CK_TRUE as CK_BBOOL,
        bExpand: CK_TRUE as CK_BBOOL,
        prfHashMechanism: CKM_SHA256 as CK_MECHANISM_TYPE,
        ulSaltType: CKF_HKDF_SALT_KEY as CK_ULONG,
        pSalt: std::ptr::null_mut(),
        ulSaltLen: 0,
        hSaltKey: salt,
        pInfo: info.as_mut_ptr(),
        ulInfoLen: info.len() as CK_ULONG,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_HKDF_DERIVE as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_HKDF_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_HKDF_PARAMS>() as CK_ULONG,
    };
    let mut key_type = CKK_AES as CK_KEY_TYPE;
    let mut value_length = 32 as CK_ULONG;
    let mut enabled = CK_TRUE as CK_BBOOL;
    let mut sensitive = CK_TRUE as CK_BBOOL;
    let mut extractable = CK_FALSE as CK_BBOOL;
    let mut template = [
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut value_length),
        scalar_attribute(CKA_ENCRYPT as CK_ATTRIBUTE_TYPE, &mut enabled),
        scalar_attribute(CKA_DECRYPT as CK_ATTRIBUTE_TYPE, &mut enabled),
        scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut sensitive),
        scalar_attribute(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE, &mut extractable),
    ];
    let mut derived = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut derived,
        ),
        CKR_OK as CK_RV
    );
    let expected = crate::api::hkdf_key_material(
        crate::MessageDigest::Sha256,
        true,
        true,
        &base_value,
        Some(&salt_value),
        &info,
        32,
    )
    .unwrap();
    with_test_slot_context(TEST_SLOT_ID, |context| {
        let object = context.resolve_object(derived).unwrap().unwrap();
        assert_eq!(object.key_type, CKK_AES as CK_KEY_TYPE);
        assert!(object.encrypt && object.decrypt);
        // The imported base cannot establish an always/never history.
        assert!(!object.always_sensitive && !object.never_extractable);
        assert!(!object.local);
        assert_eq!(
            object.key_gen_mechanism,
            Some(CKM_HKDF_DERIVE as CK_MECHANISM_TYPE)
        );
        assert!(
            matches!(object.material, crate::KeyMaterial::SoftwareSecret(ref value) if value.as_slice() == expected.as_slice())
        );
    });

    parameters.bExtract = CK_FALSE as CK_BBOOL;
    parameters.ulSaltType = CK_ULONG::MAX;
    parameters.ulSaltLen = CK_ULONG::MAX;
    let mut hmac_type = CKK_SHA256_HMAC as CK_KEY_TYPE;
    let mut hmac_length = 48 as CK_ULONG;
    let mut hmac_template = [
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut hmac_type),
        scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut hmac_length),
        scalar_attribute(CKA_SIGN as CK_ATTRIBUTE_TYPE, &mut enabled),
        scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut enabled),
    ];
    mechanism.pParameter = (&mut parameters as *mut CK_HKDF_PARAMS).cast();
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base,
            hmac_template.as_mut_ptr(),
            hmac_template.len() as CK_ULONG,
            &mut derived,
        ),
        CKR_OK as CK_RV
    );
    sign_and_verify(
        TEST_SESSION_HANDLE,
        derived,
        derived,
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
    );

    parameters.bExtract = CK_TRUE as CK_BBOOL;
    parameters.bExpand = CK_FALSE as CK_BBOOL;
    parameters.ulSaltType = CKF_HKDF_SALT_NULL as CK_ULONG;
    parameters.ulSaltLen = 0;
    parameters.pInfo = std::ptr::null_mut();
    parameters.ulInfoLen = CK_ULONG::MAX;
    mechanism.pParameter = (&mut parameters as *mut CK_HKDF_PARAMS).cast();
    let mut generic_type = CKK_GENERIC_SECRET as CK_KEY_TYPE;
    let mut extract_template = [scalar_attribute(
        CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE,
        &mut generic_type,
    )];
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base,
            extract_template.as_mut_ptr(),
            extract_template.len() as CK_ULONG,
            &mut derived,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(object_value(TEST_SESSION_HANDLE, derived).len(), 32);

    for (hash_mechanism, digest, length) in [
        (CKM_SHA_1, crate::MessageDigest::Sha1, 20),
        (CKM_SHA256, crate::MessageDigest::Sha256, 32),
        (CKM_SHA384, crate::MessageDigest::Sha384, 48),
        (CKM_SHA512, crate::MessageDigest::Sha512, 64),
    ] {
        let mut input = vec![length as u8; length];
        let input_key = create_hkdf_test_key(TEST_SESSION_HANDLE, &mut input, true, false, true);
        parameters.prfHashMechanism = hash_mechanism as CK_MECHANISM_TYPE;
        mechanism.pParameter = (&mut parameters as *mut CK_HKDF_PARAMS).cast();
        assert_eq!(
            crate::api::C_DeriveKey(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                input_key,
                extract_template.as_mut_ptr(),
                extract_template.len() as CK_ULONG,
                &mut derived,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(
            object_value(TEST_SESSION_HANDLE, derived),
            crate::api::hkdf_key_material(digest, true, false, &input, None, &[], length)
                .unwrap()
                .as_slice()
        );
    }
    finalize_for_test();
}

#[test]
fn software_derive_template_adds_policy_and_rejects_conflicts() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut class = CKO_SECRET_KEY as CK_OBJECT_CLASS;
    let mut generic_type = CKK_GENERIC_SECRET as CK_KEY_TYPE;
    let mut base_value = [0x0b; 32];
    let mut enabled = CK_TRUE as CK_BBOOL;
    let mut derive_policy = [scalar_attribute(
        CKA_SIGN as CK_ATTRIBUTE_TYPE,
        &mut enabled,
    )];
    let mut base_template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut generic_type),
        bytes_attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut base_value),
        scalar_attribute(CKA_DERIVE as CK_ATTRIBUTE_TYPE, &mut enabled),
        CK_ATTRIBUTE {
            type_: CKA_DERIVE_TEMPLATE as CK_ATTRIBUTE_TYPE,
            pValue: derive_policy.as_mut_ptr().cast(),
            ulValueLen: std::mem::size_of_val(&derive_policy) as CK_ULONG,
        },
    ];
    let mut base = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            TEST_SESSION_HANDLE,
            base_template.as_mut_ptr(),
            base_template.len() as CK_ULONG,
            &mut base,
        ),
        CKR_OK as CK_RV
    );

    let mut parameters = CK_HKDF_PARAMS {
        bExtract: CK_FALSE as CK_BBOOL,
        bExpand: CK_TRUE as CK_BBOOL,
        prfHashMechanism: CKM_SHA256 as CK_MECHANISM_TYPE,
        ulSaltType: CKF_HKDF_SALT_NULL as CK_ULONG,
        pSalt: std::ptr::null_mut(),
        ulSaltLen: 0,
        hSaltKey: CK_INVALID_HANDLE as CK_OBJECT_HANDLE,
        pInfo: std::ptr::null_mut(),
        ulInfoLen: 0,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_HKDF_DERIVE as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_HKDF_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_HKDF_PARAMS>() as CK_ULONG,
    };
    let mut hmac_type = CKK_SHA256_HMAC as CK_KEY_TYPE;
    let mut length = 32 as CK_ULONG;
    let mut output_template = [
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut hmac_type),
        scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut length),
        scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut enabled),
    ];
    let mut derived = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base,
            output_template.as_mut_ptr(),
            output_template.len() as CK_ULONG,
            &mut derived,
        ),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        let object = context.resolve_object(derived).unwrap().unwrap();
        assert!(object.sign && object.verify);
    });

    let mut disabled = CK_FALSE as CK_BBOOL;
    let mut conflicting = [
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut hmac_type),
        scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut length),
        scalar_attribute(CKA_SIGN as CK_ATTRIBUTE_TYPE, &mut disabled),
    ];
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base,
            conflicting.as_mut_ptr(),
            conflicting.len() as CK_ULONG,
            &mut derived,
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );
    finalize_for_test();
}

#[test]
fn ecdh_preserves_raw_points_that_also_parse_as_der() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let mut class = CKO_PRIVATE_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_EC as CK_KEY_TYPE;
    let mut parameters = crate::ec_curve_parameters(crate::EcCurve::P256).to_vec();
    let mut scalar = [1u8];
    let mut enabled = CK_TRUE as CK_BBOOL;
    let mut disabled = CK_FALSE as CK_BBOOL;
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        bytes_attribute(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE, &mut parameters),
        bytes_attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut scalar),
        scalar_attribute(CKA_DERIVE as CK_ATTRIBUTE_TYPE, &mut enabled),
        scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut disabled),
        scalar_attribute(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE, &mut enabled),
    ];
    let mut private = 0;
    assert_eq!(
        crate::api::C_CreateObject(
            TEST_SESSION_HANDLE,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut private,
        ),
        CKR_OK as CK_RV
    );
    // Public point for P-256 scalar 111. The first coordinate byte is 0x3f,
    // so the raw 65-byte point also parses as a DER 63-byte OCTET STRING.
    let raw = test_hex(
        "043fc424067a1f679b0fe2c0ae1093724f6233002be8063cb1cad2cccdb85b089e\
         5bb243009e581be52aedbb47eda98d26cf9fc800f7934c9466aaaef8c6629ecf",
    );
    assert_eq!(crate::der_octet_string_value(&raw).unwrap().len(), 63);
    let mut wrapped = vec![0x04, 65];
    wrapped.extend_from_slice(&raw);
    // With private scalar 1, ECDH returns the peer's x coordinate.
    let expected = raw[1..33].to_vec();
    for mut peer in [raw, wrapped] {
        assert_eq!(
            derive_secret(TEST_SESSION_HANDLE, private, &mut peer),
            expected
        );
    }
    finalize_for_test();
}

#[test]
fn software_ecdh_supports_every_x963_kdf_and_right_truncates_raw_secrets() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let (public, private) = generate_software_key_pair(
        TEST_SESSION_HANDLE,
        CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        Some(
            &mut crate::piv_ec_parameters(crate::piv::Algorithm::EccP256)
                .unwrap()
                .to_vec(),
        ),
    );
    let mut peer = object_ec_point(TEST_SESSION_HANDLE, public);
    let raw = derive_secret(TEST_SESSION_HANDLE, private, &mut peer);

    let mut nonnull_empty_shared_data = 0u8;
    let mut invalid_parameters = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL as CK_EC_KDF_TYPE,
        pSharedData: &mut nonnull_empty_shared_data,
        ulSharedDataLen: 0,
        pPublicData: peer.as_mut_ptr(),
        ulPublicDataLen: peer.len() as CK_ULONG,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
        pParameter: (&mut invalid_parameters as *mut CK_ECDH1_DERIVE_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>() as CK_ULONG,
    };
    let mut invalid = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            private,
            std::ptr::null_mut(),
            0,
            &mut invalid,
        ),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    let mut unsupported_parameters = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_SHA256_KDF_SP800 as CK_EC_KDF_TYPE,
        pSharedData: std::ptr::null_mut(),
        ulSharedDataLen: 0,
        pPublicData: peer.as_mut_ptr(),
        ulPublicDataLen: peer.len() as CK_ULONG,
    };
    mechanism.pParameter = (&mut unsupported_parameters as *mut CK_ECDH1_DERIVE_PARAMS).cast();
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            private,
            std::ptr::null_mut(),
            0,
            &mut invalid,
        ),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );

    let mut short_length = 16 as CK_ULONG;
    let mut short_template = [scalar_attribute(
        CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
        &mut short_length,
    )];
    let shortened = derive_key_object(TEST_SESSION_HANDLE, private, &mut peer, &mut short_template);
    assert_eq!(object_value(TEST_SESSION_HANDLE, shortened), raw[16..]);

    let mut shared_data = b"pkcs11rs X9.63 shared data".to_vec();
    for (kdf, digest) in [
        (CKD_SHA1_KDF, crate::MessageDigest::Sha1),
        (CKD_SHA224_KDF, crate::MessageDigest::Sha224),
        (CKD_SHA256_KDF, crate::MessageDigest::Sha256),
        (CKD_SHA384_KDF, crate::MessageDigest::Sha384),
        (CKD_SHA512_KDF, crate::MessageDigest::Sha512),
        (CKD_SHA3_224_KDF, crate::MessageDigest::Sha3_224),
        (CKD_SHA3_256_KDF, crate::MessageDigest::Sha3_256),
        (CKD_SHA3_384_KDF, crate::MessageDigest::Sha3_384),
        (CKD_SHA3_512_KDF, crate::MessageDigest::Sha3_512),
    ] {
        let mut output_length = 80 as CK_ULONG;
        let mut template = [scalar_attribute(
            CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
            &mut output_length,
        )];
        let derived = derive_key_object_with_kdf(
            TEST_SESSION_HANDLE,
            private,
            &mut peer,
            kdf as CK_EC_KDF_TYPE,
            &mut shared_data,
            &mut template,
        );
        assert_eq!(
            object_value(TEST_SESSION_HANDLE, derived),
            crate::api::x963_kdf(digest, &raw, &shared_data, 80)
                .unwrap()
                .as_slice()
        );
    }
    finalize_for_test();
}

#[test]
fn every_slot_materializes_typed_session_keys() {
    let _guard = TEST_LOCK.lock().unwrap();
    for kind in [
        crate::SlotKind::Software,
        crate::SlotKind::Host,
        crate::SlotKind::YubiHsm,
        crate::SlotKind::Fido2,
        crate::SlotKind::Ccid(crate::CcidApplication::Piv),
        crate::SlotKind::Ccid(crate::CcidApplication::OpenPgp),
    ] {
        finalize_for_test();
        assert_eq!(
            crate::api::C_Initialize(std::ptr::null_mut()),
            CKR_OK as CK_RV
        );
        let mut slot = test_slot(true);
        slot.kind = kind;
        install_test_slot_with_backend(TEST_SLOT_ID, Box::new(slot));
        install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

        let (public, private) = generate_software_key_pair(
            TEST_SESSION_HANDLE,
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            Some(
                &mut crate::piv_ec_parameters(crate::piv::Algorithm::EccP256)
                    .unwrap()
                    .to_vec(),
            ),
        );
        let mut peer = object_ec_point(TEST_SESSION_HANDLE, public);
        let mut aes_type = CKK_AES as CK_KEY_TYPE;
        let mut aes_length = 16 as CK_ULONG;
        let mut enabled = CK_TRUE as CK_BBOOL;
        let mut sensitive = CK_TRUE as CK_BBOOL;
        let mut extractable = CK_FALSE as CK_BBOOL;
        let mut aes_template = [
            scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut aes_type),
            scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut aes_length),
            scalar_attribute(CKA_ENCRYPT as CK_ATTRIBUTE_TYPE, &mut enabled),
            scalar_attribute(CKA_DECRYPT as CK_ATTRIBUTE_TYPE, &mut enabled),
            scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut sensitive),
            scalar_attribute(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE, &mut extractable),
        ];
        let aes = derive_key_object(TEST_SESSION_HANDLE, private, &mut peer, &mut aes_template);
        with_test_slot_context(TEST_SLOT_ID, |context| {
            let object = context.resolve_object(aes).unwrap().unwrap();
            assert_eq!(object.key_type, CKK_AES as CK_KEY_TYPE);
            assert!(object.encrypt && object.decrypt);
            assert!(object.sensitive && !object.extractable);
            assert!(object.always_sensitive && object.never_extractable);
            assert!(!object.local);
            assert_eq!(
                object.key_gen_mechanism,
                Some(CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE)
            );
            assert!(
                matches!(object.material, crate::KeyMaterial::SoftwareSecret(ref value) if value.len() == 16)
            );
        });
        let mut copied = 0;
        assert_eq!(
            crate::api::C_CopyObject(
                TEST_SESSION_HANDLE,
                aes,
                std::ptr::null_mut(),
                0,
                &mut copied
            ),
            CKR_OK as CK_RV
        );
        with_test_slot_context(TEST_SLOT_ID, |ctx| {
            let original = ctx.resolve_object(aes).unwrap().unwrap();
            let copy = ctx.resolve_object(copied).unwrap().unwrap();
            assert_ne!(original.unique_id, copy.unique_id);
            assert!(copy.sensitive && !copy.extractable);
            assert!(matches!(
                copy.material,
                crate::KeyMaterial::SoftwareSecret(_)
            ));
        });
        let mut ecb = CK_MECHANISM {
            mechanism: CKM_AES_ECB as CK_MECHANISM_TYPE,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut plaintext = *b"derived AES key!";
        let mut ciphertext = [0; 16];
        let mut ciphertext_length = ciphertext.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_EncryptInit(TEST_SESSION_HANDLE, &mut ecb, aes),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Encrypt(
                TEST_SESSION_HANDLE,
                plaintext.as_mut_ptr(),
                plaintext.len() as CK_ULONG,
                ciphertext.as_mut_ptr(),
                &mut ciphertext_length,
            ),
            CKR_OK as CK_RV
        );
        let mut recovered = [0; 16];
        let mut recovered_length = recovered.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_DecryptInit(TEST_SESSION_HANDLE, &mut ecb, aes),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Decrypt(
                TEST_SESSION_HANDLE,
                ciphertext.as_mut_ptr(),
                ciphertext_length,
                recovered.as_mut_ptr(),
                &mut recovered_length,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(recovered, plaintext);

        let mut hmac_type = CKK_SHA256_HMAC as CK_KEY_TYPE;
        let mut hmac_length = 32 as CK_ULONG;
        let mut nonsensitive = CK_FALSE as CK_BBOOL;
        let mut hmac_extractable = CK_TRUE as CK_BBOOL;
        let mut hmac_template = [
            scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut hmac_type),
            scalar_attribute(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE, &mut hmac_length),
            scalar_attribute(CKA_SIGN as CK_ATTRIBUTE_TYPE, &mut enabled),
            scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut enabled),
            scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut nonsensitive),
            scalar_attribute(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE, &mut hmac_extractable),
        ];
        let hmac = derive_key_object(TEST_SESSION_HANDLE, private, &mut peer, &mut hmac_template);
        sign_and_verify(
            TEST_SESSION_HANDLE,
            hmac,
            hmac,
            CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
        );
        with_test_slot_context(TEST_SLOT_ID, |context| {
            let object = context.resolve_object(hmac).unwrap().unwrap();
            assert!(!object.always_sensitive);
            assert!(!object.never_extractable);
        });
        finalize_for_test();
    }
}

#[test]
fn software_session_key_pairs_cover_every_supported_curve() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let (rsa_public, rsa_private) = generate_software_key_pair(
        TEST_SESSION_HANDLE,
        CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        None,
    );
    for mechanism in crate::HASHED_RSA_PKCS_MECHANISMS
        .into_iter()
        .chain(crate::HASHED_RSA_PSS_MECHANISMS)
    {
        sign_and_verify(TEST_SESSION_HANDLE, rsa_public, rsa_private, mechanism);
    }
    let plaintext = b"software RSA decryption";
    let mut rsa = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_EncryptInit(TEST_SESSION_HANDLE, &mut rsa, rsa_public),
        CKR_OK as CK_RV
    );
    let mut encrypted_length = 0;
    assert_eq!(
        crate::api::C_Encrypt(
            TEST_SESSION_HANDLE,
            plaintext.as_ptr().cast_mut(),
            plaintext.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut encrypted_length,
        ),
        CKR_OK as CK_RV
    );
    let mut encrypted = vec![0; encrypted_length as usize];
    assert_eq!(
        crate::api::C_Encrypt(
            TEST_SESSION_HANDLE,
            plaintext.as_ptr().cast_mut(),
            plaintext.len() as CK_ULONG,
            encrypted.as_mut_ptr(),
            &mut encrypted_length,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_DecryptInit(TEST_SESSION_HANDLE, &mut rsa, rsa_private),
        CKR_OK as CK_RV
    );
    let mut recovered_length = 0;
    assert_eq!(
        crate::api::C_Decrypt(
            TEST_SESSION_HANDLE,
            encrypted.as_mut_ptr(),
            encrypted_length,
            std::ptr::null_mut(),
            &mut recovered_length,
        ),
        CKR_OK as CK_RV
    );
    let mut recovered = vec![0; recovered_length as usize];
    assert_eq!(
        crate::api::C_Decrypt(
            TEST_SESSION_HANDLE,
            encrypted.as_mut_ptr(),
            encrypted_length,
            recovered.as_mut_ptr(),
            &mut recovered_length,
        ),
        CKR_OK as CK_RV
    );
    recovered.truncate(recovered_length as usize);
    assert_eq!(recovered, plaintext);

    let mut oaep_parameters = CK_RSA_PKCS_OAEP_PARAMS {
        hashAlg: CKM_SHA256 as CK_MECHANISM_TYPE,
        mgf: CKG_MGF1_SHA256 as CK_RSA_PKCS_MGF_TYPE,
        source: CKZ_DATA_SPECIFIED as CK_RSA_PKCS_OAEP_SOURCE_TYPE,
        pSourceData: std::ptr::null_mut(),
        ulSourceDataLen: 0,
    };
    let mut oaep = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE,
        pParameter: (&mut oaep_parameters as *mut CK_RSA_PKCS_OAEP_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_RSA_PKCS_OAEP_PARAMS>() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_EncryptInit(TEST_SESSION_HANDLE, &mut oaep, rsa_public),
        CKR_OK as CK_RV
    );
    encrypted_length = 0;
    assert_eq!(
        crate::api::C_Encrypt(
            TEST_SESSION_HANDLE,
            plaintext.as_ptr().cast_mut(),
            plaintext.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut encrypted_length,
        ),
        CKR_OK as CK_RV
    );
    encrypted.resize(encrypted_length as usize, 0);
    assert_eq!(
        crate::api::C_Encrypt(
            TEST_SESSION_HANDLE,
            plaintext.as_ptr().cast_mut(),
            plaintext.len() as CK_ULONG,
            encrypted.as_mut_ptr(),
            &mut encrypted_length,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_DecryptInit(TEST_SESSION_HANDLE, &mut oaep, rsa_private),
        CKR_OK as CK_RV
    );
    recovered_length = 0;
    assert_eq!(
        crate::api::C_Decrypt(
            TEST_SESSION_HANDLE,
            encrypted.as_mut_ptr(),
            encrypted_length,
            std::ptr::null_mut(),
            &mut recovered_length,
        ),
        CKR_OK as CK_RV
    );
    recovered.resize(recovered_length as usize, 0);
    assert_eq!(
        crate::api::C_Decrypt(
            TEST_SESSION_HANDLE,
            encrypted.as_mut_ptr(),
            encrypted_length,
            recovered.as_mut_ptr(),
            &mut recovered_length,
        ),
        CKR_OK as CK_RV
    );
    recovered.truncate(recovered_length as usize);
    assert_eq!(recovered, plaintext);

    let mut p256_parameters = crate::ec_curve_parameters(crate::EcCurve::P256).to_vec();
    let (p256_public, p256_private) = generate_software_key_pair(
        TEST_SESSION_HANDLE,
        CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        Some(&mut p256_parameters),
    );
    for mechanism in crate::HASHED_ECDSA_MECHANISMS {
        sign_and_verify(TEST_SESSION_HANDLE, p256_public, p256_private, mechanism);
    }

    for (algorithm, mut parameters, sign_mechanism) in [
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::P224).to_vec(),
            CKM_ECDSA_SHA224 as CK_MECHANISM_TYPE,
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::P256).to_vec(),
            CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::P384).to_vec(),
            CKM_ECDSA_SHA384 as CK_MECHANISM_TYPE,
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::P521).to_vec(),
            CKM_ECDSA_SHA512 as CK_MECHANISM_TYPE,
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::Secp256k1).to_vec(),
            CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::BrainpoolP256).to_vec(),
            CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::BrainpoolP384).to_vec(),
            CKM_ECDSA_SHA384 as CK_MECHANISM_TYPE,
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::BrainpoolP512).to_vec(),
            CKM_ECDSA_SHA512 as CK_MECHANISM_TYPE,
        ),
        (
            CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::edwards_curve_parameters(crate::EdwardsCurve::Ed25519).to_vec(),
            CKM_EDDSA as CK_MECHANISM_TYPE,
        ),
        (
            CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::edwards_curve_parameters(crate::EdwardsCurve::Ed448).to_vec(),
            CKM_EDDSA as CK_MECHANISM_TYPE,
        ),
        (
            CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ulong_attribute(CKP_ML_DSA_44 as CK_ML_DSA_PARAMETER_SET_TYPE),
            CKM_ML_DSA as CK_MECHANISM_TYPE,
        ),
        (
            CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ulong_attribute(CKP_ML_DSA_65 as CK_ML_DSA_PARAMETER_SET_TYPE),
            CKM_ML_DSA as CK_MECHANISM_TYPE,
        ),
        (
            CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ulong_attribute(CKP_ML_DSA_87 as CK_ML_DSA_PARAMETER_SET_TYPE),
            CKM_ML_DSA as CK_MECHANISM_TYPE,
        ),
    ] {
        let (public, private) =
            generate_software_key_pair(TEST_SESSION_HANDLE, algorithm, Some(&mut parameters));
        sign_and_verify(TEST_SESSION_HANDLE, public, private, sign_mechanism);
    }
    finalize_for_test();
}

#[test]
fn software_session_ecdh_covers_every_supported_curve() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    for (algorithm, mut parameters) in [
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::P224).to_vec(),
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::P256).to_vec(),
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::P384).to_vec(),
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::P521).to_vec(),
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::Secp256k1).to_vec(),
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::BrainpoolP256).to_vec(),
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::BrainpoolP384).to_vec(),
        ),
        (
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::ec_curve_parameters(crate::EcCurve::BrainpoolP512).to_vec(),
        ),
        (
            CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::montgomery_curve_parameters(crate::MontgomeryCurve::X25519).to_vec(),
        ),
        (
            CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            crate::montgomery_curve_parameters(crate::MontgomeryCurve::X448).to_vec(),
        ),
    ] {
        let (first_public, first_private) =
            generate_software_key_pair(TEST_SESSION_HANDLE, algorithm, Some(&mut parameters));
        let (second_public, second_private) =
            generate_software_key_pair(TEST_SESSION_HANDLE, algorithm, Some(&mut parameters));
        let mut first_point = object_ec_point(TEST_SESSION_HANDLE, first_public);
        let mut second_point = object_ec_point(TEST_SESSION_HANDLE, second_public);
        let first = derive_secret(TEST_SESSION_HANDLE, first_private, &mut second_point);
        let second = derive_secret(TEST_SESSION_HANDLE, second_private, &mut first_point);
        assert_eq!(first, second);
        assert!(first.iter().any(|byte| *byte != 0));
    }
    finalize_for_test();
}

#[test]
fn software_private_token_keys_require_the_dedicated_encrypted_store() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    with_test_slot_context(TEST_SLOT_ID, |context| {
        context
            .set_token_storage_provider(Box::new(crate::storage::MemoryStorageProvider::new()))
            .unwrap();
    });

    let mut modulus_bits = 1024 as CK_ULONG;
    let mut token = CK_TRUE as CK_BBOOL;
    let mut public_template = [
        scalar_attribute(CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE, &mut modulus_bits),
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
    ];
    let mut private_template = [scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token)];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut public = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    let mut private = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKeyPair(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            private_template.as_mut_ptr(),
            private_template.len() as CK_ULONG,
            &mut public,
            &mut private,
        ),
        CKR_TOKEN_WRITE_PROTECTED as CK_RV
    );
    assert_eq!(public, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);
    assert_eq!(private, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);

    let mut class = CKO_PRIVATE_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_EC as CK_KEY_TYPE;
    let mut parameters = crate::ec_curve_parameters(crate::EcCurve::P256).to_vec();
    let mut value = [0u8; 32];
    value[31] = 1;
    let mut import_template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
        bytes_attribute(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE, &mut parameters),
        bytes_attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut value),
    ];
    let mut imported = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            TEST_SESSION_HANDLE,
            import_template.as_mut_ptr(),
            import_template.len() as CK_ULONG,
            &mut imported,
        ),
        CKR_TOKEN_WRITE_PROTECTED as CK_RV
    );
    assert_eq!(imported, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);

    let mut session_token = CK_FALSE as CK_BBOOL;
    import_template[2] = scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut session_token);
    assert_eq!(
        crate::api::C_CreateObject(
            TEST_SESSION_HANDLE,
            import_template.as_mut_ptr(),
            import_template.len() as CK_ULONG,
            &mut imported,
        ),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        let imported_object = context.resolve_object(imported).unwrap().unwrap();
        assert!(!imported_object.token);
        assert!(matches!(
            imported_object.material,
            crate::KeyMaterial::SoftwarePrivate(_)
        ));
    });

    assert_eq!(
        crate::api::C_GenerateKeyPair(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            std::ptr::null_mut(),
            0,
            &mut public,
            &mut private,
        ),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        let public_object = context.resolve_object(public).unwrap().unwrap();
        assert!(public_object.token);
        assert!(matches!(
            public_object.material,
            crate::KeyMaterial::Public(_)
        ));
        let private_object = context.resolve_object(private).unwrap().unwrap();
        assert!(!private_object.token);
        assert!(matches!(
            private_object.material,
            crate::KeyMaterial::SoftwarePrivate(_)
        ));
    });
    finalize_for_test();
}

#[test]
fn hardware_slots_support_session_keys_without_token_storage_fallback() {
    let _guard = TEST_LOCK.lock().unwrap();
    for kind in [
        crate::SlotKind::YubiHsm,
        crate::SlotKind::Fido2,
        crate::SlotKind::Ccid(crate::CcidApplication::Piv),
        crate::SlotKind::Ccid(crate::CcidApplication::OpenPgp),
    ] {
        finalize_for_test();
        assert_eq!(
            crate::api::C_Initialize(std::ptr::null_mut()),
            CKR_OK as CK_RV
        );
        let mut slot = test_slot(true);
        slot.kind = kind;
        // This backend cannot execute crypto or persist software keys.
        install_test_slot_with_backend(81, Box::new(slot));
        install_test_session(81, 801);
        let mut params = crate::ec_curve_parameters(crate::EcCurve::P256).to_vec();
        let (public, private) = generate_software_key_pair(
            801,
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            Some(&mut params),
        );
        sign_and_verify(801, public, private, CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE);

        let mut class = CKO_PRIVATE_KEY as CK_OBJECT_CLASS;
        let mut key_type = CKK_EC as CK_KEY_TYPE;
        let mut value = [0u8; 32];
        value[31] = 1;
        let mut template = [
            scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
            scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
            bytes_attribute(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE, &mut params),
            bytes_attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut value),
        ];
        let mut imported = 0;
        assert_eq!(
            crate::api::C_CreateObject(
                801,
                template.as_mut_ptr(),
                template.len() as CK_ULONG,
                &mut imported
            ),
            CKR_OK as CK_RV,
            "{kind:?}"
        );
        with_test_slot_context(81, |ctx| {
            assert!(matches!(
                ctx.resolve_object(imported).unwrap().unwrap().material,
                crate::KeyMaterial::SoftwarePrivate(_)
            ));
        });

        // A software-only generation request must not manufacture a token key.
        let mut generation = CK_MECHANISM {
            mechanism: CKM_DES3_KEY_GEN as CK_MECHANISM_TYPE,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut token = CK_TRUE as CK_BBOOL;
        let mut private_flag = CK_TRUE as CK_BBOOL;
        let mut token_template = [
            scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
            scalar_attribute(CKA_PRIVATE as CK_ATTRIBUTE_TYPE, &mut private_flag),
        ];
        let mut rejected = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        let count_before = with_test_slot_context(81, |ctx| ctx.memory_objects.len());
        let result = crate::api::C_GenerateKey(
            801,
            &mut generation,
            token_template.as_mut_ptr(),
            token_template.len() as CK_ULONG,
            &mut rejected,
        );
        assert_eq!(
            result,
            if kind == crate::SlotKind::YubiHsm {
                CKR_MECHANISM_INVALID as CK_RV
            } else {
                CKR_FUNCTION_NOT_SUPPORTED as CK_RV
            }
        );
        assert_eq!(rejected, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);
        assert_eq!(
            with_test_slot_context(81, |ctx| ctx.memory_objects.len()),
            count_before
        );
    }
    finalize_for_test();
}

#[test]
pub fn openpgp_rsa_generation_templates_accept_all_steps_and_reject_other_sizes() {
    let mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut token = CK_TRUE as CK_BBOOL;
    let mut key_type = CKK_RSA as CK_KEY_TYPE;
    let mut id = [1u8];
    for size in (1024..=4096)
        .step_by(256)
        .chain([768, 1023, 1025, 2049, 4095, 4097, 4352])
    {
        let mut bits = size as CK_ULONG;
        let public = [
            scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
            scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
            bytes_attribute(CKA_ID as CK_ATTRIBUTE_TYPE, &mut id),
            scalar_attribute(CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE, &mut bits),
        ];
        let private = [public[0], public[1], public[2]];
        let result = crate::openpgp_generate_key_pair_parameters(&mechanism, &public, &private);
        if (1024..=4096).contains(&size) && size % 256 == 0 {
            let parameters = result.unwrap();
            assert_eq!(parameters.key_ref, crate::OpenPgpKeyRef::Signature);
            assert_eq!(
                parameters.algorithm,
                crate::OpenPgpAlgorithm::Rsa {
                    bits: size as usize
                }
            );
        } else {
            assert!(
                matches!(result, Err(crate::Error::Generic(rv)) if rv == CKR_KEY_SIZE_RANGE as CK_RV)
            );
        }
    }
}

#[test]
pub fn openpgp_generation_templates_select_reference_algorithm_and_touch_policy() {
    let mechanism = CK_MECHANISM {
        mechanism: CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut token = CK_TRUE as CK_BBOOL;
    let mut key_type = CKK_EC_EDWARDS as CK_KEY_TYPE;
    let mut id = [3u8];
    let mut params = crate::openpgp::Curve::Ed25519.oid().to_vec();
    let mut touch_policy = 2 as CK_ULONG;
    let public = [
        CK_ATTRIBUTE {
            type_: CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE,
            pValue: &mut key_type as *mut CK_KEY_TYPE as CK_VOID_PTR,
            ulValueLen: std::mem::size_of::<CK_KEY_TYPE>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: &mut token as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: id.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE,
            pValue: params.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: params.len() as CK_ULONG,
        },
    ];
    let private = [
        public[0],
        public[1],
        public[2],
        CK_ATTRIBUTE {
            type_: crate::CKA_YUBICO_TOUCH_POLICY,
            pValue: &mut touch_policy as *mut CK_ULONG as CK_VOID_PTR,
            ulValueLen: std::mem::size_of::<CK_ULONG>() as CK_ULONG,
        },
    ];

    let generation =
        crate::openpgp_generate_key_pair_parameters(&mechanism, &public, &private).unwrap();
    assert_eq!(generation.key_ref, crate::OpenPgpKeyRef::Authentication);
    assert_eq!(generation.algorithm, crate::OpenPgpAlgorithm::Ed25519);
    assert_eq!(generation.touch_policy, 2);
}

#[test]
pub fn generate_key_creates_secret_key_object() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut label = *b"Generated secret";
    let mut id = [3u8, 1, 4];
    let mut token = CK_FALSE as CK_BBOOL;
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut value_len = 32 as CK_ULONG;
    let mut templ = [
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: label.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: label.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: id.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: &mut token as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SIGN as CK_ATTRIBUTE_TYPE,
            pValue: &mut sign as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
            pValue: &mut value_len as *mut CK_ULONG as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_ULONG>() as CK_ULONG,
        },
    ];
    let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;

    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            templ.as_mut_ptr(),
            templ.len() as CK_ULONG,
            &mut key
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(key, 3);

    let mut class = 0 as CK_OBJECT_CLASS;
    let mut key_type = 999 as CK_KEY_TYPE;
    let mut read_label = [0u8; 16];
    let mut read_id = [0u8; 3];
    let mut read_token = CK_FALSE as CK_BBOOL;
    let mut read_sign = CK_FALSE as CK_BBOOL;
    let mut read_value_len = 0 as CK_ULONG;
    let mut read_sensitive = CK_FALSE as CK_BBOOL;
    let mut read_extractable = CK_TRUE as CK_BBOOL;
    let mut read_always_sensitive = CK_FALSE as CK_BBOOL;
    let mut read_never_extractable = CK_FALSE as CK_BBOOL;
    let mut read_unique_id = [0u8; 8];
    let mut read_local = CK_FALSE as CK_BBOOL;
    let mut read_key_gen_mechanism = CK_UNAVAILABLE_INFORMATION as CK_MECHANISM_TYPE;
    let mut read_attrs = [
        CK_ATTRIBUTE {
            type_: CKA_CLASS as CK_ATTRIBUTE_TYPE,
            pValue: &mut class as *mut CK_OBJECT_CLASS as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_OBJECT_CLASS>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE,
            pValue: &mut key_type as *mut CK_KEY_TYPE as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_KEY_TYPE>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: read_label.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: read_label.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: read_id.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: read_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: &mut read_token as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SIGN as CK_ATTRIBUTE_TYPE,
            pValue: &mut read_sign as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
            pValue: &mut read_value_len as *mut CK_ULONG as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_ULONG>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SENSITIVE as CK_ATTRIBUTE_TYPE,
            pValue: &mut read_sensitive as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE,
            pValue: &mut read_extractable as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ALWAYS_SENSITIVE as CK_ATTRIBUTE_TYPE,
            pValue: &mut read_always_sensitive as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_NEVER_EXTRACTABLE as CK_ATTRIBUTE_TYPE,
            pValue: &mut read_never_extractable as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_UNIQUE_ID as CK_ATTRIBUTE_TYPE,
            pValue: read_unique_id.as_mut_ptr() as CK_VOID_PTR,
            ulValueLen: read_unique_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LOCAL as CK_ATTRIBUTE_TYPE,
            pValue: &mut read_local as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE,
            pValue: &mut read_key_gen_mechanism as *mut CK_MECHANISM_TYPE as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_MECHANISM_TYPE>() as CK_ULONG,
        },
    ];
    assert_eq!(
        crate::api::C_GetAttributeValue(
            TEST_SESSION_HANDLE,
            key,
            read_attrs.as_mut_ptr(),
            read_attrs.len() as CK_ULONG
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(class, CKO_SECRET_KEY as CK_OBJECT_CLASS);
    assert_eq!(key_type, CKK_GENERIC_SECRET as CK_KEY_TYPE);
    assert_eq!(&read_label, b"Generated secret");
    assert_eq!(read_id, id);
    assert_eq!(read_token, CK_FALSE as CK_BBOOL);
    assert_eq!(read_sign, CK_TRUE as CK_BBOOL);
    assert_eq!(read_value_len, value_len);
    assert_eq!(read_sensitive, CK_TRUE as CK_BBOOL);
    assert_eq!(read_extractable, CK_FALSE as CK_BBOOL);
    assert_eq!(read_always_sensitive, CK_TRUE as CK_BBOOL);
    assert_eq!(read_never_extractable, CK_TRUE as CK_BBOOL);
    assert_eq!(&read_unique_id[..read_attrs[11].ulValueLen as usize], b"3");
    assert_eq!(read_local, CK_TRUE as CK_BBOOL);
    assert_eq!(
        read_key_gen_mechanism,
        CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        let object = context.memory_objects.get(&key).unwrap();
        match &object.material {
            crate::KeyMaterial::SoftwareSecret(value) => {
                assert_eq!(value.len(), value_len as usize);
                assert!(value.iter().any(|byte| *byte != 0));
            }
            material => panic!("expected generated secret material, got {material:?}"),
        }
    });

    let mut value_attribute = CK_ATTRIBUTE {
        type_: CKA_VALUE as CK_ATTRIBUTE_TYPE,
        pValue: ::std::ptr::null_mut(),
        ulValueLen: 0,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE, key, &mut value_attribute, 1),
        CKR_ATTRIBUTE_SENSITIVE as CK_RV
    );
    assert_eq!(
        value_attribute.ulValueLen,
        CK_UNAVAILABLE_INFORMATION as CK_ULONG
    );

    let mut rsa_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut rsa_mechanism, key),
        CKR_KEY_TYPE_INCONSISTENT as CK_RV
    );

    let mut search_label = *b"Generated secret";
    let mut search_templ = [CK_ATTRIBUTE {
        type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
        pValue: search_label.as_mut_ptr() as CK_VOID_PTR,
        ulValueLen: search_label.len() as CK_ULONG,
    }];
    let mut objects = [CK_INVALID_HANDLE as CK_OBJECT_HANDLE; 1];
    let mut count = 0;
    assert_eq!(
        crate::api::C_FindObjectsInit(
            TEST_SESSION_HANDLE,
            search_templ.as_mut_ptr(),
            search_templ.len() as CK_ULONG
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_FindObjects(TEST_SESSION_HANDLE, objects.as_mut_ptr(), 1, &mut count),
        CKR_OK as CK_RV
    );
    assert_eq!(count, 1);
    assert_eq!(objects[0], key);
    assert_eq!(
        crate::api::C_FindObjectsFinal(TEST_SESSION_HANDLE),
        CKR_OK as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn generated_secret_key_enforces_sensitivity_policy() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut value_len = 24 as CK_ULONG;
    let mut sensitive = CK_FALSE as CK_BBOOL;
    let mut extractable = CK_FALSE as CK_BBOOL;
    let mut template = [
        CK_ATTRIBUTE {
            type_: CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
            pValue: &mut value_len as *mut CK_ULONG as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_ULONG>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SENSITIVE as CK_ATTRIBUTE_TYPE,
            pValue: &mut sensitive as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE,
            pValue: &mut extractable as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
    ];
    let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut key
        ),
        CKR_OK as CK_RV
    );

    let mut value_attribute = CK_ATTRIBUTE {
        type_: CKA_VALUE as CK_ATTRIBUTE_TYPE,
        pValue: ::std::ptr::null_mut(),
        ulValueLen: 0,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE, key, &mut value_attribute, 1),
        CKR_ATTRIBUTE_SENSITIVE as CK_RV
    );
    assert_eq!(
        value_attribute.ulValueLen,
        CK_UNAVAILABLE_INFORMATION as CK_ULONG
    );

    sensitive = CK_TRUE as CK_BBOOL;
    extractable = CK_FALSE as CK_BBOOL;
    let mut harden = [
        CK_ATTRIBUTE {
            type_: CKA_SENSITIVE as CK_ATTRIBUTE_TYPE,
            pValue: &mut sensitive as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE,
            pValue: &mut extractable as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
    ];
    assert_eq!(
        crate::api::C_SetAttributeValue(
            TEST_SESSION_HANDLE,
            key,
            harden.as_mut_ptr(),
            harden.len() as CK_ULONG
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE, key, &mut value_attribute, 1),
        CKR_ATTRIBUTE_SENSITIVE as CK_RV
    );
    assert_eq!(
        value_attribute.ulValueLen,
        CK_UNAVAILABLE_INFORMATION as CK_ULONG
    );

    let mut make_non_sensitive = CK_FALSE as CK_BBOOL;
    let mut make_non_sensitive_attribute = CK_ATTRIBUTE {
        type_: CKA_SENSITIVE as CK_ATTRIBUTE_TYPE,
        pValue: &mut make_non_sensitive as *mut CK_BBOOL as CK_VOID_PTR,
        ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_SetAttributeValue(
            TEST_SESSION_HANDLE,
            key,
            &mut make_non_sensitive_attribute,
            1
        ),
        CKR_ATTRIBUTE_READ_ONLY as CK_RV
    );
    let mut make_extractable = CK_TRUE as CK_BBOOL;
    let mut make_extractable_attribute = CK_ATTRIBUTE {
        type_: CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE,
        pValue: &mut make_extractable as *mut CK_BBOOL as CK_VOID_PTR,
        ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_SetAttributeValue(
            TEST_SESSION_HANDLE,
            key,
            &mut make_extractable_attribute,
            1
        ),
        CKR_ATTRIBUTE_READ_ONLY as CK_RV
    );

    let mut always_sensitive = CK_TRUE as CK_BBOOL;
    let mut never_extractable = CK_TRUE as CK_BBOOL;
    let mut history = [
        CK_ATTRIBUTE {
            type_: CKA_ALWAYS_SENSITIVE as CK_ATTRIBUTE_TYPE,
            pValue: &mut always_sensitive as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_NEVER_EXTRACTABLE as CK_ATTRIBUTE_TYPE,
            pValue: &mut never_extractable as *mut CK_BBOOL as CK_VOID_PTR,
            ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
    ];
    assert_eq!(
        crate::api::C_GetAttributeValue(
            TEST_SESSION_HANDLE,
            key,
            history.as_mut_ptr(),
            history.len() as CK_ULONG
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(always_sensitive, CK_FALSE as CK_BBOOL);
    assert_eq!(never_extractable, CK_TRUE as CK_BBOOL);

    value_attribute.pValue = ::std::ptr::null_mut();
    assert_eq!(
        crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE, key, &mut value_attribute, 1),
        CKR_ATTRIBUTE_SENSITIVE as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn session_objects_are_shared_on_the_slot_and_removed_with_the_creator() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE + 1);
    install_test_session(TEST_SLOT_ID + 1, TEST_SESSION_HANDLE + 2);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut value_len = 16 as CK_ULONG;
    let mut template = [CK_ATTRIBUTE {
        type_: CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
        pValue: &mut value_len as *mut CK_ULONG as CK_VOID_PTR,
        ulValueLen: ::std::mem::size_of::<CK_ULONG>() as CK_ULONG,
    }];
    let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut key
        ),
        CKR_OK as CK_RV
    );

    let mut class = 0 as CK_OBJECT_CLASS;
    let mut class_attribute = CK_ATTRIBUTE {
        type_: CKA_CLASS as CK_ATTRIBUTE_TYPE,
        pValue: &mut class as *mut CK_OBJECT_CLASS as CK_VOID_PTR,
        ulValueLen: ::std::mem::size_of::<CK_OBJECT_CLASS>() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE, key, &mut class_attribute, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE + 1, key, &mut class_attribute, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE + 2, key, &mut class_attribute, 1),
        CKR_OBJECT_HANDLE_INVALID as CK_RV
    );

    let mut secret_class = CKO_SECRET_KEY as CK_OBJECT_CLASS;
    let mut find_template = [CK_ATTRIBUTE {
        type_: CKA_CLASS as CK_ATTRIBUTE_TYPE,
        pValue: &mut secret_class as *mut CK_OBJECT_CLASS as CK_VOID_PTR,
        ulValueLen: ::std::mem::size_of::<CK_OBJECT_CLASS>() as CK_ULONG,
    }];
    assert_eq!(
        crate::api::C_FindObjectsInit(
            TEST_SESSION_HANDLE + 1,
            find_template.as_mut_ptr(),
            find_template.len() as CK_ULONG
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_CloseSession(TEST_SESSION_HANDLE),
        CKR_OK as CK_RV
    );
    assert!(!with_test_slot_context(TEST_SLOT_ID, |context| {
        context.memory_objects.contains_key(&key)
    }));
    let mut found = [CK_INVALID_HANDLE as CK_OBJECT_HANDLE; 1];
    let mut found_count = 0;
    assert_eq!(
        crate::api::C_FindObjects(
            TEST_SESSION_HANDLE + 1,
            found.as_mut_ptr(),
            found.len() as CK_ULONG,
            &mut found_count
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(found_count, 0);
    assert_eq!(
        crate::api::C_FindObjectsFinal(TEST_SESSION_HANDLE + 1),
        CKR_OK as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn removing_a_slot_clears_its_runtime_state() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    {
        let child = test_slot_context(TEST_SLOT_ID);
        let mut context = child.lock().unwrap();
        let mut session_object = context.memory_objects.get(&1).unwrap().clone();
        session_object.unique_id.clear();
        session_object.token = false;
        session_object.creator_session = Some(TEST_SESSION_HANDLE);
        let object_handle = context.insert_object(session_object).unwrap();
        context
            .sessions
            .get_mut(&TEST_SESSION_HANDLE)
            .unwrap()
            .find_operation = Some(crate::FindOperation {
            objects: vec![object_handle],
            next: 0,
        });

        context.close_slot_state(TEST_SLOT_ID, true);
        assert!(!context.sessions.contains_key(&TEST_SESSION_HANDLE));
        assert!(context.login_role.is_none());
        assert!(context.memory_objects.is_empty());
    }
    crate::lock_context()
        .unwrap()
        .as_mut()
        .unwrap()
        .slot_contexts
        .get_mut()
        .unwrap()
        .remove(&TEST_SLOT_ID);
    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn slot_info_does_not_trigger_slot_discovery() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_slot_with_backend(TEST_SLOT_ID, Box::new(test_slot(false)));

    let mut slot_info = CK_SLOT_INFO::default();
    assert_eq!(
        crate::api::C_GetSlotInfo(TEST_SLOT_ID, &mut slot_info),
        CKR_OK as CK_RV
    );
    assert_eq!(slot_info.flags & CKF_TOKEN_PRESENT as CK_FLAGS, 0);
    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn generate_key_reports_mechanism_and_template_errors() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;

    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            ::std::ptr::null_mut(),
            0,
            &mut key
        ),
        CKR_CRYPTOKI_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            ::std::ptr::null_mut(),
            0,
            &mut key
        ),
        CKR_TEMPLATE_INCOMPLETE as CK_RV
    );

    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            ::std::ptr::null_mut(),
            ::std::ptr::null_mut(),
            0,
            &mut key
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            ::std::ptr::null_mut(),
            0,
            ::std::ptr::null_mut()
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert_eq!(
        crate::api::C_GenerateKey(999, &mut mechanism, ::std::ptr::null_mut(), 0, &mut key),
        CKR_SESSION_HANDLE_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            ::std::ptr::null_mut(),
            1,
            &mut key
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );

    let mut unsupported = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut unsupported,
            ::std::ptr::null_mut(),
            0,
            &mut key
        ),
        CKR_MECHANISM_INVALID as CK_RV
    );

    let mut parameter = 1u8;
    mechanism.pParameter = &mut parameter as *mut u8 as CK_VOID_PTR;
    mechanism.ulParameterLen = 1;
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            ::std::ptr::null_mut(),
            0,
            &mut key
        ),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    mechanism.pParameter = ::std::ptr::null_mut();
    mechanism.ulParameterLen = 0;

    let mut class = CKO_PUBLIC_KEY as CK_OBJECT_CLASS;
    let mut inconsistent = [CK_ATTRIBUTE {
        type_: CKA_CLASS as CK_ATTRIBUTE_TYPE,
        pValue: &mut class as *mut CK_OBJECT_CLASS as CK_VOID_PTR,
        ulValueLen: ::std::mem::size_of::<CK_OBJECT_CLASS>() as CK_ULONG,
    }];
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            inconsistent.as_mut_ptr(),
            inconsistent.len() as CK_ULONG,
            &mut key
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );

    let mut bad_bool = 2 as CK_BBOOL;
    let mut invalid_bool = [CK_ATTRIBUTE {
        type_: CKA_SIGN as CK_ATTRIBUTE_TYPE,
        pValue: &mut bad_bool as *mut CK_BBOOL as CK_VOID_PTR,
        ulValueLen: ::std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
    }];
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            invalid_bool.as_mut_ptr(),
            invalid_bool.len() as CK_ULONG,
            &mut key
        ),
        CKR_ATTRIBUTE_VALUE_INVALID as CK_RV
    );

    let mut zero_len = 0 as CK_ULONG;
    let mut zero_len_template = [CK_ATTRIBUTE {
        type_: CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
        pValue: &mut zero_len as *mut CK_ULONG as CK_VOID_PTR,
        ulValueLen: ::std::mem::size_of::<CK_ULONG>() as CK_ULONG,
    }];
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            zero_len_template.as_mut_ptr(),
            zero_len_template.len() as CK_ULONG,
            &mut key
        ),
        CKR_KEY_SIZE_RANGE as CK_RV
    );

    let mut oversized_len = 1025 as CK_ULONG;
    let mut oversized_template = [CK_ATTRIBUTE {
        type_: CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
        pValue: &mut oversized_len as *mut CK_ULONG as CK_VOID_PTR,
        ulValueLen: ::std::mem::size_of::<CK_ULONG>() as CK_ULONG,
    }];
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            oversized_template.as_mut_ptr(),
            oversized_template.len() as CK_ULONG,
            &mut key
        ),
        CKR_KEY_SIZE_RANGE as CK_RV
    );

    let mut duplicate_len = 16 as CK_ULONG;
    let duplicate_attribute = CK_ATTRIBUTE {
        type_: CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
        pValue: &mut duplicate_len as *mut CK_ULONG as CK_VOID_PTR,
        ulValueLen: ::std::mem::size_of::<CK_ULONG>() as CK_ULONG,
    };
    let mut duplicate_template = [duplicate_attribute, duplicate_attribute];
    assert_eq!(
        crate::api::C_GenerateKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            duplicate_template.as_mut_ptr(),
            duplicate_template.len() as CK_ULONG,
            &mut key
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );

    assert_eq!(
        crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE, 3, invalid_bool.as_mut_ptr(), 1),
        CKR_OBJECT_HANDLE_INVALID as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn yubihsm_key_pair_generation_requires_a_token_private_key() {
    let mut modulus_bits = 2048 as CK_ULONG;
    let mut session_object = CK_FALSE as CK_BBOOL;
    let mut token_object = CK_TRUE as CK_BBOOL;
    let modulus_attribute = CK_ATTRIBUTE {
        type_: CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE,
        pValue: (&mut modulus_bits as *mut CK_ULONG).cast(),
        ulValueLen: std::mem::size_of::<CK_ULONG>() as CK_ULONG,
    };
    let session_attribute = CK_ATTRIBUTE {
        type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
        pValue: (&mut session_object as *mut CK_BBOOL).cast(),
        ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
    };
    let token_attribute = CK_ATTRIBUTE {
        type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
        pValue: (&mut token_object as *mut CK_BBOOL).cast(),
        ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
    };
    let session_public_template = [modulus_attribute, session_attribute];
    let token_public_template = [modulus_attribute, token_attribute];
    let session_private_template = [session_attribute];
    let mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    let (private, public, _) =
        crate::yubihsm_generate_key_pair_command(&mechanism, &session_public_template, &[])
            .unwrap();
    assert!(private.token);
    assert!(!public.token);

    let rv: CK_RV = crate::yubihsm_generate_key_pair_command(
        &mechanism,
        &token_public_template,
        &session_private_template,
    )
    .unwrap_err()
    .into();
    assert_eq!(rv, CKR_TEMPLATE_INCONSISTENT as CK_RV);
}

#[test]
pub fn yubihsm_virtual_curve_generation_selects_extension_algorithms() {
    for (mechanism_type, mut parameters, expected_algorithm, expected_key_type) in [
        (
            CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            vec![0x06u8, 0x03, 0x2b, 0x65, 0x6f],
            crate::YUBIHSM_ALGO_X448,
            CKK_EC_MONTGOMERY as CK_KEY_TYPE,
        ),
        (
            CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            vec![0x06u8, 0x03, 0x2b, 0x65, 0x71],
            crate::YUBIHSM_ALGO_ED448,
            CKK_EC_EDWARDS as CK_KEY_TYPE,
        ),
    ] {
        let parameters_attribute = CK_ATTRIBUTE {
            type_: CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE,
            pValue: parameters.as_mut_ptr().cast(),
            ulValueLen: parameters.len() as CK_ULONG,
        };
        let mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let (private, public, command) =
            crate::yubihsm_generate_key_pair_command(&mechanism, &[parameters_attribute], &[])
                .unwrap();
        assert_eq!(private.key_type, expected_key_type);
        assert_eq!(public.key_type, expected_key_type);
        assert_eq!(
            command.code(),
            crate::yubihsm::CommandCode::GenerateAsymmetricKey
        );
        assert_eq!(command.data().last(), Some(&expected_algorithm));
    }
}

#[test]
pub fn yubihsm_post_quantum_generation_accepts_parameter_and_usage_attributes() {
    for (
        mechanism_type,
        mut parameter_set,
        public_usage,
        private_usage,
        expected_algorithm,
        expected_key_type,
    ) in [
        (
            CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            CKP_ML_DSA_87 as CK_ULONG,
            CKA_VERIFY as CK_ATTRIBUTE_TYPE,
            CKA_SIGN as CK_ATTRIBUTE_TYPE,
            crate::YUBIHSM_ALGO_ML_DSA_87,
            CKK_ML_DSA as CK_KEY_TYPE,
        ),
        (
            CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            CKP_ML_KEM_1024 as CK_ULONG,
            CKA_ENCAPSULATE as CK_ATTRIBUTE_TYPE,
            CKA_DECAPSULATE as CK_ATTRIBUTE_TYPE,
            crate::YUBIHSM_ALGO_ML_KEM_1024,
            CKK_ML_KEM as CK_KEY_TYPE,
        ),
    ] {
        let mut yes = CK_TRUE as CK_BBOOL;
        let public_template = [
            scalar_attribute(CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE, &mut parameter_set),
            scalar_attribute(public_usage, &mut yes),
        ];
        let private_template = [scalar_attribute(private_usage, &mut yes)];
        let mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let (private, public, command) = crate::yubihsm_generate_key_pair_command(
            &mechanism,
            &public_template,
            &private_template,
        )
        .unwrap();
        assert_eq!(private.key_type, expected_key_type);
        assert_eq!(public.key_type, expected_key_type);
        assert_eq!(
            command.code(),
            crate::yubihsm::CommandCode::GenerateAsymmetricKey
        );
        assert_eq!(command.data().last(), Some(&expected_algorithm));
        let bit = if expected_key_type == CKK_ML_DSA as CK_KEY_TYPE {
            0x3a
        } else {
            0x3c
        };
        let end = command.data().len() - 1;
        assert_eq!(
            &command.data()[end - 8..end],
            &crate::yubihsm_capabilities(&[bit])
        );
    }
}

#[test]
pub fn yubihsm_key_pair_generation_accepts_independent_ids() {
    let mut modulus_bits = 2048 as CK_ULONG;
    let mut token_object = CK_TRUE as CK_BBOOL;
    let mut session_object = CK_FALSE as CK_BBOOL;
    let mut public_id = [0, 1];
    let mut private_id = [0, 2];
    let modulus_attribute = CK_ATTRIBUTE {
        type_: CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE,
        pValue: (&mut modulus_bits as *mut CK_ULONG).cast(),
        ulValueLen: std::mem::size_of::<CK_ULONG>() as CK_ULONG,
    };
    let public_id_attribute = CK_ATTRIBUTE {
        type_: CKA_ID as CK_ATTRIBUTE_TYPE,
        pValue: public_id.as_mut_ptr().cast(),
        ulValueLen: public_id.len() as CK_ULONG,
    };
    let private_id_attribute = CK_ATTRIBUTE {
        type_: CKA_ID as CK_ATTRIBUTE_TYPE,
        pValue: private_id.as_mut_ptr().cast(),
        ulValueLen: private_id.len() as CK_ULONG,
    };
    let token_attribute = CK_ATTRIBUTE {
        type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
        pValue: (&mut token_object as *mut CK_BBOOL).cast(),
        ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
    };
    let session_attribute = CK_ATTRIBUTE {
        type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
        pValue: (&mut session_object as *mut CK_BBOOL).cast(),
        ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
    };
    let mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let public_template = [modulus_attribute, token_attribute, public_id_attribute];

    for private_template in [&[][..], &[private_id_attribute][..]] {
        let (_, public, _) = crate::yubihsm_generate_key_pair_command(
            &mechanism,
            &public_template,
            private_template,
        )
        .unwrap();
        assert_eq!(public.id, public_id);
    }

    private_id.copy_from_slice(&public_id);
    let (object, _, _) = crate::yubihsm_generate_key_pair_command(
        &mechanism,
        &public_template,
        &[private_id_attribute],
    )
    .unwrap();
    assert_eq!(object.id, public_id);

    let (object, public, _) =
        crate::yubihsm_generate_key_pair_command(&mechanism, &[modulus_attribute], &[]).unwrap();
    assert!(object.id.is_empty());
    assert!(public.token);

    private_id.copy_from_slice(&[0, 2]);
    let (private, public, _) = crate::yubihsm_generate_key_pair_command(
        &mechanism,
        &[modulus_attribute, session_attribute, public_id_attribute],
        &[private_id_attribute],
    )
    .unwrap();
    assert_eq!(private.id, private_id);
    assert_eq!(public.id, public_id);
    assert!(!public.token);
}

#[test]
pub fn generate_random_validates_initialization_and_session() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    let mut random_data = [0u8; 16];

    assert_eq!(
        crate::api::C_GenerateRandom(1, random_data.as_mut_ptr(), random_data.len() as CK_ULONG),
        CKR_CRYPTOKI_NOT_INITIALIZED as CK_RV
    );
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_GenerateRandom(999, random_data.as_mut_ptr(), random_data.len() as CK_ULONG),
        CKR_SESSION_HANDLE_INVALID as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
fn rsa_generation_accepts_zero_padded_exponents_without_accepting_other_values() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let mut bits = 1024 as CK_ULONG;
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    for (mut exponent, expected) in [
        (vec![1, 0, 1], CKR_OK),
        (vec![0, 1, 0, 1], CKR_OK),
        (vec![0, 0, 0, 1, 0, 1], CKR_OK),
        (vec![0, 0, 3], CKR_ATTRIBUTE_VALUE_INVALID),
        (vec![0, 0], CKR_ATTRIBUTE_VALUE_INVALID),
        (vec![], CKR_ATTRIBUTE_VALUE_INVALID),
    ] {
        let mut template = [
            scalar_attribute(CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE, &mut bits),
            bytes_attribute(CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE, &mut exponent),
        ];
        let mut public = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        let mut private = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_GenerateKeyPair(
                TEST_SESSION_HANDLE,
                &mut mechanism,
                template.as_mut_ptr(),
                template.len() as CK_ULONG,
                std::ptr::null_mut(),
                0,
                &mut public,
                &mut private
            ),
            expected as CK_RV
        );
        if expected == CKR_OK {
            assert_eq!(
                read_bytes_attribute(
                    TEST_SESSION_HANDLE,
                    public,
                    CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE
                ),
                [1, 0, 1]
            );
            assert_eq!(
                crate::api::C_DestroyObject(TEST_SESSION_HANDLE, public),
                CKR_OK as CK_RV
            );
            assert_eq!(
                crate::api::C_DestroyObject(TEST_SESSION_HANDLE, private),
                CKR_OK as CK_RV
            );
        } else {
            assert_eq!(public, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);
            assert_eq!(private, CK_INVALID_HANDLE as CK_OBJECT_HANDLE);
        }
    }
    finalize_for_test();
}

#[test]
fn imported_key_history_stays_false_after_hardening_and_copying() {
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let rsa = crate::certificate_builder::rsa_key();
    for private_key in [false, true] {
        for already_hardened in [false, true] {
            let mut class = if private_key {
                CKO_PRIVATE_KEY
            } else {
                CKO_SECRET_KEY
            } as CK_OBJECT_CLASS;
            let mut key_type = if private_key { CKK_RSA } else { CKK_AES } as CK_KEY_TYPE;
            let mut sensitive = already_hardened as CK_BBOOL;
            let mut extractable = (!already_hardened) as CK_BBOOL;
            let mut value = [0x41; 16];
            let mut modulus = rsa.n().to_be_bytes_trimmed_vartime().into_vec();
            let mut exponent = rsa.e().to_be_bytes_trimmed_vartime().into_vec();
            let mut private_exponent = rsa.d().to_be_bytes_trimmed_vartime().into_vec();
            let mut template = vec![
                scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
                scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
                scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut sensitive),
                scalar_attribute(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE, &mut extractable),
            ];
            if private_key {
                template.extend([
                    bytes_attribute(CKA_MODULUS as CK_ATTRIBUTE_TYPE, &mut modulus),
                    bytes_attribute(CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE, &mut exponent),
                    bytes_attribute(
                        CKA_PRIVATE_EXPONENT as CK_ATTRIBUTE_TYPE,
                        &mut private_exponent,
                    ),
                ]);
            } else {
                template.push(bytes_attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut value));
            }
            let mut imported = 0;
            assert_eq!(
                crate::api::C_CreateObject(
                    TEST_SESSION_HANDLE,
                    template.as_mut_ptr(),
                    template.len() as CK_ULONG,
                    &mut imported
                ),
                CKR_OK as CK_RV
            );
            let check_history = |handle| {
                for attribute in [CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE, CKA_LOCAL] {
                    assert_eq!(
                        read_bytes_attribute(
                            TEST_SESSION_HANDLE,
                            handle,
                            attribute as CK_ATTRIBUTE_TYPE
                        ),
                        [CK_FALSE as u8]
                    );
                }
            };
            check_history(imported);
            sensitive = CK_TRUE as CK_BBOOL;
            extractable = CK_FALSE as CK_BBOOL;
            let mut harden = [
                scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut sensitive),
                scalar_attribute(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE, &mut extractable),
            ];
            assert_eq!(
                crate::api::C_SetAttributeValue(
                    TEST_SESSION_HANDLE,
                    imported,
                    harden.as_mut_ptr(),
                    harden.len() as CK_ULONG
                ),
                CKR_OK as CK_RV
            );
            check_history(imported);
            let mut copy = 0;
            assert_eq!(
                crate::api::C_CopyObject(
                    TEST_SESSION_HANDLE,
                    imported,
                    std::ptr::null_mut(),
                    0,
                    &mut copy
                ),
                CKR_OK as CK_RV
            );
            check_history(copy);
            for handle in [imported, copy] {
                assert_eq!(
                    read_bytes_attribute(
                        TEST_SESSION_HANDLE,
                        handle,
                        CKA_SENSITIVE as CK_ATTRIBUTE_TYPE
                    ),
                    [CK_TRUE as u8]
                );
                assert_eq!(
                    read_bytes_attribute(
                        TEST_SESSION_HANDLE,
                        handle,
                        CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE
                    ),
                    [CK_FALSE as u8]
                );
            }
        }
    }
    finalize_for_test();
}

#[test]
fn software_hash_ml_dsa_signs_prehashed_messages() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    for set in [CKP_ML_DSA_44, CKP_ML_DSA_65, CKP_ML_DSA_87] {
        let mut parameter_set = crate::ulong_attribute(set as CK_ULONG);
        let (public, private) = generate_software_key_pair(
            TEST_SESSION_HANDLE,
            CKM_ML_DSA_KEY_PAIR_GEN as _,
            Some(&mut parameter_set),
        );
        for (hash, length) in [
            (CKM_SHA224, 28),
            (CKM_SHA256, 32),
            (CKM_SHA384, 48),
            (CKM_SHA512, 64),
            (CKM_SHA3_224, 28),
            (CKM_SHA3_256, 32),
            (CKM_SHA3_384, 48),
            (CKM_SHA3_512, 64),
        ] {
            let mut context = b"hash-context".to_vec();
            let digest = vec![0x42; length];
            let mut parameters = CK_HASH_SIGN_ADDITIONAL_CONTEXT {
                hedgeVariant: CKH_DETERMINISTIC_REQUIRED as _,
                pContext: context.as_mut_ptr(),
                ulContextLen: context.len() as _,
                hash: hash as _,
            };
            let mut mechanism = CK_MECHANISM {
                mechanism: CKM_HASH_ML_DSA as _,
                pParameter: (&mut parameters as *mut CK_HASH_SIGN_ADDITIONAL_CONTEXT).cast(),
                ulParameterLen: std::mem::size_of_val(&parameters) as _,
            };
            let mut signatures = Vec::new();
            for _ in 0..2 {
                assert_eq!(
                    crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, private),
                    CKR_OK as CK_RV
                );
                let mut size = 0;
                assert_eq!(
                    crate::api::C_Sign(
                        TEST_SESSION_HANDLE,
                        digest.as_ptr().cast_mut(),
                        digest.len() as _,
                        std::ptr::null_mut(),
                        &mut size
                    ),
                    CKR_OK as CK_RV
                );
                let mut signature = vec![0; size as usize];
                assert_eq!(
                    crate::api::C_Sign(
                        TEST_SESSION_HANDLE,
                        digest.as_ptr().cast_mut(),
                        digest.len() as _,
                        signature.as_mut_ptr(),
                        &mut size
                    ),
                    CKR_OK as CK_RV
                );
                signatures.push(signature);
            }
            assert_eq!(signatures[0], signatures[1]);
            parameters.hedgeVariant = CK_ULONG::MAX; // Ignored on verification.
            assert_eq!(parameters.hedgeVariant, CK_ULONG::MAX);
            assert_eq!(
                crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, public),
                CKR_OK as CK_RV
            );
            assert_eq!(
                crate::api::C_Verify(
                    TEST_SESSION_HANDLE,
                    digest.as_ptr().cast_mut(),
                    digest.len() as _,
                    signatures[0].as_mut_ptr(),
                    signatures[0].len() as _
                ),
                CKR_OK as CK_RV
            );
            context[0] ^= 1;
            assert_eq!(
                crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, public),
                CKR_OK as CK_RV
            );
            assert_eq!(
                crate::api::C_Verify(
                    TEST_SESSION_HANDLE,
                    digest.as_ptr().cast_mut(),
                    digest.len() as _,
                    signatures[0].as_mut_ptr(),
                    signatures[0].len() as _
                ),
                CKR_SIGNATURE_INVALID as CK_RV
            );
            parameters.hedgeVariant = CKH_HEDGE_REQUIRED as _;
            assert_eq!(parameters.hedgeVariant, CKH_HEDGE_REQUIRED as CK_HEDGE_TYPE);
            assert_eq!(
                crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, private),
                CKR_OK as CK_RV
            );
            let mut size = 5000;
            assert_eq!(
                crate::api::C_Sign(
                    TEST_SESSION_HANDLE,
                    digest.as_ptr().cast_mut(),
                    (digest.len() - 1) as _,
                    signatures[0].as_mut_ptr(),
                    &mut size
                ),
                CKR_DATA_LEN_RANGE as CK_RV
            );
            assert_eq!(
                crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, private),
                CKR_OK as CK_RV
            );
            assert_eq!(
                crate::api::C_SignUpdate(
                    TEST_SESSION_HANDLE,
                    digest.as_ptr().cast_mut(),
                    digest.len() as _
                ),
                CKR_FUNCTION_NOT_SUPPORTED as CK_RV
            );
            assert_eq!(
                crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, public),
                CKR_OK as CK_RV
            );
            assert_eq!(
                crate::api::C_VerifyUpdate(
                    TEST_SESSION_HANDLE,
                    digest.as_ptr().cast_mut(),
                    digest.len() as _
                ),
                CKR_FUNCTION_NOT_SUPPORTED as CK_RV
            );
            parameters.hash = CKM_SHA_1 as _;
            assert_eq!(parameters.hash, CKM_SHA_1 as CK_MECHANISM_TYPE);
            assert_eq!(
                crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, private),
                CKR_MECHANISM_PARAM_INVALID as CK_RV
            );
        }
    }
    finalize_for_test();
}

pub(super) fn assert_hash_ml_dsa_roundtrip(
    session: CK_SESSION_HANDLE,
    public: CK_OBJECT_HANDLE,
    private: CK_OBJECT_HANDLE,
) {
    for (hash, length) in [
        (CKM_SHA224, 28),
        (CKM_SHA256, 32),
        (CKM_SHA384, 48),
        (CKM_SHA512, 64),
        (CKM_SHA3_224, 28),
        (CKM_SHA3_256, 32),
        (CKM_SHA3_384, 48),
        (CKM_SHA3_512, 64),
    ] {
        for context_length in [0, 255] {
            for hedge in [
                CKH_DETERMINISTIC_REQUIRED,
                CKH_HEDGE_REQUIRED,
                CKH_HEDGE_PREFERRED,
            ] {
                let mut context = vec![0x61; context_length];
                let mut digest = vec![0x42; length];
                let mut additional = CK_HASH_SIGN_ADDITIONAL_CONTEXT {
                    hedgeVariant: hedge as _,
                    pContext: context.as_mut_ptr(),
                    ulContextLen: context.len() as _,
                    hash: hash as _,
                };
                let mut mechanism = CK_MECHANISM {
                    mechanism: CKM_HASH_ML_DSA as _,
                    pParameter: (&mut additional as *mut CK_HASH_SIGN_ADDITIONAL_CONTEXT).cast(),
                    ulParameterLen: std::mem::size_of_val(&additional) as _,
                };
                assert_eq!(
                    crate::api::C_SignInit(session, &mut mechanism, private),
                    CKR_OK as CK_RV
                );
                let mut signature_length = 0;
                assert_eq!(
                    crate::api::C_Sign(
                        session,
                        digest.as_mut_ptr(),
                        digest.len() as _,
                        std::ptr::null_mut(),
                        &mut signature_length
                    ),
                    CKR_OK as CK_RV
                );
                let mut signature = vec![0; signature_length as usize];
                assert_eq!(
                    crate::api::C_Sign(
                        session,
                        digest.as_mut_ptr(),
                        digest.len() as _,
                        signature.as_mut_ptr(),
                        &mut signature_length
                    ),
                    CKR_OK as CK_RV
                );
                assert_eq!(
                    crate::api::C_VerifyInit(session, &mut mechanism, public),
                    CKR_OK as CK_RV
                );
                assert_eq!(
                    crate::api::C_Verify(
                        session,
                        digest.as_mut_ptr(),
                        digest.len() as _,
                        signature.as_mut_ptr(),
                        signature_length
                    ),
                    CKR_OK as CK_RV
                );
                // Identical inputs interpreted as pure ML-DSA must reject the signature.
                let mut pure_context = CK_SIGN_ADDITIONAL_CONTEXT {
                    hedgeVariant: CKH_HEDGE_PREFERRED as _,
                    pContext: context.as_mut_ptr(),
                    ulContextLen: context.len() as _,
                };
                let mut pure = CK_MECHANISM {
                    mechanism: CKM_ML_DSA as _,
                    pParameter: (&mut pure_context as *mut CK_SIGN_ADDITIONAL_CONTEXT).cast(),
                    ulParameterLen: std::mem::size_of_val(&pure_context) as _,
                };
                assert_eq!(
                    crate::api::C_VerifyInit(session, &mut pure, public),
                    CKR_OK as CK_RV
                );
                assert_eq!(
                    crate::api::C_Verify(
                        session,
                        digest.as_mut_ptr(),
                        digest.len() as _,
                        signature.as_mut_ptr(),
                        signature_length
                    ),
                    CKR_SIGNATURE_INVALID as CK_RV
                );
            }
        }
    }
}

#[test]
fn virtual_yubihsm_hash_ml_dsa_crosses_the_provider_and_secure_channel() {
    const SLOT: CK_SLOT_ID = 0x484d;
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (slot, _trust) = crate::yubihsm::tests::make_yubihsm_native_hmac_test_slot();
    install_test_slot_with_backend(SLOT, slot);
    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as _,
            std::ptr::null_mut(),
            None,
            &mut session
        ),
        CKR_OK as CK_RV
    );
    let mut pin = b"0001password".to_vec();
    assert_eq!(
        crate::api::C_Login(session, CKU_USER as _, pin.as_mut_ptr(), pin.len() as _),
        CKR_OK as CK_RV
    );
    let mut set = CKP_ML_DSA_87 as CK_ULONG;
    let mut yes = CK_TRUE as CK_BBOOL;
    let mut public_template = [
        scalar_attribute(CKA_PARAMETER_SET as _, &mut set),
        scalar_attribute(CKA_VERIFY as _, &mut yes),
    ];
    let mut private_template = [
        scalar_attribute(CKA_TOKEN as _, &mut yes),
        scalar_attribute(CKA_SIGN as _, &mut yes),
    ];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ML_DSA_KEY_PAIR_GEN as _,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let (mut public, mut private) = (
        CK_INVALID_HANDLE as CK_OBJECT_HANDLE,
        CK_INVALID_HANDLE as CK_OBJECT_HANDLE,
    );
    assert_eq!(
        crate::api::C_GenerateKeyPair(
            session,
            &mut mechanism,
            public_template.as_mut_ptr(),
            public_template.len() as _,
            private_template.as_mut_ptr(),
            private_template.len() as _,
            &mut public,
            &mut private
        ),
        CKR_OK as CK_RV
    );
    assert_hash_ml_dsa_roundtrip(session, public, private);
    assert_module_hash_ml_dsa_roundtrip(session, public, private);
    finalize_for_test();
}

fn sign_ml_dsa_test_input(
    session: CK_SESSION_HANDLE,
    private: CK_OBJECT_HANDLE,
    mechanism: &mut CK_MECHANISM,
    input: &[u8],
    multipart: bool,
) -> Vec<u8> {
    assert_eq!(
        crate::api::C_SignInit(session, mechanism, private),
        CKR_OK as CK_RV
    );
    let mut size = 0;
    if multipart {
        for part in input.chunks(7) {
            assert_eq!(
                crate::api::C_SignUpdate(session, part.as_ptr().cast_mut(), part.len() as _),
                CKR_OK as CK_RV
            );
        }
        crate::with_session_context(session, |context| {
            let operation = context
                .sessions
                .get(&session)
                .unwrap()
                .sign_operation
                .as_ref()
                .unwrap();
            assert!(operation.buffer.is_empty());
            assert!(operation.prehash_state.is_some());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            crate::api::C_SignFinal(session, std::ptr::null_mut(), &mut size),
            CKR_OK as CK_RV
        );
    } else {
        assert_eq!(
            crate::api::C_Sign(
                session,
                input.as_ptr().cast_mut(),
                input.len() as _,
                std::ptr::null_mut(),
                &mut size
            ),
            CKR_OK as CK_RV
        );
    }
    let mut signature = vec![0; size as usize];
    if multipart {
        let mut short_size = 1;
        assert_eq!(
            crate::api::C_SignFinal(session, signature.as_mut_ptr(), &mut short_size),
            CKR_BUFFER_TOO_SMALL as CK_RV
        );
        assert_eq!(short_size, size);
        assert_eq!(
            crate::api::C_SignFinal(session, signature.as_mut_ptr(), &mut size),
            CKR_OK as CK_RV
        );
    } else {
        assert_eq!(
            crate::api::C_Sign(
                session,
                input.as_ptr().cast_mut(),
                input.len() as _,
                signature.as_mut_ptr(),
                &mut size
            ),
            CKR_OK as CK_RV
        );
    }
    signature
}

pub(super) fn assert_module_hash_ml_dsa_roundtrip(
    session: CK_SESSION_HANDLE,
    public: CK_OBJECT_HANDLE,
    private: CK_OBJECT_HANDLE,
) {
    use software_key_core::post_quantum::{MlDsaParameterSet, MlDsaPrehash, verify_ml_dsa_prehash};
    let mut attribute = CK_ATTRIBUTE {
        type_: CKA_VALUE as _,
        pValue: std::ptr::null_mut(),
        ulValueLen: 0,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(session, public, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    let mut public_key = vec![0; attribute.ulValueLen as usize];
    attribute.pValue = public_key.as_mut_ptr().cast();
    assert_eq!(
        crate::api::C_GetAttributeValue(session, public, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    let parameter_set = match public_key.len() {
        1312 => MlDsaParameterSet::MlDsa44,
        1952 => MlDsaParameterSet::MlDsa65,
        2592 => MlDsaParameterSet::MlDsa87,
        _ => panic!("unexpected public-key length"),
    };
    for (mechanism_type, id, generic_hash) in [
        (CKM_HASH_ML_DSA_SHA224, 4, Some(CKM_SHA224)),
        (CKM_HASH_ML_DSA_SHA256, 1, Some(CKM_SHA256)),
        (CKM_HASH_ML_DSA_SHA384, 2, Some(CKM_SHA384)),
        (CKM_HASH_ML_DSA_SHA512, 3, Some(CKM_SHA512)),
        (CKM_HASH_ML_DSA_SHA3_224, 7, Some(CKM_SHA3_224)),
        (CKM_HASH_ML_DSA_SHA3_256, 8, Some(CKM_SHA3_256)),
        (CKM_HASH_ML_DSA_SHA3_384, 9, Some(CKM_SHA3_384)),
        (CKM_HASH_ML_DSA_SHA3_512, 10, Some(CKM_SHA3_512)),
        (CKM_HASH_ML_DSA_SHAKE128, 11, None),
        (CKM_HASH_ML_DSA_SHAKE256, 12, None),
    ] {
        let hash = MlDsaPrehash::from_id(id).unwrap();
        for context_length in [0, 255] {
            for hedge in [
                CKH_DETERMINISTIC_REQUIRED,
                CKH_HEDGE_REQUIRED,
                CKH_HEDGE_PREFERRED,
            ] {
                let mut context = vec![0x61; context_length];
                let mut additional = CK_SIGN_ADDITIONAL_CONTEXT {
                    hedgeVariant: hedge as _,
                    pContext: context.as_mut_ptr(),
                    ulContextLen: context.len() as _,
                };
                let mut mechanism = CK_MECHANISM {
                    mechanism: mechanism_type as _,
                    pParameter: (&mut additional as *mut CK_SIGN_ADDITIONAL_CONTEXT).cast(),
                    ulParameterLen: std::mem::size_of_val(&additional) as _,
                };
                for message in [
                    &b""[..],
                    &b"a message whose length differs from every supported digest length"[..],
                ] {
                    let mut signature =
                        sign_ml_dsa_test_input(session, private, &mut mechanism, message, false);
                    let mut multipart =
                        sign_ml_dsa_test_input(session, private, &mut mechanism, message, true);
                    if hedge == CKH_DETERMINISTIC_REQUIRED {
                        assert_eq!(signature, multipart);
                    }
                    let digest = hash.digest(message);
                    for result in [&signature, &multipart] {
                        verify_ml_dsa_prehash(
                            parameter_set,
                            &public_key,
                            &digest,
                            &context,
                            result,
                            hash,
                        )
                        .unwrap();
                    }
                    assert_eq!(
                        crate::api::C_VerifyInit(session, &mut mechanism, public),
                        CKR_OK as CK_RV
                    );
                    assert_eq!(
                        crate::api::C_Verify(
                            session,
                            message.as_ptr().cast_mut(),
                            message.len() as _,
                            signature.as_mut_ptr(),
                            signature.len() as _
                        ),
                        CKR_OK as CK_RV
                    );
                    assert_eq!(
                        crate::api::C_VerifyInit(session, &mut mechanism, public),
                        CKR_OK as CK_RV
                    );
                    for part in message.chunks(11) {
                        assert_eq!(
                            crate::api::C_VerifyUpdate(
                                session,
                                part.as_ptr().cast_mut(),
                                part.len() as _
                            ),
                            CKR_OK as CK_RV
                        );
                    }
                    assert_eq!(
                        crate::api::C_VerifyFinal(
                            session,
                            multipart.as_mut_ptr(),
                            multipart.len() as _
                        ),
                        CKR_OK as CK_RV
                    );
                    if let Some(generic_hash) = generic_hash {
                        let mut generic_params = CK_HASH_SIGN_ADDITIONAL_CONTEXT {
                            hedgeVariant: hedge as _,
                            pContext: context.as_mut_ptr(),
                            ulContextLen: context.len() as _,
                            hash: generic_hash as _,
                        };
                        let mut generic = CK_MECHANISM {
                            mechanism: CKM_HASH_ML_DSA as _,
                            pParameter: (&mut generic_params
                                as *mut CK_HASH_SIGN_ADDITIONAL_CONTEXT)
                                .cast(),
                            ulParameterLen: std::mem::size_of_val(&generic_params) as _,
                        };
                        let generic_signature =
                            sign_ml_dsa_test_input(session, private, &mut generic, &digest, false);
                        verify_ml_dsa_prehash(
                            parameter_set,
                            &public_key,
                            &digest,
                            &context,
                            &generic_signature,
                            hash,
                        )
                        .unwrap();
                        if hedge == CKH_DETERMINISTIC_REQUIRED {
                            assert_eq!(signature, generic_signature);
                        }
                    }
                }
            }
        }
        // Optional parameters default to an empty context and preferred hedging.
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type as _,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut signature = sign_ml_dsa_test_input(session, private, &mut mechanism, b"abc", false);
        assert_eq!(
            crate::api::C_VerifyInit(session, &mut mechanism, public),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Verify(
                session,
                b"abc".as_ptr().cast_mut(),
                3,
                signature.as_mut_ptr(),
                signature.len() as _
            ),
            CKR_OK as CK_RV
        );
    }
}

#[test]
fn software_module_hash_ml_dsa_supports_all_hashes_and_multipart() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    for set in [CKP_ML_DSA_44, CKP_ML_DSA_65, CKP_ML_DSA_87] {
        let mut parameter_set = crate::ulong_attribute(set as CK_ULONG);
        let (public, private) = generate_software_key_pair(
            TEST_SESSION_HANDLE,
            CKM_ML_DSA_KEY_PAIR_GEN as _,
            Some(&mut parameter_set),
        );
        assert_module_hash_ml_dsa_roundtrip(TEST_SESSION_HANDLE, public, private);
    }
    finalize_for_test();
}

#[test]
fn yubihsm_public_defaults_and_overrides_do_not_grant_private_capabilities() {
    let mut bits = 2048 as CK_ULONG;
    let mut no = CK_FALSE as CK_BBOOL;
    let mut yes = CK_TRUE as CK_BBOOL;
    let mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN as _,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut template = vec![scalar_attribute(CKA_MODULUS_BITS as _, &mut bits)];
    let (_, public, command) =
        crate::yubihsm_generate_key_pair_command(&mechanism, &template, &[]).unwrap();
    assert!(public.verify && public.encrypt);
    // Native parameters end with the eight capability bytes and algorithm byte.
    let end = command.data().len() - 1;
    assert_eq!(&command.data()[end - 8..end], &[0; 8]);
    template.push(scalar_attribute(CKA_VERIFY as _, &mut no));
    let (_, public, command) =
        crate::yubihsm_generate_key_pair_command(&mechanism, &template, &[]).unwrap();
    assert!(!public.verify && public.encrypt);
    assert_eq!(&command.data()[end - 8..end], &[0; 8]);
    template.push(scalar_attribute(CKA_SIGN as _, &mut yes));
    assert_eq!(
        CK_RV::from(
            crate::yubihsm_generate_key_pair_command(&mechanism, &template, &[]).unwrap_err()
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );
}
