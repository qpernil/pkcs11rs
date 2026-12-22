use super::*;

#[test]
fn per_slot_software_filter_preserves_native_details_and_removes_unselected_mechanisms() {
    let mut slot = test_slot(true);
    slot.mechanisms = vec![crate::MechanismDetails {
        type_: CKM_ECDSA as CK_MECHANISM_TYPE,
        min_key_size: 256,
        max_key_size: 384,
        flags: (CKF_HW | CKF_SIGN) as CK_FLAGS,
    }];
    slot.software_allowlist = Some(vec![CKM_AES_ECB as CK_MECHANISM_TYPE]);
    let mechanisms = crate::Slot::mechanisms(&slot);
    assert_eq!(mechanisms.len(), 2);
    let native = &mechanisms[0];
    assert_eq!((native.min_key_size, native.max_key_size), (256, 384));
    assert_eq!(native.flags, (CKF_HW | CKF_SIGN) as CK_FLAGS);
    let software = &mechanisms[1];
    assert_eq!(software.type_, CKM_AES_ECB as CK_MECHANISM_TYPE);
    assert_eq!(software.flags, (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS);
    slot.software_allowlist = Some(Vec::new());
    assert_eq!(crate::Slot::mechanisms(&slot).len(), 1);
    slot.software_allowlist = None;
    let maximum = crate::Slot::mechanisms(&slot);
    let types = maximum
        .iter()
        .map(|mechanism| mechanism.type_)
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(types.len(), maximum.len());
    assert!(types.contains(&(CKM_SHA256 as CK_MECHANISM_TYPE)));
}

#[test]
fn software_capabilities_expand_ranges_and_preserve_hardware_capability() {
    let mut slot = test_slot(true);
    slot.stores_software_token_keys = true;
    slot.mechanisms = vec![crate::MechanismDetails {
        type_: CKM_ECDSA as CK_MECHANISM_TYPE,
        min_key_size: 256,
        max_key_size: 384,
        flags: (CKF_HW | CKF_VERIFY) as CK_FLAGS,
    }];

    let mechanisms = crate::Slot::mechanisms(&slot);
    let ecdsa = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_ECDSA as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((ecdsa.min_key_size, ecdsa.max_key_size), (224, 521));
    assert_ne!(ecdsa.flags & CKF_HW as CK_FLAGS, 0);
    assert_ne!(ecdsa.flags & CKF_SIGN as CK_FLAGS, 0);
    assert_ne!(ecdsa.flags & CKF_VERIFY as CK_FLAGS, 0);

    let eddsa = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_EDDSA as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(eddsa.flags & CKF_HW as CK_FLAGS, 0);
    assert_ne!(eddsa.flags & CKF_SIGN as CK_FLAGS, 0);
    assert_ne!(eddsa.flags & CKF_VERIFY as CK_FLAGS, 0);
}

#[test]
fn composition_overlay_only_extends_backend_linked_mechanisms() {
    let mut slot = test_slot(true);
    slot.software_scope = crate::SoftwareMechanismScope::Composition;
    slot.mechanisms = vec![
        crate::MechanismDetails {
            type_: CKM_ECDSA as CK_MECHANISM_TYPE,
            min_key_size: 256,
            max_key_size: 384,
            flags: (CKF_HW | CKF_SIGN) as CK_FLAGS,
        },
        crate::MechanismDetails {
            type_: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
            min_key_size: 2048,
            max_key_size: 4096,
            flags: (CKF_HW | CKF_DECRYPT) as CK_FLAGS,
        },
        crate::MechanismDetails {
            type_: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            min_key_size: 256,
            max_key_size: 384,
            flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
        },
    ];

    let mechanisms = crate::Slot::mechanisms(&slot);
    let ecdsa = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_ECDSA as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((ecdsa.min_key_size, ecdsa.max_key_size), (256, 384));
    assert_eq!(
        ecdsa.flags,
        (CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_EC_F_P | CKF_EC_NAMEDCURVE) as CK_FLAGS
    );
    let rsa_pkcs = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_RSA_PKCS as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(
        rsa_pkcs.flags & (CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
    );
    let hashed_ecdsa = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(
        hashed_ecdsa.flags & (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );
    let prefixed_ecdh = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE)
        .unwrap();
    assert_eq!(
        prefixed_ecdh.flags & (CKF_HW | CKF_DERIVE) as CK_FLAGS,
        (CKF_HW | CKF_DERIVE) as CK_FLAGS
    );
    let hkdf = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_HKDF_DERIVE as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(hkdf.flags & CKF_HW as CK_FLAGS, 0);
    for absent in [
        CKM_RSA_X_509 as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        CKM_PKCS5_PBKD2 as CK_MECHANISM_TYPE,
    ] {
        assert!(!mechanisms.iter().any(|mechanism| mechanism.type_ == absent));
    }
    for composed in [
        crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
        CKM_HKDF_DERIVE as CK_MECHANISM_TYPE,
        CKM_AES_GCM as CK_MECHANISM_TYPE,
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
        CKM_SHA256 as CK_MECHANISM_TYPE,
    ] {
        assert!(
            mechanisms
                .iter()
                .any(|mechanism| mechanism.type_ == composed)
        );
    }
    assert!(
        mechanisms
            .iter()
            .any(|mechanism| mechanism.type_ == crate::CKM_PKCS11RS_PROJECT_PUBLIC_KEY)
    );
}

#[test]
fn composition_overlay_adds_keyless_digests_without_a_secret_producer() {
    let mut slot = test_slot(true);
    slot.software_scope = crate::SoftwareMechanismScope::Composition;
    slot.mechanisms = vec![crate::MechanismDetails {
        type_: crate::CKM_PKCS11RS_FIDO_ASSERTION,
        min_key_size: 256,
        max_key_size: 256,
        flags: (CKF_HW | CKF_SIGN) as CK_FLAGS,
    }];

    let mechanisms = crate::Slot::mechanisms(&slot);
    for digest in crate::SOFTWARE_DIGEST_MECHANISMS {
        let advertised = mechanisms
            .iter()
            .find(|mechanism| mechanism.type_ == digest.type_)
            .unwrap();
        assert_eq!(advertised.flags, CKF_DIGEST as CK_FLAGS);
    }
    for keyed in [
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
        CKM_AES_GCM as CK_MECHANISM_TYPE,
        CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        CKM_PKCS5_PBKD2 as CK_MECHANISM_TYPE,
    ] {
        assert!(!mechanisms.iter().any(|mechanism| mechanism.type_ == keyed));
    }
}

#[test]
fn hardware_composite_signing_matches_advertisement_in_both_directions() {
    #[derive(Clone, Copy)]
    enum Backend {
        Piv,
        OpenPgp,
        YubiHsm,
    }

    fn token_object(
        slot_id: CK_SLOT_ID,
        unique_id: &str,
        class: CK_OBJECT_CLASS,
        key_type: CK_KEY_TYPE,
        material: crate::KeyMaterial,
        public_key: Option<crate::PublicKeyMaterial>,
    ) -> crate::TokenObject {
        crate::TokenObject {
            slot_id: Some(slot_id),
            unique_id: unique_id.to_owned(),
            class,
            key_type,
            label: unique_id.to_owned(),
            id: unique_id.as_bytes().to_vec(),
            token: true,
            private: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            encrypt: false,
            decrypt: false,
            sign: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            verify: class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            derive: false,
            wrap: false,
            unwrap: false,
            encapsulate: false,
            decapsulate: false,
            sensitive: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            extractable: class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            always_sensitive: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            never_extractable: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            local: true,
            key_gen_mechanism: None,
            allowed_mechanisms: None,
            wrap_with_trusted: false,
            policy_templates: crate::KeyPolicyTemplates::default(),
            creator_session: None,
            public_key,
            rp_id: None,
            material,
        }
    }

    fn exercise_backend(
        slot_id: CK_SLOT_ID,
        session_handle: CK_SESSION_HANDLE,
        backend: Backend,
        expected: &[CK_MECHANISM_TYPE],
    ) {
        let rsa = crate::certificate_builder::rsa_key();
        let rsa_public = rsa.to_public_key();
        let ec = crate::certificate_builder::p256_key();
        let ec_public = crate::PublicKeyMaterial::Ec {
            parameters: crate::piv_ec_parameters(crate::piv::Algorithm::EccP256)
                .unwrap()
                .to_vec(),
            public_key: crate::certificate_builder::p256_public_point(ec.verifying_key())[1..]
                .to_vec(),
        };
        let additional = expected
            .iter()
            .map(|mechanism| (*mechanism, (CKF_SIGN | CKF_VERIFY) as CK_FLAGS))
            .collect::<Vec<_>>();
        install_test_slot_with_backend(
            slot_id,
            Box::new(test_slot_with_mechanisms(true, &additional)),
        );

        let (rsa_material, ec_material) = match backend {
            Backend::Piv => (
                crate::KeyMaterial::PivPrivate {
                    slot: crate::piv::Slot::Signature,
                    algorithm: crate::piv::Algorithm::Rsa2048,
                    pin_policy: 0,
                    touch_policy: 0,
                },
                crate::KeyMaterial::PivPrivate {
                    slot: crate::piv::Slot::Authentication,
                    algorithm: crate::piv::Algorithm::EccP256,
                    pin_policy: 0,
                    touch_policy: 0,
                },
            ),
            Backend::OpenPgp => (
                crate::KeyMaterial::OpenPgpPrivate {
                    key_ref: crate::OpenPgpKeyRef::Signature,
                    algorithm: crate::OpenPgpAlgorithm::Rsa { bits: 2048 },
                    pin_policy: crate::openpgp::PW1_MULTIPLE_SIGNATURES,
                    touch_policy: 0,
                },
                crate::KeyMaterial::OpenPgpPrivate {
                    key_ref: crate::OpenPgpKeyRef::Authentication,
                    algorithm: crate::OpenPgpAlgorithm::Ecdsa(crate::openpgp::Curve::P256),
                    pin_policy: crate::openpgp::PW1_MULTIPLE_SIGNATURES,
                    touch_policy: 0,
                },
            ),
            Backend::YubiHsm => (
                crate::KeyMaterial::YubiHsm {
                    id: 1,
                    object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
                    algorithm: crate::YUBIHSM_ALGO_RSA_2048,
                    length: 256,
                    domains: 0xffff,
                    capabilities: crate::yubihsm_capabilities(&[0x05, 0x06]),
                    delegated_capabilities: [0; 8],
                    public_key: rsa_public.n().to_be_bytes_trimmed_vartime().into_vec(),
                    value: std::rc::Rc::new(std::cell::RefCell::new(None)),
                },
                crate::KeyMaterial::YubiHsm {
                    id: 2,
                    object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
                    algorithm: crate::YUBIHSM_ALGO_EC_P256,
                    length: 32,
                    domains: 0xffff,
                    capabilities: crate::yubihsm_capabilities(&[0x07]),
                    delegated_capabilities: [0; 8],
                    public_key: match &ec_public {
                        crate::PublicKeyMaterial::Ec { public_key, .. } => public_key.clone(),
                        _ => unreachable!(),
                    },
                    value: std::rc::Rc::new(std::cell::RefCell::new(None)),
                },
            ),
        };

        let rsa_public_material = crate::PublicKeyMaterial::Rsa(rsa_public);
        let child = test_slot_context(slot_id);
        {
            let mut context = child.lock().unwrap();
            context.sessions.insert(
                session_handle,
                crate::SessionContext::new(Box::new(CompositeHardwareSigningSession {
                    slot_id,
                    rsa,
                    ec,
                })),
            );
            context.login_role = Some(crate::LoginRole::User);
            context.memory_objects.insert(
                100,
                token_object(
                    slot_id,
                    "rsa-private",
                    CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                    CKK_RSA as CK_KEY_TYPE,
                    rsa_material,
                    Some(rsa_public_material.clone()),
                ),
            );
            context.memory_objects.insert(
                101,
                token_object(
                    slot_id,
                    "rsa-public",
                    CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                    CKK_RSA as CK_KEY_TYPE,
                    crate::KeyMaterial::Public(rsa_public_material.clone()),
                    None,
                ),
            );
            context.memory_objects.insert(
                102,
                token_object(
                    slot_id,
                    "ec-private",
                    CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                    CKK_EC as CK_KEY_TYPE,
                    ec_material,
                    Some(ec_public.clone()),
                ),
            );
            context.memory_objects.insert(
                103,
                token_object(
                    slot_id,
                    "ec-public",
                    CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                    CKK_EC as CK_KEY_TYPE,
                    crate::KeyMaterial::Public(ec_public),
                    None,
                ),
            );
        }
        crate::register_session_slot(session_handle, slot_id).unwrap();

        let candidates = crate::HASHED_RSA_PKCS_MECHANISMS
            .into_iter()
            .chain(crate::HASHED_RSA_PSS_MECHANISMS)
            .chain(crate::HASHED_ECDSA_MECHANISMS);
        for mechanism_type in candidates {
            let (private, public) = if crate::HASHED_ECDSA_MECHANISMS.contains(&mechanism_type) {
                (102, 103)
            } else {
                (100, 101)
            };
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
            let init = crate::api::C_SignInit(session_handle, &mut mechanism, private);
            if !expected.contains(&mechanism_type) {
                assert_eq!(init, CKR_MECHANISM_INVALID as CK_RV);
                continue;
            }
            assert_eq!(init, CKR_OK as CK_RV);
            let mut message = b"hardware composite contract".to_vec();
            let mut signature_length = 0;
            assert_eq!(
                crate::api::C_Sign(
                    session_handle,
                    message.as_mut_ptr(),
                    message.len() as CK_ULONG,
                    std::ptr::null_mut(),
                    &mut signature_length,
                ),
                CKR_OK as CK_RV
            );
            let mut signature = vec![0; signature_length as usize];
            assert_eq!(
                crate::api::C_Sign(
                    session_handle,
                    message.as_mut_ptr(),
                    message.len() as CK_ULONG,
                    signature.as_mut_ptr(),
                    &mut signature_length,
                ),
                CKR_OK as CK_RV
            );
            assert_eq!(
                crate::api::C_VerifyInit(session_handle, &mut mechanism, public),
                CKR_OK as CK_RV
            );
            let verify = crate::api::C_Verify(
                session_handle,
                message.as_mut_ptr(),
                message.len() as CK_ULONG,
                signature.as_mut_ptr(),
                signature_length,
            );
            assert_eq!(
                verify, CKR_OK as CK_RV,
                "verification failed for composite mechanism {mechanism_type:#x}"
            );
        }
    }

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    let piv = crate::HASHED_RSA_PKCS_MECHANISMS
        .into_iter()
        .chain(crate::HASHED_RSA_PSS_MECHANISMS)
        .chain(crate::HASHED_ECDSA_MECHANISMS)
        .collect::<Vec<_>>();
    exercise_backend(91, 901, Backend::Piv, &piv);

    let openpgp = [
        CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA384_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA512_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA384 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA512 as CK_MECHANISM_TYPE,
    ];
    exercise_backend(92, 902, Backend::OpenPgp, &openpgp);

    let yubihsm = [
        CKM_SHA1_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA384_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA512_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA1_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA256_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA384_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA512_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA1 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA384 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA512 as CK_MECHANISM_TYPE,
    ];
    exercise_backend(93, 903, Backend::YubiHsm, &yubihsm);

    install_test_slot_with_backend(94, Box::new(test_slot_with_mechanisms(true, &[])));
    install_test_session(94, 904);
    for mechanism_type in crate::HASHED_RSA_PKCS_MECHANISMS
        .into_iter()
        .chain(crate::HASHED_RSA_PSS_MECHANISMS)
        .chain(crate::HASHED_ECDSA_MECHANISMS)
    {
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
            crate::api::C_SignInit(904, &mut mechanism, CK_INVALID_HANDLE as CK_OBJECT_HANDLE,),
            CKR_KEY_HANDLE_INVALID as CK_RV
        );
    }
    finalize_for_test();
}
