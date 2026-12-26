use super::*;

#[test]
fn piv_ec_objects_expose_named_curve_and_der_encoded_point() {
    let object = crate::TokenObject {
        slot_id: Some(TEST_SLOT_ID),
        unique_id: "piv-9c-public".to_owned(),
        class: CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
        key_type: CKK_EC as CK_KEY_TYPE,
        label: "PIV slot 9C".to_owned(),
        id: vec![2],
        token: true,
        private: false,
        encrypt: false,
        decrypt: false,
        sign: false,
        verify: true,
        derive: false,
        wrap: false,
        unwrap: false,
        encapsulate: false,
        decapsulate: false,
        sensitive: false,
        extractable: true,
        always_sensitive: false,
        never_extractable: false,
        local: true,
        key_gen_mechanism: Some(CK_UNAVAILABLE_INFORMATION as CK_MECHANISM_TYPE),
        allowed_mechanisms: None,
        wrap_with_trusted: false,
        policy_templates: crate::KeyPolicyTemplates::default(),
        creator_session: None,
        public_key: None,
        rp_id: None,
        material: crate::KeyMaterial::Public(crate::PublicKeyMaterial::Ec {
            parameters: crate::piv_ec_parameters(crate::piv::Algorithm::EccP256)
                .expect("P-256 parameters")
                .to_vec(),
            public_key: vec![0x11; 64],
        }),
    };
    assert_eq!(
        object.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
        Some(vec![
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
        ])
    );
    let point = object
        .attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE)
        .unwrap();
    assert_eq!(point[0], 0x04);
    assert_eq!(point[1], 65);
    assert_eq!(point[2], 0x04);
    assert_eq!(point.len(), 67);
}

#[test]
fn piv_edwards_and_montgomery_parameters_match_ykcs11() {
    assert_eq!(
        crate::piv_ec_parameters(crate::piv::Algorithm::Ed25519),
        Some(
            [
                0x13, 0x0c, 0x65, 0x64, 0x77, 0x61, 0x72, 0x64, 0x73, 0x32, 0x35, 0x35, 0x31, 0x39,
            ]
            .as_slice()
        )
    );
    assert_eq!(
        crate::piv_ec_parameters(crate::piv::Algorithm::X25519),
        Some(
            [
                0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39
            ]
            .as_slice()
        )
    );
    assert_eq!(
        crate::piv_effective_pin_policy(crate::piv::Slot::CardAuthentication, 0),
        1
    );
    assert_eq!(
        crate::piv_effective_pin_policy(crate::piv::Slot::Signature, 0),
        3
    );
    for slot in crate::piv::Slot::all() {
        assert!(!crate::piv_policy_requires_login(*slot, 1));
        assert!(crate::piv_policy_requires_login(*slot, 2));
    }
}

#[derive(Debug)]
struct SecurityStatusConnector {
    login: std::cell::Cell<crate::CcidLoginState>,
}

impl crate::Connector for SecurityStatusConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn manufacturer(&self) -> &str {
        "Test"
    }

    fn product(&self) -> &str {
        "PIV security-status connector"
    }

    fn major(&self) -> u8 {
        5
    }

    fn minor(&self) -> u8 {
        7
    }

    fn is_present(&self) -> bool {
        true
    }

    fn buffer_size(&self) -> usize {
        256
    }

    fn ccid_login_state(&self) -> Option<crate::CcidLoginState> {
        Some(self.login.get())
    }

    fn set_ccid_login_state(&self, state: crate::CcidLoginState) -> Result<(), crate::Error> {
        self.login.set(state);
        Ok(())
    }

    fn transmit<'a>(
        &self,
        _send_buffer: &[u8],
        receive_buffer: &'a mut [u8],
        _timeout: std::time::Duration,
    ) -> Result<&'a [u8], crate::Error> {
        receive_buffer[..2].copy_from_slice(&[0x69, 0x82]);
        Ok(&receive_buffer[..2])
    }
}

#[test]
fn piv_management_authentication_failure_clears_the_selected_applet_guard() {
    let connector = std::rc::Rc::new(SecurityStatusConnector {
        login: std::cell::Cell::new(crate::CcidLoginState::Public),
    });
    let mut piv = crate::PivSlot {
        connector: connector.clone(),
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: crate::piv::PIV_AID.to_vec(),
        slot_description: None,
        version: crate::piv::Version {
            major: 5,
            minor: 7,
            patch: 0,
        },
        serial: String::from("TEST0001"),
        keys: Vec::new(),
        certificates: Vec::new(),
        data_objects: Vec::new(),
    };

    crate::Slot::set_login_role(&piv, Some(crate::LoginRole::So)).unwrap();
    assert_eq!(connector.login.get(), crate::CcidLoginState::So);
    assert!(crate::Slot::login_is_active(&piv));

    let error = crate::Slot::piv_generate_key_pair(
        &mut piv,
        crate::piv::Slot::Retired1,
        crate::piv::Algorithm::EccP256,
        2,
        1,
    )
    .unwrap_err();
    assert_eq!(CK_RV::from(error), CKR_USER_NOT_LOGGED_IN as CK_RV);
    assert_eq!(connector.login.get(), crate::CcidLoginState::Public);
    assert!(!crate::Slot::login_is_active(&piv));
}

#[test]
fn piv_and_openpgp_mechanisms_keep_native_ranges_without_unrelated_software_keys() {
    let connector: std::rc::Rc<dyn crate::Connector> = std::rc::Rc::new(FailingConnector);
    let piv = crate::PivSlot {
        connector: connector.clone(),
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: crate::piv::PIV_AID.to_vec(),
        slot_description: None,
        version: crate::piv::Version {
            major: 5,
            minor: 7,
            patch: 0,
        },
        serial: String::from("TEST0001"),
        keys: Vec::new(),
        certificates: Vec::new(),
        data_objects: Vec::new(),
    };
    let mechanism = |mechanisms: std::borrow::Cow<'_, [crate::MechanismDetails]>,
                     type_: CK_MECHANISM_TYPE| {
        mechanisms
            .iter()
            .copied()
            .find(|mechanism| mechanism.type_ == type_)
            .unwrap()
    };
    let piv_eddsa = mechanism(
        crate::Slot::mechanisms(&piv),
        CKM_EDDSA as CK_MECHANISM_TYPE,
    );
    assert_eq!((piv_eddsa.min_key_size, piv_eddsa.max_key_size), (255, 255));
    let piv_ecdh = mechanism(
        crate::Slot::mechanisms(&piv),
        CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
    );
    assert_eq!((piv_ecdh.min_key_size, piv_ecdh.max_key_size), (255, 384));
    assert_ne!(piv_eddsa.flags & CKF_HW as CK_FLAGS, 0);
    assert!(
        !crate::Slot::mechanisms(&piv)
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_ML_DSA as CK_MECHANISM_TYPE)
    );

    let openpgp = crate::OpenPgpSlot {
        connector,
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: Vec::new(),
        authenticated: std::rc::Rc::new(std::cell::Cell::new(false)),
        version: (0, 0),
        serial: String::from("TEST0001"),
        pin_min: 6,
        pin_max: 127,
        admin_pin_min: 8,
        admin_pin_max: 127,
        kdf: None,
        keys: vec![crate::openpgp::KeyInfo {
            key_ref: crate::openpgp::KeyRef::Decipher,
            algorithm: crate::openpgp::Algorithm::Ecdh(crate::openpgp::Curve::X25519),
            public_key: crate::openpgp::PublicKey::Raw {
                curve: crate::openpgp::Curve::X25519,
                key: vec![0; 32],
            },
            pin_policy: 0,
            touch_policy: 1,
            local: true,
        }],
        certificates: Vec::new(),
        data_objects: Vec::new(),
    };
    let openpgp_eddsa = mechanism(
        crate::Slot::mechanisms(&openpgp),
        CKM_EDDSA as CK_MECHANISM_TYPE,
    );
    assert_eq!(
        (openpgp_eddsa.min_key_size, openpgp_eddsa.max_key_size),
        (255, 255)
    );
    let openpgp_ecdh = mechanism(
        crate::Slot::mechanisms(&openpgp),
        CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
    );
    assert_eq!(
        (openpgp_ecdh.min_key_size, openpgp_ecdh.max_key_size),
        (255, 521)
    );
    assert_ne!(openpgp_ecdh.flags & CKF_HW as CK_FLAGS, 0);
}

#[test]
fn physical_piv_firmware_gates_standalone_pqc_and_excludes_virtual_extensions() {
    let mut piv = crate::PivSlot::new_with_device(
        std::rc::Rc::new(FailingConnector),
        crate::piv::PIV_AID.to_vec(),
        std::sync::Arc::new(crate::device::DeviceContext::test()),
    );
    for (major, minor, patch, supported) in [
        (0, 0, 0, false),
        (5, 9, 9, false),
        (6, 0, 0, true),
        (7, 0, 0, true),
    ] {
        piv.version = crate::piv::Version {
            major,
            minor,
            patch,
        };
        let mechanisms = crate::Slot::mechanisms(&piv);
        let flags = |kind| mechanisms.iter().find(|m| m.type_ == kind).map(|m| m.flags);
        for (kind, operations) in [
            (
                CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
                CKF_GENERATE_KEY_PAIR,
            ),
            (CKM_ML_KEM_KEY_PAIR_GEN as _, CKF_GENERATE_KEY_PAIR),
            (CKM_ML_DSA as _, CKF_SIGN | CKF_VERIFY),
            (CKM_HASH_ML_DSA as _, CKF_SIGN | CKF_VERIFY),
            (CKM_ML_KEM as _, CKF_ENCAPSULATE | CKF_DECAPSULATE),
        ]
        .into_iter()
        .chain(crate::HASH_ML_DSA_MECHANISMS.map(|kind| (kind, CKF_SIGN | CKF_VERIFY)))
        {
            assert_eq!(
                flags(kind),
                supported.then_some((operations | CKF_HW) as CK_FLAGS),
                "firmware {major}, mechanism {kind:#x}"
            );
        }
        for kind in [
            crate::CKM_PKCS11RS_MLKEM768_P256,
            crate::CKM_PKCS11RS_MLKEM768_X25519,
            crate::CKM_PKCS11RS_MLKEM1024_P384,
            crate::CKM_PKCS11RS_MLDSA44_P256,
            crate::CKM_PKCS11RS_MLDSA65_P384,
            crate::CKM_PKCS11RS_MLDSA87_P384,
            crate::CKM_PKCS11RS_MLDSA44_ED25519,
        ] {
            assert_eq!(flags(kind), None);
        }
    }
}

#[test]
fn standard_piv_advertises_hash_ml_dsa_but_rejects_explicit_hedging_at_init() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let mut piv = crate::PivSlot::new_with_device(
        std::rc::Rc::new(SecurityStatusConnector {
            login: std::cell::Cell::new(crate::CcidLoginState::User),
        }),
        crate::piv::PIV_AID.to_vec(),
        std::sync::Arc::new(crate::device::DeviceContext::test()),
    );
    piv.version = crate::piv::Version {
        major: 6,
        minor: 0,
        patch: 0,
    };
    piv.keys.push(crate::PivKey {
        slot: crate::piv::Slot::CardAuthentication,
        algorithm: crate::piv::Algorithm::MlDsa44,
        public_key: crate::PivPublicKey::Raw(vec![0x42; 1312]),
        attestation: std::rc::Rc::new(std::cell::RefCell::new(crate::LazyCache::Unattempted)),
        pin_policy: 1,
        touch_policy: 1,
        origin: crate::piv::ORIGIN_IMPORTED,
    });
    let key = crate::Slot::token_objects(&piv, TEST_SLOT_ID)
        .unwrap()
        .into_iter()
        .find(|key| key.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    let session = crate::Slot::open_session(&mut piv, TEST_SLOT_ID, CKF_SERIAL_SESSION as _);
    install_test_slot_with_backend(TEST_SLOT_ID, Box::new(piv));
    {
        let child = test_slot_context(TEST_SLOT_ID);
        let mut ctx = child.lock().unwrap();
        ctx.sessions
            .insert(TEST_SESSION_HANDLE, crate::SessionContext::new(session));
        ctx.login_role = Some(crate::LoginRole::User);
        ctx.memory_objects.insert(42, key);
    }
    crate::register_session_slot(TEST_SESSION_HANDLE, TEST_SLOT_ID).unwrap();
    let kind = CKM_HASH_ML_DSA_SHA256 as CK_MECHANISM_TYPE;
    let mut info = CK_MECHANISM_INFO {
        ulMinKeySize: 0,
        ulMaxKeySize: 0,
        flags: 0,
    };
    assert_eq!(
        crate::C_GetMechanismInfo(TEST_SLOT_ID, kind, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.flags, (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS);
    for (hedge, result) in [
        (CKH_DETERMINISTIC_REQUIRED, CKR_MECHANISM_PARAM_INVALID),
        (CKH_HEDGE_REQUIRED, CKR_MECHANISM_PARAM_INVALID),
        (CKH_HEDGE_PREFERRED, CKR_OK),
    ] {
        let mut options = CK_SIGN_ADDITIONAL_CONTEXT {
            hedgeVariant: hedge as _,
            pContext: std::ptr::null_mut(),
            ulContextLen: 0,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: kind,
            pParameter: std::ptr::from_mut(&mut options).cast(),
            ulParameterLen: std::mem::size_of_val(&options) as _,
        };
        assert_eq!(
            crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 42),
            result as CK_RV
        );
    }
    finalize_for_test();
}

#[test]
fn virtual_piv_projects_post_quantum_keys_like_yubihsm() {
    let connector: std::rc::Rc<dyn crate::Connector> = std::rc::Rc::new(GadgetConnector);
    let piv = crate::PivSlot {
        connector,
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: crate::piv::PIV_AID.to_vec(),
        slot_description: None,
        version: crate::piv::Version {
            major: 5,
            minor: 8,
            patch: 0,
        },
        serial: String::from("TEST0001"),
        keys: vec![
            crate::PivKey {
                slot: crate::piv::Slot::Signature,
                algorithm: crate::piv::Algorithm::MlDsa44,
                public_key: crate::PivPublicKey::Raw(vec![0x42; 1312]),
                attestation: std::rc::Rc::new(std::cell::RefCell::new(
                    crate::LazyCache::Unattempted,
                )),
                pin_policy: 1,
                touch_policy: 1,
                origin: crate::piv::ORIGIN_GENERATED,
            },
            crate::PivKey {
                slot: crate::piv::Slot::KeyManagement,
                algorithm: crate::piv::Algorithm::MlKem768,
                public_key: crate::PivPublicKey::Raw(vec![0x42; 1184]),
                attestation: std::rc::Rc::new(std::cell::RefCell::new(
                    crate::LazyCache::Unattempted,
                )),
                pin_policy: 1,
                touch_policy: 1,
                origin: crate::piv::ORIGIN_GENERATED,
            },
            crate::PivKey {
                slot: crate::piv::Slot::Authentication,
                algorithm: crate::piv::Algorithm::HybridMlKem768P256,
                public_key: crate::PivPublicKey::Raw(vec![0x42; 1249]),
                attestation: std::rc::Rc::new(std::cell::RefCell::new(
                    crate::LazyCache::Unattempted,
                )),
                pin_policy: 1,
                touch_policy: 1,
                origin: crate::piv::ORIGIN_GENERATED,
            },
        ],
        certificates: Vec::new(),
        data_objects: Vec::new(),
    };
    let mechanisms = crate::Slot::backend_mechanisms(&piv);
    assert!(
        mechanisms
            .iter()
            .any(|m| m.type_ == CKM_ML_DSA as CK_MECHANISM_TYPE
                && m.flags & (CKF_SIGN | CKF_HW) as CK_FLAGS == (CKF_SIGN | CKF_HW) as CK_FLAGS)
    );
    assert!(
        mechanisms
            .iter()
            .any(|m| m.type_ == CKM_ML_KEM as CK_MECHANISM_TYPE
                && m.flags & (CKF_DECAPSULATE | CKF_HW) as CK_FLAGS
                    == (CKF_DECAPSULATE | CKF_HW) as CK_FLAGS)
    );
    assert!(mechanisms.iter().any(|m| {
        m.type_ == crate::CKM_PKCS11RS_MLKEM768_P256
            && m.flags & (CKF_ENCAPSULATE | CKF_DECAPSULATE | CKF_HW) as CK_FLAGS
                == (CKF_ENCAPSULATE | CKF_DECAPSULATE | CKF_HW) as CK_FLAGS
            && (m.min_key_size, m.max_key_size) == (1249, 1249)
    }));
    let objects = crate::Slot::token_objects(&piv, 7).unwrap();
    let dsa = objects
        .iter()
        .find(|object| {
            object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && object.key_type == CKK_ML_DSA as CK_KEY_TYPE
        })
        .unwrap();
    let kem = objects
        .iter()
        .find(|object| {
            object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && object.key_type == CKK_ML_KEM as CK_KEY_TYPE
        })
        .unwrap();
    let hybrid = objects
        .iter()
        .find(|object| {
            object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && object.key_type == crate::CKK_PKCS11RS_MLKEM768_P256
        })
        .unwrap();
    assert!(dsa.sign && !dsa.decapsulate);
    assert!(kem.decapsulate && !kem.sign);
    assert!(hybrid.decapsulate && !hybrid.sign);
    assert_eq!(
        dsa.attribute_value(CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE),
        Some((1 as CK_ULONG).to_ne_bytes().to_vec())
    );
    assert_eq!(
        kem.attribute_value(CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE),
        Some((2 as CK_ULONG).to_ne_bytes().to_vec())
    );
    let kem_public = objects
        .iter()
        .find(|object| {
            object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                && object.key_type == CKK_ML_KEM as CK_KEY_TYPE
        })
        .unwrap();
    assert!(kem_public.encapsulate && !kem_public.decapsulate);
    let hybrid_public = objects
        .iter()
        .find(|object| {
            object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                && object.key_type == crate::CKK_PKCS11RS_MLKEM768_P256
        })
        .unwrap();
    assert!(hybrid_public.encapsulate && !hybrid_public.decapsulate);
    assert_eq!(
        hybrid_public.attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE),
        Some(vec![0x42; 1249])
    );
}

#[test]
fn piv_general_data_objects_expose_pkcs11_data_attributes() {
    let connector: std::rc::Rc<dyn crate::Connector> = std::rc::Rc::new(FailingConnector);
    let piv = crate::PivSlot {
        connector,
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: crate::piv::PIV_AID.to_vec(),
        slot_description: None,
        version: crate::piv::Version {
            major: 5,
            minor: 7,
            patch: 0,
        },
        serial: String::from("TEST0001"),
        keys: Vec::new(),
        certificates: Vec::new(),
        data_objects: vec![
            crate::PivDataObject {
                object_id: 0x5f_c102,
                value: vec![1, 2, 3],
            },
            crate::PivDataObject {
                object_id: 0x5f_ff10,
                value: vec![4, 5, 6],
            },
        ],
    };
    let objects = crate::Slot::token_objects(&piv, 7).unwrap();
    let object = objects
        .iter()
        .find(|object| object.class == CKO_DATA as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        object.attribute_value(CKA_APPLICATION as CK_ATTRIBUTE_TYPE),
        Some(b"PIV".to_vec())
    );
    assert_eq!(
        object.attribute_value(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE),
        Some(vec![
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x07, 0x02, 0x30, 0x00
        ])
    );
    assert_eq!(object.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE), None);
    assert_eq!(
        object.attribute_value(crate::CKA_PKCS11RS_PIV_OBJECT_TAG),
        Some(vec![0x5f, 0xc1, 0x02])
    );
    assert_eq!(
        object.attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE),
        Some(vec![1, 2, 3])
    );
    assert_eq!(
        object.attribute_value(CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );

    let vendor = objects
        .iter()
        .find(|object| {
            matches!(
                object.material,
                crate::KeyMaterial::PivData {
                    object_id: 0x5f_ff10,
                    ..
                }
            )
        })
        .unwrap();
    assert_eq!(vendor.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE), None);
    assert_eq!(
        vendor.attribute_value(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE),
        None
    );
    assert_eq!(
        vendor.attribute_value(crate::CKA_PKCS11RS_PIV_OBJECT_TAG),
        Some(vec![0x5f, 0xff, 0x10])
    );
}

#[cfg(feature = "abi-tests")]
#[test]
fn piv_key_related_objects_expose_class_appropriate_identifiers() {
    let slot = crate::abi_test_piv_slot().unwrap();
    let objects = crate::Slot::token_objects(&slot, 7).unwrap();
    let related = objects
        .iter()
        .filter(|object| object.token && object.id == [2])
        .collect::<Vec<_>>();
    assert_eq!(related.len(), 4);
    for class in [CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_CERTIFICATE, CKO_DATA] {
        assert_eq!(
            related
                .iter()
                .filter(|object| object.class == class as CK_OBJECT_CLASS)
                .count(),
            1
        );
    }
    for class in [CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_CERTIFICATE] {
        let object = related
            .iter()
            .find(|object| object.class == class as CK_OBJECT_CLASS)
            .unwrap();
        assert_eq!(
            object.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE),
            Some(vec![2])
        );
    }

    let certificate = related
        .iter()
        .find(|object| object.class == CKO_CERTIFICATE as CK_OBJECT_CLASS)
        .unwrap();
    let certificate_value = certificate
        .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
        .unwrap();
    assert_eq!(certificate_value.first(), Some(&0x30));

    let data = related
        .iter()
        .find(|object| object.class == CKO_DATA as CK_OBJECT_CLASS)
        .unwrap();
    let raw_value = data
        .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
        .unwrap();
    assert_eq!(data.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE), None);
    assert_eq!(raw_value.first(), Some(&0x70));
    assert_ne!(raw_value, certificate_value);
    assert_eq!(
        data.attribute_value(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE),
        Some(vec![
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x07, 0x02, 0x01, 0x00,
        ])
    );
    assert_eq!(
        crate::piv::decode_certificate_object(&raw_value).unwrap(),
        certificate_value
    );
}

#[cfg(feature = "abi-tests")]
#[test]
fn piv_key_metadata_controls_provenance_policy_and_firmware_mechanisms() {
    let mut slot = crate::abi_test_piv_slot().unwrap();
    let objects = crate::Slot::token_objects(&slot, 7).unwrap();
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        private.attribute_value(CKA_PRIVATE as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );
    assert_eq!(
        private.attribute_value(CKA_LOCAL as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );
    assert_eq!(
        private.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
        Some(
            (CKM_RSA_PKCS_KEY_PAIR_GEN as CK_ULONG)
                .to_ne_bytes()
                .to_vec()
        )
    );
    assert_eq!(
        private.attribute_value(crate::CKA_YUBICO_PIN_POLICY),
        Some((2 as CK_ULONG).to_ne_bytes().to_vec())
    );
    assert_eq!(
        private.attribute_value(crate::CKA_YUBICO_TOUCH_POLICY),
        Some((1 as CK_ULONG).to_ne_bytes().to_vec())
    );

    slot.keys[0].origin = crate::piv::ORIGIN_IMPORTED;
    let imported = crate::Slot::token_objects(&slot, 7)
        .unwrap()
        .into_iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        imported.attribute_value(CKA_LOCAL as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_FALSE as CK_BBOOL])
    );
    assert_eq!(
        imported.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
        Some(
            (CK_UNAVAILABLE_INFORMATION as CK_ULONG)
                .to_ne_bytes()
                .to_vec()
        )
    );

    slot.version = crate::piv::Version {
        major: 5,
        minor: 6,
        patch: 0,
    };
    let mechanisms = crate::Slot::backend_mechanisms(&slot);
    assert!(
        !mechanisms
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_EDDSA as CK_MECHANISM_TYPE)
    );
    let rsa_generation = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(
        (rsa_generation.min_key_size, rsa_generation.max_key_size),
        (1024, 2048)
    );
    // Composition does not introduce an algorithm absent from this firmware or
    // widen a native key-size range.
    let combined = crate::Slot::mechanisms(&slot);
    assert!(
        !combined
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_EDDSA as CK_MECHANISM_TYPE)
    );
    let combined_rsa = combined
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(combined_rsa.type_, rsa_generation.type_);
    assert_eq!(combined_rsa.min_key_size, rsa_generation.min_key_size);
    assert_eq!(combined_rsa.max_key_size, rsa_generation.max_key_size);
    assert_eq!(combined_rsa.flags, rsa_generation.flags);
}

#[test]
fn piv_ecdsa_signatures_are_converted_to_fixed_width_values() {
    let der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
    let signature = crate::piv_ecdsa_signature(&der, 32).unwrap();
    assert_eq!(signature.len(), 64);
    assert_eq!(&signature[31..32], &[1]);
    assert_eq!(&signature[63..64], &[2]);
}
