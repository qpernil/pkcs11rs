use super::*;

#[test]
fn yubihsm_ec_discovery_exposes_named_curve_and_der_encoded_point() {
    let label = "p521-key".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x07]),
        id: 0x1234,
        length: 66,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_EC_P521,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_EC_P521,
        key: vec![0x5a; 132],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
    let public = objects
        .iter()
        .find(|object| {
            object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS && object.label == "p521-key"
        })
        .unwrap();
    assert!(matches!(
        public.material,
        crate::KeyMaterial::YubiHsm {
            object_type: crate::YUBIHSM_PUBLIC_KEY,
            ..
        }
    ));
    assert_eq!(
        public.attribute_value(CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE),
        Some(crate::bool_attribute(true))
    );
    assert_eq!(
        public.attribute_value(CKA_COPYABLE as CK_ATTRIBUTE_TYPE),
        Some(crate::bool_attribute(false))
    );
    assert_eq!(
        public.attribute_value(CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE),
        Some(crate::bool_attribute(true))
    );
    assert_eq!(
        public.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
        Some(vec![0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23])
    );
    let point = public
        .attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE)
        .unwrap();
    assert_eq!(&point[..4], &[0x04, 0x81, 0x85, 0x04]);
    assert_eq!(point.len(), 136);
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        private.attribute_value(CKA_ALWAYS_AUTHENTICATE as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_FALSE as CK_BBOOL])
    );
}

#[test]
fn yubihsm_unknown_algorithms_use_vendor_defined_key_types() {
    let unknown_algorithm = 0xfe;
    let label = "unknown-algo".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x05]),
        id: 0x1234,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: unknown_algorithm,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: unknown_algorithm,
        key: vec![0x5a; 32],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
    let vendor_key_type = CKK_VENDOR_DEFINED as CK_KEY_TYPE + unknown_algorithm as CK_KEY_TYPE;

    assert_eq!(objects.len(), 2);
    for object in &objects {
        assert_eq!(object.key_type, vendor_key_type);
        assert_eq!(
            object.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
            Some(crate::ulong_attribute(
                CK_UNAVAILABLE_INFORMATION as CK_MECHANISM_TYPE,
            ))
        );
        assert!(!object.sign);
        assert!(!object.encrypt);
        assert!(!object.decrypt);
        assert!(!object.verify);
    }
    assert!(
        objects
            .iter()
            .all(|object| object.key_type != CKK_GENERIC_SECRET as CK_KEY_TYPE)
    );
}

#[test]
fn yubihsm_authentication_keys_report_algorithm_types_without_operations() {
    let capabilities =
        crate::yubihsm_capabilities(&[0x05, 0x09, 0x0b, 0x10, 0x16, 0x32, 0x33, 0x34, 0x35]);
    let delegated_capabilities = crate::yubihsm_capabilities(&[0x04, 0x32]);
    for (algorithm, length, class, key_type) in [
        (
            crate::YUBIHSM_ALGO_AES128_YUBICO_AUTHENTICATION,
            32,
            CKO_SECRET_KEY as CK_OBJECT_CLASS,
            crate::CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_SYMMETRIC,
        ),
        (
            crate::YUBIHSM_ALGO_EC_P256_YUBICO_AUTHENTICATION,
            64,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            crate::CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_ASYMMETRIC,
        ),
    ] {
        let label = "session-auth".to_owned();
        let info = crate::yubihsm::ObjectInfo {
            capabilities,
            id: 1,
            length,
            domains: 0x0003,
            object_type: crate::YUBIHSM_AUTHENTICATION_KEY,
            algorithm,
            sequence: 1,
            origin: 1,
            label,
            delegated_capabilities,
        };

        let objects = crate::yubihsm_token_objects(99, info, None).unwrap();
        assert_eq!(objects.len(), 1);
        let object = &objects[0];
        assert_eq!(object.class, class);
        assert_eq!(object.key_type, key_type);
        assert_eq!(
            object.attribute_value(CKA_KEY_TYPE as _),
            Some(crate::ulong_attribute(key_type))
        );
        assert!(!object.encrypt);
        assert!(!object.decrypt);
        assert!(!object.sign);
        assert!(!object.verify);
        assert!(!object.derive);
        if class == CKO_SECRET_KEY as CK_OBJECT_CLASS {
            assert_eq!(
                object.attribute_value(CKA_VERIFY_RECOVER as CK_ATTRIBUTE_TYPE),
                Some(crate::bool_attribute(false))
            );
        }
        assert_eq!(
            object.attribute_value(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(true))
        );
        assert_eq!(
            object.attribute_value(CKA_NEVER_EXTRACTABLE as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(false))
        );
        assert_eq!(
            object.attribute_value(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE),
            (class == CKO_SECRET_KEY as CK_OBJECT_CLASS)
                .then(|| crate::ulong_attribute(length as CK_ULONG))
        );
        assert_eq!(
            object.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
            Some(crate::ulong_attribute(
                CK_UNAVAILABLE_INFORMATION as CK_MECHANISM_TYPE,
            ))
        );
        match &object.material {
            crate::KeyMaterial::YubiHsm {
                algorithm: stored_algorithm,
                domains,
                capabilities: stored_capabilities,
                delegated_capabilities: stored_delegated_capabilities,
                ..
            } => {
                assert_eq!(*stored_algorithm, algorithm);
                assert_eq!(*domains, 0x0003);
                assert_eq!(*stored_capabilities, capabilities);
                assert_eq!(*stored_delegated_capabilities, delegated_capabilities);
            }
            _ => panic!("expected YubiHSM key material"),
        }
    }
}

#[test]
fn yubihsm_wrap_key_native_and_projected_operations_are_separate() {
    let info = |id, object_type, algorithm, length, capabilities, name: &[u8]| {
        let label = std::str::from_utf8(name).unwrap().to_owned();
        crate::yubihsm::ObjectInfo {
            capabilities: crate::yubihsm_capabilities(capabilities),
            id,
            length,
            domains: 1,
            object_type,
            algorithm,
            sequence: 1,
            origin: 1,
            label,
            delegated_capabilities: [0; 8],
        }
    };

    let ccm_info = info(
        8,
        crate::YUBIHSM_WRAP_KEY,
        crate::YUBIHSM_ALGO_AES128_CCM_WRAP,
        16,
        &[0x0c, 0x0d, 0x25, 0x26],
        b"ccm-wrap",
    );
    assert!(!crate::yubihsm_object_has_public_key(&ccm_info));
    let ccm = crate::yubihsm_token_objects(99, ccm_info, None).unwrap();
    assert_eq!(ccm.len(), 1);
    assert_eq!(ccm[0].class, CKO_SECRET_KEY as CK_OBJECT_CLASS);
    assert_eq!(ccm[0].key_type, crate::CKK_YUBICO_AES128_CCM_WRAP);
    assert!(ccm[0].encrypt);
    assert!(ccm[0].decrypt);
    assert_eq!(
        ccm[0].attribute_value(CKA_WRAP as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );
    assert_eq!(
        ccm[0].attribute_value(CKA_UNWRAP as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );

    let rsa_public = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_RSA_2048,
        key: vec![0xa5; 256],
    };
    let rsa_info = info(
        9,
        crate::YUBIHSM_WRAP_KEY,
        crate::YUBIHSM_ALGO_RSA_2048,
        256,
        &[0x0c, 0x0d],
        b"rsa-wrap",
    );
    assert!(crate::yubihsm_object_has_public_key(&rsa_info));
    let rsa = yubihsm_objects_with_persisted_public(99, rsa_info, rsa_public.clone());
    assert_eq!(rsa.len(), 2);
    let private = rsa
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    let public = rsa
        .iter()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(private.key_type, CKK_RSA as CK_KEY_TYPE);
    assert!(!private.sign && !private.decrypt);
    assert_eq!(private.attribute_value(CKA_WRAP as CK_ATTRIBUTE_TYPE), None);
    assert_eq!(
        private.attribute_value(CKA_UNWRAP as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );
    // Local public operations do not inherit the native wrapping-only policy.
    assert!(public.encrypt && public.verify);
    assert_eq!(
        public.attribute_value(CKA_WRAP as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_FALSE as CK_BBOOL])
    );
    assert!(matches!(
        public.material,
        crate::KeyMaterial::YubiHsm {
            object_type: crate::YUBIHSM_WRAP_KEY_PUBLIC,
            ..
        }
    ));

    let public_wrap = crate::yubihsm_token_objects(
        99,
        info(
            10,
            crate::YUBIHSM_PUBLIC_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            256,
            &[0x0c],
            b"public-wrap",
        ),
        Some(rsa_public),
    )
    .unwrap();
    assert_eq!(public_wrap.len(), 1);
    assert_eq!(public_wrap[0].class, CKO_PUBLIC_KEY as CK_OBJECT_CLASS);
    assert_eq!(public_wrap[0].key_type, CKK_RSA as CK_KEY_TYPE);
    assert_eq!(
        public_wrap[0].attribute_value(CKA_WRAP as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );
    assert_eq!(
        public_wrap[0].attribute_value(CKA_UNWRAP as CK_ATTRIBUTE_TYPE),
        None
    );
    assert_eq!(
        public_wrap[0].attribute_value(CKA_MODULUS as CK_ATTRIBUTE_TYPE),
        Some(vec![0xa5; 256])
    );
}

#[test]
fn yubihsm_capability_and_pkcs11_attribute_mappings_are_consistent() {
    let cases = [
        (
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                decrypt: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x05, 0x06, 0x09, 0x0a, 0x10],
        ),
        (
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_EC_P256,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                derive: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x07, 0x0b],
        ),
        (
            crate::YUBIHSM_HMAC_KEY,
            crate::YUBIHSM_ALGO_HMAC_SHA256,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                verify: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x16, 0x17],
        ),
        (
            crate::YUBIHSM_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                wrap: true,
                unwrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x0c, 0x0d, 0x10],
        ),
        (
            crate::YUBIHSM_WRAP_KEY,
            crate::YUBIHSM_ALGO_AES128_CCM_WRAP,
            crate::YubiHsmPkcs11Attributes {
                encrypt: true,
                decrypt: true,
                wrap: true,
                unwrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x0c, 0x0d, 0x10, 0x25, 0x26],
        ),
        (
            crate::YUBIHSM_PUBLIC_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                wrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x0c],
        ),
    ];
    for (object_type, algorithm, attributes, bits) in cases {
        let capabilities =
            crate::yubihsm_attributes_to_capabilities(object_type, algorithm, attributes);
        assert_eq!(capabilities, crate::yubihsm_capabilities(&bits));
        assert_eq!(
            crate::yubihsm_capabilities_to_attributes(object_type, algorithm, &capabilities),
            attributes
        );
    }

    let aes = crate::YubiHsmPkcs11Attributes {
        encrypt: true,
        decrypt: true,
        ..crate::YubiHsmPkcs11Attributes::default()
    };
    let capabilities = crate::yubihsm_attributes_to_capabilities(
        crate::YUBIHSM_SYMMETRIC_KEY,
        crate::YUBIHSM_ALGO_AES128,
        aes,
    );
    assert_eq!(
        capabilities,
        crate::yubihsm_capabilities(&[0x32, 0x33, 0x34, 0x35])
    );
    let effective = crate::yubihsm_capabilities_to_attributes(
        crate::YUBIHSM_SYMMETRIC_KEY,
        crate::YUBIHSM_ALGO_AES128,
        &capabilities,
    );
    assert!(
        effective.encrypt
            && effective.decrypt
            && effective.sign
            && effective.verify
            && effective.derive
    );

    let private_wrap_capabilities = crate::yubihsm_capabilities(&[0x0c, 0x0d]);
    let synthetic_public = crate::yubihsm_capabilities_to_attributes(
        crate::YUBIHSM_WRAP_KEY_PUBLIC,
        crate::YUBIHSM_ALGO_RSA_2048,
        &private_wrap_capabilities,
    );
    assert!(!synthetic_public.wrap);
    assert!(!synthetic_public.unwrap);
    assert!(synthetic_public.extractable);
}

#[test]
fn yubihsm_capability_mapping_ignores_meaningless_capabilities() {
    let all = [0xff; 8];
    let cases = [
        (
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                decrypt: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_EC_P256,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                derive: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_X25519,
            crate::YubiHsmPkcs11Attributes {
                derive: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_PUBLIC_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                encrypt: true,
                verify: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_PUBLIC_KEY,
            crate::YUBIHSM_ALGO_EC_P256,
            crate::YubiHsmPkcs11Attributes {
                verify: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                wrap: true,
                unwrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_WRAP_KEY,
            crate::YUBIHSM_ALGO_AES128_CCM_WRAP,
            crate::YubiHsmPkcs11Attributes {
                encrypt: true,
                decrypt: true,
                wrap: true,
                unwrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_PUBLIC_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                wrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_HMAC_KEY,
            crate::YUBIHSM_ALGO_HMAC_SHA256,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                verify: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_SYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_AES128,
            crate::YubiHsmPkcs11Attributes {
                encrypt: true,
                decrypt: true,
                sign: true,
                verify: true,
                derive: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_HMAC_KEY,
            crate::YUBIHSM_ALGO_AES128,
            crate::YubiHsmPkcs11Attributes {
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
    ];
    for (object_type, algorithm, expected) in cases {
        assert_eq!(
            crate::yubihsm_capabilities_to_attributes(object_type, algorithm, &all),
            expected
        );
    }

    let ec_with_rsa_sign = crate::yubihsm_capabilities(&[0x05]);
    assert!(
        !crate::yubihsm_capabilities_to_attributes(
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_EC_P256,
            &ec_with_rsa_sign,
        )
        .sign
    );
    let public_wrap_with_wrap_data = crate::yubihsm_capabilities(&[0x25]);
    assert!(
        !crate::yubihsm_capabilities_to_attributes(
            crate::YUBIHSM_PUBLIC_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            &public_wrap_with_wrap_data,
        )
        .encrypt
    );
}
