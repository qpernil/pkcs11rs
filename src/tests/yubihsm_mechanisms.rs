use super::*;

#[test]
fn yubihsm_mechanisms_follow_enabled_device_algorithms() {
    let mechanisms = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_AES128,
        crate::YUBIHSM_ALGO_HMAC_SHA1,
        crate::YUBIHSM_ALGO_HMAC_SHA512,
        crate::YUBIHSM_ALGO_ED25519,
        crate::YUBIHSM_ALGO_ED448,
        crate::YUBIHSM_ALGO_X25519,
        crate::YUBIHSM_ALGO_X448,
        crate::YUBIHSM_ALGO_AES_ECB,
    ]);
    let mechanism = |type_| {
        mechanisms
            .iter()
            .find(|mechanism| mechanism.type_ == type_)
            .copied()
    };
    let rsa_pkcs = mechanism(CKM_RSA_PKCS as CK_MECHANISM_TYPE).unwrap();
    assert_eq!(
        rsa_pkcs.flags & (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS,
        (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS
    );
    let aes = mechanism(CKM_AES_ECB as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((aes.min_key_size, aes.max_key_size), (16, 16));
    let gcm = mechanism(CKM_AES_GCM as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((gcm.min_key_size, gcm.max_key_size), (16, 16));
    assert_eq!(
        gcm.flags & (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
        (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
    );
    let gmac = mechanism(CKM_AES_GMAC as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((gmac.min_key_size, gmac.max_key_size), (16, 16));
    assert_eq!(
        gmac.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );
    assert!(mechanism(CKM_AES_CCM as CK_MECHANISM_TYPE).is_none());
    for cmac in [
        CKM_AES_CMAC as CK_MECHANISM_TYPE,
        CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE,
    ] {
        let cmac = mechanism(cmac).unwrap();
        assert_eq!((cmac.min_key_size, cmac.max_key_size), (16, 32));
        assert_eq!(
            cmac.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
            (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
        );
    }
    let hmac = mechanism(CKM_SHA_1_HMAC as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((hmac.min_key_size, hmac.max_key_size), (1, 512));
    assert_eq!(
        hmac.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );
    let hmac = mechanism(CKM_SHA512_HMAC as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((hmac.min_key_size, hmac.max_key_size), (1, 1024));
    assert_eq!(
        hmac.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );
    let generated = mechanism(CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((generated.min_key_size, generated.max_key_size), (20, 64));
    let montgomery = mechanism(CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE).unwrap();
    assert_eq!(
        (montgomery.min_key_size, montgomery.max_key_size),
        (255, 448)
    );
    assert_ne!(montgomery.flags & CKF_EC_CURVENAME as CK_FLAGS, 0);
    let ecdh = mechanism(CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((ecdh.min_key_size, ecdh.max_key_size), (255, 448));
    let edwards = mechanism(CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((edwards.min_key_size, edwards.max_key_size), (255, 448));
    assert_eq!(edwards.flags, montgomery.flags);
    let eddsa = mechanism(CKM_EDDSA as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((eddsa.min_key_size, eddsa.max_key_size), (255, 448));
    assert!(mechanism(CKM_AES_CBC as CK_MECHANISM_TYPE).is_none());
    assert!(mechanism(CKM_AES_CBC_PAD as CK_MECHANISM_TYPE).is_none());
    let kwp = mechanism(CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((kwp.min_key_size, kwp.max_key_size), (16, 16));
    assert_eq!(kwp.flags, (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS);
    assert!(mechanism(CKM_ECDSA as CK_MECHANISM_TYPE).is_none());
    assert!(mechanism(crate::CKM_YUBICO_AES_CCM_WRAP).is_none());
    assert!(mechanism(crate::CKM_YUBICO_RSA_WRAP).is_none());
    assert!(mechanism(CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE).is_none());

    let rsa_sign = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA256,
    ]);
    let rsa_sign = rsa_sign
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_RSA_PKCS as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(
        rsa_sign.flags & (CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );

    let rsa_decrypt = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_PKCS1_DECRYPT,
    ]);
    let rsa_decrypt = rsa_decrypt
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_RSA_PKCS as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(
        rsa_decrypt.flags & (CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
    );

    let wrapping = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA256,
        crate::YUBIHSM_ALGO_AES_KWP,
        crate::YUBIHSM_ALGO_AES128_CCM_WRAP,
        crate::YUBIHSM_ALGO_AES256_CCM_WRAP,
    ]);
    for mechanism_type in [
        crate::CKM_YUBICO_RSA_WRAP,
        CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE,
    ] {
        let details = wrapping
            .iter()
            .find(|mechanism| mechanism.type_ == mechanism_type)
            .unwrap();
        assert_eq!((details.min_key_size, details.max_key_size), (2048, 2048));
        assert_eq!(details.flags, (CKF_HW | CKF_WRAP | CKF_UNWRAP) as CK_FLAGS);
    }
    let ccm = wrapping
        .iter()
        .find(|mechanism| mechanism.type_ == crate::CKM_YUBICO_AES_CCM_WRAP)
        .unwrap();
    assert_eq!((ccm.min_key_size, ccm.max_key_size), (16, 32));
    assert_eq!(
        ccm.flags,
        (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP) as CK_FLAGS
    );
    assert!(
        !wrapping
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE)
    );

    let aes_block_modes = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_AES128,
        crate::YUBIHSM_ALGO_AES_ECB,
        crate::YUBIHSM_ALGO_AES_CBC,
    ]);
    let cbc_pad = aes_block_modes
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((cbc_pad.min_key_size, cbc_pad.max_key_size), (16, 16));
    assert_eq!(
        cbc_pad.flags,
        (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
    );
    let ctr = aes_block_modes
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_AES_CTR as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((ctr.min_key_size, ctr.max_key_size), (16, 16));
    assert_eq!(ctr.flags, (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS);
    let ccm = aes_block_modes
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_AES_CCM as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((ccm.min_key_size, ccm.max_key_size), (16, 16));
    assert_eq!(ccm.flags, (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS);
    let kwp = aes_block_modes
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((kwp.min_key_size, kwp.max_key_size), (16, 16));
    assert_eq!(kwp.flags, (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS);
    let key_wrap = aes_block_modes
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((key_wrap.min_key_size, key_wrap.max_key_size), (16, 16));
    assert_eq!(
        key_wrap.flags,
        (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
    );

    let incomplete_rsa_wrap = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA256,
    ]);
    assert!(!incomplete_rsa_wrap.iter().any(|mechanism| matches!(
        mechanism.type_,
        x if x == crate::CKM_YUBICO_RSA_WRAP
            || x == CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE
    )));

    let public_operations = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA256,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA256,
        crate::YUBIHSM_ALGO_EC_P256,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA256,
    ]);
    let flags = |type_| {
        public_operations
            .iter()
            .find(|mechanism| mechanism.type_ == type_)
            .unwrap()
            .flags
    };
    assert_ne!(
        flags(CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE) & CKF_VERIFY as CK_FLAGS,
        0
    );
    assert_ne!(
        flags(CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE) & CKF_ENCRYPT as CK_FLAGS,
        0
    );
    assert_ne!(
        flags(CKM_ECDSA as CK_MECHANISM_TYPE) & CKF_VERIFY as CK_FLAGS,
        0
    );

    let software_assisted = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA1,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA256,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA384,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA512,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA1,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA256,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA384,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA512,
        crate::YUBIHSM_ALGO_EC_P256,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA1,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA256,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA384,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA512,
    ]);
    for mechanism_type in [
        CKM_SHA1_RSA_PKCS,
        CKM_SHA256_RSA_PKCS,
        CKM_SHA384_RSA_PKCS,
        CKM_SHA512_RSA_PKCS,
        CKM_SHA1_RSA_PKCS_PSS,
        CKM_SHA256_RSA_PKCS_PSS,
        CKM_SHA384_RSA_PKCS_PSS,
        CKM_SHA512_RSA_PKCS_PSS,
        CKM_ECDSA_SHA1,
        CKM_ECDSA_SHA256,
        CKM_ECDSA_SHA384,
        CKM_ECDSA_SHA512,
    ] {
        let mechanism = software_assisted
            .iter()
            .find(|mechanism| mechanism.type_ == mechanism_type as CK_MECHANISM_TYPE)
            .unwrap();
        assert_eq!(
            mechanism.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
            (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
        );
    }
    for unsupported in [
        CKM_SHA224_RSA_PKCS_PSS,
        CKM_SHA3_256_RSA_PKCS_PSS,
        CKM_ECDSA_SHA224,
        CKM_ECDSA_SHA3_256,
    ] {
        assert!(
            !software_assisted
                .iter()
                .any(|mechanism| mechanism.type_ == unsupported as CK_MECHANISM_TYPE)
        );
    }

    let without_ecb =
        crate::yubihsm_mechanisms(&[crate::YUBIHSM_ALGO_AES128, crate::YUBIHSM_ALGO_AES_CBC]);
    assert!(
        without_ecb
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_AES_CBC as CK_MECHANISM_TYPE)
    );
    assert!(
        !without_ecb
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_AES_GCM as CK_MECHANISM_TYPE)
    );
    assert!(!without_ecb.iter().any(|mechanism| matches!(
        mechanism.type_,
        x if x == CKM_AES_CMAC as CK_MECHANISM_TYPE
            || x == CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE
    )));

    let without_x25519 = crate::yubihsm_mechanisms(&[crate::YUBIHSM_ALGO_EC_P256]);
    assert!(!without_x25519
        .iter()
        .any(|mechanism| mechanism.type_ == CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE));
    assert!(
        !without_x25519
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE)
    );
    assert!(
        !without_x25519
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_EDDSA as CK_MECHANISM_TYPE)
    );
}

#[test]
fn yubihsm_post_quantum_mechanisms_follow_advertised_key_algorithms() {
    let mechanisms = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_ML_DSA_44,
        crate::YUBIHSM_ALGO_ML_DSA_87,
        crate::YUBIHSM_ALGO_ML_KEM_768,
        crate::YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256,
        crate::YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519,
        crate::YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384,
    ]);
    let mechanism = |type_| {
        mechanisms
            .iter()
            .find(|mechanism| mechanism.type_ == type_)
            .copied()
            .unwrap()
    };
    let dsa = mechanism(CKM_ML_DSA as CK_MECHANISM_TYPE);
    assert_eq!((dsa.min_key_size, dsa.max_key_size), (1_312, 2_592));
    assert_eq!(
        dsa.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );
    let dsa_generation = mechanism(CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE);
    assert_eq!(
        dsa_generation.flags,
        (CKF_HW | CKF_GENERATE_KEY_PAIR) as CK_FLAGS
    );
    let kem = mechanism(CKM_ML_KEM as CK_MECHANISM_TYPE);
    assert_eq!((kem.min_key_size, kem.max_key_size), (1_184, 1_184));
    assert_eq!(
        kem.flags & (CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
        (CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS
    );
    assert_ne!(dsa.flags & CKF_HW as CK_FLAGS, 0);
    assert_ne!(kem.flags & CKF_HW as CK_FLAGS, 0);
    for (type_, key_size) in [
        (crate::CKM_PKCS11RS_MLKEM768_P256, 1_249),
        (crate::CKM_PKCS11RS_MLKEM768_X25519, 1_216),
        (crate::CKM_PKCS11RS_MLKEM1024_P384, 1_665),
    ] {
        let hybrid = mechanism(type_);
        assert_eq!(
            (hybrid.min_key_size, hybrid.max_key_size),
            (key_size, key_size)
        );
        assert_eq!(
            hybrid.flags & (CKF_HW | CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
            (CKF_HW | CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS
        );
    }
}

#[test]
fn yubihsm_post_quantum_objects_preserve_capabilities_and_public_material() {
    for (algorithm, key_type, public_length, capabilities, private_use, public_use) in [
        (
            crate::YUBIHSM_ALGO_ML_DSA_65,
            CKK_ML_DSA as CK_KEY_TYPE,
            1_952,
            crate::yubihsm_capabilities(&[0x3a]),
            CKA_SIGN,
            CKA_VERIFY,
        ),
        (
            crate::YUBIHSM_ALGO_ML_KEM_512,
            CKK_ML_KEM as CK_KEY_TYPE,
            800,
            crate::yubihsm_capabilities(&[0x3b, 0x3c]),
            CKA_DECAPSULATE,
            CKA_ENCAPSULATE,
        ),
        (
            crate::YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256,
            crate::CKK_PKCS11RS_MLKEM768_P256,
            1_249,
            crate::yubihsm_capabilities(&[0x3d, 0x3e]),
            CKA_DECAPSULATE,
            CKA_ENCAPSULATE,
        ),
        (
            crate::YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519,
            crate::CKK_PKCS11RS_MLKEM768_X25519,
            1_216,
            crate::yubihsm_capabilities(&[0x3d, 0x3e]),
            CKA_DECAPSULATE,
            CKA_ENCAPSULATE,
        ),
        (
            crate::YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384,
            crate::CKK_PKCS11RS_MLKEM1024_P384,
            1_665,
            crate::yubihsm_capabilities(&[0x3d, 0x3e]),
            CKA_DECAPSULATE,
            CKA_ENCAPSULATE,
        ),
    ] {
        let info = crate::yubihsm::ObjectInfo {
            capabilities,
            id: 0x1250 + u16::from(algorithm),
            length: if key_type == CKK_ML_KEM as CK_KEY_TYPE {
                64
            } else {
                32
            },
            domains: 1,
            object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
            algorithm,
            sequence: 1,
            origin: 1,
            label: "post-quantum".to_owned(),
            delegated_capabilities: [0; 8],
        };
        let public_key = crate::yubihsm::PublicKey {
            algorithm,
            key: vec![0x5a; public_length],
        };
        let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
        let private = objects
            .iter()
            .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
            .unwrap();
        let public = objects
            .iter()
            .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
            .unwrap();
        assert_eq!(private.key_type, key_type);
        assert_eq!(public.key_type, key_type);
        assert_eq!(
            private.attribute_value(private_use as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(true))
        );
        assert_eq!(
            public.attribute_value(public_use as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(true))
        );
        assert_eq!(
            public.attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE),
            Some(vec![0x5a; public_length])
        );
    }
}

#[test]
fn yubihsm_mechanisms_cover_the_yubico_2_8_pkcs11_baseline() {
    // Compatibility baseline from yubihsm-shell 2.8.0
    // pkcs11/util_pkcs11.c:get_mechanism_list(). Standalone digest
    // mechanisms are intentionally excluded from this raw backend list;
    // Slot::mechanisms adds the provider-wide software digests.
    let mechanisms = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA1,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA256,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA384,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA512,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA1,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA256,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA384,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA512,
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_3072,
        crate::YUBIHSM_ALGO_RSA_4096,
        crate::YUBIHSM_ALGO_RSA_PKCS1_DECRYPT,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA1,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA256,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA384,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA512,
        crate::YUBIHSM_ALGO_EC_P224,
        crate::YUBIHSM_ALGO_EC_P256,
        crate::YUBIHSM_ALGO_EC_P384,
        crate::YUBIHSM_ALGO_EC_P521,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA1,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA256,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA384,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA512,
        crate::YUBIHSM_ALGO_EC_ECDH,
        crate::YUBIHSM_ALGO_ED25519,
        crate::YUBIHSM_ALGO_HMAC_SHA1,
        crate::YUBIHSM_ALGO_HMAC_SHA256,
        crate::YUBIHSM_ALGO_HMAC_SHA384,
        crate::YUBIHSM_ALGO_HMAC_SHA512,
        crate::YUBIHSM_ALGO_AES128_CCM_WRAP,
        crate::YUBIHSM_ALGO_AES192_CCM_WRAP,
        crate::YUBIHSM_ALGO_AES256_CCM_WRAP,
        crate::YUBIHSM_ALGO_AES128,
        crate::YUBIHSM_ALGO_AES192,
        crate::YUBIHSM_ALGO_AES256,
        crate::YUBIHSM_ALGO_AES_ECB,
        crate::YUBIHSM_ALGO_AES_CBC,
        crate::YUBIHSM_ALGO_AES_KWP,
    ]);
    let advertised = mechanisms
        .iter()
        .map(|mechanism| mechanism.type_)
        .collect::<std::collections::HashSet<_>>();
    let baseline = [
        CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA1_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA384_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA512_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA1_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA256_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA384_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA512_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE,
        CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        CKM_ECDSA as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA1 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA384 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA512 as CK_MECHANISM_TYPE,
        CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
        CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        CKM_EDDSA as CK_MECHANISM_TYPE,
        CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        CKM_SHA_1_HMAC as CK_MECHANISM_TYPE,
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
        CKM_SHA384_HMAC as CK_MECHANISM_TYPE,
        CKM_SHA512_HMAC as CK_MECHANISM_TYPE,
        CKM_AES_KEY_GEN as CK_MECHANISM_TYPE,
        CKM_AES_ECB as CK_MECHANISM_TYPE,
        CKM_AES_CBC as CK_MECHANISM_TYPE,
        CKM_AES_CBC_PAD as CK_MECHANISM_TYPE,
        CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE,
        crate::CKM_YUBICO_AES_CCM_WRAP,
        crate::CKM_YUBICO_RSA_WRAP,
        CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE,
    ];
    for expected in baseline {
        assert!(
            advertised.contains(&expected),
            "missing Yubico 2.8 mechanism {:?}",
            crate::mechanism_name(expected)
        );
    }
    for software_only in [CKM_SHA_1, CKM_SHA256, CKM_SHA384, CKM_SHA512] {
        assert!(!advertised.contains(&(software_only as CK_MECHANISM_TYPE)));
    }
}
