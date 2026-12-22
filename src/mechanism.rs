use crate::pkcs11::*;
use crate::{
    CKM_PKCS11RS_FIDO_ASSERTION, CKM_PKCS11RS_HOTP, CKM_PKCS11RS_MLDSA44_ED25519,
    CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN, CKM_PKCS11RS_MLDSA44_P256,
    CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN, CKM_PKCS11RS_MLDSA65_P384,
    CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN, CKM_PKCS11RS_MLDSA87_P384,
    CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN, CKM_PKCS11RS_MLKEM768_P256,
    CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN, CKM_PKCS11RS_MLKEM768_X25519,
    CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN, CKM_PKCS11RS_MLKEM1024_P384,
    CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN, CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
    CKM_PKCS11RS_PREVIEW_SIGN, CKM_PKCS11RS_PREVIEW_SIGN_DERIVE,
    CKM_PKCS11RS_PREVIEW_SIGN_KEY_PAIR_GEN, CKM_PKCS11RS_PROJECT_PUBLIC_KEY, CKM_PKCS11RS_TOTP,
    CKM_YUBICO_AES_CCM_WRAP, CKM_YUBICO_RSA_WRAP, Error, SlotContext, TokenObject,
    YUBIHSM_ALGO_AES_CBC, YUBIHSM_ALGO_AES_ECB, YUBIHSM_ALGO_AES_KWP, YUBIHSM_ALGO_AES128,
    YUBIHSM_ALGO_AES128_CCM_WRAP, YUBIHSM_ALGO_AES192, YUBIHSM_ALGO_AES192_CCM_WRAP,
    YUBIHSM_ALGO_AES256, YUBIHSM_ALGO_AES256_CCM_WRAP, YUBIHSM_ALGO_EC_BP256,
    YUBIHSM_ALGO_EC_BP384, YUBIHSM_ALGO_EC_BP512, YUBIHSM_ALGO_EC_ECDSA_SHA1,
    YUBIHSM_ALGO_EC_ECDSA_SHA256, YUBIHSM_ALGO_EC_ECDSA_SHA384, YUBIHSM_ALGO_EC_ECDSA_SHA512,
    YUBIHSM_ALGO_EC_K256, YUBIHSM_ALGO_EC_P224, YUBIHSM_ALGO_EC_P256, YUBIHSM_ALGO_EC_P384,
    YUBIHSM_ALGO_EC_P521, YUBIHSM_ALGO_ED448, YUBIHSM_ALGO_ED25519, YUBIHSM_ALGO_HMAC_SHA1,
    YUBIHSM_ALGO_HMAC_SHA256, YUBIHSM_ALGO_HMAC_SHA384, YUBIHSM_ALGO_HMAC_SHA512,
    YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256, YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519,
    YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384, YUBIHSM_ALGO_ML_DSA_44, YUBIHSM_ALGO_ML_KEM_512,
    YUBIHSM_ALGO_RSA_2048, YUBIHSM_ALGO_RSA_3072, YUBIHSM_ALGO_RSA_4096,
    YUBIHSM_ALGO_RSA_OAEP_SHA1, YUBIHSM_ALGO_RSA_OAEP_SHA256, YUBIHSM_ALGO_RSA_OAEP_SHA384,
    YUBIHSM_ALGO_RSA_OAEP_SHA512, YUBIHSM_ALGO_RSA_PKCS1_DECRYPT, YUBIHSM_ALGO_RSA_PKCS1_SHA1,
    YUBIHSM_ALGO_RSA_PKCS1_SHA256, YUBIHSM_ALGO_RSA_PKCS1_SHA384, YUBIHSM_ALGO_RSA_PKCS1_SHA512,
    YUBIHSM_ALGO_RSA_PSS_SHA1, YUBIHSM_ALGO_RSA_PSS_SHA256, YUBIHSM_ALGO_RSA_PSS_SHA384,
    YUBIHSM_ALGO_RSA_PSS_SHA512, YUBIHSM_ALGO_X448, YUBIHSM_ALGO_X25519, as_mut, map,
    with_slot_context_mut, yubihsm_has_virtual_extensions,
};

#[derive(Debug, Clone, Copy)]
pub(crate) struct MechanismDetails {
    pub(crate) type_: CK_MECHANISM_TYPE,
    pub(crate) min_key_size: CK_ULONG,
    pub(crate) max_key_size: CK_ULONG,
    pub(crate) flags: CK_FLAGS,
}

pub(crate) const HASH_ML_DSA_MECHANISMS: [CK_MECHANISM_TYPE; 10] = [
    CKM_HASH_ML_DSA_SHA224 as CK_MECHANISM_TYPE,
    CKM_HASH_ML_DSA_SHA256 as CK_MECHANISM_TYPE,
    CKM_HASH_ML_DSA_SHA384 as CK_MECHANISM_TYPE,
    CKM_HASH_ML_DSA_SHA512 as CK_MECHANISM_TYPE,
    CKM_HASH_ML_DSA_SHA3_224 as CK_MECHANISM_TYPE,
    CKM_HASH_ML_DSA_SHA3_256 as CK_MECHANISM_TYPE,
    CKM_HASH_ML_DSA_SHA3_384 as CK_MECHANISM_TYPE,
    CKM_HASH_ML_DSA_SHA3_512 as CK_MECHANISM_TYPE,
    CKM_HASH_ML_DSA_SHAKE128 as CK_MECHANISM_TYPE,
    CKM_HASH_ML_DSA_SHAKE256 as CK_MECHANISM_TYPE,
];

pub(crate) fn ml_dsa_module_prehash(
    mechanism: CK_MECHANISM_TYPE,
) -> Option<software_key_core::post_quantum::MlDsaPrehash> {
    let id = match mechanism {
        x if x == CKM_HASH_ML_DSA_SHA224 as CK_MECHANISM_TYPE => 4,
        x if x == CKM_HASH_ML_DSA_SHA256 as CK_MECHANISM_TYPE => 1,
        x if x == CKM_HASH_ML_DSA_SHA384 as CK_MECHANISM_TYPE => 2,
        x if x == CKM_HASH_ML_DSA_SHA512 as CK_MECHANISM_TYPE => 3,
        x if x == CKM_HASH_ML_DSA_SHA3_224 as CK_MECHANISM_TYPE => 7,
        x if x == CKM_HASH_ML_DSA_SHA3_256 as CK_MECHANISM_TYPE => 8,
        x if x == CKM_HASH_ML_DSA_SHA3_384 as CK_MECHANISM_TYPE => 9,
        x if x == CKM_HASH_ML_DSA_SHA3_512 as CK_MECHANISM_TYPE => 10,
        x if x == CKM_HASH_ML_DSA_SHAKE128 as CK_MECHANISM_TYPE => 11,
        x if x == CKM_HASH_ML_DSA_SHAKE256 as CK_MECHANISM_TYPE => 12,
        _ => return None,
    };
    software_key_core::post_quantum::MlDsaPrehash::from_id(id)
}

pub(crate) fn is_ml_dsa_mechanism(mechanism: CK_MECHANISM_TYPE) -> bool {
    mechanism == CKM_ML_DSA as CK_MECHANISM_TYPE
        || mechanism == CKM_HASH_ML_DSA as CK_MECHANISM_TYPE
        || HASH_ML_DSA_MECHANISMS.contains(&mechanism)
}

pub(crate) const HASHED_RSA_PKCS_MECHANISMS: [CK_MECHANISM_TYPE; 9] = [
    CKM_SHA1_RSA_PKCS as CK_MECHANISM_TYPE,
    CKM_SHA224_RSA_PKCS as CK_MECHANISM_TYPE,
    CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE,
    CKM_SHA384_RSA_PKCS as CK_MECHANISM_TYPE,
    CKM_SHA512_RSA_PKCS as CK_MECHANISM_TYPE,
    CKM_SHA3_224_RSA_PKCS as CK_MECHANISM_TYPE,
    CKM_SHA3_256_RSA_PKCS as CK_MECHANISM_TYPE,
    CKM_SHA3_384_RSA_PKCS as CK_MECHANISM_TYPE,
    CKM_SHA3_512_RSA_PKCS as CK_MECHANISM_TYPE,
];

pub(crate) const HASHED_RSA_PSS_MECHANISMS: [CK_MECHANISM_TYPE; 9] = [
    CKM_SHA1_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
    CKM_SHA224_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
    CKM_SHA256_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
    CKM_SHA384_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
    CKM_SHA512_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
    CKM_SHA3_224_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
    CKM_SHA3_256_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
    CKM_SHA3_384_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
    CKM_SHA3_512_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
];

pub(crate) const HASHED_ECDSA_MECHANISMS: [CK_MECHANISM_TYPE; 9] = [
    CKM_ECDSA_SHA1 as CK_MECHANISM_TYPE,
    CKM_ECDSA_SHA224 as CK_MECHANISM_TYPE,
    CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
    CKM_ECDSA_SHA384 as CK_MECHANISM_TYPE,
    CKM_ECDSA_SHA512 as CK_MECHANISM_TYPE,
    CKM_ECDSA_SHA3_224 as CK_MECHANISM_TYPE,
    CKM_ECDSA_SHA3_256 as CK_MECHANISM_TYPE,
    CKM_ECDSA_SHA3_384 as CK_MECHANISM_TYPE,
    CKM_ECDSA_SHA3_512 as CK_MECHANISM_TYPE,
];

pub(crate) fn mechanism_name(type_: CK_MECHANISM_TYPE) -> Option<&'static std::ffi::CStr> {
    macro_rules! known_mechanisms {
        ($($mechanism:ident),+ $(,)?) => {
            match type_ {
                $(value if value == $mechanism as CK_MECHANISM_TYPE => {
                    // SAFETY: the identifier has no NUL and concat! adds exactly one terminator.
                    Some(unsafe {
                        std::ffi::CStr::from_bytes_with_nul_unchecked(
                            concat!(stringify!($mechanism), "\0").as_bytes()
                        )
                    })
                })+
                _ => None,
            }
        };
    }

    known_mechanisms!(
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        CKM_RSA_PKCS,
        CKM_RSA_X_509,
        CKM_RSA_PKCS_OAEP,
        CKM_RSA_PKCS_PSS,
        CKM_SHA1_RSA_PKCS,
        CKM_SHA224_RSA_PKCS,
        CKM_SHA256_RSA_PKCS,
        CKM_SHA384_RSA_PKCS,
        CKM_SHA512_RSA_PKCS,
        CKM_SHA1_RSA_PKCS_PSS,
        CKM_SHA224_RSA_PKCS_PSS,
        CKM_SHA256_RSA_PKCS_PSS,
        CKM_SHA384_RSA_PKCS_PSS,
        CKM_SHA512_RSA_PKCS_PSS,
        CKM_SHA3_224_RSA_PKCS,
        CKM_SHA3_256_RSA_PKCS,
        CKM_SHA3_384_RSA_PKCS,
        CKM_SHA3_512_RSA_PKCS,
        CKM_SHA3_224_RSA_PKCS_PSS,
        CKM_SHA3_256_RSA_PKCS_PSS,
        CKM_SHA3_384_RSA_PKCS_PSS,
        CKM_SHA3_512_RSA_PKCS_PSS,
        CKM_RSA_AES_KEY_WRAP,
        CKM_EC_KEY_PAIR_GEN,
        CKM_ECDSA,
        CKM_ECDSA_SHA1,
        CKM_ECDSA_SHA224,
        CKM_ECDSA_SHA256,
        CKM_ECDSA_SHA384,
        CKM_ECDSA_SHA512,
        CKM_ECDSA_SHA3_224,
        CKM_ECDSA_SHA3_256,
        CKM_ECDSA_SHA3_384,
        CKM_ECDSA_SHA3_512,
        CKM_ECDH1_DERIVE,
        CKM_ECDH1_COFACTOR_DERIVE,
        CKM_EC_EDWARDS_KEY_PAIR_GEN,
        CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
        CKM_EDDSA,
        CKM_SLH_DSA_KEY_PAIR_GEN,
        CKM_SLH_DSA,
        CKM_HASH_SLH_DSA,
        CKM_HASH_SLH_DSA_SHA224,
        CKM_HASH_SLH_DSA_SHA256,
        CKM_HASH_SLH_DSA_SHA384,
        CKM_HASH_SLH_DSA_SHA512,
        CKM_HASH_SLH_DSA_SHA3_224,
        CKM_HASH_SLH_DSA_SHA3_256,
        CKM_HASH_SLH_DSA_SHA3_384,
        CKM_HASH_SLH_DSA_SHA3_512,
        CKM_HASH_SLH_DSA_SHAKE128,
        CKM_HASH_SLH_DSA_SHAKE256,
        CKM_ML_DSA_KEY_PAIR_GEN,
        CKM_ML_DSA,
        CKM_HASH_ML_DSA,
        CKM_HASH_ML_DSA_SHA224,
        CKM_HASH_ML_DSA_SHA256,
        CKM_HASH_ML_DSA_SHA384,
        CKM_HASH_ML_DSA_SHA512,
        CKM_HASH_ML_DSA_SHA3_224,
        CKM_HASH_ML_DSA_SHA3_256,
        CKM_HASH_ML_DSA_SHA3_384,
        CKM_HASH_ML_DSA_SHA3_512,
        CKM_HASH_ML_DSA_SHAKE128,
        CKM_HASH_ML_DSA_SHAKE256,
        CKM_ML_KEM_KEY_PAIR_GEN,
        CKM_ML_KEM,
        CKM_GENERIC_SECRET_KEY_GEN,
        CKM_SHA_1_KEY_GEN,
        CKM_SHA256_KEY_GEN,
        CKM_SHA384_KEY_GEN,
        CKM_SHA512_KEY_GEN,
        CKM_AES_KEY_GEN,
        CKM_AES_ECB,
        CKM_AES_CBC,
        CKM_AES_CBC_PAD,
        CKM_AES_CTR,
        CKM_AES_CCM,
        CKM_AES_GCM,
        CKM_AES_GMAC,
        CKM_AES_CMAC,
        CKM_AES_CMAC_GENERAL,
        CKM_AES_KEY_WRAP,
        CKM_AES_KEY_WRAP_KWP,
        CKM_DES3_KEY_GEN,
        CKM_DES3_ECB,
        CKM_DES3_CBC,
        CKM_DES3_CBC_PAD,
        CKM_PKCS5_PBKD2,
        CKM_SHA_1,
        CKM_SHA224,
        CKM_SHA256,
        CKM_SHA384,
        CKM_SHA512,
        CKM_SHA3_224,
        CKM_SHA3_256,
        CKM_SHA3_384,
        CKM_SHA3_512,
        CKM_SHA_1_HMAC,
        CKM_SHA_1_HMAC_GENERAL,
        CKM_SHA224_HMAC,
        CKM_SHA224_HMAC_GENERAL,
        CKM_SHA256_HMAC,
        CKM_SHA256_HMAC_GENERAL,
        CKM_SHA384_HMAC,
        CKM_SHA384_HMAC_GENERAL,
        CKM_SHA512_HMAC,
        CKM_SHA512_HMAC_GENERAL,
        CKM_HKDF_DERIVE,
        CKM_CONCATENATE_BASE_AND_KEY,
        CKM_CONCATENATE_BASE_AND_DATA,
        CKM_EXTRACT_KEY_FROM_KEY,
        CKM_SHA256_KEY_DERIVATION,
        CKM_SP800_108_COUNTER_KDF,
        CKM_YUBICO_AES_CCM_WRAP,
        CKM_YUBICO_RSA_WRAP,
        CKM_PKCS11RS_PREVIEW_SIGN_KEY_PAIR_GEN,
        CKM_PKCS11RS_PREVIEW_SIGN_DERIVE,
        CKM_PKCS11RS_PREVIEW_SIGN,
        CKM_PKCS11RS_PROJECT_PUBLIC_KEY,
        CKM_HOTP,
        CKM_PKCS11RS_TOTP,
        CKM_PKCS11RS_HOTP,
        CKM_PKCS11RS_FIDO_ASSERTION,
        CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
        CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN,
        CKM_PKCS11RS_MLDSA44_P256,
        CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN,
        CKM_PKCS11RS_MLDSA65_P384,
        CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN,
        CKM_PKCS11RS_MLDSA87_P384,
        CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN,
        CKM_PKCS11RS_MLDSA44_ED25519,
        CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN,
        CKM_PKCS11RS_MLKEM768_P256,
        CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN,
        CKM_PKCS11RS_MLKEM768_X25519,
        CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN,
        CKM_PKCS11RS_MLKEM1024_P384,
    )
}

// Generation mechanism, resulting key type, device algorithm, and native length in bytes.
pub(crate) const SHA_HMAC_KEY_GENERATION: [(CK_MECHANISM_TYPE, CK_KEY_TYPE, u8, CK_ULONG); 4] = [
    (
        CKM_SHA_1_KEY_GEN as CK_MECHANISM_TYPE,
        CKK_SHA_1_HMAC as CK_KEY_TYPE,
        YUBIHSM_ALGO_HMAC_SHA1,
        20,
    ),
    (
        CKM_SHA256_KEY_GEN as CK_MECHANISM_TYPE,
        CKK_SHA256_HMAC as CK_KEY_TYPE,
        YUBIHSM_ALGO_HMAC_SHA256,
        32,
    ),
    (
        CKM_SHA384_KEY_GEN as CK_MECHANISM_TYPE,
        CKK_SHA384_HMAC as CK_KEY_TYPE,
        YUBIHSM_ALGO_HMAC_SHA384,
        48,
    ),
    (
        CKM_SHA512_KEY_GEN as CK_MECHANISM_TYPE,
        CKK_SHA512_HMAC as CK_KEY_TYPE,
        YUBIHSM_ALGO_HMAC_SHA512,
        64,
    ),
];

pub(crate) fn sha_hmac_generation_key_type(mechanism: CK_MECHANISM_TYPE) -> Option<CK_KEY_TYPE> {
    SHA_HMAC_KEY_GENERATION
        .iter()
        .find_map(|&(generation, key_type, _, _)| (generation == mechanism).then_some(key_type))
}

#[cfg(any(test, feature = "abi-tests"))]
pub(crate) const MECHANISMS: [MechanismDetails; 5] = [
    MechanismDetails {
        type_: CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        min_key_size: 1024,
        max_key_size: 4096,
        flags: CKF_GENERATE_KEY_PAIR as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        min_key_size: 1024,
        max_key_size: 4096,
        flags: (CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY | CKF_WRAP | CKF_UNWRAP)
            as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        min_key_size: 256,
        max_key_size: 521,
        flags: (CKF_GENERATE_KEY_PAIR | CKF_EC_F_P | CKF_EC_NAMEDCURVE) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_ECDSA as CK_MECHANISM_TYPE,
        min_key_size: 256,
        max_key_size: 521,
        flags: (CKF_SIGN | CKF_VERIFY | CKF_EC_F_P | CKF_EC_NAMEDCURVE) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        min_key_size: 1,
        max_key_size: 4096,
        flags: CKF_GENERATE as CK_FLAGS,
    },
];

pub(crate) const SOFTWARE_DIGEST_MECHANISMS: [MechanismDetails; 9] = [
    MechanismDetails {
        type_: CKM_SHA_1 as CK_MECHANISM_TYPE,
        min_key_size: 0,
        max_key_size: 0,
        flags: CKF_DIGEST as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA224 as CK_MECHANISM_TYPE,
        min_key_size: 0,
        max_key_size: 0,
        flags: CKF_DIGEST as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA256 as CK_MECHANISM_TYPE,
        min_key_size: 0,
        max_key_size: 0,
        flags: CKF_DIGEST as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA384 as CK_MECHANISM_TYPE,
        min_key_size: 0,
        max_key_size: 0,
        flags: CKF_DIGEST as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA512 as CK_MECHANISM_TYPE,
        min_key_size: 0,
        max_key_size: 0,
        flags: CKF_DIGEST as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA3_224 as CK_MECHANISM_TYPE,
        min_key_size: 0,
        max_key_size: 0,
        flags: CKF_DIGEST as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA3_256 as CK_MECHANISM_TYPE,
        min_key_size: 0,
        max_key_size: 0,
        flags: CKF_DIGEST as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA3_384 as CK_MECHANISM_TYPE,
        min_key_size: 0,
        max_key_size: 0,
        flags: CKF_DIGEST as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA3_512 as CK_MECHANISM_TYPE,
        min_key_size: 0,
        max_key_size: 0,
        flags: CKF_DIGEST as CK_FLAGS,
    },
];

pub(crate) fn software_public_mechanisms() -> Vec<MechanismDetails> {
    let mut mechanisms = Vec::new();
    for type_ in HASH_ML_DSA_MECHANISMS {
        mechanisms.push(MechanismDetails {
            type_,
            min_key_size: 1312,
            max_key_size: 2592,
            flags: CKF_VERIFY as CK_FLAGS,
        });
    }
    for type_ in [
        CKM_RSA_X_509,
        CKM_RSA_PKCS,
        CKM_RSA_PKCS_OAEP,
        CKM_RSA_PKCS_PSS,
    ]
    .map(|type_| type_ as CK_MECHANISM_TYPE)
    .into_iter()
    .chain(HASHED_RSA_PKCS_MECHANISMS)
    .chain(HASHED_RSA_PSS_MECHANISMS)
    {
        let encrypt = matches!(
            type_,
            x if x == CKM_RSA_X_509 as CK_MECHANISM_TYPE
                || x == CKM_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE
        );
        let verify = type_ != CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE;
        mechanisms.push(MechanismDetails {
            type_,
            min_key_size: 1024,
            max_key_size: 4096,
            flags: ((if verify { CKF_VERIFY } else { 0 }) | if encrypt { CKF_ENCRYPT } else { 0 })
                as CK_FLAGS,
        });
    }
    for type_ in std::iter::once(CKM_ECDSA as CK_MECHANISM_TYPE).chain(HASHED_ECDSA_MECHANISMS) {
        mechanisms.push(MechanismDetails {
            type_,
            min_key_size: 224,
            max_key_size: 521,
            flags: (CKF_VERIFY | CKF_EC_F_P | CKF_EC_NAMEDCURVE) as CK_FLAGS,
        });
    }
    mechanisms.push(MechanismDetails {
        type_: CKM_EDDSA as CK_MECHANISM_TYPE,
        min_key_size: 255,
        max_key_size: 448,
        flags: CKF_VERIFY as CK_FLAGS,
    });
    mechanisms.push(MechanismDetails {
        type_: CKM_ML_DSA as CK_MECHANISM_TYPE,
        min_key_size: 1312,
        max_key_size: 2592,
        flags: CKF_VERIFY as CK_FLAGS,
    });
    mechanisms.push(MechanismDetails {
        type_: CKM_HASH_ML_DSA as CK_MECHANISM_TYPE,
        min_key_size: 1312,
        max_key_size: 2592,
        flags: CKF_VERIFY as CK_FLAGS,
    });
    mechanisms.push(MechanismDetails {
        type_: CKM_ML_KEM as CK_MECHANISM_TYPE,
        min_key_size: 800,
        max_key_size: 1568,
        flags: CKF_ENCAPSULATE as CK_FLAGS,
    });
    for (type_, size) in [
        (CKM_PKCS11RS_MLKEM768_P256, 1249),
        (CKM_PKCS11RS_MLKEM768_X25519, 1216),
        (CKM_PKCS11RS_MLKEM1024_P384, 1665),
    ] {
        mechanisms.push(MechanismDetails {
            type_,
            min_key_size: size,
            max_key_size: size,
            flags: CKF_ENCAPSULATE as CK_FLAGS,
        });
    }
    for (type_, size) in [
        (CKM_PKCS11RS_MLDSA44_P256, 1377),
        (CKM_PKCS11RS_MLDSA65_P384, 2049),
        (CKM_PKCS11RS_MLDSA87_P384, 2689),
        (CKM_PKCS11RS_MLDSA44_ED25519, 1344),
    ] {
        mechanisms.push(MechanismDetails {
            type_,
            min_key_size: size,
            max_key_size: size,
            flags: CKF_VERIFY as _,
        });
    }
    mechanisms.push(MechanismDetails {
        type_: CKM_PKCS11RS_PROJECT_PUBLIC_KEY,
        min_key_size: 0,
        max_key_size: 0,
        flags: CKF_DERIVE as CK_FLAGS,
    });
    mechanisms
}

pub(crate) fn software_private_mechanisms() -> Vec<MechanismDetails> {
    // C_GetMechanismInfo cannot filter by curve or storage location. These
    // ranges are therefore the envelope of all supported software session
    // private keys; CKA_EC_PARAMS or the selected key handle chooses the exact
    // curve for an operation.
    let mut mechanisms = vec![
        MechanismDetails {
            type_: CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            min_key_size: 1024,
            max_key_size: 4096,
            flags: CKF_GENERATE_KEY_PAIR as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            min_key_size: 224,
            max_key_size: 521,
            flags: (CKF_GENERATE_KEY_PAIR | CKF_EC_F_P | CKF_EC_NAMEDCURVE) as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            min_key_size: 255,
            max_key_size: 448,
            flags: (CKF_GENERATE_KEY_PAIR | CKF_EC_NAMEDCURVE | CKF_EC_CURVENAME) as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            min_key_size: 255,
            max_key_size: 448,
            flags: (CKF_GENERATE_KEY_PAIR | CKF_EC_NAMEDCURVE | CKF_EC_CURVENAME) as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            min_key_size: 1312,
            max_key_size: 2592,
            flags: CKF_GENERATE_KEY_PAIR as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_ML_DSA as CK_MECHANISM_TYPE,
            min_key_size: 1312,
            max_key_size: 2592,
            flags: CKF_SIGN as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_HASH_ML_DSA as CK_MECHANISM_TYPE,
            min_key_size: 1312,
            max_key_size: 2592,
            flags: CKF_SIGN as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            min_key_size: 800,
            max_key_size: 1568,
            flags: CKF_GENERATE_KEY_PAIR as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_ML_KEM as CK_MECHANISM_TYPE,
            min_key_size: 800,
            max_key_size: 1568,
            flags: (CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN,
            min_key_size: 1377,
            max_key_size: 1377,
            flags: (CKF_GENERATE_KEY_PAIR) as _,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLDSA44_P256,
            min_key_size: 1377,
            max_key_size: 1377,
            flags: (CKF_SIGN | CKF_VERIFY) as _,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN,
            min_key_size: 2049,
            max_key_size: 2049,
            flags: (CKF_GENERATE_KEY_PAIR) as _,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLDSA65_P384,
            min_key_size: 2049,
            max_key_size: 2049,
            flags: (CKF_SIGN | CKF_VERIFY) as _,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN,
            min_key_size: 2689,
            max_key_size: 2689,
            flags: (CKF_GENERATE_KEY_PAIR) as _,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLDSA87_P384,
            min_key_size: 2689,
            max_key_size: 2689,
            flags: (CKF_SIGN | CKF_VERIFY) as _,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN,
            min_key_size: 1344,
            max_key_size: 1344,
            flags: CKF_GENERATE_KEY_PAIR as _,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLDSA44_ED25519,
            min_key_size: 1344,
            max_key_size: 1344,
            flags: (CKF_SIGN | CKF_VERIFY) as _,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN,
            min_key_size: 1249,
            max_key_size: 1249,
            flags: CKF_GENERATE_KEY_PAIR as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLKEM768_P256,
            min_key_size: 1249,
            max_key_size: 1249,
            flags: (CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN,
            min_key_size: 1216,
            max_key_size: 1216,
            flags: CKF_GENERATE_KEY_PAIR as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLKEM768_X25519,
            min_key_size: 1216,
            max_key_size: 1216,
            flags: (CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN,
            min_key_size: 1665,
            max_key_size: 1665,
            flags: CKF_GENERATE_KEY_PAIR as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_MLKEM1024_P384,
            min_key_size: 1665,
            max_key_size: 1665,
            flags: (CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            min_key_size: 224,
            max_key_size: 521,
            flags: CKF_DERIVE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
            min_key_size: 224,
            max_key_size: 521,
            flags: CKF_DERIVE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_ECDH1_COFACTOR_DERIVE as CK_MECHANISM_TYPE,
            min_key_size: 224,
            max_key_size: 521,
            flags: CKF_DERIVE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_EDDSA as CK_MECHANISM_TYPE,
            min_key_size: 255,
            max_key_size: 448,
            flags: CKF_SIGN as CK_FLAGS,
        },
    ];
    for type_ in HASH_ML_DSA_MECHANISMS {
        mechanisms.push(MechanismDetails {
            type_,
            min_key_size: 1312,
            max_key_size: 2592,
            flags: CKF_SIGN as CK_FLAGS,
        });
    }
    for type_ in [
        CKM_RSA_X_509,
        CKM_RSA_PKCS,
        CKM_RSA_PKCS_OAEP,
        CKM_RSA_PKCS_PSS,
    ]
    .map(|type_| type_ as CK_MECHANISM_TYPE)
    .into_iter()
    .chain(HASHED_RSA_PKCS_MECHANISMS)
    .chain(HASHED_RSA_PSS_MECHANISMS)
    {
        let decrypt = matches!(
            type_,
            x if x == CKM_RSA_X_509 as CK_MECHANISM_TYPE
                || x == CKM_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE
        );
        let sign = type_ != CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE;
        mechanisms.push(MechanismDetails {
            type_,
            min_key_size: 1024,
            max_key_size: 4096,
            flags: ((if sign { CKF_SIGN } else { 0 }) | if decrypt { CKF_DECRYPT } else { 0 })
                as CK_FLAGS,
        });
    }
    for type_ in std::iter::once(CKM_ECDSA as CK_MECHANISM_TYPE).chain(HASHED_ECDSA_MECHANISMS) {
        mechanisms.push(MechanismDetails {
            type_,
            min_key_size: 224,
            max_key_size: 521,
            flags: (CKF_SIGN | CKF_EC_F_P | CKF_EC_NAMEDCURVE) as CK_FLAGS,
        });
    }
    mechanisms.push(MechanismDetails {
        type_: CKM_SLH_DSA_KEY_PAIR_GEN as _,
        min_key_size: 32,
        max_key_size: 64,
        flags: CKF_GENERATE_KEY_PAIR as _,
    });
    mechanisms.extend(
        [CKM_SLH_DSA, CKM_HASH_SLH_DSA]
            .into_iter()
            .chain(crate::slh_dsa_mechanisms::HASH_MECHANISMS.map(|(mechanism, _)| mechanism))
            .map(|mechanism| MechanismDetails {
                type_: mechanism as _,
                min_key_size: 32,
                max_key_size: 64,
                flags: (CKF_SIGN | CKF_VERIFY) as _,
            }),
    );
    mechanisms
}

pub(crate) fn software_secret_mechanisms() -> Vec<MechanismDetails> {
    let mut mechanisms = vec![
        MechanismDetails {
            type_: CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
            min_key_size: 1,
            max_key_size: 1024,
            flags: CKF_GENERATE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_AES_KEY_GEN as CK_MECHANISM_TYPE,
            min_key_size: 16,
            max_key_size: 32,
            flags: CKF_GENERATE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_DES3_KEY_GEN as CK_MECHANISM_TYPE,
            min_key_size: 24,
            max_key_size: 24,
            flags: CKF_GENERATE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_PKCS5_PBKD2 as CK_MECHANISM_TYPE,
            min_key_size: 1,
            max_key_size: 1024,
            flags: CKF_GENERATE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_HKDF_DERIVE as CK_MECHANISM_TYPE,
            min_key_size: 20,
            max_key_size: 64,
            flags: CKF_DERIVE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_SP800_108_COUNTER_KDF as CK_MECHANISM_TYPE,
            // SP800-108 mechanism information reports base-key sizes in bits.
            min_key_size: 128,
            max_key_size: 256,
            flags: CKF_DERIVE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_CONCATENATE_BASE_AND_KEY as CK_MECHANISM_TYPE,
            min_key_size: 1,
            max_key_size: 1024,
            flags: CKF_DERIVE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_CONCATENATE_BASE_AND_DATA as CK_MECHANISM_TYPE,
            min_key_size: 1,
            max_key_size: 1024,
            flags: CKF_DERIVE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_EXTRACT_KEY_FROM_KEY as CK_MECHANISM_TYPE,
            min_key_size: 1,
            max_key_size: 1024,
            flags: CKF_DERIVE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_SHA256_KEY_DERIVATION as CK_MECHANISM_TYPE,
            min_key_size: 1,
            max_key_size: 1024,
            flags: CKF_DERIVE as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
            min_key_size: 1024,
            max_key_size: 4096,
            flags: (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE,
            min_key_size: 1024,
            max_key_size: 4096,
            flags: (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS,
        },
        MechanismDetails {
            type_: CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE,
            min_key_size: 1024,
            max_key_size: 4096,
            flags: (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS,
        },
    ];
    mechanisms.extend(
        SHA_HMAC_KEY_GENERATION.map(|(type_, _, _, _)| MechanismDetails {
            type_,
            min_key_size: 1,
            max_key_size: 1024,
            flags: CKF_GENERATE as CK_FLAGS,
        }),
    );
    for type_ in [
        CKM_AES_ECB,
        CKM_AES_CBC,
        CKM_AES_CBC_PAD,
        CKM_AES_CTR,
        CKM_AES_CCM,
        CKM_AES_GCM,
        CKM_AES_KEY_WRAP,
        CKM_AES_KEY_WRAP_KWP,
    ] {
        mechanisms.push(MechanismDetails {
            type_: type_ as CK_MECHANISM_TYPE,
            min_key_size: 16,
            max_key_size: 32,
            flags: if matches!(type_, CKM_AES_KEY_WRAP | CKM_AES_KEY_WRAP_KWP) {
                (CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP) as CK_FLAGS
            } else {
                (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
            },
        });
    }
    for type_ in [CKM_DES3_ECB, CKM_DES3_CBC, CKM_DES3_CBC_PAD] {
        mechanisms.push(MechanismDetails {
            type_: type_ as CK_MECHANISM_TYPE,
            min_key_size: 24,
            max_key_size: 24,
            flags: (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
        });
    }
    for type_ in [CKM_AES_CMAC, CKM_AES_CMAC_GENERAL, CKM_AES_GMAC] {
        mechanisms.push(MechanismDetails {
            type_: type_ as CK_MECHANISM_TYPE,
            min_key_size: 16,
            max_key_size: 32,
            flags: (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        });
    }
    for type_ in [
        CKM_SHA_1_HMAC,
        CKM_SHA_1_HMAC_GENERAL,
        CKM_SHA224_HMAC,
        CKM_SHA224_HMAC_GENERAL,
        CKM_SHA256_HMAC,
        CKM_SHA256_HMAC_GENERAL,
        CKM_SHA384_HMAC,
        CKM_SHA384_HMAC_GENERAL,
        CKM_SHA512_HMAC,
        CKM_SHA512_HMAC_GENERAL,
    ] {
        mechanisms.push(MechanismDetails {
            type_: type_ as CK_MECHANISM_TYPE,
            min_key_size: 1,
            max_key_size: 1024,
            flags: (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        });
    }
    mechanisms
}

pub(crate) const YUBIHSM_MECHANISMS: [MechanismDetails; 32] = [
    MechanismDetails {
        type_: CKM_SP800_108_COUNTER_KDF as CK_MECHANISM_TYPE,
        min_key_size: 128,
        max_key_size: 256,
        flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        min_key_size: 2048,
        max_key_size: 4096,
        flags: (CKF_HW | CKF_GENERATE_KEY_PAIR) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        min_key_size: 2048,
        max_key_size: 4096,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        min_key_size: 2048,
        max_key_size: 4096,
        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE,
        min_key_size: 2048,
        max_key_size: 4096,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE,
        min_key_size: 2048,
        max_key_size: 4096,
        flags: (CKF_HW | CKF_WRAP | CKF_UNWRAP) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_YUBICO_RSA_WRAP,
        min_key_size: 2048,
        max_key_size: 4096,
        flags: (CKF_HW | CKF_WRAP | CKF_UNWRAP) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_YUBICO_AES_CCM_WRAP,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        min_key_size: 224,
        max_key_size: 521,
        flags: (CKF_HW | CKF_GENERATE_KEY_PAIR | CKF_EC_F_P | CKF_EC_NAMEDCURVE) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_ECDSA as CK_MECHANISM_TYPE,
        min_key_size: 224,
        max_key_size: 521,
        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_EC_F_P | CKF_EC_NAMEDCURVE) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        min_key_size: 255,
        max_key_size: 255,
        flags: (CKF_HW | CKF_GENERATE_KEY_PAIR | CKF_EC_NAMEDCURVE | CKF_EC_CURVENAME) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        min_key_size: 255,
        max_key_size: 255,
        flags: (CKF_HW | CKF_GENERATE_KEY_PAIR | CKF_EC_NAMEDCURVE | CKF_EC_CURVENAME) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
        min_key_size: 224,
        max_key_size: 521,
        flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
        min_key_size: 224,
        max_key_size: 521,
        flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_EDDSA as CK_MECHANISM_TYPE,
        min_key_size: 255,
        max_key_size: 255,
        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_KEY_GEN as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_GENERATE) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_ECB as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_CBC as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_CBC_PAD as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_CTR as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_CCM as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_GCM as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_GMAC as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_CMAC as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE,
        min_key_size: 16,
        max_key_size: 32,
        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        min_key_size: 20,
        max_key_size: 64,
        flags: (CKF_HW | CKF_GENERATE) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA_1_HMAC as CK_MECHANISM_TYPE,
        min_key_size: 1,
        max_key_size: 512,
        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
        min_key_size: 1,
        max_key_size: 512,
        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA384_HMAC as CK_MECHANISM_TYPE,
        min_key_size: 1,
        max_key_size: 1024,
        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
    },
    MechanismDetails {
        type_: CKM_SHA512_HMAC as CK_MECHANISM_TYPE,
        min_key_size: 1,
        max_key_size: 1024,
        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
    },
];

pub(crate) fn yubihsm_mechanisms(algorithms: &[u8]) -> Vec<MechanismDetails> {
    let any = |candidates: &[u8]| candidates.iter().any(|value| algorithms.contains(value));
    let has_rsa = any(&[
        YUBIHSM_ALGO_RSA_2048,
        YUBIHSM_ALGO_RSA_3072,
        YUBIHSM_ALGO_RSA_4096,
    ]);
    let has_ec = any(&[
        YUBIHSM_ALGO_EC_P224,
        YUBIHSM_ALGO_EC_P256,
        YUBIHSM_ALGO_EC_P384,
        YUBIHSM_ALGO_EC_P521,
        YUBIHSM_ALGO_EC_K256,
        YUBIHSM_ALGO_EC_BP256,
        YUBIHSM_ALGO_EC_BP384,
        YUBIHSM_ALGO_EC_BP512,
    ]);
    let has_montgomery = any(&[YUBIHSM_ALGO_X25519, YUBIHSM_ALGO_X448]);
    let has_edwards = any(&[YUBIHSM_ALGO_ED25519, YUBIHSM_ALGO_ED448]);
    let has_virtual_extensions = yubihsm_has_virtual_extensions(algorithms);
    let has_rsa_wrap = has_rsa
        && algorithms.contains(&YUBIHSM_ALGO_AES_KWP)
        && any(&[
            YUBIHSM_ALGO_RSA_OAEP_SHA1,
            YUBIHSM_ALGO_RSA_OAEP_SHA256,
            YUBIHSM_ALGO_RSA_OAEP_SHA384,
            YUBIHSM_ALGO_RSA_OAEP_SHA512,
        ]);
    let has_rsa_pkcs_wrap = has_rsa && has_virtual_extensions;
    let rsa_sizes: Vec<CK_ULONG> = algorithms
        .iter()
        .filter_map(|algorithm| match *algorithm {
            YUBIHSM_ALGO_RSA_2048 => Some(2048),
            YUBIHSM_ALGO_RSA_3072 => Some(3072),
            YUBIHSM_ALGO_RSA_4096 => Some(4096),
            _ => None,
        })
        .collect();
    let ec_sizes: Vec<CK_ULONG> = algorithms
        .iter()
        .filter_map(|algorithm| match *algorithm {
            YUBIHSM_ALGO_EC_P224 => Some(224),
            YUBIHSM_ALGO_EC_P256 | YUBIHSM_ALGO_EC_K256 | YUBIHSM_ALGO_EC_BP256 => Some(256),
            YUBIHSM_ALGO_EC_P384 | YUBIHSM_ALGO_EC_BP384 => Some(384),
            YUBIHSM_ALGO_EC_BP512 => Some(512),
            YUBIHSM_ALGO_EC_P521 => Some(521),
            _ => None,
        })
        .collect();
    let montgomery_sizes: Vec<CK_ULONG> = algorithms
        .iter()
        .filter_map(|algorithm| match *algorithm {
            YUBIHSM_ALGO_X25519 => Some(255),
            YUBIHSM_ALGO_X448 => Some(448),
            _ => None,
        })
        .collect();
    let edwards_sizes: Vec<CK_ULONG> = algorithms
        .iter()
        .filter_map(|algorithm| match *algorithm {
            YUBIHSM_ALGO_ED25519 => Some(255),
            YUBIHSM_ALGO_ED448 => Some(448),
            _ => None,
        })
        .collect();
    let mut derive_sizes = ec_sizes.clone();
    derive_sizes.extend_from_slice(&montgomery_sizes);
    let aes_sizes: Vec<CK_ULONG> = algorithms
        .iter()
        .filter_map(|algorithm| match *algorithm {
            YUBIHSM_ALGO_AES128 => Some(16),
            YUBIHSM_ALGO_AES192 => Some(24),
            YUBIHSM_ALGO_AES256 => Some(32),
            _ => None,
        })
        .collect();
    let ccm_wrap_sizes: Vec<CK_ULONG> = algorithms
        .iter()
        .filter_map(|algorithm| match *algorithm {
            YUBIHSM_ALGO_AES128_CCM_WRAP => Some(16),
            YUBIHSM_ALGO_AES192_CCM_WRAP => Some(24),
            YUBIHSM_ALGO_AES256_CCM_WRAP => Some(32),
            _ => None,
        })
        .collect();
    let mut mechanisms: Vec<MechanismDetails> = YUBIHSM_MECHANISMS
        .iter()
        .filter_map(|details| {
            let mut details = *details;
            let sizes: &[CK_ULONG] = match details.type_ {
                y if y == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || y == CKM_RSA_PKCS as CK_MECHANISM_TYPE
                    || y == CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE
                    || y == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE
                    || y == CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE
                    || y == CKM_YUBICO_RSA_WRAP =>
                {
                    &rsa_sizes
                }
                y if y == CKM_YUBICO_AES_CCM_WRAP => &ccm_wrap_sizes,
                y if y == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || y == CKM_ECDSA as CK_MECHANISM_TYPE =>
                {
                    &ec_sizes
                }
                y if y == CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE => &montgomery_sizes,
                y if y == CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || y == CKM_EDDSA as CK_MECHANISM_TYPE =>
                {
                    &edwards_sizes
                }
                y if y == CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE
                    || y == CKM_PKCS11RS_PREFIXED_ECDH_DERIVE =>
                {
                    &derive_sizes
                }
                y if y == CKM_AES_KEY_GEN as CK_MECHANISM_TYPE
                    || y == CKM_AES_ECB as CK_MECHANISM_TYPE
                    || y == CKM_AES_CBC as CK_MECHANISM_TYPE
                    || y == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE
                    || y == CKM_AES_CTR as CK_MECHANISM_TYPE
                    || y == CKM_AES_CCM as CK_MECHANISM_TYPE
                    || y == CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE
                    || y == CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE
                    || y == CKM_AES_GCM as CK_MECHANISM_TYPE
                    || y == CKM_AES_GMAC as CK_MECHANISM_TYPE
                    || y == CKM_AES_CMAC as CK_MECHANISM_TYPE
                    || y == CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE
                    || y == CKM_SP800_108_COUNTER_KDF as CK_MECHANISM_TYPE =>
                {
                    &aes_sizes
                }
                _ => &[],
            };
            if let (Some(minimum), Some(maximum)) = (sizes.iter().min(), sizes.iter().max()) {
                let scale = if details.type_ == CKM_SP800_108_COUNTER_KDF as CK_MECHANISM_TYPE {
                    8
                } else {
                    1
                };
                details.min_key_size = *minimum * scale;
                details.max_key_size = *maximum * scale;
            }
            let supported = match details.type_ {
                x if x == CKM_SP800_108_COUNTER_KDF as CK_MECHANISM_TYPE => {
                    !aes_sizes.is_empty() && algorithms.contains(&YUBIHSM_ALGO_AES_ECB)
                }
                x if x == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => has_rsa,
                x if x == CKM_RSA_PKCS as CK_MECHANISM_TYPE => {
                    details.flags = CKF_HW as CK_FLAGS;
                    let can_sign = any(&[
                        YUBIHSM_ALGO_RSA_PKCS1_SHA1,
                        YUBIHSM_ALGO_RSA_PKCS1_SHA256,
                        YUBIHSM_ALGO_RSA_PKCS1_SHA384,
                        YUBIHSM_ALGO_RSA_PKCS1_SHA512,
                    ]);
                    if can_sign {
                        details.flags |= (CKF_SIGN | CKF_VERIFY) as CK_FLAGS;
                    }
                    let can_decrypt = algorithms.contains(&YUBIHSM_ALGO_RSA_PKCS1_DECRYPT);
                    if can_decrypt {
                        details.flags |= (CKF_DECRYPT | CKF_ENCRYPT) as CK_FLAGS;
                    }
                    if has_rsa_pkcs_wrap {
                        details.flags |= (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS;
                    }
                    has_rsa && (can_sign || can_decrypt || has_rsa_pkcs_wrap)
                }
                x if x == CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE => {
                    has_rsa
                        && any(&[
                            YUBIHSM_ALGO_RSA_PSS_SHA1,
                            YUBIHSM_ALGO_RSA_PSS_SHA256,
                            YUBIHSM_ALGO_RSA_PSS_SHA384,
                            YUBIHSM_ALGO_RSA_PSS_SHA512,
                        ])
                }
                x if x == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE => {
                    has_rsa
                        && any(&[
                            YUBIHSM_ALGO_RSA_OAEP_SHA1,
                            YUBIHSM_ALGO_RSA_OAEP_SHA256,
                            YUBIHSM_ALGO_RSA_OAEP_SHA384,
                            YUBIHSM_ALGO_RSA_OAEP_SHA512,
                        ])
                }
                x if x == CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE || x == CKM_YUBICO_RSA_WRAP => {
                    has_rsa_wrap
                }
                x if x == CKM_YUBICO_AES_CCM_WRAP => !ccm_wrap_sizes.is_empty(),
                x if x == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE => has_ec,
                x if x == CKM_ECDSA as CK_MECHANISM_TYPE => {
                    has_ec
                        && any(&[
                            YUBIHSM_ALGO_EC_ECDSA_SHA1,
                            YUBIHSM_ALGO_EC_ECDSA_SHA256,
                            YUBIHSM_ALGO_EC_ECDSA_SHA384,
                            YUBIHSM_ALGO_EC_ECDSA_SHA512,
                        ])
                }
                x if x == CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE => has_montgomery,
                x if x == CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => has_edwards,
                x if x == CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE => has_ec || has_montgomery,
                x if x == CKM_PKCS11RS_PREFIXED_ECDH_DERIVE => has_ec || has_montgomery,
                x if x == CKM_EDDSA as CK_MECHANISM_TYPE => has_edwards,
                x if x == CKM_AES_KEY_GEN as CK_MECHANISM_TYPE => any(&[
                    YUBIHSM_ALGO_AES128,
                    YUBIHSM_ALGO_AES192,
                    YUBIHSM_ALGO_AES256,
                ]),
                x if x == CKM_AES_ECB as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_AES_ECB)
                }
                x if x == CKM_AES_CBC as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_AES_CBC)
                }
                x if x == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_AES_CBC)
                }
                x if x == CKM_AES_CTR as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_AES_ECB)
                }
                x if x == CKM_AES_CCM as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_AES_ECB)
                        && algorithms.contains(&YUBIHSM_ALGO_AES_CBC)
                }
                x if x == CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE
                    || x == CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE =>
                {
                    algorithms.contains(&YUBIHSM_ALGO_AES_ECB)
                }
                x if x == CKM_AES_GCM as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_AES_ECB)
                }
                x if x == CKM_AES_GMAC as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_AES_ECB)
                }
                x if x == CKM_AES_CMAC as CK_MECHANISM_TYPE
                    || x == CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE =>
                {
                    algorithms.contains(&YUBIHSM_ALGO_AES_ECB)
                }
                x if x == CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE => any(&[
                    YUBIHSM_ALGO_HMAC_SHA1,
                    YUBIHSM_ALGO_HMAC_SHA256,
                    YUBIHSM_ALGO_HMAC_SHA384,
                    YUBIHSM_ALGO_HMAC_SHA512,
                ]),
                x if x == CKM_SHA_1_HMAC as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_HMAC_SHA1)
                }
                x if x == CKM_SHA256_HMAC as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_HMAC_SHA256)
                }
                x if x == CKM_SHA384_HMAC as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_HMAC_SHA384)
                }
                x if x == CKM_SHA512_HMAC as CK_MECHANISM_TYPE => {
                    algorithms.contains(&YUBIHSM_ALGO_HMAC_SHA512)
                }
                _ => false,
            };
            supported.then_some(details)
        })
        .collect();
    mechanisms.extend(SHA_HMAC_KEY_GENERATION.into_iter().filter_map(
        |(type_, _, algorithm, length)| {
            algorithms.contains(&algorithm).then_some(MechanismDetails {
                type_,
                min_key_size: length,
                max_key_size: length,
                flags: (CKF_HW | CKF_GENERATE) as CK_FLAGS,
            })
        },
    ));
    for (base, sizes, generation, operation, flags) in [
        (
            YUBIHSM_ALGO_ML_DSA_44,
            [1312, 1952, 2592],
            CKM_ML_DSA_KEY_PAIR_GEN,
            CKM_ML_DSA,
            CKF_SIGN | CKF_VERIFY,
        ),
        (
            YUBIHSM_ALGO_ML_KEM_512,
            [800, 1184, 1568],
            CKM_ML_KEM_KEY_PAIR_GEN,
            CKM_ML_KEM,
            CKF_ENCAPSULATE | CKF_DECAPSULATE,
        ),
    ] {
        let sizes: Vec<CK_ULONG> = sizes
            .into_iter()
            .enumerate()
            .filter_map(|(i, size)| algorithms.contains(&(base + i as u8)).then_some(size))
            .collect();
        if let (Some(min), Some(max)) = (sizes.iter().min(), sizes.iter().max()) {
            if operation == CKM_ML_DSA {
                for type_ in std::iter::once(CKM_HASH_ML_DSA as CK_MECHANISM_TYPE)
                    .chain(HASH_ML_DSA_MECHANISMS)
                {
                    mechanisms.push(MechanismDetails {
                        type_,
                        min_key_size: *min,
                        max_key_size: *max,
                        flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as _,
                    });
                }
            }
            for (kind, flags) in [
                (generation, CKF_HW | CKF_GENERATE_KEY_PAIR),
                (operation, CKF_HW | flags),
            ] {
                mechanisms.push(MechanismDetails {
                    type_: kind as _,
                    min_key_size: *min,
                    max_key_size: *max,
                    flags: flags as _,
                });
            }
        }
    }
    for suite in crate::CompositeMlDsaConstruction::ALL {
        if algorithms.contains(&crate::yubihsm_composite_ml_dsa_algorithm(suite)) {
            let size = suite.public_key_length() as CK_ULONG;
            mechanisms.push(MechanismDetails {
                type_: crate::composite_ml_dsa_keypair(suite),
                min_key_size: size,
                max_key_size: size,
                flags: (CKF_HW | CKF_GENERATE_KEY_PAIR) as _,
            });
            mechanisms.push(MechanismDetails {
                type_: crate::composite_ml_dsa_operation(suite),
                min_key_size: size,
                max_key_size: size,
                flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as _,
            });
        }
    }
    for (algorithm, size, generation, operation) in [
        (
            YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256,
            1249,
            CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN,
            CKM_PKCS11RS_MLKEM768_P256,
        ),
        (
            YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519,
            1216,
            CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN,
            CKM_PKCS11RS_MLKEM768_X25519,
        ),
        (
            YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384,
            1665,
            CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN,
            CKM_PKCS11RS_MLKEM1024_P384,
        ),
    ] {
        if algorithms.contains(&algorithm) {
            mechanisms.push(MechanismDetails {
                type_: generation,
                min_key_size: size,
                max_key_size: size,
                flags: (CKF_HW | CKF_GENERATE_KEY_PAIR) as CK_FLAGS,
            });
            mechanisms.push(MechanismDetails {
                type_: operation,
                min_key_size: size,
                max_key_size: size,
                flags: (CKF_HW | CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
            });
        }
    }
    for (algorithm, type_) in [
        (YUBIHSM_ALGO_RSA_PKCS1_SHA1, CKM_SHA1_RSA_PKCS),
        (YUBIHSM_ALGO_RSA_PKCS1_SHA256, CKM_SHA256_RSA_PKCS),
        (YUBIHSM_ALGO_RSA_PKCS1_SHA384, CKM_SHA384_RSA_PKCS),
        (YUBIHSM_ALGO_RSA_PKCS1_SHA512, CKM_SHA512_RSA_PKCS),
    ] {
        if let (true, Some(min_key_size), Some(max_key_size)) = (
            has_rsa && algorithms.contains(&algorithm),
            rsa_sizes.iter().min(),
            rsa_sizes.iter().max(),
        ) {
            mechanisms.push(MechanismDetails {
                type_: type_ as CK_MECHANISM_TYPE,
                min_key_size: *min_key_size,
                max_key_size: *max_key_size,
                flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
            });
        }
    }
    for (algorithm, type_) in [
        (YUBIHSM_ALGO_RSA_PSS_SHA1, CKM_SHA1_RSA_PKCS_PSS),
        (YUBIHSM_ALGO_RSA_PSS_SHA256, CKM_SHA256_RSA_PKCS_PSS),
        (YUBIHSM_ALGO_RSA_PSS_SHA384, CKM_SHA384_RSA_PKCS_PSS),
        (YUBIHSM_ALGO_RSA_PSS_SHA512, CKM_SHA512_RSA_PKCS_PSS),
    ] {
        if let (true, Some(min_key_size), Some(max_key_size)) = (
            has_rsa && algorithms.contains(&algorithm),
            rsa_sizes.iter().min(),
            rsa_sizes.iter().max(),
        ) {
            mechanisms.push(MechanismDetails {
                type_: type_ as CK_MECHANISM_TYPE,
                min_key_size: *min_key_size,
                max_key_size: *max_key_size,
                flags: (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
            });
        }
    }
    for (algorithm, type_) in [
        (YUBIHSM_ALGO_EC_ECDSA_SHA1, CKM_ECDSA_SHA1),
        (YUBIHSM_ALGO_EC_ECDSA_SHA256, CKM_ECDSA_SHA256),
        (YUBIHSM_ALGO_EC_ECDSA_SHA384, CKM_ECDSA_SHA384),
        (YUBIHSM_ALGO_EC_ECDSA_SHA512, CKM_ECDSA_SHA512),
    ] {
        if let (true, Some(min_key_size), Some(max_key_size)) = (
            has_ec && algorithms.contains(&algorithm),
            ec_sizes.iter().min(),
            ec_sizes.iter().max(),
        ) {
            mechanisms.push(MechanismDetails {
                type_: type_ as CK_MECHANISM_TYPE,
                min_key_size: *min_key_size,
                max_key_size: *max_key_size,
                flags: (CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_EC_F_P | CKF_EC_NAMEDCURVE)
                    as CK_FLAGS,
            });
        }
    }
    if has_virtual_extensions {
        for native in [
            MechanismDetails {
                type_: CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
                min_key_size: 256,
                max_key_size: 256,
                flags: (CKF_HW | CKF_GENERATE_KEY_PAIR | CKF_EC_F_P | CKF_EC_NAMEDCURVE)
                    as CK_FLAGS,
            },
            MechanismDetails {
                type_: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
                min_key_size: 256,
                max_key_size: 256,
                flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
            },
            MechanismDetails {
                type_: CKM_SP800_108_COUNTER_KDF as CK_MECHANISM_TYPE,
                min_key_size: 128,
                max_key_size: 256,
                flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
            },
            MechanismDetails {
                type_: CKM_CONCATENATE_BASE_AND_KEY as CK_MECHANISM_TYPE,
                min_key_size: 1,
                max_key_size: 1024,
                flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
            },
            MechanismDetails {
                type_: CKM_CONCATENATE_BASE_AND_DATA as CK_MECHANISM_TYPE,
                min_key_size: 1,
                max_key_size: 1024,
                flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
            },
            MechanismDetails {
                type_: CKM_EXTRACT_KEY_FROM_KEY as CK_MECHANISM_TYPE,
                min_key_size: 1,
                max_key_size: 1024,
                flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
            },
            MechanismDetails {
                type_: CKM_SHA256_KEY_DERIVATION as CK_MECHANISM_TYPE,
                min_key_size: 1,
                max_key_size: 1024,
                flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
            },
            MechanismDetails {
                type_: CKM_AES_CMAC as CK_MECHANISM_TYPE,
                min_key_size: 16,
                max_key_size: 32,
                flags: (CKF_HW | CKF_VERIFY) as CK_FLAGS,
            },
            MechanismDetails {
                type_: CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE,
                min_key_size: 16,
                max_key_size: 32,
                flags: (CKF_HW | CKF_VERIFY) as CK_FLAGS,
            },
        ] {
            if let Some(existing) = mechanisms
                .iter_mut()
                .find(|mechanism| mechanism.type_ == native.type_)
            {
                existing.min_key_size = existing.min_key_size.min(native.min_key_size);
                existing.max_key_size = existing.max_key_size.max(native.max_key_size);
                existing.flags |= native.flags;
            } else {
                mechanisms.push(native);
            }
        }
    }
    mechanisms
}

pub(crate) fn mechanism_details(
    mechanisms: &[MechanismDetails],
    type_: CK_MECHANISM_TYPE,
) -> Result<MechanismDetails, Error> {
    mechanisms
        .iter()
        .copied()
        .find(|mechanism| mechanism.type_ == type_)
        .ok_or(CKR_MECHANISM_INVALID.into())
}

pub(crate) fn require_slot_mechanism(
    ctx: &SlotContext,
    slot_id: CK_SLOT_ID,
    type_: CK_MECHANISM_TYPE,
    operation: CK_FLAGS,
) -> Result<MechanismDetails, Error> {
    let details = mechanism_details(&ctx.get_slot(slot_id)?.mechanisms(), type_)?;
    if details.flags & operation == 0 {
        return Err(CKR_MECHANISM_INVALID.into());
    }
    Ok(details)
}

pub(crate) fn require_key_mechanism(
    key: &TokenObject,
    type_: CK_MECHANISM_TYPE,
) -> Result<(), Error> {
    if !key.allows_mechanism(type_) {
        return Err(CKR_MECHANISM_INVALID.into());
    }
    Ok(())
}

/// Return the library-owned, NUL-terminated symbolic name for a mechanism
/// recognized by this PKCS11RS build, or NULL for an unknown value.
#[unsafe(no_mangle)]
pub extern "C" fn PKCS11RS_GetMechanismName(
    type_: CK_MECHANISM_TYPE,
) -> *const std::os::raw::c_char {
    mechanism_name(type_).map_or(std::ptr::null(), std::ffi::CStr::as_ptr)
}

ffi_entry_point! {
    pub fn C_GetMechanismList(
        slotID: CK_SLOT_ID,
        mechanism_list: *mut CK_MECHANISM_TYPE,
        count: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(
            2,
            "C_GetMechanismList called with {:?}",
            (slotID, mechanism_list, count)
        );
        map(get_mechanism_list(slotID, mechanism_list, count))
    }
}

pub(crate) fn get_mechanism_list(
    slotID: CK_SLOT_ID,
    mechanism_list: *mut CK_MECHANISM_TYPE,
    count: CK_ULONG_PTR,
) -> Result<(), Error> {
    // SAFETY: count and the optional counted mechanism array are
    // exclusive, disjoint outputs for this call.
    let output = unsafe { crate::api::output::Output::new(mechanism_list, count) }?;
    with_slot_context_mut(slotID, |ctx| {
        let mechanisms = ctx.get_present_slot(slotID)?.mechanisms();
        output.write_list(&mechanisms, |mechanism| mechanism.type_)?;
        log!(
            2,
            "C_GetMechanismList returning {} entries",
            mechanisms.len()
        );
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_GetMechanismInfo(
        slotID: CK_SLOT_ID,
        type_: CK_MECHANISM_TYPE,
        info_ptr: *mut CK_MECHANISM_INFO,
    ) -> CK_RV {
        log!(
            2,
            "C_GetMechanismInfo called with {:?}",
            (slotID, type_, info_ptr)
        );
        map(get_mechanism_info(slotID, type_, info_ptr))
    }
}

pub(crate) fn get_mechanism_info(
    slotID: CK_SLOT_ID,
    type_: CK_MECHANISM_TYPE,
    info_ptr: CK_MECHANISM_INFO_PTR,
) -> Result<(), Error> {
    // SAFETY: The caller grants exclusive access to info_ptr during this call. The helper checks
    // null and alignment.
    let info = unsafe { as_mut(info_ptr) }?;
    with_slot_context_mut(slotID, |ctx| {
        let mechanisms = ctx.get_present_slot(slotID)?.mechanisms();

        let mechanism = mechanism_details(&mechanisms, type_)?;
        info.ulMinKeySize = mechanism.min_key_size;
        info.ulMaxKeySize = mechanism.max_key_size;
        info.flags = mechanism.flags;
        log!(2, "C_GetMechanismInfo returning {:?}", info);
        Ok(())
    })
}

#[cfg(test)]
mod name_tests {
    use super::*;

    #[test]
    fn mechanism_names_include_standard_and_vendor_values() {
        assert_eq!(
            mechanism_name(CKM_RSA_PKCS as CK_MECHANISM_TYPE).and_then(|name| name.to_str().ok()),
            Some("CKM_RSA_PKCS")
        );
        assert_eq!(
            mechanism_name(CKM_YUBICO_RSA_WRAP).and_then(|name| name.to_str().ok()),
            Some("CKM_YUBICO_RSA_WRAP")
        );
        assert_eq!(
            mechanism_name(CKM_PKCS11RS_FIDO_ASSERTION).and_then(|name| name.to_str().ok()),
            Some("CKM_PKCS11RS_FIDO_ASSERTION")
        );
        assert_eq!(
            mechanism_name(CKM_PKCS11RS_PREFIXED_ECDH_DERIVE).and_then(|name| name.to_str().ok()),
            Some("CKM_PKCS11RS_PREFIXED_ECDH_DERIVE")
        );
        assert_eq!(mechanism_name(CK_ULONG::MAX), None);
    }

    #[test]
    fn prefixed_ecdh_advertises_for_standard_and_virtual_ecdh_keys() {
        let mechanisms = yubihsm_mechanisms(&[YUBIHSM_ALGO_EC_P256]);
        let details = mechanisms
            .iter()
            .find(|details| details.type_ == CKM_PKCS11RS_PREFIXED_ECDH_DERIVE)
            .unwrap();
        assert_eq!(details.min_key_size, 256);
        assert_eq!(details.max_key_size, 256);
        assert_eq!(details.flags, (CKF_HW | CKF_DERIVE) as CK_FLAGS);

        let mechanisms =
            yubihsm_mechanisms(&[YUBIHSM_ALGO_EC_P256, YUBIHSM_ALGO_X25519, YUBIHSM_ALGO_X448]);
        let details = mechanisms
            .iter()
            .find(|details| details.type_ == CKM_PKCS11RS_PREFIXED_ECDH_DERIVE)
            .unwrap();
        assert_eq!(details.min_key_size, 255);
        assert_eq!(details.max_key_size, 448);
        assert_eq!(details.flags, (CKF_HW | CKF_DERIVE) as CK_FLAGS);
    }

    #[test]
    fn virtual_curve_extensions_report_their_full_field_size_range() {
        let mechanisms = yubihsm_mechanisms(&[
            YUBIHSM_ALGO_X25519,
            YUBIHSM_ALGO_X448,
            YUBIHSM_ALGO_ED25519,
            YUBIHSM_ALGO_ED448,
        ]);
        for mechanism_type in [
            CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            CKM_EDDSA as CK_MECHANISM_TYPE,
            CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
        ] {
            let details = mechanisms
                .iter()
                .find(|details| details.type_ == mechanism_type)
                .unwrap();
            assert_eq!((details.min_key_size, details.max_key_size), (255, 448));
        }
    }

    #[test]
    fn rsa_pkcs_wrap_flags_require_an_actual_virtual_key_algorithm() {
        let algorithms = [YUBIHSM_ALGO_RSA_2048, YUBIHSM_ALGO_RSA_PKCS1_SHA256];
        let ordinary = yubihsm_mechanisms(&algorithms)
            .into_iter()
            .find(|details| details.type_ == CKM_RSA_PKCS as CK_MECHANISM_TYPE)
            .unwrap();
        assert_eq!(ordinary.flags & (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS, 0);

        let extended = yubihsm_mechanisms(&[
            YUBIHSM_ALGO_RSA_2048,
            YUBIHSM_ALGO_RSA_PKCS1_SHA256,
            YUBIHSM_ALGO_X25519,
        ])
        .into_iter()
        .find(|details| details.type_ == CKM_RSA_PKCS as CK_MECHANISM_TYPE)
        .unwrap();
        assert_eq!(
            extended.flags & (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS,
            (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS
        );
    }

    #[test]
    fn mechanism_name_extension_returns_a_static_c_string_or_null() {
        let name = PKCS11RS_GetMechanismName(CKM_SHA256 as CK_MECHANISM_TYPE);
        assert!(!name.is_null());
        assert_eq!(
            // SAFETY: The name query returns a static NUL-terminated constant for this
            // recognized value.
            unsafe { std::ffi::CStr::from_ptr(name) }.to_bytes(),
            b"CKM_SHA256"
        );
        assert!(PKCS11RS_GetMechanismName(CK_ULONG::MAX).is_null());
    }
}
