//! PKCS #11 identifiers and policy for RFC 10073 composite signatures.
use crate::*;

pub(crate) fn composite_ml_dsa_mechanism(
    mechanism: CK_MECHANISM_TYPE,
) -> Option<CompositeMlDsaConstruction> {
    match mechanism {
        CKM_PKCS11RS_MLDSA44_P256 => Some(CompositeMlDsaConstruction::MlDsa44P256),
        CKM_PKCS11RS_MLDSA65_P384 => Some(CompositeMlDsaConstruction::MlDsa65P384),
        CKM_PKCS11RS_MLDSA87_P384 => Some(CompositeMlDsaConstruction::MlDsa87P384),
        CKM_PKCS11RS_MLDSA44_ED25519 => Some(CompositeMlDsaConstruction::MlDsa44Ed25519),
        _ => None,
    }
}

pub(crate) fn composite_ml_dsa_generation(
    mechanism: CK_MECHANISM_TYPE,
) -> Option<CompositeMlDsaConstruction> {
    match mechanism {
        CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN => Some(CompositeMlDsaConstruction::MlDsa44P256),
        CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN => Some(CompositeMlDsaConstruction::MlDsa65P384),
        CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN => Some(CompositeMlDsaConstruction::MlDsa87P384),
        CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN => {
            Some(CompositeMlDsaConstruction::MlDsa44Ed25519)
        }
        _ => None,
    }
}

pub(crate) fn composite_ml_dsa_key_type(construction: CompositeMlDsaConstruction) -> CK_KEY_TYPE {
    match construction {
        CompositeMlDsaConstruction::MlDsa44P256 => CKK_PKCS11RS_MLDSA44_P256,
        CompositeMlDsaConstruction::MlDsa65P384 => CKK_PKCS11RS_MLDSA65_P384,
        CompositeMlDsaConstruction::MlDsa87P384 => CKK_PKCS11RS_MLDSA87_P384,
        CompositeMlDsaConstruction::MlDsa44Ed25519 => CKK_PKCS11RS_MLDSA44_ED25519,
    }
}

pub(crate) fn composite_ml_dsa_operation(
    construction: CompositeMlDsaConstruction,
) -> CK_MECHANISM_TYPE {
    match construction {
        CompositeMlDsaConstruction::MlDsa44P256 => CKM_PKCS11RS_MLDSA44_P256,
        CompositeMlDsaConstruction::MlDsa65P384 => CKM_PKCS11RS_MLDSA65_P384,
        CompositeMlDsaConstruction::MlDsa87P384 => CKM_PKCS11RS_MLDSA87_P384,
        CompositeMlDsaConstruction::MlDsa44Ed25519 => CKM_PKCS11RS_MLDSA44_ED25519,
    }
}

pub(crate) fn composite_ml_dsa_keypair(
    construction: CompositeMlDsaConstruction,
) -> CK_MECHANISM_TYPE {
    match construction {
        CompositeMlDsaConstruction::MlDsa44P256 => CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN,
        CompositeMlDsaConstruction::MlDsa65P384 => CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN,
        CompositeMlDsaConstruction::MlDsa87P384 => CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN,
        CompositeMlDsaConstruction::MlDsa44Ed25519 => CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN,
    }
}

pub(crate) fn yubihsm_composite_ml_dsa(algorithm: u8) -> Option<CompositeMlDsaConstruction> {
    match algorithm {
        68 => Some(CompositeMlDsaConstruction::MlDsa44P256),
        69 => Some(CompositeMlDsaConstruction::MlDsa65P384),
        70 => Some(CompositeMlDsaConstruction::MlDsa87P384),
        71 => Some(CompositeMlDsaConstruction::MlDsa44Ed25519),
        _ => None,
    }
}

pub(crate) fn yubihsm_composite_ml_dsa_algorithm(construction: CompositeMlDsaConstruction) -> u8 {
    match construction {
        CompositeMlDsaConstruction::MlDsa44P256 => 68,
        CompositeMlDsaConstruction::MlDsa65P384 => 69,
        CompositeMlDsaConstruction::MlDsa87P384 => 70,
        CompositeMlDsaConstruction::MlDsa44Ed25519 => 71,
    }
}

pub(crate) fn piv_composite_ml_dsa(
    algorithm: piv::Algorithm,
) -> Option<CompositeMlDsaConstruction> {
    match algorithm {
        piv::Algorithm::CompositeMlDsa44P256 => Some(CompositeMlDsaConstruction::MlDsa44P256),
        piv::Algorithm::CompositeMlDsa65P384 => Some(CompositeMlDsaConstruction::MlDsa65P384),
        piv::Algorithm::CompositeMlDsa87P384 => Some(CompositeMlDsaConstruction::MlDsa87P384),
        piv::Algorithm::CompositeMlDsa44Ed25519 => Some(CompositeMlDsaConstruction::MlDsa44Ed25519),
        _ => None,
    }
}

pub(crate) fn piv_composite_ml_dsa_algorithm(
    construction: CompositeMlDsaConstruction,
) -> piv::Algorithm {
    match construction {
        CompositeMlDsaConstruction::MlDsa44P256 => piv::Algorithm::CompositeMlDsa44P256,
        CompositeMlDsaConstruction::MlDsa65P384 => piv::Algorithm::CompositeMlDsa65P384,
        CompositeMlDsaConstruction::MlDsa87P384 => piv::Algorithm::CompositeMlDsa87P384,
        CompositeMlDsaConstruction::MlDsa44Ed25519 => piv::Algorithm::CompositeMlDsa44Ed25519,
    }
}

pub(crate) fn composite_ml_dsa_key_construction(
    key_type: CK_KEY_TYPE,
) -> Option<CompositeMlDsaConstruction> {
    CompositeMlDsaConstruction::ALL
        .into_iter()
        .find(|suite| composite_ml_dsa_key_type(*suite) == key_type)
}

pub(crate) fn composite_ml_dsa_error(
    error: software_key_core::composite_ml_dsa::CompositeMlDsaError,
) -> Error {
    use software_key_core::composite_ml_dsa::CompositeMlDsaError::*;
    Error::from(match error {
        RandomnessUnavailable => CKR_RANDOM_NO_RNG,
        InvalidContext => CKR_MECHANISM_PARAM_INVALID,
        InvalidPrehash => CKR_DATA_LEN_RANGE,
        InvalidPublicKey | InvalidPrivateKey => CKR_KEY_TYPE_INCONSISTENT,
        InvalidSignature => CKR_SIGNATURE_INVALID,
        SigningFailed | EncodingFailed => CKR_FUNCTION_FAILED,
    })
}
