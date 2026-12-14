//! Cryptoki mechanism and parameter mappings for shared SLH-DSA operations.

use crate::pkcs11::*;
use crate::{Error, SlhDsaParameterSet};
use software_key_core::post_quantum::{SlhDsaError, SlhDsaPrehash};

macro_rules! parameter_sets {
    ($($id:ident => $set:ident),+ $(,)?) => {
        pub(crate) fn parameter_set_from_id(id: CK_ULONG) -> Result<SlhDsaParameterSet, Error> {
            match id {
                $(value if value == $id as CK_ULONG => Ok(SlhDsaParameterSet::$set),)+
                _ => Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
            }
        }

        pub(crate) const fn parameter_set_id(set: SlhDsaParameterSet) -> CK_ULONG {
            match set {
                $(SlhDsaParameterSet::$set => $id as CK_ULONG,)+
            }
        }
    };
}

parameter_sets!(
    CKP_SLH_DSA_SHA2_128S => Sha2_128s,
    CKP_SLH_DSA_SHAKE_128S => Shake128s,
    CKP_SLH_DSA_SHA2_128F => Sha2_128f,
    CKP_SLH_DSA_SHAKE_128F => Shake128f,
    CKP_SLH_DSA_SHA2_192S => Sha2_192s,
    CKP_SLH_DSA_SHAKE_192S => Shake192s,
    CKP_SLH_DSA_SHA2_192F => Sha2_192f,
    CKP_SLH_DSA_SHAKE_192F => Shake192f,
    CKP_SLH_DSA_SHA2_256S => Sha2_256s,
    CKP_SLH_DSA_SHAKE_256S => Shake256s,
    CKP_SLH_DSA_SHA2_256F => Sha2_256f,
    CKP_SLH_DSA_SHAKE_256F => Shake256f,
);

pub(crate) fn slh_dsa_error(error: SlhDsaError) -> Error {
    use SlhDsaError::*;
    Error::from(match error {
        InvalidPrivateKeyLength => CKR_KEY_SIZE_RANGE,
        InvalidPrivateKey => CKR_ATTRIBUTE_VALUE_INVALID,
        InvalidPublicKey => CKR_KEY_TYPE_INCONSISTENT,
        InvalidSignatureLength => CKR_SIGNATURE_LEN_RANGE,
        InvalidSignature => CKR_SIGNATURE_INVALID,
        InvalidContext => CKR_MECHANISM_PARAM_INVALID,
        InvalidPrehash => CKR_DATA_LEN_RANGE,
        RandomnessUnavailable => CKR_RANDOM_NO_RNG,
        SigningFailed => CKR_FUNCTION_FAILED,
        InvalidEncoding => CKR_DATA_INVALID,
    })
}

pub(crate) const HASH_MECHANISMS: [(u32, u8); 10] = [
    (CKM_HASH_SLH_DSA_SHA224, 4),
    (CKM_HASH_SLH_DSA_SHA256, 1),
    (CKM_HASH_SLH_DSA_SHA384, 2),
    (CKM_HASH_SLH_DSA_SHA512, 3),
    (CKM_HASH_SLH_DSA_SHA3_224, 7),
    (CKM_HASH_SLH_DSA_SHA3_256, 8),
    (CKM_HASH_SLH_DSA_SHA3_384, 9),
    (CKM_HASH_SLH_DSA_SHA3_512, 10),
    (CKM_HASH_SLH_DSA_SHAKE128, 11),
    (CKM_HASH_SLH_DSA_SHAKE256, 12),
];

pub(crate) fn module_prehash(mechanism: CK_MECHANISM_TYPE) -> Option<SlhDsaPrehash> {
    HASH_MECHANISMS
        .iter()
        .find(|(id, _)| *id as CK_MECHANISM_TYPE == mechanism)
        .and_then(|(_, id)| SlhDsaPrehash::from_id(*id))
}

pub(crate) fn is_mechanism(mechanism: CK_MECHANISM_TYPE) -> bool {
    mechanism == CKM_SLH_DSA as CK_MECHANISM_TYPE
        || mechanism == CKM_HASH_SLH_DSA as CK_MECHANISM_TYPE
        || module_prehash(mechanism).is_some()
}
