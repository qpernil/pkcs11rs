//! Translate the PKCS #11 HashML-DSA operation to the shared signer and verifier.
use crate::*;
use software_key_core::post_quantum::{MlDsaParameterSet, verify_ml_dsa_prehash};

pub(super) fn sign(
    key: &software_key_core::post_quantum::MlDsaPrivateKey,
    parameters: &PqcSignatureParameters,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let hash = parameters.prehash.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
    if data.len() != hash.digest_length() {
        return Err(CKR_DATA_LEN_RANGE.into());
    }
    key.sign_prehash(data, &parameters.context, hash, parameters.randomization())
        .map_err(|error| match error {
            software_key_core::post_quantum::MlDsaError::RandomnessUnavailable => {
                CKR_RANDOM_NO_RNG.into()
            }
            _ => CKR_FUNCTION_FAILED.into(),
        })
}

pub(super) fn verify(
    parameter_set: MlDsaParameterSet,
    public_key: &[u8],
    parameters: &PqcSignatureParameters,
    data: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let hash = parameters.prehash.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
    if data.len() != hash.digest_length() {
        return Err(CKR_DATA_LEN_RANGE.into());
    }
    verify_ml_dsa_prehash(
        parameter_set,
        public_key,
        data,
        &parameters.context,
        signature,
        hash,
    )
    .map_err(|_| CKR_SIGNATURE_INVALID.into())
}
