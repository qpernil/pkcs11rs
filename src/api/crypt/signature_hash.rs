//! Streaming message digests and ML-DSA representatives.
use crate::*;
use software_key_core::{
    digest::HashContext,
    post_quantum::{MlDsaMuContext, SignaturePrehashContext},
};

#[derive(Clone)]
pub(crate) enum SignatureHashContext {
    Digest(HashContext),
    PqcPrehash(SignaturePrehashContext),
    MlDsaMu(MlDsaMuContext),
}

impl std::fmt::Debug for SignatureHashContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignatureHashContext { .. }")
    }
}

impl SignatureHashContext {
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Self::Digest(hash) => hash.update(data),
            Self::PqcPrehash(hash) => hash.update(data),
            Self::MlDsaMu(hash) => hash.update(data),
        }
    }
    pub(crate) fn finalize(self) -> Vec<u8> {
        match self {
            Self::Digest(hash) => hash.finalize(),
            Self::PqcPrehash(hash) => hash.finalize(),
            Self::MlDsaMu(hash) => hash.finalize().to_vec(),
        }
    }
}

fn ml_dsa_public(key: Option<&PublicKeyMaterial>) -> Result<(MlDsaParameterSet, &[u8]), Error> {
    let Some(PublicKeyMaterial::MlDsa {
        parameter_set,
        public_key,
    }) = key
    else {
        return Err(CKR_KEY_TYPE_INCONSISTENT.into());
    };
    Ok((
        ml_dsa_parameter_set(*parameter_set).ok_or(CKR_KEY_TYPE_INCONSISTENT)?,
        public_key,
    ))
}

pub(super) fn context(
    mechanism: CK_MECHANISM_TYPE,
    key: Option<&PublicKeyMaterial>,
    parameters: Option<&PqcSignatureParameters>,
) -> Result<Option<SignatureHashContext>, Error> {
    if mechanism == CKM_ML_DSA as CK_MECHANISM_TYPE {
        let (set, public_key) = ml_dsa_public(key)?;
        let params = parameters.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
        let state = set
            .message_mu(public_key, &params.context)
            .map_err(|_| CKR_KEY_TYPE_INCONSISTENT)?;
        return Ok(Some(SignatureHashContext::MlDsaMu(state)));
    }
    if let Some(suite) = composite_ml_dsa_mechanism(mechanism) {
        return Ok(Some(SignatureHashContext::Digest(HashContext::new(
            suite.prehash(),
        ))));
    }
    if let Some(hash) = super::pqc_signature::module_prehash(mechanism) {
        return Ok(Some(SignatureHashContext::PqcPrehash(hash.context())));
    }
    Ok(piv_hash_mechanism(mechanism)
        .map(|hash| SignatureHashContext::Digest(HashContext::new(hash))))
}

impl PqcSignatureParameters {
    pub(crate) fn prehash_mu(
        &self,
        set: MlDsaParameterSet,
        public: &[u8],
        digest: &[u8],
    ) -> Result<[u8; 64], Error> {
        let hash = self.prehash.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
        if digest.len() != hash.digest_length() {
            return Err(CKR_DATA_LEN_RANGE.into());
        }
        set.prehash_mu(public, digest, &self.context, hash)
            .map_err(|_| CKR_KEY_TYPE_INCONSISTENT.into())
    }
}

/// Only a pure ML-DSA stream can directly supply μ. A caller-supplied digest
/// (including a 64-byte digest) always goes through the HashML-DSA domain.
pub(super) fn finish_ml_dsa(
    state: Option<SignatureHashContext>,
    key: Option<&PublicKeyMaterial>,
    parameters: &PqcSignatureParameters,
    data: &[u8],
) -> Result<[u8; 64], Error> {
    match state {
        Some(SignatureHashContext::MlDsaMu(mut state)) => {
            state.update(data);
            Ok(state.finalize())
        }
        Some(SignatureHashContext::PqcPrehash(mut state)) => {
            state.update(data);
            let (set, public) = ml_dsa_public(key)?;
            parameters.prehash_mu(set, public, &state.finalize())
        }
        None => {
            let (set, public) = ml_dsa_public(key)?;
            parameters.prehash_mu(set, public, data)
        }
        _ => Err(CKR_FUNCTION_FAILED.into()),
    }
}

/// Determine the normalized input size using a bounded, non-secret digest
/// placeholder. Length queries never hash the caller's message or clone state.
pub(super) fn input_length(
    mut mechanism: CK_MECHANISM_TYPE,
    message_length: usize,
) -> Result<(CK_MECHANISM_TYPE, usize), Error> {
    if let Some(hash) = super::pqc_signature::module_prehash(mechanism) {
        return Ok((mechanism, hash.digest_length()));
    }
    if let Some(hash) = piv_hash_mechanism(mechanism) {
        let mut digest = vec![0; hash.size()];
        normalize(&mut mechanism, &mut digest)?;
        return Ok((mechanism, digest.len()));
    }
    Ok((mechanism, message_length))
}

pub(super) fn normalize(
    mechanism: &mut CK_MECHANISM_TYPE,
    digest: &mut Vec<u8>,
) -> Result<(), Error> {
    if piv_is_hashed_rsa_pkcs(*mechanism) {
        *digest = piv_digest_info(*mechanism, digest).ok_or(CKR_MECHANISM_PARAM_INVALID)?;
        *mechanism = CKM_RSA_PKCS as _;
    } else if HASHED_RSA_PSS_MECHANISMS.contains(mechanism) {
        *mechanism = CKM_RSA_PKCS_PSS as _;
    } else if piv_is_hashed_ecdsa(*mechanism) {
        *mechanism = CKM_ECDSA as _;
    }
    Ok(())
}
