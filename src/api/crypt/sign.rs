use super::{
    encrypt::{
        aes_gcm, parse_gcm_parameters, software_crypt_ecb_blocks, yubihsm_encrypt_ecb_blocks,
    },
    shared::{
        encode_pkcs1_v1_5_signature_input, yubihsm_ec_coordinate_length, yubihsm_ecdsa_signature,
    },
};
pub(crate) use crate::software_key_ops::software_aes_cmac;
use crate::*;
use software_key_core::post_quantum::{MlDsaError, MlDsaRandomization};

const AES_CMAC_LENGTH: usize = 16;

fn yubihsm_mgf1_algorithm(hash: CK_MECHANISM_TYPE) -> Result<u8, Error> {
    match hash {
        x if x == CKM_SHA_1 as CK_MECHANISM_TYPE => Ok(YUBIHSM_ALGO_MGF1_SHA1),
        x if x == CKM_SHA256 as CK_MECHANISM_TYPE => Ok(YUBIHSM_ALGO_MGF1_SHA256),
        x if x == CKM_SHA384 as CK_MECHANISM_TYPE => Ok(YUBIHSM_ALGO_MGF1_SHA384),
        x if x == CKM_SHA512 as CK_MECHANISM_TYPE => Ok(YUBIHSM_ALGO_MGF1_SHA512),
        _ => Err(CKR_MECHANISM_INVALID.into()),
    }
}

fn yubihsm_asymmetric_signature_command(
    mechanism: CK_MECHANISM_TYPE,
    pss: Option<(u8, u16, CK_MECHANISM_TYPE)>,
    key_id: u16,
    data: &[u8],
) -> Result<YubiHsmCommand, Error> {
    let digest = piv_hash_mechanism(mechanism)
        .map(|digest| hash(digest, data).map(|value| value.to_vec()))
        .transpose()?;
    if mechanism == CKM_RSA_PKCS as CK_MECHANISM_TYPE || piv_is_hashed_rsa_pkcs(mechanism) {
        let input = if piv_is_hashed_rsa_pkcs(mechanism) {
            piv_digest_info(
                mechanism,
                digest.as_deref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
            )
            .ok_or(CKR_MECHANISM_PARAM_INVALID)?
        } else {
            data.to_vec()
        };
        YubiHsmCommand::key_data(YubiHsmCommandCode::SignPkcs1, key_id, &input)
    } else if piv_is_pss_mechanism(mechanism) {
        let (mgf, salt_length, hash_mechanism) = pss.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
        let mgf = if mgf == 0 {
            yubihsm_mgf1_algorithm(hash_mechanism)?
        } else {
            mgf
        };
        YubiHsmCommand::sign_pss(key_id, mgf, salt_length, digest.as_deref().unwrap_or(data))
    } else if mechanism == CKM_EDDSA as CK_MECHANISM_TYPE {
        YubiHsmCommand::key_data(YubiHsmCommandCode::SignEddsa, key_id, data)
    } else {
        YubiHsmCommand::key_data(
            YubiHsmCommandCode::SignEcdsa,
            key_id,
            digest.as_deref().unwrap_or(data),
        )
    }
}

fn software_sign_mechanism_supported(
    key: &SoftwarePrivateKeyMaterial,
    mechanism: CK_MECHANISM_TYPE,
) -> bool {
    match key {
        SoftwarePrivateKeyMaterial::Signing(key) => match key.key_kind() {
            KeyKind::Rsa { .. } => {
                mechanism == CKM_RSA_X_509 as CK_MECHANISM_TYPE
                    || mechanism == CKM_RSA_PKCS as CK_MECHANISM_TYPE
                    || piv_is_hashed_rsa_pkcs(mechanism)
                    || piv_is_pss_mechanism(mechanism)
            }
            KeyKind::Edwards(_) => mechanism == CKM_EDDSA as CK_MECHANISM_TYPE,
            KeyKind::MlDsa(_) => is_ml_dsa_mechanism(mechanism),
            KeyKind::Ec(_) => {
                mechanism == CKM_ECDSA as CK_MECHANISM_TYPE || piv_is_hashed_ecdsa(mechanism)
            }
        },
        SoftwarePrivateKeyMaterial::Montgomery(_) => false,
        SoftwarePrivateKeyMaterial::MlKem(_) => false,
        SoftwarePrivateKeyMaterial::HybridKem(_) => false,
        SoftwarePrivateKeyMaterial::CompositeMlDsa(key) => {
            composite_ml_dsa_mechanism(mechanism) == Some(key.construction())
        }
    }
}

fn software_signature_length(key: &SoftwarePrivateKeyMaterial) -> Result<usize, Error> {
    match key {
        SoftwarePrivateKeyMaterial::Signing(key) => match key.key_kind() {
            KeyKind::Rsa { .. } => key.rsa_size().map_err(|_| CKR_KEY_TYPE_INCONSISTENT.into()),
            KeyKind::Edwards(curve) => Ok(curve.signature_length()),
            KeyKind::MlDsa(parameter_set) => Ok(parameter_set.signature_length()),
            KeyKind::Ec(curve) => Ok(ec_parameters(curve)?.coordinate_length * 2),
        },
        SoftwarePrivateKeyMaterial::Montgomery(_) => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        SoftwarePrivateKeyMaterial::MlKem(_) => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        SoftwarePrivateKeyMaterial::HybridKem(_) => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        SoftwarePrivateKeyMaterial::CompositeMlDsa(key) => {
            Ok(key.construction().signature_max_length())
        }
    }
}

fn software_sign(
    key: &SoftwarePrivateKeyMaterial,
    mechanism: CK_MECHANISM_TYPE,
    pss: Option<(u8, u16, CK_MECHANISM_TYPE)>,
    ml_dsa: Option<&MlDsaSignatureParameters>,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let digest = || {
        piv_hash_mechanism(mechanism)
            .map(|digest| hash(digest, data).map(|value| value.to_vec()))
            .transpose()
            .map(|digest| digest.unwrap_or_else(|| data.to_vec()))
    };
    match key {
        SoftwarePrivateKeyMaterial::CompositeMlDsa(key) => {
            if composite_ml_dsa_mechanism(mechanism) != Some(key.construction()) {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            }
            let parameters = ml_dsa.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
            let mode = match parameters.hedge_variant {
                x if x == CKH_DETERMINISTIC_REQUIRED as CK_HEDGE_TYPE => {
                    MlDsaRandomization::Deterministic
                }
                x if x == CKH_HEDGE_REQUIRED as CK_HEDGE_TYPE => MlDsaRandomization::Randomized,
                _ => MlDsaRandomization::HedgePreferred,
            };
            key.sign_prehashed(data, &parameters.context, mode)
                .map_err(composite_ml_dsa_error)
        }
        SoftwarePrivateKeyMaterial::Signing(key)
            if matches!(key.key_kind(), KeyKind::Rsa { .. }) =>
        {
            let digest = piv_hash_mechanism(mechanism)
                .map(|digest| hash(digest, data).map(|value| value.to_vec()))
                .transpose()?;
            let result = if piv_is_pss_mechanism(mechanism) {
                let parameters =
                    shared_rsa_pss_parameters(pss.ok_or(CKR_MECHANISM_PARAM_INVALID)?)?;
                let digest = digest.as_deref().unwrap_or(data);
                key.sign_rsa_pss_digest(
                    parameters.hash,
                    parameters.mgf_hash,
                    parameters.salt_length,
                    digest,
                )
                .map(|value| value.into_bytes())
            } else if piv_is_hashed_rsa_pkcs(mechanism) {
                let digest = digest.as_deref().ok_or(CKR_MECHANISM_PARAM_INVALID)?;
                key.sign_rsa_pkcs1v15_digest(shared_rsa_hash_algorithm(mechanism)?, digest)
                    .map(|value| value.into_bytes())
            } else if mechanism == CKM_RSA_PKCS as CK_MECHANISM_TYPE {
                key.sign_rsa_pkcs1v15_payload(data)
                    .map(|value| value.into_bytes())
            } else if mechanism == CKM_RSA_X_509 as CK_MECHANISM_TYPE {
                key.sign_rsa_raw(data).map(|value| value.into_bytes())
            } else {
                return Err(CKR_MECHANISM_INVALID.into());
            };
            result.map_err(shared_signing_error)
        }
        SoftwarePrivateKeyMaterial::Signing(key)
            if matches!(key.key_kind(), KeyKind::Edwards(_)) =>
        {
            let KeyKind::Edwards(curve) = key.key_kind() else {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            };
            key.sign_message(curve.signature_scheme(), data)
                .map(|signature| signature.into_bytes())
                .map_err(|_| Error::from(CKR_FUNCTION_FAILED))
        }
        SoftwarePrivateKeyMaterial::Signing(key) if matches!(key.key_kind(), KeyKind::Ec(_)) => {
            let KeyKind::Ec(curve) = key.key_kind() else {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            };
            let algorithm = curve.signature_scheme();
            key.sign_prehash(algorithm, &digest()?)
                .map(|signature| signature.into_bytes())
                .map_err(|_| Error::from(CKR_DATA_LEN_RANGE))
        }
        SoftwarePrivateKeyMaterial::Montgomery(_) => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        SoftwarePrivateKeyMaterial::Signing(key) if matches!(key.key_kind(), KeyKind::MlDsa(_)) => {
            shared_ml_dsa_sign(key, ml_dsa, data)
        }
        SoftwarePrivateKeyMaterial::Signing(_) => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        SoftwarePrivateKeyMaterial::MlKem(_) => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        SoftwarePrivateKeyMaterial::HybridKem(_) => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    }
}

fn shared_signing_error(error: software_key_core::software_signing::SoftwareSigningError) -> Error {
    use software_key_core::software_signing::SoftwareSigningError;
    match error {
        SoftwareSigningError::AlgorithmMismatch | SoftwareSigningError::InvalidPrivateKey => {
            CKR_KEY_TYPE_INCONSISTENT.into()
        }
        SoftwareSigningError::RandomnessUnavailable => CKR_RANDOM_NO_RNG.into(),
        SoftwareSigningError::InvalidPublicKey
        | SoftwareSigningError::InvalidSignature
        | SoftwareSigningError::SigningFailed => CKR_FUNCTION_FAILED.into(),
    }
}

fn shared_ml_dsa_sign(
    key: &SoftwareSigningKey,
    parameters: Option<&MlDsaSignatureParameters>,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let key = match key {
        SoftwareSigningKey::MlDsa(key) => key,
        _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    };
    let parameters = parameters.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
    if parameters.prehash.is_some() {
        return super::hash_ml_dsa::sign(key, parameters, data);
    }
    let randomization = match parameters.hedge_variant {
        x if x == CKH_DETERMINISTIC_REQUIRED as CK_HEDGE_TYPE => MlDsaRandomization::Deterministic,
        x if x == CKH_HEDGE_REQUIRED as CK_HEDGE_TYPE => MlDsaRandomization::Randomized,
        x if x == CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE => MlDsaRandomization::HedgePreferred,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID.into()),
    };
    key.sign(data, &parameters.context, randomization)
        .map_err(|error| match error {
            MlDsaError::RandomnessUnavailable => Error::from(CKR_RANDOM_NO_RNG),
            MlDsaError::InvalidContext => Error::from(CKR_MECHANISM_PARAM_INVALID),
            MlDsaError::InvalidSeedLength
            | MlDsaError::InvalidExpandedPrivateKey
            | MlDsaError::InvalidPrivateKey => Error::from(CKR_KEY_TYPE_INCONSISTENT),
            MlDsaError::InvalidPublicKey
            | MlDsaError::InvalidSignature
            | MlDsaError::SigningFailed => Error::from(CKR_FUNCTION_FAILED),
        })
}

#[cfg(test)]
fn ml_dsa_sign_with_randomizer<P: ml_dsa::MlDsaParams>(
    key: &ml_dsa::SigningKey<P>,
    parameters: Option<&MlDsaSignatureParameters>,
    data: &[u8],
    randomized: impl FnOnce(&ml_dsa::ExpandedSigningKey<P>, &[u8], &[u8]) -> Result<Vec<u8>, Error>,
) -> Result<Vec<u8>, Error> {
    let parameters = parameters.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
    let expanded = key.expanded_key();
    let deterministic = || {
        expanded
            .sign_deterministic(data, &parameters.context)
            .map(|signature| signature.encode().to_vec())
            .map_err(|_| Error::from(CKR_FUNCTION_FAILED))
    };
    match parameters.hedge_variant {
        x if x == CKH_DETERMINISTIC_REQUIRED as CK_HEDGE_TYPE => deterministic(),
        x if x == CKH_HEDGE_REQUIRED as CK_HEDGE_TYPE => {
            randomized(expanded, data, &parameters.context)
        }
        x if x == CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE => {
            randomized(expanded, data, &parameters.context).or_else(|_| deterministic())
        }
        _ => Err(CKR_MECHANISM_PARAM_INVALID.into()),
    }
}

pub(super) fn ml_dsa_parameters(
    mechanism: &CK_MECHANISM,
    verifying: bool,
) -> Result<Option<MlDsaSignatureParameters>, Error> {
    if mechanism.mechanism == CKM_HASH_ML_DSA as CK_MECHANISM_TYPE
        || ml_dsa_module_prehash(mechanism.mechanism).is_some()
    {
        return super::hash_ml_dsa::parameters(mechanism, verifying).map(Some);
    }
    if mechanism.mechanism != CKM_ML_DSA as CK_MECHANISM_TYPE
        && composite_ml_dsa_mechanism(mechanism.mechanism).is_none()
    {
        return Ok(None);
    }
    ml_dsa_context_parameters(mechanism, verifying).map(Some)
}

pub(super) fn ml_dsa_context_parameters(
    mechanism: &CK_MECHANISM,
    verifying: bool,
) -> Result<MlDsaSignatureParameters, Error> {
    if mechanism.pParameter.is_null() && mechanism.ulParameterLen == 0 {
        return Ok(MlDsaSignatureParameters {
            prehash: None,
            hedge_variant: CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE,
            context: Vec::new(),
        });
    }
    if mechanism.pParameter.is_null()
        || mechanism.ulParameterLen as usize != std::mem::size_of::<CK_SIGN_ADDITIONAL_CONTEXT>()
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let parameters = unsafe {
        _as_ref(mechanism.pParameter.cast::<CK_SIGN_ADDITIONAL_CONTEXT>())
            .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?
    };
    if (!verifying
        && !matches!(
            parameters.hedgeVariant,
            x if x == CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE
                || x == CKH_HEDGE_REQUIRED as CK_HEDGE_TYPE
                || x == CKH_DETERMINISTIC_REQUIRED as CK_HEDGE_TYPE
        ))
        || parameters.ulContextLen > 255
        || (parameters.pContext.is_null() && parameters.ulContextLen != 0)
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let context = unsafe {
        from_raw_parts(parameters.pContext, parameters.ulContextLen as usize)
            .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?
            .to_vec()
    };
    Ok(MlDsaSignatureParameters {
        prehash: None,
        hedge_variant: if verifying {
            CKH_HEDGE_PREFERRED as _
        } else {
            parameters.hedgeVariant
        },
        context,
    })
}

pub(crate) use crate::key_mechanisms::hmac_key_type_and_length;

pub(crate) fn hmac_output_length(mechanism: &CK_MECHANISM) -> Result<Option<usize>, Error> {
    let Some((_, full_length)) = hmac_key_type_and_length(mechanism.mechanism) else {
        return Ok(None);
    };
    let general = matches!(
        mechanism.mechanism,
        x if x == CKM_SHA_1_HMAC_GENERAL as CK_MECHANISM_TYPE
            || x == CKM_SHA224_HMAC_GENERAL as CK_MECHANISM_TYPE
            || x == CKM_SHA256_HMAC_GENERAL as CK_MECHANISM_TYPE
            || x == CKM_SHA384_HMAC_GENERAL as CK_MECHANISM_TYPE
            || x == CKM_SHA512_HMAC_GENERAL as CK_MECHANISM_TYPE
    );
    if !general {
        if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
            return Err(CKR_MECHANISM_PARAM_INVALID.into());
        }
        return Ok(Some(full_length));
    }
    if mechanism.ulParameterLen as usize != std::mem::size_of::<CK_ULONG>() {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let length = *unsafe { _as_ref(mechanism.pParameter.cast::<CK_ULONG>()) }
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))? as usize;
    if length > full_length {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    Ok(Some(length))
}

pub(crate) fn software_hmac(
    key: &[u8],
    mechanism: CK_MECHANISM_TYPE,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let digest = match mechanism {
        x if x == CKM_SHA_1_HMAC as CK_MECHANISM_TYPE
            || x == CKM_SHA_1_HMAC_GENERAL as CK_MECHANISM_TYPE =>
        {
            MessageDigest::Sha1
        }
        x if x == CKM_SHA224_HMAC as CK_MECHANISM_TYPE
            || x == CKM_SHA224_HMAC_GENERAL as CK_MECHANISM_TYPE =>
        {
            MessageDigest::Sha224
        }
        x if x == CKM_SHA256_HMAC as CK_MECHANISM_TYPE
            || x == CKM_SHA256_HMAC_GENERAL as CK_MECHANISM_TYPE =>
        {
            MessageDigest::Sha256
        }
        x if x == CKM_SHA384_HMAC as CK_MECHANISM_TYPE
            || x == CKM_SHA384_HMAC_GENERAL as CK_MECHANISM_TYPE =>
        {
            MessageDigest::Sha384
        }
        x if x == CKM_SHA512_HMAC as CK_MECHANISM_TYPE
            || x == CKM_SHA512_HMAC_GENERAL as CK_MECHANISM_TYPE =>
        {
            MessageDigest::Sha512
        }
        _ => return Err(CKR_MECHANISM_INVALID.into()),
    };
    software_key_core::digest::hmac(digest, key, data).map_err(|_| CKR_KEY_SIZE_RANGE.into())
}

pub(crate) fn aes_cmac_length(mechanism: &CK_MECHANISM) -> Result<Option<usize>, Error> {
    match mechanism.mechanism {
        x if x == CKM_AES_CMAC as CK_MECHANISM_TYPE => {
            if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID.into());
            }
            Ok(Some(AES_CMAC_LENGTH))
        }
        x if x == CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE => {
            if mechanism.ulParameterLen as usize != std::mem::size_of::<CK_ULONG>() {
                return Err(CKR_MECHANISM_PARAM_INVALID.into());
            }
            let length = *unsafe { _as_ref(mechanism.pParameter.cast::<CK_ULONG>()) }
                .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?
                as usize;
            if length > AES_CMAC_LENGTH {
                return Err(CKR_MECHANISM_PARAM_INVALID.into());
            }
            Ok(Some(length))
        }
        _ => Ok(None),
    }
}

pub(crate) fn aes_gmac_parameters(
    mechanism: &CK_MECHANISM,
) -> Result<Option<GcmParameters>, Error> {
    if mechanism.mechanism != CKM_AES_GMAC as CK_MECHANISM_TYPE {
        return Ok(None);
    }
    let mut parameters = parse_gcm_parameters(mechanism)?;
    parameters.aad.clear();
    Ok(Some(parameters))
}

pub(crate) fn yubihsm_aes_cmac(
    ctx: &mut SlotContext,
    session_handle: CK_SESSION_HANDLE,
    key_id: u16,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    crate::software_key_ops::cmac_with_encryptor(data, |block| {
        yubihsm_encrypt_ecb_blocks(ctx, session_handle, key_id, block)
    })
}

pub(crate) fn yubihsm_aes_gmac(
    ctx: &mut SlotContext,
    session_handle: CK_SESSION_HANDLE,
    key_id: u16,
    parameters: &GcmParameters,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut parameters = parameters.clone();
    parameters.aad = data.to_vec();
    aes_gcm(&parameters, &[], true, |blocks| {
        yubihsm_encrypt_ecb_blocks(ctx, session_handle, key_id, blocks)
    })
}

pub(crate) fn software_aes_gmac(
    key: &[u8],
    parameters: &GcmParameters,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut parameters = parameters.clone();
    parameters.aad = data.to_vec();
    aes_gcm(&parameters, &[], true, |blocks| {
        software_crypt_ecb_blocks(key, blocks, true)
    })
}

ffi_entry_point! {
    pub fn C_SignInit(
        session_handle: CK_SESSION_HANDLE,
        mechanism: *mut CK_MECHANISM,
        key: CK_OBJECT_HANDLE,
    ) -> CK_RV {
        log!(
            2,
            "C_SignInit called with {:?}",
            (session_handle, mechanism, key)
        );
        map(sign_init(session_handle, mechanism, key))
    }
}

fn sign_init(
    session_handle: CK_SESSION_HANDLE,
    mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
) -> Result<(), Error> {
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, _flags, logged_in) = ctx.session_details(session_handle)?;

        if mechanism.is_null() {
            return ctx
                .get_session_context_mut(session_handle)?
                .sign_operation
                .take()
                .map(|_| ())
                .ok_or_else(|| CKR_OPERATION_NOT_INITIALIZED.into());
        }

        if ctx
            .get_session_context(session_handle)?
            .sign_operation
            .is_some()
        {
            return Err(CKR_OPERATION_ACTIVE.into());
        }

        let mechanism = unsafe { _as_ref(mechanism) }?;
        if crate::oath::is_mechanism(mechanism.mechanism) {
            return crate::oath::sign_init(ctx, session_handle, mechanism, key);
        }
        require_slot_mechanism(ctx, slot_id, mechanism.mechanism, CKF_SIGN as CK_FLAGS)?;
        let gmac = aes_gmac_parameters(mechanism)?;
        let aes_mac_length = match &gmac {
            Some(parameters) => Some(parameters.tag_bits.div_ceil(8)),
            None => aes_cmac_length(mechanism)?,
        };
        let hmac_length = hmac_output_length(mechanism)?;
        let mac_length = hmac_length.or(aes_mac_length);
        let ml_dsa = ml_dsa_parameters(mechanism, false)?;
        let pss = if mac_length.is_some() || ml_dsa.is_some() {
            None
        } else if piv_is_pss_mechanism(mechanism.mechanism) {
            Some(super::shared::parse_rsa_pss_parameters(mechanism)?)
        } else {
            if !matches!(
                mechanism.mechanism,
                x if x == CKM_RSA_PKCS as CK_MECHANISM_TYPE
                    || x == CKM_RSA_X_509 as CK_MECHANISM_TYPE
                    || piv_is_hashed_rsa_pkcs(x)
                    || x == CKM_ECDSA as CK_MECHANISM_TYPE
                    || piv_is_hashed_ecdsa(x)
                    || x == CKM_EDDSA as CK_MECHANISM_TYPE
                    || x == CKM_ML_DSA as CK_MECHANISM_TYPE
                    || x == CKM_HASH_ML_DSA as CK_MECHANISM_TYPE
                    || HASH_ML_DSA_MECHANISMS.contains(&x)
                    || x == CKM_SHA_1_HMAC as CK_MECHANISM_TYPE
                    || x == CKM_SHA256_HMAC as CK_MECHANISM_TYPE
                    || x == CKM_SHA384_HMAC as CK_MECHANISM_TYPE
                    || x == CKM_SHA512_HMAC as CK_MECHANISM_TYPE
                    || x == CKM_AES_CMAC as CK_MECHANISM_TYPE
                    || x == CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE
                    || x == CKM_AES_GMAC as CK_MECHANISM_TYPE
                    || x == CKM_PKCS11RS_PREVIEW_SIGN
                    || x == CKM_PKCS11RS_FIDO_ASSERTION
            ) {
                return Err(CKR_MECHANISM_INVALID.into());
            }
            if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID.into());
            }
            None
        };

        let object = ctx.resolve_object(key)?.ok_or(CKR_KEY_HANDLE_INVALID)?;
        if object.private && !logged_in {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        if !object.is_visible_to(logged_in) {
            return Err(CKR_KEY_HANDLE_INVALID.into());
        }
        require_key_mechanism(&object, mechanism.mechanism)?;
        if !object.sign {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
        }
        crate::yubihsm::capabilities::require_operation(
            &object,
            mechanism.mechanism,
            CKF_SIGN as _,
        )?;
        let expected_key_type = match mechanism.mechanism {
            x if x == CKM_ECDSA as CK_MECHANISM_TYPE || piv_is_hashed_ecdsa(x) => {
                CKK_EC as CK_KEY_TYPE
            }
            x if x == CKM_PKCS11RS_PREVIEW_SIGN => CKK_EC as CK_KEY_TYPE,
            x if x == CKM_PKCS11RS_FIDO_ASSERTION => 0,
            x if x == CKM_EDDSA as CK_MECHANISM_TYPE => CKK_EC_EDWARDS as CK_KEY_TYPE,
            x if composite_ml_dsa_mechanism(x).is_some() => composite_ml_dsa_key_type(
                composite_ml_dsa_mechanism(x).ok_or(CKR_MECHANISM_INVALID)?,
            ),
            x if is_ml_dsa_mechanism(x) => CKK_ML_DSA as CK_KEY_TYPE,
            x if x == CKM_AES_CMAC as CK_MECHANISM_TYPE
                || x == CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE
                || x == CKM_AES_GMAC as CK_MECHANISM_TYPE =>
            {
                CKK_AES as CK_KEY_TYPE
            }
            _ => CKK_RSA as CK_KEY_TYPE,
        };
        let expected_key_type = hmac_key_type_and_length(mechanism.mechanism)
            .map(|(key_type, _)| key_type)
            .unwrap_or(expected_key_type);
        let secret_key_material = (is_hmac_key_type(expected_key_type)
            || expected_key_type == CKK_AES as CK_KEY_TYPE)
            && matches!(
                object.material,
                KeyMaterial::YubiHsm { .. } | KeyMaterial::SoftwareSecret(_)
            );
        let software_generic_hmac = is_hmac_key_type(expected_key_type)
            && object.key_type == CKK_GENERIC_SECRET as CK_KEY_TYPE
            && matches!(object.material, KeyMaterial::SoftwareSecret(_));
        if ((!secret_key_material && object.class != CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
            || (secret_key_material && object.class != CKO_SECRET_KEY as CK_OBJECT_CLASS))
            || (mechanism.mechanism != CKM_PKCS11RS_FIDO_ASSERTION
                && object.key_type != expected_key_type
                && !software_generic_hmac)
            || !matches!(
                object.material,
                KeyMaterial::SoftwarePrivate(_)
                    | KeyMaterial::PivPrivate { .. }
                    | KeyMaterial::OpenPgpPrivate { .. }
                    | KeyMaterial::YubiHsm { .. }
                    | KeyMaterial::SoftwareSecret(_)
                    | KeyMaterial::PreviewSignDerived { .. }
                    | KeyMaterial::FidoResidentPrivate { .. }
            )
        {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        }
        let piv_mechanism_supported = matches!(
            &object.material,
            KeyMaterial::PivPrivate { algorithm, .. }
                if piv_sign_mechanism_supported(*algorithm, mechanism.mechanism)
        );
        let openpgp_mechanism_supported = matches!(
            &object.material,
            KeyMaterial::OpenPgpPrivate { algorithm, .. }
                if openpgp_sign_mechanism_supported(*algorithm, mechanism.mechanism)
        );
        let preview_sign_mechanism_supported = matches!(
            object.material,
            KeyMaterial::PreviewSignDerived { .. }
                if mechanism.mechanism == CKM_PKCS11RS_PREVIEW_SIGN
        );
        let fido_assertion_mechanism_supported = matches!(
            object.material,
            KeyMaterial::FidoResidentPrivate { .. }
                if mechanism.mechanism == CKM_PKCS11RS_FIDO_ASSERTION
        );
        let software_mechanism_supported = match &object.material {
            KeyMaterial::SoftwarePrivate(key) => {
                key.key_type() == expected_key_type
                    && software_sign_mechanism_supported(key, mechanism.mechanism)
            }
            KeyMaterial::SoftwareSecret(_) => {
                (object.key_type == CKK_AES as CK_KEY_TYPE && aes_mac_length.is_some())
                    || hmac_key_type_and_length(mechanism.mechanism).is_some_and(|(key_type, _)| {
                        key_type == object.key_type
                            || object.key_type == CKK_GENERIC_SECRET as CK_KEY_TYPE
                    })
            }
            _ => false,
        };
        let yubihsm_mechanism_supported = matches!(object.material, KeyMaterial::YubiHsm { .. })
            && ctx
                .get_slot(slot_id)?
                .backend_mechanisms()
                .iter()
                .any(|details| {
                    details.type_ == mechanism.mechanism
                        && details.flags & CKF_SIGN as CK_FLAGS != 0
                });
        if !yubihsm_mechanism_supported
            && !piv_mechanism_supported
            && !openpgp_mechanism_supported
            && !preview_sign_mechanism_supported
            && !fido_assertion_mechanism_supported
            && !software_mechanism_supported
        {
            return Err(CKR_MECHANISM_INVALID.into());
        }
        if matches!(object.material, KeyMaterial::YubiHsm { .. })
            && mechanism.mechanism == CKM_RSA_X_509 as CK_MECHANISM_TYPE
        {
            return Err(CKR_MECHANISM_INVALID.into());
        }
        let context_specific_rp_id = match &object.material {
            KeyMaterial::FidoResidentPrivate { .. } => object.rp_id.clone(),
            KeyMaterial::PreviewSignDerived { registration, .. } => {
                Some(registration.rp_id().to_owned())
            }
            _ => None,
        };
        ctx.get_session_context_mut(session_handle)?.sign_operation = Some(SignatureOperation {
            multipart: false,
            prehash_state: super::signature_hash::context(mechanism.mechanism),
            key: object.material.clone(),
            public_key: object.public_key.clone(),
            slot_id,
            requires_login: object.private,
            always_authenticate: object
                .attribute_value(CKA_ALWAYS_AUTHENTICATE as CK_ATTRIBUTE_TYPE)
                == Some(vec![CK_TRUE as CK_BBOOL]),
            context_specific_extended: false,
            context_specific_rp_id,
            oath_time: None,
            fido_authorization: None,
            mechanism: mechanism.mechanism,
            mac_length,
            gmac,
            pss,
            ml_dsa,
            piv_pin_policy: match &object.material {
                KeyMaterial::PivPrivate { pin_policy, .. } => Some(*pin_policy),
                _ => None,
            },
            buffer: Vec::new(),
        });
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_Sign(
        session_handle: CK_SESSION_HANDLE,
        data: *mut ::std::os::raw::c_uchar,
        data_len: ::std::os::raw::c_ulong,
        signature: *mut ::std::os::raw::c_uchar,
        signature_len: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(
            2,
            "C_Sign called with {:?}",
            (session_handle, data, data_len, signature, signature_len)
        );
        map(sign(
            session_handle,
            data,
            data_len,
            signature,
            signature_len,
            false,
        ))
    }
}

fn signature_output_length(operation: &SignatureOperation) -> Result<usize, Error> {
    Ok(match &operation.key {
        KeyMaterial::SoftwarePrivate(key) => software_signature_length(key)?,
        KeyMaterial::SoftwareSecret(_) => operation
            .mac_length
            .or_else(|| hmac_key_type_and_length(operation.mechanism).map(|(_, length)| length))
            .ok_or(CKR_KEY_TYPE_INCONSISTENT)?,
        KeyMaterial::PivPrivate { algorithm, .. } => match algorithm {
            piv::Algorithm::Rsa1024
            | piv::Algorithm::Rsa2048
            | piv::Algorithm::Rsa3072
            | piv::Algorithm::Rsa4096 => match &operation.public_key {
                Some(PublicKeyMaterial::Rsa(key)) => key.size(),
                _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            },
            piv::Algorithm::EccP256 => 64,
            piv::Algorithm::EccP384 => 96,
            piv::Algorithm::Ed25519 => 64,
            piv::Algorithm::CompositeMlDsa44P256 => {
                CompositeMlDsaConstruction::MlDsa44P256.signature_max_length()
            }
            piv::Algorithm::CompositeMlDsa65P384 => {
                CompositeMlDsaConstruction::MlDsa65P384.signature_max_length()
            }
            piv::Algorithm::CompositeMlDsa87P384 => {
                CompositeMlDsaConstruction::MlDsa87P384.signature_max_length()
            }
            piv::Algorithm::CompositeMlDsa44Ed25519 => {
                CompositeMlDsaConstruction::MlDsa44Ed25519.signature_max_length()
            }
            piv::Algorithm::MlDsa44 => MlDsaParameterSet::MlDsa44.signature_length(),
            piv::Algorithm::MlDsa65 => MlDsaParameterSet::MlDsa65.signature_length(),
            piv::Algorithm::MlDsa87 => MlDsaParameterSet::MlDsa87.signature_length(),
            piv::Algorithm::MlKem512 | piv::Algorithm::MlKem768 | piv::Algorithm::MlKem1024 => {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            }
            piv::Algorithm::X25519 => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            piv::Algorithm::HybridMlKem768P256
            | piv::Algorithm::HybridMlKem768X25519
            | piv::Algorithm::HybridMlKem1024P384 => {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            }
        },
        KeyMaterial::OpenPgpPrivate { algorithm, .. } => match algorithm {
            OpenPgpAlgorithm::Rsa { .. } => match &operation.public_key {
                Some(PublicKeyMaterial::Rsa(key)) => key.size(),
                _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            },
            OpenPgpAlgorithm::Ecdsa(_) => {
                openpgp_ec_coordinate_length(*algorithm).ok_or(CKR_KEY_TYPE_INCONSISTENT)? * 2
            }
            OpenPgpAlgorithm::Ed25519 => 64,
            OpenPgpAlgorithm::Ecdh(_) => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        },
        KeyMaterial::YubiHsm { algorithm, .. }
            if yubihsm_composite_ml_dsa(*algorithm).is_some() =>
        {
            yubihsm_composite_ml_dsa(*algorithm)
                .ok_or(CKR_KEY_TYPE_INCONSISTENT)?
                .signature_max_length()
        }
        KeyMaterial::YubiHsm { algorithm, .. } if yubihsm_ml_dsa(*algorithm).is_some() => {
            yubihsm_ml_dsa(*algorithm)
                .ok_or(CKR_KEY_TYPE_INCONSISTENT)?
                .signature_length()
        }
        KeyMaterial::YubiHsm { algorithm, .. } if is_yubihsm_rsa(*algorithm) => match *algorithm {
            YUBIHSM_ALGO_RSA_2048 => 256,
            YUBIHSM_ALGO_RSA_3072 => 384,
            YUBIHSM_ALGO_RSA_4096 => 512,
            _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        },
        KeyMaterial::YubiHsm { algorithm, .. } if is_yubihsm_ec(*algorithm) => {
            yubihsm_ec_coordinate_length(*algorithm)? * 2
        }
        KeyMaterial::YubiHsm { algorithm, .. } if is_yubihsm_edwards(*algorithm) => {
            match *algorithm {
                YUBIHSM_ALGO_ED25519 => 64,
                YUBIHSM_ALGO_ED448 => 114,
                _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            }
        }
        KeyMaterial::YubiHsm { .. } if operation.mac_length.is_some() => {
            operation.mac_length.ok_or(CKR_KEY_TYPE_INCONSISTENT)?
        }
        KeyMaterial::YubiHsm { algorithm, .. } => match *algorithm {
            YUBIHSM_ALGO_HMAC_SHA1 => 20,
            YUBIHSM_ALGO_HMAC_SHA256 => 32,
            YUBIHSM_ALGO_HMAC_SHA384 => 48,
            YUBIHSM_ALGO_HMAC_SHA512 => 64,
            _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        },
        KeyMaterial::PreviewSignDerived { .. } => 64,
        _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    })
}

fn sign_fido(
    ctx: &mut SlotContext,
    operation: &mut SignatureOperation,
    data: &[u8],
    signature: *mut u8,
    signature_len: &mut CK_ULONG,
) -> Result<(), Error> {
    let rp_id = operation
        .context_specific_rp_id
        .as_deref()
        .ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
    if data.len() != 32 {
        return Err(CKR_DATA_LEN_RANGE.into());
    }
    if operation.fido_authorization.is_none() {
        return Err(CKR_USER_NOT_LOGGED_IN.into());
    }
    let preview = matches!(operation.key, KeyMaterial::PreviewSignDerived { .. });
    let required = if preview {
        64
    } else {
        crate::ctap::MAX_ASSERTION_RESPONSE_SIZE
    };
    if signature.is_null() {
        *signature_len = required as CK_ULONG;
        return Ok(());
    }
    let capacity = *signature_len;
    let minimum = match &operation.key {
        KeyMaterial::FidoResidentPrivate { credential_id } => {
            crate::ctap::minimum_assertion_response_size(credential_id)
        }
        _ => required,
    };
    // Reject impossible capacities before consuming authorization. For variable
    // CBOR responses, try capacities between the minimum and the reported bound.
    if capacity < minimum as CK_ULONG {
        *signature_len = required as CK_ULONG;
        return Err(CKR_BUFFER_TOO_SMALL.into());
    }
    let authorization = operation
        .fido_authorization
        .take()
        .ok_or(CKR_USER_NOT_LOGGED_IN)?;
    let client_data_hash: &[u8; 32] = data.try_into().map_err(|_| CKR_DATA_LEN_RANGE)?;
    let slot = ctx._get_slot_mut(operation.slot_id)?;
    let response = match &operation.key {
        KeyMaterial::FidoResidentPrivate { credential_id } => {
            slot.fido_get_assertion(&authorization, rp_id, credential_id, client_data_hash)?
        }
        KeyMaterial::PreviewSignDerived {
            registration,
            derived,
            ..
        } => slot.fido_preview_sign(
            &authorization,
            registration,
            data,
            derived
                .additional_args_cbor()
                .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
        )?,
        _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    };
    if response.len() > required || (preview && response.len() != required) {
        return Err(CKR_DEVICE_ERROR.into());
    }
    *signature_len = response.len() as CK_ULONG;
    if capacity < *signature_len {
        // The assertion consumed its authorization. Keep no completed response;
        // retrying this pending operation requires fresh context-specific login.
        return Err(CKR_BUFFER_TOO_SMALL.into());
    }
    unsafe { ptr::copy_nonoverlapping(response.as_ptr(), signature, response.len()) };
    Ok(())
}

fn validate_signature_input_length(
    operation: &SignatureOperation,
    input_len: usize,
    required: usize,
) -> Result<(), Error> {
    let (mechanism, input_len) =
        super::signature_hash::input_length(operation.mechanism, input_len)?;
    if let Some(hash) = operation.ml_dsa.as_ref().and_then(|p| p.prehash)
        && input_len != hash.digest_length()
    {
        return Err(CKR_DATA_LEN_RANGE.into());
    }
    if mechanism == CKM_RSA_PKCS as CK_MECHANISM_TYPE && input_len > required.saturating_sub(11) {
        return Err(CKR_DATA_LEN_RANGE.into());
    }
    if mechanism == CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE {
        let (_, _, hash) = operation.pss.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
        if input_len != digest_for_hash_mechanism(hash)?.size() {
            return Err(CKR_DATA_LEN_RANGE.into());
        }
    }
    Ok(())
}

fn sign(
    session_handle: CK_SESSION_HANDLE,
    data: *const ::std::os::raw::c_uchar,
    data_len: CK_ULONG,
    signature: *mut ::std::os::raw::c_uchar,
    signature_len: CK_ULONG_PTR,
    finalizing: bool,
) -> Result<(), Error> {
    let signature_len = super::shared::output_length(session_handle, signature_len, CKF_SIGN as _)?;
    with_session_context_mut(session_handle, |ctx| {
        let operation = ctx
            .get_session_context(session_handle)?
            .sign_operation
            .as_ref()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if finalizing
            && (crate::oath::is_mechanism(operation.mechanism)
                || operation.mechanism == CKM_HASH_ML_DSA as CK_MECHANISM_TYPE)
        {
            ctx.get_session_context_mut(session_handle)?.sign_operation = None;
            return Err(CKR_FUNCTION_NOT_SUPPORTED.into());
        }
        if operation.multipart && !finalizing {
            ctx.get_session_context_mut(session_handle)?.sign_operation = None;
            return Err(CKR_OPERATION_ACTIVE.into());
        }
        if operation.requires_login && !ctx.is_slot_user_logged_in(operation.slot_id) {
            ctx.reconcile_login_state(operation.slot_id);
            ctx.get_session_context_mut(session_handle)?.sign_operation = None;
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        let data = match unsafe { from_raw_parts(data, data_len as usize) } {
            Ok(data) => data,
            Err(error) => {
                ctx.get_session_context_mut(session_handle)?.sign_operation = None;
                return Err(error);
            }
        };
        if matches!(
            operation.key,
            KeyMaterial::OathCredential(_)
                | KeyMaterial::FidoResidentPrivate { .. }
                | KeyMaterial::PreviewSignDerived { .. }
        ) {
            let mut operation = ctx
                .get_session_context_mut(session_handle)?
                .sign_operation
                .take()
                .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
            let result = if matches!(operation.key, KeyMaterial::OathCredential(_)) {
                crate::oath::sign(ctx, &operation, data, signature, signature_len)
            } else {
                sign_fido(ctx, &mut operation, data, signature, signature_len)
            };
            if matches!(&result, Err(Error::Generic(rv)) if *rv == CKR_BUFFER_TOO_SMALL as CK_RV)
                || (result.is_ok() && signature.is_null())
            {
                ctx.get_session_context_mut(session_handle)?.sign_operation = Some(operation);
            }
            return result;
        }
        let required = signature_output_length(operation).and_then(|required| {
            let input_len = operation
                .buffer
                .len()
                .checked_add(data.len())
                .ok_or(CKR_HOST_MEMORY)?;
            validate_signature_input_length(operation, input_len, required)?;
            Ok(required)
        });
        let required = match required {
            Ok(required) => required,
            Err(error) => {
                ctx.get_session_context_mut(session_handle)?.sign_operation = None;
                return Err(error);
            }
        };
        if signature.is_null() {
            *signature_len = required as CK_ULONG;
            return Ok(());
        }
        if *signature_len < required as CK_ULONG {
            *signature_len = required as CK_ULONG;
            return Err(CKR_BUFFER_TOO_SMALL.into());
        }
        let mut operation = ctx
            .get_session_context_mut(session_handle)?
            .sign_operation
            .take()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let mut buffered_data = operation.buffer;
        let mut digest = if let Some(mut hash) = operation.prehash_state {
            hash.update(data);
            Some(hash.finalize())
        } else {
            buffered_data
                .try_reserve(data.len())
                .map_err(|_| CKR_HOST_MEMORY)?;
            buffered_data.extend_from_slice(data);
            None
        };
        if let Some(digest) = &mut digest {
            super::signature_hash::normalize(&mut operation.mechanism, digest)?;
        }
        let data = digest.as_deref().unwrap_or(&buffered_data);

        let signature_result = (|| -> Result<Vec<u8>, Error> {
            match &operation.key {
                KeyMaterial::SoftwarePrivate(key) => software_sign(
                    key,
                    operation.mechanism,
                    operation.pss,
                    operation.ml_dsa.as_ref(),
                    data,
                ),
                KeyMaterial::SoftwareSecret(key) => {
                    if hmac_key_type_and_length(operation.mechanism).is_some() {
                        let mut mac = software_hmac(key, operation.mechanism, data)?;
                        mac.truncate(required);
                        return Ok(mac);
                    }
                    if let Some(parameters) = &operation.gmac {
                        return software_aes_gmac(key, parameters, data);
                    }
                    if operation.mac_length.is_some() {
                        let mut mac = software_aes_cmac(key, data)?;
                        mac.truncate(required);
                        return Ok(mac);
                    }
                    software_hmac(key, operation.mechanism, data)
                }
                KeyMaterial::PivPrivate {
                    slot, algorithm, ..
                } => {
                    let digest = piv_hash_mechanism(operation.mechanism)
                        .map(|digest| hash(digest, data).map(|value| value.to_vec()))
                        .transpose()?;
                    let input = if piv_is_pss_mechanism(operation.mechanism) {
                        let (mgf, salt_length, hash_mechanism) =
                            operation.pss.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
                        let digest = digest.as_deref().unwrap_or(data);
                        encode_rsa_pss(digest, required, hash_mechanism, mgf, salt_length as usize)?
                    } else if piv_is_hashed_rsa_pkcs(operation.mechanism) {
                        let digest = digest.as_deref().ok_or(CKR_MECHANISM_PARAM_INVALID)?;
                        encode_pkcs1_v1_5_signature_input(
                            &piv_digest_info(operation.mechanism, digest)
                                .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            required,
                        )?
                    } else if operation.mechanism == CKM_RSA_PKCS as CK_MECHANISM_TYPE {
                        encode_pkcs1_v1_5_signature_input(data, required)?
                    } else if operation.mechanism == CKM_RSA_X_509 as CK_MECHANISM_TYPE {
                        if data.len() > required {
                            return Err(CKR_DATA_LEN_RANGE.into());
                        }
                        let mut input = vec![0; required - data.len()];
                        input.extend_from_slice(data);
                        input
                    } else if piv_is_hashed_ecdsa(operation.mechanism) {
                        digest.ok_or(CKR_MECHANISM_PARAM_INVALID)?
                    } else {
                        data.to_vec()
                    };
                    let response = ctx._get_session(session_handle)?.1.piv_sign(
                        *slot,
                        *algorithm,
                        &input,
                        operation.piv_pin_policy.unwrap_or(0),
                        operation.ml_dsa.as_ref(),
                    )?;
                    match algorithm {
                        piv::Algorithm::EccP256 => piv_ecdsa_signature(&response, 32),
                        piv::Algorithm::EccP384 => piv_ecdsa_signature(&response, 48),
                        _ => Ok(response),
                    }
                }
                KeyMaterial::OpenPgpPrivate {
                    key_ref,
                    algorithm,
                    pin_policy,
                    ..
                } => {
                    let digest = piv_hash_mechanism(operation.mechanism)
                        .map(|digest| hash(digest, data).map(|value| value.to_vec()))
                        .transpose()?;
                    let input = match algorithm {
                        OpenPgpAlgorithm::Rsa { .. } => {
                            if piv_is_hashed_rsa_pkcs(operation.mechanism) {
                                piv_digest_info(
                                    operation.mechanism,
                                    digest.as_deref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                                )
                                .ok_or(CKR_MECHANISM_PARAM_INVALID)?
                            } else {
                                data.to_vec()
                            }
                        }
                        OpenPgpAlgorithm::Ecdsa(_) => digest.unwrap_or_else(|| data.to_vec()),
                        OpenPgpAlgorithm::Ed25519 => data.to_vec(),
                        OpenPgpAlgorithm::Ecdh(_) => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
                    };
                    let response = ctx._get_session(session_handle)?.1.openpgp_sign(
                        *key_ref,
                        &input,
                        *pin_policy,
                    )?;
                    match algorithm {
                        OpenPgpAlgorithm::Ecdsa(curve) => openpgp_signature(
                            &response,
                            curve.coordinate_length().ok_or(CKR_KEY_TYPE_INCONSISTENT)?,
                        ),
                        _ => Ok(response),
                    }
                }
                KeyMaterial::YubiHsm { id, algorithm, .. } => {
                    if hmac_key_type_and_length(operation.mechanism).is_some() {
                        let command =
                            YubiHsmCommand::key_data(YubiHsmCommandCode::SignHmac, *id, data)?;
                        let mut response = ctx
                            ._get_session(session_handle)?
                            .1
                            .yubihsm_command(&command)?;
                        response.truncate(required);
                        return Ok(response);
                    }
                    if let Some(parameters) = &operation.gmac {
                        return yubihsm_aes_gmac(ctx, session_handle, *id, parameters, data);
                    }
                    if operation.mac_length.is_some() {
                        let mut mac = yubihsm_aes_cmac(ctx, session_handle, *id, data)?;
                        mac.truncate(required);
                        return Ok(mac);
                    }
                    let command = if let Some(suite) = yubihsm_composite_ml_dsa(*algorithm) {
                        YubiHsmCommand::sign_composite_ml_dsa(
                            *id,
                            suite,
                            operation
                                .ml_dsa
                                .as_ref()
                                .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            data,
                        )?
                    } else if operation.ml_dsa.is_some() {
                        YubiHsmCommand::sign_ml_dsa(
                            *id,
                            operation
                                .ml_dsa
                                .as_ref()
                                .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            data,
                        )?
                    } else {
                        yubihsm_asymmetric_signature_command(
                            operation.mechanism,
                            operation.pss,
                            *id,
                            data,
                        )?
                    };
                    let response = ctx
                        ._get_session(session_handle)?
                        .1
                        .yubihsm_command(&command)?;
                    if operation.mechanism == CKM_ECDSA as CK_MECHANISM_TYPE
                        || piv_is_hashed_ecdsa(operation.mechanism)
                    {
                        yubihsm_ecdsa_signature(
                            &response,
                            yubihsm_ec_coordinate_length(*algorithm)?,
                        )
                    } else {
                        Ok(response)
                    }
                }
                _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            }
        })();
        let signature_bytes = signature_result?;
        let valid_length = match composite_ml_dsa_mechanism(operation.mechanism) {
            Some(suite) => {
                (suite.ml_dsa().signature_length() + 8..=required).contains(&signature_bytes.len())
            }
            None => signature_bytes.len() == required,
        };
        if !valid_length {
            return Err(CKR_DEVICE_ERROR.into());
        }

        unsafe {
            ptr::copy_nonoverlapping(signature_bytes.as_ptr(), signature, signature_bytes.len());
        }
        *signature_len = signature_bytes.len() as CK_ULONG;
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_SignUpdate(
        session_handle: CK_SESSION_HANDLE,
        part: *mut ::std::os::raw::c_uchar,
        part_len: ::std::os::raw::c_ulong,
    ) -> CK_RV {
        map(super::shared::signature_update(session_handle, part, part_len, true))
    }
}

ffi_entry_point! {
    pub fn C_SignFinal(
        session_handle: CK_SESSION_HANDLE,
        signature: *mut ::std::os::raw::c_uchar,
        signature_len: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        map(sign(
            session_handle,
            ptr::null(),
            0,
            signature,
            signature_len,
            true,
        ))
    }
}

session_unsupported_stub!(C_SignRecoverInit(_mechanism: *mut CK_MECHANISM, _key: CK_OBJECT_HANDLE));

session_unsupported_stub!(
    C_SignRecover(
        _data: *mut ::std::os::raw::c_uchar,
        _data_len: ::std::os::raw::c_ulong,
        _signature: *mut ::std::os::raw::c_uchar,
        _signature_len: *mut ::std::os::raw::c_ulong,
    )
);

#[cfg(test)]
mod tests {
    use super::*;
    use signature::Keypair;

    const MESSAGE: &[u8] = b"software-assisted hardware signature";
    const KEY_ID: u16 = 0x1234;

    fn digest(mechanism: CK_MECHANISM_TYPE) -> Vec<u8> {
        hash(piv_hash_mechanism(mechanism).unwrap(), MESSAGE)
            .unwrap()
            .to_vec()
    }

    #[test]
    fn yubihsm_hashes_every_advertised_rsa_pkcs_composite_before_transport() {
        for mechanism in [
            CKM_SHA1_RSA_PKCS,
            CKM_SHA256_RSA_PKCS,
            CKM_SHA384_RSA_PKCS,
            CKM_SHA512_RSA_PKCS,
        ] {
            let mechanism = mechanism as CK_MECHANISM_TYPE;
            let command =
                yubihsm_asymmetric_signature_command(mechanism, None, KEY_ID, MESSAGE).unwrap();
            assert_eq!(command.code(), YubiHsmCommandCode::SignPkcs1);
            let expected = piv_digest_info(mechanism, &digest(mechanism)).unwrap();
            assert_eq!(&command.data()[..2], &KEY_ID.to_be_bytes());
            assert_eq!(&command.data()[2..], expected);
        }
    }

    #[test]
    fn yubihsm_hashes_every_advertised_rsa_pss_composite_before_transport() {
        for (mechanism, hash_mechanism, mgf) in [
            (CKM_SHA1_RSA_PKCS_PSS, CKM_SHA_1, YUBIHSM_ALGO_MGF1_SHA1),
            (
                CKM_SHA256_RSA_PKCS_PSS,
                CKM_SHA256,
                YUBIHSM_ALGO_MGF1_SHA256,
            ),
            (
                CKM_SHA384_RSA_PKCS_PSS,
                CKM_SHA384,
                YUBIHSM_ALGO_MGF1_SHA384,
            ),
            (
                CKM_SHA512_RSA_PKCS_PSS,
                CKM_SHA512,
                YUBIHSM_ALGO_MGF1_SHA512,
            ),
        ] {
            let mechanism = mechanism as CK_MECHANISM_TYPE;
            let hash_mechanism = hash_mechanism as CK_MECHANISM_TYPE;
            let expected = digest(mechanism);
            let command = yubihsm_asymmetric_signature_command(
                mechanism,
                Some((0, expected.len() as u16, hash_mechanism)),
                KEY_ID,
                MESSAGE,
            )
            .unwrap();
            assert_eq!(command.code(), YubiHsmCommandCode::SignPss);
            assert_eq!(&command.data()[..2], &KEY_ID.to_be_bytes());
            assert_eq!(command.data()[2], mgf);
            assert_eq!(
                &command.data()[3..5],
                &(expected.len() as u16).to_be_bytes()
            );
            assert_eq!(&command.data()[5..], expected);
        }
    }

    #[test]
    fn yubihsm_hashes_every_advertised_ecdsa_composite_before_transport() {
        for mechanism in [
            CKM_ECDSA_SHA1,
            CKM_ECDSA_SHA256,
            CKM_ECDSA_SHA384,
            CKM_ECDSA_SHA512,
        ] {
            let mechanism = mechanism as CK_MECHANISM_TYPE;
            let command =
                yubihsm_asymmetric_signature_command(mechanism, None, KEY_ID, MESSAGE).unwrap();
            assert_eq!(command.code(), YubiHsmCommandCode::SignEcdsa);
            assert_eq!(&command.data()[..2], &KEY_ID.to_be_bytes());
            assert_eq!(&command.data()[2..], digest(mechanism));
        }
    }

    #[test]
    fn ml_dsa_hedge_required_reports_rng_failure_without_fallback() {
        let key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&ml_dsa::Seed::from([7; 32]));
        let parameters = MlDsaSignatureParameters {
            prehash: None,
            hedge_variant: CKH_HEDGE_REQUIRED as CK_HEDGE_TYPE,
            context: b"required".to_vec(),
        };

        let error = ml_dsa_sign_with_randomizer(
            &key,
            Some(&parameters),
            MESSAGE,
            |_expanded, _data, _context| Err(CKR_RANDOM_NO_RNG.into()),
        )
        .unwrap_err();

        assert_eq!(CK_RV::from(error), CKR_RANDOM_NO_RNG as CK_RV);
    }

    #[test]
    fn ml_dsa_hedge_preferred_rng_failure_returns_valid_deterministic_signature() {
        let key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&ml_dsa::Seed::from([7; 32]));
        let parameters = MlDsaSignatureParameters {
            prehash: None,
            hedge_variant: CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE,
            context: b"preferred".to_vec(),
        };

        let encoded = ml_dsa_sign_with_randomizer(
            &key,
            Some(&parameters),
            MESSAGE,
            |_expanded, _data, _context| Err(CKR_RANDOM_NO_RNG.into()),
        )
        .unwrap();
        let signature = ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(encoded.as_slice()).unwrap();

        assert!(
            key.verifying_key()
                .verify_with_context(MESSAGE, &parameters.context, &signature)
        );
        assert_eq!(
            encoded,
            key.expanded_key()
                .sign_deterministic(MESSAGE, &parameters.context)
                .unwrap()
                .encode()
                .to_vec()
        );
    }
}
