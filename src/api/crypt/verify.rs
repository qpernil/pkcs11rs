use super::sign::{
    aes_cmac_length, aes_gmac_parameters, hmac_key_type_and_length, hmac_output_length,
    software_aes_cmac, software_aes_gmac, software_hmac, yubihsm_aes_cmac, yubihsm_aes_gmac,
};
use crate::backed_object::projected_public_key_material;
use crate::*;
use software_key_core::post_quantum::{MlDsaError, MlDsaParameterSet, verify_ml_dsa};
use software_key_core::rsa_signing::{
    RsaConstructionError, rsa_verify_pkcs1v15_digest, rsa_verify_pkcs1v15_payload,
    rsa_verify_pss_digest, rsa_verify_raw,
};

ffi_entry_point! {
    pub fn C_VerifyInit(
        session_handle: CK_SESSION_HANDLE,
        mechanism: *mut CK_MECHANISM,
        key: CK_OBJECT_HANDLE,
    ) -> CK_RV {
        log!(
            2,
            "C_VerifyInit called with {:?}",
            (session_handle, mechanism, key)
        );
        map(verify_init(session_handle, mechanism, key))
    }
}

pub(crate) fn verify_init(
    session_handle: CK_SESSION_HANDLE,
    mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
) -> Result<(), Error> {
    verify_init_with_signature(session_handle, mechanism, key, None)
}

fn verify_init_with_signature(
    session_handle: CK_SESSION_HANDLE,
    mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
    signature: Option<(*const u8, CK_ULONG)>,
) -> Result<(), Error> {
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, _flags, logged_in) = ctx.session_details(session_handle)?;

        if mechanism.is_null() {
            let operation = &mut ctx
                .get_session_context_mut(session_handle)?
                .verify_operation;
            if operation
                .as_ref()
                .is_none_or(|op| op.verification_signature.is_some() != signature.is_some())
            {
                return Err(CKR_OPERATION_NOT_INITIALIZED.into());
            }
            *operation = None;
            return Ok(());
        }

        if ctx
            .get_session_context(session_handle)?
            .verify_operation
            .is_some()
        {
            return Err(CKR_OPERATION_ACTIVE.into());
        }

        // SAFETY: The caller keeps mechanism initialized and immutable for the call. The helper
        // checks alignment.
        let mechanism = unsafe { _as_ref(mechanism) }?;
        if signature.is_some()
            && mechanism.mechanism != CKM_SLH_DSA as CK_MECHANISM_TYPE
            && crate::slh_dsa_mechanisms::module_prehash(mechanism.mechanism).is_none()
        {
            return Err(CKR_MECHANISM_INVALID.into());
        }
        require_slot_mechanism(ctx, slot_id, mechanism.mechanism, CKF_VERIFY as CK_FLAGS)?;
        let gmac = aes_gmac_parameters(mechanism)?;
        let aes_mac_length = match &gmac {
            Some(parameters) => Some(parameters.tag_bits.div_ceil(8)),
            None => aes_cmac_length(mechanism)?,
        };
        let hmac_length = hmac_output_length(mechanism)?;
        let mac_length = hmac_length.or(aes_mac_length);
        let pqc_parameters = super::pqc_signature::parameters(mechanism, true)?;
        let pss = if mac_length.is_some() || pqc_parameters.is_some() {
            None
        } else if piv_is_pss_mechanism(mechanism.mechanism) {
            Some(super::shared::parse_rsa_pss_parameters(mechanism)?)
        } else {
            if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID.into());
            }
            None
        };
        let rsa_mechanism = mechanism.mechanism == CKM_RSA_PKCS as CK_MECHANISM_TYPE
            || mechanism.mechanism == CKM_RSA_X_509 as CK_MECHANISM_TYPE
            || piv_is_hashed_rsa_pkcs(mechanism.mechanism)
            || piv_is_pss_mechanism(mechanism.mechanism);
        let ecdsa_mechanism = mechanism.mechanism == CKM_ECDSA as CK_MECHANISM_TYPE
            || piv_is_hashed_ecdsa(mechanism.mechanism);
        let eddsa_mechanism = mechanism.mechanism == CKM_EDDSA as CK_MECHANISM_TYPE;
        let composite = composite_ml_dsa_mechanism(mechanism.mechanism);
        let ml_dsa_mechanism = is_ml_dsa_mechanism(mechanism.mechanism);
        let slh_dsa_mechanism = crate::slh_dsa_mechanisms::is_mechanism(mechanism.mechanism);
        let aes_mac_mechanism = aes_mac_length.is_some();
        let hmac_mechanism = hmac_key_type_and_length(mechanism.mechanism);
        if !rsa_mechanism
            && !ecdsa_mechanism
            && !eddsa_mechanism
            && composite.is_none()
            && !ml_dsa_mechanism
            && !slh_dsa_mechanism
            && !aes_mac_mechanism
            && hmac_mechanism.is_none()
        {
            return Err(CKR_MECHANISM_INVALID.into());
        }

        let object = ctx.resolve_object(key)?.ok_or(CKR_KEY_HANDLE_INVALID)?;
        if object.private && !logged_in {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        if !object.is_visible_to(logged_in) {
            return Err(CKR_KEY_HANDLE_INVALID.into());
        }
        require_key_mechanism(&object, mechanism.mechanism)?;
        if !object.verify {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
        }
        crate::yubihsm::capabilities::require_operation(
            &object,
            mechanism.mechanism,
            CKF_VERIFY as _,
        )?;
        let asymmetric_key = if !aes_mac_mechanism && hmac_mechanism.is_none() {
            Some(projected_public_key_material(&object)?)
        } else {
            None
        };
        let hmac_key_is_invalid = hmac_mechanism.is_some_and(|(key_type, _)| {
            let material_is_valid = match &object.material {
                KeyMaterial::SoftwareSecret(_) => {
                    object.key_type == key_type
                        || object.key_type == CKK_GENERIC_SECRET as CK_KEY_TYPE
                }
                KeyMaterial::YubiHsm { algorithm, .. } => {
                    yubihsm_hmac_mechanism(mechanism.mechanism)
                        .is_some_and(|(_, expected_algorithm, _)| *algorithm == expected_algorithm)
                }
                _ => false,
            };
            object.class != CKO_SECRET_KEY as CK_OBJECT_CLASS || !material_is_valid
        });
        let composite_key_is_invalid = composite.is_some_and(|suite| {
            object.key_type != composite_ml_dsa_key_type(suite)
                || !matches!(&asymmetric_key,
                    Some(KeyMaterial::Public(PublicKeyMaterial::CompositeMlDsa { construction, .. }))
                    if *construction == suite)
        });
        if (aes_mac_mechanism
            && (object.class != CKO_SECRET_KEY as CK_OBJECT_CLASS
                || object.key_type != CKK_AES as CK_KEY_TYPE
                || !matches!(
                    object.material,
                    KeyMaterial::YubiHsm {
                        algorithm: YUBIHSM_ALGO_AES128 | YUBIHSM_ALGO_AES192 | YUBIHSM_ALGO_AES256,
                        ..
                    } | KeyMaterial::SoftwareSecret(_)
                        | KeyMaterial::YubiHsmSessionObject { .. }
                )))
            || hmac_key_is_invalid
            || (!aes_mac_mechanism
                && hmac_mechanism.is_none()
                && object.class != CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
            || (rsa_mechanism
                && (object.key_type != CKK_RSA as CK_KEY_TYPE
                    || rsa_public_key_material(
                        asymmetric_key.as_ref().ok_or(CKR_KEY_TYPE_INCONSISTENT)?,
                    )?
                    .is_none()))
            || (ecdsa_mechanism
                && (object.key_type != CKK_EC as CK_KEY_TYPE
                    || !matches!(
                        asymmetric_key,
                        Some(KeyMaterial::Public(PublicKeyMaterial::Ec { .. }))
                    )))
            || (eddsa_mechanism
                && (object.key_type != CKK_EC_EDWARDS as CK_KEY_TYPE
                    || !matches!(
                        asymmetric_key,
                        Some(KeyMaterial::Public(PublicKeyMaterial::Ec { .. }))
                    )))
            || composite_key_is_invalid
            || (slh_dsa_mechanism
                && (object.key_type != CKK_SLH_DSA as CK_KEY_TYPE
                    || !matches!(
                        asymmetric_key,
                        Some(KeyMaterial::Public(PublicKeyMaterial::SlhDsa { .. }))
                    )))
            || (ml_dsa_mechanism
                && (object.key_type != CKK_ML_DSA as CK_KEY_TYPE
                    || !matches!(
                        asymmetric_key,
                        Some(KeyMaterial::Public(PublicKeyMaterial::MlDsa { .. }))
                    )))
        {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        }

        let verification_signature = if let Some((signature, size)) = signature {
            let Some(KeyMaterial::Public(PublicKeyMaterial::SlhDsa { parameter_set, .. })) =
                asymmetric_key.as_ref()
            else {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            };
            if size as usize != parameter_set.signature_length() {
                return Err(CKR_SIGNATURE_LEN_RANGE.into());
            }
            // SAFETY: The caller keeps signature readable for its declared length until this
            // operation returns.
            Some(unsafe { from_raw_parts(signature, size as usize) }?.to_vec())
        } else {
            None
        };
        ctx.get_session_context_mut(session_handle)?
            .verify_operation = Some(SignatureOperation {
            multipart: false,
            verification_signature,
            prehash_state: super::signature_hash::context(mechanism.mechanism),
            key: asymmetric_key.unwrap_or_else(|| object.material.clone()),
            public_key: object.public_key.clone(),
            slot_id,
            requires_login: object.private,
            always_authenticate: false,
            context_specific_extended: false,
            context_specific_rp_id: None,
            oath_time: None,
            fido_authorization: None,
            mechanism: mechanism.mechanism,
            mac_length,
            gmac,
            pss,
            pqc_parameters,
            piv_pin_policy: None,
            buffer: Vec::new(),
        });
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_Verify(
        session_handle: CK_SESSION_HANDLE,
        data: *mut ::std::os::raw::c_uchar,
        data_len: ::std::os::raw::c_ulong,
        signature: *mut ::std::os::raw::c_uchar,
        signature_len: ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(
            2,
            "C_Verify called with {:?}",
            (session_handle, data, data_len, signature, signature_len)
        );
        map(verify(
            session_handle,
            data,
            data_len,
            signature,
            signature_len,
        ))
    }
}

pub(crate) fn verify(
    session_handle: CK_SESSION_HANDLE,
    data: *const ::std::os::raw::c_uchar,
    data_len: CK_ULONG,
    signature: *const ::std::os::raw::c_uchar,
    signature_len: CK_ULONG,
) -> Result<(), Error> {
    verify_with_mode(
        session_handle,
        data,
        data_len,
        signature,
        signature_len,
        false,
        false,
    )
}

fn verify_with_mode(
    session_handle: CK_SESSION_HANDLE,
    data: *const u8,
    data_len: CK_ULONG,
    signature: *const u8,
    signature_len: CK_ULONG,
    finalizing: bool,
    using_initialized_signature: bool,
) -> Result<(), Error> {
    with_session_context_mut(session_handle, |ctx| {
        let state = &mut ctx
            .get_session_context_mut(session_handle)?
            .verify_operation;
        if state.as_ref().is_none_or(|operation| {
            operation.verification_signature.is_some() != using_initialized_signature
        }) {
            return Err(CKR_OPERATION_NOT_INITIALIZED.into());
        }
        let mut operation = state.take().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if operation.multipart && !finalizing {
            return Err(CKR_OPERATION_ACTIVE.into());
        }
        if operation.requires_login && !ctx.is_slot_user_logged_in(operation.slot_id) {
            ctx.reconcile_login_state(operation.slot_id);
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        // SAFETY: The caller keeps data readable for its declared length until this operation
        // returns.
        let data = unsafe { from_raw_parts(data, data_len as usize) }?;
        let mut buffered_data = operation.buffer;
        let mut digest = if let Some(mut state) = operation.prehash_state {
            state.update(data);
            Some(state.finalize())
        } else {
            buffered_data.extend_from_slice(data);
            None
        };
        if let Some(digest) = &mut digest {
            super::signature_hash::normalize(&mut operation.mechanism, digest)?;
        }
        let data = digest.as_deref().unwrap_or(&buffered_data);
        let signature = match operation.verification_signature.as_deref() {
            Some(signature) => signature,
            // SAFETY: The caller keeps signature readable for its declared length until this
            // operation returns.
            None => unsafe { from_raw_parts(signature, signature_len as usize) }?,
        };
        if let Some((_, full_length)) = hmac_key_type_and_length(operation.mechanism) {
            let expected_length = operation.mac_length.unwrap_or(full_length);
            if signature.len() != expected_length {
                return Err(CKR_SIGNATURE_LEN_RANGE.into());
            }
            if let KeyMaterial::SoftwareSecret(key) = &operation.key {
                let mut expected = software_hmac(key, operation.mechanism, data)?;
                expected.truncate(expected_length);
                if bool::from(subtle::ConstantTimeEq::ct_eq(
                    expected.as_slice(),
                    signature,
                )) {
                    return Ok(());
                }
                return Err(CKR_SIGNATURE_INVALID.into());
            }
            let KeyMaterial::YubiHsm { id, algorithm, .. } = &operation.key else {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            };
            let (_, expected_algorithm, _) =
                yubihsm_hmac_mechanism(operation.mechanism).ok_or(CKR_MECHANISM_INVALID)?;
            if *algorithm != expected_algorithm || expected_length != full_length {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            }
            let command = YubiHsmCommand::verify_hmac(*id, signature, data)?;
            let response = ctx
                ._get_session(session_handle)?
                .1
                .yubihsm_command(&command)?;
            return match response.as_slice() {
                [1] => Ok(()),
                [0] => Err(CKR_SIGNATURE_INVALID.into()),
                _ => Err(CKR_DEVICE_ERROR.into()),
            };
        }
        if let Some(mac_length) = operation.mac_length {
            if signature.len() != mac_length {
                return Err(CKR_SIGNATURE_LEN_RANGE.into());
            }
            let mut expected = match &operation.key {
                KeyMaterial::YubiHsm { id, .. } => match &operation.gmac {
                    Some(parameters) => {
                        yubihsm_aes_gmac(ctx, session_handle, *id, parameters, data)?
                    }
                    None => yubihsm_aes_cmac(ctx, session_handle, *id, data)?,
                },
                KeyMaterial::SoftwareSecret(key) => match &operation.gmac {
                    Some(parameters) => software_aes_gmac(key, parameters, data)?,
                    None => software_aes_cmac(key, data)?,
                },
                KeyMaterial::YubiHsmSessionObject { handle, .. } => {
                    if operation.gmac.is_some() {
                        return Err(CKR_MECHANISM_INVALID.into());
                    }
                    let response = ctx._get_session(session_handle)?.1.yubihsm_command(
                        &YubiHsmCommand::verify_session_object(*handle, signature, data)?,
                    )?;
                    return match response.as_slice() {
                        [1] => Ok(()),
                        [0] => Err(CKR_SIGNATURE_INVALID.into()),
                        _ => Err(CKR_DEVICE_ERROR.into()),
                    };
                }
                _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            };
            expected.truncate(mac_length);
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                expected.as_slice(),
                signature,
            )) {
                return Err(CKR_SIGNATURE_INVALID.into());
            }
            return Ok(());
        }
        if let Some(public_key) = rsa_public_key_material(&operation.key)? {
            return verify_rsa_signature(
                &public_key,
                operation.mechanism,
                operation.pss,
                data,
                signature,
            );
        }
        match &operation.key {
            KeyMaterial::Public(PublicKeyMaterial::SlhDsa {
                parameter_set,
                public_key,
            }) => {
                let parameters = operation
                    .pqc_parameters
                    .as_ref()
                    .ok_or(CKR_MECHANISM_PARAM_INVALID)?;
                use software_key_core::post_quantum::{verify_slh_dsa, verify_slh_dsa_prehash};
                match parameters.prehash {
                    Some(hash) => verify_slh_dsa_prehash(
                        *parameter_set,
                        public_key,
                        data,
                        &parameters.context,
                        hash,
                        signature,
                    ),
                    None => verify_slh_dsa(
                        *parameter_set,
                        public_key,
                        data,
                        &parameters.context,
                        signature,
                    ),
                }
                .map_err(crate::slh_dsa_mechanisms::slh_dsa_error)
            }
            KeyMaterial::Public(PublicKeyMaterial::CompositeMlDsa {
                construction,
                public_key,
            }) => {
                let parameters = operation
                    .pqc_parameters
                    .as_ref()
                    .ok_or(CKR_MECHANISM_PARAM_INVALID)?;
                software_key_core::composite_ml_dsa::verify_prehashed(
                    *construction,
                    public_key,
                    data,
                    &parameters.context,
                    signature,
                )
                .map_err(composite_ml_dsa_error)
            }
            KeyMaterial::Public(PublicKeyMaterial::MlDsa {
                parameter_set,
                public_key,
            }) if operation.pqc_parameters.is_some() => ml_dsa_verify(
                *parameter_set,
                public_key,
                operation
                    .pqc_parameters
                    .as_ref()
                    .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                data,
                signature,
            ),
            KeyMaterial::Public(PublicKeyMaterial::Ec {
                parameters,
                public_key,
            }) if operation.mechanism == CKM_EDDSA as CK_MECHANISM_TYPE => verify_edwards(
                edwards_curve_from_parameters(parameters)?,
                public_key,
                data,
                signature,
            ),
            KeyMaterial::Public(PublicKeyMaterial::Ec {
                parameters,
                public_key,
            }) => {
                let curve = ec_curve_from_parameters(parameters)?;
                let coordinate_length = ec_parameters(curve)?.coordinate_length;
                let digest = if operation.mechanism == CKM_ECDSA as CK_MECHANISM_TYPE {
                    data.to_vec()
                } else {
                    hash(
                        piv_hash_mechanism(operation.mechanism).ok_or(CKR_MECHANISM_INVALID)?,
                        data,
                    )?
                };
                if signature.len() != coordinate_length * 2 {
                    return Err(CKR_SIGNATURE_LEN_RANGE.into());
                }
                verify_ecdsa(curve, public_key, &digest, signature)
            }
            _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        }
    })
}

fn ml_dsa_verify(
    parameter_set: CK_ML_DSA_PARAMETER_SET_TYPE,
    public_key: &[u8],
    parameters: &PqcSignatureParameters,
    data: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let parameter_set = match parameter_set {
        x if x == CKP_ML_DSA_44 as CK_ML_DSA_PARAMETER_SET_TYPE => MlDsaParameterSet::MlDsa44,
        x if x == CKP_ML_DSA_65 as CK_ML_DSA_PARAMETER_SET_TYPE => MlDsaParameterSet::MlDsa65,
        x if x == CKP_ML_DSA_87 as CK_ML_DSA_PARAMETER_SET_TYPE => MlDsaParameterSet::MlDsa87,
        _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    };
    if signature.len() != parameter_set.signature_length() {
        return Err(CKR_SIGNATURE_LEN_RANGE.into());
    }
    if public_key.len() != parameter_set.public_key_length() {
        return Err(CKR_KEY_TYPE_INCONSISTENT.into());
    }
    if parameters.prehash.is_some() {
        return super::hash_ml_dsa::verify(parameter_set, public_key, parameters, data, signature);
    }
    verify_ml_dsa(
        parameter_set,
        public_key,
        data,
        &parameters.context,
        signature,
    )
    .map_err(|error| match error {
        MlDsaError::InvalidPublicKey
        | MlDsaError::InvalidSeedLength
        | MlDsaError::InvalidExpandedPrivateKey
        | MlDsaError::InvalidPrivateKey => Error::from(CKR_KEY_TYPE_INCONSISTENT),
        MlDsaError::InvalidContext => Error::from(CKR_MECHANISM_PARAM_INVALID),
        MlDsaError::InvalidSignature => Error::from(CKR_SIGNATURE_INVALID),
        MlDsaError::RandomnessUnavailable | MlDsaError::SigningFailed => {
            Error::from(CKR_FUNCTION_FAILED)
        }
    })
}

fn yubihsm_hmac_mechanism(mechanism: CK_MECHANISM_TYPE) -> Option<(CK_KEY_TYPE, u8, usize)> {
    match mechanism {
        x if x == CKM_SHA_1_HMAC as CK_MECHANISM_TYPE => {
            Some((CKK_SHA_1_HMAC as CK_KEY_TYPE, YUBIHSM_ALGO_HMAC_SHA1, 20))
        }
        x if x == CKM_SHA256_HMAC as CK_MECHANISM_TYPE => {
            Some((CKK_SHA256_HMAC as CK_KEY_TYPE, YUBIHSM_ALGO_HMAC_SHA256, 32))
        }
        x if x == CKM_SHA384_HMAC as CK_MECHANISM_TYPE => {
            Some((CKK_SHA384_HMAC as CK_KEY_TYPE, YUBIHSM_ALGO_HMAC_SHA384, 48))
        }
        x if x == CKM_SHA512_HMAC as CK_MECHANISM_TYPE => {
            Some((CKK_SHA512_HMAC as CK_KEY_TYPE, YUBIHSM_ALGO_HMAC_SHA512, 64))
        }
        _ => None,
    }
}

fn verify_rsa_signature(
    public_key: &RsaPublicKey,
    mechanism: CK_MECHANISM_TYPE,
    pss: Option<(u8, u16, CK_MECHANISM_TYPE)>,
    data: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if signature.len() != public_key.size() {
        return Err(CKR_SIGNATURE_LEN_RANGE.into());
    }
    let result = if mechanism == CKM_RSA_X_509 as CK_MECHANISM_TYPE {
        rsa_verify_raw(public_key, data, signature)
    } else if mechanism == CKM_RSA_PKCS as CK_MECHANISM_TYPE {
        rsa_verify_pkcs1v15_payload(public_key, data, signature)
    } else if piv_is_hashed_rsa_pkcs(mechanism) {
        let digest = hash(
            piv_hash_mechanism(mechanism).ok_or(CKR_MECHANISM_INVALID)?,
            data,
        )?;
        rsa_verify_pkcs1v15_digest(
            public_key,
            shared_rsa_hash_algorithm(mechanism)?,
            &digest,
            signature,
        )
    } else if piv_is_pss_mechanism(mechanism) {
        let parameters = shared_rsa_pss_parameters(pss.ok_or(CKR_MECHANISM_PARAM_INVALID)?)?;
        let digest = if mechanism == CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE {
            let expected_length = parameters.hash.output_length();
            if data.len() != expected_length {
                return Err(CKR_DATA_LEN_RANGE.into());
            }
            data.to_vec()
        } else {
            hash(
                piv_hash_mechanism(mechanism).ok_or(CKR_MECHANISM_INVALID)?,
                data,
            )?
            .to_vec()
        };
        rsa_verify_pss_digest(public_key, parameters, &digest, signature)
    } else {
        return Err(CKR_MECHANISM_INVALID.into());
    };
    result.map_err(shared_rsa_verification_error)
}

fn shared_rsa_verification_error(error: RsaConstructionError) -> Error {
    match error {
        RsaConstructionError::InputTooLong | RsaConstructionError::InvalidDigestLength => {
            CKR_DATA_LEN_RANGE.into()
        }
        RsaConstructionError::InvalidKey => CKR_KEY_TYPE_INCONSISTENT.into(),
        RsaConstructionError::InvalidSignature | RsaConstructionError::InputOutOfRange => {
            CKR_SIGNATURE_INVALID.into()
        }
        RsaConstructionError::RandomnessUnavailable | RsaConstructionError::OperationFailed => {
            CKR_FUNCTION_FAILED.into()
        }
    }
}

ffi_entry_point! {
    pub fn C_VerifyUpdate(
        session_handle: CK_SESSION_HANDLE,
        part: *mut ::std::os::raw::c_uchar,
        part_len: ::std::os::raw::c_ulong,
    ) -> CK_RV {
        map(super::shared::signature_update(session_handle, part, part_len, false, false))
    }
}

ffi_entry_point! {
    pub fn C_VerifyFinal(
        session_handle: CK_SESSION_HANDLE,
        signature: *mut ::std::os::raw::c_uchar,
        signature_len: ::std::os::raw::c_ulong,
    ) -> CK_RV {
        let allowed = with_session_context_mut(session_handle, |ctx| {
            let session = ctx.get_session_context_mut(session_handle)?;
            if session.verify_operation.as_ref().is_some_and(|op| {
                op.verification_signature.is_none()
                    && (op.mechanism == CKM_HASH_ML_DSA as CK_MECHANISM_TYPE
                    || op.mechanism == CKM_HASH_SLH_DSA as CK_MECHANISM_TYPE
                    || op.mechanism == CKM_SLH_DSA as CK_MECHANISM_TYPE)
            }) {
                session.verify_operation = None;
                return Err(CKR_FUNCTION_NOT_SUPPORTED.into());
            }
            Ok(())
        });
        if let Err(error) = allowed { return map(Err::<(), Error>(error)); }
        map(verify_with_mode(
            session_handle,
            ptr::null(),
            0,
            signature,
            signature_len,
            true,
            false,
        ))
    }
}

ffi_entry_point! {
    pub fn C_VerifySignatureInit(
        session_handle: CK_SESSION_HANDLE,
        mechanism: CK_MECHANISM_PTR,
        key: CK_OBJECT_HANDLE,
        signature: *mut u8,
        signature_len: CK_ULONG,
    ) -> CK_RV {
        map(verify_init_with_signature(session_handle, mechanism, key, Some((signature, signature_len))))
    }
}

ffi_entry_point! {
    pub fn C_VerifySignature(
        session_handle: CK_SESSION_HANDLE,
        data: *mut u8,
        data_len: CK_ULONG,
    ) -> CK_RV {
        map(verify_with_mode(session_handle, data, data_len, ptr::null(), 0, false, true))
    }
}

ffi_entry_point! {
    pub fn C_VerifySignatureUpdate(
        session_handle: CK_SESSION_HANDLE,
        part: *mut u8,
        part_len: CK_ULONG,
    ) -> CK_RV {
        map(super::shared::signature_update(session_handle, part, part_len, false, true))
    }
}

ffi_entry_point! {
    pub fn C_VerifySignatureFinal(session_handle: CK_SESSION_HANDLE) -> CK_RV {
        map(verify_with_mode(session_handle, ptr::null(), 0, ptr::null(), 0, true, true))
    }
}

session_unsupported_stub!(
    C_VerifyRecoverInit(_mechanism: *mut CK_MECHANISM, _key: CK_OBJECT_HANDLE)
);

session_unsupported_stub!(
    C_VerifyRecover(
        _signature: *mut ::std::os::raw::c_uchar,
        _signature_len: ::std::os::raw::c_ulong,
        _data: *mut ::std::os::raw::c_uchar,
        _data_len: *mut ::std::os::raw::c_ulong,
    )
);
