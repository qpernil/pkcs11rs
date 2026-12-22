use super::key::derived_secret_object;
use super::object::{publish_software_secret_object, validate_mutation_template};
use crate::*;
use zeroize::Zeroizing;

const ML_KEM_SHARED_SECRET_LENGTH: usize = 32;

ffi_entry_point! {
    pub fn C_EncapsulateKey(
        session_handle: CK_SESSION_HANDLE,
        mechanism: *mut CK_MECHANISM,
        public_key: CK_OBJECT_HANDLE,
        templ: *mut CK_ATTRIBUTE,
        attribute_count: CK_ULONG,
        ciphertext: CK_BYTE_PTR,
        ciphertext_len: CK_ULONG_PTR,
        key: CK_OBJECT_HANDLE_PTR,
    ) -> CK_RV {
        map(encapsulate_key(
            session_handle,
            mechanism,
            public_key,
            templ,
            attribute_count,
            ciphertext,
            ciphertext_len,
            key,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn encapsulate_key(
    session_handle: CK_SESSION_HANDLE,
    mechanism: CK_MECHANISM_PTR,
    public_key: CK_OBJECT_HANDLE,
    templ: CK_ATTRIBUTE_PTR,
    attribute_count: CK_ULONG,
    ciphertext: CK_BYTE_PTR,
    ciphertext_len: CK_ULONG_PTR,
    key: CK_OBJECT_HANDLE_PTR,
) -> Result<(), Error> {
    // SAFETY: The mechanism and counted attributes remain readable for the
    // call. The caller provides exclusive access to the length slot.
    let ((mechanism, templ), ciphertext_len) = unsafe {
        (
            kem_inputs(mechanism, templ, attribute_count)?,
            as_mut(ciphertext_len)?,
        )
    };
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
        require_slot_mechanism(
            ctx,
            slot_id,
            mechanism.mechanism,
            CKF_ENCAPSULATE as CK_FLAGS,
        )?;
        let public = ctx
            .resolve_object(public_key)?
            .filter(|object| object.is_visible_to(logged_in))
            .ok_or(CKR_KEY_HANDLE_INVALID)?;
        require_key_mechanism(&public, mechanism.mechanism)?;
        if public.class != CKO_PUBLIC_KEY as CK_OBJECT_CLASS
            || public.key_type != kem_key_type(mechanism.mechanism)?
        {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        }
        if !public.encapsulate {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
        }
        let public_material = public.projected_public_key()?;
        let required = kem_ciphertext_length(&public_material)?;
        if ciphertext.is_null() {
            *ciphertext_len = required as CK_ULONG;
            return Ok(());
        }
        if (*ciphertext_len as usize) < required {
            *ciphertext_len = required as CK_ULONG;
            return Err(CKR_BUFFER_TOO_SMALL.into());
        }
        // SAFETY: The capacity check covers the ciphertext and the caller
        // supplies distinct exclusive output storage for it and the handle.
        let (key_handle, output) =
            unsafe { (as_mut(key)?, _from_raw_parts_mut(ciphertext, required)?) };
        // Encapsulation uses public material only; no native private capability is required.
        let (encapsulated, shared) = kem_encapsulate(&public_material)?;
        let object = ml_kem_secret_object(templ, shared, flags, logged_in, mechanism.mechanism)?;
        *key_handle = publish_software_secret_object(ctx, session_handle, slot_id, object)?;
        output.copy_from_slice(&encapsulated);
        *ciphertext_len = required as CK_ULONG;
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_DecapsulateKey(
        session_handle: CK_SESSION_HANDLE,
        mechanism: *mut CK_MECHANISM,
        private_key: CK_OBJECT_HANDLE,
        templ: *mut CK_ATTRIBUTE,
        attribute_count: CK_ULONG,
        ciphertext: CK_BYTE_PTR,
        ciphertext_len: CK_ULONG,
        key: CK_OBJECT_HANDLE_PTR,
    ) -> CK_RV {
        map(decapsulate_key(
            session_handle,
            mechanism,
            private_key,
            templ,
            attribute_count,
            ciphertext,
            ciphertext_len,
            key,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn decapsulate_key(
    session_handle: CK_SESSION_HANDLE,
    mechanism: CK_MECHANISM_PTR,
    private_key: CK_OBJECT_HANDLE,
    templ: CK_ATTRIBUTE_PTR,
    attribute_count: CK_ULONG,
    ciphertext: CK_BYTE_PTR,
    ciphertext_len: CK_ULONG,
    key: CK_OBJECT_HANDLE_PTR,
) -> Result<(), Error> {
    // SAFETY: The mechanism and counted attributes remain readable for the
    // call. The caller provides readable ciphertext and a disjoint handle slot.
    let ((mechanism, templ), ciphertext, key_handle) = unsafe {
        (
            kem_inputs(mechanism, templ, attribute_count)?,
            from_raw_parts(ciphertext, ciphertext_len as usize)?,
            as_mut(key)?,
        )
    };
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
        require_slot_mechanism(
            ctx,
            slot_id,
            mechanism.mechanism,
            CKF_DECAPSULATE as CK_FLAGS,
        )?;
        let private = ctx
            .resolve_object(private_key)?
            .filter(|object| object.is_visible_to(logged_in))
            .ok_or(CKR_KEY_HANDLE_INVALID)?;
        require_key_mechanism(&private, mechanism.mechanism)?;
        if private.class != CKO_PRIVATE_KEY as CK_OBJECT_CLASS
            || private.key_type != kem_key_type(mechanism.mechanism)?
        {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        }
        if !private.decapsulate {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
        }
        let shared = match &private.material {
            KeyMaterial::SoftwarePrivate(material) => kem_decapsulate(material, ciphertext)?,
            KeyMaterial::YubiHsm { id, algorithm, .. } => {
                let required = yubihsm_ml_kem(*algorithm)
                    .map(|parameters| parameters.ciphertext_length())
                    .or_else(|| yubihsm_hybrid_kem(*algorithm).map(|c| c.ciphertext_length()))
                    .ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
                if ciphertext.len() != required {
                    return Err(CKR_ENCRYPTED_DATA_LEN_RANGE.into());
                }
                let shared = Zeroizing::new(ctx._get_session(session_handle)?.1.yubihsm_command(
                    &if yubihsm_hybrid_kem(*algorithm).is_some() {
                        YubiHsmCommand::decapsulate_hybrid_kem(*id, ciphertext)?
                    } else {
                        YubiHsmCommand::decapsulate_ml_kem(*id, ciphertext)?
                    },
                )?);
                if shared.len() != ML_KEM_SHARED_SECRET_LENGTH {
                    return Err(CKR_DEVICE_ERROR.into());
                }
                shared
            }
            KeyMaterial::PivPrivate {
                slot,
                algorithm,
                pin_policy,
                ..
            } => Zeroizing::new(ctx._get_session(session_handle)?.1.piv_decapsulate(
                *slot,
                *algorithm,
                ciphertext,
                *pin_policy,
            )?),
            _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        };
        let object = ml_kem_secret_object(templ, shared, flags, logged_in, mechanism.mechanism)?;
        *key_handle = publish_software_secret_object(ctx, session_handle, slot_id, object)?;
        Ok(())
    })
}

/// # Safety
/// The mechanism and the counted attributes must be readable and immutable for 'a.
unsafe fn kem_inputs<'a>(
    mechanism: CK_MECHANISM_PTR,
    templ: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> Result<(&'a CK_MECHANISM, &'a [CK_ATTRIBUTE]), Error> {
    // SAFETY: both borrows are covered by the caller. Check the mechanism
    // first so an unsupported mechanism never causes a template read.
    let (mechanism, template) = unsafe {
        let mechanism = _as_ref(mechanism)?;
        require_kem_mechanism(mechanism)?;
        (mechanism, from_raw_parts(templ, count as usize)?)
    };
    validate_mutation_template(template)?;
    Ok((mechanism, template))
}

fn require_kem_mechanism(mechanism: &CK_MECHANISM) -> Result<(), Error> {
    if !matches!(mechanism.mechanism,
        x if x == CKM_ML_KEM as CK_MECHANISM_TYPE
            || x == CKM_PKCS11RS_MLKEM768_P256
            || x == CKM_PKCS11RS_MLKEM768_X25519
            || x == CKM_PKCS11RS_MLKEM1024_P384
    ) {
        return Err(CKR_MECHANISM_INVALID.into());
    }
    if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    Ok(())
}

fn kem_key_type(mechanism: CK_MECHANISM_TYPE) -> Result<CK_KEY_TYPE, Error> {
    match mechanism {
        x if x == CKM_ML_KEM as CK_MECHANISM_TYPE => Ok(CKK_ML_KEM as CK_KEY_TYPE),
        x if x == CKM_PKCS11RS_MLKEM768_P256 => Ok(CKK_PKCS11RS_MLKEM768_P256),
        x if x == CKM_PKCS11RS_MLKEM768_X25519 => Ok(CKK_PKCS11RS_MLKEM768_X25519),
        x if x == CKM_PKCS11RS_MLKEM1024_P384 => Ok(CKK_PKCS11RS_MLKEM1024_P384),
        _ => Err(CKR_MECHANISM_INVALID.into()),
    }
}

fn kem_ciphertext_length(public: &PublicKeyMaterial) -> Result<usize, Error> {
    match public {
        PublicKeyMaterial::MlKem { parameter_set, .. } => match *parameter_set {
            x if x == CKP_ML_KEM_512 as CK_ML_KEM_PARAMETER_SET_TYPE => Ok(768),
            x if x == CKP_ML_KEM_768 as CK_ML_KEM_PARAMETER_SET_TYPE => Ok(1088),
            x if x == CKP_ML_KEM_1024 as CK_ML_KEM_PARAMETER_SET_TYPE => Ok(1568),
            _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        },
        PublicKeyMaterial::HybridKem { construction, .. } => Ok(construction.ciphertext_length()),
        _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    }
}

fn kem_encapsulate(public: &PublicKeyMaterial) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    if let PublicKeyMaterial::HybridKem {
        construction,
        public_key,
    } = public
    {
        return software_key_core::hybrid_kem::hybrid_kem_encapsulate(*construction, public_key)
            .map_err(|error| match error {
                software_key_core::hybrid_kem::HybridKemError::RandomnessUnavailable => {
                    CKR_RANDOM_NO_RNG.into()
                }
                _ => CKR_KEY_TYPE_INCONSISTENT.into(),
            });
    }
    let PublicKeyMaterial::MlKem {
        parameter_set,
        public_key,
    } = public
    else {
        return Err(CKR_KEY_TYPE_INCONSISTENT.into());
    };
    let parameter_set = match *parameter_set {
        x if x == CKP_ML_KEM_512 as CK_ML_KEM_PARAMETER_SET_TYPE => {
            software_key_core::post_quantum::MlKemParameterSet::MlKem512
        }
        x if x == CKP_ML_KEM_768 as CK_ML_KEM_PARAMETER_SET_TYPE => {
            software_key_core::post_quantum::MlKemParameterSet::MlKem768
        }
        x if x == CKP_ML_KEM_1024 as CK_ML_KEM_PARAMETER_SET_TYPE => {
            software_key_core::post_quantum::MlKemParameterSet::MlKem1024
        }
        _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    };
    software_key_core::post_quantum::ml_kem_encapsulate(parameter_set, public_key).map_err(
        |error| match error {
            software_key_core::post_quantum::MlKemError::RandomnessUnavailable => {
                CKR_RANDOM_NO_RNG.into()
            }
            _ => CKR_KEY_TYPE_INCONSISTENT.into(),
        },
    )
}

fn kem_decapsulate(
    private: &SoftwarePrivateKeyMaterial,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    match private {
        SoftwarePrivateKeyMaterial::MlKem(key) => key
            .decapsulate(ciphertext)
            .map_err(|_| CKR_ENCRYPTED_DATA_LEN_RANGE.into()),
        SoftwarePrivateKeyMaterial::HybridKem(key) => key
            .decapsulate(ciphertext)
            .map_err(|_| CKR_ENCRYPTED_DATA_LEN_RANGE.into()),
        _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    }
}

fn ml_kem_secret_object(
    templ: &[CK_ATTRIBUTE],
    shared: Zeroizing<Vec<u8>>,
    session_flags: CK_FLAGS,
    logged_in: bool,
    mechanism: CK_MECHANISM_TYPE,
) -> Result<TokenObject, Error> {
    let (mut object, requested_length) = derived_secret_object(
        templ,
        ML_KEM_SHARED_SECRET_LENGTH,
        ML_KEM_SHARED_SECRET_LENGTH,
    )?;
    if object.key_type == CKK_GENERIC_SECRET as CK_KEY_TYPE {
        if requested_length != ML_KEM_SHARED_SECRET_LENGTH {
            return Err(CKR_KEY_SIZE_RANGE.into());
        }
    } else if object.key_type != CKK_AES as CK_KEY_TYPE {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    validate_new_object_access(&object, session_flags, logged_in)?;
    object.material =
        KeyMaterial::SoftwareSecret(Zeroizing::new(shared[..requested_length].to_vec()));
    object.always_sensitive = false;
    object.never_extractable = false;
    object.local = false;
    object.key_gen_mechanism = Some(mechanism);
    Ok(object)
}
