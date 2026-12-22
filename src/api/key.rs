use super::crypt::yubihsm_ec_coordinate_length;
use super::object::{
    import_yubihsm_token_object_with_id_in_slot, persist_software_private_object_in_slot,
    piv_key_object_handles_in_slot, publish_software_secret_object, required_template_value,
    validate_mutation_template, yubihsm_hardware_import_object, yubihsm_object_parameters,
};
use super::yubihsm_object::{publish_yubihsm_created_object, rollback_yubihsm_created_object};
use crate::software_key_ops::agreement::software_ecdh;
use crate::*;
use zeroize::Zeroize;

mod counter_kdf;
mod secret_derive;

pub(super) fn native_session_objects_enabled(
    ctx: &SlotContext,
    session: CK_SESSION_HANDLE,
) -> Result<bool, Error> {
    Ok(ctx
        ._get_session(session)?
        .1
        .supports_native_session_objects())
}

pub(super) fn native_session_object_handle(object: &TokenObject) -> Option<u64> {
    match object.material {
        KeyMaterial::YubiHsmSessionObject { handle, .. } => Some(handle),
        _ => None,
    }
}

pub(super) fn native_session_object_source(
    object: &TokenObject,
) -> Option<YubiHsmSessionObjectSource> {
    match object.material {
        KeyMaterial::YubiHsmSessionObject { handle, .. } => {
            Some(YubiHsmSessionObjectSource::Volatile(handle))
        }
        KeyMaterial::YubiHsm {
            id,
            object_type: YUBIHSM_ASYMMETRIC_KEY,
            ..
        } => Some(YubiHsmSessionObjectSource::PersistentAsymmetric(id)),
        KeyMaterial::YubiHsm {
            id,
            object_type: YUBIHSM_SYMMETRIC_KEY,
            ..
        } => Some(YubiHsmSessionObjectSource::PersistentSymmetric(id)),
        _ => None,
    }
}

pub(super) fn native_session_object_flags(object: &TokenObject) -> u8 {
    let mut flags = 0;
    if !object.sensitive && object.extractable {
        flags |= SESSION_OBJECT_READABLE;
    }
    if object.derive {
        flags |= SESSION_OBJECT_DERIVE;
    }
    if object.verify {
        flags |= SESSION_OBJECT_VERIFY;
    }
    flags
}

fn native_session_object_supports_requested_operations(object: &TokenObject) -> bool {
    !object.encrypt
        && !object.decrypt
        && !object.sign
        && !object.wrap
        && !object.unwrap
        && !object.encapsulate
        && !object.decapsulate
        && (!object.verify || object.key_type == CKK_AES as CK_KEY_TYPE)
}

pub(super) fn native_session_object_kind(
    object: &TokenObject,
) -> Result<YubiHsmSessionObjectKind, Error> {
    match object.key_type {
        x if x == CKK_GENERIC_SECRET as CK_KEY_TYPE => Ok(YubiHsmSessionObjectKind::GenericSecret),
        x if x == CKK_AES as CK_KEY_TYPE => Ok(YubiHsmSessionObjectKind::Aes),
        _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    }
}

pub(super) fn parse_native_session_handle(response: &[u8]) -> Result<u64, Error> {
    response
        .try_into()
        .map(u64::from_be_bytes)
        .map_err(|_| CKR_DEVICE_ERROR.into())
}

pub(super) fn publish_native_session_secret(
    ctx: &mut SlotContext,
    session: CK_SESSION_HANDLE,
    slot: CK_SLOT_ID,
    mut object: TokenObject,
    handle: u64,
    length: usize,
) -> Result<CK_OBJECT_HANDLE, Error> {
    if object.token {
        let _ = ctx
            ._get_session(session)?
            .1
            .yubihsm_command(&YubiHsmCommand::delete_session_object(handle));
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if !native_session_object_supports_requested_operations(&object) {
        if object.sensitive || !object.extractable {
            let _ = ctx
                ._get_session(session)?
                .1
                .yubihsm_command(&YubiHsmCommand::delete_session_object(handle));
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
        }
        let value = ctx
            ._get_session(session)?
            .1
            .yubihsm_command(&YubiHsmCommand::read_session_object(handle));
        let _ = ctx
            ._get_session(session)?
            .1
            .yubihsm_command(&YubiHsmCommand::delete_session_object(handle));
        let value = value?;
        if value.len() != length {
            return Err(CKR_DEVICE_ERROR.into());
        }
        object.material = KeyMaterial::SoftwareSecret(Zeroizing::new(value));
    } else {
        object.material = KeyMaterial::YubiHsmSessionObject { handle, length };
    }
    object.set_creator(session, slot);
    match ctx.insert_object(object) {
        Ok(handle) => Ok(handle),
        Err(error) => {
            let _ = ctx
                ._get_session(session)?
                .1
                .yubihsm_command(&YubiHsmCommand::delete_session_object(handle));
            Err(error)
        }
    }
}

ffi_entry_point! {
    pub fn C_GenerateKey(
        session_handle: CK_SESSION_HANDLE,
        mechanism: *mut CK_MECHANISM,
        templ: *mut CK_ATTRIBUTE,
        count: ::std::os::raw::c_ulong,
        key: *mut CK_OBJECT_HANDLE,
    ) -> CK_RV {
        log!(
            2,
            "C_GenerateKey called with {:?}",
            (session_handle, mechanism, templ, count, key)
        );
        match generate_key(session_handle, mechanism, templ, count, key) {
            Ok(()) => CKR_OK as CK_RV,
            Err(e) => e.into(),
        }
    }
}

fn generate_key(
    session_handle: CK_SESSION_HANDLE,
    mechanism: CK_MECHANISM_PTR,
    templ: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
    key: CK_OBJECT_HANDLE_PTR,
) -> Result<(), Error> {
    // SAFETY: The caller keeps the mechanism and counted attributes readable,
    // separate from the exclusive handle slot. The helpers check alignment and bounds.
    let (key_handle, mechanism, templ) = unsafe {
        (
            as_mut(key)?,
            _as_ref(mechanism)?,
            from_raw_parts(templ, count as usize)?,
        )
    };
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
        require_slot_mechanism(ctx, slot_id, mechanism.mechanism, CKF_GENERATE as CK_FLAGS)?;
        let token = optional_bool_template_attribute(templ, CKA_TOKEN as CK_ATTRIBUTE_TYPE)?
            .unwrap_or(false);
        if token {
            *key_handle =
                ctx.slot
                    .generate_key(&mut ctx.state, session_handle, mechanism, templ)?;
            return Ok(());
        }
        let key = generate_key_object(mechanism, templ)?;
        validate_new_object_access(&key, flags, logged_in)?;
        *key_handle = publish_software_secret_object(ctx, session_handle, slot_id, key)?;
        Ok(())
    })
}

pub(crate) fn yubihsm_generate_key_command(
    mechanism: &CK_MECHANISM,
    templ: &[CK_ATTRIBUTE],
) -> Result<(TokenObject, YubiHsmCommand), Error> {
    if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let hmac_key_type = sha_hmac_generation_key_type(mechanism.mechanism);
    if hmac_key_type.is_none()
        && !matches!(
            mechanism.mechanism,
            x if x == CKM_AES_KEY_GEN as CK_MECHANISM_TYPE
                || x == CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE
        )
    {
        return Err(CKR_MECHANISM_INVALID.into());
    }
    validate_mutation_template(templ)?;
    let default_key_type = if mechanism.mechanism == CKM_AES_KEY_GEN as CK_MECHANISM_TYPE {
        CKK_AES as CK_KEY_TYPE
    } else {
        hmac_key_type.unwrap_or(CKK_GENERIC_SECRET as CK_KEY_TYPE)
    };
    let mut key_template = TokenObjectTemplate {
        class: Some(CKO_SECRET_KEY as CK_OBJECT_CLASS),
        key_type: Some(default_key_type),
        token: true,
        private: true,
        sensitive: Some(true),
        extractable: Some(false),
        ..TokenObjectTemplate::default()
    };
    let mut value_len = None;
    for attribute in templ {
        if attribute.type_ == CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE {
            value_len = Some(read_ulong_template_attribute(attribute).map_err(Error::from)?);
        } else {
            key_template
                .apply_attribute(attribute)
                .map_err(Error::from)?;
        }
    }
    // Native secret keys can be exported under wrapping when the hardware
    // capability is requested; the generic opaque-secret template forbids it.
    let extractable = key_template.extractable.take().unwrap_or(false);
    let mut object = key_template.into_object().map_err(Error::from)?;
    object.extractable = extractable;
    object.never_extractable = !extractable;
    if object.class != CKO_SECRET_KEY as CK_OBJECT_CLASS {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if hmac_key_type.is_some_and(|key_type| object.key_type != key_type) {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if hmac_key_type.is_some() && value_len.is_none() {
        return Err(CKR_TEMPLATE_INCOMPLETE.into());
    }
    object.key_gen_mechanism = Some(mechanism.mechanism);
    let supplied_value_len = value_len.map(|length| length as usize);
    let (code, algorithm, expected_len) =
        if mechanism.mechanism == CKM_AES_KEY_GEN as CK_MECHANISM_TYPE {
            let value_len = supplied_value_len.ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let algorithm = match value_len {
                16 => YUBIHSM_ALGO_AES128,
                24 => YUBIHSM_ALGO_AES192,
                32 => YUBIHSM_ALGO_AES256,
                _ => return Err(CKR_KEY_SIZE_RANGE.into()),
            };
            (
                YubiHsmCommandCode::GenerateSymmetricKey,
                algorithm,
                value_len,
            )
        } else {
            let (algorithm, expected_len) = match object.key_type {
                x if x == CKK_SHA_1_HMAC as CK_KEY_TYPE => (YUBIHSM_ALGO_HMAC_SHA1, 20),
                x if x == CKK_SHA384_HMAC as CK_KEY_TYPE => (YUBIHSM_ALGO_HMAC_SHA384, 48),
                x if x == CKK_SHA512_HMAC as CK_KEY_TYPE => (YUBIHSM_ALGO_HMAC_SHA512, 64),
                x if x == CKK_SHA256_HMAC as CK_KEY_TYPE => (YUBIHSM_ALGO_HMAC_SHA256, 32),
                _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            };
            (YubiHsmCommandCode::GenerateHmacKey, algorithm, expected_len)
        };
    if supplied_value_len.is_some_and(|value_len| value_len != expected_len) {
        return Err(CKR_KEY_SIZE_RANGE.into());
    }
    let hardware = yubihsm_hardware_import_object(&object)?;
    let object_type = if code == YubiHsmCommandCode::GenerateSymmetricKey {
        YUBIHSM_SYMMETRIC_KEY
    } else {
        YUBIHSM_HMAC_KEY
    };
    let command = YubiHsmCommand::generate_object(
        code,
        &yubihsm_object_parameters(&hardware, object_type, algorithm)?,
    )?;
    object.local = true;
    Ok((object, command))
}

fn generate_key_object(
    mechanism: &CK_MECHANISM,
    templ: &[CK_ATTRIBUTE],
) -> Result<TokenObject, Error> {
    let hmac_key_type = sha_hmac_generation_key_type(mechanism.mechanism);
    let aes_generation = mechanism.mechanism == CKM_AES_KEY_GEN as CK_MECHANISM_TYPE;
    let des3_generation = mechanism.mechanism == CKM_DES3_KEY_GEN as CK_MECHANISM_TYPE;
    let pbkdf2_generation = mechanism.mechanism == CKM_PKCS5_PBKD2 as CK_MECHANISM_TYPE;
    if mechanism.mechanism != CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE
        && !aes_generation
        && !des3_generation
        && !pbkdf2_generation
        && hmac_key_type.is_none()
    {
        return Err(CKR_MECHANISM_INVALID.into());
    }
    if !pbkdf2_generation && (!mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0) {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let pbkdf2_parameters = if pbkdf2_generation {
        Some(parse_pbkdf2_parameters(mechanism)?)
    } else {
        None
    };
    validate_mutation_template(templ)?;

    let mut key_template = TokenObjectTemplate {
        class: Some(CKO_SECRET_KEY as CK_OBJECT_CLASS),
        key_type: Some(if aes_generation {
            CKK_AES as CK_KEY_TYPE
        } else if des3_generation {
            CKK_DES3 as CK_KEY_TYPE
        } else {
            hmac_key_type.unwrap_or(CKK_GENERIC_SECRET as CK_KEY_TYPE)
        }),
        sensitive: Some(true),
        extractable: Some(false),
        ..TokenObjectTemplate::default()
    };
    let mut value_len = None;
    for attribute in templ {
        if attribute.type_ == CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE {
            if value_len.is_some() {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            value_len = Some(read_ulong_template_attribute(attribute).map_err(Error::from)?);
            continue;
        }
        key_template
            .apply_attribute(attribute)
            .map_err(Error::from)?;
    }
    let mut key = key_template
        .into_software_secret_object()
        .map_err(Error::from)?;
    if key.class != CKO_SECRET_KEY as CK_OBJECT_CLASS
        || (aes_generation && key.key_type != CKK_AES as CK_KEY_TYPE)
        || (des3_generation && key.key_type != CKK_DES3 as CK_KEY_TYPE)
        || hmac_key_type.is_some_and(|key_type| key.key_type != key_type)
        || (!aes_generation
            && !des3_generation
            && !pbkdf2_generation
            && key.key_type != CKK_GENERIC_SECRET as CK_KEY_TYPE
            && !is_hmac_key_type(key.key_type))
    {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    // Triple-length DES has a fixed 24-byte representation, including parity.
    // Variable-length mechanisms still require CKA_VALUE_LEN in the template.
    let value_len = value_len
        .or(des3_generation.then_some(24))
        .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    validate_software_secret_length(key.key_type, value_len as usize)?;
    let mut value = vec![0; value_len as usize];
    if let Some(parameters) = pbkdf2_parameters {
        derive_pbkdf2(&parameters, &mut value)?;
    } else {
        getrandom::fill(&mut value).map_err(|_| Error::from(CKR_RANDOM_NO_RNG))?;
    }
    if des3_generation {
        for byte in &mut value {
            // DES reserves the low bit of each byte for odd parity.
            *byte = (*byte & 0xfe) | (((*byte & 0xfe).count_ones() as u8 & 1) ^ 1);
        }
    }
    key.material = KeyMaterial::SoftwareSecret(Zeroizing::new(value));
    key.local = true;
    key.key_gen_mechanism = Some(mechanism.mechanism);
    Ok(key)
}

struct Pbkdf2Parameters<'a> {
    password: &'a [u8],
    salt: &'a [u8],
    iterations: u32,
    prf: CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE,
}

fn parse_pbkdf2_parameters(mechanism: &CK_MECHANISM) -> Result<Pbkdf2Parameters<'_>, Error> {
    if mechanism.ulParameterLen as usize != ::std::mem::size_of::<CK_PKCS5_PBKD2_PARAMS2>() {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: The mechanism selects this parameter layout. The caller keeps the checked block
    // live and immutable.
    let parameters = unsafe { _as_ref(mechanism.pParameter.cast::<CK_PKCS5_PBKD2_PARAMS2>()) }
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
    if parameters.saltSource != CKZ_SALT_SPECIFIED as CK_PKCS5_PBKDF2_SALT_SOURCE_TYPE
        || !parameters.pPrfData.is_null()
        || parameters.ulPrfDataLen != 0
        || parameters.iterations == 0
        || parameters.iterations > u32::MAX as CK_ULONG
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: Both PBKDF2 inputs remain readable for this operation.
    // Neither slice is retained by the provider.
    let (salt, password) = unsafe {
        (
            from_raw_parts(
                parameters.pSaltSourceData.cast::<u8>(),
                parameters.ulSaltSourceDataLen as usize,
            )
            .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?,
            from_raw_parts(
                parameters.pPassword.cast_const(),
                parameters.ulPasswordLen as usize,
            )
            .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?,
        )
    };
    Ok(Pbkdf2Parameters {
        password,
        salt,
        iterations: parameters.iterations as u32,
        prf: parameters.prf,
    })
}

fn derive_pbkdf2(parameters: &Pbkdf2Parameters<'_>, output: &mut [u8]) -> Result<(), Error> {
    let digest = match parameters.prf {
        x if x == CKP_PKCS5_PBKD2_HMAC_SHA1 as CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE => {
            MessageDigest::Sha1
        }
        x if x == CKP_PKCS5_PBKD2_HMAC_SHA224 as CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE => {
            MessageDigest::Sha224
        }
        x if x == CKP_PKCS5_PBKD2_HMAC_SHA256 as CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE => {
            MessageDigest::Sha256
        }
        x if x == CKP_PKCS5_PBKD2_HMAC_SHA384 as CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE => {
            MessageDigest::Sha384
        }
        x if x == CKP_PKCS5_PBKD2_HMAC_SHA512 as CK_PKCS5_PBKD2_PSEUDO_RANDOM_FUNCTION_TYPE => {
            MessageDigest::Sha512
        }
        _ => return Err(CKR_MECHANISM_PARAM_INVALID.into()),
    };
    let derived = software_key_core::digest::pbkdf2_hmac(
        digest,
        parameters.password,
        parameters.salt,
        parameters.iterations,
        output.len(),
    )
    .map_err(|_| Error::from(CKR_KEY_SIZE_RANGE))?;
    output.copy_from_slice(&derived);
    Ok(())
}

ffi_entry_point! {
    pub fn C_GenerateKeyPair(
        session_handle: CK_SESSION_HANDLE,
        mechanism: *mut CK_MECHANISM,
        public_key_template: *mut CK_ATTRIBUTE,
        public_key_attribute_count: ::std::os::raw::c_ulong,
        private_key_template: *mut CK_ATTRIBUTE,
        private_key_attribute_count: ::std::os::raw::c_ulong,
        public_key: *mut CK_OBJECT_HANDLE,
        private_key: *mut CK_OBJECT_HANDLE,
    ) -> CK_RV {
        map(generate_key_pair(
            session_handle,
            mechanism,
            public_key_template,
            public_key_attribute_count,
            private_key_template,
            private_key_attribute_count,
            public_key,
            private_key,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn generate_key_pair(
    session_handle: CK_SESSION_HANDLE,
    mechanism: CK_MECHANISM_PTR,
    public_template: CK_ATTRIBUTE_PTR,
    public_count: CK_ULONG,
    private_template: CK_ATTRIBUTE_PTR,
    private_count: CK_ULONG,
    public_key: CK_OBJECT_HANDLE_PTR,
    private_key: CK_OBJECT_HANDLE_PTR,
) -> Result<(), Error> {
    with_session_context(session_handle, |ctx| {
        ctx._get_session(session_handle).map(|_| ())
    })?;
    // SAFETY: The mechanism and both counted templates are readable for this
    // call. The two handle slots are exclusive and disjoint from all inputs.
    let (mechanism, public_template, private_template, public_handle, private_handle) = unsafe {
        (
            _as_ref(mechanism)?,
            from_raw_parts(public_template, public_count as usize)?,
            from_raw_parts(private_template, private_count as usize)?,
            as_mut(public_key)?,
            as_mut(private_key)?,
        )
    };
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
        require_slot_mechanism(
            ctx,
            slot_id,
            mechanism.mechanism,
            CKF_GENERATE_KEY_PAIR as CK_FLAGS,
        )?;
        let private_token =
            optional_bool_template_attribute(private_template, CKA_TOKEN as CK_ATTRIBUTE_TYPE)?
                .unwrap_or(false);
        let public_token =
            optional_bool_template_attribute(public_template, CKA_TOKEN as CK_ATTRIBUTE_TYPE)?
                .unwrap_or(false);
        let software_scope = ctx.get_slot(slot_id)?.software_mechanism_scope();
        if !private_token
            && !public_token
            && mechanism.mechanism == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE
            && native_session_objects_enabled(ctx, session_handle)?
        {
            if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID.into());
            }
            let parameters =
                required_template_value(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)?;
            if parameters.as_slice() != crate::pkcs11_auth::P256_PARAMS {
                return Err(CKR_CURVE_NOT_SUPPORTED.into());
            }
            let mut public_object = software_key_pair_object(
                public_template,
                CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                CKK_EC as CK_KEY_TYPE,
            )?;
            let mut private_object = software_key_pair_object(
                private_template,
                CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                CKK_EC as CK_KEY_TYPE,
            )?;
            if private_object.derive
                && native_session_object_supports_requested_operations(&private_object)
            {
                validate_new_object_access(&public_object, flags, logged_in)?;
                validate_new_object_access(&private_object, flags, logged_in)?;
                let response = ctx._get_session(session_handle)?.1.yubihsm_command(
                    &YubiHsmCommand::generate_session_p256(native_session_object_flags(
                        &private_object,
                    ))?,
                )?;
                if response.len() != 8 + 65 || response[8] != 0x04 {
                    return Err(CKR_DEVICE_ERROR.into());
                }
                let native =
                    u64::from_be_bytes(response[..8].try_into().map_err(|_| CKR_DEVICE_ERROR)?);
                public_object.material = KeyMaterial::Public(PublicKeyMaterial::Ec {
                    parameters: crate::pkcs11_auth::P256_PARAMS.to_vec(),
                    public_key: response[9..].to_vec(),
                });
                private_object.public_key = Some(PublicKeyMaterial::Ec {
                    parameters: crate::pkcs11_auth::P256_PARAMS.to_vec(),
                    public_key: response[9..].to_vec(),
                });
                public_object.local = true;
                private_object.local = true;
                public_object.key_gen_mechanism = Some(mechanism.mechanism);
                private_object.key_gen_mechanism = Some(mechanism.mechanism);
                private_object.material = KeyMaterial::YubiHsmSessionObject {
                    handle: native,
                    length: 32,
                };
                private_object.set_creator(session_handle, slot_id);
                let private = match ctx.insert_object(private_object) {
                    Ok(handle) => handle,
                    Err(error) => {
                        let _ = ctx
                            ._get_session(session_handle)?
                            .1
                            .yubihsm_command(&YubiHsmCommand::delete_session_object(native));
                        return Err(error);
                    }
                };
                let public = match ctx.store_backed_object(session_handle, public_object) {
                    Ok(handle) => handle,
                    Err(error) => {
                        ctx.remove_object_handle(private);
                        let _ = ctx
                            ._get_session(session_handle)?
                            .1
                            .yubihsm_command(&YubiHsmCommand::delete_session_object(native));
                        return Err(error);
                    }
                };
                *public_handle = public;
                *private_handle = private;
                return Ok(());
            }
        }
        let scoped_composition_generation = !private_token
            && !public_token
            && software_scope == SoftwareMechanismScope::Composition
            && mechanism.mechanism == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE;
        if scoped_composition_generation {
            let parameters =
                required_template_value(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)?;
            if parameters.as_slice() != crate::pkcs11_auth::P256_PARAMS {
                return Err(CKR_CURVE_NOT_SUPPORTED.into());
            }
        }
        let software_generation = (!private_token
            && software_scope == SoftwareMechanismScope::Full)
            || scoped_composition_generation
            || (private_token && ctx.get_slot(slot_id)?.stores_software_token_keys());
        if software_generation
            && matches!(
                mechanism.mechanism,
                x if x == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || x == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || x == CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || x == CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || x == CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || x == CKM_SLH_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || x == CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    || composite_ml_dsa_generation(x).is_some()
                    || x == CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN
                    || x == CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN
                    || x == CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN
            )
        {
            let (public_object, mut private_object) =
                software_generate_key_pair(mechanism, public_template, private_template)?;
            validate_new_object_access(&public_object, flags, logged_in)?;
            validate_new_object_access(&private_object, flags, logged_in)?;
            if private_token {
                let stored_private = ctx
                    ._get_slot_mut(slot_id)?
                    .store_software_private_object(slot_id, &private_object)?;
                let private_unique_id = stored_private.unique_id.clone();
                if let Err(error) = ctx.refresh_slot_token_objects(slot_id) {
                    let _ = ctx
                        ._get_slot_mut(slot_id)?
                        .destroy_software_private_object(&private_unique_id);
                    return Err(error);
                }
                let private =
                    match ctx
                        .resolved_objects()?
                        .into_iter()
                        .find_map(|(handle, object)| {
                            (object.unique_id == private_unique_id).then_some(handle)
                        }) {
                        Some(handle) => handle,
                        None => {
                            let _ = ctx
                                ._get_slot_mut(slot_id)?
                                .destroy_software_private_object(&private_unique_id);
                            let _ = ctx.refresh_slot_token_objects(slot_id);
                            return Err(CKR_DEVICE_ERROR.into());
                        }
                    };
                let public = match ctx.store_backed_object(session_handle, public_object) {
                    Ok(public) => public,
                    Err(error) => {
                        let _ = ctx
                            ._get_slot_mut(slot_id)?
                            .destroy_software_private_object(&private_unique_id);
                        let _ = ctx.refresh_slot_token_objects(slot_id);
                        return Err(error);
                    }
                };
                *public_handle = public;
                *private_handle = private;
                return Ok(());
            }
            private_object.set_creator(session_handle, slot_id);
            let private = ctx.insert_object(private_object)?;
            let public = match ctx.store_backed_object(session_handle, public_object) {
                Ok(public) => public,
                Err(error) => {
                    ctx.remove_object_handle(private);
                    return Err(error);
                }
            };
            *public_handle = public;
            *private_handle = private;
            return Ok(());
        }
        if mechanism.mechanism == CKM_PKCS11RS_PREVIEW_SIGN_KEY_PAIR_GEN {
            if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID.into());
            }
            let mut public_object = key_pair_object(
                public_template,
                CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                CKK_EC as CK_KEY_TYPE,
            )?;
            if !public_object.token || !private_token {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            public_object.verify = false;
            // Accept the historical EC template, but expose the same registration
            // key type and capabilities as C_CreateObject.
            if let Some(kind) =
                template_attribute(private_template, CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE)
                    .map(|attribute| read_ulong_template_attribute(attribute).map_err(Error::from))
                    .transpose()?
                && kind != CKK_EC as CK_ULONG
                && kind != CKK_PKCS11RS_PREVIEW_SIGN_REGISTRATION
            {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            let mut normalized_template: Vec<_> = private_template
                .iter()
                .copied()
                .filter(|attribute| attribute.type_ != CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE)
                .collect();
            let mut registration_key_type = CKK_PKCS11RS_PREVIEW_SIGN_REGISTRATION;
            normalized_template.push(CK_ATTRIBUTE {
                type_: CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE,
                pValue: (&mut registration_key_type as *mut CK_KEY_TYPE).cast(),
                ulValueLen: std::mem::size_of::<CK_KEY_TYPE>() as CK_ULONG,
            });
            // Validate both templates before creating anything on the authenticator.
            validate_mutation_template(private_template)?;
            if private_template.iter().any(|attribute| {
                matches!(
                    attribute.type_,
                    CKA_PKCS11RS_PREVIEW_SIGN_REGISTRATION | CKA_PKCS11RS_PREVIEW_SIGN_DERIVED_KEY
                )
            }) {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            let validated_private =
                super::object::preview_sign_object_template(&normalized_template, false)?;
            validate_new_object_access(&public_object, flags, logged_in)?;
            validate_new_object_access(&validated_private, flags, logged_in)?;
            let registration = ctx
                ._get_slot_mut(slot_id)?
                .fido_preview_sign_registration()?;
            let mut private_object = super::object::preview_sign_object(
                &normalized_template,
                registration.clone(),
                None,
            )?;
            validate_new_object_access(&private_object, flags, logged_in)?;
            let projected = project_cose_public_key(registration.credential_public_key_cose())
                .filter(|projected| projected.key_type == CKK_EC as CK_KEY_TYPE)
                .ok_or(CKR_DEVICE_ERROR)?;
            public_object.material = KeyMaterial::Public(projected.public_key.clone());
            private_object.material = KeyMaterial::PreviewSignRegistration {
                registration,
                owns_credential: true,
            };
            public_object.local = true;
            private_object.local = true;
            public_object.key_gen_mechanism = Some(mechanism.mechanism);
            private_object.key_gen_mechanism = Some(mechanism.mechanism);
            public_object.set_creator(session_handle, slot_id);
            private_object.set_creator(session_handle, slot_id);
            *public_handle = ctx.insert_object(public_object)?;
            *private_handle = ctx.insert_object(private_object)?;
            return Ok(());
        }

        let (public, private) = ctx.slot.generate_key_pair(
            &mut ctx.state,
            session_handle,
            mechanism,
            public_template,
            private_template,
        )?;
        *public_handle = public;
        *private_handle = private;
        Ok(())
    })
}

pub(crate) struct OpenPgpGeneration {
    pub(crate) key_ref: OpenPgpKeyRef,
    pub(crate) algorithm: OpenPgpAlgorithm,
    public_object: TokenObject,
    private_object: TokenObject,
    pub(crate) touch_policy: u8,
}

pub(crate) fn validate_rsa_generation_exponent(template: &[CK_ATTRIBUTE]) -> Result<(), Error> {
    if let Some(attribute) = template_attribute(template, CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE)
    {
        let value = read_attribute_value(attribute).map_err(Error::from)?;
        let first = value
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(value.len());
        // PKCS #11 big integers are unsigned, big endian byte strings. Padding
        // does not change the exponent; these backends generate with 65537.
        if value[first..] != [1, 0, 1] {
            return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
        }
    }
    Ok(())
}

pub(super) fn openpgp_key_ref(id: &[u8]) -> Result<OpenPgpKeyRef, Error> {
    match id {
        [1] => Ok(OpenPgpKeyRef::Signature),
        [2] => Ok(OpenPgpKeyRef::Decipher),
        [3] => Ok(OpenPgpKeyRef::Authentication),
        _ => Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
    }
}

pub(crate) fn openpgp_generate_key_pair_parameters(
    mechanism: &CK_MECHANISM,
    public_template: &[CK_ATTRIBUTE],
    private_template: &[CK_ATTRIBUTE],
) -> Result<OpenPgpGeneration, Error> {
    if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let key_type = match mechanism.mechanism {
        x if x == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => CKK_RSA as CK_KEY_TYPE,
        x if x == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE => CKK_EC as CK_KEY_TYPE,
        x if x == CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => CKK_EC_EDWARDS as CK_KEY_TYPE,
        x if x == CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            CKK_EC_MONTGOMERY as CK_KEY_TYPE
        }
        _ => return Err(CKR_MECHANISM_INVALID.into()),
    };
    let public_object =
        key_pair_object(public_template, CKO_PUBLIC_KEY as CK_OBJECT_CLASS, key_type)?;
    let filtered_private_template = private_template
        .iter()
        .filter(|attribute| attribute.type_ != CKA_YUBICO_TOUCH_POLICY)
        .copied()
        .collect::<Vec<_>>();
    let private_object = key_pair_object(
        &filtered_private_template,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        key_type,
    )?;
    if !public_object.token || !private_object.token || public_object.id != private_object.id {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let key_ref = openpgp_key_ref(&private_object.id)?;
    let algorithm = match mechanism.mechanism {
        x if x == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let bits_attribute =
                template_attribute(public_template, CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE)
                    .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let bits = read_ulong_template_attribute(bits_attribute).map_err(Error::from)?;
            validate_rsa_generation_exponent(public_template)?;
            if !openpgp::supports_rsa_bits(bits as usize) {
                return Err(CKR_KEY_SIZE_RANGE.into());
            }
            OpenPgpAlgorithm::Rsa {
                bits: bits as usize,
            }
        }
        x if x == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let params =
                required_template_value(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)?;
            let curve = openpgp_curve(&params)?;
            if key_ref == OpenPgpKeyRef::Decipher {
                OpenPgpAlgorithm::Ecdh(curve)
            } else {
                OpenPgpAlgorithm::Ecdsa(curve)
            }
        }
        x if x == CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let params =
                required_template_value(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)?;
            if params.as_slice() != openpgp::Curve::Ed25519.oid()
                || key_ref == OpenPgpKeyRef::Decipher
            {
                return Err(CKR_CURVE_NOT_SUPPORTED.into());
            }
            OpenPgpAlgorithm::Ed25519
        }
        _ => {
            let params =
                required_template_value(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)?;
            if params.as_slice() != openpgp::Curve::X25519.oid()
                || key_ref != OpenPgpKeyRef::Decipher
            {
                return Err(CKR_CURVE_NOT_SUPPORTED.into());
            }
            OpenPgpAlgorithm::Ecdh(openpgp::Curve::X25519)
        }
    };
    let touch_policy = match template_attribute(private_template, CKA_YUBICO_TOUCH_POLICY) {
        Some(attribute) => {
            let value = read_ulong_template_attribute(attribute).map_err(Error::from)?;
            match value {
                1..=5 => value as u8,
                _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
            }
        }
        None => 0,
    };
    Ok(OpenPgpGeneration {
        key_ref,
        algorithm,
        public_object,
        private_object,
        touch_policy,
    })
}

pub(super) fn openpgp_curve(parameters: &[u8]) -> Result<openpgp::Curve, Error> {
    [
        openpgp::Curve::P256,
        openpgp::Curve::P384,
        openpgp::Curve::P521,
        openpgp::Curve::BrainpoolP256,
        openpgp::Curve::BrainpoolP384,
        openpgp::Curve::BrainpoolP512,
        openpgp::Curve::Secp256k1,
    ]
    .into_iter()
    .find(|curve| curve.oid() == parameters)
    .ok_or_else(|| CKR_CURVE_NOT_SUPPORTED.into())
}

struct PivGeneration {
    slot: piv::Slot,
    algorithm: piv::Algorithm,
    pin_policy: u8,
    touch_policy: u8,
    public_object: TokenObject,
    private_object: TokenObject,
}

pub(super) fn piv_policy_attribute(
    templ: &[CK_ATTRIBUTE],
    attribute_type: CK_ATTRIBUTE_TYPE,
    maximum: CK_ULONG,
) -> Result<u8, Error> {
    let Some(attribute) = template_attribute(templ, attribute_type) else {
        return Ok(0);
    };
    let value = read_ulong_template_attribute(attribute).map_err(Error::from)?;
    if value > maximum {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    }
    Ok(value as u8)
}

pub(super) fn piv_key_pair_object(
    templ: &[CK_ATTRIBUTE],
    class: CK_OBJECT_CLASS,
    key_type: CK_KEY_TYPE,
) -> Result<TokenObject, Error> {
    let filtered = templ
        .iter()
        .filter(|attribute| {
            !matches!(
                attribute.type_,
                CKA_YUBICO_TOUCH_POLICY | CKA_YUBICO_PIN_POLICY
            )
        })
        .copied()
        .collect::<Vec<_>>();
    key_pair_object(&filtered, class, key_type)
}

fn piv_generate_key_pair_parameters(
    mechanism: &CK_MECHANISM,
    public_template: &[CK_ATTRIBUTE],
    private_template: &[CK_ATTRIBUTE],
) -> Result<PivGeneration, Error> {
    if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    validate_mutation_template(public_template)?;
    validate_mutation_template(private_template)?;
    let (key_type, algorithm) = match mechanism.mechanism {
        x if x == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let bits_attribute =
                template_attribute(public_template, CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE)
                    .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let bits = read_ulong_template_attribute(bits_attribute).map_err(Error::from)?;
            validate_rsa_generation_exponent(public_template)?;
            let algorithm = match bits {
                1024 => piv::Algorithm::Rsa1024,
                2048 => piv::Algorithm::Rsa2048,
                3072 => piv::Algorithm::Rsa3072,
                4096 => piv::Algorithm::Rsa4096,
                _ => return Err(CKR_KEY_SIZE_RANGE.into()),
            };
            (CKK_RSA as CK_KEY_TYPE, algorithm)
        }
        x if x == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let params_attribute =
                template_attribute(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)
                    .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let params = read_attribute_value(params_attribute).map_err(Error::from)?;
            let algorithm = match params.as_slice() {
                [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => {
                    piv::Algorithm::EccP256
                }
                [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22] => piv::Algorithm::EccP384,
                _ => return Err(CKR_CURVE_NOT_SUPPORTED.into()),
            };
            (CKK_EC as CK_KEY_TYPE, algorithm)
        }
        x if x == CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => (
            CKK_EC_EDWARDS as CK_KEY_TYPE,
            piv_generation_25519_algorithm(public_template, piv::Algorithm::Ed25519)?,
        ),
        x if x == CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE => (
            CKK_EC_MONTGOMERY as CK_KEY_TYPE,
            piv_generation_25519_algorithm(public_template, piv::Algorithm::X25519)?,
        ),
        x if x == CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE
            || x == CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE =>
        {
            let parameter = read_ulong_template_attribute(
                template_attribute(public_template, CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE)
                    .ok_or(CKR_TEMPLATE_INCOMPLETE)?,
            )
            .map_err(Error::from)?;
            if !(1..=3).contains(&parameter) {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
            }
            if let Some(attribute) =
                template_attribute(private_template, CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE)
                && read_ulong_template_attribute(attribute).map_err(Error::from)? != parameter
            {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            if x == CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE {
                (
                    CKK_ML_DSA as CK_KEY_TYPE,
                    match parameter {
                        1 => piv::Algorithm::MlDsa44,
                        2 => piv::Algorithm::MlDsa65,
                        _ => piv::Algorithm::MlDsa87,
                    },
                )
            } else {
                (
                    CKK_ML_KEM as CK_KEY_TYPE,
                    match parameter {
                        1 => piv::Algorithm::MlKem512,
                        2 => piv::Algorithm::MlKem768,
                        _ => piv::Algorithm::MlKem1024,
                    },
                )
            }
        }
        x if composite_ml_dsa_generation(x).is_some() => {
            let suite = composite_ml_dsa_generation(x).ok_or(CKR_MECHANISM_INVALID)?;
            (
                composite_ml_dsa_key_type(suite),
                piv_composite_ml_dsa_algorithm(suite),
            )
        }
        CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN => (
            CKK_PKCS11RS_MLKEM768_P256,
            piv::Algorithm::HybridMlKem768P256,
        ),
        CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN => (
            CKK_PKCS11RS_MLKEM768_X25519,
            piv::Algorithm::HybridMlKem768X25519,
        ),
        CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN => (
            CKK_PKCS11RS_MLKEM1024_P384,
            piv::Algorithm::HybridMlKem1024P384,
        ),
        _ => return Err(CKR_MECHANISM_INVALID.into()),
    };
    let public_object =
        piv_key_pair_object(public_template, CKO_PUBLIC_KEY as CK_OBJECT_CLASS, key_type)?;
    let private_object = piv_key_pair_object(
        private_template,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        key_type,
    )?;
    if !public_object.token || !private_object.token {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let id = if private_object.id.is_empty() {
        &public_object.id
    } else {
        &private_object.id
    };
    if id.len() != 1 || (!public_object.id.is_empty() && public_object.id != *id) {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let slot = piv::Slot::from_cka_id(id[0]).ok_or(CKR_ATTRIBUTE_VALUE_INVALID)?;
    if slot == piv::Slot::Attestation {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    }
    let pin_policy = piv_policy_attribute(private_template, CKA_YUBICO_PIN_POLICY, 5)?;
    let touch_policy = piv_policy_attribute(private_template, CKA_YUBICO_TOUCH_POLICY, 3)?;
    Ok(PivGeneration {
        slot,
        algorithm,
        pin_policy,
        touch_policy,
        public_object,
        private_object,
    })
}

fn piv_generation_25519_algorithm(
    public_template: &[CK_ATTRIBUTE],
    algorithm: piv::Algorithm,
) -> Result<piv::Algorithm, Error> {
    let attribute = template_attribute(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)
        .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let parameters = read_attribute_value(attribute).map_err(Error::from)?;
    if piv_ec_parameters(algorithm) != Some(parameters.as_slice()) {
        return Err(CKR_CURVE_NOT_SUPPORTED.into());
    }
    Ok(algorithm)
}

/// Apply omitted public permissions only; explicit template restrictions take precedence.
pub(super) fn yubihsm_public_template_defaults(
    object: &mut TokenObject,
    templ: &[CK_ATTRIBUTE],
) -> Result<(), Error> {
    // A requested native wrapping key follows the native wrap-object policy.
    if object.wrap {
        return Ok(());
    }
    let defaults = yubihsm_public_defaults(object.key_type);
    for (kind, permission, default) in [
        (CKA_ENCRYPT, &mut object.encrypt, defaults.encrypt),
        (CKA_VERIFY, &mut object.verify, defaults.verify),
        (
            CKA_ENCAPSULATE,
            &mut object.encapsulate,
            defaults.encapsulate,
        ),
    ] {
        if template_attribute(templ, kind as CK_ATTRIBUTE_TYPE).is_none() {
            *permission = default;
        } else if *permission && !default {
            return Err(CKR_TEMPLATE_INCONSISTENT.into());
        }
    }
    if object.sign || object.decrypt || object.derive || object.unwrap || object.decapsulate {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    Ok(())
}

pub(super) fn key_pair_object(
    templ: &[CK_ATTRIBUTE],
    class: CK_OBJECT_CLASS,
    key_type: CK_KEY_TYPE,
) -> Result<TokenObject, Error> {
    validate_mutation_template(templ)?;
    let mut parsed = TokenObjectTemplate {
        class: Some(class),
        key_type: Some(key_type),
        token: true,
        private: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        sensitive: (class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS).then_some(true),
        extractable: (class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS).then_some(false),
        ..TokenObjectTemplate::default()
    };
    for attribute in templ {
        if matches!(
            attribute.type_,
            x if x == CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE
                || x == CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE
                || x == CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE
                || x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE
        ) {
            continue;
        }
        parsed.apply_attribute(attribute).map_err(Error::from)?;
    }
    let object = parsed.into_object().map_err(Error::from)?;
    if object.class != class || object.key_type != key_type {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    Ok(object)
}

fn software_key_pair_object(
    templ: &[CK_ATTRIBUTE],
    class: CK_OBJECT_CLASS,
    key_type: CK_KEY_TYPE,
) -> Result<TokenObject, Error> {
    validate_mutation_template(templ)?;
    let private = class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS;
    let mut parsed = TokenObjectTemplate {
        class: Some(class),
        key_type: Some(key_type),
        token: false,
        private,
        sensitive: private.then_some(true),
        extractable: private.then_some(false),
        ..TokenObjectTemplate::default()
    };
    for attribute in templ {
        if matches!(
            attribute.type_,
            x if x == CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE
                || x == CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE
                || x == CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE
                || (class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                    && x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE)
        ) {
            continue;
        }
        parsed.apply_attribute(attribute).map_err(Error::from)?;
    }
    let object = parsed.into_object().map_err(Error::from)?;
    if object.class != class || object.key_type != key_type {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    Ok(object)
}

fn software_generate_key_pair(
    mechanism: &CK_MECHANISM,
    public_template: &[CK_ATTRIBUTE],
    private_template: &[CK_ATTRIBUTE],
) -> Result<(TokenObject, TokenObject), Error> {
    if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let (key_type, private_material) = match mechanism.mechanism {
        x if x == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let bits = read_ulong_template_attribute(
                template_attribute(public_template, CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE)
                    .ok_or(CKR_TEMPLATE_INCOMPLETE)?,
            )
            .map_err(Error::from)?;
            if !(1024..=4096).contains(&bits) || bits % 256 != 0 {
                return Err(CKR_KEY_SIZE_RANGE.into());
            }
            validate_rsa_generation_exponent(public_template)?;
            (
                CKK_RSA as CK_KEY_TYPE,
                SoftwarePrivateKeyMaterial::Signing(
                    SoftwareSigningKey::generate_for_kind(KeyKind::Rsa {
                        modulus_bits: bits as usize,
                    })
                    .map_err(|_| Error::from(CKR_FUNCTION_FAILED))?,
                ),
            )
        }
        x if x == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let parameters =
                required_template_value(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)?;
            let curve = ec_curve_from_parameters(&parameters)
                .map_err(|_| Error::from(CKR_CURVE_NOT_SUPPORTED))?;
            let material = SoftwarePrivateKeyMaterial::Signing(
                SoftwareSigningKey::generate_for_kind(KeyKind::Ec(curve))
                    .map_err(|_| Error::from(CKR_RANDOM_NO_RNG))?,
            );
            (CKK_EC as CK_KEY_TYPE, material)
        }
        x if x == CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let parameters =
                required_template_value(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)?;
            let curve = edwards_curve_from_parameters(&parameters)
                .map_err(|_| Error::from(CKR_CURVE_NOT_SUPPORTED))?;
            (
                CKK_EC_EDWARDS as CK_KEY_TYPE,
                SoftwarePrivateKeyMaterial::Signing(
                    SoftwareSigningKey::generate_for_kind(KeyKind::Edwards(curve))
                        .map_err(|_| Error::from(CKR_RANDOM_NO_RNG))?,
                ),
            )
        }
        x if x == CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let parameters =
                required_template_value(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)?;
            let curve = montgomery_curve_from_parameters(&parameters)
                .map_err(|_| Error::from(CKR_CURVE_NOT_SUPPORTED))?;
            (
                CKK_EC_MONTGOMERY as CK_KEY_TYPE,
                SoftwarePrivateKeyMaterial::Montgomery(
                    SoftwareMontgomeryKey::generate(curve)
                        .map_err(|_| Error::from(CKR_RANDOM_NO_RNG))?,
                ),
            )
        }
        x if x == CKM_SLH_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            if template_attribute(private_template, CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE)
                .is_some()
            {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            let parameter_set = read_ulong_template_attribute(
                template_attribute(public_template, CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE)
                    .ok_or(CKR_TEMPLATE_INCOMPLETE)?,
            )
            .map_err(Error::from)?;
            let parameter_set = crate::slh_dsa_mechanisms::parameter_set_from_id(parameter_set)?;
            let key = crate::SlhDsaPrivateKey::generate(parameter_set)
                .map_err(crate::slh_dsa_mechanisms::slh_dsa_error)?;
            (
                CKK_SLH_DSA as CK_KEY_TYPE,
                SoftwarePrivateKeyMaterial::SlhDsa(key),
            )
        }
        x if x == CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let parameter_set = read_ulong_template_attribute(
                template_attribute(public_template, CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE)
                    .ok_or(CKR_TEMPLATE_INCOMPLETE)?,
            )
            .map_err(Error::from)?;
            let parameter_set = match parameter_set {
                x if x == CKP_ML_DSA_44 as CK_ML_DSA_PARAMETER_SET_TYPE => {
                    MlDsaParameterSet::MlDsa44
                }
                x if x == CKP_ML_DSA_65 as CK_ML_DSA_PARAMETER_SET_TYPE => {
                    MlDsaParameterSet::MlDsa65
                }
                x if x == CKP_ML_DSA_87 as CK_ML_DSA_PARAMETER_SET_TYPE => {
                    MlDsaParameterSet::MlDsa87
                }
                _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
            };
            let material = SoftwarePrivateKeyMaterial::Signing(
                SoftwareSigningKey::generate_for_kind(KeyKind::MlDsa(parameter_set))
                    .map_err(|_| Error::from(CKR_RANDOM_NO_RNG))?,
            );
            (CKK_ML_DSA as CK_KEY_TYPE, material)
        }
        x if x == CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let parameter_set = read_ulong_template_attribute(
                template_attribute(public_template, CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE)
                    .ok_or(CKR_TEMPLATE_INCOMPLETE)?,
            )
            .map_err(Error::from)?;
            let material = match parameter_set {
                x if x == CKP_ML_KEM_512 as CK_ML_KEM_PARAMETER_SET_TYPE => {
                    SoftwarePrivateKeyMaterial::MlKem(
                        software_key_core::post_quantum::MlKemPrivateKey::generate(
                            software_key_core::post_quantum::MlKemParameterSet::MlKem512,
                        )
                        .map_err(|_| Error::from(CKR_RANDOM_NO_RNG))?,
                    )
                }
                x if x == CKP_ML_KEM_768 as CK_ML_KEM_PARAMETER_SET_TYPE => {
                    SoftwarePrivateKeyMaterial::MlKem(
                        software_key_core::post_quantum::MlKemPrivateKey::generate(
                            software_key_core::post_quantum::MlKemParameterSet::MlKem768,
                        )
                        .map_err(|_| Error::from(CKR_RANDOM_NO_RNG))?,
                    )
                }
                x if x == CKP_ML_KEM_1024 as CK_ML_KEM_PARAMETER_SET_TYPE => {
                    SoftwarePrivateKeyMaterial::MlKem(
                        software_key_core::post_quantum::MlKemPrivateKey::generate(
                            software_key_core::post_quantum::MlKemParameterSet::MlKem1024,
                        )
                        .map_err(|_| Error::from(CKR_RANDOM_NO_RNG))?,
                    )
                }
                _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
            };
            (CKK_ML_KEM as CK_KEY_TYPE, material)
        }
        x if composite_ml_dsa_generation(x).is_some() => {
            let construction = composite_ml_dsa_generation(x).ok_or(CKR_MECHANISM_INVALID)?;
            (
                composite_ml_dsa_key_type(construction),
                SoftwarePrivateKeyMaterial::CompositeMlDsa(
                    CompositeMlDsaPrivateKey::generate(construction)
                        .map_err(composite_ml_dsa_error)?,
                ),
            )
        }
        x if matches!(
            x,
            CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN
                | CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN
                | CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN
        ) =>
        {
            let construction = match x {
                CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN => HybridKemConstruction::MlKem768P256,
                CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN => HybridKemConstruction::MlKem768X25519,
                _ => HybridKemConstruction::MlKem1024P384,
            };
            (
                crate::object::hybrid_kem_key_type(construction),
                SoftwarePrivateKeyMaterial::HybridKem(
                    HybridKemPrivateKey::generate(construction)
                        .map_err(|_| Error::from(CKR_RANDOM_NO_RNG))?,
                ),
            )
        }
        _ => return Err(CKR_MECHANISM_INVALID.into()),
    };
    let public_material = private_material.public_key()?;
    let mut public_object =
        software_key_pair_object(public_template, CKO_PUBLIC_KEY as CK_OBJECT_CLASS, key_type)?;
    let mut private_object = software_key_pair_object(
        private_template,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        key_type,
    )?;
    public_object.material = KeyMaterial::Public(public_material);
    private_object.material = KeyMaterial::SoftwarePrivate(private_material);
    public_object.local = true;
    private_object.local = true;
    public_object.key_gen_mechanism = Some(mechanism.mechanism);
    private_object.key_gen_mechanism = Some(mechanism.mechanism);
    Ok((public_object, private_object))
}

pub(super) fn template_attribute(
    templ: &[CK_ATTRIBUTE],
    attribute_type: CK_ATTRIBUTE_TYPE,
) -> Option<&CK_ATTRIBUTE> {
    templ
        .iter()
        .find(|attribute| attribute.type_ == attribute_type)
}

fn optional_bool_template_attribute(
    templ: &[CK_ATTRIBUTE],
    attribute_type: CK_ATTRIBUTE_TYPE,
) -> Result<Option<bool>, Error> {
    template_attribute(templ, attribute_type)
        .map(|attribute| read_bool_template_attribute(attribute).map_err(Error::from))
        .transpose()
}

pub(crate) fn yubihsm_ec_algorithm(parameters: &[u8]) -> Result<u8, Error> {
    match parameters {
        [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x21] => Ok(YUBIHSM_ALGO_EC_P224),
        [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => Ok(YUBIHSM_ALGO_EC_P256),
        [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22] => Ok(YUBIHSM_ALGO_EC_P384),
        [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23] => Ok(YUBIHSM_ALGO_EC_P521),
        [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a] => Ok(YUBIHSM_ALGO_EC_K256),
        [
            0x06,
            0x09,
            0x2b,
            0x24,
            0x03,
            0x03,
            0x02,
            0x08,
            0x01,
            0x01,
            0x07,
        ] => Ok(YUBIHSM_ALGO_EC_BP256),
        [
            0x06,
            0x09,
            0x2b,
            0x24,
            0x03,
            0x03,
            0x02,
            0x08,
            0x01,
            0x01,
            0x0b,
        ] => Ok(YUBIHSM_ALGO_EC_BP384),
        [
            0x06,
            0x09,
            0x2b,
            0x24,
            0x03,
            0x03,
            0x02,
            0x08,
            0x01,
            0x01,
            0x0d,
        ] => Ok(YUBIHSM_ALGO_EC_BP512),
        [0x06, 0x03, 0x2b, 0x65, 0x70] => Ok(YUBIHSM_ALGO_ED25519),
        [0x13, 0x07, 0x65, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39] => Ok(YUBIHSM_ALGO_ED25519),
        [
            0x13,
            0x0a,
            0x63,
            0x75,
            0x72,
            0x76,
            0x65,
            0x32,
            0x35,
            0x35,
            0x31,
            0x39,
        ] => Ok(YUBIHSM_ALGO_X25519),
        [0x06, 0x03, 0x2b, 0x65, 0x6e] => Ok(YUBIHSM_ALGO_X25519),
        [0x06, 0x03, 0x2b, 0x65, 0x6f] => Ok(YUBIHSM_ALGO_X448),
        [0x06, 0x03, 0x2b, 0x65, 0x71] => Ok(YUBIHSM_ALGO_ED448),
        _ => Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
    }
}

pub(crate) fn yubihsm_generate_key_pair_command(
    mechanism: &CK_MECHANISM,
    public_template: &[CK_ATTRIBUTE],
    private_template: &[CK_ATTRIBUTE],
) -> Result<(TokenObject, TokenObject, YubiHsmCommand), Error> {
    if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let (key_type, algorithm) = match mechanism.mechanism {
        x if x == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let bits_attribute =
                template_attribute(public_template, CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE)
                    .ok_or_else(|| Error::from(CKR_TEMPLATE_INCOMPLETE))?;
            let bits = read_ulong_template_attribute(bits_attribute).map_err(Error::from)?;
            validate_rsa_generation_exponent(public_template)?;
            let algorithm = match bits {
                2048 => YUBIHSM_ALGO_RSA_2048,
                3072 => YUBIHSM_ALGO_RSA_3072,
                4096 => YUBIHSM_ALGO_RSA_4096,
                _ => return Err(CKR_KEY_SIZE_RANGE.into()),
            };
            (CKK_RSA as CK_KEY_TYPE, algorithm)
        }
        x if x == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let parameters_attribute =
                template_attribute(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)
                    .ok_or_else(|| Error::from(CKR_TEMPLATE_INCOMPLETE))?;
            let parameters = read_attribute_value(parameters_attribute).map_err(Error::from)?;
            let algorithm = yubihsm_ec_algorithm(&parameters)?;
            if is_yubihsm_montgomery(algorithm) || is_yubihsm_edwards(algorithm) {
                return Err(CKR_CURVE_NOT_SUPPORTED.into());
            }
            (CKK_EC as CK_KEY_TYPE, algorithm)
        }
        x if x == CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let parameters_attribute =
                template_attribute(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)
                    .ok_or_else(|| Error::from(CKR_TEMPLATE_INCOMPLETE))?;
            let parameters = read_attribute_value(parameters_attribute).map_err(Error::from)?;
            let algorithm = yubihsm_ec_algorithm(&parameters)?;
            if !is_yubihsm_montgomery(algorithm) {
                return Err(CKR_CURVE_NOT_SUPPORTED.into());
            }
            (CKK_EC_MONTGOMERY as CK_KEY_TYPE, algorithm)
        }
        x if x == CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE => {
            let parameters_attribute =
                template_attribute(public_template, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)
                    .ok_or_else(|| Error::from(CKR_TEMPLATE_INCOMPLETE))?;
            let parameters = read_attribute_value(parameters_attribute).map_err(Error::from)?;
            let algorithm = yubihsm_ec_algorithm(&parameters)?;
            if !is_yubihsm_edwards(algorithm) {
                return Err(CKR_CURVE_NOT_SUPPORTED.into());
            }
            (CKK_EC_EDWARDS as CK_KEY_TYPE, algorithm)
        }
        x if x == CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE
            || x == CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE =>
        {
            let parameter = read_ulong_template_attribute(
                template_attribute(public_template, CKA_PARAMETER_SET as _)
                    .ok_or(CKR_TEMPLATE_INCOMPLETE)?,
            )
            .map_err(Error::from)?;
            if !(1..=3).contains(&parameter) {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
            }
            if let Some(attribute) = template_attribute(private_template, CKA_PARAMETER_SET as _)
                && read_ulong_template_attribute(attribute).map_err(Error::from)? != parameter
            {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            if x == CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE {
                (
                    CKK_ML_DSA as CK_KEY_TYPE,
                    YUBIHSM_ALGO_ML_DSA_44 + parameter as u8 - 1,
                )
            } else {
                (
                    CKK_ML_KEM as CK_KEY_TYPE,
                    YUBIHSM_ALGO_ML_KEM_512 + parameter as u8 - 1,
                )
            }
        }
        x if composite_ml_dsa_generation(x).is_some() => {
            let construction = composite_ml_dsa_generation(x).ok_or(CKR_MECHANISM_INVALID)?;
            (
                composite_ml_dsa_key_type(construction),
                yubihsm_composite_ml_dsa_algorithm(construction),
            )
        }
        CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN => (
            CKK_PKCS11RS_MLKEM768_P256,
            YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256,
        ),
        CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN => (
            CKK_PKCS11RS_MLKEM768_X25519,
            YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519,
        ),
        CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN => (
            CKK_PKCS11RS_MLKEM1024_P384,
            YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384,
        ),
        _ => return Err(CKR_MECHANISM_INVALID.into()),
    };
    validate_mutation_template(public_template)?;
    validate_mutation_template(private_template)?;
    let public_wrap =
        optional_bool_template_attribute(public_template, CKA_WRAP as CK_ATTRIBUTE_TYPE)?
            .unwrap_or(false);
    let public_unwrap =
        optional_bool_template_attribute(public_template, CKA_UNWRAP as CK_ATTRIBUTE_TYPE)?
            .unwrap_or(false);
    let private_wrap =
        optional_bool_template_attribute(private_template, CKA_WRAP as CK_ATTRIBUTE_TYPE)?
            .unwrap_or(false);
    let private_unwrap =
        optional_bool_template_attribute(private_template, CKA_UNWRAP as CK_ATTRIBUTE_TYPE)?;
    let private_extractable =
        optional_bool_template_attribute(private_template, CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE)?
            .unwrap_or(false);
    let public_filtered = public_template
        .iter()
        .copied()
        .filter(|attribute| attribute.type_ != CKA_UNWRAP as CK_ATTRIBUTE_TYPE)
        .collect::<Vec<_>>();
    let private_filtered = private_template
        .iter()
        .copied()
        .filter(|attribute| {
            attribute.type_ != CKA_WRAP as CK_ATTRIBUTE_TYPE
                && attribute.type_ != CKA_UNWRAP as CK_ATTRIBUTE_TYPE
                && attribute.type_ != CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE
        })
        .collect::<Vec<_>>();
    let mut public_object = key_pair_object(
        &public_filtered,
        CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
        key_type,
    )?;
    let mut private_object = key_pair_object(
        &private_filtered,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        key_type,
    )?;
    let wrap_key = public_wrap || private_unwrap.unwrap_or(false);
    if !wrap_key {
        yubihsm_public_template_defaults(&mut public_object, public_template)?;
    }
    private_object.unwrap = wrap_key;
    private_object.extractable = private_extractable;
    private_object.never_extractable = !private_extractable;
    if !private_object.token {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if is_montgomery_key_type(key_type)
        && (public_object.encrypt
            || public_object.decrypt
            || public_object.sign
            || public_object.verify
            || public_object.derive
            || private_object.encrypt
            || private_object.decrypt
            || private_object.sign
            || private_object.verify)
    {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if private_object.label.is_empty()
        && template_attribute(private_template, CKA_LABEL as _).is_none()
    {
        private_object.label = public_object.label.clone();
    }
    let mut hardware = yubihsm_hardware_import_object(&private_object)?;
    if template_attribute(private_template, CKA_ID as _).is_none()
        && template_attribute(public_template, CKA_ID as _).is_some()
    {
        hardware.id = public_object.id.clone();
    }
    hardware.encapsulate = false;
    if public_unwrap
        || private_wrap
        || (wrap_key && key_type != CKK_RSA as CK_KEY_TYPE)
        || (public_wrap && (!public_object.token || private_unwrap == Some(false)))
        || (wrap_key
            && (public_object.encrypt
                || public_object.decrypt
                || public_object.sign
                || public_object.verify
                || public_object.derive
                || private_object.encrypt
                || private_object.decrypt
                || private_object.sign
                || private_object.verify
                || private_object.derive))
    {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let command = if wrap_key {
        let mut parameters = yubihsm_object_parameters(&hardware, YUBIHSM_WRAP_KEY, algorithm)?;
        // The public wrap object is stored separately after generation.
        set_yubihsm_capability(&mut parameters.capabilities, 0x0c, false);
        let parameters = YubiHsmDelegatedObjectParameters {
            object: parameters,
            delegated_capabilities: [0xff; 8],
        };
        YubiHsmCommand::generate_wrap_key(&parameters)?
    } else {
        let parameters = yubihsm_object_parameters(&hardware, YUBIHSM_ASYMMETRIC_KEY, algorithm)?;
        YubiHsmCommand::generate_object(YubiHsmCommandCode::GenerateAsymmetricKey, &parameters)?
    };
    Ok((private_object, public_object, command))
}

ffi_entry_point! {
    pub fn C_DeriveKey(
        session_handle: CK_SESSION_HANDLE,
        mechanism: *mut CK_MECHANISM,
        base_key: CK_OBJECT_HANDLE,
        templ: *mut CK_ATTRIBUTE,
        attribute_count: ::std::os::raw::c_ulong,
        key: *mut CK_OBJECT_HANDLE,
    ) -> CK_RV {
        map(derive_key(
            session_handle,
            mechanism,
            base_key,
            templ,
            attribute_count,
            key,
        ))
    }
}

fn project_public_key_object(
    base: &TokenObject,
    templ: &[CK_ATTRIBUTE],
    default_token: bool,
) -> Result<TokenObject, Error> {
    let material = KeyMaterial::Public(base.projected_public_key()?);
    let mut parsed = TokenObjectTemplate {
        class: Some(CKO_PUBLIC_KEY as CK_OBJECT_CLASS),
        key_type: Some(base.key_type),
        token: default_token,
        private: false,
        ..TokenObjectTemplate::default()
    };
    for attribute in templ {
        if !matches!(
            attribute.type_,
            x if x == CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE
                || x == CKA_MODULUS as CK_ATTRIBUTE_TYPE
                || x == CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE
                || x == CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE
                || x == CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE
                || x == CKA_EC_POINT as CK_ATTRIBUTE_TYPE
                || x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE
                || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
                || x == CKA_UNWRAP as CK_ATTRIBUTE_TYPE
        ) {
            parsed.apply_attribute(attribute).map_err(Error::from)?;
        }
    }
    let mut projected = parsed.into_object().map_err(Error::from)?;
    if matches!(base.material, KeyMaterial::YubiHsm { .. }) {
        yubihsm_public_template_defaults(&mut projected, templ)?;
        if !projected.wrap && template_attribute(templ, CKA_ID as _).is_none() {
            projected.id = base.id.clone();
        }
        if template_attribute(templ, CKA_LABEL as _).is_none() {
            projected.label = base.label.clone();
        }
    }
    if projected.class != CKO_PUBLIC_KEY as CK_OBJECT_CLASS
        || projected.key_type != base.key_type
        || projected.sensitive
        || !projected.extractable
        || projected.sign
        || projected.decrypt
        || projected.derive
        || projected.wrap
            && (!projected.token
                || !matches!(
                    base.material,
                    KeyMaterial::YubiHsm {
                        object_type: YUBIHSM_WRAP_KEY,
                        ..
                    }
                ))
        || projected.encrypt && projected.key_type != CKK_RSA as CK_KEY_TYPE
        || projected.verify
            && !matches!(
                projected.key_type,
                x if x == CKK_RSA as CK_KEY_TYPE
                    || x == CKK_EC as CK_KEY_TYPE
                    || x == CKK_EC_EDWARDS as CK_KEY_TYPE
                    || composite_ml_dsa_key_construction(x).is_some()
                    || x == CKK_ML_DSA as CK_KEY_TYPE
                    || x == CKK_SLH_DSA as CK_KEY_TYPE
            )
    {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    projected.material = material;
    projected.rp_id = base.rp_id.clone();
    projected.local = false;
    projected.key_gen_mechanism = None;
    for attribute in templ {
        if matches!(
            attribute.type_,
            x if x == CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE
                || x == CKA_MODULUS as CK_ATTRIBUTE_TYPE
                || x == CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE
                || x == CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE
                || x == CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE
                || x == CKA_EC_POINT as CK_ATTRIBUTE_TYPE
                || x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE
                || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
                || x == CKA_WRAP as CK_ATTRIBUTE_TYPE
                || x == CKA_UNWRAP as CK_ATTRIBUTE_TYPE
        ) {
            let supplied = read_attribute_value(attribute).map_err(Error::from)?;
            if projected.attribute_value(attribute.type_).as_deref() != Some(supplied.as_slice()) {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
        }
    }
    Ok(projected)
}

pub(crate) fn derive_key(
    session_handle: CK_SESSION_HANDLE,
    mechanism: CK_MECHANISM_PTR,
    base_key: CK_OBJECT_HANDLE,
    templ: CK_ATTRIBUTE_PTR,
    attribute_count: CK_ULONG,
    key: CK_OBJECT_HANDLE_PTR,
) -> Result<(), Error> {
    // SAFETY: The caller provides an exclusive handle slot and a separate
    // immutable mechanism, both live until derivation returns.
    let (key_handle, mechanism) = unsafe { (as_mut(key)?, _as_ref(mechanism)?) };
    // Validate the mechanism before accessing the output template in every
    // derivation path. This preserves error precedence for invalid parameters.
    let read_template = || -> Result<&[CK_ATTRIBUTE], Error> {
        // SAFETY: the caller lends the counted attributes for this derivation.
        // The slice stays within the call and is disjoint from the handle slot.
        let template = unsafe { from_raw_parts(templ, attribute_count as usize) }?;
        validate_mutation_template(template)?;
        Ok(template)
    };
    if mechanism.mechanism == CKM_SP800_108_COUNTER_KDF as CK_MECHANISM_TYPE {
        return counter_kdf::derive(
            session_handle,
            mechanism,
            base_key,
            read_template,
            key_handle,
        );
    }
    if secret_derive::supports(mechanism.mechanism) {
        return secret_derive::derive(
            session_handle,
            mechanism,
            base_key,
            read_template,
            key_handle,
        );
    }
    if mechanism.mechanism == CKM_HKDF_DERIVE as CK_MECHANISM_TYPE {
        return derive_hkdf_key(
            session_handle,
            mechanism,
            base_key,
            read_template,
            key_handle,
        );
    }
    if mechanism.mechanism == CKM_PKCS11RS_PROJECT_PUBLIC_KEY {
        if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
            return Err(CKR_MECHANISM_PARAM_INVALID.into());
        }
        let templ = read_template()?;
        return with_session_context_mut(session_handle, |ctx| {
            let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
            require_slot_mechanism(ctx, slot_id, mechanism.mechanism, CKF_DERIVE as CK_FLAGS)?;
            let base = ctx
                .resolve_object(base_key)?
                .filter(|object| object.is_visible_to(logged_in))
                .ok_or(CKR_KEY_HANDLE_INVALID)?;
            let mut merged = merge_policy_template(templ, base.policy_templates.derive.as_ref())?;
            let templ = merged.as_slice();
            require_key_mechanism(&base, mechanism.mechanism)?;
            if base.class != CKO_PRIVATE_KEY as CK_OBJECT_CLASS {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            }
            if !base.allows_derive() {
                return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
            }
            let projected = project_public_key_object(&base, templ, false)?;
            validate_new_object_access(&projected, flags, logged_in)?;
            if projected.wrap {
                *key_handle =
                    ctx.slot
                        .import_public_wrap_key(&mut ctx.state, session_handle, &projected)?;
            } else if projected.token
                && matches!(
                    &base.material,
                    KeyMaterial::YubiHsm {
                        object_type: YUBIHSM_ASYMMETRIC_KEY | YUBIHSM_WRAP_KEY,
                        ..
                    }
                )
            {
                let (base_id, public_object_type) = match &base.material {
                    KeyMaterial::YubiHsm {
                        id,
                        object_type: YUBIHSM_ASYMMETRIC_KEY,
                        ..
                    } => (*id, YUBIHSM_PUBLIC_KEY),
                    KeyMaterial::YubiHsm {
                        id,
                        object_type: YUBIHSM_WRAP_KEY,
                        ..
                    } => (*id, YUBIHSM_WRAP_KEY_PUBLIC),
                    _ => return Err(CKR_TEMPLATE_INCONSISTENT.into()),
                };
                ctx.get_slot(slot_id)?.yubihsm_persist_public_projection(
                    slot_id,
                    &base.unique_id,
                    &projected,
                )?;
                ctx.refresh_slot_token_objects(slot_id)?;
                *key_handle = ctx
                    .resolved_objects()?
                    .into_iter()
                    .find(|(_, object)| {
                        object.slot_id == Some(slot_id)
                            && object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                            && object.token
                            && matches!(
                                object.material,
                                KeyMaterial::YubiHsm {
                                    id,
                                    object_type,
                                    ..
                                } if id == base_id && object_type == public_object_type
                            )
                            && object.id == projected.id
                            && object.label == projected.label
                            && object.attribute_value(CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE)
                                == projected
                                    .attribute_value(CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE)
                    })
                    .map(|(handle, _)| handle)
                    .ok_or(CKR_DEVICE_ERROR)?;
            } else {
                *key_handle = ctx.store_backed_object(session_handle, projected)?;
            }
            Ok(())
        });
    }
    if mechanism.mechanism == CKM_PKCS11RS_PREVIEW_SIGN_DERIVE {
        // SAFETY: The caller keeps mechanism.pParameter readable for its declared length until
        // this operation returns.
        let context = unsafe {
            from_raw_parts(
                mechanism.pParameter as *const u8,
                mechanism.ulParameterLen as usize,
            )
        }?
        .to_vec();
        let templ = read_template()?;
        return with_session_context_mut(session_handle, |ctx| {
            let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
            require_slot_mechanism(ctx, slot_id, mechanism.mechanism, CKF_DERIVE as CK_FLAGS)?;
            let base = ctx
                .resolve_object(base_key)?
                .filter(|object| object.is_visible_to(logged_in))
                .ok_or(CKR_KEY_HANDLE_INVALID)?;
            let mut merged = merge_policy_template(templ, base.policy_templates.derive.as_ref())?;
            let templ = merged.as_slice();
            require_key_mechanism(&base, mechanism.mechanism)?;
            if !base.derive {
                return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
            }
            let registration = match base.material {
                KeyMaterial::PreviewSignRegistration { registration, .. } => registration,
                _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            };
            let mut parsed = TokenObjectTemplate {
                class: Some(CKO_PRIVATE_KEY as CK_OBJECT_CLASS),
                key_type: Some(CKK_EC as CK_KEY_TYPE),
                token: false,
                private: true,
                sensitive: Some(true),
                extractable: Some(false),
                ..TokenObjectTemplate::default()
            };
            for attribute in templ {
                parsed.apply_attribute(attribute).map_err(Error::from)?;
            }
            let mut object = parsed.into_object().map_err(Error::from)?;
            if object.class != CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                || object.key_type != CKK_EC as CK_KEY_TYPE
            {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            object.sign = true;
            object.derive = false;
            validate_new_object_access(&object, flags, logged_in)?;
            let derived = registration
                .derive_arkg_p256(&context)
                .map_err(|_| Error::from(CKR_FUNCTION_FAILED))?;
            let projected = project_cose_public_key(derived.verification_key_cose())
                .filter(|projected| projected.key_type == CKK_EC as CK_KEY_TYPE)
                .ok_or(CKR_DEVICE_ERROR)?;
            let registration_cbor = registration
                .to_cbor()
                .map_err(|_| Error::from(CKR_FUNCTION_FAILED))?;
            let record = derived
                .into_record(
                    crate::storage::ContentReference::for_object(&registration_cbor),
                    (!object.label.is_empty()).then(|| object.label.clone()),
                )
                .map_err(|_| Error::from(CKR_FUNCTION_FAILED))?;
            object.material = KeyMaterial::PreviewSignDerived {
                registration,
                derived: record,
            };
            object.public_key = Some(projected.public_key);
            object.local = true;
            object.key_gen_mechanism = Some(mechanism.mechanism);
            *key_handle = ctx.store_backed_object(session_handle, object)?;
            Ok(())
        });
    }
    if mechanism.mechanism != CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE
        && mechanism.mechanism != CKM_ECDH1_COFACTOR_DERIVE as CK_MECHANISM_TYPE
        && mechanism.mechanism != CKM_PKCS11RS_PREFIXED_ECDH_DERIVE
    {
        return Err(CKR_MECHANISM_INVALID.into());
    }
    let prefixed = mechanism.mechanism == CKM_PKCS11RS_PREFIXED_ECDH_DERIVE;
    let (kdf, shared_data, public_data, prefix_data) = if prefixed {
        if mechanism.ulParameterLen as usize
            != std::mem::size_of::<CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS>()
        {
            return Err(CKR_MECHANISM_PARAM_INVALID.into());
        }
        // SAFETY: The mechanism selects this parameter layout. The caller keeps the checked
        // block live and immutable.
        let parameters = unsafe {
            _as_ref(mechanism.pParameter as *const CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS)
        }
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
        let kdf = ecdh_kdf(parameters.kdf)?;
        if matches!(kdf, EcdhKdf::Null) {
            return Err(CKR_MECHANISM_PARAM_INVALID.into());
        }
        // SAFETY: The caller keeps all three byte ranges in the prefixed
        // parameters readable for the duration of derivation.
        let [shared_data, public_data, prefix_data] = unsafe {
            PKCS11RS_BYTE_BUFFER::read_three(
                &parameters.sharedData,
                &parameters.publicData,
                &parameters.prefixData,
            )
            .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?
        };
        (kdf, shared_data, public_data, prefix_data)
    } else {
        if mechanism.ulParameterLen as usize != std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>() {
            return Err(CKR_MECHANISM_PARAM_INVALID.into());
        }
        // SAFETY: The mechanism selects this parameter layout. The caller keeps the checked
        // block live and immutable.
        let parameters = unsafe { _as_ref(mechanism.pParameter as CK_ECDH1_DERIVE_PARAMS_PTR) }?;
        let kdf = ecdh_kdf(parameters.kdf)?;
        // SAFETY: The caller keeps parameters.pSharedData readable for its declared length until
        // this operation returns.
        let shared_data = unsafe {
            from_raw_parts(
                parameters.pSharedData as *const u8,
                parameters.ulSharedDataLen as usize,
            )
        }
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
        if matches!(kdf, EcdhKdf::Null)
            && (!parameters.pSharedData.is_null() || !shared_data.is_empty())
        {
            return Err(CKR_MECHANISM_PARAM_INVALID.into());
        }
        // SAFETY: The caller keeps parameters.pPublicData readable for its declared length until
        // this operation returns.
        let public_data = unsafe {
            from_raw_parts(
                parameters.pPublicData as *const u8,
                parameters.ulPublicDataLen as usize,
            )
        }?;
        (kdf, shared_data, public_data, &[][..])
    };
    let templ = read_template()?;

    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
        require_slot_mechanism(ctx, slot_id, mechanism.mechanism, CKF_DERIVE as CK_FLAGS)?;
        let object = ctx
            .resolve_object(base_key)?
            .filter(|object| object.is_visible_to(logged_in))
            .ok_or(CKR_KEY_HANDLE_INVALID)?;
        let mut merged = merge_policy_template(templ, object.policy_templates.derive.as_ref())?;
        let templ = merged.as_slice();
        require_key_mechanism(&object, mechanism.mechanism)?;
        if object.class != CKO_PRIVATE_KEY as CK_OBJECT_CLASS {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        }
        if !object.derive {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
        }
        if ctx
            .slot
            .key_mechanism_operations(&object, mechanism.mechanism)
            & CKF_DERIVE as CK_FLAGS
            == 0
        {
            return Err(CKR_MECHANISM_INVALID.into());
        }
        #[derive(Clone)]
        enum DeriveSource {
            Software(Box<SoftwarePrivateKeyMaterial>),
            Platform(Arc<dyn crate::platform_crypto::EcdhCredential>),
            Piv {
                slot: piv::Slot,
                algorithm: piv::Algorithm,
                pin_policy: u8,
            },
            OpenPgp {
                key_ref: OpenPgpKeyRef,
                algorithm: OpenPgpAlgorithm,
                pin_policy: u8,
            },
            YubiHsm {
                id: u16,
                algorithm: u8,
                capabilities: [u8; 8],
            },
            YubiHsmSession {
                handle: u64,
            },
        }
        let source = match &object.material {
            KeyMaterial::PlatformPrivate(key) => DeriveSource::Platform(key.clone()),
            KeyMaterial::SoftwarePrivate(key)
                if key.weierstrass_curve().is_some()
                    || matches!(key, SoftwarePrivateKeyMaterial::Montgomery(_)) =>
            {
                DeriveSource::Software(Box::new(key.clone()))
            }
            KeyMaterial::PivPrivate {
                slot,
                algorithm,
                pin_policy,
                ..
            } => DeriveSource::Piv {
                slot: *slot,
                algorithm: *algorithm,
                pin_policy: *pin_policy,
            },
            KeyMaterial::OpenPgpPrivate {
                key_ref,
                algorithm: algorithm @ OpenPgpAlgorithm::Ecdh(_),
                pin_policy,
                ..
            } => DeriveSource::OpenPgp {
                key_ref: *key_ref,
                algorithm: *algorithm,
                pin_policy: *pin_policy,
            },
            KeyMaterial::YubiHsm {
                id,
                algorithm,
                capabilities,
                ..
            } if is_yubihsm_ec(*algorithm) || is_yubihsm_montgomery(*algorithm) => {
                DeriveSource::YubiHsm {
                    id: *id,
                    algorithm: *algorithm,
                    capabilities: *capabilities,
                }
            }
            KeyMaterial::YubiHsmSessionObject { handle, .. }
                if object.key_type == CKK_EC as CK_KEY_TYPE =>
            {
                DeriveSource::YubiHsmSession { handle: *handle }
            }
            _ => return Err(CKR_FUNCTION_NOT_SUPPORTED.into()),
        };
        let source_is_montgomery = match &source {
            DeriveSource::Platform(_) => false,
            DeriveSource::Software(key) => {
                matches!(key.as_ref(), SoftwarePrivateKeyMaterial::Montgomery(_))
            }
            DeriveSource::Piv { algorithm, .. } => *algorithm == piv::Algorithm::X25519,
            DeriveSource::OpenPgp { algorithm, .. } => {
                *algorithm == OpenPgpAlgorithm::Ecdh(openpgp::Curve::X25519)
            }
            DeriveSource::YubiHsm { algorithm, .. } => is_yubihsm_montgomery(*algorithm),
            DeriveSource::YubiHsmSession { .. } => false,
        };
        if mechanism.mechanism == CKM_ECDH1_COFACTOR_DERIVE as CK_MECHANISM_TYPE
            && source_is_montgomery
        {
            return Err(CKR_MECHANISM_INVALID.into());
        }
        // A native KDF-only key must never be downgraded to raw ECDH. Keys
        // permitting raw ECDH can use the common in-module KDF implementation.
        let native_kdf = match &source {
            DeriveSource::YubiHsm { capabilities, .. } => {
                let native = prefixed && yubihsm_capability(capabilities, 0x38);
                if !native && !yubihsm_capability(capabilities, 0x0b) {
                    return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
                }
                native
            }
            _ => false,
        };
        match &source {
            DeriveSource::Piv {
                slot, pin_policy, ..
            } if piv_policy_requires_login(*slot, *pin_policy) && !logged_in => {
                return Err(CKR_USER_NOT_LOGGED_IN.into());
            }
            DeriveSource::OpenPgp { .. } if !logged_in => {
                return Err(CKR_USER_NOT_LOGGED_IN.into());
            }
            _ => {}
        }
        let (expected_length, expected_public_length, requires_uncompressed) = match &source {
            DeriveSource::Platform(_) => (32, 65, true),
            DeriveSource::Software(key) => match key.as_ref() {
                SoftwarePrivateKeyMaterial::Montgomery(key) => match key.curve() {
                    MontgomeryCurve::X25519 => (32, 32, false),
                    MontgomeryCurve::X448 => (56, 56, false),
                },
                key => {
                    let coordinate_length =
                        ec_parameters(key.weierstrass_curve().ok_or(CKR_KEY_TYPE_INCONSISTENT)?)?
                            .coordinate_length;
                    (coordinate_length, coordinate_length * 2 + 1, true)
                }
            },
            DeriveSource::Piv { algorithm, .. } => match *algorithm {
                piv::Algorithm::EccP256 => (32, 65, true),
                piv::Algorithm::EccP384 => (48, 97, true),
                piv::Algorithm::X25519 => (32, 32, false),
                _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            },
            DeriveSource::OpenPgp { algorithm, .. } => match *algorithm {
                OpenPgpAlgorithm::Ecdh(curve) => {
                    let coordinate_length = curve.coordinate_length();
                    (
                        coordinate_length.unwrap_or(32),
                        coordinate_length.map(|length| length * 2 + 1).unwrap_or(32),
                        coordinate_length.is_some(),
                    )
                }
                _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            },
            DeriveSource::YubiHsm { algorithm, .. } if is_yubihsm_montgomery(*algorithm) => {
                match *algorithm {
                    YUBIHSM_ALGO_X25519 => (32, 32, false),
                    YUBIHSM_ALGO_X448 => (56, 56, false),
                    _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
                }
            }
            DeriveSource::YubiHsm { algorithm, .. } if is_yubihsm_ec(*algorithm) => {
                let coordinate_length = yubihsm_ec_coordinate_length(*algorithm)?;
                (coordinate_length, coordinate_length * 2 + 1, true)
            }
            DeriveSource::YubiHsm { .. } => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
            DeriveSource::YubiHsmSession { .. } => (32, 65, true),
        };
        // Raw points can coincidentally be valid DER OCTET STRINGs. Prefer
        // the curve's raw encoding when its length already matches.
        let public_data = if public_data.len() == expected_public_length {
            public_data
        } else {
            der_octet_string_value(public_data).unwrap_or(public_data)
        };
        if public_data.len() != expected_public_length
            || (requires_uncompressed && public_data.first() != Some(&0x04))
        {
            return Err(CKR_DATA_LEN_RANGE.into());
        }
        let maximum_length = if matches!(kdf, EcdhKdf::Null) {
            expected_length
        } else {
            1024
        };
        let (mut derived_object, requested_length) =
            derived_secret_object(templ, expected_length, maximum_length)?;
        validate_new_object_access(&derived_object, flags, logged_in)?;

        let kdf_selector = if native_kdf {
            Some(ecdh_kdf_hash_selector(kdf)?)
        } else {
            None
        };
        if prefixed {
            match &source {
                DeriveSource::YubiHsm { id, .. } if native_kdf => {
                    #[cfg(test)]
                    crate::key_scope::record_authentication_path("native-prefix-derive");
                    tracing::trace!(
                        target: "pkcs11rs::authentication",
                        path = "native-prefix-derive",
                        key_id = format_args!("{id:04x}"),
                        "executing prefixed ECDH derivation"
                    );
                }
                DeriveSource::YubiHsm { id, .. } => {
                    #[cfg(test)]
                    crate::key_scope::record_authentication_path("module-prefix-derive");
                    tracing::trace!(
                        target: "pkcs11rs::authentication",
                        path = "module-prefix-derive",
                        key_id = format_args!("{id:04x}"),
                        "executing prefixed ECDH derivation"
                    );
                }
                _ => {
                    #[cfg(test)]
                    crate::key_scope::record_authentication_path("module-prefix-derive");
                    tracing::trace!(
                        target: "pkcs11rs::authentication",
                        path = "module-prefix-derive",
                        "executing prefixed ECDH derivation"
                    );
                }
            }
        }
        if matches!(kdf, EcdhKdf::Null)
            && !derived_object.token
            && native_session_objects_enabled(ctx, session_handle)?
            && let Some(source) = match &source {
                DeriveSource::YubiHsm { id, .. } => {
                    Some(YubiHsmSessionObjectSource::PersistentAsymmetric(*id))
                }
                DeriveSource::YubiHsmSession { handle } => {
                    Some(YubiHsmSessionObjectSource::Volatile(*handle))
                }
                _ => None,
            }
        {
            let command = YubiHsmCommand::derive_session_ecdh(
                native_session_object_flags(&derived_object),
                native_session_object_kind(&derived_object)?,
                requested_length,
                source,
                public_data,
            )?;
            let response = ctx
                ._get_session(session_handle)?
                .1
                .yubihsm_command(&command)?;
            let handle = parse_native_session_handle(&response)?;
            derived_object.set_derived_history(&object, mechanism.mechanism);
            *key_handle = publish_native_session_secret(
                ctx,
                session_handle,
                slot_id,
                derived_object,
                handle,
                requested_length,
            )?;
            return Ok(());
        }
        let mut derived = match source {
            DeriveSource::Platform(key) => key
                .ecdh(&SoftwarePublicKey::Ec {
                    curve: EcCurve::P256,
                    uncompressed: public_data.to_vec(),
                })
                .map_err(crate::backend::host::platform_error)?,
            DeriveSource::Software(key) => software_ecdh(key.as_ref(), public_data)?,
            DeriveSource::Piv {
                slot,
                algorithm,
                pin_policy,
            } => Zeroizing::new(ctx._get_session(session_handle)?.1.piv_decipher(
                slot,
                algorithm,
                public_data,
                pin_policy,
            )?),
            DeriveSource::OpenPgp {
                key_ref,
                algorithm,
                pin_policy,
            } => Zeroizing::new(ctx._get_session(session_handle)?.1.openpgp_derive(
                key_ref,
                algorithm,
                public_data,
                pin_policy,
            )?),
            DeriveSource::YubiHsm { id, .. } if native_kdf => {
                Zeroizing::new(ctx._get_session(session_handle)?.1.yubihsm_command(
                    &YubiHsmCommand::derive_ecdh_kdf(
                        id,
                        kdf_selector.ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                        requested_length,
                        public_data,
                        prefix_data,
                        shared_data,
                    )?,
                )?)
            }
            DeriveSource::YubiHsm { id, .. } => {
                Zeroizing::new(ctx._get_session(session_handle)?.1.yubihsm_command(
                    &YubiHsmCommand::key_data(YubiHsmCommandCode::DeriveEcdh, id, public_data)?,
                )?)
            }
            DeriveSource::YubiHsmSession { .. } => {
                return Err(CKR_FUNCTION_NOT_SUPPORTED.into());
            }
        };
        let expected_result_length = if native_kdf {
            requested_length
        } else {
            expected_length
        };
        if derived.len() != expected_result_length {
            return Err(CKR_DEVICE_ERROR.into());
        }
        match kdf {
            EcdhKdf::Null => {
                let removed = derived.len() - requested_length;
                derived.rotate_left(removed);
                derived[requested_length..].zeroize();
                derived.truncate(requested_length);
            }
            EcdhKdf::X963(digest) => {
                if !native_kdf {
                    let mut input =
                        Zeroizing::new(Vec::with_capacity(prefix_data.len() + derived.len()));
                    input.extend_from_slice(prefix_data);
                    input.extend_from_slice(&derived);
                    derived = x963_kdf(digest, &input, shared_data, requested_length)?;
                }
            }
        }
        derived_object.material = KeyMaterial::SoftwareSecret(derived);
        derived_object.set_derived_history(&object, mechanism.mechanism);
        *key_handle = publish_software_secret_object(ctx, session_handle, slot_id, derived_object)?;
        Ok(())
    })
}

fn derive_hkdf_key<'a>(
    session_handle: CK_SESSION_HANDLE,
    mechanism: &CK_MECHANISM,
    base_key: CK_OBJECT_HANDLE,
    read_template: impl FnOnce() -> Result<&'a [CK_ATTRIBUTE], Error>,
    key_handle: &mut CK_OBJECT_HANDLE,
) -> Result<(), Error> {
    if mechanism.pParameter.is_null()
        || mechanism.ulParameterLen as usize != std::mem::size_of::<CK_HKDF_PARAMS>()
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: The mechanism selects this parameter layout. The caller keeps the checked block
    // live and immutable.
    let parameters = unsafe { _as_ref(mechanism.pParameter as CK_HKDF_PARAMS_PTR) }
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
    let extract = parameters.bExtract != CK_FALSE as CK_BBOOL;
    let expand = parameters.bExpand != CK_FALSE as CK_BBOOL;
    if !extract && !expand {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let digest = match parameters.prfHashMechanism {
        x if x == CKM_SHA_1 as CK_MECHANISM_TYPE => MessageDigest::Sha1,
        x if x == CKM_SHA256 as CK_MECHANISM_TYPE => MessageDigest::Sha256,
        x if x == CKM_SHA384 as CK_MECHANISM_TYPE => MessageDigest::Sha384,
        x if x == CKM_SHA512 as CK_MECHANISM_TYPE => MessageDigest::Sha512,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID.into()),
    };
    let salt_data = if extract && parameters.ulSaltType == CKF_HKDF_SALT_DATA as CK_ULONG {
        if parameters.pSalt.is_null() || parameters.ulSaltLen == 0 {
            return Err(CKR_MECHANISM_PARAM_INVALID.into());
        }
        Some(
            // SAFETY: The caller keeps parameters.pSalt readable for its declared length until
            // this operation returns.
            unsafe { from_raw_parts(parameters.pSalt.cast_const(), parameters.ulSaltLen as usize) }
                .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?,
        )
    } else {
        None
    };
    if extract
        && !matches!(
            parameters.ulSaltType,
            x if x == CKF_HKDF_SALT_NULL as CK_ULONG
                || x == CKF_HKDF_SALT_DATA as CK_ULONG
                || x == CKF_HKDF_SALT_KEY as CK_ULONG
        )
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let info = if expand {
        // SAFETY: The caller keeps parameters.pInfo readable for its declared length until this
        // operation returns.
        unsafe { from_raw_parts(parameters.pInfo.cast_const(), parameters.ulInfoLen as usize) }
            .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?
    } else {
        &[]
    };
    let templ = read_template()?;

    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
        require_slot_mechanism(ctx, slot_id, mechanism.mechanism, CKF_DERIVE as CK_FLAGS)?;
        let base = ctx
            .resolve_object(base_key)?
            .filter(|object| object.is_visible_to(logged_in))
            .ok_or(CKR_KEY_HANDLE_INVALID)?;
        let mut merged = merge_policy_template(templ, base.policy_templates.derive.as_ref())?;
        let templ = merged.as_slice();
        let requested_length = templ
            .iter()
            .find(|attribute| attribute.type_ == CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE)
            .map(|attribute| read_ulong_template_attribute(attribute).map(|value| value as usize))
            .transpose()
            .map_err(Error::from)?;
        let output_length = if expand {
            requested_length.ok_or(CKR_TEMPLATE_INCOMPLETE)?
        } else {
            if requested_length.is_some_and(|length| length != digest.size()) {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            digest.size()
        };
        if output_length == 0 || output_length > 1024 || output_length > digest.size() * 255 {
            return Err(CKR_KEY_SIZE_RANGE.into());
        }
        let (mut object, material_length) =
            derived_secret_object(templ, output_length, output_length)?;
        if material_length != output_length {
            return Err(CKR_DEVICE_ERROR.into());
        }
        validate_new_object_access(&object, flags, logged_in)?;
        require_key_mechanism(&base, mechanism.mechanism)?;
        if base.class != CKO_SECRET_KEY as CK_OBJECT_CLASS
            || base.key_type != CKK_GENERIC_SECRET as CK_KEY_TYPE
        {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        }
        if !base.derive {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
        }
        let KeyMaterial::SoftwareSecret(base_value) = &base.material else {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        };
        if base_value.len() != digest.size() {
            return Err(CKR_KEY_SIZE_RANGE.into());
        }
        let salt_key = if extract && parameters.ulSaltType == CKF_HKDF_SALT_KEY as CK_ULONG {
            let salt = ctx
                .resolve_object(parameters.hSaltKey)?
                .filter(|object| object.is_visible_to(logged_in))
                .ok_or(CKR_KEY_HANDLE_INVALID)?;
            let KeyMaterial::SoftwareSecret(value) = salt.material else {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            };
            Some(value)
        } else {
            None
        };
        let salt = salt_key
            .as_ref()
            .map(|value| value.as_slice())
            .or(salt_data);
        let value = hkdf_key_material(
            digest,
            extract,
            expand,
            base_value,
            salt,
            info,
            output_length,
        )?;
        if material_length != value.len() {
            return Err(CKR_DEVICE_ERROR.into());
        }
        object.material = KeyMaterial::SoftwareSecret(value);
        object.set_derived_history(&base, mechanism.mechanism);
        *key_handle = publish_software_secret_object(ctx, session_handle, slot_id, object)?;
        Ok(())
    })
}

pub(crate) fn hkdf_key_material(
    digest: MessageDigest,
    extract: bool,
    expand: bool,
    base_key: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
    output_length: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !matches!(
        digest,
        MessageDigest::Sha1 | MessageDigest::Sha256 | MessageDigest::Sha384 | MessageDigest::Sha512
    ) {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    software_key_core::digest::hkdf(digest, extract, expand, base_key, salt, info, output_length)
        .map_err(|_| CKR_KEY_SIZE_RANGE.into())
}

#[derive(Clone, Copy)]
enum EcdhKdf {
    Null,
    X963(MessageDigest),
}

fn ecdh_kdf(kdf: CK_EC_KDF_TYPE) -> Result<EcdhKdf, Error> {
    let digest = match kdf {
        x if x == CKD_NULL as CK_EC_KDF_TYPE => return Ok(EcdhKdf::Null),
        x if x == CKD_SHA1_KDF as CK_EC_KDF_TYPE => MessageDigest::Sha1,
        x if x == CKD_SHA224_KDF as CK_EC_KDF_TYPE => MessageDigest::Sha224,
        x if x == CKD_SHA256_KDF as CK_EC_KDF_TYPE => MessageDigest::Sha256,
        x if x == CKD_SHA384_KDF as CK_EC_KDF_TYPE => MessageDigest::Sha384,
        x if x == CKD_SHA512_KDF as CK_EC_KDF_TYPE => MessageDigest::Sha512,
        x if x == CKD_SHA3_224_KDF as CK_EC_KDF_TYPE => MessageDigest::Sha3_224,
        x if x == CKD_SHA3_256_KDF as CK_EC_KDF_TYPE => MessageDigest::Sha3_256,
        x if x == CKD_SHA3_384_KDF as CK_EC_KDF_TYPE => MessageDigest::Sha3_384,
        x if x == CKD_SHA3_512_KDF as CK_EC_KDF_TYPE => MessageDigest::Sha3_512,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID.into()),
    };
    Ok(EcdhKdf::X963(digest))
}

fn ecdh_kdf_hash_selector(kdf: EcdhKdf) -> Result<u8, Error> {
    match kdf {
        EcdhKdf::X963(MessageDigest::Sha1) => Ok(1),
        EcdhKdf::X963(MessageDigest::Sha224) => Ok(2),
        EcdhKdf::X963(MessageDigest::Sha256) => Ok(3),
        EcdhKdf::X963(MessageDigest::Sha384) => Ok(4),
        EcdhKdf::X963(MessageDigest::Sha512) => Ok(5),
        EcdhKdf::X963(MessageDigest::Sha3_224) => Ok(6),
        EcdhKdf::X963(MessageDigest::Sha3_256) => Ok(7),
        EcdhKdf::X963(MessageDigest::Sha3_384) => Ok(8),
        EcdhKdf::X963(MessageDigest::Sha3_512) => Ok(9),
        EcdhKdf::Null => Err(CKR_MECHANISM_PARAM_INVALID.into()),
    }
}

pub(crate) fn x963_kdf(
    digest: MessageDigest,
    secret: &[u8],
    shared_data: &[u8],
    output_length: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    software_key_core::digest::x963_kdf(digest, secret, shared_data, output_length)
        .map_err(|_| CKR_KEY_SIZE_RANGE.into())
}

pub(super) fn derived_secret_object(
    templ: &[CK_ATTRIBUTE],
    default_length: usize,
    maximum_length: usize,
) -> Result<(TokenObject, usize), Error> {
    let mut object_template = TokenObjectTemplate {
        class: Some(CKO_SECRET_KEY as CK_OBJECT_CLASS),
        key_type: Some(CKK_GENERIC_SECRET as CK_KEY_TYPE),
        sensitive: Some(false),
        extractable: Some(true),
        ..TokenObjectTemplate::default()
    };
    let mut requested_length = None;
    for attribute in templ {
        if attribute.type_ == CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE {
            requested_length =
                Some(read_ulong_template_attribute(attribute).map_err(Error::from)? as usize);
        } else {
            object_template
                .apply_attribute(attribute)
                .map_err(Error::from)?;
        }
    }
    let requested_length = requested_length.unwrap_or(default_length);
    if requested_length == 0 || requested_length > maximum_length {
        return Err(CKR_KEY_SIZE_RANGE.into());
    }
    let object = object_template
        .into_software_secret_object()
        .map_err(Error::from)?;
    if object.class != CKO_SECRET_KEY as CK_OBJECT_CLASS {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if object.key_type != CKK_GENERIC_SECRET as CK_KEY_TYPE
        && object.key_type != CKK_AES as CK_KEY_TYPE
        && object.key_type != CKK_DES3 as CK_KEY_TYPE
        && !is_hmac_key_type(object.key_type)
    {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    validate_software_secret_length(object.key_type, requested_length)?;
    if object.token && !object.private {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    Ok((object, requested_length))
}

ffi_entry_point! {
    pub fn C_SeedRandom(
        session: CK_SESSION_HANDLE,
        _seed: *mut ::std::os::raw::c_uchar,
        _seed_len: ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(2, "C_SeedRandom called");
        let result: Result<(), Error> = with_session_context(session, |ctx| {
            ctx._get_session(session)?;
            Err(CKR_RANDOM_SEED_NOT_SUPPORTED.into())
        });
        map(result)
    }
}

ffi_entry_point! {
    pub fn C_GenerateRandom(
        session: CK_SESSION_HANDLE,
        random_data: *mut ::std::os::raw::c_uchar,
        random_len: ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(2, "C_GenerateRandom called");
        let result: Result<(), Error> = with_session_context_mut(session, |ctx| {
            // SAFETY: The caller reserves exclusive random_data storage for this count. The
            // helper checks the slice bounds.
            let random_data = unsafe { _from_raw_parts_mut(random_data, random_len as usize) }?;
            let slot_id = ctx._get_session(session)?.1.slotID();
            if random_data.is_empty() {
                return Ok(());
            }
            ctx.reconcile_login_state(slot_id);
            ctx.get_slot(slot_id)?.ensure_backend_read_session()?;
            ctx._get_session(session)?.1.generate_random(random_data)
        });
        map(result)
    }
}

pub(crate) fn generate_yubihsm_token_key_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session_handle: CK_SESSION_HANDLE,
    mechanism: &CK_MECHANISM,
    templ: &[CK_ATTRIBUTE],
) -> Result<CK_OBJECT_HANDLE, Error> {
    let (slot_id, flags, logged_in) = ctx.session_details(slot, session_handle)?;

    let (object, command) = yubihsm_generate_key_command(mechanism, templ)?;
    validate_new_object_access(&object, flags, logged_in)?;
    let object_type = if command.code() == YubiHsmCommandCode::GenerateSymmetricKey {
        YUBIHSM_SYMMETRIC_KEY
    } else {
        YUBIHSM_HMAC_KEY
    };
    let response = ctx
        ._get_session(slot, session_handle)?
        .1
        .yubihsm_command(&command)?;
    let id = parse_yubihsm_object_id(&response)?;
    publish_yubihsm_created_object(
        slot,
        ctx,
        slot_id,
        id,
        object_type,
        Some((&object, template_attribute(templ, CKA_ID as _).is_some())),
    )
    .map(|(handle, _)| handle)
}

pub(crate) fn generate_software_token_key_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session: CK_SESSION_HANDLE,
    mechanism: &CK_MECHANISM,
    templ: &[CK_ATTRIBUTE],
) -> Result<CK_OBJECT_HANDLE, Error> {
    let (slot_id, flags, logged_in) = ctx.session_details(slot, session)?;
    let key = generate_key_object(mechanism, templ)?;
    validate_new_object_access(&key, flags, logged_in)?;
    if !key.private {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    persist_software_private_object_in_slot(slot, ctx, slot_id, &key)
}

pub(crate) fn generate_piv_token_pair_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session_handle: CK_SESSION_HANDLE,
    mechanism: &CK_MECHANISM,
    public_template: &[CK_ATTRIBUTE],
    private_template: &[CK_ATTRIBUTE],
) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), Error> {
    let (slot_id, flags, _) = ctx.session_details(slot, session_handle)?;
    // The PKCS #11 role is owned by SlotState. The PIV backend deliberately
    // retains no parallel authentication state; the applet itself enforces
    // whether management-key authentication is still valid.
    let management_access = matches!(
        ctx.login_role(slot, slot_id),
        Some(LoginRole::User | LoginRole::So)
    );
    if !management_access {
        return Err(CKR_USER_NOT_LOGGED_IN.into());
    }

    let generation =
        piv_generate_key_pair_parameters(mechanism, public_template, private_template)?;
    validate_new_object_access(&generation.public_object, flags, management_access)?;
    validate_new_object_access(&generation.private_object, flags, management_access)?;
    let replaced = piv_key_object_handles_in_slot(slot, ctx, slot_id, generation.slot)?;
    ctx._get_slot_mut(slot, slot_id)?.piv_generate_key_pair(
        generation.slot,
        generation.algorithm,
        generation.pin_policy,
        generation.touch_policy,
    )?;
    for (handle, _, _) in replaced {
        ctx.remove_object_handle(handle);
    }
    ctx.refresh_slot_token_objects(slot, slot_id)?;
    let private = find_piv_key_handle_in_slot(
        slot,
        ctx,
        slot_id,
        generation.slot,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
    )?;
    let public = find_piv_key_handle_in_slot(
        slot,
        ctx,
        slot_id,
        generation.slot,
        CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
    )?;
    Ok((public, private))
}

pub(crate) fn generate_openpgp_token_pair_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session_handle: CK_SESSION_HANDLE,
    mechanism: &CK_MECHANISM,
    public_template: &[CK_ATTRIBUTE],
    private_template: &[CK_ATTRIBUTE],
) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), Error> {
    let (slot_id, flags, _) = ctx.session_details(slot, session_handle)?;
    let management_access = ctx.login_role(slot, slot_id).is_some();

    let generation =
        openpgp_generate_key_pair_parameters(mechanism, public_template, private_template)?;
    validate_new_object_access(&generation.public_object, flags, management_access)?;
    validate_new_object_access(&generation.private_object, flags, management_access)?;
    ctx._get_slot_mut(slot, slot_id)?
        .openpgp_generate_key_pair(generation.key_ref, generation.algorithm)?;
    if generation.touch_policy != 0 {
        ctx._get_slot_mut(slot, slot_id)?
            .openpgp_set_touch_policy(generation.key_ref, generation.touch_policy)?;
    }
    ctx.refresh_slot_token_objects(slot, slot_id)?;
    let private = find_openpgp_key_handle_in_slot(
        slot,
        ctx,
        slot_id,
        generation.key_ref,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
    )?;
    let public = find_openpgp_key_handle_in_slot(
        slot,
        ctx,
        slot_id,
        generation.key_ref,
        CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
    )?;
    Ok((public, private))
}

pub(crate) fn generate_yubihsm_token_pair_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session_handle: CK_SESSION_HANDLE,
    mechanism: &CK_MECHANISM,
    public_template: &[CK_ATTRIBUTE],
    private_template: &[CK_ATTRIBUTE],
) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), Error> {
    let (slot_id, flags, logged_in) = ctx.session_details(slot, session_handle)?;

    let (private_object, public_object, command) =
        yubihsm_generate_key_pair_command(mechanism, public_template, private_template)?;
    let wrap_key = command.code() == YubiHsmCommandCode::GenerateWrapKey;
    let private_object_type = if wrap_key {
        YUBIHSM_WRAP_KEY
    } else {
        YUBIHSM_ASYMMETRIC_KEY
    };
    validate_new_object_access(&private_object, flags, logged_in)?;
    validate_new_object_access(&public_object, flags, logged_in)?;
    let response = ctx
        ._get_session(slot, session_handle)?
        .1
        .yubihsm_command(&command)?;
    let id = parse_yubihsm_object_id(&response)?;
    let (private, imported_private) = publish_yubihsm_created_object(
        slot,
        ctx,
        slot_id,
        id,
        private_object_type,
        Some((
            &private_object,
            template_attribute(private_template, CKA_ID as _).is_some(),
        )),
    )?;
    let publish = (|| {
        let mut projected = project_public_key_object(&imported_private, public_template, true)?;
        projected.local = true;
        projected.key_gen_mechanism = Some(mechanism.mechanism);
        let public = if projected.wrap {
            import_yubihsm_token_object_with_id_in_slot(
                slot,
                ctx,
                session_handle,
                slot_id,
                &projected,
                template_attribute(public_template, CKA_ID as _).is_some(),
            )?
        } else if projected.token {
            ctx.get_slot(slot, slot_id)?
                .yubihsm_persist_public_projection(
                    slot_id,
                    &imported_private.unique_id,
                    &projected,
                )?;
            ctx.refresh_slot_token_objects(slot, slot_id)?;
            ctx.find_token_object(slot, |object| {
                object.slot_id == Some(slot_id)
                    && object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                    && matches!(
                        object.material,
                        KeyMaterial::YubiHsm {
                            id: object_id,
                            object_type: YUBIHSM_PUBLIC_KEY | YUBIHSM_WRAP_KEY_PUBLIC,
                            ..
                        } if object_id == id
                    )
            })?
            .map(|(handle, _)| handle)
            .ok_or(CKR_DEVICE_ERROR)?
        } else {
            let implicit = ctx.find_token_object(slot, |object| {
                matches!(object.material, KeyMaterial::YubiHsm { id: object_id, object_type: YUBIHSM_PUBLIC_KEY, .. } if object_id == id)
            })?;
            if let Some((_, implicit)) = implicit {
                ctx.get_slot(slot, slot_id)?
                    .yubihsm_destroy_public_projection(slot_id, &implicit.unique_id)?;
                ctx.refresh_slot_token_objects(slot, slot_id)?;
            }
            ctx.store_backed_object(slot, session_handle, projected)?
        };

        Ok((public, private))
    })();
    if publish.is_err() {
        rollback_yubihsm_created_object(slot, ctx, slot_id, id, private_object_type);
    }
    publish
}

pub(super) fn find_piv_key_handle_in_slot<S: Slot + ?Sized>(
    slot: &S,
    ctx: &crate::context::SlotState,
    slot_id: CK_SLOT_ID,
    piv_slot: piv::Slot,
    class: CK_OBJECT_CLASS,
) -> Result<CK_OBJECT_HANDLE, Error> {
    ctx.resolved_objects(slot)?
        .into_iter()
        .find(|(_, object)| {
            object.slot_id == Some(slot_id)
                && object.class == class
                && object.id == [piv_slot.cka_id()]
        })
        .map(|(handle, _)| handle)
        .ok_or_else(|| CKR_DEVICE_ERROR.into())
}

pub(super) fn find_openpgp_key_handle_in_slot<S: Slot + ?Sized>(
    slot: &S,
    ctx: &crate::context::SlotState,
    slot_id: CK_SLOT_ID,
    key_ref: OpenPgpKeyRef,
    class: CK_OBJECT_CLASS,
) -> Result<CK_OBJECT_HANDLE, Error> {
    ctx.resolved_objects(slot)?
        .into_iter()
        .find(|(_, object)| {
            object.slot_id == Some(slot_id) && object.class == class && object.id == [key_ref as u8]
        })
        .map(|(handle, _)| handle)
        .ok_or_else(|| CKR_DEVICE_ERROR.into())
}
