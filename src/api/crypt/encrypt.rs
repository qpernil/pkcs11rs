use super::shared::{
    parse_rsa_oaep_parameters, rsa_oaep_pad, rsa_oaep_unpad, rsa_pkcs1_v1_5_unpad,
};
use crate::backed_object::projected_public_key_material;
use crate::software_key_ops::software_aes_cbc;
pub(crate) use crate::software_key_ops::software_crypt_ecb_blocks;
use crate::*;
use software_key_core::software_symmetric::CcmOperation;

ffi_entry_point! {
    pub fn C_EncryptInit(
        session_handle: CK_SESSION_HANDLE,
        mechanism: *mut CK_MECHANISM,
        key: CK_OBJECT_HANDLE,
    ) -> CK_RV {
        map(crypt_init(session_handle, mechanism, key, true))
    }
}

ffi_entry_point! {
    pub fn C_Encrypt(
        session_handle: CK_SESSION_HANDLE,
        data: *mut ::std::os::raw::c_uchar,
        data_len: ::std::os::raw::c_ulong,
        encrypted_data: *mut ::std::os::raw::c_uchar,
        encrypted_data_len: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        map(crypt(
            session_handle,
            data,
            data_len,
            encrypted_data,
            encrypted_data_len,
            true,
            false,
        ))
    }
}

ffi_entry_point! {
    pub fn C_EncryptUpdate(
        session_handle: CK_SESSION_HANDLE,
        part: *mut ::std::os::raw::c_uchar,
        part_len: ::std::os::raw::c_ulong,
        encrypted_part: *mut ::std::os::raw::c_uchar,
        encrypted_part_len: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        map(crypt_update(
            session_handle,
            part,
            part_len,
            encrypted_part,
            encrypted_part_len,
            true,
        ))
    }
}

ffi_entry_point! {
    pub fn C_EncryptFinal(
        session_handle: CK_SESSION_HANDLE,
        last_encrypted_part: *mut ::std::os::raw::c_uchar,
        last_encrypted_part_len: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        map(crypt(
            session_handle,
            ptr::null(),
            0,
            last_encrypted_part,
            last_encrypted_part_len,
            true,
            true,
        ))
    }
}

ffi_entry_point! {
    pub fn C_DecryptInit(
        session_handle: CK_SESSION_HANDLE,
        mechanism: *mut CK_MECHANISM,
        key: CK_OBJECT_HANDLE,
    ) -> CK_RV {
        map(crypt_init(session_handle, mechanism, key, false))
    }
}

ffi_entry_point! {
    pub fn C_Decrypt(
        session_handle: CK_SESSION_HANDLE,
        encrypted_data: *mut ::std::os::raw::c_uchar,
        encrypted_data_len: ::std::os::raw::c_ulong,
        data: *mut ::std::os::raw::c_uchar,
        data_len: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        map(crypt(
            session_handle,
            encrypted_data,
            encrypted_data_len,
            data,
            data_len,
            false,
            false,
        ))
    }
}

/// # Safety
/// Both counted byte ranges must be readable for this call. A zero-length
/// AAD may have a null pointer.
unsafe fn copy_aead_inputs(
    nonce: CK_BYTE_PTR,
    nonce_len: usize,
    aad: CK_BYTE_PTR,
    aad_len: usize,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    // SAFETY: the caller supplies both readable ranges. Copy before returning
    // so the operation never retains the caller's parameter storage.
    unsafe {
        Ok((
            from_raw_parts(nonce, nonce_len)?.to_vec(),
            from_raw_parts(aad, aad_len)?.to_vec(),
        ))
    }
}

#[cfg_attr(test, allow(private_interfaces))]
pub(crate) fn parse_gcm_parameters(mechanism: &CK_MECHANISM) -> Result<GcmParameters, Error> {
    if mechanism.pParameter.is_null()
        || mechanism.ulParameterLen as usize != std::mem::size_of::<CK_GCM_PARAMS>()
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: The mechanism selects this parameter layout. The caller keeps the checked block
    // live and immutable.
    let parameters = unsafe { _as_ref(mechanism.pParameter as CK_GCM_PARAMS_PTR) }?;
    let iv_len = usize::try_from(parameters.ulIvLen)
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
    let aad_len = usize::try_from(parameters.ulAADLen)
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
    let tag_bits = usize::try_from(parameters.ulTagBits)
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
    if iv_len == 0
        || iv_len > u32::MAX as usize
        || aad_len > u32::MAX as usize
        || !software_key_core::software_symmetric::GcmTagPolicy::General.accepts(tag_bits)
        || parameters.pIv.is_null()
        || (aad_len != 0 && parameters.pAAD.is_null())
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: the live GCM parameters describe the checked IV and AAD ranges.
    let (iv, aad) = unsafe { copy_aead_inputs(parameters.pIv, iv_len, parameters.pAAD, aad_len) }?;
    Ok(GcmParameters { iv, aad, tag_bits })
}

fn parse_ctr_parameters(mechanism: &CK_MECHANISM) -> Result<CtrParameters, Error> {
    if mechanism.pParameter.is_null()
        || mechanism.ulParameterLen as usize != std::mem::size_of::<CK_AES_CTR_PARAMS>()
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: The mechanism selects this parameter layout. The caller keeps the checked block
    // live and immutable.
    let parameters = unsafe { _as_ref(mechanism.pParameter as CK_AES_CTR_PARAMS_PTR) }?;
    let counter_bits = usize::try_from(parameters.ulCounterBits)
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
    if !(1..=128).contains(&counter_bits) {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    Ok(CtrParameters {
        counter_bits,
        counter_block: parameters.cb,
    })
}

fn parse_ccm_parameters(mechanism: &CK_MECHANISM) -> Result<CcmParameters, Error> {
    if mechanism.pParameter.is_null()
        || mechanism.ulParameterLen as usize != std::mem::size_of::<CK_CCM_PARAMS>()
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: The mechanism selects this parameter layout. The caller keeps the checked block
    // live and immutable.
    let parameters = unsafe { _as_ref(mechanism.pParameter as CK_CCM_PARAMS_PTR) }?;
    let data_len = usize::try_from(parameters.ulDataLen)
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
    let nonce_len = usize::try_from(parameters.ulNonceLen)
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
    let aad_len = usize::try_from(parameters.ulAADLen)
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
    let mac_len = usize::try_from(parameters.ulMACLen)
        .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?;
    if !(7..=13).contains(&nonce_len)
        || !matches!(mac_len, 4 | 6 | 8 | 10 | 12 | 14 | 16)
        || aad_len > u32::MAX as usize
        || parameters.pNonce.is_null()
        || (aad_len != 0 && parameters.pAAD.is_null())
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    let length_bytes = 15 - nonce_len;
    if length_bytes < 8 && data_len as u128 >= 1u128 << (length_bytes * 8) {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: the live CCM parameters describe the checked nonce and AAD ranges.
    let (nonce, aad) =
        unsafe { copy_aead_inputs(parameters.pNonce, nonce_len, parameters.pAAD, aad_len) }?;
    Ok(CcmParameters {
        data_len,
        nonce,
        aad,
        mac_len,
    })
}

pub(crate) fn parse_key_wrap_iv(
    mechanism: &CK_MECHANISM,
    default: &[u8],
) -> Result<Vec<u8>, Error> {
    if mechanism.pParameter.is_null() && mechanism.ulParameterLen == 0 {
        return Ok(default.to_vec());
    }
    if mechanism.pParameter.is_null() || mechanism.ulParameterLen as usize != default.len() {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: The caller keeps mechanism.pParameter readable for its declared length until this
    // operation returns.
    Ok(unsafe { from_raw_parts(mechanism.pParameter.cast::<u8>(), default.len()) }?.to_vec())
}

pub(crate) fn crypt_init(
    session_handle: CK_SESSION_HANDLE,
    mechanism: CK_MECHANISM_PTR,
    key: CK_OBJECT_HANDLE,
    encrypting: bool,
) -> Result<(), Error> {
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, _flags, logged_in) = ctx.session_details(session_handle)?;
        let operation_active = ctx
            .get_session_context(session_handle)?
            .crypt_operation(encrypting)
            .is_some();
        if mechanism.is_null() {
            let removed = ctx
                .get_session_context_mut(session_handle)?
                .take_crypt_operation(encrypting);
            return if removed.is_some() {
                Ok(())
            } else {
                Err(CKR_OPERATION_NOT_INITIALIZED.into())
            };
        }
        if operation_active
            || ctx
                .get_session_context(session_handle)?
                .crypt_operation(!encrypting)
                .is_some()
        {
            return Err(CKR_OPERATION_ACTIVE.into());
        }
        // SAFETY: The caller keeps mechanism initialized and immutable for the call. The helper
        // checks alignment.
        let mechanism = unsafe { _as_ref(mechanism) }?;
        require_slot_mechanism(
            ctx,
            slot_id,
            mechanism.mechanism,
            if encrypting {
                CKF_ENCRYPT as CK_FLAGS
            } else {
                CKF_DECRYPT as CK_FLAGS
            },
        )?;
        let des3_iv = if matches!(
            mechanism.mechanism,
            x if x == CKM_DES3_CBC as CK_MECHANISM_TYPE
                || x == CKM_DES3_CBC_PAD as CK_MECHANISM_TYPE
        ) {
            if mechanism.ulParameterLen != 8 || mechanism.pParameter.is_null() {
                return Err(CKR_MECHANISM_PARAM_INVALID.into());
            }
            // SAFETY: The caller keeps mechanism.pParameter readable for its declared length
            // until this operation returns.
            let bytes = unsafe { from_raw_parts(mechanism.pParameter.cast::<u8>(), 8) }?;
            Some(bytes.try_into().map_err(|_| CKR_MECHANISM_PARAM_INVALID)?)
        } else {
            None
        };
        let (iv, ctr, ccm, gcm, key_wrap_iv, oaep) = match mechanism.mechanism {
            x if x == CKM_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_RSA_X_509 as CK_MECHANISM_TYPE
                || x == CKM_AES_ECB as CK_MECHANISM_TYPE
                || x == CKM_DES3_ECB as CK_MECHANISM_TYPE
                || x == CKM_YUBICO_AES_CCM_WRAP =>
            {
                if !mechanism.pParameter.is_null() || mechanism.ulParameterLen != 0 {
                    return Err(CKR_MECHANISM_PARAM_INVALID.into());
                }
                (None, None, None, None, None, None)
            }
            x if x == CKM_DES3_CBC as CK_MECHANISM_TYPE
                || x == CKM_DES3_CBC_PAD as CK_MECHANISM_TYPE =>
            {
                (None, None, None, None, None, None)
            }
            x if x == CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE => (
                None,
                None,
                None,
                None,
                Some(parse_key_wrap_iv(mechanism, &[0xa6; 8])?),
                None,
            ),
            x if x == CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE => (
                None,
                None,
                None,
                None,
                Some(parse_key_wrap_iv(mechanism, &[0xa6, 0x59, 0x59, 0xa6])?),
                None,
            ),
            x if x == CKM_AES_CBC as CK_MECHANISM_TYPE
                || x == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE =>
            {
                if mechanism.ulParameterLen != 16 || mechanism.pParameter.is_null() {
                    return Err(CKR_MECHANISM_PARAM_INVALID.into());
                }
                // SAFETY: The caller keeps mechanism.pParameter readable for its declared length
                // until this operation returns.
                let bytes = unsafe { from_raw_parts(mechanism.pParameter as *const u8, 16) }?;
                (
                    Some(bytes.try_into().map_err(|_| CKR_MECHANISM_PARAM_INVALID)?),
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            }
            x if x == CKM_AES_CTR as CK_MECHANISM_TYPE => (
                None,
                Some(parse_ctr_parameters(mechanism)?),
                None,
                None,
                None,
                None,
            ),
            x if x == CKM_AES_CCM as CK_MECHANISM_TYPE => (
                None,
                None,
                Some(parse_ccm_parameters(mechanism)?),
                None,
                None,
                None,
            ),
            x if x == CKM_AES_GCM as CK_MECHANISM_TYPE => (
                None,
                None,
                None,
                Some(parse_gcm_parameters(mechanism)?),
                None,
                None,
            ),
            x if x == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE => (
                None,
                None,
                None,
                None,
                None,
                Some(parse_rsa_oaep_parameters(mechanism)?),
            ),
            _ => return Err(CKR_MECHANISM_INVALID.into()),
        };
        let object = ctx
            .resolve_object(key)?
            .filter(|object| object.is_visible_to(logged_in))
            .ok_or(CKR_KEY_HANDLE_INVALID)?;
        require_key_mechanism(&object, mechanism.mechanism)?;
        if object.private && !logged_in {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        if (encrypting && !object.encrypt) || (!encrypting && !object.decrypt) {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED.into());
        }
        crate::yubihsm::capabilities::require_operation(
            &object,
            mechanism.mechanism,
            if encrypting {
                CKF_ENCRYPT as _
            } else {
                CKF_DECRYPT as _
            },
        )?;
        let rsa_mechanism = matches!(
            mechanism.mechanism,
            x if x == CKM_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_RSA_X_509 as CK_MECHANISM_TYPE
                || x == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE
        );
        let operation_key = if encrypting && rsa_mechanism {
            projected_public_key_material(&object)?
        } else {
            object.material.clone()
        };
        let valid_key = match mechanism.mechanism {
            x if x == CKM_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_RSA_X_509 as CK_MECHANISM_TYPE
                || x == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE =>
            {
                object.key_type == CKK_RSA as CK_KEY_TYPE
                    && if encrypting {
                        rsa_public_key_material(&operation_key)?.is_some()
                    } else {
                        matches!(
                            object.material,
                            KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(
                                SoftwareSigningKey::Rsa(_),
                            )) | KeyMaterial::YubiHsm { .. }
                                | KeyMaterial::PivPrivate { .. }
                                | KeyMaterial::OpenPgpPrivate { .. }
                        )
                    }
            }
            x if x == CKM_YUBICO_AES_CCM_WRAP => {
                matches!(
                    object.key_type,
                    CKK_YUBICO_AES128_CCM_WRAP
                        | CKK_YUBICO_AES192_CCM_WRAP
                        | CKK_YUBICO_AES256_CCM_WRAP
                ) && matches!(
                    &object.material,
                    KeyMaterial::YubiHsm {
                        object_type: YUBIHSM_WRAP_KEY,
                        algorithm,
                        ..
                    } if is_yubihsm_ccm_wrap(*algorithm)
                )
            }
            x if x == CKM_DES3_ECB as CK_MECHANISM_TYPE
                || x == CKM_DES3_CBC as CK_MECHANISM_TYPE
                || x == CKM_DES3_CBC_PAD as CK_MECHANISM_TYPE =>
            {
                object.key_type == CKK_DES3 as CK_KEY_TYPE
                    && matches!(object.material, KeyMaterial::SoftwareSecret(_))
            }
            _ => {
                object.key_type == CKK_AES as CK_KEY_TYPE
                    && matches!(
                        object.material,
                        KeyMaterial::YubiHsm { .. } | KeyMaterial::SoftwareSecret(_)
                    )
            }
        };
        if !valid_key {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        }
        let operation = CryptOperation {
            key: operation_key,
            public_key: object.public_key.clone(),
            slot_id,
            requires_login: object.private,
            always_authenticate: object
                .attribute_value(CKA_ALWAYS_AUTHENTICATE as CK_ATTRIBUTE_TYPE)
                == Some(vec![CK_TRUE as CK_BBOOL]),
            context_specific_extended: matches!(
                &object.material,
                KeyMaterial::OpenPgpPrivate { .. }
            ),
            mechanism: mechanism.mechanism,
            iv,
            des3_iv,
            ctr,
            ccm,
            gcm,
            key_wrap_iv,
            oaep,
            piv_pin_policy: match &object.material {
                KeyMaterial::PivPrivate { pin_policy, .. } => Some(*pin_policy),
                _ => None,
            },
            buffer: Zeroizing::new(Vec::new()),
            multipart: false,
            result: None,
        };
        ctx.get_session_context_mut(session_handle)?
            .set_crypt_operation(encrypting, operation);
        Ok(())
    })
}

fn yubihsm_rsa_length(algorithm: u8) -> Result<usize, Error> {
    match algorithm {
        YUBIHSM_ALGO_RSA_2048 => Ok(256),
        YUBIHSM_ALGO_RSA_3072 => Ok(384),
        YUBIHSM_ALGO_RSA_4096 => Ok(512),
        _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    }
}

pub(crate) const AES_BLOCK_LENGTH: usize = 16;
const TDES_BLOCK_LENGTH: usize = 8;
const AES_KEY_WRAP_SEMIBLOCK_LENGTH: usize = 8;
const YUBIHSM_ECB_CHUNK_LENGTH: usize = 2016;
const YUBIHSM_CBC_CHUNK_LENGTH: usize = 2000;
const YUBIHSM_CCM_WRAP_OVERHEAD: usize = 1 + 13 + 16;

fn software_tdes_ecb_blocks(key: &[u8], blocks: &[u8], encrypting: bool) -> Result<Vec<u8>, Error> {
    use software_key_core::software_symmetric::{
        SoftwareSymmetricError, decrypt_tdes_ecb, encrypt_tdes_ecb,
    };
    let result = if encrypting {
        encrypt_tdes_ecb(key, blocks)
    } else {
        decrypt_tdes_ecb(key, blocks)
    };
    result.map_err(|error| match error {
        SoftwareSymmetricError::InvalidKeyLength => CKR_KEY_SIZE_RANGE.into(),
        SoftwareSymmetricError::InvalidDataLength => CKR_DATA_LEN_RANGE.into(),
        _ => CKR_FUNCTION_FAILED.into(),
    })
}

fn software_tdes_cbc(
    key: &[u8],
    iv: &[u8; TDES_BLOCK_LENGTH],
    input: &[u8],
    encrypting: bool,
) -> Result<Vec<u8>, Error> {
    use software_key_core::software_symmetric::{
        SoftwareSymmetricError, decrypt_tdes_cbc, encrypt_tdes_cbc,
    };
    let result = if encrypting {
        encrypt_tdes_cbc(key, iv, input)
    } else {
        decrypt_tdes_cbc(key, iv, input).map(|mut clear| std::mem::take(&mut *clear))
    };
    result.map_err(|error| match error {
        SoftwareSymmetricError::InvalidKeyLength => CKR_KEY_SIZE_RANGE.into(),
        SoftwareSymmetricError::InvalidDataLength if encrypting => CKR_DATA_LEN_RANGE.into(),
        SoftwareSymmetricError::InvalidDataLength => CKR_ENCRYPTED_DATA_LEN_RANGE.into(),
        _ => CKR_FUNCTION_FAILED.into(),
    })
}

fn software_tdes_cbc_pad(
    key: &[u8],
    iv: &[u8; TDES_BLOCK_LENGTH],
    input: &[u8],
    encrypting: bool,
) -> Result<Vec<u8>, Error> {
    if encrypting {
        let padded =
            software_key_core::software_symmetric::apply_pkcs7_padding(input, TDES_BLOCK_LENGTH)
                .map_err(|_| Error::from(CKR_DATA_LEN_RANGE))?;
        software_tdes_cbc(key, iv, &padded, true)
    } else {
        if input.is_empty() || !crate::is_multiple_of(input.len(), TDES_BLOCK_LENGTH) {
            return Err(CKR_ENCRYPTED_DATA_LEN_RANGE.into());
        }
        software_key_core::software_symmetric::remove_pkcs7_padding(
            software_tdes_cbc(key, iv, input, false)?,
            TDES_BLOCK_LENGTH,
        )
        .map_err(|_| CKR_ENCRYPTED_DATA_INVALID.into())
    }
}

fn software_aes_cbc_pad(
    key: &[u8],
    iv: &[u8; AES_BLOCK_LENGTH],
    input: &[u8],
    encrypting: bool,
) -> Result<Vec<u8>, Error> {
    if encrypting {
        let padded =
            software_key_core::software_symmetric::apply_pkcs7_padding(input, AES_BLOCK_LENGTH)
                .map_err(|_| Error::from(CKR_DATA_LEN_RANGE))?;
        software_aes_cbc(key, iv, &padded, true)
    } else {
        if input.is_empty() || !crate::is_multiple_of(input.len(), AES_BLOCK_LENGTH) {
            return Err(CKR_ENCRYPTED_DATA_LEN_RANGE.into());
        }
        software_key_core::software_symmetric::remove_pkcs7_padding(
            software_aes_cbc(key, iv, input, false)?,
            AES_BLOCK_LENGTH,
        )
        .map_err(|_| CKR_ENCRYPTED_DATA_INVALID.into())
    }
}

fn software_cbc_mac(key: &[u8], blocks: &[u8]) -> Result<Vec<u8>, Error> {
    if blocks.is_empty() || !crate::is_multiple_of(blocks.len(), AES_BLOCK_LENGTH) {
        return Err(CKR_DATA_LEN_RANGE.into());
    }
    let output = software_aes_cbc(key, &[0; AES_BLOCK_LENGTH], blocks, true)?;
    Ok(output[output.len() - AES_BLOCK_LENGTH..].to_vec())
}

pub(crate) fn aes_gcm<F>(
    parameters: &GcmParameters,
    input: &[u8],
    encrypting: bool,
    mut encrypt_blocks: F,
) -> Result<Vec<u8>, Error>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, Error>,
{
    use software_key_core::software_symmetric::{GcmError, gcm_with};

    gcm_with(
        &parameters.iv,
        &parameters.aad,
        parameters.tag_bits,
        input,
        encrypting,
        &mut encrypt_blocks,
    )
    .map(|mut output| std::mem::take(&mut *output))
    .map_err(|error| match error {
        GcmError::InvalidIvLength | GcmError::InvalidTagLength => {
            CKR_MECHANISM_PARAM_INVALID.into()
        }
        GcmError::InputTooLong => {
            if encrypting {
                CKR_DATA_LEN_RANGE.into()
            } else {
                CKR_ENCRYPTED_DATA_LEN_RANGE.into()
            }
        }
        GcmError::CiphertextTooShort => CKR_ENCRYPTED_DATA_LEN_RANGE.into(),
        GcmError::InvalidBlockOutput => CKR_DEVICE_ERROR.into(),
        GcmError::AuthenticationFailed => CKR_ENCRYPTED_DATA_INVALID.into(),
        GcmError::BlockOperation(error) => error,
    })
}

fn yubihsm_crypt_ecb_blocks(
    ctx: &mut SlotContext,
    session_handle: CK_SESSION_HANDLE,
    key_id: u16,
    blocks: &[u8],
    encrypting: bool,
) -> Result<Vec<u8>, Error> {
    if !crate::is_multiple_of(blocks.len(), AES_BLOCK_LENGTH) {
        return Err(CKR_DATA_LEN_RANGE.into());
    }
    let mut output = Vec::with_capacity(blocks.len());
    for chunk in blocks.chunks(YUBIHSM_ECB_CHUNK_LENGTH) {
        let command = YubiHsmCommand::key_data(
            if encrypting {
                YubiHsmCommandCode::EncryptEcb
            } else {
                YubiHsmCommandCode::DecryptEcb
            },
            key_id,
            chunk,
        )?;
        let response = ctx
            ._get_session(session_handle)?
            .1
            .yubihsm_command(&command)?;
        if response.len() != chunk.len() {
            return Err(CKR_DEVICE_ERROR.into());
        }
        output.extend_from_slice(&response);
    }
    Ok(output)
}

pub(super) fn yubihsm_encrypt_ecb_blocks(
    ctx: &mut SlotContext,
    session_handle: CK_SESSION_HANDLE,
    key_id: u16,
    blocks: &[u8],
) -> Result<Vec<u8>, Error> {
    yubihsm_crypt_ecb_blocks(ctx, session_handle, key_id, blocks, true)
}

fn yubihsm_cbc_mac(
    ctx: &mut SlotContext,
    session_handle: CK_SESSION_HANDLE,
    key_id: u16,
    blocks: &[u8],
) -> Result<[u8; AES_BLOCK_LENGTH], Error> {
    if blocks.is_empty() || !crate::is_multiple_of(blocks.len(), AES_BLOCK_LENGTH) {
        return Err(CKR_DATA_LEN_RANGE.into());
    }
    let mut iv = [0; AES_BLOCK_LENGTH];
    for chunk in blocks.chunks(YUBIHSM_CBC_CHUNK_LENGTH) {
        let command =
            YubiHsmCommand::crypt_cbc(YubiHsmCommandCode::EncryptCbc, key_id, &iv, chunk)?;
        let response = ctx
            ._get_session(session_handle)?
            .1
            .yubihsm_command(&command)?;
        if response.len() != chunk.len() {
            return Err(CKR_DEVICE_ERROR.into());
        }
        iv.copy_from_slice(&response[response.len() - AES_BLOCK_LENGTH..]);
    }
    Ok(iv)
}

fn aes_ctr<F>(parameters: &CtrParameters, input: &[u8], encrypt_blocks: F) -> Result<Vec<u8>, Error>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, Error>,
{
    use software_key_core::software_symmetric::{BlockCipherModeError, ctr_with};

    ctr_with(
        parameters.counter_bits,
        &parameters.counter_block,
        input,
        encrypt_blocks,
    )
    .map_err(|error| match error {
        BlockCipherModeError::InvalidBlockSize | BlockCipherModeError::InvalidCounterBits => {
            CKR_MECHANISM_PARAM_INVALID.into()
        }
        BlockCipherModeError::InvalidIvLength | BlockCipherModeError::InvalidDataLength => {
            CKR_MECHANISM_PARAM_INVALID.into()
        }
        BlockCipherModeError::InputTooLong => CKR_DATA_LEN_RANGE.into(),
        BlockCipherModeError::InvalidBlockOutput => CKR_DEVICE_ERROR.into(),
        BlockCipherModeError::BlockOperation(error) => error,
    })
}

fn aes_ccm<F>(
    parameters: &CcmParameters,
    input: &[u8],
    encrypting: bool,
    mut crypt: F,
) -> Result<Vec<u8>, Error>
where
    F: FnMut(CcmOperation, &[u8]) -> Result<Vec<u8>, Error>,
{
    use software_key_core::software_symmetric::{CcmError, ccm_with};

    ccm_with(
        parameters.data_len,
        &parameters.nonce,
        &parameters.aad,
        parameters.mac_len,
        input,
        encrypting,
        &mut crypt,
    )
    .map(|mut output| std::mem::take(&mut *output))
    .map_err(|error| match error {
        CcmError::InvalidNonceLength | CcmError::InvalidTagLength => {
            CKR_MECHANISM_PARAM_INVALID.into()
        }
        CcmError::InvalidDataLength | CcmError::InputTooLong => {
            if encrypting {
                CKR_DATA_LEN_RANGE.into()
            } else {
                CKR_ENCRYPTED_DATA_LEN_RANGE.into()
            }
        }
        CcmError::InvalidBlockOutput => CKR_DEVICE_ERROR.into(),
        CcmError::AuthenticationFailed => CKR_ENCRYPTED_DATA_INVALID.into(),
        CcmError::BlockOperation(error) => error,
    })
}

pub(crate) fn aes_key_wrap_transform<F>(
    input: &[u8],
    encrypting: bool,
    initial_value: &[u8],
    mut crypt_block: F,
) -> Result<Vec<u8>, Error>
where
    F: FnMut(&[u8], bool) -> Result<Vec<u8>, Error>,
{
    use software_key_core::software_symmetric::{KeyWrapError, key_wrap_with};
    key_wrap_with(input, encrypting, initial_value, &mut crypt_block)
        .map(|mut output| std::mem::take(&mut *output))
        .map_err(|error| match error {
            KeyWrapError::InvalidInitialValue => CKR_MECHANISM_PARAM_INVALID.into(),
            KeyWrapError::InvalidDataLength | KeyWrapError::InputTooLong if encrypting => {
                CKR_DATA_LEN_RANGE.into()
            }
            KeyWrapError::InvalidDataLength | KeyWrapError::InputTooLong => {
                CKR_ENCRYPTED_DATA_LEN_RANGE.into()
            }
            KeyWrapError::InvalidBlockOutput => CKR_DEVICE_ERROR.into(),
            KeyWrapError::AuthenticationFailed => CKR_ENCRYPTED_DATA_INVALID.into(),
            KeyWrapError::BlockOperation(error) => error,
        })
}

pub(crate) fn aes_kwp_transform<F>(
    input: &[u8],
    encrypting: bool,
    alternative_initial_value: &[u8],
    mut crypt_block: F,
) -> Result<Vec<u8>, Error>
where
    F: FnMut(&[u8], bool) -> Result<Vec<u8>, Error>,
{
    use software_key_core::software_symmetric::{KeyWrapError, key_wrap_with_padding_with};
    key_wrap_with_padding_with(
        input,
        encrypting,
        alternative_initial_value,
        &mut crypt_block,
    )
    .map(|mut output| std::mem::take(&mut *output))
    .map_err(|error| match error {
        KeyWrapError::InvalidInitialValue => CKR_MECHANISM_PARAM_INVALID.into(),
        KeyWrapError::InvalidDataLength | KeyWrapError::InputTooLong if encrypting => {
            CKR_DATA_LEN_RANGE.into()
        }
        KeyWrapError::InvalidDataLength | KeyWrapError::InputTooLong => {
            CKR_ENCRYPTED_DATA_LEN_RANGE.into()
        }
        KeyWrapError::InvalidBlockOutput => CKR_DEVICE_ERROR.into(),
        KeyWrapError::AuthenticationFailed => CKR_ENCRYPTED_DATA_INVALID.into(),
        KeyWrapError::BlockOperation(error) => error,
    })
}

pub(crate) fn yubihsm_aes_cbc_pad(
    ctx: &mut SlotContext,
    session_handle: CK_SESSION_HANDLE,
    key_id: u16,
    iv: &[u8; AES_BLOCK_LENGTH],
    input: &[u8],
    encrypting: bool,
) -> Result<Vec<u8>, Error> {
    let prepared = if encrypting {
        let padding_length = AES_BLOCK_LENGTH - input.len() % AES_BLOCK_LENGTH;
        let padded_length = input
            .len()
            .checked_add(padding_length)
            .ok_or(CKR_DATA_LEN_RANGE)?;
        let mut padded = Vec::with_capacity(padded_length);
        padded.extend_from_slice(input);
        padded.resize(padded_length, padding_length as u8);
        padded
    } else {
        if input.is_empty() || !crate::is_multiple_of(input.len(), AES_BLOCK_LENGTH) {
            return Err(CKR_ENCRYPTED_DATA_LEN_RANGE.into());
        }
        input.to_vec()
    };
    let command = YubiHsmCommand::crypt_cbc(
        if encrypting {
            YubiHsmCommandCode::EncryptCbc
        } else {
            YubiHsmCommandCode::DecryptCbc
        },
        key_id,
        iv,
        &prepared,
    )?;
    let output = ctx
        ._get_session(session_handle)?
        .1
        .yubihsm_command(&command)?;
    if output.len() != prepared.len() {
        return Err(CKR_DEVICE_ERROR.into());
    }
    if encrypting {
        Ok(output)
    } else {
        software_key_core::software_symmetric::remove_pkcs7_padding(output, AES_BLOCK_LENGTH)
            .map_err(|_| CKR_ENCRYPTED_DATA_INVALID.into())
    }
}

fn crypt_output_length(
    operation: &CryptOperation,
    input_len: usize,
    encrypting: bool,
) -> Result<usize, Error> {
    Ok(if operation.mechanism == CKM_YUBICO_AES_CCM_WRAP {
        if encrypting {
            if input_len == 0 {
                return Err(CKR_DATA_LEN_RANGE.into());
            }
            input_len
                .checked_add(YUBIHSM_CCM_WRAP_OVERHEAD)
                .ok_or(CKR_DATA_LEN_RANGE)?
        } else {
            if input_len <= YUBIHSM_CCM_WRAP_OVERHEAD {
                return Err(CKR_ENCRYPTED_DATA_LEN_RANGE.into());
            }
            input_len - YUBIHSM_CCM_WRAP_OVERHEAD
        }
    } else if operation.mechanism == CKM_AES_CCM as CK_MECHANISM_TYPE {
        let Some(parameters) = operation.ccm.as_ref() else {
            return Err(CKR_MECHANISM_PARAM_INVALID.into());
        };
        let expected_input = if encrypting {
            parameters.data_len
        } else {
            parameters
                .data_len
                .checked_add(parameters.mac_len)
                .ok_or(CKR_ENCRYPTED_DATA_LEN_RANGE)?
        };
        if input_len != expected_input {
            return Err(if encrypting {
                CKR_DATA_LEN_RANGE.into()
            } else {
                CKR_ENCRYPTED_DATA_LEN_RANGE.into()
            });
        }
        if encrypting {
            expected_input
                .checked_add(parameters.mac_len)
                .ok_or(CKR_DATA_LEN_RANGE)?
        } else {
            parameters.data_len
        }
    } else if operation.mechanism == CKM_AES_GCM as CK_MECHANISM_TYPE {
        let Some(parameters) = operation.gcm.as_ref() else {
            return Err(CKR_MECHANISM_PARAM_INVALID.into());
        };
        let tag_length = parameters.tag_bits.div_ceil(8);
        let required = if encrypting {
            input_len.checked_add(tag_length)
        } else {
            input_len.checked_sub(tag_length)
        };
        let Some(required) = required else {
            return Err(if encrypting {
                CKR_DATA_LEN_RANGE.into()
            } else {
                CKR_ENCRYPTED_DATA_LEN_RANGE.into()
            });
        };
        required
    } else if matches!(
        operation.mechanism,
        x if x == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE
            || x == CKM_DES3_CBC_PAD as CK_MECHANISM_TYPE
    ) {
        let block_length = if operation.mechanism == CKM_DES3_CBC_PAD as CK_MECHANISM_TYPE {
            TDES_BLOCK_LENGTH
        } else {
            AES_BLOCK_LENGTH
        };
        if encrypting {
            let Some(required) = input_len.checked_add(block_length - input_len % block_length)
            else {
                return Err(CKR_DATA_LEN_RANGE.into());
            };
            required
        } else {
            if input_len == 0 || !crate::is_multiple_of(input_len, block_length) {
                return Err(CKR_ENCRYPTED_DATA_LEN_RANGE.into());
            }
            input_len
        }
    } else if operation.mechanism == CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE {
        if encrypting {
            if input_len < AES_BLOCK_LENGTH
                || !crate::is_multiple_of(input_len, AES_KEY_WRAP_SEMIBLOCK_LENGTH)
            {
                return Err(CKR_DATA_LEN_RANGE.into());
            }
            input_len
                .checked_add(AES_KEY_WRAP_SEMIBLOCK_LENGTH)
                .ok_or(CKR_DATA_LEN_RANGE)?
        } else {
            if input_len < AES_BLOCK_LENGTH + AES_KEY_WRAP_SEMIBLOCK_LENGTH
                || !crate::is_multiple_of(input_len, AES_KEY_WRAP_SEMIBLOCK_LENGTH)
            {
                return Err(CKR_ENCRYPTED_DATA_LEN_RANGE.into());
            }
            input_len - AES_KEY_WRAP_SEMIBLOCK_LENGTH
        }
    } else if operation.mechanism == CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE {
        if encrypting {
            if input_len == 0 || input_len > u32::MAX as usize {
                return Err(CKR_DATA_LEN_RANGE.into());
            }
            input_len
                .div_ceil(8)
                .checked_add(1)
                .and_then(|semiblocks| semiblocks.checked_mul(8))
                .ok_or(CKR_DATA_LEN_RANGE)?
        } else {
            if input_len < AES_BLOCK_LENGTH || !crate::is_multiple_of(input_len, 8) {
                return Err(CKR_ENCRYPTED_DATA_LEN_RANGE.into());
            }
            input_len - 8
        }
    } else {
        match &operation.key {
            KeyMaterial::Public(PublicKeyMaterial::Rsa(key)) => key.size(),
            KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(
                SoftwareSigningKey::Rsa(key),
            )) if !encrypting => key.size(),
            KeyMaterial::PivPrivate { .. } | KeyMaterial::OpenPgpPrivate { .. } if !encrypting => {
                match &operation.public_key {
                    Some(PublicKeyMaterial::Rsa(key)) => key.size(),
                    _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
                }
            }
            KeyMaterial::YubiHsm { algorithm, .. } if is_yubihsm_rsa(*algorithm) => {
                yubihsm_rsa_length(*algorithm)?
            }
            KeyMaterial::YubiHsm { .. } | KeyMaterial::SoftwareSecret(_) => input_len,
            _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        }
    })
}

pub(crate) fn crypt(
    session_handle: CK_SESSION_HANDLE,
    input: *const u8,
    input_len: CK_ULONG,
    output: *mut u8,
    output_len: CK_ULONG_PTR,
    encrypting: bool,
    finalizing: bool,
) -> Result<(), Error> {
    let output_len = super::shared::output_length(
        session_handle,
        output_len,
        if encrypting {
            CKF_ENCRYPT as _
        } else {
            CKF_DECRYPT as _
        },
    )?;
    with_session_context_mut(session_handle, |ctx| {
        let operation = ctx
            .get_session_context(session_handle)?
            .crypt_operation(encrypting)
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if operation.multipart && !finalizing {
            ctx.get_session_context_mut(session_handle)?
                .take_crypt_operation(encrypting);
            return Err(CKR_OPERATION_ACTIVE.into());
        }
        if operation.requires_login && !ctx.is_slot_user_logged_in(operation.slot_id) {
            ctx.reconcile_login_state(operation.slot_id);
            ctx.get_session_context_mut(session_handle)?
                .take_crypt_operation(encrypting);
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        // SAFETY: The caller keeps input readable for its declared length until this operation
        // returns.
        let input = match unsafe { from_raw_parts(input, input_len as usize) } {
            Ok(input) => input,
            Err(error) => {
                ctx.get_session_context_mut(session_handle)?
                    .take_crypt_operation(encrypting);
                return Err(error);
            }
        };
        let required = match operation.result.as_ref() {
            Some(result) => Ok(result.len()),
            None => operation
                .buffer
                .len()
                .checked_add(input.len())
                .ok_or_else(|| Error::from(CKR_HOST_MEMORY))
                .and_then(|length| crypt_output_length(operation, length, encrypting)),
        };
        let required = match required {
            Ok(length) => length,
            Err(error) => {
                ctx.get_session_context_mut(session_handle)?
                    .take_crypt_operation(encrypting);
                return Err(error);
            }
        };
        if output.is_null() {
            *output_len = required as CK_ULONG;
            return Ok(());
        }
        let mut operation = ctx
            .get_session_context_mut(session_handle)?
            .take_crypt_operation(encrypting)
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let result = if let Some(result) = operation.result.take() {
            result
        } else {
            let mut buffered_input = std::mem::take(&mut operation.buffer);
            buffered_input
                .try_reserve(input.len())
                .map_err(|_| CKR_HOST_MEMORY)?;
            buffered_input.extend_from_slice(input);
            let input = buffered_input.as_slice();
            let result = (|| -> Result<Vec<u8>, Error> {
                if finalizing
                    && input.is_empty()
                    && matches!(operation.mechanism, x if x == CKM_AES_ECB as CK_MECHANISM_TYPE
                        || x == CKM_AES_CBC as CK_MECHANISM_TYPE)
                {
                    return Ok(Vec::new());
                }
                if encrypting && let Some(public_key) = rsa_public_key_material(&operation.key)? {
                    return rsa_public_encrypt(
                        &public_key,
                        operation.mechanism,
                        operation.oaep.as_ref(),
                        input,
                    );
                }
                match &operation.key {
                    KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(
                        SoftwareSigningKey::Rsa(key),
                    )) if !encrypting => {
                        if input.len() != key.size() {
                            return Err(CKR_ENCRYPTED_DATA_LEN_RANGE.into());
                        }
                        let mut raw = Zeroizing::new(rsa_private_operation(key, input)?);
                        match operation.mechanism {
                            x if x == CKM_RSA_X_509 as CK_MECHANISM_TYPE => {
                                Ok(std::mem::take(&mut *raw))
                            }
                            x if x == CKM_RSA_PKCS as CK_MECHANISM_TYPE => {
                                rsa_pkcs1_v1_5_unpad(&raw)
                            }
                            x if x == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE => {
                                let (mgf, hash_mechanism, label_digest) =
                                    operation.oaep.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?;
                                rsa_oaep_unpad(&raw, *mgf, *hash_mechanism, label_digest)
                            }
                            _ => Err(CKR_MECHANISM_INVALID.into()),
                        }
                    }
                    KeyMaterial::PivPrivate {
                        slot, algorithm, ..
                    } if !encrypting => {
                        let raw =
                            Zeroizing::new(ctx._get_session(session_handle)?.1.piv_decipher(
                                *slot,
                                *algorithm,
                                input,
                                operation.piv_pin_policy.unwrap_or_default(),
                            )?);
                        let mut raw = if let Some(expected) = algorithm.rsa_input_length() {
                            if raw.len() > expected {
                                return Err(CKR_DEVICE_ERROR.into());
                            }
                            if raw.len() < expected {
                                let mut padded = Zeroizing::new(vec![0; expected - raw.len()]);
                                padded.extend_from_slice(&raw);
                                padded
                            } else {
                                raw
                            }
                        } else {
                            raw
                        };
                        match operation.mechanism {
                            x if x == CKM_RSA_X_509 as CK_MECHANISM_TYPE => {
                                Ok(std::mem::take(&mut *raw))
                            }
                            x if x == CKM_RSA_PKCS as CK_MECHANISM_TYPE => {
                                rsa_pkcs1_v1_5_unpad(&raw)
                            }
                            x if x == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE => {
                                let (mgf, hash_mechanism, label_digest) =
                                    operation.oaep.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?;
                                rsa_oaep_unpad(&raw, *mgf, *hash_mechanism, label_digest)
                            }
                            _ => Err(CKR_MECHANISM_INVALID.into()),
                        }
                    }
                    KeyMaterial::OpenPgpPrivate { algorithm, .. } if !encrypting => {
                        if !matches!(algorithm, OpenPgpAlgorithm::Rsa { .. }) {
                            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
                        }
                        ctx._get_session(session_handle)?.1.openpgp_decipher(
                            input,
                            operation.mechanism == CKM_RSA_X_509 as CK_MECHANISM_TYPE,
                        )
                    }
                    KeyMaterial::YubiHsm { id, .. } => {
                        let command = match operation.mechanism {
                            x if x == CKM_YUBICO_AES_CCM_WRAP => YubiHsmCommand::key_data(
                                if encrypting {
                                    YubiHsmCommandCode::WrapData
                                } else {
                                    YubiHsmCommandCode::UnwrapData
                                },
                                *id,
                                input,
                            )?,
                            x if x == CKM_RSA_PKCS as CK_MECHANISM_TYPE && !encrypting => {
                                YubiHsmCommand::key_data(
                                    YubiHsmCommandCode::DecryptPkcs1,
                                    *id,
                                    input,
                                )?
                            }
                            x if x == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE && !encrypting => {
                                let (mgf, _hash_mechanism, label_digest) =
                                    operation.oaep.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?;
                                YubiHsmCommand::decrypt_oaep(*id, *mgf, input, label_digest)?
                            }
                            x if x == CKM_AES_ECB as CK_MECHANISM_TYPE => YubiHsmCommand::key_data(
                                if encrypting {
                                    YubiHsmCommandCode::EncryptEcb
                                } else {
                                    YubiHsmCommandCode::DecryptEcb
                                },
                                *id,
                                input,
                            )?,
                            x if x == CKM_AES_CBC as CK_MECHANISM_TYPE => {
                                YubiHsmCommand::crypt_cbc(
                                    if encrypting {
                                        YubiHsmCommandCode::EncryptCbc
                                    } else {
                                        YubiHsmCommandCode::DecryptCbc
                                    },
                                    *id,
                                    operation.iv.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                                    input,
                                )?
                            }
                            x if x == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE => {
                                return yubihsm_aes_cbc_pad(
                                    ctx,
                                    session_handle,
                                    *id,
                                    operation.iv.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                                    input,
                                    encrypting,
                                );
                            }
                            x if x == CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE => {
                                return aes_key_wrap_transform(
                                    input,
                                    encrypting,
                                    operation
                                        .key_wrap_iv
                                        .as_deref()
                                        .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                                    |block, encrypting| {
                                        yubihsm_crypt_ecb_blocks(
                                            ctx,
                                            session_handle,
                                            *id,
                                            block,
                                            encrypting,
                                        )
                                    },
                                );
                            }
                            x if x == CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE => {
                                return aes_kwp_transform(
                                    input,
                                    encrypting,
                                    operation
                                        .key_wrap_iv
                                        .as_deref()
                                        .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                                    |block, encrypting| {
                                        yubihsm_crypt_ecb_blocks(
                                            ctx,
                                            session_handle,
                                            *id,
                                            block,
                                            encrypting,
                                        )
                                    },
                                );
                            }
                            x if x == CKM_AES_CTR as CK_MECHANISM_TYPE => {
                                return aes_ctr(
                                    operation.ctr.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                                    input,
                                    |blocks| {
                                        yubihsm_encrypt_ecb_blocks(ctx, session_handle, *id, blocks)
                                    },
                                );
                            }
                            x if x == CKM_AES_CCM as CK_MECHANISM_TYPE => {
                                return aes_ccm(
                                    operation.ccm.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                                    input,
                                    encrypting,
                                    |operation, blocks| match operation {
                                        CcmOperation::EncryptBlocks => yubihsm_encrypt_ecb_blocks(
                                            ctx,
                                            session_handle,
                                            *id,
                                            blocks,
                                        ),
                                        CcmOperation::CbcMac => {
                                            yubihsm_cbc_mac(ctx, session_handle, *id, blocks)
                                                .map(|mac| mac.to_vec())
                                        }
                                    },
                                );
                            }
                            x if x == CKM_AES_GCM as CK_MECHANISM_TYPE => {
                                return aes_gcm(
                                    operation.gcm.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                                    input,
                                    encrypting,
                                    |blocks| {
                                        yubihsm_encrypt_ecb_blocks(ctx, session_handle, *id, blocks)
                                    },
                                );
                            }
                            _ => return Err(CKR_MECHANISM_INVALID.into()),
                        };
                        let response = ctx
                            ._get_session(session_handle)?
                            .1
                            .yubihsm_command(&command)?;
                        if operation.mechanism == CKM_YUBICO_AES_CCM_WRAP
                            && response.len() != required
                        {
                            return Err(CKR_DEVICE_ERROR.into());
                        }
                        Ok(response)
                    }
                    KeyMaterial::SoftwareSecret(key) => match operation.mechanism {
                        x if x == CKM_DES3_ECB as CK_MECHANISM_TYPE => {
                            if !crate::is_multiple_of(input.len(), TDES_BLOCK_LENGTH) {
                                return Err(if encrypting {
                                    CKR_DATA_LEN_RANGE.into()
                                } else {
                                    CKR_ENCRYPTED_DATA_LEN_RANGE.into()
                                });
                            }
                            software_tdes_ecb_blocks(key, input, encrypting)
                        }
                        x if x == CKM_DES3_CBC as CK_MECHANISM_TYPE => software_tdes_cbc(
                            key,
                            operation
                                .des3_iv
                                .as_ref()
                                .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            input,
                            encrypting,
                        ),
                        x if x == CKM_DES3_CBC_PAD as CK_MECHANISM_TYPE => software_tdes_cbc_pad(
                            key,
                            operation
                                .des3_iv
                                .as_ref()
                                .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            input,
                            encrypting,
                        ),
                        x if x == CKM_AES_ECB as CK_MECHANISM_TYPE => {
                            if !crate::is_multiple_of(input.len(), AES_BLOCK_LENGTH) {
                                return Err(if encrypting {
                                    CKR_DATA_LEN_RANGE.into()
                                } else {
                                    CKR_ENCRYPTED_DATA_LEN_RANGE.into()
                                });
                            }
                            software_crypt_ecb_blocks(key, input, encrypting)
                        }
                        x if x == CKM_AES_CBC as CK_MECHANISM_TYPE => software_aes_cbc(
                            key,
                            operation.iv.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            input,
                            encrypting,
                        ),
                        x if x == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE => software_aes_cbc_pad(
                            key,
                            operation.iv.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            input,
                            encrypting,
                        ),
                        x if x == CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE => aes_key_wrap_transform(
                            input,
                            encrypting,
                            operation
                                .key_wrap_iv
                                .as_deref()
                                .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            |block, encrypting| software_crypt_ecb_blocks(key, block, encrypting),
                        ),
                        x if x == CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE => aes_kwp_transform(
                            input,
                            encrypting,
                            operation
                                .key_wrap_iv
                                .as_deref()
                                .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            |block, encrypting| software_crypt_ecb_blocks(key, block, encrypting),
                        ),
                        x if x == CKM_AES_CTR as CK_MECHANISM_TYPE => aes_ctr(
                            operation.ctr.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            input,
                            |blocks| software_crypt_ecb_blocks(key, blocks, true),
                        ),
                        x if x == CKM_AES_CCM as CK_MECHANISM_TYPE => aes_ccm(
                            operation.ccm.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            input,
                            encrypting,
                            |operation, blocks| match operation {
                                CcmOperation::EncryptBlocks => {
                                    software_crypt_ecb_blocks(key, blocks, true)
                                }
                                CcmOperation::CbcMac => software_cbc_mac(key, blocks),
                            },
                        ),
                        x if x == CKM_AES_GCM as CK_MECHANISM_TYPE => aes_gcm(
                            operation.gcm.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                            input,
                            encrypting,
                            |blocks| software_crypt_ecb_blocks(key, blocks, true),
                        ),
                        _ => Err(CKR_MECHANISM_INVALID.into()),
                    },
                    _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
                }
            })();
            Zeroizing::new(result?)
        };
        if *output_len < result.len() as CK_ULONG {
            *output_len = result.len() as CK_ULONG;
            operation.result = Some(result);
            ctx.get_session_context_mut(session_handle)?
                .set_crypt_operation(encrypting, operation);
            return Err(CKR_BUFFER_TOO_SMALL.into());
        }
        // SAFETY: The capacity check covers the copy into output. The provider owns the separate
        // source.
        unsafe { ptr::copy_nonoverlapping(result.as_ptr(), output, result.len()) };
        *output_len = result.len() as CK_ULONG;
        Ok(())
    })
}

fn rsa_public_encrypt(
    key: &RsaPublicKey,
    mechanism: CK_MECHANISM_TYPE,
    oaep: Option<&(u8, CK_MECHANISM_TYPE, Vec<u8>)>,
    input: &[u8],
) -> Result<Vec<u8>, Error> {
    if mechanism == CKM_RSA_PKCS as CK_MECHANISM_TYPE {
        rsa_pkcs1_encrypt(key, input)
    } else if mechanism == CKM_RSA_X_509 as CK_MECHANISM_TYPE {
        if input.len() != key.size() {
            return Err(CKR_DATA_LEN_RANGE.into());
        }
        rsa_public_operation(key, input)
    } else if mechanism == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE {
        let (mgf, hash_mechanism, label_digest) = oaep.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
        let encoded = rsa_oaep_pad(input, key.size(), *mgf, *hash_mechanism, label_digest)?;
        rsa_public_operation(key, &encoded)
    } else {
        Err(CKR_MECHANISM_INVALID.into())
    }
}

ffi_entry_point! {
    pub fn C_DecryptUpdate(
        session_handle: CK_SESSION_HANDLE,
        encrypted_part: *mut ::std::os::raw::c_uchar,
        encrypted_part_len: ::std::os::raw::c_ulong,
        part: *mut ::std::os::raw::c_uchar,
        part_len: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        map(crypt_update(
            session_handle,
            encrypted_part,
            encrypted_part_len,
            part,
            part_len,
            false,
        ))
    }
}

ffi_entry_point! {
    pub fn C_DecryptFinal(
        session_handle: CK_SESSION_HANDLE,
        last_part: *mut ::std::os::raw::c_uchar,
        last_part_len: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        map(crypt(
            session_handle,
            ptr::null(),
            0,
            last_part,
            last_part_len,
            false,
            true,
        ))
    }
}

fn crypt_update(
    session_handle: CK_SESSION_HANDLE,
    input: *const u8,
    input_len: CK_ULONG,
    output: *mut u8,
    output_len: CK_ULONG_PTR,
    encrypting: bool,
) -> Result<(), Error> {
    let output_len = super::shared::output_length(
        session_handle,
        output_len,
        if encrypting {
            CKF_ENCRYPT as _
        } else {
            CKF_DECRYPT as _
        },
    )?;
    with_session_context_mut(session_handle, |ctx| {
        let operation = ctx
            .get_session_context(session_handle)?
            .crypt_operation(encrypting)
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if operation.requires_login && !ctx.is_slot_user_logged_in(operation.slot_id) {
            let slot_id = operation.slot_id;
            ctx.reconcile_login_state(slot_id);
            ctx.get_session_context_mut(session_handle)?
                .take_crypt_operation(encrypting);
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        if operation.result.is_some() {
            ctx.get_session_context_mut(session_handle)?
                .take_crypt_operation(encrypting);
            return Err(CKR_OPERATION_NOT_INITIALIZED.into());
        }
        // SAFETY: The caller keeps input readable for its declared length until this operation
        // returns.
        let input = match unsafe { from_raw_parts(input, input_len as usize) } {
            Ok(input) => input,
            Err(error) => {
                ctx.get_session_context_mut(session_handle)?
                    .take_crypt_operation(encrypting);
                return Err(error);
            }
        };
        if matches!(operation.mechanism, x if x == CKM_AES_ECB as CK_MECHANISM_TYPE
            || x == CKM_AES_CBC as CK_MECHANISM_TYPE
            || x == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE
            || x == CKM_DES3_ECB as CK_MECHANISM_TYPE
            || x == CKM_DES3_CBC as CK_MECHANISM_TYPE
            || x == CKM_DES3_CBC_PAD as CK_MECHANISM_TYPE)
        {
            let result =
                crypt_update_blocks(ctx, session_handle, input, output, output_len, encrypting);
            if let Err(error) = &result
                && !matches!(error, Error::Generic(rv) if *rv == CKR_BUFFER_TOO_SMALL as CK_RV)
            {
                ctx.get_session_context_mut(session_handle)?
                    .take_crypt_operation(encrypting);
            }
            return result;
        }
        *output_len = 0;
        if output.is_null() {
            return Ok(());
        }
        let operation = ctx
            .get_session_context_mut(session_handle)?
            .crypt_operation_mut(encrypting)
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        if operation.buffer.try_reserve(input.len()).is_err() {
            ctx.get_session_context_mut(session_handle)?
                .take_crypt_operation(encrypting);
            return Err(CKR_HOST_MEMORY.into());
        }
        operation.buffer.extend_from_slice(input);
        operation.multipart = true;
        Ok(())
    })
}

// ECB/CBC publish complete blocks during Update. Padded decryption retains the
// final ciphertext block so Final can validate padding. AEAD stays buffered:
// unauthenticated plaintext must not be released by this path.
fn crypt_update_blocks(
    ctx: &mut SlotContext,
    session_handle: CK_SESSION_HANDLE,
    input: &[u8],
    output: *mut u8,
    output_len: &mut CK_ULONG,
    encrypting: bool,
) -> Result<(), Error> {
    let operation = ctx
        .get_session_context(session_handle)?
        .crypt_operation(encrypting)
        .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
    let total = operation
        .buffer
        .len()
        .checked_add(input.len())
        .ok_or(CKR_HOST_MEMORY)?;
    let des3 = matches!(operation.mechanism, x if x == CKM_DES3_ECB as CK_MECHANISM_TYPE
        || x == CKM_DES3_CBC as CK_MECHANISM_TYPE || x == CKM_DES3_CBC_PAD as CK_MECHANISM_TYPE);
    let block_length = if des3 {
        TDES_BLOCK_LENGTH
    } else {
        AES_BLOCK_LENGTH
    };
    let padded = matches!(operation.mechanism, x if x == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE
        || x == CKM_DES3_CBC_PAD as CK_MECHANISM_TYPE);
    let retained = usize::from(!encrypting && padded);
    let produced = (total / block_length).saturating_sub(retained) * block_length;
    let capacity = *output_len;
    *output_len = produced as CK_ULONG;
    if output.is_null() {
        return Ok(());
    }
    if capacity < produced as CK_ULONG {
        return Err(CKR_BUFFER_TOO_SMALL.into());
    }
    let mut operation = ctx
        .get_session_context_mut(session_handle)?
        .take_crypt_operation(encrypting)
        .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
    operation
        .buffer
        .try_reserve(input.len())
        .map_err(|_| CKR_HOST_MEMORY)?;
    operation.buffer.extend_from_slice(input);
    if produced != 0 {
        let blocks = &operation.buffer[..produced];
        let cbc = operation.mechanism != CKM_AES_ECB as CK_MECHANISM_TYPE
            && operation.mechanism != CKM_DES3_ECB as CK_MECHANISM_TYPE;
        let transformed = Zeroizing::new(match &operation.key {
            KeyMaterial::SoftwareSecret(key) if des3 && cbc => software_tdes_cbc(
                key,
                operation
                    .des3_iv
                    .as_ref()
                    .ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                blocks,
                encrypting,
            )?,
            KeyMaterial::SoftwareSecret(key) if des3 => {
                software_tdes_ecb_blocks(key, blocks, encrypting)?
            }
            KeyMaterial::SoftwareSecret(key) if cbc => software_aes_cbc(
                key,
                operation.iv.as_ref().ok_or(CKR_MECHANISM_PARAM_INVALID)?,
                blocks,
                encrypting,
            )?,
            KeyMaterial::SoftwareSecret(key) => software_crypt_ecb_blocks(key, blocks, encrypting)?,
            KeyMaterial::YubiHsm { id, .. } if cbc => {
                let mut iv = operation.iv.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
                let mut result = Zeroizing::new(Vec::with_capacity(produced));
                for chunk in blocks.chunks(YUBIHSM_CBC_CHUNK_LENGTH) {
                    let command = YubiHsmCommand::crypt_cbc(
                        if encrypting {
                            YubiHsmCommandCode::EncryptCbc
                        } else {
                            YubiHsmCommandCode::DecryptCbc
                        },
                        *id,
                        &iv,
                        chunk,
                    )?;
                    let response = Zeroizing::new(
                        ctx._get_session(session_handle)?
                            .1
                            .yubihsm_command(&command)?,
                    );
                    if response.len() != chunk.len() {
                        return Err(CKR_DEVICE_ERROR.into());
                    }
                    let tail = if encrypting {
                        response.as_slice()
                    } else {
                        chunk
                    };
                    iv.copy_from_slice(&tail[tail.len() - AES_BLOCK_LENGTH..]);
                    result.extend_from_slice(&response);
                }
                std::mem::take(&mut *result)
            }
            KeyMaterial::YubiHsm { id, .. } => {
                yubihsm_crypt_ecb_blocks(ctx, session_handle, *id, blocks, encrypting)?
            }
            _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        });
        if transformed.len() != produced {
            return Err(CKR_DEVICE_ERROR.into());
        }
        if cbc {
            let tail = if encrypting {
                transformed.as_slice()
            } else {
                blocks
            };
            if des3 {
                operation.des3_iv = Some(
                    tail[produced - TDES_BLOCK_LENGTH..]
                        .try_into()
                        .map_err(|_| CKR_DEVICE_ERROR)?,
                );
            } else {
                operation.iv = Some(
                    tail[produced - AES_BLOCK_LENGTH..]
                        .try_into()
                        .map_err(|_| CKR_DEVICE_ERROR)?,
                );
            }
        }
        // Copy only after consuming input, including when the application uses
        // the same allocation for its input and output.
        // SAFETY: The capacity check covers the copy into output. The provider owns the separate
        // source.
        unsafe { ptr::copy_nonoverlapping(transformed.as_ptr(), output, produced) };
        let remainder = Zeroizing::new(operation.buffer[produced..].to_vec());
        operation.buffer = remainder;
    }
    operation.multipart = true;
    ctx.get_session_context_mut(session_handle)?
        .set_crypt_operation(encrypting, operation);
    Ok(())
}
