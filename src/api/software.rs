use super::output::Output;
use crate::*;

const MIN_EXPORT_PASSWORD_LENGTH: usize = 8;
const MAX_EXPORT_PASSWORD_LENGTH: usize = 1024;

ffi_entry_point! {
    /// Export an extractable software private key from any slot as a DER
    /// PKCS #8 `EncryptedPrivateKeyInfo`.
    ///
    /// The PKCS #11 user login authorizes access to the private key. `password`
    /// independently protects the exported document so it can be opened by
    /// interoperable tools such as OpenSSL.
    pub fn PKCS11RS_SoftwareExportPrivateKey(
        session_handle: CK_SESSION_HANDLE,
        key: CK_OBJECT_HANDLE,
        password: *const CK_UTF8CHAR,
        password_len: CK_ULONG,
        encrypted_key: CK_BYTE_PTR,
        encrypted_key_len: CK_ULONG_PTR,
    ) -> CK_RV {
        map(software_export_private_key(
            session_handle,
            key,
            password,
            password_len,
            encrypted_key,
            encrypted_key_len,
        ))
    }
}

fn software_export_private_key(
    session_handle: CK_SESSION_HANDLE,
    key: CK_OBJECT_HANDLE,
    password: *const CK_UTF8CHAR,
    password_len: CK_ULONG,
    encrypted_key: CK_BYTE_PTR,
    encrypted_key_len: CK_ULONG_PTR,
) -> Result<(), Error> {
    let password_len = usize::try_from(password_len).map_err(|_| CKR_PIN_LEN_RANGE)?;
    if !(MIN_EXPORT_PASSWORD_LENGTH..=MAX_EXPORT_PASSWORD_LENGTH).contains(&password_len) {
        return Err(CKR_PIN_LEN_RANGE.into());
    }
    // SAFETY: the caller lends a readable password and separate exclusive
    // length and export storage. Copy the password before borrowing the output.
    let (password, output) = unsafe {
        (
            Zeroizing::new(from_raw_parts(password, password_len)?.to_vec()),
            Output::new(encrypted_key, encrypted_key_len)?,
        )
    };

    with_session_context(session_handle, |ctx| {
        let (slot_id, _flags, logged_in) = ctx.session_details(session_handle)?;
        if !ctx.is_slot_user_logged_in(slot_id) {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        let object = ctx
            .resolve_object(key)?
            .filter(|object| object.is_visible_to(logged_in))
            .ok_or(CKR_KEY_HANDLE_INVALID)?;
        if !matches!(object.material, KeyMaterial::SoftwarePrivate(_)) {
            return Err(CKR_KEY_HANDLE_INVALID.into());
        }
        if !object.extractable {
            return Err(CKR_KEY_UNEXTRACTABLE.into());
        }

        let required_len = crate::software_storage::encrypted_private_key_info_len(&object)?;
        output.write_with(required_len, || {
            crate::software_storage::export_encrypted_private_key_info(&object, password.as_ref())
        })
    })
}
