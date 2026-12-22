use super::output::Output;
use crate::*;

const HSMAUTH_P256_PUBLIC_KEY_LENGTH: usize = 65;

ffi_entry_point! {
    pub fn PKCS11RS_HsmAuthPutSymmetricCredential(
        session_handle: CK_SESSION_HANDLE,
        management_password: *const CK_UTF8CHAR,
        management_password_len: CK_ULONG,
        label: *const CK_UTF8CHAR,
        label_len: CK_ULONG,
        enc_key: *const CK_BYTE,
        enc_key_len: CK_ULONG,
        mac_key: *const CK_BYTE,
        mac_key_len: CK_ULONG,
        credential_password: *const CK_UTF8CHAR,
        credential_password_len: CK_ULONG,
        touch_required: CK_BBOOL,
    ) -> CK_RV {
        map(hsmauth_put_symmetric(
            session_handle,
            management_password,
            management_password_len,
            label,
            label_len,
            // SAFETY: The caller keeps enc_key readable for its declared length until this
            // operation returns.
            unsafe { from_raw_parts(enc_key, enc_key_len as usize) },
            // SAFETY: The caller keeps mac_key readable for its declared length until this
            // operation returns.
            unsafe { from_raw_parts(mac_key, mac_key_len as usize) },
            credential_password,
            credential_password_len,
            touch_required,
        ))
    }
}

ffi_entry_point! {
    pub fn PKCS11RS_HsmAuthPutDerivedSymmetricCredential(
        session_handle: CK_SESSION_HANDLE,
        management_password: *const CK_UTF8CHAR,
        management_password_len: CK_ULONG,
        label: *const CK_UTF8CHAR,
        label_len: CK_ULONG,
        derivation_password: *const CK_UTF8CHAR,
        derivation_password_len: CK_ULONG,
        credential_password: *const CK_UTF8CHAR,
        credential_password_len: CK_ULONG,
        touch_required: CK_BBOOL,
    ) -> CK_RV {
        map((|| {
            let derivation_password = hsmauth_utf8(derivation_password, derivation_password_len)?;
            let keys = crate::yubico_password_kdf(derivation_password.as_bytes())?;
            hsmauth_put_symmetric(
                session_handle,
                management_password,
                management_password_len,
                label,
                label_len,
                Ok(&keys[..16]),
                Ok(&keys[16..]),
                credential_password,
                credential_password_len,
                touch_required,
            )
        })())
    }
}

#[allow(clippy::too_many_arguments)]
fn hsmauth_put_symmetric(
    session_handle: CK_SESSION_HANDLE,
    management_password: *const CK_UTF8CHAR,
    management_password_len: CK_ULONG,
    label: *const CK_UTF8CHAR,
    label_len: CK_ULONG,
    enc_key: Result<&[u8], Error>,
    mac_key: Result<&[u8], Error>,
    credential_password: *const CK_UTF8CHAR,
    credential_password_len: CK_ULONG,
    touch_required: CK_BBOOL,
) -> Result<(), Error> {
    let label = hsmauth_utf8(label, label_len)?;
    let enc_key = enc_key?;
    let mac_key = mac_key?;
    if enc_key.len() != 16 || mac_key.len() != 16 {
        return Err(CKR_KEY_SIZE_RANGE.into());
    }
    let credential_password = hsmauth_password(credential_password, credential_password_len)?;
    let touch_required = hsmauth_bool(touch_required)?;
    hsmauth_mutation(
        session_handle,
        management_password,
        management_password_len,
        HsmAuthAdministration::PutSymmetric {
            label,
            keys: hsmauth::SymmetricCredentialKeys {
                enc: enc_key,
                mac: mac_key,
            },
            credential_password: credential_password.as_slice(),
            touch_required,
        },
    )
    .map(|_| ())
}

ffi_entry_point! {
    pub fn PKCS11RS_HsmAuthPutAsymmetricCredential(
        session_handle: CK_SESSION_HANDLE,
        management_password: *const CK_UTF8CHAR,
        management_password_len: CK_ULONG,
        label: *const CK_UTF8CHAR,
        label_len: CK_ULONG,
        private_key: *const CK_BYTE,
        private_key_len: CK_ULONG,
        credential_password: *const CK_UTF8CHAR,
        credential_password_len: CK_ULONG,
        touch_required: CK_BBOOL,
        public_key: CK_BYTE_PTR,
        public_key_len: CK_ULONG_PTR,
    ) -> CK_RV {
        map((|| {
            // SAFETY: The caller keeps private_key readable for its declared length until this
            // operation returns.
            let private_key = unsafe { from_raw_parts(private_key, private_key_len as usize) }?;
            if private_key.len() != 32 {
                return Err(CKR_KEY_SIZE_RANGE.into());
            }
            hsmauth_put_asymmetric(
                session_handle,
                management_password,
                management_password_len,
                label,
                label_len,
                Some(private_key),
                credential_password,
                credential_password_len,
                touch_required,
                public_key,
                public_key_len,
            )
        })())
    }
}

ffi_entry_point! {
    pub fn PKCS11RS_HsmAuthPutDerivedAsymmetricCredential(
        session_handle: CK_SESSION_HANDLE,
        management_password: *const CK_UTF8CHAR,
        management_password_len: CK_ULONG,
        label: *const CK_UTF8CHAR,
        label_len: CK_ULONG,
        derivation_password: *const CK_UTF8CHAR,
        derivation_password_len: CK_ULONG,
        credential_password: *const CK_UTF8CHAR,
        credential_password_len: CK_ULONG,
        touch_required: CK_BBOOL,
        public_key: CK_BYTE_PTR,
        public_key_len: CK_ULONG_PTR,
    ) -> CK_RV {
        map((|| {
            let derivation_password = hsmauth_utf8(derivation_password, derivation_password_len)?;
            let key = crate::yubico_kdf::yubico_password_p256_key(derivation_password.as_bytes())?;
            let private_key = key.serialized().map_err(|_| CKR_FUNCTION_FAILED)?;
            hsmauth_put_asymmetric(
                session_handle,
                management_password,
                management_password_len,
                label,
                label_len,
                Some(&private_key[..]),
                credential_password,
                credential_password_len,
                touch_required,
                public_key,
                public_key_len,
            )
        })())
    }
}

ffi_entry_point! {
    pub fn PKCS11RS_HsmAuthGenerateAsymmetricCredential(
        session_handle: CK_SESSION_HANDLE,
        management_password: *const CK_UTF8CHAR,
        management_password_len: CK_ULONG,
        label: *const CK_UTF8CHAR,
        label_len: CK_ULONG,
        credential_password: *const CK_UTF8CHAR,
        credential_password_len: CK_ULONG,
        touch_required: CK_BBOOL,
        public_key: CK_BYTE_PTR,
        public_key_len: CK_ULONG_PTR,
    ) -> CK_RV {
        map(hsmauth_put_asymmetric(
            session_handle,
            management_password,
            management_password_len,
            label,
            label_len,
            None,
            credential_password,
            credential_password_len,
            touch_required,
            public_key,
            public_key_len,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn hsmauth_put_asymmetric(
    session_handle: CK_SESSION_HANDLE,
    management_password: *const CK_UTF8CHAR,
    management_password_len: CK_ULONG,
    label: *const CK_UTF8CHAR,
    label_len: CK_ULONG,
    private_key: Option<&[u8]>,
    credential_password: *const CK_UTF8CHAR,
    credential_password_len: CK_ULONG,
    touch_required: CK_BBOOL,
    public_key: CK_BYTE_PTR,
    public_key_len: CK_ULONG_PTR,
) -> Result<(), Error> {
    // SAFETY: the caller lends the exclusive length slot and disjoint
    // public-key output of that capacity, or null for a size query.
    let output = unsafe { Output::new(public_key, public_key_len) }?;
    hsmauth_validate_session_handle(session_handle)?;
    output.write_with(HSMAUTH_P256_PUBLIC_KEY_LENGTH, || {
        let label = hsmauth_utf8(label, label_len)?;
        let credential_password = hsmauth_password(credential_password, credential_password_len)?;
        let touch_required = hsmauth_bool(touch_required)?;
        hsmauth_mutation(
            session_handle,
            management_password,
            management_password_len,
            HsmAuthAdministration::PutAsymmetric {
                label,
                private_key,
                credential_password: credential_password.as_slice(),
                touch_required,
            },
        )
    })
}

ffi_entry_point! {
    pub fn PKCS11RS_HsmAuthDeleteCredential(
        session_handle: CK_SESSION_HANDLE,
        management_password: *const CK_UTF8CHAR,
        management_password_len: CK_ULONG,
        label: *const CK_UTF8CHAR,
        label_len: CK_ULONG,
    ) -> CK_RV {
        map((|| {
            let label = hsmauth_utf8(label, label_len)?;
            hsmauth_mutation(
                session_handle,
                management_password,
                management_password_len,
                HsmAuthAdministration::Delete { label },
            ).map(|_| ())
        })())
    }
}

ffi_entry_point! {
    pub fn PKCS11RS_HsmAuthChangeCredentialPassword(
        session_handle: CK_SESSION_HANDLE,
        management_password: *const CK_UTF8CHAR,
        management_password_len: CK_ULONG,
        label: *const CK_UTF8CHAR,
        label_len: CK_ULONG,
        new_credential_password: *const CK_UTF8CHAR,
        new_credential_password_len: CK_ULONG,
    ) -> CK_RV {
        map((|| {
            let label = hsmauth_utf8(label, label_len)?;
            let password = hsmauth_password(new_credential_password, new_credential_password_len)?;
            hsmauth_mutation(
                session_handle,
                management_password,
                management_password_len,
                HsmAuthAdministration::ChangeCredentialPassword {
                    label,
                    new_credential_password: password.as_slice(),
                },
            )
            .map(|_| ())
        })())
    }
}

ffi_entry_point! {
    pub fn PKCS11RS_HsmAuthChangeManagementPassword(
        session_handle: CK_SESSION_HANDLE,
        management_password: *const CK_UTF8CHAR,
        management_password_len: CK_ULONG,
        new_management_password: *const CK_UTF8CHAR,
        new_management_password_len: CK_ULONG,
    ) -> CK_RV {
        map((|| {
            let password = hsmauth_password(new_management_password, new_management_password_len)?;
            hsmauth_mutation(
                session_handle,
                management_password,
                management_password_len,
                HsmAuthAdministration::ChangeManagementKey {
                    new_management_key: password.as_slice(),
                },
            )
            .map(|_| ())
        })())
    }
}

ffi_entry_point! {
    pub fn PKCS11RS_HsmAuthReset(
        session_handle: CK_SESSION_HANDLE,
    ) -> CK_RV {
        map(hsmauth_mutation(session_handle, std::ptr::null(), 0, HsmAuthAdministration::Reset).map(|_| ()))
    }
}

fn hsmauth_mutation(
    session_handle: CK_SESSION_HANDLE,
    management_password: *const CK_UTF8CHAR,
    management_password_len: CK_ULONG,
    operation: HsmAuthAdministration<'_>,
) -> Result<Vec<u8>, Error> {
    with_session_context_mut(session_handle, |ctx| {
        let slot_id = validate_hsmauth_session(ctx, session_handle)?;

        let management_key = if matches!(operation, HsmAuthAdministration::Reset) {
            Zeroizing::new([0; 16])
        } else if management_password.is_null() {
            if management_password_len != 0 {
                return Err(CKR_ARGUMENTS_BAD.into());
            }
            let prompted = ctx.pinentry.request(pinentry::Prompt {
                title: "YubiHSM Auth administration",
                description: "Enter the management password for this operation.",
                label: "Management password:",
            })?;
            hsmauth::password_to_key(prompted.as_slice())?
        } else {
            hsmauth_password(management_password, management_password_len)?
        };
        let result = ctx
            ._get_slot_mut(slot_id)?
            .hsmauth_administration(management_key.as_slice(), operation);
        let value = match result {
            Ok(value) => value,
            Err(error) => {
                ctx.reconcile_login_state(slot_id);
                return Err(error);
            }
        };
        ctx.reconcile_login_state(slot_id);
        if let Err(error) = ctx.refresh_slot_token_objects(slot_id) {
            log!(
                2,
                "YubiHSM Auth object refresh after administration failed: {:?}",
                error
            );
        }
        Ok(value)
    })
}

fn hsmauth_validate_session_handle(session_handle: CK_SESSION_HANDLE) -> Result<(), Error> {
    with_session_context_mut(session_handle, |ctx| {
        validate_hsmauth_session(ctx, session_handle).map(|_| ())
    })
}

fn validate_hsmauth_session(
    ctx: &mut SlotContext,
    session_handle: CK_SESSION_HANDLE,
) -> Result<CK_SLOT_ID, Error> {
    let (slot_id, flags, _) = ctx.session_details(session_handle)?;
    if !ctx.get_slot(slot_id)?.supports_native_hsmauth() {
        return Err(CKR_FUNCTION_NOT_SUPPORTED.into());
    }
    if flags & CKF_RW_SESSION as CK_FLAGS == 0 {
        return Err(CKR_SESSION_READ_ONLY.into());
    }
    Ok(slot_id)
}

fn hsmauth_utf8<'a>(value: *const CK_UTF8CHAR, value_len: CK_ULONG) -> Result<&'a str, Error> {
    // SAFETY: The caller keeps value readable for its declared length until this operation
    // returns.
    std::str::from_utf8(unsafe { from_raw_parts(value, value_len as usize) }?)
        .map_err(|_| CKR_ARGUMENTS_BAD.into())
}

fn hsmauth_password(
    value: *const CK_UTF8CHAR,
    value_len: CK_ULONG,
) -> Result<Zeroizing<[u8; 16]>, Error> {
    let value = hsmauth_utf8(value, value_len)?;
    hsmauth::password_to_key(value.as_bytes())
}

fn hsmauth_bool(value: CK_BBOOL) -> Result<bool, Error> {
    match value {
        value if value == CK_FALSE as CK_BBOOL => Ok(false),
        value if value == CK_TRUE as CK_BBOOL => Ok(true),
        _ => Err(CKR_ARGUMENTS_BAD.into()),
    }
}

/// Native HSM Auth operation bound to an existing PKCS #11 session and object.
/// The token credential is borrowed, never copied or exported.
pub(crate) fn hsmauth_authenticate(
    session: CK_SESSION_HANDLE,
    credential: CK_OBJECT_HANDLE,
    target: &dyn Connector,
    authkey_id: u16,
    password: &[u8],
    trust_prefix: Option<&std::ffi::OsStr>,
) -> Result<YubiHsmSecureSession, Error> {
    with_session_context_mut(session, |ctx| {
        let slot_id = ctx._get_session(session)?.1.slotID();
        if !ctx.get_slot(slot_id)?.supports_native_hsmauth() {
            return Err(CKR_FUNCTION_NOT_SUPPORTED.into());
        }
        let object = ctx
            .resolve_object(credential)?
            .ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        if object.slot_id != Some(slot_id) || !object.token {
            return Err(CKR_KEY_HANDLE_INVALID.into());
        }
        if !matches!(object.material, KeyMaterial::HsmAuthCredential { .. }) {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        }
        // The backend performs native authentication using the credential
        // descriptor represented by this connection-scoped token object.
        ctx.get_slot(slot_id)?.hsmauth_authenticate(
            &object,
            target,
            authkey_id,
            password,
            trust_prefix,
        )
    })
}
