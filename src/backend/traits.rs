use crate::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SoftwareMechanismScope {
    None,
    Composition,
    Full,
}

pub(crate) fn profile_token_object(slot_id: CK_SLOT_ID, profile_id: CK_PROFILE_ID) -> TokenObject {
    let label = match profile_id as u32 {
        CKP_BASELINE_PROVIDER => "PKCS #11 Baseline Provider",
        CKP_EXTENDED_PROVIDER => "PKCS #11 Extended Provider",
        CKP_AUTHENTICATION_TOKEN => "PKCS #11 Authentication Token",
        CKP_PUBLIC_CERTIFICATES_TOKEN => "PKCS #11 Public Certificates Token",
        _ => "PKCS #11 Profile",
    };
    TokenObject {
        slot_id: Some(slot_id),
        unique_id: format!("pkcs11-profile-{profile_id:08x}"),
        class: CKO_PROFILE as CK_OBJECT_CLASS,
        key_type: 0,
        label: label.to_owned(),
        id: Vec::new(),
        token: true,
        private: false,
        encrypt: false,
        decrypt: false,
        sign: false,
        verify: false,
        derive: false,
        wrap: false,
        unwrap: false,
        encapsulate: false,
        decapsulate: false,
        sensitive: false,
        extractable: false,
        always_sensitive: false,
        never_extractable: false,
        local: true,
        key_gen_mechanism: None,
        allowed_mechanisms: None,
        wrap_with_trusted: false,
        policy_templates: crate::KeyPolicyTemplates::default(),
        creator_session: None,
        public_key: None,
        rp_id: None,
        material: KeyMaterial::Profile { profile_id },
    }
}

pub(crate) fn profile_token_objects(
    slot_id: CK_SLOT_ID,
    extended_provider: bool,
    authentication_token: bool,
    public_certificates_token: bool,
) -> Vec<TokenObject> {
    let mut profile_ids = vec![CKP_BASELINE_PROVIDER as CK_PROFILE_ID];
    if extended_provider {
        profile_ids.push(CKP_EXTENDED_PROVIDER as CK_PROFILE_ID);
    }
    if authentication_token {
        profile_ids.push(CKP_AUTHENTICATION_TOKEN as CK_PROFILE_ID);
    }
    if public_certificates_token {
        profile_ids.push(CKP_PUBLIC_CERTIFICATES_TOKEN as CK_PROFILE_ID);
    }
    profile_ids
        .into_iter()
        .map(|profile_id| profile_token_object(slot_id, profile_id))
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotKind {
    #[cfg(any(test, feature = "abi-tests"))]
    Synthetic,
    Software,
    Host,
    YubiHsm,
    Fido2,
    Ccid(CcidApplication),
}

/// Preference for ordinary credentials used to authenticate a YubiHSM client.
/// Lower values are searched first. Native HSM Auth credentials use their
/// dedicated profile path before these ordinary-key tiers.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum ClientAuthSearchTier {
    TokenNativeDerivation,
    HostHardware,
    HardwareCredential,
    Software,
    Unsupported,
}

pub(crate) trait Slot {
    #[cfg(feature = "native-hardware")]
    fn prefer_hid(&mut self, _hid: super::Fido2Slot) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn as_debug(&self) -> &dyn std::fmt::Debug;
    fn device_context(&self) -> Option<Arc<crate::device::DeviceContext>> {
        None
    }
    fn device_operation_kind(&self) -> crate::device::DeviceOperationKind {
        crate::device::DeviceOperationKind::Ccid
    }
    fn kind(&self) -> SlotKind;
    fn client_auth_search_tier(&self) -> ClientAuthSearchTier {
        ClientAuthSearchTier::Unsupported
    }
    /// Describe the credential that authenticated the current token login.
    /// The returned text is diagnostic metadata and must not contain secrets.
    fn authenticated_credential_description(&self) -> Result<String, Error> {
        self.ccid_login_connector()
            .ok_or(CKR_FUNCTION_NOT_SUPPORTED)?
            .authenticated_credential_description()
    }
    fn secure_channel_description(&self) -> Result<&'static str, Error> {
        match self.ccid_login_connector() {
            Some(connector) => Ok(connector
                .secure_channel_protocol()?
                .map_or("none", |protocol| protocol.name())),
            None => Ok("none"),
        }
    }
    fn physical_device_key(&self) -> Option<crate::device::PhysicalDeviceKey> {
        crate::device::DeviceIdentity {
            manufacturer: self.manufacturer().to_owned(),
            product: self.product().to_owned(),
            serial: self.serial().to_owned(),
            hardware_version: None,
            firmware_version: None,
        }
        .physical_key()
    }
    /// Shared storage directory for this applet; None means backend-owned or
    /// unavailable token storage. These names are part of the on-disk format.
    fn shared_storage_namespace(&self) -> Option<&'static str> {
        None
    }
    fn supports_yubihsm_management(&self) -> bool {
        false
    }
    fn supports_security_domain_management(&self) -> bool {
        false
    }
    fn token_mutations_require_login(&self) -> bool {
        false
    }
    fn token_objects_copyable(&self) -> bool {
        true
    }
    fn refresh_objects_after_discovery(&self) -> bool {
        false
    }
    fn import_public_wrap_key(
        &mut self,
        _state: &mut crate::context::SlotState,
        _session: CK_SESSION_HANDLE,
        _object: &TokenObject,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        Err(CKR_TEMPLATE_INCONSISTENT.into())
    }
    fn native_storage_provider(&self) -> Option<&dyn crate::storage::StorageProvider> {
        None
    }
    fn native_storage_objects_are_backend_managed(&self) -> bool {
        false
    }
    /// Shared context reference used only for reference equality, never for
    /// recursively locking the slot during authentication.
    fn set_context_reference(&mut self, context: std::sync::Weak<Mutex<SlotContext>>) {
        if let Some(connector) = self.ccid_login_connector() {
            connector.set_authentication_target(context);
        }
    }
    fn ccid_login_connector(&self) -> Option<Rc<dyn Connector>> {
        None
    }
    fn set_ccid_auth_sources(&self, sources: Arc<crate::auth_slots::AuthSlots>) {
        if let Some(connector) = self.ccid_login_connector() {
            connector.set_authentication_sources(sources);
        }
    }
    /// Handle a native import, or return None for common object creation.
    /// State belongs to this slot and is borrowed separately from the backend.
    fn create_object(
        &mut self,
        _ctx: &mut crate::context::SlotState,
        _session: CK_SESSION_HANDLE,
        _template: &[CK_ATTRIBUTE],
    ) -> Result<Option<CK_OBJECT_HANDLE>, Error> {
        Ok(None)
    }
    /// `id_supplied` distinguishes an explicit empty CKA_ID from native auto-allocation.
    fn store_token_key(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: TokenObject,
        _id_supplied: bool,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        crate::api::native::store_common_token_key_in_slot(self, ctx, session, object)
    }
    fn store_data(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: TokenObject,
        _id_supplied: bool,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        crate::api::native::store_common_data_in_slot(self, ctx, session, object)
    }
    fn generate_key(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        template: &[CK_ATTRIBUTE],
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        crate::api::native::generate_software_token_key_in_slot(
            self, ctx, session, mechanism, template,
        )
    }
    fn generate_key_pair(
        &mut self,
        _ctx: &mut crate::context::SlotState,
        _session: CK_SESSION_HANDLE,
        _mechanism: &CK_MECHANISM,
        _public: &[CK_ATTRIBUTE],
        _private: &[CK_ATTRIBUTE],
    ) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn name(&self) -> String;
    fn manufacturer(&self) -> &str;
    fn product(&self) -> &str;
    fn serial(&self) -> &str;
    fn major(&self) -> u8;
    fn minor(&self) -> u8;
    fn hardware_major(&self) -> u8 {
        1
    }
    fn hardware_minor(&self) -> u8 {
        0
    }
    fn is_present(&self) -> bool;
    fn open_session(&mut self, slotID: CK_SLOT_ID, flags: CK_FLAGS) -> Box<dyn BackendSession>;
    /// Authorize the user through this backend. `Some(&[])` is an explicitly
    /// empty PIN; `None` requests the backend's protected or prompted path.
    fn login(&mut self, pin: Option<&[u8]>, pinentry: &pinentry::Pinentry) -> Result<(), Error>;
    #[cfg(all(test, not(feature = "abi-tests")))]
    fn hsmauth_provisioning_connector(&self) -> Option<Rc<dyn Connector>> {
        None
    }
    #[cfg(all(test, not(feature = "abi-tests")))]
    fn security_domain_provisioning_connector(&self) -> Option<Rc<dyn Connector>> {
        None
    }
    #[cfg(all(test, not(feature = "abi-tests")))]
    fn yubihsm_provisioning_connector(&self) -> Option<Rc<dyn Connector>> {
        None
    }
    #[cfg(all(test, not(feature = "abi-tests")))]
    fn create_fido2_test_credential(
        &mut self,
        _pin: &[u8],
    ) -> Result<crate::ctap::VerifiedMakeCredential, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    #[cfg(all(test, not(feature = "abi-tests")))]
    fn create_fido2_preview_sign_test_registration(
        &mut self,
        _pin: &[u8],
    ) -> Result<crate::preview_sign::PreviewSignRegistration, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    #[cfg(all(test, not(feature = "abi-tests")))]
    fn delete_fido2_test_credential(
        &mut self,
        _pin: &[u8],
        _credential_id: &[u8],
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn fido_preview_sign_registration(
        &mut self,
    ) -> Result<crate::preview_sign::PreviewSignRegistration, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn fido_preview_sign(
        &mut self,
        _authorization: &crate::ctap::CredentialAuthorization,
        _registration: &crate::preview_sign::PreviewSignRegistration,
        _to_be_signed: &[u8],
        _additional_args_cbor: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn fido_delete_preview_credential(
        &mut self,
        _registration: &crate::preview_sign::PreviewSignRegistration,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn oath_calculate(
        &mut self,
        _credential: &crate::oath::Credential,
        _time: Option<u64>,
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn oath_delete(&mut self, _name: &[u8]) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn fido_get_assertion(
        &mut self,
        _authorization: &crate::ctap::CredentialAuthorization,
        _rp_id: &str,
        _credential_id: &[u8],
        _client_data_hash: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn login_user(
        &mut self,
        _slot_id: CK_SLOT_ID,
        username: &[u8],
        _pin: Option<&[u8]>,
        _pinentry: &pinentry::Pinentry,
        _token_objects: &[TokenObject],
    ) -> Result<(), Error> {
        if !self.supports_login_user() {
            return Err(CKR_FUNCTION_NOT_SUPPORTED.into());
        }
        if let Some(connector) = self.ccid_login_connector() {
            connector.prepare_secure_channel_login(username)?;
            let result = self.login(_pin, _pinentry);
            connector.finish_secure_channel_login(result.is_ok());
            return result;
        }
        if !username.is_empty() {
            return Err(CKR_ARGUMENTS_BAD.into());
        }
        self.login(_pin, _pinentry)
    }
    fn login_user_uses_token_objects(&self, _username: &[u8]) -> bool {
        false
    }
    fn supports_login_user(&self) -> bool {
        false
    }
    fn login_so(
        &mut self,
        _pin: Option<&[u8]>,
        _pinentry: &pinentry::Pinentry,
    ) -> Result<(), Error> {
        Err(CKR_USER_TYPE_INVALID.into())
    }
    fn set_pin(&mut self, _old_pin: &[u8], _new_pin: &[u8]) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn set_so_pin(&mut self, _old_pin: &[u8], _new_pin: &[u8]) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn init_user_pin(&mut self, _new_pin: &[u8]) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn init_token(&mut self, _so_pin: &[u8], _label: [CK_UTF8CHAR; 32]) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn login_context_specific(
        &mut self,
        _pin: &[u8],
        _extended: bool,
        _rp_id: Option<&str>,
    ) -> Result<Option<crate::ctap::CredentialAuthorization>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    // Authentication lifecycle methods intentionally have no defaults. Every
    // backend must state how role logout, role mirroring, and cleanup work.
    fn logout(&mut self) -> Result<(), Error>;
    fn logout_role(&mut self, role: LoginRole) -> Result<(), Error>;
    fn set_login_role(&self, role: Option<LoginRole>) -> Result<(), Error>;
    fn init_slot(&mut self) -> Result<(), Error>;
    fn get_slot_info(&self, info: &mut CK_SLOT_INFO) -> Result<(), Error>;
    fn get_token_info(&self, info: &mut CK_TOKEN_INFO) -> Result<(), Error>;
    fn refresh(&self) -> Result<(), Error> {
        Ok(())
    }
    fn set_discovery_error(&self, _error: &Error) {}
    fn clear_discovery_error(&self) {}
    fn clear_session(&mut self);
    fn clear_lost_login(&mut self) {
        self.clear_session();
    }
    fn hsmauth_authenticate(
        &self,
        _credential: &TokenObject,
        _target: &dyn Connector,
        _authkey_id: u16,
        _password: &[u8],
        _trust_prefix: Option<&std::ffi::OsStr>,
    ) -> Result<YubiHsmSecureSession, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn supports_extended_provider_profile(&self) -> bool {
        // The 3.1/3.2 prose requires C_LoginUser even though the mandatory
        // XML case only exercises C_Login. Check the merged slot capabilities
        // used by that case, including software session-object operations.
        if !self.supports_login_user() {
            return false;
        }
        let mechanisms = self.mechanisms();
        [
            (CKM_SHA512, CKF_DIGEST),
            (CKM_RSA_PKCS_KEY_PAIR_GEN, CKF_GENERATE_KEY_PAIR),
            (
                CKM_RSA_PKCS,
                CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY | CKF_WRAP | CKF_UNWRAP,
            ),
        ]
        .into_iter()
        .all(|(kind, flags)| {
            mechanisms.iter().any(|mechanism| {
                mechanism.type_ == kind as CK_MECHANISM_TYPE
                    && mechanism.flags & flags as CK_FLAGS == flags as CK_FLAGS
            })
        })
    }
    fn supports_authentication_token_profile(&self) -> bool {
        self.supports_login_user()
            && self.mechanisms().iter().any(|mechanism| {
                mechanism.type_ == CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE
                    && mechanism.flags & CKF_SIGN as CK_FLAGS != 0
                    && mechanism.min_key_size <= 2048
                    && mechanism.max_key_size >= 2048
            })
    }
    fn supports_public_certificates_token_profile(&self, _slot_id: CK_SLOT_ID) -> bool {
        false
    }
    /// Installed backing storage enables public certificate provisioning on
    /// applets without native certificate storage. This is not an inventory check.
    fn set_public_certificate_storage_enabled(&mut self, _enabled: bool) {}
    fn supports_protected_authentication_path(&self, _pinentry: &pinentry::Pinentry) -> bool {
        false
    }
    fn supports_native_hsmauth(&self) -> bool {
        false
    }
    fn profile_objects(&self, slot_id: CK_SLOT_ID) -> Vec<TokenObject> {
        profile_token_objects(
            slot_id,
            self.supports_extended_provider_profile(),
            self.supports_authentication_token_profile(),
            self.supports_public_certificates_token_profile(slot_id),
        )
    }
    fn backend_token_objects(&self, _slot_id: CK_SLOT_ID) -> Result<Vec<TokenObject>, Error> {
        Ok(Vec::new())
    }
    fn refresh_token_objects_before_find(&self) -> bool {
        false
    }
    fn refresh_token_objects_after_login(&self) -> bool {
        false
    }
    fn refresh_token_objects_after_logout(&self) -> bool {
        false
    }
    fn token_objects(&self, slot_id: CK_SLOT_ID) -> Result<Vec<TokenObject>, Error> {
        let mut objects = self.profile_objects(slot_id);
        objects.extend(self.backend_token_objects(slot_id)?);
        Ok(objects)
    }
    /// Refresh the inventory used by subsequent object reads and searches.
    fn refresh_token_objects(&self, slot_id: CK_SLOT_ID) -> Result<Vec<TokenObject>, Error> {
        self.token_objects(slot_id)
    }
    fn invalidate_token_objects(&self) {}
    #[allow(dead_code)]
    fn backend_token_object(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<Option<TokenObject>, Error> {
        Ok(self
            .backend_token_objects(slot_id)?
            .into_iter()
            .find(|object| object.token && object.unique_id == unique_id))
    }
    #[allow(dead_code)]
    fn token_object(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<Option<TokenObject>, Error> {
        if let Some(object) = self
            .profile_objects(slot_id)
            .into_iter()
            .find(|object| object.unique_id == unique_id)
        {
            return Ok(Some(object));
        }
        self.backend_token_object(slot_id, unique_id)
    }
    fn session_objects(&self, _slot_id: CK_SLOT_ID) -> Result<Vec<TokenObject>, Error> {
        Ok(Vec::new())
    }
    fn backend_mechanisms(&self) -> Vec<MechanismDetails> {
        Vec::new()
    }
    fn supports_public_projection(&self) -> bool {
        true
    }
    fn stores_software_token_keys(&self) -> bool {
        false
    }
    fn store_software_private_object(
        &mut self,
        _slot_id: CK_SLOT_ID,
        _object: &TokenObject,
    ) -> Result<TokenObject, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn destroy_software_private_object(&mut self, _unique_id: &str) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    /// Whether the common object layer may import arbitrary software
    /// private/secret session keys. Native token-key imports are independent.
    fn supports_software_keys(&self) -> bool {
        false
    }
    /// How much of the host software provider belongs in this slot's public
    /// mechanism surface.
    fn software_mechanism_scope(&self) -> SoftwareMechanismScope {
        SoftwareMechanismScope::Composition
    }
    /// Select host software mechanisms independently of native capabilities.
    fn software_mechanism_enabled(&self, _mechanism: CK_MECHANISM_TYPE) -> bool {
        true
    }
    /// Native backends can restrict operations for their own key material.
    fn key_mechanism_operations(
        &self,
        key: &TokenObject,
        mechanism: CK_MECHANISM_TYPE,
    ) -> CK_FLAGS {
        crate::key_mechanisms::operations(key, mechanism)
    }
    fn allowed_key_mechanisms(&self, key: &TokenObject) -> Vec<CK_MECHANISM_TYPE> {
        crate::key_mechanisms::allowed(self, key)
    }
    fn mechanisms(&self) -> std::borrow::Cow<'_, [MechanismDetails]> {
        std::borrow::Cow::Owned(self.build_mechanisms())
    }
    fn build_mechanisms(&self) -> Vec<MechanismDetails> {
        let mut mechanisms = self.backend_mechanisms();
        let scope = self.software_mechanism_scope();
        if scope == SoftwareMechanismScope::None {
            return mechanisms;
        }

        let mut software_mechanisms = Vec::new();
        match scope {
            SoftwareMechanismScope::None => {}
            SoftwareMechanismScope::Full => {
                software_mechanisms.extend(software_private_mechanisms());
                software_mechanisms.extend(software_secret_mechanisms());
                software_mechanisms.extend(software_public_mechanisms());
                software_mechanisms.extend(SOFTWARE_DIGEST_MECHANISMS);
            }
            SoftwareMechanismScope::Composition => {
                // Standalone digests neither consume nor create key material,
                // so they are safe common operations on every cryptographic
                // slot. They remain software mechanisms unless a backend
                // advertises and merges a native implementation.
                software_mechanisms.extend(SOFTWARE_DIGEST_MECHANISMS);

                // These mechanisms are provider-side framing around a native
                // private-key primitive. The private operation still terminates
                // in the backend, so they belong to that backend's slot.
                let private = software_private_mechanisms();
                let public = software_public_mechanisms();
                let mut add_composites =
                    |base: CK_MECHANISM_TYPE, candidates: &[CK_MECHANISM_TYPE]| {
                        let Some(native) =
                            mechanisms.iter().find(|mechanism| mechanism.type_ == base)
                        else {
                            return;
                        };
                        if native.flags & CKF_SIGN as CK_FLAGS == 0 {
                            return;
                        }
                        for type_ in candidates {
                            if let Some(mut detail) = private
                                .iter()
                                .find(|mechanism| mechanism.type_ == *type_)
                                .cloned()
                            {
                                detail.min_key_size = native.min_key_size;
                                detail.max_key_size = native.max_key_size;
                                detail.flags = (detail.flags & CKF_SIGN as CK_FLAGS)
                                    | (native.flags & CKF_HW as CK_FLAGS);
                                software_mechanisms.push(detail);
                            }
                            if let Some(mut detail) = public
                                .iter()
                                .find(|mechanism| mechanism.type_ == *type_)
                                .cloned()
                            {
                                detail.min_key_size = native.min_key_size;
                                detail.max_key_size = native.max_key_size;
                                detail.flags = (detail.flags & CKF_VERIFY as CK_FLAGS)
                                    | (native.flags & CKF_HW as CK_FLAGS);
                                software_mechanisms.push(detail);
                            }
                        }
                    };
                add_composites(
                    CKM_RSA_PKCS as CK_MECHANISM_TYPE,
                    &HASHED_RSA_PKCS_MECHANISMS,
                );
                add_composites(
                    CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
                    &HASHED_RSA_PSS_MECHANISMS,
                );
                add_composites(CKM_ECDSA as CK_MECHANISM_TYPE, &HASHED_ECDSA_MECHANISMS);

                // Literal-prefix ECDH is the middle YubiHSM-auth source path:
                // the backend performs the private ECDH operation while the
                // provider frames the prefix and KDF inputs.
                if let Some(native) = mechanisms.iter().find(|mechanism| {
                    mechanism.type_ == CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE
                        && mechanism.flags & CKF_DERIVE as CK_FLAGS != 0
                }) {
                    if let Some(mut prefixed) = private
                        .iter()
                        .find(|mechanism| mechanism.type_ == CKM_PKCS11RS_PREFIXED_ECDH_DERIVE)
                        .cloned()
                    {
                        prefixed.min_key_size = native.min_key_size;
                        prefixed.max_key_size = native.max_key_size;
                        prefixed.flags |= native.flags & CKF_HW as CK_FLAGS;
                        software_mechanisms.push(prefixed);
                    }
                    // YubiHSM-auth always needs a one-use P-256 client key.
                    // Device slots with native key generation already expose
                    // it; host ECDH slots use this deliberately scoped software
                    // generation path.
                    if !mechanisms.iter().any(|mechanism| {
                        mechanism.type_ == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                    }) && native.min_key_size <= 256
                        && native.max_key_size >= 256
                        && let Some(mut generation) = private
                            .iter()
                            .find(|mechanism| {
                                mechanism.type_ == CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                            })
                            .cloned()
                    {
                        generation.min_key_size = 256;
                        generation.max_key_size = 256;
                        software_mechanisms.push(generation);
                    }
                }

                // Public operations complement a private operation already
                // exposed by the backend. They never introduce an unrelated
                // algorithm or widen the backend's key-size range.
                for mut software in public {
                    if software.type_ == CKM_PKCS11RS_PROJECT_PUBLIC_KEY {
                        if self.supports_public_projection() {
                            software_mechanisms.push(software);
                        }
                        continue;
                    }
                    let Some(native) = mechanisms
                        .iter()
                        .find(|mechanism| mechanism.type_ == software.type_)
                    else {
                        continue;
                    };
                    let mut operations = 0;
                    if native.flags & CKF_SIGN as CK_FLAGS != 0 {
                        operations |= software.flags & CKF_VERIFY as CK_FLAGS;
                    }
                    if native.flags & CKF_DECRYPT as CK_FLAGS != 0 {
                        operations |= software.flags & CKF_ENCRYPT as CK_FLAGS;
                    }
                    if native.flags & CKF_DECAPSULATE as CK_FLAGS != 0 {
                        operations |= software.flags & CKF_ENCAPSULATE as CK_FLAGS;
                    }
                    if operations != 0 {
                        let operation_flags = (CKF_ENCRYPT
                            | CKF_DECRYPT
                            | CKF_SIGN
                            | CKF_VERIFY
                            | CKF_ENCAPSULATE
                            | CKF_DECAPSULATE)
                            as CK_FLAGS;
                        software.flags = operations | (software.flags & !operation_flags);
                        software.min_key_size = native.min_key_size;
                        software.max_key_size = native.max_key_size;
                        software_mechanisms.push(software);
                    }
                }

                // ECDH, KEM decapsulation and native KDFs can deliberately
                // publish a host-held session secret. Expose operations that
                // consume or further derive such a key, but not independent
                // software key generation, password derivation, or asymmetric
                // private-key operations.
                let produces_session_secret = mechanisms.iter().any(|mechanism| {
                    mechanism.type_ != CKM_PKCS11RS_PROJECT_PUBLIC_KEY
                        && mechanism.type_ != CKM_PKCS11RS_PREVIEW_SIGN_DERIVE
                        && mechanism.flags & (CKF_DERIVE | CKF_DECAPSULATE | CKF_UNWRAP) as CK_FLAGS
                            != 0
                });
                if produces_session_secret {
                    software_mechanisms.extend(software_secret_mechanisms().into_iter().filter(
                        |mechanism| {
                            mechanism.flags & CKF_GENERATE as CK_FLAGS == 0
                                && !matches!(
                                    mechanism.type_,
                                    x if x == CKM_RSA_PKCS as CK_MECHANISM_TYPE
                                        || x == CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE
                                        || x == CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE
                                )
                        },
                    ));
                }
            }
        }

        for software in software_mechanisms.into_iter().filter(|mechanism| {
            self.software_mechanism_enabled(mechanism.type_)
                && (mechanism.type_ != CKM_PKCS11RS_PROJECT_PUBLIC_KEY
                    || self.supports_public_projection())
        }) {
            if let Some(existing) = mechanisms
                .iter_mut()
                .find(|mechanism| mechanism.type_ == software.type_)
            {
                // This is the slot's combined envelope. CKF_HW remains the
                // backend's indication; it cannot qualify individual sizes or
                // operation flags. Token requests still obey backend limits.
                existing.min_key_size = existing.min_key_size.min(software.min_key_size);
                existing.max_key_size = existing.max_key_size.max(software.max_key_size);
                existing.flags |= software.flags;
            } else {
                mechanisms.push(software);
            }
        }
        mechanisms
    }
    fn yubihsm_read_opaque(&self, _id: u16) -> Result<Vec<u8>, Error> {
        Err(CKR_USER_NOT_LOGGED_IN.into())
    }
    fn yubihsm_read_object(&self, id: u16, object_type: u8) -> Result<Vec<u8>, Error> {
        if object_type == crate::YUBIHSM_OPAQUE {
            self.yubihsm_read_opaque(id)
        } else {
            Err(CKR_ATTRIBUTE_TYPE_INVALID.into())
        }
    }
    #[cfg(test)]
    fn yubihsm_forget_object(&self, _id: u16, _object_type: u8) -> Result<(), Error> {
        Ok(())
    }
    #[cfg(test)]
    fn yubihsm_owned_metadata_objects(
        &self,
        _id: u16,
        _object_type: u8,
    ) -> Result<Vec<(u16, u8)>, Error> {
        Ok(Vec::new())
    }
    fn yubihsm_set_attributes(
        &self,
        _slot_id: CK_SLOT_ID,
        _unique_id: &str,
        _id: Option<&[u8]>,
        _label: Option<&str>,
        _policy: Option<&TokenObject>,
    ) -> Result<(), Error> {
        Err(CKR_ATTRIBUTE_READ_ONLY.into())
    }
    fn yubihsm_persist_public_projection(
        &self,
        _slot_id: CK_SLOT_ID,
        _base_unique_id: &str,
        _projection: &TokenObject,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn yubihsm_destroy_public_projection(
        &self,
        _slot_id: CK_SLOT_ID,
        _unique_id: &str,
    ) -> Result<(), Error> {
        Err(CKR_ACTION_PROHIBITED.into())
    }
    fn yubihsm_destroy_native_object(
        &self,
        _slot_id: CK_SLOT_ID,
        _unique_id: &str,
    ) -> Result<Option<String>, Error> {
        Err(CKR_ACTION_PROHIBITED.into())
    }
    /// Roll back a newly allocated native object which has not been returned
    /// to the caller, including any companion created while publishing it.
    fn yubihsm_rollback_created_object(&self, _id: u16, _object_type: u8) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn hsmauth_administration(
        &mut self,
        _management_key: &[u8],
        _operation: HsmAuthAdministration<'_>,
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn openpgp_generate_key_pair(
        &mut self,
        _key_ref: OpenPgpKeyRef,
        _algorithm: OpenPgpAlgorithm,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn openpgp_import_private_key(
        &mut self,
        _key_ref: OpenPgpKeyRef,
        _algorithm: OpenPgpAlgorithm,
        _material: &KeyMaterial,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn openpgp_set_touch_policy(
        &mut self,
        _key_ref: OpenPgpKeyRef,
        _policy: u8,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn piv_generate_key_pair(
        &mut self,
        _slot: piv::Slot,
        _algorithm: piv::Algorithm,
        _pin_policy: u8,
        _touch_policy: u8,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn piv_import_private_key(
        &mut self,
        _slot: piv::Slot,
        _key: &piv::PrivateKeyImport,
        _pin_policy: u8,
        _touch_policy: u8,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn piv_import_certificate(
        &mut self,
        _slot: piv::Slot,
        _certificate: &[u8],
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn piv_delete_key(&mut self, _slot: piv::Slot) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn piv_delete_certificate(&mut self, _slot: piv::Slot) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn piv_write_data(&mut self, _object_id: u32, _value: &[u8]) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn piv_delete_data(&mut self, _object_id: u32) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    // These predicates intentionally have no defaults so a new backend cannot
    // silently inherit the wrong token-wide or backend-session semantics.
    fn login_is_active(&self) -> bool;

    fn backend_session_is_active(&self) -> bool;

    fn ensure_backend_read_session(&self) -> Result<(), Error> {
        Ok(())
    }

    fn flags(&self) -> CK_FLAGS {
        if self.is_present() {
            (CKF_HW_SLOT | CKF_REMOVABLE_DEVICE | CKF_TOKEN_PRESENT) as CK_FLAGS
        } else {
            (CKF_HW_SLOT | CKF_REMOVABLE_DEVICE) as CK_FLAGS
        }
    }

    fn label(&self) -> String {
        format!("{} #{}", self.model(), self.serial())
    }

    fn model(&self) -> &str {
        self.product()
    }

    fn format_slot_info(&self, info: &mut CK_SLOT_INFO) {
        info.firmwareVersion.major = 1;
        info.firmwareVersion.minor = 0;
        info.hardwareVersion.major = self.hardware_major();
        info.hardwareVersion.minor = self.hardware_minor();
        str_pad(&self.name(), &mut info.slotDescription);
        str_pad(self.manufacturer(), &mut info.manufacturerID);
        info.flags = self.flags();
    }

    fn format_token_info(&self, info: &mut CK_TOKEN_INFO) {
        str_pad(&self.label(), &mut info.label);
        str_pad(self.manufacturer(), &mut info.manufacturerID);
        str_pad(self.model(), &mut info.model);
        str_pad(self.serial(), &mut info.serialNumber);
        info.flags =
            (CKF_RNG | CKF_LOGIN_REQUIRED | CKF_USER_PIN_INITIALIZED | CKF_TOKEN_INITIALIZED)
                as CK_FLAGS;
        info.ulMaxSessionCount = 0;
        info.ulSessionCount = 0;
        info.ulMaxRwSessionCount = 0;
        info.ulRwSessionCount = 0;
        info.ulMaxPinLen = 8;
        info.ulMinPinLen = 6;
        info.ulTotalPublicMemory = CK_UNAVAILABLE_INFORMATION as CK_ULONG;
        info.ulFreePublicMemory = CK_UNAVAILABLE_INFORMATION as CK_ULONG;
        info.ulTotalPrivateMemory = CK_UNAVAILABLE_INFORMATION as CK_ULONG;
        info.ulFreePrivateMemory = CK_UNAVAILABLE_INFORMATION as CK_ULONG;
        info.hardwareVersion.major = self.hardware_major();
        info.hardwareVersion.minor = self.hardware_minor();
        info.firmwareVersion.major = self.major();
        info.firmwareVersion.minor = self.minor();
        info.utcTime.fill(0);
    }
}

pub(crate) fn apply_device_versions(
    info: &mut CK_SLOT_INFO,
    identity: &crate::device::DeviceIdentity,
) {
    if let Some((major, minor)) = identity.hardware_version {
        info.hardwareVersion.major = major;
        info.hardwareVersion.minor = minor;
    }
    if let Some((major, minor, patch)) = identity.firmware_version {
        info.firmwareVersion.major = major;
        info.firmwareVersion.minor = minor.saturating_mul(10) + patch;
    }
}

impl std::fmt::Debug for dyn Slot + '_ {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        self.as_debug().fmt(fmt)
    }
}

pub(crate) trait BackendSession {
    fn as_debug(&self) -> &dyn std::fmt::Debug;
    fn slotID(&self) -> CK_SLOT_ID;
    fn flags(&self) -> CK_FLAGS;
    #[allow(dead_code)]
    fn get_session_info(&self) -> Result<(), Error>;
    fn generate_random(&self, output: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(output).map_err(|_| Error::from(CKR_RANDOM_NO_RNG))
    }
    fn piv_sign(
        &self,
        _slot: piv::Slot,
        _algorithm: piv::Algorithm,
        _input: piv::SignInput<'_>,
        _pin_policy: u8,
        _ml_dsa: Option<&PqcSignatureParameters>,
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn piv_decipher(
        &self,
        _slot: piv::Slot,
        _algorithm: piv::Algorithm,
        _input: &[u8],
        _pin_policy: u8,
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn piv_decapsulate(
        &self,
        _slot: piv::Slot,
        _algorithm: piv::Algorithm,
        _ciphertext: &[u8],
        _pin_policy: u8,
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn openpgp_sign(
        &self,
        _key_ref: OpenPgpKeyRef,
        _input: &[u8],
        _pin_policy: u8,
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn openpgp_decipher(&self, _input: &[u8], _raw: bool) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn openpgp_derive(
        &self,
        _key_ref: OpenPgpKeyRef,
        _algorithm: OpenPgpAlgorithm,
        _public_key: &[u8],
        _pin_policy: u8,
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn yubihsm_command(&self, _command: &YubiHsmCommand) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn supports_native_session_objects(&self) -> bool {
        false
    }
    fn yubihsm_device_public_key(&self) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn security_domain_put_scp03_key_set(
        &self,
        _new_kvn: u8,
        _replace_kvn: u8,
        _keys: &Scp03ProvisioningKeys<'_>,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn security_domain_delete_scp03_key_set(
        &self,
        _kvn: u8,
        _delete_last: bool,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn security_domain_scp11_administration(
        &self,
        _operation: &Scp11Administration,
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }
}

pub(crate) fn session_state(flags: CK_FLAGS, role: Option<LoginRole>) -> CK_STATE {
    match (flags & CKF_RW_SESSION as CK_FLAGS != 0, role) {
        (_, Some(LoginRole::So)) => CKS_RW_SO_FUNCTIONS as CK_STATE,
        (false, Some(LoginRole::User)) => CKS_RO_USER_FUNCTIONS as CK_STATE,
        (true, Some(LoginRole::User)) => CKS_RW_USER_FUNCTIONS as CK_STATE,
        (false, None) => CKS_RO_PUBLIC_SESSION as CK_STATE,
        (true, None) => CKS_RW_PUBLIC_SESSION as CK_STATE,
    }
}

impl std::fmt::Debug for dyn BackendSession + '_ {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        self.as_debug().fmt(fmt)
    }
}
