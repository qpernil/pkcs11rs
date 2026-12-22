use super::*;

impl Slot for YubiHsmSlot {
    fn supports_yubihsm_management(&self) -> bool {
        true
    }
    fn token_mutations_require_login(&self) -> bool {
        true
    }
    fn token_objects_copyable(&self) -> bool {
        false
    }
    fn refresh_objects_after_discovery(&self) -> bool {
        true
    }
    fn import_public_wrap_key(
        &mut self,
        state: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: &TokenObject,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        let (slot_id, _, _) = state.session_details(self, session)?;
        crate::api::native::import_yubihsm_token_object_in_slot(
            self, state, session, slot_id, object,
        )
    }

    fn set_context_reference(&mut self, context: std::sync::Weak<Mutex<SlotContext>>) {
        self.context_reference = context;
    }

    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn store_token_key(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: TokenObject,
        id_supplied: bool,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        crate::api::native::store_yubihsm_token_key_in_slot(self, ctx, session, object, id_supplied)
    }
    fn store_data(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: TokenObject,
        id_supplied: bool,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        crate::api::native::store_yubihsm_data_in_slot(self, ctx, session, object, id_supplied)
    }
    fn generate_key(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        template: &[CK_ATTRIBUTE],
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        crate::api::native::generate_yubihsm_token_key_in_slot(
            self, ctx, session, mechanism, template,
        )
    }
    fn generate_key_pair(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        public: &[CK_ATTRIBUTE],
        private: &[CK_ATTRIBUTE],
    ) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), Error> {
        crate::api::native::generate_yubihsm_token_pair_in_slot(
            self, ctx, session, mechanism, public, private,
        )
    }
    fn kind(&self) -> SlotKind {
        SlotKind::YubiHsm
    }
    fn client_auth_search_tier(&self) -> ClientAuthSearchTier {
        if yubihsm_has_virtual_extensions(&self.algorithms) {
            ClientAuthSearchTier::TokenNativeDerivation
        } else {
            ClientAuthSearchTier::HardwareCredential
        }
    }
    fn authenticated_credential_description(&self) -> Result<String, Error> {
        match &*self
            .session
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
        {
            YubiHsmSessionState::Active {
                session,
                role: YubiHsmSessionRole::User,
                credential_description: Some(description),
                ..
            } if session.is_valid() => Ok(description.clone()),
            _ => Err(CKR_USER_NOT_LOGGED_IN.into()),
        }
    }
    fn secure_channel_description(&self) -> Result<&'static str, Error> {
        let state = self.session.try_borrow().map_err(|_| CKR_CANT_LOCK)?;
        Ok(match &*state {
            YubiHsmSessionState::Active { session, .. } if session.is_valid() => {
                session.protocol_name()
            }
            _ => "none",
        })
    }
    fn native_storage_provider(&self) -> Option<&dyn StorageProvider> {
        Some(self)
    }
    fn name(&self) -> String {
        self.connector.name()
    }
    fn manufacturer(&self) -> &str {
        self.connector.manufacturer()
    }
    fn product(&self) -> &str {
        "YubiHSM"
    }
    fn model(&self) -> &str {
        &self.model
    }
    fn label(&self) -> String {
        format!("{} #{}", self.product(), self.serial())
    }
    fn serial(&self) -> &str {
        &self.serial
    }
    fn major(&self) -> u8 {
        self.connector.major()
    }
    fn minor(&self) -> u8 {
        self.connector.minor()
    }
    fn hardware_major(&self) -> u8 {
        self.connector
            .hardware_version()
            .map(|(major, _)| major)
            .unwrap_or(1)
    }
    fn hardware_minor(&self) -> u8 {
        self.connector
            .hardware_version()
            .map(|(_, minor)| minor)
            .unwrap_or(0)
    }
    fn is_present(&self) -> bool {
        self.connector.is_present()
    }
    fn refresh(&self) -> Result<(), Error> {
        self.connector.refresh()
    }
    fn open_session(&mut self, slotID: CK_SLOT_ID, flags: CK_FLAGS) -> Box<dyn BackendSession> {
        Box::new(YubiHsmSession {
            slotID,
            flags,
            connector: self.connector.clone(),
            session: self.session.clone(),
        })
    }
    #[cfg(all(test, not(feature = "abi-tests")))]
    fn yubihsm_provisioning_connector(&self) -> Option<Rc<dyn Connector>> {
        Some(self.connector.clone())
    }
    fn login(&mut self, pin: Option<&[u8]>, pinentry: &pinentry::Pinentry) -> Result<(), Error> {
        let pin = pin.ok_or(CKR_ARGUMENTS_BAD)?;
        let (username, password) = split_yubihsm_login(pin)?;
        let selected = self.select_explicit_login(expand_packed_yubihsm_login(username)?)?;
        if let Some(password) = password {
            return self.login_selected(selected, Some(password), pinentry);
        }
        self.login_selected(selected, None, pinentry)
    }
    fn login_user(
        &mut self,
        slot_id: CK_SLOT_ID,
        username: &[u8],
        password: Option<&[u8]>,
        pinentry: &pinentry::Pinentry,
        token_objects: &[TokenObject],
    ) -> Result<(), Error> {
        let login = parse_yubihsm_login_username(username)?;
        if !login.is_wildcard_target() {
            let selected = self.select_explicit_login(login)?;
            return self.login_selected(selected, password, pinentry);
        }
        if !self.public_discovery_available(slot_id) {
            return Err(CKR_USER_TYPE_INVALID.into());
        }
        match self.resolve_hsmauth_wildcard(slot_id, &login, token_objects) {
            Ok((provider, authkey_id)) => {
                return self.login_selected(
                    SelectedClientAuth::Native {
                        provider,
                        authkey_id,
                    },
                    password,
                    pinentry,
                );
            }
            Err(Error::Generic(rv)) if rv == CKR_USER_TYPE_INVALID as CK_RV => {}
            Err(error) => return Err(error),
        }
        let _ = self.close_active_session("pre-login");
        self.clear_cached_private_objects()?;
        let authenticated = self.authenticate_ordinary_wildcard(slot_id, &login, token_objects)?;
        self.install_authenticated_login(authenticated)
    }
    fn login_user_uses_token_objects(&self, username: &[u8]) -> bool {
        parse_yubihsm_login_username(username).is_ok_and(|selector| selector.is_wildcard_target())
    }
    fn supports_public_certificates_token_profile(&self, _slot_id: CK_SLOT_ID) -> bool {
        self.public_discovery_config.is_some()
    }
    fn supports_login_user(&self) -> bool {
        true
    }
    fn logout(&mut self) -> Result<(), Error> {
        if !self.has_session_role(YubiHsmSessionRole::User) {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        let close_result = self.close_active_session("user");
        let clear_result = self.clear_cached_private_objects();
        close_result.and(clear_result)
    }
    fn logout_role(&mut self, _role: LoginRole) -> Result<(), Error> {
        self.logout()
    }
    fn set_login_role(&self, _role: Option<LoginRole>) -> Result<(), Error> {
        Ok(())
    }
    fn init_slot(&mut self) -> Result<(), Error> {
        let _ = self.close_active_session("slot initialization");
        if let Ok(mut state) = self.object_cache.try_borrow_mut() {
            *state = YubiHsmObjectCache {
                connection_epoch: self.connector.connection_epoch(),
                ..YubiHsmObjectCache::default()
            };
        }
        self.object_metadata.try_borrow_mut()?.clear();
        self.object_generations.try_borrow_mut()?.clear();
        self.attestation_cache.try_borrow_mut()?.clear();
        self.metadata_storage_writes.try_borrow_mut()?.clear();
        let device_info = get_yubihsm_device_info(self.connector.as_ref())?;
        self.version = (device_info.major, device_info.minor, device_info.patch);
        self.connector
            .set_yubihsm_device_info_version(self.version)?;
        self.serial = device_info.serial.to_string();
        self.algorithms = device_info.algorithms;
        self.mechanisms.take();
        self.model = device_info
            .part_number
            .unwrap_or_else(|| String::from("YubiHSM"));
        Ok(())
    }
    fn get_slot_info(&self, info: &mut CK_SLOT_INFO) -> Result<(), Error> {
        self.format_slot_info(info);
        if let Some((major, minor)) = self.hardware_version {
            info.hardwareVersion.major = major;
            info.hardwareVersion.minor = minor;
        }
        info.firmwareVersion.major = self.version.0;
        info.firmwareVersion.minor = self.version.1.saturating_mul(10) + self.version.2;
        Ok(())
    }
    fn get_token_info(&self, info: &mut CK_TOKEN_INFO) -> Result<(), Error> {
        let device_info = get_yubihsm_device_info(self.connector.as_ref())?;
        self.format_token_info(info);
        let model = device_info.part_number.as_deref().unwrap_or(self.model());
        str_pad(model, &mut info.model);
        str_pad(
            &format!("{} #{}", self.product(), device_info.serial),
            &mut info.label,
        );
        str_pad(&device_info.serial.to_string(), &mut info.serialNumber);
        info.firmwareVersion.major = device_info.major;
        info.firmwareVersion.minor = device_info.minor.saturating_mul(10) + device_info.patch;
        info.ulMaxPinLen = 215;
        info.ulMinPinLen = 0;
        Ok(())
    }
    fn clear_session(&mut self) {
        let _ = self.close_active_session("slot cleanup");
        if let Err(error) = self.clear_cached_private_objects() {
            log!(
                2,
                "YubiHSM private object cache cleanup failed on {}: {:?}",
                self.connector.name(),
                error
            );
        }
    }
    fn login_is_active(&self) -> bool {
        self.has_session_role(YubiHsmSessionRole::User)
    }
    fn backend_session_is_active(&self) -> bool {
        self.session
            .try_borrow()
            .is_ok_and(|state| matches!(*state, YubiHsmSessionState::Active { .. }))
    }
    fn ensure_backend_read_session(&self) -> Result<(), Error> {
        self.ensure_read_session()
    }
    fn backend_token_objects(&self, slot_id: CK_SLOT_ID) -> Result<Vec<TokenObject>, Error> {
        if !self.has_session_role(YubiHsmSessionRole::User) {
            self.public_discovery_available(slot_id);
            if let Some(rv) = self
                .object_cache
                .try_borrow()
                .map_err(|_| Error::from(CKR_CANT_LOCK))?
                .object_error
            {
                return Err(rv.into());
            }
            return Ok(self.cached_objects());
        }
        let YubiHsmDiscoveredObjects {
            objects: discovered,
            metadata: mut pkcs11_metadata,
        } = self.discover_objects(self.session.as_ref())?;

        let discovered_keys = discovered
            .iter()
            .map(|object| YubiHsmObjectKey::from_info(&object.info))
            .collect::<HashSet<_>>();
        let mut generations = self
            .object_generations
            .try_borrow_mut()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?;
        generations.retain(|key, _| discovered_keys.contains(key));

        let mut objects = match self.device_public_key() {
            Ok(public_key) => vec![yubihsm_device_public_key_object(slot_id, &public_key)?],
            Err(error) => {
                log!(2, "YubiHSM GET DEVICE PUBLIC KEY: {:?}", error);
                Vec::new()
            }
        };
        let mut metadata = HashMap::new();
        for YubiHsmDiscoveredObject { info, public_key } in discovered {
            let key = YubiHsmObjectKey::from_info(&info);
            let generation = match generations.get(&key) {
                Some((sequence, generation)) if *sequence == info.sequence => *generation,
                _ => {
                    let generation = self.next_object_generation.get();
                    self.next_object_generation
                        .set(generation.checked_add(1).ok_or(CKR_DEVICE_MEMORY)?);
                    generations.insert(key, (info.sequence, generation));
                    generation
                }
            };
            let attribute_metadata = pkcs11_metadata
                .remove(&YubiHsmMetadataScope {
                    target: YubiHsmMetadataTarget {
                        object: key,
                        sequence: info.sequence,
                    },
                    domains: info.domains,
                })
                .filter(|metadata| {
                    metadata
                        .primary_class
                        .is_none_or(|class| class == yubihsm_object_class(&info))
                });
            metadata.insert(
                key,
                YubiHsmObjectMetadata {
                    info: info.clone(),
                    public_key: public_key.clone(),
                    generation,
                    attributes: attribute_metadata.clone(),
                },
            );
            if info.label.starts_with(YUBIHSM_STORED_OBJECT_LABEL_PREFIX) {
                continue;
            }
            let mut discovered_objects = yubihsm_token_objects_with_metadata(
                slot_id,
                info.clone(),
                public_key,
                attribute_metadata.as_ref(),
            )?;
            self.bind_cached_object_value(&info, &mut discovered_objects)?;
            objects.extend(discovered_objects);
        }
        drop(generations);
        let current_generations = metadata
            .iter()
            .map(|(key, metadata)| ((*key, metadata.generation), ()))
            .collect::<HashMap<_, _>>();
        self.attestation_cache
            .try_borrow_mut()?
            .retain(|key, _| current_generations.contains_key(key));
        *self.object_metadata.try_borrow_mut()? = metadata;
        self.update_cached_objects(&objects)?;
        Ok(self.cached_objects())
    }
    fn backend_token_object(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<Option<TokenObject>, Error> {
        self.synchronize_caches()?;
        if let Some(object) = self
            .object_cache
            .try_borrow()
            .ok()
            .and_then(|cache| cache.objects.get(unique_id).cloned())
        {
            return Ok(Some(object));
        }
        if let Some(public_key) = &self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .device_public_key
        {
            let object = yubihsm_device_public_key_object(slot_id, public_key)?;
            if object.unique_id == unique_id {
                return Ok(Some(object));
            }
        }
        let metadata = self
            .object_metadata
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for metadata in metadata {
            let mut objects = yubihsm_token_objects_with_metadata(
                slot_id,
                metadata.info.clone(),
                metadata.public_key,
                metadata.attributes.as_ref(),
            )?;
            self.bind_cached_object_value(&metadata.info, &mut objects)?;
            if let Some(object) = objects
                .into_iter()
                .find(|object| object.unique_id == unique_id)
            {
                return Ok(Some(object));
            }
        }
        Ok(None)
    }
    fn session_objects(&self, slot_id: CK_SLOT_ID) -> Result<Vec<TokenObject>, Error> {
        let metadata = self
            .object_metadata
            .try_borrow()
            .map_err(|_| CKR_CANT_LOCK)?;
        let mut cache = self.attestation_cache.try_borrow_mut()?;
        let mut objects = Vec::new();
        for (key, metadata) in metadata.iter() {
            if metadata.info.object_type != YUBIHSM_ASYMMETRIC_KEY
                || metadata.info.origin & 0x01 == 0
            {
                continue;
            }
            let Some(public_key) = metadata.public_key.as_ref() else {
                continue;
            };
            let cache = cache
                .entry((*key, metadata.generation))
                .or_insert_with(YubiHsmAttestationCache::new)
                .clone();
            let id = metadata
                .attributes
                .as_ref()
                .and_then(|metadata| metadata.id.clone())
                .unwrap_or_else(|| metadata.info.id.to_be_bytes().to_vec());
            let label = metadata
                .attributes
                .as_ref()
                .and_then(|metadata| metadata.label.clone())
                .unwrap_or_else(|| yubihsm_object_label(&metadata.info));
            objects.push(TokenObject {
                slot_id: Some(slot_id),
                unique_id: format!(
                    "{}-attestation",
                    metadata
                        .attributes
                        .as_ref()
                        .map(|attributes| attributes.primary_unique_id(&metadata.info))
                        .unwrap_or_else(|| yubihsm_native_unique_id(&metadata.info))
                ),
                class: CKO_CERTIFICATE as CK_OBJECT_CLASS,
                key_type: yubihsm_key_type(metadata.info.algorithm),
                label: format!("{label} attestation certificate"),
                id,
                token: false,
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
                extractable: true,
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
                material: KeyMaterial::YubiHsmAttestation {
                    connector: self.connector.clone(),
                    session: self.session.clone(),
                    id: metadata.info.id,
                    algorithm: public_key.algorithm,
                    cache: cache.cache,
                },
            });
        }
        Ok(objects)
    }
    fn refresh_token_objects_after_login(&self) -> bool {
        true
    }
    fn key_mechanism_operations(
        &self,
        key: &TokenObject,
        mechanism: CK_MECHANISM_TYPE,
    ) -> CK_FLAGS {
        key_mechanism_operations(key, mechanism)
    }
    fn backend_mechanisms(&self) -> Vec<MechanismDetails> {
        yubihsm_mechanisms(&self.algorithms)
    }
    fn mechanisms(&self) -> Cow<'_, [MechanismDetails]> {
        // Device algorithms and slot policy are immutable between init_slot calls.
        Cow::Borrowed(self.mechanisms.get_or_init(|| self.build_mechanisms()))
    }
    fn supports_protected_authentication_path(&self, pinentry: &pinentry::Pinentry) -> bool {
        pinentry.is_configured()
    }
    fn yubihsm_read_opaque(&self, id: u16) -> Result<Vec<u8>, Error> {
        self.yubihsm_read_object(id, YUBIHSM_OPAQUE)
    }
    fn yubihsm_read_object(&self, id: u16, object_type: u8) -> Result<Vec<u8>, Error> {
        if self.has_session_role(YubiHsmSessionRole::User) {
            return self.read_object_value_by_id(self.session.as_ref(), id, object_type);
        }
        self.read_object_value_with_public_discovery(id, object_type)
    }
    #[cfg(test)]
    fn yubihsm_forget_object(&self, id: u16, object_type: u8) -> Result<(), Error> {
        self.forget_cached_object(id, object_type)
    }
    #[cfg(test)]
    fn yubihsm_owned_metadata_objects(
        &self,
        id: u16,
        object_type: u8,
    ) -> Result<Vec<(u16, u8)>, Error> {
        let objects = self.related_metadata_object(id, object_type)?;
        self.metadata_objects_in_format(&objects, YubiHsmMetadataPhysicalFormat::CanonicalCbor)
    }
    fn yubihsm_set_attributes(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
        id: Option<&[u8]>,
        label: Option<&str>,
        policy: Option<&TokenObject>,
    ) -> Result<(), Error> {
        self.replace_pkcs11_metadata(slot_id, unique_id, id, label, policy)
    }
    fn yubihsm_persist_public_projection(
        &self,
        slot_id: CK_SLOT_ID,
        base_unique_id: &str,
        projection: &TokenObject,
    ) -> Result<(), Error> {
        self.persist_public_projection(slot_id, base_unique_id, projection)
    }
    fn yubihsm_destroy_public_projection(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<(), Error> {
        self.destroy_public_projection(slot_id, unique_id)
    }
    fn yubihsm_destroy_native_object(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<Option<String>, Error> {
        self.destroy_native_object(slot_id, unique_id)
    }
    fn yubihsm_rollback_created_object(&self, id: u16, object_type: u8) -> Result<(), Error> {
        let companions = self.related_metadata_object(id, object_type)?;
        send_yubihsm_secure_command(
            self.connector.as_ref(),
            self.session.as_ref(),
            &YubiHsmCommand::delete_object(id, object_type),
        )?;
        self.forget_cached_object(id, object_type)?;
        self.delete_metadata_objects(&companions)
    }
}
