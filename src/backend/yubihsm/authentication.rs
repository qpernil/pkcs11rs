use super::*;

impl YubiHsmSlot {
    pub(super) fn authentication_key_info(
        &self,
        session: &impl YubiHsmSessionCell,
        authkey_id: u16,
    ) -> Result<YubiHsmObjectInfo, Error> {
        self.read_object_info(session, authkey_id, YUBIHSM_AUTHENTICATION_KEY, None)
    }

    pub(crate) fn cached_authentication_algorithm(
        &self,
        authkey_id: u16,
    ) -> Result<Option<YubiHsmAuthAlgorithm>, Error> {
        Ok(self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .native_objects
            .get(&YubiHsmObjectKey::new(
                YUBIHSM_AUTHENTICATION_KEY,
                authkey_id,
            ))
            .and_then(|entry| {
                entry
                    .info
                    .as_ref()
                    .and_then(Self::authentication_algorithm)
                    .or(entry.inferred_authentication_algorithm)
            }))
    }

    fn authenticate_direct(
        &self,
        authkey_id: u16,
        password: &[u8],
        label: &str,
    ) -> Result<(YubiHsmSecureSession, ClientAuth), Error> {
        self.synchronize_caches()?;
        let cached_algorithm = self.cached_authentication_algorithm(authkey_id)?;
        let (session, algorithm, material) = YubiHsmSecureSession::authenticate_direct_named(
            self.connector.as_ref(),
            authkey_id,
            password,
            label,
            self.trust_prefix.as_deref(),
            cached_algorithm,
        )?;
        let mut state = self.object_cache.try_borrow_mut()?;
        let entry = state
            .native_objects
            .entry(YubiHsmObjectKey::new(
                YUBIHSM_AUTHENTICATION_KEY,
                authkey_id,
            ))
            .or_insert_with(|| YubiHsmCachedObjectProperties::new(None));
        match entry.info.as_ref().and_then(Self::authentication_algorithm) {
            Some(cached) if cached == algorithm => {
                entry.inferred_authentication_algorithm = None;
            }
            Some(_) => {
                let sequence = entry.sequence;
                *entry = YubiHsmCachedObjectProperties::new(sequence);
                entry.inferred_authentication_algorithm = Some(algorithm);
            }
            None => entry.inferred_authentication_algorithm = Some(algorithm),
        }
        Ok((
            session,
            ClientAuth {
                authkey_id,
                material,
            },
        ))
    }

    fn authenticate_hsmauth_provider(
        &self,
        provider: &crate::auth_slots::HsmAuthCredentialBinding,
        authkey_id: u16,
        password: &[u8],
    ) -> Result<(YubiHsmSecureSession, u16, ClientAuth), Error> {
        log!(
            2,
            "YubiHSM Auth matched credential {:?} from {:?} using algorithm {:?}",
            provider.credential.label,
            provider.source_identifier(),
            provider.credential.algorithm
        );
        provider.key.authorize_source(password)?;
        let session = match provider.authenticate(
            self.connector.as_ref(),
            authkey_id,
            password,
            self.trust_prefix.as_deref(),
        ) {
            Ok(session) => session,
            Err(error) => {
                log!(
                    1,
                    "YubiHSM Auth secure-session authentication failed: {:?}",
                    error
                );
                return Err(error);
            }
        };
        log!(
            2,
            "YubiHSM Auth established a secure session with {} using authentication key {:04x}",
            self.connector.name(),
            authkey_id
        );
        Ok((
            session,
            authkey_id,
            ClientAuth {
                authkey_id,
                material: YubiHsmPkcs11AuthenticationMaterial::HsmAuth {
                    credential: provider.key.clone(),
                    password: Zeroizing::new(password.to_vec()),
                    trust_prefix: self.trust_prefix.clone(),
                },
            },
        ))
    }

    fn authenticate_ordinary_credential(
        &self,
        authkey_id: u16,
        credential: crate::auth_slots::OrdinaryCredential,
    ) -> Result<AuthenticatedClientAuth, Error> {
        let material = credential.authorize(self.trust_prefix.clone())?;
        if matches!(
            material,
            YubiHsmPkcs11AuthenticationMaterial::HsmAuth { .. }
        ) {
            return Err(CKR_FUNCTION_FAILED.into());
        }
        let description = credential.description();
        let session = material.authenticate(self.connector.as_ref(), authkey_id)?;
        Ok((
            session,
            authkey_id,
            ClientAuth {
                authkey_id,
                material,
            },
            description,
        ))
    }

    fn find_ordinary_credential<R>(
        &self,
        selector: &crate::pkcs11_uri::ClientAuthUri,
        select: impl FnMut(crate::auth_slots::OrdinaryCredential) -> Result<Option<R>, Error>,
    ) -> Result<Option<R>, Error> {
        self.auth_slots
            .find_ordinary_credential(selector, &self.context_reference, select)
    }

    pub(crate) fn resolve_hsmauth_wildcard(
        &self,
        slot_id: CK_SLOT_ID,
        selector: &crate::pkcs11_uri::ClientAuthUri,
        token_objects: &[TokenObject],
    ) -> Result<(crate::auth_slots::HsmAuthCredentialBinding, u16), Error> {
        if !self.public_discovery_available(slot_id) {
            log!(
                2,
                "YubiHSM Auth wildcard login cannot inspect public projections on {}",
                self.connector.name()
            );
            return Err(CKR_USER_TYPE_INVALID.into());
        }
        let projections = token_objects
            .iter()
            .filter_map(|object| {
                if object.class != CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                    || object.key_type != CKK_EC as CK_KEY_TYPE
                    || object.id.len() != 2
                {
                    return None;
                }
                let PublicKeyMaterial::Ec { public_key, .. } =
                    object.projected_public_key().ok()?
                else {
                    return None;
                };
                let id = u16::from_be_bytes(object.id.as_slice().try_into().ok()?);
                Some((public_key, id))
            })
            .collect::<Vec<_>>();
        let selected = self
            .auth_slots
            .find_hsmauth_credential(selector, true, |provider| {
                let Some(public_key) = provider.credential.public_key.as_deref() else {
                    return Ok(None);
                };
                let Some(public_key) = public_key.strip_prefix(&[0x04]) else {
                    return Ok(None);
                };
                for (projection, authkey_id) in &projections {
                    if projection.as_slice() == public_key {
                        return Ok(Some((provider, *authkey_id)));
                    }
                }
                Ok(None)
            })?;
        let Some(selected) = selected else {
            log!(
                2,
                "YubiHSM Auth wildcard found no asymmetric credential matching a public projection on {}",
                self.connector.name()
            );
            return Err(CKR_USER_TYPE_INVALID.into());
        };
        log!(
            2,
            "YubiHSM Auth wildcard found a matching credential and public projection on {}",
            self.connector.name()
        );
        Ok(selected)
    }

    pub(super) fn authenticate_ordinary_wildcard(
        &self,
        slot_id: CK_SLOT_ID,
        selector: &crate::pkcs11_uri::ClientAuthUri,
        token_objects: &[TokenObject],
    ) -> Result<AuthenticatedClientAuth, Error> {
        if !self.public_discovery_available(slot_id) {
            return Err(CKR_USER_TYPE_INVALID.into());
        }
        let selected = self.find_ordinary_credential(selector, |credential| {
            let Some(public) = credential.public_key.as_deref() else {
                return Ok(None);
            };
            let id = token_objects.iter().find_map(|object| {
                if object.class != CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                    || object.key_type != CKK_EC as CK_KEY_TYPE
                    || object.id.len() != 2
                {
                    return None;
                }
                let PublicKeyMaterial::Ec { public_key, .. } =
                    object.projected_public_key().ok()?
                else {
                    return None;
                };
                (public.get(1..) == Some(public_key.as_slice()))
                    .then(|| u16::from_be_bytes([object.id[0], object.id[1]]))
            });
            let Some(authkey_id) = id else {
                return Ok(None);
            };
            match self.authenticate_ordinary_credential(authkey_id, credential) {
                Ok(authenticated) => Ok(Some(authenticated)),
                // Public Authentication Key projections intentionally have no
                // corresponding private key in their source slot. Continue
                // without changing any source login state.
                Err(Error::Generic(rv)) if rv == CKR_KEY_HANDLE_INVALID as CK_RV => Ok(None),
                Err(error) => Err(error),
            }
        })?;
        selected.ok_or_else(|| CKR_USER_TYPE_INVALID.into())
    }

    pub(super) fn select_explicit_login(
        &self,
        login: crate::pkcs11_uri::ClientAuthUri,
    ) -> Result<SelectedClientAuth, Error> {
        match (login.direct.as_ref(), login.authkey_id) {
            (None, Some(authkey_id)) => {
                if let Some(selected) =
                    self.auth_slots
                        .find_hsmauth_credential(&login, false, |provider| {
                            Ok(Some(SelectedClientAuth::Native {
                                provider,
                                authkey_id,
                            }))
                        })?
                {
                    return Ok(selected);
                }
                if let Some(selected) = self.find_ordinary_credential(&login, |credential| {
                    Ok(Some(SelectedClientAuth::Ordinary {
                        credential,
                        authkey_id,
                    }))
                })? {
                    return Ok(selected);
                }
                Err(CKR_PIN_INCORRECT.into())
            }

            (Some(label), Some(authkey_id)) => Ok(SelectedClientAuth::Direct {
                authkey_id,
                label: label.clone(),
            }),
            _ => Err(CKR_ARGUMENTS_BAD.into()),
        }
    }

    fn authenticate_selected_login(
        &self,
        selected: SelectedClientAuth,
        password: Option<&[u8]>,
    ) -> Result<(YubiHsmSecureSession, u16, ClientAuth, String), Error> {
        match selected {
            SelectedClientAuth::Direct { authkey_id, label } => {
                let password = password.ok_or(CKR_ARGUMENTS_BAD)?;
                if !(8..=64).contains(&password.len()) {
                    return Err(CKR_PIN_INCORRECT.into());
                }
                let (session, material) = self.authenticate_direct(authkey_id, password, &label)?;
                Ok((
                    session,
                    authkey_id,
                    material,
                    crate::pkcs11_uri::direct_authentication_uri(&label, authkey_id),
                ))
            }
            SelectedClientAuth::Native {
                provider,
                authkey_id,
            } => {
                let password = password.ok_or(CKR_ARGUMENTS_BAD)?;
                if password.len() > 16 {
                    return Err(CKR_PIN_INCORRECT.into());
                }
                let description = crate::pkcs11_uri::authentication_uri(provider.uri(), authkey_id);
                let (session, authkey_id, material) =
                    self.authenticate_hsmauth_provider(&provider, authkey_id, password)?;
                Ok((session, authkey_id, material, description))
            }
            SelectedClientAuth::Ordinary {
                credential,
                authkey_id,
            } => self.authenticate_ordinary_credential(authkey_id, credential),
        }
    }

    fn selected_password(
        &self,
        selected: &SelectedClientAuth,
        pinentry: &pinentry::Pinentry,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (source, description) = match selected {
            SelectedClientAuth::Direct { authkey_id, .. } => (
                self.label(),
                format!("Enter the password for YubiHSM Authentication Key {authkey_id:04x}."),
            ),
            SelectedClientAuth::Native { provider, .. } => (
                provider.slot_label(),
                format!(
                    "Enter the credential password for {:?}.",
                    provider.credential.label
                ),
            ),
            SelectedClientAuth::Ordinary { .. } => return Err(CKR_ARGUMENTS_BAD.into()),
        };
        let title = format!("{source} accessing {}", self.label());
        pinentry.request(pinentry::Prompt {
            title: &title,
            description: &description,
            label: "Authentication password:",
        })
    }

    fn authenticate_public_discovery(
        &self,
        config: &YubiHsmPublicDiscoveryConfig,
    ) -> Result<(YubiHsmSecureSession, u16, ClientAuth), Error> {
        let selected = self.select_explicit_login(config.login())?;
        self.authenticate_public_discovery_selected(config, selected)
    }

    pub(super) fn authenticate_public_discovery_selected(
        &self,
        config: &YubiHsmPublicDiscoveryConfig,
        selected: SelectedClientAuth,
    ) -> Result<(YubiHsmSecureSession, u16, ClientAuth), Error> {
        if let Some(password) = config.configured_password.as_ref() {
            return self
                .authenticate_selected_login(selected, Some(password.as_slice()))
                .map(|(session, authkey_id, material, _)| (session, authkey_id, material));
        }
        if matches!(selected, SelectedClientAuth::Ordinary { .. }) {
            return self
                .authenticate_selected_login(selected, None)
                .map(|(session, authkey_id, material, _)| (session, authkey_id, material));
        }
        let password = self.selected_password(&selected, &self.pinentry)?;
        self.authenticate_selected_login(selected, Some(password.as_slice()))
            .map(|(session, authkey_id, material, _)| (session, authkey_id, material))
    }

    pub(super) fn login_selected(
        &mut self,
        selected: SelectedClientAuth,
        password: Option<&[u8]>,
        pinentry: &pinentry::Pinentry,
    ) -> Result<(), Error> {
        let _ = self.close_active_session("pre-login");
        self.clear_cached_private_objects()?;
        let prompted;
        let password =
            if password.is_none() && !matches!(selected, SelectedClientAuth::Ordinary { .. }) {
                prompted = self.selected_password(&selected, pinentry)?;
                Some(prompted.as_slice())
            } else {
                password
            };
        let authenticated = self.authenticate_selected_login(selected, password)?;
        self.install_authenticated_login(authenticated)
    }

    pub(super) fn install_authenticated_login(
        &mut self,
        (session, authkey_id, reauthentication, credential_description): AuthenticatedClientAuth,
    ) -> Result<(), Error> {
        let credential_description = if credential_description.contains("pkcs11rs-authkey=") {
            credential_description
        } else {
            crate::pkcs11_uri::authentication_uri(&credential_description, authkey_id)
        };
        let session = RefCell::new(Some(session));
        let discovery_domains = {
            let state = self
                .object_cache
                .try_borrow()
                .map_err(|_| Error::from(CKR_CANT_LOCK))?;
            state.discovery.authkey_domains()
        };
        let user_info = match self.authentication_key_info(&session, authkey_id) {
            Ok(info) => info,
            Err(error) => {
                let _ = self.close_session_cell(&session, "rejected user");
                return Err(error);
            }
        };
        if let Some(discovery_domains) = discovery_domains
            && user_info.domains != discovery_domains
        {
            log!(
                2,
                "YubiHSM user Authentication Key domains do not match the public discovery Authentication Key domains on {}",
                self.connector.name()
            );
            let _ = self.close_session_cell(&session, "rejected user");
            return Err(CKR_FUNCTION_REJECTED.into());
        }
        *self.session.try_borrow_mut()? = YubiHsmSessionState::Active {
            session: session.into_inner().ok_or(CKR_DEVICE_ERROR)?,
            role: YubiHsmSessionRole::User,
            native_session_objects: yubihsm_capability(&user_info.capabilities, 0x39),
            reauthentication: self.recreate_sessions.then(|| Box::new(reauthentication)),
            credential_description: Some(credential_description),
        };
        for cache in self
            .attestation_cache
            .try_borrow()
            .map_err(|_| CKR_CANT_LOCK)?
            .values()
        {
            if !matches!(
                *cache
                    .cache
                    .try_borrow()
                    .map_err(|_| Error::from(CKR_CANT_LOCK))?,
                LazyCache::Value(_)
            ) {
                *cache.cache.try_borrow_mut()? = LazyCache::Unattempted;
            }
        }
        Ok(())
    }

    pub(super) fn has_session_role(&self, role: YubiHsmSessionRole) -> bool {
        self.session
            .try_borrow()
            .is_ok_and(|state| state.is_active_as(role))
    }

    pub(super) fn close_session_cell(
        &self,
        session: &RefCell<Option<YubiHsmSecureSession>>,
        purpose: &str,
    ) -> Result<(), Error> {
        let mut session = session.try_borrow_mut()?;
        let Some(mut session) = session.take() else {
            return Ok(());
        };
        let result =
            session.send_command(self.connector.as_ref(), &YubiHsmCommand::close_session());
        if let Err(error) = &result {
            log!(
                2,
                "YubiHSM {purpose} session close failed on {}: {:?}",
                self.connector.name(),
                error
            );
        }
        result.map(|_| ())
    }

    pub(super) fn close_active_session(&self, purpose: &str) -> Result<(), Error> {
        let active = {
            let mut state = self.session.try_borrow_mut()?;
            match std::mem::take(&mut *state) {
                YubiHsmSessionState::Active { session, .. } => Some(session),
                YubiHsmSessionState::LoggedOut | YubiHsmSessionState::InvalidatedUser => None,
            }
        };
        let Some(session) = active else {
            return Ok(());
        };
        self.close_session_cell(&RefCell::new(Some(session)), purpose)
    }

    pub(super) fn ensure_read_session(&self) -> Result<(), Error> {
        self.synchronize_caches()?;
        {
            let mut state = self.session.try_borrow_mut()?;
            match &*state {
                YubiHsmSessionState::Active { .. } => return Ok(()),
                YubiHsmSessionState::InvalidatedUser => {
                    *state = YubiHsmSessionState::LoggedOut;
                    return Err(CKR_USER_NOT_LOGGED_IN.into());
                }
                YubiHsmSessionState::LoggedOut => {}
            }
        }
        let config = self
            .public_discovery_config
            .as_ref()
            .ok_or(CKR_USER_NOT_LOGGED_IN)?;
        let expected_domains = {
            let state = self
                .object_cache
                .try_borrow()
                .map_err(|_| Error::from(CKR_CANT_LOCK))?;
            state.discovery.authkey_domains()
        };
        let (session, authkey_id, reauthentication) = match self
            .authenticate_public_discovery(config)
        {
            Ok(authenticated) => authenticated,
            Err(error) => {
                log!(
                    2,
                    "YubiHSM pre-login authentication failed while reopening public discovery on {} with authentication key {:04x}: {:?}",
                    self.connector.name(),
                    config.authkey_id,
                    error
                );
                return Err(error);
            }
        };
        let session = RefCell::new(Some(session));
        let validation = (|| {
            let info = self.authentication_key_info(&session, authkey_id)?;
            if expected_domains.is_some_and(|expected| info.domains != expected)
                || !yubihsm_capability(&info.capabilities, 0)
            {
                return Err(CKR_FUNCTION_REJECTED.into());
            }
            Ok(())
        })();
        if let Err(error) = validation {
            let _ = self.close_session_cell(&session, "rejected public discovery");
            return Err(error);
        }
        let session = session.into_inner().ok_or(CKR_DEVICE_ERROR)?;
        *self.session.try_borrow_mut()? = YubiHsmSessionState::Active {
            session,
            role: YubiHsmSessionRole::PublicDiscovery,
            native_session_objects: false,
            reauthentication: self.recreate_sessions.then(|| Box::new(reauthentication)),
            credential_description: None,
        };
        log!(
            2,
            "YubiHSM public discovery session reopened on {}",
            self.connector.name()
        );
        Ok(())
    }
}
