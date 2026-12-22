use super::*;

impl ModuleContext {
    fn prepare_http_yubihsm_slot(
        &self,
        slot_id: CK_SLOT_ID,
        identity: DiscoveredSlotIdentity,
        connector: HttpConnector,
    ) -> Result<PreparedDiscoveredSlot, Error> {
        let discovery_connector = connector.clone();
        let connector = Rc::new(connector);
        let mut yubihsm_slot = YubiHsmSlot::with_auth_slots_and_public_discovery(
            connector.clone(),
            (0, 0, 0),
            Vec::new(),
            self.auth_slots.clone(),
            self.yubihsm_public_discovery_config.clone(),
        );
        yubihsm_slot.set_pinentry(self.pinentry.clone());
        yubihsm_slot.recreate_sessions = self.yubihsm_recreate_sessions;
        yubihsm_slot.trust_prefix = Some(self.yubihsm_device_trust_prefix.clone());
        let mut slot = Box::new(yubihsm_slot);
        slot.init_slot()?;
        let context = Self::new_yubihsm_slot_context(
            slot_id,
            slot,
            true,
            self.handles.clone(),
            self.pinentry.clone(),
            self.trust_store.clone(),
        )?;
        Ok(PreparedDiscoveredSlot {
            identity,
            registration: DiscoveredSlotRegistration {
                slot_id,
                backend: DiscoveredSlotBackend::HttpYubiHsm(discovery_connector),
            },
            context,
        })
    }

    #[cfg(feature = "native-hardware")]
    fn prepare_usb_yubihsm_slot(
        &self,
        slot_id: CK_SLOT_ID,
        identity: DiscoveredSlotIdentity,
        candidate: pkcs11rs_local_hardware::YubiHsmUsbCandidate,
    ) -> Result<PreparedDiscoveredSlot, Error> {
        let mut connector = UsbConnector::open_blocking(candidate)?;
        connector.connect_blocking()?;
        let discovery_connector = connector.clone();
        let mut yubihsm_slot = YubiHsmSlot::with_auth_slots_and_public_discovery(
            Rc::new(connector),
            (0, 0, 0),
            Vec::new(),
            self.auth_slots.clone(),
            self.yubihsm_public_discovery_config.clone(),
        );
        yubihsm_slot.set_pinentry(self.pinentry.clone());
        yubihsm_slot.recreate_sessions = self.yubihsm_recreate_sessions;
        yubihsm_slot.trust_prefix = Some(self.yubihsm_device_trust_prefix.clone());
        let mut slot = Box::new(yubihsm_slot);
        slot.init_slot()?;
        let context = Self::new_yubihsm_slot_context(
            slot_id,
            slot,
            true,
            self.handles.clone(),
            self.pinentry.clone(),
            self.trust_store.clone(),
        )?;
        Ok(PreparedDiscoveredSlot {
            identity,
            registration: DiscoveredSlotRegistration {
                slot_id,
                backend: DiscoveredSlotBackend::UsbYubiHsm(discovery_connector),
            },
            context,
        })
    }

    fn prepare_discovered_slot(
        &self,
        slot_id: CK_SLOT_ID,
        candidate: DiscoveredSlotCandidate,
    ) -> Result<PreparedDiscoveredSlot, Error> {
        match candidate {
            DiscoveredSlotCandidate::HttpYubiHsm {
                identity,
                connector,
            } => self.prepare_http_yubihsm_slot(slot_id, identity, connector),
            #[cfg(feature = "native-hardware")]
            DiscoveredSlotCandidate::UsbYubiHsm {
                identity,
                candidate,
            } => self.prepare_usb_yubihsm_slot(slot_id, identity, candidate),
        }
    }

    fn mark_discovery_source_absent(&self, source: &DiscoverySourceIdentity) -> Result<(), Error> {
        let registrations = {
            let slot_contexts = self
                .slot_contexts
                .read()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
            slot_contexts
                .discovered_slots
                .iter()
                .filter(|(identity, _)| identity.source == *source)
                .map(|(identity, registration)| (identity.clone(), registration.clone()))
                .collect::<Vec<_>>()
        };
        for (identity, registration) in registrations {
            registration.backend.mark_absent();
            tracing::debug!(
                target: "pkcs11rs::discovery",
                provider = source.provider,
                endpoint = %source.endpoint,
                device = %identity.provider_slot_id,
                slot_id = registration.slot_id,
                outcome = "absent; slot retained",
                "YubiHSM device reconciled"
            );
        }
        Ok(())
    }

    pub(super) fn reconcile_discovery_snapshot(
        &self,
        snapshot: DiscoverySnapshot,
    ) -> Result<(), Error> {
        let discovered_devices = snapshot
            .candidates
            .iter()
            .map(|candidate| candidate.identity().provider_slot_id.clone())
            .collect::<Vec<_>>();
        tracing::info!(
            target: "pkcs11rs::discovery",
            provider = snapshot.source.provider,
            endpoint = %snapshot.source.endpoint,
            devices = ?discovered_devices,
            "YubiHSM device discovery completed"
        );
        let discovered_identities = snapshot
            .candidates
            .iter()
            .map(|candidate| candidate.identity().clone())
            .collect::<HashSet<_>>();
        let registrations = {
            let slot_contexts = self
                .slot_contexts
                .read()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
            slot_contexts
                .discovered_slots
                .iter()
                .filter(|(identity, _)| identity.source == snapshot.source)
                .map(|(identity, registration)| (identity.clone(), registration.clone()))
                .collect::<HashMap<_, _>>()
        };
        for (identity, registration) in &registrations {
            if !discovered_identities.contains(identity) {
                registration.backend.mark_absent();
                tracing::debug!(
                    target: "pkcs11rs::discovery",
                    provider = snapshot.source.provider,
                    endpoint = %snapshot.source.endpoint,
                    device = %identity.provider_slot_id,
                    slot_id = registration.slot_id,
                    outcome = "absent; slot retained",
                    "YubiHSM device reconciled"
                );
            }
        }
        for candidate in snapshot.candidates {
            let identity = candidate.identity().clone();
            if !self.yubihsm_serial_is_visible(&identity.provider_slot_id) {
                continue;
            }
            if let Some(registration) = registrations.get(&identity) {
                tracing::debug!(
                    target: "pkcs11rs::discovery",
                    provider = snapshot.source.provider,
                    endpoint = %snapshot.source.endpoint,
                    device = %identity.provider_slot_id,
                    slot_id = registration.slot_id,
                    "YubiHSM slot refresh started"
                );
                if let Err(error) = registration.backend.apply_candidate(candidate) {
                    registration.backend.mark_absent();
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        provider = snapshot.source.provider,
                        endpoint = %snapshot.source.endpoint,
                        device = %identity.provider_slot_id,
                        slot_id = registration.slot_id,
                        outcome = "failed; slot marked absent",
                        "YubiHSM slot refresh completed"
                    );
                    log!(
                        1,
                        "{} discovery at {} could not refresh slot {}: {error:?}",
                        snapshot.source.provider,
                        snapshot.source.endpoint,
                        registration.slot_id
                    );
                } else {
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        provider = snapshot.source.provider,
                        endpoint = %snapshot.source.endpoint,
                        device = %identity.provider_slot_id,
                        slot_id = registration.slot_id,
                        outcome = "present",
                        "YubiHSM slot refresh completed"
                    );
                }
                continue;
            }
            let slot_id = self
                .slot_contexts
                .read()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?
                .next_slot_id()
                .ok_or(CKR_DEVICE_ERROR)?;
            tracing::debug!(
                target: "pkcs11rs::discovery",
                provider = snapshot.source.provider,
                endpoint = %snapshot.source.endpoint,
                device = %identity.provider_slot_id,
                slot_id,
                "YubiHSM slot initialization started"
            );
            match self.prepare_discovered_slot(slot_id, candidate) {
                Ok(prepared) => {
                    let mut slot_contexts = self
                        .slot_contexts
                        .write()
                        .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
                    if slot_contexts
                        .discovered_slots
                        .contains_key(&prepared.identity)
                        || slot_contexts.contains_key(&slot_id)
                    {
                        return Err(CKR_CANT_LOCK.into());
                    }
                    slot_contexts.insert_yubihsm_slot_context(slot_id, prepared.context)?;
                    slot_contexts
                        .discovered_slots
                        .insert(prepared.identity, prepared.registration);
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        provider = snapshot.source.provider,
                        endpoint = %snapshot.source.endpoint,
                        device = %identity.provider_slot_id,
                        slot_id,
                        outcome = "registered",
                        "YubiHSM slot initialization completed"
                    );
                }
                Err(error) => {
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        provider = snapshot.source.provider,
                        endpoint = %snapshot.source.endpoint,
                        device = %identity.provider_slot_id,
                        slot_id,
                        outcome = "failed",
                        "YubiHSM slot initialization completed"
                    );
                    log!(
                        1,
                        "{} discovery at {} could not initialize a slot: {error:?}",
                        snapshot.source.provider,
                        snapshot.source.endpoint
                    );
                }
            }
        }
        Ok(())
    }

    pub(super) fn refresh_http_yubihsm_discovery(&self) -> Result<(), Error> {
        for (endpoint_index, configured_url) in self.yubihsm_urls.iter().enumerate() {
            let _operation = crate::logging::Operation::info(tracing::info_span!(
                target: "pkcs11rs::discovery",
                "yubihsm.refresh_http_endpoint",
                endpoint_index,
                endpoint = %configured_url
            ));
            let source = DiscoverySourceIdentity::configured_http_yubihsm(endpoint_index);
            let candidate_endpoint = HttpConnectorEndpoint::new(configured_url.clone())?;
            let endpoint = {
                let mut endpoints = self
                    .yubihsm_http_endpoints
                    .lock()
                    .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
                match endpoints.get(&endpoint_index) {
                    Some(endpoint) if endpoint.url() == candidate_endpoint.url() => {
                        endpoint.clone()
                    }
                    _ => {
                        endpoints.insert(endpoint_index, candidate_endpoint.clone());
                        candidate_endpoint
                    }
                }
            };
            let discovery = HttpConnector::discover_with_tls(&endpoint, &self.yubihsm_http_tls);
            let connectors = match discovery {
                Ok(connectors) => connectors,
                Err(error) => {
                    endpoint.mark_disconnected();
                    tracing::info!(
                        target: "pkcs11rs::discovery",
                        provider = HTTP_YUBIHSM_DISCOVERY_PROVIDER,
                        endpoint = %configured_url,
                        devices = ?Vec::<String>::new(),
                        outcome = "failed",
                        "YubiHSM device discovery completed"
                    );
                    log!(
                        1,
                        "YubiHSM connector discovery refresh at {configured_url}: {error:?}"
                    );
                    continue;
                }
            };
            let candidates = connectors
                .into_iter()
                .map(|connector| {
                    let (_, serial) = connector.endpoint_identity()?;
                    Ok(DiscoveredSlotCandidate::HttpYubiHsm {
                        identity: DiscoveredSlotIdentity {
                            source: source.clone(),
                            provider_slot_id: serial,
                        },
                        connector,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            self.reconcile_discovery_snapshot(DiscoverySnapshot::new(source, candidates)?)?;
        }
        Ok(())
    }

    #[cfg(feature = "native-hardware")]
    pub(super) fn refresh_usb_yubihsm_discovery(&self) -> Result<(), Error> {
        let _operation = crate::logging::Operation::info(tracing::info_span!(
            target: "pkcs11rs::discovery",
            "yubihsm.refresh_usb"
        ));
        if !self.hardware_discovery {
            return Ok(());
        }
        let source = DiscoverySourceIdentity::local_usb_yubihsm();
        let candidates = match pkcs11rs_local_hardware::yubihsm_candidates_blocking() {
            Ok(candidates) => candidates,
            Err(error) => {
                self.mark_discovery_source_absent(&source)?;
                tracing::info!(
                    target: "pkcs11rs::discovery",
                    provider = USB_YUBIHSM_DISCOVERY_PROVIDER,
                    endpoint = %source.endpoint,
                    devices = ?Vec::<String>::new(),
                    outcome = "failed",
                    "YubiHSM device discovery completed"
                );
                log!(1, "YubiHSM USB discovery refresh: {error}");
                return Ok(());
            }
        };
        let candidates = candidates
            .into_iter()
            .filter_map(|candidate| {
                let provider_slot_id = match candidate.serial_blocking() {
                    Ok(Some(serial)) if !serial.trim().is_empty() => serial.trim().to_owned(),
                    Ok(_) => {
                        log!(
                            1,
                            "YubiHSM USB candidate {:?} has no stable serial and was omitted",
                            candidate.id()
                        );
                        return None;
                    }
                    Err(error) => {
                        log!(
                            1,
                            "YubiHSM USB candidate {:?} serial discovery failed: {error}",
                            candidate.id()
                        );
                        return None;
                    }
                };
                Some(DiscoveredSlotCandidate::UsbYubiHsm {
                    identity: DiscoveredSlotIdentity {
                        source: source.clone(),
                        provider_slot_id,
                    },
                    candidate,
                })
            })
            .collect::<Vec<_>>();
        self.reconcile_discovery_snapshot(DiscoverySnapshot::new(source, candidates)?)
    }
}
