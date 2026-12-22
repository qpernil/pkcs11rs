use super::*;

impl ModuleContext {
    #[allow(unused_mut)]
    fn enumerate_ccid_readers(&self) -> Result<Vec<CcidReader>, Error> {
        let provider = self.ccid_provider.name();
        let _operation = crate::logging::Operation::new(tracing::debug_span!(
            target: "pkcs11rs::discovery",
            "ccid.enumerate_readers",
            provider
        ));
        let mut readers = self.ccid_provider.enumerate()?;
        #[cfg(feature = "embedded-virtual-yubikey")]
        readers.extend(self.embedded_yubikeys.iter().map(|yubikey| CcidReader {
            connector: yubikey.connector.clone(),
            reader_state: yubikey.reader_state.clone(),
            inventory_presence: None,
            embedded_id: Some(yubikey.id.clone()),
        }));
        #[cfg(target_os = "ios")]
        {
            let managed = self
                .nfc_mount
                .lock()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?
                .as_ref()
                .and_then(|registration| registration.transport.slot_name().ok());
            if let Some(managed) = managed.as_deref() {
                readers.retain(|reader| reader.connector.name() != managed);
            }
        }
        Ok(readers)
    }

    #[cfg(target_os = "ios")]
    fn mount_nfc(&self) -> Result<Vec<CK_SLOT_ID>, Error> {
        let mut mounted = self.nfc_mount.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => Error::from(CKR_OPERATION_ACTIVE),
            std::sync::TryLockError::Poisoned(_) => Error::from(CKR_MUTEX_BAD),
        })?;
        if mounted.is_some() {
            return Err(CKR_OPERATION_ACTIVE.into());
        }

        let (transport, connector, identity) = crate::apple::cryptotokenkit::begin_nfc_mount()?;
        let nfc_connector = Arc::new(connector) as SharedConnector;
        let key = identity.physical_key().ok_or(CKR_TOKEN_NOT_RECOGNIZED)?;
        let inventory_key = CcidInventoryKey::Serial(key);
        let mut inventory = self
            .ccid_readers
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        if let Some(registration) = inventory.get_mut(&inventory_key) {
            let connector = registration
                .connector
                .as_ref()
                .cloned()
                .ok_or(CKR_TOKEN_NOT_RECOGNIZED)?;
            registration.fallback_connector = Some(nfc_connector.clone());
            if registration.reader_name.is_none() || !connector.is_present() {
                connector.apply_reader(nfc_connector)?;
                registration.reader_name = None;
                registration.using_fallback_connector = true;
            }
            let slot_ids = registration.slot_ids.clone();
            *mounted = Some(NfcMountRegistration { transport });
            return Ok(slot_ids);
        }
        drop(inventory);

        let connector = CcidDeviceConnector::new(identity.clone(), nfc_connector.clone());
        let reader_state = connector.reader_state();
        let device = reader_state.device.clone();
        let result = (|| {
            let _operation = device.lock_operation_with_message(
                crate::device::DeviceOperationKind::Ccid,
                "Discovering token applications…",
            )?;
            let mut slot_contexts = self
                .slot_contexts
                .write()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
            let mut ccid_fido_slots = HashMap::new();
            let slot_ids = self.insert_ccid_reader_slots(
                &mut slot_contexts,
                connector.clone() as SharedConnector,
                reader_state,
                &mut ccid_fido_slots,
                Some(identity),
            )?;
            if slot_ids.is_empty() {
                return Err(CKR_TOKEN_NOT_RECOGNIZED.into());
            }
            Ok(slot_ids)
        })();
        match result {
            Ok(slot_ids) => {
                let mut inventory = self
                    .ccid_readers
                    .lock()
                    .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
                inventory.insert(
                    inventory_key,
                    CcidReaderInventoryEntry {
                        reader_name: None,
                        connector: Some(connector),
                        fallback_connector: Some(nfc_connector),
                        using_fallback_connector: true,
                        inventory_presence: None,
                        slot_ids: slot_ids.clone(),
                    },
                );
                *mounted = Some(NfcMountRegistration { transport });
                Ok(slot_ids)
            }
            Err(error) => {
                transport.shutdown("NFC applet discovery or slot registration failed");
                Err(error)
            }
        }
    }

    #[cfg(target_os = "ios")]
    pub(super) fn refresh_nfc_discovery(&self) -> Result<(), Error> {
        if !self.nfc_discovery {
            return Ok(());
        }
        let mut attempted = self
            .nfc_discovery_attempted
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        if *attempted {
            return Ok(());
        }
        *attempted = true;
        drop(attempted);

        match self.mount_nfc() {
            Ok(slot_ids) => tracing::info!(
                target: "pkcs11rs::discovery",
                slots = ?slot_ids,
                outcome = "mounted",
                "NFC discovery completed"
            ),
            Err(error) => {
                tracing::info!(
                    target: "pkcs11rs::discovery",
                    outcome = "unavailable",
                    error = ?error,
                    "NFC discovery completed"
                );
                log!(1, "NFC discovery did not produce a token: {error:?}");
            }
        }
        Ok(())
    }

    pub(super) fn insert_ccid_reader_slots(
        &self,
        slot_contexts: &mut SlotContextRegistry,
        base_connector: SharedConnector,
        reader_state: Arc<PcscReaderState>,
        ccid_fido_slots: &mut HashMap<PhysicalDeviceKey, CcidFidoRegistration>,
        known_identity: Option<DeviceIdentity>,
    ) -> Result<Vec<CK_SLOT_ID>, Error> {
        let _operation = crate::logging::Operation::info(tracing::info_span!(
            target: "pkcs11rs::discovery",
            "ccid.probe_reader",
            reader = %base_connector.name()
        ));
        if known_identity
            .as_ref()
            .is_some_and(|identity| !self.serial_is_visible(&identity.serial))
        {
            return Ok(Vec::new());
        }
        base_connector.refresh()?;
        let reader_name = base_connector.name();
        if let Some(identity) = known_identity {
            reader_state
                .device
                .replace(base_connector.connection_epoch(), identity)?;
        } else {
            match YubiKeyClient.discover(base_connector.as_ref()) {
                Ok(info) => {
                    reader_state.device.replace(
                        base_connector.connection_epoch(),
                        DeviceIdentity {
                            manufacturer: String::from("Yubico"),
                            product: info.part_number.unwrap_or_else(|| String::from("YubiKey")),
                            serial: info.serial.unwrap_or_else(|| String::from("0")),
                            hardware_version: None,
                            firmware_version: info.version,
                        },
                    )?;
                }
                Err(error) => tracing::trace!(
                    target: "pkcs11rs::discovery",
                    reader = %reader_name,
                    ?error,
                    "YubiKey management metadata not available"
                ),
            }
        }

        if !self.serial_is_visible(
            &reader_state
                .device
                .identity(base_connector.connection_epoch())
                .serial,
        ) {
            return Ok(Vec::new());
        }
        let mut reader_slots = Vec::new();
        let mut reader_fido_slots = Vec::new();
        let mut discovered_applications = Vec::new();
        let mut next_reader_slot_id = slot_contexts.next_slot_id().ok_or(CKR_DEVICE_ERROR)?;
        for configuration in self.ccid_configurations.clone() {
            let application_label = ccid_application_label(configuration.application);
            tracing::debug!(
                target: "pkcs11rs::discovery",
                reader = %reader_name,
                application = application_label,
                "CCID applet probe started"
            );
            let applet_started = Instant::now();
            let slot_id = next_reader_slot_id;
            next_reader_slot_id = next_reader_slot_id.checked_add(1).ok_or(CKR_DEVICE_ERROR)?;
            let application_aid = self
                .ccid_aids
                .for_application(configuration.application)
                .to_vec();
            let response = match base_connector.select_application(&application_aid) {
                Ok(response) => response,
                Err(error) => {
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        reader = %reader_name,
                        application = application_label,
                        outcome = "not present or unavailable",
                        elapsed_us = applet_started.elapsed().as_micros() as u64,
                        "CCID applet probe completed"
                    );
                    tracing::trace!(
                        target: "pkcs11rs::discovery",
                        reader = %reader_name,
                        application = application_label,
                        ?error,
                        "CCID application not present"
                    );
                    continue;
                }
            };
            tracing::debug!(
                target: "pkcs11rs::discovery",
                reader = %reader_name,
                application = application_label,
                outcome = "present",
                elapsed_us = applet_started.elapsed().as_micros() as u64,
                "CCID applet probe completed"
            );
            discovered_applications.push(application_label.to_owned());
            reader_state.set_selected_application(
                &application_aid,
                response,
                base_connector.connection_epoch(),
            )?;
            let application_connector = PcscAppletConnector::new_configured(
                base_connector.clone(),
                &application_aid,
                configuration.secure_channel,
                reader_state.clone(),
                self.secure_channels.clone(),
                self.pinentry.clone(),
            );
            let application_connector: Rc<dyn Connector> = Rc::new(application_connector);
            let mut slot: Box<dyn Slot> = match configuration.application {
                CcidApplication::Piv => Box::new(PivSlot::new_with_device(
                    application_connector,
                    application_aid.clone(),
                    reader_state.device.clone(),
                )),
                CcidApplication::OpenPgp => Box::new(OpenPgpSlot::new_with_device(
                    application_connector,
                    application_aid.clone(),
                    reader_state.device.clone(),
                )),
                CcidApplication::Oath => Box::new(crate::backend::OathSlot::new(
                    application_connector,
                    application_aid,
                    reader_state.device.clone(),
                )),
                CcidApplication::HsmAuth => {
                    let hsmauth_slot = HsmAuthSlot::new_with_device(
                        application_connector,
                        application_aid,
                        reader_state.device.clone(),
                    );
                    Box::new(hsmauth_slot)
                }
                CcidApplication::IssuerSecurityDomain => {
                    Box::new(IssuerSecurityDomainSlot::new_with_device(
                        application_connector,
                        application_aid,
                        reader_state.device.clone(),
                    ))
                }
                CcidApplication::Fido2 => {
                    let fido_slot = Fido2Slot::new_switchable_with_device(
                        application_connector,
                        application_aid,
                        reader_state.device.clone(),
                    );
                    if let Some(key) = fido_slot.physical_device_key() {
                        reader_fido_slots.push((
                            key,
                            slot_id,
                            configuration.secure_channel.is_some(),
                        ));
                    }
                    Box::new(fido_slot)
                }
            };
            if slot.is_present() {
                if let Err(error) = slot.init_slot() {
                    log!(
                        1,
                        "CCID application initialization failed for reader {}, applet {}: {:?}",
                        reader_name,
                        application_label,
                        error
                    );
                    slot.set_discovery_error(&error);
                } else {
                    slot.clear_discovery_error();
                }
            }
            let token_objects = if slot.is_present() {
                match slot.token_objects(slot_id) {
                    Ok(objects) => objects,
                    Err(error) => {
                        tracing::debug!(
                            target: "pkcs11rs::discovery",
                            reader = %reader_name,
                            application = application_label,
                            ?error,
                            "CCID object discovery failed"
                        );
                        slot.set_discovery_error(&error);
                        Vec::new()
                    }
                }
            } else {
                Vec::new()
            };
            reader_slots.push((slot_id, slot, token_objects));
        }

        if reader_slots.is_empty() {
            return Ok(Vec::new());
        }
        let inserted_slot_ids = slot_contexts.insert_slot_contexts(
            reader_slots,
            self.handles.clone(),
            self.pinentry.clone(),
            self.trust_store.clone(),
            self.token_storage.as_ref(),
        )?;
        tracing::debug!(
            target: "pkcs11rs::discovery",
            reader = %reader_name,
            applications = ?discovered_applications,
            slots = ?inserted_slot_ids,
            "CCID reader slots registered"
        );
        for (key, slot_id, secure_channel) in reader_fido_slots {
            if inserted_slot_ids.contains(&slot_id) {
                ccid_fido_slots.insert(
                    key,
                    CcidFidoRegistration {
                        slot_id,
                        secure_channel,
                    },
                );
            }
        }
        Ok(inserted_slot_ids)
    }

    pub(super) fn reconcile_ccid_readers(
        &self,
        slot_contexts: &mut SlotContextRegistry,
        ccid_fido_slots: &mut HashMap<PhysicalDeviceKey, CcidFidoRegistration>,
    ) -> Result<HashMap<PhysicalDeviceKey, Arc<DeviceContext>>, Error> {
        let readers = match self.enumerate_ccid_readers() {
            Ok(readers) => readers,
            Err(error) => {
                tracing::info!(
                    target: "pkcs11rs::discovery",
                    readers = ?Vec::<String>::new(),
                    outcome = "failed",
                    "CCID reader discovery completed"
                );
                log!(1, "CCID reader enumeration failed: {:?}", error);
                return Ok(HashMap::new());
            }
        };
        let mut readers_by_name = HashMap::new();
        for reader in readers {
            let name = reader.connector.name();
            if readers_by_name.insert(name.clone(), reader).is_some() {
                log!(
                    1,
                    "CCID enumeration returned duplicate reader name {}",
                    name
                );
                return Err(CKR_DEVICE_ERROR.into());
            }
        }
        let mut readers = readers_by_name;
        let embedded_yubikey_names = readers
            .iter()
            .filter_map(|(name, reader)| {
                reader
                    .embedded_id
                    .as_ref()
                    .map(|id| (id.clone(), name.clone()))
            })
            .collect::<HashMap<_, _>>();
        let mut enumerated_reader_names = readers.keys().cloned().collect::<Vec<_>>();
        enumerated_reader_names.sort();
        tracing::info!(
            target: "pkcs11rs::discovery",
            readers = ?enumerated_reader_names,
            "CCID reader discovery completed"
        );
        let mut inventory = self
            .ccid_readers
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        let mut ccid_devices = HashMap::new();
        for (key, entry) in inventory.iter_mut() {
            let current_name = match key {
                CcidInventoryKey::EmbeddedVirtualYubiKey(id) => {
                    embedded_yubikey_names.get(id).cloned()
                }
                _ => entry.reader_name.clone(),
            };
            let Some(name) = current_name else {
                #[cfg(target_os = "ios")]
                if entry.using_fallback_connector {
                    if let CcidInventoryKey::Serial(key) = key {
                        let connector = entry.connector.as_ref().ok_or(CKR_DEVICE_ERROR)?;
                        ccid_devices
                            .entry(key.clone())
                            .or_insert_with(|| connector.reader_state().device.clone());
                    }
                    continue;
                }
                if let Some(connector) = &entry.connector {
                    connector.mark_inventory_absent();
                }
                continue;
            };
            let Some(candidate) = readers.remove(&name) else {
                #[cfg(target_os = "ios")]
                if let (Some(connector), Some(fallback_connector)) =
                    (&entry.connector, &entry.fallback_connector)
                {
                    if let Err(error) = connector.apply_reader(fallback_connector.clone()) {
                        tracing::debug!(
                            target: "pkcs11rs::discovery",
                            reader = %name,
                            ?error,
                            "failed to fall back from USB to NFC transport"
                        );
                    } else {
                        entry.reader_name = None;
                        entry.using_fallback_connector = true;
                        continue;
                    }
                }
                if let Some(connector) = &entry.connector {
                    connector.mark_inventory_absent();
                }
                if let Some(presence) = &entry.inventory_presence {
                    presence.store(false, std::sync::atomic::Ordering::Release);
                }
                tracing::debug!(
                    target: "pkcs11rs::discovery",
                    reader = %name,
                    slots = ?entry.slot_ids,
                    present = false,
                    "CCID registered device reconciled"
                );
                continue;
            };

            if let Some(connector) = &entry.connector {
                connector.mark_inventory_present();
                let device = connector.reader_state().device.clone();
                let refreshed = device
                    .lock_operation_with_message(
                        crate::device::DeviceOperationKind::Ccid,
                        "Checking token presence…",
                    )
                    .and_then(|_operation| connector.refresh());
                if connector.take_mismatched_serial().is_some() {
                    connector.mark_inventory_absent();
                    entry.reader_name = None;
                    readers.insert(name.clone(), candidate);
                    tracing::info!(
                        target: "pkcs11rs::discovery",
                        reader = %name,
                        slots = ?entry.slot_ids,
                        "CCID reader now contains a different serial"
                    );
                    continue;
                }
                if let Err(error) = refreshed {
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        reader = %name,
                        ?error,
                        "CCID serial-owned device refresh failed"
                    );
                }
                if connector.is_present()
                    && let CcidInventoryKey::Serial(key) = key
                {
                    ccid_devices
                        .entry(key.clone())
                        .or_insert_with(|| connector.reader_state().device.clone());
                }
            } else if let Some(presence) = &entry.inventory_presence {
                presence.store(true, std::sync::atomic::Ordering::Release);
            }

            tracing::debug!(
                target: "pkcs11rs::discovery",
                reader = %name,
                slots = ?entry.slot_ids,
                present = true,
                "CCID registered device reconciled"
            );
        }

        for (name, reader) in readers {
            let embedded_id = reader.embedded_id.clone();
            let device = reader.reader_state.device.clone();
            let discovered_identity = (|| {
                let _operation = device.lock_operation_with_message(
                    crate::device::DeviceOperationKind::Ccid,
                    "Identifying token…",
                )?;
                reader.connector.refresh()?;
                YubiKeyClient.discover_for_inventory(reader.connector.as_ref(), |serial| {
                    !self.serial_is_visible(serial)
                        || (embedded_id.is_none()
                            && inventory.contains_key(&CcidInventoryKey::Serial(
                                PhysicalDeviceKey::YubicoSerial(serial.to_owned()),
                            )))
                })
            })();

            let Ok((serial, device_info)) = discovered_identity else {
                tracing::debug!(
                    target: "pkcs11rs::discovery",
                    reader = %name,
                    error = ?discovered_identity.err(),
                    "CCID management identity discovery failed"
                );
                if embedded_id.is_some() {
                    log!(
                        1,
                        "Embedded virtual YubiKey {} did not expose its required management applet",
                        name
                    );
                    continue;
                }
                if self.slot_serials.is_some() {
                    // A configured device serial cannot match an unidentified
                    // reader. Do not probe unrelated applets to guess one.
                    continue;
                }
                let discovered = (|| {
                    let _operation = device.lock_operation_with_message(
                        crate::device::DeviceOperationKind::Ccid,
                        "Discovering token applications…",
                    )?;
                    self.insert_ccid_reader_slots(
                        slot_contexts,
                        reader.connector.clone(),
                        reader.reader_state.clone(),
                        ccid_fido_slots,
                        None,
                    )
                })();
                match discovered {
                    Ok(slot_ids) if !slot_ids.is_empty() => {
                        inventory.insert(
                            CcidInventoryKey::TransientReader(name.clone()),
                            CcidReaderInventoryEntry {
                                reader_name: Some(name),
                                connector: None,
                                #[cfg(target_os = "ios")]
                                fallback_connector: None,
                                #[cfg(target_os = "ios")]
                                using_fallback_connector: false,
                                inventory_presence: reader.inventory_presence,
                                slot_ids,
                            },
                        );
                    }
                    Ok(_) => {}
                    Err(error) => log!(1, "CCID reader {} discovery failed: {:?}", name, error),
                }
                continue;
            };

            let physical_key = PhysicalDeviceKey::YubicoSerial(serial.clone());
            let inventory_key = embedded_id
                .clone()
                .map(CcidInventoryKey::EmbeddedVirtualYubiKey)
                .unwrap_or_else(|| CcidInventoryKey::Serial(physical_key.clone()));
            if let Some(entry) = inventory.get_mut(&inventory_key) {
                let Some(connector) = &entry.connector else {
                    continue;
                };
                if let Err(error) = connector.apply_reader(reader.connector) {
                    log!(1, "CCID reader {} rebind failed: {:?}", name, error);
                    continue;
                }
                entry.reader_name = Some(name);
                #[cfg(target_os = "ios")]
                {
                    entry.using_fallback_connector = false;
                }
                if embedded_id.is_none() {
                    ccid_devices
                        .entry(physical_key)
                        .or_insert_with(|| connector.reader_state().device.clone());
                }
                continue;
            }

            let identity = DeviceIdentity {
                manufacturer: String::from("Yubico"),
                product: device_info
                    .as_ref()
                    .and_then(|info| info.part_number.clone())
                    .unwrap_or_else(|| String::from("YubiKey")),
                serial,
                hardware_version: None,
                firmware_version: device_info.and_then(|info| info.version),
            };

            let excluded = !self.serial_is_visible(&identity.serial);
            let connector = CcidDeviceConnector::new(identity.clone(), reader.connector);
            let reader_state = connector.reader_state();
            let device = reader_state.device.clone();
            let discovered = (|| {
                let _operation = device.lock_operation_with_message(
                    crate::device::DeviceOperationKind::Ccid,
                    "Discovering token applications…",
                )?;
                self.insert_ccid_reader_slots(
                    slot_contexts,
                    connector.clone() as SharedConnector,
                    reader_state,
                    ccid_fido_slots,
                    Some(identity),
                )
            })();
            match discovered {
                Ok(slot_ids) if !slot_ids.is_empty() || excluded => {
                    if embedded_id.is_none() {
                        ccid_devices
                            .entry(physical_key)
                            .or_insert_with(|| connector.reader_state().device.clone());
                    }
                    inventory.insert(
                        inventory_key,
                        CcidReaderInventoryEntry {
                            reader_name: Some(name),
                            connector: Some(connector),
                            #[cfg(target_os = "ios")]
                            fallback_connector: None,
                            #[cfg(target_os = "ios")]
                            using_fallback_connector: false,
                            inventory_presence: None,
                            slot_ids,
                        },
                    );
                }
                Ok(_) => {}
                Err(error) => log!(1, "CCID reader {} discovery failed: {:?}", name, error),
            }
        }
        Ok(ccid_devices)
    }
}
