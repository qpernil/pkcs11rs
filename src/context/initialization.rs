use super::*;

impl ModuleContext {
    #[allow(unused_mut)]
    pub(crate) fn new_with_configuration(
        configuration: ModuleConfiguration,
    ) -> Result<ModuleContext, Error> {
        Self::new_configured(configuration, true)
    }

    pub(crate) fn private_slot(slot: Box<dyn Slot>) -> Result<Self, Error> {
        let mut context = Self::new_configured(ModuleConfiguration::private_software()?, false)?;
        context.private_instance = true;
        let registry = context
            .slot_contexts
            .get_mut()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        registry.insert_slot_contexts(
            vec![(1, slot, Vec::new())],
            context.handles.clone(),
            context.pinentry.clone(),
            context.trust_store.clone(),
            None,
        )?;
        registry.discovered = true;
        Ok(context)
    }

    /// A routing view of an existing slot, sharing its backend, authorization,
    /// objects and handle allocator. It owns only sessions opened through it.
    pub(crate) fn for_auth_slot(child: Arc<Mutex<SlotContext>>) -> Result<Self, Error> {
        let mut context = Self::new_configured(ModuleConfiguration::private_software()?, false)?;
        context.private_instance = true;
        let slot_id;
        {
            // Preparation must happen outside an operation on this source slot.
            // In particular, a slot cannot bootstrap authentication using itself.
            let slot = child
                .try_lock()
                .map_err(|_| Error::from(CKR_FUNCTION_FAILED))?;
            slot_id = slot.slot_id;
            context.handles = slot.handles.clone();
            context.pinentry = slot.pinentry.clone();
            context.trust_store = slot.trust_store.clone();
        }
        let registry = context
            .slot_contexts
            .get_mut()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        registry.slots.insert(slot_id, child);
        registry.discovered = true;
        Ok(context)
    }

    #[allow(unused_mut)]
    pub(super) fn new_configured(
        configuration: ModuleConfiguration,
        _fixtures: bool,
    ) -> Result<Self, Error> {
        #[cfg(feature = "abi-tests")]
        let _ = (configuration.yubihsm_public_discovery.as_ref(),);
        let logging = crate::logging::configured_dispatch(configuration.logging_level);
        let module_logging = logging.clone();
        let _logging_guard = logging.as_ref().map(tracing::dispatcher::set_default);
        let pinentry = Arc::new(pinentry::Pinentry::from_configuration(
            configuration.pinentry,
        )?);
        let handles = Arc::new(HandleCounters::new());
        let trust_store = Arc::new(crate::yubihsm::trust::TrustStore::new_with_prefix(
            configuration.yubihsm_device_trust_prefix.clone(),
        ));
        #[cfg(feature = "abi-tests")]
        let mut slots = if _fixtures {
            HashMap::from([
                (ABI_TEST_SLOT_ID, Box::new(AbiTestSlot) as Box<dyn Slot>),
                (
                    ABI_TEST_PIV_SLOT_ID,
                    Box::new(abi_test_piv_slot()?) as Box<dyn Slot>,
                ),
                (
                    ABI_TEST_SCP03_SLOT_ID,
                    Box::new(AbiScp03Slot::new("SCP03")?) as Box<dyn Slot>,
                ),
                (
                    ABI_TEST_SCP11_SLOT_ID,
                    Box::new(AbiScp03Slot::new("SCP11A")?) as Box<dyn Slot>,
                ),
            ])
        } else {
            HashMap::new()
        };
        #[cfg(feature = "abi-tests")]
        if _fixtures {
            slots.extend(abi_test_yubihsm_slots()?);
        }
        let hardware_discovery = configuration.hardware_discovery;
        let yubihsm_urls = configuration.yubihsm_urls;
        let software_slots = configuration.software_slots;
        let token_storage = configured_token_storage(configuration.token_storage)?;
        let software_discovery_pins = if token_storage.is_some() {
            configuration.software_discovery_pins
        } else {
            HashMap::new()
        };
        let yubihsm_http_tls = configured_yubihsm_http_tls(
            configuration.yubihsm_tls_client_certificate_bundle,
            configuration.yubihsm_tls_client_private_key,
            configuration.yubihsm_tls_ca_certificate_bundle,
            pinentry.as_ref(),
        )?;
        #[cfg(not(feature = "abi-tests"))]
        let yubihsm_public_discovery_config =
            configured_yubihsm_public_discovery_credential_with_pinentry(
                configuration.yubihsm_public_discovery,
                pinentry.as_ref(),
            )?;
        #[cfg(feature = "abi-tests")]
        let yubihsm_public_discovery_config = None;
        let secure_channels = Arc::new(configuration.secure_channels);
        let auth_slots = Arc::new(crate::auth_slots::AuthSlots::default());
        #[cfg(feature = "embedded-virtual-yubikey")]
        let embedded_yubikeys = configuration
            .embedded_yubikeys
            .into_iter()
            .map(|yubikey| {
                let mut applets = virtual_yubikey_core::AppletConfiguration {
                    issuer_security_domain: false,
                    management: true,
                    hsmauth: false,
                    oath: false,
                    openpgp: false,
                    piv: false,
                    fido2: false,
                    u2f: false,
                };
                for applet in yubikey.applets {
                    match applet {
                        CcidApplication::Piv => applets.piv = true,
                        CcidApplication::OpenPgp => applets.openpgp = true,
                        CcidApplication::Oath => applets.oath = true,
                        CcidApplication::HsmAuth => applets.hsmauth = true,
                        CcidApplication::IssuerSecurityDomain => {
                            applets.issuer_security_domain = true
                        }
                        CcidApplication::Fido2 => {
                            applets.fido2 = true;
                            applets.u2f = true;
                        }
                    }
                }
                let persistent_root = if yubikey.persistent {
                    Some(
                        token_storage
                            .as_ref()
                            .ok_or(CKR_ARGUMENTS_BAD)?
                            .embedded_yubikey_root(&yubikey.id),
                    )
                } else {
                    None
                };
                let connector = Arc::new(EmbeddedVirtualYubiKeyConnector::configured(
                    yubikey.name,
                    yubikey.serial,
                    applets,
                    persistent_root,
                )?);
                let connector = connector as SharedConnector;
                let reader_state = Arc::new(PcscReaderState::new(Arc::new(
                    crate::device::DeviceContext::new(crate::device::DeviceIdentity::unknown(
                        connector.manufacturer(),
                        connector.product(),
                    )),
                )));
                Ok(EmbeddedVirtualYubiKey {
                    id: yubikey.id,
                    connector,
                    reader_state,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let mut context = ModuleContext {
            logging: module_logging,
            hardware_discovery,
            software_slots,
            in_memory_software_slots: configuration.in_memory_software_slots,
            platform_enabled: configuration.platform_enabled,
            software_discovery_pins,
            ccid_readers: Mutex::new(HashMap::new()),
            ccid_provider: CcidProvider::new(hardware_discovery),
            #[cfg(feature = "embedded-virtual-yubikey")]
            embedded_yubikeys,
            yubihsm_urls,
            yubihsm_http_tls,
            yubihsm_http_endpoints: Mutex::new(HashMap::new()),
            yubihsm_recreate_sessions: configuration.yubihsm_recreate_sessions,
            yubihsm_public_discovery_config,
            yubihsm_device_trust_prefix: configuration.yubihsm_device_trust_prefix,
            ccid_configurations: configuration.ccid_configurations,
            ccid_aids: configuration.ccid_aids,
            nfc_discovery: configuration.nfc_discovery,
            #[cfg(target_os = "ios")]
            nfc_discovery_attempted: Mutex::new(false),
            #[cfg(target_os = "ios")]
            nfc_mount: Mutex::new(None),
            secure_channels,
            token_storage,
            handles: handles.clone(),
            pinentry: pinentry.clone(),
            trust_store: trust_store.clone(),
            auth_slots: auth_slots.clone(),
            private_instance: false,
            discovery_refresh: Mutex::new(None),
            discovery_refresh_interval: configuration.discovery_refresh_interval,
            slot_serials: configuration.slot_serials,
            slot_contexts: RwLock::new(SlotContextRegistry::new(auth_slots)),
        };
        #[cfg(feature = "abi-tests")]
        for (slot_id, slot) in {
            let mut slots = slots.into_iter().collect::<Vec<_>>();
            slots.sort_by_key(|(slot_id, _)| *slot_id);
            slots
        } {
            let discover_objects = !cfg!(test);
            let mut token_objects = if discover_objects {
                slot.token_objects(slot_id)?
            } else {
                Vec::new()
            };
            let initial_token_objects = if slot_id == ABI_TEST_SLOT_ID {
                Vec::new()
            } else {
                std::mem::take(&mut token_objects)
            };
            let mut child = SlotContext::new(
                slot_id,
                slot,
                initial_token_objects,
                handles.clone(),
                pinentry.clone(),
                trust_store.clone(),
            )?;
            if slot_id == ABI_TEST_SLOT_ID {
                let mut objects = default_objects()?.into_iter().collect::<Vec<_>>();
                objects.sort_by_key(|(handle, _)| *handle);
                for (_, object) in objects {
                    child.insert_object(object)?;
                }
                child.reconcile_slot_token_objects(slot_id, token_objects)?;
            }
            context
                .slot_contexts
                .get_mut()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?
                .insert(slot_id, Arc::new(Mutex::new(child)));
        }
        log!(2, "ModuleContext.new {:?}", context);
        Ok(context)
    }

    pub(super) fn new_yubihsm_slot_context(
        slot_id: CK_SLOT_ID,
        slot: Box<dyn Slot>,
        discover_objects: bool,
        handles: Arc<HandleCounters>,
        pinentry: Arc<pinentry::Pinentry>,
        trust_store: Arc<crate::yubihsm::trust::TrustStore>,
    ) -> Result<SlotContext, Error> {
        let mut object_error = None;
        let token_objects = if discover_objects && slot.is_present() {
            match slot.token_objects(slot_id) {
                Ok(objects) => objects,
                Err(error) => {
                    object_error = Some(error);
                    slot.profile_objects(slot_id)
                }
            }
        } else {
            Vec::new()
        };
        let mut context =
            SlotContext::new(slot_id, slot, token_objects, handles, pinentry, trust_store)?;
        if let Some(error) = object_error {
            let _ = context.state.finish_token_object_refresh(Err(error));
        }
        Ok(context)
    }

    #[cfg(test)]
    pub(crate) fn insert_yubihsm_slot(
        &self,
        slot_id: CK_SLOT_ID,
        slot: Box<dyn Slot>,
    ) -> Result<(), Error> {
        let mut slot_contexts = self
            .slot_contexts
            .write()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        Self::insert_yubihsm_slot_with_discovery(
            &mut slot_contexts,
            slot_id,
            slot,
            true,
            self.handles.clone(),
            self.pinentry.clone(),
            self.trust_store.clone(),
        )
    }

    #[cfg(test)]
    fn insert_yubihsm_slot_with_discovery(
        slot_contexts: &mut SlotContextRegistry,
        slot_id: CK_SLOT_ID,
        slot: Box<dyn Slot>,
        discover_objects: bool,
        handles: Arc<HandleCounters>,
        pinentry: Arc<pinentry::Pinentry>,
        trust_store: Arc<crate::yubihsm::trust::TrustStore>,
    ) -> Result<(), Error> {
        let context = Self::new_yubihsm_slot_context(
            slot_id,
            slot,
            discover_objects,
            handles,
            pinentry,
            trust_store,
        )?;
        slot_contexts.insert_yubihsm_slot_context(slot_id, context)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn insert_pcsc_slots(
        &self,
        slots: Vec<(CK_SLOT_ID, Box<dyn Slot>)>,
    ) -> Result<(), Error> {
        let slots = slots
            .into_iter()
            .map(|(slot_id, slot)| {
                let token_objects = slot.token_objects(slot_id)?;
                Ok((slot_id, slot, token_objects))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        self.slot_contexts
            .write()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?
            .insert_slot_contexts(
                slots,
                self.handles.clone(),
                self.pinentry.clone(),
                self.trust_store.clone(),
                self.token_storage.as_ref(),
            )
            .map(|_| ())
    }
    pub(crate) fn get_info(&self, info: &mut CK_INFO) -> Result<(), Error> {
        info.cryptokiVersion.major = 3;
        info.cryptokiVersion.minor = 2;
        info.libraryVersion.major = 1;
        info.libraryVersion.minor = 0;
        info.flags = 0;
        str_pad(crate::MODULE_DESCRIPTION, &mut info.libraryDescription);
        str_pad(crate::MODULE_MANUFACTURER, &mut info.manufacturerID);
        Ok(())
    }
}
