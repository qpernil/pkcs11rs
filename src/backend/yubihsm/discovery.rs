use super::*;

impl YubiHsmSlot {
    pub(super) fn read_object_value_with_public_discovery(
        &self,
        id: u16,
        object_type: u8,
    ) -> Result<Vec<u8>, Error> {
        for attempt in 0..2 {
            self.ensure_read_session()?;
            match self.read_object_value_by_id(self.session.as_ref(), id, object_type) {
                Ok(value) => {
                    log!(
                        2,
                        "YubiHSM public discovery cached object {} type {} from {}",
                        id,
                        object_type,
                        self.connector.name()
                    );
                    return Ok(value);
                }
                Err(error) => {
                    let invalidated = matches!(
                        *self
                            .session
                            .try_borrow()
                            .map_err(|_| Error::from(CKR_CANT_LOCK))?,
                        YubiHsmSessionState::LoggedOut
                    );
                    if !invalidated || attempt == 1 {
                        return Err(error);
                    }
                    log!(
                        2,
                        "YubiHSM public discovery session was invalidated on {}; reopening once",
                        self.connector.name()
                    );
                }
            }
        }
        Err(CKR_DEVICE_ERROR.into())
    }

    pub(super) fn bind_cached_object_value(
        &self,
        info: &YubiHsmObjectInfo,
        objects: &mut [TokenObject],
    ) -> Result<(), Error> {
        if !matches!(info.object_type, YUBIHSM_OPAQUE | YUBIHSM_TEMPLATE) {
            return Ok(());
        }
        let cached = self.object_value_cache_entry(info)?;
        for object in objects {
            if let KeyMaterial::YubiHsm {
                object_type, value, ..
            } = &mut object.material
                && *object_type == YUBIHSM_OPAQUE
            {
                *value = cached.clone();
            }
        }
        Ok(())
    }

    pub(super) fn discover_objects(
        &self,
        session: &impl YubiHsmSessionCell,
    ) -> Result<YubiHsmDiscoveredObjects, Error> {
        let listed = send_yubihsm_secure_command(
            self.connector.as_ref(),
            session,
            &YubiHsmCommand::list_objects(&[])?,
        )?;
        let listed = parse_yubihsm_object_list(&listed)?;
        log!(
            2,
            "YubiHSM discovery listed {} hardware objects on {}",
            listed.len(),
            self.connector.name()
        );
        let mut discovered = Vec::new();
        let mut legacy_metadata = HashMap::new();
        let mut ambiguous_legacy_metadata = HashSet::new();
        let mut canonical_metadata = HashMap::new();
        let mut ambiguous_canonical_metadata = HashSet::new();
        let mut canonical_metadata_present = HashSet::new();
        let mut related_metadata = HashMap::<_, Vec<_>>::new();
        for entry in listed {
            let info =
                self.listed_object_info(session, entry.id, entry.object_type, entry.sequence)?;
            if info.object_type == YUBIHSM_OPAQUE && info.algorithm == YUBIHSM_ALGO_OPAQUE_DATA {
                if info.label.starts_with(YUBIHSM_STORED_OBJECT_LABEL_PREFIX) {
                    discovered.push(YubiHsmDiscoveredObject {
                        info,
                        public_key: None,
                    });
                    continue;
                }
                let Some((format, (target_sequence, target_type, target_id))) =
                    yubihsm_metadata_label(&info.label)
                else {
                    discovered.push(YubiHsmDiscoveredObject {
                        info,
                        public_key: None,
                    });
                    continue;
                };
                related_metadata
                    .entry(YubiHsmMetadataTarget {
                        object: YubiHsmObjectKey::new(target_type, target_id),
                        sequence: target_sequence,
                    })
                    .or_default()
                    .push((info.id, info.sequence));
                let label_scope = YubiHsmMetadataScope {
                    target: YubiHsmMetadataTarget {
                        object: YubiHsmObjectKey::new(target_type, target_id),
                        sequence: target_sequence,
                    },
                    domains: info.domains,
                };
                if format == YubiHsmMetadataPhysicalFormat::CanonicalCbor {
                    canonical_metadata_present.insert(label_scope);
                }
                let value = self.read_opaque_with_session(&info, session)?;
                match parse_yubihsm_pkcs11_metadata(&info, &value) {
                    Ok(metadata) => {
                        let target = YubiHsmMetadataScope {
                            target: YubiHsmMetadataTarget {
                                object: YubiHsmObjectKey::new(
                                    metadata.target_type,
                                    metadata.target_id,
                                ),
                                sequence: metadata.target_sequence,
                            },
                            domains: info.domains,
                        };
                        let (selected, ambiguous) = match format {
                            YubiHsmMetadataPhysicalFormat::LegacyMdb1 => {
                                (&mut legacy_metadata, &mut ambiguous_legacy_metadata)
                            }
                            YubiHsmMetadataPhysicalFormat::CanonicalCbor => {
                                (&mut canonical_metadata, &mut ambiguous_canonical_metadata)
                            }
                        };
                        if !ambiguous.contains(&target) {
                            if selected.remove(&target).is_some() {
                                ambiguous.insert(target);
                                log!(
                                    2,
                                    "YubiHSM has duplicate {:?} PKCS11 metadata for object type {:02x} ID {:04x}",
                                    format,
                                    target.target.object.object_type,
                                    target.target.object.id
                                );
                            } else {
                                selected.insert(target, metadata);
                            }
                        }
                        continue;
                    }
                    Err(error) => log!(
                        2,
                        "YubiHSM opaque object {} has a metadata label but invalid contents: {:?}",
                        info.id,
                        error
                    ),
                }
                continue;
            }
            let public_key = if yubihsm_object_has_public_key(&info) {
                match self.public_key_with_session(&info, session) {
                    Ok(public_key) => Some(public_key),
                    Err(error) => {
                        log!(
                            2,
                            "YubiHSM discovery skipped object type {:02x} ID {:04x} on {} because its public key is invalid: {:?}",
                            info.object_type,
                            info.id,
                            self.connector.name(),
                            error
                        );
                        continue;
                    }
                }
            } else {
                None
            };
            discovered.push(YubiHsmDiscoveredObject { info, public_key });
        }
        let mut pkcs11_metadata = legacy_metadata;
        for target in ambiguous_legacy_metadata {
            pkcs11_metadata.remove(&target);
        }
        for target in canonical_metadata_present {
            pkcs11_metadata.remove(&target);
        }
        for (target, metadata) in canonical_metadata {
            if !ambiguous_canonical_metadata.contains(&target) {
                pkcs11_metadata.insert(target, metadata);
            }
        }
        log!(
            2,
            "YubiHSM discovery resolved {} objects and {} PKCS11 metadata records on {}",
            discovered.len(),
            pkcs11_metadata.len(),
            self.connector.name()
        );
        self.replace_metadata_links(related_metadata)?;
        Ok(YubiHsmDiscoveredObjects {
            objects: discovered,
            metadata: pkcs11_metadata,
        })
    }

    fn object_generation(&self, info: &YubiHsmObjectInfo) -> Result<u64, Error> {
        let key = YubiHsmObjectKey::from_info(info);
        let mut generations = self
            .object_generations
            .try_borrow_mut()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?;
        if let Some((sequence, generation)) = generations.get(&key)
            && *sequence == info.sequence
        {
            return Ok(*generation);
        }
        let generation = self.next_object_generation.get();
        self.next_object_generation
            .set(generation.checked_add(1).ok_or(CKR_DEVICE_MEMORY)?);
        generations.insert(key, (info.sequence, generation));
        Ok(generation)
    }

    fn build_public_discovery_objects(
        &self,
        slot_id: CK_SLOT_ID,
        session: &impl YubiHsmSessionCell,
    ) -> Result<Vec<TokenObject>, Error> {
        let YubiHsmDiscoveredObjects {
            objects: discovered,
            mut metadata,
        } = self.discover_objects(session)?;
        let mut candidates = Vec::new();
        'discovered: for YubiHsmDiscoveredObject { info, public_key } in discovered {
            if info.label.starts_with(YUBIHSM_STORED_OBJECT_LABEL_PREFIX) {
                continue;
            }
            let certificate = if info.object_type == YUBIHSM_OPAQUE
                && info.algorithm == YUBIHSM_ALGO_OPAQUE_X509_CERTIFICATE
            {
                Some(self.read_opaque_with_session(&info, session)?)
            } else {
                None
            };
            self.object_generation(&info)?;
            let attribute_metadata = metadata
                .remove(&YubiHsmMetadataScope {
                    target: YubiHsmMetadataTarget {
                        object: YubiHsmObjectKey::from_info(&info),
                        sequence: info.sequence,
                    },
                    domains: info.domains,
                })
                .filter(|metadata| {
                    metadata
                        .primary_class
                        .is_none_or(|class| class == yubihsm_object_class(&info))
                });
            let mut objects = match yubihsm_token_objects_with_metadata(
                slot_id,
                info.clone(),
                public_key,
                attribute_metadata.as_ref(),
            ) {
                Ok(objects) => objects,
                Err(error) => {
                    log!(
                        2,
                        "YubiHSM public discovery skipped object type {:02x} ID {:04x} on {} because it could not be represented in PKCS11: {:?}",
                        info.object_type,
                        info.id,
                        self.connector.name(),
                        error
                    );
                    continue;
                }
            };
            self.bind_cached_object_value(&info, &mut objects)?;
            for object in &mut objects {
                if object.class == CKO_CERTIFICATE as CK_OBJECT_CLASS {
                    let certificate = certificate.as_deref().ok_or(CKR_DEVICE_ERROR)?;
                    if piv_certificate_attribute(certificate, CKA_SUBJECT as CK_ATTRIBUTE_TYPE)
                        .is_none()
                    {
                        log!(
                            2,
                            "YubiHSM public discovery rejected certificate {:?} with CKA_ID {:02x?} on {} because its X.509 value is invalid",
                            object.label,
                            object.id,
                            self.connector.name()
                        );
                        continue 'discovered;
                    }
                    object.private = false;
                }
            }
            candidates.append(&mut objects);
        }

        let certificate_count = candidates
            .iter()
            .filter(|object| object.class == CKO_CERTIFICATE as CK_OBJECT_CLASS)
            .count();
        let public_key_count = candidates
            .iter()
            .filter(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
            .count();
        let private_key_count = candidates
            .iter()
            .filter(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
            .count();
        log!(
            2,
            "YubiHSM public discovery found {} certificates, {} public keys, and {} private key references on {}",
            certificate_count,
            public_key_count,
            private_key_count,
            self.connector.name()
        );
        let objects = candidates
            .into_iter()
            .filter(|object| {
                let retained = !object.private;
                log!(
                    2,
                    "YubiHSM public discovery {} class {:#x} object {:?} with CKA_ID {:02x?} on {} because {}",
                    if retained { "retained" } else { "filtered" },
                    object.class,
                    object.label,
                    object.id,
                    self.connector.name(),
                    if retained {
                        "CKA_PRIVATE is false"
                    } else {
                        "CKA_PRIVATE is true"
                    }
                );
                retained
            })
            .collect::<Vec<_>>();
        log!(
            2,
            "YubiHSM public discovery selected {} public PKCS11 objects on {}",
            objects.len(),
            self.connector.name()
        );
        Ok(objects)
    }

    pub(super) fn public_discovery_available(&self, slot_id: CK_SLOT_ID) -> bool {
        if self.synchronize_caches().is_err() {
            return false;
        }
        let Some(config) = self.public_discovery_config.as_ref() else {
            return false;
        };
        match self.object_cache.try_borrow() {
            Ok(state) if matches!(state.discovery, YubiHsmDiscoveryCache::Available { .. }) => {
                return true;
            }
            Ok(state) if state.discovery == YubiHsmDiscoveryCache::Failed => return false,
            Err(_) => return false,
            _ => {}
        }
        if self.has_session_role(YubiHsmSessionRole::User) {
            return false;
        }
        let selected = match self.select_explicit_login(config.login()) {
            Ok(selected) => selected,
            Err(error) => {
                log!(
                    1,
                    "YubiHSM public discovery cannot resolve its authentication source on {}: {:?}; discovery remains retryable",
                    self.connector.name(),
                    error
                );
                return false;
            }
        };
        {
            let Ok(mut state) = self.object_cache.try_borrow_mut() else {
                return false;
            };
            if state.discovery != YubiHsmDiscoveryCache::Unattempted {
                return false;
            }
            state.discovery = YubiHsmDiscoveryCache::Failed;
        }

        log!(
            2,
            "YubiHSM public discovery starting on {} with authentication key {:04x}",
            self.connector.name(),
            config.authkey_id
        );
        let session = self.authenticate_public_discovery_selected(config, selected);
        let session = match session {
            Ok((session, _, reauthentication)) => (session, reauthentication),
            Err(error) => {
                log!(
                    1,
                    "YubiHSM pre-login authentication failed on {} with authentication key {:04x}: {:?}",
                    self.connector.name(),
                    config.authkey_id,
                    error
                );
                return false;
            }
        };
        log!(
            2,
            "YubiHSM public discovery authenticated on {}",
            self.connector.name()
        );
        let (session, reauthentication) = session;
        let session = RefCell::new(Some(session));
        let discovery: Result<(Vec<TokenObject>, u16), Error> = (|| {
            let info = self.authentication_key_info(&session, config.authkey_id)?;
            if !yubihsm_capability(&info.capabilities, 0) {
                return Err(CKR_FUNCTION_REJECTED.into());
            }
            let objects = self.build_public_discovery_objects(slot_id, &session)?;
            Ok((objects, info.domains))
        })();
        let mut state = match self.object_cache.try_borrow_mut() {
            Ok(state) => state,
            Err(_) => {
                let _ = self.close_session_cell(&session, "public discovery");
                return false;
            }
        };
        match discovery {
            Ok((objects, authkey_domains)) => {
                state.object_error = None;
                for object in objects {
                    state.objects.insert(object.unique_id.clone(), object);
                }
                state.discovery = YubiHsmDiscoveryCache::Available { authkey_domains };
                drop(state);
                let Some(retained_session) = session.into_inner() else {
                    return false;
                };
                let Ok(mut active) = self.session.try_borrow_mut() else {
                    return false;
                };
                *active = YubiHsmSessionState::Active {
                    session: retained_session,
                    role: YubiHsmSessionRole::PublicDiscovery,
                    native_session_objects: false,
                    reauthentication: self.recreate_sessions.then(|| Box::new(reauthentication)),
                    credential_description: None,
                };
                log!(
                    2,
                    "YubiHSM public discovery completed on {}; retained its session and cached token objects",
                    self.connector.name(),
                );
                true
            }
            Err(error) => {
                let rv = CK_RV::from(error);
                state.object_error = Some(rv);
                drop(state);
                let _ = self.close_session_cell(&session, "failed public discovery");
                tracing::warn!(
                    target: "pkcs11rs::storage",
                    serial = %self.serial,
                    error = rv,
                    "YubiHSM public object discovery failed"
                );
                false
            }
        }
    }

    pub(super) fn synchronize_caches(&self) -> Result<(), Error> {
        let connection_epoch = self.connector.connection_epoch();
        let changed = {
            let mut state = self.object_cache.try_borrow_mut()?;
            if state.connection_epoch == connection_epoch {
                false
            } else {
                *state = YubiHsmObjectCache {
                    connection_epoch,
                    ..YubiHsmObjectCache::default()
                };
                true
            }
        };
        if changed {
            let mut session = self.session.try_borrow_mut()?;
            *session = if session.is_active_as(YubiHsmSessionRole::User) {
                YubiHsmSessionState::InvalidatedUser
            } else {
                YubiHsmSessionState::LoggedOut
            };
            log!(
                2,
                "YubiHSM discovery cache reset on {} after connector state changed",
                self.connector.name()
            );
            self.object_metadata.try_borrow_mut()?.clear();
            self.object_generations.try_borrow_mut()?.clear();
            self.attestation_cache.try_borrow_mut()?.clear();
            self.metadata_storage_writes.try_borrow_mut()?.clear();
        }
        Ok(())
    }

    pub(super) fn cached_objects(&self) -> Vec<TokenObject> {
        let Ok(state) = self.object_cache.try_borrow() else {
            return Vec::new();
        };
        state.objects.values().cloned().collect()
    }

    pub(super) fn update_cached_objects(&self, objects: &[TokenObject]) -> Result<(), Error> {
        let mut state = self.object_cache.try_borrow_mut()?;
        let updated_hardware_objects = objects
            .iter()
            .filter_map(|object| match object.material {
                KeyMaterial::YubiHsm {
                    id, object_type, ..
                } => Some((id, object_type & !0x80)),
                _ => None,
            })
            .collect::<HashSet<_>>();
        state.objects.retain(|_, object| match object.material {
            KeyMaterial::YubiHsm {
                id, object_type, ..
            } => !updated_hardware_objects.contains(&(id, object_type & !0x80)),
            _ => true,
        });
        for object in objects {
            if object.token && object.class != CKO_PROFILE as CK_OBJECT_CLASS {
                state
                    .objects
                    .insert(object.unique_id.clone(), object.clone());
            }
        }
        Ok(())
    }

    pub(super) fn clear_cached_private_objects(&self) -> Result<(), Error> {
        let private_targets = {
            let mut state = self.object_cache.try_borrow_mut()?;
            let mut private_targets = HashSet::new();
            state.objects.retain(|_, object| {
                if !object.private {
                    return true;
                }
                if let KeyMaterial::YubiHsm {
                    id, object_type, ..
                } = object.material
                {
                    private_targets.insert(YubiHsmObjectKey::new(object_type & !0x80, id));
                }
                false
            });
            let metadata_ids = private_targets
                .iter()
                .filter_map(|key| state.native_objects.get(key))
                .flat_map(|entry| entry.metadata_sources.iter())
                .map(|(id, _)| *id)
                .collect::<HashSet<_>>();
            state.native_objects.retain(|key, entry| {
                if private_targets.contains(key) {
                    if key.object_type != YUBIHSM_AUTHENTICATION_KEY {
                        return false;
                    }
                    let sequence = entry.sequence;
                    let authentication_algorithm = entry
                        .info
                        .as_ref()
                        .and_then(Self::authentication_algorithm)
                        .or(entry.inferred_authentication_algorithm);
                    *entry = YubiHsmCachedObjectProperties::new(sequence);
                    entry.inferred_authentication_algorithm = authentication_algorithm;
                    return true;
                }
                key.object_type != YUBIHSM_OPAQUE || !metadata_ids.contains(&key.id)
            });
            private_targets
        };
        if private_targets.is_empty() {
            return Ok(());
        }

        self.object_metadata
            .try_borrow_mut()?
            .retain(|key, _| !private_targets.contains(key));

        let mut attestation_cache = self.attestation_cache.try_borrow_mut()?;
        for ((target, _), cache) in attestation_cache.iter() {
            if private_targets.contains(target) {
                *cache.cache.try_borrow_mut()? = LazyCache::Unattempted;
            }
        }
        attestation_cache.retain(|(target, _), _| !private_targets.contains(target));
        Ok(())
    }

    pub(super) fn forget_cached_object(&self, id: u16, object_type: u8) -> Result<(), Error> {
        let key = YubiHsmObjectKey::new(object_type & !0x80, id);
        {
            let mut state = self.object_cache.try_borrow_mut()?;
            state.objects.retain(|_, object| {
                !matches!(
                    object.material,
                    KeyMaterial::YubiHsm {
                        id: candidate_id,
                        object_type: candidate_type,
                        ..
                    } if candidate_id == id
                        && candidate_type & !0x80 == object_type & !0x80
                )
            });
            state.native_objects.remove(&key);
            for entry in state.native_objects.values_mut() {
                entry
                    .metadata_sources
                    .retain(|(source_id, _)| *source_id != id);
            }
        }
        self.object_metadata.try_borrow_mut()?.remove(&key);
        self.object_generations.try_borrow_mut()?.remove(&key);
        self.attestation_cache
            .try_borrow_mut()?
            .retain(|(candidate, _), _| *candidate != key);
        if object_type & !0x80 == YUBIHSM_OPAQUE {
            self.metadata_storage_writes
                .try_borrow_mut()?
                .retain(|_, candidate_id| *candidate_id != id);
        }
        Ok(())
    }
}
