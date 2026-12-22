use super::*;

impl YubiHsmSlot {
    pub(super) fn related_metadata_object(
        &self,
        id: u16,
        object_type: u8,
    ) -> Result<Vec<(u16, u8)>, Error> {
        Ok(self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .native_objects
            .get(&YubiHsmObjectKey::new(object_type & !0x80, id))
            .map(|entry| entry.metadata_sources.clone())
            .unwrap_or_default())
    }

    pub(super) fn metadata_objects_in_format(
        &self,
        objects: &[(u16, u8)],
        format: YubiHsmMetadataPhysicalFormat,
    ) -> Result<Vec<(u16, u8)>, Error> {
        let state = self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?;
        Ok(objects
            .iter()
            .copied()
            .filter(|(id, sequence)| {
                state
                    .native_objects
                    .get(&YubiHsmObjectKey::new(YUBIHSM_OPAQUE, *id))
                    .filter(|entry| entry.sequence == Some(*sequence))
                    .and_then(|entry| entry.info.as_ref())
                    .and_then(|info| yubihsm_metadata_label(&info.label))
                    .is_some_and(|(candidate, _)| candidate == format)
            })
            .collect())
    }

    fn metadata_target_by_unique_id(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<(YubiHsmObjectInfo, Option<YubiHsmPkcs11Metadata>, bool), Error> {
        let metadata = self
            .object_metadata
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?;
        if let Ok(cache) = self.object_cache.try_borrow()
            && let Some(object) = cache.objects.get(unique_id)
            && let KeyMaterial::YubiHsm {
                id, object_type, ..
            } = object.material
            && let Some(target) = metadata.get(&YubiHsmObjectKey::new(object_type & !0x80, id))
        {
            return Ok((
                target.info.clone(),
                target.attributes.clone(),
                object.is_yubihsm_public_projection(),
            ));
        }
        for metadata in metadata.values() {
            let objects = yubihsm_token_objects_with_metadata(
                slot_id,
                metadata.info.clone(),
                metadata.public_key.clone(),
                metadata.attributes.as_ref(),
            )?;
            if let Some((index, _)) = objects
                .iter()
                .enumerate()
                .find(|(_, object)| object.unique_id == unique_id)
            {
                return Ok((
                    metadata.info.clone(),
                    metadata.attributes.clone(),
                    index != 0,
                ));
            }
        }
        Err(CKR_ATTRIBUTE_READ_ONLY.into())
    }

    pub(super) fn delete_metadata_objects(&self, objects: &[(u16, u8)]) -> Result<(), Error> {
        let mut first_error = None;
        for (id, _) in objects {
            match send_yubihsm_secure_command(
                self.connector.as_ref(),
                self.session.as_ref(),
                &YubiHsmCommand::delete_object(*id, YUBIHSM_OPAQUE),
            ) {
                Ok(_) => {
                    if let Err(error) = self.forget_cached_object(*id, YUBIHSM_OPAQUE) {
                        first_error.get_or_insert(error);
                    }
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub(super) fn replace_pkcs11_metadata(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
        id: Option<&[u8]>,
        label: Option<&str>,
        policy: Option<&TokenObject>,
    ) -> Result<(), Error> {
        let (info, current, public) = self.metadata_target_by_unique_id(slot_id, unique_id)?;
        let mut metadata = current
            .clone()
            .unwrap_or_else(|| Self::empty_pkcs11_metadata(&info));
        metadata.prepare_for_canonical_write(&info);
        if let Some(policy) = policy {
            if public || policy.class != yubihsm_object_class(&info) {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            // All native objects use hardware permission granularity.
            metadata.primary_attributes = yubihsm_creation_policy(policy, &info)?;
        }

        if let Some(id) = id {
            let value = (id != info.id.to_be_bytes()).then(|| id.to_vec());
            if public {
                metadata.public = true;
                metadata.public_id = value;
            } else {
                metadata.id = value;
            }
        }
        if let Some(label) = label {
            let value = (label != yubihsm_object_label(&info)).then(|| label.to_owned());
            if public {
                metadata.public = true;
                metadata.public_label = value;
            } else {
                metadata.label = value;
            }
        }

        self.save_pkcs11_metadata(&info, metadata)
    }

    pub(super) fn empty_pkcs11_metadata(info: &YubiHsmObjectInfo) -> YubiHsmPkcs11Metadata {
        YubiHsmPkcs11Metadata {
            target_type: info.object_type,
            target_id: info.id,
            target_sequence: info.sequence,
            unique_id: None,
            public_unique_id: None,
            primary_class: Some(yubihsm_object_class(info)),
            id: None,
            label: None,
            public: yubihsm_default_public_presence(info),
            public_id: None,
            public_label: None,
            public_attributes: KeyAttributes::new(),
            primary_attributes: KeyAttributes::new(),
        }
    }

    fn save_pkcs11_metadata(
        &self,
        info: &YubiHsmObjectInfo,
        mut metadata: YubiHsmPkcs11Metadata,
    ) -> Result<(), Error> {
        metadata.remove_native_defaults(info)?;
        let old_objects = self.related_metadata_object(info.id, info.object_type)?;
        let old_canonical_objects = self.metadata_objects_in_format(
            &old_objects,
            YubiHsmMetadataPhysicalFormat::CanonicalCbor,
        )?;
        let has_legacy_metadata = !self
            .metadata_objects_in_format(&old_objects, YubiHsmMetadataPhysicalFormat::LegacyMdb1)?
            .is_empty();
        let mut old_references = Vec::new();
        let mut old_canonical_info = Vec::new();
        let mut old_values = Vec::new();
        for (id, sequence) in &old_canonical_objects {
            let info = self
                .cached_object_info(*id, YUBIHSM_OPAQUE, Some(*sequence))?
                .ok_or(CKR_DEVICE_ERROR)?;
            let value = self.storage_object_value(&info)?;
            let reference = ContentReference::for_object(&value);
            if !old_references.contains(&reference) {
                old_references.push(reference);
            }
            old_canonical_info.push(info);
            old_values.push(value);
        }

        // None means no companion is needed: reuse the same cleanup path to
        // remove old records, or do nothing when none exists. A legacy shadow
        // and a non-default persisted identity still have semantic value.
        let value = if metadata.is_empty(info) && !has_legacy_metadata {
            None
        } else {
            Some(metadata.encode(info)?)
        };
        let new_reference = match value {
            Some(value) => {
                if old_values.len() == 1 && old_values[0] == value {
                    return Ok(());
                }
                Some(match old_canonical_info.first() {
                    Some(existing) => match self.try_update_storage_object(existing, &value)? {
                        Some(reference) => reference,
                        None => StorageProvider::put(self, &value)
                            .map_err(crate::backed_object::storage_error)?,
                    },
                    None => StorageProvider::put(self, &value)
                        .map_err(crate::backed_object::storage_error)?,
                })
            }
            None => None,
        };
        for reference in old_references {
            if Some(&reference) != new_reference.as_ref() {
                StorageProvider::delete(self, &reference)
                    .map_err(crate::backed_object::storage_error)?;
            }
        }
        Ok(())
    }

    pub(super) fn persist_public_projection(
        &self,
        slot_id: CK_SLOT_ID,
        base_unique_id: &str,
        projection: &TokenObject,
    ) -> Result<(), Error> {
        let (info, current, public) = self.metadata_target_by_unique_id(slot_id, base_unique_id)?;
        if public {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        }
        let mut metadata = current
            .clone()
            .unwrap_or_else(|| Self::empty_pkcs11_metadata(&info));
        metadata.prepare_for_canonical_write(&info);
        // A newly created public aspect is a distinct object even when the
        // native private key survives a previous public aspect's deletion.
        if !metadata.public {
            metadata.public_unique_id = Some(crate::object::new_object_id()?);
        }
        metadata.public = true;
        metadata.public_id =
            (projection.id != info.id.to_be_bytes()).then(|| projection.id.clone());
        metadata.public_label =
            (projection.label != yubihsm_object_label(&info)).then(|| projection.label.clone());
        let mut projection = projection.clone();
        if let Some(requested) = projection.allowed_mechanisms.take() {
            let defaults = crate::key_mechanisms::allowed(self, &projection);
            let mut requested = requested;
            requested.sort_unstable();
            requested.dedup();
            if requested != defaults {
                projection.allowed_mechanisms = Some(requested);
            }
        }
        metadata.public_attributes = yubihsm_public_projection_attributes(&info, &projection)?;
        self.save_pkcs11_metadata(&info, metadata)
    }

    pub(super) fn destroy_public_projection(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<(), Error> {
        let (info, current, public) = self.metadata_target_by_unique_id(slot_id, unique_id)?;
        let mut metadata = current.unwrap_or_else(|| Self::empty_pkcs11_metadata(&info));
        if !public || !metadata.has_public_aspect() {
            return Err(CKR_ACTION_PROHIBITED.into());
        }
        metadata.public = false;
        metadata.public_unique_id = None;
        metadata.public_id = None;
        metadata.public_label = None;
        metadata.public_attributes = KeyAttributes::new();
        self.save_pkcs11_metadata(&info, metadata)
    }

    pub(super) fn destroy_native_object(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<Option<String>, Error> {
        let (info, current, public) = self.metadata_target_by_unique_id(slot_id, unique_id)?;
        if public {
            return Err(CKR_OBJECT_HANDLE_INVALID.into());
        }
        let related_metadata = self.related_metadata_object(info.id, info.object_type)?;
        let canonical_metadata = self.metadata_objects_in_format(
            &related_metadata,
            YubiHsmMetadataPhysicalFormat::CanonicalCbor,
        )?;
        let mut replaced_metadata = None;
        let mut created_standalone = None;
        let detached = if yubihsm_has_public_aspect(&info, current.as_ref()) {
            let key = YubiHsmObjectKey::from_info(&info);
            let metadata = self
                .object_metadata
                .try_borrow()
                .map_err(|_| Error::from(CKR_CANT_LOCK))?
                .get(&key)
                .cloned()
                .ok_or(CKR_DEVICE_ERROR)?;
            let mut public_object = yubihsm_token_objects_with_metadata(
                slot_id,
                metadata.info,
                metadata.public_key,
                metadata.attributes.as_ref(),
            )?
            .into_iter()
            .find(|object| object.is_yubihsm_public_projection())
            .ok_or(CKR_DEVICE_ERROR)?;
            public_object.material =
                crate::backed_object::projected_public_key_material(&public_object)?;
            let encoded = crate::backed_object::encode_backed_object(&public_object)?.object;
            let reference = ContentReference::for_object(&encoded);
            let existed = StorageProvider::list(self)
                .map_err(crate::backed_object::storage_error)?
                .contains(&reference);
            let linked_value = current
                .as_ref()
                .map(|current| current.encode(&info))
                .transpose()?;
            let mut linked_object = None;
            for (id, sequence) in &canonical_metadata {
                let candidate = self
                    .cached_object_info(*id, YUBIHSM_OPAQUE, Some(*sequence))?
                    .ok_or(CKR_DEVICE_ERROR)?;
                let value = self.storage_object_value(&candidate)?;
                if Some(&value) == linked_value.as_ref() {
                    linked_object = Some((candidate, value));
                    break;
                }
            }
            if let Some((linked_info, linked_value)) = linked_object {
                self.delete_metadata_objects(&[(linked_info.id, linked_info.sequence)])?;
                if !existed {
                    if let Err(error) = self.write_standalone_storage_object(
                        &encoded,
                        &reference,
                        linked_info.id,
                        linked_info.domains,
                    ) {
                        let restore = send_yubihsm_secure_command(
                            self.connector.as_ref(),
                            self.session.as_ref(),
                            &YubiHsmCommand::put_object(
                                YubiHsmCommandCode::PutOpaque,
                                &YubiHsmObjectParameters {
                                    id: linked_info.id,
                                    label: &linked_info.label,
                                    domains: linked_info.domains,
                                    capabilities: linked_info.capabilities,
                                    algorithm: YUBIHSM_ALGO_OPAQUE_DATA,
                                },
                                &linked_value,
                            )?,
                        );
                        if restore.is_ok() {
                            let _ = self.forget_cached_object(linked_info.id, YUBIHSM_OPAQUE);
                        }
                        return Err(error);
                    }
                    self.metadata_storage_writes
                        .try_borrow_mut()
                        .map_err(|_| Error::from(CKR_CANT_LOCK))?
                        .insert(reference.clone(), linked_info.id);
                }
                replaced_metadata = Some((linked_info, linked_value, existed));
            } else if !existed {
                let id =
                    self.write_standalone_storage_object(&encoded, &reference, 0, info.domains)?;
                self.metadata_storage_writes
                    .try_borrow_mut()
                    .map_err(|_| Error::from(CKR_CANT_LOCK))?
                    .insert(reference, id);
                created_standalone = Some(id);
            }
            Some(public_object.unique_id)
        } else {
            None
        };

        if let Err(error) = send_yubihsm_secure_command(
            self.connector.as_ref(),
            self.session.as_ref(),
            &YubiHsmCommand::delete_object(info.id, info.object_type),
        ) {
            if let Some(id) = created_standalone
                && let Err(cleanup) = self.delete_metadata_objects(&[(id, 0)])
            {
                log!(1, "YubiHSM public-object rollback failed: {:?}", cleanup);
            }
            if let Some((linked_info, linked_value, existed)) = replaced_metadata {
                if !existed {
                    let _ = send_yubihsm_secure_command(
                        self.connector.as_ref(),
                        self.session.as_ref(),
                        &YubiHsmCommand::delete_object(linked_info.id, YUBIHSM_OPAQUE),
                    );
                    let _ = self.forget_cached_object(linked_info.id, YUBIHSM_OPAQUE);
                }
                let restore = send_yubihsm_secure_command(
                    self.connector.as_ref(),
                    self.session.as_ref(),
                    &YubiHsmCommand::put_object(
                        YubiHsmCommandCode::PutOpaque,
                        &YubiHsmObjectParameters {
                            id: linked_info.id,
                            label: &linked_info.label,
                            domains: linked_info.domains,
                            capabilities: linked_info.capabilities,
                            algorithm: YUBIHSM_ALGO_OPAQUE_DATA,
                        },
                        &linked_value,
                    )?,
                );
                if restore.is_ok() {
                    let _ = self.forget_cached_object(linked_info.id, YUBIHSM_OPAQUE);
                }
            }
            return Err(error);
        }
        self.forget_cached_object(info.id, info.object_type)?;
        let replaced_id = replaced_metadata
            .as_ref()
            .map(|(linked_info, _, _)| linked_info.id);
        let obsolete = canonical_metadata
            .into_iter()
            .filter(|(id, _)| Some(*id) != replaced_id)
            .collect::<Vec<_>>();
        self.delete_metadata_objects(&obsolete)?;
        Ok(detached)
    }

    pub(super) fn write_backed_key_metadata(&self, object: &[u8]) -> Result<u16, Error> {
        let record = BackedKeyMetadata::from_cbor(object).map_err(key_metadata_error)?;
        if record.backing().provider() != YUBIHSM_BACKING_PROVIDER {
            return Err(CKR_DATA_INVALID.into());
        }
        let backing = decode_yubihsm_key_backing(record.backing().data_cbor())?;
        self.ensure_read_session()?;
        let target =
            self.object_info_with_session(self.session.as_ref(), backing.id, backing.object_type)?;
        let synthetic_metadata_info = YubiHsmObjectInfo {
            capabilities: [0; 8],
            id: 0,
            length: u16::try_from(object.len()).unwrap_or(u16::MAX),
            domains: target.domains,
            object_type: YUBIHSM_OPAQUE,
            algorithm: YUBIHSM_ALGO_OPAQUE_DATA,
            sequence: 0,
            origin: 0,
            label: yubihsm_metadata_label_for_target(
                &target,
                YubiHsmMetadataPhysicalFormat::CanonicalCbor,
            ),
            delegated_capabilities: [0; 8],
        };
        validate_yubihsm_backed_key(&synthetic_metadata_info, &target, &record)?;
        let physical_label = yubihsm_metadata_label_for_target(
            &target,
            YubiHsmMetadataPhysicalFormat::CanonicalCbor,
        );
        let capabilities = if yubihsm_capability(&target.capabilities, 0x10) {
            yubihsm_capabilities(&[0x00, 0x01, 0x10, 0x27])
        } else {
            yubihsm_capabilities(&[0x00, 0x01, 0x27])
        };
        let response = send_yubihsm_secure_command(
            self.connector.as_ref(),
            self.session.as_ref(),
            &YubiHsmCommand::put_object(
                YubiHsmCommandCode::PutOpaque,
                &YubiHsmObjectParameters {
                    id: 0,
                    label: &physical_label,
                    domains: target.domains,
                    capabilities,
                    algorithm: YUBIHSM_ALGO_OPAQUE_DATA,
                },
                object,
            )?,
        )?;
        let id = parse_yubihsm_object_id(&response)?;
        self.forget_cached_object(id, YUBIHSM_OPAQUE)?;
        Ok(id)
    }
}
