use super::*;

fn yubihsm_storage_error(error: Error) -> StorageError {
    match error {
        Error::Generic(rv) if rv == CKR_DEVICE_MEMORY as CK_RV => StorageError::Capacity,
        error => StorageError::Provider(format!("{error:?}")),
    }
}

impl StorageProvider for YubiHsmSlot {
    fn supports_mutation(&self) -> bool {
        self.has_session_role(YubiHsmSessionRole::User)
    }

    fn list(&self) -> Result<Vec<ContentReference>, StorageError> {
        Ok(self
            .read_all()?
            .into_iter()
            .map(|(reference, _)| reference)
            .collect())
    }

    fn read_all(&self) -> Result<Vec<(ContentReference, Vec<u8>)>, StorageError> {
        let mut objects = std::collections::BTreeMap::new();
        for info in self
            .refresh_storage_objects()
            .map_err(yubihsm_storage_error)?
        {
            let object = self
                .storage_object_value(&info)
                .map_err(yubihsm_storage_error)?;
            let validation = if info
                .label
                .starts_with(YUBIHSM_CANONICAL_METADATA_LABEL_PREFIX)
            {
                parse_yubihsm_pkcs11_metadata(&info, &object).map(|_| ())
            } else {
                BackedKeyMetadata::from_cbor(&object)
                    .map(|_| ())
                    .map_err(key_metadata_error)
            };
            validation.map_err(|error| {
                tracing::warn!(
                    target: "pkcs11rs::storage",
                    serial = %self.serial,
                    object_id = info.id,
                    error = ?error,
                    "Invalid YubiHSM metadata; repair the opaque metadata record"
                );
                StorageError::InvalidCbor
            })?;
            let reference = ContentReference::for_object(&object);
            objects.insert(reference, object);
        }
        Ok(objects.into_iter().collect())
    }

    fn get(&self, reference: &ContentReference) -> Result<Option<Vec<u8>>, StorageError> {
        for info in self
            .refresh_storage_objects()
            .map_err(yubihsm_storage_error)?
        {
            let object = self
                .storage_object_value(&info)
                .map_err(yubihsm_storage_error)?;
            if ContentReference::for_object(&object) == *reference {
                return Ok(Some(object));
            }
        }
        Ok(None)
    }

    fn put(&self, object: &[u8]) -> Result<ContentReference, StorageError> {
        let record = BackedKeyMetadata::from_cbor(object)
            .map_err(|error| StorageError::Provider(error.to_string()))?;
        if !matches!(
            record.backing().provider(),
            YUBIHSM_BACKING_PROVIDER | crate::backed_object::PUBLIC_KEY_PROVIDER
        ) {
            return Err(StorageError::Provider(String::from(
                "YubiHSM storage rejected an unsupported backing record",
            )));
        }
        let reference = ContentReference::for_object(object);
        if record.backing().provider() == crate::backed_object::PUBLIC_KEY_PROVIDER {
            match crate::backed_object::decode_backed_object(self, 0, true, object)
                .map_err(|error| StorageError::Provider(format!("{error:?}")))?
            {
                Some(_) => {}
                None => {
                    return Err(StorageError::Provider(String::from(
                        "YubiHSM storage rejected an invalid public-key record",
                    )));
                }
            }
        }
        if self
            .metadata_storage_writes
            .try_borrow()
            .map_err(|_| {
                StorageError::Provider(String::from(
                    "YubiHSM metadata storage cache is already borrowed",
                ))
            })?
            .contains_key(&reference)
        {
            return Ok(reference);
        }
        for info in self
            .cached_storage_objects()
            .map_err(yubihsm_storage_error)?
        {
            let existing = self
                .storage_object_value(&info)
                .map_err(yubihsm_storage_error)?;
            if ContentReference::for_object(&existing) == reference && existing == object {
                return Ok(reference);
            }
        }
        let id = if record.backing().provider() == YUBIHSM_BACKING_PROVIDER {
            self.write_backed_key_metadata(object)
        } else {
            self.write_standalone_storage_object(object, &reference, 0, 0xffff)
        }
        .map_err(yubihsm_storage_error)?;
        self.metadata_storage_writes
            .try_borrow_mut()
            .map_err(|_| {
                StorageError::Provider(String::from(
                    "YubiHSM metadata storage cache is already borrowed",
                ))
            })?
            .insert(reference.clone(), id);
        Ok(reference)
    }

    fn delete(&self, reference: &ContentReference) -> Result<bool, StorageError> {
        let mut matches = Vec::new();
        if let Some(id) = self
            .metadata_storage_writes
            .try_borrow()
            .map_err(|_| {
                StorageError::Provider(String::from(
                    "YubiHSM metadata storage cache is already borrowed",
                ))
            })?
            .get(reference)
            .copied()
        {
            matches.push((id, 0));
        }
        for info in self
            .cached_storage_objects()
            .map_err(yubihsm_storage_error)?
        {
            let object = self
                .storage_object_value(&info)
                .map_err(yubihsm_storage_error)?;
            if ContentReference::for_object(&object) == *reference
                && !matches.iter().any(|(id, _)| *id == info.id)
            {
                matches.push((info.id, info.sequence));
            }
        }
        if matches.is_empty() {
            return Ok(false);
        }
        self.delete_metadata_objects(&matches)
            .map_err(yubihsm_storage_error)?;
        Ok(true)
    }
}
