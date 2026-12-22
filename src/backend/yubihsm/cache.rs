use super::*;

impl YubiHsmSlot {
    fn cache_object_info(&self, info: &YubiHsmObjectInfo) -> Result<(), Error> {
        let mut state = self.object_cache.try_borrow_mut()?;
        let key = YubiHsmObjectKey::from_info(info);
        let sequence_changed = {
            let entry = state
                .native_objects
                .entry(key)
                .or_insert_with(|| YubiHsmCachedObjectProperties::new(Some(info.sequence)));
            let sequence_changed = entry
                .sequence
                .is_some_and(|sequence| sequence != info.sequence);
            if sequence_changed {
                *entry = YubiHsmCachedObjectProperties::new(Some(info.sequence));
            } else {
                entry.sequence = Some(info.sequence);
            }
            entry.info = Some(info.clone());
            entry.inferred_authentication_algorithm = None;
            sequence_changed
        };
        if sequence_changed && info.object_type == YUBIHSM_OPAQUE {
            for entry in state.native_objects.values_mut() {
                entry
                    .metadata_sources
                    .retain(|(source_id, _)| *source_id != info.id);
            }
        }

        Ok(())
    }

    pub(super) fn cached_object_info(
        &self,
        id: u16,
        object_type: u8,
        sequence: Option<u8>,
    ) -> Result<Option<YubiHsmObjectInfo>, Error> {
        Ok(self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .native_objects
            .get(&YubiHsmObjectKey::new(object_type, id))
            .filter(|entry| sequence.is_none_or(|sequence| entry.sequence == Some(sequence)))
            .and_then(|entry| entry.info.clone()))
    }

    pub(crate) fn read_object_info(
        &self,
        session: &impl YubiHsmSessionCell,
        id: u16,
        object_type: u8,
        expected_sequence: Option<u8>,
    ) -> Result<YubiHsmObjectInfo, Error> {
        let info = YubiHsmObjectInfo::parse(&send_yubihsm_secure_command(
            self.connector.as_ref(),
            session,
            &YubiHsmCommand::get_object_info(id, object_type),
        )?)?;
        if info.id != id
            || info.object_type != object_type
            || expected_sequence.is_some_and(|sequence| info.sequence != sequence)
        {
            return Err(CKR_DEVICE_ERROR.into());
        }
        self.cache_object_info(&info)?;
        Ok(info)
    }

    pub(super) fn listed_object_info(
        &self,
        session: &impl YubiHsmSessionCell,
        id: u16,
        object_type: u8,
        sequence: u8,
    ) -> Result<YubiHsmObjectInfo, Error> {
        let cached = {
            let mut state = self.object_cache.try_borrow_mut()?;
            let (cached, sequence_changed) = {
                let entry = state
                    .native_objects
                    .entry(YubiHsmObjectKey::new(object_type, id))
                    .or_insert_with(|| YubiHsmCachedObjectProperties::new(Some(sequence)));
                let sequence_changed = entry.sequence.is_some_and(|cached| cached != sequence);
                if sequence_changed {
                    *entry = YubiHsmCachedObjectProperties::new(Some(sequence));
                } else {
                    entry.sequence = Some(sequence);
                }
                (entry.info.clone(), sequence_changed)
            };
            if sequence_changed && object_type == YUBIHSM_OPAQUE {
                for entry in state.native_objects.values_mut() {
                    entry
                        .metadata_sources
                        .retain(|(source_id, _)| *source_id != id);
                }
            }
            cached
        };
        if let Some(info) = cached {
            return Ok(info);
        }
        self.read_object_info(session, id, object_type, Some(sequence))
    }

    pub(super) fn object_info_with_session(
        &self,
        session: &impl YubiHsmSessionCell,
        id: u16,
        object_type: u8,
    ) -> Result<YubiHsmObjectInfo, Error> {
        if let Some(info) = self.cached_object_info(id, object_type, None)? {
            return Ok(info);
        }
        self.read_object_info(session, id, object_type, None)
    }

    pub(super) fn object_value_cache_entry(
        &self,
        info: &YubiHsmObjectInfo,
    ) -> Result<Rc<RefCell<Option<Vec<u8>>>>, Error> {
        let mut state = self.object_cache.try_borrow_mut()?;
        let entry = state
            .native_objects
            .entry(YubiHsmObjectKey::from_info(info))
            .or_insert_with(|| YubiHsmCachedObjectProperties::new(Some(info.sequence)));
        if entry
            .sequence
            .is_some_and(|sequence| sequence != info.sequence)
        {
            *entry = YubiHsmCachedObjectProperties::new(Some(info.sequence));
        } else {
            entry.sequence = Some(info.sequence);
        }
        entry.info.get_or_insert_with(|| info.clone());
        Ok(entry.object_value.clone())
    }

    pub(super) fn read_object_value_with_session(
        &self,
        info: &YubiHsmObjectInfo,
        session: &impl YubiHsmSessionCell,
    ) -> Result<Vec<u8>, Error> {
        let cached = self.object_value_cache_entry(info)?;
        if let Some(value) = cached
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .clone()
        {
            return Ok(value);
        }
        let command = match info.object_type {
            YUBIHSM_OPAQUE => YubiHsmCommandCode::GetOpaque,
            YUBIHSM_TEMPLATE => YubiHsmCommandCode::GetTemplate,
            _ => return Err(CKR_ATTRIBUTE_TYPE_INVALID.into()),
        };
        let value = send_yubihsm_secure_command(
            self.connector.as_ref(),
            session,
            &YubiHsmCommand::get_object(command, info.id)?,
        )?;
        *cached.try_borrow_mut()? = Some(value.clone());
        Ok(value)
    }

    pub(super) fn read_opaque_with_session(
        &self,
        info: &YubiHsmObjectInfo,
        session: &impl YubiHsmSessionCell,
    ) -> Result<Vec<u8>, Error> {
        if info.object_type != YUBIHSM_OPAQUE {
            return Err(CKR_ATTRIBUTE_TYPE_INVALID.into());
        }
        self.read_object_value_with_session(info, session)
    }

    pub(super) fn read_object_value_by_id(
        &self,
        session: &impl YubiHsmSessionCell,
        id: u16,
        object_type: u8,
    ) -> Result<Vec<u8>, Error> {
        let info = self.object_info_with_session(session, id, object_type)?;
        self.read_object_value_with_session(&info, session)
    }

    pub(super) fn public_key_with_session(
        &self,
        info: &YubiHsmObjectInfo,
        session: &impl YubiHsmSessionCell,
    ) -> Result<YubiHsmPublicKey, Error> {
        if let Some(public_key) = self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .native_objects
            .get(&YubiHsmObjectKey::from_info(info))
            .filter(|entry| entry.sequence == Some(info.sequence))
            .and_then(|entry| entry.public_key.clone())
        {
            return Ok(public_key);
        }
        let encoded = send_yubihsm_secure_command(
            self.connector.as_ref(),
            session,
            &YubiHsmCommand::get_public_key(info.id, Some(info.object_type)),
        )?;
        let public_key = YubiHsmPublicKey::parse(&encoded)?;
        let mut state = self.object_cache.try_borrow_mut()?;
        let entry = state
            .native_objects
            .entry(YubiHsmObjectKey::from_info(info))
            .or_insert_with(|| YubiHsmCachedObjectProperties::new(Some(info.sequence)));
        if entry
            .sequence
            .is_some_and(|sequence| sequence != info.sequence)
        {
            *entry = YubiHsmCachedObjectProperties::new(Some(info.sequence));
        } else {
            entry.sequence = Some(info.sequence);
        }
        entry.info.get_or_insert_with(|| info.clone());
        entry.public_key = Some(public_key.clone());
        Ok(public_key)
    }

    pub(super) fn replace_metadata_links(
        &self,
        links: HashMap<YubiHsmMetadataTarget, Vec<(u16, u8)>>,
    ) -> Result<(), Error> {
        let mut state = self.object_cache.try_borrow_mut()?;
        for entry in state.native_objects.values_mut() {
            entry.metadata_sources.clear();
        }
        for (target, sources) in links {
            let Some(entry) = state.native_objects.get_mut(&target.object) else {
                continue;
            };
            if entry.sequence == Some(target.sequence) {
                entry.metadata_sources = sources;
            }
        }
        Ok(())
    }
}
