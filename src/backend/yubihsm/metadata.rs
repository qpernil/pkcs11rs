use super::*;

impl YubiHsmPkcs11Metadata {
    pub(super) fn is_empty(&self, target: &YubiHsmObjectInfo) -> bool {
        // A stored non-default identity cannot be discarded without changing
        // the exposed object identity. Derived IDs need no companion alone.
        self.unique_id
            .as_ref()
            .is_none_or(|id| *id == yubihsm_native_unique_id(target))
            && self.id.is_none()
            && self.label.is_none()
            && self.public == yubihsm_default_public_presence(target)
            && self
                .public_unique_id
                .as_ref()
                .is_none_or(|id| *id == yubihsm_public_unique_id(target))
            && self.public_id.is_none()
            && self.public_label.is_none()
            && self.public_attributes.is_empty()
            && self.primary_attributes.is_empty()
    }

    pub(super) fn has_public_aspect(&self) -> bool {
        self.public
    }

    pub(super) fn prepare_for_canonical_write(&mut self, target: &YubiHsmObjectInfo) {
        if self.primary_class.is_none() {
            self.primary_class = Some(yubihsm_object_class(target));
            self.public = false;
            self.public_id = None;
            self.public_label = None;
            self.public_attributes = KeyAttributes::new();
            self.public_unique_id = None;
        }
    }

    pub(super) fn remove_native_defaults(
        &mut self,
        target: &YubiHsmObjectInfo,
    ) -> Result<(), Error> {
        if self.id.as_deref() == Some(target.id.to_be_bytes().as_slice()) {
            self.id = None;
        }
        if self.label.as_deref() == Some(yubihsm_object_label(target).as_str()) {
            self.label = None;
        }
        if self.public_id.as_deref() == Some(target.id.to_be_bytes().as_slice()) {
            self.public_id = None;
        }
        if self.public_label.as_deref() == Some(yubihsm_object_label(target).as_str()) {
            self.public_label = None;
        }
        let mut native =
            yubihsm_token_objects_with_metadata(0, target.clone(), None, None)?.remove(0);
        apply_yubihsm_primary_policy(&mut native, &self.primary_attributes)?;
        self.primary_attributes = yubihsm_primary_policy(&native)?;
        let public = yubihsm_public_defaults(yubihsm_key_type(target.algorithm));
        for (kind, default) in [
            (
                CKA_ENCRYPT,
                yubihsm_algorithm_supported(target.algorithm) && public.encrypt,
            ),
            (
                CKA_VERIFY,
                yubihsm_algorithm_supported(target.algorithm) && public.verify,
            ),
            (CKA_ENCAPSULATE, public.encapsulate),
            (CKA_PRIVATE, false),
            (CKA_EXTRACTABLE, true),
        ] {
            if self.public_attributes.get(u64::from(kind))
                == Some(&KeyAttributeValue::Boolean(default))
            {
                self.public_attributes.remove(u64::from(kind));
            }
        }
        Ok(())
    }

    pub(super) fn encode(&self, target: &YubiHsmObjectInfo) -> Result<Vec<u8>, Error> {
        self.to_backed_key(target, false)?
            .to_cbor()
            .map_err(key_metadata_error)
    }

    pub(super) fn to_backed_key(
        &self,
        target: &YubiHsmObjectInfo,
        legacy_public_default: bool,
    ) -> Result<BackedKeyMetadata, Error> {
        if self.target_type != target.object_type
            || self.target_id != target.id
            || self.target_sequence != target.sequence
        {
            return Err(CKR_DATA_INVALID.into());
        }
        let primary_class = cryptoki_ulong_to_u64(yubihsm_object_class(target));
        if self
            .primary_class
            .is_some_and(|class| cryptoki_ulong_to_u64(class) != primary_class)
        {
            return Err(CKR_DATA_INVALID.into());
        }
        if !is_metadata_class(primary_class) {
            return Err(CKR_ATTRIBUTE_TYPE_INVALID.into());
        }
        let backing = KeyBacking::new(
            YUBIHSM_BACKING_PROVIDER,
            encode_yubihsm_key_backing(target, primary_class)?,
        )
        .map_err(key_metadata_error)?;
        let mut record = BackedKeyMetadata::new(backing);
        let mut primary = self.primary_attributes.clone();
        insert_sparse_identity(&mut primary, self.id.as_deref(), self.label.as_deref())?;
        insert_unique_id(&mut primary, &self.primary_unique_id(target))?;
        record
            .insert_aspect(primary_class, primary)
            .map_err(key_metadata_error)?;

        let public = self.public
            || legacy_public_default
                && primary_class != u64::from(CKO_PUBLIC_KEY)
                && yubihsm_object_has_public_key(target);
        if public {
            if primary_class == u64::from(CKO_PUBLIC_KEY) || !yubihsm_object_has_public_key(target)
            {
                return Err(CKR_DATA_INVALID.into());
            }
            let mut public_attributes = self.public_attributes.clone();
            insert_unique_id(&mut public_attributes, &self.projected_unique_id(target))?;
            public_attributes.remove(u64::from(CKA_ID));
            public_attributes.remove(u64::from(CKA_LABEL));
            insert_sparse_identity(
                &mut public_attributes,
                self.public_id.as_deref(),
                self.public_label.as_deref(),
            )?;
            record
                .insert_aspect(u64::from(CKO_PUBLIC_KEY), public_attributes)
                .map_err(key_metadata_error)?;
        } else if self.public_id.is_some()
            || self.public_label.is_some()
            || !self.public_attributes.is_empty()
        {
            return Err(CKR_DATA_INVALID.into());
        }
        Ok(record)
    }

    pub(super) fn from_backed_key(
        metadata_object: &YubiHsmObjectInfo,
        record: &BackedKeyMetadata,
    ) -> Result<Self, Error> {
        if record.backing().provider() != YUBIHSM_BACKING_PROVIDER {
            return Err(CKR_DATA_INVALID.into());
        }
        let backing = decode_yubihsm_key_backing(record.backing().data_cbor())?;
        let (format, label_target) =
            yubihsm_metadata_label(&metadata_object.label).ok_or(CKR_DATA_INVALID)?;
        if format != YubiHsmMetadataPhysicalFormat::CanonicalCbor {
            return Err(CKR_DATA_INVALID.into());
        }
        if label_target != (backing.sequence, backing.object_type, backing.id)
            || metadata_object.domains != backing.domains
        {
            return Err(CKR_DATA_INVALID.into());
        }
        let primary = record
            .aspect(backing.primary_class)
            .ok_or(CKR_DATA_INVALID)?;
        let (id, label) = primary_metadata_identity(primary)?;
        let unique_id = metadata_unique_id(primary)?;
        let mut primary_attributes = primary.clone();
        primary_attributes.remove(u64::from(CKA_UNIQUE_ID));
        primary_attributes.remove(u64::from(CKA_ID));
        primary_attributes.remove(u64::from(CKA_LABEL));
        let projected_public = backing.primary_class != u64::from(CKO_PUBLIC_KEY)
            && record.aspect(u64::from(CKO_PUBLIC_KEY)).is_some();
        let (public_id, public_label, public_unique_id, public_attributes) =
            match record.aspect(u64::from(CKO_PUBLIC_KEY)) {
                Some(public) if backing.primary_class != u64::from(CKO_PUBLIC_KEY) => {
                    let (id, label) = metadata_identity(public)?;
                    let unique_id = metadata_unique_id(public)?;
                    let mut attributes = public.clone();
                    attributes.remove(u64::from(CKA_UNIQUE_ID));
                    (id, label, unique_id, attributes)
                }
                Some(_) | None => (None, None, None, KeyAttributes::new()),
            };
        let expected_aspects = 1 + usize::from(projected_public);
        if record.aspects().count() != expected_aspects {
            return Err(CKR_DATA_INVALID.into());
        }
        if unique_id.is_none() || projected_public && public_unique_id.is_none() {
            log!(
                2,
                "YubiHSM metadata for type {:02x} ID {:04x} omits CKA_UNIQUE_ID; using stable native-derived defaults",
                backing.object_type,
                backing.id
            );
        }
        Ok(Self {
            target_type: backing.object_type,
            target_id: backing.id,
            target_sequence: backing.sequence,
            primary_class: Some(
                CK_OBJECT_CLASS::try_from(backing.primary_class)
                    .map_err(|_| Error::from(CKR_DATA_INVALID))?,
            ),
            id,
            label,
            unique_id,
            public_unique_id,
            public: projected_public,
            public_id,
            public_label,
            public_attributes,
            primary_attributes,
        })
    }

    pub(super) fn primary_unique_id(&self, info: &YubiHsmObjectInfo) -> String {
        self.unique_id
            .clone()
            .unwrap_or_else(|| yubihsm_native_unique_id(info))
    }

    pub(super) fn projected_unique_id(&self, info: &YubiHsmObjectInfo) -> String {
        self.public_unique_id
            .clone()
            .unwrap_or_else(|| yubihsm_public_unique_id(info))
    }
}
