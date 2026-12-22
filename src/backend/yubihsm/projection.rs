use super::*;

pub(crate) fn yubihsm_key_type(algorithm: u8) -> CK_KEY_TYPE {
    if let Some(suite) = yubihsm_composite_ml_dsa(algorithm) {
        return composite_ml_dsa_key_type(suite);
    }
    match algorithm {
        YUBIHSM_ALGO_AES128_CCM_WRAP => CKK_YUBICO_AES128_CCM_WRAP,
        YUBIHSM_ALGO_AES192_CCM_WRAP => CKK_YUBICO_AES192_CCM_WRAP,
        YUBIHSM_ALGO_AES256_CCM_WRAP => CKK_YUBICO_AES256_CCM_WRAP,
        YUBIHSM_ALGO_HMAC_SHA1 => CKK_SHA_1_HMAC as CK_KEY_TYPE,
        YUBIHSM_ALGO_HMAC_SHA256 => CKK_SHA256_HMAC as CK_KEY_TYPE,
        YUBIHSM_ALGO_HMAC_SHA384 => CKK_SHA384_HMAC as CK_KEY_TYPE,
        YUBIHSM_ALGO_HMAC_SHA512 => CKK_SHA512_HMAC as CK_KEY_TYPE,
        YUBIHSM_ALGO_AES128_YUBICO_AUTHENTICATION => {
            CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_SYMMETRIC
        }
        YUBIHSM_ALGO_EC_P256_YUBICO_AUTHENTICATION => {
            CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_ASYMMETRIC
        }
        YUBIHSM_ALGO_AES128 | YUBIHSM_ALGO_AES192 | YUBIHSM_ALGO_AES256 => CKK_AES as CK_KEY_TYPE,
        algorithm if yubihsm_ml_dsa(algorithm).is_some() => CKK_ML_DSA as CK_KEY_TYPE,
        algorithm if yubihsm_ml_kem(algorithm).is_some() => CKK_ML_KEM as CK_KEY_TYPE,
        YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256 => CKK_PKCS11RS_MLKEM768_P256,
        YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519 => CKK_PKCS11RS_MLKEM768_X25519,
        YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384 => CKK_PKCS11RS_MLKEM1024_P384,
        algorithm if is_yubihsm_edwards(algorithm) => CKK_EC_EDWARDS as CK_KEY_TYPE,
        algorithm if is_yubihsm_montgomery(algorithm) => CKK_EC_MONTGOMERY as CK_KEY_TYPE,
        algorithm if is_yubihsm_rsa(algorithm) => CKK_RSA as CK_KEY_TYPE,
        algorithm if is_yubihsm_ec(algorithm) => CKK_EC as CK_KEY_TYPE,
        algorithm => CKK_VENDOR_DEFINED as CK_KEY_TYPE | algorithm as CK_KEY_TYPE,
    }
}

pub(crate) fn yubihsm_algorithm_supported(algorithm: u8) -> bool {
    let key_type = yubihsm_key_type(algorithm);
    composite_ml_dsa_key_construction(key_type).is_some()
        || key_type < CKK_VENDOR_DEFINED as CK_KEY_TYPE
        || matches!(
            key_type,
            CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_SYMMETRIC
                | CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_ASYMMETRIC
                | CKK_PKCS11RS_MLKEM768_P256
                | CKK_PKCS11RS_MLKEM768_X25519
                | CKK_PKCS11RS_MLKEM1024_P384
        )
}

pub(crate) fn yubihsm_key_generation_mechanism(algorithm: u8) -> Option<CK_MECHANISM_TYPE> {
    if let Some(construction) = yubihsm_composite_ml_dsa(algorithm) {
        Some(composite_ml_dsa_keypair(construction))
    } else if yubihsm_ml_dsa(algorithm).is_some() {
        Some(CKM_ML_DSA_KEY_PAIR_GEN as _)
    } else if yubihsm_ml_kem(algorithm).is_some() {
        Some(CKM_ML_KEM_KEY_PAIR_GEN as _)
    } else if let Some(construction) = yubihsm_hybrid_kem(algorithm) {
        Some(match construction {
            HybridKemConstruction::MlKem768P256 => CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN,
            HybridKemConstruction::MlKem768X25519 => CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN,
            HybridKemConstruction::MlKem1024P384 => CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN,
        })
    } else if is_yubihsm_rsa(algorithm) {
        Some(CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE)
    } else if is_yubihsm_montgomery(algorithm) {
        Some(CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE)
    } else if is_yubihsm_edwards(algorithm) {
        Some(CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE)
    } else if is_yubihsm_ec(algorithm) {
        Some(CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE)
    } else if matches!(
        algorithm,
        YUBIHSM_ALGO_AES128 | YUBIHSM_ALGO_AES192 | YUBIHSM_ALGO_AES256
    ) {
        Some(CKM_AES_KEY_GEN as CK_MECHANISM_TYPE)
    } else if matches!(
        algorithm,
        YUBIHSM_ALGO_HMAC_SHA1
            | YUBIHSM_ALGO_HMAC_SHA256
            | YUBIHSM_ALGO_HMAC_SHA384
            | YUBIHSM_ALGO_HMAC_SHA512
    ) {
        Some(CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE)
    } else {
        None
    }
}

pub(crate) fn yubihsm_remote_material(
    info: &YubiHsmObjectInfo,
    public_key: Vec<u8>,
) -> KeyMaterial {
    yubihsm_remote_material_with_type(info, info.object_type, public_key)
}

pub(crate) fn yubihsm_remote_material_with_type(
    info: &YubiHsmObjectInfo,
    object_type: u8,
    public_key: Vec<u8>,
) -> KeyMaterial {
    KeyMaterial::YubiHsm {
        id: info.id,
        object_type,
        algorithm: info.algorithm,
        length: info.length as usize,
        domains: info.domains,
        capabilities: info.capabilities,
        delegated_capabilities: info.delegated_capabilities,
        public_key,
        value: Rc::new(RefCell::new(None)),
    }
}

pub(crate) fn yubihsm_object_label(info: &YubiHsmObjectInfo) -> String {
    info.label.clone()
}

pub(crate) fn yubihsm_device_public_key_object(
    slot_id: CK_SLOT_ID,
    public_key: &[u8],
) -> Result<TokenObject, Error> {
    crate::yubihsm::trust::device_spki(public_key)?;
    Ok(TokenObject {
        slot_id: Some(slot_id),
        unique_id: "yubihsm-device-public".to_owned(),
        class: CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
        key_type: CKK_EC as CK_KEY_TYPE,
        label: "YubiHSM device public key".to_owned(),
        id: Vec::new(),
        token: true,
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
        material: KeyMaterial::Public(PublicKeyMaterial::Ec {
            parameters: piv_ec_parameters(piv::Algorithm::EccP256)
                .ok_or(CKR_DEVICE_ERROR)?
                .to_vec(),
            public_key: public_key
                .strip_prefix(&[0x04])
                .unwrap_or(public_key)
                .to_vec(),
        }),
    })
}

pub(crate) fn yubihsm_object_has_public_key(info: &YubiHsmObjectInfo) -> bool {
    matches!(
        info.object_type,
        YUBIHSM_ASYMMETRIC_KEY | YUBIHSM_PUBLIC_WRAP_KEY
    ) || (info.object_type == YUBIHSM_WRAP_KEY && is_yubihsm_rsa(info.algorithm))
}

pub(super) fn yubihsm_metadata_label(
    label: &str,
) -> Option<(YubiHsmMetadataPhysicalFormat, (u8, u8, u16))> {
    let (format, encoded) =
        if let Some(encoded) = label.strip_prefix(YUBIHSM_LEGACY_METADATA_LABEL_PREFIX) {
            (YubiHsmMetadataPhysicalFormat::LegacyMdb1, encoded)
        } else {
            (
                YubiHsmMetadataPhysicalFormat::CanonicalCbor,
                label.strip_prefix(YUBIHSM_CANONICAL_METADATA_LABEL_PREFIX)?,
            )
        };
    if encoded.len() != 8 || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((
        format,
        (
            u8::from_str_radix(&encoded[..2], 16).ok()?,
            u8::from_str_radix(&encoded[2..4], 16).ok()?,
            u16::from_str_radix(&encoded[4..], 16).ok()?,
        ),
    ))
}

pub(super) fn yubihsm_metadata_label_for_target(
    target: &YubiHsmObjectInfo,
    format: YubiHsmMetadataPhysicalFormat,
) -> String {
    let prefix = match format {
        YubiHsmMetadataPhysicalFormat::LegacyMdb1 => YUBIHSM_LEGACY_METADATA_LABEL_PREFIX,
        YubiHsmMetadataPhysicalFormat::CanonicalCbor => YUBIHSM_CANONICAL_METADATA_LABEL_PREFIX,
    };
    format!(
        "{prefix}{:02x}{:02x}{:04x}",
        target.sequence, target.object_type, target.id
    )
}

pub(crate) fn yubihsm_metadata_label_target(label: &str) -> Option<(u8, u8, u16)> {
    yubihsm_metadata_label(label).map(|(_, target)| target)
}

pub(crate) fn parse_yubihsm_pkcs11_metadata(
    info: &YubiHsmObjectInfo,
    value: &[u8],
) -> Result<YubiHsmPkcs11Metadata, Error> {
    if info.object_type != YUBIHSM_OPAQUE || info.algorithm != YUBIHSM_ALGO_OPAQUE_DATA {
        return Err(CKR_DATA_INVALID.into());
    }
    let (format, label_target) = yubihsm_metadata_label(&info.label).ok_or(CKR_DATA_INVALID)?;
    match format {
        YubiHsmMetadataPhysicalFormat::CanonicalCbor if !value.starts_with(b"MDB1") => {
            let record = BackedKeyMetadata::from_cbor(value).map_err(key_metadata_error)?;
            return YubiHsmPkcs11Metadata::from_backed_key(info, &record);
        }
        YubiHsmMetadataPhysicalFormat::LegacyMdb1 if value.starts_with(b"MDB1") => {}
        YubiHsmMetadataPhysicalFormat::LegacyMdb1
        | YubiHsmMetadataPhysicalFormat::CanonicalCbor => {
            return Err(CKR_DATA_INVALID.into());
        }
    }
    if value.len() < 8 {
        return Err(CKR_DATA_INVALID.into());
    }
    let target_type = value[4];
    let target_id = u16::from_be_bytes([value[5], value[6]]);
    let target_sequence = value[7];
    if label_target != (target_sequence, target_type, target_id) {
        return Err(CKR_DATA_INVALID.into());
    }

    let mut metadata = YubiHsmPkcs11Metadata {
        target_type,
        target_id,
        target_sequence,
        unique_id: None,
        public_unique_id: None,
        primary_class: None,
        id: None,
        label: None,
        public: false,
        public_id: None,
        public_label: None,
        public_attributes: KeyAttributes::new(),
        primary_attributes: KeyAttributes::new(),
    };
    let mut offset = 8;
    while offset < value.len() {
        if value.len() - offset < 3 {
            return Err(CKR_DATA_INVALID.into());
        }
        let tag = value[offset];
        let length = u16::from_be_bytes([value[offset + 1], value[offset + 2]]) as usize;
        offset += 3;
        let end = offset.checked_add(length).ok_or(CKR_DATA_INVALID)?;
        let item = value.get(offset..end).ok_or(CKR_DATA_INVALID)?;
        offset = end;
        let destination = match tag {
            1 => &mut metadata.id,
            2 => {
                if metadata.label.is_some() {
                    return Err(CKR_DATA_INVALID.into());
                }
                metadata.label = Some(
                    std::str::from_utf8(item)
                        .map_err(|_| Error::from(CKR_DATA_INVALID))?
                        .to_owned(),
                );
                continue;
            }
            3 => &mut metadata.public_id,
            4 => {
                if metadata.public_label.is_some() {
                    return Err(CKR_DATA_INVALID.into());
                }
                metadata.public_label = Some(
                    std::str::from_utf8(item)
                        .map_err(|_| Error::from(CKR_DATA_INVALID))?
                        .to_owned(),
                );
                continue;
            }
            _ => return Err(CKR_DATA_INVALID.into()),
        };
        if destination.replace(item.to_vec()).is_some() {
            return Err(CKR_DATA_INVALID.into());
        }
    }
    Ok(metadata)
}

#[cfg(any(test, feature = "abi-tests"))]
pub(crate) fn yubihsm_token_objects(
    slot_id: CK_SLOT_ID,
    info: YubiHsmObjectInfo,
    public_key: Option<YubiHsmPublicKey>,
) -> Result<Vec<TokenObject>, Error> {
    yubihsm_token_objects_with_metadata(slot_id, info, public_key, None)
}

pub(crate) fn yubihsm_token_objects_with_metadata(
    slot_id: CK_SLOT_ID,
    info: YubiHsmObjectInfo,
    public_key: Option<YubiHsmPublicKey>,
    metadata: Option<&YubiHsmPkcs11Metadata>,
) -> Result<Vec<TokenObject>, Error> {
    let key_type = yubihsm_key_type(info.algorithm);
    let hardware_label = yubihsm_object_label(&info);
    let label = metadata
        .and_then(|metadata| metadata.label.clone())
        .unwrap_or_else(|| hardware_label.clone());
    let id = metadata
        .and_then(|metadata| metadata.id.clone())
        .unwrap_or_else(|| info.id.to_be_bytes().to_vec());
    let unique = metadata
        .map(|metadata| metadata.primary_unique_id(&info))
        .unwrap_or_else(|| yubihsm_native_unique_id(&info));
    let generated = info.origin & 0x01 != 0;
    let algorithm_supported = yubihsm_algorithm_supported(info.algorithm);
    let operational_algorithm_supported =
        algorithm_supported || is_yubihsm_ccm_wrap(info.algorithm);
    let rsa_wrap_key = info.object_type == YUBIHSM_WRAP_KEY && is_yubihsm_rsa(info.algorithm);
    let attributes =
        yubihsm_capabilities_to_attributes(info.object_type, info.algorithm, &info.capabilities);
    let sign = operational_algorithm_supported && attributes.sign;
    let verify = operational_algorithm_supported && attributes.verify;
    let decrypt = operational_algorithm_supported && attributes.decrypt;
    let encrypt = operational_algorithm_supported && attributes.encrypt;
    let derive = operational_algorithm_supported && attributes.derive;
    let material = yubihsm_remote_material(
        &info,
        public_key
            .as_ref()
            .map(|key| key.key.clone())
            .unwrap_or_default(),
    );
    let class = yubihsm_object_class(&info);
    let private =
        class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS || class == CKO_SECRET_KEY as CK_OBJECT_CLASS;
    let mut objects = vec![TokenObject {
        slot_id: Some(slot_id),
        unique_id: unique.clone(),
        class,
        key_type,
        label: label.clone(),
        id: id.clone(),
        token: true,
        private,
        encrypt,
        decrypt,
        sign,
        verify,
        derive,
        wrap: operational_algorithm_supported && attributes.wrap,
        unwrap: operational_algorithm_supported && attributes.unwrap,
        encapsulate: attributes.encapsulate,
        decapsulate: attributes.decapsulate,
        sensitive: private,
        extractable: attributes.extractable,
        always_sensitive: private,
        never_extractable: !attributes.extractable,
        local: generated,
        key_gen_mechanism: generated
            .then(|| yubihsm_key_generation_mechanism(info.algorithm))
            .flatten(),
        allowed_mechanisms: None,
        wrap_with_trusted: false,
        policy_templates: crate::KeyPolicyTemplates::default(),
        creator_session: None,
        public_key: None,
        rp_id: None,
        material,
    }];

    if let Some(metadata) = metadata {
        apply_yubihsm_primary_policy(&mut objects[0], &metadata.primary_attributes)?;
    }

    if (info.object_type == YUBIHSM_ASYMMETRIC_KEY || rsa_wrap_key)
        && yubihsm_has_public_aspect(&info, metadata)
        && (metadata.is_some() || public_key.is_some())
    {
        let public_key = public_key.ok_or(CKR_DEVICE_ERROR)?;
        if public_key.algorithm != info.algorithm {
            return Err(CKR_DEVICE_ERROR.into());
        }
        let public_object_type = if rsa_wrap_key {
            YUBIHSM_WRAP_KEY_PUBLIC
        } else {
            YUBIHSM_PUBLIC_KEY
        };
        let public_attributes = yubihsm_capabilities_to_attributes(
            public_object_type,
            info.algorithm,
            &info.capabilities,
        );
        let public_material = if rsa_wrap_key {
            yubihsm_remote_material_with_type(&info, public_object_type, public_key.key.clone())
        } else {
            yubihsm_remote_material_with_type(&info, public_object_type, public_key.key)
        };
        let mut public_object = TokenObject {
            slot_id: Some(slot_id),
            unique_id: metadata.map_or_else(
                || yubihsm_public_unique_id(&info),
                |metadata| metadata.projected_unique_id(&info),
            ),
            class: CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            key_type,
            label: metadata
                .and_then(|metadata| metadata.public_label.clone())
                .unwrap_or(hardware_label),
            id: metadata
                .and_then(|metadata| metadata.public_id.clone())
                .unwrap_or_else(|| info.id.to_be_bytes().to_vec()),
            token: true,
            private: false,
            encrypt: algorithm_supported && public_attributes.encrypt,
            decrypt: false,
            sign: false,
            verify: algorithm_supported && public_attributes.verify,
            derive: false,
            wrap: false,
            unwrap: false,
            encapsulate: public_attributes.encapsulate,
            decapsulate: false,
            sensitive: false,
            extractable: public_attributes.extractable,
            always_sensitive: false,
            never_extractable: false,
            local: generated,
            key_gen_mechanism: objects[0].key_gen_mechanism,
            allowed_mechanisms: None,
            wrap_with_trusted: false,
            policy_templates: crate::KeyPolicyTemplates::default(),
            creator_session: None,
            public_key: None,
            rp_id: None,
            material: public_material,
        };
        match apply_yubihsm_public_projection_metadata(&mut public_object, metadata) {
            Ok(()) => objects.push(public_object),
            Err(error) => log!(
                2,
                "YubiHSM ignored invalid persisted public projection for object type {:02x} ID {:04x}: {:?}",
                info.object_type,
                info.id,
                error
            ),
        }
    }
    Ok(objects)
}

/// Creation stores provenance only; usage and mechanism permissions round-trip
/// through native capabilities instead of allocating a policy companion.
pub(super) fn yubihsm_creation_policy(
    object: &TokenObject,
    info: &YubiHsmObjectInfo,
) -> Result<KeyAttributes, Error> {
    let mut native = yubihsm_token_objects_with_metadata(0, info.clone(), None, None)?.remove(0);
    if [
        object.encrypt != native.encrypt,
        object.decrypt != native.decrypt,
        object.sign != native.sign,
        object.verify != native.verify,
        object.derive != native.derive,
        object.wrap != native.wrap,
        object.unwrap != native.unwrap,
        object.encapsulate != native.encapsulate,
        object.decapsulate != native.decapsulate,
    ]
    .into_iter()
    .any(|changed| changed)
        || object.allowed_mechanisms.is_some()
    {
        log!(
            1,
            "YubiHSM type {:02x} ID {:04x}: usage/mechanism template mapped to native capabilities; effective permissions may differ (see docs/yubihsm-capability-mapping.md)",
            info.object_type,
            info.id
        );
    }
    native.key_gen_mechanism = object.key_gen_mechanism;
    yubihsm_primary_policy(&native)
}

/// Only provenance that the native object cannot express needs a primary delta.
pub(super) fn yubihsm_primary_policy(object: &TokenObject) -> Result<KeyAttributes, Error> {
    let mut attributes = KeyAttributes::new();
    if let Some(generation) = object.key_gen_mechanism
        && object.local
        && sha_hmac_generation_key_type(generation) == Some(object.key_type)
    {
        attributes
            .insert(
                u64::from(CKA_KEY_GEN_MECHANISM),
                KeyAttributeValue::Unsigned(cryptoki_ulong_to_u64(generation)),
            )
            .map_err(key_metadata_error)?;
    }
    Ok(attributes)
}

pub(super) fn apply_yubihsm_primary_policy(
    object: &mut TokenObject,
    attributes: &KeyAttributes,
) -> Result<(), Error> {
    log_yubihsm_ignored_permissions(object, attributes);
    for (kind, value) in attributes.iter() {
        if is_yubihsm_stored_permission(*kind) {
            continue;
        }
        if let KeyAttributeValue::Unsigned(generation) = value
            && *kind == u64::from(CKA_KEY_GEN_MECHANISM)
        {
            let generation = CK_MECHANISM_TYPE::try_from(*generation)
                .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            if !object.local || sha_hmac_generation_key_type(generation) != Some(object.key_type) {
                return Err(CKR_DATA_INVALID.into());
            }
            object.key_gen_mechanism = Some(generation);
            continue;
        }
        return Err(CKR_DATA_INVALID.into());
    }
    Ok(())
}

fn apply_yubihsm_public_projection_metadata(
    object: &mut TokenObject,
    metadata: Option<&YubiHsmPkcs11Metadata>,
) -> Result<(), Error> {
    let Some(metadata) = metadata else {
        return Ok(());
    };
    if !metadata.has_public_aspect() {
        return Err(CKR_DATA_INVALID.into());
    }
    for (attribute, value) in metadata.public_attributes.iter() {
        match (*attribute, value) {
            (attribute, KeyAttributeValue::Mechanisms(values))
                if attribute == u64::from(CKA_ALLOWED_MECHANISMS) =>
            {
                object.allowed_mechanisms = Some(
                    values
                        .iter()
                        .map(|value| {
                            CK_MECHANISM_TYPE::try_from(*value)
                                .map_err(|_| Error::from(CKR_DATA_INVALID))
                        })
                        .collect::<Result<_, _>>()?,
                );
            }
            (attribute, KeyAttributeValue::Bytes(value)) if attribute == u64::from(CKA_ID) => {
                if metadata.public_id.as_deref() != Some(value.as_slice()) {
                    return Err(CKR_DATA_INVALID.into());
                }
            }
            (attribute, KeyAttributeValue::Text(value)) if attribute == u64::from(CKA_LABEL) => {
                if metadata.public_label.as_deref() != Some(value.as_str()) {
                    return Err(CKR_DATA_INVALID.into());
                }
            }
            (attribute, KeyAttributeValue::Bytes(value))
                if attribute == u64::from(CKA_PUBLIC_KEY_INFO) =>
            {
                if object
                    .attribute_value(CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE)
                    .as_deref()
                    != Some(value.as_slice())
                {
                    return Err(CKR_DATA_INVALID.into());
                }
            }
            (attribute, KeyAttributeValue::Unsigned(value))
                if attribute == u64::from(CKA_KEY_TYPE) =>
            {
                if *value != cryptoki_ulong_to_u64(object.key_type) {
                    return Err(CKR_DATA_INVALID.into());
                }
            }
            (attribute, KeyAttributeValue::Boolean(value))
                if attribute == u64::from(CKA_PRIVATE) =>
            {
                object.private = *value;
            }
            (attribute, KeyAttributeValue::Boolean(value))
                if attribute == u64::from(CKA_ENCRYPT) =>
            {
                if *value && object.key_type != CKK_RSA as CK_KEY_TYPE {
                    return Err(CKR_DATA_INVALID.into());
                }
                object.encrypt = *value;
            }
            (attribute, KeyAttributeValue::Boolean(value))
                if attribute == u64::from(CKA_VERIFY) =>
            {
                if *value
                    && !matches!(
                        object.key_type,
                        x if x == CKK_RSA as CK_KEY_TYPE
                            || x == CKK_EC as CK_KEY_TYPE
                            || x == CKK_EC_EDWARDS as CK_KEY_TYPE
                            || x == CKK_ML_DSA as CK_KEY_TYPE
                    )
                {
                    return Err(CKR_DATA_INVALID.into());
                }
                object.verify = *value;
            }
            (attribute, KeyAttributeValue::Boolean(value))
                if attribute == u64::from(CKA_ENCAPSULATE) =>
            {
                if *value
                    && !matches!(object.key_type,
                        x if x == CKK_ML_KEM as CK_KEY_TYPE
                            || x == CKK_PKCS11RS_MLKEM768_P256
                            || x == CKK_PKCS11RS_MLKEM768_X25519
                            || x == CKK_PKCS11RS_MLKEM1024_P384)
                {
                    return Err(CKR_DATA_INVALID.into());
                }
                object.encapsulate = *value;
            }
            (attribute, KeyAttributeValue::Boolean(value))
                if attribute == u64::from(CKA_EXTRACTABLE) =>
            {
                if !*value {
                    return Err(CKR_DATA_INVALID.into());
                }
                object.extractable = true;
            }
            (attribute, KeyAttributeValue::Boolean(value)) if attribute == u64::from(CKA_LOCAL) => {
                object.local = *value;
            }
            (attribute, KeyAttributeValue::Unsigned(value))
                if attribute == u64::from(CKA_KEY_GEN_MECHANISM) =>
            {
                object.key_gen_mechanism =
                    if *value == cryptoki_ulong_to_u64(CK_UNAVAILABLE_INFORMATION as CK_ULONG) {
                        None
                    } else {
                        Some(
                            CK_MECHANISM_TYPE::try_from(*value)
                                .map_err(|_| Error::from(CKR_DATA_INVALID))?,
                        )
                    };
            }
            _ => return Err(CKR_DATA_INVALID.into()),
        }
    }
    Ok(())
}

pub(super) fn yubihsm_public_projection_attributes(
    info: &YubiHsmObjectInfo,
    object: &TokenObject,
) -> Result<KeyAttributes, Error> {
    if object.class != CKO_PUBLIC_KEY as CK_OBJECT_CLASS || !object.token {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if object.key_type != yubihsm_key_type(info.algorithm) {
        return Err(CKR_KEY_TYPE_INCONSISTENT.into());
    }
    let public_object_type =
        if info.object_type == YUBIHSM_WRAP_KEY && is_yubihsm_rsa(info.algorithm) {
            YUBIHSM_WRAP_KEY_PUBLIC
        } else {
            YUBIHSM_PUBLIC_KEY
        };
    let native =
        yubihsm_capabilities_to_attributes(public_object_type, info.algorithm, &info.capabilities);
    let algorithm_supported = yubihsm_algorithm_supported(info.algorithm);
    if object.sign
        || object.decrypt
        || object.derive
        || object.wrap
        || object.unwrap
        || object.decapsulate
        || object.sensitive
        || !object.extractable
        || (object.encrypt && !(algorithm_supported && native.encrypt))
        || (object.verify && !(algorithm_supported && native.verify))
        || (object.encapsulate && !native.encapsulate)
    {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let mut attributes = KeyAttributes::new();
    if let Some(mechanisms) = &object.allowed_mechanisms {
        attributes
            .insert(
                u64::from(CKA_ALLOWED_MECHANISMS),
                KeyAttributeValue::Mechanisms(
                    mechanisms
                        .iter()
                        .copied()
                        .map(cryptoki_ulong_to_u64)
                        .collect(),
                ),
            )
            .map_err(key_metadata_error)?;
    }
    for (attribute, actual, default) in [
        (u64::from(CKA_PRIVATE), object.private, false),
        (
            u64::from(CKA_ENCRYPT),
            object.encrypt,
            algorithm_supported && native.encrypt,
        ),
        (
            u64::from(CKA_VERIFY),
            object.verify,
            algorithm_supported && native.verify,
        ),
        (
            u64::from(CKA_EXTRACTABLE),
            object.extractable,
            native.extractable,
        ),
        (
            u64::from(CKA_ENCAPSULATE),
            object.encapsulate,
            native.encapsulate,
        ),
        (u64::from(CKA_LOCAL), object.local, info.origin & 0x01 != 0),
    ] {
        if actual != default {
            attributes
                .insert(attribute, KeyAttributeValue::Boolean(actual))
                .map_err(key_metadata_error)?;
        }
    }
    let native_generation_mechanism = (info.origin & 0x01 != 0)
        .then(|| yubihsm_key_generation_mechanism(info.algorithm))
        .flatten();
    if object.key_gen_mechanism != native_generation_mechanism {
        let mechanism = object
            .key_gen_mechanism
            .map(cryptoki_ulong_to_u64)
            .unwrap_or_else(|| cryptoki_ulong_to_u64(CK_UNAVAILABLE_INFORMATION as CK_ULONG));
        attributes
            .insert(
                u64::from(CKA_KEY_GEN_MECHANISM),
                KeyAttributeValue::Unsigned(mechanism),
            )
            .map_err(key_metadata_error)?;
    }
    Ok(attributes)
}

#[cfg(feature = "abi-tests")]
pub(crate) fn yubihsm_abi_public_projection_metadata(
    target: &YubiHsmObjectInfo,
    projection: &TokenObject,
) -> Result<(String, Vec<u8>), Error> {
    let metadata = YubiHsmPkcs11Metadata {
        target_type: target.object_type,
        target_id: target.id,
        target_sequence: target.sequence,
        unique_id: None,
        public_unique_id: None,
        primary_class: Some(yubihsm_object_class(target)),
        id: None,
        label: None,
        public: true,
        public_id: (projection.id != target.id.to_be_bytes()).then(|| projection.id.clone()),
        public_label: (projection.label != yubihsm_object_label(target))
            .then(|| projection.label.clone()),
        public_attributes: yubihsm_public_projection_attributes(target, projection)?,
        primary_attributes: KeyAttributes::new(),
    };
    Ok((
        yubihsm_metadata_label_for_target(target, YubiHsmMetadataPhysicalFormat::CanonicalCbor),
        metadata.encode(target)?,
    ))
}

pub(super) fn yubihsm_object_class(info: &YubiHsmObjectInfo) -> CK_OBJECT_CLASS {
    match info.object_type {
        YUBIHSM_OPAQUE if info.algorithm == YUBIHSM_ALGO_OPAQUE_X509_CERTIFICATE => {
            CKO_CERTIFICATE as CK_OBJECT_CLASS
        }
        YUBIHSM_OPAQUE => CKO_DATA as CK_OBJECT_CLASS,
        YUBIHSM_ASYMMETRIC_KEY => CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        YUBIHSM_WRAP_KEY if is_yubihsm_rsa(info.algorithm) => CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        YUBIHSM_PUBLIC_WRAP_KEY => CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
        YUBIHSM_TEMPLATE => CKO_DATA as CK_OBJECT_CLASS,
        YUBIHSM_AUTHENTICATION_KEY
            if info.algorithm == YUBIHSM_ALGO_EC_P256_YUBICO_AUTHENTICATION =>
        {
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS
        }
        YUBIHSM_AUTHENTICATION_KEY
        | YUBIHSM_WRAP_KEY
        | YUBIHSM_HMAC_KEY
        | YUBIHSM_SYMMETRIC_KEY
        | YUBIHSM_OTP_AEAD_KEY => CKO_SECRET_KEY as CK_OBJECT_CLASS,
        _ => CKO_DATA as CK_OBJECT_CLASS,
    }
}
