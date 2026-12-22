use super::*;

fn aes_info() -> YubiHsmObjectInfo {
    YubiHsmObjectInfo {
        capabilities: yubihsm_capabilities(&[0x33, 0x35]),
        id: 1,
        length: 16,
        domains: 1,
        object_type: YUBIHSM_SYMMETRIC_KEY,
        algorithm: YUBIHSM_ALGO_AES128,
        sequence: 1,
        origin: 0,
        label: "AES credential".to_owned(),
        delegated_capabilities: [0; 8],
    }
}

fn ml_kem_info() -> YubiHsmObjectInfo {
    YubiHsmObjectInfo {
        capabilities: yubihsm_capabilities(&[0x3b, 0x3c]),
        id: 2,
        length: 3168,
        domains: 1,
        object_type: YUBIHSM_ASYMMETRIC_KEY,
        algorithm: YUBIHSM_ALGO_ML_KEM_1024,
        sequence: 1,
        origin: 1,
        label: "ML-KEM credential".to_owned(),
        delegated_capabilities: [0; 8],
    }
}

fn roundtrip(info: &YubiHsmObjectInfo, object: &TokenObject) -> TokenObject {
    let mut metadata = YubiHsmSlot::empty_pkcs11_metadata(info);
    metadata.public = false; // This helper exercises only the primary policy.
    metadata.primary_attributes = yubihsm_primary_policy(object).unwrap();
    // Reproduce records written by the older permission-preserving writer.
    for (kind, value) in [
        (CKA_ENCRYPT, object.encrypt),
        (CKA_DECRYPT, object.decrypt),
        (CKA_SIGN, object.sign),
        (CKA_VERIFY, object.verify),
        (CKA_DERIVE, object.derive),
        (CKA_WRAP, object.wrap),
        (CKA_UNWRAP, object.unwrap),
        (CKA_ENCAPSULATE, object.encapsulate),
        (CKA_DECAPSULATE, object.decapsulate),
    ] {
        metadata
            .primary_attributes
            .insert(u64::from(kind), KeyAttributeValue::Boolean(value))
            .unwrap();
    }
    if let Some(allowed) = &object.allowed_mechanisms {
        metadata
            .primary_attributes
            .insert(
                u64::from(CKA_ALLOWED_MECHANISMS),
                KeyAttributeValue::Mechanisms(
                    allowed.iter().copied().map(cryptoki_ulong_to_u64).collect(),
                ),
            )
            .unwrap();
    }
    let encoded = metadata.encode(info).unwrap();
    let record = BackedKeyMetadata::from_cbor(&encoded).unwrap();
    let mut companion = info.clone();
    companion.object_type = YUBIHSM_OPAQUE;
    companion.algorithm = YUBIHSM_ALGO_OPAQUE_DATA;
    companion.label =
        yubihsm_metadata_label_for_target(info, YubiHsmMetadataPhysicalFormat::CanonicalCbor);
    let decoded = YubiHsmPkcs11Metadata::from_backed_key(&companion, &record).unwrap();
    yubihsm_token_objects_with_metadata(7, info.clone(), None, Some(&decoded))
        .unwrap()
        .remove(0)
}

#[test]
fn origin_defaults_and_explicit_absence_survive_cbor_roundtrips() {
    for origin in [0, 1, 2, 3] {
        let mut info = ml_kem_info();
        info.origin = origin;
        let public = YubiHsmPublicKey {
            algorithm: info.algorithm,
            key: vec![0; 1568],
        };
        let objects = yubihsm_token_objects(7, info.clone(), Some(public.clone())).unwrap();
        let generated = origin & 1 != 0;
        assert_eq!(objects.len(), if generated { 2 } else { 1 });
        let mut metadata = YubiHsmSlot::empty_pkcs11_metadata(&info);
        assert!(metadata.is_empty(&info));
        metadata.public = !generated;
        assert!(!metadata.is_empty(&info));
        let mut physical = info.clone();
        physical.object_type = YUBIHSM_OPAQUE;
        physical.algorithm = YUBIHSM_ALGO_OPAQUE_DATA;
        physical.label =
            yubihsm_metadata_label_for_target(&info, YubiHsmMetadataPhysicalFormat::CanonicalCbor);
        let decoded =
            parse_yubihsm_pkcs11_metadata(&physical, &metadata.encode(&info).unwrap()).unwrap();
        let changed =
            yubihsm_token_objects_with_metadata(7, info, Some(public), Some(&decoded)).unwrap();
        assert_eq!(changed.len(), if generated { 1 } else { 2 });
        assert_eq!(objects[0].unique_id, changed[0].unique_id);
    }
}

#[test]
fn obsolete_permissions_are_removed_without_losing_identity_or_public_presence() {
    let info = aes_info();
    let mut metadata = YubiHsmSlot::empty_pkcs11_metadata(&info);
    metadata.id = Some(info.id.to_be_bytes().to_vec());
    metadata.label = Some(info.label.clone());
    metadata.unique_id = Some(yubihsm_native_unique_id(&info));
    metadata
        .primary_attributes
        .insert(u64::from(CKA_ENCRYPT), KeyAttributeValue::Boolean(true))
        .unwrap();
    metadata.remove_native_defaults(&info).unwrap();
    assert!(metadata.is_empty(&info));
    metadata
        .primary_attributes
        .insert(u64::from(CKA_ENCRYPT), KeyAttributeValue::Boolean(false))
        .unwrap();
    metadata.remove_native_defaults(&info).unwrap();
    assert!(
        metadata.is_empty(&info),
        "obsolete permission restrictions need no storage"
    );
    metadata.primary_attributes = KeyAttributes::new();
    metadata
        .primary_attributes
        .insert(
            u64::from(CKA_ALLOWED_MECHANISMS),
            KeyAttributeValue::Mechanisms(vec![]),
        )
        .unwrap();
    metadata.remove_native_defaults(&info).unwrap();
    assert!(
        metadata.is_empty(&info),
        "an old empty allowed list is ignored like any other stored list"
    );
    metadata.primary_attributes = KeyAttributes::new();
    metadata.unique_id = Some("independent-identity".to_owned());
    metadata.remove_native_defaults(&info).unwrap();
    assert!(!metadata.is_empty(&info));
    metadata.unique_id = None;
    metadata.public = true;
    metadata.remove_native_defaults(&info).unwrap();
    assert!(
        !metadata.is_empty(&info),
        "a public aspect represents an independent object"
    );
}

#[test]
fn canonical_metadata_accepts_missing_unique_id_and_preserves_stored_identity() {
    let info = aes_info();
    let metadata = YubiHsmSlot::empty_pkcs11_metadata(&info);
    let mut record = metadata.to_backed_key(&info, false).unwrap();
    let class = u64::from(CKO_SECRET_KEY);
    let mut primary = record.aspect(class).unwrap().clone();
    primary.remove(u64::from(CKA_UNIQUE_ID));
    record.insert_aspect(class, primary.clone()).unwrap();
    let mut companion = info.clone();
    companion.object_type = YUBIHSM_OPAQUE;
    companion.algorithm = YUBIHSM_ALGO_OPAQUE_DATA;
    companion.label =
        yubihsm_metadata_label_for_target(&info, YubiHsmMetadataPhysicalFormat::CanonicalCbor);
    let decoded = YubiHsmPkcs11Metadata::from_backed_key(&companion, &record).unwrap();
    assert!(decoded.unique_id.is_none());
    assert!(decoded.is_empty(&info));
    assert_eq!(
        decoded.primary_unique_id(&info),
        yubihsm_native_unique_id(&info)
    );
    let encoded = decoded.encode(&info).unwrap();
    let persisted = BackedKeyMetadata::from_cbor(&encoded).unwrap();
    assert_eq!(
        persisted
            .aspect(class)
            .unwrap()
            .get(u64::from(CKA_UNIQUE_ID)),
        Some(&KeyAttributeValue::Text(yubihsm_native_unique_id(&info)))
    );
    insert_unique_id(&mut primary, "stored-native-id").unwrap();
    record.insert_aspect(class, primary.clone()).unwrap();
    let decoded = YubiHsmPkcs11Metadata::from_backed_key(&companion, &record).unwrap();
    let object = yubihsm_token_objects_with_metadata(7, info.clone(), None, Some(&decoded))
        .unwrap()
        .remove(0);
    assert_eq!(object.unique_id, "stored-native-id");
    assert!(
        !decoded.is_empty(&info),
        "an existing non-default identity must survive removing other overrides"
    );
    insert_unique_id(&mut primary, "").unwrap();
    record.insert_aspect(class, primary).unwrap();
    assert!(YubiHsmPkcs11Metadata::from_backed_key(&companion, &record).is_err());
}

#[test]
fn yubihsm_stored_permissions_are_ignored_after_cbor_rediscovery() {
    let info = aes_info();
    let mut object = yubihsm_token_objects(7, info.clone(), None)
        .unwrap()
        .remove(0);
    assert!(object.encrypt && object.derive && object.sign && object.verify);
    object.derive = false;
    object.sign = false;
    object.verify = false;
    object.allowed_mechanisms = Some(vec![CKM_AES_ECB as _]);
    let restored = roundtrip(&info, &object);
    assert!(restored.encrypt);
    assert!(restored.derive && restored.sign && restored.verify);
    assert_eq!(restored.allowed_mechanisms, None);
}

#[test]
fn hmac_generation_metadata_survives_cbor_and_rejects_wrong_provenance() {
    let mut info = aes_info();
    info.object_type = YUBIHSM_HMAC_KEY;
    info.algorithm = YUBIHSM_ALGO_HMAC_SHA256;
    info.origin = 1;
    let mut object = yubihsm_token_objects(7, info.clone(), None)
        .unwrap()
        .remove(0);
    object.key_gen_mechanism = Some(CKM_SHA256_KEY_GEN as CK_MECHANISM_TYPE);
    assert_eq!(
        roundtrip(&info, &object).key_gen_mechanism,
        object.key_gen_mechanism
    );
    let mut wrong_type = object.clone();
    wrong_type.key_type = CKK_SHA512_HMAC as CK_KEY_TYPE;
    let policy = yubihsm_primary_policy(&object).unwrap();
    assert!(apply_yubihsm_primary_policy(&mut wrong_type, &policy).is_err());
    object.local = false;
    assert!(apply_yubihsm_primary_policy(&mut object, &policy).is_err());
}

#[test]
fn yubihsm_stored_empty_and_unspecified_mechanisms_have_the_same_native_policy() {
    let info = aes_info();
    let mut object = yubihsm_token_objects(7, info.clone(), None)
        .unwrap()
        .remove(0);
    assert!(yubihsm_primary_policy(&object).unwrap().is_empty());
    assert_eq!(roundtrip(&info, &object).allowed_mechanisms, None);
    object.allowed_mechanisms = Some(vec![]);
    assert_eq!(roundtrip(&info, &object).allowed_mechanisms, None);
}

#[test]
fn yubihsm_ml_kem_uses_native_policy_despite_stored_permissions() {
    let info = ml_kem_info();
    let mut object = yubihsm_token_objects(7, info.clone(), None)
        .unwrap()
        .remove(0);
    assert!(!object.encapsulate && object.decapsulate);
    object.decapsulate = false;
    let restored = roundtrip(&info, &object);
    assert!(!restored.encapsulate);
    assert!(restored.decapsulate);
}

#[test]
fn yubihsm_primary_policy_cannot_grant_missing_native_capability() {
    let info = aes_info();
    let mut object = yubihsm_token_objects(7, info.clone(), None)
        .unwrap()
        .remove(0);
    assert!(object.decrypt); // ECB encryption also implements CTR/GCM decryption.
    assert!(!object.wrap && !object.unwrap);
    object.decrypt = true;
    object.wrap = true;
    object.unwrap = true;
    let restored = roundtrip(&info, &object);
    assert!(restored.decrypt);
    assert!(!restored.wrap && !restored.unwrap);
}
