use crate::key_metadata::{
    BackedKeyMetadata, KeyAttributeValue, KeyAttributes, KeyBacking, cryptoki_ulong_to_u64,
};
use crate::storage::{ContentReference, StorageError, StorageProvider};
use crate::*;
use minicbor::{Decoder, Encoder};
use rsa::{PublicKey as RsaPublicKey, traits::PublicKeyParts};

pub(crate) const PUBLIC_KEY_PROVIDER: &str = "pkcs11rs.public-key";
const PREVIEW_SIGN_REGISTRATION_PROVIDER: &str = "pkcs11rs.preview-sign-registration";
const PREVIEW_SIGN_DERIVED_PROVIDER: &str = "pkcs11rs.preview-sign-derived";
const PUBLIC_KEY_SCHEMA: &str = "pkcs11rs.public-key-material";
const PUBLIC_KEY_SCHEMA_VERSION: u64 = 1;
const PUBLIC_KEY_KIND_RSA: u64 = 1;
const PUBLIC_KEY_KIND_EC: u64 = 2;
const PUBLIC_KEY_KIND_ML_DSA: u64 = 3;
const PUBLIC_KEY_KIND_ML_KEM: u64 = 4;
const PUBLIC_KEY_KIND_HYBRID_KEM: u64 = 5;
const PUBLIC_KEY_KIND_COMPOSITE_ML_DSA: u64 = 6;
const PUBLIC_KEY_KIND_SLH_DSA: u64 = 7;
const BACKED_KEY_SCHEMA: &str = "pkcs11rs.backed-key";

pub(crate) struct EncodedBackedObject {
    pub(crate) object: Vec<u8>,
    pub(crate) dependencies: Vec<Vec<u8>>,
}

fn metadata_error(_: crate::key_metadata::KeyMetadataError) -> Error {
    CKR_DATA_INVALID.into()
}

pub(crate) fn storage_error(error: StorageError) -> Error {
    match error {
        StorageError::Unavailable => CKR_TOKEN_WRITE_PROTECTED.into(),
        StorageError::Capacity => CKR_DEVICE_MEMORY.into(),
        StorageError::InvalidReference
        | StorageError::InvalidCbor
        | StorageError::UnsupportedHashAlgorithm(_) => CKR_DATA_INVALID.into(),
        StorageError::Io(_)
        | StorageError::Integrity
        | StorageError::Conflict
        | StorageError::Provider(_) => CKR_DEVICE_ERROR.into(),
    }
}

fn insert(
    attributes: &mut KeyAttributes,
    attribute: CK_ATTRIBUTE_TYPE,
    value: KeyAttributeValue,
) -> Result<(), Error> {
    attributes
        .insert(cryptoki_ulong_to_u64(attribute), value)
        .map(|_| ())
        .map_err(metadata_error)
}

fn object_attributes(object: &TokenObject) -> Result<KeyAttributes, Error> {
    let mut attributes = KeyAttributes::new();
    if object.token && object.unique_id.is_empty() {
        return Err(CKR_DATA_INVALID.into());
    }
    if object.token {
        insert(
            &mut attributes,
            CKA_UNIQUE_ID as _,
            KeyAttributeValue::Text(object.unique_id.clone()),
        )?;
    }
    for (attribute, value) in [
        (
            CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE,
            KeyAttributeValue::Unsigned(cryptoki_ulong_to_u64(object.key_type)),
        ),
        (
            CKA_LABEL as CK_ATTRIBUTE_TYPE,
            KeyAttributeValue::Text(object.label.clone()),
        ),
        (
            CKA_ID as CK_ATTRIBUTE_TYPE,
            KeyAttributeValue::Bytes(object.id.clone()),
        ),
    ] {
        insert(&mut attributes, attribute, value)?;
    }
    if let Some(mechanism) = object.key_gen_mechanism {
        insert(
            &mut attributes,
            CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE,
            KeyAttributeValue::Unsigned(cryptoki_ulong_to_u64(mechanism)),
        )?;
    }
    if let Some(mechanisms) = &object.allowed_mechanisms {
        insert(
            &mut attributes,
            CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE,
            KeyAttributeValue::Mechanisms(
                mechanisms
                    .iter()
                    .copied()
                    .map(cryptoki_ulong_to_u64)
                    .collect(),
            ),
        )?;
    }
    for (attribute, value) in crate::object::KeyPolicyFlags::from_object(object).attributes() {
        if crate::object::KeyPolicyFlags::stored_default(attribute, object.class) == Some(value) {
            continue;
        }
        if attribute != CKA_WRAP_WITH_TRUSTED as CK_ATTRIBUTE_TYPE
            || matches!(object.class, x if x == CKO_PRIVATE_KEY as CK_OBJECT_CLASS || x == CKO_SECRET_KEY as CK_OBJECT_CLASS)
        {
            insert(
                &mut attributes,
                attribute,
                KeyAttributeValue::Boolean(value),
            )?;
        }
    }
    for (attribute, template) in [
        (
            CKA_WRAP_TEMPLATE as CK_ATTRIBUTE_TYPE,
            object.policy_templates.wrap.as_ref(),
        ),
        (
            CKA_UNWRAP_TEMPLATE as CK_ATTRIBUTE_TYPE,
            object.policy_templates.unwrap.as_ref(),
        ),
        (
            CKA_DERIVE_TEMPLATE as CK_ATTRIBUTE_TYPE,
            object.policy_templates.derive.as_ref(),
        ),
    ] {
        if let Some(template) = template {
            insert(
                &mut attributes,
                attribute,
                KeyAttributeValue::Template(template.clone()),
            )?;
        }
    }
    if let Some(public_key_info) = object.public_key_info() {
        insert(
            &mut attributes,
            CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE,
            KeyAttributeValue::Bytes(public_key_info),
        )?;
    }
    Ok(attributes)
}

fn encode_public_key_material(object: &TokenObject) -> Result<Vec<u8>, Error> {
    let public_key = object.projected_public_key()?;
    let (kind, first, second, requires_uncompressed_prefix) = match &public_key {
        PublicKeyMaterial::Rsa(public) => (
            PUBLIC_KEY_KIND_RSA,
            public.n().to_be_bytes_trimmed_vartime().into_vec(),
            public.e().to_be_bytes_trimmed_vartime().into_vec(),
            false,
        ),
        PublicKeyMaterial::Ec {
            parameters,
            public_key,
        } => (
            PUBLIC_KEY_KIND_EC,
            parameters.clone(),
            public_key.clone(),
            object.key_type == CKK_EC as CK_KEY_TYPE,
        ),
        PublicKeyMaterial::MlDsa {
            parameter_set,
            public_key,
        } => (
            PUBLIC_KEY_KIND_ML_DSA,
            vec![u8::try_from(*parameter_set).map_err(|_| Error::from(CKR_DATA_INVALID))?],
            public_key.clone(),
            false,
        ),
        PublicKeyMaterial::SlhDsa {
            parameter_set,
            public_key,
        } => (
            PUBLIC_KEY_KIND_SLH_DSA,
            vec![
                u8::try_from(crate::slh_dsa_mechanisms::parameter_set_id(*parameter_set))
                    .map_err(|_| CKR_DATA_INVALID)?,
            ],
            public_key.clone(),
            false,
        ),
        PublicKeyMaterial::MlKem {
            parameter_set,
            public_key,
        } => (
            PUBLIC_KEY_KIND_ML_KEM,
            vec![u8::try_from(*parameter_set).map_err(|_| Error::from(CKR_DATA_INVALID))?],
            public_key.clone(),
            false,
        ),
        PublicKeyMaterial::CompositeMlDsa {
            construction,
            public_key,
        } => (
            PUBLIC_KEY_KIND_COMPOSITE_ML_DSA,
            vec![match construction {
                CompositeMlDsaConstruction::MlDsa44P256 => 1,
                CompositeMlDsaConstruction::MlDsa65P384 => 2,
                CompositeMlDsaConstruction::MlDsa87P384 => 3,
                CompositeMlDsaConstruction::MlDsa44Ed25519 => 4,
            }],
            public_key.clone(),
            false,
        ),
        PublicKeyMaterial::HybridKem {
            construction,
            public_key,
        } => (
            PUBLIC_KEY_KIND_HYBRID_KEM,
            vec![match construction {
                HybridKemConstruction::MlKem768P256 => 1,
                HybridKemConstruction::MlKem768X25519 => 2,
                HybridKemConstruction::MlKem1024P384 => 3,
            }],
            public_key.clone(),
            false,
        ),
    };
    let rp_id = object.rp_id.clone();
    let count = 7 + usize::from(rp_id.is_some());
    let mut encoded = Vec::new();
    let mut encoder = Encoder::new(&mut encoded);
    encoder
        .map(u64::try_from(count).map_err(|_| Error::from(CKR_DATA_LEN_RANGE))?)
        .and_then(|encoder| encoder.u8(1))
        .and_then(|encoder| encoder.str(PUBLIC_KEY_SCHEMA))
        .and_then(|encoder| encoder.u8(2))
        .and_then(|encoder| encoder.u8(PUBLIC_KEY_SCHEMA_VERSION as u8))
        .and_then(|encoder| encoder.u8(3))
        .and_then(|encoder| encoder.u64(kind))
        .and_then(|encoder| encoder.u8(4))
        .and_then(|encoder| encoder.u64(cryptoki_ulong_to_u64(object.key_type)))
        .and_then(|encoder| encoder.u8(5))
        .and_then(|encoder| encoder.bytes(&first))
        .and_then(|encoder| encoder.u8(6))
        .and_then(|encoder| encoder.bytes(&second))
        .and_then(|encoder| encoder.u8(7))
        .and_then(|encoder| encoder.bool(requires_uncompressed_prefix))
        .map_err(|_| Error::from(CKR_DATA_INVALID))?;
    if let Some(rp_id) = rp_id {
        encoder
            .u8(8)
            .and_then(|encoder| encoder.str(&rp_id))
            .map_err(|_| Error::from(CKR_DATA_INVALID))?;
    }
    Ok(encoded)
}

fn encode_record(object: &TokenObject, provider: &str, backing: Vec<u8>) -> Result<Vec<u8>, Error> {
    let mut record =
        BackedKeyMetadata::new(KeyBacking::new(provider, backing).map_err(metadata_error)?);
    record
        .insert_aspect(
            cryptoki_ulong_to_u64(object.class),
            object_attributes(object)?,
        )
        .map_err(metadata_error)?;
    record.to_cbor().map_err(metadata_error)
}

const DATA_OBJECT_SCHEMA: &str = "pkcs11rs.data-object";

pub(crate) fn encode_data_object(object: &TokenObject) -> Result<Zeroizing<Vec<u8>>, Error> {
    encode_data_object_format(object, None)
}

pub(crate) fn encode_data_object_format(
    object: &TokenObject,
    legacy_instance: Option<&[u8; 16]>,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (application, object_id, value) = match &object.material {
        KeyMaterial::Data {
            application,
            object_id,
            value,
        } if object.class == CKO_DATA as CK_OBJECT_CLASS => (
            application.as_slice(),
            object_id.as_slice(),
            value.as_slice(),
        ),
        KeyMaterial::Certificate { value }
            if object.class == CKO_CERTIFICATE as CK_OBJECT_CLASS =>
        {
            (&[][..], &[][..], value.as_slice())
        }
        _ => return Err(CKR_DATA_INVALID.into()),
    };
    if object.unique_id.is_empty() {
        return Err(CKR_DATA_INVALID.into());
    }
    let mut encoded = Zeroizing::new(Vec::new());
    let mut encoder = Encoder::new(&mut *encoded);
    encoder
        .array(10)
        .and_then(|e| e.str(DATA_OBJECT_SCHEMA))
        .and_then(|e| e.u64(if legacy_instance.is_some() { 1 } else { 2 }))
        .and_then(|e| e.u64(cryptoki_ulong_to_u64(object.class)))
        .and_then(|e| e.str(&object.label))
        .and_then(|e| e.bytes(&object.id))
        .and_then(|e| e.bool(object.private))
        .and_then(|e| e.bytes(application))
        .and_then(|e| e.bytes(object_id))
        .and_then(|e| e.bytes(value))
        .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    match legacy_instance {
        Some(instance) => encoder.bytes(instance),
        None => encoder.str(&object.unique_id),
    }
    .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    Ok(encoded)
}

pub(crate) fn decode_data_object(
    slot_id: CK_SLOT_ID,
    token: bool,
    encoded: &[u8],
) -> Result<TokenObject, Error> {
    decode_data_object_with_legacy_identity(slot_id, token, encoded, None)
}

pub(crate) fn decode_data_object_with_legacy_identity(
    slot_id: CK_SLOT_ID,
    token: bool,
    encoded: &[u8],
    legacy_identity: Option<&str>,
) -> Result<TokenObject, Error> {
    let decode = || -> Result<TokenObject, Box<dyn std::error::Error>> {
        let mut d = Decoder::new(encoded);
        let fields = d.array()?;
        if d.str()? != DATA_OBJECT_SCHEMA {
            return Err("invalid data record".into());
        }
        let version = d.u64()?;
        if fields != Some(10) || !matches!(version, 1 | 2) {
            return Err("invalid data version".into());
        }
        let class = d.u64()?;
        if class != u64::from(CKO_DATA) && class != u64::from(CKO_CERTIFICATE) {
            return Err("invalid class".into());
        }
        let common = TokenObjectTemplate {
            class: Some(class as CK_OBJECT_CLASS),
            key_type: Some(CKK_GENERIC_SECRET as CK_KEY_TYPE),
            label: d.str()?.to_owned(),
            id: d.bytes()?.to_vec(),
            private: d.bool()?,
            token,
            ..TokenObjectTemplate::default()
        };
        let application = d.bytes()?.to_vec();
        let object_id = d.bytes()?.to_vec();
        let value = Zeroizing::new(d.bytes()?.to_vec());
        let legacy_instance: Option<[u8; 16]> = if version == 1 {
            Some(d.bytes()?.try_into()?)
        } else {
            None
        };
        let unique_id = if version == 1 {
            legacy_identity.map(str::to_owned).unwrap_or_else(|| {
                ContentReference::for_object(encoded).legacy_object_id("pkcs11rs stored ")
            })
        } else {
            d.str()?.to_owned()
        };
        if unique_id.is_empty() {
            return Err("empty object identity".into());
        }
        if d.position() != encoded.len() {
            return Err("trailing data".into());
        }
        let mut object = common.into_object().map_err(|_| "invalid attributes")?;
        object.material = if class == u64::from(CKO_CERTIFICATE) {
            if !application.is_empty()
                || !object_id.is_empty()
                || crate::certificate_chain::subject(&value).is_err()
            {
                return Err("invalid certificate".into());
            }
            KeyMaterial::Certificate { value }
        } else {
            KeyMaterial::Data {
                application,
                object_id,
                value,
            }
        };
        object.slot_id = Some(slot_id);
        object.unique_id = unique_id.to_owned();
        if encode_data_object_format(&object, legacy_instance.as_ref())
            .map_err(|_| "invalid data record")?
            .as_slice()
            != encoded
        {
            return Err("noncanonical data record".into());
        }
        if version == 1 {
            tracing::warn!(target: "pkcs11rs::storage", slot_id,
                "Legacy data metadata uses its original content-derived identity until rewritten");
        }
        Ok(object)
    };
    decode().map_err(|_| Error::from(CKR_DATA_INVALID))
}

pub(crate) fn encode_backed_object(object: &TokenObject) -> Result<EncodedBackedObject, Error> {
    match &object.material {
        KeyMaterial::Data { .. } | KeyMaterial::Certificate { .. } if !object.private => {
            Ok(EncodedBackedObject {
                object: encode_data_object(object)?.to_vec(),
                dependencies: Vec::new(),
            })
        }
        KeyMaterial::Public(_) if object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS => {
            Ok(EncodedBackedObject {
                object: encode_record(
                    object,
                    PUBLIC_KEY_PROVIDER,
                    encode_public_key_material(object)?,
                )?,
                dependencies: Vec::new(),
            })
        }
        KeyMaterial::PreviewSignRegistration {
            registration,
            owns_credential: false,
        } if object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS => {
            let registration = registration
                .to_cbor()
                .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            Ok(EncodedBackedObject {
                object: encode_record(
                    object,
                    PREVIEW_SIGN_REGISTRATION_PROVIDER,
                    registration.clone(),
                )?,
                dependencies: vec![registration],
            })
        }
        KeyMaterial::PreviewSignDerived {
            registration,
            derived,
            ..
        } if object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS => {
            let registration = registration
                .to_cbor()
                .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            if derived.registration() != &ContentReference::for_object(&registration) {
                return Err(CKR_DATA_INVALID.into());
            }
            Ok(EncodedBackedObject {
                object: encode_record(
                    object,
                    PREVIEW_SIGN_DERIVED_PROVIDER,
                    derived
                        .to_cbor()
                        .map_err(|_| Error::from(CKR_DATA_INVALID))?,
                )?,
                dependencies: vec![registration],
            })
        }
        _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    }
}

pub(crate) fn supports_backed_object(object: &TokenObject) -> bool {
    if !object.private
        && matches!(
            object.material,
            KeyMaterial::Data { .. } | KeyMaterial::Certificate { .. }
        )
    {
        return true;
    }
    matches!(
        (&object.material, object.class),
        (
            KeyMaterial::Public(_),
            class
        ) if class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
    ) || matches!(
        (&object.material, object.class),
        (
            KeyMaterial::PreviewSignRegistration { owns_credential: false, .. }
                | KeyMaterial::PreviewSignDerived { .. },
            class
        ) if class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
    )
}

pub(crate) fn put_backed_object(
    provider: &dyn StorageProvider,
    object: &TokenObject,
) -> Result<ContentReference, Error> {
    if !provider.supports_mutation() {
        return Err(CKR_TOKEN_WRITE_PROTECTED.into());
    }
    let encoded = encode_backed_object(object)?;
    for dependency in encoded.dependencies {
        provider.put(&dependency).map_err(storage_error)?;
    }
    provider.put(&encoded.object).map_err(storage_error)
}

fn required_unsigned(
    attributes: &KeyAttributes,
    attribute: CK_ATTRIBUTE_TYPE,
) -> Result<u64, Error> {
    match attributes.get(cryptoki_ulong_to_u64(attribute)) {
        Some(KeyAttributeValue::Unsigned(value)) => Ok(*value),
        _ => Err(CKR_DATA_INVALID.into()),
    }
}

fn required_bytes(
    attributes: &KeyAttributes,
    attribute: CK_ATTRIBUTE_TYPE,
) -> Result<Vec<u8>, Error> {
    match attributes.get(cryptoki_ulong_to_u64(attribute)) {
        Some(KeyAttributeValue::Bytes(value)) => Ok(value.clone()),
        _ => Err(CKR_DATA_INVALID.into()),
    }
}

fn required_text(
    attributes: &KeyAttributes,
    attribute: CK_ATTRIBUTE_TYPE,
) -> Result<String, Error> {
    match attributes.get(cryptoki_ulong_to_u64(attribute)) {
        Some(KeyAttributeValue::Text(value)) => Ok(value.clone()),
        _ => Err(CKR_DATA_INVALID.into()),
    }
}

fn optional_unsigned(
    attributes: &KeyAttributes,
    attribute: CK_ATTRIBUTE_TYPE,
) -> Result<Option<u64>, Error> {
    match attributes.get(cryptoki_ulong_to_u64(attribute)) {
        Some(KeyAttributeValue::Unsigned(value)) => Ok(Some(*value)),
        None => Ok(None),
        _ => Err(CKR_DATA_INVALID.into()),
    }
}

fn optional_bool(
    attributes: &KeyAttributes,
    attribute: CK_ATTRIBUTE_TYPE,
) -> Result<Option<bool>, Error> {
    match attributes.get(cryptoki_ulong_to_u64(attribute)) {
        Some(KeyAttributeValue::Boolean(value)) => Ok(Some(*value)),
        None => Ok(None),
        _ => Err(CKR_DATA_INVALID.into()),
    }
}

fn optional_mechanisms(
    attributes: &KeyAttributes,
    attribute: CK_ATTRIBUTE_TYPE,
) -> Result<Option<Vec<CK_MECHANISM_TYPE>>, Error> {
    match attributes.get(cryptoki_ulong_to_u64(attribute)) {
        Some(KeyAttributeValue::Mechanisms(values)) => {
            let mechanisms = values
                .iter()
                .copied()
                .map(CK_MECHANISM_TYPE::try_from)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            if mechanisms.len() > 256 || mechanisms.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(CKR_DATA_INVALID.into());
            }
            Ok(Some(mechanisms))
        }
        None => Ok(None),
        _ => Err(CKR_DATA_INVALID.into()),
    }
}

fn optional_template(
    attributes: &KeyAttributes,
    attribute: CK_ATTRIBUTE_TYPE,
) -> Result<Option<KeyAttributes>, Error> {
    match attributes.get(cryptoki_ulong_to_u64(attribute)) {
        Some(KeyAttributeValue::Template(value)) => Ok(Some(value.clone())),
        None => Ok(None),
        _ => Err(CKR_DATA_INVALID.into()),
    }
}

fn decode_public_key_material(
    encoded: &[u8],
) -> Result<(CK_KEY_TYPE, KeyMaterial, Option<String>), Error> {
    let mut decoder = Decoder::new(encoded);
    let count = decoder
        .map()
        .map_err(|_| Error::from(CKR_DATA_INVALID))?
        .ok_or(CKR_DATA_INVALID)?;
    let mut schema = None;
    let mut version = None;
    let mut kind = None;
    let mut key_type = None;
    let mut first = None;
    let mut second = None;
    let mut prefix = None;
    let mut rp_id = None;
    for _ in 0..count {
        match decoder.u64().map_err(|_| Error::from(CKR_DATA_INVALID))? {
            1 if schema.is_none() => {
                schema = Some(
                    decoder
                        .str()
                        .map_err(|_| Error::from(CKR_DATA_INVALID))?
                        .to_owned(),
                )
            }
            2 if version.is_none() => {
                version = Some(decoder.u64().map_err(|_| Error::from(CKR_DATA_INVALID))?)
            }
            3 if kind.is_none() => {
                kind = Some(decoder.u64().map_err(|_| Error::from(CKR_DATA_INVALID))?)
            }
            4 if key_type.is_none() => {
                key_type = Some(decoder.u64().map_err(|_| Error::from(CKR_DATA_INVALID))?)
            }
            5 if first.is_none() => {
                first = Some(
                    decoder
                        .bytes()
                        .map_err(|_| Error::from(CKR_DATA_INVALID))?
                        .to_vec(),
                )
            }
            6 if second.is_none() => {
                second = Some(
                    decoder
                        .bytes()
                        .map_err(|_| Error::from(CKR_DATA_INVALID))?
                        .to_vec(),
                )
            }
            7 if prefix.is_none() => {
                prefix = Some(decoder.bool().map_err(|_| Error::from(CKR_DATA_INVALID))?)
            }
            8 if rp_id.is_none() => {
                rp_id = Some(
                    decoder
                        .str()
                        .map_err(|_| Error::from(CKR_DATA_INVALID))?
                        .to_owned(),
                )
            }
            _ => return Err(CKR_DATA_INVALID.into()),
        }
    }
    if decoder.position() != encoded.len()
        || schema.as_deref() != Some(PUBLIC_KEY_SCHEMA)
        || version != Some(PUBLIC_KEY_SCHEMA_VERSION)
    {
        return Err(CKR_DATA_INVALID.into());
    }
    let key_type = CK_KEY_TYPE::try_from(key_type.ok_or(CKR_DATA_INVALID)?)
        .map_err(|_| Error::from(CKR_DATA_INVALID))?;
    let first = first.ok_or(CKR_DATA_INVALID)?;
    let second = second.ok_or(CKR_DATA_INVALID)?;
    let prefix = prefix.ok_or(CKR_DATA_INVALID)?;
    let material = match kind.ok_or(CKR_DATA_INVALID)? {
        PUBLIC_KEY_KIND_RSA if key_type == CKK_RSA as CK_KEY_TYPE && !prefix => {
            KeyMaterial::Public(PublicKeyMaterial::Rsa(
                RsaPublicKey::new(
                    rsa::BoxedUint::from_be_slice_vartime(&first),
                    rsa::BoxedUint::from_be_slice_vartime(&second),
                )
                .map_err(|_| Error::from(CKR_DATA_INVALID))?,
            ))
        }
        PUBLIC_KEY_KIND_EC
            if matches!(
                key_type,
                x if x == CKK_EC as CK_KEY_TYPE
                    || x == CKK_EC_EDWARDS as CK_KEY_TYPE
                    || x == CKK_EC_MONTGOMERY as CK_KEY_TYPE
            ) =>
        {
            if prefix != (key_type == CKK_EC as CK_KEY_TYPE) {
                return Err(CKR_DATA_INVALID.into());
            }
            KeyMaterial::Public(PublicKeyMaterial::Ec {
                parameters: first,
                public_key: second,
            })
        }
        PUBLIC_KEY_KIND_ML_DSA if key_type == CKK_ML_DSA as CK_KEY_TYPE && !prefix => {
            let [parameter_set] = first.as_slice() else {
                return Err(CKR_DATA_INVALID.into());
            };
            let parameter_set = *parameter_set as CK_ML_DSA_PARAMETER_SET_TYPE;
            if crate::ml_dsa_public_key_info(parameter_set, &second).is_none() {
                return Err(CKR_DATA_INVALID.into());
            }
            KeyMaterial::Public(PublicKeyMaterial::MlDsa {
                parameter_set,
                public_key: second,
            })
        }
        PUBLIC_KEY_KIND_SLH_DSA if key_type == CKK_SLH_DSA as CK_KEY_TYPE && !prefix => {
            let [id] = first.as_slice() else {
                return Err(CKR_DATA_INVALID.into());
            };
            let parameter_set =
                crate::slh_dsa_mechanisms::parameter_set_from_id(CK_ULONG::from(*id))
                    .map_err(|_| CKR_DATA_INVALID)?;
            if second.len() != parameter_set.public_key_length() {
                return Err(CKR_DATA_INVALID.into());
            }
            KeyMaterial::Public(PublicKeyMaterial::SlhDsa {
                parameter_set,
                public_key: second,
            })
        }
        PUBLIC_KEY_KIND_ML_KEM if key_type == CKK_ML_KEM as CK_KEY_TYPE && !prefix => {
            let parameter_set =
                CK_ML_KEM_PARAMETER_SET_TYPE::from(*first.first().ok_or(CKR_DATA_INVALID)?);
            if first.len() != 1 || crate::ml_kem_public_key_info(parameter_set, &second).is_none() {
                return Err(CKR_DATA_INVALID.into());
            }
            KeyMaterial::Public(PublicKeyMaterial::MlKem {
                parameter_set,
                public_key: second,
            })
        }
        PUBLIC_KEY_KIND_COMPOSITE_ML_DSA if !prefix => {
            let construction = match first.as_slice() {
                [1] => CompositeMlDsaConstruction::MlDsa44P256,
                [2] => CompositeMlDsaConstruction::MlDsa65P384,
                [3] => CompositeMlDsaConstruction::MlDsa87P384,
                [4] => CompositeMlDsaConstruction::MlDsa44Ed25519,
                _ => return Err(CKR_DATA_INVALID.into()),
            };
            if key_type != composite_ml_dsa_key_type(construction) {
                return Err(CKR_DATA_INVALID.into());
            }
            software_key_core::composite_ml_dsa::validate_public_key(construction, &second)
                .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            KeyMaterial::Public(PublicKeyMaterial::CompositeMlDsa {
                construction,
                public_key: second,
            })
        }
        PUBLIC_KEY_KIND_HYBRID_KEM if !prefix => {
            let construction = match first.as_slice() {
                [1] => HybridKemConstruction::MlKem768P256,
                [2] => HybridKemConstruction::MlKem768X25519,
                [3] => HybridKemConstruction::MlKem1024P384,
                _ => return Err(CKR_DATA_INVALID.into()),
            };
            if key_type != crate::object::hybrid_kem_key_type(construction)
                || second.len() != construction.public_key_length()
            {
                return Err(CKR_DATA_INVALID.into());
            }
            KeyMaterial::Public(PublicKeyMaterial::HybridKem {
                construction,
                public_key: second,
            })
        }
        _ => return Err(CKR_DATA_INVALID.into()),
    };
    Ok((key_type, material, rp_id))
}

/// Convert any operational public-key object to the canonical software-backed
/// material used by projected and provider-restored public keys.
pub(crate) fn projected_public_key_material(object: &TokenObject) -> Result<KeyMaterial, Error> {
    if object.class != CKO_PUBLIC_KEY as CK_OBJECT_CLASS {
        return Err(CKR_KEY_TYPE_INCONSISTENT.into());
    }
    let (key_type, material, _) = decode_public_key_material(&encode_public_key_material(object)?)?;
    if key_type != object.key_type {
        return Err(CKR_KEY_TYPE_INCONSISTENT.into());
    }
    Ok(material)
}

fn materialize_object(
    slot_id: CK_SLOT_ID,
    token: bool,
    reference: &ContentReference,
    class: CK_OBJECT_CLASS,
    attributes: &KeyAttributes,
    material: KeyMaterial,
    rp_id: Option<String>,
) -> Result<TokenObject, Error> {
    let key_type = CK_KEY_TYPE::try_from(required_unsigned(
        attributes,
        CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE,
    )?)
    .map_err(|_| Error::from(CKR_DATA_INVALID))?;
    let key_gen_mechanism =
        optional_unsigned(attributes, CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE)?
            .map(CK_MECHANISM_TYPE::try_from)
            .transpose()
            .map_err(|_| Error::from(CKR_DATA_INVALID))?;
    let allowed_mechanisms =
        optional_mechanisms(attributes, CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE)?;
    let flag = |attribute| -> Result<bool, Error> {
        Ok(optional_bool(attributes, attribute)?.unwrap_or(
            crate::object::KeyPolicyFlags::stored_default(attribute, class)
                .ok_or(CKR_DATA_INVALID)?,
        ))
    };
    let wrap_with_trusted = flag(CKA_WRAP_WITH_TRUSTED as _)?;
    let policy_templates = crate::KeyPolicyTemplates {
        wrap: optional_template(attributes, CKA_WRAP_TEMPLATE as CK_ATTRIBUTE_TYPE)?,
        unwrap: optional_template(attributes, CKA_UNWRAP_TEMPLATE as CK_ATTRIBUTE_TYPE)?,
        derive: optional_template(attributes, CKA_DERIVE_TEMPLATE as CK_ATTRIBUTE_TYPE)?,
    };
    let object = TokenObject {
        slot_id: token.then_some(slot_id),
        unique_id: if token {
            match attributes.get(u64::from(CKA_UNIQUE_ID)) {
                Some(KeyAttributeValue::Text(id)) if !id.is_empty() => id.clone(),
                None => {
                    // Preserve the pre-existing identity until the next write embeds it.
                    let id = reference.legacy_object_id("pkcs11rs stored ");
                    tracing::warn!(
                        target: "pkcs11rs::storage", slot_id, reference = ?reference,
                        "Stored metadata lacks CKA_UNIQUE_ID; using the legacy content-derived identity until the record is rewritten"
                    );
                    id
                }
                Some(_) => return Err(CKR_DATA_INVALID.into()),
            }
        } else {
            String::new()
        },
        class,
        key_type,
        label: required_text(attributes, CKA_LABEL as CK_ATTRIBUTE_TYPE)?,
        id: required_bytes(attributes, CKA_ID as CK_ATTRIBUTE_TYPE)?,
        token,
        private: flag(CKA_PRIVATE as _)?,
        encrypt: flag(CKA_ENCRYPT as _)?,
        decrypt: flag(CKA_DECRYPT as _)?,
        sign: flag(CKA_SIGN as _)?,
        verify: flag(CKA_VERIFY as _)?,
        derive: flag(CKA_DERIVE as _)?,
        wrap: flag(CKA_WRAP as _)?,
        unwrap: flag(CKA_UNWRAP as _)?,
        encapsulate: flag(CKA_ENCAPSULATE as _)?,
        decapsulate: flag(CKA_DECAPSULATE as _)?,
        sensitive: flag(CKA_SENSITIVE as _)?,
        extractable: flag(CKA_EXTRACTABLE as _)?,
        always_sensitive: flag(CKA_ALWAYS_SENSITIVE as _)?,
        never_extractable: flag(CKA_NEVER_EXTRACTABLE as _)?,
        local: flag(CKA_LOCAL as _)?,
        key_gen_mechanism,
        allowed_mechanisms,
        wrap_with_trusted,
        policy_templates,
        creator_session: None,
        public_key: None,
        rp_id,
        material,
    };
    if object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS {
        let expected = required_bytes(attributes, CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE)?;
        if object.public_key_info().as_deref() != Some(expected.as_slice()) {
            return Err(CKR_DATA_INVALID.into());
        }
    }
    let defaulted_attributes = crate::object::KeyPolicyFlags::STORED_DEFAULTS
        .into_iter()
        .filter_map(|(attribute, name, _)| {
            attributes
                .get(cryptoki_ulong_to_u64(attribute))
                .is_none()
                .then_some(name)
        })
        .collect::<Vec<_>>();
    if !defaulted_attributes.is_empty() {
        tracing::debug!(
            target: "pkcs11rs::storage", slot_id, token, reference = ?reference,
            attributes = ?defaulted_attributes,
            "Missing stored flags use conservative defaults"
        );
    }
    Ok(object)
}

pub(crate) fn decode_backed_object(
    provider: &dyn StorageProvider,
    slot_id: CK_SLOT_ID,
    token: bool,
    encoded: &[u8],
) -> Result<Option<TokenObject>, Error> {
    let mut prefix = Decoder::new(encoded);
    if prefix.array().is_ok() && prefix.str().ok() == Some(DATA_OBJECT_SCHEMA) {
        let object = decode_data_object(slot_id, token, encoded)?;
        if object.private {
            return Err(CKR_DATA_INVALID.into());
        }
        return Ok(Some(object));
    }
    let record = match BackedKeyMetadata::from_cbor(encoded) {
        Ok(record) => record,
        Err(_) if declares_backed_key_schema(encoded) => return Err(CKR_DATA_INVALID.into()),
        Err(_) => return Ok(None),
    };
    match record.backing().provider() {
        PUBLIC_KEY_PROVIDER => {
            let attributes = record
                .aspect(u64::from(CKO_PUBLIC_KEY))
                .ok_or(CKR_DATA_INVALID)?;
            if record.aspects().count() != 1 {
                return Err(CKR_DATA_INVALID.into());
            }
            let (key_type, material, rp_id) =
                decode_public_key_material(record.backing().data_cbor())?;
            if required_unsigned(attributes, CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE)?
                != cryptoki_ulong_to_u64(key_type)
            {
                return Err(CKR_DATA_INVALID.into());
            }
            materialize_object(
                slot_id,
                token,
                &ContentReference::for_object(encoded),
                CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                attributes,
                material,
                rp_id,
            )
            .map(Some)
        }
        PREVIEW_SIGN_REGISTRATION_PROVIDER => {
            let attributes = record
                .aspect(u64::from(CKO_PRIVATE_KEY))
                .ok_or(CKR_DATA_INVALID)?;
            if record.aspects().count() != 1
                || required_unsigned(attributes, CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE)?
                    != cryptoki_ulong_to_u64(CKK_PKCS11RS_PREVIEW_SIGN_REGISTRATION)
            {
                return Err(CKR_DATA_INVALID.into());
            }
            let registration = crate::preview_sign::PreviewSignRegistration::from_cbor(
                record.backing().data_cbor(),
            )
            .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            materialize_object(
                slot_id,
                token,
                &ContentReference::for_object(encoded),
                CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                attributes,
                KeyMaterial::PreviewSignRegistration {
                    registration,
                    owns_credential: false,
                },
                None,
            )
            .map(Some)
        }
        PREVIEW_SIGN_DERIVED_PROVIDER => {
            let attributes = record
                .aspect(u64::from(CKO_PRIVATE_KEY))
                .ok_or(CKR_DATA_INVALID)?;
            if record.aspects().count() != 1
                || required_unsigned(attributes, CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE)?
                    != cryptoki_ulong_to_u64(CKK_EC as CK_KEY_TYPE)
            {
                return Err(CKR_DATA_INVALID.into());
            }
            let derived = crate::preview_sign::PreviewSignDerivedKeyRecord::from_cbor(
                record.backing().data_cbor(),
            )
            .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            let registration = provider
                .get(derived.registration())
                .map_err(storage_error)?
                .ok_or(CKR_DATA_INVALID)
                .and_then(|encoded| {
                    crate::preview_sign::PreviewSignRegistration::from_cbor(&encoded)
                        .map_err(|_| CKR_DATA_INVALID)
                })
                .map_err(Error::from)?;
            let projected = project_cose_public_key(derived.verification_key_cose())
                .filter(|projected| projected.key_type == CKK_EC as CK_KEY_TYPE)
                .ok_or(CKR_DATA_INVALID)?;
            materialize_object(
                slot_id,
                token,
                &ContentReference::for_object(encoded),
                CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                attributes,
                KeyMaterial::PreviewSignDerived {
                    registration,
                    derived,
                },
                None,
            )
            .map(|mut object| {
                object.public_key = Some(projected.public_key);
                Some(object)
            })
        }
        _ => Ok(None),
    }
}

fn declares_backed_key_schema(encoded: &[u8]) -> bool {
    let mut decoder = Decoder::new(encoded);
    let Some(count) = decoder.map().ok().flatten() else {
        return false;
    };
    for _ in 0..count {
        let Ok(key) = decoder.u64() else {
            return false;
        };
        if key == 1 {
            return decoder.str().ok() == Some(BACKED_KEY_SCHEMA);
        }
        if decoder.skip().is_err() {
            return false;
        }
    }
    false
}

pub(crate) fn stored_objects(
    provider: &dyn StorageProvider,
    slot_id: CK_SLOT_ID,
    token: bool,
) -> Result<Vec<(ContentReference, TokenObject)>, Error> {
    let records = match provider.read_all() {
        Ok(records) => records,
        Err(StorageError::Unavailable) => return Ok(Vec::new()),
        Err(error) => return Err(storage_error(error)),
    };
    let mut objects = Vec::new();
    let mut identities = std::collections::BTreeSet::new();
    for (reference, encoded) in records {
        let decoded = decode_backed_object(provider, slot_id, token, &encoded).map_err(|error| {
            tracing::warn!(
                target: "pkcs11rs::storage", slot_id, reference = ?reference, error = ?error,
                "Invalid stored object metadata; repair the record before accessing token objects"
            );
            error
        })?;
        if let Some(object) = decoded {
            if token && !identities.insert(object.unique_id.clone()) {
                return Err(CKR_DATA_INVALID.into());
            }
            objects.push((reference, object));
        }
    }
    Ok(objects)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedProvider {
        reference: ContentReference,
        object: Vec<u8>,
    }

    impl StorageProvider for FixedProvider {
        fn list(&self) -> Result<Vec<ContentReference>, StorageError> {
            panic!("refresh must use the bulk read")
        }

        fn get(&self, _reference: &ContentReference) -> Result<Option<Vec<u8>>, StorageError> {
            panic!("refresh must not perform per-record lookups")
        }

        fn read_all(&self) -> Result<Vec<(ContentReference, Vec<u8>)>, StorageError> {
            Ok(vec![(self.reference.clone(), self.object.clone())])
        }

        fn put(&self, _object: &[u8]) -> Result<ContentReference, StorageError> {
            Err(StorageError::Unavailable)
        }

        fn delete(&self, _reference: &ContentReference) -> Result<bool, StorageError> {
            Err(StorageError::Unavailable)
        }
    }

    #[test]
    fn data_records_preserve_legacy_identity_and_reject_malformed_versions() {
        let mut object = TokenObjectTemplate {
            class: Some(CKO_DATA as _),
            key_type: Some(CKK_GENERIC_SECRET as _),
            token: true,
            ..TokenObjectTemplate::default()
        }
        .into_object()
        .unwrap();
        object.unique_id = crate::object::new_object_id().unwrap();
        object.material = KeyMaterial::Data {
            application: Vec::new(),
            object_id: Vec::new(),
            value: Zeroizing::new(b"payload".to_vec()),
        };
        let legacy = encode_data_object_format(&object, Some(&[0x42; 16])).unwrap();
        let mut restored = decode_data_object(7, true, &legacy).unwrap();
        let expected = ContentReference::for_object(&legacy).legacy_object_id("pkcs11rs stored ");
        assert_eq!(restored.unique_id, expected);
        restored.label = "updated legacy data".into();
        let updated = encode_data_object(&restored).unwrap();
        assert_eq!(
            decode_data_object(7, true, &updated).unwrap().unique_id,
            expected
        );
        let mut encoded = encode_data_object(&object).unwrap();
        assert_eq!(
            decode_data_object(7, true, &encoded).unwrap().unique_id,
            object.unique_id
        );
        let mut decoder = Decoder::new(&encoded);
        decoder.array().unwrap();
        decoder.str().unwrap();
        let offset = decoder.position();
        assert_eq!(decoder.u64().unwrap(), 2);
        encoded[offset] = 1;
        assert!(decode_data_object(7, true, &encoded).is_err());

        // An interrupted replacement must not silently select one record.
        let provider = crate::storage::MemoryStorageProvider::default();
        put_backed_object(&provider, &object).unwrap();
        object.label = "replacement".into();
        put_backed_object(&provider, &object).unwrap();
        assert_eq!(
            CK_RV::from(stored_objects(&provider, 7, true).unwrap_err()),
            CKR_DATA_INVALID as CK_RV
        );
    }

    #[test]
    fn malformed_declared_backed_key_is_not_silently_ignored() {
        let mut object = Vec::new();
        Encoder::new(&mut object)
            .map(1)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(BACKED_KEY_SCHEMA)
            .unwrap();
        let provider = FixedProvider {
            reference: ContentReference::for_object(&object),
            object,
        };
        let error = stored_objects(&provider, 7, true).unwrap_err();
        assert_eq!(CK_RV::from(error), CKR_DATA_INVALID as CK_RV);
    }

    #[test]
    fn unrelated_cbor_objects_do_not_become_pkcs11_objects() {
        let object = [0xa1, 0x01, 0x61, 0x78].to_vec();
        let provider = FixedProvider {
            reference: ContentReference::for_object(&object),
            object,
        };
        assert!(stored_objects(&provider, 7, true).unwrap().is_empty());
    }

    #[test]
    fn backed_public_key_preserves_allowed_mechanisms() {
        #[derive(Clone)]
        struct LogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for LogWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let writer = LogWriter(log.clone());
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        // Other tests can first register these callsites on threads without a
        // subscriber. Keep both dispatches registered so tracing computes their
        // combined interest instead of its single-dispatch thread-local fast path.
        let _quiet_dispatch = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let _log_guard = tracing::subscriber::set_default(subscriber);
        let mut object = TokenObject {
            slot_id: Some(7),
            unique_id: "public-key".to_owned(),
            class: CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            key_type: CKK_RSA as CK_KEY_TYPE,
            label: "restricted RSA key".to_owned(),
            id: vec![1],
            token: true,
            private: false,
            encrypt: true,
            decrypt: false,
            sign: false,
            verify: true,
            derive: false,
            wrap: true,
            unwrap: false,
            encapsulate: false,
            decapsulate: false,
            sensitive: false,
            extractable: true,
            always_sensitive: false,
            never_extractable: false,
            local: true,
            key_gen_mechanism: Some(CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE),
            allowed_mechanisms: Some(vec![
                CKM_RSA_PKCS as CK_MECHANISM_TYPE,
                CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE,
            ]),
            wrap_with_trusted: false,
            policy_templates: crate::KeyPolicyTemplates::default(),
            creator_session: None,
            public_key: None,
            rp_id: None,
            material: KeyMaterial::Public(PublicKeyMaterial::Rsa(
                RsaPublicKey::new(
                    rsa::BoxedUint::from_be_slice_vartime(&vec![0x11; 256]),
                    rsa::BoxedUint::from(65537u32),
                )
                .unwrap(),
            )),
        };
        let mut wrap_policy = KeyAttributes::new();
        wrap_policy
            .insert_template(u64::from(CKA_PRIVATE), KeyAttributeValue::Boolean(true))
            .unwrap();
        object.policy_templates.wrap = Some(wrap_policy);
        let encoded = encode_backed_object(&object).unwrap().object;
        let provider = FixedProvider {
            reference: ContentReference::for_object(&encoded),
            object: encoded,
        };

        let written = BackedKeyMetadata::from_cbor(&provider.object).unwrap();
        let written = written.aspect(u64::from(CKO_PUBLIC_KEY)).unwrap();
        assert!(written.get(u64::from(CKA_UNWRAP)).is_none());
        assert_eq!(
            written.get(u64::from(CKA_WRAP)),
            Some(&KeyAttributeValue::Boolean(true))
        );
        assert_eq!(
            written.get(u64::from(CKA_PRIVATE)),
            Some(&KeyAttributeValue::Boolean(false))
        );
        // Reproduce first use on a different thread without the capture subscriber.
        let uncaptured = FixedProvider {
            reference: provider.reference.clone(),
            object: provider.object.clone(),
        };
        std::thread::spawn(move || {
            stored_objects(&uncaptured, 7, true).unwrap();
        })
        .join()
        .unwrap();
        let restored = stored_objects(&provider, 7, true).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].1.allowed_mechanisms, object.allowed_mechanisms);
        assert_eq!(restored[0].1.policy_templates, object.policy_templates);
        assert!(restored[0].1.wrap);
        // Missing legacy identity is stable; absent optional uses deny permission.
        for attribute in [
            CKA_UNIQUE_ID,
            CKA_PRIVATE,
            CKA_SENSITIVE,
            CKA_ENCRYPT,
            CKA_DECRYPT,
            CKA_SIGN,
            CKA_VERIFY,
            CKA_DERIVE,
            CKA_WRAP,
            CKA_UNWRAP,
            CKA_ENCAPSULATE,
            CKA_DECAPSULATE,
            CKA_EXTRACTABLE,
        ] {
            let mut metadata = BackedKeyMetadata::from_cbor(&provider.object).unwrap();
            let mut attributes = metadata.aspect(u64::from(CKO_PUBLIC_KEY)).unwrap().clone();
            attributes.remove(u64::from(attribute));
            metadata
                .insert_aspect(u64::from(CKO_PUBLIC_KEY), attributes)
                .unwrap();
            let encoded = metadata.to_cbor().unwrap();
            let obsolete = FixedProvider {
                reference: ContentReference::for_object(&encoded),
                object: encoded,
            };
            if attribute == CKA_UNIQUE_ID {
                let mut restored = stored_objects(&obsolete, 7, true).unwrap().remove(0).1;
                let expected = format!(
                    "pkcs11rs stored {}",
                    obsolete
                        .reference
                        .digest()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                );
                assert_eq!(restored.unique_id, expected);
                restored.label = "updated label".to_owned();
                let rewritten = encode_backed_object(&restored).unwrap().object;
                let rewritten_provider = FixedProvider {
                    reference: ContentReference::for_object(&rewritten),
                    object: rewritten,
                };
                assert_ne!(obsolete.reference, rewritten_provider.reference);
                assert_eq!(
                    stored_objects(&rewritten_provider, 7, true).unwrap()[0]
                        .1
                        .unique_id,
                    expected
                );
            } else {
                let restored = stored_objects(&obsolete, 7, true).unwrap().remove(0).1;
                let usage = match attribute {
                    CKA_PRIVATE => restored.private,
                    CKA_SENSITIVE => restored.sensitive,
                    CKA_ENCRYPT => restored.encrypt,
                    CKA_DECRYPT => restored.decrypt,
                    CKA_SIGN => restored.sign,
                    CKA_VERIFY => restored.verify,
                    CKA_DERIVE => restored.derive,
                    CKA_EXTRACTABLE => restored.extractable,
                    CKA_WRAP => restored.wrap,
                    CKA_UNWRAP => restored.unwrap,
                    CKA_ENCAPSULATE => restored.encapsulate,
                    CKA_DECAPSULATE => restored.decapsulate,
                    _ => unreachable!(),
                };
                assert_eq!(usage, matches!(attribute, CKA_PRIVATE | CKA_SENSITIVE));
                assert_eq!(restored.unique_id, object.unique_id);
                assert_eq!(restored.policy_templates, object.policy_templates);
                assert_eq!(restored.allowed_mechanisms, object.allowed_mechanisms);
            }
        }
        let logs = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("legacy content-derived identity"));
        assert!(logs.contains("Missing stored flags use conservative defaults"));
        for attribute in ["CKA_WRAP", "CKA_UNWRAP", "CKA_SIGN", "CKA_EXTRACTABLE"] {
            assert!(logs.contains(attribute));
        }
        assert!(!logs.contains("restricted RSA key"));
        let duplicates = crate::storage::MemoryStorageProvider::new();
        put_backed_object(&duplicates, &object).unwrap();
        object.label = "different content with duplicate identity".into();
        put_backed_object(&duplicates, &object).unwrap();
        assert!(matches!(stored_objects(&duplicates, 7, true),
            Err(Error::Generic(rv)) if rv == CKR_DATA_INVALID as CK_RV));
    }

    #[test]
    fn backed_ml_kem_public_key_preserves_material_and_encapsulation_policy() {
        let private = software_key_core::post_quantum::MlKemPrivateKey::from_seed(
            software_key_core::post_quantum::MlKemParameterSet::MlKem512,
            [0x42; 64],
        );
        let public_key = private.public_key();
        let object = TokenObject {
            slot_id: Some(7),
            unique_id: "ml-kem-public".to_owned(),
            class: CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            key_type: CKK_ML_KEM as CK_KEY_TYPE,
            label: "ML-KEM-512".to_owned(),
            id: vec![2],
            token: true,
            private: false,
            encrypt: false,
            decrypt: false,
            sign: false,
            verify: false,
            derive: false,
            wrap: false,
            unwrap: false,
            encapsulate: true,
            decapsulate: false,
            sensitive: false,
            extractable: true,
            always_sensitive: false,
            never_extractable: false,
            local: true,
            key_gen_mechanism: Some(CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE),
            allowed_mechanisms: Some(vec![CKM_ML_KEM as CK_MECHANISM_TYPE]),
            wrap_with_trusted: false,
            policy_templates: crate::KeyPolicyTemplates::default(),
            creator_session: None,
            public_key: None,
            rp_id: None,
            material: KeyMaterial::Public(PublicKeyMaterial::MlKem {
                parameter_set: CKP_ML_KEM_512 as CK_ML_KEM_PARAMETER_SET_TYPE,
                public_key: public_key.clone(),
            }),
        };
        let encoded = encode_backed_object(&object).unwrap().object;
        let provider = FixedProvider {
            reference: ContentReference::for_object(&encoded),
            object: encoded,
        };
        let written = BackedKeyMetadata::from_cbor(&provider.object).unwrap();
        let written = written.aspect(u64::from(CKO_PUBLIC_KEY)).unwrap();
        assert!(written.get(u64::from(CKA_UNWRAP)).is_none());
        assert_eq!(
            written.get(u64::from(CKA_ENCAPSULATE)),
            Some(&KeyAttributeValue::Boolean(true))
        );
        assert_eq!(
            written.get(u64::from(CKA_PRIVATE)),
            Some(&KeyAttributeValue::Boolean(false))
        );
        let restored = stored_objects(&provider, 7, true).unwrap();
        assert_eq!(restored.len(), 1);
        assert!(restored[0].1.encapsulate);
        assert_eq!(restored[0].1.allowed_mechanisms, object.allowed_mechanisms);
        assert!(matches!(
            &restored[0].1.material,
            KeyMaterial::Public(PublicKeyMaterial::MlKem {
                parameter_set,
                public_key: restored_key,
            }) if *parameter_set == CKP_ML_KEM_512 as CK_ML_KEM_PARAMETER_SET_TYPE
                && restored_key == &public_key
        ));
    }
}
