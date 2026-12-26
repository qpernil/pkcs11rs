use super::key::{find_openpgp_key_handle_in_slot, find_piv_key_handle_in_slot};
use super::key::{
    key_pair_object, openpgp_curve, openpgp_key_ref, piv_key_pair_object, piv_policy_attribute,
    template_attribute,
};
use super::yubihsm_object::{publish_yubihsm_created_object, set_yubihsm_attributes_and_refresh};
use crate::key_metadata::{KeyAttributeValue, KeyAttributes};
use crate::object::AttributeValue;
use crate::*;

fn preview_sign_import_object(templ: &[CK_ATTRIBUTE]) -> Result<Option<TokenObject>, Error> {
    let registration_attribute = template_attribute(templ, CKA_PKCS11RS_PREVIEW_SIGN_REGISTRATION);
    let derived_attribute = template_attribute(templ, CKA_PKCS11RS_PREVIEW_SIGN_DERIVED_KEY);
    if registration_attribute.is_none() && derived_attribute.is_none() {
        return Ok(None);
    }
    validate_mutation_template(templ)?;
    let registration_encoded =
        read_attribute_value(registration_attribute.ok_or(CKR_TEMPLATE_INCOMPLETE)?)
            .map_err(Error::from)?;
    let registration =
        crate::preview_sign::PreviewSignRegistration::from_import(&registration_encoded)
            .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
    let derived = derived_attribute
        .map(|attribute| {
            read_attribute_value(attribute)
                .map_err(Error::from)
                .and_then(|encoded| {
                    crate::preview_sign::PreviewSignDerivedKeyRecord::from_cbor(&encoded)
                        .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))
                })
        })
        .transpose()?;
    preview_sign_object(templ, registration, derived).map(Some)
}

pub(super) fn preview_sign_object_template(
    templ: &[CK_ATTRIBUTE],
    derived: bool,
) -> Result<TokenObject, Error> {
    validate_mutation_template(templ)?;
    let mut parsed = TokenObjectTemplate {
        class: Some(CKO_PRIVATE_KEY as CK_OBJECT_CLASS),
        key_type: Some(if derived {
            CKK_EC as CK_KEY_TYPE
        } else {
            CKK_PKCS11RS_PREVIEW_SIGN_REGISTRATION
        }),
        token: false,
        private: true,
        sensitive: Some(true),
        extractable: Some(false),
        ..TokenObjectTemplate::default()
    };
    for attribute in templ {
        if matches!(
            attribute.type_,
            CKA_PKCS11RS_PREVIEW_SIGN_REGISTRATION | CKA_PKCS11RS_PREVIEW_SIGN_DERIVED_KEY
        ) {
            continue;
        }
        parsed.apply_attribute(attribute).map_err(Error::from)?;
    }
    let mut imported = parsed.into_object().map_err(Error::from)?;
    let expected_type = if derived {
        CKK_EC as CK_KEY_TYPE
    } else {
        CKK_PKCS11RS_PREVIEW_SIGN_REGISTRATION
    };
    if imported.class != CKO_PRIVATE_KEY as CK_OBJECT_CLASS || imported.key_type != expected_type {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    imported.sign = derived;
    imported.derive = !derived;
    Ok(imported)
}

pub(super) fn preview_sign_object(
    templ: &[CK_ATTRIBUTE],
    registration: crate::preview_sign::PreviewSignRegistration,
    derived: Option<crate::preview_sign::PreviewSignDerivedKeyRecord>,
) -> Result<TokenObject, Error> {
    registration
        .arkg_p256_public_seed()
        .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
    let mut imported = preview_sign_object_template(templ, derived.is_some())?;
    imported.local = false;
    imported.material = if let Some(derived) = derived {
        derived
            .validate_for_registration(&registration)
            .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
        let projected = project_cose_public_key(derived.verification_key_cose())
            .filter(|projected| projected.key_type == CKK_EC as CK_KEY_TYPE)
            .ok_or(CKR_ATTRIBUTE_VALUE_INVALID)?;
        imported.public_key = Some(projected.public_key);
        KeyMaterial::PreviewSignDerived {
            registration,
            derived,
        }
    } else {
        KeyMaterial::PreviewSignRegistration {
            registration,
            owns_credential: false,
        }
    };
    Ok(imported)
}

ffi_entry_point! {
    pub fn C_CreateObject(
        session_handle: CK_SESSION_HANDLE,
        templ: *mut CK_ATTRIBUTE,
        count: ::std::os::raw::c_ulong,
        object: *mut CK_OBJECT_HANDLE,
    ) -> CK_RV {
        log!(
            2,
            "C_CreateObject called with {:?}",
            (session_handle, templ, count, object)
        );
        match create_object(session_handle, templ, count, object) {
            Ok(()) => CKR_OK as CK_RV,
            Err(e) => e.into(),
        }
    }
}

/// # Safety
/// The handle is exclusive and the counted template remains readable for 'a.
unsafe fn object_creation_args<'a>(
    object: CK_OBJECT_HANDLE_PTR,
    templ: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> Result<(&'a mut CK_OBJECT_HANDLE, &'a [CK_ATTRIBUTE]), Error> {
    // SAFETY: the caller supplies disjoint storage. The helpers check pointer
    // alignment and the template bounds before any attributes are inspected.
    let (handle, template) = unsafe { (as_mut(object)?, from_raw_parts(templ, count as usize)?) };
    validate_mutation_template(template)?;
    Ok((handle, template))
}

pub(crate) fn create_object(
    session_handle: CK_SESSION_HANDLE,
    templ: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
    object: CK_OBJECT_HANDLE_PTR,
) -> Result<(), Error> {
    // SAFETY: The caller keeps the template readable and the separate
    // handle slot exclusive until the operation returns.
    let (object_handle, templ) = unsafe { object_creation_args(object, templ, count)? };
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
        let class = template_attribute(templ, CKA_CLASS as CK_ATTRIBUTE_TYPE)
            .map(read_ulong_template_attribute)
            .transpose()
            .map_err(Error::from)?;
        if let Some(handle) = ctx
            .slot
            .create_object(&mut ctx.state, session_handle, templ)?
        {
            *object_handle = handle;
            return Ok(());
        }
        if matches!(class, Some(c) if c == CKO_DATA as CK_OBJECT_CLASS || c == CKO_CERTIFICATE as CK_OBJECT_CLASS)
        {
            let object = if class == Some(CKO_DATA as CK_OBJECT_CLASS) {
                parse_data_object_template(templ)?
            } else {
                parse_certificate_object_template(templ)?
            };
            validate_new_object_access(&object, flags, logged_in)?;
            *object_handle = publish_data_object(
                ctx,
                session_handle,
                slot_id,
                object,
                template_attribute(templ, CKA_ID as _).is_some(),
            )?;
            return Ok(());
        }
        let software_secret = class == Some(CKO_SECRET_KEY as CK_OBJECT_CLASS);
        let mut object = if software_secret {
            parse_software_secret_create_object_template(templ)?
        } else {
            parse_create_object_template(templ)?
        };
        if object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
            && ctx.get_slot(slot_id)?.supports_yubihsm_management()
        {
            super::key::yubihsm_public_template_defaults(&mut object, templ)?;
        }
        if matches!(
            object.material,
            KeyMaterial::SoftwareSecret(_) | KeyMaterial::SoftwarePrivate(_)
        ) && !object.token
            && !ctx.get_slot(slot_id)?.supports_software_keys()
        {
            return Err(CKR_FUNCTION_NOT_SUPPORTED.into());
        }
        validate_new_object_access(&object, flags, logged_in)?;
        if software_secret && object.token && !object.private {
            return Err(CKR_TEMPLATE_INCONSISTENT.into());
        }
        if object.token {
            *object_handle = ctx.slot.store_token_key(
                &mut ctx.state,
                session_handle,
                object,
                template_attribute(templ, CKA_ID as _).is_some(),
            )?;
            return Ok(());
        }
        if crate::backed_object::supports_backed_object(&object) {
            *object_handle = ctx.store_backed_object(session_handle, object)?;
            return Ok(());
        }
        if matches!(object.material, KeyMaterial::SoftwareSecret(_)) {
            *object_handle = publish_software_secret_object(ctx, session_handle, slot_id, object)?;
            return Ok(());
        }
        object.set_creator(session_handle, slot_id);
        let handle = ctx.insert_object(object)?;
        *object_handle = handle;
        Ok(())
    })
}

fn publish_data_object(
    ctx: &mut SlotContext,
    session: CK_SESSION_HANDLE,
    slot_id: CK_SLOT_ID,
    mut object: TokenObject,
    id_supplied: bool,
) -> Result<CK_OBJECT_HANDLE, Error> {
    if !matches!(
        object.material,
        KeyMaterial::Data { .. } | KeyMaterial::Certificate { .. }
    ) {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if !object.token {
        object.set_creator(session, slot_id);
        return ctx.insert_object(object);
    }
    ctx.slot
        .store_data(&mut ctx.state, session, object, id_supplied)
}

pub(crate) fn publish_software_secret_object(
    ctx: &mut SlotContext,
    session_handle: CK_SESSION_HANDLE,
    slot_id: CK_SLOT_ID,
    mut object: TokenObject,
) -> Result<CK_OBJECT_HANDLE, Error> {
    if !matches!(object.material, KeyMaterial::SoftwareSecret(_)) {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if object.token {
        if !object.private {
            return Err(CKR_TEMPLATE_INCONSISTENT.into());
        }
        persist_software_private_object(ctx, slot_id, &object)
    } else {
        object.set_creator(session_handle, slot_id);
        ctx.insert_object(object)
    }
}

pub(crate) fn persist_software_private_object(
    ctx: &mut SlotContext,
    slot_id: CK_SLOT_ID,
    object: &TokenObject,
) -> Result<CK_OBJECT_HANDLE, Error> {
    persist_software_private_object_in_slot(&mut *ctx.slot, &mut ctx.state, slot_id, object)
}

pub(crate) struct OpenPgpImport {
    pub(crate) key_ref: OpenPgpKeyRef,
    pub(crate) algorithm: OpenPgpAlgorithm,
    pub(crate) material: KeyMaterial,
    object: TokenObject,
    pub(crate) touch_policy: u8,
}

pub(crate) fn openpgp_private_import(templ: &[CK_ATTRIBUTE]) -> Result<OpenPgpImport, Error> {
    validate_mutation_template(templ)?;
    let key_type_attribute = template_attribute(templ, CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE)
        .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let key_type = read_ulong_template_attribute(key_type_attribute).map_err(Error::from)?;
    let filtered = templ
        .iter()
        .filter(|attribute| {
            !matches!(
                attribute.type_,
                x if is_key_component_attribute(x)
                    || x == CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE
                    || x == CKA_YUBICO_TOUCH_POLICY
            )
        })
        .copied()
        .collect::<Vec<_>>();
    let object = key_pair_object(&filtered, CKO_PRIVATE_KEY as CK_OBJECT_CLASS, key_type)?;
    if !object.token {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let key_ref = openpgp_key_ref(&object.id)?;
    let (algorithm, material) = if key_type == CKK_RSA as CK_KEY_TYPE {
        let without_touch = templ
            .iter()
            .filter(|attribute| attribute.type_ != CKA_YUBICO_TOUCH_POLICY)
            .copied()
            .collect::<Vec<_>>();
        let parsed = parse_create_object_template(&without_touch)?;
        let KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(
            SoftwareSigningKey::Rsa(key),
        )) = parsed.material
        else {
            return Err(CKR_TEMPLATE_INCONSISTENT.into());
        };
        let bits = key.size() * 8;
        if !openpgp::supports_rsa_bits(bits) {
            return Err(CKR_KEY_SIZE_RANGE.into());
        }
        (
            OpenPgpAlgorithm::Rsa { bits },
            KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(
                SoftwareSigningKey::Rsa(key),
            )),
        )
    } else {
        let private = required_template_value(templ, CKA_VALUE as CK_ATTRIBUTE_TYPE)?;
        let params = required_template_value(templ, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)?;
        let algorithm = if key_type == CKK_EC as CK_KEY_TYPE {
            let curve = openpgp_curve(&params)?;
            if key_ref == OpenPgpKeyRef::Decipher {
                OpenPgpAlgorithm::Ecdh(curve)
            } else {
                OpenPgpAlgorithm::Ecdsa(curve)
            }
        } else if key_type == CKK_EC_EDWARDS as CK_KEY_TYPE {
            if params.as_slice() != openpgp::Curve::Ed25519.oid()
                || key_ref == OpenPgpKeyRef::Decipher
            {
                return Err(CKR_CURVE_NOT_SUPPORTED.into());
            }
            OpenPgpAlgorithm::Ed25519
        } else if key_type == CKK_EC_MONTGOMERY as CK_KEY_TYPE {
            if params.as_slice() != openpgp::Curve::X25519.oid()
                || key_ref != OpenPgpKeyRef::Decipher
            {
                return Err(CKR_CURVE_NOT_SUPPORTED.into());
            }
            OpenPgpAlgorithm::Ecdh(openpgp::Curve::X25519)
        } else {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        };
        (algorithm, KeyMaterial::Secret(private))
    };
    let touch_policy = match template_attribute(templ, CKA_YUBICO_TOUCH_POLICY) {
        Some(attribute) => {
            let value = read_ulong_template_attribute(attribute).map_err(Error::from)?;
            match value {
                1..=5 => value as u8,
                _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
            }
        }
        None => 0,
    };
    Ok(OpenPgpImport {
        key_ref,
        algorithm,
        material,
        object,
        touch_policy,
    })
}

enum PivImport {
    Private {
        slot: piv::Slot,
        key: piv::PrivateKeyImport,
        pin_policy: u8,
        touch_policy: u8,
        object: TokenObject,
    },
    Certificate {
        slot: piv::Slot,
        certificate: Vec<u8>,
        object: TokenObject,
    },
    Data {
        object_id: u32,
        value: Vec<u8>,
        object: TokenObject,
    },
}

pub(super) fn required_template_value(
    templ: &[CK_ATTRIBUTE],
    attribute_type: CK_ATTRIBUTE_TYPE,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let attribute = template_attribute(templ, attribute_type).ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let value = Zeroizing::new(read_attribute_value(attribute).map_err(Error::from)?);
    if value.is_empty() {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    }
    Ok(value)
}

fn piv_import_slot(id: &[u8], allow_attestation: bool) -> Result<piv::Slot, Error> {
    let [id] = id else {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    };
    let slot = piv::Slot::from_cka_id(*id).ok_or(CKR_ATTRIBUTE_VALUE_INVALID)?;
    if slot == piv::Slot::Attestation && !allow_attestation {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    }
    Ok(slot)
}

fn piv_private_template_object(
    templ: &[CK_ATTRIBUTE],
    key_type: CK_KEY_TYPE,
) -> Result<TokenObject, Error> {
    let filtered = templ
        .iter()
        .filter(|attribute| {
            !matches!(attribute.type_,
                x if x == CKA_VALUE as CK_ATTRIBUTE_TYPE
                    || x == CKA_MODULUS as CK_ATTRIBUTE_TYPE
                    || x == CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE
                    || x == CKA_PRIVATE_EXPONENT as CK_ATTRIBUTE_TYPE
                    || x == CKA_PRIME_1 as CK_ATTRIBUTE_TYPE
                    || x == CKA_PRIME_2 as CK_ATTRIBUTE_TYPE
                    || x == CKA_EXPONENT_1 as CK_ATTRIBUTE_TYPE
                    || x == CKA_EXPONENT_2 as CK_ATTRIBUTE_TYPE
                    || x == CKA_COEFFICIENT as CK_ATTRIBUTE_TYPE
                    || x == CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE
                    || x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE
                    || x == CKA_SEED as CK_ATTRIBUTE_TYPE
                    || x == CKA_YUBICO_TOUCH_POLICY
                    || x == CKA_YUBICO_PIN_POLICY)
        })
        .copied()
        .collect::<Vec<_>>();
    piv_key_pair_object(&filtered, CKO_PRIVATE_KEY as CK_OBJECT_CLASS, key_type)
}

fn piv_pq_private_import(
    templ: &[CK_ATTRIBUTE],
    key_type: CK_KEY_TYPE,
) -> Result<piv::PrivateKeyImport, Error> {
    use software_key_core::post_quantum::{
        MlDsaError, MlDsaPrivateKey, MlKemError, MlKemPrivateKey,
    };
    let parameter = read_ulong_template_attribute(
        template_attribute(templ, CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE)
            .ok_or(CKR_TEMPLATE_INCOMPLETE)?,
    )
    .map_err(Error::from)?;
    let component = |kind| {
        template_attribute(templ, kind)
            .map(|attribute| read_attribute_value(attribute).map(Zeroizing::new))
            .transpose()
            .map_err(Error::from)
    };
    let seed = component(CKA_SEED as CK_ATTRIBUTE_TYPE)?;
    let expanded = component(CKA_VALUE as CK_ATTRIBUTE_TYPE)?;
    if seed.is_none() && expanded.is_none() {
        return Err(CKR_TEMPLATE_INCOMPLETE.into());
    }
    let seed = seed.as_deref().map(Vec::as_slice);
    let expanded = expanded.as_deref().map(Vec::as_slice);
    let (algorithm, public, serialized, has_seed) = if key_type == CKK_ML_DSA as CK_KEY_TYPE {
        let (parameters, algorithm) = match parameter {
            1 => (MlDsaParameterSet::MlDsa44, piv::Algorithm::MlDsa44),
            2 => (MlDsaParameterSet::MlDsa65, piv::Algorithm::MlDsa65),
            3 => (MlDsaParameterSet::MlDsa87, piv::Algorithm::MlDsa87),
            _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
        };
        let key =
            MlDsaPrivateKey::from_components(parameters, seed, expanded).map_err(|error| {
                Error::from(match error {
                    MlDsaError::InvalidSeedLength => CKR_KEY_SIZE_RANGE,
                    MlDsaError::RandomnessUnavailable => CKR_RANDOM_NO_RNG,
                    _ => CKR_ATTRIBUTE_VALUE_INVALID,
                })
            })?;
        (
            algorithm,
            key.public_key(),
            key.serialized(),
            key.seed().is_some(),
        )
    } else {
        use software_key_core::post_quantum::MlKemParameterSet::*;
        let (parameters, algorithm) = match parameter {
            1 => (MlKem512, piv::Algorithm::MlKem512),
            2 => (MlKem768, piv::Algorithm::MlKem768),
            3 => (MlKem1024, piv::Algorithm::MlKem1024),
            _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
        };
        let key =
            MlKemPrivateKey::from_components(parameters, seed, expanded).map_err(|error| {
                Error::from(match error {
                    MlKemError::InvalidSeedLength => CKR_KEY_SIZE_RANGE,
                    MlKemError::RandomnessUnavailable => CKR_RANDOM_NO_RNG,
                    _ => CKR_ATTRIBUTE_VALUE_INVALID,
                })
            })?;
        (
            algorithm,
            key.public_key(),
            key.serialized(),
            key.seed().is_some(),
        )
    };
    Ok(piv::PrivateKeyImport {
        algorithm,
        components: vec![(
            if has_seed {
                algorithm.pq_seed_tag()
            } else {
                piv::IMPORT_PQ_EXPANDED
            },
            serialized,
        )],
        public_key: MetadataPublicKey::Raw(public),
    })
}

fn piv_hybrid_private_import(
    templ: &[CK_ATTRIBUTE],
    key_type: CK_KEY_TYPE,
) -> Result<piv::PrivateKeyImport, Error> {
    if template_attribute(templ, CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE).is_some()
        || template_attribute(templ, CKA_VALUE as CK_ATTRIBUTE_TYPE).is_some()
    {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let seed = required_template_value(templ, CKA_SEED as CK_ATTRIBUTE_TYPE)?;
    let (construction, algorithm) = match key_type {
        CKK_PKCS11RS_MLKEM768_P256 => (
            HybridKemConstruction::MlKem768P256,
            piv::Algorithm::HybridMlKem768P256,
        ),
        CKK_PKCS11RS_MLKEM768_X25519 => (
            HybridKemConstruction::MlKem768X25519,
            piv::Algorithm::HybridMlKem768X25519,
        ),
        CKK_PKCS11RS_MLKEM1024_P384 => (
            HybridKemConstruction::MlKem1024P384,
            piv::Algorithm::HybridMlKem1024P384,
        ),
        _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
    };
    let key = HybridKemPrivateKey::from_seed_slice(construction, &seed)
        .map_err(|_| Error::from(CKR_KEY_SIZE_RANGE))?;
    Ok(piv::PrivateKeyImport {
        algorithm,
        components: vec![(0x09, seed)],
        public_key: MetadataPublicKey::Raw(
            key.public_key()
                .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?,
        ),
    })
}

fn piv_private_import(templ: &[CK_ATTRIBUTE]) -> Result<PivImport, Error> {
    validate_mutation_template(templ)?;
    let key_type_attribute = template_attribute(templ, CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE)
        .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let key_type = read_ulong_template_attribute(key_type_attribute).map_err(Error::from)?;
    let object = piv_private_template_object(templ, key_type)?;
    if !object.token {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let slot = piv_import_slot(&object.id, false)?;
    let pin_policy = piv_policy_attribute(templ, CKA_YUBICO_PIN_POLICY, 5)?;
    let touch_policy = piv_policy_attribute(templ, CKA_YUBICO_TOUCH_POLICY, 3)?;

    let key = if key_type == CKK_RSA as CK_KEY_TYPE {
        let filtered = templ
            .iter()
            .filter(|attribute| {
                !matches!(
                    attribute.type_,
                    CKA_YUBICO_TOUCH_POLICY | CKA_YUBICO_PIN_POLICY
                )
            })
            .copied()
            .collect::<Vec<_>>();
        let parsed = parse_create_object_template(&filtered)?;
        let KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(
            SoftwareSigningKey::Rsa(key),
        )) = parsed.material
        else {
            return Err(CKR_TEMPLATE_INCONSISTENT.into());
        };
        let algorithm = match key.size() {
            128 => piv::Algorithm::Rsa1024,
            256 => piv::Algorithm::Rsa2048,
            384 => piv::Algorithm::Rsa3072,
            512 => piv::Algorithm::Rsa4096,
            _ => return Err(CKR_KEY_SIZE_RANGE.into()),
        };
        let qinv = Zeroizing::new(key.qinv().ok_or(CKR_TEMPLATE_INCOMPLETE)?.retrieve());
        piv::PrivateKeyImport {
            algorithm,
            components: vec![
                (
                    0x01,
                    Zeroizing::new(
                        key.primes()
                            .first()
                            .ok_or(CKR_TEMPLATE_INCOMPLETE)?
                            .to_be_bytes_trimmed_vartime()
                            .into_vec(),
                    ),
                ),
                (
                    0x02,
                    Zeroizing::new(
                        key.primes()
                            .get(1)
                            .ok_or(CKR_TEMPLATE_INCOMPLETE)?
                            .to_be_bytes_trimmed_vartime()
                            .into_vec(),
                    ),
                ),
                (
                    0x03,
                    Zeroizing::new(
                        key.dp()
                            .ok_or(CKR_TEMPLATE_INCOMPLETE)?
                            .to_be_bytes_trimmed_vartime()
                            .into_vec(),
                    ),
                ),
                (
                    0x04,
                    Zeroizing::new(
                        key.dq()
                            .ok_or(CKR_TEMPLATE_INCOMPLETE)?
                            .to_be_bytes_trimmed_vartime()
                            .into_vec(),
                    ),
                ),
                (
                    0x05,
                    Zeroizing::new(qinv.to_be_bytes_trimmed_vartime().into_vec()),
                ),
            ],
            public_key: MetadataPublicKey::Rsa {
                modulus: key.n().to_be_bytes_trimmed_vartime().into_vec(),
                exponent: key.e().to_be_bytes_trimmed_vartime().into_vec(),
            },
        }
    } else if let Some(suite) = composite_ml_dsa_key_construction(key_type) {
        if template_attribute(templ, CKA_SEED as CK_ATTRIBUTE_TYPE).is_some()
            || template_attribute(templ, CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE).is_some()
        {
            return Err(CKR_TEMPLATE_INCONSISTENT.into());
        }
        let value = required_template_value(templ, CKA_VALUE as CK_ATTRIBUTE_TYPE)?;
        let key = CompositeMlDsaPrivateKey::from_serialized(suite, &value)
            .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
        piv::PrivateKeyImport {
            algorithm: piv_composite_ml_dsa_algorithm(suite),
            components: vec![(0x09, key.serialized().map_err(composite_ml_dsa_error)?)],
            public_key: MetadataPublicKey::Raw(key.public_key()),
        }
    } else if key_type == CKK_ML_DSA as CK_KEY_TYPE || key_type == CKK_ML_KEM as CK_KEY_TYPE {
        piv_pq_private_import(templ, key_type)?
    } else if matches!(
        key_type,
        CKK_PKCS11RS_MLKEM768_P256 | CKK_PKCS11RS_MLKEM768_X25519 | CKK_PKCS11RS_MLKEM1024_P384
    ) {
        piv_hybrid_private_import(templ, key_type)?
    } else {
        let private = required_template_value(templ, CKA_VALUE as CK_ATTRIBUTE_TYPE)?;
        let (algorithm, component_tag, public_key) = if key_type == CKK_EC as CK_KEY_TYPE {
            let params = required_template_value(templ, CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE)?;
            let (algorithm, length) = match params.as_slice() {
                [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => {
                    (piv::Algorithm::EccP256, 32)
                }
                [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22] => (piv::Algorithm::EccP384, 48),
                _ => return Err(CKR_CURVE_NOT_SUPPORTED.into()),
            };
            if private.len() > length {
                return Err(CKR_KEY_SIZE_RANGE.into());
            }
            let mut scalar = vec![0; length - private.len()];
            scalar.extend_from_slice(&private);
            let key_kind = if algorithm == piv::Algorithm::EccP256 {
                KeyKind::Ec(software_key_core::software_signing::EcCurve::P256)
            } else {
                KeyKind::Ec(software_key_core::software_signing::EcCurve::P384)
            };
            let public = match SoftwareSigningKey::from_serialized_for_kind(key_kind, &scalar)
                .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?
                .public_key()
            {
                SoftwarePublicKey::Ec { uncompressed, .. } => uncompressed,
                _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
            };
            (algorithm, 0x06, MetadataPublicKey::Ec(public))
        } else if key_type == CKK_EC_EDWARDS as CK_KEY_TYPE {
            if private.len() != 32 {
                return Err(CKR_KEY_SIZE_RANGE.into());
            }
            let public = match SoftwareSigningKey::from_serialized_for_kind(
                KeyKind::Edwards(EdwardsCurve::Ed25519),
                &private,
            )
            .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?
            .public_key()
            {
                SoftwarePublicKey::Edwards {
                    curve: EdwardsCurve::Ed25519,
                    public_key,
                } => public_key,
                _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
            };
            (
                piv::Algorithm::Ed25519,
                0x07,
                MetadataPublicKey::Raw(public),
            )
        } else if key_type == CKK_EC_MONTGOMERY as CK_KEY_TYPE {
            if private.len() != 32 {
                return Err(CKR_KEY_SIZE_RANGE.into());
            }
            let key = SoftwareMontgomeryKey::from_serialized(MontgomeryCurve::X25519, &private)
                .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
            (
                piv::Algorithm::X25519,
                0x08,
                MetadataPublicKey::Raw(key.public_key().to_vec()),
            )
        } else {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        };
        piv::PrivateKeyImport {
            algorithm,
            components: vec![(component_tag, private)],
            public_key,
        }
    };
    Ok(PivImport::Private {
        slot,
        key,
        pin_policy,
        touch_policy,
        object,
    })
}

fn piv_certificate_import(templ: &[CK_ATTRIBUTE]) -> Result<PivImport, Error> {
    let allowed = [
        CKA_CLASS as CK_ATTRIBUTE_TYPE,
        CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE,
        CKA_TOKEN as CK_ATTRIBUTE_TYPE,
        CKA_PRIVATE as CK_ATTRIBUTE_TYPE,
        CKA_LABEL as CK_ATTRIBUTE_TYPE,
        CKA_ID as CK_ATTRIBUTE_TYPE,
        CKA_VALUE as CK_ATTRIBUTE_TYPE,
    ];
    if templ
        .iter()
        .any(|attribute| !allowed.contains(&attribute.type_))
    {
        return Err(CKR_ATTRIBUTE_TYPE_INVALID.into());
    }
    let certificate = required_template_value(templ, CKA_VALUE as CK_ATTRIBUTE_TYPE)?.to_vec();
    let algorithm = piv_algorithm_from_certificate(&certificate).ok_or(CKR_DATA_INVALID)?;
    let id = required_template_value(templ, CKA_ID as CK_ATTRIBUTE_TYPE)?.to_vec();
    let slot = piv_import_slot(&id, true)?;
    let certificate_type_attribute =
        template_attribute(templ, CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE)
            .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let certificate_type =
        read_ulong_template_attribute(certificate_type_attribute).map_err(Error::from)?;
    if certificate_type != CKC_X_509 as CK_ULONG {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    }
    let token = template_attribute(templ, CKA_TOKEN as CK_ATTRIBUTE_TYPE)
        .map(read_bool_template_attribute)
        .transpose()
        .map_err(Error::from)?
        .unwrap_or(true);
    let private = template_attribute(templ, CKA_PRIVATE as CK_ATTRIBUTE_TYPE)
        .map(read_bool_template_attribute)
        .transpose()
        .map_err(Error::from)?
        .unwrap_or(false);
    if !token || private {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let label = template_attribute(templ, CKA_LABEL as CK_ATTRIBUTE_TYPE)
        .map(|attribute| read_attribute_value(attribute).map_err(Error::from))
        .transpose()?
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?
        .unwrap_or_else(|| piv_slot_label(slot, true, slot == piv::Slot::Attestation));
    let key_type = PivPublicKey::Raw(Vec::new()).key_type(algorithm);
    let object = TokenObject {
        slot_id: None,
        unique_id: String::new(),
        class: CKO_CERTIFICATE as CK_OBJECT_CLASS,
        key_type,
        label,
        id,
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
        local: false,
        key_gen_mechanism: None,
        allowed_mechanisms: None,
        wrap_with_trusted: false,
        policy_templates: crate::KeyPolicyTemplates::default(),
        creator_session: None,
        public_key: None,
        rp_id: None,
        material: KeyMaterial::PivCertificate {
            algorithm,
            value: certificate.clone(),
            attestation: slot == piv::Slot::Attestation,
        },
    };
    Ok(PivImport::Certificate {
        slot,
        certificate,
        object,
    })
}

fn piv_data_import(templ: &[CK_ATTRIBUTE]) -> Result<PivImport, Error> {
    let allowed = [
        CKA_CLASS as CK_ATTRIBUTE_TYPE,
        CKA_TOKEN as CK_ATTRIBUTE_TYPE,
        CKA_PRIVATE as CK_ATTRIBUTE_TYPE,
        CKA_LABEL as CK_ATTRIBUTE_TYPE,
        CKA_APPLICATION as CK_ATTRIBUTE_TYPE,
        CKA_ID as CK_ATTRIBUTE_TYPE,
        CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE,
        CKA_PKCS11RS_PIV_OBJECT_TAG,
        CKA_VALUE as CK_ATTRIBUTE_TYPE,
    ];
    if templ
        .iter()
        .any(|attribute| !allowed.contains(&attribute.type_))
    {
        return Err(CKR_ATTRIBUTE_TYPE_INVALID.into());
    }
    let from_cka_id = template_attribute(templ, CKA_ID as CK_ATTRIBUTE_TYPE)
        .map(|attribute| {
            let value = read_attribute_value(attribute).map_err(Error::from)?;
            let [id] = value.as_slice() else {
                return Err(Error::from(CKR_ATTRIBUTE_VALUE_INVALID));
            };
            piv::data_object_mapping_by_cka_id(*id)
                .map(|mapping| mapping.object_id)
                .ok_or_else(|| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))
        })
        .transpose()?;
    let from_oid = template_attribute(templ, CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE)
        .map(|attribute| {
            let value = read_attribute_value(attribute).map_err(Error::from)?;
            piv::data_object_mapping_by_oid(&value)
                .map(|mapping| mapping.object_id)
                .ok_or_else(|| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))
        })
        .transpose()?;
    let from_tag = template_attribute(templ, CKA_PKCS11RS_PIV_OBJECT_TAG)
        .map(|attribute| {
            let value = read_attribute_value(attribute).map_err(Error::from)?;
            if value.is_empty() || value.len() > 3 {
                return Err(Error::from(CKR_ATTRIBUTE_VALUE_INVALID));
            }
            Ok(value
                .iter()
                .fold(0u32, |object_id, byte| (object_id << 8) | *byte as u32))
        })
        .transpose()?;
    let object_ids = [from_cka_id, from_oid, from_tag]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    let object_id = *object_ids.first().ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    if object_ids.iter().any(|candidate| *candidate != object_id) {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if !piv::data_object_allowed(object_id) {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    }
    let value = required_template_value(templ, CKA_VALUE as CK_ATTRIBUTE_TYPE)?.to_vec();
    let token = template_attribute(templ, CKA_TOKEN as CK_ATTRIBUTE_TYPE)
        .map(read_bool_template_attribute)
        .transpose()
        .map_err(Error::from)?
        .unwrap_or(true);
    if !token {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let private = template_attribute(templ, CKA_PRIVATE as CK_ATTRIBUTE_TYPE)
        .map(read_bool_template_attribute)
        .transpose()
        .map_err(Error::from)?
        .unwrap_or(false);
    let label = template_attribute(templ, CKA_LABEL as CK_ATTRIBUTE_TYPE)
        .map(|attribute| read_attribute_value(attribute).map_err(Error::from))
        .transpose()?
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?
        .unwrap_or_else(|| piv::data_object_name(object_id));
    let object = TokenObject {
        slot_id: None,
        unique_id: String::new(),
        class: CKO_DATA as CK_OBJECT_CLASS,
        key_type: 0,
        label,
        id: piv::data_object_mapping(object_id)
            .map(|mapping| vec![mapping.cka_id])
            .unwrap_or_default(),
        token: true,
        private,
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
        local: false,
        key_gen_mechanism: None,
        allowed_mechanisms: None,
        wrap_with_trusted: false,
        policy_templates: crate::KeyPolicyTemplates::default(),
        creator_session: None,
        public_key: None,
        rp_id: None,
        material: KeyMaterial::PivData {
            object_id,
            value: value.clone(),
        },
    };
    Ok(PivImport::Data {
        object_id,
        value,
        object,
    })
}

fn piv_import_parameters(templ: &[CK_ATTRIBUTE]) -> Result<PivImport, Error> {
    validate_mutation_template(templ)?;
    let class_attribute =
        template_attribute(templ, CKA_CLASS as CK_ATTRIBUTE_TYPE).ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    match read_ulong_template_attribute(class_attribute).map_err(Error::from)? {
        class if class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS => piv_private_import(templ),
        class if class == CKO_CERTIFICATE as CK_OBJECT_CLASS => piv_certificate_import(templ),
        class if class == CKO_DATA as CK_OBJECT_CLASS => piv_data_import(templ),
        _ => Err(CKR_TEMPLATE_INCONSISTENT.into()),
    }
}

pub(super) fn yubihsm_id(id: &[u8]) -> u16 {
    match id {
        [high, low] if id != [0, 0] && id != [0xff, 0xff] => u16::from_be_bytes([*high, *low]),
        _ => 0,
    }
}

pub(super) fn yubihsm_hardware_import_object(object: &TokenObject) -> Result<TokenObject, Error> {
    const HARDWARE_LABEL_LENGTH: usize = 40;
    const METADATA_ATTRIBUTE_LENGTH: usize = 256;

    if object.label.len() > METADATA_ATTRIBUTE_LENGTH {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    }
    let mut hardware = object.clone();
    if yubihsm_id(&hardware.id) == 0 {
        hardware.id.clear();
    }
    if hardware.label.len() > HARDWARE_LABEL_LENGTH {
        let mut end = 0;
        for (offset, character) in hardware.label.char_indices() {
            let next = offset + character.len_utf8();
            if next > HARDWARE_LABEL_LENGTH {
                break;
            }
            end = next;
        }
        hardware.label.truncate(end);
    }
    Ok(hardware)
}

fn padded_big_num(value: &rsa::BoxedUint, length: usize) -> Result<Vec<u8>, Error> {
    let encoded = value.to_be_bytes_trimmed_vartime();
    if encoded.len() > length {
        return Err(CKR_KEY_SIZE_RANGE.into());
    }
    let mut padded = vec![0; length];
    padded[length - encoded.len()..].copy_from_slice(&encoded);
    Ok(padded)
}

pub(super) fn yubihsm_object_parameters(
    object: &TokenObject,
    object_type: u8,
    algorithm: u8,
) -> Result<YubiHsmObjectParameters<'_>, Error> {
    if !object.token {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    let capabilities = crate::yubihsm::capabilities::for_object(object, object_type, algorithm)?;
    Ok(YubiHsmObjectParameters {
        id: yubihsm_id(&object.id),
        label: &object.label,
        domains: 0xffff,
        capabilities,
        algorithm,
    })
}

fn yubihsm_import_command(
    object: &TokenObject,
) -> Result<(YubiHsmCommand, CK_OBJECT_CLASS, u8), Error> {
    match &object.material {
        KeyMaterial::Data { value, .. } | KeyMaterial::Certificate { value, .. } => {
            let algorithm = if object.class == CKO_CERTIFICATE as CK_OBJECT_CLASS {
                YUBIHSM_ALGO_OPAQUE_X509_CERTIFICATE
            } else {
                YUBIHSM_ALGO_OPAQUE_DATA
            };
            Ok((
                YubiHsmCommand::put_object(
                    YubiHsmCommandCode::PutOpaque,
                    &yubihsm_object_parameters(object, YUBIHSM_OPAQUE, algorithm)?,
                    value,
                )?,
                object.class,
                YUBIHSM_OPAQUE,
            ))
        }
        KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(
            SoftwareSigningKey::MlDsa(key),
        )) if object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS => {
            let algorithm = match key.parameter_set() {
                MlDsaParameterSet::MlDsa44 => YUBIHSM_ALGO_ML_DSA_44,
                MlDsaParameterSet::MlDsa65 => YUBIHSM_ALGO_ML_DSA_65,
                MlDsaParameterSet::MlDsa87 => YUBIHSM_ALGO_ML_DSA_87,
            };
            Ok((
                YubiHsmCommand::put_object(
                    YubiHsmCommandCode::PutAsymmetricKey,
                    &yubihsm_object_parameters(object, YUBIHSM_ASYMMETRIC_KEY, algorithm)?,
                    &key.serialized(),
                )?,
                CKO_PRIVATE_KEY as _,
                YUBIHSM_ASYMMETRIC_KEY,
            ))
        }
        KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::MlKem(key))
            if object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS =>
        {
            use software_key_core::post_quantum::MlKemParameterSet::*;
            let algorithm = match key.parameter_set() {
                MlKem512 => YUBIHSM_ALGO_ML_KEM_512,
                MlKem768 => YUBIHSM_ALGO_ML_KEM_768,
                MlKem1024 => YUBIHSM_ALGO_ML_KEM_1024,
            };
            let serialized = key.serialized();
            Ok((
                YubiHsmCommand::put_object(
                    YubiHsmCommandCode::PutAsymmetricKey,
                    &yubihsm_object_parameters(object, YUBIHSM_ASYMMETRIC_KEY, algorithm)?,
                    &serialized,
                )?,
                CKO_PRIVATE_KEY as _,
                YUBIHSM_ASYMMETRIC_KEY,
            ))
        }
        KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::CompositeMlDsa(key))
            if object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS =>
        {
            let algorithm = yubihsm_composite_ml_dsa_algorithm(key.construction());
            let value = key.serialized().map_err(composite_ml_dsa_error)?;
            Ok((
                YubiHsmCommand::put_object(
                    YubiHsmCommandCode::PutAsymmetricKey,
                    &yubihsm_object_parameters(object, YUBIHSM_ASYMMETRIC_KEY, algorithm)?,
                    &value,
                )?,
                CKO_PRIVATE_KEY as _,
                YUBIHSM_ASYMMETRIC_KEY,
            ))
        }
        KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::HybridKem(key))
            if object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS =>
        {
            let algorithm = match key.construction() {
                HybridKemConstruction::MlKem768P256 => YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256,
                HybridKemConstruction::MlKem768X25519 => YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519,
                HybridKemConstruction::MlKem1024P384 => YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384,
            };
            let seed = key.seed();
            Ok((
                YubiHsmCommand::put_object(
                    YubiHsmCommandCode::PutAsymmetricKey,
                    &yubihsm_object_parameters(object, YUBIHSM_ASYMMETRIC_KEY, algorithm)?,
                    seed.as_ref(),
                )?,
                CKO_PRIVATE_KEY as _,
                YUBIHSM_ASYMMETRIC_KEY,
            ))
        }
        KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(
            SoftwareSigningKey::Rsa(key),
        )) if object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS => {
            let (algorithm, component_length) = match key.size() {
                256 => (YUBIHSM_ALGO_RSA_2048, 128),
                384 => (YUBIHSM_ALGO_RSA_3072, 192),
                512 => (YUBIHSM_ALGO_RSA_4096, 256),
                _ => return Err(CKR_KEY_SIZE_RANGE.into()),
            };
            let mut value = padded_big_num(
                key.primes().first().ok_or(CKR_TEMPLATE_INCOMPLETE)?,
                component_length,
            )?;
            value.extend_from_slice(&padded_big_num(
                key.primes().get(1).ok_or(CKR_TEMPLATE_INCOMPLETE)?,
                component_length,
            )?);
            Ok((
                YubiHsmCommand::put_object(
                    YubiHsmCommandCode::PutAsymmetricKey,
                    &yubihsm_object_parameters(object, YUBIHSM_ASYMMETRIC_KEY, algorithm)?,
                    &value,
                )?,
                CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                YUBIHSM_ASYMMETRIC_KEY,
            ))
        }
        KeyMaterial::Secret(value) | KeyMaterial::SoftwareSecret(value)
            if object.class == CKO_SECRET_KEY as CK_OBJECT_CLASS =>
        {
            let (code, algorithm) = if object.key_type == CKK_AES as CK_KEY_TYPE {
                let algorithm = match value.len() {
                    16 => YUBIHSM_ALGO_AES128,
                    24 => YUBIHSM_ALGO_AES192,
                    32 => YUBIHSM_ALGO_AES256,
                    _ => return Err(CKR_KEY_SIZE_RANGE.into()),
                };
                (YubiHsmCommandCode::PutSymmetricKey, algorithm)
            } else {
                let algorithm = match object.key_type {
                    x if x == CKK_SHA_1_HMAC as CK_KEY_TYPE => YUBIHSM_ALGO_HMAC_SHA1,
                    x if x == CKK_SHA384_HMAC as CK_KEY_TYPE => YUBIHSM_ALGO_HMAC_SHA384,
                    x if x == CKK_SHA512_HMAC as CK_KEY_TYPE => YUBIHSM_ALGO_HMAC_SHA512,
                    x if x == CKK_GENERIC_SECRET as CK_KEY_TYPE
                        || x == CKK_SHA256_HMAC as CK_KEY_TYPE =>
                    {
                        YUBIHSM_ALGO_HMAC_SHA256
                    }
                    _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
                };
                (YubiHsmCommandCode::PutHmacKey, algorithm)
            };
            Ok((
                YubiHsmCommand::put_object(
                    code,
                    &yubihsm_object_parameters(
                        object,
                        if code == YubiHsmCommandCode::PutSymmetricKey {
                            YUBIHSM_SYMMETRIC_KEY
                        } else {
                            YUBIHSM_HMAC_KEY
                        },
                        algorithm,
                    )?,
                    value,
                )?,
                CKO_SECRET_KEY as CK_OBJECT_CLASS,
                if code == YubiHsmCommandCode::PutSymmetricKey {
                    YUBIHSM_SYMMETRIC_KEY
                } else {
                    YUBIHSM_HMAC_KEY
                },
            ))
        }
        KeyMaterial::Public(PublicKeyMaterial::Rsa(key))
            if object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS && object.wrap =>
        {
            if object.private
                || object.encrypt
                || object.decrypt
                || object.sign
                || object.verify
                || object.derive
                || object.unwrap
                || !object.extractable
                || key.e().to_be_bytes_trimmed_vartime().as_ref() != [1, 0, 1]
            {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            let (algorithm, modulus_length) = match key.size() {
                256 => (YUBIHSM_ALGO_RSA_2048, 256),
                384 => (YUBIHSM_ALGO_RSA_3072, 384),
                512 => (YUBIHSM_ALGO_RSA_4096, 512),
                _ => return Err(CKR_KEY_SIZE_RANGE.into()),
            };
            let parameters = YubiHsmDelegatedObjectParameters {
                object: yubihsm_object_parameters(object, YUBIHSM_PUBLIC_WRAP_KEY, algorithm)?,
                delegated_capabilities: [0xff; 8],
            };
            Ok((
                YubiHsmCommand::put_delegated_object(
                    YubiHsmCommandCode::PutPublicWrapKey,
                    &parameters,
                    &padded_big_num(key.n(), modulus_length)?,
                )?,
                CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                YUBIHSM_PUBLIC_WRAP_KEY,
            ))
        }
        _ => Err(CKR_TEMPLATE_INCONSISTENT.into()),
    }
}

fn parse_data_object_template(templ: &[CK_ATTRIBUTE]) -> Result<TokenObject, Error> {
    validate_mutation_template(templ)?;
    let mut common = TokenObjectTemplate {
        class: Some(CKO_DATA as CK_OBJECT_CLASS),
        // TokenObject shares its representation with keys; this field is not exposed for data.
        key_type: Some(CKK_GENERIC_SECRET as CK_KEY_TYPE),
        ..TokenObjectTemplate::default()
    };
    let mut application = Vec::new();
    let mut object_id = Vec::new();
    let mut value = Zeroizing::new(Vec::new());
    for attribute in templ {
        match attribute.type_ {
            x if x == CKA_APPLICATION as CK_ATTRIBUTE_TYPE => {
                application = read_attribute_value(attribute).map_err(Error::from)?
            }
            x if x == CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE => {
                object_id = read_attribute_value(attribute).map_err(Error::from)?
            }
            x if x == CKA_VALUE as CK_ATTRIBUTE_TYPE => {
                value = Zeroizing::new(read_attribute_value(attribute).map_err(Error::from)?)
            }
            x if x == CKA_CLASS as CK_ATTRIBUTE_TYPE
                || x == CKA_TOKEN as CK_ATTRIBUTE_TYPE
                || x == CKA_PRIVATE as CK_ATTRIBUTE_TYPE
                || x == CKA_LABEL as CK_ATTRIBUTE_TYPE =>
            {
                common.apply_attribute(attribute).map_err(Error::from)?
            }
            x if x == CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE
                || x == CKA_COPYABLE as CK_ATTRIBUTE_TYPE
                || x == CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE =>
            {
                if !read_bool_template_attribute(attribute).map_err(Error::from)? {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
                }
            }
            _ => return Err(CKR_ATTRIBUTE_TYPE_INVALID.into()),
        }
    }
    let mut object = common.into_object().map_err(Error::from)?;
    object.material = KeyMaterial::Data {
        application,
        object_id,
        value,
    };
    Ok(object)
}

fn parse_certificate_object_template(templ: &[CK_ATTRIBUTE]) -> Result<TokenObject, Error> {
    validate_mutation_template(templ)?;
    let value =
        Zeroizing::new(required_template_value(templ, CKA_VALUE as CK_ATTRIBUTE_TYPE)?.to_vec());
    crate::certificate_chain::subject(&value)
        .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
    let certificate_type = template_attribute(templ, CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE)
        .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    if read_ulong_template_attribute(certificate_type).map_err(Error::from)?
        != CKC_X_509 as CK_ULONG
    {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    }
    let mut common = TokenObjectTemplate {
        class: Some(CKO_CERTIFICATE as CK_OBJECT_CLASS),
        key_type: Some(CKK_GENERIC_SECRET as CK_KEY_TYPE),
        ..TokenObjectTemplate::default()
    };
    for attribute in templ {
        match attribute.type_ {
            x if x == CKA_CLASS as CK_ATTRIBUTE_TYPE
                || x == CKA_TOKEN as CK_ATTRIBUTE_TYPE
                || x == CKA_PRIVATE as CK_ATTRIBUTE_TYPE
                || x == CKA_LABEL as CK_ATTRIBUTE_TYPE
                || x == CKA_ID as CK_ATTRIBUTE_TYPE =>
            {
                common.apply_attribute(attribute).map_err(Error::from)?
            }
            x if x == CKA_VALUE as CK_ATTRIBUTE_TYPE => {}
            x if x == CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE
                || x == CKA_COPYABLE as CK_ATTRIBUTE_TYPE
                || x == CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE =>
            {
                if !read_bool_template_attribute(attribute).map_err(Error::from)? {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
                }
            }
            x => {
                let expected =
                    piv_certificate_attribute(&value, x).ok_or(CKR_ATTRIBUTE_TYPE_INVALID)?;
                let supplied = read_attribute_value(attribute).map_err(Error::from)?;
                // An omitted/empty descriptive field may be derived from the DER.
                if supplied != expected
                    && !(supplied.is_empty()
                        && matches!(x,
                    y if y == CKA_SUBJECT as CK_ATTRIBUTE_TYPE || y == CKA_ISSUER as CK_ATTRIBUTE_TYPE
                        || y == CKA_SERIAL_NUMBER as CK_ATTRIBUTE_TYPE))
                {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
                }
            }
        }
    }
    let mut object = common.into_object().map_err(Error::from)?;
    object.material = KeyMaterial::Certificate { value };
    Ok(object)
}

pub(crate) fn parse_create_object_template(templ: &[CK_ATTRIBUTE]) -> Result<TokenObject, Error> {
    parse_create_object_template_with_policy(templ, false)
}

fn parse_software_secret_create_object_template(
    templ: &[CK_ATTRIBUTE],
) -> Result<TokenObject, Error> {
    parse_create_object_template_with_policy(templ, true)
}

fn parse_create_object_template_with_policy(
    templ: &[CK_ATTRIBUTE],
    software_secret: bool,
) -> Result<TokenObject, Error> {
    validate_mutation_template(templ)?;
    let mut object_template = TokenObjectTemplate::default();
    let mut key_components = HashMap::new();
    for attribute in templ {
        if is_key_component_attribute(attribute.type_) {
            key_components.insert(
                attribute.type_,
                Zeroizing::new(read_attribute_value(attribute).map_err(Error::from)?),
            );
            continue;
        }
        object_template
            .apply_attribute(attribute)
            .map_err(Error::from)?;
    }
    let mut object = if software_secret {
        object_template.into_software_secret_object()
    } else {
        object_template.into_object()
    }
    .map_err(Error::from)?;
    object.material = build_imported_key_material(&object, key_components)?;
    // Imported key bytes have existed outside this object. These history flags
    // must not be inferred from its current sensitivity/extractability policy.
    object.always_sensitive = false;
    object.never_extractable = false;

    if software_secret {
        let KeyMaterial::Secret(value) = object.material else {
            return Err(CKR_TEMPLATE_INCONSISTENT.into());
        };
        validate_software_secret_length(object.key_type, value.len())?;
        object.material = KeyMaterial::SoftwareSecret(value);
    }
    Ok(object)
}

fn is_key_component_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_VALUE as CK_ATTRIBUTE_TYPE
            || x == CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE
            || x == CKA_EC_POINT as CK_ATTRIBUTE_TYPE
            || x == CKA_MODULUS as CK_ATTRIBUTE_TYPE
            || x == CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE
            || x == CKA_PRIVATE_EXPONENT as CK_ATTRIBUTE_TYPE
            || x == CKA_PRIME_1 as CK_ATTRIBUTE_TYPE
            || x == CKA_PRIME_2 as CK_ATTRIBUTE_TYPE
            || x == CKA_EXPONENT_1 as CK_ATTRIBUTE_TYPE
            || x == CKA_EXPONENT_2 as CK_ATTRIBUTE_TYPE
            || x == CKA_COEFFICIENT as CK_ATTRIBUTE_TYPE
            || x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE
            || x == CKA_SEED as CK_ATTRIBUTE_TYPE
    )
}

fn required_big_num(
    components: &mut HashMap<CK_ATTRIBUTE_TYPE, Zeroizing<Vec<u8>>>,
    attribute_type: CK_ATTRIBUTE_TYPE,
) -> Result<BigUint, Error> {
    let value = components
        .remove(&attribute_type)
        .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    if value.is_empty() {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    }
    Ok(BigUint::from_bytes_be(&value))
}

fn optional_big_num(
    components: &mut HashMap<CK_ATTRIBUTE_TYPE, Zeroizing<Vec<u8>>>,
    attribute_type: CK_ATTRIBUTE_TYPE,
) -> Result<Option<BigUint>, Error> {
    components
        .remove(&attribute_type)
        .map(|value| {
            if value.is_empty() {
                Err(CKR_ATTRIBUTE_VALUE_INVALID.into())
            } else {
                Ok(Some(BigUint::from_bytes_be(&value)))
            }
        })
        .unwrap_or(Ok(None))
}

fn required_parameter_set(
    components: &mut HashMap<CK_ATTRIBUTE_TYPE, Zeroizing<Vec<u8>>>,
) -> Result<CK_ULONG, Error> {
    let value = components
        .remove(&(CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE))
        .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
    let value: [u8; std::mem::size_of::<CK_ULONG>()] = value
        .as_slice()
        .try_into()
        .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
    Ok(CK_ULONG::from_ne_bytes(value))
}

fn build_imported_key_material(
    object: &TokenObject,
    mut components: HashMap<CK_ATTRIBUTE_TYPE, Zeroizing<Vec<u8>>>,
) -> Result<KeyMaterial, Error> {
    let material = match (object.class, object.key_type) {
        (class, key_type)
            if class == CKO_SECRET_KEY as CK_OBJECT_CLASS
                && matches!(
                    key_type,
                    x if x == CKK_GENERIC_SECRET as CK_KEY_TYPE
                        || x == CKK_AES as CK_KEY_TYPE
                        || x == CKK_DES3 as CK_KEY_TYPE
                        || x == CKK_SHA_1_HMAC as CK_KEY_TYPE
                        || x == CKK_SHA224_HMAC as CK_KEY_TYPE
                        || x == CKK_SHA256_HMAC as CK_KEY_TYPE
                        || x == CKK_SHA384_HMAC as CK_KEY_TYPE
                        || x == CKK_SHA512_HMAC as CK_KEY_TYPE
                ) =>
        {
            let value = components
                .remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            if value.is_empty() {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
            }
            KeyMaterial::Secret(value)
        }
        (class, key_type)
            if class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS && key_type == CKK_RSA as CK_KEY_TYPE =>
        {
            let modulus = required_big_num(&mut components, CKA_MODULUS as CK_ATTRIBUTE_TYPE)?;
            let exponent =
                required_big_num(&mut components, CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE)?;
            // Preserve this adapter's existing public-key size acceptance policy.
            if modulus.bits() > RsaPublicKey::MAX_SIZE {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
            }
            let key = software_key_core::rsa_keys::import_public(modulus, exponent)
                .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
            KeyMaterial::Public(PublicKeyMaterial::Rsa(key))
        }
        (class, key_type)
            if class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS && key_type == CKK_EC as CK_KEY_TYPE =>
        {
            let parameters = components
                .remove(&(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let encoded_point = components
                .remove(&(CKA_EC_POINT as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let point =
                der_octet_string_value(&encoded_point).ok_or(CKR_ATTRIBUTE_VALUE_INVALID)?;
            let curve = ec_curve_from_parameters(&parameters)
                .map_err(|_| Error::from(CKR_CURVE_NOT_SUPPORTED))?;
            crate::validate_ec_public_point(curve, point)
                .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
            KeyMaterial::Public(PublicKeyMaterial::Ec {
                parameters: parameters.to_vec(),
                public_key: point[1..].to_vec(),
            })
        }
        (class, key_type)
            if class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                && key_type == CKK_SLH_DSA as CK_KEY_TYPE =>
        {
            let parameter_set = crate::slh_dsa_mechanisms::parameter_set_from_id(
                required_parameter_set(&mut components)?,
            )?;
            let value = components
                .remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            if value.len() != parameter_set.public_key_length() {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
            }
            KeyMaterial::Public(PublicKeyMaterial::SlhDsa {
                parameter_set,
                public_key: value.to_vec(),
            })
        }
        (class, key_type)
            if class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                && key_type == CKK_ML_DSA as CK_KEY_TYPE =>
        {
            let parameter_set = required_parameter_set(&mut components)?;
            let public_key = components
                .remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            if crate::ml_dsa_public_key_info(parameter_set, &public_key).is_none() {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
            }
            KeyMaterial::Public(PublicKeyMaterial::MlDsa {
                parameter_set,
                public_key: public_key.to_vec(),
            })
        }
        (class, key_type)
            if class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                && key_type == CKK_ML_KEM as CK_KEY_TYPE =>
        {
            let parameter_set = required_parameter_set(&mut components)?;
            let public_key = components
                .remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            if ml_kem_public_key_info(parameter_set, &public_key).is_none() {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
            }
            KeyMaterial::Public(PublicKeyMaterial::MlKem {
                parameter_set,
                public_key: public_key.to_vec(),
            })
        }
        (class, key_type)
            if class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                && composite_ml_dsa_key_construction(key_type).is_some() =>
        {
            let construction =
                composite_ml_dsa_key_construction(key_type).ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
            let public_key = components
                .remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            software_key_core::composite_ml_dsa::validate_public_key(construction, &public_key)
                .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
            KeyMaterial::Public(PublicKeyMaterial::CompositeMlDsa {
                construction,
                public_key: public_key.to_vec(),
            })
        }
        (class, key_type)
            if class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                && matches!(
                    key_type,
                    CKK_PKCS11RS_MLKEM768_P256
                        | CKK_PKCS11RS_MLKEM768_X25519
                        | CKK_PKCS11RS_MLKEM1024_P384
                ) =>
        {
            let construction = match key_type {
                CKK_PKCS11RS_MLKEM768_P256 => HybridKemConstruction::MlKem768P256,
                CKK_PKCS11RS_MLKEM768_X25519 => HybridKemConstruction::MlKem768X25519,
                _ => HybridKemConstruction::MlKem1024P384,
            };
            let public_key = components
                .remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            if public_key.len() != construction.public_key_length() {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
            }
            KeyMaterial::Public(PublicKeyMaterial::HybridKem {
                construction,
                public_key: public_key.to_vec(),
            })
        }
        (class, key_type)
            if class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && key_type == CKK_RSA as CK_KEY_TYPE =>
        {
            let modulus = required_big_num(&mut components, CKA_MODULUS as CK_ATTRIBUTE_TYPE)?;
            let public_exponent =
                required_big_num(&mut components, CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE)?;
            let private_exponent =
                required_big_num(&mut components, CKA_PRIVATE_EXPONENT as CK_ATTRIBUTE_TYPE)?;
            let prime_1 = optional_big_num(&mut components, CKA_PRIME_1 as CK_ATTRIBUTE_TYPE)?;
            let prime_2 = optional_big_num(&mut components, CKA_PRIME_2 as CK_ATTRIBUTE_TYPE)?;
            let has_factors = prime_1.is_some() || prime_2.is_some();
            let primes = match (prime_1, prime_2) {
                (Some(prime_1), Some(prime_2)) => vec![prime_1, prime_2],
                (None, None) => Vec::new(),
                _ => return Err(CKR_TEMPLATE_INCONSISTENT.into()),
            };

            let exponent_1 =
                optional_big_num(&mut components, CKA_EXPONENT_1 as CK_ATTRIBUTE_TYPE)?;
            let exponent_2 =
                optional_big_num(&mut components, CKA_EXPONENT_2 as CK_ATTRIBUTE_TYPE)?;
            let coefficient =
                optional_big_num(&mut components, CKA_COEFFICIENT as CK_ATTRIBUTE_TYPE)?;
            match (exponent_1, exponent_2, coefficient) {
                (Some(_), Some(_), Some(_)) if has_factors => {}
                (None, None, None) => {}
                _ => return Err(CKR_TEMPLATE_INCONSISTENT.into()),
            }
            let key = SoftwareSigningKey::from_rsa_components(
                modulus,
                public_exponent,
                private_exponent,
                primes,
            )
            .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
            KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(key))
        }
        (class, key_type)
            if class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && matches!(
                    key_type,
                    x if x == CKK_EC as CK_KEY_TYPE
                        || x == CKK_EC_EDWARDS as CK_KEY_TYPE
                        || x == CKK_EC_MONTGOMERY as CK_KEY_TYPE
                ) =>
        {
            let parameters = components
                .remove(&(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let value = components
                .remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let material = if key_type == CKK_EC as CK_KEY_TYPE {
                let curve = ec_curve_from_parameters(&parameters)
                    .map_err(|_| Error::from(CKR_CURVE_NOT_SUPPORTED))?;
                let scalar =
                    padded_private_scalar(&value, ec_parameters(curve)?.coordinate_length)?;
                SoftwarePrivateKeyMaterial::Signing(
                    SoftwareSigningKey::from_serialized_for_kind(KeyKind::Ec(curve), &scalar)
                        .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?,
                )
            } else if key_type == CKK_EC_EDWARDS as CK_KEY_TYPE {
                let curve = edwards_curve_from_parameters(&parameters)
                    .map_err(|_| Error::from(CKR_CURVE_NOT_SUPPORTED))?;
                if value.len() != curve.private_key_length() {
                    return Err(CKR_KEY_SIZE_RANGE.into());
                }
                SoftwarePrivateKeyMaterial::Signing(
                    SoftwareSigningKey::from_serialized_for_kind(KeyKind::Edwards(curve), &value)
                        .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?,
                )
            } else {
                let curve = montgomery_curve_from_parameters(&parameters)
                    .map_err(|_| Error::from(CKR_CURVE_NOT_SUPPORTED))?;
                let expected_length = match curve {
                    MontgomeryCurve::X25519 => 32,
                    MontgomeryCurve::X448 => 56,
                };
                if value.len() != expected_length {
                    return Err(CKR_KEY_SIZE_RANGE.into());
                }
                SoftwarePrivateKeyMaterial::Montgomery(
                    SoftwareMontgomeryKey::from_serialized(curve, &value)
                        .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?,
                )
            };
            KeyMaterial::SoftwarePrivate(material)
        }
        (class, key_type)
            if class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && key_type == CKK_SLH_DSA as CK_KEY_TYPE =>
        {
            let parameter_set = crate::slh_dsa_mechanisms::parameter_set_from_id(
                required_parameter_set(&mut components)?,
            )?;
            let value = components
                .remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::SlhDsa(
                crate::SlhDsaPrivateKey::from_serialized(parameter_set, &value)
                    .map_err(crate::slh_dsa_mechanisms::slh_dsa_error)?,
            ))
        }
        (class, key_type)
            if class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && key_type == CKK_ML_DSA as CK_KEY_TYPE =>
        {
            use software_key_core::post_quantum::{MlDsaError, MlDsaPrivateKey};
            let parameter = required_parameter_set(&mut components)?;
            let parameter_set = match parameter {
                x if x == CKP_ML_DSA_44 as CK_ULONG => MlDsaParameterSet::MlDsa44,
                x if x == CKP_ML_DSA_65 as CK_ULONG => MlDsaParameterSet::MlDsa65,
                x if x == CKP_ML_DSA_87 as CK_ULONG => MlDsaParameterSet::MlDsa87,
                _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
            };
            let seed = components.remove(&(CKA_SEED as CK_ATTRIBUTE_TYPE));
            let expanded = components.remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE));
            if seed.is_none() && expanded.is_none() {
                return Err(CKR_TEMPLATE_INCOMPLETE.into());
            }
            let key = MlDsaPrivateKey::from_components(
                parameter_set,
                seed.as_deref().map(Vec::as_slice),
                expanded.as_deref().map(Vec::as_slice),
            )
            .map_err(|error| {
                Error::from(match error {
                    MlDsaError::InvalidSeedLength => CKR_KEY_SIZE_RANGE,
                    _ => CKR_ATTRIBUTE_VALUE_INVALID,
                })
            })?;
            KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(
                SoftwareSigningKey::MlDsa(key),
            ))
        }
        (class, key_type)
            if class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && key_type == CKK_ML_KEM as CK_KEY_TYPE =>
        {
            let parameter_set = required_parameter_set(&mut components)?;
            let seed = components.remove(&(CKA_SEED as CK_ATTRIBUTE_TYPE));
            let expanded = components.remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE));
            let shared_parameter_set = match parameter_set {
                x if x == CKP_ML_KEM_512 as CK_ML_KEM_PARAMETER_SET_TYPE => {
                    software_key_core::post_quantum::MlKemParameterSet::MlKem512
                }
                x if x == CKP_ML_KEM_768 as CK_ML_KEM_PARAMETER_SET_TYPE => {
                    software_key_core::post_quantum::MlKemParameterSet::MlKem768
                }
                x if x == CKP_ML_KEM_1024 as CK_ML_KEM_PARAMETER_SET_TYPE => {
                    software_key_core::post_quantum::MlKemParameterSet::MlKem1024
                }
                _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID.into()),
            };
            use software_key_core::post_quantum::{MlKemError, MlKemPrivateKey};
            if seed.is_none() && expanded.is_none() {
                return Err(CKR_TEMPLATE_INCOMPLETE.into());
            }
            let key = MlKemPrivateKey::from_components(
                shared_parameter_set,
                seed.as_deref().map(Vec::as_slice),
                expanded.as_deref().map(Vec::as_slice),
            )
            .map_err(|error| {
                Error::from(match error {
                    MlKemError::RandomnessUnavailable => CKR_RANDOM_NO_RNG,
                    MlKemError::InvalidSeedLength => CKR_KEY_SIZE_RANGE,
                    _ => CKR_ATTRIBUTE_VALUE_INVALID,
                })
            })?;
            let material = SoftwarePrivateKeyMaterial::MlKem(key);
            KeyMaterial::SoftwarePrivate(material)
        }
        (class, key_type)
            if class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && composite_ml_dsa_key_construction(key_type).is_some() =>
        {
            let construction =
                composite_ml_dsa_key_construction(key_type).ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
            let value = components
                .remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE))
                .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let key = CompositeMlDsaPrivateKey::from_serialized(construction, &value)
                .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?;
            KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::CompositeMlDsa(key))
        }
        (class, key_type)
            if class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && matches!(
                    key_type,
                    CKK_PKCS11RS_MLKEM768_P256
                        | CKK_PKCS11RS_MLKEM768_X25519
                        | CKK_PKCS11RS_MLKEM1024_P384
                ) =>
        {
            let seed = components.remove(&(CKA_SEED as CK_ATTRIBUTE_TYPE));
            let value = components.remove(&(CKA_VALUE as CK_ATTRIBUTE_TYPE));
            if seed.is_some() == value.is_some() {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            }
            let construction = match key_type {
                CKK_PKCS11RS_MLKEM768_P256 => HybridKemConstruction::MlKem768P256,
                CKK_PKCS11RS_MLKEM768_X25519 => HybridKemConstruction::MlKem768X25519,
                _ => HybridKemConstruction::MlKem1024P384,
            };
            let bytes = seed.or(value).ok_or(CKR_TEMPLATE_INCOMPLETE)?;
            let key = HybridKemPrivateKey::from_seed_slice(construction, &bytes)
                .map_err(|_| Error::from(CKR_KEY_SIZE_RANGE))?;
            KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::HybridKem(key))
        }
        _ => return Err(CKR_TEMPLATE_INCONSISTENT.into()),
    };
    if components.is_empty() {
        Ok(material)
    } else {
        Err(CKR_TEMPLATE_INCONSISTENT.into())
    }
}

fn padded_private_scalar(value: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    if value.is_empty() || value.len() > length {
        return Err(CKR_KEY_SIZE_RANGE.into());
    }
    let mut scalar = Zeroizing::new(vec![0; length]);
    scalar[length - value.len()..].copy_from_slice(value);
    Ok(scalar)
}

pub(super) fn validate_mutation_template(templ: &[CK_ATTRIBUTE]) -> Result<(), Error> {
    if templ
        .iter()
        .any(|attribute| attribute.type_ == CKA_UNIQUE_ID as CK_ATTRIBUTE_TYPE)
    {
        return Err(CKR_ATTRIBUTE_READ_ONLY.into());
    }
    let mut types = HashSet::new();
    if templ.iter().all(|attribute| types.insert(attribute.type_)) {
        Ok(())
    } else {
        Err(CKR_TEMPLATE_INCONSISTENT.into())
    }
}

ffi_entry_point! {
    pub fn C_CopyObject(
        session_handle: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        templ: *mut CK_ATTRIBUTE,
        count: ::std::os::raw::c_ulong,
        new_object: *mut CK_OBJECT_HANDLE,
    ) -> CK_RV {
        log!(
            2,
            "C_CopyObject called with {:?}",
            (session_handle, object, templ, count, new_object)
        );
        match copy_object(session_handle, object, templ, count, new_object) {
            Ok(()) => CKR_OK as CK_RV,
            Err(e) => e.into(),
        }
    }
}

pub(crate) fn copy_object(
    session_handle: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    templ: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
    new_object: CK_OBJECT_HANDLE_PTR,
) -> Result<(), Error> {
    // SAFETY: The caller keeps the template readable and the separate
    // handle slot exclusive until the operation returns.
    let (new_object_handle, templ) = unsafe { object_creation_args(new_object, templ, count)? };
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
        let mut copied_object = ctx
            .resolve_object(object)?
            .filter(|object| object.is_visible_for_management(ctx.login_role(slot_id)))
            .ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        // Use the same effective policy exposed by C_GetAttributeValue, including
        // backend restrictions and immutable device-key projections.
        if object_attribute_value(
            ctx,
            session_handle,
            object,
            &copied_object,
            CKA_COPYABLE as CK_ATTRIBUTE_TYPE,
        )? != Some(bool_attribute(true))
        {
            return Err(CKR_ACTION_PROHIBITED.into());
        }

        let mut rv = CKR_OK as CK_RV;
        for attribute in templ {
            if let Err(e) = copied_object.set_copy_attribute_value(attribute) {
                rv = combine_attribute_rv(rv, e);
            }
        }
        if rv != CKR_OK as CK_RV {
            return Err(rv.into());
        }
        if copied_object.token
            && matches!(copied_object.material, KeyMaterial::SoftwareSecret(_))
            && !copied_object.private
        {
            return Err(CKR_TEMPLATE_INCONSISTENT.into());
        }
        validate_new_object_access(&copied_object, flags, logged_in)?;
        copied_object.unique_id.clear();

        if matches!(
            copied_object.material,
            KeyMaterial::Data { .. } | KeyMaterial::Certificate { .. }
        ) {
            *new_object_handle =
                publish_data_object(ctx, session_handle, slot_id, copied_object, true)?;
            return Ok(());
        }
        if copied_object.token {
            *new_object_handle =
                ctx.slot
                    .store_token_key(&mut ctx.state, session_handle, copied_object, true)?;
            return Ok(());
        }
        if matches!(copied_object.material, KeyMaterial::SoftwareSecret(_)) {
            *new_object_handle =
                publish_software_secret_object(ctx, session_handle, slot_id, copied_object)?;
            return Ok(());
        }
        copied_object.set_creator(session_handle, slot_id);

        let handle = if crate::backed_object::supports_backed_object(&copied_object) {
            ctx.store_backed_object(session_handle, copied_object)?
        } else {
            ctx.insert_object(copied_object)?
        };
        *new_object_handle = handle;
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_DestroyObject(
        session_handle: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
    ) -> CK_RV {
        log!(
            2,
            "C_DestroyObject called with {:?}",
            (session_handle, object)
        );
        map(destroy_object(session_handle, object))
    }
}

pub(crate) fn destroy_object(
    session_handle: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
) -> Result<(), Error> {
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
        let stored_object = ctx
            .resolve_object(object)?
            .filter(|object| object.is_visible_for_management(ctx.login_role(slot_id)))
            .ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        if stored_object.token && flags & CKF_RW_SESSION as CK_FLAGS == 0 {
            return Err(CKR_SESSION_READ_ONLY.into());
        }
        if object_attribute_value(
            ctx,
            session_handle,
            object,
            &stored_object,
            CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE,
        )? != Some(bool_attribute(true))
        {
            return Err(CKR_ACTION_PROHIBITED.into());
        }
        if stored_object.token
            && ctx.get_slot(slot_id)?.token_mutations_require_login()
            && !logged_in
        {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        if let KeyMaterial::OathCredential(credential) = &stored_object.material {
            ctx.slot.oath_delete(&credential.name)?;
            ctx.remove_object_handle(object);
            ctx.refresh_slot_token_objects(slot_id)?;
            return Ok(());
        }
        if stored_object.is_yubihsm_public_projection() {
            if stored_object.token {
                ctx.get_slot(slot_id)?
                    .yubihsm_destroy_public_projection(slot_id, &stored_object.unique_id)?;
                ctx.refresh_slot_token_objects(slot_id)?;
            } else {
                ctx.remove_object_handle(object);
            }
            return Ok(());
        }
        if ctx.destroy_backed_object(object, &stored_object)? {
            return Ok(());
        }
        if let KeyMaterial::PreviewSignRegistration {
            registration,
            owns_credential: true,
        } = &stored_object.material
        {
            ctx._get_slot_mut(slot_id)?
                .fido_delete_preview_credential(registration)?;
            ctx.remove_object_handle(object);
            return Ok(());
        }
        if stored_object.token
            && matches!(
                stored_object.material,
                KeyMaterial::SoftwarePrivate(_)
                    | KeyMaterial::SoftwareSecret(_)
                    | KeyMaterial::Data { .. }
                    | KeyMaterial::Certificate { .. }
            )
            && ctx.get_slot(slot_id)?.stores_software_token_keys()
        {
            ctx._get_slot_mut(slot_id)?
                .destroy_software_private_object(&stored_object.unique_id)?;
            ctx.refresh_slot_token_objects(slot_id)?;
            return Ok(());
        }
        let piv_action = match &stored_object.material {
            KeyMaterial::PivPrivate { slot, .. } => Some((true, *slot)),
            KeyMaterial::PivCertificate { .. } => {
                let [id] = stored_object.id.as_slice() else {
                    return Err(CKR_DEVICE_ERROR.into());
                };
                Some((false, piv::Slot::from_cka_id(*id).ok_or(CKR_DEVICE_ERROR)?))
            }
            KeyMaterial::PivData { object_id, .. } => {
                if !matches!(
                    ctx.login_role(slot_id),
                    Some(LoginRole::User | LoginRole::So)
                ) {
                    return Err(CKR_USER_NOT_LOGGED_IN.into());
                }
                ctx._get_slot_mut(slot_id)?.piv_delete_data(*object_id)?;
                ctx.refresh_slot_token_objects(slot_id)?;
                return Ok(());
            }
            _ => None,
        };
        if let Some((delete_key, piv_slot)) = piv_action {
            if !matches!(
                ctx.login_role(slot_id),
                Some(LoginRole::User | LoginRole::So)
            ) {
                return Err(CKR_USER_NOT_LOGGED_IN.into());
            }
            if delete_key {
                ctx._get_slot_mut(slot_id)?.piv_delete_key(piv_slot)?;
            } else {
                ctx._get_slot_mut(slot_id)?
                    .piv_delete_certificate(piv_slot)?;
            }
            ctx.refresh_slot_token_objects(slot_id)?;
            return Ok(());
        }
        if let KeyMaterial::YubiHsm {
            id, object_type, ..
        } = stored_object.material
        {
            let public_handles = ctx
                .resolved_objects()?
                .into_iter()
                .filter_map(|(handle, candidate)| match candidate.material {
                    KeyMaterial::YubiHsm {
                        id: candidate_id,
                        object_type: candidate_type,
                        ..
                    } if candidate.slot_id == Some(slot_id)
                        && candidate_id == id
                        && candidate.token
                        && candidate.is_yubihsm_public_projection()
                        && candidate_type & !0x80 == object_type & !0x80 =>
                    {
                        Some(handle)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            let detached_public = ctx
                .get_slot(slot_id)?
                .yubihsm_destroy_native_object(slot_id, &stored_object.unique_id)?;
            let rebindings = detached_public
                .map(|unique_id| {
                    public_handles
                        .into_iter()
                        .map(|handle| (handle, unique_id.clone()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            ctx.refresh_slot_token_objects_with_rebindings(slot_id, &rebindings)?;
            return Ok(());
        }
        if let KeyMaterial::YubiHsmSessionObject { handle, .. } = stored_object.material {
            ctx._get_session(session_handle)?
                .1
                .yubihsm_command(&YubiHsmCommand::delete_session_object(handle))?;
            ctx.remove_object_handle(object);
            return Ok(());
        }
        ctx.remove_object_handle(object);
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_GetObjectSize(
        session_handle: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        size: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(
            2,
            "C_GetObjectSize called with {:?}",
            (session_handle, object, size)
        );
        map(get_object_size(session_handle, object, size))
    }
}

fn get_object_size(
    session_handle: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    size: CK_ULONG_PTR,
) -> Result<(), Error> {
    // SAFETY: The caller grants exclusive access to size during this call. The helper checks
    // null and alignment.
    let size = unsafe { as_mut(size) }?;
    with_session_context(session_handle, |ctx| {
        let (slot_id, _, _) = ctx.session_details(session_handle)?;
        let object = ctx
            .resolve_object_ref(object)?
            .filter(|object| object.is_visible_for_management(ctx.login_role(slot_id)))
            .ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        *size = object.size();
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_GetAttributeValue(
        session_handle: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        templ: *mut CK_ATTRIBUTE,
        count: ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(
            2,
            "C_GetAttributeValue called with {:?}",
            (session_handle, object, templ, count)
        );
        match get_attribute_value(session_handle, object, templ, count) {
            Ok(()) => CKR_OK as CK_RV,
            Err(e) => e.into(),
        }
    }
}

pub(crate) fn get_attribute_value(
    session_handle: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    templ: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> Result<(), Error> {
    // SAFETY: The caller reserves exclusive templ storage for this count. The helper checks the
    // slice bounds.
    let templ = unsafe { _from_raw_parts_mut(templ, count as usize) }?;
    with_session_context(session_handle, |ctx| {
        let (slot_id, _, _) = ctx.session_details(session_handle)?;
        let object_handle = object;
        let object = ctx
            .resolve_object_ref(object)?
            .filter(|object| object.is_visible_for_management(ctx.login_role(slot_id)))
            .ok_or(CKR_OBJECT_HANDLE_INVALID)?;

        let mut rv = CKR_OK as CK_RV;
        for attribute in templ {
            if !object.supports_attribute(attribute.type_) {
                attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION as CK_ULONG;
                rv = combine_attribute_rv(rv, CKR_ATTRIBUTE_TYPE_INVALID as CK_RV);
                continue;
            }
            if object.attribute_is_sensitive(attribute.type_) {
                attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION as CK_ULONG;
                rv = combine_attribute_rv(rv, CKR_ATTRIBUTE_SENSITIVE as CK_RV);
                continue;
            }
            if matches!(
                attribute.type_,
                x if x == CKA_WRAP_TEMPLATE as CK_ATTRIBUTE_TYPE
                    || x == CKA_UNWRAP_TEMPLATE as CK_ATTRIBUTE_TYPE
                    || x == CKA_DERIVE_TEMPLATE as CK_ATTRIBUTE_TYPE
            ) {
                let empty = KeyAttributes::new();
                let template = object.policy_template(attribute.type_).unwrap_or(&empty);
                if let Err(error) = write_policy_template(attribute, template) {
                    rv = combine_attribute_rv(rv, error);
                }
                continue;
            }
            let reader = ObjectAttributeReader {
                ctx,
                session_handle,
                object_handle,
                object: &object,
                attribute_type: attribute.type_,
            };
            let result = if attribute.pValue.is_null() {
                reader.len()?.map(|length| {
                    attribute.ulValueLen = length as CK_ULONG;
                    Ok(())
                })
            } else {
                reader
                    .value()?
                    .map(|value| write_attribute_value(attribute, value.as_ref()))
            };
            match result {
                Some(Err(error)) => rv = combine_attribute_rv(rv, error),
                Some(Ok(())) => {}
                None => {
                    attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION as CK_ULONG;
                    rv = combine_attribute_rv(rv, CKR_ATTRIBUTE_TYPE_INVALID as CK_RV);
                }
            }
        }

        if rv == CKR_OK as CK_RV {
            Ok(())
        } else {
            Err(rv.into())
        }
    })
}

fn write_policy_template(
    attribute: &mut CK_ATTRIBUTE,
    template: &KeyAttributes,
) -> Result<(), CK_RV> {
    let count = template.iter().count();
    let required = count
        .checked_mul(std::mem::size_of::<CK_ATTRIBUTE>())
        .ok_or(CKR_DATA_INVALID)?;
    let required = CK_ULONG::try_from(required).map_err(|_| CKR_DATA_INVALID)?;
    if attribute.pValue.is_null() {
        attribute.ulValueLen = required;
        return Ok(());
    }
    if attribute.ulValueLen < required {
        attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION as CK_ULONG;
        return Err(CKR_BUFFER_TOO_SMALL as CK_RV);
    }
    // SAFETY: The caller reserves exclusive attribute.pValue.cast::<CK_ATTRIBUTE>() storage for
    // this count. The helper checks the slice bounds.
    let output = unsafe { _from_raw_parts_mut(attribute.pValue.cast::<CK_ATTRIBUTE>(), count) }
        .map_err(CK_RV::from)?;
    let mut rv = CKR_OK as CK_RV;
    for (slot, (type_, value)) in output.iter_mut().zip(template.iter()) {
        slot.type_ = CK_ATTRIBUTE_TYPE::try_from(*type_).map_err(|_| CKR_DATA_INVALID)?;
        let write = match value {
            KeyAttributeValue::Template(nested) => write_policy_template(slot, nested),
            _ => write_attribute_value(slot, &key_attribute_native_value(value)?),
        };
        if let Err(error) = write {
            rv = combine_attribute_rv(rv, error);
        }
    }
    attribute.ulValueLen = required;
    if rv == CKR_OK as CK_RV {
        Ok(())
    } else {
        Err(rv)
    }
}

fn yubihsm_object_value<'a>(
    ctx: &SlotContext,
    session_handle: CK_SESSION_HANDLE,
    id: u16,
    object_type: u8,
    value: &'a Rc<RefCell<Option<Vec<u8>>>>,
) -> Result<std::cell::Ref<'a, [u8]>, Error> {
    if value
        .try_borrow()
        .map_err(|_| Error::from(CKR_CANT_LOCK))?
        .is_none()
    {
        let payload = ctx
            ._get_session(session_handle)?
            .0
            .yubihsm_read_object(id, object_type)?;
        *value.try_borrow_mut()? = Some(payload);
    }
    std::cell::Ref::filter_map(
        value.try_borrow().map_err(|_| Error::from(CKR_CANT_LOCK))?,
        |value| value.as_deref(),
    )
    .map_err(|_| CKR_DEVICE_ERROR.into())
}

fn object_attribute_value(
    ctx: &SlotContext,
    session_handle: CK_SESSION_HANDLE,
    object_handle: CK_OBJECT_HANDLE,
    object: &TokenObject,
    attribute_type: CK_ATTRIBUTE_TYPE,
) -> Result<Option<Vec<u8>>, Error> {
    ObjectAttributeReader {
        ctx,
        session_handle,
        object_handle,
        object,
        attribute_type,
    }
    .value()
    .map(|value| value.map(AttributeValue::into_owned))
}

struct ObjectAttributeReader<'a> {
    ctx: &'a SlotContext,
    session_handle: CK_SESSION_HANDLE,
    object_handle: CK_OBJECT_HANDLE,
    object: &'a TokenObject,
    attribute_type: CK_ATTRIBUTE_TYPE,
}

impl<'a> ObjectAttributeReader<'a> {
    fn len(&self) -> Result<Option<usize>, Error> {
        if self.attribute_type == CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE
            && self.object.is_key_object()
        {
            return Ok(Some(
                self.ctx.slot.allowed_key_mechanisms(self.object).len()
                    * std::mem::size_of::<CK_MECHANISM_TYPE>(),
            ));
        }
        if self.attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
            && let KeyMaterial::YubiHsm {
                object_type: YUBIHSM_OPAQUE,
                length,
                value,
                ..
            } = &self.object.material
        {
            return Ok(Some(
                value
                    .try_borrow()
                    .map_err(|_| Error::from(CKR_CANT_LOCK))?
                    .as_ref()
                    .map_or(*length, Vec::len),
            ));
        }
        // Volatile session objects must still be read: a metadata-only answer
        // would hide native-session expiry and stale-handle errors.
        self.value()
            .map(|value| value.map(|value| value.as_ref().len()))
    }

    fn value(&self) -> Result<Option<AttributeValue<'a>>, Error> {
        let Self {
            ctx,
            session_handle,
            object_handle,
            object,
            attribute_type,
        } = *self;
        if attribute_type == CKA_PKCS11RS_URI {
            return Ok(Some(AttributeValue::Owned(
                crate::pkcs11_uri::object_uri(ctx.slot.as_ref(), object).into_bytes(),
            )));
        }
        if attribute_type == CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE && object.is_key_object() {
            return Ok(Some(AttributeValue::Owned(
                ctx.slot
                    .allowed_key_mechanisms(object)
                    .iter()
                    .flat_map(|m| m.to_ne_bytes())
                    .collect(),
            )));
        }
        if object.attribute_is_sensitive(attribute_type) {
            return Ok(None);
        }
        if attribute_type == CKA_COPYABLE as CK_ATTRIBUTE_TYPE
            && !ctx.slot.token_objects_copyable()
            && object.token
        {
            return Ok(Some(AttributeValue::Borrowed(&[CK_FALSE as CK_BBOOL])));
        }
        if let KeyMaterial::YubiHsm {
            id,
            object_type: YUBIHSM_OPAQUE,
            algorithm: YUBIHSM_ALGO_OPAQUE_X509_CERTIFICATE,
            value,
            ..
        } = &object.material
            && is_certificate_attribute(attribute_type)
        {
            let payload = yubihsm_object_value(ctx, session_handle, *id, YUBIHSM_OPAQUE, value)?;
            return Ok(if attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE {
                Some(AttributeValue::Cached(payload))
            } else {
                piv_certificate_attribute(&payload, attribute_type).map(AttributeValue::Owned)
            });
        }
        if attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
            && let KeyMaterial::YubiHsmSessionObject { handle, length } = object.material
        {
            let value = ctx
                ._get_session(session_handle)?
                .1
                .yubihsm_command(&YubiHsmCommand::read_session_object(handle))?;
            if value.len() != length {
                return Err(CKR_DEVICE_ERROR.into());
            }
            return Ok(Some(AttributeValue::Owned(value)));
        }
        if attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
            && let KeyMaterial::YubiHsm {
                id,
                object_type,
                value,
                ..
            } = &object.material
            && matches!(*object_type, YUBIHSM_OPAQUE | crate::YUBIHSM_TEMPLATE)
        {
            return yubihsm_object_value(ctx, session_handle, *id, *object_type, value)
                .map(|value| Some(AttributeValue::Cached(value)));
        }
        if object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
            && ctx.is_native_token_object_handle(object_handle)
            && matches!(object.material, KeyMaterial::Public(_))
            && matches!(
                attribute_type,
                x if x == CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE
                    || x == CKA_COPYABLE as CK_ATTRIBUTE_TYPE
                    || x == CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE
            )
        {
            return Ok(Some(AttributeValue::Borrowed(&[CK_FALSE as CK_BBOOL])));
        }
        Ok(object.read_attribute(attribute_type))
    }
}

fn write_attribute_value(attribute: &mut CK_ATTRIBUTE, value: &[u8]) -> Result<(), CK_RV> {
    let required_len = value.len() as CK_ULONG;
    if attribute.pValue.is_null() {
        attribute.ulValueLen = required_len;
        return Ok(());
    }
    if attribute.ulValueLen < required_len {
        attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION as CK_ULONG;
        return Err(CKR_BUFFER_TOO_SMALL as CK_RV);
    }

    // SAFETY: The capacity check covers the copy into attribute.pValue. The provider owns the
    // separate source.
    unsafe {
        ptr::copy_nonoverlapping(value.as_ptr(), attribute.pValue as *mut u8, value.len());
    }
    attribute.ulValueLen = required_len;
    Ok(())
}

fn combine_attribute_rv(current: CK_RV, next: CK_RV) -> CK_RV {
    if current == CKR_ARGUMENTS_BAD as CK_RV {
        current
    } else if next == CKR_ARGUMENTS_BAD as CK_RV {
        next
    } else if current == CKR_ATTRIBUTE_SENSITIVE as CK_RV {
        current
    } else if next == CKR_ATTRIBUTE_SENSITIVE as CK_RV {
        next
    } else if current == CKR_ATTRIBUTE_TYPE_INVALID as CK_RV {
        current
    } else if next == CKR_ATTRIBUTE_TYPE_INVALID as CK_RV {
        next
    } else if current == CKR_ATTRIBUTE_READ_ONLY as CK_RV {
        current
    } else if next == CKR_ATTRIBUTE_READ_ONLY as CK_RV {
        next
    } else if current == CKR_BUFFER_TOO_SMALL as CK_RV {
        current
    } else {
        next
    }
}

ffi_entry_point! {
    pub fn C_SetAttributeValue(
        session_handle: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        templ: *mut CK_ATTRIBUTE,
        count: ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(
            2,
            "C_SetAttributeValue called with {:?}",
            (session_handle, object, templ, count)
        );
        match set_attribute_value(session_handle, object, templ, count) {
            Ok(()) => CKR_OK as CK_RV,
            Err(e) => e.into(),
        }
    }
}

fn set_attribute_value(
    session_handle: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    templ: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> Result<(), Error> {
    // SAFETY: The caller keeps templ readable for its declared length until this operation
    // returns.
    let templ = unsafe { from_raw_parts(templ, count as usize) }?;
    validate_mutation_template(templ)?;
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, flags, logged_in) = ctx.session_details(session_handle)?;
        let stored_object = ctx
            .resolve_object(object)?
            .filter(|object| object.is_visible_for_management(ctx.login_role(slot_id)))
            .ok_or(CKR_OBJECT_HANDLE_INVALID)?;
        if stored_object.token && flags & CKF_RW_SESSION as CK_FLAGS == 0 {
            return Err(CKR_SESSION_READ_ONLY.into());
        }
        if object_attribute_value(
            ctx,
            session_handle,
            object,
            &stored_object,
            CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE,
        )? != Some(bool_attribute(true))
        {
            return Err(CKR_ACTION_PROHIBITED.into());
        }
        if let KeyMaterial::OpenPgpPrivate { key_ref, .. } = stored_object.material {
            let [attribute] = templ else {
                return Err(CKR_TEMPLATE_INCONSISTENT.into());
            };
            if attribute.type_ != CKA_YUBICO_TOUCH_POLICY {
                return Err(CKR_ATTRIBUTE_READ_ONLY.into());
            }
            let policy = read_ulong_template_attribute(attribute).map_err(Error::from)?;
            if !matches!(policy, 1..=5) {
                return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
            }
            ctx._get_slot_mut(slot_id)?
                .openpgp_set_touch_policy(key_ref, policy as u8)?;
            ctx.refresh_slot_token_objects(slot_id)?;
            return Ok(());
        }
        if stored_object.token && matches!(stored_object.material, KeyMaterial::YubiHsm { .. }) {
            if templ.is_empty() {
                return Ok(());
            }
            let mut id = None;
            let mut label = None;
            for attribute in templ {
                match attribute.type_ {
                    x if x == CKA_ID as CK_ATTRIBUTE_TYPE => {
                        id = Some(read_attribute_value(attribute).map_err(Error::from)?);
                    }
                    x if x == CKA_LABEL as CK_ATTRIBUTE_TYPE => {
                        label = Some(
                            String::from_utf8(
                                read_attribute_value(attribute).map_err(Error::from)?,
                            )
                            .map_err(|_| Error::from(CKR_ATTRIBUTE_VALUE_INVALID))?,
                        );
                    }
                    _ => return Err(CKR_ATTRIBUTE_READ_ONLY.into()),
                }
            }
            if !logged_in {
                return Err(CKR_USER_NOT_LOGGED_IN.into());
            }
            return set_yubihsm_attributes_and_refresh(
                &mut *ctx.slot,
                &mut ctx.state,
                slot_id,
                &stored_object.unique_id,
                id.as_deref(),
                label.as_deref(),
                None,
            );
        }
        let mut updated_object = stored_object.clone();

        let mut rv = CKR_OK as CK_RV;
        for attribute in templ {
            if let Err(e) = updated_object.set_attribute_value(attribute) {
                rv = combine_attribute_rv(rv, e);
            }
        }

        if rv == CKR_OK as CK_RV {
            if ctx.replace_backed_object(object, &stored_object, updated_object.clone())? {
                return Ok(());
            }
            if stored_object.token
                && stored_object.private
                && matches!(
                    stored_object.material,
                    KeyMaterial::Data { .. }
                        | KeyMaterial::Certificate { .. }
                        | KeyMaterial::SoftwareSecret(_)
                        | KeyMaterial::SoftwarePrivate(_)
                )
                && ctx.get_slot(slot_id)?.stores_software_token_keys()
            {
                let replacement = match ctx
                    ._get_slot_mut(slot_id)?
                    .store_software_private_object(slot_id, &updated_object)
                {
                    Ok(replacement) => replacement,
                    Err(error) => {
                        ctx.reconcile_login_state(slot_id);
                        let _ = ctx.refresh_slot_token_objects(slot_id);
                        return Err(error);
                    }
                };
                ctx.refresh_slot_token_objects_with_rebindings(
                    slot_id,
                    &[(object, replacement.unique_id)],
                )?;
                return Ok(());
            }
            if ctx.token_object_handles.contains_key(&object) {
                return Err(CKR_ATTRIBUTE_READ_ONLY.into());
            }
            ctx.memory_objects.insert(object, updated_object);
            Ok(())
        } else {
            Err(rv.into())
        }
    })
}

ffi_entry_point! {
    pub fn C_FindObjectsInit(
        session_handle: CK_SESSION_HANDLE,
        templ: *mut CK_ATTRIBUTE,
        count: ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(
            2,
            "C_FindObjectsInit called with {:?}",
            (session_handle, templ, count)
        );
        if count > 0 && templ.is_null() {
            return CKR_ARGUMENTS_BAD.into();
        }
        map(find_objects_init(session_handle, templ, count))
    }
}

/// Refresh the token-object inventory for one slot, bypassing any
/// connection-scoped backend inventory cache.
///
/// This is intentionally separate from `C_FindObjectsInit`: ordinary object
/// searches remain cache-backed, while callers that require a live hardware
/// view can opt into the APDUs and any resulting CCID applet switch.
#[unsafe(no_mangle)]
pub extern "C" fn PKCS11RS_RefreshTokenObjects(slot_id: CK_SLOT_ID) -> CK_RV {
    log!(2, "PKCS11RS_RefreshTokenObjects called with {:?}", slot_id);
    map(refresh_token_objects(slot_id))
}

fn refresh_token_objects(slot_id: CK_SLOT_ID) -> Result<(), Error> {
    with_slot_context_mut(slot_id, |ctx| {
        ctx.get_present_slot(slot_id)?.refresh()?;
        ctx._get_slot_mut(slot_id)?.invalidate_token_objects();
        ctx.refresh_slot_token_objects(slot_id)
    })
}

pub(crate) fn find_objects_init(
    session_handle: CK_SESSION_HANDLE,
    templ: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> Result<(), Error> {
    // SAFETY: The caller keeps templ readable for its declared length until this operation
    // returns.
    let templ = unsafe { from_raw_parts(templ, count as usize) }?;
    let templ: Vec<(CK_ATTRIBUTE_TYPE, Vec<u8>)> = templ
        .iter()
        .map(|attribute| {
            Ok((
                attribute.type_,
                read_attribute_value(attribute).map_err(Error::from)?,
            ))
        })
        .collect::<Result<_, Error>>()?;
    with_session_context_mut(session_handle, |ctx| {
        let (slot_id, _, _) = ctx.session_details(session_handle)?;
        if ctx
            .get_session_context(session_handle)?
            .find_operation
            .is_some()
        {
            return Err(CKR_OPERATION_ACTIVE.into());
        }
        if ctx.get_slot(slot_id)?.refresh_token_objects_before_find() {
            ctx.get_slot(slot_id)?.refresh()?;
            ctx.refresh_slot_token_objects(slot_id)?;
        }
        ctx.insert_session_objects(slot_id, session_handle)?;
        for (attribute_type, value) in &templ {
            log!(
                2,
                "C_FindObjectsInit attribute type={} length={}",
                attribute_type,
                value.len()
            );
        }
        let mut objects = Vec::new();
        for (handle, object) in ctx.resolved_objects()? {
            if !object.is_visible_for_management(ctx.login_role(slot_id)) {
                continue;
            }
            let mut matches = true;
            for (attribute_type, expected) in &templ {
                if (ObjectAttributeReader {
                    ctx,
                    session_handle,
                    object_handle: handle,
                    object: &object,
                    attribute_type: *attribute_type,
                })
                .value()?
                .as_ref()
                .map(AsRef::as_ref)
                    != Some(expected.as_slice())
                {
                    matches = false;
                    break;
                }
            }
            if matches {
                objects.push(handle);
            }
        }
        objects.sort();
        ctx.get_session_context_mut(session_handle)?.find_operation =
            Some(FindOperation { objects, next: 0 });
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_FindObjects(
        session_handle: CK_SESSION_HANDLE,
        object: *mut CK_OBJECT_HANDLE,
        max_object_count: ::std::os::raw::c_ulong,
        object_count: *mut ::std::os::raw::c_ulong,
    ) -> CK_RV {
        log!(
            2,
            "C_FindObjects called with {:?}",
            (session_handle, object, max_object_count, object_count)
        );
        map(find_objects(
            session_handle,
            object,
            max_object_count,
            object_count,
        ))
    }
}

pub(crate) fn find_objects(
    session_handle: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE_PTR,
    max_object_count: CK_ULONG,
    object_count: CK_ULONG_PTR,
) -> Result<(), Error> {
    // SAFETY: The caller reserves distinct, exclusive storage for the
    // count and up to max_object_count handles for this call.
    let (object_count, output) = unsafe {
        (
            as_mut(object_count)?,
            _from_raw_parts_mut(object, max_object_count as usize)?,
        )
    };
    with_session_context_mut(session_handle, |ctx| {
        *object_count = 0;
        ctx.require_token_objects()?;
        let operation = ctx
            .get_session_context_mut(session_handle)?
            .find_operation
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;

        let remaining = &operation.objects[operation.next..];
        let returned = remaining.len().min(max_object_count as usize);
        output[..returned].copy_from_slice(&remaining[..returned]);
        operation.next += returned;
        *object_count = returned as CK_ULONG;
        log!(2, "C_FindObjects returning {:?}", &output[..returned]);
        Ok(())
    })
}

ffi_entry_point! {
    pub fn C_FindObjectsFinal(
        session_handle: CK_SESSION_HANDLE,
    ) -> CK_RV {
        log!(2, "C_FindObjectsFinal called with {:?}", session_handle);
        map(find_objects_final(session_handle))
    }
}

pub(crate) fn find_objects_final(session_handle: CK_SESSION_HANDLE) -> Result<(), Error> {
    with_session_context_mut(session_handle, |ctx| {
        ctx.get_session_context_mut(session_handle)?
            .find_operation
            .take()
            .map(|_| ())
            .ok_or(CKR_OPERATION_NOT_INITIALIZED.into())
    })
}

pub(crate) fn create_piv_object_in_slot<S: Slot + ?Sized>(
    backend: &mut S,
    ctx: &mut crate::context::SlotState,
    session_handle: CK_SESSION_HANDLE,
    templ: &[CK_ATTRIBUTE],
) -> Result<Option<CK_OBJECT_HANDLE>, Error> {
    let (slot_id, flags, logged_in) = ctx.session_details(backend, session_handle)?;
    let management_access = matches!(
        ctx.login_role(backend, slot_id),
        Some(LoginRole::User | LoginRole::So)
    );
    let class = template_attribute(templ, CKA_CLASS as _)
        .map(read_ulong_template_attribute)
        .transpose()?;
    let token = template_attribute(templ, CKA_TOKEN as _)
        .map(read_bool_template_attribute)
        .transpose()?
        .unwrap_or(false);
    let handle;
    if token
        && class.is_some_and(|class| {
            class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                || class == CKO_CERTIFICATE as CK_OBJECT_CLASS
                || class == CKO_DATA as CK_OBJECT_CLASS
        })
    {
        if !management_access {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        let import = piv_import_parameters(templ)?;
        match import {
            PivImport::Private {
                slot,
                key,
                pin_policy,
                touch_policy,
                object,
            } => {
                validate_new_object_access(&object, flags, management_access)?;
                let replaced = piv_key_object_handles_in_slot(backend, ctx, slot_id, slot)?;
                ctx._get_slot_mut(backend, slot_id)?
                    .piv_import_private_key(slot, &key, pin_policy, touch_policy)?;
                for (handle, _, _) in replaced {
                    ctx.remove_object_handle(handle);
                }
                ctx.refresh_slot_token_objects(backend, slot_id)?;
                handle = find_piv_key_handle_in_slot(
                    backend,
                    ctx,
                    slot_id,
                    slot,
                    CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                )?;
            }
            PivImport::Certificate {
                slot,
                certificate,
                object,
            } => {
                validate_new_object_access(&object, flags, logged_in)?;
                let replaced = ctx
                    .resolved_objects(backend)?
                    .into_iter()
                    .filter_map(|(handle, candidate)| {
                        (candidate.slot_id == Some(slot_id)
                            && candidate.class == CKO_CERTIFICATE as CK_OBJECT_CLASS
                            && candidate.id == [slot.cka_id()]
                            && candidate.token)
                            .then_some(handle)
                    })
                    .collect::<Vec<_>>();
                ctx._get_slot_mut(backend, slot_id)?
                    .piv_import_certificate(slot, &certificate)?;
                for handle in replaced {
                    ctx.remove_object_handle(handle);
                }
                ctx.refresh_slot_token_objects(backend, slot_id)?;
                handle = ctx
                    .resolved_objects(backend)?
                    .into_iter()
                    .find(|(_, object)| {
                        object.slot_id == Some(slot_id)
                            && object.class == CKO_CERTIFICATE as CK_OBJECT_CLASS
                            && object.id == [slot.cka_id()]
                    })
                    .map(|(handle, _)| handle)
                    .ok_or(CKR_DEVICE_ERROR)?;
            }
            PivImport::Data {
                object_id,
                value,
                object,
            } => {
                validate_new_object_access(&object, flags, logged_in)?;
                let replaced = ctx
                    .resolved_objects(backend)?
                    .into_iter()
                    .filter_map(|(handle, candidate)| {
                        (candidate.slot_id == Some(slot_id)
                            && matches!(
                                candidate.material,
                                KeyMaterial::PivData {
                                    object_id: candidate,
                                    ..
                                } if candidate == object_id
                            ))
                        .then_some(handle)
                    })
                    .collect::<Vec<_>>();
                ctx._get_slot_mut(backend, slot_id)?
                    .piv_write_data(object_id, &value)?;
                for handle in replaced {
                    ctx.remove_object_handle(handle);
                }
                ctx.refresh_slot_token_objects(backend, slot_id)?;
                handle = ctx
                    .resolved_objects(backend)?
                    .into_iter()
                    .find(|(_, object)| {
                        object.slot_id == Some(slot_id)
                            && matches!(
                                object.material,
                                KeyMaterial::PivData {
                                    object_id: candidate,
                                    ..
                                } if candidate == object_id
                            )
                    })
                    .map(|(handle, _)| handle)
                    .ok_or(CKR_DEVICE_ERROR)?;
            }
        }
        return Ok(Some(handle));
    }
    Ok(None)
}

pub(crate) fn create_openpgp_object_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session_handle: CK_SESSION_HANDLE,
    templ: &[CK_ATTRIBUTE],
) -> Result<Option<CK_OBJECT_HANDLE>, Error> {
    let (slot_id, flags, _) = ctx.session_details(slot, session_handle)?;
    let management_access = ctx.login_role(slot, slot_id).is_some();
    let class = template_attribute(templ, CKA_CLASS as _)
        .map(read_ulong_template_attribute)
        .transpose()?;
    let token = template_attribute(templ, CKA_TOKEN as _)
        .map(read_bool_template_attribute)
        .transpose()?
        .unwrap_or(false);
    let handle;
    if token && class == Some(CKO_PRIVATE_KEY as CK_OBJECT_CLASS) {
        let import = openpgp_private_import(templ)?;
        validate_new_object_access(&import.object, flags, management_access)?;
        ctx._get_slot_mut(slot, slot_id)?
            .openpgp_import_private_key(import.key_ref, import.algorithm, &import.material)?;
        if import.touch_policy != 0 {
            ctx._get_slot_mut(slot, slot_id)?
                .openpgp_set_touch_policy(import.key_ref, import.touch_policy)?;
        }
        ctx.refresh_slot_token_objects(slot, slot_id)?;
        handle = find_openpgp_key_handle_in_slot(
            slot,
            ctx,
            slot_id,
            import.key_ref,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        )?;
        return Ok(Some(handle));
    }
    Ok(None)
}

pub(crate) fn create_preview_sign_object_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session: CK_SESSION_HANDLE,
    templ: &[CK_ATTRIBUTE],
) -> Result<Option<CK_OBJECT_HANDLE>, Error> {
    let (_, flags, logged_in) = ctx.session_details(slot, session)?;
    let Some(imported) = preview_sign_import_object(templ)? else {
        return Ok(None);
    };
    validate_new_object_access(&imported, flags, logged_in)?;
    ctx.store_backed_object(slot, session, imported).map(Some)
}

pub(crate) fn store_yubihsm_data_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session: CK_SESSION_HANDLE,
    object: TokenObject,
    id_supplied: bool,
) -> Result<CK_OBJECT_HANDLE, Error> {
    let (slot_id, _, _) = ctx.session_details(slot, session)?;

    // Native opaque objects are public PKCS #11 objects. Their access is
    // controlled by the HSM authentication key's domains and capabilities.
    if object.private {
        return Err(CKR_TEMPLATE_INCONSISTENT.into());
    }
    if let KeyMaterial::Data {
        application,
        object_id,
        ..
    } = &object.material
        && ((!application.is_empty() && application != b"Opaque object") || !object_id.is_empty())
    {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
    }
    import_yubihsm_token_object_with_id_in_slot(slot, ctx, session, slot_id, &object, id_supplied)
}

pub(crate) fn store_common_data_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session: CK_SESSION_HANDLE,
    object: TokenObject,
) -> Result<CK_OBJECT_HANDLE, Error> {
    let (slot_id, _, _) = ctx.session_details(slot, session)?;
    if object.private {
        return persist_software_private_object_in_slot(slot, ctx, slot_id, &object);
    }
    ctx.store_backed_object(slot, session, object)
}

pub(crate) fn store_common_token_key_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session: CK_SESSION_HANDLE,
    object: TokenObject,
) -> Result<CK_OBJECT_HANDLE, Error> {
    let (slot_id, _, _) = ctx.session_details(slot, session)?;
    if crate::backed_object::supports_backed_object(&object) {
        return ctx.store_backed_object(slot, session, object);
    }
    persist_software_private_object_in_slot(slot, ctx, slot_id, &object)
}

pub(crate) fn store_yubihsm_token_key_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session: CK_SESSION_HANDLE,
    object: TokenObject,
    id_supplied: bool,
) -> Result<CK_OBJECT_HANDLE, Error> {
    let (slot_id, _, _) = ctx.session_details(slot, session)?;
    let public_wrap = object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
        && object.key_type == CKK_RSA as CK_KEY_TYPE
        && object.wrap;
    if crate::backed_object::supports_backed_object(&object) && !public_wrap {
        return ctx.store_backed_object(slot, session, object);
    }
    import_yubihsm_token_object_with_id_in_slot(slot, ctx, session, slot_id, &object, id_supplied)
}

pub(crate) fn import_yubihsm_token_object_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session_handle: CK_SESSION_HANDLE,
    slot_id: CK_SLOT_ID,
    object: &TokenObject,
) -> Result<CK_OBJECT_HANDLE, Error> {
    import_yubihsm_token_object_with_id_in_slot(
        slot,
        ctx,
        session_handle,
        slot_id,
        object,
        !object.id.is_empty(),
    )
}

pub(super) fn import_yubihsm_token_object_with_id_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    session_handle: CK_SESSION_HANDLE,
    slot_id: CK_SLOT_ID,
    object: &TokenObject,
    id_supplied: bool,
) -> Result<CK_OBJECT_HANDLE, Error> {
    let hardware_object = yubihsm_hardware_import_object(object)?;
    let (command, expected_class, expected_object_type) = yubihsm_import_command(&hardware_object)?;
    let response = ctx
        ._get_session(slot, session_handle)?
        .1
        .yubihsm_command(&command)?;
    let id = parse_yubihsm_object_id(&response)?;
    debug_assert_eq!(object.class, expected_class);
    publish_yubihsm_created_object(
        slot,
        ctx,
        slot_id,
        id,
        expected_object_type,
        Some((object, id_supplied)),
    )
    .map(|(handle, _)| handle)
}

pub(crate) fn persist_software_private_object_in_slot<S: Slot + ?Sized>(
    slot: &mut S,
    ctx: &mut crate::context::SlotState,
    slot_id: CK_SLOT_ID,
    object: &TokenObject,
) -> Result<CK_OBJECT_HANDLE, Error> {
    let stored = ctx
        ._get_slot_mut(slot, slot_id)?
        .store_software_private_object(slot_id, object)?;
    let unique_id = stored.unique_id.clone();
    if let Err(error) = ctx.refresh_slot_token_objects(slot, slot_id) {
        let _ = ctx
            ._get_slot_mut(slot, slot_id)?
            .destroy_software_private_object(&unique_id);
        return Err(error);
    }
    let handle = ctx
        .resolved_objects(slot)?
        .into_iter()
        .find_map(|(handle, object)| (object.unique_id == unique_id).then_some(handle));
    let Some(handle) = handle else {
        let _ = ctx
            ._get_slot_mut(slot, slot_id)?
            .destroy_software_private_object(&unique_id);
        let _ = ctx.refresh_slot_token_objects(slot, slot_id);
        return Err(CKR_DEVICE_ERROR.into());
    };
    Ok(handle)
}

pub(super) fn piv_key_object_handles_in_slot<S: Slot + ?Sized>(
    slot: &S,
    ctx: &crate::context::SlotState,
    slot_id: CK_SLOT_ID,
    piv_slot: piv::Slot,
) -> Result<Vec<(CK_OBJECT_HANDLE, CK_OBJECT_CLASS, bool)>, Error> {
    Ok(ctx
        .resolved_objects(slot)?
        .into_iter()
        .filter_map(|(handle, candidate)| {
            let key_object = candidate.slot_id == Some(slot_id)
                && candidate.id == [piv_slot.cka_id()]
                && matches!(
                    candidate.class,
                    x if x == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                        || x == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                );
            let attestation = candidate.slot_id == Some(slot_id)
                && matches!(
                    candidate.material,
                    KeyMaterial::PivAttestation { slot, .. } if slot == piv_slot
                );
            (key_object || attestation).then_some((handle, candidate.class, candidate.token))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(type_: CK_ATTRIBUTE_TYPE, value: &mut [u8]) -> CK_ATTRIBUTE {
        CK_ATTRIBUTE {
            type_,
            pValue: value.as_mut_ptr().cast(),
            ulValueLen: value.len() as CK_ULONG,
        }
    }

    fn imported_data_object_id(template: &[CK_ATTRIBUTE]) -> Result<u32, Error> {
        match piv_data_import(template)? {
            PivImport::Data { object_id, .. } => Ok(object_id),
            _ => unreachable!(),
        }
    }

    #[test]
    fn piv_data_templates_resolve_equivalent_ykcs11_identifiers() {
        let mut value = [1];
        let mut cka_id = [27];
        let mut oid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x07, 0x02, 0x30, 0x00];
        let mut tag = [0x5f, 0xc1, 0x02];
        let value_attribute = attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut value);
        let id_attribute = attribute(CKA_ID as CK_ATTRIBUTE_TYPE, &mut cka_id);
        let oid_attribute = attribute(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE, &mut oid);
        let tag_attribute = attribute(CKA_PKCS11RS_PIV_OBJECT_TAG, &mut tag);

        for identifiers in [
            vec![id_attribute],
            vec![oid_attribute],
            vec![tag_attribute],
            vec![id_attribute, oid_attribute, tag_attribute],
        ] {
            let mut template = vec![value_attribute];
            template.extend(identifiers);
            assert_eq!(imported_data_object_id(&template).unwrap(), 0x5f_c102);
        }
    }

    #[test]
    fn piv_data_templates_reject_mismatched_standard_identifiers() {
        let mut value = [1];
        let mut cka_id = [27];
        let mut ccc_oid = [
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x07, 0x01, 0x81, 0x5b, 0x00,
        ];
        let template = [
            attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut value),
            attribute(CKA_ID as CK_ATTRIBUTE_TYPE, &mut cka_id),
            attribute(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE, &mut ccc_oid),
        ];
        let error = imported_data_object_id(&template).unwrap_err();
        assert_eq!(CK_RV::from(error), CKR_TEMPLATE_INCONSISTENT as CK_RV);
    }

    #[test]
    fn piv_post_quantum_private_import_uses_seed_and_parameter_set() {
        for (key_type, parameter, length, algorithm) in [
            (
                CKK_ML_DSA as CK_KEY_TYPE,
                1 as CK_ULONG,
                32,
                piv::Algorithm::MlDsa44,
            ),
            (
                CKK_ML_KEM as CK_KEY_TYPE,
                2 as CK_ULONG,
                64,
                piv::Algorithm::MlKem768,
            ),
        ] {
            let mut class = (CKO_PRIVATE_KEY as CK_ULONG).to_ne_bytes();
            let mut key_type = key_type.to_ne_bytes();
            let mut parameter = parameter.to_ne_bytes();
            let mut seed = vec![0x42; length];
            let mut token = [CK_TRUE as CK_BBOOL];
            let mut id = [piv::Slot::Signature.cka_id()];
            let template = [
                attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
                attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
                attribute(CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE, &mut parameter),
                attribute(CKA_SEED as CK_ATTRIBUTE_TYPE, &mut seed),
                attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
                attribute(CKA_ID as CK_ATTRIBUTE_TYPE, &mut id),
            ];
            let PivImport::Private { key, .. } = piv_private_import(&template).unwrap() else {
                unreachable!();
            };
            assert_eq!(key.algorithm, algorithm);
            assert_eq!(key.components[0].0, if length == 32 { 0x09 } else { 0x0a });
            assert_eq!(key.components[0].1.len(), length);
        }
    }

    #[test]
    fn arbitrary_piv_data_tags_do_not_gain_standard_identifiers() {
        let mut value = [1];
        let mut tag = [0x5f, 0xff, 0x10];
        let template = [
            attribute(CKA_VALUE as CK_ATTRIBUTE_TYPE, &mut value),
            attribute(CKA_PKCS11RS_PIV_OBJECT_TAG, &mut tag),
        ];
        let object = match piv_data_import(&template).unwrap() {
            PivImport::Data { object, .. } => object,
            _ => unreachable!(),
        };
        assert_eq!(object.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE), None);
        assert_eq!(
            object.attribute_value(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE),
            None
        );
        assert_eq!(
            object.attribute_value(CKA_PKCS11RS_PIV_OBJECT_TAG),
            Some(tag.to_vec())
        );
    }
}
