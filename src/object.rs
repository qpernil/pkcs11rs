use crate::key_metadata::{
    AttributeKind, KeyAttributeValue, KeyAttributes, KeyMetadataError, attribute_kind,
    cryptoki_ulong_to_u64,
};
use crate::piv;
use crate::pkcs11::*;
use crate::slh_dsa_mechanisms::parameter_set_id;
use crate::{
    CKA_PKCS11RS_FIDO_RP_ID, CKA_PKCS11RS_PIV_OBJECT_TAG, CKA_PKCS11RS_PREVIEW_SIGN_DERIVED_KEY,
    CKA_PKCS11RS_PREVIEW_SIGN_REGISTRATION, CKA_PKCS11RS_URI, CKA_YUBICO_HSMAUTH_RETRIES,
    CKA_YUBICO_HSMAUTH_TOUCH_REQUIRED, CKA_YUBICO_PIN_POLICY, CKA_YUBICO_TOUCH_POLICY,
    CKK_PKCS11RS_MLKEM768_P256, CKK_PKCS11RS_MLKEM768_X25519, CKK_PKCS11RS_MLKEM1024_P384,
    CompositeMlDsaConstruction, Connector, Error, HsmAuthAlgorithm, LoginRole, MessageDigest,
    OpenPgpAlgorithm, OpenPgpClient, OpenPgpKeyRef, PivClient, YUBIHSM_ALGO_ML_DSA_44,
    YUBIHSM_ALGO_ML_KEM_512, YUBIHSM_OPAQUE, YUBIHSM_PUBLIC_KEY, YUBIHSM_WRAP_KEY_PUBLIC,
    YubiHsmCommand, YubiHsmSessionState, composite_ml_dsa_key_type, der_octet_string,
    edwards_curve_from_parameters, edwards_curve_parameters, hash, is_yubihsm_ec,
    is_yubihsm_edwards, is_yubihsm_montgomery, is_yubihsm_rsa, montgomery_curve_from_parameters,
    montgomery_curve_parameters, openpgp_signature_requires_context_specific_login,
    piv_algorithm_from_certificate, piv_effective_pin_policy, piv_public_key_from_certificate,
    send_yubihsm_secure_command, yubihsm_capabilities_to_attributes, yubihsm_capability,
    yubihsm_ec_parameters,
};
use crate::{SlhDsaParameterSet, SlhDsaPrivateKey};
use rsa::{PublicKey as RsaPublicKey, traits::PublicKeyParts};
#[cfg(test)]
use software_key_core::software_signing::SignatureScheme;
use software_key_core::{
    hybrid_kem::HybridKemConstruction,
    post_quantum::{
        MlDsaParameterSet, MlKemParameterSet, MlKemPrivateKey,
        ml_dsa_public_key_info as shared_ml_dsa_public_key_info,
        ml_kem_public_key_info as shared_ml_kem_public_key_info,
    },
    software_signing::{KeyKind, SoftwarePublicKey as SharedPublicKey, SoftwareSigningKey},
};
use std::{
    cell::{Ref, RefCell},
    rc::Rc,
    slice,
};
use zeroize::Zeroizing;

/// Object identity is independent of mutable attributes and storage addresses.
pub(crate) fn new_object_id() -> Result<String, Error> {
    use std::fmt::Write;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
    let mut id = String::from("pkcs11rs-object-");
    for byte in random {
        let _ = write!(id, "{byte:02x}");
    }
    Ok(id)
}

pub(crate) fn native_object_fingerprint(value: &[u8]) -> Result<String, Error> {
    let digest = hash(MessageDigest::sha256(), value)?;
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

// One mapping for policy flags shared by public metadata and encrypted storage.
macro_rules! key_policy_flags {
    ($($field:ident => $attribute:ident),+ $(,)?) => {
        #[derive(Clone, Debug, Default, Eq, PartialEq)]
        pub(crate) struct KeyPolicyFlags { $(pub(crate) $field: bool,)+ }

        impl KeyPolicyFlags {
            pub(crate) fn from_object(object: &TokenObject) -> Self {
                Self { $($field: object.$field,)+ }
            }
            pub(crate) fn attributes(&self) -> impl Iterator<Item = (CK_ATTRIBUTE_TYPE, bool)> {
                [$(($attribute as CK_ATTRIBUTE_TYPE, self.$field),)+].into_iter()
            }
        }
    };
}

key_policy_flags! {
    private => CKA_PRIVATE,
    encrypt => CKA_ENCRYPT,
    decrypt => CKA_DECRYPT,
    sign => CKA_SIGN,
    verify => CKA_VERIFY,
    derive => CKA_DERIVE,
    wrap => CKA_WRAP,
    unwrap => CKA_UNWRAP,
    encapsulate => CKA_ENCAPSULATE,
    decapsulate => CKA_DECAPSULATE,
    sensitive => CKA_SENSITIVE,
    extractable => CKA_EXTRACTABLE,
    always_sensitive => CKA_ALWAYS_SENSITIVE,
    never_extractable => CKA_NEVER_EXTRACTABLE,
    local => CKA_LOCAL,
    wrap_with_trusted => CKA_WRAP_WITH_TRUSTED,
}

impl KeyPolicyFlags {
    /// Conservative defaults for missing persisted flags, distinct from create templates.
    pub(crate) const STORED_DEFAULTS: [(CK_ATTRIBUTE_TYPE, &'static str, bool); 16] = [
        (CKA_PRIVATE as _, "CKA_PRIVATE", true),
        (CKA_ENCRYPT as _, "CKA_ENCRYPT", false),
        (CKA_DECRYPT as _, "CKA_DECRYPT", false),
        (CKA_SIGN as _, "CKA_SIGN", false),
        (CKA_VERIFY as _, "CKA_VERIFY", false),
        (CKA_DERIVE as _, "CKA_DERIVE", false),
        (CKA_WRAP as _, "CKA_WRAP", false),
        (CKA_UNWRAP as _, "CKA_UNWRAP", false),
        (CKA_ENCAPSULATE as _, "CKA_ENCAPSULATE", false),
        (CKA_DECAPSULATE as _, "CKA_DECAPSULATE", false),
        (CKA_SENSITIVE as _, "CKA_SENSITIVE", true),
        (CKA_EXTRACTABLE as _, "CKA_EXTRACTABLE", false),
        (CKA_ALWAYS_SENSITIVE as _, "CKA_ALWAYS_SENSITIVE", false),
        (CKA_NEVER_EXTRACTABLE as _, "CKA_NEVER_EXTRACTABLE", false),
        (CKA_LOCAL as _, "CKA_LOCAL", false),
        (CKA_WRAP_WITH_TRUSTED as _, "CKA_WRAP_WITH_TRUSTED", true),
    ];

    pub(crate) fn stored_default(
        attribute: CK_ATTRIBUTE_TYPE,
        class: CK_OBJECT_CLASS,
    ) -> Option<bool> {
        if attribute == CKA_WRAP_WITH_TRUSTED as CK_ATTRIBUTE_TYPE
            && class != CKO_PRIVATE_KEY as CK_OBJECT_CLASS
            && class != CKO_SECRET_KEY as CK_OBJECT_CLASS
        {
            return Some(false); // Not applicable to public keys.
        }
        Self::STORED_DEFAULTS
            .iter()
            .find(|(kind, _, _)| *kind == attribute)
            .map(|(_, _, value)| *value)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct KeyPolicyTemplates {
    pub(crate) wrap: Option<KeyAttributes>,
    pub(crate) unwrap: Option<KeyAttributes>,
    pub(crate) derive: Option<KeyAttributes>,
}

#[derive(Debug, Clone)]
pub(crate) struct TokenObject {
    pub(crate) slot_id: Option<CK_SLOT_ID>,
    pub(crate) unique_id: String,
    pub(crate) class: CK_OBJECT_CLASS,
    pub(crate) key_type: CK_KEY_TYPE,
    pub(crate) label: String,
    pub(crate) id: Vec<u8>,
    pub(crate) token: bool,
    pub(crate) private: bool,
    pub(crate) encrypt: bool,
    pub(crate) decrypt: bool,
    pub(crate) sign: bool,
    pub(crate) verify: bool,
    pub(crate) derive: bool,
    pub(crate) wrap: bool,
    pub(crate) unwrap: bool,
    pub(crate) encapsulate: bool,
    pub(crate) decapsulate: bool,
    pub(crate) sensitive: bool,
    pub(crate) extractable: bool,
    pub(crate) always_sensitive: bool,
    pub(crate) never_extractable: bool,
    pub(crate) local: bool,
    pub(crate) key_gen_mechanism: Option<CK_MECHANISM_TYPE>,
    pub(crate) allowed_mechanisms: Option<Vec<CK_MECHANISM_TYPE>>,
    pub(crate) wrap_with_trusted: bool,
    pub(crate) policy_templates: KeyPolicyTemplates,
    pub(crate) creator_session: Option<CK_SESSION_HANDLE>,
    pub(crate) public_key: Option<PublicKeyMaterial>,
    pub(crate) rp_id: Option<String>,
    pub(crate) material: KeyMaterial,
}

#[derive(Clone, Debug)]
pub(crate) enum PublicKeyMaterial {
    Rsa(RsaPublicKey),
    Ec {
        parameters: Vec<u8>,
        public_key: Vec<u8>,
    },
    MlDsa {
        parameter_set: CK_ML_DSA_PARAMETER_SET_TYPE,
        public_key: Vec<u8>,
    },
    SlhDsa {
        parameter_set: SlhDsaParameterSet,
        public_key: Vec<u8>,
    },
    MlKem {
        parameter_set: CK_ML_KEM_PARAMETER_SET_TYPE,
        public_key: Vec<u8>,
    },
    CompositeMlDsa {
        construction: CompositeMlDsaConstruction,
        public_key: Vec<u8>,
    },
    HybridKem {
        construction: HybridKemConstruction,
        public_key: Vec<u8>,
    },
}

#[derive(Clone)]
pub(crate) enum SoftwarePrivateKeyMaterial {
    Signing(SoftwareSigningKey),
    Montgomery(crate::SoftwareMontgomeryKey),
    MlKem(MlKemPrivateKey),
    HybridKem(crate::HybridKemPrivateKey),
    CompositeMlDsa(crate::CompositeMlDsaPrivateKey),
    SlhDsa(SlhDsaPrivateKey),
}

impl std::fmt::Debug for SoftwarePrivateKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoftwarePrivateKeyMaterial")
            .field("key_type", &self.key_type())
            .finish_non_exhaustive()
    }
}

pub(crate) trait SoftwarePrivateKeyMaterialExt {
    fn weierstrass_curve(&self) -> Option<crate::EcCurve>;
    fn key_type(&self) -> CK_KEY_TYPE;
    fn public_key(&self) -> Result<PublicKeyMaterial, Error>;
    fn private_value(&self) -> Option<Vec<u8>>;
    fn ml_dsa_seed(&self) -> Option<Vec<u8>>;
    fn ml_kem_seed(&self) -> Option<Vec<u8>>;
    fn hybrid_kem_seed(&self) -> Option<Vec<u8>>;
}

impl SoftwarePrivateKeyMaterialExt for SoftwarePrivateKeyMaterial {
    fn weierstrass_curve(&self) -> Option<crate::EcCurve> {
        let Self::Signing(key) = self else {
            return None;
        };
        match key.key_kind() {
            KeyKind::Ec(curve) => Some(curve),
            KeyKind::Edwards(_) | KeyKind::Rsa { .. } | KeyKind::MlDsa(_) => None,
        }
    }

    fn key_type(&self) -> CK_KEY_TYPE {
        match self {
            Self::Signing(key) => match key.key_kind() {
                KeyKind::Ec(_) => CKK_EC as CK_KEY_TYPE,
                KeyKind::Edwards(_) => CKK_EC_EDWARDS as CK_KEY_TYPE,
                KeyKind::Rsa { .. } => CKK_RSA as CK_KEY_TYPE,
                KeyKind::MlDsa(_) => CKK_ML_DSA as CK_KEY_TYPE,
            },
            Self::Montgomery(_) => CKK_EC_MONTGOMERY as CK_KEY_TYPE,
            Self::MlKem(_) => CKK_ML_KEM as CK_KEY_TYPE,
            Self::SlhDsa(_) => CKK_SLH_DSA as CK_KEY_TYPE,
            Self::HybridKem(key) => hybrid_kem_key_type(key.construction()),
            Self::CompositeMlDsa(key) => composite_ml_dsa_key_type(key.construction()),
        }
    }

    fn public_key(&self) -> Result<PublicKeyMaterial, Error> {
        match self {
            Self::Signing(key) => match key.public_key() {
                SharedPublicKey::Ec {
                    curve,
                    uncompressed,
                } => Ok(PublicKeyMaterial::Ec {
                    parameters: crate::ec_curve_parameters(curve).to_vec(),
                    public_key: uncompressed
                        .strip_prefix(&[0x04])
                        .ok_or(CKR_DATA_INVALID)?
                        .to_vec(),
                }),
                SharedPublicKey::Edwards { curve, public_key } => Ok(PublicKeyMaterial::Ec {
                    parameters: crate::edwards_curve_parameters(curve).to_vec(),
                    public_key,
                }),
                SharedPublicKey::MlDsa {
                    parameter_set,
                    public_key,
                } => Ok(PublicKeyMaterial::MlDsa {
                    parameter_set: local_ml_dsa_parameter_set(parameter_set),
                    public_key,
                }),
                SharedPublicKey::Rsa { modulus, exponent } => Ok(PublicKeyMaterial::Rsa(
                    RsaPublicKey::new(
                        rsa::BoxedUint::from_be_slice_vartime(&modulus),
                        rsa::BoxedUint::from_be_slice_vartime(&exponent),
                    )
                    .map_err(|_| Error::from(CKR_DATA_INVALID))?,
                )),
            },
            Self::Montgomery(key) => Ok(PublicKeyMaterial::Ec {
                parameters: crate::montgomery_curve_parameters(key.curve()).to_vec(),
                public_key: key.public_key(),
            }),
            Self::SlhDsa(key) => Ok(PublicKeyMaterial::SlhDsa {
                parameter_set: key.parameter_set(),
                public_key: key.public_key().to_vec(),
            }),
            Self::MlKem(key) => Ok(PublicKeyMaterial::MlKem {
                parameter_set: local_ml_kem_parameter_set(key.parameter_set()),
                public_key: key.public_key(),
            }),
            Self::CompositeMlDsa(key) => Ok(PublicKeyMaterial::CompositeMlDsa {
                construction: key.construction(),
                public_key: key.public_key(),
            }),
            Self::HybridKem(key) => Ok(PublicKeyMaterial::HybridKem {
                construction: key.construction(),
                public_key: key.public_key().map_err(|_| CKR_DATA_INVALID)?,
            }),
        }
    }

    fn private_value(&self) -> Option<Vec<u8>> {
        match self {
            Self::Signing(key) => key.private_value().map(|value| value.to_vec()),
            Self::Montgomery(key) => Some(key.serialized().to_vec()),
            Self::MlKem(key) => Some(key.expanded_private_key().to_vec()),
            Self::SlhDsa(key) => Some(key.serialized().to_vec()),
            Self::CompositeMlDsa(key) => key.serialized().ok().map(|value| value.to_vec()),
            Self::HybridKem(key) => Some(key.seed().to_vec()),
        }
    }

    fn ml_dsa_seed(&self) -> Option<Vec<u8>> {
        match self {
            Self::Signing(SoftwareSigningKey::MlDsa(key)) => key.seed().map(|seed| seed.to_vec()),
            _ => None,
        }
    }

    fn ml_kem_seed(&self) -> Option<Vec<u8>> {
        match self {
            Self::MlKem(key) => key.seed().map(|seed| seed.to_vec()),
            _ => None,
        }
    }

    fn hybrid_kem_seed(&self) -> Option<Vec<u8>> {
        match self {
            Self::HybridKem(key) => Some(key.seed().to_vec()),
            _ => None,
        }
    }
}

pub(crate) fn hybrid_kem_key_type(construction: HybridKemConstruction) -> CK_KEY_TYPE {
    match construction {
        HybridKemConstruction::MlKem768P256 => CKK_PKCS11RS_MLKEM768_P256,
        HybridKemConstruction::MlKem768X25519 => CKK_PKCS11RS_MLKEM768_X25519,
        HybridKemConstruction::MlKem1024P384 => CKK_PKCS11RS_MLKEM1024_P384,
    }
}

fn local_ml_dsa_parameter_set(parameter_set: MlDsaParameterSet) -> CK_ML_DSA_PARAMETER_SET_TYPE {
    match parameter_set {
        MlDsaParameterSet::MlDsa44 => CKP_ML_DSA_44 as CK_ML_DSA_PARAMETER_SET_TYPE,
        MlDsaParameterSet::MlDsa65 => CKP_ML_DSA_65 as CK_ML_DSA_PARAMETER_SET_TYPE,
        MlDsaParameterSet::MlDsa87 => CKP_ML_DSA_87 as CK_ML_DSA_PARAMETER_SET_TYPE,
    }
}

fn local_ml_kem_parameter_set(parameter_set: MlKemParameterSet) -> CK_ML_KEM_PARAMETER_SET_TYPE {
    match parameter_set {
        MlKemParameterSet::MlKem512 => CKP_ML_KEM_512 as CK_ML_KEM_PARAMETER_SET_TYPE,
        MlKemParameterSet::MlKem768 => CKP_ML_KEM_768 as CK_ML_KEM_PARAMETER_SET_TYPE,
        MlKemParameterSet::MlKem1024 => CKP_ML_KEM_1024 as CK_ML_KEM_PARAMETER_SET_TYPE,
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) enum LazyCache<T> {
    #[default]
    Unattempted,
    Missing,
    Value(T),
}

impl<T> LazyCache<T> {
    pub(crate) fn is_unattempted(&self) -> bool {
        matches!(self, Self::Unattempted)
    }

    pub(crate) fn value(&self) -> Option<&T> {
        match self {
            Self::Value(value) => Some(value),
            Self::Unattempted | Self::Missing => None,
        }
    }
}

pub(crate) type SharedLazyBytes = Rc<RefCell<LazyCache<Vec<u8>>>>;

/// An attribute can borrow resident or cached bytes, or own a derived encoding.
pub(crate) enum AttributeValue<'a> {
    Borrowed(&'a [u8]),
    Cached(Ref<'a, [u8]>),
    Owned(Vec<u8>),
}

impl AsRef<[u8]> for AttributeValue<'_> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Borrowed(value) => value,
            Self::Cached(value) => value,
            Self::Owned(value) => value,
        }
    }
}

impl AttributeValue<'_> {
    pub(crate) fn into_owned(self) -> Vec<u8> {
        match self {
            Self::Owned(value) => value,
            value => value.as_ref().to_vec(),
        }
    }
}

fn lazy_bytes(
    cache: &RefCell<LazyCache<Vec<u8>>>,
    load: impl FnOnce() -> Option<Vec<u8>>,
) -> Ref<'_, LazyCache<Vec<u8>>> {
    if cache.borrow().is_unattempted() {
        *cache.borrow_mut() = load().map_or(LazyCache::Missing, LazyCache::Value);
    }
    cache.borrow()
}

#[derive(Clone)]
#[cfg_attr(not(any(test, feature = "abi-tests")), allow(dead_code))]
pub(crate) enum KeyMaterial {
    None,
    Profile {
        profile_id: CK_PROFILE_ID,
    },
    Data {
        application: Vec<u8>,
        object_id: Vec<u8>,
        value: Zeroizing<Vec<u8>>,
    },
    Certificate {
        value: Zeroizing<Vec<u8>>,
    },
    Public(PublicKeyMaterial),
    SoftwarePrivate(SoftwarePrivateKeyMaterial),
    PlatformPrivate(std::sync::Arc<dyn crate::platform_crypto::EcdhCredential>),
    PivPrivate {
        slot: piv::Slot,
        algorithm: piv::Algorithm,
        pin_policy: u8,
        touch_policy: u8,
    },
    OpenPgpPrivate {
        key_ref: OpenPgpKeyRef,
        algorithm: OpenPgpAlgorithm,
        pin_policy: u8,
        touch_policy: u8,
    },
    PivCertificate {
        algorithm: piv::Algorithm,
        value: Vec<u8>,
        attestation: bool,
    },
    PivData {
        object_id: u32,
        value: Vec<u8>,
    },
    PivAttestation {
        connector: Rc<dyn Connector>,
        slot: piv::Slot,
        algorithm: piv::Algorithm,
        cache: SharedLazyBytes,
    },
    OpenPgpCertificate {
        value: Vec<u8>,
    },
    OpenPgpData {
        tag: u16,
        connector: Rc<dyn Connector>,
        cache: SharedLazyBytes,
    },
    IssuerSecurityDomainData {
        value: Vec<u8>,
        application: String,
        object_id: Vec<u8>,
    },
    IssuerSecurityDomainCertificate {
        value: Vec<u8>,
    },
    FidoCredential {
        rp_id_hash: [u8; 32],
        response_cbor: Vec<u8>,
    },
    FidoResidentPrivate {
        credential_id: Vec<u8>,
    },
    PreviewSignRegistration {
        registration: crate::preview_sign::PreviewSignRegistration,
        // Only the generating handle owns CTAP deleteCredential authority.
        // Import and persistent restoration never inherit this flag.
        owns_credential: bool,
    },
    PreviewSignDerived {
        registration: crate::preview_sign::PreviewSignRegistration,
        derived: crate::preview_sign::PreviewSignDerivedKeyRecord,
    },
    OathCredential(crate::oath::Credential),
    HsmAuthCredential {
        algorithm: HsmAuthAlgorithm,
        retries: u8,
        touch_required: bool,
    },
    YubiHsm {
        id: u16,
        object_type: u8,
        algorithm: u8,
        length: usize,
        #[allow(dead_code)]
        domains: u16,
        capabilities: [u8; 8],
        #[allow(dead_code)]
        delegated_capabilities: [u8; 8],
        public_key: Vec<u8>,
        value: Rc<RefCell<Option<Vec<u8>>>>,
    },
    /// A volatile object owned by the current native YubiHSM secure session.
    /// The PKCS #11 object carries policy; only this opaque handle crosses the
    /// module/device boundary until an explicitly readable value is requested.
    YubiHsmSessionObject {
        handle: u64,
        length: usize,
    },
    YubiHsmAttestation {
        connector: Rc<dyn Connector>,
        session: Rc<RefCell<YubiHsmSessionState>>,
        id: u16,
        algorithm: u8,
        cache: SharedLazyBytes,
    },
    #[allow(dead_code)]
    SoftwareSecret(Zeroizing<Vec<u8>>),
    Secret(Zeroizing<Vec<u8>>),
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => fmt.write_str("None"),
            Self::OathCredential(credential) => credential.fmt(fmt),
            Self::Profile { profile_id } => fmt
                .debug_struct("Profile")
                .field("profile_id", profile_id)
                .finish(),
            Self::Public(key) => fmt.debug_tuple("Public").field(key).finish(),
            Self::PlatformPrivate(_) => fmt.write_str("PlatformPrivate([PROTECTED])"),
            Self::SoftwarePrivate(key) => fmt.debug_tuple("SoftwarePrivate").field(key).finish(),
            Self::PivPrivate {
                slot,
                algorithm,
                touch_policy,
                ..
            } => fmt
                .debug_struct("PivPrivate")
                .field("slot", slot)
                .field("algorithm", algorithm)
                .field("touch_policy", touch_policy)
                .finish(),
            Self::OpenPgpPrivate {
                key_ref,
                algorithm,
                pin_policy,
                ..
            } => fmt
                .debug_struct("OpenPgpPrivate")
                .field("key_ref", key_ref)
                .field("algorithm", algorithm)
                .field("pin_policy", pin_policy)
                .finish(),
            Self::YubiHsm {
                id,
                object_type,
                algorithm,
                length,
                ..
            } => fmt
                .debug_struct("YubiHsm")
                .field("id", id)
                .field("object_type", object_type)
                .field("algorithm", algorithm)
                .field("length", length)
                .finish(),
            Self::YubiHsmSessionObject { handle, length } => fmt
                .debug_struct("YubiHsmSessionObject")
                .field("handle", handle)
                .field("length", length)
                .finish(),
            Self::YubiHsmAttestation {
                id,
                algorithm,
                cache,
                ..
            } => fmt
                .debug_struct("YubiHsmAttestation")
                .field("id", id)
                .field("algorithm", algorithm)
                .field("cached", &cache.borrow().value().is_some())
                .finish(),
            Self::SoftwareSecret(key) => {
                fmt.debug_tuple("SoftwareSecret").field(&key.len()).finish()
            }
            Self::Certificate { value, .. } => fmt
                .debug_struct("Certificate")
                .field("length", &value.len())
                .finish(),
            Self::Data {
                application,
                object_id,
                value,
                ..
            } => fmt
                .debug_struct("Data")
                .field("application_length", &application.len())
                .field("object_id_length", &object_id.len())
                .field("value_length", &value.len())
                .finish(),
            Self::Secret(key) => fmt.debug_tuple("Secret").field(&key.len()).finish(),
            Self::PivCertificate {
                value,
                algorithm,
                attestation,
            } => fmt
                .debug_struct("PivCertificate")
                .field("algorithm", algorithm)
                .field("attestation", attestation)
                .field("size", &value.len())
                .finish(),
            Self::PivAttestation {
                slot,
                algorithm,
                cache,
                ..
            } => fmt
                .debug_struct("PivAttestation")
                .field("slot", slot)
                .field("algorithm", algorithm)
                .field("cached", &cache.borrow().value().is_some())
                .finish(),
            Self::PivData { object_id, value } => fmt
                .debug_struct("PivData")
                .field("object_id", object_id)
                .field("size", &value.len())
                .finish(),
            Self::OpenPgpCertificate { value } => fmt
                .debug_struct("OpenPgpCertificate")
                .field("size", &value.len())
                .finish(),
            Self::OpenPgpData { tag, cache, .. } => fmt
                .debug_struct("OpenPgpData")
                .field("tag", tag)
                .field("cached", &cache.borrow().value().is_some())
                .finish(),
            Self::IssuerSecurityDomainData {
                value,
                application,
                object_id,
            } => fmt
                .debug_struct("IssuerSecurityDomainData")
                .field("size", &value.len())
                .field("application", application)
                .field("object_id", object_id)
                .finish(),
            Self::IssuerSecurityDomainCertificate { value } => fmt
                .debug_struct("IssuerSecurityDomainCertificate")
                .field("size", &value.len())
                .finish(),
            Self::FidoCredential {
                rp_id_hash,
                response_cbor,
                ..
            } => fmt
                .debug_struct("FidoCredential")
                .field("rp_id_hash", rp_id_hash)
                .field("response_size", &response_cbor.len())
                .finish(),
            Self::FidoResidentPrivate { .. } => fmt
                .debug_struct("FidoResidentPrivate")
                .finish_non_exhaustive(),
            Self::PreviewSignRegistration { .. } => fmt
                .debug_struct("PreviewSignRegistration")
                .finish_non_exhaustive(),
            Self::PreviewSignDerived { .. } => fmt
                .debug_struct("PreviewSignDerived")
                .finish_non_exhaustive(),
            Self::HsmAuthCredential {
                algorithm,
                retries,
                touch_required,
            } => fmt
                .debug_struct("HsmAuthCredential")
                .field("algorithm", algorithm)
                .field("retries", retries)
                .field("touch_required", touch_required)
                .finish(),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct TokenObjectTemplate {
    pub(crate) class: Option<CK_OBJECT_CLASS>,
    pub(crate) key_type: Option<CK_KEY_TYPE>,
    pub(crate) label: String,
    pub(crate) id: Vec<u8>,
    pub(crate) token: bool,
    pub(crate) private: bool,
    pub(crate) encrypt: bool,
    pub(crate) decrypt: bool,
    pub(crate) sign: bool,
    pub(crate) verify: bool,
    pub(crate) derive: bool,
    pub(crate) wrap: bool,
    pub(crate) unwrap: bool,
    pub(crate) encapsulate: bool,
    pub(crate) decapsulate: bool,
    pub(crate) sensitive: Option<bool>,
    pub(crate) extractable: Option<bool>,
    pub(crate) allowed_mechanisms: Option<Vec<CK_MECHANISM_TYPE>>,
    pub(crate) wrap_with_trusted: bool,
    pub(crate) policy_templates: KeyPolicyTemplates,
}

#[derive(Debug)]
pub(crate) struct FindOperation {
    pub(crate) objects: Vec<CK_OBJECT_HANDLE>,
    pub(crate) next: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct SignatureOperation {
    pub(crate) multipart: bool,
    pub(crate) verification_signature: Option<Vec<u8>>,
    pub(crate) prehash_state: Option<crate::api::SignatureHashContext>,
    pub(crate) key: KeyMaterial,
    pub(crate) public_key: Option<PublicKeyMaterial>,
    pub(crate) slot_id: CK_SLOT_ID,
    pub(crate) requires_login: bool,
    pub(crate) context_specific_extended: bool,
    pub(crate) always_authenticate: bool,
    pub(crate) context_specific_rp_id: Option<String>,
    pub(crate) oath_time: Option<u64>,
    pub(crate) fido_authorization: Option<crate::ctap::CredentialAuthorization>,
    pub(crate) mechanism: CK_MECHANISM_TYPE,
    pub(crate) mac_length: Option<usize>,
    pub(crate) gmac: Option<GcmParameters>,
    pub(crate) pss: Option<(u8, u16, CK_MECHANISM_TYPE)>,
    pub(crate) pqc_parameters: Option<PqcSignatureParameters>,
    pub(crate) piv_pin_policy: Option<u8>,
    pub(crate) buffer: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) struct PqcSignatureParameters {
    pub(crate) prehash: Option<software_key_core::post_quantum::SignaturePrehash>,
    pub(crate) hedge_variant: CK_HEDGE_TYPE,
    pub(crate) context: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) struct GcmParameters {
    pub(crate) iv: Vec<u8>,
    pub(crate) aad: Vec<u8>,
    pub(crate) tag_bits: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct CtrParameters {
    pub(crate) counter_bits: usize,
    pub(crate) counter_block: [u8; 16],
}

#[derive(Debug, Clone)]
pub(crate) struct CcmParameters {
    pub(crate) data_len: usize,
    pub(crate) nonce: Vec<u8>,
    pub(crate) aad: Vec<u8>,
    pub(crate) mac_len: usize,
}

#[derive(Clone)]
pub(crate) struct CryptOperation {
    pub(crate) key: KeyMaterial,
    pub(crate) public_key: Option<PublicKeyMaterial>,
    pub(crate) slot_id: CK_SLOT_ID,
    pub(crate) requires_login: bool,
    pub(crate) context_specific_extended: bool,
    pub(crate) always_authenticate: bool,
    pub(crate) mechanism: CK_MECHANISM_TYPE,
    pub(crate) iv: Option<[u8; 16]>,
    pub(crate) des3_iv: Option<[u8; 8]>,
    pub(crate) ctr: Option<CtrParameters>,
    pub(crate) ccm: Option<CcmParameters>,
    pub(crate) gcm: Option<GcmParameters>,
    pub(crate) key_wrap_iv: Option<Vec<u8>>,
    pub(crate) oaep: Option<(u8, CK_MECHANISM_TYPE, Vec<u8>)>,
    pub(crate) piv_pin_policy: Option<u8>,
    pub(crate) buffer: Zeroizing<Vec<u8>>,
    pub(crate) multipart: bool,
    pub(crate) result: Option<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for CryptOperation {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("CryptOperation")
            .field("key", &self.key)
            .field("public_key", &self.public_key)
            .field("slot_id", &self.slot_id)
            .field("requires_login", &self.requires_login)
            .field("context_specific_extended", &self.context_specific_extended)
            .field("mechanism", &self.mechanism)
            .field("iv", &self.iv)
            .field("des3_iv", &self.des3_iv)
            .field("ctr", &self.ctr)
            .field("ccm", &self.ccm)
            .field("gcm", &self.gcm)
            .field("key_wrap_iv", &self.key_wrap_iv)
            .field("oaep", &self.oaep)
            .field("piv_pin_policy", &self.piv_pin_policy)
            .field("buffer_length", &self.buffer.len())
            .field("multipart", &self.multipart)
            .field(
                "result_length",
                &self.result.as_ref().map(|result| result.len()),
            )
            .finish()
    }
}

pub(crate) fn ulong_attribute(value: CK_ULONG) -> Vec<u8> {
    value.to_ne_bytes().to_vec()
}

pub(crate) fn bool_attribute(value: bool) -> Vec<u8> {
    vec![if value {
        CK_TRUE as CK_BBOOL
    } else {
        CK_FALSE as CK_BBOOL
    }]
}

fn is_common_storage_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_CLASS as CK_ATTRIBUTE_TYPE
            || x == CKA_TOKEN as CK_ATTRIBUTE_TYPE
            || x == CKA_PRIVATE as CK_ATTRIBUTE_TYPE
            || x == CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE
            || x == CKA_LABEL as CK_ATTRIBUTE_TYPE
            || x == CKA_COPYABLE as CK_ATTRIBUTE_TYPE
            || x == CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE
            || x == CKA_UNIQUE_ID as CK_ATTRIBUTE_TYPE
    )
}

fn is_common_key_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE
            || x == CKA_ID as CK_ATTRIBUTE_TYPE
            || x == CKA_START_DATE as CK_ATTRIBUTE_TYPE
            || x == CKA_END_DATE as CK_ATTRIBUTE_TYPE
            || x == CKA_DERIVE as CK_ATTRIBUTE_TYPE
            || x == CKA_LOCAL as CK_ATTRIBUTE_TYPE
            || x == CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE
            || x == CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE
            || x == CKA_OBJECT_VALIDATION_FLAGS as CK_ATTRIBUTE_TYPE
    )
}

fn is_common_public_key_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_SUBJECT as CK_ATTRIBUTE_TYPE
            || x == CKA_ENCRYPT as CK_ATTRIBUTE_TYPE
            || x == CKA_VERIFY as CK_ATTRIBUTE_TYPE
            || x == CKA_VERIFY_RECOVER as CK_ATTRIBUTE_TYPE
            || x == CKA_WRAP as CK_ATTRIBUTE_TYPE
            || x == CKA_ENCAPSULATE as CK_ATTRIBUTE_TYPE
            || x == CKA_TRUSTED as CK_ATTRIBUTE_TYPE
            || x == CKA_WRAP_TEMPLATE as CK_ATTRIBUTE_TYPE
            || x == CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE
            || x == CKA_PUBLIC_CRC64_VALUE as CK_ATTRIBUTE_TYPE
    )
}

fn is_common_private_key_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_SUBJECT as CK_ATTRIBUTE_TYPE
            || x == CKA_SENSITIVE as CK_ATTRIBUTE_TYPE
            || x == CKA_DECRYPT as CK_ATTRIBUTE_TYPE
            || x == CKA_SIGN as CK_ATTRIBUTE_TYPE
            || x == CKA_SIGN_RECOVER as CK_ATTRIBUTE_TYPE
            || x == CKA_UNWRAP as CK_ATTRIBUTE_TYPE
            || x == CKA_DECAPSULATE as CK_ATTRIBUTE_TYPE
            || x == CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE
            || x == CKA_ALWAYS_SENSITIVE as CK_ATTRIBUTE_TYPE
            || x == CKA_NEVER_EXTRACTABLE as CK_ATTRIBUTE_TYPE
            || x == CKA_WRAP_WITH_TRUSTED as CK_ATTRIBUTE_TYPE
            || x == CKA_UNWRAP_TEMPLATE as CK_ATTRIBUTE_TYPE
            || x == CKA_ALWAYS_AUTHENTICATE as CK_ATTRIBUTE_TYPE
            || x == CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE
            || x == CKA_DERIVE_TEMPLATE as CK_ATTRIBUTE_TYPE
            || x == CKA_PUBLIC_CRC64_VALUE as CK_ATTRIBUTE_TYPE
    )
}

fn is_common_secret_key_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_SENSITIVE as CK_ATTRIBUTE_TYPE
            || x == CKA_ENCRYPT as CK_ATTRIBUTE_TYPE
            || x == CKA_DECRYPT as CK_ATTRIBUTE_TYPE
            || x == CKA_SIGN as CK_ATTRIBUTE_TYPE
            || x == CKA_VERIFY as CK_ATTRIBUTE_TYPE
            || x == CKA_WRAP as CK_ATTRIBUTE_TYPE
            || x == CKA_UNWRAP as CK_ATTRIBUTE_TYPE
            || x == CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE
            || x == CKA_ALWAYS_SENSITIVE as CK_ATTRIBUTE_TYPE
            || x == CKA_NEVER_EXTRACTABLE as CK_ATTRIBUTE_TYPE
            || x == CKA_CHECK_VALUE as CK_ATTRIBUTE_TYPE
            || x == CKA_WRAP_WITH_TRUSTED as CK_ATTRIBUTE_TYPE
            || x == CKA_TRUSTED as CK_ATTRIBUTE_TYPE
            || x == CKA_WRAP_TEMPLATE as CK_ATTRIBUTE_TYPE
            || x == CKA_UNWRAP_TEMPLATE as CK_ATTRIBUTE_TYPE
            || x == CKA_DERIVE_TEMPLATE as CK_ATTRIBUTE_TYPE
            || x == CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE
    )
}

fn is_x509_certificate_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE
            || x == CKA_TRUSTED as CK_ATTRIBUTE_TYPE
            || x == CKA_CERTIFICATE_CATEGORY as CK_ATTRIBUTE_TYPE
            || x == CKA_CHECK_VALUE as CK_ATTRIBUTE_TYPE
            || x == CKA_START_DATE as CK_ATTRIBUTE_TYPE
            || x == CKA_END_DATE as CK_ATTRIBUTE_TYPE
            || x == CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE
            || x == CKA_SUBJECT as CK_ATTRIBUTE_TYPE
            || x == CKA_ID as CK_ATTRIBUTE_TYPE
            || x == CKA_ISSUER as CK_ATTRIBUTE_TYPE
            || x == CKA_SERIAL_NUMBER as CK_ATTRIBUTE_TYPE
            || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
            || x == CKA_URL as CK_ATTRIBUTE_TYPE
            || x == CKA_HASH_OF_SUBJECT_PUBLIC_KEY as CK_ATTRIBUTE_TYPE
            || x == CKA_HASH_OF_ISSUER_PUBLIC_KEY as CK_ATTRIBUTE_TYPE
            || x == CKA_JAVA_MIDP_SECURITY_DOMAIN as CK_ATTRIBUTE_TYPE
            || x == CKA_NAME_HASH_ALGORITHM as CK_ATTRIBUTE_TYPE
    )
}

fn is_rsa_public_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_MODULUS as CK_ATTRIBUTE_TYPE
            || x == CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE
            || x == CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE
    )
}

fn is_rsa_private_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_MODULUS as CK_ATTRIBUTE_TYPE
            || x == CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE
            || x == CKA_PRIVATE_EXPONENT as CK_ATTRIBUTE_TYPE
            || x == CKA_PRIME_1 as CK_ATTRIBUTE_TYPE
            || x == CKA_PRIME_2 as CK_ATTRIBUTE_TYPE
            || x == CKA_EXPONENT_1 as CK_ATTRIBUTE_TYPE
            || x == CKA_EXPONENT_2 as CK_ATTRIBUTE_TYPE
            || x == CKA_COEFFICIENT as CK_ATTRIBUTE_TYPE
    )
}

fn is_ec_public_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE
            || x == CKA_EC_POINT as CK_ATTRIBUTE_TYPE
    )
}

fn is_ec_private_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
    )
}

fn is_parameter_set_or_value_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE
            || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
    )
}

fn is_ml_dsa_private_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE
            || x == CKA_SEED as CK_ATTRIBUTE_TYPE
            || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
    )
}

fn is_ml_kem_public_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE
            || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
    )
}

fn is_ml_kem_private_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE
            || x == CKA_SEED as CK_ATTRIBUTE_TYPE
            || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
    )
}

fn is_hybrid_kem_key_type(key_type: CK_KEY_TYPE) -> bool {
    matches!(
        key_type,
        CKK_PKCS11RS_MLKEM768_P256 | CKK_PKCS11RS_MLKEM768_X25519 | CKK_PKCS11RS_MLKEM1024_P384
    )
}

const PKCS11_OBJECT_ATTRIBUTE_TYPES: &[CK_ATTRIBUTE_TYPE] = &[
    CKA_OTP_FORMAT as CK_ATTRIBUTE_TYPE,
    CKA_OTP_LENGTH as CK_ATTRIBUTE_TYPE,
    CKA_OTP_TIME_INTERVAL as CK_ATTRIBUTE_TYPE,
    CKA_OTP_USER_FRIENDLY_MODE as CK_ATTRIBUTE_TYPE,
    CKA_OTP_CHALLENGE_REQUIREMENT as CK_ATTRIBUTE_TYPE,
    CKA_OTP_TIME_REQUIREMENT as CK_ATTRIBUTE_TYPE,
    CKA_OTP_COUNTER_REQUIREMENT as CK_ATTRIBUTE_TYPE,
    CKA_OTP_PIN_REQUIREMENT as CK_ATTRIBUTE_TYPE,
    CKA_CLASS as CK_ATTRIBUTE_TYPE,
    CKA_TOKEN as CK_ATTRIBUTE_TYPE,
    CKA_PRIVATE as CK_ATTRIBUTE_TYPE,
    CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE,
    CKA_LABEL as CK_ATTRIBUTE_TYPE,
    CKA_COPYABLE as CK_ATTRIBUTE_TYPE,
    CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE,
    CKA_UNIQUE_ID as CK_ATTRIBUTE_TYPE,
    CKA_APPLICATION as CK_ATTRIBUTE_TYPE,
    CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE,
    CKA_VALUE as CK_ATTRIBUTE_TYPE,
    CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE,
    CKA_TRUSTED as CK_ATTRIBUTE_TYPE,
    CKA_CERTIFICATE_CATEGORY as CK_ATTRIBUTE_TYPE,
    CKA_CHECK_VALUE as CK_ATTRIBUTE_TYPE,
    CKA_START_DATE as CK_ATTRIBUTE_TYPE,
    CKA_END_DATE as CK_ATTRIBUTE_TYPE,
    CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE,
    CKA_SUBJECT as CK_ATTRIBUTE_TYPE,
    CKA_ID as CK_ATTRIBUTE_TYPE,
    CKA_ISSUER as CK_ATTRIBUTE_TYPE,
    CKA_SERIAL_NUMBER as CK_ATTRIBUTE_TYPE,
    CKA_URL as CK_ATTRIBUTE_TYPE,
    CKA_HASH_OF_SUBJECT_PUBLIC_KEY as CK_ATTRIBUTE_TYPE,
    CKA_HASH_OF_ISSUER_PUBLIC_KEY as CK_ATTRIBUTE_TYPE,
    CKA_JAVA_MIDP_SECURITY_DOMAIN as CK_ATTRIBUTE_TYPE,
    CKA_NAME_HASH_ALGORITHM as CK_ATTRIBUTE_TYPE,
    CKA_PROFILE_ID as CK_ATTRIBUTE_TYPE,
    CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE,
    CKA_DERIVE as CK_ATTRIBUTE_TYPE,
    CKA_LOCAL as CK_ATTRIBUTE_TYPE,
    CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE,
    CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE,
    CKA_OBJECT_VALIDATION_FLAGS as CK_ATTRIBUTE_TYPE,
    CKA_ENCRYPT as CK_ATTRIBUTE_TYPE,
    CKA_VERIFY as CK_ATTRIBUTE_TYPE,
    CKA_VERIFY_RECOVER as CK_ATTRIBUTE_TYPE,
    CKA_WRAP as CK_ATTRIBUTE_TYPE,
    CKA_ENCAPSULATE as CK_ATTRIBUTE_TYPE,
    CKA_WRAP_TEMPLATE as CK_ATTRIBUTE_TYPE,
    CKA_PUBLIC_CRC64_VALUE as CK_ATTRIBUTE_TYPE,
    CKA_SENSITIVE as CK_ATTRIBUTE_TYPE,
    CKA_DECRYPT as CK_ATTRIBUTE_TYPE,
    CKA_SIGN as CK_ATTRIBUTE_TYPE,
    CKA_SIGN_RECOVER as CK_ATTRIBUTE_TYPE,
    CKA_UNWRAP as CK_ATTRIBUTE_TYPE,
    CKA_DECAPSULATE as CK_ATTRIBUTE_TYPE,
    CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE,
    CKA_ALWAYS_SENSITIVE as CK_ATTRIBUTE_TYPE,
    CKA_NEVER_EXTRACTABLE as CK_ATTRIBUTE_TYPE,
    CKA_WRAP_WITH_TRUSTED as CK_ATTRIBUTE_TYPE,
    CKA_UNWRAP_TEMPLATE as CK_ATTRIBUTE_TYPE,
    CKA_ALWAYS_AUTHENTICATE as CK_ATTRIBUTE_TYPE,
    CKA_DERIVE_TEMPLATE as CK_ATTRIBUTE_TYPE,
    CKA_MODULUS as CK_ATTRIBUTE_TYPE,
    CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE,
    CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE,
    CKA_PRIVATE_EXPONENT as CK_ATTRIBUTE_TYPE,
    CKA_PRIME_1 as CK_ATTRIBUTE_TYPE,
    CKA_PRIME_2 as CK_ATTRIBUTE_TYPE,
    CKA_EXPONENT_1 as CK_ATTRIBUTE_TYPE,
    CKA_EXPONENT_2 as CK_ATTRIBUTE_TYPE,
    CKA_COEFFICIENT as CK_ATTRIBUTE_TYPE,
    CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE,
    CKA_EC_POINT as CK_ATTRIBUTE_TYPE,
    CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE,
    CKA_SEED as CK_ATTRIBUTE_TYPE,
    CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE,
];

pub(crate) fn piv_object_tag(object_id: u32) -> Vec<u8> {
    let bytes = object_id.to_be_bytes();
    let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(3);
    bytes[first..].to_vec()
}

pub(crate) fn piv_certificate_attribute(
    value: &[u8],
    attribute_type: CK_ATTRIBUTE_TYPE,
) -> Option<Vec<u8>> {
    match attribute_type {
        x if x == CKA_VALUE as CK_ATTRIBUTE_TYPE => Some(value.to_vec()),
        x if x == CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE => {
            Some(ulong_attribute(CKC_X_509 as CK_ULONG))
        }
        x if x == CKA_TRUSTED as CK_ATTRIBUTE_TYPE => Some(bool_attribute(false)),
        x if x == CKA_CERTIFICATE_CATEGORY as CK_ATTRIBUTE_TYPE => Some(ulong_attribute(
            CK_CERTIFICATE_CATEGORY_UNSPECIFIED as CK_ULONG,
        )),
        x if x == CKA_CHECK_VALUE as CK_ATTRIBUTE_TYPE => {
            Some(hash(MessageDigest::sha1(), value).ok()?[..3].to_vec())
        }
        x if x == CKA_START_DATE as CK_ATTRIBUTE_TYPE
            || x == CKA_END_DATE as CK_ATTRIBUTE_TYPE
            || x == CKA_URL as CK_ATTRIBUTE_TYPE
            || x == CKA_HASH_OF_SUBJECT_PUBLIC_KEY as CK_ATTRIBUTE_TYPE
            || x == CKA_HASH_OF_ISSUER_PUBLIC_KEY as CK_ATTRIBUTE_TYPE =>
        {
            Some(Vec::new())
        }
        x if x == CKA_SUBJECT as CK_ATTRIBUTE_TYPE => crate::certificate_chain::subject(value).ok(),
        x if x == CKA_ISSUER as CK_ATTRIBUTE_TYPE => crate::certificate_chain::issuer(value).ok(),
        x if x == CKA_SERIAL_NUMBER as CK_ATTRIBUTE_TYPE => {
            let serial = crate::certificate_chain::serial_number(value).ok()?;
            der_integer(&serial)
        }
        x if x == CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE => {
            crate::certificate_chain::public_key_info(value).ok()
        }
        x if x == CKA_JAVA_MIDP_SECURITY_DOMAIN as CK_ATTRIBUTE_TYPE => {
            Some(ulong_attribute(CK_SECURITY_DOMAIN_UNSPECIFIED as CK_ULONG))
        }
        x if x == CKA_NAME_HASH_ALGORITHM as CK_ATTRIBUTE_TYPE => {
            Some(ulong_attribute(CKM_SHA_1 as CK_ULONG))
        }
        _ => None,
    }
}

pub(crate) fn der_integer(magnitude: &[u8]) -> Option<Vec<u8>> {
    let first_nonzero = magnitude
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(magnitude.len());
    let magnitude = &magnitude[first_nonzero..];
    let needs_sign_padding = magnitude.first().is_some_and(|byte| byte & 0x80 != 0);
    let content_length = magnitude.len().max(1) + usize::from(needs_sign_padding);
    let mut content = Vec::with_capacity(content_length);
    if magnitude.is_empty() || needs_sign_padding {
        content.push(0);
    }
    content.extend_from_slice(magnitude);
    Some(der_tlv(0x02, &content))
}

pub(crate) fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(value.len() + 1 + std::mem::size_of::<usize>());
    encoded.push(tag);
    if value.len() < 128 {
        encoded.push(value.len() as u8);
    } else {
        let length = value.len().to_be_bytes();
        let first = length
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(length.len() - 1);
        encoded.push(0x80 | (length.len() - first) as u8);
        encoded.extend_from_slice(&length[first..]);
    }
    encoded.extend_from_slice(value);
    encoded
}

pub(crate) fn rsa_public_key_info(modulus: &[u8], public_exponent: &[u8]) -> Option<Vec<u8>> {
    if modulus.is_empty() || public_exponent.is_empty() {
        return None;
    }
    let mut public_key = der_integer(modulus)?;
    public_key.extend(der_integer(public_exponent)?);
    let public_key = der_tlv(0x30, &public_key);
    let mut subject_public_key = vec![0];
    subject_public_key.extend(public_key);

    let algorithm = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut info = algorithm.to_vec();
    info.extend(der_tlv(0x03, &subject_public_key));
    Some(der_tlv(0x30, &info))
}

pub(crate) fn ec_public_key_info(
    key_type: CK_KEY_TYPE,
    parameters: Option<&[u8]>,
    public_key: &[u8],
) -> Option<Vec<u8>> {
    if public_key.is_empty() {
        return None;
    }
    let mut algorithm = match key_type {
        x if x == CKK_EC as CK_KEY_TYPE => {
            let mut algorithm = vec![0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
            algorithm.extend_from_slice(parameters?);
            der_tlv(0x30, &algorithm)
        }
        x if x == CKK_EC_EDWARDS as CK_KEY_TYPE => der_tlv(
            0x30,
            edwards_curve_parameters(edwards_curve_from_parameters(parameters?).ok()?),
        ),
        x if x == CKK_EC_MONTGOMERY as CK_KEY_TYPE => der_tlv(
            0x30,
            montgomery_curve_parameters(montgomery_curve_from_parameters(parameters?).ok()?),
        ),
        _ => return None,
    };
    let mut subject_public_key = vec![0];
    if key_type == CKK_EC as CK_KEY_TYPE {
        subject_public_key.push(0x04);
    }
    subject_public_key.extend_from_slice(public_key);
    algorithm.extend(der_tlv(0x03, &subject_public_key));
    Some(der_tlv(0x30, &algorithm))
}

pub(crate) fn ml_dsa_parameter_set(
    parameter_set: CK_ML_DSA_PARAMETER_SET_TYPE,
) -> Option<MlDsaParameterSet> {
    Some(match parameter_set {
        x if x == CKP_ML_DSA_44 as CK_ML_DSA_PARAMETER_SET_TYPE => MlDsaParameterSet::MlDsa44,
        x if x == CKP_ML_DSA_65 as CK_ML_DSA_PARAMETER_SET_TYPE => MlDsaParameterSet::MlDsa65,
        x if x == CKP_ML_DSA_87 as CK_ML_DSA_PARAMETER_SET_TYPE => MlDsaParameterSet::MlDsa87,
        _ => return None,
    })
}

pub(crate) fn ml_dsa_public_key_info(
    parameter_set: CK_ML_DSA_PARAMETER_SET_TYPE,
    public_key: &[u8],
) -> Option<Vec<u8>> {
    let parameter_set = ml_dsa_parameter_set(parameter_set)?;
    shared_ml_dsa_public_key_info(parameter_set, public_key).ok()
}

pub(crate) fn ml_kem_public_key_info(
    parameter_set: CK_ML_KEM_PARAMETER_SET_TYPE,
    public_key: &[u8],
) -> Option<Vec<u8>> {
    let parameter_set = match parameter_set {
        x if x == CKP_ML_KEM_512 as CK_ML_KEM_PARAMETER_SET_TYPE => MlKemParameterSet::MlKem512,
        x if x == CKP_ML_KEM_768 as CK_ML_KEM_PARAMETER_SET_TYPE => MlKemParameterSet::MlKem768,
        x if x == CKP_ML_KEM_1024 as CK_ML_KEM_PARAMETER_SET_TYPE => MlKemParameterSet::MlKem1024,
        _ => return None,
    };
    shared_ml_kem_public_key_info(parameter_set, public_key).ok()
}

/// Private identifiers for this provider's hybrid KEM key encodings.
pub(crate) const fn hybrid_kem_key_oid(
    construction: HybridKemConstruction,
) -> const_oid::ObjectIdentifier {
    match construction {
        HybridKemConstruction::MlKem768P256 => {
            const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.10.1")
        }
        HybridKemConstruction::MlKem768X25519 => {
            const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.10.2")
        }
        HybridKemConstruction::MlKem1024P384 => {
            const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.10.3")
        }
    }
}

pub(crate) fn hybrid_kem_public_key_info(
    construction: HybridKemConstruction,
    public_key: &[u8],
) -> Option<Vec<u8>> {
    software_key_core::hybrid_kem::hybrid_kem_public_key_info(
        construction,
        hybrid_kem_key_oid(construction),
        public_key,
    )
    .ok()
}

pub(crate) fn is_certificate_attribute(attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
    matches!(
        attribute_type,
        x if x == CKA_VALUE as CK_ATTRIBUTE_TYPE
            || x == CKA_CERTIFICATE_CATEGORY as CK_ATTRIBUTE_TYPE
            || x == CKA_CHECK_VALUE as CK_ATTRIBUTE_TYPE
            || x == CKA_SUBJECT as CK_ATTRIBUTE_TYPE
            || x == CKA_ISSUER as CK_ATTRIBUTE_TYPE
            || x == CKA_SERIAL_NUMBER as CK_ATTRIBUTE_TYPE
            || x == CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE
    )
}

pub(crate) fn lazy_piv_attestation_certificate<'a>(
    connector: &dyn Connector,
    slot: piv::Slot,
    algorithm: piv::Algorithm,
    cache: &'a RefCell<LazyCache<Vec<u8>>>,
) -> Option<Ref<'a, [u8]>> {
    Ref::filter_map(
        lazy_bytes(cache, || {
            PivClient
                .attestation(connector, slot)
                .ok()
                .filter(|certificate| {
                    piv_algorithm_from_certificate(certificate) == Some(algorithm)
                })
                .and_then(|certificate| {
                    piv_public_key_from_certificate(algorithm, &certificate)
                        .ok()
                        .map(|_| certificate)
                })
        }),
        |value| value.value().map(Vec::as_slice),
    )
    .ok()
}

pub(crate) fn lazy_yubihsm_attestation_certificate<'a>(
    connector: &dyn Connector,
    session: &RefCell<YubiHsmSessionState>,
    id: u16,
    cache: &'a RefCell<LazyCache<Vec<u8>>>,
) -> Option<Ref<'a, [u8]>> {
    Ref::filter_map(
        lazy_bytes(cache, || {
            send_yubihsm_secure_command(
                connector,
                session,
                &YubiHsmCommand::sign_attestation_certificate(id, 0),
            )
            .ok()
            .filter(|certificate| crate::certificate_chain::validate(certificate).is_ok())
        }),
        |value| value.value().map(Vec::as_slice),
    )
    .ok()
}

impl TokenObject {
    pub(crate) fn allows_mechanism(&self, mechanism: CK_MECHANISM_TYPE) -> bool {
        self.allowed_mechanisms
            .as_ref()
            .is_none_or(|allowed| allowed.contains(&mechanism))
    }

    pub(crate) fn policy_template(&self, attribute: CK_ATTRIBUTE_TYPE) -> Option<&KeyAttributes> {
        match attribute {
            x if x == CKA_WRAP_TEMPLATE as CK_ATTRIBUTE_TYPE => self.policy_templates.wrap.as_ref(),
            x if x == CKA_UNWRAP_TEMPLATE as CK_ATTRIBUTE_TYPE => {
                self.policy_templates.unwrap.as_ref()
            }
            x if x == CKA_DERIVE_TEMPLATE as CK_ATTRIBUTE_TYPE => {
                self.policy_templates.derive.as_ref()
            }
            _ => None,
        }
    }

    pub(crate) fn matches_policy_template(&self, template: &KeyAttributes) -> bool {
        template.iter().all(|(attribute, expected)| {
            let Some(type_) = policy_u64_to_ulong(*attribute) else {
                return false;
            };
            if let KeyAttributeValue::Template(expected) = expected {
                return self
                    .policy_template(type_)
                    .map_or_else(|| expected.is_empty(), |actual| actual == expected);
            }
            if !self.supports_attribute(type_) || self.attribute_is_sensitive(type_) {
                return false;
            }
            let Some(bytes) = self.attribute_value(type_) else {
                return false;
            };
            semantic_native_value(type_, &bytes).as_ref() == Ok(expected)
        })
    }

    pub(crate) fn supports_public_projection(&self) -> bool {
        self.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS && self.public_key_info().is_some()
    }

    pub(crate) fn allows_derive(&self) -> bool {
        self.derive || self.supports_public_projection()
    }

    pub(crate) fn supports_attribute(&self, attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
        if matches!(self.material, KeyMaterial::OathCredential(_)) {
            return crate::oath::supports_attribute(attribute_type);
        }
        if is_common_storage_attribute(attribute_type) {
            return true;
        }
        let standard = match self.class {
            x if x == CKO_DATA as CK_OBJECT_CLASS => matches!(
                attribute_type,
                x if x == CKA_APPLICATION as CK_ATTRIBUTE_TYPE
                    || x == CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE
                    || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
            ),
            x if x == CKO_CERTIFICATE as CK_OBJECT_CLASS => {
                is_x509_certificate_attribute(attribute_type)
            }
            x if x == CKO_PROFILE as CK_OBJECT_CLASS => {
                attribute_type == CKA_PROFILE_ID as CK_ATTRIBUTE_TYPE
            }
            x if x == CKO_PUBLIC_KEY as CK_OBJECT_CLASS => {
                is_common_key_attribute(attribute_type)
                    || is_common_public_key_attribute(attribute_type)
                    || match self.key_type {
                        x if x == CKK_RSA as CK_KEY_TYPE => is_rsa_public_attribute(attribute_type),
                        x if x == CKK_EC as CK_KEY_TYPE
                            || x == CKK_EC_EDWARDS as CK_KEY_TYPE
                            || x == CKK_EC_MONTGOMERY as CK_KEY_TYPE =>
                        {
                            is_ec_public_attribute(attribute_type)
                        }
                        x if x == CKK_ML_DSA as CK_KEY_TYPE || x == CKK_SLH_DSA as CK_KEY_TYPE => {
                            is_parameter_set_or_value_attribute(attribute_type)
                        }
                        x if x == CKK_ML_KEM as CK_KEY_TYPE => {
                            is_ml_kem_public_attribute(attribute_type)
                        }
                        x if crate::composite_ml_dsa_key_construction(x).is_some() => {
                            attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
                        }
                        x if is_hybrid_kem_key_type(x) => {
                            attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
                        }
                        _ => false,
                    }
            }
            x if x == CKO_PRIVATE_KEY as CK_OBJECT_CLASS => {
                is_common_key_attribute(attribute_type)
                    || is_common_private_key_attribute(attribute_type)
                    || match self.key_type {
                        x if x == CKK_RSA as CK_KEY_TYPE => {
                            is_rsa_private_attribute(attribute_type)
                        }
                        x if x == CKK_EC as CK_KEY_TYPE
                            || x == CKK_EC_EDWARDS as CK_KEY_TYPE
                            || x == CKK_EC_MONTGOMERY as CK_KEY_TYPE =>
                        {
                            is_ec_private_attribute(attribute_type)
                        }
                        x if x == CKK_ML_DSA as CK_KEY_TYPE => {
                            is_ml_dsa_private_attribute(attribute_type)
                        }
                        x if x == CKK_SLH_DSA as CK_KEY_TYPE => {
                            is_parameter_set_or_value_attribute(attribute_type)
                        }
                        x if x == CKK_ML_KEM as CK_KEY_TYPE => {
                            is_ml_kem_private_attribute(attribute_type)
                        }
                        x if crate::composite_ml_dsa_key_construction(x).is_some() => {
                            attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
                        }
                        x if is_hybrid_kem_key_type(x) => {
                            attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
                                || attribute_type == CKA_SEED as CK_ATTRIBUTE_TYPE
                        }
                        _ => false,
                    }
            }
            x if x == CKO_SECRET_KEY as CK_OBJECT_CLASS => {
                is_common_key_attribute(attribute_type)
                    || is_common_secret_key_attribute(attribute_type)
                    || attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
            }
            _ => false,
        };
        standard
            || self.supports_vendor_attribute(attribute_type)
            || self.supports_compatibility_attribute(attribute_type)
    }

    fn supports_compatibility_attribute(&self, attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
        // OpenSC queries this public-key capability while rendering secret keys.
        self.class == CKO_SECRET_KEY as CK_OBJECT_CLASS
            && attribute_type == CKA_VERIFY_RECOVER as CK_ATTRIBUTE_TYPE
    }

    fn supports_vendor_attribute(&self, attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
        if attribute_type == CKA_PKCS11RS_URI {
            return true;
        }
        if attribute_type == CKA_PKCS11RS_FIDO_RP_ID {
            return self.rp_id.is_some();
        }
        match &self.material {
            KeyMaterial::PivData { .. } => attribute_type == CKA_PKCS11RS_PIV_OBJECT_TAG,
            KeyMaterial::PivPrivate { .. } => {
                attribute_type == CKA_YUBICO_TOUCH_POLICY || attribute_type == CKA_YUBICO_PIN_POLICY
            }
            KeyMaterial::OpenPgpPrivate { .. } => attribute_type == CKA_YUBICO_TOUCH_POLICY,
            KeyMaterial::HsmAuthCredential { .. } => matches!(
                attribute_type,
                CKA_YUBICO_HSMAUTH_RETRIES | CKA_YUBICO_HSMAUTH_TOUCH_REQUIRED
            ),
            KeyMaterial::PreviewSignRegistration { .. } => {
                attribute_type == CKA_PKCS11RS_PREVIEW_SIGN_REGISTRATION
            }
            KeyMaterial::PreviewSignDerived { .. } => matches!(
                attribute_type,
                CKA_PKCS11RS_PREVIEW_SIGN_REGISTRATION | CKA_PKCS11RS_PREVIEW_SIGN_DERIVED_KEY
            ),
            _ => false,
        }
    }

    pub(crate) fn attribute_is_sensitive(&self, attribute_type: CK_ATTRIBUTE_TYPE) -> bool {
        if matches!(self.material, KeyMaterial::OathCredential(_))
            && attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
        {
            return true;
        }
        if !self.supports_attribute(attribute_type) {
            return false;
        }
        if self.class == CKO_SECRET_KEY as CK_OBJECT_CLASS
            && attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
        {
            return self.sensitive
                || (matches!(
                    self.material,
                    KeyMaterial::SoftwareSecret(_) | KeyMaterial::YubiHsmSessionObject { .. }
                ) && !self.extractable);
        }
        if self.class != CKO_PRIVATE_KEY as CK_OBJECT_CLASS || !self.sensitive {
            return false;
        }
        match self.key_type {
            x if x == CKK_RSA as CK_KEY_TYPE => matches!(
                attribute_type,
                x if x == CKA_PRIVATE_EXPONENT as CK_ATTRIBUTE_TYPE
                    || x == CKA_PRIME_1 as CK_ATTRIBUTE_TYPE
                    || x == CKA_PRIME_2 as CK_ATTRIBUTE_TYPE
                    || x == CKA_EXPONENT_1 as CK_ATTRIBUTE_TYPE
                    || x == CKA_EXPONENT_2 as CK_ATTRIBUTE_TYPE
                    || x == CKA_COEFFICIENT as CK_ATTRIBUTE_TYPE
            ),
            x if x == CKK_EC as CK_KEY_TYPE
                || x == CKK_EC_EDWARDS as CK_KEY_TYPE
                || x == CKK_EC_MONTGOMERY as CK_KEY_TYPE =>
            {
                attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
            }
            x if x == CKK_ML_DSA as CK_KEY_TYPE => matches!(
                attribute_type,
                x if x == CKA_SEED as CK_ATTRIBUTE_TYPE || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
            ),
            x if x == CKK_ML_KEM as CK_KEY_TYPE => matches!(
                attribute_type,
                x if x == CKA_SEED as CK_ATTRIBUTE_TYPE || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
            ),
            x if crate::composite_ml_dsa_key_construction(x).is_some() => {
                attribute_type == CKA_VALUE as CK_ATTRIBUTE_TYPE
            }
            x if is_hybrid_kem_key_type(x) => matches!(
                attribute_type,
                x if x == CKA_SEED as CK_ATTRIBUTE_TYPE || x == CKA_VALUE as CK_ATTRIBUTE_TYPE
            ),
            _ => false,
        }
    }

    pub(crate) fn attribute_types(&self) -> Vec<CK_ATTRIBUTE_TYPE> {
        let mut types = PKCS11_OBJECT_ATTRIBUTE_TYPES
            .iter()
            .copied()
            .filter(|attribute_type| self.supports_attribute(*attribute_type))
            .collect::<Vec<_>>();
        for attribute_type in [
            crate::CKA_PKCS11RS_OATH_HASH,
            crate::CKA_PKCS11RS_OATH_TOUCH_REQUIRED,
            CKA_PKCS11RS_PIV_OBJECT_TAG,
            CKA_YUBICO_HSMAUTH_RETRIES,
            CKA_YUBICO_HSMAUTH_TOUCH_REQUIRED,
            CKA_YUBICO_TOUCH_POLICY,
            CKA_YUBICO_PIN_POLICY,
            CKA_PKCS11RS_PREVIEW_SIGN_REGISTRATION,
            CKA_PKCS11RS_PREVIEW_SIGN_DERIVED_KEY,
            CKA_PKCS11RS_FIDO_RP_ID,
            CKA_PKCS11RS_URI,
        ] {
            if self.supports_attribute(attribute_type) {
                types.push(attribute_type);
            }
        }
        types
    }

    pub(crate) fn public_key_info(&self) -> Option<Vec<u8>> {
        if !matches!(
            self.class,
            x if x == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                || x == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
        ) {
            return None;
        }
        if let Ok(public_key) = self.projected_public_key() {
            return match &public_key {
                PublicKeyMaterial::Rsa(key) => rsa_public_key_info(
                    &key.n().to_be_bytes_trimmed_vartime(),
                    &key.e().to_be_bytes_trimmed_vartime(),
                ),
                PublicKeyMaterial::Ec {
                    parameters,
                    public_key,
                } => ec_public_key_info(self.key_type, Some(parameters), public_key),
                PublicKeyMaterial::MlDsa {
                    parameter_set,
                    public_key,
                } => ml_dsa_public_key_info(*parameter_set, public_key),
                PublicKeyMaterial::SlhDsa {
                    parameter_set,
                    public_key,
                } => software_key_core::post_quantum::slh_dsa_public_key_info(
                    *parameter_set,
                    public_key,
                )
                .ok(),
                PublicKeyMaterial::MlKem {
                    parameter_set,
                    public_key,
                } => ml_kem_public_key_info(*parameter_set, public_key),
                PublicKeyMaterial::CompositeMlDsa {
                    construction,
                    public_key,
                } => {
                    software_key_core::composite_ml_dsa::public_key_info(*construction, public_key)
                        .ok()
                }
                PublicKeyMaterial::HybridKem {
                    construction,
                    public_key,
                } => hybrid_kem_public_key_info(*construction, public_key),
            };
        }
        None
    }

    pub(crate) fn projected_public_key(&self) -> Result<PublicKeyMaterial, Error> {
        if let Some(public_key) = &self.public_key {
            return Ok(public_key.clone());
        }
        match &self.material {
            KeyMaterial::Public(public_key) => Ok(public_key.clone()),
            KeyMaterial::SoftwarePrivate(key) => key.public_key(),
            KeyMaterial::YubiHsm {
                algorithm,
                public_key,
                ..
            } if is_yubihsm_rsa(*algorithm) => RsaPublicKey::new(
                rsa::BoxedUint::from_be_slice_vartime(public_key),
                rsa::BoxedUint::from(65537u32),
            )
            .map(PublicKeyMaterial::Rsa)
            .map_err(|_| Error::from(CKR_DATA_INVALID)),
            KeyMaterial::YubiHsm {
                algorithm,
                public_key,
                ..
            } if crate::yubihsm_ml_dsa(*algorithm).is_some() => {
                let parameters =
                    crate::yubihsm_ml_dsa(*algorithm).ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
                software_key_core::post_quantum::validate_ml_dsa_public_key(parameters, public_key)
                    .map_err(|_| Error::from(CKR_DATA_INVALID))?;
                Ok(PublicKeyMaterial::MlDsa {
                    parameter_set: (*algorithm - YUBIHSM_ALGO_ML_DSA_44 + 1) as _,
                    public_key: public_key.clone(),
                })
            }
            KeyMaterial::YubiHsm {
                algorithm,
                public_key,
                ..
            } if crate::yubihsm_ml_kem(*algorithm).is_some() => {
                let parameters =
                    crate::yubihsm_ml_kem(*algorithm).ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
                if public_key.len() != parameters.public_key_length() {
                    return Err(CKR_DATA_INVALID.into());
                }
                Ok(PublicKeyMaterial::MlKem {
                    parameter_set: (*algorithm - YUBIHSM_ALGO_ML_KEM_512 + 1) as _,
                    public_key: public_key.clone(),
                })
            }
            KeyMaterial::YubiHsm {
                algorithm,
                public_key,
                ..
            } if crate::yubihsm_composite_ml_dsa(*algorithm).is_some() => {
                let construction =
                    crate::yubihsm_composite_ml_dsa(*algorithm).ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
                software_key_core::composite_ml_dsa::validate_public_key(construction, public_key)
                    .map_err(|_| Error::from(CKR_DATA_INVALID))?;
                Ok(PublicKeyMaterial::CompositeMlDsa {
                    construction,
                    public_key: public_key.clone(),
                })
            }
            KeyMaterial::YubiHsm {
                algorithm,
                public_key,
                ..
            } if crate::yubihsm_hybrid_kem(*algorithm).is_some() => {
                let construction =
                    crate::yubihsm_hybrid_kem(*algorithm).ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
                if public_key.len() != construction.public_key_length() {
                    return Err(CKR_DATA_INVALID.into());
                }
                Ok(PublicKeyMaterial::HybridKem {
                    construction,
                    public_key: public_key.clone(),
                })
            }
            KeyMaterial::YubiHsm {
                algorithm,
                public_key,
                ..
            } => yubihsm_ec_parameters(*algorithm)
                .map(|parameters| PublicKeyMaterial::Ec {
                    parameters: parameters.to_vec(),
                    public_key: public_key.clone(),
                })
                .ok_or_else(|| Error::from(CKR_KEY_TYPE_INCONSISTENT)),
            _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        }
    }

    pub(crate) fn has_sensitive_attributes(&self) -> bool {
        self.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
            || self.class == CKO_OTP_KEY as CK_OBJECT_CLASS
            || self.class == CKO_SECRET_KEY as CK_OBJECT_CLASS
    }

    pub(crate) fn is_visible_to(&self, logged_in: bool) -> bool {
        !self.private || logged_in
    }

    /// PIV and OpenPGP administrators can inspect and manage native objects.
    /// This exception is for object APIs only; cryptographic APIs require USER access.
    pub(crate) fn is_visible_for_management(&self, role: Option<LoginRole>) -> bool {
        self.is_visible_to(role == Some(LoginRole::User))
            || (role == Some(LoginRole::So)
                && matches!(
                    self.material,
                    KeyMaterial::PivPrivate { .. } | KeyMaterial::OpenPgpPrivate { .. }
                ))
    }

    pub(crate) fn set_creator(&mut self, session_handle: CK_SESSION_HANDLE, slot_id: CK_SLOT_ID) {
        self.slot_id = Some(slot_id);
        self.creator_session = (!self.token).then_some(session_handle);
    }

    pub(crate) fn size(&self) -> CK_ULONG {
        let defer_certificate_attributes = matches!(
            &self.material,
            KeyMaterial::PivAttestation { cache, .. }
                | KeyMaterial::YubiHsmAttestation { cache, .. }
                if cache.borrow().is_unattempted()
        );
        let attributes = self
            .attribute_types()
            .into_iter()
            .filter(|&attribute_type| {
                !defer_certificate_attributes || !is_certificate_attribute(attribute_type)
            })
            .filter(|&attribute_type| !self.attribute_is_sensitive(attribute_type))
            .map(|attribute_type| self.attribute_value_length(attribute_type) as CK_ULONG)
            .sum::<CK_ULONG>();
        let deferred_native_value = match self.material {
            KeyMaterial::YubiHsmSessionObject { length, .. }
                if !self.attribute_is_sensitive(CKA_VALUE as CK_ATTRIBUTE_TYPE) =>
            {
                length as CK_ULONG
            }
            _ => 0,
        };
        attributes.saturating_add(deferred_native_value)
    }

    fn attribute_value_length(&self, attribute_type: CK_ATTRIBUTE_TYPE) -> usize {
        self.read_attribute(attribute_type)
            .map_or(0, |value| value.as_ref().len())
    }

    pub(crate) fn read_attribute(
        &self,
        attribute_type: CK_ATTRIBUTE_TYPE,
    ) -> Option<AttributeValue<'_>> {
        if let KeyMaterial::OathCredential(credential) = &self.material
            && let Some(value) = crate::oath::attribute(credential, attribute_type)
        {
            return Some(AttributeValue::Owned(value));
        }
        if !self.supports_attribute(attribute_type) {
            return None;
        }
        let bytes: Option<&[u8]> = match attribute_type {
            x if x == CKA_UNIQUE_ID as CK_ATTRIBUTE_TYPE => Some(self.unique_id.as_bytes()),
            x if x == CKA_LABEL as CK_ATTRIBUTE_TYPE => Some(self.label.as_bytes()),
            x if x == CKA_ID as CK_ATTRIBUTE_TYPE => Some(&self.id),
            x if x == CKA_PKCS11RS_FIDO_RP_ID => self.rp_id.as_deref().map(str::as_bytes),
            x if x == CKA_APPLICATION as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::Data { application, .. } => Some(application),
                KeyMaterial::IssuerSecurityDomainData { application, .. } => {
                    Some(application.as_bytes())
                }
                _ => None,
            },
            x if x == CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::Data { object_id, .. }
                | KeyMaterial::IssuerSecurityDomainData { object_id, .. } => Some(object_id),
                KeyMaterial::FidoCredential { rp_id_hash, .. } => Some(rp_id_hash),
                _ => None,
            },
            x if x == CKA_VALUE as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::Data { value, .. }
                | KeyMaterial::Certificate { value }
                | KeyMaterial::SoftwareSecret(value)
                | KeyMaterial::Secret(value) => Some(value),
                KeyMaterial::PivCertificate { value, .. }
                | KeyMaterial::OpenPgpCertificate { value }
                | KeyMaterial::IssuerSecurityDomainCertificate { value }
                | KeyMaterial::IssuerSecurityDomainData { value, .. }
                | KeyMaterial::PivData { value, .. } => Some(value),
                KeyMaterial::FidoCredential { response_cbor, .. } => Some(response_cbor),
                KeyMaterial::Public(
                    PublicKeyMaterial::MlDsa { public_key, .. }
                    | PublicKeyMaterial::SlhDsa { public_key, .. }
                    | PublicKeyMaterial::MlKem { public_key, .. }
                    | PublicKeyMaterial::HybridKem { public_key, .. }
                    | PublicKeyMaterial::CompositeMlDsa { public_key, .. },
                ) => Some(public_key),
                KeyMaterial::YubiHsm {
                    algorithm,
                    public_key,
                    ..
                } if self.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                    && (crate::yubihsm_composite_ml_dsa(*algorithm).is_some()
                        || crate::yubihsm_ml_dsa(*algorithm).is_some()
                        || crate::yubihsm_ml_kem(*algorithm).is_some()
                        || crate::yubihsm_hybrid_kem(*algorithm).is_some()) =>
                {
                    Some(public_key)
                }
                KeyMaterial::OpenPgpData {
                    connector,
                    tag,
                    cache,
                } => {
                    let cache = lazy_bytes(cache, || {
                        OpenPgpClient
                            .read_data_object(connector.as_ref(), *tag)
                            .ok()
                    });
                    return Some(AttributeValue::Cached(Ref::map(cache, |value| {
                        value.value().map_or(&[][..], Vec::as_slice)
                    })));
                }
                KeyMaterial::PivAttestation {
                    connector,
                    slot,
                    algorithm,
                    cache,
                } => {
                    return lazy_piv_attestation_certificate(
                        connector.as_ref(),
                        *slot,
                        *algorithm,
                        cache,
                    )
                    .map(AttributeValue::Cached);
                }
                KeyMaterial::YubiHsmAttestation {
                    connector,
                    session,
                    id,
                    cache,
                    ..
                } => {
                    return lazy_yubihsm_attestation_certificate(
                        connector.as_ref(),
                        session,
                        *id,
                        cache,
                    )
                    .map(AttributeValue::Cached);
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(bytes) = bytes {
            return Some(AttributeValue::Borrowed(bytes));
        }
        self.computed_attribute_value(attribute_type)
            .map(AttributeValue::Owned)
    }

    pub(crate) fn attribute_value(&self, attribute_type: CK_ATTRIBUTE_TYPE) -> Option<Vec<u8>> {
        self.read_attribute(attribute_type)
            .map(AttributeValue::into_owned)
    }

    fn computed_attribute_value(&self, attribute_type: CK_ATTRIBUTE_TYPE) -> Option<Vec<u8>> {
        match attribute_type {
            x if x == CKA_CLASS as CK_ATTRIBUTE_TYPE => Some(ulong_attribute(self.class)),
            x if x == CKA_PROFILE_ID as CK_ATTRIBUTE_TYPE => match self.material {
                KeyMaterial::Profile { profile_id } => Some(ulong_attribute(profile_id)),
                _ => None,
            },
            x if x == CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(ulong_attribute(self.key_type))
            }
            x if x == CKA_TOKEN as CK_ATTRIBUTE_TYPE => Some(bool_attribute(self.token)),
            x if x == CKA_PRIVATE as CK_ATTRIBUTE_TYPE => Some(bool_attribute(self.private)),
            x if x == CKA_ALWAYS_AUTHENTICATE as CK_ATTRIBUTE_TYPE
                && self.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS =>
            {
                Some(bool_attribute(match &self.material {
                    KeyMaterial::PivPrivate {
                        slot, pin_policy, ..
                    } => piv_effective_pin_policy(*slot, *pin_policy) == 3,
                    KeyMaterial::OpenPgpPrivate {
                        key_ref,
                        pin_policy,
                        ..
                    } => openpgp_signature_requires_context_specific_login(*key_ref, *pin_policy),
                    KeyMaterial::FidoResidentPrivate { .. }
                    | KeyMaterial::PreviewSignDerived { .. } => true,
                    _ => false,
                }))
            }
            x if x == CKA_ENCRYPT as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(bool_attribute(self.encrypt))
            }
            x if x == CKA_DECRYPT as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(bool_attribute(self.decrypt))
            }
            x if x == CKA_SIGN as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(bool_attribute(self.sign))
            }
            x if x == CKA_VERIFY as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(bool_attribute(self.verify))
            }
            x if x == CKA_DERIVE as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(bool_attribute(self.allows_derive()))
            }
            x if x == CKA_WRAP as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(bool_attribute(self.can_wrap()))
            }
            x if x == CKA_UNWRAP as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(bool_attribute(self.can_unwrap()))
            }
            x if x == CKA_ENCAPSULATE as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(bool_attribute(self.encapsulate))
            }
            x if x == CKA_DECAPSULATE as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(bool_attribute(self.decapsulate))
            }
            x if x == CKA_WRAP_WITH_TRUSTED as CK_ATTRIBUTE_TYPE
                && matches!(
                    self.class,
                    x if x == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                        || x == CKO_SECRET_KEY as CK_OBJECT_CLASS
                ) =>
            {
                Some(bool_attribute(self.wrap_with_trusted))
            }
            x if x == CKA_SIGN_RECOVER as CK_ATTRIBUTE_TYPE
                || x == CKA_VERIFY_RECOVER as CK_ATTRIBUTE_TYPE =>
            {
                Some(bool_attribute(false))
            }
            x if x == CKA_COPYABLE as CK_ATTRIBUTE_TYPE
                && matches!(
                    self.material,
                    KeyMaterial::YubiHsm { .. } | KeyMaterial::YubiHsmSessionObject { .. }
                ) =>
            {
                Some(bool_attribute(false))
            }
            x if x == CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE
                && matches!(self.material, KeyMaterial::OpenPgpPrivate { .. }) =>
            {
                Some(bool_attribute(true))
            }
            x if x == CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE && self.is_immutable_object() => {
                Some(bool_attribute(false))
            }
            x if x == CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE => Some(bool_attribute(true)),
            x if x == CKA_COPYABLE as CK_ATTRIBUTE_TYPE && self.is_immutable_object() => {
                Some(bool_attribute(false))
            }
            x if x == CKA_COPYABLE as CK_ATTRIBUTE_TYPE => Some(bool_attribute(true)),
            x if x == CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE && self.is_yubihsm_opaque() => {
                Some(bool_attribute(true))
            }
            x if x == CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE
                && matches!(
                    self.material,
                    KeyMaterial::PivPrivate { .. }
                        | KeyMaterial::PivCertificate { .. }
                        | KeyMaterial::PivData { .. }
                ) =>
            {
                Some(bool_attribute(true))
            }
            x if x == CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE && self.is_immutable_object() => {
                Some(bool_attribute(false))
            }
            x if x == CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE => Some(bool_attribute(true)),
            x if x == CKA_TRUSTED as CK_ATTRIBUTE_TYPE => Some(bool_attribute(false)),
            x if x == CKA_APPLICATION as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::YubiHsm { .. } if self.is_yubihsm_opaque() => {
                    Some(b"Opaque object".to_vec())
                }
                KeyMaterial::YubiHsm {
                    object_type: crate::YUBIHSM_TEMPLATE,
                    ..
                } => Some(b"Template object".to_vec()),
                KeyMaterial::YubiHsm { .. } => Some(b"YubiHSM object".to_vec()),
                KeyMaterial::PivData { .. } => Some(b"PIV".to_vec()),
                KeyMaterial::OpenPgpData { .. } => Some(b"OpenPGP".to_vec()),
                KeyMaterial::FidoCredential { .. } => {
                    Some(b"FIDO2 discoverable credential".to_vec())
                }
                _ => None,
            },
            x if x == CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::YubiHsm { .. } if self.is_yubihsm_opaque() => Some(Vec::new()),
                KeyMaterial::YubiHsm { .. } => Some(Vec::new()),
                KeyMaterial::PivData { object_id, .. } => {
                    piv::data_object_mapping(*object_id).and_then(piv::data_object_oid)
                }
                KeyMaterial::OpenPgpData { tag, .. } => Some(tag.to_be_bytes().to_vec()),
                _ => None,
            },
            x if x == CKA_PKCS11RS_PIV_OBJECT_TAG => match &self.material {
                KeyMaterial::PivData { object_id, .. } => Some(piv_object_tag(*object_id)),
                _ => None,
            },
            x if x == CKA_PKCS11RS_PREVIEW_SIGN_REGISTRATION => match &self.material {
                KeyMaterial::PreviewSignRegistration { registration, .. }
                | KeyMaterial::PreviewSignDerived { registration, .. } => {
                    registration.to_cbor().ok()
                }
                _ => None,
            },
            x if x == CKA_PKCS11RS_PREVIEW_SIGN_DERIVED_KEY => match &self.material {
                KeyMaterial::PreviewSignDerived { derived, .. } => derived.to_cbor().ok(),
                _ => None,
            },
            x if x == CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE && self.is_certificate_object() => {
                Some(ulong_attribute(CKC_X_509 as CK_ULONG))
            }
            x if x == CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::SoftwareSecret(value) | KeyMaterial::Secret(value) => {
                    Some(ulong_attribute(value.len() as CK_ULONG))
                }
                KeyMaterial::HsmAuthCredential { .. } => Some(ulong_attribute(32)),
                KeyMaterial::YubiHsm { length, .. }
                    if self.class == CKO_SECRET_KEY as CK_OBJECT_CLASS =>
                {
                    Some(ulong_attribute(*length as CK_ULONG))
                }
                KeyMaterial::YubiHsmSessionObject { length, .. }
                    if self.class == CKO_SECRET_KEY as CK_OBJECT_CLASS =>
                {
                    Some(ulong_attribute(*length as CK_ULONG))
                }
                _ => None,
            },
            x if x == CKA_SENSITIVE as CK_ATTRIBUTE_TYPE && self.has_sensitive_attributes() => {
                Some(bool_attribute(self.sensitive))
            }
            x if x == CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE && self.has_sensitive_attributes() => {
                Some(bool_attribute(
                    self.extractable && !self.is_nonextractable_key_object(),
                ))
            }
            x if x == CKA_ALWAYS_SENSITIVE as CK_ATTRIBUTE_TYPE
                && self.has_sensitive_attributes() =>
            {
                Some(bool_attribute(self.always_sensitive))
            }
            x if x == CKA_NEVER_EXTRACTABLE as CK_ATTRIBUTE_TYPE
                && self.has_sensitive_attributes() =>
            {
                Some(bool_attribute(self.never_extractable))
            }
            x if x == CKA_LOCAL as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(bool_attribute(self.local))
            }
            x if x == CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(ulong_attribute(
                    self.local
                        .then_some(self.key_gen_mechanism)
                        .flatten()
                        .unwrap_or(CK_UNAVAILABLE_INFORMATION as CK_MECHANISM_TYPE),
                ))
            }
            x if x == CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                self.allowed_mechanisms.as_ref().map(|mechanisms| {
                    mechanisms
                        .iter()
                        .flat_map(|mechanism| mechanism.to_ne_bytes())
                        .collect()
                })
            }
            x if x == CKA_START_DATE as CK_ATTRIBUTE_TYPE
                || x == CKA_END_DATE as CK_ATTRIBUTE_TYPE
                || x == CKA_WRAP_TEMPLATE as CK_ATTRIBUTE_TYPE
                || x == CKA_UNWRAP_TEMPLATE as CK_ATTRIBUTE_TYPE
                || x == CKA_DERIVE_TEMPLATE as CK_ATTRIBUTE_TYPE
                || x == CKA_PUBLIC_CRC64_VALUE as CK_ATTRIBUTE_TYPE
                || x == CKA_URL as CK_ATTRIBUTE_TYPE
                || x == CKA_HASH_OF_SUBJECT_PUBLIC_KEY as CK_ATTRIBUTE_TYPE
                || x == CKA_HASH_OF_ISSUER_PUBLIC_KEY as CK_ATTRIBUTE_TYPE =>
            {
                Some(Vec::new())
            }
            x if x == CKA_OBJECT_VALIDATION_FLAGS as CK_ATTRIBUTE_TYPE => Some(ulong_attribute(0)),
            x if x == CKA_JAVA_MIDP_SECURITY_DOMAIN as CK_ATTRIBUTE_TYPE => {
                Some(ulong_attribute(CK_SECURITY_DOMAIN_UNSPECIFIED as CK_ULONG))
            }
            x if x == CKA_NAME_HASH_ALGORITHM as CK_ATTRIBUTE_TYPE => {
                Some(ulong_attribute(CKM_SHA_1 as CK_ULONG))
            }
            x if x == CKA_SUBJECT as CK_ATTRIBUTE_TYPE && self.is_key_object() => Some(Vec::new()),
            x if x == CKA_MODULUS as CK_ATTRIBUTE_TYPE => match self.projected_public_key().ok() {
                Some(PublicKeyMaterial::Rsa(key)) => {
                    Some(key.n().to_be_bytes_trimmed_vartime().into_vec())
                }
                _ => match &self.material {
                    KeyMaterial::YubiHsm {
                        algorithm,
                        public_key,
                        ..
                    } if is_yubihsm_rsa(*algorithm) && !public_key.is_empty() => {
                        Some(public_key.clone())
                    }
                    _ => None,
                },
            },
            x if x == CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE => {
                match self.projected_public_key().ok() {
                    Some(PublicKeyMaterial::Rsa(key)) => {
                        Some(key.e().to_be_bytes_trimmed_vartime().into_vec())
                    }
                    _ => match &self.material {
                        KeyMaterial::YubiHsm { algorithm, .. } if is_yubihsm_rsa(*algorithm) => {
                            Some(vec![0x01, 0x00, 0x01])
                        }
                        _ => None,
                    },
                }
            }
            x if x == CKA_PRIVATE_EXPONENT as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(key)) => key
                    .rsa_private_components()
                    .ok()
                    .map(|values| values[0].to_vec()),
                _ => None,
            },
            x if x == CKA_PRIME_1 as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(key)) => key
                    .rsa_private_components()
                    .ok()
                    .map(|values| values[1].to_vec()),
                _ => None,
            },
            x if x == CKA_PRIME_2 as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(key)) => key
                    .rsa_private_components()
                    .ok()
                    .map(|values| values[2].to_vec()),
                _ => None,
            },
            x if x == CKA_EXPONENT_1 as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(key)) => key
                    .rsa_private_components()
                    .ok()
                    .map(|values| values[3].to_vec()),
                _ => None,
            },
            x if x == CKA_EXPONENT_2 as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(key)) => key
                    .rsa_private_components()
                    .ok()
                    .map(|values| values[4].to_vec()),
                _ => None,
            },
            x if x == CKA_COEFFICIENT as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(key)) => key
                    .rsa_private_components()
                    .ok()
                    .map(|values| values[5].to_vec()),
                _ => None,
            },
            x if x == CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE => {
                match self.projected_public_key().ok() {
                    Some(PublicKeyMaterial::Rsa(key)) => {
                        Some(ulong_attribute((key.size() * 8) as CK_ULONG))
                    }
                    _ => match &self.material {
                        KeyMaterial::YubiHsm {
                            algorithm,
                            public_key,
                            ..
                        } if is_yubihsm_rsa(*algorithm) && !public_key.is_empty() => {
                            Some(ulong_attribute((public_key.len() * 8) as CK_ULONG))
                        }
                        _ => None,
                    },
                }
            }
            x if x == CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE => {
                match self.projected_public_key().ok() {
                    Some(PublicKeyMaterial::Ec { parameters, .. }) => Some(parameters),
                    _ => match &self.material {
                        KeyMaterial::YubiHsm { algorithm, .. } => {
                            yubihsm_ec_parameters(*algorithm).map(<[u8]>::to_vec)
                        }
                        _ => None,
                    },
                }
            }
            x if x == CKA_EC_POINT as CK_ATTRIBUTE_TYPE
                && self.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS =>
            {
                match self.projected_public_key().ok() {
                    Some(PublicKeyMaterial::Ec { public_key, .. }) if !public_key.is_empty() => {
                        let point = if self.key_type == CKK_EC as CK_KEY_TYPE {
                            let mut point = Vec::with_capacity(public_key.len() + 1);
                            point.push(0x04);
                            point.extend_from_slice(&public_key);
                            point
                        } else {
                            public_key
                        };
                        der_octet_string(&point)
                    }
                    _ => match &self.material {
                        KeyMaterial::YubiHsm {
                            algorithm,
                            public_key,
                            ..
                        } if is_yubihsm_ec(*algorithm) && !public_key.is_empty() => {
                            let mut point = Vec::with_capacity(public_key.len() + 1);
                            point.push(0x04);
                            point.extend_from_slice(public_key);
                            der_octet_string(&point)
                        }
                        KeyMaterial::YubiHsm {
                            algorithm,
                            public_key,
                            ..
                        } if is_yubihsm_edwards(*algorithm) && !public_key.is_empty() => {
                            der_octet_string(public_key)
                        }
                        KeyMaterial::YubiHsm {
                            algorithm,
                            public_key,
                            ..
                        } if is_yubihsm_montgomery(*algorithm) && !public_key.is_empty() => {
                            der_octet_string(public_key)
                        }
                        _ => None,
                    },
                }
            }
            x if x == CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE => {
                match self.projected_public_key().ok() {
                    Some(PublicKeyMaterial::MlDsa { parameter_set, .. }) => {
                        Some(ulong_attribute(parameter_set))
                    }
                    Some(PublicKeyMaterial::SlhDsa { parameter_set, .. }) => {
                        Some(ulong_attribute(parameter_set_id(parameter_set)))
                    }
                    Some(PublicKeyMaterial::MlKem { parameter_set, .. }) => {
                        Some(ulong_attribute(parameter_set))
                    }
                    _ => None,
                }
            }
            x if x == CKA_SEED as CK_ATTRIBUTE_TYPE => match &self.material {
                KeyMaterial::SoftwarePrivate(key) => key
                    .ml_dsa_seed()
                    .or_else(|| key.ml_kem_seed())
                    .or_else(|| key.hybrid_kem_seed()),
                _ => None,
            },
            x if x == CKA_YUBICO_HSMAUTH_RETRIES => match &self.material {
                KeyMaterial::HsmAuthCredential { retries, .. } => {
                    Some(ulong_attribute(*retries as CK_ULONG))
                }
                _ => None,
            },
            x if x == CKA_YUBICO_HSMAUTH_TOUCH_REQUIRED => match &self.material {
                KeyMaterial::HsmAuthCredential { touch_required, .. } => {
                    Some(bool_attribute(*touch_required))
                }
                _ => None,
            },
            x if x == CKA_YUBICO_TOUCH_POLICY => match &self.material {
                KeyMaterial::PivPrivate { touch_policy, .. } => {
                    Some(ulong_attribute(*touch_policy as CK_ULONG))
                }
                KeyMaterial::OpenPgpPrivate { touch_policy, .. } => {
                    Some(ulong_attribute(*touch_policy as CK_ULONG))
                }
                _ => None,
            },
            x if x == CKA_YUBICO_PIN_POLICY => match &self.material {
                KeyMaterial::PivPrivate { pin_policy, .. } => {
                    Some(ulong_attribute(*pin_policy as CK_ULONG))
                }
                _ => None,
            },
            x if x == CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE && self.is_key_object() => {
                Some(self.public_key_info().unwrap_or_default())
            }
            x if x == CKA_CHECK_VALUE as CK_ATTRIBUTE_TYPE
                && self.class == CKO_SECRET_KEY as CK_OBJECT_CLASS =>
            {
                Some(Vec::new())
            }
            x if x == CKA_VALUE as CK_ATTRIBUTE_TYPE
                || x == CKA_CERTIFICATE_CATEGORY as CK_ATTRIBUTE_TYPE
                || x == CKA_CHECK_VALUE as CK_ATTRIBUTE_TYPE
                || x == CKA_SUBJECT as CK_ATTRIBUTE_TYPE
                || x == CKA_ISSUER as CK_ATTRIBUTE_TYPE
                || x == CKA_SERIAL_NUMBER as CK_ATTRIBUTE_TYPE
                || x == CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE =>
            {
                match &self.material {
                    KeyMaterial::SoftwarePrivate(key) if x == CKA_VALUE as CK_ATTRIBUTE_TYPE => {
                        key.private_value()
                    }
                    KeyMaterial::Certificate { value, .. } => piv_certificate_attribute(value, x),
                    KeyMaterial::PivCertificate { value, .. }
                    | KeyMaterial::OpenPgpCertificate { value }
                    | KeyMaterial::IssuerSecurityDomainCertificate { value } => {
                        piv_certificate_attribute(value, x)
                    }
                    KeyMaterial::PivAttestation {
                        connector,
                        slot,
                        algorithm,
                        cache,
                    } => lazy_piv_attestation_certificate(
                        connector.as_ref(),
                        *slot,
                        *algorithm,
                        cache,
                    )
                    .and_then(|value| piv_certificate_attribute(&value, x)),
                    KeyMaterial::YubiHsmAttestation {
                        connector,
                        session,
                        id,
                        cache,
                        ..
                    } => lazy_yubihsm_attestation_certificate(
                        connector.as_ref(),
                        session,
                        *id,
                        cache,
                    )
                    .and_then(|value| piv_certificate_attribute(&value, x)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub(crate) fn is_key_object(&self) -> bool {
        self.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
            || self.class == CKO_OTP_KEY as CK_OBJECT_CLASS
            || self.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
            || self.class == CKO_SECRET_KEY as CK_OBJECT_CLASS
    }

    pub(crate) fn can_wrap(&self) -> bool {
        self.wrap
            || matches!(
                &self.material,
                KeyMaterial::YubiHsm {
                    object_type,
                    algorithm,
                    capabilities,
                    ..
                } if yubihsm_capabilities_to_attributes(*object_type, *algorithm, capabilities).wrap
            )
    }

    pub(crate) fn can_unwrap(&self) -> bool {
        self.unwrap
            || matches!(
                &self.material,
                KeyMaterial::YubiHsm {
                    object_type,
                    algorithm,
                    capabilities,
                    ..
                } if yubihsm_capabilities_to_attributes(*object_type, *algorithm, capabilities).unwrap
            )
    }

    pub(crate) fn is_nonextractable_key_object(&self) -> bool {
        (self.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
            || self.class == CKO_SECRET_KEY as CK_OBJECT_CLASS)
            && !matches!(&self.material, KeyMaterial::SoftwarePrivate(_))
            && !matches!(&self.material, KeyMaterial::SoftwareSecret(_))
            && !matches!(&self.material, KeyMaterial::YubiHsmSessionObject { .. })
            && !matches!(
                &self.material,
                KeyMaterial::YubiHsm { capabilities, .. }
                    if yubihsm_capability(capabilities, 0x10)
            )
    }

    pub(crate) fn is_certificate_object(&self) -> bool {
        self.class == CKO_CERTIFICATE as CK_OBJECT_CLASS
    }

    pub(crate) fn is_yubihsm_opaque(&self) -> bool {
        matches!(
            self.material,
            KeyMaterial::YubiHsm {
                object_type: YUBIHSM_OPAQUE,
                ..
            }
        )
    }

    pub(crate) fn is_yubihsm_public_projection(&self) -> bool {
        matches!(
            self.material,
            KeyMaterial::YubiHsm {
                object_type: YUBIHSM_PUBLIC_KEY | YUBIHSM_WRAP_KEY_PUBLIC,
                ..
            }
        )
    }

    pub(crate) fn is_immutable_object(&self) -> bool {
        matches!(
            &self.material,
            KeyMaterial::Profile { .. }
                | KeyMaterial::OathCredential(_)
                | KeyMaterial::PlatformPrivate(_)
                | KeyMaterial::PivPrivate { .. }
                | KeyMaterial::PivCertificate { .. }
                | KeyMaterial::PivAttestation { .. }
                | KeyMaterial::PivData { .. }
                | KeyMaterial::OpenPgpPrivate { .. }
                | KeyMaterial::OpenPgpCertificate { .. }
                | KeyMaterial::OpenPgpData { .. }
                | KeyMaterial::IssuerSecurityDomainData { .. }
                | KeyMaterial::IssuerSecurityDomainCertificate { .. }
                | KeyMaterial::FidoCredential { .. }
                | KeyMaterial::FidoResidentPrivate { .. }
                | KeyMaterial::HsmAuthCredential { .. }
                | KeyMaterial::YubiHsmAttestation { .. }
        )
    }

    pub(crate) fn set_attribute_value(&mut self, attribute: &CK_ATTRIBUTE) -> Result<(), CK_RV> {
        let value = read_attribute_value(attribute)?;
        if let KeyMaterial::Data {
            application,
            object_id,
            value: data,
            ..
        } = &mut self.material
        {
            match attribute.type_ {
                x if x == CKA_APPLICATION as CK_ATTRIBUTE_TYPE => {
                    *application = value;
                    return Ok(());
                }
                x if x == CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE => {
                    *object_id = value;
                    return Ok(());
                }
                x if x == CKA_VALUE as CK_ATTRIBUTE_TYPE => {
                    *data = Zeroizing::new(value);
                    return Ok(());
                }
                x if x == CKA_ID as CK_ATTRIBUTE_TYPE => {
                    return Err(CKR_ATTRIBUTE_TYPE_INVALID as CK_RV);
                }
                _ => {}
            }
        }
        match attribute.type_ {
            x if x == CKA_LABEL as CK_ATTRIBUTE_TYPE => {
                self.label =
                    String::from_utf8(value).map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID as CK_RV)?;
                Ok(())
            }
            x if x == CKA_ID as CK_ATTRIBUTE_TYPE => {
                self.id = value;
                Ok(())
            }
            x if x == CKA_SENSITIVE as CK_ATTRIBUTE_TYPE => {
                if !self.has_sensitive_attributes() {
                    return Err(CKR_ATTRIBUTE_TYPE_INVALID as CK_RV);
                }
                let requested = read_bool_template_attribute(attribute)?;
                if self.sensitive && !requested {
                    return Err(CKR_ATTRIBUTE_READ_ONLY as CK_RV);
                }
                self.sensitive = requested;
                Ok(())
            }
            x if x == CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE => {
                if !self.has_sensitive_attributes() {
                    return Err(CKR_ATTRIBUTE_TYPE_INVALID as CK_RV);
                }
                let requested = read_bool_template_attribute(attribute)?;
                if self.is_nonextractable_key_object() && requested {
                    return Err(CKR_ATTRIBUTE_READ_ONLY as CK_RV);
                }
                if !self.extractable && requested {
                    return Err(CKR_ATTRIBUTE_READ_ONLY as CK_RV);
                }
                self.extractable = requested;
                Ok(())
            }
            x if self.supports_attribute(x) => Err(CKR_ATTRIBUTE_READ_ONLY as CK_RV),
            _ => Err(CKR_ATTRIBUTE_TYPE_INVALID as CK_RV),
        }
    }

    /// History for one-way derivation; reversible composition has stricter rules.
    pub(crate) fn set_derived_history(&mut self, base: &Self, mechanism: CK_MECHANISM_TYPE) {
        self.always_sensitive = base.always_sensitive && self.sensitive;
        self.never_extractable = base.never_extractable && !self.extractable;
        self.local = false;
        self.key_gen_mechanism = Some(mechanism);
    }

    pub(crate) fn set_copy_attribute_value(
        &mut self,
        attribute: &CK_ATTRIBUTE,
    ) -> Result<(), CK_RV> {
        match attribute.type_ {
            x if x == CKA_TOKEN as CK_ATTRIBUTE_TYPE => {
                self.token = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_PRIVATE as CK_ATTRIBUTE_TYPE => {
                self.private = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            _ => self.set_attribute_value(attribute),
        }
    }
}

pub(crate) fn rsa_public_key_material(
    material: &KeyMaterial,
) -> Result<Option<RsaPublicKey>, Error> {
    match material {
        KeyMaterial::Public(PublicKeyMaterial::Rsa(key)) => Ok(Some(key.clone())),
        KeyMaterial::YubiHsm {
            object_type: YUBIHSM_PUBLIC_KEY,
            algorithm,
            public_key,
            ..
        } if is_yubihsm_rsa(*algorithm) && !public_key.is_empty() => RsaPublicKey::new(
            rsa::BoxedUint::from_be_slice_vartime(public_key),
            rsa::BoxedUint::from(65537u32),
        )
        .map(Some)
        .map_err(|_| Error::from(CKR_DATA_INVALID)),
        _ => Ok(None),
    }
}

pub(crate) fn validate_software_secret_length(
    key_type: CK_KEY_TYPE,
    length: usize,
) -> Result<(), Error> {
    let valid = if key_type == CKK_AES as CK_KEY_TYPE {
        matches!(length, 16 | 24 | 32)
    } else if key_type == CKK_DES3 as CK_KEY_TYPE {
        length == 24
    } else if key_type == CKK_GENERIC_SECRET as CK_KEY_TYPE || crate::is_hmac_key_type(key_type) {
        (1..=1024).contains(&length)
    } else {
        return Err(CKR_KEY_TYPE_INCONSISTENT.into());
    };
    if !valid {
        return Err(CKR_KEY_SIZE_RANGE.into());
    }
    Ok(())
}

pub(crate) fn validate_new_object_access(
    object: &TokenObject,
    session_flags: CK_FLAGS,
    logged_in: bool,
) -> Result<(), Error> {
    if object.private && !logged_in {
        return Err(CKR_USER_NOT_LOGGED_IN.into());
    }
    if object.token && session_flags & CKF_RW_SESSION as CK_FLAGS == 0 {
        return Err(CKR_SESSION_READ_ONLY.into());
    }
    Ok(())
}

impl TokenObjectTemplate {
    pub(crate) fn apply_attribute(&mut self, attribute: &CK_ATTRIBUTE) -> Result<(), CK_RV> {
        match attribute.type_ {
            x if x == CKA_UNIQUE_ID as CK_ATTRIBUTE_TYPE => Err(CKR_ATTRIBUTE_READ_ONLY as CK_RV),
            x if x == CKA_CLASS as CK_ATTRIBUTE_TYPE => {
                self.class = Some(read_ulong_template_attribute(attribute)?);
                Ok(())
            }
            x if x == CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE => {
                self.key_type = Some(read_ulong_template_attribute(attribute)?);
                Ok(())
            }
            x if x == CKA_LABEL as CK_ATTRIBUTE_TYPE => {
                self.label = String::from_utf8(read_attribute_value(attribute)?)
                    .map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID as CK_RV)?;
                Ok(())
            }
            x if x == CKA_ID as CK_ATTRIBUTE_TYPE => {
                self.id = read_attribute_value(attribute)?;
                Ok(())
            }
            x if x == CKA_TOKEN as CK_ATTRIBUTE_TYPE => {
                self.token = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_PRIVATE as CK_ATTRIBUTE_TYPE => {
                self.private = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_ENCRYPT as CK_ATTRIBUTE_TYPE => {
                self.encrypt = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_DECRYPT as CK_ATTRIBUTE_TYPE => {
                self.decrypt = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_SIGN as CK_ATTRIBUTE_TYPE => {
                self.sign = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_VERIFY as CK_ATTRIBUTE_TYPE => {
                self.verify = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_DERIVE as CK_ATTRIBUTE_TYPE => {
                self.derive = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_WRAP as CK_ATTRIBUTE_TYPE => {
                self.wrap = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_UNWRAP as CK_ATTRIBUTE_TYPE => {
                self.unwrap = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_ENCAPSULATE as CK_ATTRIBUTE_TYPE => {
                self.encapsulate = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_DECAPSULATE as CK_ATTRIBUTE_TYPE => {
                self.decapsulate = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_WRAP_WITH_TRUSTED as CK_ATTRIBUTE_TYPE => {
                self.wrap_with_trusted = read_bool_template_attribute(attribute)?;
                Ok(())
            }
            x if x == CKA_WRAP_TEMPLATE as CK_ATTRIBUTE_TYPE => {
                self.policy_templates.wrap = Some(read_policy_template_attribute(attribute)?);
                Ok(())
            }
            x if x == CKA_UNWRAP_TEMPLATE as CK_ATTRIBUTE_TYPE => {
                self.policy_templates.unwrap = Some(read_policy_template_attribute(attribute)?);
                Ok(())
            }
            x if x == CKA_DERIVE_TEMPLATE as CK_ATTRIBUTE_TYPE => {
                self.policy_templates.derive = Some(read_policy_template_attribute(attribute)?);
                Ok(())
            }
            x if x == CKA_SENSITIVE as CK_ATTRIBUTE_TYPE => {
                self.sensitive = Some(read_bool_template_attribute(attribute)?);
                Ok(())
            }
            x if x == CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE => {
                self.extractable = Some(read_bool_template_attribute(attribute)?);
                Ok(())
            }
            x if x == CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE => {
                let value = read_attribute_value(attribute)?;
                let width = std::mem::size_of::<CK_MECHANISM_TYPE>();
                if !crate::is_multiple_of(value.len(), width) {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV);
                }
                let mut mechanisms = value
                    .chunks_exact(width)
                    .map(|bytes| {
                        let mut encoded = [0; std::mem::size_of::<CK_MECHANISM_TYPE>()];
                        encoded.copy_from_slice(bytes);
                        CK_MECHANISM_TYPE::from_ne_bytes(encoded)
                    })
                    .collect::<Vec<_>>();
                mechanisms.sort_unstable();
                if mechanisms.windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err(CKR_TEMPLATE_INCONSISTENT as CK_RV);
                }
                self.allowed_mechanisms = Some(mechanisms);
                Ok(())
            }
            _ => Err(CKR_ATTRIBUTE_TYPE_INVALID as CK_RV),
        }
    }

    pub(crate) fn into_object(self) -> Result<TokenObject, CK_RV> {
        self.into_object_with_software_secret_policy(false)
    }

    pub(crate) fn into_software_secret_object(self) -> Result<TokenObject, CK_RV> {
        self.into_object_with_software_secret_policy(true)
    }

    fn into_object_with_software_secret_policy(
        self,
        software_secret: bool,
    ) -> Result<TokenObject, CK_RV> {
        let sensitive = self.sensitive.unwrap_or(false);
        let class = self.class.ok_or(CKR_TEMPLATE_INCOMPLETE as CK_RV)?;
        let nonextractable_key = class == CKO_SECRET_KEY as CK_OBJECT_CLASS;
        let private_key = class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS;
        if self.wrap_with_trusted
            && !matches!(
                class,
                x if x == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                    || x == CKO_SECRET_KEY as CK_OBJECT_CLASS
            )
        {
            return Err(CKR_TEMPLATE_INCONSISTENT as CK_RV);
        }
        if self.policy_templates.wrap.is_some()
            && class != CKO_PUBLIC_KEY as CK_OBJECT_CLASS
            && class != CKO_SECRET_KEY as CK_OBJECT_CLASS
            || self.policy_templates.unwrap.is_some()
                && class != CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && class != CKO_SECRET_KEY as CK_OBJECT_CLASS
            || self.policy_templates.derive.is_some()
                && class != CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && class != CKO_SECRET_KEY as CK_OBJECT_CLASS
        {
            return Err(CKR_TEMPLATE_INCONSISTENT as CK_RV);
        }
        let extractable = self
            .extractable
            .unwrap_or(!(private_key || (nonextractable_key && !software_secret)));
        if nonextractable_key && !software_secret && extractable {
            return Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV);
        }
        Ok(TokenObject {
            slot_id: None,
            unique_id: String::new(),
            class,
            key_type: self.key_type.ok_or(CKR_TEMPLATE_INCOMPLETE as CK_RV)?,
            label: self.label,
            id: self.id,
            token: self.token,
            private: self.private,
            encrypt: self.encrypt,
            decrypt: self.decrypt,
            sign: self.sign,
            verify: self.verify,
            derive: self.derive,
            wrap: self.wrap,
            unwrap: self.unwrap,
            encapsulate: self.encapsulate,
            decapsulate: self.decapsulate,
            sensitive,
            extractable,
            always_sensitive: sensitive,
            never_extractable: !extractable || (nonextractable_key && !software_secret),
            local: false,
            key_gen_mechanism: None,
            allowed_mechanisms: self.allowed_mechanisms,
            wrap_with_trusted: self.wrap_with_trusted,
            policy_templates: self.policy_templates,
            creator_session: None,
            public_key: None,
            rp_id: None,
            material: KeyMaterial::None,
        })
    }
}

pub(crate) fn read_attribute_value(attribute: &CK_ATTRIBUTE) -> Result<Vec<u8>, CK_RV> {
    // CK_UNAVAILABLE_INFORMATION is a length sentinel, never an input slice size.
    if attribute.ulValueLen == CK_UNAVAILABLE_INFORMATION as CK_ULONG
        || attribute.ulValueLen as u128 > isize::MAX as u128
    {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV);
    }
    if attribute.ulValueLen > 0 && attribute.pValue.is_null() {
        return Err(CKR_ARGUMENTS_BAD as CK_RV);
    }
    let value = if attribute.ulValueLen == 0 {
        &[]
    } else {
        // SAFETY: The caller keeps attribute.pValue readable for its declared length until this
        // operation returns.
        unsafe {
            slice::from_raw_parts(attribute.pValue as *const u8, attribute.ulValueLen as usize)
        }
    };
    Ok(value.to_vec())
}

fn key_metadata_error(error: KeyMetadataError) -> CK_RV {
    match error {
        KeyMetadataError::UnsupportedAttribute(_) => CKR_ATTRIBUTE_TYPE_INVALID as CK_RV,
        _ => CKR_ATTRIBUTE_VALUE_INVALID as CK_RV,
    }
}

fn semantic_native_value(
    attribute: CK_ATTRIBUTE_TYPE,
    bytes: &[u8],
) -> Result<KeyAttributeValue, CK_RV> {
    match attribute_kind(cryptoki_ulong_to_u64(attribute)).map_err(key_metadata_error)? {
        AttributeKind::Boolean if bytes.len() == std::mem::size_of::<CK_BBOOL>() => {
            match bytes[0] {
                x if x == CK_FALSE as CK_BBOOL => Ok(KeyAttributeValue::Boolean(false)),
                x if x == CK_TRUE as CK_BBOOL => Ok(KeyAttributeValue::Boolean(true)),
                _ => Err(CKR_DATA_INVALID as CK_RV),
            }
        }
        AttributeKind::Unsigned if bytes.len() == std::mem::size_of::<CK_ULONG>() => {
            let mut encoded = [0; std::mem::size_of::<CK_ULONG>()];
            encoded.copy_from_slice(bytes);
            Ok(KeyAttributeValue::Unsigned(cryptoki_ulong_to_u64(
                CK_ULONG::from_ne_bytes(encoded),
            )))
        }
        AttributeKind::Bytes => Ok(KeyAttributeValue::Bytes(bytes.to_vec())),
        AttributeKind::Text => String::from_utf8(bytes.to_vec())
            .map(KeyAttributeValue::Text)
            .map_err(|_| CKR_DATA_INVALID as CK_RV),
        AttributeKind::Mechanisms
            if crate::is_multiple_of(bytes.len(), std::mem::size_of::<CK_MECHANISM_TYPE>()) =>
        {
            let values = bytes
                .as_chunks::<{ std::mem::size_of::<CK_MECHANISM_TYPE>() }>()
                .0
                .iter()
                .map(|bytes| {
                    let mut encoded = [0; std::mem::size_of::<CK_MECHANISM_TYPE>()];
                    encoded.copy_from_slice(bytes);
                    cryptoki_ulong_to_u64(CK_MECHANISM_TYPE::from_ne_bytes(encoded))
                })
                .collect();
            Ok(KeyAttributeValue::Mechanisms(values))
        }
        _ => Err(CKR_DATA_INVALID as CK_RV),
    }
}

pub(crate) fn key_attribute_native_value(value: &KeyAttributeValue) -> Result<Vec<u8>, CK_RV> {
    match value {
        KeyAttributeValue::Boolean(value) => Ok(bool_attribute(*value)),
        KeyAttributeValue::Unsigned(value) => policy_u64_to_ulong(*value)
            .map(ulong_attribute)
            .ok_or(CKR_DATA_INVALID as CK_RV),
        KeyAttributeValue::Bytes(value) => Ok(value.clone()),
        KeyAttributeValue::Text(value) => Ok(value.as_bytes().to_vec()),
        KeyAttributeValue::Mechanisms(values) => values
            .iter()
            .copied()
            .map(CK_MECHANISM_TYPE::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map(|values| {
                values
                    .iter()
                    .flat_map(|value| value.to_ne_bytes())
                    .collect()
            })
            .map_err(|_| CKR_DATA_INVALID as CK_RV),
        KeyAttributeValue::Template(_) => Err(CKR_DATA_INVALID as CK_RV),
    }
}

fn policy_u64_to_ulong(value: u64) -> Option<CK_ULONG> {
    #[cfg(any(windows, target_pointer_width = "32"))]
    {
        CK_ULONG::try_from(value).ok()
    }
    #[cfg(all(not(windows), target_pointer_width = "64"))]
    {
        Some(value)
    }
}

#[derive(Debug)]
struct OwnedPolicyAttribute {
    type_: CK_ATTRIBUTE_TYPE,
    value: Vec<u8>,
    nested: Option<OwnedPolicyTemplate>,
}

#[derive(Debug)]
pub(crate) struct OwnedPolicyTemplate {
    attributes: Vec<OwnedPolicyAttribute>,
    ffi: Vec<CK_ATTRIBUTE>,
}

impl OwnedPolicyTemplate {
    pub(crate) fn from_semantic(template: &KeyAttributes) -> Result<Self, CK_RV> {
        let mut attributes = Vec::with_capacity(template.iter().count());
        for (type_, value) in template.iter() {
            let type_ = policy_u64_to_ulong(*type_).ok_or(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV)?;
            let (value, nested) = match value {
                KeyAttributeValue::Template(nested) => {
                    (Vec::new(), Some(Self::from_semantic(nested)?))
                }
                value => (key_attribute_native_value(value)?, None),
            };
            attributes.push(OwnedPolicyAttribute {
                type_,
                value,
                nested,
            });
        }
        Ok(Self {
            attributes,
            ffi: Vec::new(),
        })
    }

    fn refresh(&mut self) {
        for attribute in &mut self.attributes {
            if let Some(nested) = &mut attribute.nested {
                nested.refresh();
            }
        }
        self.ffi.clear();
        self.ffi.reserve(self.attributes.len());
        for attribute in &mut self.attributes {
            let (pointer, length) = match &mut attribute.nested {
                Some(nested) => (
                    nested.ffi.as_mut_ptr().cast(),
                    nested.ffi.len() * std::mem::size_of::<CK_ATTRIBUTE>(),
                ),
                None => (attribute.value.as_mut_ptr().cast(), attribute.value.len()),
            };
            self.ffi.push(CK_ATTRIBUTE {
                type_: attribute.type_,
                pValue: pointer,
                ulValueLen: length as CK_ULONG,
            });
        }
    }

    pub(crate) fn as_slice(&mut self) -> &[CK_ATTRIBUTE] {
        self.refresh();
        &self.ffi
    }
}

pub(crate) fn merge_policy_template(
    caller: &[CK_ATTRIBUTE],
    policy: Option<&KeyAttributes>,
) -> Result<OwnedPolicyTemplate, Error> {
    let mut merged = read_semantic_template(caller).map_err(Error::from)?;
    if let Some(policy) = policy {
        for (type_, value) in policy.iter() {
            if let Some(supplied) = merged.get(*type_) {
                if supplied != value {
                    return Err(CKR_TEMPLATE_INCONSISTENT.into());
                }
            } else {
                merged
                    .insert_template(*type_, value.clone())
                    .map_err(|_| Error::from(CKR_TEMPLATE_INCONSISTENT))?;
            }
        }
    }
    OwnedPolicyTemplate::from_semantic(&merged).map_err(Error::from)
}

fn read_policy_template_attribute(attribute: &CK_ATTRIBUTE) -> Result<KeyAttributes, CK_RV> {
    read_policy_template(attribute, 0)
}

fn read_policy_value(attribute: &CK_ATTRIBUTE) -> Result<Vec<u8>, CK_RV> {
    // SAFETY: The caller keeps attribute.pValue readable for its declared length until this
    // operation returns.
    let value = unsafe {
        crate::from_raw_parts(
            attribute.pValue.cast::<u8>().cast_const(),
            attribute.ulValueLen as usize,
        )
    }
    .map_err(CK_RV::from)?;
    Ok(value.to_vec())
}

fn read_policy_bool(attribute: &CK_ATTRIBUTE) -> Result<bool, CK_RV> {
    if attribute.ulValueLen as usize != std::mem::size_of::<CK_BBOOL>() {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV);
    }
    match read_policy_value(attribute)?[0] {
        x if x == CK_FALSE as CK_BBOOL => Ok(false),
        x if x == CK_TRUE as CK_BBOOL => Ok(true),
        _ => Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV),
    }
}

fn read_policy_ulong(attribute: &CK_ATTRIBUTE) -> Result<CK_ULONG, CK_RV> {
    if attribute.ulValueLen as usize != std::mem::size_of::<CK_ULONG>() {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV);
    }
    let value = read_policy_value(attribute)?;
    let mut bytes = [0; std::mem::size_of::<CK_ULONG>()];
    bytes.copy_from_slice(&value);
    Ok(CK_ULONG::from_ne_bytes(bytes))
}

fn read_policy_template(attribute: &CK_ATTRIBUTE, depth: usize) -> Result<KeyAttributes, CK_RV> {
    let width = std::mem::size_of::<CK_ATTRIBUTE>();
    if depth >= 4 || !crate::is_multiple_of(attribute.ulValueLen as usize, width) {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV);
    }
    let count = attribute.ulValueLen as usize / width;
    if count > 256 {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV);
    }
    // SAFETY: The caller keeps attribute.pValue readable for its declared length until this
    // operation returns.
    let nested = unsafe { crate::from_raw_parts(attribute.pValue.cast::<CK_ATTRIBUTE>(), count) }
        .map_err(CK_RV::from)?;
    read_semantic_template_at_depth(nested, depth)
}

pub(crate) fn read_semantic_template(items: &[CK_ATTRIBUTE]) -> Result<KeyAttributes, CK_RV> {
    read_semantic_template_at_depth(items, 0)
}

fn read_semantic_template_at_depth(
    nested: &[CK_ATTRIBUTE],
    depth: usize,
) -> Result<KeyAttributes, CK_RV> {
    let mut result = KeyAttributes::new();
    for item in nested {
        let kind = attribute_kind(cryptoki_ulong_to_u64(item.type_)).map_err(key_metadata_error)?;
        let value = match kind {
            AttributeKind::Boolean => KeyAttributeValue::Boolean(read_policy_bool(item)?),
            AttributeKind::Unsigned => {
                KeyAttributeValue::Unsigned(cryptoki_ulong_to_u64(read_policy_ulong(item)?))
            }
            AttributeKind::Bytes => KeyAttributeValue::Bytes(read_policy_value(item)?),
            AttributeKind::Text => KeyAttributeValue::Text(
                String::from_utf8(read_policy_value(item)?)
                    .map_err(|_| CKR_ATTRIBUTE_VALUE_INVALID as CK_RV)?,
            ),
            AttributeKind::Mechanisms => {
                let bytes = read_policy_value(item)?;
                let mechanism_width = std::mem::size_of::<CK_MECHANISM_TYPE>();
                if !crate::is_multiple_of(bytes.len(), mechanism_width) {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV);
                }
                let mut mechanisms = bytes
                    .chunks_exact(mechanism_width)
                    .map(|bytes| {
                        let mut encoded = [0; std::mem::size_of::<CK_MECHANISM_TYPE>()];
                        encoded.copy_from_slice(bytes);
                        cryptoki_ulong_to_u64(CK_MECHANISM_TYPE::from_ne_bytes(encoded))
                    })
                    .collect::<Vec<_>>();
                mechanisms.sort_unstable();
                if mechanisms.windows(2).any(|pair| pair[0] == pair[1]) {
                    return Err(CKR_TEMPLATE_INCONSISTENT as CK_RV);
                }
                KeyAttributeValue::Mechanisms(mechanisms)
            }
            AttributeKind::Template => {
                KeyAttributeValue::Template(read_policy_template(item, depth + 1)?)
            }
        };
        if result
            .insert_template(cryptoki_ulong_to_u64(item.type_), value)
            .map_err(key_metadata_error)?
            .is_some()
        {
            return Err(CKR_TEMPLATE_INCONSISTENT as CK_RV);
        }
    }
    Ok(result)
}

pub(crate) fn read_ulong_template_attribute(attribute: &CK_ATTRIBUTE) -> Result<CK_ULONG, CK_RV> {
    if attribute.ulValueLen as usize != ::std::mem::size_of::<CK_ULONG>() {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV);
    }
    let value = read_attribute_value(attribute)?;
    let mut bytes = [0u8; ::std::mem::size_of::<CK_ULONG>()];
    bytes.copy_from_slice(&value);
    Ok(CK_ULONG::from_ne_bytes(bytes))
}

pub(crate) fn read_bool_template_attribute(attribute: &CK_ATTRIBUTE) -> Result<bool, CK_RV> {
    if attribute.ulValueLen as usize != ::std::mem::size_of::<CK_BBOOL>() {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV);
    }
    let value = read_attribute_value(attribute)?[0];
    match value {
        x if x == CK_FALSE as CK_BBOOL => Ok(false),
        x if x == CK_TRUE as CK_BBOOL => Ok(true),
        _ => Err(CKR_ATTRIBUTE_VALUE_INVALID as CK_RV),
    }
}

#[cfg(test)]
mod post_quantum_tests {
    use super::*;

    #[test]
    fn ml_dsa_44_key_generation_matches_nist_acvp_fips_204() {
        // NIST ACVP-Server, ML-DSA-keyGen-FIPS204, tgId 1 / tcId 1, pinned at:
        // https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-DSA-keyGen-FIPS204/{prompt,expectedResults}.json
        // The assertion uses SHA-256(pk) only to keep a 1,312-byte public-key literal out of
        // the source; the digest was computed directly from that expectedResults.json value.
        let seed: [u8; 32] =
            crate::parse_hex("7194B13C95231010AFD2C909992BD2003BA6F437C3886BDBE3F6B867A14BA161")
                .unwrap()
                .try_into()
                .unwrap();
        let material = SoftwarePrivateKeyMaterial::Signing(
            SoftwareSigningKey::from_serialized(
                SignatureScheme::MlDsa(MlDsaParameterSet::MlDsa44),
                &seed,
            )
            .unwrap(),
        );
        let PublicKeyMaterial::MlDsa {
            parameter_set,
            public_key,
        } = material.public_key().unwrap()
        else {
            panic!("ML-DSA key projected to the wrong public-key type");
        };
        assert_eq!(parameter_set, CKP_ML_DSA_44 as CK_ML_DSA_PARAMETER_SET_TYPE);
        assert_eq!(
            software_key_core::digest::HashAlgorithm::Sha256
                .digest(&public_key)
                .as_slice(),
            crate::parse_hex("838b88b6ac41e2c60698173e08ca173d0b0d2839205806e56a8a3d53195f3a03")
                .unwrap()
        );
    }

    #[test]
    fn ml_kem_512_key_generation_matches_nist_acvp_fips_203() {
        // NIST ACVP-Server, ML-KEM-keyGen-FIPS203, tgId 1 / tcId 1, pinned at:
        // https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
        // The assertion hashes the 800-byte expected encapsulation key to keep the source small.
        let d =
            crate::parse_hex("47B893474672BA92E4B12EE44FB32953AF8E8503B5FB471D1614FB8A021A660A")
                .unwrap();
        let z =
            crate::parse_hex("1F8CB39E9E30BC458A0DC5408884B1187FB217018DF760FA57317703B844A0A9")
                .unwrap();
        let seed: [u8; 64] = [d, z].concat().try_into().unwrap();
        let material = SoftwarePrivateKeyMaterial::MlKem(MlKemPrivateKey::from_seed(
            MlKemParameterSet::MlKem512,
            seed,
        ));
        let PublicKeyMaterial::MlKem {
            parameter_set,
            public_key,
        } = material.public_key().unwrap()
        else {
            panic!("ML-KEM key projected to the wrong public-key type");
        };
        assert_eq!(
            parameter_set,
            CKP_ML_KEM_512 as CK_ML_KEM_PARAMETER_SET_TYPE
        );
        assert_eq!(
            software_key_core::digest::HashAlgorithm::Sha256
                .digest(&public_key)
                .as_slice(),
            crate::parse_hex("7e4a2b716a684c1ad33c43c808782da9e1a72f14ccda82723f712d49f53a9f28")
                .unwrap()
        );
    }
}
