mod authentication;
mod cache;
mod discovery;
mod metadata;
mod persistence;
mod projection;
mod storage_provider;
pub(crate) use projection::*;
mod slot;

use crate::key_metadata::{
    BackedKeyMetadata, KeyAttributeValue, KeyAttributes, KeyBacking, KeyMetadataError,
    cryptoki_ulong_to_u64,
};
use crate::storage::{ContentReference, StorageError, StorageProvider};
use crate::*;
use minicbor::{Decoder, Encoder};
use std::{borrow::Cow, cell::OnceCell, collections::BTreeMap};

const YUBIHSM_BACKING_PROVIDER: &str = "pkcs11rs.yubihsm";
const YUBIHSM_BACKING_SCHEMA: &str = "pkcs11rs.yubihsm.object";
const YUBIHSM_BACKING_SCHEMA_VERSION: u64 = 1;
const YUBIHSM_LEGACY_METADATA_LABEL_PREFIX: &str = "Meta object for 0x";
const YUBIHSM_CANONICAL_METADATA_LABEL_PREFIX: &str = "pkcs11rs metadata 0x";
const YUBIHSM_STORED_OBJECT_LABEL_PREFIX: &str = "pkcs11rs stored ";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum YubiHsmMetadataPhysicalFormat {
    LegacyMdb1,
    CanonicalCbor,
}

#[derive(Clone, Debug)]
pub(crate) struct NativeHsmAuth {
    pub(crate) connector: Rc<dyn Connector>,
    pub(crate) credential: HsmAuthCredential,
    pub(crate) version: (u8, u8, u8),
    pub(crate) trust_prefix: Option<std::ffi::OsString>,
    #[cfg(test)]
    pub(crate) source: String,
}

impl NativeHsmAuth {
    pub(crate) fn authenticate(
        &self,
        yubihsm_connector: &dyn Connector,
        authkey_id: u16,
        credential_password: &[u8],
    ) -> Result<YubiHsmSecureSession, Error> {
        self.authenticate_with_trust_prefix(
            yubihsm_connector,
            authkey_id,
            credential_password,
            self.trust_prefix.as_deref(),
        )
    }

    fn authenticate_with_trust_prefix(
        &self,
        yubihsm_connector: &dyn Connector,
        authkey_id: u16,
        credential_password: &[u8],
        trust_prefix: Option<&std::ffi::OsStr>,
    ) -> Result<YubiHsmSecureSession, Error> {
        // The source slot's session operation holds its device guard across
        // the complete exchange. Acquiring it again here would deadlock.
        match self.credential.algorithm {
            HsmAuthAlgorithm::Aes128YubicoAuthentication => {
                log!(
                    2,
                    "YubiHSM Auth starting symmetric session on {} with authentication key {:04x}",
                    yubihsm_connector.name(),
                    authkey_id
                );
                // The applet binds calculation to its own challenge. Firmware
                // 5.7.1+ also authenticates this request with the credential password.
                let challenge_password = (self.version.0 == 0 || self.version >= (5, 7, 1))
                    .then_some(credential_password);
                let challenge = HsmAuthClient
                    .get_challenge(
                        self.connector.as_ref(),
                        &self.credential.label,
                        challenge_password,
                    )?
                    .try_into()
                    .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
                let handshake = YubiHsmSecureSession::begin_symmetric(
                    yubihsm_connector,
                    authkey_id,
                    challenge,
                )?;
                log!(
                    2,
                    "YubiHSM Auth target {} created symmetric session {}",
                    yubihsm_connector.name(),
                    handshake.sid
                );
                log!(
                    2,
                    "YubiHSM Auth requesting symmetric session keys for credential {:?}",
                    self.credential.label
                );
                let keys = HsmAuthClient.calculate_session_keys_symmetric(
                    self.connector.as_ref(),
                    &self.credential.label,
                    &handshake.context,
                    credential_password,
                );
                let keys = match keys {
                    Ok(keys) => keys,
                    Err(error) => {
                        log!(
                            2,
                            "YubiHSM Auth finalizing failed symmetric target session {}",
                            handshake.sid
                        );
                        YubiHsmSecureSession::finish_failed_symmetric_handshake(
                            yubihsm_connector,
                            handshake,
                        );
                        return Err(error);
                    }
                };
                log!(
                    2,
                    "YubiHSM Auth received symmetric session keys for target session {}",
                    handshake.sid
                );
                let session_id = handshake.sid;
                let session = YubiHsmSecureSession::complete_symmetric_with_session_keys(
                    yubihsm_connector,
                    handshake,
                    keys.enc,
                    keys.mac,
                    keys.rmac,
                )?;
                log!(
                    2,
                    "YubiHSM Auth authenticated symmetric target session {}",
                    session_id
                );
                Ok(session)
            }
            HsmAuthAlgorithm::EcP256YubicoAuthentication => {
                let challenge_password = (self.version.0 == 0 || self.version >= (5, 7, 1))
                    .then_some(credential_password);
                log!(
                    2,
                    "YubiHSM Auth requesting an asymmetric challenge for credential {:?}{}",
                    self.credential.label,
                    if challenge_password.is_some() {
                        " with credential-password authentication"
                    } else {
                        " without credential-password authentication"
                    }
                );
                let host_public_key = HsmAuthClient.get_challenge(
                    self.connector.as_ref(),
                    &self.credential.label,
                    challenge_password,
                )?;
                log!(
                    2,
                    "YubiHSM Auth starting asymmetric session on {} with authentication key {:04x}",
                    yubihsm_connector.name(),
                    authkey_id
                );
                let handshake = YubiHsmSecureSession::begin_asymmetric(
                    yubihsm_connector,
                    authkey_id,
                    &host_public_key,
                )?;
                log!(
                    2,
                    "YubiHSM Auth target {} created asymmetric session {}",
                    yubihsm_connector.name(),
                    handshake.sid
                );
                log!(
                    2,
                    "YubiHSM Auth reading the target YubiHSM device public key for session {}",
                    handshake.sid
                );
                let device_public_key = match get_yubihsm_device_public_key(yubihsm_connector) {
                    Ok(public_key) => public_key,
                    Err(error) => {
                        log!(
                            2,
                            "YubiHSM Auth closing failed asymmetric target session {}",
                            handshake.sid
                        );
                        YubiHsmSecureSession::close_failed_asymmetric_handshake(
                            yubihsm_connector,
                            handshake,
                        );
                        return Err(error);
                    }
                };
                if let Err(error) = crate::yubihsm::validate_device_public_key_with_prefix(
                    &device_public_key,
                    trust_prefix,
                ) {
                    log!(
                        2,
                        "YubiHSM device public-key certificate validation failed: {:?}",
                        error
                    );
                    YubiHsmSecureSession::close_failed_asymmetric_handshake(
                        yubihsm_connector,
                        handshake,
                    );
                    return Err(error);
                }
                log!(
                    2,
                    "YubiHSM Auth requesting asymmetric session keys for credential {:?}",
                    self.credential.label
                );
                let keys = HsmAuthClient.calculate_session_keys_asymmetric(
                    self.connector.as_ref(),
                    &self.credential.label,
                    &handshake.context,
                    &device_public_key,
                    &handshake.receipt,
                    credential_password,
                );
                let keys = match keys {
                    Ok(keys) => keys,
                    Err(error) => {
                        log!(
                            2,
                            "YubiHSM Auth closing failed asymmetric target session {}",
                            handshake.sid
                        );
                        YubiHsmSecureSession::close_failed_asymmetric_handshake(
                            yubihsm_connector,
                            handshake,
                        );
                        return Err(error);
                    }
                };
                let session_id = handshake.sid;
                let session = YubiHsmSecureSession::complete_asymmetric_with_session_keys(
                    handshake, keys.enc, keys.mac, keys.rmac,
                )?;
                log!(
                    2,
                    "YubiHSM Auth accepted the asymmetric receipt for target session {}",
                    session_id
                );
                Ok(session)
            }
        }
    }
}

enum SelectedClientAuth {
    Direct {
        authkey_id: u16,
        label: String,
    },
    Native {
        provider: crate::auth_slots::HsmAuthCredentialBinding,
        authkey_id: u16,
    },
    Ordinary {
        credential: crate::auth_slots::OrdinaryCredential,
        authkey_id: u16,
    },
}

type AuthenticatedClientAuth = (YubiHsmSecureSession, u16, ClientAuth, String);

#[derive(Debug)]
pub(crate) struct YubiHsmSlot {
    pub(crate) connector: Rc<dyn Connector>,
    pub(crate) session: Rc<RefCell<YubiHsmSessionState>>,
    pub(crate) public_discovery_config: Option<Arc<YubiHsmPublicDiscoveryConfig>>,
    pub(crate) recreate_sessions: bool,
    pub(crate) pinentry: Arc<pinentry::Pinentry>,
    pub(crate) object_cache: RefCell<YubiHsmObjectCache>,
    pub(crate) version: (u8, u8, u8),
    pub(crate) hardware_version: Option<(u8, u8)>,
    pub(crate) algorithms: Vec<u8>,
    mechanisms: OnceCell<Vec<MechanismDetails>>,
    pub(crate) model: String,
    pub(crate) serial: String,
    pub(crate) trust_prefix: Option<std::ffi::OsString>,
    pub(crate) auth_slots: Arc<crate::auth_slots::AuthSlots>,
    context_reference: std::sync::Weak<Mutex<SlotContext>>,
    pub(crate) object_metadata: RefCell<HashMap<YubiHsmObjectKey, YubiHsmObjectMetadata>>,
    pub(crate) object_generations: RefCell<HashMap<YubiHsmObjectKey, (u8, u64)>>,
    pub(crate) attestation_cache:
        RefCell<HashMap<(YubiHsmObjectKey, u64), YubiHsmAttestationCache>>,
    metadata_storage_writes: RefCell<HashMap<ContentReference, u16>>,
    pub(crate) next_object_generation: Cell<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum YubiHsmSessionRole {
    PublicDiscovery,
    User,
}

#[derive(Debug, Default)]
pub(crate) enum YubiHsmSessionState {
    #[default]
    LoggedOut,
    InvalidatedUser,
    Active {
        session: YubiHsmSecureSession,
        role: YubiHsmSessionRole,
        native_session_objects: bool,
        reauthentication: Option<Box<ClientAuth>>,
        credential_description: Option<String>,
    },
}

#[derive(Debug)]
pub(crate) struct ClientAuth {
    authkey_id: u16,
    material: YubiHsmPkcs11AuthenticationMaterial,
}
impl ClientAuth {
    fn authenticate(&self, connector: &dyn Connector) -> Result<YubiHsmSecureSession, Error> {
        self.material.authenticate(connector, self.authkey_id)
    }
}

impl YubiHsmSessionState {
    pub(crate) fn role(&self) -> Option<YubiHsmSessionRole> {
        match self {
            Self::Active { role, .. } => Some(*role),
            Self::LoggedOut | Self::InvalidatedUser => None,
        }
    }

    fn is_active_as(&self, expected: YubiHsmSessionRole) -> bool {
        self.role() == Some(expected)
    }

    #[cfg(test)]
    pub(crate) fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }
}

pub(crate) struct YubiHsmPublicDiscoveryConfig {
    pub(crate) authkey_id: u16,
    pub(crate) hsmauth_credential: Option<HsmAuthCredentialSelector>,
    pub(crate) configured_password: Option<Zeroizing<Vec<u8>>>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct HsmAuthCredentialSelector {
    pub(crate) label: String,
    pub(crate) source: Option<String>,
}

impl std::fmt::Debug for YubiHsmPublicDiscoveryConfig {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("YubiHsmPublicDiscoveryConfig")
            .field("authkey_id", &format_args!("{:04x}", self.authkey_id))
            .field("hsmauth_credential", &self.hsmauth_credential)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl YubiHsmPublicDiscoveryConfig {
    fn login(&self) -> crate::pkcs11_uri::ClientAuthUri {
        match self.hsmauth_credential.as_ref() {
            Some(credential) => {
                let serial = credential
                    .source
                    .as_ref()
                    .map(|source| source.as_bytes().to_vec());
                crate::pkcs11_uri::ClientAuthUri {
                    serial,
                    object: Some(credential.label.as_bytes().to_vec()),
                    authkey_id: Some(self.authkey_id),
                    ..Default::default()
                }
            }
            None => crate::pkcs11_uri::ClientAuthUri {
                authkey_id: Some(self.authkey_id),
                direct: Some("direct".to_owned()),
                ..Default::default()
            },
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct YubiHsmObjectCache {
    pub(crate) connection_epoch: u64,
    device_public_key: Option<Vec<u8>>,
    pub(crate) discovery: YubiHsmDiscoveryCache,
    pub(crate) native_objects: HashMap<YubiHsmObjectKey, YubiHsmCachedObjectProperties>,
    pub(crate) objects: BTreeMap<String, TokenObject>,
    object_error: Option<CK_RV>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum YubiHsmDiscoveryCache {
    #[default]
    Unattempted,
    Failed,
    Available {
        authkey_domains: u16,
    },
}

impl YubiHsmDiscoveryCache {
    fn authkey_domains(self) -> Option<u16> {
        match self {
            Self::Available { authkey_domains } => Some(authkey_domains),
            Self::Unattempted | Self::Failed => None,
        }
    }
}

#[cfg(any(test, feature = "abi-tests"))]
pub(crate) fn configured_yubihsm_public_discovery_credential(
    credential: Option<std::ffi::OsString>,
) -> Result<Option<Arc<YubiHsmPublicDiscoveryConfig>>, Error> {
    #[cfg(test)]
    let pinentry = match crate::lock_context_read() {
        Ok(module) => module.as_ref().map(|context| context.pinentry.clone()),
        Err(_) => None,
    };
    #[cfg(test)]
    let pinentry = match pinentry {
        Some(pinentry) => pinentry,
        None => Arc::new(pinentry::Pinentry::unconfigured()),
    };
    #[cfg(not(test))]
    let pinentry = Arc::new(pinentry::Pinentry::unconfigured());
    configured_yubihsm_public_discovery_credential_with_pinentry(credential, pinentry.as_ref())
}

pub(crate) fn configured_yubihsm_public_discovery_credential_with_pinentry(
    credential: Option<std::ffi::OsString>,
    pinentry: &pinentry::Pinentry,
) -> Result<Option<Arc<YubiHsmPublicDiscoveryConfig>>, Error> {
    let Some(credential) = credential else {
        return Ok(None);
    };
    let credential = credential.into_string().map_err(|_| CKR_ARGUMENTS_BAD)?;
    let (username, password) =
        split_yubihsm_login(credential.as_bytes()).map_err(|_| CKR_ARGUMENTS_BAD)?;
    let login = parse_packed_yubihsm_login_username(username).map_err(|_| CKR_ARGUMENTS_BAD)?;
    let (authkey_id, hsmauth_credential) = match &login {
        YubiHsmLoginUsername::Direct(authkey_id) => {
            if password
                .is_some_and(|password| !password.is_empty() && !(8..=64).contains(&password.len()))
            {
                return Err(CKR_ARGUMENTS_BAD.into());
            }
            (*authkey_id, None)
        }
        YubiHsmLoginUsername::HsmAuth(login) => (
            login.authkey_id,
            Some(HsmAuthCredentialSelector {
                label: login.label.to_owned(),
                source: login.source.map(str::to_owned),
            }),
        ),

        YubiHsmLoginUsername::UniversalWildcard | YubiHsmLoginUsername::HsmAuthWildcard(_) => {
            return Err(CKR_ARGUMENTS_BAD.into());
        }
    };
    let password = match login {
        YubiHsmLoginUsername::Direct(_) => password.filter(|password| !password.is_empty()),
        YubiHsmLoginUsername::HsmAuth(_) => password,
        YubiHsmLoginUsername::UniversalWildcard | YubiHsmLoginUsername::HsmAuthWildcard(_) => {
            return Err(CKR_ARGUMENTS_BAD.into());
        }
    };
    if password.is_none() && !pinentry.is_configured() {
        return Err(CKR_ARGUMENTS_BAD.into());
    }
    Ok(Some(Arc::new(YubiHsmPublicDiscoveryConfig {
        authkey_id,
        hsmauth_credential,
        configured_password: password.map(|password| Zeroizing::new(password.to_vec())),
    })))
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct YubiHsmObjectKey {
    pub(crate) object_type: u8,
    pub(crate) id: u16,
}

impl YubiHsmObjectKey {
    pub(crate) fn new(object_type: u8, id: u16) -> Self {
        Self { object_type, id }
    }

    fn from_info(info: &YubiHsmObjectInfo) -> Self {
        Self::new(info.object_type, info.id)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct YubiHsmMetadataTarget {
    pub(crate) object: YubiHsmObjectKey,
    pub(crate) sequence: u8,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct YubiHsmMetadataScope {
    pub(crate) target: YubiHsmMetadataTarget,
    pub(crate) domains: u16,
}

#[derive(Clone, Debug)]
pub(crate) struct YubiHsmObjectMetadata {
    pub(crate) info: YubiHsmObjectInfo,
    pub(crate) public_key: Option<YubiHsmPublicKey>,
    pub(crate) generation: u64,
    pub(crate) attributes: Option<YubiHsmPkcs11Metadata>,
}

#[derive(Clone, Debug)]
pub(crate) struct YubiHsmDiscoveredObject {
    pub(crate) info: YubiHsmObjectInfo,
    pub(crate) public_key: Option<YubiHsmPublicKey>,
}

pub(crate) struct YubiHsmDiscoveredObjects {
    pub(crate) objects: Vec<YubiHsmDiscoveredObject>,
    pub(crate) metadata: HashMap<YubiHsmMetadataScope, YubiHsmPkcs11Metadata>,
}

#[derive(Clone, Debug)]
pub(crate) struct YubiHsmCachedObjectProperties {
    pub(crate) sequence: Option<u8>,
    pub(crate) info: Option<YubiHsmObjectInfo>,
    pub(crate) public_key: Option<YubiHsmPublicKey>,
    pub(crate) object_value: Rc<RefCell<Option<Vec<u8>>>>,
    pub(crate) metadata_sources: Vec<(u16, u8)>,
    pub(crate) inferred_authentication_algorithm: Option<YubiHsmAuthAlgorithm>,
}

impl YubiHsmCachedObjectProperties {
    fn new(sequence: Option<u8>) -> Self {
        Self {
            sequence,
            info: None,
            public_key: None,
            object_value: Rc::new(RefCell::new(None)),
            metadata_sources: Vec::new(),
            inferred_authentication_algorithm: None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct YubiHsmAttestationCache {
    pub(crate) cache: SharedLazyBytes,
}

impl YubiHsmAttestationCache {
    fn new() -> Self {
        Self {
            cache: Rc::new(RefCell::new(LazyCache::Unattempted)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct YubiHsmPkcs11Metadata {
    pub(crate) target_type: u8,
    pub(crate) target_id: u16,
    pub(crate) target_sequence: u8,
    pub(crate) primary_class: Option<CK_OBJECT_CLASS>,
    pub(crate) unique_id: Option<String>,
    pub(crate) public_unique_id: Option<String>,
    pub(crate) id: Option<Vec<u8>>,
    pub(crate) label: Option<String>,
    pub(crate) public: bool,
    pub(crate) public_id: Option<Vec<u8>>,
    pub(crate) public_label: Option<String>,
    pub(crate) public_attributes: KeyAttributes,
    pub(crate) primary_attributes: KeyAttributes,
}

// Native capability/class defaults are authoritative, including when older
// companions carry a software permission policy. Identity/provenance stay separate.
const YUBIHSM_STORED_PERMISSION_ATTRIBUTES: [u32; 12] = [
    CKA_ENCRYPT,
    CKA_DECRYPT,
    CKA_SIGN,
    CKA_VERIFY,
    CKA_DERIVE,
    CKA_WRAP,
    CKA_UNWRAP,
    CKA_ENCAPSULATE,
    CKA_DECAPSULATE,
    CKA_ALLOWED_MECHANISMS,
    CKA_PRIVATE,
    CKA_EXTRACTABLE,
];

fn is_yubihsm_stored_permission(attribute: u64) -> bool {
    YUBIHSM_STORED_PERMISSION_ATTRIBUTES
        .iter()
        .any(|kind| u64::from(*kind) == attribute)
}

fn log_yubihsm_ignored_permissions(object: &TokenObject, attributes: &KeyAttributes) {
    if attributes
        .iter()
        .any(|(kind, _)| is_yubihsm_stored_permission(*kind))
    {
        log!(
            1,
            "YubiHSM object {}: ignoring stored permissions; using native capabilities",
            object.unique_id
        );
    }
}

/// Generated ordinary asymmetric keys imply a public half, even after native wrapping/import.
/// RSA wrapping keys have a separate native public-wrap object instead.
fn yubihsm_default_public_presence(info: &YubiHsmObjectInfo) -> bool {
    info.object_type == YUBIHSM_ASYMMETRIC_KEY && info.origin & 0x01 != 0
}

fn yubihsm_has_public_aspect(
    info: &YubiHsmObjectInfo,
    metadata: Option<&YubiHsmPkcs11Metadata>,
) -> bool {
    metadata.map_or_else(
        || yubihsm_default_public_presence(info),
        |metadata| metadata.public,
    )
}

fn yubihsm_public_unique_id(info: &YubiHsmObjectInfo) -> String {
    format!("{}-public", yubihsm_native_unique_id(info))
}

// Native identifiers are stable across clients and independent of PKCS #11
// attribute overrides. The device's finite sequence can eventually be reused.
fn yubihsm_native_unique_id(info: &YubiHsmObjectInfo) -> String {
    format!(
        "yubihsm-{:02x}-{:04x}-{:02x}",
        info.object_type, info.id, info.sequence
    )
}

fn insert_unique_id(attributes: &mut KeyAttributes, unique_id: &str) -> Result<(), Error> {
    attributes
        .insert(
            u64::from(CKA_UNIQUE_ID),
            KeyAttributeValue::Text(unique_id.to_owned()),
        )
        .map_err(key_metadata_error)?;
    Ok(())
}

fn metadata_unique_id(attributes: &KeyAttributes) -> Result<Option<String>, Error> {
    match attributes.get(u64::from(CKA_UNIQUE_ID)) {
        None => Ok(None),
        Some(KeyAttributeValue::Text(value)) if !value.is_empty() => Ok(Some(value.clone())),
        Some(_) => Err(CKR_DATA_INVALID.into()),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct YubiHsmKeyBacking {
    object_type: u8,
    id: u16,
    sequence: u8,
    domains: u16,
    primary_class: u64,
}

fn is_metadata_class(class: u64) -> bool {
    matches!(
        class,
        x if x == u64::from(CKO_DATA)
            || x == u64::from(CKO_CERTIFICATE)
            || x == u64::from(CKO_PUBLIC_KEY)
            || x == u64::from(CKO_PRIVATE_KEY)
            || x == u64::from(CKO_SECRET_KEY)
    )
}

fn key_metadata_error(_error: KeyMetadataError) -> Error {
    CKR_DATA_INVALID.into()
}

fn insert_sparse_identity(
    attributes: &mut KeyAttributes,
    id: Option<&[u8]>,
    label: Option<&str>,
) -> Result<(), Error> {
    if let Some(id) = id {
        attributes
            .insert(u64::from(CKA_ID), KeyAttributeValue::Bytes(id.to_vec()))
            .map_err(key_metadata_error)?;
    }
    if let Some(label) = label {
        attributes
            .insert(
                u64::from(CKA_LABEL),
                KeyAttributeValue::Text(label.to_owned()),
            )
            .map_err(key_metadata_error)?;
    }
    Ok(())
}

fn primary_metadata_identity(
    attributes: &KeyAttributes,
) -> Result<(Option<Vec<u8>>, Option<String>), Error> {
    let mut id = None;
    let mut label = None;
    for (attribute, value) in attributes.iter() {
        match (*attribute, value) {
            (attribute, KeyAttributeValue::Bytes(value)) if attribute == u64::from(CKA_ID) => {
                id = Some(value.clone());
            }
            (attribute, KeyAttributeValue::Text(value)) if attribute == u64::from(CKA_LABEL) => {
                label = Some(value.clone());
            }
            (attribute, KeyAttributeValue::Text(_)) if attribute == u64::from(CKA_UNIQUE_ID) => {}
            (attribute, KeyAttributeValue::Boolean(_))
                if [
                    CKA_ENCRYPT,
                    CKA_DECRYPT,
                    CKA_SIGN,
                    CKA_VERIFY,
                    CKA_DERIVE,
                    CKA_WRAP,
                    CKA_UNWRAP,
                    CKA_ENCAPSULATE,
                    CKA_DECAPSULATE,
                ]
                .iter()
                .any(|kind| attribute == u64::from(*kind)) => {}
            (attribute, KeyAttributeValue::Mechanisms(_))
                if attribute == u64::from(CKA_ALLOWED_MECHANISMS) => {}
            (attribute, KeyAttributeValue::Unsigned(_))
                if attribute == u64::from(CKA_KEY_GEN_MECHANISM) => {}
            _ => return Err(CKR_ATTRIBUTE_TYPE_INVALID.into()),
        }
    }
    Ok((id, label))
}

fn metadata_identity(
    attributes: &KeyAttributes,
) -> Result<(Option<Vec<u8>>, Option<String>), Error> {
    let mut id = None;
    let mut label = None;
    for (attribute, value) in attributes.iter() {
        match (*attribute, value) {
            (attribute, KeyAttributeValue::Bytes(value)) if attribute == u64::from(CKA_ID) => {
                id = Some(value.clone());
            }
            (attribute, KeyAttributeValue::Text(value)) if attribute == u64::from(CKA_LABEL) => {
                label = Some(value.clone());
            }
            _ => {}
        }
    }
    Ok((id, label))
}

fn encode_yubihsm_key_backing(
    info: &YubiHsmObjectInfo,
    primary_class: u64,
) -> Result<Vec<u8>, Error> {
    let mut encoded = Vec::new();
    Encoder::new(&mut encoded)
        .map(7)
        .and_then(|encoder| encoder.u8(1))
        .and_then(|encoder| encoder.str(YUBIHSM_BACKING_SCHEMA))
        .and_then(|encoder| encoder.u8(2))
        .and_then(|encoder| encoder.u8(YUBIHSM_BACKING_SCHEMA_VERSION as u8))
        .and_then(|encoder| encoder.u8(3))
        .and_then(|encoder| encoder.u8(info.object_type))
        .and_then(|encoder| encoder.u8(4))
        .and_then(|encoder| encoder.u16(info.id))
        .and_then(|encoder| encoder.u8(5))
        .and_then(|encoder| encoder.u8(info.sequence))
        .and_then(|encoder| encoder.u8(6))
        .and_then(|encoder| encoder.u16(info.domains))
        .and_then(|encoder| encoder.u8(7))
        .and_then(|encoder| encoder.u64(primary_class))
        .map_err(|_| Error::from(CKR_DATA_INVALID))?;
    Ok(encoded)
}

fn decode_yubihsm_key_backing(encoded: &[u8]) -> Result<YubiHsmKeyBacking, Error> {
    let mut decoder = Decoder::new(encoded);
    if decoder.map().map_err(|_| Error::from(CKR_DATA_INVALID))? != Some(7) {
        return Err(CKR_DATA_INVALID.into());
    }
    let mut schema = None;
    let mut version = None;
    let mut object_type = None;
    let mut id = None;
    let mut sequence = None;
    let mut domains = None;
    let mut primary_class = None;
    for _ in 0..7 {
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
            3 if object_type.is_none() => {
                object_type = Some(decoder.u8().map_err(|_| Error::from(CKR_DATA_INVALID))?)
            }
            4 if id.is_none() => {
                id = Some(decoder.u16().map_err(|_| Error::from(CKR_DATA_INVALID))?)
            }
            5 if sequence.is_none() => {
                sequence = Some(decoder.u8().map_err(|_| Error::from(CKR_DATA_INVALID))?)
            }
            6 if domains.is_none() => {
                domains = Some(decoder.u16().map_err(|_| Error::from(CKR_DATA_INVALID))?)
            }
            7 if primary_class.is_none() => {
                primary_class = Some(decoder.u64().map_err(|_| Error::from(CKR_DATA_INVALID))?)
            }
            _ => return Err(CKR_DATA_INVALID.into()),
        }
    }
    if decoder.position() != encoded.len()
        || schema.as_deref() != Some(YUBIHSM_BACKING_SCHEMA)
        || version != Some(YUBIHSM_BACKING_SCHEMA_VERSION)
    {
        return Err(CKR_DATA_INVALID.into());
    }
    let backing = YubiHsmKeyBacking {
        object_type: object_type.ok_or(CKR_DATA_INVALID)?,
        id: id.ok_or(CKR_DATA_INVALID)?,
        sequence: sequence.ok_or(CKR_DATA_INVALID)?,
        domains: domains.ok_or(CKR_DATA_INVALID)?,
        primary_class: primary_class.ok_or(CKR_DATA_INVALID)?,
    };
    if !is_metadata_class(backing.primary_class)
        || encode_yubihsm_key_backing(
            &YubiHsmObjectInfo {
                capabilities: [0; 8],
                id: backing.id,
                length: 0,
                domains: backing.domains,
                object_type: backing.object_type,
                algorithm: 0,
                sequence: backing.sequence,
                origin: 0,
                label: String::new(),
                delegated_capabilities: [0; 8],
            },
            backing.primary_class,
        )? != encoded
    {
        return Err(CKR_DATA_INVALID.into());
    }
    Ok(backing)
}

impl YubiHsmSlot {
    fn authentication_algorithm(info: &YubiHsmObjectInfo) -> Option<YubiHsmAuthAlgorithm> {
        match (info.object_type, info.algorithm) {
            (YUBIHSM_AUTHENTICATION_KEY, YUBIHSM_ALGO_AES128_YUBICO_AUTHENTICATION) => {
                Some(YubiHsmAuthAlgorithm::Symmetric)
            }
            (YUBIHSM_AUTHENTICATION_KEY, YUBIHSM_ALGO_EC_P256_YUBICO_AUTHENTICATION) => {
                Some(YubiHsmAuthAlgorithm::Asymmetric)
            }
            _ => None,
        }
    }

    pub(crate) fn new(
        connector: Rc<dyn Connector>,
        version: (u8, u8, u8),
        algorithms: Vec<u8>,
    ) -> Self {
        let hardware_version = connector.hardware_version();
        Self {
            connector,
            session: Rc::new(RefCell::new(YubiHsmSessionState::LoggedOut)),
            public_discovery_config: None,
            recreate_sessions: false,
            pinentry: Arc::new(pinentry::Pinentry::unconfigured()),
            object_cache: RefCell::new(YubiHsmObjectCache::default()),
            version,
            hardware_version,
            algorithms,
            mechanisms: OnceCell::new(),
            model: String::from("YubiHSM"),
            serial: String::from("0"),
            trust_prefix: None,
            auth_slots: Arc::new(crate::auth_slots::AuthSlots::default()),
            context_reference: std::sync::Weak::new(),
            object_metadata: RefCell::new(HashMap::new()),
            object_generations: RefCell::new(HashMap::new()),
            attestation_cache: RefCell::new(HashMap::new()),
            metadata_storage_writes: RefCell::new(HashMap::new()),
            next_object_generation: Cell::new(1),
        }
    }

    pub(crate) fn with_auth_slots(
        connector: Rc<dyn Connector>,
        version: (u8, u8, u8),
        algorithms: Vec<u8>,
        auth_slots: Arc<crate::auth_slots::AuthSlots>,
    ) -> Self {
        let mut slot = Self::new(connector, version, algorithms);
        slot.auth_slots = auth_slots;
        slot
    }

    pub(crate) fn with_auth_slots_and_public_discovery(
        connector: Rc<dyn Connector>,
        version: (u8, u8, u8),
        algorithms: Vec<u8>,
        auth_slots: Arc<crate::auth_slots::AuthSlots>,
        public_discovery_config: Option<Arc<YubiHsmPublicDiscoveryConfig>>,
    ) -> Self {
        let mut slot = Self::with_auth_slots(connector, version, algorithms, auth_slots);
        slot.public_discovery_config = public_discovery_config;
        slot
    }

    pub(crate) fn set_pinentry(&mut self, pinentry: Arc<pinentry::Pinentry>) {
        self.pinentry = pinentry;
    }

    fn device_public_key(&self) -> Result<Vec<u8>, Error> {
        self.synchronize_caches()?;
        if let Some(public_key) = &self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .device_public_key
        {
            return Ok(public_key.clone());
        }
        let public_key = get_yubihsm_device_public_key(self.connector.as_ref())?.to_vec();
        self.object_cache.try_borrow_mut()?.device_public_key = Some(public_key.clone());
        Ok(public_key)
    }

    fn refresh_storage_objects(&self) -> Result<Vec<YubiHsmObjectInfo>, Error> {
        if self
            .session
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .role()
            .is_some()
        {
            let _ = self.discover_objects(self.session.as_ref())?;
        }
        self.cached_storage_objects()
    }

    fn cached_storage_objects(&self) -> Result<Vec<YubiHsmObjectInfo>, Error> {
        let state = self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?;
        Ok(state
            .native_objects
            .values()
            .filter_map(|entry| entry.info.as_ref())
            .filter(|info| {
                info.object_type == YUBIHSM_OPAQUE
                    && info.algorithm == YUBIHSM_ALGO_OPAQUE_DATA
                    && (info.label.starts_with(YUBIHSM_STORED_OBJECT_LABEL_PREFIX)
                        || yubihsm_metadata_label(&info.label).is_some_and(|(format, _)| {
                            format == YubiHsmMetadataPhysicalFormat::CanonicalCbor
                        }))
            })
            .cloned()
            .collect())
    }

    fn storage_object_value(&self, info: &YubiHsmObjectInfo) -> Result<Vec<u8>, Error> {
        if self.has_session_role(YubiHsmSessionRole::User) {
            self.read_object_value_with_session(info, self.session.as_ref())
        } else {
            self.read_object_value_with_public_discovery(info.id, info.object_type)
        }
    }

    fn write_standalone_storage_object(
        &self,
        object: &[u8],
        reference: &ContentReference,
        id: u16,
        domains: u16,
    ) -> Result<u16, Error> {
        let mut label = String::from(YUBIHSM_STORED_OBJECT_LABEL_PREFIX);
        for byte in reference.digest().iter().take(11) {
            use std::fmt::Write;
            let _ = write!(label, "{byte:02x}");
        }
        let response = send_yubihsm_secure_command(
            self.connector.as_ref(),
            self.session.as_ref(),
            &YubiHsmCommand::put_object(
                YubiHsmCommandCode::PutOpaque,
                &YubiHsmObjectParameters {
                    id,
                    label: &label,
                    domains,
                    capabilities: yubihsm_capabilities(&[0x00, 0x01, 0x27]),
                    algorithm: YUBIHSM_ALGO_OPAQUE_DATA,
                },
                object,
            )?,
        )?;
        let id = parse_yubihsm_object_id(&response)?;
        self.forget_cached_object(id, YUBIHSM_OPAQUE)?;
        Ok(id)
    }

    fn try_update_storage_object(
        &self,
        existing: &YubiHsmObjectInfo,
        object: &[u8],
    ) -> Result<Option<ContentReference>, Error> {
        let command = YubiHsmCommand::put_object(
            YubiHsmCommandCode::PutOpaque,
            &YubiHsmObjectParameters {
                id: existing.id,
                label: &existing.label,
                domains: existing.domains,
                capabilities: existing.capabilities,
                algorithm: existing.algorithm,
            },
            object,
        )?;
        let response = match send_yubihsm_secure_command(
            self.connector.as_ref(),
            self.session.as_ref(),
            &command,
        ) {
            Ok(response) => response,
            Err(Error::Generic(rv)) if rv == CKR_ATTRIBUTE_VALUE_INVALID as CK_RV => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if parse_yubihsm_object_id(&response)? != existing.id {
            return Err(CKR_DEVICE_ERROR.into());
        }

        self.forget_cached_object(existing.id, YUBIHSM_OPAQUE)?;
        let reference = ContentReference::for_object(object);
        self.metadata_storage_writes
            .try_borrow_mut()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .insert(reference.clone(), existing.id);
        Ok(Some(reference))
    }
}

fn validate_yubihsm_backed_key(
    metadata_object: &YubiHsmObjectInfo,
    target: &YubiHsmObjectInfo,
    record: &BackedKeyMetadata,
) -> Result<(), Error> {
    if record.backing().provider() != YUBIHSM_BACKING_PROVIDER {
        return Err(CKR_DATA_INVALID.into());
    }
    let backing = decode_yubihsm_key_backing(record.backing().data_cbor())?;
    if backing.object_type != target.object_type
        || backing.id != target.id
        || backing.sequence != target.sequence
        || backing.domains != target.domains
        || backing.primary_class != cryptoki_ulong_to_u64(yubihsm_object_class(target))
        || metadata_object.domains != target.domains
        || yubihsm_metadata_label_target(&metadata_object.label)
            != Some((target.sequence, target.object_type, target.id))
        || record.aspect(backing.primary_class).is_none()
    {
        return Err(CKR_DATA_INVALID.into());
    }
    let projected_public = backing.primary_class != u64::from(CKO_PUBLIC_KEY)
        && record.aspect(u64::from(CKO_PUBLIC_KEY)).is_some();
    if projected_public && !yubihsm_object_has_public_key(target) {
        return Err(CKR_DATA_INVALID.into());
    }
    if record.aspects().count() != 1 + usize::from(projected_public) {
        return Err(CKR_DATA_INVALID.into());
    }
    Ok(())
}

pub(crate) trait YubiHsmSessionCell {
    fn send_secure_command(
        &self,
        connector: &dyn Connector,
        command: &YubiHsmCommand,
    ) -> Result<Vec<u8>, Error>;
}

impl YubiHsmSessionCell for RefCell<Option<YubiHsmSecureSession>> {
    fn send_secure_command(
        &self,
        connector: &dyn Connector,
        command: &YubiHsmCommand,
    ) -> Result<Vec<u8>, Error> {
        let mut session_guard = self.try_borrow_mut()?;
        send_yubihsm_secure_command_with_session(connector, &mut session_guard, command)
    }
}

impl YubiHsmSessionCell for RefCell<YubiHsmSessionState> {
    fn send_secure_command(
        &self,
        connector: &dyn Connector,
        command: &YubiHsmCommand,
    ) -> Result<Vec<u8>, Error> {
        let mut state = self.try_borrow_mut()?;
        let (mut session, role, native_session_objects, reauthentication, credential_description) =
            match std::mem::take(&mut *state) {
                YubiHsmSessionState::Active {
                    session,
                    role,
                    native_session_objects,
                    reauthentication,
                    credential_description,
                } => (
                    session,
                    role,
                    native_session_objects,
                    reauthentication,
                    credential_description,
                ),
                inactive => {
                    *state = inactive;
                    return Err(CKR_USER_NOT_LOGGED_IN.into());
                }
            };
        if let Err(error) = YubiHsmSecureSession::validate_command(connector, command) {
            *state = YubiHsmSessionState::Active {
                session,
                role,
                native_session_objects,
                reauthentication,
                credential_description,
            };
            return Err(error);
        }
        let mut result = session.send_command(connector, command);
        let expired = matches!(
            result,
            Err(Error::Generic(rv)) if rv == CKR_SESSION_CLOSED as CK_RV
        );
        if expired && let Some(recipe) = reauthentication.as_ref() {
            log!(
                2,
                "YubiHSM secure session expired on {}; recreating it once",
                connector.name()
            );
            match recipe.authenticate(connector) {
                Ok(mut replacement) => {
                    result = replacement.send_command(connector, command);
                    session = replacement;
                }
                Err(error) => result = Err(error),
            }
        }
        if session.is_valid() {
            *state = YubiHsmSessionState::Active {
                session,
                role,
                native_session_objects,
                reauthentication,
                credential_description,
            };
        } else {
            *state = match role {
                YubiHsmSessionRole::User => YubiHsmSessionState::InvalidatedUser,
                YubiHsmSessionRole::PublicDiscovery => YubiHsmSessionState::LoggedOut,
            };
        }
        result
    }
}

pub(crate) fn send_yubihsm_secure_command<S: YubiHsmSessionCell + ?Sized>(
    connector: &dyn Connector,
    shared_session: &S,
    command: &YubiHsmCommand,
) -> Result<Vec<u8>, Error> {
    shared_session.send_secure_command(connector, command)
}

pub(crate) fn send_yubihsm_secure_command_with_session(
    connector: &dyn Connector,
    shared_session: &mut Option<YubiHsmSecureSession>,
    command: &YubiHsmCommand,
) -> Result<Vec<u8>, Error> {
    let session = shared_session
        .as_mut()
        .ok_or_else(|| Error::from(CKR_USER_NOT_LOGGED_IN))?;
    YubiHsmSecureSession::validate_command(connector, command)?;
    let result = session.send_command(connector, command);
    if !session.is_valid() {
        *shared_session = None;
    }
    result
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct HsmAuthLogin<'a> {
    pub(crate) label: &'a str,
    pub(crate) source: Option<&'a str>,
    pub(crate) authkey_id: u16,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct HsmAuthWildcardLogin<'a> {
    pub(crate) label: Option<&'a str>,
    pub(crate) source: Option<&'a str>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum YubiHsmLoginUsername<'a> {
    Direct(u16),
    HsmAuth(HsmAuthLogin<'a>),
    UniversalWildcard,
    HsmAuthWildcard(HsmAuthWildcardLogin<'a>),
}

pub(crate) fn parse_yubihsm_authkey_id(value: &[u8]) -> Result<u16, Error> {
    if value.len() != 4 {
        return Err(CKR_PIN_INCORRECT.into());
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|value| u16::from_str_radix(value, 16).ok())
        .ok_or_else(|| CKR_PIN_INCORRECT.into())
}

pub(crate) fn parse_hsmauth_username(username: &[u8]) -> Result<HsmAuthLogin<'_>, Error> {
    if username.len() < 6 || username.first() != Some(&b':') {
        return Err(CKR_PIN_INCORRECT.into());
    }
    let authkey_id = parse_yubihsm_authkey_id(&username[1..5])?;
    let selector = &username[5..];
    let (label, source) = match selector.iter().position(|byte| *byte == b'@') {
        Some(position) => (&selector[..position], Some(&selector[position + 1..])),
        None => (selector, None),
    };
    let label = parse_hsmauth_selector_part(label, 128)?;
    let source = source
        .map(|source| parse_hsmauth_selector_part(source, 128))
        .transpose()?;
    Ok(HsmAuthLogin {
        label,
        source,
        authkey_id,
    })
}

pub(crate) fn parse_packed_yubihsm_login_username(
    username: &[u8],
) -> Result<YubiHsmLoginUsername<'_>, Error> {
    if username == b":*" {
        return Ok(YubiHsmLoginUsername::UniversalWildcard);
    }
    if username.starts_with(b":*") {
        let selector = &username[2..];
        let (label, source) = match selector.iter().position(|byte| *byte == b'@') {
            Some(position) => (&selector[..position], Some(&selector[position + 1..])),
            None => (selector, None),
        };
        let label = (!label.is_empty())
            .then(|| parse_hsmauth_selector_part(label, 128))
            .transpose()?;
        let source = source
            .map(|source| parse_hsmauth_selector_part(source, 128))
            .transpose()?;

        return Ok(YubiHsmLoginUsername::HsmAuthWildcard(
            HsmAuthWildcardLogin { label, source },
        ));
    }
    match username.first() {
        Some(b':') => parse_hsmauth_username(username).map(YubiHsmLoginUsername::HsmAuth),
        _ => parse_yubihsm_authkey_id(username).map(YubiHsmLoginUsername::Direct),
    }
}

pub(crate) fn parse_yubihsm_login_username(
    username: &[u8],
) -> Result<crate::pkcs11_uri::ClientAuthUri, Error> {
    if !username
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"pkcs11:"))
    {
        return Err(CKR_ARGUMENTS_BAD.into());
    }
    crate::pkcs11_uri::ClientAuthUri::parse(username)
}

fn packed_client_auth_uri(
    login: YubiHsmLoginUsername<'_>,
) -> Result<crate::pkcs11_uri::ClientAuthUri, Error> {
    match login {
        YubiHsmLoginUsername::Direct(authkey_id) => Ok(crate::pkcs11_uri::ClientAuthUri {
            authkey_id: Some(authkey_id),
            direct: Some("direct".to_owned()),
            ..Default::default()
        }),
        YubiHsmLoginUsername::HsmAuth(login) => Ok(crate::pkcs11_uri::ClientAuthUri {
            serial: login.source.map(|source| source.as_bytes().to_vec()),
            object: Some(login.label.as_bytes().to_vec()),
            authkey_id: Some(login.authkey_id),
            ..Default::default()
        }),
        YubiHsmLoginUsername::UniversalWildcard => Ok(Default::default()),
        YubiHsmLoginUsername::HsmAuthWildcard(login) => Ok(crate::pkcs11_uri::ClientAuthUri {
            serial: login.source.map(|source| source.as_bytes().to_vec()),
            object: login.label.map(|label| label.as_bytes().to_vec()),
            ..Default::default()
        }),
    }
}

pub(crate) fn expand_packed_yubihsm_login(
    username: &[u8],
) -> Result<crate::pkcs11_uri::ClientAuthUri, Error> {
    packed_client_auth_uri(parse_packed_yubihsm_login_username(username)?)
}

pub(crate) fn split_yubihsm_login(pin: &[u8]) -> Result<(&[u8], Option<&[u8]>), Error> {
    if pin.len() == 4 && pin.first() != Some(&b':') {
        return Ok((pin, None));
    }
    let username_length = match pin.first() {
        Some(b':') => match pin
            .get(5..)
            .and_then(|value| value.iter().position(|byte| *byte == b':'))
        {
            Some(position) => position + 5,
            None => {
                reject_packed_login_wildcard(pin)?;
                return Ok((pin, None));
            }
        },
        _ => 4,
    };
    if pin.len() < username_length {
        return Err(CKR_PIN_INCORRECT.into());
    }
    let password_offset = username_length + usize::from(pin.first() == Some(&b':'));
    let username = &pin[..username_length];
    reject_packed_login_wildcard(username)?;
    let password = pin.get(password_offset..).ok_or(CKR_PIN_INCORRECT)?;
    Ok((username, Some(password)))
}

fn reject_packed_login_wildcard(username: &[u8]) -> Result<(), Error> {
    if matches!(
        parse_packed_yubihsm_login_username(username)?,
        YubiHsmLoginUsername::UniversalWildcard | YubiHsmLoginUsername::HsmAuthWildcard(_)
    ) {
        return Err(CKR_ARGUMENTS_BAD.into());
    }
    Ok(())
}

pub(crate) fn parse_hsmauth_selector_part(
    value: &[u8],
    maximum_length: usize,
) -> Result<&str, Error> {
    if value.is_empty() || value.len() > maximum_length {
        return Err(CKR_PIN_INCORRECT.into());
    }
    let value = std::str::from_utf8(value).map_err(|_| CKR_PIN_INCORRECT)?;
    if value
        .chars()
        .any(|character| character.is_control() || matches!(character, '@' | ':'))
    {
        return Err(CKR_PIN_INCORRECT.into());
    }
    Ok(value)
}

#[derive(Debug)]

pub(crate) struct YubiHsmSession {
    slotID: CK_SLOT_ID,
    flags: CK_FLAGS,
    connector: Rc<dyn Connector>,
    session: Rc<RefCell<YubiHsmSessionState>>,
}

impl BackendSession for YubiHsmSession {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn slotID(&self) -> CK_SLOT_ID {
        self.slotID
    }
    fn flags(&self) -> CK_FLAGS {
        self.flags
    }
    fn get_session_info(&self) -> Result<(), Error> {
        self.send_secure_cmd(&YubiHsmCommand::get_storage_info())
            .map(|_| ())
    }
    fn generate_random(&self, output: &mut [u8]) -> Result<(), Error> {
        for chunk in output.chunks_mut(1024) {
            let random =
                self.send_secure_cmd(&YubiHsmCommand::get_pseudo_random(chunk.len() as u16))?;
            if random.len() != chunk.len() {
                return Err(CKR_DEVICE_ERROR.into());
            }
            chunk.copy_from_slice(&random);
        }
        Ok(())
    }
    fn yubihsm_command(&self, command: &YubiHsmCommand) -> Result<Vec<u8>, Error> {
        self.send_secure_cmd(command)
    }
    fn supports_native_session_objects(&self) -> bool {
        self.session.try_borrow().is_ok_and(|state| {
            matches!(
                *state,
                YubiHsmSessionState::Active {
                    role: YubiHsmSessionRole::User,
                    native_session_objects: true,
                    ..
                }
            )
        })
    }
    fn yubihsm_device_public_key(&self) -> Result<Vec<u8>, Error> {
        crate::get_yubihsm_device_public_key(self.connector.as_ref()).map(Vec::from)
    }
}

impl YubiHsmSession {
    fn send_secure_cmd(&self, command: &YubiHsmCommand) -> Result<Vec<u8>, Error> {
        send_yubihsm_secure_command(self.connector.as_ref(), self.session.as_ref(), command)
    }
}

/// Native capability restrictions augment the common per-key view. Software
/// session objects on this slot have no native capability bitmap.
pub(crate) fn key_mechanism_operations(key: &TokenObject, m: CK_MECHANISM_TYPE) -> CK_FLAGS {
    let common = crate::key_mechanisms::operations(key, m);
    let KeyMaterial::YubiHsm {
        object_type,
        capabilities,
        ..
    } = &key.material
    else {
        return common;
    };
    if m == CKM_PKCS11RS_PROJECT_PUBLIC_KEY {
        return common;
    }
    // Projected public operations run in the module and need no private-key
    // device command. Their usage flags were set when the object was projected.
    if key.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS && m != CKM_YUBICO_RSA_WRAP {
        return common;
    }
    common & crate::yubihsm::capabilities::operations(*object_type, capabilities, m)
}

#[cfg(test)]
mod primary_policy_tests;
