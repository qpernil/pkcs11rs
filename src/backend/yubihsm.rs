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

impl YubiHsmPkcs11Metadata {
    fn is_empty(&self, target: &YubiHsmObjectInfo) -> bool {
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

    fn has_public_aspect(&self) -> bool {
        self.public
    }

    fn prepare_for_canonical_write(&mut self, target: &YubiHsmObjectInfo) {
        if self.primary_class.is_none() {
            self.primary_class = Some(yubihsm_object_class(target));
            self.public = false;
            self.public_id = None;
            self.public_label = None;
            self.public_attributes = KeyAttributes::new();
            self.public_unique_id = None;
        }
    }

    fn remove_native_defaults(&mut self, target: &YubiHsmObjectInfo) -> Result<(), Error> {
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

    fn encode(&self, target: &YubiHsmObjectInfo) -> Result<Vec<u8>, Error> {
        self.to_backed_key(target, false)?
            .to_cbor()
            .map_err(key_metadata_error)
    }

    fn to_backed_key(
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

    fn from_backed_key(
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

    fn primary_unique_id(&self, info: &YubiHsmObjectInfo) -> String {
        self.unique_id
            .clone()
            .unwrap_or_else(|| yubihsm_native_unique_id(info))
    }

    fn projected_unique_id(&self, info: &YubiHsmObjectInfo) -> String {
        self.public_unique_id
            .clone()
            .unwrap_or_else(|| yubihsm_public_unique_id(info))
    }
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

    fn cached_object_info(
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

    fn listed_object_info(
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

    fn object_info_with_session(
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

    fn object_value_cache_entry(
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

    fn read_object_value_with_session(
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

    fn read_opaque_with_session(
        &self,
        info: &YubiHsmObjectInfo,
        session: &impl YubiHsmSessionCell,
    ) -> Result<Vec<u8>, Error> {
        if info.object_type != YUBIHSM_OPAQUE {
            return Err(CKR_ATTRIBUTE_TYPE_INVALID.into());
        }
        self.read_object_value_with_session(info, session)
    }

    fn read_object_value_by_id(
        &self,
        session: &impl YubiHsmSessionCell,
        id: u16,
        object_type: u8,
    ) -> Result<Vec<u8>, Error> {
        let info = self.object_info_with_session(session, id, object_type)?;
        self.read_object_value_with_session(&info, session)
    }

    fn public_key_with_session(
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

    fn replace_metadata_links(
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

    fn authentication_key_info(
        &self,
        session: &impl YubiHsmSessionCell,
        authkey_id: u16,
    ) -> Result<YubiHsmObjectInfo, Error> {
        self.read_object_info(session, authkey_id, YUBIHSM_AUTHENTICATION_KEY, None)
    }

    pub(crate) fn cached_authentication_algorithm(
        &self,
        authkey_id: u16,
    ) -> Result<Option<YubiHsmAuthAlgorithm>, Error> {
        Ok(self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .native_objects
            .get(&YubiHsmObjectKey::new(
                YUBIHSM_AUTHENTICATION_KEY,
                authkey_id,
            ))
            .and_then(|entry| {
                entry
                    .info
                    .as_ref()
                    .and_then(Self::authentication_algorithm)
                    .or(entry.inferred_authentication_algorithm)
            }))
    }

    fn authenticate_direct(
        &self,
        authkey_id: u16,
        password: &[u8],
        label: &str,
    ) -> Result<(YubiHsmSecureSession, ClientAuth), Error> {
        self.synchronize_caches()?;
        let cached_algorithm = self.cached_authentication_algorithm(authkey_id)?;
        let (session, algorithm, material) = YubiHsmSecureSession::authenticate_direct_named(
            self.connector.as_ref(),
            authkey_id,
            password,
            label,
            self.trust_prefix.as_deref(),
            cached_algorithm,
        )?;
        let mut state = self.object_cache.try_borrow_mut()?;
        let entry = state
            .native_objects
            .entry(YubiHsmObjectKey::new(
                YUBIHSM_AUTHENTICATION_KEY,
                authkey_id,
            ))
            .or_insert_with(|| YubiHsmCachedObjectProperties::new(None));
        match entry.info.as_ref().and_then(Self::authentication_algorithm) {
            Some(cached) if cached == algorithm => {
                entry.inferred_authentication_algorithm = None;
            }
            Some(_) => {
                let sequence = entry.sequence;
                *entry = YubiHsmCachedObjectProperties::new(sequence);
                entry.inferred_authentication_algorithm = Some(algorithm);
            }
            None => entry.inferred_authentication_algorithm = Some(algorithm),
        }
        Ok((
            session,
            ClientAuth {
                authkey_id,
                material,
            },
        ))
    }

    fn authenticate_hsmauth_provider(
        &self,
        provider: &crate::auth_slots::HsmAuthCredentialBinding,
        authkey_id: u16,
        password: &[u8],
    ) -> Result<(YubiHsmSecureSession, u16, ClientAuth), Error> {
        log!(
            2,
            "YubiHSM Auth matched credential {:?} from {:?} using algorithm {:?}",
            provider.credential.label,
            provider.source_identifier(),
            provider.credential.algorithm
        );
        provider.key.authorize_source(password)?;
        let session = match provider.authenticate(
            self.connector.as_ref(),
            authkey_id,
            password,
            self.trust_prefix.as_deref(),
        ) {
            Ok(session) => session,
            Err(error) => {
                log!(
                    1,
                    "YubiHSM Auth secure-session authentication failed: {:?}",
                    error
                );
                return Err(error);
            }
        };
        log!(
            2,
            "YubiHSM Auth established a secure session with {} using authentication key {:04x}",
            self.connector.name(),
            authkey_id
        );
        Ok((
            session,
            authkey_id,
            ClientAuth {
                authkey_id,
                material: YubiHsmPkcs11AuthenticationMaterial::HsmAuth {
                    credential: provider.key.clone(),
                    password: Zeroizing::new(password.to_vec()),
                    trust_prefix: self.trust_prefix.clone(),
                },
            },
        ))
    }

    fn authenticate_ordinary_credential(
        &self,
        authkey_id: u16,
        credential: crate::auth_slots::OrdinaryCredential,
    ) -> Result<AuthenticatedClientAuth, Error> {
        let material = credential.authorize(self.trust_prefix.clone())?;
        if matches!(
            material,
            YubiHsmPkcs11AuthenticationMaterial::HsmAuth { .. }
        ) {
            return Err(CKR_FUNCTION_FAILED.into());
        }
        let description = credential.description();
        let session = material.authenticate(self.connector.as_ref(), authkey_id)?;
        Ok((
            session,
            authkey_id,
            ClientAuth {
                authkey_id,
                material,
            },
            description,
        ))
    }

    fn find_ordinary_credential<R>(
        &self,
        selector: &crate::pkcs11_uri::ClientAuthUri,
        select: impl FnMut(crate::auth_slots::OrdinaryCredential) -> Result<Option<R>, Error>,
    ) -> Result<Option<R>, Error> {
        self.auth_slots
            .find_ordinary_credential(selector, &self.context_reference, select)
    }

    pub(crate) fn resolve_hsmauth_wildcard(
        &self,
        slot_id: CK_SLOT_ID,
        selector: &crate::pkcs11_uri::ClientAuthUri,
        token_objects: &[TokenObject],
    ) -> Result<(crate::auth_slots::HsmAuthCredentialBinding, u16), Error> {
        if !self.public_discovery_available(slot_id) {
            log!(
                2,
                "YubiHSM Auth wildcard login cannot inspect public projections on {}",
                self.connector.name()
            );
            return Err(CKR_USER_TYPE_INVALID.into());
        }
        let projections = token_objects
            .iter()
            .filter_map(|object| {
                if object.class != CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                    || object.key_type != CKK_EC as CK_KEY_TYPE
                    || object.id.len() != 2
                {
                    return None;
                }
                let PublicKeyMaterial::Ec { public_key, .. } =
                    object.projected_public_key().ok()?
                else {
                    return None;
                };
                let id = u16::from_be_bytes(object.id.as_slice().try_into().ok()?);
                Some((public_key, id))
            })
            .collect::<Vec<_>>();
        let selected = self
            .auth_slots
            .find_hsmauth_credential(selector, true, |provider| {
                let Some(public_key) = provider.credential.public_key.as_deref() else {
                    return Ok(None);
                };
                let Some(public_key) = public_key.strip_prefix(&[0x04]) else {
                    return Ok(None);
                };
                for (projection, authkey_id) in &projections {
                    if projection.as_slice() == public_key {
                        return Ok(Some((provider, *authkey_id)));
                    }
                }
                Ok(None)
            })?;
        let Some(selected) = selected else {
            log!(
                2,
                "YubiHSM Auth wildcard found no asymmetric credential matching a public projection on {}",
                self.connector.name()
            );
            return Err(CKR_USER_TYPE_INVALID.into());
        };
        log!(
            2,
            "YubiHSM Auth wildcard found a matching credential and public projection on {}",
            self.connector.name()
        );
        Ok(selected)
    }

    fn authenticate_ordinary_wildcard(
        &self,
        slot_id: CK_SLOT_ID,
        selector: &crate::pkcs11_uri::ClientAuthUri,
        token_objects: &[TokenObject],
    ) -> Result<AuthenticatedClientAuth, Error> {
        if !self.public_discovery_available(slot_id) {
            return Err(CKR_USER_TYPE_INVALID.into());
        }
        let selected = self.find_ordinary_credential(selector, |credential| {
            let Some(public) = credential.public_key.as_deref() else {
                return Ok(None);
            };
            let id = token_objects.iter().find_map(|object| {
                if object.class != CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                    || object.key_type != CKK_EC as CK_KEY_TYPE
                    || object.id.len() != 2
                {
                    return None;
                }
                let PublicKeyMaterial::Ec { public_key, .. } =
                    object.projected_public_key().ok()?
                else {
                    return None;
                };
                (public.get(1..) == Some(public_key.as_slice()))
                    .then(|| u16::from_be_bytes([object.id[0], object.id[1]]))
            });
            let Some(authkey_id) = id else {
                return Ok(None);
            };
            match self.authenticate_ordinary_credential(authkey_id, credential) {
                Ok(authenticated) => Ok(Some(authenticated)),
                // Public Authentication Key projections intentionally have no
                // corresponding private key in their source slot. Continue
                // without changing any source login state.
                Err(Error::Generic(rv)) if rv == CKR_KEY_HANDLE_INVALID as CK_RV => Ok(None),
                Err(error) => Err(error),
            }
        })?;
        selected.ok_or_else(|| CKR_USER_TYPE_INVALID.into())
    }

    fn select_explicit_login(
        &self,
        login: crate::pkcs11_uri::ClientAuthUri,
    ) -> Result<SelectedClientAuth, Error> {
        match (login.direct.as_ref(), login.authkey_id) {
            (None, Some(authkey_id)) => {
                if let Some(selected) =
                    self.auth_slots
                        .find_hsmauth_credential(&login, false, |provider| {
                            Ok(Some(SelectedClientAuth::Native {
                                provider,
                                authkey_id,
                            }))
                        })?
                {
                    return Ok(selected);
                }
                if let Some(selected) = self.find_ordinary_credential(&login, |credential| {
                    Ok(Some(SelectedClientAuth::Ordinary {
                        credential,
                        authkey_id,
                    }))
                })? {
                    return Ok(selected);
                }
                Err(CKR_PIN_INCORRECT.into())
            }

            (Some(label), Some(authkey_id)) => Ok(SelectedClientAuth::Direct {
                authkey_id,
                label: label.clone(),
            }),
            _ => Err(CKR_ARGUMENTS_BAD.into()),
        }
    }

    fn authenticate_selected_login(
        &self,
        selected: SelectedClientAuth,
        password: Option<&[u8]>,
    ) -> Result<(YubiHsmSecureSession, u16, ClientAuth, String), Error> {
        match selected {
            SelectedClientAuth::Direct { authkey_id, label } => {
                let password = password.ok_or(CKR_ARGUMENTS_BAD)?;
                if !(8..=64).contains(&password.len()) {
                    return Err(CKR_PIN_INCORRECT.into());
                }
                let (session, material) = self.authenticate_direct(authkey_id, password, &label)?;
                Ok((
                    session,
                    authkey_id,
                    material,
                    crate::pkcs11_uri::direct_authentication_uri(&label, authkey_id),
                ))
            }
            SelectedClientAuth::Native {
                provider,
                authkey_id,
            } => {
                let password = password.ok_or(CKR_ARGUMENTS_BAD)?;
                if password.len() > 16 {
                    return Err(CKR_PIN_INCORRECT.into());
                }
                let description = crate::pkcs11_uri::authentication_uri(provider.uri(), authkey_id);
                let (session, authkey_id, material) =
                    self.authenticate_hsmauth_provider(&provider, authkey_id, password)?;
                Ok((session, authkey_id, material, description))
            }
            SelectedClientAuth::Ordinary {
                credential,
                authkey_id,
            } => self.authenticate_ordinary_credential(authkey_id, credential),
        }
    }

    fn selected_password(
        &self,
        selected: &SelectedClientAuth,
        pinentry: &pinentry::Pinentry,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (source, description) = match selected {
            SelectedClientAuth::Direct { authkey_id, .. } => (
                self.label(),
                format!("Enter the password for YubiHSM Authentication Key {authkey_id:04x}."),
            ),
            SelectedClientAuth::Native { provider, .. } => (
                provider.slot_label(),
                format!(
                    "Enter the credential password for {:?}.",
                    provider.credential.label
                ),
            ),
            SelectedClientAuth::Ordinary { .. } => return Err(CKR_ARGUMENTS_BAD.into()),
        };
        let title = format!("{source} accessing {}", self.label());
        pinentry.request(pinentry::Prompt {
            title: &title,
            description: &description,
            label: "Authentication password:",
        })
    }

    fn authenticate_public_discovery(
        &self,
        config: &YubiHsmPublicDiscoveryConfig,
    ) -> Result<(YubiHsmSecureSession, u16, ClientAuth), Error> {
        let selected = self.select_explicit_login(config.login())?;
        self.authenticate_public_discovery_selected(config, selected)
    }

    fn authenticate_public_discovery_selected(
        &self,
        config: &YubiHsmPublicDiscoveryConfig,
        selected: SelectedClientAuth,
    ) -> Result<(YubiHsmSecureSession, u16, ClientAuth), Error> {
        if let Some(password) = config.configured_password.as_ref() {
            return self
                .authenticate_selected_login(selected, Some(password.as_slice()))
                .map(|(session, authkey_id, material, _)| (session, authkey_id, material));
        }
        if matches!(selected, SelectedClientAuth::Ordinary { .. }) {
            return self
                .authenticate_selected_login(selected, None)
                .map(|(session, authkey_id, material, _)| (session, authkey_id, material));
        }
        let password = self.selected_password(&selected, &self.pinentry)?;
        self.authenticate_selected_login(selected, Some(password.as_slice()))
            .map(|(session, authkey_id, material, _)| (session, authkey_id, material))
    }

    fn login_selected(
        &mut self,
        selected: SelectedClientAuth,
        password: Option<&[u8]>,
        pinentry: &pinentry::Pinentry,
    ) -> Result<(), Error> {
        let _ = self.close_active_session("pre-login");
        self.clear_cached_private_objects()?;
        let prompted;
        let password =
            if password.is_none() && !matches!(selected, SelectedClientAuth::Ordinary { .. }) {
                prompted = self.selected_password(&selected, pinentry)?;
                Some(prompted.as_slice())
            } else {
                password
            };
        let authenticated = self.authenticate_selected_login(selected, password)?;
        self.install_authenticated_login(authenticated)
    }

    fn install_authenticated_login(
        &mut self,
        (session, authkey_id, reauthentication, credential_description): AuthenticatedClientAuth,
    ) -> Result<(), Error> {
        let credential_description = if credential_description.contains("pkcs11rs-authkey=") {
            credential_description
        } else {
            crate::pkcs11_uri::authentication_uri(&credential_description, authkey_id)
        };
        let session = RefCell::new(Some(session));
        let discovery_domains = {
            let state = self
                .object_cache
                .try_borrow()
                .map_err(|_| Error::from(CKR_CANT_LOCK))?;
            state.discovery.authkey_domains()
        };
        let user_info = match self.authentication_key_info(&session, authkey_id) {
            Ok(info) => info,
            Err(error) => {
                let _ = self.close_session_cell(&session, "rejected user");
                return Err(error);
            }
        };
        if let Some(discovery_domains) = discovery_domains
            && user_info.domains != discovery_domains
        {
            log!(
                2,
                "YubiHSM user Authentication Key domains do not match the public discovery Authentication Key domains on {}",
                self.connector.name()
            );
            let _ = self.close_session_cell(&session, "rejected user");
            return Err(CKR_FUNCTION_REJECTED.into());
        }
        *self.session.try_borrow_mut()? = YubiHsmSessionState::Active {
            session: session.into_inner().ok_or(CKR_DEVICE_ERROR)?,
            role: YubiHsmSessionRole::User,
            native_session_objects: yubihsm_capability(&user_info.capabilities, 0x39),
            reauthentication: self.recreate_sessions.then(|| Box::new(reauthentication)),
            credential_description: Some(credential_description),
        };
        for cache in self
            .attestation_cache
            .try_borrow()
            .map_err(|_| CKR_CANT_LOCK)?
            .values()
        {
            if !matches!(
                *cache
                    .cache
                    .try_borrow()
                    .map_err(|_| Error::from(CKR_CANT_LOCK))?,
                LazyCache::Value(_)
            ) {
                *cache.cache.try_borrow_mut()? = LazyCache::Unattempted;
            }
        }
        Ok(())
    }

    fn has_session_role(&self, role: YubiHsmSessionRole) -> bool {
        self.session
            .try_borrow()
            .is_ok_and(|state| state.is_active_as(role))
    }

    fn close_session_cell(
        &self,
        session: &RefCell<Option<YubiHsmSecureSession>>,
        purpose: &str,
    ) -> Result<(), Error> {
        let mut session = session.try_borrow_mut()?;
        let Some(mut session) = session.take() else {
            return Ok(());
        };
        let result =
            session.send_command(self.connector.as_ref(), &YubiHsmCommand::close_session());
        if let Err(error) = &result {
            log!(
                2,
                "YubiHSM {purpose} session close failed on {}: {:?}",
                self.connector.name(),
                error
            );
        }
        result.map(|_| ())
    }

    fn close_active_session(&self, purpose: &str) -> Result<(), Error> {
        let active = {
            let mut state = self.session.try_borrow_mut()?;
            match std::mem::take(&mut *state) {
                YubiHsmSessionState::Active { session, .. } => Some(session),
                YubiHsmSessionState::LoggedOut | YubiHsmSessionState::InvalidatedUser => None,
            }
        };
        let Some(session) = active else {
            return Ok(());
        };
        self.close_session_cell(&RefCell::new(Some(session)), purpose)
    }

    fn ensure_read_session(&self) -> Result<(), Error> {
        self.synchronize_caches()?;
        {
            let mut state = self.session.try_borrow_mut()?;
            match &*state {
                YubiHsmSessionState::Active { .. } => return Ok(()),
                YubiHsmSessionState::InvalidatedUser => {
                    *state = YubiHsmSessionState::LoggedOut;
                    return Err(CKR_USER_NOT_LOGGED_IN.into());
                }
                YubiHsmSessionState::LoggedOut => {}
            }
        }
        let config = self
            .public_discovery_config
            .as_ref()
            .ok_or(CKR_USER_NOT_LOGGED_IN)?;
        let expected_domains = {
            let state = self
                .object_cache
                .try_borrow()
                .map_err(|_| Error::from(CKR_CANT_LOCK))?;
            state.discovery.authkey_domains()
        };
        let (session, authkey_id, reauthentication) = match self
            .authenticate_public_discovery(config)
        {
            Ok(authenticated) => authenticated,
            Err(error) => {
                log!(
                    2,
                    "YubiHSM pre-login authentication failed while reopening public discovery on {} with authentication key {:04x}: {:?}",
                    self.connector.name(),
                    config.authkey_id,
                    error
                );
                return Err(error);
            }
        };
        let session = RefCell::new(Some(session));
        let validation = (|| {
            let info = self.authentication_key_info(&session, authkey_id)?;
            if expected_domains.is_some_and(|expected| info.domains != expected)
                || !yubihsm_capability(&info.capabilities, 0)
            {
                return Err(CKR_FUNCTION_REJECTED.into());
            }
            Ok(())
        })();
        if let Err(error) = validation {
            let _ = self.close_session_cell(&session, "rejected public discovery");
            return Err(error);
        }
        let session = session.into_inner().ok_or(CKR_DEVICE_ERROR)?;
        *self.session.try_borrow_mut()? = YubiHsmSessionState::Active {
            session,
            role: YubiHsmSessionRole::PublicDiscovery,
            native_session_objects: false,
            reauthentication: self.recreate_sessions.then(|| Box::new(reauthentication)),
            credential_description: None,
        };
        log!(
            2,
            "YubiHSM public discovery session reopened on {}",
            self.connector.name()
        );
        Ok(())
    }

    fn read_object_value_with_public_discovery(
        &self,
        id: u16,
        object_type: u8,
    ) -> Result<Vec<u8>, Error> {
        for attempt in 0..2 {
            self.ensure_read_session()?;
            match self.read_object_value_by_id(self.session.as_ref(), id, object_type) {
                Ok(value) => {
                    log!(
                        2,
                        "YubiHSM public discovery cached object {} type {} from {}",
                        id,
                        object_type,
                        self.connector.name()
                    );
                    return Ok(value);
                }
                Err(error) => {
                    let invalidated = matches!(
                        *self
                            .session
                            .try_borrow()
                            .map_err(|_| Error::from(CKR_CANT_LOCK))?,
                        YubiHsmSessionState::LoggedOut
                    );
                    if !invalidated || attempt == 1 {
                        return Err(error);
                    }
                    log!(
                        2,
                        "YubiHSM public discovery session was invalidated on {}; reopening once",
                        self.connector.name()
                    );
                }
            }
        }
        Err(CKR_DEVICE_ERROR.into())
    }

    fn bind_cached_object_value(
        &self,
        info: &YubiHsmObjectInfo,
        objects: &mut [TokenObject],
    ) -> Result<(), Error> {
        if !matches!(info.object_type, YUBIHSM_OPAQUE | YUBIHSM_TEMPLATE) {
            return Ok(());
        }
        let cached = self.object_value_cache_entry(info)?;
        for object in objects {
            if let KeyMaterial::YubiHsm {
                object_type, value, ..
            } = &mut object.material
                && *object_type == YUBIHSM_OPAQUE
            {
                *value = cached.clone();
            }
        }
        Ok(())
    }

    fn discover_objects(
        &self,
        session: &impl YubiHsmSessionCell,
    ) -> Result<YubiHsmDiscoveredObjects, Error> {
        let listed = send_yubihsm_secure_command(
            self.connector.as_ref(),
            session,
            &YubiHsmCommand::list_objects(&[])?,
        )?;
        let listed = parse_yubihsm_object_list(&listed)?;
        log!(
            2,
            "YubiHSM discovery listed {} hardware objects on {}",
            listed.len(),
            self.connector.name()
        );
        let mut discovered = Vec::new();
        let mut legacy_metadata = HashMap::new();
        let mut ambiguous_legacy_metadata = HashSet::new();
        let mut canonical_metadata = HashMap::new();
        let mut ambiguous_canonical_metadata = HashSet::new();
        let mut canonical_metadata_present = HashSet::new();
        let mut related_metadata = HashMap::<_, Vec<_>>::new();
        for entry in listed {
            let info =
                self.listed_object_info(session, entry.id, entry.object_type, entry.sequence)?;
            if info.object_type == YUBIHSM_OPAQUE && info.algorithm == YUBIHSM_ALGO_OPAQUE_DATA {
                if info.label.starts_with(YUBIHSM_STORED_OBJECT_LABEL_PREFIX) {
                    discovered.push(YubiHsmDiscoveredObject {
                        info,
                        public_key: None,
                    });
                    continue;
                }
                let Some((format, (target_sequence, target_type, target_id))) =
                    yubihsm_metadata_label(&info.label)
                else {
                    discovered.push(YubiHsmDiscoveredObject {
                        info,
                        public_key: None,
                    });
                    continue;
                };
                related_metadata
                    .entry(YubiHsmMetadataTarget {
                        object: YubiHsmObjectKey::new(target_type, target_id),
                        sequence: target_sequence,
                    })
                    .or_default()
                    .push((info.id, info.sequence));
                let label_scope = YubiHsmMetadataScope {
                    target: YubiHsmMetadataTarget {
                        object: YubiHsmObjectKey::new(target_type, target_id),
                        sequence: target_sequence,
                    },
                    domains: info.domains,
                };
                if format == YubiHsmMetadataPhysicalFormat::CanonicalCbor {
                    canonical_metadata_present.insert(label_scope);
                }
                let value = self.read_opaque_with_session(&info, session)?;
                match parse_yubihsm_pkcs11_metadata(&info, &value) {
                    Ok(metadata) => {
                        let target = YubiHsmMetadataScope {
                            target: YubiHsmMetadataTarget {
                                object: YubiHsmObjectKey::new(
                                    metadata.target_type,
                                    metadata.target_id,
                                ),
                                sequence: metadata.target_sequence,
                            },
                            domains: info.domains,
                        };
                        let (selected, ambiguous) = match format {
                            YubiHsmMetadataPhysicalFormat::LegacyMdb1 => {
                                (&mut legacy_metadata, &mut ambiguous_legacy_metadata)
                            }
                            YubiHsmMetadataPhysicalFormat::CanonicalCbor => {
                                (&mut canonical_metadata, &mut ambiguous_canonical_metadata)
                            }
                        };
                        if !ambiguous.contains(&target) {
                            if selected.remove(&target).is_some() {
                                ambiguous.insert(target);
                                log!(
                                    2,
                                    "YubiHSM has duplicate {:?} PKCS11 metadata for object type {:02x} ID {:04x}",
                                    format,
                                    target.target.object.object_type,
                                    target.target.object.id
                                );
                            } else {
                                selected.insert(target, metadata);
                            }
                        }
                        continue;
                    }
                    Err(error) => log!(
                        2,
                        "YubiHSM opaque object {} has a metadata label but invalid contents: {:?}",
                        info.id,
                        error
                    ),
                }
                continue;
            }
            let public_key = if yubihsm_object_has_public_key(&info) {
                match self.public_key_with_session(&info, session) {
                    Ok(public_key) => Some(public_key),
                    Err(error) => {
                        log!(
                            2,
                            "YubiHSM discovery skipped object type {:02x} ID {:04x} on {} because its public key is invalid: {:?}",
                            info.object_type,
                            info.id,
                            self.connector.name(),
                            error
                        );
                        continue;
                    }
                }
            } else {
                None
            };
            discovered.push(YubiHsmDiscoveredObject { info, public_key });
        }
        let mut pkcs11_metadata = legacy_metadata;
        for target in ambiguous_legacy_metadata {
            pkcs11_metadata.remove(&target);
        }
        for target in canonical_metadata_present {
            pkcs11_metadata.remove(&target);
        }
        for (target, metadata) in canonical_metadata {
            if !ambiguous_canonical_metadata.contains(&target) {
                pkcs11_metadata.insert(target, metadata);
            }
        }
        log!(
            2,
            "YubiHSM discovery resolved {} objects and {} PKCS11 metadata records on {}",
            discovered.len(),
            pkcs11_metadata.len(),
            self.connector.name()
        );
        self.replace_metadata_links(related_metadata)?;
        Ok(YubiHsmDiscoveredObjects {
            objects: discovered,
            metadata: pkcs11_metadata,
        })
    }

    fn object_generation(&self, info: &YubiHsmObjectInfo) -> Result<u64, Error> {
        let key = YubiHsmObjectKey::from_info(info);
        let mut generations = self
            .object_generations
            .try_borrow_mut()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?;
        if let Some((sequence, generation)) = generations.get(&key)
            && *sequence == info.sequence
        {
            return Ok(*generation);
        }
        let generation = self.next_object_generation.get();
        self.next_object_generation
            .set(generation.checked_add(1).ok_or(CKR_DEVICE_MEMORY)?);
        generations.insert(key, (info.sequence, generation));
        Ok(generation)
    }

    fn build_public_discovery_objects(
        &self,
        slot_id: CK_SLOT_ID,
        session: &impl YubiHsmSessionCell,
    ) -> Result<Vec<TokenObject>, Error> {
        let YubiHsmDiscoveredObjects {
            objects: discovered,
            mut metadata,
        } = self.discover_objects(session)?;
        let mut candidates = Vec::new();
        'discovered: for YubiHsmDiscoveredObject { info, public_key } in discovered {
            if info.label.starts_with(YUBIHSM_STORED_OBJECT_LABEL_PREFIX) {
                continue;
            }
            let certificate = if info.object_type == YUBIHSM_OPAQUE
                && info.algorithm == YUBIHSM_ALGO_OPAQUE_X509_CERTIFICATE
            {
                Some(self.read_opaque_with_session(&info, session)?)
            } else {
                None
            };
            self.object_generation(&info)?;
            let attribute_metadata = metadata
                .remove(&YubiHsmMetadataScope {
                    target: YubiHsmMetadataTarget {
                        object: YubiHsmObjectKey::from_info(&info),
                        sequence: info.sequence,
                    },
                    domains: info.domains,
                })
                .filter(|metadata| {
                    metadata
                        .primary_class
                        .is_none_or(|class| class == yubihsm_object_class(&info))
                });
            let mut objects = match yubihsm_token_objects_with_metadata(
                slot_id,
                info.clone(),
                public_key,
                attribute_metadata.as_ref(),
            ) {
                Ok(objects) => objects,
                Err(error) => {
                    log!(
                        2,
                        "YubiHSM public discovery skipped object type {:02x} ID {:04x} on {} because it could not be represented in PKCS11: {:?}",
                        info.object_type,
                        info.id,
                        self.connector.name(),
                        error
                    );
                    continue;
                }
            };
            self.bind_cached_object_value(&info, &mut objects)?;
            for object in &mut objects {
                if object.class == CKO_CERTIFICATE as CK_OBJECT_CLASS {
                    let certificate = certificate.as_deref().ok_or(CKR_DEVICE_ERROR)?;
                    if piv_certificate_attribute(certificate, CKA_SUBJECT as CK_ATTRIBUTE_TYPE)
                        .is_none()
                    {
                        log!(
                            2,
                            "YubiHSM public discovery rejected certificate {:?} with CKA_ID {:02x?} on {} because its X.509 value is invalid",
                            object.label,
                            object.id,
                            self.connector.name()
                        );
                        continue 'discovered;
                    }
                    object.private = false;
                }
            }
            candidates.append(&mut objects);
        }

        let certificate_count = candidates
            .iter()
            .filter(|object| object.class == CKO_CERTIFICATE as CK_OBJECT_CLASS)
            .count();
        let public_key_count = candidates
            .iter()
            .filter(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
            .count();
        let private_key_count = candidates
            .iter()
            .filter(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
            .count();
        log!(
            2,
            "YubiHSM public discovery found {} certificates, {} public keys, and {} private key references on {}",
            certificate_count,
            public_key_count,
            private_key_count,
            self.connector.name()
        );
        let objects = candidates
            .into_iter()
            .filter(|object| {
                let retained = !object.private;
                log!(
                    2,
                    "YubiHSM public discovery {} class {:#x} object {:?} with CKA_ID {:02x?} on {} because {}",
                    if retained { "retained" } else { "filtered" },
                    object.class,
                    object.label,
                    object.id,
                    self.connector.name(),
                    if retained {
                        "CKA_PRIVATE is false"
                    } else {
                        "CKA_PRIVATE is true"
                    }
                );
                retained
            })
            .collect::<Vec<_>>();
        log!(
            2,
            "YubiHSM public discovery selected {} public PKCS11 objects on {}",
            objects.len(),
            self.connector.name()
        );
        Ok(objects)
    }

    fn public_discovery_available(&self, slot_id: CK_SLOT_ID) -> bool {
        if self.synchronize_caches().is_err() {
            return false;
        }
        let Some(config) = self.public_discovery_config.as_ref() else {
            return false;
        };
        match self.object_cache.try_borrow() {
            Ok(state) if matches!(state.discovery, YubiHsmDiscoveryCache::Available { .. }) => {
                return true;
            }
            Ok(state) if state.discovery == YubiHsmDiscoveryCache::Failed => return false,
            Err(_) => return false,
            _ => {}
        }
        if self.has_session_role(YubiHsmSessionRole::User) {
            return false;
        }
        let selected = match self.select_explicit_login(config.login()) {
            Ok(selected) => selected,
            Err(error) => {
                log!(
                    1,
                    "YubiHSM public discovery cannot resolve its authentication source on {}: {:?}; discovery remains retryable",
                    self.connector.name(),
                    error
                );
                return false;
            }
        };
        {
            let Ok(mut state) = self.object_cache.try_borrow_mut() else {
                return false;
            };
            if state.discovery != YubiHsmDiscoveryCache::Unattempted {
                return false;
            }
            state.discovery = YubiHsmDiscoveryCache::Failed;
        }

        log!(
            2,
            "YubiHSM public discovery starting on {} with authentication key {:04x}",
            self.connector.name(),
            config.authkey_id
        );
        let session = self.authenticate_public_discovery_selected(config, selected);
        let session = match session {
            Ok((session, _, reauthentication)) => (session, reauthentication),
            Err(error) => {
                log!(
                    1,
                    "YubiHSM pre-login authentication failed on {} with authentication key {:04x}: {:?}",
                    self.connector.name(),
                    config.authkey_id,
                    error
                );
                return false;
            }
        };
        log!(
            2,
            "YubiHSM public discovery authenticated on {}",
            self.connector.name()
        );
        let (session, reauthentication) = session;
        let session = RefCell::new(Some(session));
        let discovery: Result<(Vec<TokenObject>, u16), Error> = (|| {
            let info = self.authentication_key_info(&session, config.authkey_id)?;
            if !yubihsm_capability(&info.capabilities, 0) {
                return Err(CKR_FUNCTION_REJECTED.into());
            }
            let objects = self.build_public_discovery_objects(slot_id, &session)?;
            Ok((objects, info.domains))
        })();
        let mut state = match self.object_cache.try_borrow_mut() {
            Ok(state) => state,
            Err(_) => {
                let _ = self.close_session_cell(&session, "public discovery");
                return false;
            }
        };
        match discovery {
            Ok((objects, authkey_domains)) => {
                state.object_error = None;
                for object in objects {
                    state.objects.insert(object.unique_id.clone(), object);
                }
                state.discovery = YubiHsmDiscoveryCache::Available { authkey_domains };
                drop(state);
                let Some(retained_session) = session.into_inner() else {
                    return false;
                };
                let Ok(mut active) = self.session.try_borrow_mut() else {
                    return false;
                };
                *active = YubiHsmSessionState::Active {
                    session: retained_session,
                    role: YubiHsmSessionRole::PublicDiscovery,
                    native_session_objects: false,
                    reauthentication: self.recreate_sessions.then(|| Box::new(reauthentication)),
                    credential_description: None,
                };
                log!(
                    2,
                    "YubiHSM public discovery completed on {}; retained its session and cached token objects",
                    self.connector.name(),
                );
                true
            }
            Err(error) => {
                let rv = CK_RV::from(error);
                state.object_error = Some(rv);
                drop(state);
                let _ = self.close_session_cell(&session, "failed public discovery");
                tracing::warn!(
                    target: "pkcs11rs::storage",
                    serial = %self.serial,
                    error = rv,
                    "YubiHSM public object discovery failed"
                );
                false
            }
        }
    }

    fn synchronize_caches(&self) -> Result<(), Error> {
        let connection_epoch = self.connector.connection_epoch();
        let changed = {
            let mut state = self.object_cache.try_borrow_mut()?;
            if state.connection_epoch == connection_epoch {
                false
            } else {
                *state = YubiHsmObjectCache {
                    connection_epoch,
                    ..YubiHsmObjectCache::default()
                };
                true
            }
        };
        if changed {
            let mut session = self.session.try_borrow_mut()?;
            *session = if session.is_active_as(YubiHsmSessionRole::User) {
                YubiHsmSessionState::InvalidatedUser
            } else {
                YubiHsmSessionState::LoggedOut
            };
            log!(
                2,
                "YubiHSM discovery cache reset on {} after connector state changed",
                self.connector.name()
            );
            self.object_metadata.try_borrow_mut()?.clear();
            self.object_generations.try_borrow_mut()?.clear();
            self.attestation_cache.try_borrow_mut()?.clear();
            self.metadata_storage_writes.try_borrow_mut()?.clear();
        }
        Ok(())
    }

    fn cached_objects(&self) -> Vec<TokenObject> {
        let Ok(state) = self.object_cache.try_borrow() else {
            return Vec::new();
        };
        state.objects.values().cloned().collect()
    }

    fn update_cached_objects(&self, objects: &[TokenObject]) -> Result<(), Error> {
        let mut state = self.object_cache.try_borrow_mut()?;
        let updated_hardware_objects = objects
            .iter()
            .filter_map(|object| match object.material {
                KeyMaterial::YubiHsm {
                    id, object_type, ..
                } => Some((id, object_type & !0x80)),
                _ => None,
            })
            .collect::<HashSet<_>>();
        state.objects.retain(|_, object| match object.material {
            KeyMaterial::YubiHsm {
                id, object_type, ..
            } => !updated_hardware_objects.contains(&(id, object_type & !0x80)),
            _ => true,
        });
        for object in objects {
            if object.token && object.class != CKO_PROFILE as CK_OBJECT_CLASS {
                state
                    .objects
                    .insert(object.unique_id.clone(), object.clone());
            }
        }
        Ok(())
    }

    fn clear_cached_private_objects(&self) -> Result<(), Error> {
        let private_targets = {
            let mut state = self.object_cache.try_borrow_mut()?;
            let mut private_targets = HashSet::new();
            state.objects.retain(|_, object| {
                if !object.private {
                    return true;
                }
                if let KeyMaterial::YubiHsm {
                    id, object_type, ..
                } = object.material
                {
                    private_targets.insert(YubiHsmObjectKey::new(object_type & !0x80, id));
                }
                false
            });
            let metadata_ids = private_targets
                .iter()
                .filter_map(|key| state.native_objects.get(key))
                .flat_map(|entry| entry.metadata_sources.iter())
                .map(|(id, _)| *id)
                .collect::<HashSet<_>>();
            state.native_objects.retain(|key, entry| {
                if private_targets.contains(key) {
                    if key.object_type != YUBIHSM_AUTHENTICATION_KEY {
                        return false;
                    }
                    let sequence = entry.sequence;
                    let authentication_algorithm = entry
                        .info
                        .as_ref()
                        .and_then(Self::authentication_algorithm)
                        .or(entry.inferred_authentication_algorithm);
                    *entry = YubiHsmCachedObjectProperties::new(sequence);
                    entry.inferred_authentication_algorithm = authentication_algorithm;
                    return true;
                }
                key.object_type != YUBIHSM_OPAQUE || !metadata_ids.contains(&key.id)
            });
            private_targets
        };
        if private_targets.is_empty() {
            return Ok(());
        }

        self.object_metadata
            .try_borrow_mut()?
            .retain(|key, _| !private_targets.contains(key));

        let mut attestation_cache = self.attestation_cache.try_borrow_mut()?;
        for ((target, _), cache) in attestation_cache.iter() {
            if private_targets.contains(target) {
                *cache.cache.try_borrow_mut()? = LazyCache::Unattempted;
            }
        }
        attestation_cache.retain(|(target, _), _| !private_targets.contains(target));
        Ok(())
    }

    fn forget_cached_object(&self, id: u16, object_type: u8) -> Result<(), Error> {
        let key = YubiHsmObjectKey::new(object_type & !0x80, id);
        {
            let mut state = self.object_cache.try_borrow_mut()?;
            state.objects.retain(|_, object| {
                !matches!(
                    object.material,
                    KeyMaterial::YubiHsm {
                        id: candidate_id,
                        object_type: candidate_type,
                        ..
                    } if candidate_id == id
                        && candidate_type & !0x80 == object_type & !0x80
                )
            });
            state.native_objects.remove(&key);
            for entry in state.native_objects.values_mut() {
                entry
                    .metadata_sources
                    .retain(|(source_id, _)| *source_id != id);
            }
        }
        self.object_metadata.try_borrow_mut()?.remove(&key);
        self.object_generations.try_borrow_mut()?.remove(&key);
        self.attestation_cache
            .try_borrow_mut()?
            .retain(|(candidate, _), _| *candidate != key);
        if object_type & !0x80 == YUBIHSM_OPAQUE {
            self.metadata_storage_writes
                .try_borrow_mut()?
                .retain(|_, candidate_id| *candidate_id != id);
        }
        Ok(())
    }

    fn related_metadata_object(&self, id: u16, object_type: u8) -> Result<Vec<(u16, u8)>, Error> {
        Ok(self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .native_objects
            .get(&YubiHsmObjectKey::new(object_type & !0x80, id))
            .map(|entry| entry.metadata_sources.clone())
            .unwrap_or_default())
    }

    fn metadata_objects_in_format(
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

    fn delete_metadata_objects(&self, objects: &[(u16, u8)]) -> Result<(), Error> {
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

    fn replace_pkcs11_metadata(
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

    fn empty_pkcs11_metadata(info: &YubiHsmObjectInfo) -> YubiHsmPkcs11Metadata {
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

    fn persist_public_projection(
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

    fn destroy_public_projection(&self, slot_id: CK_SLOT_ID, unique_id: &str) -> Result<(), Error> {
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

    fn destroy_native_object(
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

    fn write_backed_key_metadata(&self, object: &[u8]) -> Result<u16, Error> {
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

fn yubihsm_metadata_label(label: &str) -> Option<(YubiHsmMetadataPhysicalFormat, (u8, u8, u16))> {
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

fn yubihsm_metadata_label_for_target(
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
fn yubihsm_creation_policy(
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
fn yubihsm_primary_policy(object: &TokenObject) -> Result<KeyAttributes, Error> {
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

fn apply_yubihsm_primary_policy(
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

fn yubihsm_public_projection_attributes(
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

fn yubihsm_object_class(info: &YubiHsmObjectInfo) -> CK_OBJECT_CLASS {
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

impl Slot for YubiHsmSlot {
    fn supports_yubihsm_management(&self) -> bool {
        true
    }
    fn token_mutations_require_login(&self) -> bool {
        true
    }
    fn token_objects_copyable(&self) -> bool {
        false
    }
    fn refresh_objects_after_discovery(&self) -> bool {
        true
    }
    fn import_public_wrap_key(
        &mut self,
        state: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: &TokenObject,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        let (slot_id, _, _) = state.session_details(self, session)?;
        crate::api::native::import_yubihsm_token_object_in_slot(
            self, state, session, slot_id, object,
        )
    }

    fn set_context_reference(&mut self, context: std::sync::Weak<Mutex<SlotContext>>) {
        self.context_reference = context;
    }

    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn store_token_key(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: TokenObject,
        id_supplied: bool,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        crate::api::native::store_yubihsm_token_key_in_slot(self, ctx, session, object, id_supplied)
    }
    fn store_data(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: TokenObject,
        id_supplied: bool,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        crate::api::native::store_yubihsm_data_in_slot(self, ctx, session, object, id_supplied)
    }
    fn generate_key(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        template: &[CK_ATTRIBUTE],
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        crate::api::native::generate_yubihsm_token_key_in_slot(
            self, ctx, session, mechanism, template,
        )
    }
    fn generate_key_pair(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        public: &[CK_ATTRIBUTE],
        private: &[CK_ATTRIBUTE],
    ) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), Error> {
        crate::api::native::generate_yubihsm_token_pair_in_slot(
            self, ctx, session, mechanism, public, private,
        )
    }
    fn kind(&self) -> SlotKind {
        SlotKind::YubiHsm
    }
    fn client_auth_search_tier(&self) -> ClientAuthSearchTier {
        if yubihsm_has_virtual_extensions(&self.algorithms) {
            ClientAuthSearchTier::TokenNativeDerivation
        } else {
            ClientAuthSearchTier::HardwareCredential
        }
    }
    fn authenticated_credential_description(&self) -> Result<String, Error> {
        match &*self
            .session
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
        {
            YubiHsmSessionState::Active {
                session,
                role: YubiHsmSessionRole::User,
                credential_description: Some(description),
                ..
            } if session.is_valid() => Ok(description.clone()),
            _ => Err(CKR_USER_NOT_LOGGED_IN.into()),
        }
    }
    fn secure_channel_description(&self) -> Result<&'static str, Error> {
        let state = self.session.try_borrow().map_err(|_| CKR_CANT_LOCK)?;
        Ok(match &*state {
            YubiHsmSessionState::Active { session, .. } if session.is_valid() => {
                session.protocol_name()
            }
            _ => "none",
        })
    }
    fn native_storage_provider(&self) -> Option<&dyn StorageProvider> {
        Some(self)
    }
    fn name(&self) -> String {
        self.connector.name()
    }
    fn manufacturer(&self) -> &str {
        self.connector.manufacturer()
    }
    fn product(&self) -> &str {
        "YubiHSM"
    }
    fn model(&self) -> &str {
        &self.model
    }
    fn label(&self) -> String {
        format!("{} #{}", self.product(), self.serial())
    }
    fn serial(&self) -> &str {
        &self.serial
    }
    fn major(&self) -> u8 {
        self.connector.major()
    }
    fn minor(&self) -> u8 {
        self.connector.minor()
    }
    fn hardware_major(&self) -> u8 {
        self.connector
            .hardware_version()
            .map(|(major, _)| major)
            .unwrap_or(1)
    }
    fn hardware_minor(&self) -> u8 {
        self.connector
            .hardware_version()
            .map(|(_, minor)| minor)
            .unwrap_or(0)
    }
    fn is_present(&self) -> bool {
        self.connector.is_present()
    }
    fn refresh(&self) -> Result<(), Error> {
        self.connector.refresh()
    }
    fn open_session(&mut self, slotID: CK_SLOT_ID, flags: CK_FLAGS) -> Box<dyn BackendSession> {
        Box::new(YubiHsmSession {
            slotID,
            flags,
            connector: self.connector.clone(),
            session: self.session.clone(),
        })
    }
    #[cfg(all(test, not(feature = "abi-tests")))]
    fn yubihsm_provisioning_connector(&self) -> Option<Rc<dyn Connector>> {
        Some(self.connector.clone())
    }
    fn login(&mut self, pin: Option<&[u8]>, pinentry: &pinentry::Pinentry) -> Result<(), Error> {
        let pin = pin.ok_or(CKR_ARGUMENTS_BAD)?;
        let (username, password) = split_yubihsm_login(pin)?;
        let selected = self.select_explicit_login(expand_packed_yubihsm_login(username)?)?;
        if let Some(password) = password {
            return self.login_selected(selected, Some(password), pinentry);
        }
        self.login_selected(selected, None, pinentry)
    }
    fn login_user(
        &mut self,
        slot_id: CK_SLOT_ID,
        username: &[u8],
        password: Option<&[u8]>,
        pinentry: &pinentry::Pinentry,
        token_objects: &[TokenObject],
    ) -> Result<(), Error> {
        let login = parse_yubihsm_login_username(username)?;
        if !login.is_wildcard_target() {
            let selected = self.select_explicit_login(login)?;
            return self.login_selected(selected, password, pinentry);
        }
        if !self.public_discovery_available(slot_id) {
            return Err(CKR_USER_TYPE_INVALID.into());
        }
        match self.resolve_hsmauth_wildcard(slot_id, &login, token_objects) {
            Ok((provider, authkey_id)) => {
                return self.login_selected(
                    SelectedClientAuth::Native {
                        provider,
                        authkey_id,
                    },
                    password,
                    pinentry,
                );
            }
            Err(Error::Generic(rv)) if rv == CKR_USER_TYPE_INVALID as CK_RV => {}
            Err(error) => return Err(error),
        }
        let _ = self.close_active_session("pre-login");
        self.clear_cached_private_objects()?;
        let authenticated = self.authenticate_ordinary_wildcard(slot_id, &login, token_objects)?;
        self.install_authenticated_login(authenticated)
    }
    fn login_user_uses_token_objects(&self, username: &[u8]) -> bool {
        parse_yubihsm_login_username(username).is_ok_and(|selector| selector.is_wildcard_target())
    }
    fn supports_public_certificates_token_profile(&self, _slot_id: CK_SLOT_ID) -> bool {
        self.public_discovery_config.is_some()
    }
    fn supports_login_user(&self) -> bool {
        true
    }
    fn logout(&mut self) -> Result<(), Error> {
        if !self.has_session_role(YubiHsmSessionRole::User) {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        let close_result = self.close_active_session("user");
        let clear_result = self.clear_cached_private_objects();
        close_result.and(clear_result)
    }
    fn logout_role(&mut self, _role: LoginRole) -> Result<(), Error> {
        self.logout()
    }
    fn set_login_role(&self, _role: Option<LoginRole>) -> Result<(), Error> {
        Ok(())
    }
    fn init_slot(&mut self) -> Result<(), Error> {
        let _ = self.close_active_session("slot initialization");
        if let Ok(mut state) = self.object_cache.try_borrow_mut() {
            *state = YubiHsmObjectCache {
                connection_epoch: self.connector.connection_epoch(),
                ..YubiHsmObjectCache::default()
            };
        }
        self.object_metadata.try_borrow_mut()?.clear();
        self.object_generations.try_borrow_mut()?.clear();
        self.attestation_cache.try_borrow_mut()?.clear();
        self.metadata_storage_writes.try_borrow_mut()?.clear();
        let device_info = get_yubihsm_device_info(self.connector.as_ref())?;
        self.version = (device_info.major, device_info.minor, device_info.patch);
        self.connector
            .set_yubihsm_device_info_version(self.version)?;
        self.serial = device_info.serial.to_string();
        self.algorithms = device_info.algorithms;
        self.mechanisms.take();
        self.model = device_info
            .part_number
            .unwrap_or_else(|| String::from("YubiHSM"));
        Ok(())
    }
    fn get_slot_info(&self, info: &mut CK_SLOT_INFO) -> Result<(), Error> {
        self.format_slot_info(info);
        if let Some((major, minor)) = self.hardware_version {
            info.hardwareVersion.major = major;
            info.hardwareVersion.minor = minor;
        }
        info.firmwareVersion.major = self.version.0;
        info.firmwareVersion.minor = self.version.1.saturating_mul(10) + self.version.2;
        Ok(())
    }
    fn get_token_info(&self, info: &mut CK_TOKEN_INFO) -> Result<(), Error> {
        let device_info = get_yubihsm_device_info(self.connector.as_ref())?;
        self.format_token_info(info);
        let model = device_info.part_number.as_deref().unwrap_or(self.model());
        str_pad(model, &mut info.model);
        str_pad(
            &format!("{} #{}", self.product(), device_info.serial),
            &mut info.label,
        );
        str_pad(&device_info.serial.to_string(), &mut info.serialNumber);
        info.firmwareVersion.major = device_info.major;
        info.firmwareVersion.minor = device_info.minor.saturating_mul(10) + device_info.patch;
        info.ulMaxPinLen = 215;
        info.ulMinPinLen = 0;
        Ok(())
    }
    fn clear_session(&mut self) {
        let _ = self.close_active_session("slot cleanup");
        if let Err(error) = self.clear_cached_private_objects() {
            log!(
                2,
                "YubiHSM private object cache cleanup failed on {}: {:?}",
                self.connector.name(),
                error
            );
        }
    }
    fn login_is_active(&self) -> bool {
        self.has_session_role(YubiHsmSessionRole::User)
    }
    fn backend_session_is_active(&self) -> bool {
        self.session
            .try_borrow()
            .is_ok_and(|state| matches!(*state, YubiHsmSessionState::Active { .. }))
    }
    fn ensure_backend_read_session(&self) -> Result<(), Error> {
        self.ensure_read_session()
    }
    fn backend_token_objects(&self, slot_id: CK_SLOT_ID) -> Result<Vec<TokenObject>, Error> {
        if !self.has_session_role(YubiHsmSessionRole::User) {
            self.public_discovery_available(slot_id);
            if let Some(rv) = self
                .object_cache
                .try_borrow()
                .map_err(|_| Error::from(CKR_CANT_LOCK))?
                .object_error
            {
                return Err(rv.into());
            }
            return Ok(self.cached_objects());
        }
        let YubiHsmDiscoveredObjects {
            objects: discovered,
            metadata: mut pkcs11_metadata,
        } = self.discover_objects(self.session.as_ref())?;

        let discovered_keys = discovered
            .iter()
            .map(|object| YubiHsmObjectKey::from_info(&object.info))
            .collect::<HashSet<_>>();
        let mut generations = self
            .object_generations
            .try_borrow_mut()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?;
        generations.retain(|key, _| discovered_keys.contains(key));

        let mut objects = match self.device_public_key() {
            Ok(public_key) => vec![yubihsm_device_public_key_object(slot_id, &public_key)?],
            Err(error) => {
                log!(2, "YubiHSM GET DEVICE PUBLIC KEY: {:?}", error);
                Vec::new()
            }
        };
        let mut metadata = HashMap::new();
        for YubiHsmDiscoveredObject { info, public_key } in discovered {
            let key = YubiHsmObjectKey::from_info(&info);
            let generation = match generations.get(&key) {
                Some((sequence, generation)) if *sequence == info.sequence => *generation,
                _ => {
                    let generation = self.next_object_generation.get();
                    self.next_object_generation
                        .set(generation.checked_add(1).ok_or(CKR_DEVICE_MEMORY)?);
                    generations.insert(key, (info.sequence, generation));
                    generation
                }
            };
            let attribute_metadata = pkcs11_metadata
                .remove(&YubiHsmMetadataScope {
                    target: YubiHsmMetadataTarget {
                        object: key,
                        sequence: info.sequence,
                    },
                    domains: info.domains,
                })
                .filter(|metadata| {
                    metadata
                        .primary_class
                        .is_none_or(|class| class == yubihsm_object_class(&info))
                });
            metadata.insert(
                key,
                YubiHsmObjectMetadata {
                    info: info.clone(),
                    public_key: public_key.clone(),
                    generation,
                    attributes: attribute_metadata.clone(),
                },
            );
            if info.label.starts_with(YUBIHSM_STORED_OBJECT_LABEL_PREFIX) {
                continue;
            }
            let mut discovered_objects = yubihsm_token_objects_with_metadata(
                slot_id,
                info.clone(),
                public_key,
                attribute_metadata.as_ref(),
            )?;
            self.bind_cached_object_value(&info, &mut discovered_objects)?;
            objects.extend(discovered_objects);
        }
        drop(generations);
        let current_generations = metadata
            .iter()
            .map(|(key, metadata)| ((*key, metadata.generation), ()))
            .collect::<HashMap<_, _>>();
        self.attestation_cache
            .try_borrow_mut()?
            .retain(|key, _| current_generations.contains_key(key));
        *self.object_metadata.try_borrow_mut()? = metadata;
        self.update_cached_objects(&objects)?;
        Ok(self.cached_objects())
    }
    fn backend_token_object(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<Option<TokenObject>, Error> {
        self.synchronize_caches()?;
        if let Some(object) = self
            .object_cache
            .try_borrow()
            .ok()
            .and_then(|cache| cache.objects.get(unique_id).cloned())
        {
            return Ok(Some(object));
        }
        if let Some(public_key) = &self
            .object_cache
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .device_public_key
        {
            let object = yubihsm_device_public_key_object(slot_id, public_key)?;
            if object.unique_id == unique_id {
                return Ok(Some(object));
            }
        }
        let metadata = self
            .object_metadata
            .try_borrow()
            .map_err(|_| Error::from(CKR_CANT_LOCK))?
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for metadata in metadata {
            let mut objects = yubihsm_token_objects_with_metadata(
                slot_id,
                metadata.info.clone(),
                metadata.public_key,
                metadata.attributes.as_ref(),
            )?;
            self.bind_cached_object_value(&metadata.info, &mut objects)?;
            if let Some(object) = objects
                .into_iter()
                .find(|object| object.unique_id == unique_id)
            {
                return Ok(Some(object));
            }
        }
        Ok(None)
    }
    fn session_objects(&self, slot_id: CK_SLOT_ID) -> Result<Vec<TokenObject>, Error> {
        let metadata = self
            .object_metadata
            .try_borrow()
            .map_err(|_| CKR_CANT_LOCK)?;
        let mut cache = self.attestation_cache.try_borrow_mut()?;
        let mut objects = Vec::new();
        for (key, metadata) in metadata.iter() {
            if metadata.info.object_type != YUBIHSM_ASYMMETRIC_KEY
                || metadata.info.origin & 0x01 == 0
            {
                continue;
            }
            let Some(public_key) = metadata.public_key.as_ref() else {
                continue;
            };
            let cache = cache
                .entry((*key, metadata.generation))
                .or_insert_with(YubiHsmAttestationCache::new)
                .clone();
            let id = metadata
                .attributes
                .as_ref()
                .and_then(|metadata| metadata.id.clone())
                .unwrap_or_else(|| metadata.info.id.to_be_bytes().to_vec());
            let label = metadata
                .attributes
                .as_ref()
                .and_then(|metadata| metadata.label.clone())
                .unwrap_or_else(|| yubihsm_object_label(&metadata.info));
            objects.push(TokenObject {
                slot_id: Some(slot_id),
                unique_id: format!(
                    "{}-attestation",
                    metadata
                        .attributes
                        .as_ref()
                        .map(|attributes| attributes.primary_unique_id(&metadata.info))
                        .unwrap_or_else(|| yubihsm_native_unique_id(&metadata.info))
                ),
                class: CKO_CERTIFICATE as CK_OBJECT_CLASS,
                key_type: yubihsm_key_type(metadata.info.algorithm),
                label: format!("{label} attestation certificate"),
                id,
                token: false,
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
                material: KeyMaterial::YubiHsmAttestation {
                    connector: self.connector.clone(),
                    session: self.session.clone(),
                    id: metadata.info.id,
                    algorithm: public_key.algorithm,
                    cache: cache.cache,
                },
            });
        }
        Ok(objects)
    }
    fn refresh_token_objects_after_login(&self) -> bool {
        true
    }
    fn key_mechanism_operations(
        &self,
        key: &TokenObject,
        mechanism: CK_MECHANISM_TYPE,
    ) -> CK_FLAGS {
        key_mechanism_operations(key, mechanism)
    }
    fn backend_mechanisms(&self) -> Vec<MechanismDetails> {
        yubihsm_mechanisms(&self.algorithms)
    }
    fn mechanisms(&self) -> Cow<'_, [MechanismDetails]> {
        // Device algorithms and slot policy are immutable between init_slot calls.
        Cow::Borrowed(self.mechanisms.get_or_init(|| self.build_mechanisms()))
    }
    fn supports_protected_authentication_path(&self, pinentry: &pinentry::Pinentry) -> bool {
        pinentry.is_configured()
    }
    fn yubihsm_read_opaque(&self, id: u16) -> Result<Vec<u8>, Error> {
        self.yubihsm_read_object(id, YUBIHSM_OPAQUE)
    }
    fn yubihsm_read_object(&self, id: u16, object_type: u8) -> Result<Vec<u8>, Error> {
        if self.has_session_role(YubiHsmSessionRole::User) {
            return self.read_object_value_by_id(self.session.as_ref(), id, object_type);
        }
        self.read_object_value_with_public_discovery(id, object_type)
    }
    #[cfg(test)]
    fn yubihsm_forget_object(&self, id: u16, object_type: u8) -> Result<(), Error> {
        self.forget_cached_object(id, object_type)
    }
    #[cfg(test)]
    fn yubihsm_owned_metadata_objects(
        &self,
        id: u16,
        object_type: u8,
    ) -> Result<Vec<(u16, u8)>, Error> {
        let objects = self.related_metadata_object(id, object_type)?;
        self.metadata_objects_in_format(&objects, YubiHsmMetadataPhysicalFormat::CanonicalCbor)
    }
    fn yubihsm_set_attributes(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
        id: Option<&[u8]>,
        label: Option<&str>,
        policy: Option<&TokenObject>,
    ) -> Result<(), Error> {
        self.replace_pkcs11_metadata(slot_id, unique_id, id, label, policy)
    }
    fn yubihsm_persist_public_projection(
        &self,
        slot_id: CK_SLOT_ID,
        base_unique_id: &str,
        projection: &TokenObject,
    ) -> Result<(), Error> {
        self.persist_public_projection(slot_id, base_unique_id, projection)
    }
    fn yubihsm_destroy_public_projection(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<(), Error> {
        self.destroy_public_projection(slot_id, unique_id)
    }
    fn yubihsm_destroy_native_object(
        &self,
        slot_id: CK_SLOT_ID,
        unique_id: &str,
    ) -> Result<Option<String>, Error> {
        self.destroy_native_object(slot_id, unique_id)
    }
    fn yubihsm_rollback_created_object(&self, id: u16, object_type: u8) -> Result<(), Error> {
        let companions = self.related_metadata_object(id, object_type)?;
        send_yubihsm_secure_command(
            self.connector.as_ref(),
            self.session.as_ref(),
            &YubiHsmCommand::delete_object(id, object_type),
        )?;
        self.forget_cached_object(id, object_type)?;
        self.delete_metadata_objects(&companions)
    }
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
mod primary_policy_tests {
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
            physical.label = yubihsm_metadata_label_for_target(
                &info,
                YubiHsmMetadataPhysicalFormat::CanonicalCbor,
            );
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
}
