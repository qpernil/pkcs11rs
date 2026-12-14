#[cfg(feature = "embedded-virtual-yubikey")]
use crate::EmbeddedVirtualYubiKeyConnector;
#[cfg(all(
    test,
    not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey"))
))]
use crate::SlotKind;
#[cfg(not(feature = "abi-tests"))]
use crate::configured_yubihsm_public_discovery_credential_with_pinentry;
#[cfg(feature = "native-hardware")]
use crate::ctap_hid::{CtapHidTransport, enumerate_fido_devices};
use crate::device::{DeviceContext, DeviceIdentity, PhysicalDeviceKey};
use crate::pkcs11::*;
use crate::storage::{
    LocalStorageProvider, MemoryStorageProvider, StorageProvider, UnavailableStorageProvider,
};
#[cfg(feature = "abi-tests")]
use crate::{
    ABI_TEST_PIV_SLOT_ID, ABI_TEST_SCP03_SLOT_ID, ABI_TEST_SCP11_SLOT_ID, AbiScp03Slot,
    AbiTestSlot, abi_test_piv_slot, abi_test_yubihsm_slots,
};
#[cfg(any(test, feature = "abi-tests"))]
use crate::{ABI_TEST_SLOT_ID, KeyMaterial, PublicKeyMaterial, SoftwarePrivateKeyMaterial};
use crate::{
    BackendSession, CcidApplication, CcidConfiguration, CcidDeviceConnector, CcidProvider,
    CcidReader, Connector, CryptOperation, DigestOperation, Error, Fido2Slot, FindOperation,
    HsmAuthSlot, HttpConnector, HttpConnectorEndpoint, HttpConnectorTlsConfig,
    IssuerSecurityDomainSlot, ModuleConfiguration, OpenPgpSlot, PcscAppletConnector,
    PcscReaderState, PivSlot, SecureChannelConfiguration, SharedConnector, SignatureOperation,
    Slot, SoftwareSlot, SwitchableFidoEndpoint, TokenObject, YubiHsmPublicDiscoveryConfig,
    YubiHsmSlot, YubiKeyClient,
    backed_object::{put_backed_object, stored_objects},
    ccid_application_label, pinentry, str_pad,
};
#[cfg(feature = "native-hardware")]
use crate::{HidFidoEndpoint, UsbConnector};
#[cfg(any(test, feature = "abi-tests"))]
use rsa::PublicKey as RsaPublicKey;
use std::borrow::Cow;
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    rc::Rc,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const TOKEN_STORAGE_SCHEMA_DIRECTORY: &str = "tokens-v1";

#[derive(Clone, Debug)]
pub(crate) struct TokenStorageConfig {
    root: PathBuf,
}

impl TokenStorageConfig {
    fn open(root: PathBuf) -> Result<Self, Error> {
        validate_storage_root(&root)?;
        Ok(Self { root })
    }

    fn token_root(&self, key: &PhysicalDeviceKey, namespace: &str) -> PathBuf {
        self.root
            .join(TOKEN_STORAGE_SCHEMA_DIRECTORY)
            .join(physical_device_directory(key))
            .join(namespace)
    }

    fn provider(
        &self,
        key: &PhysicalDeviceKey,
        namespace: &str,
    ) -> Result<LocalStorageProvider, Error> {
        LocalStorageProvider::open(self.token_root(key, namespace))
            .map_err(crate::backed_object::storage_error)
    }

    pub(crate) fn software_token_root(&self, name: &str) -> PathBuf {
        self.root.join(TOKEN_STORAGE_SCHEMA_DIRECTORY).join(format!(
            "software-name-{}",
            encode_path_component(name.as_bytes())
        ))
    }

    #[cfg(feature = "embedded-virtual-yubikey")]
    pub(crate) fn embedded_yubikey_root(&self, id: &str) -> PathBuf {
        // Keep the durable namespace stable across configuration naming changes.
        self.root.join(TOKEN_STORAGE_SCHEMA_DIRECTORY).join(format!(
            "embedded-reader-id-{}",
            encode_path_component(id.as_bytes())
        ))
    }

    #[cfg(test)]
    fn root(&self) -> &std::path::Path {
        &self.root
    }
}

fn validate_storage_root(root: &std::path::Path) -> Result<(), Error> {
    std::fs::create_dir_all(root)?;
    if !std::fs::metadata(root)?.is_dir() {
        return Err(CKR_ARGUMENTS_BAD.into());
    }
    Ok(())
}

fn configured_storage_root<T>(
    value: Option<std::ffi::OsString>,
    open: impl FnOnce(PathBuf) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_empty() {
        return Err(CKR_ARGUMENTS_BAD.into());
    }
    let root = PathBuf::from(value);
    if !root.is_absolute() {
        return Err(CKR_ARGUMENTS_BAD.into());
    }
    open(root).map(Some)
}

pub(crate) fn configured_token_storage(
    value: Option<std::ffi::OsString>,
) -> Result<Option<TokenStorageConfig>, Error> {
    configured_storage_root(value, TokenStorageConfig::open)
}

fn physical_device_directory(key: &PhysicalDeviceKey) -> String {
    match key {
        PhysicalDeviceKey::YubicoSerial(serial) => {
            format!("yubico-serial-{}", encode_path_component(serial.as_bytes()))
        }
    }
}

fn encode_path_component(value: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(value.len() * 2);
    for byte in value {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn token_storage_for_slot(
    slot: &dyn Slot,
    token_storage: Option<&TokenStorageConfig>,
) -> Result<Box<dyn StorageProvider>, Error> {
    let Some(namespace) = slot.shared_storage_namespace() else {
        return Ok(Box::new(UnavailableStorageProvider));
    };
    let Some(config) = token_storage else {
        return Ok(Box::new(UnavailableStorageProvider));
    };
    let Some(key) = slot.physical_device_key() else {
        log!(
            1,
            "Token persistence disabled for {} because no stable physical token identity is available",
            slot.name()
        );
        return Ok(Box::new(UnavailableStorageProvider));
    };
    let provider = config.provider(&key, namespace)?;
    log!(
        2,
        "Token persistence for {} uses {:?}",
        slot.name(),
        provider.root()
    );
    Ok(Box::new(provider))
}

pub(crate) fn configured_yubihsm_http_tls(
    certificate_bundle_path: Option<std::ffi::OsString>,
    private_key_path: Option<std::ffi::OsString>,
    ca_certificate_bundle_path: Option<std::ffi::OsString>,
    pinentry: &pinentry::Pinentry,
) -> Result<HttpConnectorTlsConfig, Error> {
    let mut tls = match (certificate_bundle_path, private_key_path) {
        (None, None) => HttpConnectorTlsConfig::default(),
        (Some(certificate_bundle_path), Some(private_key_path))
            if !certificate_bundle_path.is_empty() && !private_key_path.is_empty() =>
        {
            let certificate_bundle = std::fs::read(certificate_bundle_path)?;
            let encrypted_private_key = std::fs::read(private_key_path)?;
            let private_key = crate::private_key::decrypt_file(
                &encrypted_private_key,
                pinentry,
                "Unlock the YubiHSM TLS client private key",
            )?;
            HttpConnectorTlsConfig::from_client_identity(&certificate_bundle, &private_key)?
        }
        _ => return Err(CKR_ARGUMENTS_BAD.into()),
    };
    if let Some(ca_certificate_bundle_path) = ca_certificate_bundle_path {
        if ca_certificate_bundle_path.is_empty() {
            return Err(CKR_ARGUMENTS_BAD.into());
        }
        let certificate_bundle = std::fs::read(ca_certificate_bundle_path)?;
        tls = tls.with_ca_bundle(&certificate_bundle)?;
    }
    Ok(tls)
}

// Initialized module resources and the registry of independently locked slots.
// The registry lock protects lazy discovery and session-handle routing; slot
// operations release it before taking an individual SlotContext lock.
pub(crate) struct ModuleContext {
    pub(crate) logging: Option<tracing::Dispatch>,
    pub(crate) hardware_discovery: bool,
    pub(crate) software_slots: Vec<String>,
    in_memory_software_slots: HashSet<String>,
    pub(crate) platform_enabled: bool,
    pub(crate) software_discovery_pins: HashMap<String, Zeroizing<Vec<u8>>>,
    ccid_readers: Mutex<HashMap<CcidInventoryKey, CcidReaderInventoryEntry>>,
    ccid_provider: CcidProvider,
    #[cfg(feature = "embedded-virtual-yubikey")]
    embedded_yubikeys: Vec<EmbeddedVirtualYubiKey>,
    pub(crate) yubihsm_urls: Vec<String>,
    pub(crate) yubihsm_http_tls: HttpConnectorTlsConfig,
    yubihsm_http_endpoints: Mutex<HashMap<usize, HttpConnectorEndpoint>>,
    pub(crate) yubihsm_recreate_sessions: bool,
    pub(crate) yubihsm_public_discovery_config: Option<Arc<YubiHsmPublicDiscoveryConfig>>,
    pub(crate) yubihsm_device_trust_prefix: std::ffi::OsString,
    pub(crate) ccid_configurations: Vec<CcidConfiguration>,
    pub(crate) ccid_aids: crate::configuration::CcidAidConfiguration,
    pub(crate) nfc_discovery: bool,
    #[cfg(target_os = "ios")]
    nfc_discovery_attempted: Mutex<bool>,
    #[cfg(target_os = "ios")]
    nfc_mount: Mutex<Option<NfcMountRegistration>>,
    pub(crate) secure_channels: Arc<SecureChannelConfiguration>,
    pub(crate) token_storage: Option<TokenStorageConfig>,
    pub(crate) handles: Arc<HandleCounters>,
    pub(crate) pinentry: Arc<pinentry::Pinentry>,
    pub(crate) trust_store: Arc<crate::yubihsm::trust::TrustStore>,
    pub(crate) auth_slots: Arc<crate::auth_slots::AuthSlots>,
    private_instance: bool,
    discovery_refresh: Mutex<Option<Instant>>,
    discovery_refresh_interval: Duration,
    slot_serials: Option<HashSet<String>>,
    pub(crate) slot_contexts: RwLock<SlotContextRegistry>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum CcidInventoryKey {
    Serial(PhysicalDeviceKey),
    EmbeddedVirtualYubiKey(String),
    TransientReader(String),
}

#[cfg(feature = "embedded-virtual-yubikey")]
struct EmbeddedVirtualYubiKey {
    id: String,
    connector: SharedConnector,
    reader_state: Arc<PcscReaderState>,
}

struct CcidReaderInventoryEntry {
    reader_name: Option<String>,
    connector: Option<Arc<CcidDeviceConnector>>,
    #[cfg(target_os = "ios")]
    fallback_connector: Option<SharedConnector>,
    #[cfg(target_os = "ios")]
    using_fallback_connector: bool,
    inventory_presence: Option<Arc<std::sync::atomic::AtomicBool>>,
    slot_ids: Vec<CK_SLOT_ID>,
}

#[cfg(target_os = "ios")]
struct NfcMountRegistration {
    transport: Arc<crate::apple::cryptotokenkit::NfcTransport>,
}

#[cfg(target_os = "ios")]
impl Drop for NfcMountRegistration {
    fn drop(&mut self) {
        self.transport
            .shutdown("NFC mount registration dropped during module cleanup");
    }
}

// Mutable token state shared by every PKCS #11 session opened on this slot.
pub(crate) struct SlotContext {
    pub(crate) slot: Box<dyn Slot>,
    pub(crate) state: SlotState,
}

/// PKCS #11 sessions, object handles, and storage state, separate from the backend.
pub(crate) struct SlotState {
    pub(crate) slot_id: CK_SLOT_ID,
    pub(crate) device: Option<Arc<crate::device::DeviceContext>>,
    handles: Arc<HandleCounters>,
    pub(crate) pinentry: Arc<pinentry::Pinentry>,
    pub(crate) trust_store: Arc<crate::yubihsm::trust::TrustStore>,
    token_storage: Box<dyn StorageProvider>,
    pub(crate) sessions: HashMap<CK_SESSION_HANDLE, SessionContext>,
    pub(crate) login_role: Option<LoginRole>,
    pub(crate) memory_objects: HashMap<CK_OBJECT_HANDLE, TokenObject>,
    pub(crate) token_object_handles: HashMap<CK_OBJECT_HANDLE, TokenObjectLocator>,
    backed_token_objects: HashMap<String, TokenObject>,
    backed_object_references: HashMap<String, crate::storage::ContentReference>,
    backed_object_handles: HashMap<CK_OBJECT_HANDLE, crate::storage::ContentReference>,
    token_objects_error: Option<CK_RV>,
}

impl std::ops::Deref for SlotContext {
    type Target = SlotState;
    fn deref(&self) -> &SlotState {
        &self.state
    }
}
impl std::ops::DerefMut for SlotContext {
    fn deref_mut(&mut self) -> &mut SlotState {
        &mut self.state
    }
}

// Mutable PKCS #11 operation state belonging to one application session.
pub(crate) struct SessionContext {
    backend: Box<dyn BackendSession>,
    storage: MemoryStorageProvider,
    pub(crate) find_operation: Option<FindOperation>,
    pub(crate) digest_operation: Option<DigestOperation>,
    pub(crate) encrypt_operation: Option<CryptOperation>,
    pub(crate) decrypt_operation: Option<CryptOperation>,
    pub(crate) sign_operation: Option<SignatureOperation>,
    pub(crate) verify_operation: Option<SignatureOperation>,
}

pub(crate) struct SlotContextRegistry {
    auth_slots: Arc<crate::auth_slots::AuthSlots>,
    slots: HashMap<CK_SLOT_ID, Arc<Mutex<SlotContext>>>,
    session_slots: HashMap<CK_SESSION_HANDLE, CK_SLOT_ID>,
    discovered_slots: HashMap<DiscoveredSlotIdentity, DiscoveredSlotRegistration>,
    discovered: bool,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct DiscoverySourceIdentity {
    provider: &'static str,
    endpoint: String,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct DiscoveredSlotIdentity {
    source: DiscoverySourceIdentity,
    // Opaque to reconciliation. The discovery provider decides how to keep
    // this identifier stable across repeated inventory snapshots.
    provider_slot_id: String,
}

enum DiscoveredSlotCandidate {
    HttpYubiHsm {
        identity: DiscoveredSlotIdentity,
        connector: HttpConnector,
    },
    #[cfg(feature = "native-hardware")]
    UsbYubiHsm {
        identity: DiscoveredSlotIdentity,
        candidate: pkcs11rs_local_hardware::YubiHsmUsbCandidate,
    },
}

struct DiscoverySnapshot {
    source: DiscoverySourceIdentity,
    candidates: Vec<DiscoveredSlotCandidate>,
}

#[derive(Clone)]
enum DiscoveredSlotBackend {
    HttpYubiHsm(HttpConnector),
    #[cfg(feature = "native-hardware")]
    UsbYubiHsm(UsbConnector),
}

#[derive(Clone)]
struct DiscoveredSlotRegistration {
    slot_id: CK_SLOT_ID,
    backend: DiscoveredSlotBackend,
}

struct PreparedDiscoveredSlot {
    identity: DiscoveredSlotIdentity,
    registration: DiscoveredSlotRegistration,
    context: SlotContext,
}

const HTTP_YUBIHSM_DISCOVERY_PROVIDER: &str = "http-yubihsm";
#[cfg(feature = "native-hardware")]
const USB_YUBIHSM_DISCOVERY_PROVIDER: &str = "usb-yubihsm";

impl DiscoverySourceIdentity {
    fn configured_http_yubihsm(endpoint_index: usize) -> Self {
        Self {
            provider: HTTP_YUBIHSM_DISCOVERY_PROVIDER,
            endpoint: endpoint_index.to_string(),
        }
    }

    #[cfg(feature = "native-hardware")]
    fn local_usb_yubihsm() -> Self {
        Self {
            provider: USB_YUBIHSM_DISCOVERY_PROVIDER,
            endpoint: String::from("local"),
        }
    }
}

impl DiscoveredSlotCandidate {
    fn identity(&self) -> &DiscoveredSlotIdentity {
        match self {
            Self::HttpYubiHsm { identity, .. } => identity,
            #[cfg(feature = "native-hardware")]
            Self::UsbYubiHsm { identity, .. } => identity,
        }
    }
}

impl DiscoverySnapshot {
    fn new(
        source: DiscoverySourceIdentity,
        candidates: Vec<DiscoveredSlotCandidate>,
    ) -> Result<Self, Error> {
        let identities = candidates
            .iter()
            .map(|candidate| candidate.identity())
            .collect::<HashSet<_>>();
        if identities.len() != candidates.len()
            || identities.iter().any(|identity| identity.source != source)
        {
            return Err(CKR_DEVICE_ERROR.into());
        }
        Ok(Self { source, candidates })
    }
}

impl DiscoveredSlotBackend {
    fn mark_absent(&self) {
        match self {
            Self::HttpYubiHsm(connector) => connector.mark_discovery_absent(),
            #[cfg(feature = "native-hardware")]
            Self::UsbYubiHsm(connector) => connector.mark_discovery_absent(),
        }
    }

    fn apply_candidate(&self, candidate: DiscoveredSlotCandidate) -> Result<(), Error> {
        match (self, candidate) {
            (
                Self::HttpYubiHsm(current),
                DiscoveredSlotCandidate::HttpYubiHsm { connector, .. },
            ) => current.apply_discovered(&connector),
            #[cfg(feature = "native-hardware")]
            (Self::UsbYubiHsm(current), DiscoveredSlotCandidate::UsbYubiHsm { candidate, .. }) => {
                current.apply_discovered(candidate)
            }
            #[cfg(feature = "native-hardware")]
            _ => Err(CKR_DEVICE_ERROR.into()),
        }
    }

    #[cfg(all(
        test,
        not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey"))
    ))]
    fn http_yubihsm_connector(&self) -> &HttpConnector {
        match self {
            Self::HttpYubiHsm(connector) => connector,
            #[cfg(feature = "native-hardware")]
            Self::UsbYubiHsm(_) => panic!("expected an HTTP YubiHSM discovery backend"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FidoDuplicateResolution {
    Independent,
    KeepSecuredCcid(CK_SLOT_ID),
    PreferHid(CK_SLOT_ID),
}

struct CcidFidoRegistration {
    slot_id: CK_SLOT_ID,
    secure_channel: bool,
    endpoint: Option<Rc<SwitchableFidoEndpoint>>,
}

fn resolve_fido_duplicate(
    ccid_slots: &HashMap<PhysicalDeviceKey, CcidFidoRegistration>,
    key: &PhysicalDeviceKey,
) -> FidoDuplicateResolution {
    match ccid_slots.get(key) {
        Some(registration) if registration.secure_channel => {
            FidoDuplicateResolution::KeepSecuredCcid(registration.slot_id)
        }
        Some(registration) => FidoDuplicateResolution::PreferHid(registration.slot_id),
        None => FidoDuplicateResolution::Independent,
    }
}

fn hid_device_context(
    ccid_devices: &HashMap<PhysicalDeviceKey, Arc<DeviceContext>>,
    identity: DeviceIdentity,
) -> (Arc<DeviceContext>, bool) {
    match identity
        .physical_key()
        .and_then(|key| ccid_devices.get(&key))
    {
        Some(device) => (device.clone(), true),
        None => (Arc::new(DeviceContext::new(identity)), false),
    }
}

impl SlotContextRegistry {
    fn new(auth_slots: Arc<crate::auth_slots::AuthSlots>) -> Self {
        Self {
            auth_slots,
            slots: HashMap::new(),
            session_slots: HashMap::new(),
            discovered_slots: HashMap::new(),
            discovered: false,
        }
    }

    fn begin_discovery(&mut self) -> bool {
        if self.discovered {
            return false;
        }
        self.discovered = true;
        true
    }

    pub(crate) fn register_session(
        &mut self,
        session_handle: CK_SESSION_HANDLE,
        slot_id: CK_SLOT_ID,
    ) -> Result<(), Error> {
        if !self.slots.contains_key(&slot_id) {
            return Err(CKR_SESSION_HANDLE_INVALID.into());
        }
        match self.session_slots.entry(session_handle) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(slot_id);
            }
            std::collections::hash_map::Entry::Occupied(_) => {
                return Err(CKR_SESSION_HANDLE_INVALID.into());
            }
        }
        Ok(())
    }

    pub(crate) fn unregister_session(&mut self, session_handle: CK_SESSION_HANDLE) {
        self.session_slots.remove(&session_handle);
    }

    pub(crate) fn session_slot(&self, session_handle: CK_SESSION_HANDLE) -> Option<CK_SLOT_ID> {
        self.session_slots.get(&session_handle).copied()
    }

    fn insert_yubihsm_slot_context(
        &mut self,
        slot_id: CK_SLOT_ID,
        context: SlotContext,
    ) -> Result<(), Error> {
        let context = Arc::new(Mutex::new(context));
        context
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?
            .slot
            .set_ccid_auth_sources(self.auth_slots.clone());
        self.auth_slots.register(&context)?;
        self.slots.insert(slot_id, context);
        Ok(())
    }

    fn insert_slot_contexts(
        &mut self,
        slots: Vec<(CK_SLOT_ID, Box<dyn Slot>, Vec<TokenObject>)>,
        handles: Arc<HandleCounters>,
        pinentry: Arc<pinentry::Pinentry>,
        trust_store: Arc<crate::yubihsm::trust::TrustStore>,
        token_storage: Option<&TokenStorageConfig>,
    ) -> Result<Vec<CK_SLOT_ID>, Error> {
        // Each discovered application or authenticator is a separate PKCS
        // token with its own logical state.
        let slot_ids = slots
            .iter()
            .map(|(slot_id, _, _)| *slot_id)
            .collect::<Vec<_>>();
        let distinct_slot_ids = slot_ids.iter().copied().collect::<HashSet<_>>();
        if slot_ids.is_empty()
            || distinct_slot_ids.len() != slot_ids.len()
            || slot_ids
                .iter()
                .any(|slot_id| self.slots.contains_key(slot_id))
        {
            return Err(CKR_ARGUMENTS_BAD.into());
        }
        let mut contexts = Vec::with_capacity(slots.len());
        let mut storage_error = None;
        for (slot_id, slot, token_objects) in slots {
            let configured_storage = token_storage.is_some();
            let context =
                token_storage_for_slot(slot.as_ref(), token_storage).and_then(|token_storage| {
                    SlotContext::new_with_storage(
                        slot_id,
                        slot,
                        token_objects,
                        handles.clone(),
                        pinentry.clone(),
                        trust_store.clone(),
                        token_storage,
                    )
                });
            match context {
                Ok(context) => contexts.push((slot_id, Arc::new(Mutex::new(context)))),
                Err(error) if configured_storage => {
                    log!(
                        1,
                        "Slot {} rejected its configured storage: {:?}",
                        slot_id,
                        error
                    );
                    storage_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        if contexts.is_empty() {
            return Err(storage_error.unwrap_or_else(|| Error::from(CKR_ARGUMENTS_BAD)));
        }
        let inserted_slot_ids = contexts
            .iter()
            .map(|(slot_id, _)| *slot_id)
            .collect::<Vec<_>>();
        for (slot_id, context) in contexts {
            context
                .lock()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?
                .slot
                .set_ccid_auth_sources(self.auth_slots.clone());
            self.auth_slots.register(&context)?;
            self.slots.insert(slot_id, context);
        }
        Ok(inserted_slot_ids)
    }

    fn next_slot_id(&self) -> Option<CK_SLOT_ID> {
        self.slots
            .keys()
            .max()
            .copied()
            .map_or(Some(0), |slot_id| slot_id.checked_add(1))
    }

    #[cfg(target_os = "ios")]
    fn remove_slots(&mut self, slot_ids: &[CK_SLOT_ID]) {
        let slot_ids = slot_ids.iter().copied().collect::<HashSet<_>>();
        self.session_slots
            .retain(|_, slot_id| !slot_ids.contains(slot_id));
        self.discovered_slots
            .retain(|_, registration| !slot_ids.contains(&registration.slot_id));
        for slot_id in slot_ids {
            if let Some(slot) = self.slots.remove(&slot_id) {
                self.auth_slots.remove(&slot);
            }
        }
    }
}

impl std::ops::Deref for SlotContextRegistry {
    type Target = HashMap<CK_SLOT_ID, Arc<Mutex<SlotContext>>>;

    fn deref(&self) -> &Self::Target {
        &self.slots
    }
}

impl std::ops::DerefMut for SlotContextRegistry {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.slots
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TokenObjectLocator {
    pub(crate) unique_id: String,
}

pub(crate) struct HandleCounters {
    next_object: std::sync::atomic::AtomicU64,
    next_session: std::sync::atomic::AtomicU64,
}

impl HandleCounters {
    pub(crate) fn new() -> Self {
        Self {
            next_object: std::sync::atomic::AtomicU64::new(1),
            next_session: std::sync::atomic::AtomicU64::new(1),
        }
    }

    pub(crate) fn allocate_object(&self) -> Result<CK_OBJECT_HANDLE, Error> {
        allocate_handle(&self.next_object).map(|handle| handle as CK_OBJECT_HANDLE)
    }

    pub(crate) fn allocate_session(&self) -> Result<CK_SESSION_HANDLE, Error> {
        allocate_handle(&self.next_session).map(|handle| handle as CK_SESSION_HANDLE)
    }

    #[cfg(test)]
    pub(crate) fn set_next_object(&self, handle: u64) {
        self.next_object
            .store(handle, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn set_next_session(&self, handle: u64) {
        self.next_session
            .store(handle, std::sync::atomic::Ordering::Relaxed);
    }
}

fn yubihsm_serial_matches(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let decimal = |serial: &str| {
        (!serial.is_empty() && serial.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| serial.parse::<u32>().ok())
            .flatten()
    };
    matches!((decimal(left), decimal(right)), (Some(left), Some(right)) if left == right)
}

fn allocate_handle(counter: &std::sync::atomic::AtomicU64) -> Result<u64, Error> {
    counter
        .try_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |candidate| {
                if candidate == 0 || u128::from(candidate) > u128::from(CK_ULONG::MAX) {
                    return None;
                }
                Some(candidate.wrapping_add(1))
            },
        )
        .map_err(|_| CKR_HOST_MEMORY.into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LoginRole {
    User,
    So,
}

impl std::fmt::Debug for ModuleContext {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        let slot_ids = self
            .slot_contexts
            .try_read()
            .ok()
            .map(|contexts| contexts.keys().copied().collect::<Vec<_>>());
        fmt.debug_struct("ModuleContext")
            .field("hardware_discovery", &self.hardware_discovery)
            .field("software_slots", &self.software_slots)
            .field(
                "software_public_discovery",
                &self.software_discovery_pins.keys().collect::<Vec<_>>(),
            )
            .field("ccid_provider", &self.ccid_provider)
            .field("nfc_discovery", &self.nfc_discovery)
            .field("yubihsm_urls", &self.yubihsm_urls)
            .field("yubihsm_recreate_sessions", &self.yubihsm_recreate_sessions)
            .field("yubihsm_http_tls", &self.yubihsm_http_tls)
            .field(
                "yubihsm_public_discovery_config",
                &self.yubihsm_public_discovery_config,
            )
            .field("token_storage", &self.token_storage)
            .field("slot_contexts", &slot_ids)
            .finish()
    }
}

impl std::fmt::Debug for SlotContext {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        fmt.debug_struct("SlotContext")
            .field("slot_id", &self.slot_id)
            .field("kind", &self.slot.kind())
            .field("slot", &self.slot)
            .field("sessions", &self.sessions)
            .field("memory_objects", &self.memory_objects)
            .field("token_object_handles", &self.token_object_handles)
            .finish()
    }
}

impl SessionContext {
    pub(crate) fn new(backend: Box<dyn BackendSession>) -> Self {
        Self {
            backend,
            storage: MemoryStorageProvider::new(),
            find_operation: None,
            digest_operation: None,
            encrypt_operation: None,
            decrypt_operation: None,
            sign_operation: None,
            verify_operation: None,
        }
    }

    fn clear_operations(&mut self) {
        self.find_operation = None;
        self.digest_operation = None;
        self.encrypt_operation = None;
        self.decrypt_operation = None;
        self.sign_operation = None;
        self.verify_operation = None;
    }

    pub(crate) fn backend(&self) -> &(dyn BackendSession + '_) {
        self.backend.as_ref()
    }

    pub(crate) fn crypt_operation(&self, encrypting: bool) -> Option<&CryptOperation> {
        if encrypting {
            self.encrypt_operation.as_ref()
        } else {
            self.decrypt_operation.as_ref()
        }
    }

    pub(crate) fn crypt_operation_mut(&mut self, encrypting: bool) -> Option<&mut CryptOperation> {
        if encrypting {
            self.encrypt_operation.as_mut()
        } else {
            self.decrypt_operation.as_mut()
        }
    }

    pub(crate) fn set_crypt_operation(&mut self, encrypting: bool, operation: CryptOperation) {
        if encrypting {
            self.encrypt_operation = Some(operation);
        } else {
            self.decrypt_operation = Some(operation);
        }
    }

    pub(crate) fn take_crypt_operation(&mut self, encrypting: bool) -> Option<CryptOperation> {
        if encrypting {
            self.encrypt_operation.take()
        } else {
            self.decrypt_operation.take()
        }
    }

    pub(crate) fn cancel_operations(&mut self, flags: CK_FLAGS) {
        if flags & CKF_FIND_OBJECTS as CK_FLAGS != 0 {
            self.find_operation = None;
        }
        if flags & CKF_DIGEST as CK_FLAGS != 0 {
            self.digest_operation = None;
        }
        if flags & CKF_ENCRYPT as CK_FLAGS != 0 {
            self.encrypt_operation = None;
        }
        if flags & CKF_DECRYPT as CK_FLAGS != 0 {
            self.decrypt_operation = None;
        }
        if flags & CKF_SIGN as CK_FLAGS != 0 {
            self.sign_operation = None;
        }
        if flags & CKF_VERIFY as CK_FLAGS != 0 {
            self.verify_operation = None;
        }
    }
}

impl std::fmt::Debug for SessionContext {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        fmt.debug_struct("SessionContext")
            .field("backend", &self.backend)
            .field("find_operation_active", &self.find_operation.is_some())
            .field("digest_operation_active", &self.digest_operation.is_some())
            .field(
                "encrypt_operation_active",
                &self.encrypt_operation.is_some(),
            )
            .field(
                "decrypt_operation_active",
                &self.decrypt_operation.is_some(),
            )
            .field("sign_operation_active", &self.sign_operation.is_some())
            .field("verify_operation_active", &self.verify_operation.is_some())
            .finish()
    }
}

impl ModuleContext {
    #[allow(unused_mut)]
    pub(crate) fn new_with_configuration(
        configuration: ModuleConfiguration,
    ) -> Result<ModuleContext, Error> {
        Self::new_configured(configuration, true)
    }

    pub(crate) fn private_slot(slot: Box<dyn Slot>) -> Result<Self, Error> {
        let mut context = Self::new_configured(ModuleConfiguration::private_software()?, false)?;
        context.private_instance = true;
        let registry = context
            .slot_contexts
            .get_mut()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        registry.insert_slot_contexts(
            vec![(1, slot, Vec::new())],
            context.handles.clone(),
            context.pinentry.clone(),
            context.trust_store.clone(),
            None,
        )?;
        registry.discovered = true;
        Ok(context)
    }

    /// A routing view of an existing slot, sharing its backend, authorization,
    /// objects and handle allocator. It owns only sessions opened through it.
    pub(crate) fn for_auth_slot(child: Arc<Mutex<SlotContext>>) -> Result<Self, Error> {
        let mut context = Self::new_configured(ModuleConfiguration::private_software()?, false)?;
        context.private_instance = true;
        let slot_id;
        {
            // Preparation must happen outside an operation on this source slot.
            // In particular, a slot cannot bootstrap authentication using itself.
            let slot = child
                .try_lock()
                .map_err(|_| Error::from(CKR_FUNCTION_FAILED))?;
            slot_id = slot.slot_id;
            context.handles = slot.handles.clone();
            context.pinentry = slot.pinentry.clone();
            context.trust_store = slot.trust_store.clone();
        }
        let registry = context
            .slot_contexts
            .get_mut()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        registry.slots.insert(slot_id, child);
        registry.discovered = true;
        Ok(context)
    }

    #[allow(unused_mut)]
    fn new_configured(configuration: ModuleConfiguration, _fixtures: bool) -> Result<Self, Error> {
        #[cfg(feature = "abi-tests")]
        let _ = (configuration.yubihsm_public_discovery.as_ref(),);
        let logging = crate::logging::configured_dispatch(configuration.logging_level);
        let module_logging = logging.clone();
        let _logging_guard = logging.as_ref().map(tracing::dispatcher::set_default);
        let pinentry = Arc::new(pinentry::Pinentry::from_configuration(
            configuration.pinentry,
        )?);
        let handles = Arc::new(HandleCounters::new());
        let trust_store = Arc::new(crate::yubihsm::trust::TrustStore::new_with_prefix(
            configuration.yubihsm_device_trust_prefix.clone(),
        ));
        #[cfg(feature = "abi-tests")]
        let mut slots = if _fixtures {
            HashMap::from([
                (ABI_TEST_SLOT_ID, Box::new(AbiTestSlot) as Box<dyn Slot>),
                (
                    ABI_TEST_PIV_SLOT_ID,
                    Box::new(abi_test_piv_slot()?) as Box<dyn Slot>,
                ),
                (
                    ABI_TEST_SCP03_SLOT_ID,
                    Box::new(AbiScp03Slot::new("SCP03")?) as Box<dyn Slot>,
                ),
                (
                    ABI_TEST_SCP11_SLOT_ID,
                    Box::new(AbiScp03Slot::new("SCP11A")?) as Box<dyn Slot>,
                ),
            ])
        } else {
            HashMap::new()
        };
        #[cfg(feature = "abi-tests")]
        if _fixtures {
            slots.extend(abi_test_yubihsm_slots()?);
        }
        let hardware_discovery = configuration.hardware_discovery;
        let yubihsm_urls = configuration.yubihsm_urls;
        let software_slots = configuration.software_slots;
        let token_storage = configured_token_storage(configuration.token_storage)?;
        let software_discovery_pins = if token_storage.is_some() {
            configuration.software_discovery_pins
        } else {
            HashMap::new()
        };
        let yubihsm_http_tls = configured_yubihsm_http_tls(
            configuration.yubihsm_tls_client_certificate_bundle,
            configuration.yubihsm_tls_client_private_key,
            configuration.yubihsm_tls_ca_certificate_bundle,
            pinentry.as_ref(),
        )?;
        #[cfg(not(feature = "abi-tests"))]
        let yubihsm_public_discovery_config =
            configured_yubihsm_public_discovery_credential_with_pinentry(
                configuration.yubihsm_public_discovery,
                pinentry.as_ref(),
            )?;
        #[cfg(feature = "abi-tests")]
        let yubihsm_public_discovery_config = None;
        let secure_channels = Arc::new(configuration.secure_channels);
        let auth_slots = Arc::new(crate::auth_slots::AuthSlots::default());
        #[cfg(feature = "embedded-virtual-yubikey")]
        let embedded_yubikeys = configuration
            .embedded_yubikeys
            .into_iter()
            .map(|yubikey| {
                let mut applets = virtual_yubikey_core::AppletConfiguration {
                    issuer_security_domain: false,
                    management: true,
                    hsmauth: false,
                    oath: false,
                    openpgp: false,
                    piv: false,
                    fido2: false,
                    u2f: false,
                };
                for applet in yubikey.applets {
                    match applet {
                        CcidApplication::Piv => applets.piv = true,
                        CcidApplication::OpenPgp => applets.openpgp = true,
                        CcidApplication::Oath => applets.oath = true,
                        CcidApplication::HsmAuth => applets.hsmauth = true,
                        CcidApplication::IssuerSecurityDomain => {
                            applets.issuer_security_domain = true
                        }
                        CcidApplication::Fido2 => {
                            applets.fido2 = true;
                            applets.u2f = true;
                        }
                    }
                }
                let persistent_root = if yubikey.persistent {
                    Some(
                        token_storage
                            .as_ref()
                            .ok_or(CKR_ARGUMENTS_BAD)?
                            .embedded_yubikey_root(&yubikey.id),
                    )
                } else {
                    None
                };
                let connector = Arc::new(EmbeddedVirtualYubiKeyConnector::configured(
                    yubikey.name,
                    yubikey.serial,
                    applets,
                    persistent_root,
                )?);
                let connector = connector as SharedConnector;
                let reader_state = Arc::new(PcscReaderState::new(Arc::new(
                    crate::device::DeviceContext::new(crate::device::DeviceIdentity::unknown(
                        connector.manufacturer(),
                        connector.product(),
                    )),
                )));
                Ok(EmbeddedVirtualYubiKey {
                    id: yubikey.id,
                    connector,
                    reader_state,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let mut context = ModuleContext {
            logging: module_logging,
            hardware_discovery,
            software_slots,
            in_memory_software_slots: configuration.in_memory_software_slots,
            platform_enabled: configuration.platform_enabled,
            software_discovery_pins,
            ccid_readers: Mutex::new(HashMap::new()),
            ccid_provider: CcidProvider::new(hardware_discovery),
            #[cfg(feature = "embedded-virtual-yubikey")]
            embedded_yubikeys,
            yubihsm_urls,
            yubihsm_http_tls,
            yubihsm_http_endpoints: Mutex::new(HashMap::new()),
            yubihsm_recreate_sessions: configuration.yubihsm_recreate_sessions,
            yubihsm_public_discovery_config,
            yubihsm_device_trust_prefix: configuration.yubihsm_device_trust_prefix,
            ccid_configurations: configuration.ccid_configurations,
            ccid_aids: configuration.ccid_aids,
            nfc_discovery: configuration.nfc_discovery,
            #[cfg(target_os = "ios")]
            nfc_discovery_attempted: Mutex::new(false),
            #[cfg(target_os = "ios")]
            nfc_mount: Mutex::new(None),
            secure_channels,
            token_storage,
            handles: handles.clone(),
            pinentry: pinentry.clone(),
            trust_store: trust_store.clone(),
            auth_slots: auth_slots.clone(),
            private_instance: false,
            discovery_refresh: Mutex::new(None),
            discovery_refresh_interval: configuration.discovery_refresh_interval,
            slot_serials: configuration.slot_serials,
            slot_contexts: RwLock::new(SlotContextRegistry::new(auth_slots)),
        };
        #[cfg(feature = "abi-tests")]
        for (slot_id, slot) in {
            let mut slots = slots.into_iter().collect::<Vec<_>>();
            slots.sort_by_key(|(slot_id, _)| *slot_id);
            slots
        } {
            let discover_objects = !cfg!(test);
            let mut token_objects = if discover_objects {
                slot.token_objects(slot_id)?
            } else {
                Vec::new()
            };
            let initial_token_objects = if slot_id == ABI_TEST_SLOT_ID {
                Vec::new()
            } else {
                std::mem::take(&mut token_objects)
            };
            let mut child = SlotContext::new(
                slot_id,
                slot,
                initial_token_objects,
                handles.clone(),
                pinentry.clone(),
                trust_store.clone(),
            )?;
            if slot_id == ABI_TEST_SLOT_ID {
                let mut objects = default_objects()?.into_iter().collect::<Vec<_>>();
                objects.sort_by_key(|(handle, _)| *handle);
                for (_, object) in objects {
                    child.insert_object(object)?;
                }
                child.reconcile_slot_token_objects(slot_id, token_objects)?;
            }
            context
                .slot_contexts
                .get_mut()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?
                .insert(slot_id, Arc::new(Mutex::new(child)));
        }
        log!(2, "ModuleContext.new {:?}", context);
        Ok(context)
    }

    fn new_yubihsm_slot_context(
        slot_id: CK_SLOT_ID,
        slot: Box<dyn Slot>,
        discover_objects: bool,
        handles: Arc<HandleCounters>,
        pinentry: Arc<pinentry::Pinentry>,
        trust_store: Arc<crate::yubihsm::trust::TrustStore>,
    ) -> Result<SlotContext, Error> {
        let mut object_error = None;
        let token_objects = if discover_objects && slot.is_present() {
            match slot.token_objects(slot_id) {
                Ok(objects) => objects,
                Err(error) => {
                    object_error = Some(error);
                    slot.profile_objects(slot_id)
                }
            }
        } else {
            Vec::new()
        };
        let mut context =
            SlotContext::new(slot_id, slot, token_objects, handles, pinentry, trust_store)?;
        if let Some(error) = object_error {
            let _ = context.state.finish_token_object_refresh(Err(error));
        }
        Ok(context)
    }

    #[cfg(test)]
    pub(crate) fn insert_yubihsm_slot(
        &self,
        slot_id: CK_SLOT_ID,
        slot: Box<dyn Slot>,
    ) -> Result<(), Error> {
        let mut slot_contexts = self
            .slot_contexts
            .write()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        Self::insert_yubihsm_slot_with_discovery(
            &mut slot_contexts,
            slot_id,
            slot,
            true,
            self.handles.clone(),
            self.pinentry.clone(),
            self.trust_store.clone(),
        )
    }

    #[cfg(test)]
    fn insert_yubihsm_slot_with_discovery(
        slot_contexts: &mut SlotContextRegistry,
        slot_id: CK_SLOT_ID,
        slot: Box<dyn Slot>,
        discover_objects: bool,
        handles: Arc<HandleCounters>,
        pinentry: Arc<pinentry::Pinentry>,
        trust_store: Arc<crate::yubihsm::trust::TrustStore>,
    ) -> Result<(), Error> {
        let context = Self::new_yubihsm_slot_context(
            slot_id,
            slot,
            discover_objects,
            handles,
            pinentry,
            trust_store,
        )?;
        slot_contexts.insert_yubihsm_slot_context(slot_id, context)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn insert_pcsc_slots(
        &self,
        slots: Vec<(CK_SLOT_ID, Box<dyn Slot>)>,
    ) -> Result<(), Error> {
        let slots = slots
            .into_iter()
            .map(|(slot_id, slot)| {
                let token_objects = slot.token_objects(slot_id)?;
                Ok((slot_id, slot, token_objects))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        self.slot_contexts
            .write()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?
            .insert_slot_contexts(
                slots,
                self.handles.clone(),
                self.pinentry.clone(),
                self.trust_store.clone(),
                self.token_storage.as_ref(),
            )
            .map(|_| ())
    }
    pub(crate) fn get_info(&self, info: &mut CK_INFO) -> Result<(), Error> {
        info.cryptokiVersion.major = 3;
        info.cryptokiVersion.minor = 2;
        info.libraryVersion.major = 1;
        info.libraryVersion.minor = 0;
        info.flags = 0;
        str_pad(crate::MODULE_DESCRIPTION, &mut info.libraryDescription);
        str_pad(crate::MODULE_MANUFACTURER, &mut info.manufacturerID);
        Ok(())
    }
}

impl SlotContext {
    pub(crate) fn new(
        slot_id: CK_SLOT_ID,
        slot: Box<dyn Slot>,
        token_objects: Vec<TokenObject>,
        handles: Arc<HandleCounters>,
        pinentry: Arc<pinentry::Pinentry>,
        trust_store: Arc<crate::yubihsm::trust::TrustStore>,
    ) -> Result<Self, Error> {
        Self::new_with_storage(
            slot_id,
            slot,
            token_objects,
            handles,
            pinentry,
            trust_store,
            Box::new(UnavailableStorageProvider),
        )
    }

    pub(crate) fn new_with_storage(
        slot_id: CK_SLOT_ID,
        slot: Box<dyn Slot>,
        token_objects: Vec<TokenObject>,
        handles: Arc<HandleCounters>,
        pinentry: Arc<pinentry::Pinentry>,
        trust_store: Arc<crate::yubihsm::trust::TrustStore>,
        token_storage: Box<dyn StorageProvider>,
    ) -> Result<Self, Error> {
        let mut slot = slot;
        slot.set_public_certificate_storage_enabled(token_storage.supports_mutation());
        let device = slot.device_context();
        let mut context = Self {
            slot,
            state: SlotState {
                slot_id,
                device,
                handles,
                pinentry,
                trust_store,
                token_storage,
                sessions: HashMap::new(),
                login_role: None,
                memory_objects: HashMap::new(),
                token_object_handles: HashMap::new(),
                backed_token_objects: HashMap::new(),
                backed_object_references: HashMap::new(),
                backed_object_handles: HashMap::new(),
                token_objects_error: None,
            },
        };
        let mut token_objects = token_objects;
        if token_objects
            .iter()
            .any(|object| object.class == CKO_PROFILE as CK_OBJECT_CLASS)
        {
            token_objects.retain(|object| object.class != CKO_PROFILE as CK_OBJECT_CLASS);
            token_objects.extend(context.slot.profile_objects(slot_id));
        }
        let stored = match context.stored_token_objects() {
            Ok(stored) => stored,
            Err(error) if context.slot.supports_yubihsm_management() => {
                // Device presence does not depend on auxiliary metadata validity.
                // Retain the error so object APIs cannot expose a partial inventory.
                let _ = context.state.finish_token_object_refresh(Err(error));
                return Ok(context);
            }
            Err(error) => return Err(error),
        };
        context.record_backed_objects(&stored);
        token_objects.extend(stored.into_iter().map(|(_, object)| object));
        if let Err(error) = context.reconcile_slot_token_objects(slot_id, token_objects) {
            if !context.slot.supports_yubihsm_management() {
                return Err(error);
            }
            let _ = context.state.finish_token_object_refresh(Err(error));
        }
        Ok(context)
    }

    fn stored_token_objects(
        &self,
    ) -> Result<Vec<(crate::storage::ContentReference, TokenObject)>, Error> {
        self.state.stored_token_objects(&*self.slot)
    }

    pub(crate) fn store_backed_object(
        &mut self,
        session_handle: CK_SESSION_HANDLE,
        object: TokenObject,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        self.state
            .store_backed_object(&mut *self.slot, session_handle, object)
    }

    pub(crate) fn destroy_backed_object(
        &mut self,
        handle: CK_OBJECT_HANDLE,
        object: &TokenObject,
    ) -> Result<bool, Error> {
        self.state
            .destroy_backed_object(&mut *self.slot, handle, object)
    }

    pub(crate) fn replace_backed_object(
        &mut self,
        handle: CK_OBJECT_HANDLE,
        previous: &TokenObject,
        replacement: TokenObject,
    ) -> Result<bool, Error> {
        self.state
            .replace_backed_object(&mut *self.slot, handle, previous, replacement)
    }

    pub(crate) fn get_slot(&self, slot_id: CK_SLOT_ID) -> Result<&(dyn Slot + '_), Error> {
        self.state.get_slot(&*self.slot, slot_id)
    }

    pub(crate) fn get_present_slot(&self, slot_id: CK_SLOT_ID) -> Result<&(dyn Slot + '_), Error> {
        self.state.get_present_slot(&*self.slot, slot_id)
    }

    pub(crate) fn _get_slot_mut(
        &mut self,
        slot_id: CK_SLOT_ID,
    ) -> Result<&mut (dyn Slot + '_), Error> {
        self.state._get_slot_mut(&mut *self.slot, slot_id)
    }

    pub(crate) fn _get_session(
        &self,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(&(dyn Slot + '_), &(dyn BackendSession + '_)), Error> {
        self.state._get_session(&*self.slot, session_handle)
    }

    pub(crate) fn session_details(
        &self,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(CK_SLOT_ID, CK_FLAGS, bool), Error> {
        self.state.session_details(&*self.slot, session_handle)
    }

    pub(crate) fn login_role(&self, slot_id: CK_SLOT_ID) -> Option<LoginRole> {
        self.state.login_role(&*self.slot, slot_id)
    }

    pub(crate) fn is_slot_logged_in(&self, slot_id: CK_SLOT_ID) -> bool {
        self.state.is_slot_logged_in(&*self.slot, slot_id)
    }

    pub(crate) fn is_slot_user_logged_in(&self, slot_id: CK_SLOT_ID) -> bool {
        self.state.is_slot_user_logged_in(&*self.slot, slot_id)
    }

    pub(crate) fn reconcile_login_state(&mut self, slot_id: CK_SLOT_ID) {
        self.state.reconcile_login_state(&mut *self.slot, slot_id)
    }

    pub(crate) fn resolve_object(
        &self,
        handle: CK_OBJECT_HANDLE,
    ) -> Result<Option<TokenObject>, Error> {
        self.state.resolve_object(&*self.slot, handle)
    }

    pub(crate) fn resolve_object_ref(
        &self,
        handle: CK_OBJECT_HANDLE,
    ) -> Result<Option<Cow<'_, TokenObject>>, Error> {
        self.state.resolve_object_ref(&*self.slot, handle)
    }

    pub(crate) fn resolved_objects(&self) -> Result<Vec<(CK_OBJECT_HANDLE, TokenObject)>, Error> {
        self.state.resolved_objects(&*self.slot)
    }

    pub(crate) fn refresh_slot_token_objects(&mut self, slot_id: CK_SLOT_ID) -> Result<(), Error> {
        self.state
            .refresh_slot_token_objects(&mut *self.slot, slot_id)
    }

    pub(crate) fn refresh_slot_token_objects_with_rebindings(
        &mut self,
        slot_id: CK_SLOT_ID,
        rebindings: &[(CK_OBJECT_HANDLE, String)],
    ) -> Result<(), Error> {
        self.state
            .refresh_slot_token_objects_with_rebindings(&mut *self.slot, slot_id, rebindings)
    }

    pub(crate) fn init_token(
        &mut self,
        so_pin: &[u8],
        label: [CK_UTF8CHAR; 32],
    ) -> Result<(), Error> {
        self.state.init_token(&mut *self.slot, so_pin, label)
    }

    #[cfg(test)]
    pub(crate) fn set_token_storage_provider(
        &mut self,
        provider: Box<dyn StorageProvider>,
    ) -> Result<(), Error> {
        self.state
            .set_token_storage_provider(&mut *self.slot, provider)
    }

    pub(crate) fn insert_session_objects(
        &mut self,
        slot_id: CK_SLOT_ID,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(), Error> {
        self.state
            .insert_session_objects(&mut *self.slot, slot_id, session_handle)
    }

    pub(crate) fn logout_slot(&mut self, slot_id: CK_SLOT_ID) -> Result<(), Error> {
        self.state.logout_slot(&mut *self.slot, slot_id)
    }

    #[cfg(test)]
    pub(crate) fn close_slot_state(&mut self, slot_id: CK_SLOT_ID, remove_token_objects: bool) {
        self.state
            .close_slot_state(&mut *self.slot, slot_id, remove_token_objects)
    }
}

impl SlotState {
    fn token_storage_provider<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
    ) -> &'a dyn StorageProvider {
        slot.native_storage_provider()
            .unwrap_or(self.token_storage.as_ref())
    }

    fn stored_token_objects<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
    ) -> Result<Vec<(crate::storage::ContentReference, TokenObject)>, Error> {
        if slot.native_storage_objects_are_backend_managed() {
            return Ok(Vec::new());
        }
        stored_objects(self.token_storage_provider(slot), self.slot_id, true)
    }

    fn record_backed_objects(
        &mut self,
        objects: &[(crate::storage::ContentReference, TokenObject)],
    ) {
        self.backed_object_references.clear();
        self.backed_token_objects = objects
            .iter()
            .map(|(_, object)| (object.unique_id.clone(), object.clone()))
            .collect();
        for (reference, object) in objects {
            self.backed_object_references
                .insert(object.unique_id.clone(), reference.clone());
        }
        for (handle, locator) in &self.token_object_handles {
            if let Some(reference) = self.backed_object_references.get(&locator.unique_id) {
                self.backed_object_handles
                    .insert(*handle, reference.clone());
            }
        }
    }

    pub(crate) fn store_backed_object<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        session_handle: CK_SESSION_HANDLE,
        mut object: TokenObject,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        if object.token {
            object.unique_id = crate::object::new_object_id()?;
        }
        let reference = if object.token {
            put_backed_object(self.token_storage_provider(slot), &object)?
        } else {
            let session = self.get_session_context(session_handle)?;
            put_backed_object(&session.storage, &object)?
        };
        if object.token {
            self.backed_object_references
                .insert(object.unique_id.clone(), reference.clone());
            let unique_id = object.unique_id.clone();
            self.refresh_slot_token_objects(slot, self.slot_id)?;
            let handle = self
                .token_object_handles
                .iter()
                .find_map(|(handle, locator)| (locator.unique_id == unique_id).then_some(*handle))
                .ok_or_else(|| Error::from(CKR_DEVICE_ERROR))?;
            self.backed_object_handles.insert(handle, reference);
            Ok(handle)
        } else {
            object.set_creator(session_handle, self.slot_id);
            let handle = self.insert_object(object)?;
            self.backed_object_handles.insert(handle, reference);
            Ok(handle)
        }
    }

    fn backed_reference_is_shared(
        &self,
        handle: CK_OBJECT_HANDLE,
        reference: &crate::storage::ContentReference,
        object: &TokenObject,
    ) -> bool {
        self.backed_object_handles
            .iter()
            .any(|(candidate, candidate_reference)| {
                if *candidate == handle || candidate_reference != reference {
                    return false;
                }
                if object.token {
                    self.token_object_handles.contains_key(candidate)
                } else {
                    self.memory_objects.get(candidate).is_some_and(|candidate| {
                        !candidate.token && candidate.creator_session == object.creator_session
                    })
                }
            })
    }

    pub(crate) fn destroy_backed_object<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        handle: CK_OBJECT_HANDLE,
        object: &TokenObject,
    ) -> Result<bool, Error> {
        let Some(reference) = self
            .backed_object_handles
            .get(&handle)
            .cloned()
            .or_else(|| {
                self.backed_object_references
                    .get(&object.unique_id)
                    .cloned()
            })
        else {
            return Ok(false);
        };
        let shared = self.backed_reference_is_shared(handle, &reference, object);
        let deleted = if shared {
            true
        } else if object.token {
            self.token_storage_provider(slot)
                .delete(&reference)
                .map_err(crate::backed_object::storage_error)?
        } else {
            let creator = object.creator_session.ok_or(CKR_DEVICE_ERROR)?;
            self.get_session_context(creator)?
                .storage
                .delete(&reference)
                .map_err(crate::backed_object::storage_error)?
        };
        if !deleted {
            return Err(CKR_DEVICE_ERROR.into());
        }
        self.backed_object_handles.remove(&handle);
        if object.token {
            self.backed_object_references.remove(&object.unique_id);
        }
        if object.token {
            self.refresh_slot_token_objects(slot, self.slot_id)?;
        } else {
            self.remove_object_handle(handle);
        }
        Ok(true)
    }

    pub(crate) fn replace_backed_object<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        handle: CK_OBJECT_HANDLE,
        previous: &TokenObject,
        mut replacement: TokenObject,
    ) -> Result<bool, Error> {
        let Some(previous_reference) =
            self.backed_object_handles
                .get(&handle)
                .cloned()
                .or_else(|| {
                    self.backed_object_references
                        .get(&previous.unique_id)
                        .cloned()
                })
        else {
            return Ok(false);
        };
        replacement.unique_id = previous.unique_id.clone();
        let replacement_reference = if replacement.token {
            put_backed_object(self.token_storage_provider(slot), &replacement)?
        } else {
            let creator = previous.creator_session.ok_or(CKR_DEVICE_ERROR)?;
            put_backed_object(&self.get_session_context(creator)?.storage, &replacement)?
        };
        let shared = self.backed_reference_is_shared(handle, &previous_reference, previous);
        if !shared {
            let result = if replacement.token {
                self.token_storage_provider(slot)
                    .finish_replacement(&previous_reference, &replacement_reference)
            } else {
                let creator = previous.creator_session.ok_or(CKR_DEVICE_ERROR)?;
                self.get_session_context(creator)?
                    .storage
                    .finish_replacement(&previous_reference, &replacement_reference)
            };
            if let Err(error) = result {
                if replacement.token {
                    // Reload after both successful and failed rollback. An uncertain
                    // store must block stale handles and active key operations.
                    let _ = self.refresh_slot_token_objects(slot, self.slot_id);
                }
                return Err(crate::backed_object::storage_error(error));
            }
        }
        if replacement.token {
            self.backed_object_references.remove(&previous.unique_id);
            self.backed_object_references
                .insert(replacement.unique_id.clone(), replacement_reference.clone());
        } else {
            replacement.unique_id = previous.unique_id.clone();
        }
        self.backed_object_handles
            .insert(handle, replacement_reference);
        if replacement.token {
            self.refresh_slot_token_objects_with_rebindings(
                slot,
                self.slot_id,
                &[(handle, replacement.unique_id)],
            )?;
        } else {
            let creator = previous.creator_session.ok_or(CKR_DEVICE_ERROR)?;
            replacement.set_creator(creator, self.slot_id);
            self.memory_objects.insert(handle, replacement);
        }
        Ok(true)
    }

    fn require_slot_id(&self, slot_id: CK_SLOT_ID) -> Result<(), Error> {
        if slot_id == self.slot_id {
            Ok(())
        } else {
            Err(CKR_SLOT_ID_INVALID.into())
        }
    }

    pub(crate) fn get_slot<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        slot_id: CK_SLOT_ID,
    ) -> Result<&'a S, Error> {
        self.require_slot_id(slot_id)?;
        Ok(slot)
    }

    pub(crate) fn get_present_slot<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        slot_id: CK_SLOT_ID,
    ) -> Result<&'a S, Error> {
        let slot = self.get_slot(slot, slot_id)?;
        if slot.is_present() {
            Ok(slot)
        } else {
            Err(CKR_TOKEN_NOT_PRESENT.into())
        }
    }

    pub(crate) fn _get_slot_mut<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
    ) -> Result<&'a mut S, Error> {
        self.require_slot_id(slot_id)?;
        Ok(slot)
    }

    pub(crate) fn get_session_<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        session_handle: CK_SESSION_HANDLE,
    ) -> Option<(&'a S, &'a (dyn BackendSession + 'a))> {
        let session = self.sessions.get(&session_handle)?;
        (session.backend().slotID() == self.slot_id).then_some((slot, session.backend()))
    }

    pub(crate) fn _get_session<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(&'a S, &'a (dyn BackendSession + 'a)), Error> {
        match self.get_session_(slot, session_handle) {
            Some(ctx) => Ok(ctx),
            None => Err(CKR_SESSION_HANDLE_INVALID.into()),
        }
    }

    pub(crate) fn get_session_context(
        &self,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<&SessionContext, Error> {
        let session = self
            .sessions
            .get(&session_handle)
            .ok_or(CKR_SESSION_HANDLE_INVALID)?;
        if session.backend().slotID() != self.slot_id {
            return Err(CKR_SESSION_HANDLE_INVALID.into());
        }
        Ok(session)
    }

    pub(crate) fn get_session_context_mut(
        &mut self,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<&mut SessionContext, Error> {
        let session = self
            .sessions
            .get_mut(&session_handle)
            .ok_or(CKR_SESSION_HANDLE_INVALID)?;
        if session.backend().slotID() != self.slot_id {
            return Err(CKR_SESSION_HANDLE_INVALID.into());
        }
        Ok(session)
    }

    pub(crate) fn session_details<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(CK_SLOT_ID, CK_FLAGS, bool), Error> {
        let session = self._get_session(slot, session_handle)?.1;
        let slot_id = session.slotID();
        Ok((
            slot_id,
            session.flags(),
            self.login_role(slot, slot_id) == Some(LoginRole::User),
        ))
    }

    pub(crate) fn login_role<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        slot_id: CK_SLOT_ID,
    ) -> Option<LoginRole> {
        (slot_id == self.slot_id && slot.login_is_active())
            .then_some(self.login_role)
            .flatten()
    }

    pub(crate) fn is_slot_logged_in<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        slot_id: CK_SLOT_ID,
    ) -> bool {
        self.login_role(slot, slot_id).is_some()
    }

    pub(crate) fn is_slot_user_logged_in<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        slot_id: CK_SLOT_ID,
    ) -> bool {
        self.login_role(slot, slot_id) == Some(LoginRole::User)
    }

    pub(crate) fn reconcile_login_state<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
    ) {
        if self.login_role.is_some() && !self.is_slot_logged_in(slot, slot_id) {
            tracing::debug!(
                target: "pkcs11rs::auth",
                component = "pkcs11_context",
                slot_id,
                role = ?self.login_role,
                "backend reported that the recorded PKCS #11 login is no longer active"
            );
            slot.clear_lost_login();
            self.clear_login_state(slot_id, "backend login reconciliation");
        }
    }

    pub(crate) fn insert_object(
        &mut self,
        mut object: TokenObject,
    ) -> Result<CK_OBJECT_HANDLE, Error> {
        let handle = self.handles.allocate_object()?;
        if object.unique_id.is_empty() {
            object.unique_id = handle.to_string();
        }
        self.memory_objects.insert(handle, object);
        Ok(handle)
    }

    pub(crate) fn resolve_object<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        handle: CK_OBJECT_HANDLE,
    ) -> Result<Option<TokenObject>, Error> {
        self.resolve_object_ref(slot, handle)
            .map(|object| object.map(Cow::into_owned))
    }

    pub(crate) fn resolve_object_ref<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
        handle: CK_OBJECT_HANDLE,
    ) -> Result<Option<Cow<'a, TokenObject>>, Error> {
        if let Some(object) = self.memory_objects.get(&handle) {
            return Ok(Some(Cow::Borrowed(object)));
        }
        self.require_token_objects()?;
        let Some(locator) = self.token_object_handles.get(&handle) else {
            return Ok(None);
        };
        if let Some(object) = self.backed_token_objects.get(&locator.unique_id) {
            return Ok(Some(Cow::Borrowed(object)));
        }
        slot.token_object(self.slot_id, &locator.unique_id)
            .map(|object| object.map(Cow::Owned))
    }

    /// Find an object in an inventory already reconciled by refresh. Resolving
    /// a newly created native ID must not perform another hardware enumeration.
    pub(crate) fn find_token_object<S: Slot + ?Sized>(
        &self,
        slot: &S,
        mut matches: impl FnMut(&TokenObject) -> bool,
    ) -> Result<Option<(CK_OBJECT_HANDLE, TokenObject)>, Error> {
        self.require_token_objects()?;
        for handle in self.token_object_handles.keys() {
            if let Some(object) = self.resolve_object(slot, *handle)?
                && matches(&object)
            {
                return Ok(Some((*handle, object)));
            }
        }
        Ok(None)
    }

    pub(crate) fn is_native_token_object_handle(&self, handle: CK_OBJECT_HANDLE) -> bool {
        self.token_object_handles.contains_key(&handle)
            && !self.backed_object_handles.contains_key(&handle)
    }

    pub(crate) fn resolved_objects<'a, S: Slot + ?Sized>(
        &'a self,
        slot: &'a S,
    ) -> Result<Vec<(CK_OBJECT_HANDLE, TokenObject)>, Error> {
        self.require_token_objects()?;
        let mut objects = self
            .memory_objects
            .iter()
            .map(|(handle, object)| (*handle, object.clone()))
            .collect::<Vec<_>>();
        let mut token_objects = slot
            .token_objects(self.slot_id)?
            .into_iter()
            .filter(|object| object.token)
            .map(|object| (object.unique_id.clone(), object))
            .collect::<HashMap<_, _>>();
        token_objects.extend(self.backed_token_objects.clone());
        for (handle, locator) in &self.token_object_handles {
            if let Some(object) = token_objects.get(&locator.unique_id) {
                objects.push((*handle, object.clone()));
            }
        }
        Ok(objects)
    }

    pub(crate) fn remove_object_handle(&mut self, handle: CK_OBJECT_HANDLE) {
        self.backed_object_handles.remove(&handle);
        if let Some(object) = self.memory_objects.remove(&handle)
            && !object.token
        {
            self.backed_object_references.remove(&object.unique_id);
        }
        self.token_object_handles.remove(&handle);
        for session in self.sessions.values_mut() {
            if let Some(operation) = &mut session.find_operation {
                let already_returned = operation.next.min(operation.objects.len());
                let removed_before_cursor = operation.objects[..already_returned]
                    .iter()
                    .filter(|&&candidate| candidate == handle)
                    .count();
                operation.objects.retain(|&candidate| candidate != handle);
                operation.next -= removed_before_cursor;
            }
        }
    }

    pub(crate) fn reconcile_slot_token_objects(
        &mut self,
        slot_id: CK_SLOT_ID,
        objects: Vec<TokenObject>,
    ) -> Result<(), Error> {
        self.reconcile_slot_token_objects_with_rebindings(slot_id, objects, &[])
    }

    pub(crate) fn reconcile_slot_token_objects_with_rebindings(
        &mut self,
        slot_id: CK_SLOT_ID,
        objects: Vec<TokenObject>,
        rebindings: &[(CK_OBJECT_HANDLE, String)],
    ) -> Result<(), Error> {
        self.require_slot_id(slot_id)?;
        let mut objects_by_id = HashMap::new();
        for object in objects.into_iter().filter(|object| object.token) {
            if object.unique_id.is_empty()
                || objects_by_id
                    .insert(object.unique_id.clone(), object)
                    .is_some()
            {
                return Err(CKR_DEVICE_ERROR.into());
            }
        }

        let rebound_handles = rebindings
            .iter()
            .map(|(handle, _)| *handle)
            .collect::<HashSet<_>>();
        let rebound_ids = rebindings
            .iter()
            .map(|(_, unique_id)| unique_id.as_str())
            .collect::<HashSet<_>>();
        for (handle, unique_id) in rebindings {
            if !self.token_object_handles.contains_key(handle) {
                return Err(CKR_OBJECT_HANDLE_INVALID.into());
            }
            if !objects_by_id.contains_key(unique_id) {
                return Err(CKR_DEVICE_ERROR.into());
            }
        }
        let conflicts = self
            .token_object_handles
            .iter()
            .filter_map(|(handle, locator)| {
                (rebound_ids.contains(locator.unique_id.as_str())
                    && !rebound_handles.contains(handle))
                .then_some(*handle)
            })
            .collect::<Vec<_>>();
        for handle in conflicts {
            self.remove_object_handle(handle);
        }
        for (handle, unique_id) in rebindings {
            self.token_object_handles
                .get_mut(handle)
                .ok_or(CKR_OBJECT_HANDLE_INVALID)?
                .unique_id = unique_id.clone();
        }

        let removed = self
            .token_object_handles
            .iter()
            .filter_map(|(handle, locator)| {
                (!objects_by_id.contains_key(&locator.unique_id)).then_some(*handle)
            })
            .collect::<Vec<_>>();
        for handle in removed {
            self.remove_object_handle(handle);
        }
        let existing = self
            .token_object_handles
            .values()
            .map(|locator| locator.unique_id.clone())
            .collect::<HashSet<_>>();
        let mut new_unique_ids = objects_by_id
            .keys()
            .filter(|unique_id| !existing.contains(*unique_id))
            .cloned()
            .collect::<Vec<_>>();
        new_unique_ids.sort();
        for unique_id in new_unique_ids {
            self.token_object_handles.insert(
                self.handles.allocate_object()?,
                TokenObjectLocator { unique_id },
            );
        }
        Ok(())
    }

    pub(crate) fn refresh_slot_token_objects<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
    ) -> Result<(), Error> {
        self.refresh_slot_token_objects_with_rebindings(slot, slot_id, &[])
    }

    pub(crate) fn refresh_slot_token_objects_with_rebindings<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
        rebindings: &[(CK_OBJECT_HANDLE, String)],
    ) -> Result<(), Error> {
        self.require_slot_id(slot_id)?;
        let result = (|| {
            let mut objects = slot.refresh_token_objects(slot_id)?;
            let stored = self.stored_token_objects(slot)?;
            objects.extend(stored.iter().map(|(_, object)| object.clone()));
            self.reconcile_slot_token_objects_with_rebindings(slot_id, objects, rebindings)?;
            self.record_backed_objects(&stored);
            Ok(())
        })();
        self.finish_token_object_refresh(result)
    }

    pub(crate) fn require_token_objects(&self) -> Result<(), Error> {
        match self.token_objects_error {
            Some(rv) => Err(rv.into()),
            None => Ok(()),
        }
    }

    fn finish_token_object_refresh(&mut self, result: Result<(), Error>) -> Result<(), Error> {
        match result {
            Ok(()) => {
                self.token_objects_error = None;
                Ok(())
            }
            Err(error) => {
                let original_rv = CK_RV::from(error);
                // These describe stored data or discovery authorization, not caller
                // input. Object/search APIs do not admit these internal return codes.
                let rv = if original_rv == CKR_DATA_INVALID as CK_RV
                    || original_rv == CKR_FUNCTION_REJECTED as CK_RV
                {
                    CKR_DEVICE_ERROR as CK_RV
                } else {
                    original_rv
                };
                if self.token_objects_error != Some(rv) {
                    tracing::warn!(
                        target: "pkcs11rs::storage",
                        slot_id = self.slot_id,
                        original_error = original_rv,
                        returned_error = rv,
                        "Token object loading failed; device remains visible, object access is blocked and active key operations are canceled"
                    );
                }
                self.token_objects_error = Some(rv);
                for session in self.sessions.values_mut() {
                    session.find_operation = None;
                    session.encrypt_operation = None;
                    session.decrypt_operation = None;
                    session.sign_operation = None;
                    session.verify_operation = None;
                }
                Err(rv.into())
            }
        }
    }

    pub(crate) fn init_token<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        so_pin: &[u8],
        label: [CK_UTF8CHAR; 32],
    ) -> Result<(), Error> {
        if !self.sessions.is_empty() {
            return Err(CKR_SESSION_EXISTS.into());
        }
        slot.init_token(so_pin, label)?;
        self.set_login_role_state(self.slot_id, None, "token initialized");
        self.refresh_slot_token_objects(slot, self.slot_id)
    }

    #[cfg(test)]
    pub(crate) fn set_token_storage_provider<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        provider: Box<dyn StorageProvider>,
    ) -> Result<(), Error> {
        if slot.native_storage_provider().is_some() {
            return Err(CKR_ACTION_PROHIBITED.into());
        }
        slot.set_public_certificate_storage_enabled(provider.supports_mutation());
        self.token_storage = provider;
        self.refresh_slot_token_objects(slot, self.slot_id)
    }

    pub(crate) fn insert_session_objects<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
        session_handle: CK_SESSION_HANDLE,
    ) -> Result<(), Error> {
        self.require_slot_id(slot_id)?;
        let objects = slot.session_objects(slot_id)?;
        for mut object in objects.into_iter().filter(|object| !object.token) {
            if !object.unique_id.is_empty()
                && self
                    .memory_objects
                    .values()
                    .any(|existing| !existing.token && existing.unique_id == object.unique_id)
            {
                continue;
            }
            object.set_creator(session_handle, slot_id);
            self.insert_object(object)?;
        }
        Ok(())
    }

    pub(crate) fn set_login_role_state(
        &mut self,
        slot_id: CK_SLOT_ID,
        role: Option<LoginRole>,
        reason: &'static str,
    ) {
        if self.login_role != role {
            tracing::debug!(
                target: "pkcs11rs::auth",
                component = "pkcs11_context",
                slot_id,
                reason,
                old_role = ?self.login_role,
                new_role = ?role,
                "PKCS #11 token-wide authentication state changed"
            );
        }
        self.login_role = role;
    }

    pub(crate) fn clear_login_state(&mut self, slot_id: CK_SLOT_ID, reason: &'static str) {
        if self.require_slot_id(slot_id).is_err() {
            return;
        }
        self.set_login_role_state(slot_id, None, reason);
        for session in self.sessions.values_mut() {
            session.clear_operations();
        }
        self.memory_objects
            .retain(|_, object| object.token || !object.private);
    }

    pub(crate) fn logout_slot<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
    ) -> Result<(), Error> {
        let role = self
            .login_role(slot, slot_id)
            .ok_or(CKR_USER_NOT_LOGGED_IN)?;
        self._get_slot_mut(slot, slot_id)?.logout_role(role)?;
        self.get_slot(slot, slot_id)?.set_login_role(None)?;
        self.clear_login_state(slot_id, "C_Logout completed");
        if self
            .get_slot(slot, slot_id)?
            .refresh_token_objects_after_logout()
        {
            self.refresh_slot_token_objects(slot, slot_id)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn close_slot_state<'a, S: Slot + ?Sized>(
        &'a mut self,
        slot: &'a mut S,
        slot_id: CK_SLOT_ID,
        remove_token_objects: bool,
    ) {
        if self.require_slot_id(slot_id).is_err() {
            return;
        }
        self.set_login_role_state(slot_id, None, "slot state closed");
        slot.clear_session();
        self.sessions.clear();
        self.memory_objects
            .retain(|_, object| !remove_token_objects && object.token);
        if remove_token_objects {
            let handles = self
                .token_object_handles
                .keys()
                .copied()
                .collect::<Vec<_>>();
            for handle in handles {
                self.remove_object_handle(handle);
            }
        }
    }
}

impl ModuleContext {
    #[allow(unused_mut)]
    fn enumerate_ccid_readers(&self) -> Result<Vec<CcidReader>, Error> {
        let provider = self.ccid_provider.name();
        let _operation = crate::logging::Operation::new(tracing::debug_span!(
            target: "pkcs11rs::discovery",
            "ccid.enumerate_readers",
            provider
        ));
        let mut readers = self.ccid_provider.enumerate()?;
        #[cfg(feature = "embedded-virtual-yubikey")]
        readers.extend(self.embedded_yubikeys.iter().map(|yubikey| CcidReader {
            connector: yubikey.connector.clone(),
            reader_state: yubikey.reader_state.clone(),
            inventory_presence: None,
            embedded_id: Some(yubikey.id.clone()),
        }));
        #[cfg(target_os = "ios")]
        {
            let managed = self
                .nfc_mount
                .lock()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?
                .as_ref()
                .and_then(|registration| registration.transport.slot_name().ok());
            if let Some(managed) = managed.as_deref() {
                readers.retain(|reader| reader.connector.name() != managed);
            }
        }
        Ok(readers)
    }

    #[cfg(target_os = "ios")]
    fn mount_nfc(&self) -> Result<Vec<CK_SLOT_ID>, Error> {
        let mut mounted = self.nfc_mount.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => Error::from(CKR_OPERATION_ACTIVE),
            std::sync::TryLockError::Poisoned(_) => Error::from(CKR_MUTEX_BAD),
        })?;
        if mounted.is_some() {
            return Err(CKR_OPERATION_ACTIVE.into());
        }

        let (transport, connector, identity) = crate::apple::cryptotokenkit::begin_nfc_mount()?;
        let nfc_connector = Arc::new(connector) as SharedConnector;
        let key = identity.physical_key().ok_or(CKR_TOKEN_NOT_RECOGNIZED)?;
        let inventory_key = CcidInventoryKey::Serial(key);
        let mut inventory = self
            .ccid_readers
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        if let Some(registration) = inventory.get_mut(&inventory_key) {
            let connector = registration
                .connector
                .as_ref()
                .cloned()
                .ok_or(CKR_TOKEN_NOT_RECOGNIZED)?;
            registration.fallback_connector = Some(nfc_connector.clone());
            if registration.reader_name.is_none() || !connector.is_present() {
                connector.apply_reader(nfc_connector)?;
                registration.reader_name = None;
                registration.using_fallback_connector = true;
            }
            let slot_ids = registration.slot_ids.clone();
            *mounted = Some(NfcMountRegistration { transport });
            return Ok(slot_ids);
        }
        drop(inventory);

        let connector = CcidDeviceConnector::new(identity.clone(), nfc_connector.clone());
        let reader_state = connector.reader_state();
        let device = reader_state.device.clone();
        let result = (|| {
            let _operation = device.lock_operation_with_message(
                crate::device::DeviceOperationKind::Ccid,
                "Discovering token applications…",
            )?;
            let mut slot_contexts = self
                .slot_contexts
                .write()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
            let mut ccid_fido_slots = HashMap::new();
            let slot_ids = self.insert_ccid_reader_slots(
                &mut slot_contexts,
                connector.clone() as SharedConnector,
                reader_state,
                &mut ccid_fido_slots,
                Some(identity),
            )?;
            if slot_ids.is_empty() {
                return Err(CKR_TOKEN_NOT_RECOGNIZED.into());
            }
            Ok(slot_ids)
        })();
        match result {
            Ok(slot_ids) => {
                let mut inventory = self
                    .ccid_readers
                    .lock()
                    .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
                inventory.insert(
                    inventory_key,
                    CcidReaderInventoryEntry {
                        reader_name: None,
                        connector: Some(connector),
                        fallback_connector: Some(nfc_connector),
                        using_fallback_connector: true,
                        inventory_presence: None,
                        slot_ids: slot_ids.clone(),
                    },
                );
                *mounted = Some(NfcMountRegistration { transport });
                Ok(slot_ids)
            }
            Err(error) => {
                transport.shutdown("NFC applet discovery or slot registration failed");
                Err(error)
            }
        }
    }

    #[cfg(target_os = "ios")]
    fn refresh_nfc_discovery(&self) -> Result<(), Error> {
        if !self.nfc_discovery {
            return Ok(());
        }
        let mut attempted = self
            .nfc_discovery_attempted
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        if *attempted {
            return Ok(());
        }
        *attempted = true;
        drop(attempted);

        match self.mount_nfc() {
            Ok(slot_ids) => tracing::info!(
                target: "pkcs11rs::discovery",
                slots = ?slot_ids,
                outcome = "mounted",
                "NFC discovery completed"
            ),
            Err(error) => {
                tracing::info!(
                    target: "pkcs11rs::discovery",
                    outcome = "unavailable",
                    error = ?error,
                    "NFC discovery completed"
                );
                log!(1, "NFC discovery did not produce a token: {error:?}");
            }
        }
        Ok(())
    }

    fn insert_ccid_reader_slots(
        &self,
        slot_contexts: &mut SlotContextRegistry,
        base_connector: SharedConnector,
        reader_state: Arc<PcscReaderState>,
        ccid_fido_slots: &mut HashMap<PhysicalDeviceKey, CcidFidoRegistration>,
        known_identity: Option<DeviceIdentity>,
    ) -> Result<Vec<CK_SLOT_ID>, Error> {
        let _operation = crate::logging::Operation::info(tracing::info_span!(
            target: "pkcs11rs::discovery",
            "ccid.probe_reader",
            reader = %base_connector.name()
        ));
        if known_identity
            .as_ref()
            .is_some_and(|identity| !self.serial_is_visible(&identity.serial))
        {
            return Ok(Vec::new());
        }
        base_connector.refresh()?;
        let reader_name = base_connector.name();
        if let Some(identity) = known_identity {
            reader_state
                .device
                .replace(base_connector.connection_epoch(), identity)?;
        } else {
            match YubiKeyClient.discover(base_connector.as_ref()) {
                Ok(info) => {
                    reader_state.device.replace(
                        base_connector.connection_epoch(),
                        DeviceIdentity {
                            manufacturer: String::from("Yubico"),
                            product: info.part_number.unwrap_or_else(|| String::from("YubiKey")),
                            serial: info.serial.unwrap_or_else(|| String::from("0")),
                            hardware_version: None,
                            firmware_version: info.version,
                        },
                    )?;
                }
                Err(error) => tracing::trace!(
                    target: "pkcs11rs::discovery",
                    reader = %reader_name,
                    ?error,
                    "YubiKey management metadata not available"
                ),
            }
        }

        if !self.serial_is_visible(
            &reader_state
                .device
                .identity(base_connector.connection_epoch())
                .serial,
        ) {
            return Ok(Vec::new());
        }
        let mut reader_slots = Vec::new();
        let mut reader_fido_slots = Vec::new();
        let mut discovered_applications = Vec::new();
        let mut next_reader_slot_id = slot_contexts.next_slot_id().ok_or(CKR_DEVICE_ERROR)?;
        for configuration in self.ccid_configurations.clone() {
            let application_label = ccid_application_label(configuration.application);
            tracing::debug!(
                target: "pkcs11rs::discovery",
                reader = %reader_name,
                application = application_label,
                "CCID applet probe started"
            );
            let applet_started = Instant::now();
            let slot_id = next_reader_slot_id;
            next_reader_slot_id = next_reader_slot_id.checked_add(1).ok_or(CKR_DEVICE_ERROR)?;
            let application_aid = self
                .ccid_aids
                .for_application(configuration.application)
                .to_vec();
            let response = match base_connector.select_application(&application_aid) {
                Ok(response) => response,
                Err(error) => {
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        reader = %reader_name,
                        application = application_label,
                        outcome = "not present or unavailable",
                        elapsed_us = applet_started.elapsed().as_micros() as u64,
                        "CCID applet probe completed"
                    );
                    tracing::trace!(
                        target: "pkcs11rs::discovery",
                        reader = %reader_name,
                        application = application_label,
                        ?error,
                        "CCID application not present"
                    );
                    continue;
                }
            };
            tracing::debug!(
                target: "pkcs11rs::discovery",
                reader = %reader_name,
                application = application_label,
                outcome = "present",
                elapsed_us = applet_started.elapsed().as_micros() as u64,
                "CCID applet probe completed"
            );
            discovered_applications.push(application_label.to_owned());
            reader_state.set_selected_application(
                &application_aid,
                response,
                base_connector.connection_epoch(),
            )?;
            let application_connector = PcscAppletConnector::new_configured(
                base_connector.clone(),
                &application_aid,
                configuration.secure_channel,
                reader_state.clone(),
                self.secure_channels.clone(),
                self.pinentry.clone(),
            );
            let application_connector: Rc<dyn Connector> = Rc::new(application_connector);
            let mut slot: Box<dyn Slot> = match configuration.application {
                CcidApplication::Piv => Box::new(PivSlot::new_with_device(
                    application_connector,
                    application_aid.clone(),
                    reader_state.device.clone(),
                )),
                CcidApplication::OpenPgp => Box::new(OpenPgpSlot::new_with_device(
                    application_connector,
                    application_aid.clone(),
                    reader_state.device.clone(),
                )),
                CcidApplication::Oath => Box::new(crate::backend::OathSlot::new(
                    application_connector,
                    application_aid,
                    reader_state.device.clone(),
                )),
                CcidApplication::HsmAuth => {
                    let hsmauth_slot = HsmAuthSlot::new_with_device(
                        application_connector,
                        application_aid,
                        reader_state.device.clone(),
                    );
                    Box::new(hsmauth_slot)
                }
                CcidApplication::IssuerSecurityDomain => {
                    Box::new(IssuerSecurityDomainSlot::new_with_device(
                        application_connector,
                        application_aid,
                        reader_state.device.clone(),
                    ))
                }
                CcidApplication::Fido2 => {
                    let (fido_slot, endpoint) = Fido2Slot::new_switchable_with_device(
                        application_connector,
                        application_aid,
                        reader_state.device.clone(),
                    );
                    if let Some(key) = fido_slot.physical_device_key() {
                        reader_fido_slots.push((
                            key,
                            slot_id,
                            configuration.secure_channel.is_some(),
                            endpoint,
                        ));
                    }
                    Box::new(fido_slot)
                }
            };
            if slot.is_present() {
                if let Err(error) = slot.init_slot() {
                    log!(
                        1,
                        "CCID application initialization failed for reader {}, applet {}: {:?}",
                        reader_name,
                        application_label,
                        error
                    );
                    slot.set_discovery_error(&error);
                } else {
                    slot.clear_discovery_error();
                }
            }
            let token_objects = if slot.is_present() {
                match slot.token_objects(slot_id) {
                    Ok(objects) => objects,
                    Err(error) => {
                        tracing::debug!(
                            target: "pkcs11rs::discovery",
                            reader = %reader_name,
                            application = application_label,
                            ?error,
                            "CCID object discovery failed"
                        );
                        slot.set_discovery_error(&error);
                        Vec::new()
                    }
                }
            } else {
                Vec::new()
            };
            reader_slots.push((slot_id, slot, token_objects));
        }

        if reader_slots.is_empty() {
            return Ok(Vec::new());
        }
        let inserted_slot_ids = slot_contexts.insert_slot_contexts(
            reader_slots,
            self.handles.clone(),
            self.pinentry.clone(),
            self.trust_store.clone(),
            self.token_storage.as_ref(),
        )?;
        tracing::debug!(
            target: "pkcs11rs::discovery",
            reader = %reader_name,
            applications = ?discovered_applications,
            slots = ?inserted_slot_ids,
            "CCID reader slots registered"
        );
        for (key, slot_id, secure_channel, endpoint) in reader_fido_slots {
            if inserted_slot_ids.contains(&slot_id) {
                ccid_fido_slots.insert(
                    key,
                    CcidFidoRegistration {
                        slot_id,
                        secure_channel,
                        endpoint: Some(endpoint),
                    },
                );
            }
        }
        Ok(inserted_slot_ids)
    }

    fn reconcile_ccid_readers(
        &self,
        slot_contexts: &mut SlotContextRegistry,
        ccid_fido_slots: &mut HashMap<PhysicalDeviceKey, CcidFidoRegistration>,
    ) -> Result<HashMap<PhysicalDeviceKey, Arc<DeviceContext>>, Error> {
        let readers = match self.enumerate_ccid_readers() {
            Ok(readers) => readers,
            Err(error) => {
                tracing::info!(
                    target: "pkcs11rs::discovery",
                    readers = ?Vec::<String>::new(),
                    outcome = "failed",
                    "CCID reader discovery completed"
                );
                log!(1, "CCID reader enumeration failed: {:?}", error);
                return Ok(HashMap::new());
            }
        };
        let mut readers_by_name = HashMap::new();
        for reader in readers {
            let name = reader.connector.name();
            if readers_by_name.insert(name.clone(), reader).is_some() {
                log!(
                    1,
                    "CCID enumeration returned duplicate reader name {}",
                    name
                );
                return Err(CKR_DEVICE_ERROR.into());
            }
        }
        let mut readers = readers_by_name;
        let embedded_yubikey_names = readers
            .iter()
            .filter_map(|(name, reader)| {
                reader
                    .embedded_id
                    .as_ref()
                    .map(|id| (id.clone(), name.clone()))
            })
            .collect::<HashMap<_, _>>();
        let mut enumerated_reader_names = readers.keys().cloned().collect::<Vec<_>>();
        enumerated_reader_names.sort();
        tracing::info!(
            target: "pkcs11rs::discovery",
            readers = ?enumerated_reader_names,
            "CCID reader discovery completed"
        );
        let mut inventory = self
            .ccid_readers
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        let mut ccid_devices = HashMap::new();
        for (key, entry) in inventory.iter_mut() {
            let current_name = match key {
                CcidInventoryKey::EmbeddedVirtualYubiKey(id) => {
                    embedded_yubikey_names.get(id).cloned()
                }
                _ => entry.reader_name.clone(),
            };
            let Some(name) = current_name else {
                #[cfg(target_os = "ios")]
                if entry.using_fallback_connector {
                    if let CcidInventoryKey::Serial(key) = key {
                        ccid_devices.entry(key.clone()).or_insert_with(|| {
                            entry
                                .connector
                                .as_ref()
                                .expect("serial registrations have stable connectors")
                                .reader_state()
                                .device
                                .clone()
                        });
                    }
                    continue;
                }
                if let Some(connector) = &entry.connector {
                    connector.mark_inventory_absent();
                }
                continue;
            };
            let Some(candidate) = readers.remove(&name) else {
                #[cfg(target_os = "ios")]
                if let (Some(connector), Some(fallback_connector)) =
                    (&entry.connector, &entry.fallback_connector)
                {
                    if let Err(error) = connector.apply_reader(fallback_connector.clone()) {
                        tracing::debug!(
                            target: "pkcs11rs::discovery",
                            reader = %name,
                            ?error,
                            "failed to fall back from USB to NFC transport"
                        );
                    } else {
                        entry.reader_name = None;
                        entry.using_fallback_connector = true;
                        continue;
                    }
                }
                if let Some(connector) = &entry.connector {
                    connector.mark_inventory_absent();
                }
                if let Some(presence) = &entry.inventory_presence {
                    presence.store(false, std::sync::atomic::Ordering::Release);
                }
                tracing::debug!(
                    target: "pkcs11rs::discovery",
                    reader = %name,
                    slots = ?entry.slot_ids,
                    present = false,
                    "CCID registered device reconciled"
                );
                continue;
            };

            if let Some(connector) = &entry.connector {
                connector.mark_inventory_present();
                let device = connector.reader_state().device.clone();
                let refreshed = device
                    .lock_operation_with_message(
                        crate::device::DeviceOperationKind::Ccid,
                        "Checking token presence…",
                    )
                    .and_then(|_operation| connector.refresh());
                if connector.take_mismatched_serial().is_some() {
                    connector.mark_inventory_absent();
                    entry.reader_name = None;
                    readers.insert(name.clone(), candidate);
                    tracing::info!(
                        target: "pkcs11rs::discovery",
                        reader = %name,
                        slots = ?entry.slot_ids,
                        "CCID reader now contains a different serial"
                    );
                    continue;
                }
                if let Err(error) = refreshed {
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        reader = %name,
                        ?error,
                        "CCID serial-owned device refresh failed"
                    );
                }
                if connector.is_present()
                    && let CcidInventoryKey::Serial(key) = key
                {
                    ccid_devices
                        .entry(key.clone())
                        .or_insert_with(|| connector.reader_state().device.clone());
                }
            } else if let Some(presence) = &entry.inventory_presence {
                presence.store(true, std::sync::atomic::Ordering::Release);
            }

            tracing::debug!(
                target: "pkcs11rs::discovery",
                reader = %name,
                slots = ?entry.slot_ids,
                present = true,
                "CCID registered device reconciled"
            );
        }

        for (name, reader) in readers {
            let embedded_id = reader.embedded_id.clone();
            let device = reader.reader_state.device.clone();
            let discovered_identity = (|| {
                let _operation = device.lock_operation_with_message(
                    crate::device::DeviceOperationKind::Ccid,
                    "Identifying token…",
                )?;
                reader.connector.refresh()?;
                YubiKeyClient.discover_for_inventory(reader.connector.as_ref(), |serial| {
                    !self.serial_is_visible(serial)
                        || (embedded_id.is_none()
                            && inventory.contains_key(&CcidInventoryKey::Serial(
                                PhysicalDeviceKey::YubicoSerial(serial.to_owned()),
                            )))
                })
            })();

            let Ok((serial, device_info)) = discovered_identity else {
                tracing::debug!(
                    target: "pkcs11rs::discovery",
                    reader = %name,
                    error = ?discovered_identity.err(),
                    "CCID management identity discovery failed"
                );
                if embedded_id.is_some() {
                    log!(
                        1,
                        "Embedded virtual YubiKey {} did not expose its required management applet",
                        name
                    );
                    continue;
                }
                if self.slot_serials.is_some() {
                    // A configured device serial cannot match an unidentified
                    // reader. Do not probe unrelated applets to guess one.
                    continue;
                }
                let discovered = (|| {
                    let _operation = device.lock_operation_with_message(
                        crate::device::DeviceOperationKind::Ccid,
                        "Discovering token applications…",
                    )?;
                    self.insert_ccid_reader_slots(
                        slot_contexts,
                        reader.connector.clone(),
                        reader.reader_state.clone(),
                        ccid_fido_slots,
                        None,
                    )
                })();
                match discovered {
                    Ok(slot_ids) if !slot_ids.is_empty() => {
                        inventory.insert(
                            CcidInventoryKey::TransientReader(name.clone()),
                            CcidReaderInventoryEntry {
                                reader_name: Some(name),
                                connector: None,
                                #[cfg(target_os = "ios")]
                                fallback_connector: None,
                                #[cfg(target_os = "ios")]
                                using_fallback_connector: false,
                                inventory_presence: reader.inventory_presence,
                                slot_ids,
                            },
                        );
                    }
                    Ok(_) => {}
                    Err(error) => log!(1, "CCID reader {} discovery failed: {:?}", name, error),
                }
                continue;
            };

            let physical_key = PhysicalDeviceKey::YubicoSerial(serial.clone());
            let inventory_key = embedded_id
                .clone()
                .map(CcidInventoryKey::EmbeddedVirtualYubiKey)
                .unwrap_or_else(|| CcidInventoryKey::Serial(physical_key.clone()));
            if let Some(entry) = inventory.get_mut(&inventory_key) {
                let Some(connector) = &entry.connector else {
                    continue;
                };
                if let Err(error) = connector.apply_reader(reader.connector) {
                    log!(1, "CCID reader {} rebind failed: {:?}", name, error);
                    continue;
                }
                entry.reader_name = Some(name);
                #[cfg(target_os = "ios")]
                {
                    entry.using_fallback_connector = false;
                }
                if embedded_id.is_none() {
                    ccid_devices
                        .entry(physical_key)
                        .or_insert_with(|| connector.reader_state().device.clone());
                }
                continue;
            }

            let identity = DeviceIdentity {
                manufacturer: String::from("Yubico"),
                product: device_info
                    .as_ref()
                    .and_then(|info| info.part_number.clone())
                    .unwrap_or_else(|| String::from("YubiKey")),
                serial,
                hardware_version: None,
                firmware_version: device_info.and_then(|info| info.version),
            };

            let excluded = !self.serial_is_visible(&identity.serial);
            let connector = CcidDeviceConnector::new(identity.clone(), reader.connector);
            let reader_state = connector.reader_state();
            let device = reader_state.device.clone();
            let discovered = (|| {
                let _operation = device.lock_operation_with_message(
                    crate::device::DeviceOperationKind::Ccid,
                    "Discovering token applications…",
                )?;
                self.insert_ccid_reader_slots(
                    slot_contexts,
                    connector.clone() as SharedConnector,
                    reader_state,
                    ccid_fido_slots,
                    Some(identity),
                )
            })();
            match discovered {
                Ok(slot_ids) if !slot_ids.is_empty() || excluded => {
                    if embedded_id.is_none() {
                        ccid_devices
                            .entry(physical_key)
                            .or_insert_with(|| connector.reader_state().device.clone());
                    }
                    inventory.insert(
                        inventory_key,
                        CcidReaderInventoryEntry {
                            reader_name: Some(name),
                            connector: Some(connector),
                            #[cfg(target_os = "ios")]
                            fallback_connector: None,
                            #[cfg(target_os = "ios")]
                            using_fallback_connector: false,
                            inventory_presence: None,
                            slot_ids,
                        },
                    );
                }
                Ok(_) => {}
                Err(error) => log!(1, "CCID reader {} discovery failed: {:?}", name, error),
            }
        }
        Ok(ccid_devices)
    }

    #[allow(unreachable_code)]
    pub(crate) fn init(&self) -> Result<bool, Error> {
        let mut slot_contexts = self
            .slot_contexts
            .write()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        if !slot_contexts.begin_discovery() {
            return Ok(false);
        }
        let serial_discovery_enabled = self.serial_discovery_is_enabled();
        if !serial_discovery_enabled && !self.platform_enabled {
            return Ok(true);
        }
        if !self.software_slots.is_empty() {
            let first_slot_id = slot_contexts.next_slot_id().ok_or(CKR_DEVICE_ERROR)?;
            let mut slots = Vec::with_capacity(self.software_slots.len());
            for (ordinal, name) in self.software_slots.iter().enumerate() {
                if !self.serial_is_visible(&SoftwareSlot::serial_for_ordinal(ordinal)) {
                    continue;
                }
                let offset = CK_SLOT_ID::try_from(ordinal).map_err(|_| CKR_DEVICE_ERROR)?;
                let slot_id = first_slot_id.checked_add(offset).ok_or(CKR_DEVICE_ERROR)?;
                let private_root = self
                    .token_storage
                    .as_ref()
                    .filter(|_| !self.in_memory_software_slots.contains(name))
                    .map(|config| config.software_token_root(name));
                let mut slot = Box::new(SoftwareSlot::new_with_storage(
                    name.clone(),
                    ordinal,
                    private_root,
                    self.software_discovery_pins
                        .get(name)
                        .map(|pin| pin.as_slice().to_vec()),
                )?) as Box<dyn Slot>;
                slot.init_slot()?;
                let token_objects = slot.token_objects(slot_id)?;
                slots.push((slot_id, slot, token_objects));
            }
            if !slots.is_empty() {
                slot_contexts.insert_slot_contexts(
                    slots,
                    self.handles.clone(),
                    self.pinentry.clone(),
                    self.trust_store.clone(),
                    self.token_storage.as_ref(),
                )?;
            }
        }
        // The Host token has no hardware serial. Its explicit platform.enabled
        // setting is its visibility gate, independently of device serial filters.
        if self.platform_enabled {
            let slot_id = slot_contexts.next_slot_id().ok_or(CKR_DEVICE_ERROR)?;
            let slot = Box::new(crate::backend::host::HostSlot::new()?);
            let objects = slot.token_objects(slot_id)?;
            slot_contexts.insert_slot_contexts(
                vec![(slot_id, slot, objects)],
                self.handles.clone(),
                self.pinentry.clone(),
                self.trust_store.clone(),
                None,
            )?;
        }
        if !serial_discovery_enabled {
            return Ok(true);
        }
        #[cfg(feature = "abi-tests")]
        {
            return Ok(true);
        }
        let mut ccid_fido_slots: HashMap<PhysicalDeviceKey, CcidFidoRegistration> = HashMap::new();
        let ccid_devices = self.reconcile_ccid_readers(&mut slot_contexts, &mut ccid_fido_slots)?;
        #[cfg(not(feature = "native-hardware"))]
        let _ = ccid_devices;
        #[cfg(feature = "native-hardware")]
        tracing::info!(
            target: "pkcs11rs::discovery",
            "FIDO HID device discovery started"
        );
        #[cfg(feature = "native-hardware")]
        let hid_descriptors = if self.hardware_discovery {
            match enumerate_fido_devices() {
                Ok(descriptors) => descriptors,
                Err(error) => {
                    log!(1, "FIDO HID enumeration: {:?}", error);
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        #[cfg(feature = "native-hardware")]
        tracing::info!(
            target: "pkcs11rs::discovery",
            devices = ?hid_descriptors.iter().map(|descriptor| descriptor.name()).collect::<Vec<_>>(),
            "FIDO HID device discovery completed"
        );
        #[cfg(feature = "native-hardware")]
        for descriptor in hid_descriptors {
            if descriptor
                .serial()
                .is_some_and(|serial| !self.serial_is_visible(serial))
            {
                continue;
            }
            let descriptor_name = descriptor.name();
            let io = match descriptor.open() {
                Ok(io) => io,
                Err(error) => {
                    log!(1, "FIDO HID open for {}: {:?}", descriptor.name(), error);
                    continue;
                }
            };
            let (transport, init) = match CtapHidTransport::connect(Box::new(io)) {
                Ok(connected) => connected,
                Err(error) => {
                    log!(
                        1,
                        "FIDO HID channel initialization for {}: {:?}",
                        descriptor.name(),
                        error
                    );
                    continue;
                }
            };
            let transport = Rc::new(transport);
            let device_info = if descriptor.is_yubico() {
                match YubiKeyClient.discover_from_config_pages_for_inventory(
                    Some(init.firmware_version),
                    |serial| !self.serial_is_visible(serial),
                    |page| transport.command(0x42, &[page]),
                ) {
                    Ok(info) => Some(info),
                    Err(error) => {
                        log!(
                            2,
                            "YubiKey device-information discovery through FIDO HID on {}: {:?}",
                            descriptor.name(),
                            error
                        );
                        None
                    }
                }
            } else {
                None
            };
            let identity = DeviceIdentity {
                manufacturer: descriptor.manufacturer().to_owned(),
                product: descriptor.product().to_owned(),
                serial: device_info
                    .as_ref()
                    .and_then(|info| info.serial.clone())
                    .or_else(|| descriptor.serial().map(str::to_owned))
                    .unwrap_or_else(|| String::from("0")),
                hardware_version: None,
                firmware_version: device_info
                    .as_ref()
                    .and_then(|info| info.version)
                    .or(Some(init.firmware_version)),
            };
            if !self.serial_is_visible(&identity.serial) {
                continue;
            }
            let (device, shares_ccid_gate) = hid_device_context(&ccid_devices, identity);
            if shares_ccid_gate {
                tracing::debug!(
                    target: "pkcs11rs::discovery",
                    device = %descriptor_name,
                    "FIDO HID endpoint shares the physical-device operation gate with CCID"
                );
            }
            let endpoint = Rc::new(HidFidoEndpoint::new(
                descriptor,
                transport,
                init,
                device_info.as_ref(),
                device,
            ));
            let hid_slot = Fido2Slot::new_with_endpoint(endpoint.clone());
            if let Some(key) = hid_slot.physical_device_key() {
                match resolve_fido_duplicate(&ccid_fido_slots, &key) {
                    FidoDuplicateResolution::KeepSecuredCcid(ccid_slot_id) => {
                        tracing::debug!(
                            target: "pkcs11rs::discovery",
                            device = %descriptor_name,
                            ccid_slot_id,
                            outcome = "omitted in favor of secured CCID",
                            "FIDO HID slot reconciliation completed"
                        );
                        continue;
                    }
                    FidoDuplicateResolution::PreferHid(ccid_slot_id) => {
                        if let Some(registration) = ccid_fido_slots.get(&key)
                            && let Some(route) = &registration.endpoint
                        {
                            route.prefer(endpoint);
                        }
                        tracing::debug!(
                            target: "pkcs11rs::discovery",
                            device = %descriptor_name,
                            ccid_slot_id,
                            outcome = "preferred HID for serial-owned FIDO slot",
                            "FIDO HID slot reconciliation completed"
                        );
                        continue;
                    }
                    FidoDuplicateResolution::Independent => tracing::debug!(
                        target: "pkcs11rs::discovery",
                        device = %descriptor_name,
                        outcome = "independent",
                        "FIDO HID slot reconciliation completed"
                    ),
                }
            }
            let mut slot = Box::new(hid_slot) as Box<dyn Slot>;
            if let Err(error) = slot.init_slot() {
                log!(
                    1,
                    "FIDO HID authenticator initialization for {}: {:?}",
                    slot.name(),
                    error
                );
                slot.set_discovery_error(&error);
            } else {
                slot.clear_discovery_error();
            }
            let Some(slot_id) = slot_contexts.next_slot_id() else {
                log!(1, "FIDO HID slot ID space exhausted");
                break;
            };
            let token_objects = match slot.token_objects(slot_id) {
                Ok(objects) => objects,
                Err(error) => {
                    log!(2, "FIDO HID object discovery: {:?}", error);
                    slot.set_discovery_error(&error);
                    Vec::new()
                }
            };
            tracing::debug!(
                target: "pkcs11rs::discovery",
                device = %descriptor_name,
                slot_id,
                "FIDO HID slot registration started"
            );
            match slot_contexts.insert_slot_contexts(
                vec![(slot_id, slot, token_objects)],
                self.handles.clone(),
                self.pinentry.clone(),
                self.trust_store.clone(),
                self.token_storage.as_ref(),
            ) {
                Ok(_) => tracing::debug!(
                    target: "pkcs11rs::discovery",
                    device = %descriptor_name,
                    slot_id,
                    outcome = "registered",
                    "FIDO HID slot registration completed"
                ),
                Err(error) => {
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        device = %descriptor_name,
                        slot_id,
                        outcome = "failed",
                        "FIDO HID slot registration completed"
                    );
                    log!(1, "FIDO HID slot context registration: {:?}", error);
                }
            }
        }
        let refresh_slot_ids = slot_contexts
            .keys()
            .filter(|slot_id| {
                slot_contexts
                    .get(slot_id)
                    .and_then(|context| context.lock().ok())
                    .is_some_and(|context| context.slot.refresh_objects_after_discovery())
            })
            .copied()
            .collect::<Vec<_>>();
        for slot_id in refresh_slot_ids {
            if let Some(context) = slot_contexts.get(&slot_id) {
                match context.lock() {
                    Ok(mut context) => {
                        if let Err(error) = context.refresh_slot_token_objects(slot_id) {
                            log!(2, "YubiHSM object registration: {:?}", error);
                        }
                    }
                    Err(_) => log!(1, "YubiHSM slot state lock is poisoned"),
                }
            }
        }
        drop(slot_contexts);
        log!(2, "ModuleContext.init {:?}", self);
        Ok(true)
    }

    fn prepare_http_yubihsm_slot(
        &self,
        slot_id: CK_SLOT_ID,
        identity: DiscoveredSlotIdentity,
        connector: HttpConnector,
    ) -> Result<PreparedDiscoveredSlot, Error> {
        let discovery_connector = connector.clone();
        let connector = Rc::new(connector);
        let mut yubihsm_slot = YubiHsmSlot::with_auth_slots_and_public_discovery(
            connector.clone(),
            (0, 0, 0),
            Vec::new(),
            self.auth_slots.clone(),
            self.yubihsm_public_discovery_config.clone(),
        );
        yubihsm_slot.set_pinentry(self.pinentry.clone());
        yubihsm_slot.recreate_sessions = self.yubihsm_recreate_sessions;
        yubihsm_slot.trust_prefix = Some(self.yubihsm_device_trust_prefix.clone());
        let mut slot = Box::new(yubihsm_slot);
        slot.init_slot()?;
        let context = Self::new_yubihsm_slot_context(
            slot_id,
            slot,
            true,
            self.handles.clone(),
            self.pinentry.clone(),
            self.trust_store.clone(),
        )?;
        Ok(PreparedDiscoveredSlot {
            identity,
            registration: DiscoveredSlotRegistration {
                slot_id,
                backend: DiscoveredSlotBackend::HttpYubiHsm(discovery_connector),
            },
            context,
        })
    }

    #[cfg(feature = "native-hardware")]
    fn prepare_usb_yubihsm_slot(
        &self,
        slot_id: CK_SLOT_ID,
        identity: DiscoveredSlotIdentity,
        candidate: pkcs11rs_local_hardware::YubiHsmUsbCandidate,
    ) -> Result<PreparedDiscoveredSlot, Error> {
        let mut connector = UsbConnector::open_blocking(candidate)?;
        connector.connect_blocking()?;
        let discovery_connector = connector.clone();
        let mut yubihsm_slot = YubiHsmSlot::with_auth_slots_and_public_discovery(
            Rc::new(connector),
            (0, 0, 0),
            Vec::new(),
            self.auth_slots.clone(),
            self.yubihsm_public_discovery_config.clone(),
        );
        yubihsm_slot.set_pinentry(self.pinentry.clone());
        yubihsm_slot.recreate_sessions = self.yubihsm_recreate_sessions;
        yubihsm_slot.trust_prefix = Some(self.yubihsm_device_trust_prefix.clone());
        let mut slot = Box::new(yubihsm_slot);
        slot.init_slot()?;
        let context = Self::new_yubihsm_slot_context(
            slot_id,
            slot,
            true,
            self.handles.clone(),
            self.pinentry.clone(),
            self.trust_store.clone(),
        )?;
        Ok(PreparedDiscoveredSlot {
            identity,
            registration: DiscoveredSlotRegistration {
                slot_id,
                backend: DiscoveredSlotBackend::UsbYubiHsm(discovery_connector),
            },
            context,
        })
    }

    fn prepare_discovered_slot(
        &self,
        slot_id: CK_SLOT_ID,
        candidate: DiscoveredSlotCandidate,
    ) -> Result<PreparedDiscoveredSlot, Error> {
        match candidate {
            DiscoveredSlotCandidate::HttpYubiHsm {
                identity,
                connector,
            } => self.prepare_http_yubihsm_slot(slot_id, identity, connector),
            #[cfg(feature = "native-hardware")]
            DiscoveredSlotCandidate::UsbYubiHsm {
                identity,
                candidate,
            } => self.prepare_usb_yubihsm_slot(slot_id, identity, candidate),
        }
    }

    fn mark_discovery_source_absent(&self, source: &DiscoverySourceIdentity) -> Result<(), Error> {
        let registrations = {
            let slot_contexts = self
                .slot_contexts
                .read()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
            slot_contexts
                .discovered_slots
                .iter()
                .filter(|(identity, _)| identity.source == *source)
                .map(|(identity, registration)| (identity.clone(), registration.clone()))
                .collect::<Vec<_>>()
        };
        for (identity, registration) in registrations {
            registration.backend.mark_absent();
            tracing::debug!(
                target: "pkcs11rs::discovery",
                provider = source.provider,
                endpoint = %source.endpoint,
                device = %identity.provider_slot_id,
                slot_id = registration.slot_id,
                outcome = "absent; slot retained",
                "YubiHSM device reconciled"
            );
        }
        Ok(())
    }

    fn reconcile_discovery_snapshot(&self, snapshot: DiscoverySnapshot) -> Result<(), Error> {
        let discovered_devices = snapshot
            .candidates
            .iter()
            .map(|candidate| candidate.identity().provider_slot_id.clone())
            .collect::<Vec<_>>();
        tracing::info!(
            target: "pkcs11rs::discovery",
            provider = snapshot.source.provider,
            endpoint = %snapshot.source.endpoint,
            devices = ?discovered_devices,
            "YubiHSM device discovery completed"
        );
        let discovered_identities = snapshot
            .candidates
            .iter()
            .map(|candidate| candidate.identity().clone())
            .collect::<HashSet<_>>();
        let registrations = {
            let slot_contexts = self
                .slot_contexts
                .read()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
            slot_contexts
                .discovered_slots
                .iter()
                .filter(|(identity, _)| identity.source == snapshot.source)
                .map(|(identity, registration)| (identity.clone(), registration.clone()))
                .collect::<HashMap<_, _>>()
        };
        for (identity, registration) in &registrations {
            if !discovered_identities.contains(identity) {
                registration.backend.mark_absent();
                tracing::debug!(
                    target: "pkcs11rs::discovery",
                    provider = snapshot.source.provider,
                    endpoint = %snapshot.source.endpoint,
                    device = %identity.provider_slot_id,
                    slot_id = registration.slot_id,
                    outcome = "absent; slot retained",
                    "YubiHSM device reconciled"
                );
            }
        }
        for candidate in snapshot.candidates {
            let identity = candidate.identity().clone();
            if !self.yubihsm_serial_is_visible(&identity.provider_slot_id) {
                continue;
            }
            if let Some(registration) = registrations.get(&identity) {
                tracing::debug!(
                    target: "pkcs11rs::discovery",
                    provider = snapshot.source.provider,
                    endpoint = %snapshot.source.endpoint,
                    device = %identity.provider_slot_id,
                    slot_id = registration.slot_id,
                    "YubiHSM slot refresh started"
                );
                if let Err(error) = registration.backend.apply_candidate(candidate) {
                    registration.backend.mark_absent();
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        provider = snapshot.source.provider,
                        endpoint = %snapshot.source.endpoint,
                        device = %identity.provider_slot_id,
                        slot_id = registration.slot_id,
                        outcome = "failed; slot marked absent",
                        "YubiHSM slot refresh completed"
                    );
                    log!(
                        1,
                        "{} discovery at {} could not refresh slot {}: {error:?}",
                        snapshot.source.provider,
                        snapshot.source.endpoint,
                        registration.slot_id
                    );
                } else {
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        provider = snapshot.source.provider,
                        endpoint = %snapshot.source.endpoint,
                        device = %identity.provider_slot_id,
                        slot_id = registration.slot_id,
                        outcome = "present",
                        "YubiHSM slot refresh completed"
                    );
                }
                continue;
            }
            let slot_id = self
                .slot_contexts
                .read()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?
                .next_slot_id()
                .ok_or(CKR_DEVICE_ERROR)?;
            tracing::debug!(
                target: "pkcs11rs::discovery",
                provider = snapshot.source.provider,
                endpoint = %snapshot.source.endpoint,
                device = %identity.provider_slot_id,
                slot_id,
                "YubiHSM slot initialization started"
            );
            match self.prepare_discovered_slot(slot_id, candidate) {
                Ok(prepared) => {
                    let mut slot_contexts = self
                        .slot_contexts
                        .write()
                        .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
                    if slot_contexts
                        .discovered_slots
                        .contains_key(&prepared.identity)
                        || slot_contexts.contains_key(&slot_id)
                    {
                        return Err(CKR_CANT_LOCK.into());
                    }
                    slot_contexts.insert_yubihsm_slot_context(slot_id, prepared.context)?;
                    slot_contexts
                        .discovered_slots
                        .insert(prepared.identity, prepared.registration);
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        provider = snapshot.source.provider,
                        endpoint = %snapshot.source.endpoint,
                        device = %identity.provider_slot_id,
                        slot_id,
                        outcome = "registered",
                        "YubiHSM slot initialization completed"
                    );
                }
                Err(error) => {
                    tracing::debug!(
                        target: "pkcs11rs::discovery",
                        provider = snapshot.source.provider,
                        endpoint = %snapshot.source.endpoint,
                        device = %identity.provider_slot_id,
                        slot_id,
                        outcome = "failed",
                        "YubiHSM slot initialization completed"
                    );
                    log!(
                        1,
                        "{} discovery at {} could not initialize a slot: {error:?}",
                        snapshot.source.provider,
                        snapshot.source.endpoint
                    );
                }
            }
        }
        Ok(())
    }

    fn refresh_http_yubihsm_discovery(&self) -> Result<(), Error> {
        for (endpoint_index, configured_url) in self.yubihsm_urls.iter().enumerate() {
            let _operation = crate::logging::Operation::info(tracing::info_span!(
                target: "pkcs11rs::discovery",
                "yubihsm.refresh_http_endpoint",
                endpoint_index,
                endpoint = %configured_url
            ));
            let source = DiscoverySourceIdentity::configured_http_yubihsm(endpoint_index);
            let candidate_endpoint = HttpConnectorEndpoint::new(configured_url.clone())?;
            let endpoint = {
                let mut endpoints = self
                    .yubihsm_http_endpoints
                    .lock()
                    .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
                match endpoints.get(&endpoint_index) {
                    Some(endpoint) if endpoint.url() == candidate_endpoint.url() => {
                        endpoint.clone()
                    }
                    _ => {
                        endpoints.insert(endpoint_index, candidate_endpoint.clone());
                        candidate_endpoint
                    }
                }
            };
            let discovery = HttpConnector::discover_with_tls(&endpoint, &self.yubihsm_http_tls);
            let connectors = match discovery {
                Ok(connectors) => connectors,
                Err(error) => {
                    endpoint.mark_disconnected();
                    tracing::info!(
                        target: "pkcs11rs::discovery",
                        provider = HTTP_YUBIHSM_DISCOVERY_PROVIDER,
                        endpoint = %configured_url,
                        devices = ?Vec::<String>::new(),
                        outcome = "failed",
                        "YubiHSM device discovery completed"
                    );
                    log!(
                        1,
                        "YubiHSM connector discovery refresh at {configured_url}: {error:?}"
                    );
                    continue;
                }
            };
            let candidates = connectors
                .into_iter()
                .map(|connector| {
                    let (_, serial) = connector.endpoint_identity()?;
                    Ok(DiscoveredSlotCandidate::HttpYubiHsm {
                        identity: DiscoveredSlotIdentity {
                            source: source.clone(),
                            provider_slot_id: serial,
                        },
                        connector,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            self.reconcile_discovery_snapshot(DiscoverySnapshot::new(source, candidates)?)?;
        }
        Ok(())
    }

    #[cfg(feature = "native-hardware")]
    fn refresh_usb_yubihsm_discovery(&self) -> Result<(), Error> {
        let _operation = crate::logging::Operation::info(tracing::info_span!(
            target: "pkcs11rs::discovery",
            "yubihsm.refresh_usb"
        ));
        if !self.hardware_discovery {
            return Ok(());
        }
        let source = DiscoverySourceIdentity::local_usb_yubihsm();
        let candidates = match pkcs11rs_local_hardware::yubihsm_candidates_blocking() {
            Ok(candidates) => candidates,
            Err(error) => {
                self.mark_discovery_source_absent(&source)?;
                tracing::info!(
                    target: "pkcs11rs::discovery",
                    provider = USB_YUBIHSM_DISCOVERY_PROVIDER,
                    endpoint = %source.endpoint,
                    devices = ?Vec::<String>::new(),
                    outcome = "failed",
                    "YubiHSM device discovery completed"
                );
                log!(1, "YubiHSM USB discovery refresh: {error}");
                return Ok(());
            }
        };
        let candidates = candidates
            .into_iter()
            .filter_map(|candidate| {
                let provider_slot_id = match candidate.serial_blocking() {
                    Ok(Some(serial)) if !serial.trim().is_empty() => serial.trim().to_owned(),
                    Ok(_) => {
                        log!(
                            1,
                            "YubiHSM USB candidate {:?} has no stable serial and was omitted",
                            candidate.id()
                        );
                        return None;
                    }
                    Err(error) => {
                        log!(
                            1,
                            "YubiHSM USB candidate {:?} serial discovery failed: {error}",
                            candidate.id()
                        );
                        return None;
                    }
                };
                Some(DiscoveredSlotCandidate::UsbYubiHsm {
                    identity: DiscoveredSlotIdentity {
                        source: source.clone(),
                        provider_slot_id,
                    },
                    candidate,
                })
            })
            .collect::<Vec<_>>();
        self.reconcile_discovery_snapshot(DiscoverySnapshot::new(source, candidates)?)
    }

    fn refresh_registered_slots(&self) -> Result<(), Error> {
        let _operation = crate::logging::Operation::new(tracing::debug_span!(
            target: "pkcs11rs::discovery",
            "slots.refresh_registered"
        ));
        let refreshable_slots = {
            let slot_contexts = self
                .slot_contexts
                .read()
                .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
            let discovered_slot_ids = slot_contexts
                .discovered_slots
                .values()
                .map(|registration| registration.slot_id)
                .collect::<HashSet<_>>();
            slot_contexts
                .iter()
                .filter(|(slot_id, _)| !discovered_slot_ids.contains(slot_id))
                .map(|(_, context)| context.clone())
                .collect::<Vec<_>>()
        };
        for context in refreshable_slots {
            if let Ok(context) = context.lock() {
                if !self.slot_is_visible(&context) {
                    continue;
                }
                let _operation = context
                    .device
                    .as_ref()
                    .map(|device| device.lock_operation(context.slot.device_operation_kind()))
                    .transpose();
                if _operation.is_err() {
                    continue;
                }
                let _ = context.slot.refresh();
            }
        }
        Ok(())
    }

    #[cfg(not(feature = "abi-tests"))]
    fn refresh_ccid_discovery(&self) -> Result<(), Error> {
        let _operation = crate::logging::Operation::info(tracing::info_span!(
            target: "pkcs11rs::discovery",
            "ccid.refresh"
        ));
        let mut slot_contexts = self
            .slot_contexts
            .write()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        let mut ccid_fido_slots = HashMap::new();
        self.reconcile_ccid_readers(&mut slot_contexts, &mut ccid_fido_slots)?;
        Ok(())
    }

    #[cfg(all(test, not(feature = "abi-tests")))]
    pub(crate) fn refresh_discovery(&self) -> Result<(), Error> {
        // Discovery tests deliberately change providers between calls.
        self.refresh_discovery_with_interval(false, Duration::ZERO)
    }

    pub(crate) fn refresh_discovery_after_init(&self, initialized: bool) -> Result<(), Error> {
        self.refresh_discovery_with_interval(initialized, self.discovery_refresh_interval)
    }

    pub(crate) fn slot_is_visible(&self, child: &SlotContext) -> bool {
        self.slot_serials.as_ref().is_none_or(|serials| {
            let serial = child
                .device
                .as_ref()
                .and_then(|device| device.registered_serial())
                .unwrap_or_else(|| child.slot.serial());
            serial.is_empty()
                || if child.slot.kind() == crate::SlotKind::YubiHsm {
                    serials
                        .iter()
                        .any(|allowed| yubihsm_serial_matches(allowed, serial))
                } else {
                    serials.contains(serial)
                }
        })
    }

    fn serial_is_visible(&self, serial: &str) -> bool {
        self.slot_serials
            .as_ref()
            .is_none_or(|serials| serials.contains(serial))
    }

    fn yubihsm_serial_is_visible(&self, serial: &str) -> bool {
        self.slot_serials.as_ref().is_none_or(|serials| {
            serials
                .iter()
                .any(|allowed| yubihsm_serial_matches(allowed, serial))
        })
    }

    fn serial_discovery_is_enabled(&self) -> bool {
        !self.slot_serials.as_ref().is_some_and(HashSet::is_empty)
    }

    fn refresh_discovery_with_interval(
        &self,
        initialized: bool,
        interval: Duration,
    ) -> Result<(), Error> {
        if self.private_instance {
            return Ok(());
        }
        let mut last_completed = self
            .discovery_refresh
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        // Hold the existing refresh lock through the check and the pass so
        // concurrent callers share one refresh. Skipped calls do not slide
        // the window forward, and a returned error leaves the pass retryable.
        if last_completed.is_some_and(|completed| completed.elapsed() < interval) {
            return Ok(());
        }
        self.refresh_discovery_inner(initialized)?;
        *last_completed = Some(Instant::now());
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn expire_discovery_refresh_for_test(&self) {
        *self.discovery_refresh.lock().unwrap() =
            Instant::now().checked_sub(self.discovery_refresh_interval);
    }

    #[allow(unreachable_code)]
    fn refresh_discovery_inner(&self, initialized: bool) -> Result<(), Error> {
        if self.slot_serials.as_ref().is_some_and(HashSet::is_empty) {
            return Ok(());
        }
        let _operation = crate::logging::Operation::info(tracing::info_span!(
            target: "pkcs11rs::discovery",
            "module.refresh_discovery",
            initialized
        ));
        #[cfg(feature = "abi-tests")]
        {
            let _ = initialized;
            return self.refresh_registered_slots();
        }
        #[cfg(target_os = "ios")]
        refresh_ios_smartcard_discovery(
            initialized,
            || self.refresh_ccid_discovery(),
            || self.refresh_nfc_discovery(),
        )?;
        #[cfg(all(not(target_os = "ios"), not(feature = "abi-tests")))]
        if !initialized {
            self.refresh_ccid_discovery()?;
        }
        #[cfg(feature = "native-hardware")]
        self.refresh_usb_yubihsm_discovery()?;
        self.refresh_http_yubihsm_discovery()?;
        self.refresh_registered_slots()
    }
}

#[cfg(any(target_os = "ios", test))]
fn refresh_ios_smartcard_discovery(
    initialized: bool,
    mut refresh_ccid: impl FnMut() -> Result<(), Error>,
    mut refresh_nfc: impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    if !initialized {
        // Reconcile non-interactive CCID locators before NFC discovery or
        // registered-slot refresh. A newly attached USB view of a serial must
        // replace its NFC fallback before any operation can request
        // interactive NFC reacquisition.
        refresh_ccid()?;
    }
    refresh_nfc()
}

#[cfg(any(test, feature = "abi-tests"))]
pub(crate) fn default_objects() -> Result<HashMap<CK_OBJECT_HANDLE, TokenObject>, Error> {
    let private_key = crate::certificate_builder::rsa_key();
    let public_key = RsaPublicKey::from(&private_key);
    let objects = HashMap::from([
        (
            1,
            TokenObject {
                slot_id: Some(ABI_TEST_SLOT_ID),
                unique_id: "1".to_owned(),
                class: CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                key_type: CKK_RSA as CK_KEY_TYPE,
                label: "Test RSA public key".to_owned(),
                id: vec![1],
                token: true,
                private: false,
                encrypt: true,
                decrypt: false,
                sign: false,
                verify: true,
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
                key_gen_mechanism: Some(CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE),
                allowed_mechanisms: None,
                wrap_with_trusted: false,
                policy_templates: crate::KeyPolicyTemplates::default(),
                creator_session: None,
                public_key: None,
                rp_id: None,
                material: KeyMaterial::Public(PublicKeyMaterial::Rsa(public_key)),
            },
        ),
        (
            2,
            TokenObject {
                slot_id: Some(ABI_TEST_SLOT_ID),
                unique_id: "2".to_owned(),
                class: CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                key_type: CKK_RSA as CK_KEY_TYPE,
                label: "Test RSA private key".to_owned(),
                id: vec![1],
                token: true,
                private: true,
                encrypt: false,
                decrypt: true,
                sign: true,
                verify: false,
                derive: false,
                wrap: false,
                unwrap: false,
                encapsulate: false,
                decapsulate: false,
                sensitive: true,
                extractable: false,
                always_sensitive: true,
                never_extractable: true,
                local: true,
                key_gen_mechanism: Some(CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE),
                allowed_mechanisms: None,
                wrap_with_trusted: false,
                policy_templates: crate::KeyPolicyTemplates::default(),
                creator_session: None,
                public_key: Some(PublicKeyMaterial::Rsa(RsaPublicKey::from(&private_key))),
                rp_id: None,
                material: KeyMaterial::SoftwarePrivate(SoftwarePrivateKeyMaterial::Signing(
                    crate::certificate_builder::software_rsa_key(),
                )),
            },
        ),
    ]);

    Ok(objects)
}

// SAFETY: Each SlotContext and every Rc reachable from it is owned by one
// slot-context mutex and accessed only while that mutex is held. The lock
// helpers require returned values to be Send, preventing ordinary non-Send
// slot state from escaping their guards. Physical PC/SC state and HSM Auth
// providers cross slot boundaries only through synchronized Arc handles.
unsafe impl Send for SlotContext {}

// Presence is the module lifecycle state. Ordinary calls retain a shared guard
// for their complete duration; C_Initialize and C_Finalize require exclusivity.
pub(crate) static MODULE_CONTEXT: RwLock<Option<ModuleContext>> = RwLock::new(None);

#[cfg(test)]
mod discovery_tests {
    #[test]
    fn yubihsm_serial_filter_accepts_usb_padding_without_broadening_other_filters() {
        let mut configuration = ModuleConfiguration::private_software().unwrap();
        configuration.slot_serials = Some(HashSet::from(["12345".to_owned()]));
        let context = ModuleContext::new_configured(configuration, false).unwrap();
        assert!(context.yubihsm_serial_is_visible("00012345"));
        assert!(!context.yubihsm_serial_is_visible("00012346"));
        assert!(!context.serial_is_visible("00012345"));
        assert!(yubihsm_serial_matches("00012345", "12345"));
        assert!(!yubihsm_serial_matches("+12345", "12345"));
        assert!(!yubihsm_serial_matches("4294967296", "04294967296"));
        assert!(!yubihsm_serial_matches("", "0"));
    }

    use super::*;
    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_STORAGE_DIRECTORY: AtomicU64 = AtomicU64::new(1);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let id = NEXT_STORAGE_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "pkcs11rs-fido-config-test-{}-{id}",
                std::process::id()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn identity(serial: &str) -> DeviceIdentity {
        DeviceIdentity {
            manufacturer: String::from("Yubico"),
            product: String::from("YubiKey"),
            serial: serial.to_owned(),
            hardware_version: None,
            firmware_version: None,
        }
    }

    fn key(serial: &str) -> PhysicalDeviceKey {
        PhysicalDeviceKey::YubicoSerial(serial.to_owned())
    }

    #[test]
    fn later_ios_slot_list_avoided_nfc_before_and_after_explicit_reordering() {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum Route {
            Nfc,
            Usb,
        }

        struct RefreshModel {
            route: std::cell::Cell<Route>,
            initial_nfc_discovery_attempted: std::cell::Cell<bool>,
            nfc_reacquisitions: std::cell::Cell<usize>,
            events: std::cell::RefCell<Vec<&'static str>>,
        }

        impl RefreshModel {
            fn after_initial_nfc_discovery() -> Self {
                Self {
                    route: std::cell::Cell::new(Route::Nfc),
                    initial_nfc_discovery_attempted: std::cell::Cell::new(true),
                    nfc_reacquisitions: std::cell::Cell::new(0),
                    events: std::cell::RefCell::new(Vec::new()),
                }
            }

            fn reconcile_usb(&self) -> Result<(), Error> {
                self.events.borrow_mut().push("usb-reconciliation");
                self.route.set(Route::Usb);
                Ok(())
            }

            fn refresh_nfc_discovery(&self) -> Result<(), Error> {
                self.events.borrow_mut().push("nfc-discovery");
                if !self.initial_nfc_discovery_attempted.replace(true) {
                    self.nfc_reacquisitions
                        .set(self.nfc_reacquisitions.get() + 1);
                }
                Ok(())
            }

            fn refresh_registered_slot(&self) {
                self.events.borrow_mut().push("registered-slot-refresh");
                if self.route.get() == Route::Nfc {
                    self.nfc_reacquisitions
                        .set(self.nfc_reacquisitions.get() + 1);
                }
            }
        }

        // Before the explicit reorder, the one-shot NFC discovery check ran
        // first on later C_GetSlotList calls. It was already a no-op, after
        // which USB reconciliation preceded the operation-capable slot refresh.
        let previous = RefreshModel::after_initial_nfc_discovery();
        previous.refresh_nfc_discovery().unwrap();
        previous.reconcile_usb().unwrap();
        previous.refresh_registered_slot();

        // The current sequence makes USB-first ordering direct rather than
        // relying on the NFC discovery check being a one-shot no-op.
        let current = RefreshModel::after_initial_nfc_discovery();

        refresh_ios_smartcard_discovery(
            false,
            || current.reconcile_usb(),
            || current.refresh_nfc_discovery(),
        )
        .unwrap();
        current.refresh_registered_slot();

        assert_eq!(
            previous.events.into_inner(),
            [
                "nfc-discovery",
                "usb-reconciliation",
                "registered-slot-refresh"
            ]
        );
        assert_eq!(
            current.events.into_inner(),
            [
                "usb-reconciliation",
                "nfc-discovery",
                "registered-slot-refresh"
            ]
        );
        assert_eq!(previous.route.get(), Route::Usb);
        assert_eq!(current.route.get(), Route::Usb);
        assert_eq!(previous.nfc_reacquisitions.get(), 0);
        assert_eq!(current.nfc_reacquisitions.get(), 0);
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    fn read_http_request(stream: &mut impl Read) -> Vec<u8> {
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        let header_end = loop {
            let length = stream.read(&mut buffer).unwrap();
            assert_ne!(length, 0);
            request.extend_from_slice(&buffer[..length]);
            if let Some(offset) = request.windows(4).position(|value| value == b"\r\n\r\n") {
                break offset + 4;
            }
        };
        let headers = std::str::from_utf8(&request[..header_end]).unwrap();
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        while request.len() < header_end + content_length {
            let length = stream.read(&mut buffer).unwrap();
            assert_ne!(length, 0);
            request.extend_from_slice(&buffer[..length]);
        }
        request
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    fn http_response(stream: &mut impl Write, body: &[u8]) {
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(body).unwrap();
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    fn yubihsm_frame(command: u8, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![command];
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
        frame
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    fn yubihsm_device_info(serial: u32) -> Vec<u8> {
        let mut data = vec![2, 5, 0];
        data.extend_from_slice(&serial.to_be_bytes());
        data.extend_from_slice(&[62, 3, 1, 2]);
        yubihsm_frame(0x86, &data)
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    fn connector_inventory(serials: &[&str]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "devices": serials
                .iter()
                .map(|serial| serde_json::json!({
                    "serial": serial,
                    "version": "2.5",
                    "status": "claimed",
                    "transport": {"kind": "usb", "connection_generation": 1}
                }))
                .collect::<Vec<_>>()
        }))
        .unwrap()
    }

    #[test]
    fn platform_slot_is_independent_of_serial_filter() {
        let mut configuration = ModuleConfiguration::private_software().unwrap();
        configuration.software_slots.clear();
        configuration.platform_enabled = true;
        configuration.slot_serials = Some(HashSet::new());
        let context = ModuleContext::new_configured(configuration, false).unwrap();
        assert!(context.platform_enabled);
        assert!(!context.serial_discovery_is_enabled());
    }

    #[test]
    fn in_memory_software_slot_is_ready_alongside_persistent_slot() {
        let directory = TestDirectory::new();
        let config = serde_json::json!({
            "version": 1,
            "hardware": {"discovery": false},
            "platform": {"enabled": false},
            "nfc": {"discovery": false},
            "storage": {"tokens": directory.0},
            "software": {"slots": [
                {"name": "persistent"},
                {"name": "in-memory", "persistent": false}
            ]},
            "yubihsm": {"urls": []}
        });
        let explicit = crate::configuration::JsonConfiguration::from_bytes(
            &serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        let configuration = ModuleConfiguration::resolve(explicit).unwrap();
        let context = ModuleContext::new_configured(configuration, false).unwrap();
        context.init().unwrap();

        let slots = context.slot_contexts.read().unwrap();
        let initialized = (CKF_TOKEN_INITIALIZED | CKF_USER_PIN_INITIALIZED) as CK_FLAGS;
        for (name, flags) in [("persistent", 0), ("in-memory", initialized)] {
            let info = slots
                .values()
                .find_map(|slot| {
                    let slot = slot.lock().unwrap();
                    let mut info: CK_TOKEN_INFO = unsafe { std::mem::zeroed() };
                    slot.slot.get_token_info(&mut info).unwrap();
                    info.label.starts_with(name.as_bytes()).then_some(info)
                })
                .unwrap();
            assert_eq!(info.flags & initialized, flags);
        }
    }

    #[cfg(all(feature = "embedded-virtual-yubikey", not(feature = "abi-tests")))]
    #[test]
    fn embedded_virtual_yubikey_is_additive_to_software_slots() {
        let mut configuration = ModuleConfiguration::private_software().unwrap();
        configuration.embedded_yubikeys.push(
            crate::configuration::EmbeddedVirtualYubiKeyConfiguration {
                id: "test-reader".to_owned(),
                name: "Embedded CCID test reader".to_owned(),
                serial: 1,
                persistent: false,
                applets: vec![CcidApplication::Fido2, CcidApplication::Oath],
            },
        );
        let context = ModuleContext::new_configured(configuration, false).unwrap();
        context.init().unwrap();

        let slots = context.slot_contexts.read().unwrap();
        let kinds = slots
            .values()
            .map(|slot| slot.lock().unwrap().slot.kind())
            .collect::<Vec<_>>();
        assert_eq!(kinds.len(), 3);
        assert!(kinds.contains(&crate::SlotKind::Fido2));
        assert!(kinds.contains(&crate::SlotKind::Software));
        assert!(kinds.contains(&crate::SlotKind::Ccid(CcidApplication::Oath)));
    }

    #[cfg(all(feature = "embedded-virtual-yubikey", not(feature = "abi-tests")))]
    #[test]
    fn embedded_virtual_yubikey_obeys_the_serial_allowlist() {
        let mut configuration = ModuleConfiguration::private_software().unwrap();
        configuration.embedded_yubikeys.push(
            crate::configuration::EmbeddedVirtualYubiKeyConfiguration {
                id: "test-reader".to_owned(),
                name: "Embedded CCID test reader".to_owned(),
                serial: 1,
                persistent: false,
                applets: vec![CcidApplication::Fido2],
            },
        );
        configuration.slot_serials = Some(HashSet::from([SoftwareSlot::serial_for_ordinal(0)]));
        let context = ModuleContext::new_configured(configuration, false).unwrap();
        context.init().unwrap();

        let slots = context.slot_contexts.read().unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(
            slots.values().next().unwrap().lock().unwrap().slot.kind(),
            crate::SlotKind::Software
        );
    }

    #[cfg(all(feature = "embedded-virtual-yubikey", not(feature = "abi-tests")))]
    #[test]
    fn multiple_embedded_yubikeys_are_independent_ccid_devices() {
        let mut configuration = ModuleConfiguration::private_software().unwrap();
        configuration.software_slots.clear();
        for (id, name, serial) in [
            ("first", "Embedded CCID first", 1),
            ("second", "Embedded CCID second", 2),
        ] {
            configuration.embedded_yubikeys.push(
                crate::configuration::EmbeddedVirtualYubiKeyConfiguration {
                    id: id.to_owned(),
                    name: name.to_owned(),
                    serial,
                    persistent: false,
                    applets: vec![CcidApplication::Fido2],
                },
            );
        }
        let context = ModuleContext::new_configured(configuration, false).unwrap();
        context.init().unwrap();

        let slots = context.slot_contexts.read().unwrap();
        assert_eq!(slots.len(), 2);
        let mut serials = slots
            .values()
            .map(|slot| slot.lock().unwrap().slot.serial().to_owned())
            .collect::<Vec<_>>();
        serials.sort();
        assert_eq!(serials, ["1", "2"]);
    }

    #[cfg(all(feature = "embedded-virtual-yubikey", not(feature = "abi-tests")))]
    #[test]
    fn embedded_yubikey_routes_every_opted_in_applet_through_ccid_discovery() {
        let mut configuration = ModuleConfiguration::private_software().unwrap();
        configuration.software_slots.clear();
        configuration.embedded_yubikeys.push(
            crate::configuration::EmbeddedVirtualYubiKeyConfiguration {
                id: "all-applets".to_owned(),
                name: "Embedded CCID all applets".to_owned(),
                serial: 1,
                persistent: false,
                applets: vec![
                    CcidApplication::Piv,
                    CcidApplication::OpenPgp,
                    CcidApplication::HsmAuth,
                    CcidApplication::IssuerSecurityDomain,
                    CcidApplication::Fido2,
                ],
            },
        );
        let context = ModuleContext::new_configured(configuration, false).unwrap();
        context.init().unwrap();

        let slots = context.slot_contexts.read().unwrap();
        let kinds = slots
            .values()
            .map(|slot| slot.lock().unwrap().slot.kind())
            .collect::<Vec<_>>();
        for application in [
            CcidApplication::Piv,
            CcidApplication::OpenPgp,
            CcidApplication::HsmAuth,
            CcidApplication::IssuerSecurityDomain,
        ] {
            assert!(kinds.contains(&crate::SlotKind::Ccid(application)));
        }
        assert!(kinds.contains(&crate::SlotKind::Fido2));

        let piv = slots
            .values()
            .find(|slot| {
                slot.lock().unwrap().slot.kind() == crate::SlotKind::Ccid(CcidApplication::Piv)
            })
            .unwrap();
        let mechanisms = piv.lock().unwrap().slot.mechanisms().into_owned();
        for mechanism in [
            CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            CKM_ML_DSA as CK_MECHANISM_TYPE,
            CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            CKM_ML_KEM as CK_MECHANISM_TYPE,
        ] {
            assert!(mechanisms.iter().any(|details| details.type_ == mechanism));
        }
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    fn connector_test_context(url: String) -> ModuleContext {
        let mut configuration = ModuleConfiguration::resolve(None).unwrap();
        configuration.logging_level = Some(crate::logging::LogLevel::Off);
        configuration.pinentry = None;
        configuration.hardware_discovery = false;
        configuration.token_storage = None;
        configuration.software_slots.clear();
        configuration.software_discovery_pins.clear();
        configuration.yubihsm_urls = vec![url];
        configuration.yubihsm_public_discovery = None;
        configuration.yubihsm_device_trust_prefix = std::ffi::OsString::new();
        configuration.yubihsm_tls_client_certificate_bundle = None;
        configuration.yubihsm_tls_client_private_key = None;
        configuration.yubihsm_tls_ca_certificate_bundle = None;
        ModuleContext::new_with_configuration(configuration).unwrap()
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    fn http_slot_identity(endpoint_index: usize, serial: &str) -> DiscoveredSlotIdentity {
        DiscoveredSlotIdentity {
            source: DiscoverySourceIdentity::configured_http_yubihsm(endpoint_index),
            provider_slot_id: serial.to_owned(),
        }
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    #[test]
    fn excluded_ccid_serial_does_not_probe_even_hsmauth() {
        #[derive(Debug)]
        struct NoIoConnector;
        impl Connector for NoIoConnector {
            fn as_debug(&self) -> &dyn std::fmt::Debug {
                self
            }
            fn manufacturer(&self) -> &str {
                "Yubico"
            }
            fn product(&self) -> &str {
                "YubiKey"
            }
            fn major(&self) -> u8 {
                5
            }
            fn minor(&self) -> u8 {
                7
            }
            fn is_present(&self) -> bool {
                true
            }
            fn buffer_size(&self) -> usize {
                1024
            }
            fn refresh(&self) -> Result<(), Error> {
                panic!("excluded device refreshed")
            }
            fn transmit<'a>(
                &self,
                _: &[u8],
                _: &'a mut [u8],
                _: Duration,
            ) -> Result<&'a [u8], Error> {
                panic!("excluded device received an APDU")
            }
        }
        let mut context = connector_test_context("http://127.0.0.1:1".into());
        context.slot_serials = Some(HashSet::from(["87654321".into()]));
        let registered_identity = identity("12345678");
        let state = Arc::new(PcscReaderState::new(Arc::new(DeviceContext::new(
            registered_identity.clone(),
        ))));
        let mut slots = SlotContextRegistry::new(Arc::new(crate::auth_slots::AuthSlots::default()));
        let result = context
            .insert_ccid_reader_slots(
                &mut slots,
                Arc::new(NoIoConnector),
                state,
                &mut HashMap::new(),
                Some(registered_identity),
            )
            .unwrap();
        assert!(result.is_empty());
        assert!(slots.is_empty());
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    #[test]
    fn excluded_http_serial_does_not_send_device_commands() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_stopped = stopped.clone();
        let server = std::thread::spawn(move || {
            let mut requests = 0;
            while !server_stopped.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        read_http_request(&mut stream);
                        requests += 1;
                        http_response(&mut stream, &yubihsm_frame(0x7f, &[1]));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1))
                    }
                    Err(error) => panic!("{error}"),
                }
            }
            requests
        });
        let mut context = connector_test_context(url.clone());
        context.slot_serials = Some(HashSet::from(["87654321".into()]));
        let source = DiscoverySourceIdentity::configured_http_yubihsm(0);
        let result = context.reconcile_discovery_snapshot(
            DiscoverySnapshot::new(
                source.clone(),
                vec![DiscoveredSlotCandidate::HttpYubiHsm {
                    identity: DiscoveredSlotIdentity {
                        source,
                        provider_slot_id: "12345678".into(),
                    },
                    connector: HttpConnector::new(url, "12345678").unwrap(),
                }],
            )
            .unwrap(),
        );
        stopped.store(true, Ordering::Release);
        assert_eq!(server.join().unwrap(), 0);
        result.unwrap();
        assert!(context.slot_contexts.read().unwrap().is_empty());
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    #[test]
    fn unavailable_http_yubihsm_does_not_hide_local_software_slots() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        let mut context = connector_test_context(format!("http://{address}"));
        context.software_slots.push(String::from("offline smoke"));
        context.init().unwrap();
        context.refresh_discovery().unwrap();

        let slots = context.slot_contexts.read().unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(
            slots.values().next().unwrap().lock().unwrap().slot.kind(),
            SlotKind::Software
        );
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    #[test]
    fn repeated_http_discovery_preserves_slots_and_presence() {
        struct Interaction {
            request_line: &'static [u8],
            request_body: Option<&'static [u8]>,
            response_body: Vec<u8>,
        }

        const GET_DEVICES: &[u8] = b"GET /v1/devices HTTP/1.1\r\n";
        const POST_A: &[u8] = b"POST /v1/devices/12345678/commands HTTP/1.1\r\n";
        const POST_B: &[u8] = b"POST /v1/devices/87654321/commands HTTP/1.1\r\n";
        let interactions = vec![
            Interaction {
                request_line: GET_DEVICES,
                request_body: None,
                response_body: connector_inventory(&["12345678"]),
            },
            Interaction {
                request_line: POST_A,
                request_body: Some(b"\x06\x00\x00"),
                response_body: yubihsm_device_info(12_345_678),
            },
            Interaction {
                request_line: POST_A,
                request_body: Some(b"\x06\x00\x01\x01"),
                response_body: yubihsm_frame(0x86, b"YubiHSM 2"),
            },
            Interaction {
                request_line: GET_DEVICES,
                request_body: None,
                response_body: connector_inventory(&["12345678", "87654321"]),
            },
            Interaction {
                request_line: POST_B,
                request_body: Some(b"\x06\x00\x00"),
                response_body: yubihsm_device_info(87_654_321),
            },
            Interaction {
                request_line: POST_B,
                request_body: Some(b"\x06\x00\x01\x01"),
                response_body: yubihsm_frame(0x86, b"YubiHSM 2"),
            },
            Interaction {
                request_line: GET_DEVICES,
                request_body: None,
                response_body: connector_inventory(&["87654321"]),
            },
            Interaction {
                request_line: GET_DEVICES,
                request_body: None,
                response_body: connector_inventory(&["12345678", "87654321"]),
            },
        ];
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for interaction in interactions {
                let (mut connection, _) = listener.accept().unwrap();
                connection
                    .set_read_timeout(Some(std::time::Duration::from_secs(6)))
                    .unwrap();
                let request = read_http_request(&mut connection);
                assert!(request.starts_with(interaction.request_line));
                let header_end = request
                    .windows(4)
                    .position(|value| value == b"\r\n\r\n")
                    .unwrap()
                    + 4;
                assert_eq!(
                    &request[header_end..],
                    interaction.request_body.unwrap_or_default()
                );
                http_response(&mut connection, &interaction.response_body);
            }
        });

        let url = format!("http://{address}");
        let context = connector_test_context(url.clone());
        context.init().unwrap();

        context.refresh_discovery().unwrap();
        let (first_slot_id, first_connector) = {
            let slots = context.slot_contexts.read().unwrap();
            assert_eq!(slots.len(), 1);
            let registration = slots
                .discovered_slots
                .get(&http_slot_identity(0, "12345678"))
                .unwrap();
            (
                registration.slot_id,
                registration.backend.http_yubihsm_connector().clone(),
            )
        };
        assert!(first_connector.is_present());

        let auth_sources = context.auth_slots.matching(SlotKind::YubiHsm).unwrap();
        assert_eq!(auth_sources.len(), 1);
        assert!(Arc::ptr_eq(
            &auth_sources[0],
            context
                .slot_contexts
                .read()
                .unwrap()
                .get(&first_slot_id)
                .unwrap()
        ));

        context.refresh_discovery().unwrap();
        let second_slot_id = {
            let slots = context.slot_contexts.read().unwrap();
            assert_eq!(slots.len(), 2);
            slots
                .discovered_slots
                .get(&http_slot_identity(0, "87654321"))
                .unwrap()
                .slot_id
        };
        assert!(second_slot_id > first_slot_id);

        context.refresh_discovery().unwrap();
        assert!(!first_connector.is_present());
        {
            let slots = context.slot_contexts.read().unwrap();
            assert_eq!(slots.len(), 2);
            assert_eq!(
                slots
                    .discovered_slots
                    .get(&http_slot_identity(0, "12345678"))
                    .unwrap()
                    .slot_id,
                first_slot_id
            );
        }

        context.refresh_discovery().unwrap();
        assert!(first_connector.is_present());
        assert_eq!(first_connector.connection_epoch(), 1);
        {
            let slots = context.slot_contexts.read().unwrap();
            assert_eq!(slots.len(), 2);
            assert_eq!(
                slots
                    .discovered_slots
                    .get(&http_slot_identity(0, "12345678"))
                    .unwrap()
                    .slot_id,
                first_slot_id
            );
        }
        server.join().unwrap();
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    #[test]
    fn duplicate_http_urls_remain_independent_slots() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                for (request_line, request_body, response_body) in [
                    (
                        b"GET /v1/devices HTTP/1.1\r\n".as_slice(),
                        b"".as_slice(),
                        connector_inventory(&["12345678"]),
                    ),
                    (
                        b"POST /v1/devices/12345678/commands HTTP/1.1\r\n".as_slice(),
                        b"\x06\x00\x00".as_slice(),
                        yubihsm_device_info(12_345_678),
                    ),
                    (
                        b"POST /v1/devices/12345678/commands HTTP/1.1\r\n".as_slice(),
                        b"\x06\x00\x01\x01".as_slice(),
                        yubihsm_frame(0x86, b"YubiHSM 2"),
                    ),
                ] {
                    let (mut connection, _) = listener.accept().unwrap();
                    let request = read_http_request(&mut connection);
                    assert!(request.starts_with(request_line));
                    let header_end = request
                        .windows(4)
                        .position(|value| value == b"\r\n\r\n")
                        .unwrap()
                        + 4;
                    assert_eq!(&request[header_end..], request_body);
                    http_response(&mut connection, &response_body);
                }
            }
        });

        let url = format!("http://{address}");
        let mut context = connector_test_context(url.clone());
        context.yubihsm_urls.push(url);
        context.init().unwrap();
        context.refresh_discovery().unwrap();
        server.join().unwrap();

        let slots = context.slot_contexts.read().unwrap();
        assert_eq!(slots.len(), 2);
        let first = slots
            .discovered_slots
            .get(&http_slot_identity(0, "12345678"))
            .unwrap();
        let second = slots
            .discovered_slots
            .get(&http_slot_identity(1, "12345678"))
            .unwrap();
        assert_ne!(first.slot_id, second.slot_id);
        assert!(
            !first
                .backend
                .http_yubihsm_connector()
                .shares_endpoint_with(second.backend.http_yubihsm_connector())
        );
    }

    #[cfg(not(any(feature = "abi-tests", feature = "embedded-virtual-yubikey")))]
    #[test]
    fn http_discovery_recovers_after_listener_restart() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let initial_server = std::thread::spawn(move || {
            for (request_line, request_body, response_body) in [
                (
                    b"GET /v1/devices HTTP/1.1\r\n".as_slice(),
                    b"".as_slice(),
                    connector_inventory(&["12345678"]),
                ),
                (
                    b"POST /v1/devices/12345678/commands HTTP/1.1\r\n".as_slice(),
                    b"\x06\x00\x00".as_slice(),
                    yubihsm_device_info(12_345_678),
                ),
                (
                    b"POST /v1/devices/12345678/commands HTTP/1.1\r\n".as_slice(),
                    b"\x06\x00\x01\x01".as_slice(),
                    yubihsm_frame(0x86, b"YubiHSM 2"),
                ),
            ] {
                let (mut connection, _) = listener.accept().unwrap();
                let request = read_http_request(&mut connection);
                assert!(request.starts_with(request_line));
                let header_end = request
                    .windows(4)
                    .position(|value| value == b"\r\n\r\n")
                    .unwrap()
                    + 4;
                assert_eq!(&request[header_end..], request_body);
                http_response(&mut connection, &response_body);
            }
        });

        let url = format!("http://{address}");
        let context = connector_test_context(url.clone());
        context.init().unwrap();
        context.refresh_discovery().unwrap();
        initial_server.join().unwrap();
        let (slot_id, connector) = {
            let slots = context.slot_contexts.read().unwrap();
            let registration = slots
                .discovered_slots
                .get(&http_slot_identity(0, "12345678"))
                .unwrap();
            (
                registration.slot_id,
                registration.backend.http_yubihsm_connector().clone(),
            )
        };
        assert!(connector.is_present());

        context.refresh_discovery().unwrap();
        assert!(!connector.is_present());

        let listener = std::net::TcpListener::bind(address).unwrap();
        let restarted_server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let request = read_http_request(&mut connection);
            assert!(request.starts_with(b"GET /v1/devices HTTP/1.1\r\n"));
            http_response(&mut connection, &connector_inventory(&["12345678"]));
        });
        context.refresh_discovery().unwrap();
        restarted_server.join().unwrap();

        assert!(connector.is_present());
        assert_eq!(connector.connection_epoch(), 1);
        let slots = context.slot_contexts.read().unwrap();
        assert_eq!(slots.len(), 1);
        assert_eq!(
            slots
                .discovered_slots
                .get(&http_slot_identity(0, "12345678"))
                .unwrap()
                .slot_id,
            slot_id
        );
    }

    #[test]
    #[cfg(not(feature = "embedded-virtual-yubikey"))]
    fn disabled_local_discovery_without_explicit_slots_yields_zero_slots() {
        let configuration = ModuleConfiguration::resolve(None).unwrap();
        let auth_slots = Arc::new(crate::auth_slots::AuthSlots::default());
        let context = ModuleContext {
            logging: None,
            hardware_discovery: false,
            software_slots: Vec::new(),
            in_memory_software_slots: HashSet::new(),
            platform_enabled: false,
            software_discovery_pins: HashMap::new(),
            ccid_readers: Mutex::new(HashMap::new()),
            ccid_provider: CcidProvider::new(false),
            yubihsm_urls: Vec::new(),
            yubihsm_http_tls: HttpConnectorTlsConfig::default(),
            yubihsm_http_endpoints: Mutex::new(HashMap::new()),
            yubihsm_recreate_sessions: false,
            yubihsm_public_discovery_config: None,
            yubihsm_device_trust_prefix: std::ffi::OsString::new(),
            ccid_configurations: configuration.ccid_configurations,
            ccid_aids: configuration.ccid_aids,
            nfc_discovery: configuration.nfc_discovery,
            #[cfg(target_os = "ios")]
            nfc_discovery_attempted: Mutex::new(false),
            #[cfg(target_os = "ios")]
            nfc_mount: Mutex::new(None),
            secure_channels: Arc::new(configuration.secure_channels),
            token_storage: None,
            handles: Arc::new(HandleCounters::new()),
            pinentry: Arc::new(pinentry::Pinentry::unconfigured()),
            trust_store: Arc::new(crate::yubihsm::trust::TrustStore::new_with_prefix(
                std::ffi::OsString::new(),
            )),
            auth_slots: auth_slots.clone(),
            private_instance: false,
            discovery_refresh: Mutex::new(None),
            discovery_refresh_interval: Duration::from_millis(500),
            slot_serials: None,
            slot_contexts: RwLock::new(SlotContextRegistry::new(auth_slots)),
        };

        context.init().unwrap();

        // Empty registries also share a refresh window. Reading during that
        // window must not slide its completion timestamp forward.
        context.refresh_discovery_after_init(true).unwrap();
        let completed = *context.discovery_refresh.lock().unwrap();
        assert!(completed.is_some());
        context.refresh_discovery_after_init(false).unwrap();
        assert_eq!(*context.discovery_refresh.lock().unwrap(), completed);
        context.expire_discovery_refresh_for_test();
        let expired = *context.discovery_refresh.lock().unwrap();
        context.refresh_discovery_after_init(false).unwrap();
        assert_ne!(*context.discovery_refresh.lock().unwrap(), expired);

        let slots = context.slot_contexts.read().unwrap();
        assert!(slots.discovered);
        assert!(slots.slots.is_empty());
    }

    #[test]
    fn native_hid_is_preferred_for_an_unsecured_ccid_view_of_the_same_fido_device() {
        let slots = HashMap::from([(
            key("12345678"),
            CcidFidoRegistration {
                slot_id: 7,
                secure_channel: false,
                endpoint: None,
            },
        )]);
        assert_eq!(
            resolve_fido_duplicate(&slots, &key("12345678")),
            FidoDuplicateResolution::PreferHid(7)
        );
    }

    #[test]
    fn explicitly_secured_ccid_wins_over_hid_for_the_same_fido_device() {
        let slots = HashMap::from([(
            key("12345678"),
            CcidFidoRegistration {
                slot_id: 7,
                secure_channel: true,
                endpoint: None,
            },
        )]);
        assert_eq!(
            resolve_fido_duplicate(&slots, &key("12345678")),
            FidoDuplicateResolution::KeepSecuredCcid(7)
        );
    }

    #[test]
    fn different_physical_serials_remain_independent() {
        let slots = HashMap::from([(
            key("12345678"),
            CcidFidoRegistration {
                slot_id: 7,
                secure_channel: false,
                endpoint: None,
            },
        )]);
        assert_eq!(
            resolve_fido_duplicate(&slots, &key("87654321")),
            FidoDuplicateResolution::Independent
        );
    }

    #[test]
    fn hid_and_pcsc_views_with_the_same_serial_share_a_device_context() {
        let pcsc_device = Arc::new(DeviceContext::new(identity("0012345678")));
        let devices = HashMap::from([(key("12345678"), pcsc_device.clone())]);
        let (hid_device, shared) = hid_device_context(&devices, identity("12345678"));
        assert!(shared);
        assert!(Arc::ptr_eq(&hid_device, &pcsc_device));
    }

    #[test]
    fn hid_without_a_matching_pcsc_serial_gets_an_independent_device_context() {
        let pcsc_device = Arc::new(DeviceContext::new(identity("12345678")));
        let devices = HashMap::from([(key("12345678"), pcsc_device.clone())]);
        let (hid_device, shared) = hid_device_context(&devices, identity("87654321"));
        assert!(!shared);
        assert!(!Arc::ptr_eq(&hid_device, &pcsc_device));
    }

    #[test]
    fn token_storage_configuration_is_explicit_and_applet_scoped() {
        assert!(configured_token_storage(None).unwrap().is_none());
        assert!(configured_token_storage(Some(std::ffi::OsString::new())).is_err());
        assert!(configured_token_storage(Some("relative/path".into())).is_err());

        let generic = TestDirectory::new();
        let config = configured_token_storage(Some(generic.0.clone().into_os_string()))
            .unwrap()
            .unwrap();
        assert_eq!(config.root(), generic.0);
        assert_eq!(
            config.token_root(&key("12345678"), "fido2"),
            generic
                .0
                .join(TOKEN_STORAGE_SCHEMA_DIRECTORY)
                .join("yubico-serial-3132333435363738")
                .join("fido2")
        );
        assert_eq!(
            config.token_root(&key("12345678"), "piv"),
            generic
                .0
                .join(TOKEN_STORAGE_SCHEMA_DIRECTORY)
                .join("yubico-serial-3132333435363738")
                .join("piv")
        );
        assert_eq!(
            config.software_token_root("build signing"),
            generic
                .0
                .join(TOKEN_STORAGE_SCHEMA_DIRECTORY)
                .join("software-name-6275696c64207369676e696e67")
        );

        #[cfg(feature = "embedded-virtual-yubikey")]
        assert_eq!(
            config.embedded_yubikey_root("local-test"),
            generic
                .0
                .join(TOKEN_STORAGE_SCHEMA_DIRECTORY)
                .join("embedded-reader-id-6c6f63616c2d74657374"),
        );

        let directory = TestDirectory::new();
        let file = directory.0.join("not-a-directory");
        std::fs::write(&file, []).unwrap();
        assert!(configured_token_storage(Some(file.into_os_string())).is_err());
    }
}
