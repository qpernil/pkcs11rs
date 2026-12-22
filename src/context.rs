mod ccid;
mod initialization;
mod reconciliation;
mod slot;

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
    Slot, SoftwareSlot, TokenObject, YubiHsmPublicDiscoveryConfig, YubiHsmSlot, YubiKeyClient,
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

    #[cfg(feature = "native-hardware")]
    pub(crate) fn install_discovered_hid_route(
        &self,
        slot_id: CK_SLOT_ID,
        hid_slot: Fido2Slot,
    ) -> Result<(), Error> {
        self.get(&slot_id)
            .ok_or(CKR_SLOT_ID_INVALID)?
            .lock()
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .slot
            .prefer_hid(hid_slot)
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
            let hid_slot = Fido2Slot::new_with_endpoint(endpoint);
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
                        slot_contexts.install_discovered_hid_route(ccid_slot_id, hid_slot)?;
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
// slot-context mutex after registration. Discovery retains only slot IDs
// and routing policy, and transfers a fresh HID slot under that mutex. The lock
// helpers require returned values to be Send, preventing ordinary non-Send
// slot state from escaping their guards. Physical PC/SC state and HSM Auth
// providers cross slot boundaries only through synchronized Arc handles.
unsafe impl Send for SlotContext {}

// Presence is the module lifecycle state. Ordinary calls retain a shared guard
// for their complete duration; C_Initialize and C_Finalize require exclusivity.
pub(crate) static MODULE_CONTEXT: RwLock<Option<ModuleContext>> = RwLock::new(None);

#[cfg(test)]
mod discovery_tests;
