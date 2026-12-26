use super::*;
use crate::device::{DeviceContext, DeviceIdentity, DeviceOperationLifecycle};
#[cfg(feature = "native-hardware")]
use std::sync::{OnceLock, Weak, mpsc};

pub(crate) type SharedConnector = Arc<dyn Connector + Send + Sync>;

pub(crate) trait Connector {
    fn as_debug(&self) -> &dyn std::fmt::Debug;
    fn device_context(&self) -> Option<Arc<DeviceContext>> {
        None
    }
    fn manufacturer(&self) -> &str;
    fn product(&self) -> &str;
    fn major(&self) -> u8;
    fn minor(&self) -> u8;
    fn hardware_version(&self) -> Option<(u8, u8)> {
        None
    }
    fn firmware_version(&self) -> Option<(u8, u8, u8)> {
        None
    }
    fn set_yubihsm_device_info_version(&self, _version: (u8, u8, u8)) -> Result<(), Error> {
        Ok(())
    }
    fn connection_epoch(&self) -> u64 {
        0
    }
    fn transport_verified_serial(&self) -> Option<String> {
        None
    }
    fn is_present(&self) -> bool;
    fn buffer_size(&self) -> usize;
    fn apdu_capabilities(&self) -> ApduCapabilities {
        ApduCapabilities::EXTENDED
    }
    fn supports_virtual_piv_pqc(&self) -> bool {
        false
    }
    fn send_apdu(&self, command: &CommandApdu) -> Result<ResponseApdu, Error> {
        crate::iso7816::transmit(self, command)
    }
    /// An applet may define an additional status whose response is SCP protected.
    fn send_apdu_with_protected_status(
        &self,
        command: &CommandApdu,
        _protected_status: u16,
    ) -> Result<ResponseApdu, Error> {
        self.send_apdu(command)
    }
    /// OATH uses SEND REMAINING rather than ISO GET RESPONSE.
    fn send_oath_apdu(&self, command: &CommandApdu) -> Result<ResponseApdu, Error> {
        let spec = command.spec(yubikey_apdu::oath::COMMANDS)?;
        crate::iso7816::transmit_with_continuation(self, command, spec.response_continuation)
    }
    fn send_short_apdu(&self, command: &CommandApdu) -> Result<ResponseApdu, Error> {
        crate::iso7816::transmit_short(self, command)
    }
    /// Select an application, reusing the response of its current selection.
    /// Raw transports perform a SELECT; applet connectors own selection reuse.
    fn select_application(&self, application_aid: &[u8]) -> Result<ResponseApdu, Error> {
        crate::scp03::select_application_response(self, application_aid)
    }
    fn cache_security_domain_certificates(
        &self,
        _bundles: &[crate::security_domain::CertificateBundle],
    ) -> Result<(), Error> {
        Ok(())
    }
    fn transmit<'a>(
        &self,
        send_buffer: &[u8],
        receive_buffer: &'a mut [u8],
        _timeout: Duration,
    ) -> Result<&'a [u8], Error>;
    fn refresh(&self) -> Result<(), Error> {
        Ok(())
    }

    fn stable_applet_topology(&self) -> bool {
        false
    }

    fn begin_transport_operation(&self, _message: &str) -> Result<(), Error> {
        Ok(())
    }

    fn end_transport_operation(&self) {}

    fn set_discovery_error(&self, _error: &Error) {}
    fn clear_discovery_error(&self) {}

    fn establish_secure_channel(&self, _application_aid: &[u8]) -> Result<(), Error> {
        Ok(())
    }

    fn secure_channel_protocol(&self) -> Result<Option<SecureChannelProtocol>, Error> {
        Ok(None)
    }

    fn authenticated_credential_description(&self) -> Result<String, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }

    fn clear_secure_channel(&self) {}
    fn clear_secure_channel_for_login(&self) {
        self.clear_secure_channel();
    }
    fn set_authentication_sources(&self, _sources: Arc<crate::auth_slots::AuthSlots>) {}
    fn set_authentication_target(&self, _target: std::sync::Weak<Mutex<SlotContext>>) {}
    fn prepare_secure_channel_login(&self, username: &[u8]) -> Result<(), Error> {
        if username.is_empty() {
            Ok(())
        } else {
            Err(CKR_ARGUMENTS_BAD.into())
        }
    }
    fn finish_secure_channel_login(&self, _success: bool) {}
    fn secure_channel_required(&self) -> bool {
        false
    }
    fn reconcile_lost_applet_login(&self) {
        self.clear_secure_channel();
    }

    /// Returns the logical PKCS #11 login state of this applet when the
    /// connector participates in a shared CCID card state. `None` means that
    /// the connector does not use that state (rather than that it is public).
    fn ccid_login_state(&self) -> Option<CcidLoginState> {
        None
    }

    fn set_ccid_login_state(&self, _state: CcidLoginState) -> Result<(), Error> {
        Ok(())
    }

    fn security_domain_put_scp03_key_set(
        &self,
        _new_kvn: u8,
        _replace_kvn: u8,
        _keys: &Scp03ProvisioningKeys<'_>,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }

    fn security_domain_delete_scp03_key_set(
        &self,
        _kvn: u8,
        _delete_last: bool,
    ) -> Result<(), Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }

    fn security_domain_scp11_administration(
        &self,
        _operation: &Scp11Administration,
    ) -> Result<Vec<u8>, Error> {
        Err(CKR_FUNCTION_NOT_SUPPORTED.into())
    }

    fn name(&self) -> String {
        format!("{} {}", self.manufacturer(), self.product())
    }

    fn send(&self, send_buffer: &[u8], timeout: Duration) -> Result<Vec<u8>, Error> {
        let operation = crate::logging::Operation::trace(tracing::trace_span!(
            target: "pkcs11rs::transport",
            "connector.send",
            connector = %self.name(),
            request_bytes = send_buffer.len(),
            timeout_ms = timeout.as_millis() as u64
        ));
        let _entered = operation.enter();
        let mut receive_buffer = vec![0u8; self.buffer_size()];
        let slice = self.transmit(send_buffer, &mut receive_buffer, timeout)?;
        let len = slice.len();
        receive_buffer.truncate(len);
        Ok(receive_buffer)
    }

    fn send_owned(&self, send_buffer: Vec<u8>, timeout: Duration) -> Result<Vec<u8>, Error> {
        self.send(&send_buffer, timeout)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum CcidLoginState {
    #[default]
    Public,
    User,
    So,
}

#[derive(Debug)]
struct SelectedApplet {
    application_aid: Vec<u8>,
    response: ResponseApdu,
    session: Option<Scp03Session>,
    protocol: Option<SecureChannelProtocol>,
    credential_description: Option<String>,
    login: CcidLoginState,
}

#[derive(Debug, Default)]
pub(crate) struct SecureChannelState {
    selected_applet: Option<SelectedApplet>,
    pub(crate) validated_scp11_keys: HashMap<Scp11CertificateCacheKey, Vec<u8>>,
    certificate_bundles: HashMap<(Vec<u8>, u8, u8), Vec<Vec<u8>>>,
    pub(crate) connection_epoch: u64,
}

impl SecureChannelState {
    fn ensure_application_selected(
        &mut self,
        base: &dyn Connector,
        application_aid: &[u8],
        reason: &'static str,
    ) -> Result<(), Error> {
        self.synchronize_connection(base.connection_epoch());
        if self
            .selected_applet
            .as_ref()
            .is_some_and(|selected| selected.application_aid == application_aid)
        {
            return Ok(());
        }
        self.clear_selection(reason);
        let response = base.select_application(application_aid)?;
        // A SELECT may lazily acquire a native card and advance its epoch.
        self.synchronize_connection(base.connection_epoch());
        self.select(application_aid, response, reason);
        Ok(())
    }

    fn selected_applet(&self) -> Result<&SelectedApplet, Error> {
        self.selected_applet
            .as_ref()
            .ok_or_else(|| Error::from(CKR_DEVICE_ERROR))
    }

    fn selected_applet_mut(&mut self) -> Result<&mut SelectedApplet, Error> {
        self.selected_applet
            .as_mut()
            .ok_or_else(|| Error::from(CKR_DEVICE_ERROR))
    }

    fn clear_selection(&mut self, reason: &'static str) {
        if let Some(selected) = self.selected_applet.as_ref() {
            tracing::debug!(
                target: "pkcs11rs::auth",
                component = "ccid_connector",
                reason,
                application_aid = ?selected.application_aid,
                old_login = ?selected.login,
                new_login = ?Option::<CcidLoginState>::None,
                "CCID selected-applet guard cleared"
            );
        }
        self.selected_applet = None;
    }

    fn select(&mut self, application_aid: &[u8], response: ResponseApdu, reason: &'static str) {
        let old_application_aid = self
            .selected_applet
            .as_ref()
            .map(|selected| selected.application_aid.as_slice());
        let old_login = self.selected_applet.as_ref().map(|selected| selected.login);
        tracing::debug!(
            target: "pkcs11rs::auth",
            component = "ccid_connector",
            reason,
            ?old_application_aid,
            ?old_login,
            new_application_aid = ?application_aid,
            new_login = ?CcidLoginState::Public,
            "CCID selected applet changed"
        );
        self.selected_applet = Some(SelectedApplet {
            application_aid: application_aid.to_vec(),
            response,
            session: None,
            protocol: None,
            credential_description: None,
            login: CcidLoginState::Public,
        });
    }

    fn synchronize_connection(&mut self, connection_epoch: u64) {
        if self.connection_epoch != connection_epoch {
            tracing::debug!(
                target: "pkcs11rs::auth",
                component = "ccid_connector",
                old_connection_epoch = self.connection_epoch,
                new_connection_epoch = connection_epoch,
                "CCID connection epoch changed"
            );
            self.clear_selection("connection epoch changed");
            self.validated_scp11_keys.clear();
            self.certificate_bundles.clear();
            self.connection_epoch = connection_epoch;
        }
    }

    fn invalidate_scp11_certificates(&mut self) {
        self.validated_scp11_keys.clear();
        self.certificate_bundles.clear();
    }
}

#[cfg(feature = "native-hardware")]
struct PcscTransportState {
    present: bool,
    apdu_capabilities: ApduCapabilities,
    connection_epoch: u64,
}

#[cfg(feature = "native-hardware")]
impl std::fmt::Debug for PcscTransportState {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        fmt.debug_struct("PcscTransportState")
            .field("present", &self.present)
            .field("apdu_capabilities", &self.apdu_capabilities)
            .field("connection_epoch", &self.connection_epoch)
            .finish()
    }
}

#[cfg(feature = "native-hardware")]
impl Default for PcscTransportState {
    fn default() -> Self {
        Self {
            present: false,
            apdu_capabilities: ApduCapabilities::SHORT_ONLY,
            connection_epoch: 0,
        }
    }
}

#[derive(Debug)]
pub(crate) struct PcscReaderState {
    // This is the physical-reader gate. PKCS slot state is protected separately
    // by the applet's SlotContext.
    operation: Mutex<()>,
    #[cfg(feature = "native-hardware")]
    transport: Mutex<PcscTransportState>,
    secure_channel: Mutex<SecureChannelState>,
    pub(crate) device: Arc<DeviceContext>,
}

impl Default for PcscReaderState {
    fn default() -> Self {
        Self::new(Arc::new(DeviceContext::new(DeviceIdentity::unknown(
            "Yubico", "YubiKey",
        ))))
    }
}

impl PcscReaderState {
    pub(crate) fn new(device: Arc<DeviceContext>) -> Self {
        Self {
            operation: Mutex::new(()),
            #[cfg(feature = "native-hardware")]
            transport: Mutex::new(PcscTransportState::default()),
            secure_channel: Mutex::new(SecureChannelState::default()),
            device,
        }
    }

    fn with_operation<T>(&self, operation: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        let _guard = self.operation.lock().map_err(|_| CKR_MUTEX_BAD)?;
        operation()
    }

    fn secure_channel(&self) -> Result<MutexGuard<'_, SecureChannelState>, Error> {
        self.secure_channel.lock().map_err(|_| CKR_MUTEX_BAD.into())
    }

    pub(crate) fn set_selected_application(
        &self,
        application_aid: &[u8],
        response: ResponseApdu,
        connection_epoch: u64,
    ) -> Result<(), Error> {
        self.with_operation(|| {
            let mut state = self.secure_channel()?;
            state.synchronize_connection(connection_epoch);
            state.select(
                application_aid,
                response,
                "selected application set explicitly",
            );
            Ok(())
        })
    }

    #[cfg(test)]
    pub(crate) fn with_secure_channel(application_aid: Vec<u8>, session: Scp03Session) -> Self {
        Self {
            operation: Mutex::new(()),
            #[cfg(feature = "native-hardware")]
            transport: Mutex::new(PcscTransportState::default()),
            secure_channel: Mutex::new(SecureChannelState {
                selected_applet: Some(SelectedApplet {
                    application_aid,
                    response: ResponseApdu {
                        data: Vec::new(),
                        status: 0x9000,
                    },
                    session: Some(session),
                    protocol: Some(SecureChannelProtocol::Scp03),
                    credential_description: None,
                    login: CcidLoginState::Public,
                }),
                ..SecureChannelState::default()
            }),
            device: Arc::new(DeviceContext::new(DeviceIdentity::unknown(
                "Yubico", "YubiKey",
            ))),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct PcscAppletState {
    pub(crate) enabled: std::sync::atomic::AtomicBool,
    pub(crate) applet_present: std::sync::atomic::AtomicBool,
    pub(crate) discovery_error: Mutex<Option<String>>,
    pub(crate) authentication: Mutex<crate::ccid_auth::CardAuthentication>,
    pub(crate) channel_started: std::sync::atomic::AtomicBool,
}

#[derive(Clone)]
pub(crate) struct PcscAppletConnector {
    pub(crate) base: SharedConnector,
    pub(crate) application_aid: Vec<u8>,
    pub(crate) protocol: Option<SecureChannelProtocol>,
    pub(crate) state: Arc<PcscReaderState>,
    pub(crate) applet: Arc<PcscAppletState>,
    pub(crate) secure_channels: Arc<SecureChannelConfiguration>,
    pub(crate) pinentry: Arc<pinentry::Pinentry>,
}

struct CcidDeviceBinding {
    current: SharedConnector,
    active: Option<SharedConnector>,
    observed_connection_epoch: u64,
    mismatched_serial: Option<String>,
}

/// A serial-owned CCID transport whose transient reader binding may change.
/// Applet slots retain this connector while reader enumeration supplies fresh
/// physical endpoints for the same YubiKey serial.
pub(crate) struct CcidDeviceConnector {
    identity: DeviceIdentity,
    binding: Mutex<CcidDeviceBinding>,
    inventory_present: std::sync::atomic::AtomicBool,
    connection_epoch: std::sync::atomic::AtomicU64,
    reader_state: Arc<PcscReaderState>,
}

struct CcidDeviceLifecycle {
    connector: std::sync::Weak<CcidDeviceConnector>,
}

impl std::fmt::Debug for CcidDeviceLifecycle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CcidDeviceLifecycle")
            .finish_non_exhaustive()
    }
}

impl DeviceOperationLifecycle for CcidDeviceLifecycle {
    fn enter(&self, kind: crate::device::DeviceOperationKind, message: &str) -> Result<(), Error> {
        if kind == crate::device::DeviceOperationKind::Hid {
            return Ok(());
        }
        self.connector
            .upgrade()
            .ok_or(CKR_DEVICE_REMOVED)?
            .begin_operation(message)
    }

    fn exit(&self, kind: crate::device::DeviceOperationKind) {
        if kind == crate::device::DeviceOperationKind::Hid {
            return;
        }
        if let Some(connector) = self.connector.upgrade() {
            connector.end_operation();
        }
    }
}

impl CcidDeviceConnector {
    pub(crate) fn new(identity: DeviceIdentity, current: SharedConnector) -> Arc<Self> {
        let observed_connection_epoch = current.connection_epoch();
        Arc::new_cyclic(|connector| {
            let lifecycle = Arc::new(CcidDeviceLifecycle {
                connector: connector.clone(),
            });
            let device = Arc::new(DeviceContext::with_lifecycle(identity.clone(), lifecycle));
            Self {
                identity,
                binding: Mutex::new(CcidDeviceBinding {
                    current,
                    active: None,
                    observed_connection_epoch,
                    mismatched_serial: None,
                }),
                inventory_present: std::sync::atomic::AtomicBool::new(true),
                connection_epoch: std::sync::atomic::AtomicU64::new(0),
                reader_state: Arc::new(PcscReaderState::new(device)),
            }
        })
    }

    pub(crate) fn reader_state(&self) -> Arc<PcscReaderState> {
        self.reader_state.clone()
    }

    pub(crate) fn apply_reader(&self, current: SharedConnector) -> Result<(), Error> {
        let mut binding = self.binding.lock().map_err(|_| CKR_MUTEX_BAD)?;
        if binding.active.is_some() {
            return Err(CKR_OPERATION_ACTIVE.into());
        }
        binding.observed_connection_epoch = current.connection_epoch();
        binding.current = current;
        binding.mismatched_serial = None;
        self.inventory_present
            .store(true, std::sync::atomic::Ordering::Release);
        self.connection_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Ok(())
    }

    pub(crate) fn mark_inventory_absent(&self) {
        self.inventory_present
            .store(false, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn mark_inventory_present(&self) {
        self.inventory_present
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn take_mismatched_serial(&self) -> Option<String> {
        self.binding
            .lock()
            .ok()
            .and_then(|mut binding| binding.mismatched_serial.take())
    }

    fn selected_connector(&self) -> Result<SharedConnector, Error> {
        let binding = self.binding.lock().map_err(|_| CKR_MUTEX_BAD)?;
        Ok(binding.active.as_ref().unwrap_or(&binding.current).clone())
    }

    fn begin_operation(&self, message: &str) -> Result<(), Error> {
        if !self
            .inventory_present
            .load(std::sync::atomic::Ordering::Acquire)
        {
            // Keep the serial-owned device gate usable while its CCID route is
            // absent. A switchable FIDO slot may use this protected refresh to
            // reconnect its HID route; ordinary CCID calls still fail when
            // they reach the absent connector.
            return Ok(());
        }
        let current = {
            let mut binding = self.binding.lock().map_err(|_| CKR_MUTEX_BAD)?;
            if binding.active.is_some() {
                return Err(CKR_OPERATION_ACTIVE.into());
            }
            let current = binding.current.clone();
            binding.active = Some(current.clone());
            current
        };
        if let Err(error) = current.begin_transport_operation(message) {
            if let Ok(mut binding) = self.binding.lock() {
                binding.active = None;
            }
            return Err(error);
        }
        Ok(())
    }

    fn end_operation(&self) {
        let current = self
            .binding
            .lock()
            .ok()
            .and_then(|mut binding| binding.active.take());
        if let Some(current) = current {
            current.end_transport_operation();
        }
    }

    fn refresh_current(&self) -> Result<(), Error> {
        if !self
            .inventory_present
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(CKR_TOKEN_NOT_PRESENT.into());
        }
        let current = self.selected_connector()?;
        current.refresh()?;
        let current_epoch = current.connection_epoch();
        let verify = {
            let binding = self.binding.lock().map_err(|_| CKR_MUTEX_BAD)?;
            current_epoch != binding.observed_connection_epoch
        };
        if !verify {
            return Ok(());
        }

        let serial = match current.transport_verified_serial().map_or_else(
            || crate::YubiKeyClient.discover_serial(current.as_ref()),
            Ok,
        ) {
            Ok(serial) => serial,
            Err(error) => {
                self.inventory_present
                    .store(false, std::sync::atomic::Ordering::Release);
                return Err(error);
            }
        };
        let mut binding = self.binding.lock().map_err(|_| CKR_MUTEX_BAD)?;
        if serial != self.identity.serial {
            binding.mismatched_serial = Some(serial);
            self.inventory_present
                .store(false, std::sync::atomic::Ordering::Release);
            return Err(CKR_DEVICE_REMOVED.into());
        }
        binding.observed_connection_epoch = current_epoch;
        self.connection_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Ok(())
    }
}

impl std::fmt::Debug for CcidDeviceConnector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CcidDeviceConnector")
            .field("serial", &self.identity.serial)
            .field(
                "reader",
                &self
                    .binding
                    .lock()
                    .ok()
                    .map(|binding| binding.current.name()),
            )
            .finish_non_exhaustive()
    }
}

impl Connector for CcidDeviceConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn device_context(&self) -> Option<Arc<DeviceContext>> {
        Some(self.reader_state.device.clone())
    }

    fn manufacturer(&self) -> &str {
        &self.identity.manufacturer
    }

    fn product(&self) -> &str {
        &self.identity.product
    }

    fn supports_virtual_piv_pqc(&self) -> bool {
        self.binding
            .lock()
            .ok()
            .is_some_and(|binding| binding.current.supports_virtual_piv_pqc())
    }

    fn name(&self) -> String {
        format!("YubiKey CCID #{}", self.identity.serial)
    }

    fn major(&self) -> u8 {
        self.identity
            .firmware_version
            .map_or(0, |version| version.0)
    }

    fn minor(&self) -> u8 {
        self.identity.firmware_version.map_or(0, |version| {
            version.1.saturating_mul(10).saturating_add(version.2)
        })
    }

    fn hardware_version(&self) -> Option<(u8, u8)> {
        self.identity.hardware_version
    }

    fn firmware_version(&self) -> Option<(u8, u8, u8)> {
        self.identity.firmware_version
    }

    fn connection_epoch(&self) -> u64 {
        self.connection_epoch
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn is_present(&self) -> bool {
        self.inventory_present
            .load(std::sync::atomic::Ordering::Acquire)
            && self
                .selected_connector()
                .is_ok_and(|connector| connector.is_present())
    }

    fn buffer_size(&self) -> usize {
        self.selected_connector()
            .map_or(4096, |connector| connector.buffer_size())
    }

    fn apdu_capabilities(&self) -> ApduCapabilities {
        self.selected_connector()
            .map_or(ApduCapabilities::SHORT_ONLY, |connector| {
                connector.apdu_capabilities()
            })
    }

    fn transmit<'a>(
        &self,
        send_buffer: &[u8],
        receive_buffer: &'a mut [u8],
        timeout: Duration,
    ) -> Result<&'a [u8], Error> {
        self.selected_connector()?
            .transmit(send_buffer, receive_buffer, timeout)
    }

    fn refresh(&self) -> Result<(), Error> {
        self.refresh_current()
    }

    fn stable_applet_topology(&self) -> bool {
        true
    }
}

impl std::fmt::Debug for PcscAppletConnector {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("PcscAppletConnector")
            .field("base", self.base.as_ref().as_debug())
            .field("application_aid", &self.application_aid)
            .field("protocol", &self.protocol)
            .field("state", &self.state)
            .field("applet", &self.applet)
            .finish()
    }
}

impl PcscAppletConnector {
    #[cfg(test)]
    pub(crate) fn discovery_error(&self) -> Option<String> {
        self.applet
            .discovery_error
            .lock()
            .ok()
            .and_then(|error| error.clone())
    }

    fn active_protocol(&self) -> Option<SecureChannelProtocol> {
        self.applet
            .authentication
            .lock()
            .ok()
            .and_then(|a| a.protocol)
            .or(self.protocol)
    }
    fn source_credential(&self) -> Result<Option<crate::ccid_auth::CardCredential>, Error> {
        let auth = self
            .applet
            .authentication
            .lock()
            .map_err(|_| CKR_MUTEX_BAD)?;
        if auth.protocol.is_some() && auth.credential.is_none() {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        Ok(auth.credential.clone())
    }
    fn enabled(&self) -> bool {
        self.applet
            .enabled
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn set_enabled(&self, enabled: bool) {
        self.applet
            .enabled
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }

    fn applet_present(&self) -> bool {
        self.applet
            .applet_present
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn set_applet_presence(&self, present: bool) {
        self.applet
            .applet_present
            .store(present, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn new(
        base: SharedConnector,
        application_aid: &[u8],
        protocol: Option<SecureChannelProtocol>,
        state: Arc<PcscReaderState>,
    ) -> Self {
        Self::new_configured(
            base,
            application_aid,
            protocol,
            state,
            Arc::new(SecureChannelConfiguration::for_test()),
            Arc::new(pinentry::Pinentry::unconfigured()),
        )
    }

    pub(crate) fn new_configured(
        base: SharedConnector,
        application_aid: &[u8],
        protocol: Option<SecureChannelProtocol>,
        state: Arc<PcscReaderState>,
        secure_channels: Arc<SecureChannelConfiguration>,
        pinentry: Arc<pinentry::Pinentry>,
    ) -> Self {
        let applet_present = base.is_present();
        Self {
            base,
            application_aid: application_aid.to_vec(),
            protocol,
            state,
            applet: Arc::new(PcscAppletState {
                enabled: std::sync::atomic::AtomicBool::new(false),
                applet_present: std::sync::atomic::AtomicBool::new(applet_present),
                discovery_error: Mutex::new(None),
                authentication: Mutex::new(Default::default()),
                channel_started: std::sync::atomic::AtomicBool::new(false),
            }),
            secure_channels,
            pinentry,
        }
    }

    fn ensure_selected_locked(&self) -> Result<(), Error> {
        let mut state = self.state.secure_channel()?;
        state.ensure_application_selected(
            self.base.as_ref(),
            &self.application_aid,
            "applet selected for operation",
        )?;

        let dynamic_missing = {
            let auth = self
                .applet
                .authentication
                .lock()
                .map_err(|_| CKR_MUTEX_BAD)?;
            auth.protocol.is_some() && auth.credential.is_none()
        };
        if dynamic_missing && state.selected_applet()?.session.is_none() {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        if self
            .applet
            .channel_started
            .load(std::sync::atomic::Ordering::Relaxed)
            && !self.enabled()
        {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        if self.active_protocol().is_none()
            || !self.enabled()
            || state.selected_applet()?.session.is_some()
        {
            return Ok(());
        }

        if self
            .applet
            .channel_started
            .load(std::sync::atomic::Ordering::Relaxed)
            && !self.secure_channels.recreate_sessions
        {
            return Err(CKR_USER_NOT_LOGGED_IN.into());
        }
        let source = self.source_credential()?;
        let protocol = self.active_protocol().ok_or(CKR_ARGUMENTS_BAD)?;
        let established = match protocol {
            SecureChannelProtocol::Scp03 => (|| {
                if let Some(source) = &source {
                    return Scp03Session::authenticate_provider(
                        self.base.as_ref(),
                        &self.secure_channels.scp03,
                        source,
                        &self.application_aid,
                    );
                }
                let keys = Scp03KeySet::from_configuration(&self.secure_channels.scp03)?;
                Scp03Session::authenticate_selected(
                    self.base.as_ref(),
                    &keys,
                    self.secure_channels.scp03.security_level,
                    &self.application_aid,
                )
            })()
            .map(|session| {
                (
                    session,
                    source
                        .as_ref()
                        .map(|source| source.description().to_owned()),
                )
            }),
            SecureChannelProtocol::Scp11a => self.establish_scp11(&mut state, Scp11Variant::A),
            SecureChannelProtocol::Scp11b => self.establish_scp11(&mut state, Scp11Variant::B),
            SecureChannelProtocol::Scp11c => self.establish_scp11(&mut state, Scp11Variant::C),
        };
        let (established, credential_description) = match established {
            Ok(established) => established,
            Err(error) => {
                tracing::warn!(
                    target: "pkcs11rs::scp",
                    ?protocol,
                    application_aid = ?self.application_aid,
                    "SCP establishment failed"
                );
                state.clear_selection("secure-channel authentication failed");
                self.set_enabled(false);
                self.applet
                    .authentication
                    .lock()
                    .map_err(|_| CKR_MUTEX_BAD)?
                    .credential
                    .take();
                return Err(error);
            }
        };
        let selected = state.selected_applet_mut()?;
        selected.session = Some(established);
        selected.protocol = Some(protocol);
        selected.credential_description = credential_description;
        self.applet
            .channel_started
            .store(true, std::sync::atomic::Ordering::Relaxed);
        tracing::info!(
            target: "pkcs11rs::scp",
            ?protocol,
            application_aid = ?self.application_aid,
            "SCP established"
        );
        Ok(())
    }

    fn establish_scp11(
        &self,
        state: &mut SecureChannelState,
        variant: Scp11Variant,
    ) -> Result<(Scp03Session, Option<String>), Error> {
        let source = self.source_credential()?;
        let keys = Scp11KeySet::from_source(
            variant,
            &self.secure_channels.scp11,
            self.pinentry.as_ref(),
            source.as_ref(),
        )?;
        let cache_key = keys.certificate_cache_key();
        let reused = cache_key.as_ref().is_some_and(|key| {
            state.validated_scp11_keys.contains_key(key)
                || state.certificate_bundles.contains_key(&(
                    self.secure_channels.scp11.issuer_sd_aid.clone(),
                    key.0,
                    key.1,
                ))
        });
        let point = self.scp11_card_public_key(state, &keys, false)?;
        let first = keys.authenticate_application(
            self.base.as_ref(),
            &self.application_aid,
            &self.secure_channels.scp11.issuer_sd_aid,
            point.as_deref(),
        );
        let (session, validated) = match first {
            Err(_) if reused => {
                if let Some(key) = cache_key.as_ref() {
                    state.validated_scp11_keys.remove(key);
                }
                let point = self.scp11_card_public_key(state, &keys, true)?;
                let (session, _) = keys.authenticate_application(
                    self.base.as_ref(),
                    &self.application_aid,
                    &self.secure_channels.scp11.issuer_sd_aid,
                    point.as_deref(),
                )?;
                (session, point)
            }
            result => {
                let (session, _) = result?;
                (session, point)
            }
        };
        if let (Some(key), Some(point)) = (cache_key, validated) {
            state.validated_scp11_keys.insert(key, point);
        }
        let description = source
            .as_ref()
            .map(|source| source.description().to_owned())
            .or_else(|| keys.configured_credential_description());
        Ok((session, description))
    }

    fn scp11_card_public_key(
        &self,
        state: &mut SecureChannelState,
        keys: &Scp11KeySet,
        reload: bool,
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some(key) = keys.certificate_cache_key() else {
            return Ok(None);
        };
        if !reload && let Some(point) = state.validated_scp11_keys.get(&key) {
            return Ok(Some(point.clone()));
        }
        let issuer = &self.secure_channels.scp11.issuer_sd_aid;
        let bundle_key = (issuer.clone(), key.0, key.1);
        let certificates =
            if !reload && let Some(bundle) = state.certificate_bundles.get(&bundle_key) {
                bundle.clone()
            } else {
                let certificates = (|| {
                    state.ensure_application_selected(
                        self.base.as_ref(),
                        issuer,
                        "SCP11 card certificate lookup",
                    )?;
                    SecurityDomainClient.get_certificate_bundle(
                        self.base.as_ref(),
                        crate::security_domain::KeyRef {
                            kid: key.0,
                            kvn: key.1,
                        },
                    )
                })();
                state.ensure_application_selected(
                    self.base.as_ref(),
                    &self.application_aid,
                    "SCP11 returned to target applet",
                )?;
                let certificates = certificates?;
                state
                    .certificate_bundles
                    .insert(bundle_key, certificates.clone());
                certificates
            };
        keys.validate_card_certificates(&certificates).map(Some)
    }

    /// Explicit SELECT APDUs really reselect. They bypass automatic selection
    /// and secure messaging, and replace the sole active selection response.
    fn select_apdu_locked(&self, command: &CommandApdu) -> Result<ResponseApdu, Error> {
        let mut state = self.state.secure_channel()?;
        state.clear_selection("explicit SELECT APDU");
        let response = self.base.send_apdu(command)?;
        state.synchronize_connection(self.base.connection_epoch());
        if response.status == 0x9000 {
            state.select(&command.data, response.clone(), "explicit SELECT completed");
        }
        Ok(response)
    }

    fn send_apdu_locked(
        &self,
        command: &CommandApdu,
        protected_status: Option<u16>,
    ) -> Result<ResponseApdu, Error> {
        if is_application_select(command) {
            return self.select_apdu_locked(command);
        }
        self.ensure_selected_locked()?;
        if self.active_protocol().is_none() || !self.enabled() {
            let result = self.base.send_apdu(command);
            if result.is_err() {
                self.state
                    .secure_channel()?
                    .clear_selection("plain APDU transport failed");
            }
            return result;
        }
        let mut state = self.state.secure_channel()?;
        let channel = state
            .selected_applet_mut()?
            .session
            .as_mut()
            .ok_or(CKR_USER_NOT_LOGGED_IN)?;
        let result =
            channel.transmit_with_protected_status(self.base.as_ref(), command, protected_status);
        if result.is_err() {
            state.clear_selection("secure APDU transport failed");
            self.set_enabled(false);
            self.applet
                .authentication
                .lock()
                .map_err(|_| CKR_MUTEX_BAD)?
                .credential
                .take();
        }
        result
    }

    fn send_short_apdu_locked(&self, command: &CommandApdu) -> Result<ResponseApdu, Error> {
        if is_application_select(command) {
            return self.select_apdu_locked(command);
        }
        self.ensure_selected_locked()?;
        if self.active_protocol().is_none() || !self.enabled() {
            let result = crate::iso7816::transmit_short(self.base.as_ref(), command);
            if result.is_err() {
                self.state
                    .secure_channel()?
                    .clear_selection("plain short APDU transport failed");
            }
            return result;
        }
        let mut state = self.state.secure_channel()?;
        let channel = state
            .selected_applet_mut()?
            .session
            .as_mut()
            .ok_or(CKR_USER_NOT_LOGGED_IN)?;
        let result = channel.transmit_short(self.base.as_ref(), command);
        if result.is_err() {
            state.clear_selection("secure short APDU transport failed");
            self.set_enabled(false);
            self.applet
                .authentication
                .lock()
                .map_err(|_| CKR_MUTEX_BAD)?
                .credential
                .take();
        }
        result
    }

    fn clear_secure_channel_locked(&self) -> Result<(), Error> {
        self.set_enabled(false);
        let mut state = self.state.secure_channel()?;
        if state
            .selected_applet
            .as_ref()
            .is_some_and(|selected| selected.application_aid == self.application_aid)
        {
            let selected = state.selected_applet_mut()?;
            let old_login = selected.login;
            if selected.session.is_some() || old_login != CcidLoginState::Public {
                tracing::debug!(
                    target: "pkcs11rs::auth",
                    component = "ccid_connector",
                    reason = "secure channel cleared",
                    application_aid = ?selected.application_aid,
                    ?old_login,
                    new_login = ?CcidLoginState::Public,
                    "CCID selected-applet guard cleared"
                );
            }
            selected.session = None;
            selected.protocol = None;
            selected.credential_description = None;
            selected.login = CcidLoginState::Public;
        }
        Ok(())
    }

    fn record_discovery_error(&self, error: &Error) {
        if let Ok(mut discovery_error) = self.applet.discovery_error.lock() {
            *discovery_error = Some(format!("{error:?}"));
        }
    }

    fn forget_discovery_error(&self) {
        if let Ok(mut discovery_error) = self.applet.discovery_error.lock() {
            *discovery_error = None;
        }
    }
}

fn is_application_select(command: &CommandApdu) -> bool {
    command.cla == 0 && command.ins == 0xa4 && command.p1 == 4 && command.p2 == 0
}

impl Connector for PcscAppletConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn device_context(&self) -> Option<Arc<DeviceContext>> {
        Some(self.state.device.clone())
    }

    fn name(&self) -> String {
        self.base.name()
    }

    fn manufacturer(&self) -> &str {
        self.base.manufacturer()
    }

    fn product(&self) -> &str {
        self.base.product()
    }

    fn supports_virtual_piv_pqc(&self) -> bool {
        self.base.supports_virtual_piv_pqc()
    }

    fn major(&self) -> u8 {
        self.base.major()
    }

    fn minor(&self) -> u8 {
        self.base.minor()
    }
    fn hardware_version(&self) -> Option<(u8, u8)> {
        self.base.hardware_version()
    }
    fn firmware_version(&self) -> Option<(u8, u8, u8)> {
        self.base.firmware_version()
    }
    fn connection_epoch(&self) -> u64 {
        self.base.connection_epoch()
    }

    fn is_present(&self) -> bool {
        self.base.is_present() && self.applet_present()
    }

    fn buffer_size(&self) -> usize {
        self.base.buffer_size()
    }

    fn apdu_capabilities(&self) -> ApduCapabilities {
        self.base.apdu_capabilities()
    }

    fn select_application(&self, application_aid: &[u8]) -> Result<ResponseApdu, Error> {
        if application_aid != self.application_aid {
            return Err(CKR_ARGUMENTS_BAD.into());
        }
        self.state.with_operation(|| {
            self.ensure_selected_locked()?;
            Ok(self
                .state
                .secure_channel()?
                .selected_applet()?
                .response
                .clone())
        })
    }

    fn cache_security_domain_certificates(
        &self,
        bundles: &[crate::security_domain::CertificateBundle],
    ) -> Result<(), Error> {
        let mut state = self.state.secure_channel()?;
        state.synchronize_connection(self.base.connection_epoch());
        state.validated_scp11_keys.clear();
        state
            .certificate_bundles
            .retain(|(aid, _, _), _| aid != &self.application_aid);
        for bundle in bundles {
            state.certificate_bundles.insert(
                (
                    self.application_aid.clone(),
                    bundle.key_ref.kid,
                    bundle.key_ref.kvn,
                ),
                bundle.certificates.clone(),
            );
        }
        Ok(())
    }

    fn send_oath_apdu(&self, command: &CommandApdu) -> Result<ResponseApdu, Error> {
        self.state.with_operation(|| {
            if is_application_select(command) {
                return self.select_apdu_locked(command);
            }
            self.ensure_selected_locked()?;
            if self.active_protocol().is_none() || !self.enabled() {
                let spec = command.spec(yubikey_apdu::oath::COMMANDS)?;
                let result = crate::iso7816::transmit_with_continuation(
                    self.base.as_ref(),
                    command,
                    spec.response_continuation,
                );
                if result.is_err() {
                    self.state
                        .secure_channel()?
                        .clear_selection("OATH transport failed");
                }
                return result;
            }
            let mut state = self.state.secure_channel()?;
            let result = state
                .selected_applet_mut()?
                .session
                .as_mut()
                .ok_or(CKR_USER_NOT_LOGGED_IN)?
                .transmit_oath(self.base.as_ref(), command);
            if result.is_err() {
                state.clear_selection("secure OATH transport failed");
                self.set_enabled(false);
                self.applet
                    .authentication
                    .lock()
                    .map_err(|_| CKR_MUTEX_BAD)?
                    .credential
                    .take();
            }
            result
        })
    }
    fn send_apdu(&self, command: &CommandApdu) -> Result<ResponseApdu, Error> {
        self.state
            .with_operation(|| self.send_apdu_locked(command, None))
    }

    fn send_apdu_with_protected_status(
        &self,
        command: &CommandApdu,
        protected_status: u16,
    ) -> Result<ResponseApdu, Error> {
        self.state
            .with_operation(|| self.send_apdu_locked(command, Some(protected_status)))
    }

    fn send_short_apdu(&self, command: &CommandApdu) -> Result<ResponseApdu, Error> {
        self.state
            .with_operation(|| self.send_short_apdu_locked(command))
    }

    fn transmit<'a>(
        &self,
        send_buffer: &[u8],
        receive_buffer: &'a mut [u8],
        timeout: Duration,
    ) -> Result<&'a [u8], Error> {
        self.state.with_operation(|| {
            let command = CommandApdu::decode(send_buffer);
            if let Ok(command) = &command
                && is_application_select(command)
            {
                let encoded = self.select_apdu_locked(command)?.encode();
                if encoded.len() > receive_buffer.len() {
                    return Err(CKR_DEVICE_ERROR.into());
                }
                receive_buffer[..encoded.len()].copy_from_slice(&encoded);
                return Ok(&receive_buffer[..encoded.len()]);
            }
            self.ensure_selected_locked()?;
            if self.active_protocol().is_none() || !self.enabled() {
                let result = self.base.transmit(send_buffer, receive_buffer, timeout);
                if result.is_err() {
                    self.state
                        .secure_channel()?
                        .clear_selection("plain CCID transport failed");
                }
                return result;
            }
            let encoded = self.send_apdu_locked(&command?, None)?.encode();
            if encoded.len() > receive_buffer.len() {
                return Err(CKR_DEVICE_ERROR.into());
            }
            receive_buffer[..encoded.len()].copy_from_slice(&encoded);
            Ok(&receive_buffer[..encoded.len()])
        })
    }

    fn refresh(&self) -> Result<(), Error> {
        self.state.with_operation(|| {
            let result = self.base.refresh();
            if result.is_err() || !self.base.is_present() {
                self.set_applet_presence(false);
                if let Err(error) = &result {
                    self.record_discovery_error(error);
                } else {
                    self.record_discovery_error(&Error::from(CKR_DEVICE_REMOVED));
                }
                self.set_enabled(false);
                self.applet
                    .authentication
                    .lock()
                    .map_err(|_| CKR_MUTEX_BAD)?
                    .credential
                    .take();
                self.state
                    .secure_channel()?
                    .clear_selection("connector refresh failed or device disappeared");
                return result;
            }

            let mut state = self.state.secure_channel()?;
            state.synchronize_connection(self.base.connection_epoch());
            if self.base.stable_applet_topology() {
                self.set_applet_presence(true);
                self.forget_discovery_error();
                return Ok(());
            }

            // Discovery must not deselect an authenticated applet. Its cached
            // topology remains authoritative until that login ends.
            if state
                .selected_applet
                .as_ref()
                .is_some_and(|selected| selected.login != CcidLoginState::Public)
            {
                self.forget_discovery_error();
                return Ok(());
            }
            state.clear_selection("discovery is reselecting a public applet");
            drop(state);
            match self.base.select_application(&self.application_aid) {
                Ok(response) => {
                    let mut state = self.state.secure_channel()?;
                    state.synchronize_connection(self.base.connection_epoch());
                    state.select(&self.application_aid, response, "discovery selected applet");
                    self.set_applet_presence(true);
                    self.forget_discovery_error();
                    Ok(())
                }
                Err(error) => {
                    self.set_applet_presence(false);
                    self.record_discovery_error(&error);
                    Err(error)
                }
            }
        })
    }

    fn set_discovery_error(&self, error: &Error) {
        self.record_discovery_error(error);
    }

    fn clear_discovery_error(&self) {
        self.forget_discovery_error();
    }

    fn set_authentication_sources(&self, sources: Arc<crate::auth_slots::AuthSlots>) {
        if let Ok(mut auth) = self.applet.authentication.lock()
            && auth.sources.is_none()
        {
            auth.sources = Some(sources);
        }
    }
    fn set_authentication_target(&self, target: std::sync::Weak<Mutex<SlotContext>>) {
        if let Ok(mut auth) = self.applet.authentication.lock() {
            auth.target = target;
        }
    }
    fn prepare_secure_channel_login(&self, username: &[u8]) -> Result<(), Error> {
        let username = if username.is_empty() {
            self.secure_channels
                .client_uri
                .as_deref()
                .unwrap_or(username)
        } else {
            username
        };
        let selected = if username.is_empty() {
            None
        } else {
            let (sources, target) = {
                let auth = self
                    .applet
                    .authentication
                    .lock()
                    .map_err(|_| CKR_MUTEX_BAD)?;
                (
                    auth.sources.clone().ok_or(CKR_FUNCTION_NOT_SUPPORTED)?,
                    auth.target.clone(),
                )
            };
            Some(crate::ccid_auth::resolve(
                &sources,
                &target,
                &self.state.device,
                username,
                self.protocol,
                &self.secure_channels,
            )?)
        };
        self.state
            .with_operation(|| self.clear_secure_channel_locked())?;
        let mut auth = self
            .applet
            .authentication
            .lock()
            .map_err(|_| CKR_MUTEX_BAD)?;
        auth.protocol = selected.as_ref().map(|(protocol, _)| *protocol);
        auth.credential = selected.map(|(_, credential)| credential);
        self.applet
            .channel_started
            .store(false, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
    fn finish_secure_channel_login(&self, success: bool) {
        if !success {
            self.clear_secure_channel();
        } else if !self.secure_channels.recreate_sessions
            && let Ok(mut auth) = self.applet.authentication.lock()
        {
            auth.credential.take();
        }
    }
    fn secure_channel_required(&self) -> bool {
        self.active_protocol().is_some() || self.secure_channels.client_uri.is_some()
    }
    fn secure_channel_protocol(&self) -> Result<Option<SecureChannelProtocol>, Error> {
        let mut state = self.state.secure_channel()?;
        state.synchronize_connection(self.base.connection_epoch());
        Ok(state
            .selected_applet
            .as_ref()
            .filter(|selected| {
                self.base.is_present()
                    && selected.application_aid == self.application_aid
                    && selected.session.is_some()
            })
            .and_then(|selected| selected.protocol))
    }
    fn authenticated_credential_description(&self) -> Result<String, Error> {
        let mut state = self.state.secure_channel()?;
        state.synchronize_connection(self.base.connection_epoch());
        let selected = state
            .selected_applet
            .as_ref()
            .filter(|selected| {
                self.base.is_present()
                    && selected.application_aid == self.application_aid
                    && selected.session.is_some()
                    && selected.login != CcidLoginState::Public
            })
            .ok_or(CKR_USER_NOT_LOGGED_IN)?;
        selected
            .credential_description
            .clone()
            .ok_or_else(|| CKR_FUNCTION_NOT_SUPPORTED.into())
    }
    fn reconcile_lost_applet_login(&self) {
        if !self.secure_channels.recreate_sessions {
            if let Ok(mut auth) = self.applet.authentication.lock() {
                auth.credential.take();
            }
            let _ = self
                .state
                .with_operation(|| self.clear_secure_channel_locked());
            // Preserve channel_started so loss cannot silently enable plaintext.
            // An explicit fresh login resets it.
        }
    }
    fn clear_secure_channel_for_login(&self) {
        let _ = self.state.with_operation(|| {
            self.clear_secure_channel_locked()?;
            let mut state = self.state.secure_channel()?;
            if state
                .selected_applet
                .as_ref()
                .is_some_and(|selected| selected.application_aid == self.application_aid)
            {
                state.clear_selection("fresh applet login requires selection");
            }
            Ok(())
        });
        self.applet
            .channel_started
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }
    fn establish_secure_channel(&self, application_aid: &[u8]) -> Result<(), Error> {
        if application_aid != self.application_aid {
            return Err(CKR_ARGUMENTS_BAD.into());
        }
        self.state
            .with_operation(|| {
                self.set_enabled(true);
                if let Err(error) = self.ensure_selected_locked() {
                    self.set_enabled(false);
                    return Err(error);
                }
                Ok(())
            })
            .map_err(|error| error.login_failure(crate::error::LoginStage::SecureChannel))
    }

    fn clear_secure_channel(&self) {
        if let Ok(mut auth) = self.applet.authentication.lock() {
            auth.credential.take();
        }
        self.applet
            .channel_started
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let _ = self
            .state
            .with_operation(|| self.clear_secure_channel_locked());
    }

    fn ccid_login_state(&self) -> Option<CcidLoginState> {
        self.state.secure_channel().ok().map(|mut state| {
            state.synchronize_connection(self.base.connection_epoch());
            state
                .selected_applet
                .as_ref()
                .filter(|selected| selected.application_aid == self.application_aid)
                .map_or(CcidLoginState::Public, |selected| selected.login)
        })
    }

    fn set_ccid_login_state(&self, login: CcidLoginState) -> Result<(), Error> {
        self.state.with_operation(|| {
            if login == CcidLoginState::Public {
                let mut state = self.state.secure_channel()?;
                state.synchronize_connection(self.base.connection_epoch());
                if let Some(selected) = &mut state.selected_applet
                    && selected.application_aid == self.application_aid
                {
                    let old_login = selected.login;
                    if old_login != login {
                        tracing::debug!(
                            target: "pkcs11rs::auth",
                            component = "ccid_connector",
                            reason = "selected-applet guard updated",
                            application_aid = ?selected.application_aid,
                            ?old_login,
                            new_login = ?login,
                            "CCID selected-applet guard changed"
                        );
                    }
                    selected.login = login;
                }
                return Ok(());
            }
            self.ensure_selected_locked()?;
            let mut state = self.state.secure_channel()?;
            let selected = state.selected_applet_mut()?;
            let old_login = selected.login;
            if old_login != login {
                tracing::debug!(
                    target: "pkcs11rs::auth",
                    component = "ccid_connector",
                    reason = "selected-applet guard updated",
                    application_aid = ?selected.application_aid,
                    ?old_login,
                    new_login = ?login,
                    "CCID selected-applet guard changed"
                );
            }
            selected.login = login;
            Ok(())
        })
    }

    fn security_domain_put_scp03_key_set(
        &self,
        new_kvn: u8,
        replace_kvn: u8,
        keys: &Scp03ProvisioningKeys<'_>,
    ) -> Result<(), Error> {
        self.state.with_operation(|| {
            self.ensure_selected_locked()?;
            if !self.enabled() {
                return Err(CKR_USER_NOT_LOGGED_IN.into());
            }
            let mut state = self.state.secure_channel()?;
            let session = state
                .selected_applet_mut()?
                .session
                .as_mut()
                .ok_or(CKR_USER_NOT_LOGGED_IN)?;
            if session.static_dek()?.len()? != 16 {
                return Err(CKR_KEY_SIZE_RANGE.into());
            }
            let result = SecurityDomainClient.put_scp03_key_set(
                self.base.as_ref(),
                session,
                new_kvn,
                replace_kvn,
                keys,
            );
            if result.is_err() {
                state.clear_selection("SCP03 key update failed");
            }
            result
        })
    }

    fn security_domain_delete_scp03_key_set(
        &self,
        kvn: u8,
        delete_last: bool,
    ) -> Result<(), Error> {
        self.state.with_operation(|| {
            self.ensure_selected_locked()?;
            if !self.enabled() {
                return Err(CKR_USER_NOT_LOGGED_IN.into());
            }
            let mut state = self.state.secure_channel()?;
            let session = state
                .selected_applet_mut()?
                .session
                .as_mut()
                .ok_or(CKR_USER_NOT_LOGGED_IN)?;
            let result = SecurityDomainClient.delete_scp03_key_set(
                self.base.as_ref(),
                session,
                kvn,
                delete_last,
            );
            if result.is_err() {
                state.clear_selection("SCP03 key deletion failed");
            }
            result
        })
    }

    fn security_domain_scp11_administration(
        &self,
        operation: &Scp11Administration,
    ) -> Result<Vec<u8>, Error> {
        self.state.with_operation(|| {
            self.ensure_selected_locked()?;
            if !self.enabled() {
                return Err(CKR_USER_NOT_LOGGED_IN.into());
            }
            let mut state = self.state.secure_channel()?;
            let session = state
                .selected_applet_mut()?
                .session
                .as_mut()
                .ok_or(CKR_USER_NOT_LOGGED_IN)?;
            let prepared = SecurityDomainClient.prepare_scp11_administration(session, operation)?;
            let result = SecurityDomainClient.execute_scp11_administration(
                self.base.as_ref(),
                session,
                prepared,
            );
            if result.is_ok() {
                state.invalidate_scp11_certificates();
            } else {
                state.clear_selection("SCP11 administration failed");
            }
            result
        })
    }
}

impl std::fmt::Debug for dyn Connector + '_ {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        self.as_debug().fmt(fmt)
    }
}

#[cfg(feature = "native-hardware")]
#[derive(Clone, Debug)]
pub(crate) struct UsbConnector {
    manufacturer: String,
    product: String,
    serial: String,
    version: (u8, u8),
    state: Arc<Mutex<UsbConnectorState>>,
}

#[cfg(feature = "native-hardware")]
#[derive(Debug)]
struct UsbConnectorState {
    device: pkcs11rs_local_hardware::YubiHsmUsbDevice,
    connection_epoch: u64,
    yubihsm_version: (u8, u8, u8),
}

#[cfg(feature = "native-hardware")]
impl UsbConnector {
    pub(crate) fn open_blocking(
        candidate: pkcs11rs_local_hardware::YubiHsmUsbCandidate,
    ) -> Result<Self, Error> {
        let device = candidate.open_blocking().map_err(Error::from)?;
        Ok(Self {
            manufacturer: device.manufacturer().to_owned(),
            product: device.product().to_owned(),
            serial: device.serial().to_owned(),
            version: device.version(),
            state: Arc::new(Mutex::new(UsbConnectorState {
                device,
                connection_epoch: 0,
                yubihsm_version: (0, 0, 0),
            })),
        })
    }

    pub(crate) fn connect_blocking(&mut self) -> Result<(), Error> {
        self.state
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?
            .device
            .connect_blocking()
            .map_err(Error::from)
    }

    pub(crate) fn mark_discovery_absent(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.device.disconnect();
        }
    }

    pub(crate) fn apply_discovered(
        &self,
        candidate: pkcs11rs_local_hardware::YubiHsmUsbCandidate,
    ) -> Result<(), Error> {
        let mut state = self.state.lock().map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        if state.device.id() == candidate.id() && state.device.is_present() {
            return Ok(());
        }
        state.device.disconnect();
        let mut device = candidate.open_blocking().map_err(Error::from)?;
        device.connect_blocking().map_err(Error::from)?;
        if !self.serial.is_empty() && device.serial() != self.serial {
            return Err(CKR_DEVICE_ERROR.into());
        }
        state.device = device;
        state.connection_epoch = state.connection_epoch.wrapping_add(1);
        state.yubihsm_version = (0, 0, 0);
        Ok(())
    }

    fn refresh_blocking(&self) -> Result<(), Error> {
        let candidates =
            pkcs11rs_local_hardware::yubihsm_candidates_blocking().map_err(Error::from)?;
        let state = self.state.lock().map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        let current_id = state.device.id();
        let current_is_present = state.device.is_present();
        let mut exact_candidate = None;
        let mut serial_candidate = None;
        for candidate in candidates {
            if candidate.id() == current_id {
                exact_candidate = Some(candidate);
                break;
            }
            if !self.serial.is_empty()
                && candidate.serial_blocking().ok().flatten().as_deref()
                    == Some(self.serial.as_str())
            {
                serial_candidate = Some(candidate);
            }
        }
        if current_is_present && exact_candidate.is_some() {
            return Ok(());
        }
        let candidate = exact_candidate
            .or(serial_candidate)
            .ok_or(CKR_DEVICE_REMOVED)?;
        drop(state);
        self.apply_discovered(candidate)
    }
}

#[cfg(feature = "native-hardware")]
impl Connector for UsbConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn manufacturer(&self) -> &str {
        &self.manufacturer
    }
    fn product(&self) -> &str {
        &self.product
    }
    fn supports_virtual_piv_pqc(&self) -> bool {
        self.product.contains("Gadget")
    }
    fn name(&self) -> String {
        format!("{} {} {}", self.manufacturer(), self.product(), self.serial)
    }
    fn major(&self) -> u8 {
        self.state
            .lock()
            .map(|state| state.yubihsm_version.0)
            .unwrap_or(0)
    }
    fn minor(&self) -> u8 {
        self.state
            .lock()
            .map(|state| state.yubihsm_version.1)
            .unwrap_or(0)
    }
    fn hardware_version(&self) -> Option<(u8, u8)> {
        Some(self.version)
    }
    fn firmware_version(&self) -> Option<(u8, u8, u8)> {
        self.state
            .lock()
            .ok()
            .map(|state| state.yubihsm_version)
            .filter(|version| *version != (0, 0, 0))
    }
    fn set_yubihsm_device_info_version(&self, version: (u8, u8, u8)) -> Result<(), Error> {
        self.state
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?
            .yubihsm_version = version;
        Ok(())
    }
    fn connection_epoch(&self) -> u64 {
        self.state
            .lock()
            .map(|state| state.connection_epoch)
            .unwrap_or_default()
    }
    fn is_present(&self) -> bool {
        self.state
            .lock()
            .map(|state| state.device.is_present())
            .unwrap_or(false)
    }
    fn buffer_size(&self) -> usize {
        self.state
            .lock()
            .map(|state| state.device.buffer_size())
            .unwrap_or(YUBIHSM_MAX_MESSAGE_SIZE + 64)
    }
    fn send_owned(&self, send_buffer: Vec<u8>, timeout: Duration) -> Result<Vec<u8>, Error> {
        let operation = crate::logging::Operation::trace(tracing::trace_span!(
            target: "pkcs11rs::transport",
            "usb.send_owned",
            connector = %self.name(),
            request_bytes = send_buffer.len(),
            timeout_ms = timeout.as_millis() as u64
        ));
        let _entered = operation.enter();
        let mut state = self.state.lock().map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        match state.device.transmit_owned_blocking(send_buffer, timeout) {
            Ok(response) => Ok(response),
            Err(error) => {
                state.device.disconnect();
                Err(Error::from(error))
            }
        }
    }
    fn transmit<'a>(
        &self,
        send_buffer: &[u8],
        receive_buffer: &'a mut [u8],
        timeout: Duration,
    ) -> Result<&'a [u8], Error> {
        let operation = crate::logging::Operation::trace(tracing::trace_span!(
            target: "pkcs11rs::transport",
            "usb.transmit",
            connector = %self.name(),
            request_bytes = send_buffer.len(),
            timeout_ms = timeout.as_millis() as u64
        ));
        let _entered = operation.enter();
        let mut state = self.state.lock().map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        match state
            .device
            .transmit_blocking(send_buffer, receive_buffer, timeout)
        {
            Ok(response) => Ok(response),
            Err(error) => {
                state.device.disconnect();
                Err(Error::from(error))
            }
        }
    }
    fn refresh(&self) -> Result<(), Error> {
        self.refresh_blocking()
    }
}

#[cfg(all(test, feature = "native-hardware"))]
pub(crate) fn ensure_complete_write(actual: usize, expected: usize) -> Result<(), Error> {
    pkcs11rs_local_hardware::ensure_complete_write(actual, expected).map_err(Error::from)
}

#[cfg(all(test, feature = "native-hardware"))]
pub(crate) fn needs_zero_length_packet(length: usize, packet_size: usize) -> bool {
    pkcs11rs_local_hardware::needs_zero_length_packet(length, packet_size)
}

#[cfg(all(test, feature = "native-hardware"))]
pub(crate) fn usb_bcd_version(raw: u16) -> (u8, u8) {
    pkcs11rs_local_hardware::usb_bcd_version(raw)
}

#[cfg(feature = "native-hardware")]
pub(crate) struct PcscConnector {
    pub(crate) reader: std::ffi::CString,
    context: pcsc::Context,
    pub(crate) state: Arc<PcscReaderState>,
    worker: Arc<OnceLock<Result<PcscWorker, CK_RV>>>,
}

#[cfg(feature = "native-hardware")]
enum PcscWorkerRequest {
    BeginOperation {
        reply: mpsc::SyncSender<Result<(), CK_RV>>,
    },
    EndOperation {
        reply: mpsc::SyncSender<Result<(), pcsc::Error>>,
    },
    Refresh {
        reply: mpsc::SyncSender<Result<PcscRefresh, pcsc::Error>>,
    },
    Transmit {
        command: Vec<u8>,
        reply: mpsc::SyncSender<Result<Vec<u8>, pcsc::Error>>,
    },
}

#[cfg(feature = "native-hardware")]
struct PcscWorker {
    requests: mpsc::Sender<PcscWorkerRequest>,
}

#[cfg(feature = "native-hardware")]
#[derive(Clone, Copy)]
struct PcscRefresh {
    apdu_capabilities: ApduCapabilities,
    connection_epoch: u64,
}

#[cfg(feature = "native-hardware")]
struct PcscLifecycle {
    reader: std::ffi::CString,
    context: pcsc::Context,
    worker: Arc<OnceLock<Result<PcscWorker, CK_RV>>>,
    reader_state: Weak<PcscReaderState>,
}

#[cfg(feature = "native-hardware")]
impl std::fmt::Debug for PcscLifecycle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PcscLifecycle")
            .field("reader", &self.reader)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "native-hardware")]
impl PcscLifecycle {
    fn worker(&self) -> Result<&PcscWorker, Error> {
        self.worker
            .get_or_init(|| PcscWorker::spawn(self.reader.clone(), self.context.clone()))
            .as_ref()
            .map_err(|error| Error::from(*error))
    }
}

#[cfg(feature = "native-hardware")]
impl DeviceOperationLifecycle for PcscLifecycle {
    fn enter(&self, kind: crate::device::DeviceOperationKind, _message: &str) -> Result<(), Error> {
        if kind == crate::device::DeviceOperationKind::Hid {
            return Ok(());
        }
        self.reader_state.upgrade().ok_or(CKR_DEVICE_ERROR)?;
        self.worker().and_then(PcscWorker::begin_operation)
    }

    fn exit(&self, kind: crate::device::DeviceOperationKind) {
        if kind == crate::device::DeviceOperationKind::Hid {
            return;
        }
        if let Ok(worker) = self.worker()
            && let Err(error) = worker.end_operation()
        {
            tracing::debug!(
                target: "pkcs11rs::transport",
                reader = %self.reader.to_string_lossy(),
                ?error,
                "failed to end PC/SC device operation"
            );
        }
    }
}

#[cfg(feature = "native-hardware")]
impl std::fmt::Debug for PcscConnector {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        fmt.debug_struct("PcscConnector")
            .field("reader", &self.reader)
            .field(
                "present",
                &self.state.transport.lock().ok().map(|state| state.present),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "native-hardware")]
fn pcsc_reader_supports_virtual_piv_pqc(reader: &std::ffi::CStr) -> bool {
    reader.to_string_lossy().contains("YubiKey Gadget")
}

#[cfg(all(test, feature = "native-hardware"))]
#[test]
fn pcsc_virtual_piv_extensions_are_limited_to_gadget_readers() {
    assert!(pcsc_reader_supports_virtual_piv_pqc(
        c"Yubico YubiKey Gadget FIDO+CCID"
    ));
    assert!(!pcsc_reader_supports_virtual_piv_pqc(
        c"Yubico YubiKey OTP+FIDO+CCID"
    ));
    assert!(!pcsc_reader_supports_virtual_piv_pqc(
        c"Generic smart card reader"
    ));
}

#[cfg(feature = "native-hardware")]
impl Connector for PcscConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn device_context(&self) -> Option<Arc<DeviceContext>> {
        Some(self.state.device.clone())
    }
    fn name(&self) -> String {
        self.reader.to_string_lossy().to_string()
    }
    fn manufacturer(&self) -> &str {
        "Yubico"
    }
    fn product(&self) -> &str {
        "YubiKey"
    }
    fn supports_virtual_piv_pqc(&self) -> bool {
        pcsc_reader_supports_virtual_piv_pqc(&self.reader)
    }
    fn major(&self) -> u8 {
        self.firmware_version()
            .map(|(major, _, _)| major)
            .unwrap_or(0)
    }
    fn minor(&self) -> u8 {
        self.firmware_version()
            .map(|(_, minor, patch)| minor.saturating_mul(10).saturating_add(patch))
            .unwrap_or(0)
    }
    fn firmware_version(&self) -> Option<(u8, u8, u8)> {
        self.state
            .device
            .identity(self.connection_epoch())
            .firmware_version
    }
    fn connection_epoch(&self) -> u64 {
        self.state
            .transport
            .lock()
            .map(|state| state.connection_epoch)
            .unwrap_or(0)
    }
    fn is_present(&self) -> bool {
        self.state.transport.lock().is_ok_and(|state| state.present)
    }
    fn buffer_size(&self) -> usize {
        pcsc::MAX_BUFFER_SIZE_EXTENDED
    }
    fn apdu_capabilities(&self) -> ApduCapabilities {
        self.state
            .transport
            .lock()
            .map(|state| state.apdu_capabilities)
            .unwrap_or(ApduCapabilities::SHORT_ONLY)
    }
    fn begin_transport_operation(&self, _message: &str) -> Result<(), Error> {
        self.worker()?.begin_operation()
    }
    fn end_transport_operation(&self) {
        if let Ok(worker) = self.worker()
            && let Err(error) = worker.end_operation()
        {
            tracing::debug!(
                target: "pkcs11rs::transport",
                reader = %self.reader.to_string_lossy(),
                ?error,
                "failed to end PC/SC transport operation"
            );
        }
    }
    fn transmit<'a>(
        &self,
        send_buffer: &[u8],
        receive_buffer: &'a mut [u8],
        _timeout: Duration,
    ) -> Result<&'a [u8], Error> {
        let operation = crate::logging::Operation::trace(tracing::trace_span!(
            target: "pkcs11rs::transport",
            "pcsc.transmit",
            connector = %self.name(),
            request_bytes = send_buffer.len()
        ));
        let _entered = operation.enter();
        let received = self.worker()?.transmit(send_buffer)?;
        if received.len() > receive_buffer.len() {
            return Err(CKR_DEVICE_MEMORY.into());
        }
        receive_buffer[..received.len()].copy_from_slice(&received);
        log!(
            2,
            "pcsc.transmit({} bytes) -> {} bytes",
            send_buffer.len(),
            received.len()
        );
        Ok(&receive_buffer[..received.len()])
    }
    fn refresh(&self) -> Result<(), Error> {
        let refreshed = self.worker()?.refresh();
        let mut state = self
            .state
            .transport
            .lock()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        match refreshed {
            Ok(refreshed) => {
                state.present = true;
                state.apdu_capabilities = refreshed.apdu_capabilities;
                state.connection_epoch = refreshed.connection_epoch;
                Ok(())
            }
            Err(error) => {
                state.present = false;
                Err(error)
            }
        }
    }
}

#[cfg(feature = "native-hardware")]
fn detect_pcsc_apdu_capabilities(card: &pcsc::Card) -> ApduCapabilities {
    let Ok(status) = card.status2_owned() else {
        return ApduCapabilities::SHORT_ONLY;
    };
    let max_input = card
        .get_attribute_owned(pcsc::Attribute::Maxinput)
        .ok()
        .and_then(|encoded| pcsc_dword(&encoded))
        .filter(|length| *length != 0)
        .map(|length| length as usize);
    let max_data = pcsc_max_apdu_data(card);
    pcsc_apdu_capabilities(
        crate::iso7816::atr_apdu_capabilities(status.atr()),
        status.protocol2() == Some(pcsc::Protocol::T1),
        pcsc_transport_is_nfc(card, status.atr()),
        max_input,
        max_data,
    )
}

#[cfg(any(test, feature = "native-hardware"))]
fn pcsc_apdu_capabilities(
    card: Option<ApduCapabilities>,
    t1: bool,
    nfc: bool,
    max_input: Option<usize>,
    max_data: Option<u32>,
) -> ApduCapabilities {
    let card = card.unwrap_or(ApduCapabilities::SHORT_ONLY);
    let extended = card.extended
        && t1
        && !nfc
        && max_input.is_none_or(|length| length > 261)
        && max_data != Some(0);
    let mut limits = if extended {
        ApduCapabilities::EXTENDED
    } else {
        ApduCapabilities::SHORT_ONLY
    };
    limits.command_chaining = card.command_chaining;
    if let Some(length) = max_input {
        limits.max_command_bytes = limits.max_command_bytes.min(length);
    }
    if let Some(length) = max_data.filter(|length| (257..=65536).contains(length)) {
        limits.max_command_data = limits.max_command_data.min(length as usize);
        limits.max_response_data = limits.max_response_data.min(length);
    }
    limits
}

// PC/SC Part 10: feature control codes are big-endian, property integers
// are little-endian. Neither uses the native-endian attribute DWORD codec.
#[cfg(feature = "native-hardware")]
fn pcsc_max_apdu_data(card: &pcsc::Card) -> Option<u32> {
    let mut buffer = [0; 4096];
    let features = card.control(pcsc::ctl_code(3400), &[], &mut buffer).ok()?;
    let code = pcsc_tlv_value(features, 0x12)?.try_into().ok()?;
    // PC/SC DWORD is 32 bits on macOS/Windows and native unsigned long on Linux.
    let properties = card
        .control(u32::from_be_bytes(code) as _, &[], &mut buffer)
        .ok()?;
    pcsc_max_apdu_data_property(properties)
}

#[cfg(any(test, feature = "native-hardware"))]
fn pcsc_max_apdu_data_property(properties: &[u8]) -> Option<u32> {
    let encoded = pcsc_tlv_value(properties, 0x0a)?.try_into().ok()?;
    let length = u32::from_le_bytes(encoded);
    (length == 0 || (257..=65536).contains(&length)).then_some(length)
}

#[cfg(any(test, feature = "native-hardware"))]
fn pcsc_tlv_value(mut encoded: &[u8], wanted: u8) -> Option<&[u8]> {
    let mut result = None;
    while !encoded.is_empty() {
        let tag = *encoded.first()?;
        let length = usize::from(*encoded.get(1)?);
        let value = encoded.get(2..2 + length)?;
        if tag == wanted && result.replace(value).is_some() {
            return None;
        }
        encoded = &encoded[2 + length..];
    }
    result
}

const PCSC_CHANNEL_TYPE_NFC: u16 = 0x0100;
const PCSC_READER_CONTACTLESS: u32 = 0x0000_0008;
const PCSC_ICC_TYPE_14443_A: u8 = 5;
const PCSC_ICC_TYPE_14443_B: u8 = 6;
const PCSC_ICC_TYPE_15693: u8 = 7;

#[cfg(feature = "native-hardware")]
fn pcsc_transport_is_nfc(card: &pcsc::Card, atr: &[u8]) -> bool {
    let channel_is_nfc = card
        .get_attribute_owned(pcsc::Attribute::ChannelId)
        .ok()
        .is_some_and(|encoded| pcsc_channel_is_nfc(&encoded));
    let reader_is_contactless = card
        .get_attribute_owned(pcsc::Attribute::Characteristics)
        .ok()
        .is_some_and(|encoded| pcsc_reader_is_contactless(&encoded));
    let icc_is_contactless = card
        .get_attribute_owned(pcsc::Attribute::IccTypePerAtr)
        .ok()
        .is_some_and(|encoded| pcsc_icc_is_contactless(&encoded));

    channel_is_nfc || reader_is_contactless || icc_is_contactless || yubikey_atr_is_nfc(atr)
}

fn pcsc_dword(encoded: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = encoded.try_into().ok()?;
    Some(u32::from_ne_bytes(bytes))
}

fn pcsc_channel_is_nfc(encoded: &[u8]) -> bool {
    pcsc_dword(encoded).is_some_and(|channel| (channel >> 16) as u16 == PCSC_CHANNEL_TYPE_NFC)
}

fn pcsc_reader_is_contactless(encoded: &[u8]) -> bool {
    pcsc_dword(encoded)
        .is_some_and(|characteristics| characteristics & PCSC_READER_CONTACTLESS != 0)
}

fn pcsc_icc_is_contactless(encoded: &[u8]) -> bool {
    encoded.first().is_some_and(|icc_type| {
        matches!(
            *icc_type,
            PCSC_ICC_TYPE_14443_A | PCSC_ICC_TYPE_14443_B | PCSC_ICC_TYPE_15693
        )
    })
}

fn yubikey_atr_is_nfc(atr: &[u8]) -> bool {
    atr.get(1).is_some_and(|t0| t0 & 0xf0 != 0xf0)
}

#[cfg(feature = "native-hardware")]
impl PcscConnector {
    pub(crate) fn new(reader: std::ffi::CString, context: pcsc::Context) -> Self {
        let worker = Arc::new(OnceLock::new());
        let state = Arc::new_cyclic(|reader_state| {
            let lifecycle = Arc::new(PcscLifecycle {
                reader: reader.clone(),
                context: context.clone(),
                worker: worker.clone(),
                reader_state: reader_state.clone(),
            });
            let device = Arc::new(DeviceContext::with_lifecycle(
                DeviceIdentity::unknown("Yubico", reader.to_string_lossy()),
                lifecycle,
            ));
            PcscReaderState::new(device)
        });
        Self {
            reader,
            context,
            state,
            worker,
        }
    }

    pub(crate) fn reader_state(&self) -> Arc<PcscReaderState> {
        self.state.clone()
    }

    fn worker(&self) -> Result<&PcscWorker, Error> {
        self.worker
            .get_or_init(|| PcscWorker::spawn(self.reader.clone(), self.context.clone()))
            .as_ref()
            .map_err(|error| Error::from(*error))
    }
}

#[cfg(feature = "native-hardware")]
impl PcscWorker {
    fn spawn(reader: std::ffi::CString, context: pcsc::Context) -> Result<Self, CK_RV> {
        let (requests, receiver) = mpsc::channel();
        std::thread::Builder::new()
            .name("pkcs11rs-pcsc".to_owned())
            .spawn(move || run_pcsc_worker(reader, context, receiver))
            .map_err(|_| CKR_HOST_MEMORY as CK_RV)?;
        Ok(Self { requests })
    }

    fn begin_operation(&self) -> Result<(), Error> {
        let (reply, receiver) = mpsc::sync_channel(1);
        self.requests
            .send(PcscWorkerRequest::BeginOperation { reply })
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        receiver
            .recv()
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .map_err(Error::from)
    }

    fn end_operation(&self) -> Result<(), Error> {
        let (reply, receiver) = mpsc::sync_channel(1);
        self.requests
            .send(PcscWorkerRequest::EndOperation { reply })
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        receiver
            .recv()
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .map_err(Error::from)
    }

    fn refresh(&self) -> Result<PcscRefresh, Error> {
        let (reply, receiver) = mpsc::sync_channel(1);
        self.requests
            .send(PcscWorkerRequest::Refresh { reply })
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        receiver
            .recv()
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .map_err(Error::from)
    }

    fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, Error> {
        let (reply, receiver) = mpsc::sync_channel(1);
        self.requests
            .send(PcscWorkerRequest::Transmit {
                command: command.to_vec(),
                reply,
            })
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        receiver
            .recv()
            .map_err(|_| Error::from(CKR_DEVICE_ERROR))?
            .map_err(Error::from)
    }
}

#[cfg(feature = "native-hardware")]
struct PcscCard {
    card: pcsc::Card,
    capabilities: ApduCapabilities,
    t0: bool,
}

#[cfg(feature = "native-hardware")]
fn run_pcsc_worker(
    reader: std::ffi::CString,
    context: pcsc::Context,
    receiver: mpsc::Receiver<PcscWorkerRequest>,
) {
    let mut card = None;
    let mut connection_epoch = 0u64;
    let mut operation_active = false;

    while let Ok(request) = receiver.recv() {
        match request {
            PcscWorkerRequest::BeginOperation { reply } => {
                let result = if operation_active {
                    Err(CKR_OPERATION_ACTIVE as CK_RV)
                } else {
                    operation_active = true;
                    Ok(())
                };
                let _ = reply.try_send(result);
            }
            PcscWorkerRequest::EndOperation { reply } => {
                operation_active = false;
                let _ = reply.try_send(Ok(()));
            }
            PcscWorkerRequest::Refresh { reply } => {
                let result = refresh_pcsc_card(&mut card, &context, &reader, &mut connection_epoch);
                let _ = reply.try_send(result);
            }
            PcscWorkerRequest::Transmit { command, reply } => {
                let Some(current) = card.as_mut() else {
                    let _ = reply.try_send(Err(pcsc::Error::NoSmartcard));
                    continue;
                };
                let _ = reply.try_send(transmit_pcsc(&current.card, &command, current.t0));
            }
        }
    }
}

#[cfg(feature = "native-hardware")]
fn refresh_pcsc_card(
    card: &mut Option<PcscCard>,
    context: &pcsc::Context,
    reader: &std::ffi::CStr,
    connection_epoch: &mut u64,
) -> Result<PcscRefresh, pcsc::Error> {
    if let Some(current) = card.as_ref()
        && current.card.status2_owned().is_ok()
    {
        return Ok(PcscRefresh {
            apdu_capabilities: current.capabilities,
            connection_epoch: *connection_epoch,
        });
    }

    *card = None;
    let connected = context.connect(
        reader,
        pcsc::ShareMode::Exclusive,
        pcsc::Protocols::T0 | pcsc::Protocols::T1,
    )?;
    *connection_epoch = connection_epoch.wrapping_add(1);
    let refreshed = PcscRefresh {
        apdu_capabilities: detect_pcsc_apdu_capabilities(&connected),
        connection_epoch: *connection_epoch,
    };
    let t0 = connected.status2_owned()?.protocol2() == Some(pcsc::Protocol::T0);
    *card = Some(PcscCard {
        card: connected,
        capabilities: refreshed.apdu_capabilities,
        t0,
    });
    Ok(refreshed)
}

#[cfg(feature = "native-hardware")]
fn transmit_pcsc(card: &pcsc::Card, command: &[u8], t0: bool) -> Result<Vec<u8>, pcsc::Error> {
    let command = if t0 {
        pcsc_t0_command(command).ok_or(pcsc::Error::InvalidValue)?
    } else {
        command
    };
    let mut response = vec![0u8; pcsc::MAX_BUFFER_SIZE_EXTENDED];
    let received = card.transmit(command, &mut response)?;
    let length = received.len();
    response.truncate(length);
    Ok(response)
}

// Native PC/SC T=0 transmits a case 4 command as case 3. Response retrieval
// remains above this boundary; removing Le cannot change an SCP command MAC.
#[cfg(any(test, feature = "native-hardware"))]
fn pcsc_t0_command(encoded: &[u8]) -> Option<&[u8]> {
    let command = yubikey_apdu::CommandApdu::decode(encoded).ok()?;
    if command.extended {
        return None;
    }
    Some(if !command.data.is_empty() && command.le.is_some() {
        &encoded[..encoded.len() - 1]
    } else {
        encoded
    })
}

const YUBIHSM_MAX_MESSAGE_SIZE: usize = 8192;
const YUBIHSM_CONNECTOR_BUFFER_SIZE: usize = YUBIHSM_MAX_MESSAGE_SIZE;
const YUBIHSM_CONNECTOR_DISCOVERY_LIMIT: u64 = 64 * 1024;
const YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Eq, PartialEq)]
struct YubiHsmConnectorStatus {
    serial: String,
    connection_generation: u64,
}

#[derive(Clone, Debug, serde::Deserialize)]
struct HttpConnectorDevice {
    serial: String,
    status: String,
    transport: HttpConnectorTransport,
}

#[derive(Clone, Debug, serde::Deserialize)]
struct HttpConnectorTransport {
    connection_generation: u64,
}

#[derive(Debug, serde::Deserialize)]
struct HttpConnectorDeviceList {
    devices: Vec<HttpConnectorDevice>,
}

impl HttpConnectorDevice {
    fn identity(&self) -> Result<YubiHsmConnectorStatus, Error> {
        if self.serial.is_empty() || self.status != "claimed" {
            return Err(CKR_DEVICE_REMOVED.into());
        }
        Ok(YubiHsmConnectorStatus {
            serial: self.serial.clone(),
            connection_generation: self.transport.connection_generation,
        })
    }
}

fn encode_http_path_segment(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    encoded
}

#[derive(Clone, Default)]
pub(crate) struct HttpConnectorTlsConfig {
    client_cert: Option<ureq::tls::ClientCert>,
    custom_roots: Option<ureq::tls::RootCerts>,
}

impl std::fmt::Debug for HttpConnectorTlsConfig {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("HttpConnectorTlsConfig")
            .field("client_certificate_configured", &self.client_cert.is_some())
            .field("custom_ca_bundle_configured", &self.custom_roots.is_some())
            .finish()
    }
}

impl HttpConnectorTlsConfig {
    pub(crate) fn from_client_identity(
        certificate_bundle: &[u8],
        private_key_der: &[u8],
    ) -> Result<Self, Error> {
        use der::{Decode, Encode};

        let certificates = http_certificate_bundle(certificate_bundle)?;
        let private_key = pkcs8::PrivateKeyInfoRef::from_der(private_key_der)
            .and_then(|private_key| private_key.to_der())
            .map_err(|_| Error::from(CKR_ARGUMENTS_BAD))?;
        if private_key != private_key_der {
            return Err(CKR_ARGUMENTS_BAD.into());
        }
        let private_key = http_pkcs8_private_key(&private_key)?;
        validate_http_client_identity(&certificates, &private_key)?;
        Ok(Self {
            client_cert: Some(ureq::tls::ClientCert::new_with_certs(
                &certificates,
                private_key,
            )),
            custom_roots: None,
        })
    }

    pub(crate) fn with_ca_bundle(mut self, certificate_bundle: &[u8]) -> Result<Self, Error> {
        let certificates = http_certificate_bundle(certificate_bundle)?;
        let mut roots = rustls::RootCertStore::empty();
        for certificate in &certificates {
            roots
                .add(rustls_pki_types::CertificateDer::from(certificate.der()))
                .map_err(|_| Error::from(CKR_ARGUMENTS_BAD))?;
        }
        self.custom_roots = Some(ureq::tls::RootCerts::new_with_certs(&certificates));
        Ok(self)
    }

    pub(crate) fn is_configured(&self) -> bool {
        self.client_cert.is_some() || self.custom_roots.is_some()
    }

    fn has_client_identity(&self) -> bool {
        self.client_cert.is_some()
    }

    fn for_url(&self, url: &str) -> Option<ureq::tls::TlsConfig> {
        let scheme = url.get(..8)?;
        if !scheme.eq_ignore_ascii_case("https://") {
            return None;
        }
        let mut builder = ureq::tls::TlsConfig::builder()
            .client_cert(self.client_cert.clone())
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()));
        if let Some(custom_roots) = &self.custom_roots {
            builder = builder.root_certs(custom_roots.clone());
        }
        Some(builder.build())
    }
}

fn http_certificate_bundle(encoded: &[u8]) -> Result<Vec<ureq::tls::Certificate<'static>>, Error> {
    crate::certificate_chain::decode_bundle(encoded).map(|certificates| {
        certificates
            .iter()
            .map(|certificate| ureq::tls::Certificate::from_der(certificate).to_owned())
            .collect()
    })
}

// ureq 3.3 does not re-export the KeyKind argument required by PrivateKey::from_der.
// Keep its PEM-only adapter internal; configured and persisted keys remain PKCS#8 DER.
fn http_pkcs8_private_key(encoded: &[u8]) -> Result<ureq::tls::PrivateKey<'static>, Error> {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let base64 = Zeroizing::new(STANDARD.encode(encoded));
    let mut armored = Zeroizing::new(b"-----BEGIN PRIVATE KEY-----\n".to_vec());
    for line in base64.as_bytes().chunks(64) {
        armored.extend_from_slice(line);
        armored.push(b'\n');
    }
    armored.extend_from_slice(b"-----END PRIVATE KEY-----\n");
    ureq::tls::PrivateKey::from_pem(&armored).map_err(|_| CKR_ARGUMENTS_BAD.into())
}

fn validate_http_client_identity(
    certificates: &[ureq::tls::Certificate<'static>],
    private_key: &ureq::tls::PrivateKey<'static>,
) -> Result<(), Error> {
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    let certificates = certificates
        .iter()
        .map(|certificate| CertificateDer::from(certificate.der().to_vec()))
        .collect();
    let private_key = PrivateKeyDer::try_from(private_key.der().to_vec())
        .map_err(|_| Error::from(CKR_ARGUMENTS_BAD))?;
    rustls::sign::CertifiedKey::from_der(
        certificates,
        private_key,
        &rustls::crypto::ring::default_provider(),
    )
    .map(|_| ())
    .map_err(|_| CKR_ARGUMENTS_BAD.into())
}

#[derive(Debug)]
struct HttpConnectorEndpointState {
    connection_epoch: std::sync::atomic::AtomicU64,
    agent: std::sync::RwLock<Option<ureq::Agent>>,
}

#[derive(Clone, Debug)]
pub(crate) struct HttpConnectorEndpoint {
    url: String,
    state: Arc<HttpConnectorEndpointState>,
}

#[derive(Debug)]
struct HttpConnectorState {
    connection_epoch: std::sync::atomic::AtomicU64,
    current: std::sync::RwLock<HttpConnectorDeviceState>,
}

#[derive(Debug)]
struct HttpConnectorDeviceState {
    connection_generation: u64,
    yubihsm_version: (u8, u8, u8),
    present: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct HttpConnector {
    endpoint: HttpConnectorEndpoint,
    serial: String,
    serial_path: String,
    state: Arc<HttpConnectorState>,
}

impl HttpConnectorEndpoint {
    pub(crate) fn new(url: String) -> Result<Self, Error> {
        let url = url.trim_end_matches('/').to_owned();
        if url.is_empty() {
            return Err(CKR_ARGUMENTS_BAD.into());
        }
        Ok(Self {
            url,
            state: Arc::new(HttpConnectorEndpointState {
                connection_epoch: std::sync::atomic::AtomicU64::new(0),
                agent: std::sync::RwLock::new(None),
            }),
        })
    }

    fn install_agent(&self, agent: ureq::Agent) -> Result<(), Error> {
        *self
            .state
            .agent
            .write()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))? = Some(agent);
        Ok(())
    }

    pub(crate) fn mark_disconnected(&self) {
        if let Ok(mut current) = self.state.agent.write()
            && current.take().is_some()
        {
            self.state
                .connection_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn request_agent(&self) -> Result<ureq::Agent, Error> {
        self.current_agent()?.ok_or(CKR_DEVICE_REMOVED.into())
    }

    fn current_agent(&self) -> Result<Option<ureq::Agent>, Error> {
        Ok(self
            .state
            .agent
            .read()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?
            .clone())
    }

    fn is_connected(&self) -> bool {
        self.state.agent.read().is_ok_and(|agent| agent.is_some())
    }

    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    fn shares_state_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }
}

impl Connector for HttpConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn manufacturer(&self) -> &str {
        "Yubico"
    }
    fn product(&self) -> &str {
        "YubiHSM Connector"
    }
    fn major(&self) -> u8 {
        self.state
            .current
            .read()
            .ok()
            .map(|current| current.yubihsm_version.0)
            .unwrap_or(0)
    }
    fn minor(&self) -> u8 {
        self.state
            .current
            .read()
            .ok()
            .map(|current| current.yubihsm_version.1)
            .unwrap_or(0)
    }
    fn firmware_version(&self) -> Option<(u8, u8, u8)> {
        self.state
            .current
            .read()
            .ok()
            .map(|current| current.yubihsm_version)
            .filter(|version| *version != (0, 0, 0))
    }
    fn set_yubihsm_device_info_version(&self, version: (u8, u8, u8)) -> Result<(), Error> {
        self.state
            .current
            .write()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?
            .yubihsm_version = version;
        Ok(())
    }
    fn connection_epoch(&self) -> u64 {
        self.endpoint
            .state
            .connection_epoch
            .load(std::sync::atomic::Ordering::SeqCst)
            .wrapping_add(
                self.state
                    .connection_epoch
                    .load(std::sync::atomic::Ordering::SeqCst),
            )
    }
    fn is_present(&self) -> bool {
        self.endpoint.is_connected()
            && self
                .state
                .current
                .read()
                .is_ok_and(|current| current.present)
    }
    fn name(&self) -> String {
        format!("YubiHSM Connector {} #{}", self.endpoint.url, self.serial)
    }
    fn buffer_size(&self) -> usize {
        YUBIHSM_CONNECTOR_BUFFER_SIZE
    }
    fn send(&self, send_buffer: &[u8], _timeout: Duration) -> Result<Vec<u8>, Error> {
        let operation = crate::logging::Operation::trace(tracing::trace_span!(
            target: "pkcs11rs::transport",
            "http.command",
            endpoint = %self.endpoint.url,
            serial = %self.serial,
            request_bytes = send_buffer.len()
        ));
        let _entered = operation.enter();
        let response = self.begin_http_command(send_buffer)?;
        self.finish_http_command(response, send_buffer.len())
    }
    fn send_owned(&self, send_buffer: Vec<u8>, _timeout: Duration) -> Result<Vec<u8>, Error> {
        let operation = crate::logging::Operation::trace(tracing::trace_span!(
            target: "pkcs11rs::transport",
            "http.command",
            endpoint = %self.endpoint.url,
            serial = %self.serial,
            request_bytes = send_buffer.len()
        ));
        let _entered = operation.enter();
        let request_bytes = send_buffer.len();
        let response = self.begin_http_command(&send_buffer)?;
        drop(send_buffer);
        self.finish_http_command(response, request_bytes)
    }
    fn transmit<'a>(
        &self,
        send_buffer: &[u8],
        receive_buffer: &'a mut [u8],
        timeout: Duration,
    ) -> Result<&'a [u8], Error> {
        let received = self.send(send_buffer, timeout)?;
        if received.len() > receive_buffer.len() {
            return Err(CKR_DEVICE_MEMORY.into());
        }
        receive_buffer[..received.len()].copy_from_slice(&received);
        Ok(&receive_buffer[..received.len()])
    }
    fn refresh(&self) -> Result<(), Error> {
        match self.status() {
            Ok(status) => self.apply_status(status),
            Err(error) => {
                self.mark_disconnected();
                Err(error)
            }
        }
    }
}

impl HttpConnector {
    fn begin_http_command(
        &self,
        send_buffer: &[u8],
    ) -> Result<ureq::http::Response<ureq::Body>, Error> {
        let agent = self.request_agent()?;
        let response = agent
            .post(format!(
                "{}/v1/devices/{}/commands",
                self.endpoint.url, self.serial_path
            ))
            .content_type("application/octet-stream")
            .config()
            // Once the connector has received the command, its USB transport
            // owns the command lifetime. ureq carries the send-request and
            // send-body deadlines forward while awaiting response headers, so
            // all post-connect stage deadlines must be cleared. Otherwise a
            // long HSM operation can lose the response required to advance the
            // SCP transcript even though its request body was sent promptly.
            .timeout_send_request(None)
            .timeout_send_body(None)
            .timeout_recv_response(None)
            .timeout_recv_body(None)
            .build()
            .send(send_buffer);
        match response {
            Ok(response) => Ok(response),
            Err(error) => {
                self.mark_disconnected();
                Err(error.into())
            }
        }
    }

    fn finish_http_command(
        &self,
        mut response: ureq::http::Response<ureq::Body>,
        request_bytes: usize,
    ) -> Result<Vec<u8>, Error> {
        let received = response
            .body_mut()
            .with_config()
            .limit((YUBIHSM_CONNECTOR_BUFFER_SIZE + 1) as u64)
            .read_to_vec();
        let received = match received {
            Ok(received) => received,
            Err(ureq::Error::BodyExceedsLimit(_)) => {
                return Err(CKR_DEVICE_MEMORY.into());
            }
            Err(error) => {
                self.mark_disconnected();
                return Err(error.into());
            }
        };
        if received.len() > YUBIHSM_CONNECTOR_BUFFER_SIZE {
            return Err(CKR_DEVICE_MEMORY.into());
        }
        log!(
            2,
            "http.post({} bytes) -> {} bytes",
            request_bytes,
            received.len()
        );
        Ok(received)
    }

    fn mark_disconnected(&self) {
        self.endpoint.mark_disconnected();
    }

    fn request_agent(&self) -> Result<ureq::Agent, Error> {
        let present = self
            .state
            .current
            .read()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?
            .present;
        if !present {
            return Err(CKR_DEVICE_REMOVED.into());
        }
        self.endpoint.request_agent()
    }

    pub(crate) fn endpoint_identity(&self) -> Result<(String, String), Error> {
        Ok((self.endpoint.url.clone(), self.serial.clone()))
    }

    #[cfg(test)]
    pub(crate) fn shares_endpoint_with(&self, other: &Self) -> bool {
        self.endpoint.shares_state_with(&other.endpoint)
    }

    pub(crate) fn apply_discovered(&self, discovered: &Self) -> Result<(), Error> {
        let (url, serial) = self.endpoint_identity()?;
        let (discovered_url, discovered_serial) = discovered.endpoint_identity()?;
        if url != discovered_url || serial != discovered_serial {
            return Err(CKR_DEVICE_ERROR.into());
        }
        if !self.endpoint.shares_state_with(&discovered.endpoint) {
            return Err(CKR_DEVICE_ERROR.into());
        }
        let discovered_current = discovered
            .state
            .current
            .read()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        if !discovered_current.present || !discovered.endpoint.is_connected() {
            return Err(CKR_DEVICE_REMOVED.into());
        }
        let connection_generation = discovered_current.connection_generation;
        drop(discovered_current);
        let mut current = self
            .state
            .current
            .write()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        let generation_changed = current.connection_generation != connection_generation;
        current.present = true;
        if generation_changed {
            current.connection_generation = connection_generation;
            current.yubihsm_version = (0, 0, 0);
        }
        drop(current);
        if generation_changed {
            self.state
                .connection_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }

    fn apply_status(&self, status: YubiHsmConnectorStatus) -> Result<(), Error> {
        if status.serial != self.serial {
            return Err(CKR_DEVICE_ERROR.into());
        }
        let mut current = self
            .state
            .current
            .write()
            .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
        if current.connection_generation != status.connection_generation {
            current.connection_generation = status.connection_generation;
            current.yubihsm_version = (0, 0, 0);
            self.state
                .connection_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }

    pub(crate) fn mark_discovery_absent(&self) {
        if let Ok(mut current) = self.state.current.write()
            && current.present
        {
            current.present = false;
            self.state
                .connection_epoch
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    pub(crate) fn new(url: String, serial: &str) -> Result<Self, Error> {
        let endpoint = HttpConnectorEndpoint::new(url)?;
        endpoint.install_agent(Self::agent(
            &endpoint.url,
            &HttpConnectorTlsConfig::default(),
        ))?;
        Self::new_with_endpoint(
            endpoint,
            YubiHsmConnectorStatus {
                serial: serial.to_owned(),
                connection_generation: 1,
            },
            false,
        )
    }

    fn agent(url: &str, tls: &HttpConnectorTlsConfig) -> ureq::Agent {
        let url_tls = tls.for_url(url);
        let config = ureq::Agent::config_builder()
            .user_agent(concat!("pkcs11rs/", env!("CARGO_PKG_VERSION")))
            .timeout_resolve(Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT))
            .timeout_connect(Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT))
            .timeout_send_request(Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT))
            .timeout_send_body(Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT))
            .timeout_recv_response(Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT))
            .timeout_recv_body(Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT))
            .tls_config(url_tls.clone().unwrap_or_default())
            .https_only(tls.is_configured() && url_tls.is_some())
            .max_redirects(if tls.has_client_identity() { 0 } else { 10 })
            .build();
        ureq::Agent::new_with_config(config)
    }

    fn new_with_endpoint(
        endpoint: HttpConnectorEndpoint,
        identity: YubiHsmConnectorStatus,
        present: bool,
    ) -> Result<Self, Error> {
        if identity.serial.is_empty() {
            return Err(CKR_ARGUMENTS_BAD.into());
        }
        let serial_path = encode_http_path_segment(&identity.serial);
        Ok(Self {
            endpoint,
            serial: identity.serial,
            serial_path,
            state: Arc::new(HttpConnectorState {
                connection_epoch: std::sync::atomic::AtomicU64::new(0),
                current: std::sync::RwLock::new(HttpConnectorDeviceState {
                    connection_generation: identity.connection_generation,
                    yubihsm_version: (0, 0, 0),
                    present,
                }),
            }),
        })
    }

    #[cfg(test)]
    fn new_with_agent(
        url: String,
        identity: YubiHsmConnectorStatus,
        agent: ureq::Agent,
    ) -> Result<Self, Error> {
        let endpoint = HttpConnectorEndpoint::new(url)?;
        endpoint.install_agent(agent)?;
        Self::new_with_endpoint(endpoint, identity, true)
    }

    #[cfg(test)]
    fn new_with_tls(
        url: String,
        identity: YubiHsmConnectorStatus,
        tls: &HttpConnectorTlsConfig,
    ) -> Result<Self, Error> {
        let endpoint = HttpConnectorEndpoint::new(url)?;
        endpoint.install_agent(Self::agent(&endpoint.url, tls))?;
        Self::new_with_endpoint(endpoint, identity, false)
    }

    pub(crate) fn discover_with_tls(
        endpoint: &HttpConnectorEndpoint,
        tls: &HttpConnectorTlsConfig,
    ) -> Result<Vec<Self>, Error> {
        use std::collections::HashSet;

        let url = &endpoint.url;
        let _operation = crate::logging::Operation::new(tracing::debug_span!(
            target: "pkcs11rs::discovery",
            "http.discover_yubihsm",
            endpoint = %url
        ));
        let agent = endpoint
            .current_agent()?
            .unwrap_or_else(|| Self::agent(url, tls));
        let mut response = agent.get(format!("{url}/v1/devices")).call()?;
        let received = response
            .body_mut()
            .with_config()
            .limit(YUBIHSM_CONNECTOR_DISCOVERY_LIMIT)
            .read_to_vec()?;
        log!(
            2,
            "http.get({url}/v1/devices) -> {:?}",
            String::from_utf8_lossy(&received)
        );
        let mut devices: HttpConnectorDeviceList =
            serde_json::from_slice(&received).map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        devices
            .devices
            .sort_by(|left, right| left.serial.cmp(&right.serial));
        let mut serials = HashSet::with_capacity(devices.devices.len());
        let mut identities = Vec::with_capacity(devices.devices.len());
        for device in devices.devices {
            if device.status != "claimed" {
                continue;
            }
            let identity = device.identity()?;
            if !serials.insert(identity.serial.clone()) {
                return Err(CKR_DEVICE_ERROR.into());
            }
            identities.push(identity);
        }
        endpoint.install_agent(agent)?;
        identities
            .into_iter()
            .map(|identity| Self::new_with_endpoint(endpoint.clone(), identity, true))
            .collect()
    }

    fn status(&self) -> Result<YubiHsmConnectorStatus, Error> {
        let _operation = crate::logging::Operation::new(tracing::debug_span!(
            target: "pkcs11rs::discovery",
            "http.yubihsm_status",
            endpoint = %self.endpoint.url,
            serial = %self.serial
        ));
        let agent = self.request_agent()?;
        let mut response = agent
            .get(format!(
                "{}/v1/devices/{}",
                self.endpoint.url, self.serial_path
            ))
            .call()?;
        let received = response
            .body_mut()
            .with_config()
            .limit(YUBIHSM_CONNECTOR_BUFFER_SIZE as u64)
            .read_to_vec()?;
        log!(2, "http.get() -> {:?}", String::from_utf8_lossy(&received));
        let device: HttpConnectorDevice =
            serde_json::from_slice(&received).map_err(|_| Error::from(CKR_DEVICE_ERROR))?;
        let identity = device.identity()?;
        if identity.serial != self.serial {
            return Err(CKR_DEVICE_ERROR.into());
        }
        Ok(identity)
    }

    #[cfg(test)]
    pub(crate) fn connect(&self) -> Result<(), Error> {
        let status = self.status()?;
        self.apply_status(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::EncodePrivateKey;

    #[derive(Debug)]
    struct SerialTestConnector {
        name: String,
        serial: Mutex<u32>,
        epoch: std::sync::atomic::AtomicU64,
        commands: Mutex<Vec<Vec<u8>>>,
    }

    impl SerialTestConnector {
        fn new(name: &str, serial: u32, epoch: u64) -> Arc<Self> {
            Arc::new(Self {
                name: name.to_owned(),
                serial: Mutex::new(serial),
                epoch: std::sync::atomic::AtomicU64::new(epoch),
                commands: Mutex::new(Vec::new()),
            })
        }

        fn reconnect_as(&self, serial: u32) {
            *self.serial.lock().unwrap() = serial;
            self.epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    impl Connector for SerialTestConnector {
        fn as_debug(&self) -> &dyn std::fmt::Debug {
            self
        }

        fn manufacturer(&self) -> &str {
            "Yubico"
        }

        fn product(&self) -> &str {
            "YubiKey"
        }

        fn name(&self) -> String {
            self.name.clone()
        }

        fn major(&self) -> u8 {
            5
        }

        fn minor(&self) -> u8 {
            70
        }

        fn connection_epoch(&self) -> u64 {
            self.epoch.load(std::sync::atomic::Ordering::Acquire)
        }

        fn is_present(&self) -> bool {
            true
        }

        fn buffer_size(&self) -> usize {
            1024
        }

        fn transmit<'a>(
            &self,
            send_buffer: &[u8],
            receive_buffer: &'a mut [u8],
            _timeout: Duration,
        ) -> Result<&'a [u8], Error> {
            self.commands.lock().unwrap().push(send_buffer.to_vec());
            let response = match send_buffer.get(1).copied() {
                Some(0xa4) => [b"5.7.2".as_slice(), &[0x90, 0x00]].concat(),
                Some(0x1d) => {
                    let serial = self.serial.lock().unwrap().to_be_bytes();
                    vec![
                        6, 0x02, 4, serial[0], serial[1], serial[2], serial[3], 0x90, 0x00,
                    ]
                }
                _ => vec![0x90, 0x00],
            };
            receive_buffer[..response.len()].copy_from_slice(&response);
            Ok(&receive_buffer[..response.len()])
        }
    }

    fn serial_identity(serial: u32) -> DeviceIdentity {
        DeviceIdentity {
            manufacturer: "Yubico".to_owned(),
            product: "YubiKey".to_owned(),
            serial: serial.to_string(),
            hardware_version: None,
            firmware_version: Some((5, 7, 2)),
        }
    }

    #[test]
    fn serial_owned_ccid_refresh_skips_applet_probes_and_validates_only_reconnects() {
        let endpoint = SerialTestConnector::new("reader A", 1_363_530_508, 1);
        let connector = CcidDeviceConnector::new(
            serial_identity(1_363_530_508),
            endpoint.clone() as SharedConnector,
        );
        let applet = PcscAppletConnector::new(
            connector.clone() as SharedConnector,
            &[0xa0, 0x00, 0x00, 0x03, 0x08],
            None,
            connector.reader_state(),
        );

        applet.refresh().unwrap();
        assert!(endpoint.commands.lock().unwrap().is_empty());

        endpoint.reconnect_as(1_363_530_508);
        applet.refresh().unwrap();
        let commands = endpoint.commands.lock().unwrap();
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0][1], 0xa4);
        assert_eq!(commands[1][1], 0x1d);
    }

    #[test]
    fn serial_owned_ccid_rebind_ignores_reader_name_but_rejects_replacement() {
        let first = SerialTestConnector::new("stack-one name", 12345678, 1);
        let connector =
            CcidDeviceConnector::new(serial_identity(12345678), first.clone() as SharedConnector);
        let renamed = SerialTestConnector::new("stack-two disambiguated name 01", 12345678, 7);
        connector
            .apply_reader(renamed.clone() as SharedConnector)
            .unwrap();
        assert_eq!(connector.name(), "YubiKey CCID #12345678");
        assert!(renamed.commands.lock().unwrap().is_empty());

        renamed.reconnect_as(87654321);
        assert!(connector.refresh().is_err());
        assert!(!connector.is_present());
        assert_eq!(
            connector.take_mismatched_serial().as_deref(),
            Some("87654321")
        );
    }

    fn test_http_client_identity() -> (Vec<u8>, zeroize::Zeroizing<Vec<u8>>) {
        let key = crate::certificate_builder::p256_key();
        let certificate = crate::certificate_builder::p256_certificate(
            key.verifying_key(),
            &key,
            "CN=pkcs11rs mTLS client",
            "CN=pkcs11rs mTLS client",
            1,
            false,
        );
        let certificate = crate::certificate_chain::encode_bundle(&[certificate]).unwrap();
        let private_key = key.to_pkcs8_der().unwrap();
        (
            certificate,
            zeroize::Zeroizing::new(private_key.as_bytes().to_vec()),
        )
    }

    fn test_ca_certificate_bundle() -> Vec<u8> {
        let key = crate::certificate_builder::p256_key();
        crate::certificate_chain::encode_bundle(&[crate::certificate_builder::p256_certificate(
            key.verifying_key(),
            &key,
            "CN=pkcs11rs test root",
            "CN=pkcs11rs test root",
            2,
            true,
        )])
        .unwrap()
    }

    fn test_mutual_tls(
        server_ip_address: &[u8],
        trust_server_ca: bool,
    ) -> (HttpConnectorTlsConfig, Arc<rustls::ServerConfig>) {
        let ca_key = crate::certificate_builder::p256_key();
        let ca_name = "CN=pkcs11rs test CA";
        let ca_certificate = crate::certificate_builder::p256_certificate(
            ca_key.verifying_key(),
            &ca_key,
            ca_name,
            ca_name,
            10,
            true,
        );

        let client_key = crate::certificate_builder::p256_key();
        let client_certificate = crate::certificate_builder::p256_certificate(
            client_key.verifying_key(),
            &ca_key,
            "CN=pkcs11rs test client",
            ca_name,
            11,
            false,
        );
        let client_key_der = client_key.to_pkcs8_der().unwrap();
        let client_tls = HttpConnectorTlsConfig::from_client_identity(
            &crate::certificate_chain::encode_bundle(&[client_certificate]).unwrap(),
            client_key_der.as_bytes(),
        )
        .unwrap();
        let client_tls = if trust_server_ca {
            client_tls
                .with_ca_bundle(
                    &crate::certificate_chain::encode_bundle(std::slice::from_ref(&ca_certificate))
                        .unwrap(),
                )
                .unwrap()
        } else {
            let other_ca_key = crate::certificate_builder::p256_key();
            let other_ca = crate::certificate_builder::p256_certificate(
                other_ca_key.verifying_key(),
                &other_ca_key,
                "CN=pkcs11rs other CA",
                "CN=pkcs11rs other CA",
                12,
                true,
            );
            client_tls
                .with_ca_bundle(&crate::certificate_chain::encode_bundle(&[other_ca]).unwrap())
                .unwrap()
        };

        let server_key = crate::certificate_builder::p256_key();
        let server_certificate = crate::certificate_builder::p256_tls_ip_certificate(
            server_key.verifying_key(),
            &ca_key,
            "CN=pkcs11rs test server",
            ca_name,
            13,
            server_ip_address,
        );
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots
            .add(rustls_pki_types::CertificateDer::from(
                ca_certificate.clone(),
            ))
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let server_key = server_key.to_pkcs8_der().unwrap();
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![rustls_pki_types::CertificateDer::from(server_certificate)],
                rustls_pki_types::PrivateKeyDer::try_from(server_key.as_bytes().to_vec()).unwrap(),
            )
            .unwrap();
        (client_tls, Arc::new(server_config))
    }

    fn assert_pcsc_operation_concurrency(
        first: Arc<PcscReaderState>,
        second: Arc<PcscReaderState>,
        concurrent: bool,
    ) {
        use std::sync::mpsc::{RecvTimeoutError, sync_channel};

        let (first_entered_tx, first_entered_rx) = sync_channel(0);
        let (release_first_tx, release_first_rx) = sync_channel(0);
        let first_worker = std::thread::spawn(move || {
            first
                .with_operation(|| {
                    first_entered_tx.send(()).unwrap();
                    release_first_rx.recv().unwrap();
                    Ok(())
                })
                .unwrap();
        });
        first_entered_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        let (second_attempted_tx, second_attempted_rx) = sync_channel(0);
        let (second_entered_tx, second_entered_rx) = sync_channel(0);
        let second_worker = std::thread::spawn(move || {
            second_attempted_tx.send(()).unwrap();
            second
                .with_operation(|| {
                    second_entered_tx.send(()).unwrap();
                    Ok(())
                })
                .unwrap();
        });
        second_attempted_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        if concurrent {
            second_entered_rx
                .recv_timeout(Duration::from_secs(1))
                .unwrap();
        } else {
            assert!(matches!(
                second_entered_rx.recv_timeout(Duration::from_millis(100)),
                Err(RecvTimeoutError::Timeout)
            ));
        }

        release_first_tx.send(()).unwrap();
        if !concurrent {
            second_entered_rx
                .recv_timeout(Duration::from_secs(1))
                .unwrap();
        }
        first_worker.join().unwrap();
        second_worker.join().unwrap();
    }

    #[test]
    fn pcsc_applets_on_one_reader_do_not_execute_concurrently() {
        let reader = Arc::new(PcscReaderState::default());
        assert_pcsc_operation_concurrency(reader.clone(), reader, false);
    }

    #[test]
    fn pcsc_applets_on_different_readers_execute_concurrently() {
        let first_reader = Arc::new(PcscReaderState::default());
        let second_reader = Arc::new(PcscReaderState::default());
        assert_pcsc_operation_concurrency(first_reader, second_reader, true);
    }

    fn read_http_request(stream: &mut impl std::io::Read) -> Vec<u8> {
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

    fn write_http_response(stream: &mut impl std::io::Write, body: &[u8], close: bool) {
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
            body.len(),
            if close { "close" } else { "keep-alive" }
        )
        .unwrap();
        stream.write_all(body).unwrap();
    }

    fn http_identity(serial: &str, connection_generation: u64) -> YubiHsmConnectorStatus {
        YubiHsmConnectorStatus {
            serial: serial.to_owned(),
            connection_generation,
        }
    }

    fn http_endpoint(url: String) -> HttpConnectorEndpoint {
        HttpConnectorEndpoint::new(url).unwrap()
    }

    #[test]
    fn parses_multi_device_connector_identity() {
        let device: HttpConnectorDevice = serde_json::from_slice(
            br#"{"serial":"12345678","version":"not-protocol-input","status":"claimed","transport":{"kind":"usb","connection_generation":7}}"#,
        )
        .unwrap();
        assert_eq!(device.identity().unwrap(), http_identity("12345678", 7));
    }

    #[test]
    fn rejects_unavailable_or_incomplete_multi_device_identity() {
        for encoded in [
            br#"{"serial":"12345678","status":"busy","transport":{"connection_generation":1}}"#.as_slice(),
            br#"{"serial":"12345678","status":"available","transport":{"connection_generation":1}}"#.as_slice(),
            br#"{"serial":"12345678","status":"filtered","transport":{"connection_generation":1}}"#.as_slice(),
            br#"{"serial":"12345678","status":"legacy_only","transport":{"connection_generation":1}}"#.as_slice(),
            br#"{"serial":"","status":"claimed","transport":{"connection_generation":1}}"#.as_slice(),
        ] {
            let device: HttpConnectorDevice = serde_json::from_slice(encoded).unwrap();
            assert!(device.identity().is_err());
        }
        assert!(
            serde_json::from_slice::<HttpConnectorDevice>(
                br#"{"serial":"12345678","status":"claimed"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn discovers_every_device_at_one_connector_url_in_serial_order() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let request = read_http_request(&mut connection);
            assert!(request.starts_with(b"GET /v1/devices HTTP/1.1\r\n"));
            write_http_response(
                &mut connection,
                br#"{"devices":[{"serial":"87654321","version":"2.5","status":"claimed","transport":{"kind":"usb","connection_generation":1}},{"serial":"55555555","version":"2.5","status":"unclaimed","transport":{"kind":"usb","connection_generation":1}},{"serial":"44444444","version":"","status":"filtered","transport":{"kind":"usb","connection_generation":1}},{"serial":"33333333","version":"2.5","status":"legacy_only","transport":{"kind":"usb","connection_generation":1}},{"serial":"12345678","version":"2.4","status":"claimed","transport":{"kind":"usb","connection_generation":1}}]}"#,
                true,
            );
        });

        let endpoint = http_endpoint(format!("http://{address}"));
        let connectors =
            HttpConnector::discover_with_tls(&endpoint, &HttpConnectorTlsConfig::default())
                .unwrap();
        assert_eq!(connectors.len(), 2);
        assert_eq!(connectors[0].serial_path, "12345678");
        assert_eq!((connectors[0].major(), connectors[0].minor()), (0, 0));
        assert_eq!(connectors[1].serial_path, "87654321");
        assert_eq!((connectors[1].major(), connectors[1].minor()), (0, 0));
        assert!(connectors[0].shares_endpoint_with(&connectors[1]));
        connectors[0].mark_disconnected();
        assert!(!connectors[0].is_present());
        assert!(!connectors[1].is_present());
        server.join().unwrap();
    }

    #[test]
    fn discovery_does_not_accept_available_status() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let request = read_http_request(&mut connection);
            assert!(request.starts_with(b"GET /v1/devices HTTP/1.1\r\n"));
            write_http_response(
                &mut connection,
                br#"{"devices":[{"serial":"12345678","version":"2.5","status":"available","transport":{"kind":"usb","connection_generation":1}}]}"#,
                true,
            );
        });

        let endpoint = http_endpoint(format!("http://{address}"));
        let connectors =
            HttpConnector::discover_with_tls(&endpoint, &HttpConnectorTlsConfig::default())
                .unwrap();
        assert!(connectors.is_empty());
        server.join().unwrap();
    }

    #[test]
    fn repeated_http_discovery_reuses_the_endpoint_connection_pool() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            connection
                .set_read_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            for close in [false, true] {
                let request = read_http_request(&mut connection);
                assert!(request.starts_with(b"GET /v1/devices HTTP/1.1\r\n"));
                write_http_response(
                    &mut connection,
                    br#"{"devices":[{"serial":"12345678","version":"2.5","status":"claimed","transport":{"kind":"usb","connection_generation":1}}]}"#,
                    close,
                );
            }
        });

        let endpoint = http_endpoint(format!("http://{address}"));
        let first = HttpConnector::discover_with_tls(&endpoint, &HttpConnectorTlsConfig::default())
            .unwrap();
        let second =
            HttpConnector::discover_with_tls(&endpoint, &HttpConnectorTlsConfig::default())
                .unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
        assert!(first[0].shares_endpoint_with(&second[0]));
        server.join().unwrap();
    }

    fn assert_http_device_concurrency(serials: &[&str]) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let discovery_body = serde_json::to_vec(&serde_json::json!({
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
        .unwrap();
        let mut expected_request_lines = serials
            .iter()
            .map(|serial| format!("POST /v1/devices/{serial}/commands HTTP/1.1").into_bytes())
            .collect::<Vec<_>>();
        expected_request_lines.sort();
        let device_count = serials.len();
        let server = std::thread::spawn(move || {
            let (mut discovery_connection, _) = listener.accept().unwrap();
            let request = read_http_request(&mut discovery_connection);
            assert!(request.starts_with(b"GET /v1/devices HTTP/1.1\r\n"));
            write_http_response(&mut discovery_connection, &discovery_body, true);
            drop(discovery_connection);

            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let mut command_connections = Vec::with_capacity(device_count);
            while command_connections.len() < device_count {
                match listener.accept() {
                    Ok((connection, _)) => {
                        connection.set_nonblocking(false).unwrap();
                        connection
                            .set_read_timeout(Some(Duration::from_secs(3)))
                            .unwrap();
                        command_connections.push(connection);
                    }
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!(
                        "{device_count} device commands did not open concurrent HTTP connections: {error}"
                    ),
                }
            }

            let mut request_lines = command_connections
                .iter_mut()
                .map(|connection| {
                    let request = read_http_request(connection);
                    request[..request
                        .windows(2)
                        .position(|value| value == b"\r\n")
                        .unwrap()]
                        .to_vec()
                })
                .collect::<Vec<_>>();
            request_lines.sort();
            assert_eq!(request_lines, expected_request_lines);
            for connection in &mut command_connections {
                write_http_response(connection, b"response", true);
            }
        });

        let endpoint = http_endpoint(format!("http://{address}"));
        let connectors =
            HttpConnector::discover_with_tls(&endpoint, &HttpConnectorTlsConfig::default())
                .unwrap();
        assert_eq!(connectors.len(), device_count);
        let barrier = std::sync::Barrier::new(device_count + 1);
        std::thread::scope(|scope| {
            let workers = connectors
                .iter()
                .map(|connector| {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        let mut response = [0; 32];
                        connector
                            .transmit(b"command", &mut response, Duration::from_secs(1))
                            .unwrap()
                            .to_vec()
                    })
                })
                .collect::<Vec<_>>();
            barrier.wait();
            for worker in workers {
                assert_eq!(worker.join().unwrap(), b"response");
            }
        });
        server.join().unwrap();
    }

    #[test]
    fn http_endpoint_concurrency_scales_with_device_count() {
        let serials = ["10000001", "10000002", "10000003", "10000004", "10000005"];
        for device_count in 2..=serials.len() {
            assert_http_device_concurrency(&serials[..device_count]);
        }
    }

    #[test]
    fn unconnected_http_connector_has_a_stable_device_identity() {
        let connector =
            HttpConnector::new("http://127.0.0.1:12345/".to_owned(), "12345678").unwrap();
        assert_eq!(
            connector.name(),
            "YubiHSM Connector http://127.0.0.1:12345 #12345678"
        );
        assert!(!connector.is_present());
        assert!(connector.refresh().is_err());
    }

    #[test]
    fn http_connector_bounds_every_http_request_stage() {
        let connector =
            HttpConnector::new("http://127.0.0.1:12345".to_owned(), "12345678").unwrap();
        let agent = connector.endpoint.request_agent().unwrap();
        let timeouts = agent.config().timeouts();
        assert_eq!(timeouts.global, None);
        assert_eq!(timeouts.resolve, Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT));
        assert_eq!(timeouts.connect, Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT));
        assert_eq!(timeouts.per_call, None);
        assert_eq!(
            timeouts.send_request,
            Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT)
        );
        assert_eq!(
            timeouts.send_body,
            Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT)
        );
        assert_eq!(
            timeouts.recv_response,
            Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT)
        );
        assert_eq!(
            timeouts.recv_body,
            Some(YUBIHSM_CONNECTOR_HTTP_STAGE_TIMEOUT)
        );
    }

    #[test]
    fn rediscovery_replaces_the_shared_http_agent() {
        let url = String::from("http://127.0.0.1:12345");
        let old_agent =
            ureq::Agent::new_with_config(ureq::Agent::config_builder().max_redirects(1).build());
        let connector =
            HttpConnector::new_with_agent(url.clone(), http_identity("12345678", 1), old_agent)
                .unwrap();
        let slot_connector = connector.clone();

        let fresh_agent =
            ureq::Agent::new_with_config(ureq::Agent::config_builder().max_redirects(2).build());
        connector.endpoint.install_agent(fresh_agent).unwrap();
        let discovered = HttpConnector::new_with_endpoint(
            connector.endpoint.clone(),
            http_identity("12345678", 1),
            true,
        )
        .unwrap();
        connector.apply_discovered(&discovered).unwrap();

        assert_eq!(
            slot_connector
                .request_agent()
                .unwrap()
                .config()
                .max_redirects(),
            2
        );
    }

    #[test]
    fn http_connector_configures_client_auth_only_for_https() {
        let (certificate, private_key) = test_http_client_identity();
        let tls = HttpConnectorTlsConfig::from_client_identity(&certificate, &private_key).unwrap();
        let https = HttpConnector::new_with_tls(
            "https://connector.example".to_owned(),
            http_identity("12345678", 1),
            &tls,
        )
        .unwrap();
        let https_agent = https.endpoint.request_agent().unwrap();
        assert!(https_agent.config().tls_config().client_cert().is_some());
        assert!(https_agent.config().https_only());
        assert_eq!(https_agent.config().max_redirects(), 0);

        let http = HttpConnector::new_with_tls(
            "http://connector.example".to_owned(),
            http_identity("12345678", 1),
            &tls,
        )
        .unwrap();
        let http_agent = http.endpoint.request_agent().unwrap();
        assert!(http_agent.config().tls_config().client_cert().is_none());
        assert!(!http_agent.config().https_only());
        assert_eq!(http_agent.config().max_redirects(), 0);
    }

    #[test]
    fn http_connector_rejects_malformed_or_mismatched_client_identity() {
        let (certificate, private_key) = test_http_client_identity();
        assert!(
            HttpConnectorTlsConfig::from_client_identity(b"not a certificate", &private_key)
                .is_err()
        );
        assert!(
            HttpConnectorTlsConfig::from_client_identity(&certificate, b"not a private key")
                .is_err()
        );

        let other_key = crate::certificate_builder::p256_key();
        let other_private_key = other_key.to_pkcs8_der().unwrap();
        assert!(
            HttpConnectorTlsConfig::from_client_identity(
                &certificate,
                other_private_key.as_bytes()
            )
            .is_err()
        );
        assert!(
            HttpConnectorTlsConfig::default()
                .with_ca_bundle(b"not a CA bundle")
                .is_err()
        );
    }

    #[test]
    fn http_connector_custom_ca_does_not_require_a_client_identity() {
        let tls = HttpConnectorTlsConfig::default()
            .with_ca_bundle(&test_ca_certificate_bundle())
            .unwrap();
        let https = HttpConnector::new_with_tls(
            "https://connector.example".to_owned(),
            http_identity("12345678", 1),
            &tls,
        )
        .unwrap();
        let https_agent = https.endpoint.request_agent().unwrap();
        assert!(https_agent.config().tls_config().client_cert().is_none());
        assert!(matches!(
            https_agent.config().tls_config().root_certs(),
            ureq::tls::RootCerts::Specific(certificates) if certificates.len() == 1
        ));
        assert!(https_agent.config().https_only());
        assert_eq!(https_agent.config().max_redirects(), 10);
    }

    #[test]
    fn http_connector_mutual_tls_verifies_both_peers() {
        let (tls, server_config) = test_mutual_tls(&[127, 0, 0, 1], true);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (connection, _) = listener.accept().unwrap();
            connection
                .set_read_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            connection
                .set_write_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            let session = rustls::ServerConnection::new(server_config).unwrap();
            let mut connection = rustls::StreamOwned::new(session, connection);
            let request = read_http_request(&mut connection);
            assert!(request.starts_with(b"GET /v1/devices HTTP/1.1\r\n"));
            assert_eq!(
                connection
                    .conn
                    .peer_certificates()
                    .map(|certificates| certificates.len()),
                Some(1)
            );
            write_http_response(
                &mut connection,
                br#"{"devices":[{"serial":"12345678","version":"2.5","status":"claimed","transport":{"kind":"usb","connection_generation":1}}]}"#,
                true,
            );
        });

        let endpoint = http_endpoint(format!("https://127.0.0.1:{}", address.port()));
        let connectors = HttpConnector::discover_with_tls(&endpoint, &tls).unwrap();
        assert_eq!(connectors.len(), 1);
        server.join().unwrap();
    }

    fn assert_tls_server_is_rejected(
        tls: &HttpConnectorTlsConfig,
        server_config: Arc<rustls::ServerConfig>,
    ) {
        use std::io::Read;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (connection, _) = listener.accept().unwrap();
            connection
                .set_read_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            connection
                .set_write_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            let session = rustls::ServerConnection::new(server_config).unwrap();
            let mut connection = rustls::StreamOwned::new(session, connection);
            let mut byte = [0];
            assert!(connection.read(&mut byte).is_err());
        });
        let endpoint = http_endpoint(format!("https://127.0.0.1:{}", address.port()));
        assert!(HttpConnector::discover_with_tls(&endpoint, tls).is_err());
        server.join().unwrap();
    }

    #[test]
    fn http_connector_rejects_an_untrusted_tls_server() {
        let (tls, server_config) = test_mutual_tls(&[127, 0, 0, 1], false);
        assert_tls_server_is_rejected(&tls, server_config);
    }

    #[test]
    fn http_connector_rejects_a_tls_server_with_the_wrong_identity() {
        let (tls, server_config) = test_mutual_tls(&[127, 0, 0, 2], true);
        assert_tls_server_is_rejected(&tls, server_config);
    }

    #[test]
    fn http_connector_discovers_and_routes_a_device_by_serial() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            connection
                .set_read_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            let request = read_http_request(&mut connection);
            assert!(request.starts_with(b"GET /v1/devices HTTP/1.1\r\n"));
            write_http_response(
                &mut connection,
                br#"{"devices":[{"serial":"12345678","version":"2.5","status":"claimed","transport":{"kind":"usb","connection_generation":1}}]}"#,
                false,
            );

            let request = read_http_request(&mut connection);
            assert!(request.starts_with(b"GET /v1/devices/12345678 HTTP/1.1\r\n"));
            write_http_response(
                &mut connection,
                br#"{"serial":"12345678","version":"2.5","status":"claimed","transport":{"kind":"usb","connection_generation":1}}"#,
                false,
            );

            let request = read_http_request(&mut connection);
            assert!(request.starts_with(b"GET /v1/devices/12345678 HTTP/1.1\r\n"));
            write_http_response(
                &mut connection,
                br#"{"serial":"12345678","version":"2.5","status":"claimed","transport":{"kind":"usb","connection_generation":1}}"#,
                false,
            );

            let request = read_http_request(&mut connection);
            assert!(request.starts_with(b"POST /v1/devices/12345678/commands HTTP/1.1\r\n"));
            let header_end = request
                .windows(4)
                .position(|value| value == b"\r\n\r\n")
                .unwrap()
                + 4;
            assert!(std::str::from_utf8(&request[..header_end])
                .unwrap()
                .lines()
                .any(|line| line.eq_ignore_ascii_case("Content-Type: application/octet-stream")));
            assert_eq!(&request[header_end..], b"\x03\x00\x01\x42");
            write_http_response(&mut connection, b"\x83\x00\x01\x42", true);
        });

        let endpoint = http_endpoint(format!("http://{address}"));
        let mut connectors =
            HttpConnector::discover_with_tls(&endpoint, &HttpConnectorTlsConfig::default())
                .unwrap();
        assert_eq!(connectors.len(), 1);
        let connector = connectors.pop().unwrap();
        connector.connect().unwrap();
        assert!(connector.is_present());
        assert_eq!(connector.serial, "12345678");
        assert_eq!((connector.major(), connector.minor()), (0, 0));
        connector
            .set_yubihsm_device_info_version((2, 5, 3))
            .unwrap();
        assert_eq!((connector.major(), connector.minor()), (2, 5));
        assert_eq!(connector.firmware_version(), Some((2, 5, 3)));
        connector.refresh().unwrap();
        let mut response = [0; 32];
        assert_eq!(
            connector
                .transmit(b"\x03\x00\x01\x42", &mut response, Duration::from_secs(1))
                .unwrap(),
            b"\x83\x00\x01\x42"
        );
        server.join().unwrap();
    }

    #[test]
    fn http_connector_epochs_track_replacement_and_reconnection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            connection
                .set_read_timeout(Some(Duration::from_secs(6)))
                .unwrap();
            for (index, (path, identity)) in [
                (
                    b"GET /v1/devices HTTP/1.1\r\n".as_slice(),
                    br#"{"devices":[{"serial":"11111111","version":"2.5","status":"claimed","transport":{"kind":"usb","connection_generation":1}}]}"#
                        .as_slice(),
                ),
                (
                    b"GET /v1/devices/11111111 HTTP/1.1\r\n".as_slice(),
                    br#"{"serial":"11111111","version":"2.5","status":"claimed","transport":{"kind":"usb","connection_generation":1}}"#.as_slice(),
                ),
                (
                    b"GET /v1/devices/11111111 HTTP/1.1\r\n".as_slice(),
                    br#"{"serial":"11111111","version":"2.5","status":"claimed","transport":{"kind":"usb","connection_generation":1}}"#.as_slice(),
                ),
                (
                    b"GET /v1/devices/11111111 HTTP/1.1\r\n".as_slice(),
                    br#"{"serial":"11111111","version":"2.6","status":"claimed","transport":{"kind":"usb","connection_generation":2}}"#.as_slice(),
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let request = read_http_request(&mut connection);
                assert!(request.starts_with(path));
                write_http_response(&mut connection, identity, index == 3);
            }
        });

        let endpoint = http_endpoint(format!("http://{address}"));
        let mut connectors =
            HttpConnector::discover_with_tls(&endpoint, &HttpConnectorTlsConfig::default())
                .unwrap();
        let connector = connectors.pop().unwrap();
        connector.connect().unwrap();
        assert_eq!(connector.connection_epoch(), 0);
        assert_eq!(connector.serial, "11111111");
        connector
            .set_yubihsm_device_info_version((2, 5, 0))
            .unwrap();

        connector.refresh().unwrap();
        assert_eq!(connector.connection_epoch(), 0);

        connector.refresh().unwrap();
        assert_eq!(connector.connection_epoch(), 1);
        {
            let current = connector.state.current.read().unwrap();
            assert_eq!(current.connection_generation, 2);
            assert_eq!(current.yubihsm_version, (0, 0, 0));
        }

        connector.mark_disconnected();
        assert!(!connector.is_present());
        connector
            .endpoint
            .install_agent(HttpConnector::agent(
                connector.endpoint.url(),
                &HttpConnectorTlsConfig::default(),
            ))
            .unwrap();
        assert!(connector.is_present());
        assert_eq!(connector.connection_epoch(), 2);
        assert_eq!(connector.serial, "11111111");
        server.join().unwrap();
    }

    #[test]
    fn pcsc_t0_strips_only_case4_le_and_rejects_extended_commands() {
        for encoded in [
            vec![0, 0x84, 0, 0],
            vec![0, 0x84, 0, 0, 8],
            vec![4, 0x84, 0, 0, 2, 0x11, 0x22],
        ] {
            assert_eq!(pcsc_t0_command(&encoded), Some(encoded.as_slice()));
        }
        let case4 = [4, 0x84, 0, 0, 2, 0x11, 0x22, 8];
        assert_eq!(pcsc_t0_command(&case4), Some(&case4[..7]));
        assert_eq!(pcsc_t0_command(&[0, 0x84, 0, 0, 0, 0, 8]), None);
        assert_eq!(pcsc_t0_command(&[0, 0x84, 0]), None);
    }

    #[test]
    fn pcsc_part10_uses_distinct_feature_and_property_byte_orders() {
        let features = [0x12, 4, 0x42, 0, 0, 1];
        assert_eq!(
            u32::from_be_bytes(pcsc_tlv_value(&features, 0x12).unwrap().try_into().unwrap()),
            0x42000001
        );
        assert_eq!(
            pcsc_max_apdu_data_property(&[0x0a, 4, 0, 4, 0, 0]),
            Some(1024)
        );
        assert_eq!(pcsc_max_apdu_data_property(&[0x0a, 4, 0, 0, 0, 0]), Some(0));
        for value in [1u32, 256, 65537] {
            let mut property = vec![0x0a, 4];
            property.extend_from_slice(&value.to_le_bytes());
            assert_eq!(pcsc_max_apdu_data_property(&property), None);
        }
    }

    #[test]
    fn pcsc_part10_rejects_truncated_duplicate_and_wrong_length_properties() {
        for property in [
            vec![],
            vec![0x0a],
            vec![0x0a, 4, 0],
            vec![0x0a, 1, 0],
            vec![0x0a, 4, 0, 4, 0, 0, 0x0a, 4, 0, 8, 0, 0],
            vec![0x0a, 4, 0, 4, 0, 0, 0x08],
        ] {
            assert_eq!(pcsc_max_apdu_data_property(&property), None);
        }
        assert_eq!(
            pcsc_max_apdu_data_property(&[0x08, 1, 0x55, 0x0a, 4, 0, 4, 0, 0]),
            Some(1024)
        );
    }

    #[test]
    fn pcsc_apdu_limits_combine_card_protocol_and_reader_capabilities() {
        let card = Some(ApduCapabilities::EXTENDED);
        let limits = pcsc_apdu_capabilities(card, true, false, Some(3062), Some(1024));
        assert!(limits.extended);
        assert_eq!(limits.max_command_bytes, 3062);
        assert_eq!(limits.max_command_data, 1024);
        assert_eq!(limits.max_response_data, 1024);
        assert_eq!(
            pcsc_apdu_capabilities(card, true, false, None, None),
            ApduCapabilities::EXTENDED
        );
        for (t1, nfc, max_input, max_data) in [
            (false, false, None, None),
            (true, true, None, None),
            (true, false, Some(261), None),
            (true, false, None, Some(0)),
        ] {
            assert!(!pcsc_apdu_capabilities(card, t1, nfc, max_input, max_data).extended);
        }
        assert!(!pcsc_apdu_capabilities(None, true, false, None, Some(65536)).extended);
    }

    #[test]
    fn detects_nfc_pcsc_channel() {
        assert!(pcsc_channel_is_nfc(&0x0100_0000u32.to_ne_bytes()));
        assert!(!pcsc_channel_is_nfc(&0x0020_0000u32.to_ne_bytes()));
        assert!(!pcsc_channel_is_nfc(&[0x00, 0x01]));
    }

    #[test]
    fn detects_contactless_pcsc_characteristic() {
        assert!(pcsc_reader_is_contactless(
            &PCSC_READER_CONTACTLESS.to_ne_bytes()
        ));
        assert!(!pcsc_reader_is_contactless(&0u32.to_ne_bytes()));
    }

    #[test]
    fn detects_contactless_icc_types() {
        for icc_type in [
            PCSC_ICC_TYPE_14443_A,
            PCSC_ICC_TYPE_14443_B,
            PCSC_ICC_TYPE_15693,
        ] {
            assert!(pcsc_icc_is_contactless(&[icc_type]));
        }
        assert!(!pcsc_icc_is_contactless(&[0]));
        assert!(!pcsc_icc_is_contactless(&[]));
    }

    #[test]
    fn detects_yubico_nfc_atr_convention() {
        assert!(yubikey_atr_is_nfc(&[0x3b, 0x8d]));
        assert!(!yubikey_atr_is_nfc(&[0x3b, 0xfd]));
        assert!(!yubikey_atr_is_nfc(&[]));
    }

    #[test]
    fn applet_selection_persists_and_preserves_scp11_validation() {
        let state = PcscReaderState::default();
        let key = (0x13, 1, [0x55; 32]);
        state
            .set_selected_application(
                &[1, 2, 3],
                ResponseApdu {
                    data: vec![0x42],
                    status: 0x9000,
                },
                0,
            )
            .unwrap();
        {
            let mut secure_channel = state.secure_channel().unwrap();
            secure_channel
                .validated_scp11_keys
                .insert(key, vec![0x04; 65]);
        }

        let secure_channel = state.secure_channel().unwrap();
        assert_eq!(
            secure_channel.selected_applet().unwrap().application_aid,
            [1, 2, 3]
        );
        assert_eq!(
            secure_channel.selected_applet().unwrap().response.data,
            [0x42]
        );
        assert!(secure_channel.validated_scp11_keys.contains_key(&key));
    }

    #[test]
    fn validated_scp11_keys_survive_selection_but_not_reconnect_or_sd_mutation() {
        let key = (0x13, 1, [0x55; 32]);
        let mut state = SecureChannelState {
            connection_epoch: 7,
            selected_applet: Some(SelectedApplet {
                application_aid: vec![1, 2, 3],
                response: ResponseApdu {
                    data: vec![0x42],
                    status: 0x9000,
                },
                session: None,
                protocol: None,
                credential_description: None,
                login: CcidLoginState::Public,
            }),
            ..SecureChannelState::default()
        };
        state.validated_scp11_keys.insert(key, vec![0x04; 65]);
        let bundle_key = (
            crate::scp03::DEFAULT_ISSUER_SECURITY_DOMAIN_AID.to_vec(),
            0x13,
            1,
        );
        state
            .certificate_bundles
            .insert(bundle_key.clone(), vec![vec![0x30]]);

        state.synchronize_connection(7);
        assert!(state.validated_scp11_keys.contains_key(&key));
        assert!(state.certificate_bundles.contains_key(&bundle_key));

        state.invalidate_scp11_certificates();
        assert!(state.validated_scp11_keys.is_empty());
        assert!(state.certificate_bundles.is_empty());
        state.validated_scp11_keys.insert(key, vec![0x04; 65]);
        state
            .certificate_bundles
            .insert(bundle_key, vec![vec![0x30]]);

        state.synchronize_connection(8);
        assert!(state.validated_scp11_keys.is_empty());
        assert!(state.certificate_bundles.is_empty());
        assert!(state.selected_applet.is_none());
        assert_eq!(state.connection_epoch, 8);
    }
}
