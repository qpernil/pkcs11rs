mod card;
mod nfc;
mod provider;
mod worker;

pub(crate) use nfc::{NfcTransport, begin_nfc_mount};
pub(crate) use provider::{CcidConnector, CcidProvider, CcidReader};

use crate::device::DeviceOperationLifecycle;
use crate::*;
use objc2::rc::Retained;
use objc2_crypto_token_kit::{TKSmartCardSlot, TKSmartCardSlotManager, TKSmartCardSlotState};
use objc2_foundation::NSString;
use std::ffi::{c_char, c_int, c_void};
use std::sync::{
    Arc, OnceLock, Weak,
    atomic::{AtomicBool, AtomicU64},
};
use worker::AppleCcidWorker;

fn nfc_diagnostic(message: std::fmt::Arguments<'_>) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "[pkcs11rs:nfc] {message}");
    crate::apple::logging::nfc_diagnostic(message);
}

unsafe extern "C" {
    fn dlopen(path: *const c_char, mode: c_int) -> *mut c_void;
}

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const RTLD_LAZY: c_int = 0x1;
const CRYPTO_TOKEN_KIT_PATH: &[u8] =
    b"/System/Library/Frameworks/CryptoTokenKit.framework/CryptoTokenKit\0";

fn slot_manager() -> Result<Option<Retained<TKSmartCardSlotManager>>, Error> {
    load_crypto_token_kit()?;
    // SAFETY: the framework stays loaded. Return the nullable, retained
    // manager so enumeration can distinguish absence from a loading error.
    Ok(unsafe { TKSmartCardSlotManager::defaultManager() })
}

fn named_slot(
    manager: &TKSmartCardSlotManager,
    name: &NSString,
) -> Option<Retained<TKSmartCardSlot>> {
    // SAFETY: both inputs are live for the lookup and the result is retained.
    unsafe { manager.slotNamed(name) }
}

fn slot_state(slot: &TKSmartCardSlot) -> TKSmartCardSlotState {
    // SAFETY: the borrowed slot stays live during this read-only query.
    unsafe { slot.state() }
}

fn load_crypto_token_kit() -> Result<(), Error> {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    let available = *AVAILABLE.get_or_init(|| {
        // Keep the public system framework loaded for the lifetime of the process.
        // This is necessary for a static XCFramework: unlike a final executable,
        // its archive cannot retain a transitive framework dependency for the app
        // linker to apply later.
        // SAFETY: The static framework path is NUL-terminated and valid for the loader call.
        !unsafe { dlopen(CRYPTO_TOKEN_KIT_PATH.as_ptr().cast::<c_char>(), RTLD_LAZY) }.is_null()
    });
    available
        .then_some(())
        .ok_or_else(|| CKR_DEVICE_ERROR.into())
}

struct AppleCcidLifecycle {
    reader_name: String,
    worker: Arc<OnceLock<Result<AppleCcidWorker, CK_RV>>>,
    reader_state: Weak<PcscReaderState>,
    present: Arc<AtomicBool>,
    connection_epoch: Arc<AtomicU64>,
    nfc: Option<Arc<NfcTransport>>,
}

impl std::fmt::Debug for AppleCcidLifecycle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppleCcidLifecycle")
            .field("reader_name", &self.reader_name)
            .field("nfc", &self.nfc.is_some())
            .finish_non_exhaustive()
    }
}

impl AppleCcidLifecycle {
    fn worker(&self) -> Result<&AppleCcidWorker, Error> {
        self.worker
            .get_or_init(|| {
                AppleCcidWorker::spawn(
                    self.reader_name.clone(),
                    self.nfc.clone(),
                    self.present.clone(),
                    self.connection_epoch.clone(),
                )
            })
            .as_ref()
            .map_err(|error| Error::from(*error))
    }
}

impl DeviceOperationLifecycle for AppleCcidLifecycle {
    fn enter(&self, kind: crate::device::DeviceOperationKind, message: &str) -> Result<(), Error> {
        if kind == crate::device::DeviceOperationKind::Hid {
            return Ok(());
        }
        if let Some(nfc) = &self.nfc {
            nfc.enter(kind, message)?;
        }
        let Some(_reader_state) = self.reader_state.upgrade() else {
            if let Some(nfc) = &self.nfc {
                nfc.exit(kind);
            }
            return Err(CKR_DEVICE_ERROR.into());
        };
        if let Err(error) = self.worker().and_then(AppleCcidWorker::begin_operation) {
            if let Some(nfc) = &self.nfc {
                nfc.exit(kind);
            }
            return Err(error);
        }
        Ok(())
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
                reader = %self.reader_name,
                ?error,
                "failed to end CryptoTokenKit device operation"
            );
        }
        if let Some(nfc) = &self.nfc {
            nfc.exit(kind);
        }
    }
}
