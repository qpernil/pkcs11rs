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
    let explicit =
        crate::configuration::JsonConfiguration::from_bytes(&serde_json::to_vec(&config).unwrap())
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
                let mut info: CK_TOKEN_INFO = Default::default();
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
        fn transmit<'a>(&self, _: &[u8], _: &'a mut [u8], _: Duration) -> Result<&'a [u8], Error> {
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
