use super::*;

#[test]
fn yubihsm_http_client_identity_requires_both_paths() {
    let pinentry = crate::pinentry::Pinentry::unconfigured();
    assert!(
        !crate::configured_yubihsm_http_tls(None, None, None, &pinentry)
            .unwrap()
            .is_configured()
    );
    assert!(
        crate::configured_yubihsm_http_tls(Some("client.cbor".into()), None, None, &pinentry)
            .is_err()
    );
    assert!(
        crate::configured_yubihsm_http_tls(None, Some("client-key.der".into()), None, &pinentry)
            .is_err()
    );
    assert!(
        crate::configured_yubihsm_http_tls(
            Some("".into()),
            Some("client-key.der".into()),
            None,
            &pinentry
        )
        .is_err()
    );
    assert!(
        crate::configured_yubihsm_http_tls(
            Some("client.cbor".into()),
            Some("".into()),
            None,
            &pinentry
        )
        .is_err()
    );
    assert!(crate::configured_yubihsm_http_tls(None, None, Some("".into()), &pinentry).is_err());
}

#[test]
fn yubihsm_public_discovery_configuration_requires_a_complete_valid_credential() {
    assert!(
        crate::configured_yubihsm_public_discovery_credential(None)
            .unwrap()
            .is_none()
    );
    let credential = crate::configured_yubihsm_public_discovery_credential(Some(
        "00a5discovery-password".into(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(credential.authkey_id, 0x00a5);
    assert!(credential.hsmauth_credential.is_none());
    assert_eq!(
        credential.configured_password.as_deref().map(Vec::as_slice),
        Some(b"discovery-password".as_slice())
    );
    let debug = format!("{credential:?}");
    assert!(debug.contains("00a5"));
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("discovery-password"));

    let credential = crate::configured_yubihsm_public_discovery_credential(Some(
        ":0001default key@12345678:password".into(),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(credential.authkey_id, 1);
    let hsmauth_credential = credential.hsmauth_credential.as_ref().unwrap();
    assert_eq!(hsmauth_credential.label, "default key");
    assert_eq!(hsmauth_credential.source.as_deref(), Some("12345678"));
    assert_eq!(
        credential.configured_password.as_deref().map(Vec::as_slice),
        Some(b"password".as_slice())
    );
    let debug = format!("{credential:?}");
    assert!(debug.contains("default key"));
    assert!(debug.contains("12345678"));
    assert!(debug.contains("[REDACTED]"));

    // Named source PIN limits belong to the selected provider, not the syntax.
    assert!(
        crate::configured_yubihsm_public_discovery_credential(Some(
            ":0001default:password-is-over-16-bytes".into(),
        ))
        .is_ok()
    );

    for credential in [
        "",
        "1password",
        "zzzzpassword",
        ":0001default",
        "0001short",
        "0001password-that-is-far-too-long-to-be-a-valid-yubihsm-authentication-key-password",
    ] {
        assert!(
            crate::configured_yubihsm_public_discovery_credential(Some(credential.into())).is_err()
        );
    }
}

#[test]
fn unavailable_yubihsm_connector_is_an_empty_slot() {
    let connector =
        crate::HttpConnector::new("http://127.0.0.1:12345".to_owned(), "12345678").unwrap();
    let slot = crate::YubiHsmSlot::new(std::rc::Rc::new(connector), (0, 0, 0), Vec::new());
    let mut info: CK_SLOT_INFO = Default::default();

    assert!(!crate::Slot::is_present(&slot));
    crate::Slot::get_slot_info(&slot, &mut info).unwrap();
    assert_eq!(info.flags & CKF_TOKEN_PRESENT as CK_FLAGS, 0);
}

#[test]
fn yubihsm_connector_transport_identity_does_not_leak_into_token_name() {
    let slot = crate::yubihsm::tests::make_yubihsm_connector_named_test_slot();
    let mut info: CK_TOKEN_INFO = Default::default();
    slot.get_token_info(&mut info).unwrap();

    assert_eq!(&info.label[..19], b"YubiHSM #16909060  ");
    assert_eq!(&info.model[..16], b"78CLUFX5000P    ");
    assert_eq!(&info.serialNumber[..16], b"16909060        ");
}

#[test]
fn yubihsm_generated_key_attestation_is_a_lazy_session_object() {
    let (mut slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    login_slot(slot.as_mut(), b"0001password").unwrap();
    slot.token_objects(1).unwrap();
    commands.borrow_mut().clear();

    let objects = slot.session_objects(1).unwrap();
    let attestation = objects
        .iter()
        .find(|object| {
            matches!(
                object.material,
                crate::KeyMaterial::YubiHsmAttestation { .. }
            )
        })
        .unwrap();
    assert!(!attestation.token);
    assert_eq!(attestation.class, CKO_CERTIFICATE as CK_OBJECT_CLASS);
    assert_eq!(attestation.id, 1u16.to_be_bytes());
    assert!(commands.borrow().is_empty());

    assert!(
        attestation
            .attribute_value(CKA_LABEL as CK_ATTRIBUTE_TYPE)
            .is_some()
    );
    let _ = attestation.size();
    assert!(commands.borrow().is_empty());

    let certificate = attestation
        .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
        .unwrap();
    assert!(crate::certificate_chain::validate(&certificate).is_ok());
    assert_eq!(
        commands
            .borrow()
            .iter()
            .filter(|(command, _)| {
                *command == crate::yubihsm::CommandCode::SignAttestationCertificate as u8
            })
            .count(),
        1
    );
    assert!(
        attestation
            .attribute_value(CKA_SUBJECT as CK_ATTRIBUTE_TYPE)
            .is_some()
    );
    assert_eq!(commands.borrow().len(), 1);
}

#[test]
fn yubihsm_imported_keys_do_not_expose_attestation_objects() {
    let mut slot = crate::yubihsm::tests::make_yubihsm_imported_key_test_slot();
    login_slot(slot.as_mut(), b"0001password").unwrap();
    slot.token_objects(1).unwrap();

    assert!(slot.session_objects(1).unwrap().is_empty());
}

#[test]
fn repeated_slot_list_with_valid_card_handle_is_apdu_free() {
    #[derive(Debug)]
    struct ValidCardHandleConnector {
        refreshes: std::sync::atomic::AtomicUsize,
        commands: std::sync::Mutex<Vec<Vec<u8>>>,
    }

    impl crate::Connector for ValidCardHandleConnector {
        fn as_debug(&self) -> &dyn std::fmt::Debug {
            self
        }

        fn manufacturer(&self) -> &str {
            "Yubico"
        }

        fn product(&self) -> &str {
            "Mock CryptoTokenKit card"
        }

        fn major(&self) -> u8 {
            5
        }

        fn minor(&self) -> u8 {
            72
        }

        fn connection_epoch(&self) -> u64 {
            1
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
            _timeout: std::time::Duration,
        ) -> Result<&'a [u8], crate::Error> {
            self.commands.lock().unwrap().push(send_buffer.to_vec());
            receive_buffer[..2].copy_from_slice(&[0x90, 0x00]);
            Ok(&receive_buffer[..2])
        }

        fn refresh(&self) -> Result<(), crate::Error> {
            self.refreshes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    const SLOT_ID: CK_SLOT_ID = 96;
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        initialize_with_configuration(serde_json::json!({
            "version": 1,
            "hardware": {"discovery": false}
        })),
        CKR_OK as CK_RV
    );

    let transport = std::sync::Arc::new(ValidCardHandleConnector {
        refreshes: std::sync::atomic::AtomicUsize::new(0),
        commands: std::sync::Mutex::new(Vec::new()),
    });
    let identity = crate::device::DeviceIdentity {
        manufacturer: "Yubico".to_owned(),
        product: "YubiKey".to_owned(),
        serial: "12345678".to_owned(),
        hardware_version: None,
        firmware_version: Some((5, 7, 2)),
    };
    let connector = crate::connector::CcidDeviceConnector::new(
        identity,
        transport.clone() as crate::connector::SharedConnector,
    );
    let aid = vec![0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01];
    let applet = std::rc::Rc::new(crate::connector::PcscAppletConnector::new(
        connector.clone() as crate::connector::SharedConnector,
        &aid,
        None,
        connector.reader_state(),
    ));
    let slot = crate::backend::HsmAuthSlot::new_with_device(
        applet,
        aid,
        connector.reader_state().device.clone(),
    );
    install_test_slot_with_backend(SLOT_ID, Box::new(slot));

    let mut first = [0; 128];
    let mut first_count = first.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_GetSlotList(CK_TRUE as CK_BBOOL, first.as_mut_ptr(), &mut first_count),
        CKR_OK as CK_RV
    );
    let mut second = [0; 128];
    let mut second_count = second.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_GetSlotList(CK_TRUE as CK_BBOOL, second.as_mut_ptr(), &mut second_count,),
        CKR_OK as CK_RV
    );

    assert_eq!(first_count, second_count);
    assert_eq!(
        &first[..first_count as usize],
        &second[..second_count as usize]
    );
    assert!(first[..first_count as usize].contains(&SLOT_ID));
    assert_eq!(
        transport
            .refreshes
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    crate::with_context(|ctx| {
        ctx.expire_discovery_refresh_for_test();
        Ok(())
    })
    .unwrap();
    second_count = second.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_GetSlotList(CK_TRUE as CK_BBOOL, second.as_mut_ptr(), &mut second_count),
        CKR_OK as CK_RV
    );
    assert_eq!(
        transport
            .refreshes
            .load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    assert!(transport.commands.lock().unwrap().is_empty());
    assert_eq!(
        crate::connector::Connector::connection_epoch(connector.as_ref()),
        0
    );

    finalize_for_test();
}
