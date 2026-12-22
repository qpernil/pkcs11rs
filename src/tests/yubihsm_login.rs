use super::*;

#[cfg(unix)]
#[test]
fn yubihsm_login_user_wildcard_uses_desktop_pinentry_for_a_null_pin() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let _pinentry = TestPinentry::new("password");

    const SLOT_ID: CK_SLOT_ID = 99;
    install_test_slot_with_backend(
        SLOT_ID,
        crate::yubihsm::tests::make_yubihsm_hsmauth_wildcard_pinentry_test_slot(),
    );
    with_test_slot_context(SLOT_ID, |ctx| {
        ctx.refresh_slot_token_objects(SLOT_ID).unwrap()
    });
    let session = open_test_session(SLOT_ID);
    let mut username = b"pkcs11:".to_vec();
    assert_eq!(
        crate::api::C_LoginUser(
            session,
            CKU_USER as CK_USER_TYPE,
            std::ptr::null_mut(),
            0,
            username.as_mut_ptr(),
            username.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

fn assert_yubihsm_auth_login_failure_through_both_apis(
    failure: crate::yubihsm::tests::YubiHsmAuthFailure,
) {
    const SLOT_ID: CK_SLOT_ID = 99;
    for api in YubiHsmLoginApi::ALL {
        finalize_for_test();
        assert_eq!(
            crate::api::C_Initialize(::std::ptr::null_mut()),
            CKR_OK as CK_RV
        );
        let slot = crate::yubihsm::tests::make_yubihsm_hsmauth_login_failure_test_slot(failure);
        install_test_slot_with_backend(SLOT_ID, slot);
        let session = open_test_session(SLOT_ID);

        assert_eq!(
            api.call(session, failure.failed_username(), b"password"),
            failure.expected_login_error(),
            "{api:?} unexpectedly handled {failure:?}"
        );
        with_test_slot_context(SLOT_ID, |context| {
            assert_eq!(context.login_role, None);
            assert!(!context.slot.login_is_active());
        });
    }
    finalize_for_test();
}

fn assert_failed_hsmauth_public_discovery_through_both_login_apis(
    failure: crate::yubihsm::tests::YubiHsmAuthFailure,
) {
    const SLOT_ID: CK_SLOT_ID = 99;
    for api in YubiHsmLoginApi::ALL {
        finalize_for_test();
        assert_eq!(
            crate::api::C_Initialize(::std::ptr::null_mut()),
            CKR_OK as CK_RV
        );
        let (slot, successful_username) =
            crate::yubihsm::tests::make_yubihsm_hsmauth_public_discovery_failure_test_slot(failure);
        install_test_slot_with_backend(SLOT_ID, slot);
        with_test_slot_context(SLOT_ID, |context| {
            context.refresh_slot_token_objects(SLOT_ID).unwrap();
        });
        assert_public_certificates_profile(SLOT_ID);

        let session = open_test_session(SLOT_ID);
        assert_eq!(
            api.call(session, successful_username, b"password"),
            CKR_OK as CK_RV,
            "{api:?} could not log in after {failure:?} public discovery"
        );
        with_test_slot_context(SLOT_ID, |context| {
            assert_eq!(context.login_role, Some(crate::LoginRole::User));
            assert!(context.slot.login_is_active());
        });
        assert_public_certificates_profile(SLOT_ID);
        assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    }
    finalize_for_test();
}

#[test]
fn unknown_hsmauth_authkey_is_consistent_across_login_apis() {
    let _guard = TEST_LOCK.lock().unwrap();
    let failure = crate::yubihsm::tests::YubiHsmAuthFailure::UnknownAuthenticationKey;
    assert_yubihsm_auth_login_failure_through_both_apis(failure);
    assert_failed_hsmauth_public_discovery_through_both_login_apis(failure);
}

#[test]
fn missing_hsmauth_credential_is_consistent_across_login_apis() {
    let _guard = TEST_LOCK.lock().unwrap();
    let failure = crate::yubihsm::tests::YubiHsmAuthFailure::MissingCredential;
    assert_yubihsm_auth_login_failure_through_both_apis(failure);
    assert_failed_hsmauth_public_discovery_through_both_login_apis(failure);
}

#[test]
fn missing_hsmauth_slot_is_consistent_across_login_apis() {
    let _guard = TEST_LOCK.lock().unwrap();
    let failure = crate::yubihsm::tests::YubiHsmAuthFailure::MissingSlot;
    assert_yubihsm_auth_login_failure_through_both_apis(failure);
    assert_failed_hsmauth_public_discovery_through_both_login_apis(failure);
}

#[test]
fn hsmauth_secure_channel_fault_is_consistent_across_login_apis() {
    let _guard = TEST_LOCK.lock().unwrap();
    let failure = crate::yubihsm::tests::YubiHsmAuthFailure::SecureChannel;
    assert_yubihsm_auth_login_failure_through_both_apis(failure);
    assert_failed_hsmauth_public_discovery_through_both_login_apis(failure);
}

fn assert_channel_diagnostic(session: CK_SESSION_HANDLE, expected: &str) {
    let mut len = 0;
    assert_eq!(
        crate::api::PKCS11RS_GetSecureChannel(session, std::ptr::null_mut(), &mut len),
        CKR_OK as CK_RV
    );
    assert_eq!(len as usize, expected.len());
    let mut value = vec![0xff; len as usize + 1];
    let mut short = len - 1;
    assert_eq!(
        crate::api::PKCS11RS_GetSecureChannel(session, value.as_mut_ptr(), &mut short),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(short, len);
    assert!(value.iter().all(|v| *v == 0xff));
    assert_eq!(
        crate::api::PKCS11RS_GetSecureChannel(session, value.as_mut_ptr(), &mut len),
        CKR_OK as CK_RV
    );
    assert_eq!(&value[..len as usize], expected.as_bytes());
    assert_eq!(value[len as usize], 0xff);
    assert_eq!(
        crate::api::PKCS11RS_GetSecureChannel(session, value.as_mut_ptr(), std::ptr::null_mut()),
        CKR_ARGUMENTS_BAD as CK_RV
    );
}

#[test]
fn yubihsm_symmetric_channel_diagnostics_follow_login_and_logout() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(99, slot);
    let session = open_test_session(99);
    assert_channel_diagnostic(session, "none");
    assert_eq!(
        YubiHsmLoginApi::ALL[0].call(session, b"0001", b"password"),
        CKR_OK as CK_RV
    );
    let count = commands.borrow().len();
    assert_channel_diagnostic(session, "scp03");
    assert_eq!(commands.borrow().len(), count);
    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    assert_channel_diagnostic(session, "none");
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    let mut len = 0;
    assert_eq!(
        crate::api::PKCS11RS_GetSecureChannel(session, std::ptr::null_mut(), &mut len),
        CKR_SESSION_HANDLE_INVALID as CK_RV
    );
    finalize_for_test();
}

#[test]
fn yubihsm_abi_login_apis_accept_asymmetric_authentication_keys() {
    let _guard = TEST_LOCK.lock().unwrap();
    const SLOT_ID: CK_SLOT_ID = 99;
    for api in YubiHsmLoginApi::ALL {
        finalize_for_test();
        assert_eq!(
            crate::api::C_Initialize(::std::ptr::null_mut()),
            CKR_OK as CK_RV
        );
        let (slot, commands, _, _trust) =
            crate::yubihsm::tests::make_yubihsm_asymmetric_test_slot();
        install_test_slot_with_backend(SLOT_ID, slot);
        let session = open_test_session(SLOT_ID);

        assert_channel_diagnostic(session, "none");
        assert_eq!(api.call(session, b"0001", b"password"), CKR_OK as CK_RV);
        let command_count = commands.borrow().len();
        assert_channel_diagnostic(session, "scp11");
        let mut description_len = 0;
        assert_eq!(
            crate::api::PKCS11RS_GetAuthenticatedCredential(
                session,
                std::ptr::null_mut(),
                &mut description_len,
            ),
            CKR_OK as CK_RV
        );
        let mut description = vec![0; description_len as usize];
        assert_eq!(
            crate::api::PKCS11RS_GetAuthenticatedCredential(
                session,
                description.as_mut_ptr(),
                &mut description_len,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(
            String::from_utf8(description).unwrap(),
            "pkcs11:?pkcs11rs-direct=direct&pkcs11rs-authkey=0001"
        );
        assert_eq!(commands.borrow().len(), command_count);
        assert!(
            commands
                .borrow()
                .iter()
                .any(|(command, _)| *command == crate::yubihsm::CommandCode::ListObjects as u8)
        );
        assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
        assert_channel_diagnostic(session, "none");
        let mut len = 4;
        let mut value = [0; 4];
        assert_eq!(
            crate::api::PKCS11RS_GetAuthenticatedCredential(session, value.as_mut_ptr(), &mut len),
            CKR_OK as CK_RV
        );
        assert_eq!(&value, b"none");
    }
    finalize_for_test();
}
