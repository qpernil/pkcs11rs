use super::*;

#[test]
fn hsmauth_object_search_reuses_inventory_until_the_connection_changes() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (connector, session) = install_hsmauth_admin_slot();

    let find = || {
        assert_eq!(
            crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
            CKR_OK as CK_RV
        );
        assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);
    };

    find();
    assert_eq!(connector.commands.borrow().len(), 3);
    find();
    assert_eq!(connector.commands.borrow().len(), 3);

    assert_eq!(
        crate::api::PKCS11RS_RefreshTokenObjects(HSMAUTH_ADMIN_SLOT_ID),
        CKR_OK as CK_RV
    );
    assert_eq!(connector.commands.borrow().len(), 6);
    find();
    assert_eq!(connector.commands.borrow().len(), 6);

    connector.connection_epoch.set(1);
    find();
    assert_eq!(connector.commands.borrow().len(), 9);

    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

fn assert_short_tlv(command: &crate::CommandApdu, tag: u8, value: &[u8]) {
    let expected = [&[tag, value.len() as u8][..], value].concat();
    assert!(
        command
            .data
            .windows(expected.len())
            .any(|candidate| candidate == expected),
        "command {:02x} lacks TLV {:02x}={:02x?}",
        command.ins,
        tag,
        value
    );
}

#[cfg(unix)]
#[test]
fn hsmauth_administration_prompts_for_each_omitted_management_password() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let pinentry = TestPinentry::new("admin");
    let (connector, session) = install_hsmauth_admin_slot();

    assert_eq!(connector.secure_channel_starts.get(), 0);

    let label = b"prompted";
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthDeleteCredential(
            session,
            std::ptr::null(),
            0,
            label.as_ptr(),
            label.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let commands = connector.commands.borrow();
    let delete = commands.iter().find(|command| command.ins == 0x02).unwrap();
    let mut management_key = [0; 16];
    management_key[..5].copy_from_slice(b"admin");
    assert_short_tlv(delete, 0x7b, &management_key);
    drop(commands);

    // Change the prompt response at the same configured executable path. A
    // cached credential would still send "admin" on the following command.
    let script = std::fs::read_to_string(&pinentry.path).unwrap();
    std::fs::write(&pinentry.path, script.replace("D admin", "D replacement")).unwrap();
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthDeleteCredential(
            session,
            std::ptr::null(),
            0,
            label.as_ptr(),
            label.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let commands = connector.commands.borrow();
    let deletes: Vec<_> = commands
        .iter()
        .filter(|command| command.ins == 0x02)
        .collect();
    assert_eq!(deletes.len(), 2);
    management_key.fill(0);
    management_key[..11].copy_from_slice(b"replacement");
    assert_short_tlv(deletes[1], 0x7b, &management_key);
    drop(commands);

    assert_eq!(
        crate::api::C_Logout(session),
        CKR_USER_NOT_LOGGED_IN as CK_RV
    );
    finalize_for_test();
}

#[test]
fn hsmauth_user_login_is_unsupported_without_consuming_retries() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (connector, session) = install_hsmauth_admin_slot();

    let mut token_info = CK_TOKEN_INFO::default();
    assert_eq!(
        crate::api::C_GetTokenInfo(HSMAUTH_ADMIN_SLOT_ID, &mut token_info),
        CKR_OK as CK_RV
    );
    assert_eq!(token_info.ulMinPinLen, 0);
    assert_eq!(token_info.ulMaxPinLen, 32);

    assert_eq!(token_info.flags & CKF_LOGIN_REQUIRED as CK_FLAGS, 0);
    let calls = connector.commands.borrow().len();
    let mut nonempty = *b"ignored";
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            nonempty.as_mut_ptr(),
            nonempty.len() as CK_ULONG,
        ),
        CKR_USER_TYPE_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_Login(session, CKU_USER as CK_USER_TYPE, ::std::ptr::null_mut(), 0,),
        CKR_USER_TYPE_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_Logout(session),
        CKR_USER_NOT_LOGGED_IN as CK_RV
    );
    let mut ignored = [0xff];
    assert_eq!(
        crate::api::C_Login(session, CKU_USER as CK_USER_TYPE, ignored.as_mut_ptr(), 0,),
        CKR_USER_TYPE_INVALID as CK_RV
    );
    assert_eq!(connector.secure_channel_starts.get(), 0);
    assert_eq!(connector.commands.borrow().len(), calls);

    finalize_for_test();
}

#[test]
fn hsmauth_administration_uses_only_each_calls_management_password() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (connector, session) = install_hsmauth_admin_slot();

    assert_eq!(connector.secure_channel_starts.get(), 0);

    let label = b"derived-symmetric";
    let derivation_password = "lösenord".as_bytes();
    let credential_password = b"access";
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthPutDerivedSymmetricCredential(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as CK_ULONG,
            derivation_password.as_ptr(),
            derivation_password.len() as CK_ULONG,
            credential_password.as_ptr(),
            credential_password.len() as CK_ULONG,
            CK_TRUE as CK_BBOOL,
        ),
        CKR_OK as CK_RV
    );

    let commands = connector.commands.borrow();
    let put = commands.iter().find(|command| command.ins == 0x01).unwrap();
    let mut management_key = [0; 16];
    management_key[..5].copy_from_slice(b"admin");
    assert_short_tlv(put, 0x7b, &management_key);
    let keys = crate::yubico_password_kdf(derivation_password).unwrap();
    assert_short_tlv(put, 0x75, &keys[..16]);
    assert_short_tlv(put, 0x76, &keys[16..]);
    let mut access_key = [0; 16];
    access_key[..credential_password.len()].copy_from_slice(credential_password);
    assert_short_tlv(put, 0x73, &access_key);
    assert_short_tlv(put, 0x7a, &[1]);
    drop(commands);

    let new_management_password = b"new-admin";
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthChangeManagementPassword(
            session,
            b"admin".as_ptr(),
            5,
            new_management_password.as_ptr(),
            new_management_password.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthDeleteCredential(
            session,
            new_management_password.as_ptr(),
            new_management_password.len() as _,
            label.as_ptr(),
            label.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let commands = connector.commands.borrow();
    let delete = commands
        .iter()
        .rev()
        .find(|command| command.ins == 0x02)
        .unwrap();
    let mut new_management_key = [0; 16];
    new_management_key[..new_management_password.len()].copy_from_slice(new_management_password);
    assert_short_tlv(delete, 0x7b, &new_management_key);
    drop(commands);

    assert_eq!(
        crate::api::C_Logout(session),
        CKR_USER_NOT_LOGGED_IN as CK_RV
    );
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthDeleteCredential(
            session,
            new_management_password.as_ptr(),
            new_management_password.len() as _,
            label.as_ptr(),
            label.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    finalize_for_test();
}

#[test]
fn hsmauth_asymmetric_administration_uses_the_yubihsm_p256_derivation() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (connector, session) = install_hsmauth_admin_slot();

    let label = b"derived-asymmetric";
    let derivation_password = b"password";
    let credential_password = b"entry";
    let mut public_key_len = 0;
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthPutDerivedAsymmetricCredential(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as CK_ULONG,
            derivation_password.as_ptr(),
            derivation_password.len() as CK_ULONG,
            credential_password.as_ptr(),
            credential_password.len() as CK_ULONG,
            CK_FALSE as CK_BBOOL,
            ::std::ptr::null_mut(),
            &mut public_key_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(public_key_len, 65);
    assert!(connector.commands.borrow().is_empty());

    let mut public_key = [0; 65];
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthPutDerivedAsymmetricCredential(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as CK_ULONG,
            derivation_password.as_ptr(),
            derivation_password.len() as CK_ULONG,
            credential_password.as_ptr(),
            credential_password.len() as CK_ULONG,
            CK_FALSE as CK_BBOOL,
            public_key.as_mut_ptr(),
            &mut public_key_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(public_key, HSMAUTH_TEST_PUBLIC_KEY);

    let commands = connector.commands.borrow();
    let put = commands.iter().find(|command| command.ins == 0x01).unwrap();
    let key = crate::yubico_kdf::yubico_password_p256_key(derivation_password).unwrap();
    let private_key = key.serialized().unwrap();
    assert_short_tlv(put, 0x7d, &private_key);
    assert_short_tlv(put, 0x74, &[39]);
    drop(commands);

    connector.reject_next_management_command.set(true);
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthDeleteCredential(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as CK_ULONG,
        ),
        CKR_PIN_INCORRECT as CK_RV
    );
    let mut info = CK_SESSION_INFO::default();
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.state, CKS_RW_PUBLIC_SESSION as CK_STATE);
    finalize_for_test();
}

#[test]
fn hsmauth_explicit_symmetric_import_validates_inputs_and_encodes_policy() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (connector, session) = install_hsmauth_admin_slot();

    let enc = [0x11; 16];
    let mac = [0x22; 16];
    let import = |label: &[u8], enc: &[u8], mac: &[u8], password: &[u8], touch| {
        crate::api::PKCS11RS_HsmAuthPutSymmetricCredential(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as _,
            enc.as_ptr(),
            enc.len() as _,
            mac.as_ptr(),
            mac.len() as _,
            password.as_ptr(),
            password.len() as _,
            touch,
        )
    };
    for (enc, mac) in [(&enc[..15], &mac[..]), (&enc[..], &mac[..15])] {
        assert_eq!(
            import(b"explicit", enc, mac, b"access", 1),
            CKR_KEY_SIZE_RANGE as CK_RV
        );
    }
    for label in [&b""[..], &b"bad\nlabel"[..], &[0xff][..], &[b'x'; 65][..]] {
        assert_eq!(
            import(label, &enc, &mac, b"access", 1),
            CKR_ARGUMENTS_BAD as CK_RV
        );
    }
    assert_eq!(
        import(b"explicit", &enc, &mac, &[0xff], 1),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert_eq!(
        import(b"explicit", &enc, &mac, &[b'x'; 17], 1),
        CKR_PIN_LEN_RANGE as CK_RV
    );
    assert_eq!(
        import(b"explicit", &enc, &mac, b"access", 2),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthPutSymmetricCredential(
            session,
            b"admin".as_ptr(),
            5,
            b"explicit".as_ptr(),
            8,
            std::ptr::null(),
            16,
            mac.as_ptr(),
            16,
            b"access".as_ptr(),
            6,
            1,
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert!(connector.commands.borrow().is_empty());

    assert_eq!(
        import(b"explicit", &enc, &mac, b"access", 1),
        CKR_OK as CK_RV
    );
    let commands = connector.commands.borrow();
    let put = commands.iter().find(|command| command.ins == 0x01).unwrap();
    assert_short_tlv(put, 0x71, b"explicit");
    assert_short_tlv(put, 0x74, &[38]);
    assert_short_tlv(put, 0x75, &enc);
    assert_short_tlv(put, 0x76, &mac);
    assert_short_tlv(put, 0x7b, b"admin\0\0\0\0\0\0\0\0\0\0\0");
    assert_short_tlv(put, 0x73, b"access\0\0\0\0\0\0\0\0\0\0");
    assert_short_tlv(put, 0x7a, &[1]);
    // Successful administration refreshes the inventory without another login.
    assert!(commands.iter().any(|command| command.ins == 0x05));
    drop(commands);
    finalize_for_test();
}

#[test]
fn hsmauth_asymmetric_import_and_generation_have_nonmutating_buffer_queries() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (connector, session) = install_hsmauth_admin_slot();

    let mut private_key = [0; 32];
    private_key[31] = 1;
    for generated in [false, true] {
        connector.commands.borrow_mut().clear();
        let call = |label: &[u8], password: &[u8], touch, output, len| {
            if generated {
                crate::api::PKCS11RS_HsmAuthGenerateAsymmetricCredential(
                    session,
                    b"admin".as_ptr(),
                    5,
                    label.as_ptr(),
                    label.len() as _,
                    password.as_ptr(),
                    password.len() as _,
                    touch,
                    output,
                    len,
                )
            } else {
                crate::api::PKCS11RS_HsmAuthPutAsymmetricCredential(
                    session,
                    b"admin".as_ptr(),
                    5,
                    label.as_ptr(),
                    label.len() as _,
                    private_key.as_ptr(),
                    32,
                    password.as_ptr(),
                    password.len() as _,
                    touch,
                    output,
                    len,
                )
            }
        };
        assert_eq!(
            call(
                b"asymmetric",
                b"access",
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            CKR_ARGUMENTS_BAD as CK_RV
        );
        let mut len = 0;
        assert_eq!(
            call(b"asymmetric", b"access", 0, std::ptr::null_mut(), &mut len),
            CKR_OK as CK_RV
        );
        assert_eq!(len, 65);
        let mut output = [0xa5; 66];
        len = 64;
        assert_eq!(
            call(b"asymmetric", b"access", 0, output.as_mut_ptr(), &mut len),
            CKR_BUFFER_TOO_SMALL as CK_RV
        );
        assert_eq!(len, 65);
        assert_eq!(output, [0xa5; 66]);
        assert_eq!(
            call(&[0xff], b"access", 0, output.as_mut_ptr(), &mut len),
            CKR_ARGUMENTS_BAD as CK_RV
        );
        assert_eq!(
            call(b"asymmetric", &[b'x'; 17], 0, output.as_mut_ptr(), &mut len),
            CKR_PIN_LEN_RANGE as CK_RV
        );
        assert_eq!(
            call(b"asymmetric", b"access", 2, output.as_mut_ptr(), &mut len),
            CKR_ARGUMENTS_BAD as CK_RV
        );
        assert!(connector.commands.borrow().is_empty());

        len = output.len() as _;
        assert_eq!(
            call(b"asymmetric", b"access", 0, output.as_mut_ptr(), &mut len),
            CKR_OK as CK_RV
        );
        assert_eq!(len, 65);
        assert_eq!(&output[..65], &HSMAUTH_TEST_PUBLIC_KEY);
        assert_eq!(output[65], 0xa5);
        let commands = connector.commands.borrow();
        let put = commands.iter().find(|command| command.ins == 0x01).unwrap();
        assert_short_tlv(put, 0x71, b"asymmetric");
        assert_short_tlv(put, 0x74, &[39]);
        assert_short_tlv(put, 0x7d, if generated { &[] } else { &private_key[..] });
        assert_short_tlv(put, 0x73, b"access\0\0\0\0\0\0\0\0\0\0");
        assert_short_tlv(put, 0x7a, &[0]);
        let get_public = commands.iter().find(|command| command.ins == 0x0a).unwrap();
        assert_short_tlv(get_public, 0x71, b"asymmetric");
    }
    connector.commands.borrow_mut().clear();
    let mut len = 65;
    let mut output = [0xa5; 65];
    for (key, key_len, expected) in [
        (private_key.as_ptr(), 31, CKR_KEY_SIZE_RANGE),
        (std::ptr::null(), 32, CKR_ARGUMENTS_BAD),
    ] {
        assert_eq!(
            crate::api::PKCS11RS_HsmAuthPutAsymmetricCredential(
                session,
                b"admin".as_ptr(),
                5,
                b"asymmetric".as_ptr(),
                10,
                key,
                key_len,
                b"access".as_ptr(),
                6,
                0,
                output.as_mut_ptr(),
                &mut len,
            ),
            expected as CK_RV
        );
    }
    assert_eq!(output, [0xa5; 65]);
    assert!(connector.commands.borrow().is_empty());
    finalize_for_test();
}

#[test]
fn hsmauth_credential_password_change_requires_a_credential_for_each_command() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (connector, session) = install_hsmauth_admin_slot();

    let change = |label: &[u8], password: &[u8]| {
        crate::api::PKCS11RS_HsmAuthChangeCredentialPassword(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as _,
            password.as_ptr(),
            password.len() as _,
        )
    };
    assert_eq!(change(&[0xff], b"new-access"), CKR_ARGUMENTS_BAD as CK_RV);
    assert_eq!(change(b"entry", &[0xff]), CKR_ARGUMENTS_BAD as CK_RV);
    assert_eq!(change(b"entry", &[b'x'; 17]), CKR_PIN_LEN_RANGE as CK_RV);
    assert!(connector.commands.borrow().is_empty());
    assert_eq!(change(b"entry", b"new-access"), CKR_OK as CK_RV);
    let commands = connector.commands.borrow();
    let change_command = commands.iter().find(|command| command.ins == 0x0b).unwrap();
    assert_eq!((change_command.p1, change_command.p2), (1, 0));
    assert_short_tlv(change_command, 0x71, b"entry");
    assert_short_tlv(change_command, 0x7b, b"admin\0\0\0\0\0\0\0\0\0\0\0");
    assert_short_tlv(change_command, 0x73, b"new-access\0\0\0\0\0\0");
    drop(commands);
    connector.reject_next_management_command.set(true);
    assert_eq!(change(b"entry", b"replacement"), CKR_PIN_INCORRECT as CK_RV);
    let mut info = CK_SESSION_INFO::default();
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.state, CKS_RW_PUBLIC_SESSION as CK_STATE);
    let command_count = connector.commands.borrow().len();
    assert_eq!(change(b"entry", b"replacement"), CKR_OK as CK_RV);
    assert!(connector.commands.borrow().len() > command_count);
    finalize_for_test();
}

#[test]
fn hsmauth_reset_clears_secure_channel_without_a_login() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (connector, session) = install_hsmauth_admin_slot();

    let clears_before_reset = connector.secure_channel_clears.get();
    assert_eq!(crate::api::PKCS11RS_HsmAuthReset(session), CKR_OK as CK_RV);
    let commands = connector.commands.borrow();
    assert_eq!(commands.iter().filter(|c| c.ins == 0x06).count(), 1);
    assert_eq!(
        (commands[0].ins, commands[0].p1, commands[0].p2),
        (0x06, 0xde, 0xad)
    );
    assert!(commands[0].data.is_empty());
    drop(commands);
    let mut info = CK_SESSION_INFO::default();
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.state, CKS_RW_PUBLIC_SESSION as CK_STATE);
    assert!(connector.secure_channel_clears.get() > clears_before_reset);
    assert_eq!(crate::api::PKCS11RS_HsmAuthReset(session), CKR_OK as CK_RV);
    assert_eq!(
        connector
            .commands
            .borrow()
            .iter()
            .filter(|c| c.ins == 0x06)
            .count(),
        2
    );
    assert_eq!(
        crate::api::C_Logout(session),
        CKR_USER_NOT_LOGGED_IN as CK_RV
    );
    finalize_for_test();
}

fn assert_hsmauth_admin_exports_rejected(session: CK_SESSION_HANDLE, expected: CK_RV) {
    let label = b"entry";
    let key = [1; 32];
    let password = b"access";
    let mut output = [0xa5; 65];
    let mut len = output.len() as CK_ULONG;
    let results = [
        crate::api::PKCS11RS_HsmAuthPutSymmetricCredential(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as _,
            key.as_ptr(),
            16,
            key.as_ptr(),
            16,
            password.as_ptr(),
            password.len() as _,
            0,
        ),
        crate::api::PKCS11RS_HsmAuthPutAsymmetricCredential(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as _,
            key.as_ptr(),
            32,
            password.as_ptr(),
            password.len() as _,
            0,
            output.as_mut_ptr(),
            &mut len,
        ),
        crate::api::PKCS11RS_HsmAuthGenerateAsymmetricCredential(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as _,
            password.as_ptr(),
            password.len() as _,
            0,
            output.as_mut_ptr(),
            &mut len,
        ),
        crate::api::PKCS11RS_HsmAuthChangeCredentialPassword(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as _,
            password.as_ptr(),
            password.len() as _,
        ),
        crate::api::PKCS11RS_HsmAuthReset(session),
    ];
    assert_eq!(results, [expected; 5]);
    assert_eq!(output, [0xa5; 65]);
    // Length queries must validate the native read/write session too.
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthPutAsymmetricCredential(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as _,
            key.as_ptr(),
            32,
            password.as_ptr(),
            password.len() as _,
            0,
            std::ptr::null_mut(),
            &mut len,
        ),
        expected
    );
    assert_eq!(
        crate::api::PKCS11RS_HsmAuthGenerateAsymmetricCredential(
            session,
            b"admin".as_ptr(),
            5,
            label.as_ptr(),
            label.len() as _,
            password.as_ptr(),
            password.len() as _,
            0,
            std::ptr::null_mut(),
            &mut len,
        ),
        expected
    );
}

#[test]
fn hsmauth_admin_exports_require_a_valid_native_read_write_session() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (connector, _session) = install_hsmauth_admin_slot();
    assert_hsmauth_admin_exports_rejected(
        CK_SESSION_HANDLE::MAX,
        CKR_SESSION_HANDLE_INVALID as CK_RV,
    );
    let mut read_only = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            HSMAUTH_ADMIN_SLOT_ID,
            CKF_SERIAL_SESSION as _,
            std::ptr::null_mut(),
            None,
            &mut read_only,
        ),
        CKR_OK as CK_RV
    );
    assert_hsmauth_admin_exports_rejected(read_only, CKR_SESSION_READ_ONLY as CK_RV);
    assert_eq!(crate::api::C_CloseSession(read_only), CKR_OK as CK_RV);
    install_test_slot(96);
    let unsupported = open_test_session(96);
    assert_hsmauth_admin_exports_rejected(unsupported, CKR_FUNCTION_NOT_SUPPORTED as CK_RV);
    assert!(connector.commands.borrow().is_empty());
    assert_eq!(connector.secure_channel_starts.get(), 0);
    finalize_for_test();
}

#[derive(Clone, Copy, Debug)]
enum HsmAuthAdminExport {
    Symmetric,
    DerivedSymmetric,
    Asymmetric,
    DerivedAsymmetric,
    Generate,
    Delete,
    CredentialPassword,
    ManagementPassword,
    Reset,
}

impl HsmAuthAdminExport {
    const ALL: [Self; 9] = [
        Self::Symmetric,
        Self::DerivedSymmetric,
        Self::Asymmetric,
        Self::DerivedAsymmetric,
        Self::Generate,
        Self::Delete,
        Self::CredentialPassword,
        Self::ManagementPassword,
        Self::Reset,
    ];

    fn instruction(self) -> u8 {
        match self {
            Self::Delete => 0x02,
            Self::CredentialPassword => 0x0b,
            Self::ManagementPassword => 0x08,
            Self::Reset => 0x06,
            _ => 0x01,
        }
    }

    fn call(self, session: CK_SESSION_HANDLE, output: CK_BYTE_PTR, len: CK_ULONG_PTR) -> CK_RV {
        use crate::api::*;
        let label = b"entry";
        let key = [1; 32];
        let password = b"access";
        match self {
            Self::Symmetric => PKCS11RS_HsmAuthPutSymmetricCredential(
                session,
                b"admin".as_ptr(),
                5,
                label.as_ptr(),
                5,
                key.as_ptr(),
                16,
                key.as_ptr(),
                16,
                password.as_ptr(),
                6,
                0,
            ),
            Self::DerivedSymmetric => PKCS11RS_HsmAuthPutDerivedSymmetricCredential(
                session,
                b"admin".as_ptr(),
                5,
                label.as_ptr(),
                5,
                password.as_ptr(),
                6,
                password.as_ptr(),
                6,
                0,
            ),
            Self::Asymmetric => PKCS11RS_HsmAuthPutAsymmetricCredential(
                session,
                b"admin".as_ptr(),
                5,
                label.as_ptr(),
                5,
                key.as_ptr(),
                32,
                password.as_ptr(),
                6,
                0,
                output,
                len,
            ),
            Self::DerivedAsymmetric => PKCS11RS_HsmAuthPutDerivedAsymmetricCredential(
                session,
                b"admin".as_ptr(),
                5,
                label.as_ptr(),
                5,
                password.as_ptr(),
                6,
                password.as_ptr(),
                6,
                0,
                output,
                len,
            ),
            Self::Generate => PKCS11RS_HsmAuthGenerateAsymmetricCredential(
                session,
                b"admin".as_ptr(),
                5,
                label.as_ptr(),
                5,
                password.as_ptr(),
                6,
                0,
                output,
                len,
            ),
            Self::Delete => {
                PKCS11RS_HsmAuthDeleteCredential(session, b"admin".as_ptr(), 5, label.as_ptr(), 5)
            }
            Self::CredentialPassword => PKCS11RS_HsmAuthChangeCredentialPassword(
                session,
                b"admin".as_ptr(),
                5,
                label.as_ptr(),
                5,
                password.as_ptr(),
                6,
            ),
            Self::ManagementPassword => PKCS11RS_HsmAuthChangeManagementPassword(
                session,
                b"admin".as_ptr(),
                5,
                password.as_ptr(),
                6,
            ),
            Self::Reset => PKCS11RS_HsmAuthReset(session),
        }
    }
}

#[test]
fn hsmauth_admin_exports_report_blocked_management_authentication_without_replay() {
    let _guard = TEST_LOCK.lock().unwrap();
    for operation in HsmAuthAdminExport::ALL {
        for status in [0x63c0, 0x6983] {
            finalize_for_test();
            assert_eq!(
                crate::api::C_Initialize(std::ptr::null_mut()),
                CKR_OK as CK_RV
            );
            let (connector, session) = install_hsmauth_admin_slot();

            connector
                .next_status
                .set(Some((operation.instruction(), status)));
            let mut output = [0xa5; 65];
            let mut len = 65;
            assert_eq!(
                operation.call(session, output.as_mut_ptr(), &mut len),
                CKR_PIN_LOCKED as CK_RV,
                "{operation:?} status {status:04x}"
            );
            assert_eq!(output, [0xa5; 65]);
            let mut info = CK_SESSION_INFO::default();
            assert_eq!(
                crate::api::C_GetSessionInfo(session, &mut info),
                CKR_OK as CK_RV
            );
            assert_eq!(info.state, CKS_RW_PUBLIC_SESSION as CK_STATE);
            assert_eq!(
                connector
                    .commands
                    .borrow()
                    .iter()
                    .filter(|c| c.ins == operation.instruction())
                    .count(),
                1,
                "failed commands must not be replayed"
            );
        }
    }
    finalize_for_test();
}

#[test]
fn hsmauth_admin_exports_propagate_transport_failures_without_replaying_mutations() {
    let _guard = TEST_LOCK.lock().unwrap();
    for operation in HsmAuthAdminExport::ALL {
        finalize_for_test();
        assert_eq!(
            crate::api::C_Initialize(std::ptr::null_mut()),
            CKR_OK as CK_RV
        );
        let (connector, session) = install_hsmauth_admin_slot();

        connector
            .fail_next_transport
            .set(Some(operation.instruction()));
        let mut output = [0xa5; 65];
        let mut len = 65;
        assert_eq!(
            operation.call(session, output.as_mut_ptr(), &mut len),
            CKR_DEVICE_ERROR as CK_RV,
            "{operation:?}"
        );
        assert_eq!(output, [0xa5; 65]);
        assert_eq!(connector.commands.borrow().len(), 1);
        assert_eq!(
            crate::api::C_Logout(session),
            CKR_USER_NOT_LOGGED_IN as CK_RV
        );
    }
    finalize_for_test();
}

#[test]
fn hsmauth_asymmetric_exports_reject_malformed_device_public_keys_without_writing_output() {
    let _guard = TEST_LOCK.lock().unwrap();
    for operation in [
        HsmAuthAdminExport::Asymmetric,
        HsmAuthAdminExport::DerivedAsymmetric,
        HsmAuthAdminExport::Generate,
    ] {
        for response in [vec![4; 64], vec![5; 65], vec![0; 65]] {
            finalize_for_test();
            assert_eq!(
                crate::api::C_Initialize(std::ptr::null_mut()),
                CKR_OK as CK_RV
            );
            let (connector, session) = install_hsmauth_admin_slot();

            *connector.public_key_override.borrow_mut() = Some(response);
            let mut output = [0xa5; 65];
            let mut len = 65;
            assert_eq!(
                operation.call(session, output.as_mut_ptr(), &mut len),
                CKR_DATA_INVALID as CK_RV,
                "{operation:?}"
            );
            assert_eq!(output, [0xa5; 65]);
            assert_eq!(len, 65);
            assert_eq!(
                connector
                    .commands
                    .borrow()
                    .iter()
                    .filter(|command| command.ins == 0x01)
                    .count(),
                1
            );
        }
    }
    finalize_for_test();
}
