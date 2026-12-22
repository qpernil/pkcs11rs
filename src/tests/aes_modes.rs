use super::*;

#[test]
fn software_aes_blocks_match_nist_vectors_for_every_key_size() {
    let plaintext = test_hex(concat!(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51"
    ));
    // NIST SP 800-38A, Appendix F.1, first two blocks for AES-128,
    // AES-192, and AES-256.
    for (key, expected) in [
        (
            "2b7e151628aed2a6abf7158809cf4f3c",
            concat!(
                "3ad77bb40d7a3660a89ecaf32466ef97",
                "f5d3d58503b9699de785895a96fdbaaf"
            ),
        ),
        (
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            concat!(
                "bd334f1d6e45f25ff712a214571fa5cc",
                "974104846d0ad3ad7734ecb3ecee4eef"
            ),
        ),
        (
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            concat!(
                "f3eed1bdb5d2a03c064b5a7e3db181f8",
                "591ccb10d410ed26dc5ba74a31362870"
            ),
        ),
    ] {
        let key = test_hex(key);
        let expected = test_hex(expected);
        let encrypted = crate::api::software_crypt_ecb_blocks(&key, &plaintext, true).unwrap();
        assert_eq!(encrypted, expected);
        assert_eq!(
            crate::api::software_crypt_ecb_blocks(&key, &encrypted, false).unwrap(),
            plaintext
        );
    }
}

fn assert_pkcs11_aes_vector(
    session: CK_SESSION_HANDLE,
    key: CK_OBJECT_HANDLE,
    mechanism_type: CK_MECHANISM_TYPE,
    iv: Option<&mut [u8; 16]>,
    plaintext: &[u8],
    ciphertext: &[u8],
) {
    let (parameter, parameter_len) = match iv {
        Some(iv) => (iv.as_mut_ptr().cast(), iv.len() as CK_ULONG),
        None => (std::ptr::null_mut(), 0),
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: mechanism_type,
        pParameter: parameter,
        ulParameterLen: parameter_len,
    };
    assert_pkcs11_aes_mechanism_vector(session, key, &mut mechanism, plaintext, ciphertext);
}

#[test]
fn yubihsm_aes_block_modes_match_standard_vectors() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, _, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );
    let mut pin = *b"0001password";
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let key = insert_yubihsm_aes_test_object(SLOT_ID, crate::yubihsm::tests::NIST_AES_KEY_ID);

    // NIST SP 800-38A, Appendices F.1.1/F.1.2 and F.2.1/F.2.2.
    let plaintext = test_hex(concat!(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "f69f2445df4f9b17ad2b417be66c3710"
    ));
    let ecb_ciphertext = test_hex(concat!(
        "3ad77bb40d7a3660a89ecaf32466ef97",
        "f5d3d58503b9699de785895a96fdbaaf",
        "43b1cd7f598ece23881b00e3ed030688",
        "7b0c785e27e8ad3f8223207104725dd4"
    ));
    assert_pkcs11_aes_vector(
        session,
        key,
        CKM_AES_ECB as CK_MECHANISM_TYPE,
        None,
        &plaintext,
        &ecb_ciphertext,
    );

    let mut iv: [u8; 16] = test_hex("000102030405060708090a0b0c0d0e0f")
        .try_into()
        .unwrap();
    let cbc_ciphertext = test_hex(concat!(
        "7649abac8119b246cee98e9b12e9197d",
        "5086cb9b507219ee95db113a917678b2",
        "73bed6b8e3c1743b7116e69e22229516",
        "3ff1caa1681fac09120eca307586e1a7"
    ));
    assert_pkcs11_aes_vector(
        session,
        key,
        CKM_AES_CBC as CK_MECHANISM_TYPE,
        Some(&mut iv),
        &plaintext,
        &cbc_ciphertext,
    );

    let mut iv: [u8; 16] = test_hex("000102030405060708090a0b0c0d0e0f")
        .try_into()
        .unwrap();
    let cbc_padded_ciphertext = test_hex(concat!(
        "7649abac8119b246cee98e9b12e9197d",
        "5086cb9b507219ee95db113a917678b2",
        "73bed6b8e3c1743b7116e69e22229516",
        "3ff1caa1681fac09120eca307586e1a7",
        "8cb82807230e1321d3fae00d18cc2012"
    ));
    assert_pkcs11_aes_vector(
        session,
        key,
        CKM_AES_CBC_PAD as CK_MECHANISM_TYPE,
        Some(&mut iv),
        &plaintext,
        &cbc_padded_ciphertext,
    );

    // An Update larger than one device command must preserve CBC chaining
    // across command boundaries as well as across application updates.
    let long_plaintext = plaintext.repeat(129);
    let raw_key = test_hex("2b7e151628aed2a6abf7158809cf4f3c");
    let long_ciphertext = crate::secure_channel_crypto::aes_cbc(
        &raw_key,
        &iv,
        &long_plaintext,
        crate::secure_channel_crypto::Direction::Encrypt,
    )
    .unwrap();
    let mut long_cbc = CK_MECHANISM {
        mechanism: CKM_AES_CBC as CK_MECHANISM_TYPE,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    assert_pkcs11_multipart_cipher(
        session,
        key,
        &mut long_cbc,
        &long_plaintext,
        &long_ciphertext,
        true,
    );
    assert_pkcs11_multipart_cipher(
        session,
        key,
        &mut long_cbc,
        &long_ciphertext,
        &long_plaintext,
        false,
    );

    // NIST SP 800-38A, Appendix F.5.1.
    let mut ctr_parameters = CK_AES_CTR_PARAMS {
        ulCounterBits: 128,
        cb: test_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
            .try_into()
            .unwrap(),
    };
    let mut ctr_mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CTR as CK_MECHANISM_TYPE,
        pParameter: (&mut ctr_parameters as *mut CK_AES_CTR_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_AES_CTR_PARAMS>() as CK_ULONG,
    };
    assert_pkcs11_aes_mechanism_vector(
        session,
        key,
        &mut ctr_mechanism,
        &plaintext,
        &test_hex(concat!(
            "874d6191b620e3261bef6864990db6ce",
            "9806f66b7970fdff8617187bb9fffdff",
            "5ae4df3edbd5d35e5b4f09020db03eab",
            "1e031dda2fbe03d1792170a0f3009cee"
        )),
    );

    // RFC 3610, section 8, packet vector #1.
    let ccm_key =
        insert_yubihsm_aes_test_object(SLOT_ID, crate::yubihsm::tests::RFC3610_AES_KEY_ID);
    let mut ccm_nonce = test_hex("00000003020100a0a1a2a3a4a5");
    let mut ccm_aad = test_hex("0001020304050607");
    let mut ccm_parameters = CK_CCM_PARAMS {
        ulDataLen: 23,
        pNonce: ccm_nonce.as_mut_ptr(),
        ulNonceLen: ccm_nonce.len() as CK_ULONG,
        pAAD: ccm_aad.as_mut_ptr(),
        ulAADLen: ccm_aad.len() as CK_ULONG,
        ulMACLen: 8,
    };
    let mut ccm_mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CCM as CK_MECHANISM_TYPE,
        pParameter: (&mut ccm_parameters as *mut CK_CCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_CCM_PARAMS>() as CK_ULONG,
    };
    let ccm_plaintext = test_hex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
    let ccm_ciphertext = test_hex("588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0");
    assert_pkcs11_aes_mechanism_vector(
        session,
        ccm_key,
        &mut ccm_mechanism,
        &ccm_plaintext,
        &ccm_ciphertext,
    );

    let mut modified_ccm = ccm_ciphertext;
    *modified_ccm.last_mut().unwrap() ^= 1;
    let mut ccm_output = vec![0; ccm_plaintext.len()];
    let mut ccm_output_length = ccm_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut ccm_mechanism, ccm_key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            modified_ccm.as_mut_ptr(),
            modified_ccm.len() as CK_ULONG,
            ccm_output.as_mut_ptr(),
            &mut ccm_output_length,
        ),
        CKR_ENCRYPTED_DATA_INVALID as CK_RV
    );

    let mut invalid_padding = cbc_padded_ciphertext.clone();
    invalid_padding[63] ^= 1;
    let mut invalid_output = vec![0; invalid_padding.len()];
    let mut invalid_output_length = invalid_output.len() as CK_ULONG;
    let mut invalid_input = invalid_padding;
    let mut iv: [u8; 16] = test_hex("000102030405060708090a0b0c0d0e0f")
        .try_into()
        .unwrap();
    let mut cbc_pad = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD as CK_MECHANISM_TYPE,
        pParameter: iv.as_mut_ptr().cast(),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut cbc_pad, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            invalid_input.as_mut_ptr(),
            invalid_input.len() as CK_ULONG,
            invalid_output.as_mut_ptr(),
            &mut invalid_output_length,
        ),
        CKR_ENCRYPTED_DATA_INVALID as CK_RV
    );

    // RFC 3394, section 4.1: 128-bit key data with a 128-bit KEK.
    let key_wrap_key =
        insert_yubihsm_aes_test_object(SLOT_ID, crate::yubihsm::tests::RFC3394_AES_KEY_ID);
    let key_wrap_plaintext = test_hex("00112233445566778899aabbccddeeff");
    let key_wrap_ciphertext = test_hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5");
    assert_pkcs11_aes_vector(
        session,
        key_wrap_key,
        CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE,
        None,
        &key_wrap_plaintext,
        &key_wrap_ciphertext,
    );
    let mut modified_key_wrap = key_wrap_ciphertext;
    *modified_key_wrap.last_mut().unwrap() ^= 1;
    let mut key_wrap_output = [0; 16];
    let mut key_wrap_output_length = key_wrap_output.len() as CK_ULONG;
    let mut key_wrap_mechanism = CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut key_wrap_mechanism, key_wrap_key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            modified_key_wrap.as_mut_ptr(),
            modified_key_wrap.len() as CK_ULONG,
            key_wrap_output.as_mut_ptr(),
            &mut key_wrap_output_length,
        ),
        CKR_ENCRYPTED_DATA_INVALID as CK_RV
    );

    // RFC 5649, section 6, first example.
    let kwp_key =
        insert_yubihsm_aes_test_object(SLOT_ID, crate::yubihsm::tests::RFC5649_AES_KEY_ID);
    assert_pkcs11_aes_vector(
        session,
        kwp_key,
        CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE,
        None,
        &test_hex("c37b7e6492584340bed12207808941155068f738"),
        &test_hex("138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a"),
    );
    // RFC 5649, section 6, second example exercises the single-block case.
    assert_pkcs11_aes_vector(
        session,
        kwp_key,
        CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE,
        None,
        &test_hex("466f7250617369"),
        &test_hex("afbeb0f07dfbf5419200f2ccb50bb24f"),
    );

    for (key, mechanism_type, mut initial_value, mut plaintext) in [
        (
            key_wrap_key,
            CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE,
            test_hex("0102030405060708"),
            test_hex("00112233445566778899aabbccddeeff"),
        ),
        (
            kwp_key,
            CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE,
            test_hex("01020304"),
            test_hex("466f7250617369"),
        ),
    ] {
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: initial_value.as_mut_ptr().cast(),
            ulParameterLen: initial_value.len() as CK_ULONG,
        };
        let mut encrypted = vec![0; plaintext.len().div_ceil(8) * 8 + 8];
        let mut encrypted_length = encrypted.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_EncryptInit(session, &mut mechanism, key),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Encrypt(
                session,
                plaintext.as_mut_ptr(),
                plaintext.len() as CK_ULONG,
                encrypted.as_mut_ptr(),
                &mut encrypted_length,
            ),
            CKR_OK as CK_RV
        );
        encrypted.truncate(encrypted_length as usize);
        let mut decrypted = vec![0; plaintext.len()];
        let mut decrypted_length = decrypted.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_DecryptInit(session, &mut mechanism, key),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Decrypt(
                session,
                encrypted.as_mut_ptr(),
                encrypted.len() as CK_ULONG,
                decrypted.as_mut_ptr(),
                &mut decrypted_length,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(&decrypted[..decrypted_length as usize], plaintext);
    }

    assert_eq!(
        crate::api::C_Finalize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
fn yubihsm_aes_cmac_variants_match_nist_vectors() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, _commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );
    let key = insert_yubihsm_aes_test_object(SLOT_ID, crate::yubihsm::tests::NIST_AES_KEY_ID);
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CMAC as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, key),
        CKR_USER_NOT_LOGGED_IN as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, key),
        CKR_USER_NOT_LOGGED_IN as CK_RV
    );
    let mut pin = *b"0001password";
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let vectors = [
        ("", "bb1d6929e95937287fa37d129b756746"),
        (
            "6bc1bee22e409f96e93d7e117393172a",
            "070a16b46b4d4144f79bdd9dd04a287c",
        ),
        (
            concat!(
                "6bc1bee22e409f96e93d7e117393172a",
                "ae2d8a571e03ac9c9eb76fac45af8e51",
                "30c81c46a35ce411"
            ),
            "dfa66747de9ae63030ca32611497c827",
        ),
        (
            concat!(
                "6bc1bee22e409f96e93d7e117393172a",
                "ae2d8a571e03ac9c9eb76fac45af8e51",
                "30c81c46a35ce411e5fbc1191a0a52ef",
                "f69f2445df4f9b17ad2b417be66c3710"
            ),
            "51f0bebf7e3b9d92fc49741779363cfe",
        ),
    ];
    for (message, expected) in vectors {
        let mut message = test_hex(message);
        let expected = test_hex(expected);
        assert_eq!(
            crate::api::C_SignInit(session, &mut mechanism, key),
            CKR_OK as CK_RV
        );
        let mut mac_length = 0;
        assert_eq!(
            crate::api::C_Sign(
                session,
                message.as_mut_ptr(),
                message.len() as CK_ULONG,
                std::ptr::null_mut(),
                &mut mac_length,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(mac_length, 16);
        let mut mac = [0; 16];
        assert_eq!(
            crate::api::C_Sign(
                session,
                message.as_mut_ptr(),
                message.len() as CK_ULONG,
                mac.as_mut_ptr(),
                &mut mac_length,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(mac, expected.as_slice());

        assert_eq!(
            crate::api::C_VerifyInit(session, &mut mechanism, key),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Verify(
                session,
                message.as_mut_ptr(),
                message.len() as CK_ULONG,
                mac.as_mut_ptr(),
                mac.len() as CK_ULONG,
            ),
            CKR_OK as CK_RV
        );
    }

    let mut message = test_hex(concat!(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411"
    ));
    let mut general_length = 8 as CK_ULONG;
    mechanism.mechanism = CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE;
    mechanism.pParameter = (&mut general_length as *mut CK_ULONG).cast();
    mechanism.ulParameterLen = std::mem::size_of::<CK_ULONG>() as CK_ULONG;
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignUpdate(session, message.as_mut_ptr(), 17),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignUpdate(
            session,
            message[17..].as_mut_ptr(),
            (message.len() - 17) as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let mut mac = [0; 8];
    let mut mac_length = mac.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_SignFinal(session, mac.as_mut_ptr(), &mut mac_length),
        CKR_OK as CK_RV
    );
    assert_eq!(mac, test_hex("dfa66747de9ae630").as_slice());

    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyUpdate(session, message.as_mut_ptr(), 17),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyUpdate(
            session,
            message[17..].as_mut_ptr(),
            (message.len() - 17) as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyFinal(session, mac.as_mut_ptr(), mac.len() as CK_ULONG),
        CKR_OK as CK_RV
    );

    mac[0] ^= 1;
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            mac.as_mut_ptr(),
            mac.len() as CK_ULONG,
        ),
        CKR_SIGNATURE_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            mac.as_mut_ptr(),
            (mac.len() - 1) as CK_ULONG,
        ),
        CKR_SIGNATURE_LEN_RANGE as CK_RV
    );

    mechanism.mechanism = CKM_AES_CMAC as CK_MECHANISM_TYPE;
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, key),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    mechanism.mechanism = CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE;
    mechanism.pParameter = std::ptr::null_mut();
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, key),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    general_length = 0;
    mechanism.pParameter = (&mut general_length as *mut CK_ULONG).cast();
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    let mut empty_mac = [];
    let mut empty_mac_length = 0;
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            empty_mac.as_mut_ptr(),
            &mut empty_mac_length,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            std::ptr::null_mut(),
            0,
        ),
        CKR_OK as CK_RV
    );

    let mut invalid_length = 17 as CK_ULONG;
    mechanism.pParameter = (&mut invalid_length as *mut CK_ULONG).cast();
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, key),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    mechanism.ulParameterLen = 1;
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, key),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}
