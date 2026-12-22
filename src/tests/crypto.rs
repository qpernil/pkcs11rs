use super::*;

#[test]
fn digest_sizing_does_not_consume_or_freeze_input() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_slot_with_backend(
        TEST_SLOT_ID,
        Box::new(crate::SoftwareSlot::new("digest-sizing".into(), 0)),
    );
    let session = open_test_session(TEST_SLOT_ID);
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256 as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let expected = test_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(
        crate::api::C_DigestInit(session, &mut mechanism),
        CKR_OK as CK_RV
    );
    let mut sizing_input = vec![0x5a; 1024 * 1024];
    let mut length = 0;
    assert_eq!(
        crate::api::C_Digest(
            session,
            sizing_input.as_mut_ptr(),
            sizing_input.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut length
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(length, 32);
    let mut data = *b"abc";
    let mut output = [0x5a; 32];
    length = 1;
    assert_eq!(
        crate::api::C_Digest(
            session,
            data.as_mut_ptr(),
            3,
            output.as_mut_ptr(),
            &mut length
        ),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(output, [0x5a; 32]);
    assert_eq!(length, 32);
    assert_eq!(
        crate::api::C_Digest(
            session,
            data.as_mut_ptr(),
            3,
            output.as_mut_ptr(),
            &mut length
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(output.as_slice(), expected);

    assert_eq!(
        crate::api::C_DigestInit(session, &mut mechanism),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_DigestUpdate(session, data.as_mut_ptr(), 1),
        CKR_OK as CK_RV
    );
    length = 0;
    assert_eq!(
        crate::api::C_DigestFinal(session, std::ptr::null_mut(), &mut length),
        CKR_OK as CK_RV
    );
    assert_eq!(length, 32);
    length = 1;
    assert_eq!(
        crate::api::C_DigestFinal(session, output.as_mut_ptr(), &mut length),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(length, 32);
    assert_eq!(
        crate::api::C_DigestUpdate(session, data[1..].as_mut_ptr(), 2),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_DigestFinal(session, output.as_mut_ptr(), &mut length),
        CKR_OK as CK_RV
    );
    assert_eq!(output.as_slice(), expected);
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn digest_rejects_single_part_completion_after_even_an_empty_update() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_slot_with_backend(
        TEST_SLOT_ID,
        Box::new(crate::SoftwareSlot::new("digest-mode".into(), 0)),
    );
    let session = open_test_session(TEST_SLOT_ID);
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256 as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    for query in [false, true] {
        assert_eq!(
            crate::api::C_DigestInit(session, &mut mechanism),
            CKR_OK as CK_RV
        );
        let mut input = *b"abc";
        assert_eq!(
            crate::api::C_DigestUpdate(session, input.as_mut_ptr(), 0),
            CKR_OK as CK_RV
        );
        let mut length = 0;
        assert_eq!(
            crate::api::C_DigestFinal(session, std::ptr::null_mut(), &mut length),
            CKR_OK as CK_RV
        );
        let mut output = [0x5a; 32];
        let destination = if query {
            std::ptr::null_mut()
        } else {
            output.as_mut_ptr()
        };
        assert_eq!(
            crate::api::C_Digest(session, input.as_mut_ptr(), 3, destination, &mut length),
            CKR_OPERATION_ACTIVE as CK_RV
        );
        assert_eq!(output, [0x5a; 32]);
        assert_eq!(
            crate::api::C_DigestFinal(session, output.as_mut_ptr(), &mut length),
            CKR_OPERATION_NOT_INITIALIZED as CK_RV
        );
    }
    finalize_for_test();
}

#[test]
pub fn mechanism_list_reports_supported_mechanisms() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_slot(TEST_SLOT_ID);

    let expected = crate::Slot::mechanisms(&test_slot(true))
        .iter()
        .map(|mechanism| mechanism.type_)
        .collect::<Vec<_>>();
    let mut count = 0;
    assert_eq!(
        crate::C_GetMechanismList(TEST_SLOT_ID, ::std::ptr::null_mut(), &mut count),
        CKR_OK as CK_RV
    );
    assert_eq!(count, expected.len() as CK_ULONG);

    let mut too_small = [0; 1];
    count = too_small.len() as CK_ULONG;
    assert_eq!(
        crate::C_GetMechanismList(TEST_SLOT_ID, too_small.as_mut_ptr(), &mut count),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(count, expected.len() as CK_ULONG);

    let mut mechanisms = vec![0; expected.len()];
    count = mechanisms.len() as CK_ULONG;
    assert_eq!(
        crate::C_GetMechanismList(TEST_SLOT_ID, mechanisms.as_mut_ptr(), &mut count),
        CKR_OK as CK_RV
    );
    assert_eq!(count, expected.len() as CK_ULONG);
    assert_eq!(mechanisms, expected);

    assert_eq!(
        crate::C_GetMechanismList(TEST_SLOT_ID, ::std::ptr::null_mut(), ::std::ptr::null_mut()),
        CKR_ARGUMENTS_BAD as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn mechanism_info_reports_supported_mechanism_details() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_slot(TEST_SLOT_ID);

    let mut info = CK_MECHANISM_INFO {
        ulMinKeySize: 0,
        ulMaxKeySize: 0,
        flags: 0,
    };
    assert_eq!(
        crate::C_GetMechanismInfo(TEST_SLOT_ID, CKM_RSA_PKCS as CK_MECHANISM_TYPE, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.ulMinKeySize, 1024);
    assert_eq!(info.ulMaxKeySize, 4096);
    assert_eq!(
        info.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );

    assert_eq!(
        crate::C_GetMechanismInfo(
            TEST_SLOT_ID,
            CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
            &mut info
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(info.ulMinKeySize, 1);
    assert_eq!(info.ulMaxKeySize, 4096);
    assert_eq!(
        info.flags & CKF_GENERATE as CK_FLAGS,
        CKF_GENERATE as CK_FLAGS
    );

    assert_eq!(
        crate::C_GetMechanismInfo(
            TEST_SLOT_ID,
            CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE,
            &mut info
        ),
        CKR_MECHANISM_INVALID as CK_RV
    );
    assert_eq!(
        crate::C_GetMechanismInfo(
            TEST_SLOT_ID,
            CKM_RSA_PKCS as CK_MECHANISM_TYPE,
            ::std::ptr::null_mut()
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn find_objects_tracks_empty_search_lifecycle() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut objects = [CK_INVALID_HANDLE as CK_OBJECT_HANDLE; 2];
    let mut count = 999;

    assert_eq!(
        crate::api::C_FindObjects(
            TEST_SESSION_HANDLE,
            objects.as_mut_ptr(),
            objects.len() as CK_ULONG,
            &mut count
        ),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );
    assert_eq!(
        crate::api::C_FindObjectsFinal(TEST_SESSION_HANDLE),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_FindObjectsInit(TEST_SESSION_HANDLE, ::std::ptr::null_mut(), 0),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_FindObjectsInit(TEST_SESSION_HANDLE, ::std::ptr::null_mut(), 0),
        CKR_OPERATION_ACTIVE as CK_RV
    );
    assert_eq!(
        crate::api::C_FindObjects(
            TEST_SESSION_HANDLE,
            ::std::ptr::null_mut(),
            objects.len() as CK_ULONG,
            &mut count
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert_eq!(
        crate::api::C_FindObjects(
            TEST_SESSION_HANDLE,
            objects.as_mut_ptr(),
            objects.len() as CK_ULONG,
            ::std::ptr::null_mut()
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );

    count = 999;
    assert_eq!(
        crate::api::C_FindObjects(
            TEST_SESSION_HANDLE,
            objects.as_mut_ptr(),
            objects.len() as CK_ULONG,
            &mut count
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(count, 2);
    assert_eq!(objects, [1, 2]);

    count = 999;
    assert_eq!(
        crate::api::C_FindObjects(
            TEST_SESSION_HANDLE,
            objects.as_mut_ptr(),
            objects.len() as CK_ULONG,
            &mut count
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(count, 0);

    assert_eq!(
        crate::api::C_FindObjectsFinal(TEST_SESSION_HANDLE),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_FindObjectsFinal(TEST_SESSION_HANDLE),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn operations_are_owned_by_their_pkcs11_session() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_slot_with_backend(
        TEST_SLOT_ID,
        Box::new(crate::SoftwareSlot::new(
            String::from("operation-owner-test"),
            0,
        )),
    );
    let first_session = open_test_session(TEST_SLOT_ID);
    let second_session = open_test_session(TEST_SLOT_ID);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256 as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    for session in [first_session, second_session] {
        assert_eq!(
            crate::api::C_DigestInit(session, &mut mechanism),
            CKR_OK as CK_RV
        );
    }

    let mut first_input = *b"first";
    let mut second_input = *b"second";
    assert_eq!(
        crate::api::C_DigestUpdate(
            first_session,
            first_input.as_mut_ptr(),
            first_input.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_DigestUpdate(
            second_session,
            second_input.as_mut_ptr(),
            second_input.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    assert_eq!(crate::api::C_CloseSession(first_session), CKR_OK as CK_RV);
    let expected = crate::MessageDigest::Sha256.digest(&second_input);
    let mut actual = [0u8; 32];
    let mut actual_len = actual.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DigestFinal(second_session, actual.as_mut_ptr(), &mut actual_len),
        CKR_OK as CK_RV
    );
    assert_eq!(actual_len, actual.len() as CK_ULONG);
    assert_eq!(actual.as_slice(), expected.as_slice());

    assert_eq!(crate::api::C_CloseSession(second_session), CKR_OK as CK_RV);
    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn sign_tracks_single_part_operation_lifecycle() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut data = [1u8, 2, 3, 4];
    let mut signature_len = 0;

    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            &mut signature_len
        ),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            &mut signature_len
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(signature_len, 256);

    let mut small_signature = [0u8; 4];
    signature_len = small_signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            small_signature.as_mut_ptr(),
            &mut signature_len
        ),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(signature_len, 256);

    let mut signature = [0u8; 256];
    signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(signature_len, 256);
    assert!(signature.iter().any(|byte| *byte != 0));
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len
        ),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn sign_and_verify_update_final_buffer_multipart_data() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut first = *b"ab";
    let mut second = *b"cd";
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignUpdate(
            TEST_SESSION_HANDLE,
            first.as_mut_ptr(),
            first.len() as CK_ULONG
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignUpdate(
            TEST_SESSION_HANDLE,
            second.as_mut_ptr(),
            second.len() as CK_ULONG
        ),
        CKR_OK as CK_RV
    );
    let mut signature_len = 0;
    assert_eq!(
        crate::api::C_SignFinal(
            TEST_SESSION_HANDLE,
            ::std::ptr::null_mut(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    let mut signature = vec![0; signature_len as usize];
    signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_SignFinal(
            TEST_SESSION_HANDLE,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );

    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyUpdate(
            TEST_SESSION_HANDLE,
            first.as_mut_ptr(),
            first.len() as CK_ULONG
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyUpdate(
            TEST_SESSION_HANDLE,
            second.as_mut_ptr(),
            second.len() as CK_ULONG
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyFinal(TEST_SESSION_HANDLE, signature.as_mut_ptr(), signature_len,),
        CKR_OK as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn piv_rsa_signing_encodes_ckm_rsa_pkcs_input() {
    let encoded = crate::encode_pkcs1_v1_5_signature_input(b"abc", 16).unwrap();
    assert_eq!(
        encoded,
        [
            0, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, b'a', b'b', b'c'
        ]
    );
    assert!(crate::encode_pkcs1_v1_5_signature_input(&[0; 6], 16).is_err());
}

#[test]
pub fn piv_rsa_pss_hash_mapping_preserves_sha3_variants() {
    assert_eq!(
        crate::pss_hash_mechanism(CKM_SHA224_RSA_PKCS_PSS as CK_MECHANISM_TYPE).unwrap(),
        CKM_SHA224 as CK_MECHANISM_TYPE
    );
    assert_eq!(
        crate::pss_hash_mechanism(CKM_SHA3_224_RSA_PKCS_PSS as CK_MECHANISM_TYPE).unwrap(),
        CKM_SHA3_224 as CK_MECHANISM_TYPE
    );
    assert_eq!(
        crate::pss_hash_mechanism(CKM_SHA3_512_RSA_PKCS_PSS as CK_MECHANISM_TYPE).unwrap(),
        CKM_SHA3_512 as CK_MECHANISM_TYPE
    );
}

#[test]
pub fn piv_rsa_padding_round_trips_through_raw_rsa() {
    let private = crate::certificate_builder::rsa_key();
    let public = rsa::PublicKey::from(&private);
    let data = b"padding test";
    let digest = crate::MessageDigest::Sha256.digest(data);
    let pss = crate::encode_rsa_pss(
        &digest,
        private.size(),
        CKM_SHA256 as CK_MECHANISM_TYPE,
        33,
        32,
    )
    .unwrap();
    let signature = crate::rsa_private_operation(&private, &pss).unwrap();
    let recovered = crate::rsa_public_operation(&public, &signature).unwrap();
    assert!(
        crate::verify_rsa_pss(&recovered, &digest, CKM_SHA256 as CK_MECHANISM_TYPE, 33, 32,)
            .unwrap()
    );

    let label = crate::MessageDigest::Sha256.digest(b"");
    let encoded = crate::rsa_oaep_pad(
        data,
        private.size(),
        33,
        CKM_SHA256 as CK_MECHANISM_TYPE,
        &label,
    )
    .unwrap();
    assert_eq!(
        crate::rsa_oaep_unpad(&encoded, 33, CKM_SHA256 as CK_MECHANISM_TYPE, &label,).unwrap(),
        data
    );
    let ciphertext = crate::rsa_public_operation(&public, &encoded).unwrap();
    let plaintext = crate::rsa_private_operation(&private, &ciphertext).unwrap();
    assert_eq!(
        crate::rsa_oaep_unpad(&plaintext, 33, CKM_SHA256 as CK_MECHANISM_TYPE, &label,).unwrap(),
        data
    );
}

#[test]
pub fn piv_rsa_unpadding_rejects_malformed_blocks() {
    assert_eq!(
        crate::rsa_pkcs1_v1_5_unpad(&[0, 2, 1, 1, 1, 1, 1, 1, 1, 1, 0]).unwrap(),
        b""
    );
    for malformed in [
        vec![1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 0],
        vec![0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0],
        vec![0, 2, 1, 1, 1, 1, 1, 1, 1, 0, 1],
        vec![0, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1],
    ] {
        assert!(matches!(
            crate::rsa_pkcs1_v1_5_unpad(&malformed),
            Err(crate::error::Error::Generic(rv)) if rv == CKR_ENCRYPTED_DATA_INVALID as CK_RV
        ));
    }

    fn encode_oaep_db(db: &[u8], seed: &[u8]) -> Vec<u8> {
        let digest = crate::mgf_digest(33, CKM_SHA256 as CK_MECHANISM_TYPE).unwrap();
        let db_mask = software_key_core::digest::mgf1(digest, seed, db.len()).unwrap();
        let masked_db = db
            .iter()
            .zip(db_mask)
            .map(|(value, mask)| value ^ mask)
            .collect::<Vec<_>>();
        let seed_mask = software_key_core::digest::mgf1(digest, &masked_db, seed.len()).unwrap();
        let mut encoded = vec![0];
        encoded.extend(seed.iter().zip(seed_mask).map(|(value, mask)| value ^ mask));
        encoded.extend(masked_db);
        encoded
    }

    let label_digest = crate::MessageDigest::Sha256.digest(b"");
    let seed = [0x42; 32];
    let mut valid_db = label_digest.to_vec();
    valid_db.extend([0, 0, 1]);
    valid_db.extend(b"message");
    let valid = encode_oaep_db(&valid_db, &seed);
    assert_eq!(
        crate::rsa_oaep_unpad(&valid, 33, CKM_SHA256 as CK_MECHANISM_TYPE, &label_digest,).unwrap(),
        b"message"
    );

    let mut wrong_leader = valid.clone();
    wrong_leader[0] = 1;
    let mut wrong_label_db = valid_db.clone();
    wrong_label_db[0] ^= 1;
    let mut nonzero_padding_db = label_digest.to_vec();
    nonzero_padding_db.extend([0, 2, 1]);
    nonzero_padding_db.extend(b"message");
    let mut missing_separator_db = label_digest.to_vec();
    missing_separator_db.extend([0; 10]);
    for malformed in [
        wrong_leader,
        encode_oaep_db(&wrong_label_db, &seed),
        encode_oaep_db(&nonzero_padding_db, &seed),
        encode_oaep_db(&missing_separator_db, &seed),
    ] {
        assert!(matches!(
            crate::rsa_oaep_unpad(
                &malformed,
                33,
                CKM_SHA256 as CK_MECHANISM_TYPE,
                &label_digest,
            ),
            Err(crate::error::Error::Generic(rv)) if rv == CKR_ENCRYPTED_DATA_INVALID as CK_RV
        ));
    }
}

#[test]
pub fn piv_private_objects_route_rsa_signing_to_the_card_session() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    let captured = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    install_test_slot_with_backend(
        TEST_SLOT_ID,
        Box::new(test_slot_with_mechanisms(
            true,
            &[
                (
                    CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE,
                    CKF_SIGN as CK_FLAGS,
                ),
                (CKM_RSA_X_509 as CK_MECHANISM_TYPE, CKF_SIGN as CK_FLAGS),
            ],
        )),
    );
    {
        let child = test_slot_context(TEST_SLOT_ID);
        let mut context = child.lock().unwrap();
        context.sessions.insert(
            TEST_SESSION_HANDLE,
            crate::SessionContext::new(Box::new(PivSigningTestSession {
                slot_id: TEST_SLOT_ID,
                captured: captured.clone(),
            })),
        );
        context.login_role = Some(crate::LoginRole::User);
        context.memory_objects.insert(
            42,
            crate::TokenObject {
                slot_id: Some(TEST_SLOT_ID),
                unique_id: "piv-9c-private".to_owned(),
                class: CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                key_type: CKK_RSA as CK_KEY_TYPE,
                label: "PIV slot 9C".to_owned(),
                id: vec![2],
                token: true,
                private: true,
                encrypt: false,
                decrypt: false,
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
                key_gen_mechanism: Some(CK_UNAVAILABLE_INFORMATION as CK_MECHANISM_TYPE),
                allowed_mechanisms: None,
                wrap_with_trusted: false,
                policy_templates: crate::KeyPolicyTemplates::default(),
                creator_session: None,
                public_key: Some(crate::PublicKeyMaterial::Rsa(
                    rsa::PublicKey::new(
                        rsa::BoxedUint::from_be_slice_vartime(&[0x81; 128]),
                        rsa::BoxedUint::from(65537u32),
                    )
                    .expect("test RSA public key"),
                )),
                rp_id: None,
                material: crate::KeyMaterial::PivPrivate {
                    slot: crate::piv::Slot::Signature,
                    algorithm: crate::piv::Algorithm::Rsa1024,
                    pin_policy: 0,
                    touch_policy: 0,
                },
            },
        );
    }
    crate::register_session_slot(TEST_SESSION_HANDLE, TEST_SLOT_ID).unwrap();

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 42),
        CKR_OK as CK_RV
    );
    let mut data = *b"abc";
    let mut signature = [0u8; 128];
    let mut signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(signature, [0x5a; 128]);
    assert_eq!(
        *captured.borrow(),
        crate::encode_pkcs1_v1_5_signature_input(b"abc", 128).unwrap()
    );

    mechanism.mechanism = CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE;
    let mut long_message = vec![0x42; 512];
    signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 42),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            long_message.as_mut_ptr(),
            long_message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    let digest = crate::MessageDigest::Sha256.digest(&long_message);
    let digest_info = crate::piv_digest_info(mechanism.mechanism, &digest).unwrap();
    assert_eq!(
        *captured.borrow(),
        crate::encode_pkcs1_v1_5_signature_input(&digest_info, 128).unwrap()
    );

    mechanism.mechanism = CKM_RSA_X_509 as CK_MECHANISM_TYPE;
    signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 42),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    let mut raw_input = vec![0; 125];
    raw_input.extend_from_slice(b"abc");
    assert_eq!(*captured.borrow(), raw_input);

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn verify_accepts_raw_rsa_and_pss_signatures() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_slot_with_backend(
        TEST_SLOT_ID,
        Box::new(test_slot_with_mechanisms(
            true,
            &[
                (CKM_RSA_X_509 as CK_MECHANISM_TYPE, CKF_VERIFY as CK_FLAGS),
                (
                    CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
                    CKF_VERIFY as CK_FLAGS,
                ),
            ],
        )),
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let private_key = with_test_slot_context(TEST_SLOT_ID, |context| {
        match &context.memory_objects.get(&2).unwrap().material {
            crate::KeyMaterial::SoftwarePrivate(crate::SoftwarePrivateKeyMaterial::Signing(
                crate::SoftwareSigningKey::Rsa(key),
            )) => key.clone(),
            _ => panic!("test private key is not RSA"),
        }
    });
    let key_size = private_key.size();

    let mut raw_data = b"raw RSA input".to_vec();
    let mut encoded = vec![0; key_size - raw_data.len()];
    encoded.extend_from_slice(&raw_data);
    let mut raw_signature = crate::rsa_private_operation(&private_key, &encoded).unwrap();
    let mut raw_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_X_509 as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut raw_mechanism, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            raw_data.as_mut_ptr(),
            raw_data.len() as CK_ULONG,
            raw_signature.as_mut_ptr(),
            raw_signature.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let mut digest = crate::MessageDigest::Sha256.digest(b"RSA-PSS verification");
    let pss =
        crate::encode_rsa_pss(&digest, key_size, CKM_SHA256 as CK_MECHANISM_TYPE, 33, 32).unwrap();
    let mut pss_signature = crate::rsa_private_operation(&private_key, &pss).unwrap();
    let mut parameters = CK_RSA_PKCS_PSS_PARAMS {
        hashAlg: CKM_SHA256 as CK_MECHANISM_TYPE,
        mgf: CKG_MGF1_SHA256 as CK_RSA_PKCS_MGF_TYPE,
        sLen: 32,
    };
    let mut pss_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_RSA_PKCS_PSS_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut pss_mechanism, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            digest.as_mut_ptr(),
            digest.len() as CK_ULONG,
            pss_signature.as_mut_ptr(),
            pss_signature.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn sign_terminal_errors_clear_the_operation() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut oversized_data = [0u8; 246];
    let mut signature_len = 0;
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            oversized_data.as_mut_ptr(),
            oversized_data.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            &mut signature_len
        ),
        CKR_DATA_LEN_RANGE as CK_RV
    );
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            oversized_data.as_mut_ptr(),
            oversized_data.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            &mut signature_len
        ),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    let mut data = [1u8];
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            ::std::ptr::null_mut()
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            &mut signature_len
        ),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn sign_init_reports_key_and_mechanism_errors() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_CRYPTOKI_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    assert_eq!(
        crate::api::C_SignInit(999, &mut mechanism, 2),
        CKR_SESSION_HANDLE_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, ::std::ptr::null_mut(), 2),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    let mut unsupported = CK_MECHANISM {
        mechanism: CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut unsupported, 2),
        CKR_MECHANISM_INVALID as CK_RV
    );

    let mut unadvertised = CK_MECHANISM {
        mechanism: CKM_DSA as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut unadvertised, 2),
        CKR_MECHANISM_INVALID as CK_RV
    );

    let mut parameter = 1u8;
    mechanism.pParameter = &mut parameter as *mut u8 as CK_VOID_PTR;
    mechanism.ulParameterLen = 1;
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    mechanism.pParameter = ::std::ptr::null_mut();
    mechanism.ulParameterLen = 0;

    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 999),
        CKR_KEY_HANDLE_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_KEY_FUNCTION_NOT_PERMITTED as CK_RV
    );

    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_OPERATION_ACTIVE as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn sign_operation_is_cleared_when_session_closes() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_CloseSession(TEST_SESSION_HANDLE),
        CKR_OK as CK_RV
    );

    let mut data = [1u8];
    let mut signature_len = 0;
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            &mut signature_len
        ),
        CKR_SESSION_HANDLE_INVALID as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn verify_accepts_matching_rsa_signature() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut data = [1u8, 2, 3, 4];
    let mut signature = [0u8; 256];
    let mut signature_len = signature.len() as CK_ULONG;

    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len
        ),
        CKR_OK as CK_RV
    );

    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature_len
        ),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature_len
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature_len
        ),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            ::std::ptr::null_mut(),
            1,
            signature.as_mut_ptr(),
            signature_len
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature_len
        ),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn software_rsa_round_trips_every_supported_signature_form() {
    fn round_trip(mechanism: &mut CK_MECHANISM, data: &mut [u8]) {
        assert_eq!(
            crate::api::C_SignInit(TEST_SESSION_HANDLE, mechanism, 2),
            CKR_OK as CK_RV,
            "sign initialization failed for mechanism {:#x}",
            mechanism.mechanism
        );
        let mut signature_length = 0;
        assert_eq!(
            crate::api::C_Sign(
                TEST_SESSION_HANDLE,
                data.as_mut_ptr(),
                data.len() as CK_ULONG,
                std::ptr::null_mut(),
                &mut signature_length,
            ),
            CKR_OK as CK_RV
        );
        let mut signature = vec![0; signature_length as usize];
        assert_eq!(
            crate::api::C_Sign(
                TEST_SESSION_HANDLE,
                data.as_mut_ptr(),
                data.len() as CK_ULONG,
                signature.as_mut_ptr(),
                &mut signature_length,
            ),
            CKR_OK as CK_RV,
            "signing failed for mechanism {:#x}",
            mechanism.mechanism
        );
        assert_eq!(
            crate::api::C_VerifyInit(TEST_SESSION_HANDLE, mechanism, 1),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Verify(
                TEST_SESSION_HANDLE,
                data.as_mut_ptr(),
                data.len() as CK_ULONG,
                signature.as_mut_ptr(),
                signature_length,
            ),
            CKR_OK as CK_RV,
            "verification failed for mechanism {:#x}",
            mechanism.mechanism
        );
        if crate::piv_is_pss_mechanism(mechanism.mechanism) {
            // A round trip alone would also pass if both sides ignored the
            // parameters. Changing either parameter must invalidate the signature.
            // SAFETY: The test mechanism points to a live, aligned PSS parameter record.
            let original = unsafe { *mechanism.pParameter.cast::<CK_RSA_PKCS_PSS_PARAMS>() };
            for change_salt in [true, false] {
                let mut changed = original;
                if change_salt {
                    changed.sLen += 1;
                } else {
                    changed.mgf = CKG_MGF1_SHA256 as CK_RSA_PKCS_MGF_TYPE;
                }
                let mut wrong = CK_MECHANISM {
                    mechanism: mechanism.mechanism,
                    pParameter: (&mut changed as *mut CK_RSA_PKCS_PSS_PARAMS).cast(),
                    ulParameterLen: std::mem::size_of_val(&changed) as CK_ULONG,
                };
                assert_eq!(
                    crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut wrong, 1),
                    CKR_OK as CK_RV
                );
                assert_eq!(
                    crate::api::C_Verify(
                        TEST_SESSION_HANDLE,
                        data.as_mut_ptr(),
                        data.len() as CK_ULONG,
                        signature.as_mut_ptr(),
                        signature_length
                    ),
                    CKR_SIGNATURE_INVALID as CK_RV,
                );
            }
        }
    }

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let mechanisms = [
        CKM_RSA_X_509 as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
    ]
    .into_iter()
    .chain(crate::HASHED_RSA_PKCS_MECHANISMS)
    .chain(crate::HASHED_RSA_PSS_MECHANISMS)
    .map(|mechanism| (mechanism, (CKF_SIGN | CKF_VERIFY) as CK_FLAGS))
    .collect::<Vec<_>>();
    install_test_slot_with_backend(
        TEST_SLOT_ID,
        Box::new(test_slot_with_mechanisms(true, &mechanisms)),
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    for mechanism_type in [
        CKM_RSA_X_509 as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS as CK_MECHANISM_TYPE,
    ]
    .into_iter()
    .chain(crate::HASHED_RSA_PKCS_MECHANISMS)
    .chain(crate::HASHED_RSA_PSS_MECHANISMS)
    {
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut parameters = CK_RSA_PKCS_PSS_PARAMS {
            hashAlg: crate::pss_hash_mechanism(mechanism_type)
                .unwrap_or(CKM_SHA256 as CK_MECHANISM_TYPE),
            mgf: CKG_MGF1_SHA384 as CK_RSA_PKCS_MGF_TYPE,
            sLen: 17,
        };
        if crate::HASHED_RSA_PSS_MECHANISMS.contains(&mechanism_type) {
            mechanism.pParameter = (&mut parameters as *mut CK_RSA_PKCS_PSS_PARAMS).cast();
            mechanism.ulParameterLen = std::mem::size_of_val(&parameters) as CK_ULONG;
        }
        let mut message = b"shared RSA PKCS11 integration".to_vec();
        round_trip(&mut mechanism, &mut message);
    }

    let mut parameters = CK_RSA_PKCS_PSS_PARAMS {
        hashAlg: CKM_SHA256 as CK_MECHANISM_TYPE,
        mgf: CKG_MGF1_SHA3_384 as CK_RSA_PKCS_MGF_TYPE,
        sLen: 17,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_RSA_PKCS_PSS_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>() as CK_ULONG,
    };
    let mut digest = crate::MessageDigest::Sha256.digest(b"custom PSS parameters");
    round_trip(&mut mechanism, &mut digest);

    assert_eq!(
        crate::api::C_Finalize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn verify_accepts_yubihsm_rsa_public_material() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    with_test_slot_context(TEST_SLOT_ID, |context| {
        let object = context.memory_objects.get_mut(&1).unwrap();
        let crate::KeyMaterial::Public(crate::PublicKeyMaterial::Rsa(public_key)) =
            &object.material
        else {
            panic!("test public key is not RSA");
        };
        object.material = crate::KeyMaterial::YubiHsm {
            id: 1,
            object_type: crate::YUBIHSM_PUBLIC_KEY,
            algorithm: crate::YUBIHSM_ALGO_RSA_2048,
            length: public_key.size(),
            domains: 1,
            capabilities: crate::yubihsm_capabilities(&[0x05]),
            delegated_capabilities: [0; 8],
            public_key: public_key.n().to_be_bytes_trimmed_vartime().into_vec(),
            value: std::rc::Rc::new(std::cell::RefCell::new(None)),
        };
    });

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut data = b"YubiHSM RSA verify".to_vec();
    let mut signature = [0u8; 256];
    let mut signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn verify_accepts_piv_and_openpgp_ecdsa_public_keys() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_slot_with_backend(
        TEST_SLOT_ID,
        Box::new(test_slot_with_mechanisms(
            true,
            &[
                (
                    CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
                    CKF_VERIFY as CK_FLAGS,
                ),
                (CKM_EDDSA as CK_MECHANISM_TYPE, CKF_VERIFY as CK_FLAGS),
            ],
        )),
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let signing_key = crate::certificate_builder::p256_key();
    let point = crate::certificate_builder::p256_public_point(signing_key.verifying_key());
    let public_key = point[1..].to_vec();
    let data = b"hardware-backed signature";
    let digest = crate::MessageDigest::Sha256.digest(data);
    let signature: p256::ecdsa::Signature =
        signature::hazmat::PrehashSigner::sign_prehash(&signing_key, &digest).unwrap();
    let signature = crate::piv_ecdsa_signature(signature.to_der().as_bytes(), 32).unwrap();

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut data = data.to_vec();
    let mut signature = signature;

    for material in [
        crate::KeyMaterial::Public(crate::PublicKeyMaterial::Ec {
            parameters: crate::piv_ec_parameters(crate::piv::Algorithm::EccP256)
                .expect("P-256 parameters")
                .to_vec(),
            public_key: public_key.clone(),
        }),
        crate::KeyMaterial::YubiHsm {
            id: 1,
            object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
            algorithm: crate::YUBIHSM_ALGO_EC_P256,
            length: 32,
            domains: 0xffff,
            capabilities: crate::yubihsm_capabilities(&[0x07]),
            delegated_capabilities: [0; 8],
            public_key: public_key.clone(),
            value: std::rc::Rc::new(std::cell::RefCell::new(None)),
        },
        crate::KeyMaterial::Public(crate::PublicKeyMaterial::Ec {
            parameters: crate::openpgp_ec_params(crate::OpenPgpAlgorithm::Ecdsa(
                crate::openpgp::Curve::P256,
            ))
            .expect("P-256 parameters"),
            public_key,
        }),
    ] {
        with_test_slot_context(TEST_SLOT_ID, |context| {
            let object = context.memory_objects.get_mut(&1).unwrap();
            object.key_type = CKK_EC as CK_KEY_TYPE;
            object.verify = true;
            object.material = material;
        });
        assert_eq!(
            crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Verify(
                TEST_SESSION_HANDLE,
                data.as_mut_ptr(),
                data.len() as CK_ULONG,
                signature.as_mut_ptr(),
                signature.len() as CK_ULONG,
            ),
            CKR_OK as CK_RV
        );
    }

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let signature = signature::Signer::sign(&signing_key, &data)
        .to_bytes()
        .to_vec();
    let public_key = signing_key.verifying_key().to_bytes().to_vec();
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_EDDSA as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    for material in [
        crate::KeyMaterial::Public(crate::PublicKeyMaterial::Ec {
            parameters: crate::piv_ec_parameters(crate::piv::Algorithm::Ed25519)
                .expect("Ed25519 parameters")
                .to_vec(),
            public_key: public_key.clone(),
        }),
        crate::KeyMaterial::YubiHsm {
            id: 1,
            object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
            algorithm: crate::YUBIHSM_ALGO_ED25519,
            length: 32,
            domains: 0xffff,
            capabilities: crate::yubihsm_capabilities(&[0x16]),
            delegated_capabilities: [0; 8],
            public_key: public_key.clone(),
            value: std::rc::Rc::new(std::cell::RefCell::new(None)),
        },
        crate::KeyMaterial::Public(crate::PublicKeyMaterial::Ec {
            parameters: crate::openpgp_ec_params(crate::OpenPgpAlgorithm::Ed25519)
                .expect("Ed25519 parameters"),
            public_key,
        }),
    ] {
        with_test_slot_context(TEST_SLOT_ID, |context| {
            let object = context.memory_objects.get_mut(&1).unwrap();
            object.key_type = CKK_EC_EDWARDS as CK_KEY_TYPE;
            object.verify = true;
            object.material = material;
        });
        assert_eq!(
            crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Verify(
                TEST_SESSION_HANDLE,
                data.as_mut_ptr(),
                data.len() as CK_ULONG,
                signature.as_ptr() as *mut u8,
                signature.len() as CK_ULONG,
            ),
            CKR_OK as CK_RV
        );
    }

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
fn ecdsa_verifier_supports_every_advertised_prime_curve() {
    use num_bigint_dig::traits::ModInverse;

    fn padded(value: &num_bigint_dig::BigUint, length: usize) -> Vec<u8> {
        let encoded = value.to_bytes_be();
        let mut output = vec![0; length - encoded.len()];
        output.extend_from_slice(&encoded);
        output
    }

    for curve in [
        crate::EcCurve::P224,
        crate::EcCurve::P256,
        crate::EcCurve::P384,
        crate::EcCurve::P521,
        crate::EcCurve::Secp256k1,
        crate::EcCurve::BrainpoolP256,
        crate::EcCurve::BrainpoolP384,
        crate::EcCurve::BrainpoolP512,
    ] {
        let parameters = crate::ec_parameters(curve).unwrap();
        let generator = crate::EcPointValue {
            x: parameters.gx.clone(),
            y: parameters.gy.clone(),
            z: num_bigint_dig::BigUint::from(1u8),
        };
        let digest = [0x42; 64];
        let nonce = num_bigint_dig::BigUint::from(2u8);
        let nonce_point = crate::ec_multiply(&nonce, &generator, &parameters);
        let inverse = nonce_point
            .z
            .mod_inverse(&parameters.p)
            .unwrap()
            .to_biguint()
            .unwrap();
        let r = (&nonce_point.x * &inverse * &inverse) % &parameters.p % &parameters.n;
        let mut z = num_bigint_dig::BigUint::from_bytes_be(&digest);
        if digest.len() * 8 > parameters.n.bits() {
            z >>= digest.len() * 8 - parameters.n.bits();
        }
        let nonce_inverse = nonce
            .mod_inverse(&parameters.n)
            .unwrap()
            .to_biguint()
            .unwrap();
        let s = ((z + &r) * nonce_inverse) % &parameters.n;
        let mut public_key = padded(&parameters.gx, parameters.coordinate_length);
        public_key.extend_from_slice(&padded(&parameters.gy, parameters.coordinate_length));
        let mut signature = padded(&r, parameters.coordinate_length);
        signature.extend_from_slice(&padded(&s, parameters.coordinate_length));

        assert!(crate::verify_ecdsa(curve, &public_key, &digest, &signature).is_ok());
        *signature.last_mut().unwrap() ^= 1;
        assert!(matches!(
            crate::verify_ecdsa(curve, &public_key, &digest, &signature),
            Err(crate::error::Error::Generic(rv)) if rv == CKR_SIGNATURE_INVALID as CK_RV
        ));
    }
}

#[test]
fn piv_attestation_certificate_supplies_public_key_for_metadata_fallback() {
    let signing_key = crate::certificate_builder::p256_key();
    let attestation = crate::certificate_builder::p256_certificate(
        signing_key.verifying_key(),
        &signing_key,
        "CN=PIV attestation test",
        "CN=PIV attestation test",
        1,
        false,
    );

    let parsed =
        crate::piv_public_key_from_certificate(crate::piv::Algorithm::EccP256, &attestation)
            .unwrap();
    let crate::PivPublicKey::Ec(parsed) = parsed else {
        panic!("expected an EC public key");
    };
    let expected = crate::certificate_builder::p256_public_point(signing_key.verifying_key());
    assert_eq!(parsed, expected[1..]);
}

#[test]
fn piv_dynamic_attestation_objects_fetch_only_deferred_attributes() {
    let transmissions = std::rc::Rc::new(std::cell::Cell::new(0));
    let connector: std::rc::Rc<dyn crate::Connector> = std::rc::Rc::new(CountingConnector {
        transmissions: transmissions.clone(),
    });
    let object = crate::TokenObject {
        slot_id: Some(1),
        unique_id: "piv-attestation".to_owned(),
        class: CKO_CERTIFICATE as CK_OBJECT_CLASS,
        key_type: CKK_EC as CK_KEY_TYPE,
        label: "PIV attestation".to_owned(),
        id: vec![2],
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
        creator_session: Some(2),
        public_key: None,
        rp_id: None,
        material: crate::KeyMaterial::PivAttestation {
            connector,
            slot: crate::piv::Slot::Signature,
            algorithm: crate::piv::Algorithm::EccP256,
            cache: std::rc::Rc::new(std::cell::RefCell::new(crate::LazyCache::Unattempted)),
        },
    };

    assert!(
        object
            .attribute_value(CKA_LABEL as CK_ATTRIBUTE_TYPE)
            .is_some()
    );
    assert_eq!(
        object.attribute_value(CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE),
        Some(crate::ulong_attribute(CKC_X_509 as CK_ULONG))
    );
    assert_eq!(transmissions.get(), 0);
    let _ = object.size();
    assert_eq!(transmissions.get(), 0);
    assert!(
        object
            .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
            .is_none()
    );
    assert_eq!(transmissions.get(), 1);
    assert!(
        object
            .attribute_value(CKA_SUBJECT as CK_ATTRIBUTE_TYPE)
            .is_none()
    );
    assert_eq!(transmissions.get(), 1);
}

#[test]
fn piv_attestation_slot_is_not_exposed_as_a_dynamic_key() {
    let private_key = crate::certificate_builder::p256_key();
    let public_key = crate::PivPublicKey::Ec(crate::certificate_builder::p256_public_point(
        private_key.verifying_key(),
    ));
    let slot = crate::PivSlot {
        connector: std::rc::Rc::new(FailingConnector),
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: crate::piv::PIV_AID.to_vec(),
        slot_description: None,
        version: crate::piv::Version {
            major: 5,
            minor: 7,
            patch: 0,
        },
        serial: String::from("TEST0001"),
        keys: vec![crate::PivKey {
            slot: crate::piv::Slot::Attestation,
            algorithm: crate::piv::Algorithm::EccP256,
            public_key,
            attestation: std::rc::Rc::new(std::cell::RefCell::new(crate::LazyCache::Unattempted)),
            pin_policy: 0,
            touch_policy: 0,
            origin: crate::piv::ORIGIN_GENERATED,
        }],
        certificates: Vec::new(),
        data_objects: Vec::new(),
    };

    assert!(
        crate::Slot::token_objects(&slot, 1)
            .unwrap()
            .iter()
            .all(|object| object.token)
    );
}

#[test]
pub fn verify_reports_signature_mismatches() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut data = [1u8, 2, 3, 4];
    let mut signature = [0u8; 256];
    let mut signature_len = signature.len() as CK_ULONG;

    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len
        ),
        CKR_OK as CK_RV
    );

    let mut short_signature = [0u8; 4];
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            short_signature.as_mut_ptr(),
            short_signature.len() as CK_ULONG
        ),
        CKR_SIGNATURE_LEN_RANGE as CK_RV
    );

    signature[0] ^= 0xff;
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature_len
        ),
        CKR_SIGNATURE_INVALID as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn verify_init_reports_key_and_mechanism_errors() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_CRYPTOKI_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    assert_eq!(
        crate::api::C_VerifyInit(999, &mut mechanism, 1),
        CKR_SESSION_HANDLE_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, ::std::ptr::null_mut(), 1),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    let mut unsupported = CK_MECHANISM {
        mechanism: CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut unsupported, 1),
        CKR_MECHANISM_INVALID as CK_RV
    );

    let mut parameter = 1u8;
    mechanism.pParameter = &mut parameter as *mut u8 as CK_VOID_PTR;
    mechanism.ulParameterLen = 1;
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    mechanism.pParameter = ::std::ptr::null_mut();
    mechanism.ulParameterLen = 0;

    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 999),
        CKR_KEY_HANDLE_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
        CKR_KEY_FUNCTION_NOT_PERMITTED as CK_RV
    );

    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_OPERATION_ACTIVE as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
pub fn verify_operation_is_cleared_when_session_closes() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_CloseSession(TEST_SESSION_HANDLE),
        CKR_OK as CK_RV
    );

    let mut data = [1u8];
    let mut signature = [0u8; 32];
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature.len() as CK_ULONG
        ),
        CKR_SESSION_HANDLE_INVALID as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
fn signature_update_errors_terminate_both_buffered_and_hashed_operations() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    for kind in [CKM_RSA_PKCS, CKM_SHA256_RSA_PKCS] {
        let mut mechanism = CK_MECHANISM {
            mechanism: kind as _,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut data = *b"abc";
        let mut signature = [0; 256];
        let mut length = signature.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_SignUpdate(TEST_SESSION_HANDLE, data.as_mut_ptr(), 3),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_SignUpdate(TEST_SESSION_HANDLE, std::ptr::null_mut(), 1),
            CKR_ARGUMENTS_BAD as CK_RV
        );
        assert_eq!(
            crate::api::C_SignFinal(TEST_SESSION_HANDLE, signature.as_mut_ptr(), &mut length),
            CKR_OPERATION_NOT_INITIALIZED as CK_RV
        );
        // An error releases the operation immediately so initialization can be retried.
        assert_eq!(
            crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_SignInit(TEST_SESSION_HANDLE, std::ptr::null_mut(), 0),
            CKR_OK as CK_RV
        );

        assert_eq!(
            crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_VerifyUpdate(TEST_SESSION_HANDLE, data.as_mut_ptr(), 3),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_VerifyUpdate(TEST_SESSION_HANDLE, std::ptr::null_mut(), 1),
            CKR_ARGUMENTS_BAD as CK_RV
        );
        assert_eq!(
            crate::api::C_VerifyFinal(TEST_SESSION_HANDLE, signature.as_mut_ptr(), length),
            CKR_OPERATION_NOT_INITIALIZED as CK_RV
        );
        assert_eq!(
            crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_VerifyInit(TEST_SESSION_HANDLE, std::ptr::null_mut(), 0),
            CKR_OK as CK_RV
        );
    }
    finalize_for_test();
}

#[test]
fn signatures_reject_single_part_completion_after_even_an_empty_update() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    for kind in [CKM_RSA_PKCS, CKM_SHA256_RSA_PKCS] {
        let mut mechanism = CK_MECHANISM {
            mechanism: kind as _,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        for update_length in [0, 1] {
            for query in [false, true] {
                let mut data = *b"abc";
                let mut signature = [0x5a; 256];
                let mut length = signature.len() as CK_ULONG;
                assert_eq!(
                    crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
                    CKR_OK as CK_RV
                );
                assert_eq!(
                    crate::api::C_SignUpdate(TEST_SESSION_HANDLE, data.as_mut_ptr(), update_length),
                    CKR_OK as CK_RV
                );
                let output = if query {
                    std::ptr::null_mut()
                } else {
                    signature.as_mut_ptr()
                };
                assert_eq!(
                    crate::api::C_Sign(
                        TEST_SESSION_HANDLE,
                        data.as_mut_ptr(),
                        3,
                        output,
                        &mut length
                    ),
                    CKR_OPERATION_ACTIVE as CK_RV
                );
                assert_eq!(signature, [0x5a; 256]);
                assert_eq!(
                    crate::api::C_SignFinal(
                        TEST_SESSION_HANDLE,
                        signature.as_mut_ptr(),
                        &mut length
                    ),
                    CKR_OPERATION_NOT_INITIALIZED as CK_RV
                );
            }
            let mut data = *b"abc";
            let mut signature = [0; 256];
            assert_eq!(
                crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
                CKR_OK as CK_RV
            );
            assert_eq!(
                crate::api::C_VerifyUpdate(TEST_SESSION_HANDLE, data.as_mut_ptr(), update_length),
                CKR_OK as CK_RV
            );
            assert_eq!(
                crate::api::C_Verify(
                    TEST_SESSION_HANDLE,
                    data.as_mut_ptr(),
                    3,
                    signature.as_mut_ptr(),
                    256
                ),
                CKR_OPERATION_ACTIVE as CK_RV
            );
            assert_eq!(
                crate::api::C_VerifyFinal(TEST_SESSION_HANDLE, signature.as_mut_ptr(), 256),
                CKR_OPERATION_NOT_INITIALIZED as CK_RV
            );
        }
    }
    finalize_for_test();
}

fn create_crypto_secret(key_type: CK_KEY_TYPE, value: &mut [u8]) -> CK_OBJECT_HANDLE {
    let mut class = CKO_SECRET_KEY as CK_OBJECT_CLASS;
    let mut key_type = key_type;
    let mut enabled = CK_TRUE as CK_BBOOL;
    let mut template = [
        scalar_attribute(CKA_CLASS as _, &mut class),
        scalar_attribute(CKA_KEY_TYPE as _, &mut key_type),
        bytes_attribute(CKA_VALUE as _, value),
        scalar_attribute(CKA_ENCRYPT as _, &mut enabled),
        scalar_attribute(CKA_DECRYPT as _, &mut enabled),
    ];
    let mut key = 0;
    assert_eq!(
        crate::api::C_CreateObject(
            TEST_SESSION_HANDLE,
            template.as_mut_ptr(),
            template.len() as _,
            &mut key
        ),
        CKR_OK as CK_RV
    );
    key
}

#[test]
fn cipher_conflicts_and_other_direction_errors_preserve_the_active_operation() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let mut value = test_hex("2b7e151628aed2a6abf7158809cf4f3c");
    let key = create_crypto_secret(CKK_AES as _, &mut value);
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_ECB as _,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let plaintext = test_hex("6bc1bee22e409f96e93d7e117393172a");
    let ciphertext = test_hex("3ad77bb40d7a3660a89ecaf32466ef97");
    for encrypting in [true, false] {
        let init = if encrypting {
            crate::api::C_EncryptInit
        } else {
            crate::api::C_DecryptInit
        };
        let conflicting_init = if encrypting {
            crate::api::C_DecryptInit
        } else {
            crate::api::C_EncryptInit
        };
        let complete = if encrypting {
            crate::api::C_Encrypt
        } else {
            crate::api::C_Decrypt
        };
        let other_complete = if encrypting {
            crate::api::C_Decrypt
        } else {
            crate::api::C_Encrypt
        };

        assert_eq!(
            init(TEST_SESSION_HANDLE, &mut mechanism, key),
            CKR_OK as CK_RV
        );
        assert_eq!(
            conflicting_init(TEST_SESSION_HANDLE, &mut mechanism, key),
            CKR_OPERATION_ACTIVE as CK_RV
        );
        assert_eq!(
            conflicting_init(TEST_SESSION_HANDLE, std::ptr::null_mut(), key),
            CKR_OPERATION_NOT_INITIALIZED as CK_RV
        );
        assert_eq!(
            other_complete(
                TEST_SESSION_HANDLE,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut()
            ),
            CKR_ARGUMENTS_BAD as CK_RV
        );
        let mut input = if encrypting {
            plaintext.clone()
        } else {
            ciphertext.clone()
        };
        let expected = if encrypting { &ciphertext } else { &plaintext };
        let mut length = 0;
        assert_eq!(
            complete(
                TEST_SESSION_HANDLE,
                input.as_mut_ptr(),
                input.len() as _,
                std::ptr::null_mut(),
                &mut length
            ),
            CKR_OK as CK_RV
        );
        let mut output = [0x5a; 16];
        length = 1;
        assert_eq!(
            complete(
                TEST_SESSION_HANDLE,
                input.as_mut_ptr(),
                input.len() as _,
                output.as_mut_ptr(),
                &mut length
            ),
            CKR_BUFFER_TOO_SMALL as CK_RV
        );
        assert_eq!(output, [0x5a; 16]);
        assert_eq!(length, 16);
        // A cached result survives repeated sizing and short-buffer retries.
        assert_eq!(
            complete(
                TEST_SESSION_HANDLE,
                input.as_mut_ptr(),
                input.len() as _,
                std::ptr::null_mut(),
                &mut length
            ),
            CKR_OK as CK_RV
        );
        length = 1;
        assert_eq!(
            complete(
                TEST_SESSION_HANDLE,
                input.as_mut_ptr(),
                input.len() as _,
                output.as_mut_ptr(),
                &mut length
            ),
            CKR_BUFFER_TOO_SMALL as CK_RV
        );
        assert_eq!(
            complete(
                TEST_SESSION_HANDLE,
                input.as_mut_ptr(),
                input.len() as _,
                output.as_mut_ptr(),
                &mut length
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(output.as_slice(), expected);
        assert_eq!(
            complete(
                TEST_SESSION_HANDLE,
                input.as_mut_ptr(),
                input.len() as _,
                output.as_mut_ptr(),
                &mut length
            ),
            CKR_OPERATION_NOT_INITIALIZED as CK_RV
        );
    }
    finalize_for_test();
}

#[test]
fn streaming_digest_handles_large_messages_and_interleaved_secret_keys() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256 as _,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_DigestInit(TEST_SESSION_HANDLE, &mut mechanism),
        CKR_OK as CK_RV
    );
    let mut chunk = [b'a'; 1000];
    for _ in 0..1000 {
        assert_eq!(
            crate::api::C_DigestUpdate(TEST_SESSION_HANDLE, chunk.as_mut_ptr(), chunk.len() as _),
            CKR_OK as CK_RV
        );
    }
    let mut output = [0; 32];
    let mut length = output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DigestFinal(TEST_SESSION_HANDLE, output.as_mut_ptr(), &mut length),
        CKR_OK as CK_RV
    );
    assert_eq!(
        output.as_slice(),
        test_hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
    );
    let mut secret = [0x42; 127];
    let key = create_crypto_secret(CKK_GENERIC_SECRET as _, &mut secret);
    for (kind, hash) in [
        (CKM_SHA_1, crate::MessageDigest::Sha1),
        (CKM_SHA224, crate::MessageDigest::Sha224),
        (CKM_SHA256, crate::MessageDigest::Sha256),
        (CKM_SHA384, crate::MessageDigest::Sha384),
        (CKM_SHA512, crate::MessageDigest::Sha512),
        (CKM_SHA3_224, crate::MessageDigest::Sha3_224),
        (CKM_SHA3_256, crate::MessageDigest::Sha3_256),
        (CKM_SHA3_384, crate::MessageDigest::Sha3_384),
        (CKM_SHA3_512, crate::MessageDigest::Sha3_512),
    ] {
        mechanism.mechanism = kind as _;
        assert_eq!(
            crate::api::C_DigestInit(TEST_SESSION_HANDLE, &mut mechanism),
            CKR_OK as CK_RV
        );
        let mut prefix = *b"prefix";
        let mut suffix = *b"suffix";
        assert_eq!(
            crate::api::C_DigestUpdate(TEST_SESSION_HANDLE, prefix.as_mut_ptr(), prefix.len() as _),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_DigestKey(TEST_SESSION_HANDLE, key),
            CKR_OK as CK_RV
        );
        let mut length = 0;
        assert_eq!(
            crate::api::C_DigestFinal(TEST_SESSION_HANDLE, std::ptr::null_mut(), &mut length),
            CKR_OK as CK_RV
        );
        assert_eq!(length as usize, hash.size());
        let mut output = vec![0x5a; length as usize];
        length = 1;
        assert_eq!(
            crate::api::C_DigestFinal(TEST_SESSION_HANDLE, output.as_mut_ptr(), &mut length),
            CKR_BUFFER_TOO_SMALL as CK_RV
        );
        assert_eq!(
            crate::api::C_DigestUpdate(TEST_SESSION_HANDLE, suffix.as_mut_ptr(), suffix.len() as _),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_DigestFinal(TEST_SESSION_HANDLE, output.as_mut_ptr(), &mut length),
            CKR_OK as CK_RV
        );
        let message = [prefix.as_slice(), secret.as_slice(), suffix.as_slice()].concat();
        assert_eq!(output, hash.digest(&message));
    }
    finalize_for_test();
}

#[test]
fn invalid_output_lengths_terminate_only_the_selected_operation() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let session = TEST_SESSION_HANDLE;
    let mut storage = [0 as CK_ULONG; 3];
    let misaligned = storage
        .as_mut_ptr()
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<CK_ULONG>();
    assert!(!misaligned.is_aligned());
    let mut data = [0; 256];
    let mut output = [0x5a; 256];
    let mut rsa = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as _,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut sha = CK_MECHANISM {
        mechanism: CKM_SHA256 as _,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    for length in [std::ptr::null_mut(), misaligned] {
        for finalizing in [false, true] {
            assert_eq!(crate::api::C_DigestInit(session, &mut sha), CKR_OK as CK_RV);
            assert_eq!(
                crate::api::C_SignInit(session, &mut rsa, 2),
                CKR_OK as CK_RV
            );
            let result = if finalizing {
                crate::api::C_SignFinal(session, output.as_mut_ptr(), length)
            } else {
                crate::api::C_Sign(session, data.as_mut_ptr(), 3, output.as_mut_ptr(), length)
            };
            assert_eq!(result, CKR_ARGUMENTS_BAD as CK_RV);
            let mut valid_length = output.len() as CK_ULONG;
            assert_eq!(
                crate::api::C_SignFinal(session, output.as_mut_ptr(), &mut valid_length),
                CKR_OPERATION_NOT_INITIALIZED as CK_RV
            );
            // A signing argument error must preserve an unrelated digest.
            assert_eq!(
                crate::api::C_DigestFinal(session, std::ptr::null_mut(), &mut valid_length),
                CKR_OK as CK_RV
            );
            let result = if finalizing {
                crate::api::C_DigestFinal(session, output.as_mut_ptr(), length)
            } else {
                crate::api::C_Digest(session, data.as_mut_ptr(), 3, output.as_mut_ptr(), length)
            };
            assert_eq!(result, CKR_ARGUMENTS_BAD as CK_RV);
            assert_eq!(
                crate::api::C_DigestFinal(session, output.as_mut_ptr(), &mut valid_length),
                CKR_OPERATION_NOT_INITIALIZED as CK_RV
            );
        }
        for encrypting in [false, true] {
            let init = if encrypting {
                crate::api::C_EncryptInit
            } else {
                crate::api::C_DecryptInit
            };
            let single = if encrypting {
                crate::api::C_Encrypt
            } else {
                crate::api::C_Decrypt
            };
            let finish = if encrypting {
                crate::api::C_EncryptFinal
            } else {
                crate::api::C_DecryptFinal
            };
            let update = if encrypting {
                crate::api::C_EncryptUpdate
            } else {
                crate::api::C_DecryptUpdate
            };
            for call in 0..3 {
                assert_eq!(
                    init(session, &mut rsa, if encrypting { 1 } else { 2 }),
                    CKR_OK as CK_RV
                );
                let result = match call {
                    0 => single(
                        session,
                        data.as_mut_ptr(),
                        data.len() as _,
                        output.as_mut_ptr(),
                        length,
                    ),
                    1 => finish(session, output.as_mut_ptr(), length),
                    _ => update(
                        session,
                        data.as_mut_ptr(),
                        data.len() as _,
                        output.as_mut_ptr(),
                        length,
                    ),
                };
                assert_eq!(result, CKR_ARGUMENTS_BAD as CK_RV);
                let mut valid_length = output.len() as CK_ULONG;
                assert_eq!(
                    finish(session, output.as_mut_ptr(), &mut valid_length),
                    CKR_OPERATION_NOT_INITIALIZED as CK_RV
                );
            }
        }
    }
    assert_eq!(output, [0x5a; 256]);
    finalize_for_test();
}

#[test]
fn signature_sizing_does_not_commit_to_the_queried_message() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    for kind in [CKM_RSA_PKCS, CKM_SHA256_RSA_PKCS] {
        let mut mechanism = CK_MECHANISM {
            mechanism: kind as _,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut first = *b"sizing message";
        let mut second = *b"signed message";
        let mut signature = [0; 256];
        let mut length = 0;
        assert_eq!(
            crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut mechanism, 2),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Sign(
                TEST_SESSION_HANDLE,
                first.as_mut_ptr(),
                first.len() as _,
                std::ptr::null_mut(),
                &mut length
            ),
            CKR_OK as CK_RV
        );
        length = 1;
        assert_eq!(
            crate::api::C_Sign(
                TEST_SESSION_HANDLE,
                first.as_mut_ptr(),
                first.len() as _,
                signature.as_mut_ptr(),
                &mut length
            ),
            CKR_BUFFER_TOO_SMALL as CK_RV
        );
        assert_eq!(
            crate::api::C_Sign(
                TEST_SESSION_HANDLE,
                second.as_mut_ptr(),
                second.len() as _,
                signature.as_mut_ptr(),
                &mut length
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut mechanism, 1),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Verify(
                TEST_SESSION_HANDLE,
                second.as_mut_ptr(),
                second.len() as _,
                signature.as_mut_ptr(),
                length
            ),
            CKR_OK as CK_RV
        );
    }
    finalize_for_test();
}
