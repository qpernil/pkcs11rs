use super::*;

#[test]
fn profile_objects_are_public_immutable_token_objects() {
    let profiles = crate::profile_token_objects(7, true, true, true);
    assert_eq!(profiles.len(), 4);
    let unique_ids = profiles
        .iter()
        .map(|profile| profile.unique_id.clone())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(unique_ids.len(), profiles.len());

    for (profile, expected_id) in profiles.iter().zip([
        CKP_BASELINE_PROVIDER,
        CKP_EXTENDED_PROVIDER,
        CKP_AUTHENTICATION_TOKEN,
        CKP_PUBLIC_CERTIFICATES_TOKEN,
    ]) {
        assert_eq!(profile.class, CKO_PROFILE as CK_OBJECT_CLASS);
        assert!(profile.token);
        assert!(!profile.private);
        assert!(matches!(
            profile.material,
            crate::KeyMaterial::Profile { profile_id }
                if profile_id == expected_id as CK_PROFILE_ID
        ));
        assert_eq!(
            profile.attribute_value(CKA_PROFILE_ID as CK_ATTRIBUTE_TYPE),
            Some(crate::ulong_attribute(expected_id as CK_ULONG))
        );
        assert_eq!(
            profile.attribute_value(CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(false))
        );
        assert_eq!(
            profile.attribute_value(CKA_COPYABLE as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(false))
        );
        assert_eq!(
            profile.attribute_value(CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(false))
        );
        assert_eq!(profile.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE), None);
    }
}

fn digest_vectors() -> [(CK_MECHANISM_TYPE, &'static str); 9] {
    [
        (
            CKM_SHA_1 as CK_MECHANISM_TYPE,
            "a9993e364706816aba3e25717850c26c9cd0d89d",
        ),
        (
            CKM_SHA224 as CK_MECHANISM_TYPE,
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
        ),
        (
            CKM_SHA256 as CK_MECHANISM_TYPE,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            CKM_SHA384 as CK_MECHANISM_TYPE,
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            CKM_SHA512 as CK_MECHANISM_TYPE,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            CKM_SHA3_224 as CK_MECHANISM_TYPE,
            "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
        ),
        (
            CKM_SHA3_256 as CK_MECHANISM_TYPE,
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        ),
        (
            CKM_SHA3_384 as CK_MECHANISM_TYPE,
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
        ),
        (
            CKM_SHA3_512 as CK_MECHANISM_TYPE,
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
        ),
    ]
}

fn assert_advertised_digest_vectors(slot_id: CK_SLOT_ID, session: CK_SESSION_HANDLE) -> usize {
    let vectors = digest_vectors()
        .into_iter()
        .map(|(mechanism, vector)| (mechanism, test_hex(vector)))
        .collect::<std::collections::HashMap<_, _>>();
    let advertised = advertised_mechanisms(slot_id);
    let mut tested = 0;

    for (mechanism_type, info) in advertised
        .into_iter()
        .filter(|(_, info)| info.flags & CKF_DIGEST as CK_FLAGS != 0)
    {
        let expected = vectors
            .get(&mechanism_type)
            .unwrap_or_else(|| panic!("no test vector for advertised digest {mechanism_type:#x}"));
        assert_eq!(info.flags, CKF_DIGEST as CK_FLAGS);
        assert_eq!((info.ulMinKeySize, info.ulMaxKeySize), (0, 0));

        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        assert_eq!(
            crate::api::C_DigestInit(session, &mut mechanism),
            CKR_OK as CK_RV
        );
        let mut input = *b"abc";
        let mut output_len = 0;
        assert_eq!(
            crate::api::C_Digest(
                session,
                input.as_mut_ptr(),
                input.len() as CK_ULONG,
                std::ptr::null_mut(),
                &mut output_len,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(output_len as usize, expected.len());
        let mut output = vec![0; output_len as usize];
        assert_eq!(
            crate::api::C_Digest(
                session,
                input.as_mut_ptr(),
                input.len() as CK_ULONG,
                output.as_mut_ptr(),
                &mut output_len,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(&output, expected);
        assert_eq!(
            crate::api::C_Digest(
                session,
                input.as_mut_ptr(),
                input.len() as CK_ULONG,
                output.as_mut_ptr(),
                &mut output_len,
            ),
            CKR_OPERATION_NOT_INITIALIZED as CK_RV
        );
        tested += 1;
    }

    tested
}

fn assert_advertised_sha512_multipart(slot_id: CK_SLOT_ID, session: CK_SESSION_HANDLE) {
    if !advertised_mechanisms(slot_id)
        .iter()
        .any(|(mechanism, info)| {
            *mechanism == CKM_SHA512 as CK_MECHANISM_TYPE
                && info.flags & CKF_DIGEST as CK_FLAGS != 0
        })
    {
        return;
    }
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA512 as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_DigestInit(session, &mut mechanism),
        CKR_OK as CK_RV
    );
    let mut first = *b"a";
    let mut second = *b"bc";
    assert_eq!(
        crate::api::C_DigestUpdate(session, first.as_mut_ptr(), first.len() as CK_ULONG,),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_DigestUpdate(session, second.as_mut_ptr(), second.len() as CK_ULONG,),
        CKR_OK as CK_RV
    );
    let mut short = [0; 16];
    let mut output_len = short.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DigestFinal(session, short.as_mut_ptr(), &mut output_len),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(output_len, 64);
    let mut output = [0; 64];
    assert_eq!(
        crate::api::C_DigestFinal(session, output.as_mut_ptr(), &mut output_len),
        CKR_OK as CK_RV
    );
    assert_eq!(
        output.to_vec(),
        test_hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
}

#[test]
fn advertised_digest_mechanisms_match_standard_vectors() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_slot_with_backend(
        TEST_SLOT_ID,
        Box::new(crate::SoftwareSlot::new(String::from("digest-test"), 0)),
    );
    let session = open_test_session(TEST_SLOT_ID);

    assert_eq!(
        assert_advertised_digest_vectors(TEST_SLOT_ID, session),
        digest_vectors().len()
    );
    assert_advertised_sha512_multipart(TEST_SLOT_ID, session);
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[cfg(feature = "abi-tests")]
#[test]
fn every_abi_slot_executes_its_advertised_digest_mechanisms() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_slot_with_backend(
        TEST_SLOT_ID,
        Box::new(crate::SoftwareSlot::new(String::from("ABI digest test"), 0)),
    );
    let mut count = 0;
    assert_eq!(
        crate::api::C_GetSlotList(CK_TRUE as CK_BBOOL, std::ptr::null_mut(), &mut count),
        CKR_OK as CK_RV
    );
    let mut slots = vec![0; count as usize];
    assert_eq!(
        crate::api::C_GetSlotList(CK_TRUE as CK_BBOOL, slots.as_mut_ptr(), &mut count),
        CKR_OK as CK_RV
    );

    for slot_id in slots {
        let kind = {
            let context = test_slot_context(slot_id);
            let context = context.lock().unwrap();
            context.slot.kind()
        };
        let expected = advertised_mechanisms(slot_id)
            .into_iter()
            .filter(|(_, info)| info.flags & CKF_DIGEST as CK_FLAGS != 0)
            .count();
        let session = open_test_session(slot_id);
        let tested = assert_advertised_digest_vectors(slot_id, session);
        assert_eq!(
            tested, expected,
            "slot {slot_id} ({kind:?}) did not execute every advertised standalone digest"
        );
        assert_advertised_sha512_multipart(slot_id, session);
        assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    }
    finalize_for_test();
}
