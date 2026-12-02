#[cfg(test)]
use crate::pkcs11::*;
use rsa::Pkcs1v15Encrypt;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};

pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static TEST_SLOT_LOGGED_IN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static TEST_SLOT_LOGIN_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static TEST_CONTEXT_LOGIN_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static TEST_SLOT_LOGOUT_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static NEXT_ENROLLMENT_FILE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(1);
static TEST_SLOT_FAIL_LOGOUT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
const PKCS11_2_40_FUNCTION_COUNT: usize = 68;
const PKCS11_3_0_FUNCTION_COUNT: usize = 24;
const PKCS11_3_2_FUNCTION_COUNT: usize = 12;
const TEST_SLOT_ID: CK_SLOT_ID = 77;
const TEST_SESSION_HANDLE: CK_SESSION_HANDLE = 88;

fn login_slot(slot: &mut dyn crate::Slot, pin: &[u8]) -> Result<(), crate::Error> {
    crate::Slot::login(slot, Some(pin), &crate::pinentry::Pinentry::unconfigured())
}

pub(crate) fn initialize_with_configuration(configuration: serde_json::Value) -> CK_RV {
    let mut encoded = configuration.to_string().into_bytes();
    encoded.push(0);
    let mut init_args = CK_C_INITIALIZE_ARGS {
        CreateMutex: None,
        DestroyMutex: None,
        LockMutex: None,
        UnlockMutex: None,
        flags: CKF_OS_LOCKING_OK as CK_FLAGS,
        pReserved: encoded.as_mut_ptr().cast(),
    };
    crate::api::C_Initialize((&mut init_args as *mut CK_C_INITIALIZE_ARGS).cast())
}

const fn align_offset(offset: usize, alignment: usize) -> usize {
    offset.div_ceil(alignment) * alignment
}

fn scalar_attribute<T>(type_: CK_ATTRIBUTE_TYPE, value: &mut T) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE {
        type_,
        pValue: (value as *mut T).cast(),
        ulValueLen: std::mem::size_of::<T>() as CK_ULONG,
    }
}

#[cfg(feature = "abi-tests")]
#[path = "native_object_contracts.rs"]
mod native_object_contracts;

#[cfg(feature = "abi-tests")]
#[path = "yubihsm_capacity.rs"]
mod yubihsm_capacity;

#[path = "api_contracts.rs"]
mod api_contracts;
#[path = "attribute_reader.rs"]
mod attribute_reader;
#[path = "composite_ml_dsa.rs"]
mod composite_ml_dsa;
#[path = "crypto.rs"]
mod crypto;
#[path = "general.rs"]
mod general;
#[path = "hardware.rs"]
#[cfg(feature = "native-hardware")]
mod hardware;
#[path = "interfaces.rs"]
mod interfaces;
#[path = "key.rs"]
mod key;
#[path = "object.rs"]
mod object;
#[path = "persistence.rs"]
mod persistence;
#[path = "pqc_matrix.rs"]
mod pqc_matrix;
#[cfg(all(feature = "embedded-virtual-yubikey", not(feature = "abi-tests")))]
#[path = "preview_sign_embedded.rs"]
mod preview_sign_embedded;
#[path = "wrap.rs"]
mod wrap;
#[cfg(not(feature = "abi-tests"))]
use wrap::rsa_public_wrap_round_trip;

fn bytes_attribute(type_: CK_ATTRIBUTE_TYPE, value: &mut [u8]) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE {
        type_,
        pValue: value.as_mut_ptr().cast(),
        ulValueLen: value.len() as CK_ULONG,
    }
}

fn yubihsm_objects_with_persisted_public(
    slot_id: CK_SLOT_ID,
    info: crate::yubihsm::ObjectInfo,
    public_key: crate::yubihsm::PublicKey,
) -> Vec<crate::TokenObject> {
    let native = crate::yubihsm_token_objects_with_metadata(
        slot_id,
        info.clone(),
        Some(public_key.clone()),
        None,
    )
    .unwrap();
    let public_key_info = native[0]
        .attribute_value(CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE)
        .expect("a hardware private key with a readable public key");
    let mut public_attributes = crate::key_metadata::KeyAttributes::new();
    public_attributes
        .insert(
            u64::from(CKA_PUBLIC_KEY_INFO),
            crate::key_metadata::KeyAttributeValue::Bytes(public_key_info),
        )
        .unwrap();
    let metadata = crate::YubiHsmPkcs11Metadata {
        target_type: info.object_type,
        target_id: info.id,
        target_sequence: info.sequence,
        unique_id: None,
        public_unique_id: None,
        primary_class: Some(CKO_PRIVATE_KEY as CK_OBJECT_CLASS),
        id: None,
        label: None,
        public: true,
        public_id: None,
        public_label: None,
        public_attributes,
        primary_attributes: crate::key_metadata::KeyAttributes::new(),
    };
    crate::yubihsm_token_objects_with_metadata(slot_id, info, Some(public_key), Some(&metadata))
        .unwrap()
}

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

fn advertised_mechanisms(slot_id: CK_SLOT_ID) -> Vec<(CK_MECHANISM_TYPE, CK_MECHANISM_INFO)> {
    let mut count = 0;
    assert_eq!(
        crate::C_GetMechanismList(slot_id, std::ptr::null_mut(), &mut count),
        CKR_OK as CK_RV
    );
    let mut types = vec![0; count as usize];
    assert_eq!(
        crate::C_GetMechanismList(slot_id, types.as_mut_ptr(), &mut count),
        CKR_OK as CK_RV
    );
    types
        .into_iter()
        .map(|mechanism_type| {
            let mut info = unsafe { std::mem::zeroed::<CK_MECHANISM_INFO>() };
            assert_eq!(
                crate::C_GetMechanismInfo(slot_id, mechanism_type, &mut info),
                CKR_OK as CK_RV
            );
            (mechanism_type, info)
        })
        .collect()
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

#[test]
fn unavailable_yubihsm_connector_is_an_empty_slot() {
    let connector =
        crate::HttpConnector::new("http://127.0.0.1:12345".to_owned(), "12345678").unwrap();
    let slot = crate::YubiHsmSlot::new(std::rc::Rc::new(connector), (0, 0, 0), Vec::new());
    let mut info: CK_SLOT_INFO = unsafe { std::mem::zeroed() };

    assert!(!crate::Slot::is_present(&slot));
    crate::Slot::get_slot_info(&slot, &mut info).unwrap();
    assert_eq!(info.flags & CKF_TOKEN_PRESENT as CK_FLAGS, 0);
}

#[test]
fn yubihsm_platform_provisioning_is_idempotent_and_rejects_policy_conflicts() {
    const SLOT_ID: CK_SLOT_ID = 0x5053;
    const AUTHENTICATION_KEY_ID: u16 = 0x1004;
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (slot, peer, _trust) = crate::yubihsm::tests::make_yubihsm_provisioning_test_slot();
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
    let mut admin = b"0001password".to_vec();
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            admin.as_mut_ptr(),
            admin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let key = crate::SoftwareSigningKey::generate(crate::SignatureScheme::EcdsaP256Sha256)
        .unwrap()
        .public_key();
    let policy = [0xff; 8];
    assert_eq!(
        crate::api::platform_credential::provision_platform_credential(
            session,
            "phone",
            AUTHENTICATION_KEY_ID,
            "iPhone",
            u16::MAX,
            policy,
            policy,
            &key,
        )
        .unwrap(),
        crate::api::platform_credential::PKCS11RS_PLATFORM_PROVISIONED
    );
    peer.expose_provisioned_authentication_key(
        AUTHENTICATION_KEY_ID,
        "iPhone",
        u16::MAX,
        policy,
        policy,
    );
    assert_eq!(
        crate::api::platform_credential::provision_platform_credential(
            session,
            "phone",
            AUTHENTICATION_KEY_ID,
            "iPhone",
            u16::MAX,
            policy,
            policy,
            &key,
        )
        .unwrap(),
        crate::api::platform_credential::PKCS11RS_PLATFORM_ALREADY_PROVISIONED
    );
    assert!(
        crate::api::platform_credential::provision_platform_credential(
            session,
            "phone",
            AUTHENTICATION_KEY_ID,
            "another label",
            u16::MAX,
            policy,
            policy,
            &key,
        )
        .is_err()
    );

    // The normal native-object mutation path must remove both the device key
    // and its cached identity while preserving the public companion.
    crate::with_session_context(session, |ctx| {
        let key = ctx
            .resolved_objects()?
            .into_iter()
            .find_map(|(_, object)| {
                matches!(
                    object.material,
                    crate::KeyMaterial::YubiHsm {
                        id: AUTHENTICATION_KEY_ID,
                        object_type: crate::YUBIHSM_AUTHENTICATION_KEY,
                        ..
                    }
                )
                .then_some(object)
            })
            .ok_or(crate::Error::from(CKR_OBJECT_HANDLE_INVALID))?;
        ctx.get_slot(SLOT_ID)?
            .yubihsm_destroy_native_object(SLOT_ID, &key.unique_id)?;
        Ok(())
    })
    .unwrap();
    crate::with_session_context_mut(session, |ctx| {
        ctx.refresh_slot_token_objects(SLOT_ID)?;
        assert!(
            !ctx.resolved_objects()?.iter().any(|(_, object)| matches!(
                object.material,
                crate::KeyMaterial::YubiHsm {
                    id: AUTHENTICATION_KEY_ID,
                    object_type: crate::YUBIHSM_AUTHENTICATION_KEY,
                    ..
                }
            )),
            "deleted Authentication Key must not survive a refresh in the cache"
        );
        assert!(
            ctx.resolved_objects()?.iter().any(|(_, object)| {
                object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                    && object.id == AUTHENTICATION_KEY_ID.to_be_bytes()
                    && object.label == "iPhone"
            }),
            "native deletion must preserve the separate public companion"
        );
        Ok(())
    })
    .unwrap();

    const REPAIR_KEY_ID: u16 = 0x1005;
    let crate::SoftwarePublicKey::Ec { uncompressed, .. } = &key else {
        panic!("generated P-256 key did not expose an EC public point");
    };
    let mut class = CKO_PUBLIC_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_EC as CK_KEY_TYPE;
    let mut token = CK_TRUE as CK_BBOOL;
    let mut repair_id = REPAIR_KEY_ID.to_be_bytes();
    let mut repair_label = b"repair".to_vec();
    let mut parameters = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let mut point = crate::der_octet_string(uncompressed).unwrap();
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
        bytes_attribute(CKA_ID as CK_ATTRIBUTE_TYPE, &mut repair_id),
        bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, &mut repair_label),
        bytes_attribute(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE, &mut parameters),
        bytes_attribute(CKA_EC_POINT as CK_ATTRIBUTE_TYPE, &mut point),
    ];
    let mut projection = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            session,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut projection,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::platform_credential::provision_platform_credential(
            session,
            "phone",
            REPAIR_KEY_ID,
            "repair",
            u16::MAX,
            policy,
            policy,
            &key,
        )
        .unwrap(),
        crate::api::platform_credential::PKCS11RS_PLATFORM_REPAIRED
    );

    const AUTHENTICATION_KEY_WITHOUT_PROJECTION_ID: u16 = 0x1006;
    peer.expose_provisioned_authentication_key(
        AUTHENTICATION_KEY_WITHOUT_PROJECTION_ID,
        "unverifiable",
        u16::MAX,
        policy,
        policy,
    );
    assert!(
        crate::api::platform_credential::provision_platform_credential(
            session,
            "phone",
            AUTHENTICATION_KEY_WITHOUT_PROJECTION_ID,
            "unverifiable",
            u16::MAX,
            policy,
            policy,
            &key,
        )
        .is_err()
    );

    crate::api::platform_credential::unprovision_platform_credential(
        session,
        AUTHENTICATION_KEY_ID,
        &key,
    )
    .unwrap();
    crate::api::platform_credential::unprovision_platform_credential(
        session,
        AUTHENTICATION_KEY_ID,
        &key,
    )
    .unwrap();
    assert!(peer.deleted_object(AUTHENTICATION_KEY_ID, crate::YUBIHSM_AUTHENTICATION_KEY));

    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[derive(Default)]
struct TestPlatformCredentialStore {
    keys: std::sync::Mutex<std::collections::BTreeMap<String, crate::SoftwarePublicKey>>,
}

impl platform_credential::AuthenticationCredentialStore for TestPlatformCredentialStore {
    fn generate(
        &self,
        name: &str,
    ) -> Result<crate::SoftwarePublicKey, crate::platform_crypto::PlatformCryptoError> {
        use crate::platform_crypto::PlatformCryptoError;
        let mut keys = self.keys.lock().unwrap();
        if keys.contains_key(name) {
            return Err(PlatformCryptoError::AlreadyExists);
        }
        let key = crate::SoftwareSigningKey::generate(crate::SignatureScheme::EcdsaP256Sha256)
            .unwrap()
            .public_key();
        keys.insert(name.to_owned(), key.clone());
        Ok(key)
    }
    fn list(
        &self,
    ) -> Result<
        Vec<platform_credential::PlatformCredentialInfo>,
        crate::platform_crypto::PlatformCryptoError,
    > {
        Ok(self
            .keys
            .lock()
            .unwrap()
            .keys()
            .map(|name| platform_credential::PlatformCredentialInfo {
                name: name.clone(),
                algorithm: crate::platform_crypto::PlatformCredentialAlgorithm::P256,
            })
            .collect())
    }
    fn public_key(
        &self,
        name: &str,
    ) -> Result<crate::SoftwarePublicKey, crate::platform_crypto::PlatformCryptoError> {
        self.keys
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or(crate::platform_crypto::PlatformCryptoError::NotFound)
    }
    fn delete(&self, name: &str) -> Result<(), crate::platform_crypto::PlatformCryptoError> {
        self.keys
            .lock()
            .unwrap()
            .remove(name)
            .map(|_| ())
            .ok_or(crate::platform_crypto::PlatformCryptoError::NotFound)
    }
}

fn assert_platform_credential_export_lifecycle(name: &str) {
    use crate::api::platform_credential::{
        PKCS11RS_PlatformCredentialDelete as delete,
        PKCS11RS_PlatformCredentialGenerate as generate,
        PKCS11RS_PlatformCredentialGetPublicKey as get, PKCS11RS_PlatformCredentialList as list,
    };
    let mut len = 0;
    assert_eq!(
        generate(
            name.as_ptr(),
            name.len() as _,
            std::ptr::null_mut(),
            &mut len
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(len, 65);
    let mut public = [0xa5; 66];
    len = 64;
    assert_eq!(
        generate(
            name.as_ptr(),
            name.len() as _,
            public.as_mut_ptr(),
            &mut len
        ),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(len, 65);
    assert_eq!(public, [0xa5; 66]);
    // Neither a size query nor a short output buffer creates a credential.
    assert_eq!(
        get(
            name.as_ptr(),
            name.len() as _,
            public.as_mut_ptr(),
            &mut len
        ),
        CKR_OBJECT_HANDLE_INVALID as CK_RV
    );
    len = public.len() as _;
    assert_eq!(
        generate(
            name.as_ptr(),
            name.len() as _,
            public.as_mut_ptr(),
            &mut len
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(len, 65);
    assert_eq!(public[65], 0xa5);
    assert_eq!(public[0], 4);
    assert_eq!(
        generate(
            name.as_ptr(),
            name.len() as _,
            public.as_mut_ptr(),
            &mut len
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );
    let mut read = [0xa5; 66];
    let mut read_len = 64;
    assert_eq!(
        get(
            name.as_ptr(),
            name.len() as _,
            read.as_mut_ptr(),
            &mut read_len
        ),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(read_len, 65);
    assert_eq!(read, [0xa5; 66]);
    assert_eq!(
        get(
            name.as_ptr(),
            name.len() as _,
            read.as_mut_ptr(),
            &mut read_len
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(read, public);
    let mut count = 0;
    assert_eq!(list(std::ptr::null_mut(), &mut count), CKR_OK as CK_RV);
    assert!(count > 0);
    let mut entries = vec![
            crate::api::platform_credential::PKCS11RS_PLATFORM_CREDENTIAL_INFO::default();
            count as usize
        ];
    let required = count;
    count -= 1;
    assert_eq!(
        list(entries.as_mut_ptr(), &mut count),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(count, required);
    assert!(entries.iter().all(|entry| entry.ulNameLen == 0));
    assert_eq!(list(entries.as_mut_ptr(), &mut count), CKR_OK as CK_RV);
    let matches = entries
        .iter()
        .filter(|entry| &entry.name[..entry.ulNameLen as usize] == name.as_bytes())
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1);
    assert_eq!(
        matches[0].ulAlgorithm,
        crate::api::platform_credential::PKCS11RS_PLATFORM_CREDENTIAL_ALGORITHM_P256
    );
    assert!(matches[0].name[name.len()..].iter().all(|byte| *byte == 0));
    assert_eq!(delete(name.as_ptr(), name.len() as _), CKR_OK as CK_RV);
    assert_eq!(
        get(
            name.as_ptr(),
            name.len() as _,
            read.as_mut_ptr(),
            &mut read_len
        ),
        CKR_OBJECT_HANDLE_INVALID as CK_RV
    );
    assert_eq!(
        delete(name.as_ptr(), name.len() as _),
        CKR_OBJECT_HANDLE_INVALID as CK_RV
    );
    assert_eq!(list(std::ptr::null_mut(), &mut count), CKR_OK as CK_RV);
    entries.resize(
        count as usize,
        crate::api::platform_credential::PKCS11RS_PLATFORM_CREDENTIAL_INFO::default(),
    );
    assert_eq!(list(entries.as_mut_ptr(), &mut count), CKR_OK as CK_RV);
    assert!(
        entries
            .iter()
            .all(|entry| &entry.name[..entry.ulNameLen as usize] != name.as_bytes())
    );
}

#[test]
fn platform_credential_exports_complete_an_isolated_lifecycle() {
    let store = std::sync::Arc::new(TestPlatformCredentialStore::default());
    crate::platform_crypto::with_test_credential_store(store.clone(), || {
        assert_platform_credential_export_lifecycle("unit-phone-key");
        assert!(store.keys.lock().unwrap().is_empty());
    });
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "windows"))]
#[test]
#[ignore = "creates and deletes one disposable key in the native platform credential store"]
fn platform_credential_exports_complete_a_native_lifecycle() {
    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce).unwrap();
    let name = format!("pkcs11rs-lifecycle-{:x}", u64::from_ne_bytes(nonce));
    struct Cleanup(String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = crate::api::platform_credential::PKCS11RS_PlatformCredentialDelete(
                self.0.as_ptr(),
                self.0.len() as _,
            );
        }
    }
    let _cleanup = Cleanup(name.clone());
    assert_platform_credential_export_lifecycle(&name);
}

#[test]
fn yubihsm_platform_exports_provision_repair_and_unprovision_the_named_identity() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    let (slot, peer, _trust) = crate::yubihsm::tests::make_yubihsm_provisioning_test_slot();
    install_test_slot_with_backend(0x5053, slot);
    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            0x5053,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as _,
            std::ptr::null_mut(),
            None,
            &mut session
        ),
        CKR_OK as CK_RV
    );
    let store = std::sync::Arc::new(TestPlatformCredentialStore::default());
    crate::platform_crypto::with_test_credential_store(store.clone(), || {
        let name = b"unit-phone-key";
        let policy = [0xff; 8];
        let mut result = 99;
        let provision = |label: &[u8], result| {
            crate::api::platform_credential::PKCS11RS_YubiHsmProvisionPlatformCredential(
                session,
                name.as_ptr(),
                name.len() as _,
                0x1004,
                label.as_ptr(),
                label.len() as _,
                0xffff,
                policy.as_ptr(),
                8,
                policy.as_ptr(),
                8,
                result,
            )
        };
        assert_eq!(
            provision(b"phone", &mut result),
            CKR_USER_NOT_LOGGED_IN as CK_RV
        );
        assert_eq!(result, 0);
        assert!(store.keys.lock().unwrap().is_empty());
        let mut admin = *b"0001password";
        assert_eq!(
            crate::api::C_Login(session, CKU_USER as _, admin.as_mut_ptr(), admin.len() as _),
            CKR_OK as CK_RV
        );
        assert_eq!(provision(b"phone", &mut result), CKR_OK as CK_RV);
        assert_eq!(
            result,
            crate::api::platform_credential::PKCS11RS_PLATFORM_PROVISIONED
        );
        let key = store
            .keys
            .lock()
            .unwrap()
            .get("unit-phone-key")
            .unwrap()
            .clone();
        peer.expose_provisioned_authentication_key(0x1004, "phone", 0xffff, policy, policy);
        assert_eq!(provision(b"phone", &mut result), CKR_OK as CK_RV);
        assert_eq!(
            result,
            crate::api::platform_credential::PKCS11RS_PLATFORM_ALREADY_PROVISIONED
        );
        assert_eq!(
            provision(b"conflicting label", &mut result),
            CKR_TEMPLATE_INCONSISTENT as CK_RV
        );
        assert_eq!(result, 0);
        let unprovision = || {
            crate::api::platform_credential::PKCS11RS_YubiHsmUnprovisionPlatformCredential(
                session,
                name.as_ptr(),
                name.len() as _,
                0x1004,
            )
        };
        // A different local identity must not remove the HSM's authentication key.
        store.keys.lock().unwrap().insert(
            "unit-phone-key".into(),
            crate::SoftwareSigningKey::generate(crate::SignatureScheme::EcdsaP256Sha256)
                .unwrap()
                .public_key(),
        );
        assert_eq!(unprovision(), CKR_TEMPLATE_INCONSISTENT as CK_RV);
        assert!(!peer.deleted_object(0x1004, crate::YUBIHSM_AUTHENTICATION_KEY));
        store
            .keys
            .lock()
            .unwrap()
            .insert("unit-phone-key".into(), key.clone());
        // Removing the device key leaves its projection; provisioning repairs it.
        crate::with_session_context(session, |ctx| {
            let key = ctx
                .resolved_objects()?
                .into_iter()
                .find_map(|(_, object)| {
                    matches!(
                        object.material,
                        crate::KeyMaterial::YubiHsm {
                            id: 0x1004,
                            object_type: crate::YUBIHSM_AUTHENTICATION_KEY,
                            ..
                        }
                    )
                    .then_some(object)
                })
                .ok_or(crate::Error::from(CKR_OBJECT_HANDLE_INVALID))?;
            ctx.get_slot(0x5053)?
                .yubihsm_destroy_native_object(0x5053, &key.unique_id)
        })
        .unwrap();
        assert_eq!(provision(b"phone", &mut result), CKR_OK as CK_RV);
        assert_eq!(
            result,
            crate::api::platform_credential::PKCS11RS_PLATFORM_REPAIRED
        );
        peer.expose_provisioned_authentication_key(0x1004, "phone", 0xffff, policy, policy);
        assert_eq!(unprovision(), CKR_OK as CK_RV);
        assert_eq!(unprovision(), CKR_OK as CK_RV);
        assert!(peer.deleted_object(0x1004, crate::YUBIHSM_AUTHENTICATION_KEY));
        assert_eq!(store.keys.lock().unwrap().get("unit-phone-key"), Some(&key));
        crate::with_session_context_mut(session, |ctx| {
            ctx.refresh_slot_token_objects(0x5053)?;
            assert!(
                !ctx.resolved_objects()?
                    .iter()
                    .any(|(_, object)| object.id == 0x1004_u16.to_be_bytes())
            );
            Ok(())
        })
        .unwrap();
    });
    finalize_for_test();
}

#[test]
fn yubihsm_connector_transport_identity_does_not_leak_into_token_name() {
    let slot = crate::yubihsm::tests::make_yubihsm_connector_named_test_slot();
    let mut info: CK_TOKEN_INFO = unsafe { std::mem::zeroed() };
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

fn finalize_for_test() {
    let _ = crate::api::C_Finalize(::std::ptr::null_mut());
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

#[derive(Clone, Copy, Debug)]
enum YubiHsmLoginApi {
    Login,
    LoginUser,
}

impl YubiHsmLoginApi {
    const ALL: [Self; 2] = [Self::Login, Self::LoginUser];

    fn call(self, session: CK_SESSION_HANDLE, username: &[u8], password: &[u8]) -> CK_RV {
        match self {
            Self::Login => {
                let mut packed = Vec::with_capacity(
                    username.len() + password.len() + usize::from(username.first() == Some(&b':')),
                );
                packed.extend_from_slice(username);
                if username.first() == Some(&b':') {
                    packed.push(b':');
                }
                packed.extend_from_slice(password);
                crate::api::C_Login(
                    session,
                    CKU_USER as CK_USER_TYPE,
                    packed.as_mut_ptr(),
                    packed.len() as CK_ULONG,
                )
            }
            Self::LoginUser => {
                let mut uri = crate::expand_packed_yubihsm_login(username)
                    .unwrap()
                    .format()
                    .into_bytes();
                crate::api::C_LoginUser(
                    session,
                    CKU_USER as CK_USER_TYPE,
                    password.as_ptr() as *mut CK_BYTE,
                    password.len() as CK_ULONG,
                    uri.as_mut_ptr(),
                    uri.len() as CK_ULONG,
                )
            }
        }
    }
}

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

const HSMAUTH_ADMIN_SLOT_ID: CK_SLOT_ID = 95;
const HSMAUTH_TEST_PUBLIC_KEY: [u8; 65] = [
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

#[derive(Debug, Default)]
struct HsmAuthAdminConnector {
    commands: std::cell::RefCell<Vec<crate::CommandApdu>>,
    connection_epoch: std::cell::Cell<u64>,
    secure_channel_starts: std::cell::Cell<usize>,
    secure_channel_clears: std::cell::Cell<usize>,
    reject_next_management_command: std::cell::Cell<bool>,
    next_status: std::cell::Cell<Option<(u8, u16)>>,
    fail_next_transport: std::cell::Cell<Option<u8>>,
    public_key_override: std::cell::RefCell<Option<Vec<u8>>>,
}

impl crate::Connector for HsmAuthAdminConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn manufacturer(&self) -> &str {
        "Yubico"
    }
    fn product(&self) -> &str {
        "YubiHSM Auth test"
    }
    fn major(&self) -> u8 {
        5
    }
    fn minor(&self) -> u8 {
        7
    }
    fn connection_epoch(&self) -> u64 {
        self.connection_epoch.get()
    }
    fn is_present(&self) -> bool {
        true
    }
    fn buffer_size(&self) -> usize {
        4096
    }
    fn establish_secure_channel(&self, _application_aid: &[u8]) -> Result<(), crate::Error> {
        self.secure_channel_starts
            .set(self.secure_channel_starts.get() + 1);
        Ok(())
    }
    fn clear_secure_channel(&self) {
        self.secure_channel_clears
            .set(self.secure_channel_clears.get() + 1);
    }
    fn send_short_apdu(
        &self,
        command: &crate::CommandApdu,
    ) -> Result<crate::ResponseApdu, crate::Error> {
        self.commands.borrow_mut().push(command.clone());
        if self.fail_next_transport.get() == Some(command.ins) {
            self.fail_next_transport.set(None);
            return Err(CKR_DEVICE_ERROR.into());
        }
        if let Some((instruction, status)) = self.next_status.get()
            && instruction == command.ins
        {
            self.next_status.set(None);
            return Ok(crate::ResponseApdu {
                data: Vec::new(),
                status,
            });
        }
        let mutation = matches!(command.ins, 0x01 | 0x02 | 0x06 | 0x08 | 0x0b);
        if mutation && self.reject_next_management_command.replace(false) {
            return Ok(crate::ResponseApdu {
                data: Vec::new(),
                status: 0x63c7,
            });
        }
        let data = match command.ins {
            0x05 => Vec::new(),
            0x07 => vec![5, 7, 1],
            0x09 => vec![8],
            0x0a => self
                .public_key_override
                .borrow()
                .clone()
                .unwrap_or_else(|| HSMAUTH_TEST_PUBLIC_KEY.to_vec()),
            _ => Vec::new(),
        };
        Ok(crate::ResponseApdu {
            data,
            status: 0x9000,
        })
    }
    fn transmit<'a>(
        &self,
        _send_buffer: &[u8],
        _receive_buffer: &'a mut [u8],
        _timeout: std::time::Duration,
    ) -> Result<&'a [u8], crate::Error> {
        Err(CKR_DEVICE_ERROR.into())
    }
}

fn install_hsmauth_admin_slot() -> (std::rc::Rc<HsmAuthAdminConnector>, CK_SESSION_HANDLE) {
    let connector = std::rc::Rc::new(HsmAuthAdminConnector::default());
    install_test_slot_with_backend(
        HSMAUTH_ADMIN_SLOT_ID,
        Box::new(crate::HsmAuthSlot::new(
            connector.clone(),
            crate::hsmauth::AID.to_vec(),
        )),
    );
    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            HSMAUTH_ADMIN_SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );
    (connector, session)
}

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

#[cfg(unix)]
pub(crate) struct TestPinentry {
    path: std::path::PathBuf,
}

#[cfg(unix)]
impl TestPinentry {
    pub(crate) fn new(secret: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "pkcs11rs-api-pinentry-{}-{secret}",
            std::process::id()
        ));
        std::fs::write(
            &path,
            format!(
                r#"#!/bin/sh
printf '%s\n' 'OK ready'
while IFS= read -r command; do
    case "$command" in
        GETPIN)
            printf '%s\n' 'D {secret}' 'OK'
            ;;
        BYE)
            printf '%s\n' 'OK'
            exit 0
            ;;
        *)
            printf '%s\n' 'OK'
            ;;
    esac
done
"#
            ),
        )
        .unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&path, permissions).unwrap();
        crate::pinentry::configure_for_test(Some(path.clone().into_os_string())).unwrap();
        Self { path }
    }

    pub(crate) fn pinentry(&self) -> crate::pinentry::Pinentry {
        crate::pinentry::Pinentry::from_configuration(Some(self.path.clone().into_os_string()))
            .unwrap()
    }
}

#[cfg(unix)]
impl Drop for TestPinentry {
    fn drop(&mut self) {
        crate::pinentry::configure_for_test(None).unwrap();
        let _ = std::fs::remove_file(&self.path);
    }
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

    let mut token_info = unsafe { std::mem::zeroed::<CK_TOKEN_INFO>() };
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
    let mut info = unsafe { ::std::mem::zeroed::<CK_SESSION_INFO>() };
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
    let mut info = unsafe { std::mem::zeroed::<CK_SESSION_INFO>() };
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
    let mut info = unsafe { std::mem::zeroed::<CK_SESSION_INFO>() };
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
            let mut info = unsafe { std::mem::zeroed::<CK_SESSION_INFO>() };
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

#[test]
fn yubihsm_device_public_key_enrollment_uses_fingerprinted_cbor_entry() {
    use std::sync::atomic::Ordering;

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, _, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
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

    let id = NEXT_ENROLLMENT_FILE.fetch_add(1, Ordering::Relaxed);
    let prefix = std::env::temp_dir().join(format!(
        "pkcs11rs-device-enrollment-{}-{id}-",
        std::process::id()
    ));
    let mut fingerprint_len = 0;
    assert_eq!(
        crate::map(crate::yubihsm_enroll_device(
            session,
            ::std::ptr::null_mut(),
            &mut fingerprint_len,
            crate::YubiHsmEnrollment::PublicKey,
            Some(prefix.as_os_str()),
        )),
        CKR_OK as CK_RV
    );
    assert_eq!(fingerprint_len, 32);

    let mut fingerprint = [0; 32];
    assert_eq!(
        crate::map(crate::yubihsm_enroll_device(
            session,
            fingerprint.as_mut_ptr(),
            &mut fingerprint_len,
            crate::YubiHsmEnrollment::PublicKey,
            Some(prefix.as_os_str()),
        )),
        CKR_OK as CK_RV
    );
    let fingerprint_hex: String = fingerprint
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut path = prefix.as_os_str().to_os_string();
    path.push(fingerprint_hex);
    path.push(".cbor");
    let path = std::path::PathBuf::from(path);
    let record = std::fs::read(&path).unwrap();
    let key = crate::yubihsm::trust::decode_trust_record(&record).unwrap();
    let actual: [u8; 32] = crate::MessageDigest::Sha256
        .digest(&key)
        .try_into()
        .unwrap();
    assert_eq!(actual, fingerprint);

    std::fs::remove_file(path).unwrap();
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[cfg(feature = "abi-tests")]
#[test]
fn yubihsm_device_attestation_enrollment_uses_supplied_signer_id() {
    use std::sync::atomic::Ordering;

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            crate::ABI_TEST_YUBIHSM_SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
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

    let id = NEXT_ENROLLMENT_FILE.fetch_add(1, Ordering::Relaxed);
    let prefix = std::env::temp_dir().join(format!(
        "pkcs11rs-attestation-enrollment-{}-{id}-",
        std::process::id()
    ));
    let mut fingerprint = [0; 32];
    let mut fingerprint_len = fingerprint.len() as CK_ULONG;
    assert_eq!(
        crate::map(crate::yubihsm_enroll_device(
            session,
            fingerprint.as_mut_ptr(),
            &mut fingerprint_len,
            crate::YubiHsmEnrollment::Attestation {
                key_id: 0,
                validation: crate::yubihsm::trust::AttestationValidation::ExplicitSigner,
            },
            Some(prefix.as_os_str()),
        )),
        CKR_OK as CK_RV
    );

    let fingerprint_hex: String = fingerprint
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut path = prefix.as_os_str().to_os_string();
    path.push(fingerprint_hex);
    path.push(".cbor");
    let path = std::path::PathBuf::from(path);
    let record = std::fs::read(&path).unwrap();
    let key = crate::yubihsm::trust::decode_trust_record(&record).unwrap();
    let actual: [u8; 32] = crate::MessageDigest::Sha256
        .digest(&key)
        .try_into()
        .unwrap();
    assert_eq!(actual, fingerprint);
    std::fs::remove_file(path).unwrap();

    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn yubihsm_abi_operations_emit_authenticated_device_commands() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, corrupt_response_mac, _trust) =
        crate::yubihsm::tests::make_yubihsm_keypair_collision_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );
    let mut public_info = CK_SESSION_INFO {
        slotID: 0,
        state: 0,
        flags: 0,
        ulDeviceError: 0,
    };
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut public_info),
        CKR_OK as CK_RV
    );
    assert_eq!(public_info.state, CKS_RW_PUBLIC_SESSION as CK_STATE);
    assert!(commands.borrow().is_empty());
    let mut mechanism_count = 0;
    assert_eq!(
        crate::C_GetMechanismList(SLOT_ID, ::std::ptr::null_mut(), &mut mechanism_count),
        CKR_OK as CK_RV
    );
    let mut mechanisms = vec![0; mechanism_count as usize];
    assert_eq!(
        crate::C_GetMechanismList(SLOT_ID, mechanisms.as_mut_ptr(), &mut mechanism_count),
        CKR_OK as CK_RV
    );
    assert!(mechanisms.contains(&(CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE)));
    assert!(mechanisms.contains(&(CKM_AES_CBC as CK_MECHANISM_TYPE)));
    assert!(mechanisms.contains(&(CKM_AES_GCM as CK_MECHANISM_TYPE)));
    assert!(!mechanisms.contains(&(CKM_RSA_X_509 as CK_MECHANISM_TYPE)));
    let mut mechanism_info = CK_MECHANISM_INFO {
        ulMinKeySize: 0,
        ulMaxKeySize: 0,
        flags: 0,
    };
    assert_eq!(
        crate::C_GetMechanismInfo(
            SLOT_ID,
            CKM_AES_CBC as CK_MECHANISM_TYPE,
            &mut mechanism_info
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        (mechanism_info.ulMinKeySize, mechanism_info.ulMaxKeySize),
        (16, 32)
    );
    assert_ne!(mechanism_info.flags & CKF_HW as CK_FLAGS, 0);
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

    let mut class = CKO_PRIVATE_KEY as CK_OBJECT_CLASS;
    let mut find_template = [CK_ATTRIBUTE {
        type_: CKA_CLASS as CK_ATTRIBUTE_TYPE,
        pValue: (&mut class as *mut CK_OBJECT_CLASS).cast(),
        ulValueLen: std::mem::size_of::<CK_OBJECT_CLASS>() as CK_ULONG,
    }];
    assert_eq!(
        crate::api::C_FindObjectsInit(session, find_template.as_mut_ptr(), 1),
        CKR_OK as CK_RV
    );
    let mut private_key = 0;
    let mut found = 0;
    assert_eq!(
        crate::api::C_FindObjects(session, &mut private_key, 1, &mut found),
        CKR_OK as CK_RV
    );
    assert_eq!(found, 1);
    assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);

    let mut encrypt = CK_TRUE as CK_BBOOL;
    let mut public_template = [scalar_attribute(
        CKA_ENCRYPT as CK_ATTRIBUTE_TYPE,
        &mut encrypt,
    )];
    let mut projection_mechanism = CK_MECHANISM {
        mechanism: crate::CKM_PKCS11RS_PROJECT_PUBLIC_KEY,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut public_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut projection_mechanism,
            private_key,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            &mut public_key,
        ),
        CKR_OK as CK_RV
    );

    let mut raw_rsa_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_X_509 as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(session, &mut raw_rsa_mechanism, private_key),
        CKR_MECHANISM_INVALID as CK_RV
    );

    let mut rsa_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut plaintext = *b"secret";
    let mut ciphertext = [0u8; 256];
    let mut ciphertext_len = ciphertext.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptInit(session, &mut rsa_mechanism, public_key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Encrypt(
            session,
            plaintext.as_mut_ptr(),
            plaintext.len() as CK_ULONG,
            ciphertext.as_mut_ptr(),
            &mut ciphertext_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(ciphertext_len, 256);

    let mut multipart_ciphertext = [0u8; 256];
    let mut multipart_ciphertext_len = multipart_ciphertext.len() as CK_ULONG;
    let mut no_output = [0u8; 1];
    let mut update_len = no_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptInit(session, &mut rsa_mechanism, public_key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptUpdate(
            session,
            plaintext.as_mut_ptr(),
            2,
            no_output.as_mut_ptr(),
            &mut update_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(update_len, 0);
    update_len = no_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptUpdate(
            session,
            plaintext[2..].as_mut_ptr(),
            (plaintext.len() - 2) as CK_ULONG,
            no_output.as_mut_ptr(),
            &mut update_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(update_len, 0);
    assert_eq!(
        crate::api::C_EncryptFinal(
            session,
            multipart_ciphertext.as_mut_ptr(),
            &mut multipart_ciphertext_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(multipart_ciphertext_len, 256);

    let mut multipart_plaintext = [0u8; 256];
    let mut multipart_plaintext_len = multipart_plaintext.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut rsa_mechanism, private_key),
        CKR_OK as CK_RV
    );
    for range in [0..100, 100..multipart_ciphertext.len()] {
        update_len = no_output.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_DecryptUpdate(
                session,
                multipart_ciphertext[range.clone()].as_mut_ptr(),
                range.len() as CK_ULONG,
                no_output.as_mut_ptr(),
                &mut update_len,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(update_len, 0);
    }
    assert_eq!(
        crate::api::C_DecryptFinal(
            session,
            multipart_plaintext.as_mut_ptr(),
            &mut multipart_plaintext_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        &multipart_plaintext[..multipart_plaintext_len as usize],
        b"plaintext"
    );

    let decrypt_commands = || {
        commands
            .borrow()
            .iter()
            .filter(|(code, _)| *code == crate::YubiHsmCommandCode::DecryptPkcs1 as u8)
            .count()
    };
    let decrypt_commands_before_retry_test = decrypt_commands();
    let mut too_small = [0u8; 1];
    let mut decrypted_len = too_small.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut rsa_mechanism, private_key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            ciphertext.as_mut_ptr(),
            ciphertext_len,
            too_small.as_mut_ptr(),
            &mut decrypted_len,
        ),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(decrypted_len, b"plaintext".len() as CK_ULONG);
    assert_eq!(decrypt_commands(), decrypt_commands_before_retry_test + 1);
    {
        let debug = with_test_slot_context(SLOT_ID, |context| {
            format!(
                "{:?}",
                context.sessions[&session]
                    .decrypt_operation
                    .as_ref()
                    .unwrap()
            )
        });
        assert!(debug.contains("result_length"));
        assert!(!debug.contains("plaintext"));
    }

    let mut decrypted = [0u8; 32];
    decrypted_len = decrypted.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            ciphertext.as_mut_ptr(),
            ciphertext_len,
            decrypted.as_mut_ptr(),
            &mut decrypted_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(&decrypted[..decrypted_len as usize], b"plaintext");
    assert_eq!(decrypt_commands(), decrypt_commands_before_retry_test + 1);

    let mut sign_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(session, &mut sign_mechanism, private_key),
        CKR_OK as CK_RV
    );
    let mut message = *b"message";
    let mut signature = [0u8; 256];
    let mut signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(signature_len, 256);
    assert!(signature.iter().all(|byte| *byte == 0x5a));

    sign_mechanism.mechanism = CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE;
    assert_eq!(
        crate::api::C_SignInit(session, &mut sign_mechanism, private_key),
        CKR_OK as CK_RV
    );
    let mut hashed_message = *b"oasis authentication";
    signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Sign(
            session,
            hashed_message.as_mut_ptr(),
            hashed_message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    let digest = crate::MessageDigest::Sha256.digest(&hashed_message);
    let digest_info = crate::piv_digest_info(sign_mechanism.mechanism, &digest).unwrap();
    {
        let command_log = commands.borrow();
        let (_, hashed_sign_data) = command_log
            .iter()
            .rev()
            .find(|(command, _)| *command == crate::yubihsm::CommandCode::SignPkcs1 as u8)
            .unwrap();
        assert_eq!(hashed_sign_data.len(), digest_info.len() + 2);
        assert!(hashed_sign_data.ends_with(&digest_info));
    }

    let mut modulus_bits = 2048 as CK_ULONG;
    let mut token = CK_TRUE as CK_BBOOL;
    let mut verify = CK_TRUE as CK_BBOOL;
    let mut generated_id = [0x55];
    let mut generated_public_label = b"generated public".to_vec();
    let mut public_template = [
        CK_ATTRIBUTE {
            type_: CKA_MODULUS_BITS as CK_ATTRIBUTE_TYPE,
            pValue: (&mut modulus_bits as *mut CK_ULONG).cast(),
            ulValueLen: std::mem::size_of::<CK_ULONG>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_VERIFY as CK_ATTRIBUTE_TYPE,
            pValue: (&mut verify as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: generated_id.as_mut_ptr().cast(),
            ulValueLen: generated_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: generated_public_label.as_mut_ptr().cast(),
            ulValueLen: generated_public_label.len() as CK_ULONG,
        },
    ];
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut sensitive = CK_TRUE as CK_BBOOL;
    let mut generated_private_label = b"generated private".to_vec();
    let mut private_template = [
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SIGN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut sign as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SENSITIVE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut sensitive as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: generated_id.as_mut_ptr().cast(),
            ulValueLen: generated_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: generated_private_label.as_mut_ptr().cast(),
            ulValueLen: generated_private_label.len() as CK_ULONG,
        },
    ];
    let mut generate_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let list_count = || {
        commands
            .borrow()
            .iter()
            .filter(|(code, _)| *code == crate::yubihsm::CommandCode::ListObjects as u8)
            .count()
    };
    let lists_before = list_count();
    let mut generated_public = 0;
    let mut generated_private = 0;
    assert_eq!(
        crate::api::C_GenerateKeyPair(
            session,
            &mut generate_mechanism,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            private_template.as_mut_ptr(),
            private_template.len() as CK_ULONG,
            &mut generated_public,
            &mut generated_private,
        ),
        CKR_OK as CK_RV
    );
    assert_ne!(generated_public, generated_private);
    assert_eq!(
        list_count() - lists_before,
        6,
        "publication must keep three inventory/storage refreshes without extra handle-resolution scans"
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            &generated_id,
            "generated private",
        ),
        [generated_private]
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            &generated_id,
            "generated public",
        ),
        [generated_public]
    );
    let collision_public = find_yubihsm_object(
        session,
        CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
        &[0, 2],
        "collision public",
    );
    assert!(collision_public.is_empty());
    let metadata_puts = commands
        .borrow()
        .iter()
        .filter(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
        .map(|(_, value)| value.clone())
        .collect::<Vec<_>>();
    assert!(!metadata_puts.is_empty());
    assert!(metadata_puts.iter().any(|value| value[..2] == [0, 0]));
    assert!(metadata_puts.iter().any(|value| value[..2] != [0, 0]));
    with_test_slot_context(SLOT_ID, |context| {
        context.refresh_slot_token_objects(SLOT_ID).unwrap();
    });
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            &generated_id,
            "generated public",
        ),
        [generated_public]
    );
    assert_eq!(
        crate::api::C_DestroyObject(session, generated_public),
        CKR_OK as CK_RV
    );
    assert!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            &generated_id,
            "generated public",
        )
        .is_empty()
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            &generated_id,
            "generated private",
        ),
        [generated_private]
    );
    assert_eq!(
        crate::api::C_DestroyObject(session, generated_private),
        CKR_OK as CK_RV
    );

    let mut info = CK_SESSION_INFO {
        slotID: 0,
        state: 0,
        flags: 0,
        ulDeviceError: 0,
    };
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    let command_codes: Vec<u8> = commands
        .borrow()
        .iter()
        .map(|(command, _)| *command)
        .collect();
    for command in [
        crate::yubihsm::CommandCode::ListObjects as u8,
        crate::yubihsm::CommandCode::GetObjectInfo as u8,
        crate::yubihsm::CommandCode::GetPublicKey as u8,
        crate::yubihsm::CommandCode::SignPkcs1 as u8,
        crate::yubihsm::CommandCode::DecryptPkcs1 as u8,
        crate::yubihsm::CommandCode::GenerateAsymmetricKey as u8,
        crate::yubihsm::CommandCode::PutOpaque as u8,
        crate::yubihsm::CommandCode::DeleteObject as u8,
        crate::yubihsm::CommandCode::GetStorageInfo as u8,
    ] {
        assert!(
            command_codes.contains(&command),
            "missing command {command:#04x}"
        );
    }

    corrupt_response_mac.set(true);
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_DEVICE_ERROR as CK_RV
    );
    assert_eq!(
        crate::api::C_Logout(session),
        CKR_USER_NOT_LOGGED_IN as CK_RV
    );
    finalize_for_test();
}

#[test]
fn yubihsm_session_info_uses_the_retained_backend_session_role() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, peer, commands) = crate::yubihsm::tests::make_yubihsm_metadata_cache_test_slot(true);
    slot.token_objects(SLOT_ID).unwrap();
    assert!(slot.backend_session_is_active());
    assert!(!slot.login_is_active());
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );
    let storage_queries = || {
        commands
            .borrow()
            .iter()
            .filter(|(command, _)| *command == crate::yubihsm::CommandCode::GetStorageInfo as u8)
            .count()
    };
    let mut info = unsafe { ::std::mem::zeroed::<CK_SESSION_INFO>() };
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.state, CKS_RW_PUBLIC_SESSION as CK_STATE);
    assert_eq!(storage_queries(), 1);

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
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.state, CKS_RW_USER_FUNCTIONS as CK_STATE);
    assert_eq!(storage_queries(), 2);

    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    assert_eq!(
        crate::api::C_GetSessionInfo(session, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(info.state, CKS_RW_PUBLIC_SESSION as CK_STATE);
    assert_eq!(storage_queries(), 2);
    assert_eq!(peer.create_session_count(), 2);
    assert_eq!(peer.closed_session_count(), 2);

    let command_count = commands.borrow().len();
    assert_eq!(
        crate::api::C_GenerateRandom(session, std::ptr::null_mut(), 0),
        CKR_OK as CK_RV
    );
    assert_eq!(
        peer.create_session_count(),
        2,
        "empty random output must not reopen discovery"
    );
    assert_eq!(commands.borrow().len(), command_count);
    assert_eq!(
        crate::api::C_GenerateRandom(999999, std::ptr::null_mut(), 0),
        CKR_SESSION_HANDLE_INVALID as CK_RV
    );
    let mut random = [0; 16];
    assert_eq!(
        crate::api::C_GenerateRandom(session, random.as_mut_ptr(), random.len() as CK_ULONG),
        CKR_OK as CK_RV
    );
    assert_eq!(peer.create_session_count(), 3);
    assert_eq!(peer.closed_session_count(), 2);
    assert!(random.iter().any(|byte| *byte != 0));
    finalize_for_test();
}

#[test]
fn pkcs11_tool_style_public_listing_reuses_yubihsm_session_and_object_cache() {
    #[derive(Debug, Eq, PartialEq)]
    struct ReadCounts {
        create_session: usize,
        close_session: usize,
        list_objects: usize,
        get_object_info: usize,
        get_public_key: usize,
        get_opaque: usize,
    }

    fn find_all(session: CK_SESSION_HANDLE) -> Vec<CK_OBJECT_HANDLE> {
        assert_eq!(
            crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
            CKR_OK as CK_RV
        );
        let mut handles = [CK_INVALID_HANDLE as CK_OBJECT_HANDLE; 64];
        let mut count = 0;
        assert_eq!(
            crate::api::C_FindObjects(
                session,
                handles.as_mut_ptr(),
                handles.len() as CK_ULONG,
                &mut count,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);
        handles[..count as usize].to_vec()
    }

    fn read_display_attribute(
        session: CK_SESSION_HANDLE,
        object: CK_OBJECT_HANDLE,
        attribute_type: CK_ATTRIBUTE_TYPE,
    ) {
        let mut attribute = CK_ATTRIBUTE {
            type_: attribute_type,
            pValue: std::ptr::null_mut(),
            ulValueLen: 0,
        };
        let result = crate::api::C_GetAttributeValue(session, object, &mut attribute, 1);
        if result != CKR_OK as CK_RV {
            assert!(
                result == CKR_ATTRIBUTE_TYPE_INVALID as CK_RV
                    || result == CKR_ATTRIBUTE_SENSITIVE as CK_RV
            );
            return;
        }
        let mut value = vec![0; attribute.ulValueLen as usize];
        attribute.pValue = value.as_mut_ptr().cast();
        assert_eq!(
            crate::api::C_GetAttributeValue(session, object, &mut attribute, 1),
            CKR_OK as CK_RV
        );
    }

    fn list_like_pkcs11_tool(session: CK_SESSION_HANDLE) {
        for object in find_all(session) {
            for attribute_type in [
                CKA_CLASS as CK_ATTRIBUTE_TYPE,
                CKA_TOKEN as CK_ATTRIBUTE_TYPE,
                CKA_PRIVATE as CK_ATTRIBUTE_TYPE,
                CKA_LABEL as CK_ATTRIBUTE_TYPE,
                CKA_ID as CK_ATTRIBUTE_TYPE,
                CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE,
                CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE,
                CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE,
                CKA_VALUE as CK_ATTRIBUTE_TYPE,
            ] {
                read_display_attribute(session, object, attribute_type);
            }
        }
    }

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, peer, commands) = crate::yubihsm::tests::make_yubihsm_metadata_cache_test_slot(true);
    install_test_slot_with_backend(SLOT_ID, slot);
    with_test_slot_context(SLOT_ID, |context| {
        context.refresh_slot_token_objects(SLOT_ID).unwrap();
    });
    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            CKF_SERIAL_SESSION as CK_FLAGS,
            std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );

    let counts = || {
        let commands = commands.borrow();
        let count = |expected| {
            commands
                .iter()
                .filter(|(command, _)| *command == expected)
                .count()
        };
        ReadCounts {
            create_session: peer.create_session_count(),
            close_session: peer.closed_session_count(),
            list_objects: count(crate::yubihsm::CommandCode::ListObjects as u8),
            get_object_info: count(crate::yubihsm::CommandCode::GetObjectInfo as u8),
            get_public_key: count(crate::yubihsm::CommandCode::GetPublicKey as u8),
            get_opaque: count(crate::yubihsm::CommandCode::GetOpaque as u8),
        }
    };

    list_like_pkcs11_tool(session);
    let first = counts();
    assert_eq!(first.create_session, 1);
    assert_eq!(first.close_session, 0);
    assert!(first.list_objects > 0);
    assert!(first.get_object_info > 0);
    assert!(first.get_public_key > 0);
    assert!(first.get_opaque > 0);

    list_like_pkcs11_tool(session);
    assert_eq!(counts(), first);

    finalize_for_test();
}

fn open_test_session(slot_id: CK_SLOT_ID) -> CK_SESSION_HANDLE {
    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            slot_id,
            CKF_SERIAL_SESSION as CK_FLAGS,
            ::std::ptr::null_mut(),
            None,
            &mut session,
        ),
        CKR_OK as CK_RV
    );
    session
}

fn assert_public_certificates_profile(slot_id: CK_SLOT_ID) {
    with_test_slot_context(slot_id, |context| {
        assert!(
            context
                .resolved_objects()
                .unwrap()
                .iter()
                .any(|(_, object)| {
                    matches!(
                        object.material,
                        crate::KeyMaterial::Profile { profile_id }
                            if profile_id == CKP_PUBLIC_CERTIFICATES_TOKEN as CK_PROFILE_ID
                    )
                })
        );
    });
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

#[test]
fn yubihsm_ec_discovery_exposes_named_curve_and_der_encoded_point() {
    let label = "p521-key".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x07]),
        id: 0x1234,
        length: 66,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_EC_P521,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_EC_P521,
        key: vec![0x5a; 132],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
    let public = objects
        .iter()
        .find(|object| {
            object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS && object.label == "p521-key"
        })
        .unwrap();
    assert!(matches!(
        public.material,
        crate::KeyMaterial::YubiHsm {
            object_type: crate::YUBIHSM_PUBLIC_KEY,
            ..
        }
    ));
    assert_eq!(
        public.attribute_value(CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE),
        Some(crate::bool_attribute(true))
    );
    assert_eq!(
        public.attribute_value(CKA_COPYABLE as CK_ATTRIBUTE_TYPE),
        Some(crate::bool_attribute(false))
    );
    assert_eq!(
        public.attribute_value(CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE),
        Some(crate::bool_attribute(true))
    );
    assert_eq!(
        public.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
        Some(vec![0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23])
    );
    let point = public
        .attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE)
        .unwrap();
    assert_eq!(&point[..4], &[0x04, 0x81, 0x85, 0x04]);
    assert_eq!(point.len(), 136);
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        private.attribute_value(CKA_ALWAYS_AUTHENTICATE as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_FALSE as CK_BBOOL])
    );
}

#[test]
fn yubihsm_unknown_algorithms_use_vendor_defined_key_types() {
    let unknown_algorithm = 0xfe;
    let label = "unknown-algo".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x05]),
        id: 0x1234,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: unknown_algorithm,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: unknown_algorithm,
        key: vec![0x5a; 32],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
    let vendor_key_type = CKK_VENDOR_DEFINED as CK_KEY_TYPE + unknown_algorithm as CK_KEY_TYPE;

    assert_eq!(objects.len(), 2);
    for object in &objects {
        assert_eq!(object.key_type, vendor_key_type);
        assert_eq!(
            object.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
            Some(crate::ulong_attribute(
                CK_UNAVAILABLE_INFORMATION as CK_MECHANISM_TYPE,
            ))
        );
        assert!(!object.sign);
        assert!(!object.encrypt);
        assert!(!object.decrypt);
        assert!(!object.verify);
    }
    assert!(
        objects
            .iter()
            .all(|object| object.key_type != CKK_GENERIC_SECRET as CK_KEY_TYPE)
    );
}

#[test]
fn yubihsm_authentication_keys_report_algorithm_types_without_operations() {
    let capabilities =
        crate::yubihsm_capabilities(&[0x05, 0x09, 0x0b, 0x10, 0x16, 0x32, 0x33, 0x34, 0x35]);
    let delegated_capabilities = crate::yubihsm_capabilities(&[0x04, 0x32]);
    for (algorithm, length, class, key_type) in [
        (
            crate::YUBIHSM_ALGO_AES128_YUBICO_AUTHENTICATION,
            32,
            CKO_SECRET_KEY as CK_OBJECT_CLASS,
            crate::CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_SYMMETRIC,
        ),
        (
            crate::YUBIHSM_ALGO_EC_P256_YUBICO_AUTHENTICATION,
            64,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            crate::CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_ASYMMETRIC,
        ),
    ] {
        let label = "session-auth".to_owned();
        let info = crate::yubihsm::ObjectInfo {
            capabilities,
            id: 1,
            length,
            domains: 0x0003,
            object_type: crate::YUBIHSM_AUTHENTICATION_KEY,
            algorithm,
            sequence: 1,
            origin: 1,
            label,
            delegated_capabilities,
        };

        let objects = crate::yubihsm_token_objects(99, info, None).unwrap();
        assert_eq!(objects.len(), 1);
        let object = &objects[0];
        assert_eq!(object.class, class);
        assert_eq!(object.key_type, key_type);
        assert_eq!(
            object.attribute_value(CKA_KEY_TYPE as _),
            Some(crate::ulong_attribute(key_type))
        );
        assert!(!object.encrypt);
        assert!(!object.decrypt);
        assert!(!object.sign);
        assert!(!object.verify);
        assert!(!object.derive);
        if class == CKO_SECRET_KEY as CK_OBJECT_CLASS {
            assert_eq!(
                object.attribute_value(CKA_VERIFY_RECOVER as CK_ATTRIBUTE_TYPE),
                Some(crate::bool_attribute(false))
            );
        }
        assert_eq!(
            object.attribute_value(CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(true))
        );
        assert_eq!(
            object.attribute_value(CKA_NEVER_EXTRACTABLE as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(false))
        );
        assert_eq!(
            object.attribute_value(CKA_VALUE_LEN as CK_ATTRIBUTE_TYPE),
            (class == CKO_SECRET_KEY as CK_OBJECT_CLASS)
                .then(|| crate::ulong_attribute(length as CK_ULONG))
        );
        assert_eq!(
            object.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
            Some(crate::ulong_attribute(
                CK_UNAVAILABLE_INFORMATION as CK_MECHANISM_TYPE,
            ))
        );
        match &object.material {
            crate::KeyMaterial::YubiHsm {
                algorithm: stored_algorithm,
                domains,
                capabilities: stored_capabilities,
                delegated_capabilities: stored_delegated_capabilities,
                ..
            } => {
                assert_eq!(*stored_algorithm, algorithm);
                assert_eq!(*domains, 0x0003);
                assert_eq!(*stored_capabilities, capabilities);
                assert_eq!(*stored_delegated_capabilities, delegated_capabilities);
            }
            _ => panic!("expected YubiHSM key material"),
        }
    }
}

#[test]
fn yubihsm_wrap_key_native_and_projected_operations_are_separate() {
    let info = |id, object_type, algorithm, length, capabilities, name: &[u8]| {
        let label = std::str::from_utf8(name).unwrap().to_owned();
        crate::yubihsm::ObjectInfo {
            capabilities: crate::yubihsm_capabilities(capabilities),
            id,
            length,
            domains: 1,
            object_type,
            algorithm,
            sequence: 1,
            origin: 1,
            label,
            delegated_capabilities: [0; 8],
        }
    };

    let ccm_info = info(
        8,
        crate::YUBIHSM_WRAP_KEY,
        crate::YUBIHSM_ALGO_AES128_CCM_WRAP,
        16,
        &[0x0c, 0x0d, 0x25, 0x26],
        b"ccm-wrap",
    );
    assert!(!crate::yubihsm_object_has_public_key(&ccm_info));
    let ccm = crate::yubihsm_token_objects(99, ccm_info, None).unwrap();
    assert_eq!(ccm.len(), 1);
    assert_eq!(ccm[0].class, CKO_SECRET_KEY as CK_OBJECT_CLASS);
    assert_eq!(ccm[0].key_type, crate::CKK_YUBICO_AES128_CCM_WRAP);
    assert!(ccm[0].encrypt);
    assert!(ccm[0].decrypt);
    assert_eq!(
        ccm[0].attribute_value(CKA_WRAP as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );
    assert_eq!(
        ccm[0].attribute_value(CKA_UNWRAP as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );

    let rsa_public = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_RSA_2048,
        key: vec![0xa5; 256],
    };
    let rsa_info = info(
        9,
        crate::YUBIHSM_WRAP_KEY,
        crate::YUBIHSM_ALGO_RSA_2048,
        256,
        &[0x0c, 0x0d],
        b"rsa-wrap",
    );
    assert!(crate::yubihsm_object_has_public_key(&rsa_info));
    let rsa = yubihsm_objects_with_persisted_public(99, rsa_info, rsa_public.clone());
    assert_eq!(rsa.len(), 2);
    let private = rsa
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    let public = rsa
        .iter()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(private.key_type, CKK_RSA as CK_KEY_TYPE);
    assert!(!private.sign && !private.decrypt);
    assert_eq!(private.attribute_value(CKA_WRAP as CK_ATTRIBUTE_TYPE), None);
    assert_eq!(
        private.attribute_value(CKA_UNWRAP as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );
    // Local public operations do not inherit the native wrapping-only policy.
    assert!(public.encrypt && public.verify);
    assert_eq!(
        public.attribute_value(CKA_WRAP as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_FALSE as CK_BBOOL])
    );
    assert!(matches!(
        public.material,
        crate::KeyMaterial::YubiHsm {
            object_type: crate::YUBIHSM_WRAP_KEY_PUBLIC,
            ..
        }
    ));

    let public_wrap = crate::yubihsm_token_objects(
        99,
        info(
            10,
            crate::YUBIHSM_PUBLIC_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            256,
            &[0x0c],
            b"public-wrap",
        ),
        Some(rsa_public),
    )
    .unwrap();
    assert_eq!(public_wrap.len(), 1);
    assert_eq!(public_wrap[0].class, CKO_PUBLIC_KEY as CK_OBJECT_CLASS);
    assert_eq!(public_wrap[0].key_type, CKK_RSA as CK_KEY_TYPE);
    assert_eq!(
        public_wrap[0].attribute_value(CKA_WRAP as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );
    assert_eq!(
        public_wrap[0].attribute_value(CKA_UNWRAP as CK_ATTRIBUTE_TYPE),
        None
    );
    assert_eq!(
        public_wrap[0].attribute_value(CKA_MODULUS as CK_ATTRIBUTE_TYPE),
        Some(vec![0xa5; 256])
    );
}

#[test]
fn yubihsm_capability_and_pkcs11_attribute_mappings_are_consistent() {
    let cases = [
        (
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                decrypt: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x05, 0x06, 0x09, 0x0a, 0x10],
        ),
        (
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_EC_P256,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                derive: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x07, 0x0b],
        ),
        (
            crate::YUBIHSM_HMAC_KEY,
            crate::YUBIHSM_ALGO_HMAC_SHA256,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                verify: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x16, 0x17],
        ),
        (
            crate::YUBIHSM_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                wrap: true,
                unwrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x0c, 0x0d, 0x10],
        ),
        (
            crate::YUBIHSM_WRAP_KEY,
            crate::YUBIHSM_ALGO_AES128_CCM_WRAP,
            crate::YubiHsmPkcs11Attributes {
                encrypt: true,
                decrypt: true,
                wrap: true,
                unwrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x0c, 0x0d, 0x10, 0x25, 0x26],
        ),
        (
            crate::YUBIHSM_PUBLIC_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                wrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
            vec![0x0c],
        ),
    ];
    for (object_type, algorithm, attributes, bits) in cases {
        let capabilities =
            crate::yubihsm_attributes_to_capabilities(object_type, algorithm, attributes);
        assert_eq!(capabilities, crate::yubihsm_capabilities(&bits));
        assert_eq!(
            crate::yubihsm_capabilities_to_attributes(object_type, algorithm, &capabilities),
            attributes
        );
    }

    let aes = crate::YubiHsmPkcs11Attributes {
        encrypt: true,
        decrypt: true,
        ..crate::YubiHsmPkcs11Attributes::default()
    };
    let capabilities = crate::yubihsm_attributes_to_capabilities(
        crate::YUBIHSM_SYMMETRIC_KEY,
        crate::YUBIHSM_ALGO_AES128,
        aes,
    );
    assert_eq!(
        capabilities,
        crate::yubihsm_capabilities(&[0x32, 0x33, 0x34, 0x35])
    );
    let effective = crate::yubihsm_capabilities_to_attributes(
        crate::YUBIHSM_SYMMETRIC_KEY,
        crate::YUBIHSM_ALGO_AES128,
        &capabilities,
    );
    assert!(
        effective.encrypt
            && effective.decrypt
            && effective.sign
            && effective.verify
            && effective.derive
    );

    let private_wrap_capabilities = crate::yubihsm_capabilities(&[0x0c, 0x0d]);
    let synthetic_public = crate::yubihsm_capabilities_to_attributes(
        crate::YUBIHSM_WRAP_KEY_PUBLIC,
        crate::YUBIHSM_ALGO_RSA_2048,
        &private_wrap_capabilities,
    );
    assert!(!synthetic_public.wrap);
    assert!(!synthetic_public.unwrap);
    assert!(synthetic_public.extractable);
}

#[test]
fn yubihsm_capability_mapping_ignores_meaningless_capabilities() {
    let all = [0xff; 8];
    let cases = [
        (
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                decrypt: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_EC_P256,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                derive: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_X25519,
            crate::YubiHsmPkcs11Attributes {
                derive: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_PUBLIC_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                encrypt: true,
                verify: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_PUBLIC_KEY,
            crate::YUBIHSM_ALGO_EC_P256,
            crate::YubiHsmPkcs11Attributes {
                verify: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                wrap: true,
                unwrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_WRAP_KEY,
            crate::YUBIHSM_ALGO_AES128_CCM_WRAP,
            crate::YubiHsmPkcs11Attributes {
                encrypt: true,
                decrypt: true,
                wrap: true,
                unwrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_PUBLIC_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            crate::YubiHsmPkcs11Attributes {
                wrap: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_HMAC_KEY,
            crate::YUBIHSM_ALGO_HMAC_SHA256,
            crate::YubiHsmPkcs11Attributes {
                sign: true,
                verify: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_SYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_AES128,
            crate::YubiHsmPkcs11Attributes {
                encrypt: true,
                decrypt: true,
                sign: true,
                verify: true,
                derive: true,
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
        (
            crate::YUBIHSM_HMAC_KEY,
            crate::YUBIHSM_ALGO_AES128,
            crate::YubiHsmPkcs11Attributes {
                extractable: true,
                ..crate::YubiHsmPkcs11Attributes::default()
            },
        ),
    ];
    for (object_type, algorithm, expected) in cases {
        assert_eq!(
            crate::yubihsm_capabilities_to_attributes(object_type, algorithm, &all),
            expected
        );
    }

    let ec_with_rsa_sign = crate::yubihsm_capabilities(&[0x05]);
    assert!(
        !crate::yubihsm_capabilities_to_attributes(
            crate::YUBIHSM_ASYMMETRIC_KEY,
            crate::YUBIHSM_ALGO_EC_P256,
            &ec_with_rsa_sign,
        )
        .sign
    );
    let public_wrap_with_wrap_data = crate::yubihsm_capabilities(&[0x25]);
    assert!(
        !crate::yubihsm_capabilities_to_attributes(
            crate::YUBIHSM_PUBLIC_WRAP_KEY,
            crate::YUBIHSM_ALGO_RSA_2048,
            &public_wrap_with_wrap_data,
        )
        .encrypt
    );
}

#[test]
fn yubihsm_opaque_objects_match_reference_pkcs11_classes() {
    let opaque = |id, algorithm, name: &[u8]| {
        let label = std::str::from_utf8(name).unwrap().to_owned();
        crate::yubihsm::ObjectInfo {
            capabilities: [0; 8],
            id,
            length: 12,
            domains: 1,
            object_type: crate::YUBIHSM_OPAQUE,
            algorithm,
            sequence: 1,
            origin: 1,
            label,
            delegated_capabilities: [0; 8],
        }
    };

    let data = crate::yubihsm_token_objects(
        99,
        opaque(5, crate::YUBIHSM_ALGO_OPAQUE_DATA, b"opaque-data"),
        None,
    )
    .unwrap()
    .pop()
    .unwrap();
    assert_eq!(data.class, CKO_DATA as CK_OBJECT_CLASS);
    assert_eq!(
        data.attribute_value(CKA_APPLICATION as CK_ATTRIBUTE_TYPE),
        Some(b"Opaque object".to_vec())
    );
    assert_eq!(
        data.attribute_value(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE),
        Some(Vec::new())
    );
    assert_eq!(data.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE), None);
    assert_eq!(
        data.attribute_value(CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE),
        Some(crate::bool_attribute(true))
    );
    assert_eq!(
        data.attribute_value(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE),
        None
    );
    assert!(
        data.attribute_value(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE)
            .is_none()
    );
    assert!(
        data.attribute_value(CKA_ENCRYPT as CK_ATTRIBUTE_TYPE)
            .is_none()
    );

    let certificate = crate::yubihsm_token_objects(
        99,
        opaque(
            6,
            crate::YUBIHSM_ALGO_OPAQUE_X509_CERTIFICATE,
            b"opaque-cert",
        ),
        None,
    )
    .unwrap()
    .pop()
    .unwrap();
    assert_eq!(certificate.class, CKO_CERTIFICATE as CK_OBJECT_CLASS);
    assert_eq!(
        certificate.attribute_value(CKA_CERTIFICATE_TYPE as CK_ATTRIBUTE_TYPE),
        Some(crate::ulong_attribute(CKC_X_509 as CK_ULONG))
    );
    for attribute in [CKA_SUBJECT, CKA_ISSUER, CKA_SERIAL_NUMBER] {
        assert!(
            certificate
                .attribute_value(attribute as CK_ATTRIBUTE_TYPE)
                .is_none()
        );
    }
}

#[test]
fn certificate_serial_numbers_are_der_integers() {
    assert_eq!(crate::der_integer(&[]).unwrap(), [0x02, 0x01, 0x00]);
    assert_eq!(crate::der_integer(&[0, 0x7f]).unwrap(), [0x02, 0x01, 0x7f]);
    assert_eq!(
        crate::der_integer(&[0x80]).unwrap(),
        [0x02, 0x02, 0x00, 0x80]
    );
}

#[test]
fn yubihsm_reference_metadata_contents_are_parsed() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: [0; 8],
        id: 7,
        length: 42,
        domains: 1,
        object_type: crate::YUBIHSM_OPAQUE,
        algorithm: crate::YUBIHSM_ALGO_OPAQUE_DATA,
        sequence: 1,
        origin: 1,
        label: "Meta object for 0x01031234".to_owned(),
        delegated_capabilities: [0; 8],
    };
    let mut value = b"MDB1\x03\x12\x34\x01".to_vec();
    value.extend_from_slice(&[1, 0, 2, 0xaa, 0xbb]);
    value.extend_from_slice(&[2, 0, 7]);
    value.extend_from_slice(b"private");
    value.extend_from_slice(&[3, 0, 1, 0xcc]);
    value.extend_from_slice(&[4, 0, 6]);
    value.extend_from_slice(b"public");

    let metadata = crate::parse_yubihsm_pkcs11_metadata(&info, &value).unwrap();
    assert_eq!(metadata.target_type, 3);
    assert_eq!(metadata.target_id, 0x1234);
    assert_eq!(metadata.target_sequence, 1);
    assert_eq!(metadata.id, Some(vec![0xaa, 0xbb]));
    assert_eq!(metadata.label.as_deref(), Some("private"));
    assert_eq!(metadata.public_id, Some(vec![0xcc]));
    assert_eq!(metadata.public_label.as_deref(), Some("public"));
}

#[test]
fn yubihsm_user_opaque_objects_with_metadata_prefix_remain_visible() {
    let object = |label: &str| crate::yubihsm::ObjectInfo {
        capabilities: [0; 8],
        id: 7,
        length: 37,
        domains: 1,
        object_type: crate::YUBIHSM_OPAQUE,
        algorithm: crate::YUBIHSM_ALGO_OPAQUE_DATA,
        sequence: 1,
        origin: 1,
        label: label.to_owned(),
        delegated_capabilities: [0; 8],
    };

    for info in [
        object("Meta object for an application"),
        object("Meta object 0001 extra"),
        object("Meta object G001"),
    ] {
        assert_eq!(
            crate::yubihsm_token_objects(99, info, None).unwrap().len(),
            1
        );
    }
}

#[test]
fn yubihsm_invalid_reference_metadata_remains_an_opaque_object() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: [0; 8],
        id: 7,
        length: 8,
        domains: 1,
        object_type: crate::YUBIHSM_OPAQUE,
        algorithm: crate::YUBIHSM_ALGO_OPAQUE_DATA,
        sequence: 1,
        origin: 1,
        label: "Meta object for 0x01031234".to_owned(),
        delegated_capabilities: [0; 8],
    };
    assert!(crate::parse_yubihsm_pkcs11_metadata(&info, b"not metadata").is_err());
    assert_eq!(
        crate::yubihsm_token_objects(99, info, None).unwrap().len(),
        1
    );
}

#[test]
fn yubihsm_legacy_reference_metadata_does_not_create_a_public_token_object() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x07]),
        id: 0x1234,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_EC_P256,
        sequence: 1,
        origin: 1,
        label: "hardware label".to_owned(),
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_EC_P256,
        key: vec![0x5a; 64],
    };
    let metadata = crate::YubiHsmPkcs11Metadata {
        target_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        target_id: 0x1234,
        target_sequence: 1,
        unique_id: None,
        public_unique_id: None,
        primary_class: None,
        id: Some(b"private-id".to_vec()),
        label: Some("private label".to_owned()),
        public: false,
        public_id: Some(b"public-id".to_vec()),
        public_label: Some("public label".to_owned()),
        public_attributes: crate::key_metadata::KeyAttributes::new(),
        primary_attributes: crate::key_metadata::KeyAttributes::new(),
    };
    let objects =
        crate::yubihsm_token_objects_with_metadata(99, info, Some(public_key), Some(&metadata))
            .unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].id, b"private-id");
    assert_eq!(objects[0].label, "private label");
}

#[test]
fn yubihsm_created_metadata_object_is_applied_during_discovery() {
    let mut slot = crate::yubihsm::tests::make_yubihsm_metadata_test_slot(true);
    login_slot(slot.as_mut(), b"0001password").unwrap();

    let objects = slot.token_objects(99).unwrap();
    let private = objects
        .iter()
        .find(|object| {
            object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS && object.label == "private label"
        })
        .unwrap();
    assert_eq!(private.id, b"private-id");
    assert_eq!(private.label, "private label");
    assert!(!objects.iter().any(|object| {
        object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS && object.id == b"public-id"
    }));
    assert!(
        !objects
            .iter()
            .any(|object| object.label.starts_with("Meta object for "))
    );
}

#[test]
fn yubihsm_created_invalid_metadata_object_is_hidden_and_not_applied() {
    let mut slot = crate::yubihsm::tests::make_yubihsm_metadata_test_slot(false);
    login_slot(slot.as_mut(), b"0001password").unwrap();

    let objects = slot.token_objects(99).unwrap();
    assert!(
        !objects
            .iter()
            .any(|object| object.label == "Meta object for 0x01030001")
    );

    let private = objects
        .iter()
        .find(|object| {
            object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS && object.label == "test-rsa"
        })
        .unwrap();
    assert_eq!(private.id, [0, 1]);
    assert_eq!(private.label, "test-rsa");
    assert!(objects.iter().any(|object| {
        object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS && object.id == [0, 1]
    }));
}

fn find_yubihsm_object(
    session: CK_SESSION_HANDLE,
    class: CK_OBJECT_CLASS,
    id: &[u8],
    label: &str,
) -> Vec<CK_OBJECT_HANDLE> {
    let mut class = class;
    let mut id = id.to_vec();
    let mut label = label.as_bytes().to_vec();
    let mut template = [
        CK_ATTRIBUTE {
            type_: CKA_CLASS as CK_ATTRIBUTE_TYPE,
            pValue: (&mut class as *mut CK_OBJECT_CLASS).cast(),
            ulValueLen: std::mem::size_of::<CK_OBJECT_CLASS>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: id.as_mut_ptr().cast(),
            ulValueLen: id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: label.as_mut_ptr().cast(),
            ulValueLen: label.len() as CK_ULONG,
        },
    ];
    assert_eq!(
        crate::api::C_FindObjectsInit(session, template.as_mut_ptr(), template.len() as CK_ULONG),
        CKR_OK as CK_RV
    );
    let mut handles = [CK_INVALID_HANDLE as CK_OBJECT_HANDLE; 4];
    let mut count = 0;
    assert_eq!(
        crate::api::C_FindObjects(
            session,
            handles.as_mut_ptr(),
            handles.len() as CK_ULONG,
            &mut count
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);
    handles[..count as usize].to_vec()
}

fn read_bytes_attribute(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    attribute_type: CK_ATTRIBUTE_TYPE,
) -> Vec<u8> {
    let mut attribute = CK_ATTRIBUTE {
        type_: attribute_type,
        pValue: std::ptr::null_mut(),
        ulValueLen: 0,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(session, object, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    let mut value = vec![0; attribute.ulValueLen as usize];
    attribute.pValue = value.as_mut_ptr().cast();
    assert_eq!(
        crate::api::C_GetAttributeValue(session, object, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    value
}

fn find_by_bytes_attribute(
    session: CK_SESSION_HANDLE,
    class: CK_OBJECT_CLASS,
    attribute_type: CK_ATTRIBUTE_TYPE,
    value: &[u8],
) -> Vec<CK_OBJECT_HANDLE> {
    let mut class = class;
    let mut value = value.to_vec();
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        bytes_attribute(attribute_type, &mut value),
    ];
    assert_eq!(
        crate::api::C_FindObjectsInit(session, template.as_mut_ptr(), template.len() as CK_ULONG),
        CKR_OK as CK_RV
    );
    let mut handles = [CK_INVALID_HANDLE as CK_OBJECT_HANDLE; 4];
    let mut count = 0;
    assert_eq!(
        crate::api::C_FindObjects(
            session,
            handles.as_mut_ptr(),
            handles.len() as CK_ULONG,
            &mut count,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);
    handles[..count as usize].to_vec()
}

#[test]
fn yubihsm_invalid_stored_metadata_keeps_token_visible_and_blocks_object_access() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, peer, _) = crate::yubihsm::tests::make_yubihsm_metadata_cache_test_slot(true);
    let mut object = crate::default_objects()
        .unwrap()
        .into_values()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    object.token = true;
    object.unique_id = "stored-test-identity".into();
    let valid = crate::backed_object::encode_backed_object(&object)
        .unwrap()
        .object;
    let mut metadata = crate::key_metadata::BackedKeyMetadata::from_cbor(&valid).unwrap();
    let mut attributes = metadata.aspect(u64::from(CKO_PUBLIC_KEY)).unwrap().clone();
    attributes
        .insert(
            u64::from(CKA_UNIQUE_ID),
            crate::key_metadata::KeyAttributeValue::Text(String::new()),
        )
        .unwrap();
    metadata
        .insert_aspect(u64::from(CKO_PUBLIC_KEY), attributes)
        .unwrap();
    let obsolete = metadata.to_cbor().unwrap();
    peer.set_stored_public_metadata(obsolete.clone());
    crate::lock_context()
        .unwrap()
        .as_ref()
        .unwrap()
        .insert_yubihsm_slot(SLOT_ID, slot)
        .unwrap();

    let mut slots = [0; 32];
    let mut count = slots.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_GetSlotList(CK_TRUE as _, slots.as_mut_ptr(), &mut count),
        CKR_OK as CK_RV
    );
    assert!(slots[..count as usize].contains(&SLOT_ID));
    let mut info: CK_TOKEN_INFO = unsafe { std::mem::zeroed() };
    assert_eq!(
        crate::api::C_GetTokenInfo(SLOT_ID, &mut info),
        CKR_OK as CK_RV
    );
    let mut session = 0;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            CKF_SERIAL_SESSION as _,
            std::ptr::null_mut(),
            None,
            &mut session
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
        CKR_DEVICE_ERROR as CK_RV
    );

    peer.set_stored_public_metadata(valid);
    with_test_slot_context(SLOT_ID, |context| {
        context.refresh_slot_token_objects(SLOT_ID).unwrap()
    });
    assert_eq!(
        crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);
    let handle = with_test_slot_context(SLOT_ID, |context| {
        context
            .resolved_objects()
            .unwrap()
            .into_iter()
            .find(|(_, found)| found.unique_id == object.unique_id)
            .unwrap()
            .0
    });

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as _,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, handle),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
        CKR_OK as CK_RV
    );
    // A later failure must also prevent use of handles from the previous good view.
    peer.set_stored_public_metadata(obsolete);
    with_test_slot_context(SLOT_ID, |context| {
        assert!(
            matches!(context.refresh_slot_token_objects(SLOT_ID), Err(crate::Error::Generic(rv)) if rv == CKR_DEVICE_ERROR as CK_RV)
        );
        assert!(
            matches!(context.resolve_object(handle), Err(crate::Error::Generic(rv)) if rv == CKR_DEVICE_ERROR as CK_RV)
        );
    });
    assert_eq!(
        crate::api::C_FindObjectsInit(session, std::ptr::null_mut(), 0),
        CKR_DEVICE_ERROR as CK_RV
    );
    let mut found = [0; 4];
    let mut found_count = 123;
    assert_eq!(
        crate::api::C_FindObjects(session, found.as_mut_ptr(), 4, &mut found_count),
        CKR_DEVICE_ERROR as CK_RV
    );
    assert_eq!(found_count, 0);
    let mut signature = [0; 256];
    assert_eq!(
        crate::api::C_VerifyFinal(session, signature.as_mut_ptr(), signature.len() as _),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );
    assert_eq!(
        crate::api::C_GetTokenInfo(SLOT_ID, &mut info),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_CloseSession(session), CKR_OK as CK_RV);
    finalize_for_test();
}

fn assert_yubihsm_metadata_attributes_drive_search_and_operations(public_discovery: bool) {
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, peer, commands) =
        crate::yubihsm::tests::make_yubihsm_metadata_cache_test_slot(public_discovery);
    if public_discovery {
        slot.token_objects(SLOT_ID).unwrap();
    }
    install_test_slot_with_backend(SLOT_ID, slot);
    if public_discovery {
        with_test_slot_context(SLOT_ID, |context| {
            context.refresh_slot_token_objects(SLOT_ID).unwrap();
        });
    }

    let mut session = 0;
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
    if public_discovery {
        let certificate = find_yubihsm_object(
            session,
            CKO_CERTIFICATE as CK_OBJECT_CLASS,
            b"shared-id",
            "metadata certificate",
        );
        assert!(
            find_yubihsm_object(
                session,
                CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                b"shared-id",
                "metadata public key",
            )
            .is_empty()
        );
        assert_eq!(certificate.len(), 1);

        let read_policy = |handle| {
            let mut modifiable = CK_FALSE as CK_BBOOL;
            let mut copyable = CK_TRUE as CK_BBOOL;
            let mut destroyable = CK_TRUE as CK_BBOOL;
            let mut attributes = [
                scalar_attribute(CKA_MODIFIABLE as CK_ATTRIBUTE_TYPE, &mut modifiable),
                scalar_attribute(CKA_COPYABLE as CK_ATTRIBUTE_TYPE, &mut copyable),
                scalar_attribute(CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE, &mut destroyable),
            ];
            assert_eq!(
                crate::api::C_GetAttributeValue(
                    session,
                    handle,
                    attributes.as_mut_ptr(),
                    attributes.len() as CK_ULONG,
                ),
                CKR_OK as CK_RV
            );
            (modifiable, copyable, destroyable)
        };
        assert_eq!(
            read_policy(certificate[0]),
            (
                CK_TRUE as CK_BBOOL,
                CK_FALSE as CK_BBOOL,
                CK_TRUE as CK_BBOOL,
            )
        );

        let command_count = commands.borrow().len();
        let mut blocked_label = b"pre-login mutation".to_vec();
        let mut blocked_attribute =
            bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, &mut blocked_label);
        assert_eq!(
            crate::api::C_SetAttributeValue(session, certificate[0], &mut blocked_attribute, 1),
            CKR_USER_NOT_LOGGED_IN as CK_RV
        );
        assert_eq!(
            crate::api::C_DestroyObject(session, certificate[0]),
            CKR_USER_NOT_LOGGED_IN as CK_RV
        );
        assert_eq!(commands.borrow().len(), command_count);
    }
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

    let certificate = find_yubihsm_object(
        session,
        CKO_CERTIFICATE as CK_OBJECT_CLASS,
        b"shared-id",
        "metadata certificate",
    );
    assert_eq!(certificate.len(), 1);
    for attribute_type in [
        CKA_VALUE as CK_ATTRIBUTE_TYPE,
        CKA_CHECK_VALUE as CK_ATTRIBUTE_TYPE,
        CKA_SUBJECT as CK_ATTRIBUTE_TYPE,
        CKA_ISSUER as CK_ATTRIBUTE_TYPE,
        CKA_SERIAL_NUMBER as CK_ATTRIBUTE_TYPE,
        CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE,
    ] {
        let value = read_bytes_attribute(session, certificate[0], attribute_type);
        assert_eq!(
            find_by_bytes_attribute(
                session,
                CKO_CERTIFICATE as CK_OBJECT_CLASS,
                attribute_type,
                &value,
            ),
            certificate
        );
    }

    let initial = find_yubihsm_object(
        session,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        b"shared-id",
        "metadata private key",
    );
    assert_eq!(initial.len(), 1);
    assert!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            b"shared-id",
            "metadata public key"
        )
        .is_empty()
    );
    assert!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            &[0, 1],
            "test-rsa"
        )
        .is_empty()
    );

    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    crate::yubihsm::tests::replace_metadata(
        &peer,
        100,
        crate::YUBIHSM_OPAQUE,
        2,
        1,
        &[(1, b"updated-shared-id"), (2, b"updated certificate")],
    );
    crate::yubihsm::tests::replace_metadata(
        &peer,
        101,
        crate::YUBIHSM_ASYMMETRIC_KEY,
        1,
        1,
        &[
            (1, b"updated-shared-id"),
            (2, b"updated private key"),
            (3, b"updated-shared-id"),
            (4, b"updated public key"),
        ],
    );
    assert_eq!(
        crate::api::C_Login(
            session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let updated = find_yubihsm_object(
        session,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        b"updated-shared-id",
        "updated private key",
    );
    assert_eq!(updated, initial);
    assert!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            b"shared-id",
            "metadata private key"
        )
        .is_empty()
    );

    let command_start = commands.borrow().len();
    let mut replacement_id = b"set-attribute-id".to_vec();
    let mut replacement_label = b"set attribute label".to_vec();
    let mut replacement = [
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: replacement_id.as_mut_ptr().cast(),
            ulValueLen: replacement_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: replacement_label.as_mut_ptr().cast(),
            ulValueLen: replacement_label.len() as CK_ULONG,
        },
    ];
    assert_eq!(
        crate::api::C_SetAttributeValue(
            session,
            updated[0],
            replacement.as_mut_ptr(),
            replacement.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let mutation_commands = commands.borrow()[command_start..].to_vec();
    let put_index = mutation_commands
        .iter()
        .position(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
        .unwrap();
    assert_eq!(&mutation_commands[put_index].1[..2], &[0, 0]);
    assert!(
        !mutation_commands
            .iter()
            .any(|(command, _)| *command == crate::yubihsm::CommandCode::DeleteObject as u8)
    );

    let updated = find_yubihsm_object(
        session,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        b"set-attribute-id",
        "set attribute label",
    );
    assert_eq!(updated, initial);
    assert!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            b"updated-shared-id",
            "updated public key",
        )
        .is_empty()
    );

    let mut public_id = b"set-public-id".to_vec();
    let mut public_label = b"set public label".to_vec();
    let mut public_token = CK_TRUE as CK_BBOOL;
    let mut public_verify = CK_TRUE as CK_BBOOL;
    let mut public_template = [
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut public_token),
        scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut public_verify),
        bytes_attribute(CKA_ID as CK_ATTRIBUTE_TYPE, &mut public_id),
        bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, &mut public_label),
    ];
    let mut projection_mechanism = CK_MECHANISM {
        mechanism: crate::CKM_PKCS11RS_PROJECT_PUBLIC_KEY,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut public = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    let command_start = commands.borrow().len();
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut projection_mechanism,
            updated[0],
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            &mut public,
        ),
        CKR_OK as CK_RV
    );
    let public_commands = commands.borrow()[command_start..].to_vec();
    let put_index = public_commands
        .iter()
        .position(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
        .unwrap();
    assert_ne!(&public_commands[put_index].1[..2], &[0, 0]);
    assert!(
        !public_commands
            .iter()
            .any(|(command, _)| *command == crate::yubihsm::CommandCode::DeleteObject as u8)
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            b"set-public-id",
            "set public label",
        ),
        [public]
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            b"set-attribute-id",
            "set attribute label",
        ),
        updated
    );
    assert!(
        !read_bytes_attribute(session, public, CKA_PUBLIC_KEY_INFO as CK_ATTRIBUTE_TYPE).is_empty()
    );

    let public_unique_id = with_test_slot_context(SLOT_ID, |context| {
        context.resolve_object(public).unwrap().unwrap().unique_id
    });
    with_test_slot_context(SLOT_ID, |context| {
        context.refresh_slot_token_objects(SLOT_ID).unwrap();
    });
    let public_after_refresh = with_test_slot_context(SLOT_ID, |context| {
        context
            .resolved_objects()
            .unwrap()
            .into_iter()
            .find_map(|(handle, object)| (object.unique_id == public_unique_id).then_some(handle))
            .unwrap()
    });
    assert_eq!(public_after_refresh, public);

    let command_start = commands.borrow().len();
    assert_eq!(
        crate::api::C_DestroyObject(session, public),
        CKR_OK as CK_RV
    );
    let destroy_commands = commands.borrow()[command_start..].to_vec();
    assert!(
        destroy_commands
            .iter()
            .any(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
    );
    assert!(
        !destroy_commands
            .iter()
            .any(|(command, _)| *command == crate::yubihsm::CommandCode::DeleteObject as u8)
    );
    assert!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            b"set-public-id",
            "set public label",
        )
        .is_empty()
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            b"set-attribute-id",
            "set attribute label",
        ),
        updated
    );
    assert!(peer.has_metadata_object(101));

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, updated[0]),
        CKR_OK as CK_RV
    );
    let mut input = *b"metadata search";
    let mut signature = [0u8; 256];
    let mut signature_len = signature.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Sign(
            session,
            input.as_mut_ptr(),
            input.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(signature_len, 256);

    assert_eq!(
        crate::api::C_DestroyObject(session, updated[0]),
        CKR_OK as CK_RV
    );
    let deletes = commands
        .borrow()
        .iter()
        .filter(|(command, _)| *command == crate::yubihsm::CommandCode::DeleteObject as u8)
        .map(|(_, payload)| payload.clone())
        .collect::<Vec<_>>();
    assert!(deletes.contains(&vec![0, 1, crate::YUBIHSM_ASYMMETRIC_KEY]));
    assert!(!deletes.contains(&vec![0, 101, crate::YUBIHSM_OPAQUE]));
    assert!(deletes.iter().any(|value| {
        value.len() == 3
            && value[2] == crate::YUBIHSM_OPAQUE
            && value != &[0, 101, crate::YUBIHSM_OPAQUE]
    }));
    assert!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            b"set-attribute-id",
            "set attribute label"
        )
        .is_empty()
    );

    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn yubihsm_metadata_drives_search_and_operations_with_public_discovery_credential() {
    let _guard = TEST_LOCK.lock().unwrap();
    assert_yubihsm_metadata_attributes_drive_search_and_operations(true);
}

#[test]
fn yubihsm_metadata_drives_search_and_operations_without_public_discovery_credential() {
    let _guard = TEST_LOCK.lock().unwrap();
    assert_yubihsm_metadata_attributes_drive_search_and_operations(false);
}

#[test]
fn yubihsm_create_object_uses_auto_allocated_sparse_metadata() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = 0;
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

    let private_key = crate::certificate_builder::rsa_key();
    let mut class = CKO_PRIVATE_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_RSA as CK_KEY_TYPE;
    let mut token = CK_TRUE as CK_BBOOL;
    let mut private = CK_TRUE as CK_BBOOL;
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut id = b"non-native-id".to_vec();
    let mut label = b"created YubiHSM private key with a label longer than forty bytes".to_vec();
    let mut modulus = private_key.n().to_be_bytes_trimmed_vartime().into_vec();
    let mut public_exponent = private_key.e().to_be_bytes_trimmed_vartime().into_vec();
    let mut private_exponent = private_key.d().to_be_bytes_trimmed_vartime().into_vec();
    let mut prime_1 = private_key.primes()[0]
        .to_be_bytes_trimmed_vartime()
        .into_vec();
    let mut prime_2 = private_key.primes()[1]
        .to_be_bytes_trimmed_vartime()
        .into_vec();
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
        scalar_attribute(CKA_PRIVATE as CK_ATTRIBUTE_TYPE, &mut private),
        scalar_attribute(CKA_SIGN as CK_ATTRIBUTE_TYPE, &mut sign),
        bytes_attribute(CKA_ID as CK_ATTRIBUTE_TYPE, id.as_mut_slice()),
        bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, label.as_mut_slice()),
        bytes_attribute(CKA_MODULUS as CK_ATTRIBUTE_TYPE, modulus.as_mut_slice()),
        bytes_attribute(
            CKA_PUBLIC_EXPONENT as CK_ATTRIBUTE_TYPE,
            public_exponent.as_mut_slice(),
        ),
        bytes_attribute(
            CKA_PRIVATE_EXPONENT as CK_ATTRIBUTE_TYPE,
            private_exponent.as_mut_slice(),
        ),
        bytes_attribute(CKA_PRIME_1 as CK_ATTRIBUTE_TYPE, prime_1.as_mut_slice()),
        bytes_attribute(CKA_PRIME_2 as CK_ATTRIBUTE_TYPE, prime_2.as_mut_slice()),
    ];
    let mut object = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            session,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut object,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            &id,
            std::str::from_utf8(&label).unwrap(),
        ),
        [object]
    );

    let commands = commands.borrow();
    let import = commands
        .iter()
        .find(|(command, _)| *command == crate::yubihsm::CommandCode::PutAsymmetricKey as u8)
        .unwrap();
    assert_eq!(&import.1[..2], &[0, 0]);
    let metadata = commands
        .iter()
        .find(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
        .unwrap();
    assert_eq!(&metadata.1[..2], &[0, 0]);
    drop(commands);

    assert_eq!(
        crate::api::C_DestroyObject(session, object),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn yubihsm_create_object_persists_standalone_ec_public_key() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = 0;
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

    let mut class = CKO_PUBLIC_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_EC as CK_KEY_TYPE;
    let mut token = CK_TRUE as CK_BBOOL;
    let mut id = [0x12, 0x34];
    let mut label = b"pkcs11rs-asymmetric".to_vec();
    let mut parameters = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let mut point = crate::der_octet_string(&HSMAUTH_TEST_PUBLIC_KEY).unwrap();
    let mut template = [
        scalar_attribute(CKA_CLASS as CK_ATTRIBUTE_TYPE, &mut class),
        scalar_attribute(CKA_KEY_TYPE as CK_ATTRIBUTE_TYPE, &mut key_type),
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
        bytes_attribute(CKA_ID as CK_ATTRIBUTE_TYPE, &mut id),
        bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, &mut label),
        bytes_attribute(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE, &mut parameters),
        bytes_attribute(CKA_EC_POINT as CK_ATTRIBUTE_TYPE, &mut point),
    ];
    let mut public = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_CreateObject(
            session,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut public,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            &id,
            "pkcs11rs-asymmetric"
        ),
        [public]
    );
    assert_eq!(
        read_bytes_attribute(session, public, CKA_EC_POINT as CK_ATTRIBUTE_TYPE),
        point
    );
    assert!(
        commands
            .borrow()
            .iter()
            .any(|(command, _)| *command == crate::yubihsm::CommandCode::PutOpaque as u8)
    );

    with_test_slot_context(SLOT_ID, |context| {
        context.refresh_slot_token_objects(SLOT_ID).unwrap();
    });
    assert_eq!(
        find_yubihsm_object(
            session,
            CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            &id,
            "pkcs11rs-asymmetric"
        ),
        [public]
    );
    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn yubihsm_destroy_leaves_legacy_metadata_companions_untouched() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, peer, commands) =
        crate::yubihsm::tests::make_yubihsm_metadata_cache_test_slot(false);
    crate::yubihsm::tests::insert_metadata(
        &peer,
        102,
        crate::YUBIHSM_ASYMMETRIC_KEY,
        1,
        1,
        0xffff,
        &[(1, b"duplicate-id"), (2, b"duplicate label")],
    );
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = 0;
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
    let private = find_yubihsm_object(
        session,
        CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
        &[0, 1],
        "test-rsa",
    );
    assert_eq!(private.len(), 1);
    for metadata_id in [101u16, 102] {
        assert!(
            find_yubihsm_object(
                session,
                CKO_DATA as CK_OBJECT_CLASS,
                &metadata_id.to_be_bytes(),
                "Meta object for 0x01030001",
            )
            .is_empty()
        );
    }

    assert_eq!(
        crate::api::C_DestroyObject(session, private[0]),
        CKR_OK as CK_RV
    );
    let deletes = commands
        .borrow()
        .iter()
        .filter(|(command, _)| *command == crate::yubihsm::CommandCode::DeleteObject as u8)
        .map(|(_, value)| value.clone())
        .collect::<Vec<_>>();
    assert!(deletes.contains(&vec![0, 1, crate::YUBIHSM_ASYMMETRIC_KEY]));
    assert!(!deletes.contains(&vec![0, 101, crate::YUBIHSM_OPAQUE]));
    assert!(!deletes.contains(&vec![0, 102, crate::YUBIHSM_OPAQUE]));
    assert!(
        find_yubihsm_object(
            session,
            CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            &[0, 1],
            "test-rsa",
        )
        .is_empty()
    );

    assert_eq!(crate::api::C_Logout(session), CKR_OK as CK_RV);
    finalize_for_test();
}

#[test]
fn yubihsm_secret_key_sign_capability_matches_key_type() {
    let label = "hmac-secret".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x16]),
        id: 0x1234,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_HMAC_KEY,
        algorithm: crate::YUBIHSM_ALGO_HMAC_SHA256,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let objects = crate::yubihsm_token_objects(99, info, None).unwrap();

    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].class, CKO_SECRET_KEY as CK_OBJECT_CLASS);
    assert!(objects[0].sign);

    let label = "aes-secret".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x16]),
        id: 0x1235,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_SYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_AES256,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let objects = crate::yubihsm_token_objects(99, info.clone(), None).unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].class, CKO_SECRET_KEY as CK_OBJECT_CLASS);
    assert!(!objects[0].sign);

    let mut gcm_info = info;
    gcm_info.capabilities = crate::yubihsm_capabilities(&[0x33]);
    let objects = crate::yubihsm_token_objects(99, gcm_info.clone(), None).unwrap();
    assert!(objects[0].encrypt);
    assert!(objects[0].sign);
    assert!(objects[0].verify);
    assert!(objects[0].decrypt); // CTR/GCM decrypt use native ECB encryption.
    gcm_info.capabilities = crate::yubihsm_capabilities(&[0x32, 0x33]);
    let objects = crate::yubihsm_token_objects(99, gcm_info, None).unwrap();
    assert!(objects[0].decrypt);
}

fn test_hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn test_aes_ecb(key: &[u8], input: &[u8]) -> Result<Vec<u8>, crate::error::Error> {
    crate::secure_channel_crypto::aes_ecb(
        key,
        input,
        crate::secure_channel_crypto::Direction::Encrypt,
    )
}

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

fn insert_yubihsm_aes_test_object(slot_id: CK_SLOT_ID, key_id: u16) -> CK_OBJECT_HANDLE {
    let (algorithm, length) = if key_id == crate::yubihsm::tests::RFC5649_AES_KEY_ID {
        (crate::YUBIHSM_ALGO_AES192, 24)
    } else {
        (crate::YUBIHSM_ALGO_AES128, 16)
    };
    let object = crate::TokenObject {
        slot_id: Some(slot_id),
        unique_id: format!("test-aes-{key_id}"),
        class: CKO_SECRET_KEY as CK_OBJECT_CLASS,
        key_type: CKK_AES as CK_KEY_TYPE,
        label: "Test AES key".to_owned(),
        id: key_id.to_be_bytes().to_vec(),
        token: true,
        private: true,
        encrypt: true,
        decrypt: true,
        sign: true,
        verify: true,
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
        key_gen_mechanism: Some(CKM_AES_KEY_GEN as CK_MECHANISM_TYPE),
        allowed_mechanisms: None,
        wrap_with_trusted: false,
        policy_templates: crate::KeyPolicyTemplates::default(),
        creator_session: None,
        public_key: None,
        rp_id: None,
        material: crate::KeyMaterial::YubiHsm {
            id: key_id,
            object_type: crate::YUBIHSM_SYMMETRIC_KEY,
            algorithm,
            length,
            domains: 0xffff,
            capabilities: crate::yubihsm_capabilities(&[0x32, 0x33, 0x34, 0x35]),
            delegated_capabilities: [0; 8],
            public_key: Vec::new(),
            value: std::rc::Rc::new(std::cell::RefCell::new(None)),
        },
    };
    with_test_slot_context(slot_id, |context| context.insert_object(object).unwrap())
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

fn assert_pkcs11_aes_mechanism_vector(
    session: CK_SESSION_HANDLE,
    key: CK_OBJECT_HANDLE,
    mechanism: &mut CK_MECHANISM,
    plaintext: &[u8],
    ciphertext: &[u8],
) {
    let mut input = plaintext.to_vec();
    let mut output = vec![0; ciphertext.len()];
    let mut output_len = output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptInit(session, mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Encrypt(
            session,
            input.as_mut_ptr(),
            input.len() as CK_ULONG,
            output.as_mut_ptr(),
            &mut output_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(&output[..output_len as usize], ciphertext);

    assert_pkcs11_multipart_cipher(session, key, mechanism, plaintext, ciphertext, true);

    let mut input = ciphertext.to_vec();
    let mut output = vec![0; plaintext.len()];
    let mut output_len = output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptInit(session, mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            input.as_mut_ptr(),
            input.len() as CK_ULONG,
            output.as_mut_ptr(),
            &mut output_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(&output[..output_len as usize], plaintext);

    assert_pkcs11_multipart_cipher(session, key, mechanism, ciphertext, plaintext, false);
}

fn assert_pkcs11_multipart_cipher(
    session: CK_SESSION_HANDLE,
    key: CK_OBJECT_HANDLE,
    mechanism: &mut CK_MECHANISM,
    input: &[u8],
    expected: &[u8],
    encrypting: bool,
) {
    let init = if encrypting {
        crate::api::C_EncryptInit
    } else {
        crate::api::C_DecryptInit
    };
    let update = if encrypting {
        crate::api::C_EncryptUpdate
    } else {
        crate::api::C_DecryptUpdate
    };
    let finish = if encrypting {
        crate::api::C_EncryptFinal
    } else {
        crate::api::C_DecryptFinal
    };
    assert_eq!(init(session, mechanism, key), CKR_OK as CK_RV);
    let mut actual = Vec::new();
    // Cross block boundaries and repeat length queries and undersized calls;
    // neither may advance the IV or consume buffered input.
    let mut offset = 0;
    for chunk_size in [1, 15, 17, 31].into_iter().chain(std::iter::repeat(4097)) {
        if offset == input.len() {
            break;
        }
        let end = (offset + chunk_size).min(input.len());
        let mut part = input[offset..end].to_vec();
        let mut required = 0;
        for _ in 0..2 {
            assert_eq!(
                update(
                    session,
                    part.as_mut_ptr(),
                    part.len() as CK_ULONG,
                    std::ptr::null_mut(),
                    &mut required
                ),
                CKR_OK as CK_RV
            );
        }
        let mut output = part.clone();
        output.resize((required as usize).max(part.len()).max(1), 0);
        if required != 0 {
            let mut short = required - 1;
            assert_eq!(
                update(
                    session,
                    part.as_mut_ptr(),
                    part.len() as CK_ULONG,
                    output.as_mut_ptr(),
                    &mut short
                ),
                CKR_BUFFER_TOO_SMALL as CK_RV
            );
            assert_eq!(short, required);
            assert_eq!(&output[..part.len()], part.as_slice());
        }
        let mut length = output.len() as CK_ULONG;
        assert_eq!(
            update(
                session,
                output.as_mut_ptr(),
                part.len() as CK_ULONG,
                output.as_mut_ptr(),
                &mut length
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(length, required);
        actual.extend_from_slice(&output[..length as usize]);
        offset = end;
    }
    let mut required = 0;
    assert_eq!(
        finish(session, std::ptr::null_mut(), &mut required),
        CKR_OK as CK_RV
    );
    if matches!(mechanism.mechanism, x if x == CKM_AES_ECB as CK_MECHANISM_TYPE
        || x == CKM_AES_CBC as CK_MECHANISM_TYPE || x == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE)
    {
        assert!(
            required <= 16,
            "AES block-mode Final must retain at most one block"
        );
    }
    let mut output = vec![0; (required as usize).max(1)];
    let mut length = output.len() as CK_ULONG;
    assert_eq!(
        finish(session, output.as_mut_ptr(), &mut length),
        CKR_OK as CK_RV
    );
    actual.extend_from_slice(&output[..length as usize]);
    assert_eq!(actual, expected);
    assert_eq!(
        finish(session, output.as_mut_ptr(), &mut length),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );
}

#[test]
fn aes_gcm_matches_nist_vectors_and_rejects_modified_tags() {
    let zero_key = [0; 16];
    let zero_parameters = crate::GcmParameters {
        iv: vec![0; 12],
        aad: Vec::new(),
        tag_bits: 128,
    };
    let encrypted = crate::aes_gcm(&zero_parameters, &[0; 16], true, |blocks| {
        test_aes_ecb(&zero_key, blocks)
    })
    .unwrap();
    assert_eq!(
        encrypted,
        test_hex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
    );
    assert_eq!(
        crate::aes_gcm(&zero_parameters, &encrypted, false, |blocks| {
            test_aes_ecb(&zero_key, blocks)
        })
        .unwrap(),
        [0; 16]
    );
    let mut modified = encrypted;
    *modified.last_mut().unwrap() ^= 1;
    assert_eq!(
        CK_RV::from(
            crate::aes_gcm(&zero_parameters, &modified, false, |blocks| {
                test_aes_ecb(&zero_key, blocks)
            })
            .unwrap_err()
        ),
        CKR_ENCRYPTED_DATA_INVALID as CK_RV
    );

    let key = test_hex("feffe9928665731c6d6a8f9467308308");
    let plaintext = test_hex(concat!(
        "d9313225f88406e5a55909c5aff5269a",
        "86a7a9531534f7da2e4c303d8a318a72",
        "1c3c0c95956809532fcf0e2449a6b525",
        "b16aedf5aa0de657ba637b39"
    ));
    let parameters = crate::GcmParameters {
        iv: test_hex("cafebabefacedbad"),
        aad: test_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
        tag_bits: 128,
    };
    let encrypted = crate::aes_gcm(&parameters, &plaintext, true, |blocks| {
        test_aes_ecb(&key, blocks)
    })
    .unwrap();
    assert_eq!(
        encrypted,
        test_hex(concat!(
            "61353b4c2806934a777ff51fa22a4755",
            "699b2a714fcdc6f83766e5f97b6c7423",
            "73806900e49f24b22b097544d4896b42",
            "4989b5e1ebac0f07c23f4598",
            "3612d2e79e3b0785561be14aaca2fccb"
        ))
    );
    assert_eq!(
        crate::aes_gcm(&parameters, &encrypted, false, |blocks| {
            test_aes_ecb(&key, blocks)
        })
        .unwrap(),
        plaintext
    );

    let short_tag_parameters = crate::GcmParameters {
        tag_bits: 96,
        ..zero_parameters
    };
    let encrypted = crate::aes_gcm(&short_tag_parameters, &[0; 16], true, |blocks| {
        test_aes_ecb(&zero_key, blocks)
    })
    .unwrap();
    assert_eq!(encrypted.len(), 16 + 12);
    assert_eq!(
        crate::aes_gcm(&short_tag_parameters, &encrypted, false, |blocks| {
            test_aes_ecb(&zero_key, blocks)
        })
        .unwrap(),
        [0; 16]
    );
}

#[test]
fn aes_gcm_matches_rfc_9180_vector() {
    // RFC 9180, Appendix A.1.3.1, sequence number 0 (AEAD_AES_128_GCM).
    let key = test_hex("b062cb2c4dd4bca0ad7c7a12bbc341e6");
    let plaintext = test_hex("4265617574792069732074727574682c20747275746820626561757479");
    let parameters = crate::GcmParameters {
        iv: test_hex("a1bc314c1942ade7051ffed0"),
        aad: test_hex("436f756e742d30"),
        tag_bits: 128,
    };
    let expected = test_hex(concat!(
        "5fd92cc9d46dbf8943e72a07e42f363e",
        "d5f721212cd90bcfd072bfd9f44e06b8",
        "0fd17824947496e21b680c141b"
    ));

    let encrypted = crate::aes_gcm(&parameters, &plaintext, true, |blocks| {
        test_aes_ecb(&key, blocks)
    })
    .unwrap();
    assert_eq!(encrypted, expected);
    assert_eq!(
        crate::aes_gcm(&parameters, &encrypted, false, |blocks| {
            test_aes_ecb(&key, blocks)
        })
        .unwrap(),
        plaintext
    );
}

#[test]
fn aes_gcm_parameters_are_validated_and_copied_at_init() {
    let mut iv = [0x11; 12];
    let mut aad = [0x22; 7];
    let mut parameters = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: 1,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 96,
    };
    let mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_GCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    let parsed = crate::parse_gcm_parameters(&mechanism).unwrap();
    iv.fill(0);
    aad.fill(0);
    assert_eq!(parsed.iv, [0x11; 12]);
    assert_eq!(parsed.aad, [0x22; 7]);
    assert_eq!(parsed.tag_bits, 96);

    let mut invalid_parameters = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: 0,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 129,
    };
    let invalid_mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM as CK_MECHANISM_TYPE,
        pParameter: (&mut invalid_parameters as *mut CK_GCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    assert_eq!(
        CK_RV::from(crate::parse_gcm_parameters(&invalid_mechanism).unwrap_err()),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    let missing = CK_MECHANISM {
        mechanism: CKM_AES_GCM as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    assert_eq!(
        CK_RV::from(crate::parse_gcm_parameters(&missing).unwrap_err()),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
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

#[test]
fn yubihsm_aes_gmac_matches_nist_vector() {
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
    let key = insert_yubihsm_aes_test_object(SLOT_ID, crate::yubihsm::tests::NIST_GMAC_AES_KEY_ID);
    let mut iv = test_hex("cafebabefacedbaddecaf888");
    let mut parameters = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: (iv.len() * 8) as CK_ULONG,
        pAAD: std::ptr::null_mut(),
        ulAADLen: 0,
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GMAC as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_GCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    // NIST AES-GCM examples, AES-128 example #3: no plaintext, A is GMAC input.
    let mut data = test_hex(concat!(
        "3ad77bb40d7a3660a89ecaf32466ef97",
        "f5d3d58503b9699de785895a96fdbaaf",
        "43b1cd7f598ece23881b00e3ed030688",
        "7b0c785e27e8ad3f8223207104725dd4"
    ));
    let expected = test_hex("5f91d77123ef5eb9997913849b8dc1e9");
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignUpdate(session, data.as_mut_ptr(), 17),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_SignUpdate(
            session,
            data[17..].as_mut_ptr(),
            (data.len() - 17) as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    let mut tag = [0; 16];
    let mut tag_length = tag.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_SignFinal(session, tag.as_mut_ptr(), &mut tag_length),
        CKR_OK as CK_RV
    );
    assert_eq!(tag.as_slice(), expected);

    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            tag.as_mut_ptr(),
            tag.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    tag[0] ^= 1;
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            tag.as_mut_ptr(),
            tag.len() as CK_ULONG,
        ),
        CKR_SIGNATURE_INVALID as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
fn yubihsm_aes_gcm_round_trip_uses_hardware_ecb() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    const KEY_ID: u16 = 0x1235;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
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
    let key = insert_yubihsm_aes_test_object(SLOT_ID, KEY_ID);

    let mut iv = [0; 12];
    let mut aad = *b"authenticated data";
    let mut parameters = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: (iv.len() * 8) as CK_ULONG,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_GCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    let mut plaintext: Vec<u8> = (0..5003).map(|index| index as u8).collect();
    let mut encrypted_len = 0;
    assert_eq!(
        crate::api::C_EncryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Encrypt(
            session,
            plaintext.as_mut_ptr(),
            plaintext.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut encrypted_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(encrypted_len as usize, plaintext.len() + 16);
    let mut encrypted = vec![0; encrypted_len as usize];
    assert_eq!(
        crate::api::C_Encrypt(
            session,
            plaintext.as_mut_ptr(),
            plaintext.len() as CK_ULONG,
            encrypted.as_mut_ptr(),
            &mut encrypted_len,
        ),
        CKR_OK as CK_RV
    );
    encrypted.truncate(encrypted_len as usize);
    assert_eq!(encrypted.len(), plaintext.len() + 16);

    let mut decrypted_len = 0;
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            encrypted.as_mut_ptr(),
            encrypted.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut decrypted_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(decrypted_len as usize, plaintext.len());
    let mut decrypted = vec![0; decrypted_len as usize];
    assert_eq!(
        crate::api::C_Decrypt(
            session,
            encrypted.as_mut_ptr(),
            encrypted.len() as CK_ULONG,
            decrypted.as_mut_ptr(),
            &mut decrypted_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(&decrypted[..decrypted_len as usize], plaintext);

    *encrypted.last_mut().unwrap() ^= 1;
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
            &mut decrypted_len,
        ),
        CKR_ENCRYPTED_DATA_INVALID as CK_RV
    );
    let commands = commands.borrow();
    let ecb_commands: Vec<&Vec<u8>> = commands
        .iter()
        .filter_map(|(command, data)| {
            (*command == crate::yubihsm::CommandCode::EncryptEcb as u8).then_some(data)
        })
        .collect();
    assert!(ecb_commands.len() > 3);
    assert!(
        ecb_commands
            .iter()
            .all(|data| data.len() <= 2018 && crate::is_multiple_of(data.len() - 2, 16))
    );
    drop(ecb_commands);
    drop(commands);

    assert_eq!(
        crate::api::C_Finalize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
fn yubihsm_multipart_gcm_buffers_until_authenticated_final() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    const KEY_ID: u16 = 0x1235;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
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
    let key = insert_yubihsm_aes_test_object(SLOT_ID, KEY_ID);

    let mut iv = [0x11; 12];
    let mut aad = *b"multipart aad";
    let mut parameters = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: (iv.len() * 8) as CK_ULONG,
        pAAD: aad.as_mut_ptr(),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 128,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM as CK_MECHANISM_TYPE,
        pParameter: (&mut parameters as *mut CK_GCM_PARAMS).cast(),
        ulParameterLen: std::mem::size_of::<CK_GCM_PARAMS>() as CK_ULONG,
    };
    let mut plaintext: Vec<u8> = (0..79).map(|index| index as u8).collect();
    let ecb_command_count = || {
        commands
            .borrow()
            .iter()
            .filter(|(command, _)| *command == crate::YubiHsmCommandCode::EncryptEcb as u8)
            .count()
    };

    assert_eq!(
        crate::api::C_EncryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    let commands_before_updates = ecb_command_count();
    let mut update_len = 123;
    assert_eq!(
        crate::api::C_EncryptUpdate(
            session,
            plaintext.as_mut_ptr(),
            13,
            std::ptr::null_mut(),
            &mut update_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(update_len, 0);
    let mut no_output = [0u8; 1];
    for range in [0..13, 13..47, 47..plaintext.len()] {
        update_len = no_output.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_EncryptUpdate(
                session,
                plaintext[range.clone()].as_mut_ptr(),
                range.len() as CK_ULONG,
                no_output.as_mut_ptr(),
                &mut update_len,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(update_len, 0);
    }
    let mut encrypted_len = 0;
    assert_eq!(
        crate::api::C_EncryptFinal(session, std::ptr::null_mut(), &mut encrypted_len),
        CKR_OK as CK_RV
    );
    assert_eq!(encrypted_len as usize, plaintext.len() + 16);
    assert_eq!(ecb_command_count(), commands_before_updates);

    let mut too_small = [0u8; 1];
    let mut too_small_len = too_small.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptFinal(session, too_small.as_mut_ptr(), &mut too_small_len),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(too_small_len, encrypted_len);
    let commands_after_encryption = ecb_command_count();
    assert!(commands_after_encryption > commands_before_updates);

    let mut encrypted = vec![0; encrypted_len as usize];
    assert_eq!(
        crate::api::C_EncryptFinal(session, encrypted.as_mut_ptr(), &mut encrypted_len),
        CKR_OK as CK_RV
    );
    assert_eq!(ecb_command_count(), commands_after_encryption);
    assert_eq!(
        crate::api::C_EncryptFinal(session, encrypted.as_mut_ptr(), &mut encrypted_len),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_DecryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    let mut plaintext_len = 99;
    assert_eq!(
        crate::api::C_DecryptUpdate(
            session,
            encrypted.as_mut_ptr(),
            17,
            std::ptr::null_mut(),
            &mut plaintext_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(plaintext_len, 0);
    for range in [0..17, 17..encrypted.len()] {
        update_len = no_output.len() as CK_ULONG;
        assert_eq!(
            crate::api::C_DecryptUpdate(
                session,
                encrypted[range.clone()].as_mut_ptr(),
                range.len() as CK_ULONG,
                no_output.as_mut_ptr(),
                &mut update_len,
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(update_len, 0);
    }
    assert_eq!(
        crate::api::C_DecryptFinal(session, std::ptr::null_mut(), &mut plaintext_len),
        CKR_OK as CK_RV
    );
    assert_eq!(plaintext_len as usize, plaintext.len());
    let mut decrypted = vec![0; plaintext_len as usize];
    assert_eq!(
        crate::api::C_DecryptFinal(session, decrypted.as_mut_ptr(), &mut plaintext_len),
        CKR_OK as CK_RV
    );
    assert_eq!(&decrypted[..plaintext_len as usize], plaintext);

    *encrypted.last_mut().unwrap() ^= 1;
    assert_eq!(
        crate::api::C_DecryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    update_len = no_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptUpdate(
            session,
            encrypted.as_mut_ptr(),
            encrypted.len() as CK_ULONG,
            no_output.as_mut_ptr(),
            &mut update_len,
        ),
        CKR_OK as CK_RV
    );
    plaintext_len = decrypted.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_DecryptFinal(session, decrypted.as_mut_ptr(), &mut plaintext_len),
        CKR_ENCRYPTED_DATA_INVALID as CK_RV
    );
    assert_eq!(
        crate::api::C_DecryptFinal(session, decrypted.as_mut_ptr(), &mut plaintext_len),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_EncryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    update_len = no_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptUpdate(
            session,
            plaintext.as_mut_ptr(),
            plaintext.len() as CK_ULONG,
            no_output.as_mut_ptr(),
            &mut update_len,
        ),
        CKR_OK as CK_RV
    );
    encrypted_len = encrypted.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_Encrypt(
            session,
            std::ptr::null_mut(),
            0,
            encrypted.as_mut_ptr(),
            &mut encrypted_len,
        ),
        CKR_OPERATION_ACTIVE as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptFinal(session, encrypted.as_mut_ptr(), &mut encrypted_len),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_EncryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptInit(session, std::ptr::null_mut(), 0),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptFinal(session, encrypted.as_mut_ptr(), &mut encrypted_len),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptInit(session, std::ptr::null_mut(), 0),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_EncryptInit(session, &mut mechanism, key),
        CKR_OK as CK_RV
    );
    update_len = no_output.len() as CK_ULONG;
    assert_eq!(
        crate::api::C_EncryptUpdate(
            session,
            std::ptr::null_mut(),
            1,
            no_output.as_mut_ptr(),
            &mut update_len,
        ),
        CKR_ARGUMENTS_BAD as CK_RV
    );
    assert_eq!(
        crate::api::C_EncryptFinal(session, encrypted.as_mut_ptr(), &mut encrypted_len),
        CKR_OPERATION_NOT_INITIALIZED as CK_RV
    );

    assert_eq!(
        crate::api::C_Finalize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
}

#[test]
fn yubihsm_x25519_objects_use_montgomery_key_type() {
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[
            0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
        ])
        .unwrap(),
        crate::YUBIHSM_ALGO_X25519
    );
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[0x06, 0x03, 0x2b, 0x65, 0x6e]).unwrap(),
        crate::YUBIHSM_ALGO_X25519
    );
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[0x06, 0x03, 0x2b, 0x65, 0x70]).unwrap(),
        crate::YUBIHSM_ALGO_ED25519
    );
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[0x06, 0x03, 0x2b, 0x65, 0x6f]).unwrap(),
        crate::YUBIHSM_ALGO_X448
    );
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[0x06, 0x03, 0x2b, 0x65, 0x71]).unwrap(),
        crate::YUBIHSM_ALGO_ED448
    );
    assert_eq!(
        crate::yubihsm_ec_algorithm(&[0x13, 0x07, 0x65, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39])
            .unwrap(),
        crate::YUBIHSM_ALGO_ED25519
    );
    let label = "x25519".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x05, 0x07, 0x0b, 0x17]),
        id: 0x1234,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_X25519,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_X25519,
        key: vec![0x5a; 32],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);

    assert_eq!(objects.len(), 2);
    for object in &objects {
        assert_eq!(object.key_type, CKK_EC_MONTGOMERY as CK_KEY_TYPE);
        assert_eq!(
            object.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
            Some(vec![
                0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
            ])
        );
        assert_eq!(
            object.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
            Some(crate::ulong_attribute(
                CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE
            ))
        );
    }
    let public = objects
        .iter()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        public.attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE),
        Some([0x04, 0x20].into_iter().chain([0x5a; 32]).collect())
    );
    assert!(!public.encrypt);
    assert!(!public.decrypt);
    assert!(!public.sign);
    assert!(!public.verify);
    assert!(!public.derive);
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert!(!private.encrypt);
    assert!(!private.decrypt);
    assert!(!private.sign);
    assert!(!private.verify);
    assert!(private.derive);
}

#[test]
fn yubihsm_x25519_derive_returns_readable_session_object() {
    yubihsm_montgomery_two_way_derive(
        7,
        8,
        &[
            0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
        ],
        32,
        Some((
            crate::yubihsm::tests::RFC7748_ALICE_PUBLIC_KEY.as_slice(),
            crate::yubihsm::tests::RFC7748_BOB_PUBLIC_KEY.as_slice(),
            crate::yubihsm::tests::RFC7748_SHARED_SECRET.as_slice(),
        )),
        false,
    );
}

#[test]
fn yubihsm_x448_objects_use_montgomery_key_type() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x05, 0x07, 0x0b, 0x17]),
        id: 0x1244,
        length: 56,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_X448,
        sequence: 1,
        origin: 1,
        label: "x448".to_owned(),
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_X448,
        key: vec![0x5a; 56],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
    assert_eq!(objects.len(), 2);
    for object in &objects {
        assert_eq!(object.key_type, CKK_EC_MONTGOMERY as CK_KEY_TYPE);
        assert_eq!(
            object.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
            Some(vec![0x06, 0x03, 0x2b, 0x65, 0x6f])
        );
    }
    let public = objects
        .iter()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        public.attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE),
        Some([0x04, 0x38].into_iter().chain([0x5a; 56]).collect())
    );
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert!(private.derive);
    assert!(!private.sign);
}

#[test]
fn yubihsm_x25519_prefixed_derive_is_atomic_and_matches_x963() {
    yubihsm_montgomery_two_way_derive(
        7,
        8,
        &[
            0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
        ],
        32,
        Some((
            crate::yubihsm::tests::RFC7748_ALICE_PUBLIC_KEY.as_slice(),
            crate::yubihsm::tests::RFC7748_BOB_PUBLIC_KEY.as_slice(),
            crate::yubihsm::tests::RFC7748_SHARED_SECRET.as_slice(),
        )),
        true,
    );
}

#[test]
fn yubihsm_asymmetric_authentication_uses_pkcs11_protected_derivation() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SOURCE_SLOT_ID: CK_SLOT_ID = 99;
    let (source_slot, source_commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SOURCE_SLOT_ID, source_slot);
    let mut source_session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SOURCE_SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
            None,
            &mut source_session,
        ),
        CKR_OK as CK_RV
    );
    let mut pin = *b"0001password";
    assert_eq!(
        crate::api::C_Login(
            source_session,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let mut ec_parameters: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let mut key_id = 40_u16.to_be_bytes();
    let mut key_label = *b"virtual client";
    let mut token = CK_TRUE as CK_BBOOL;
    let mut derive = CK_TRUE as CK_BBOOL;
    let mut allowed = [crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE];
    let mut public_template = [
        CK_ATTRIBUTE {
            type_: CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE,
            pValue: ec_parameters.as_mut_ptr().cast(),
            ulValueLen: ec_parameters.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: key_id.as_mut_ptr().cast(),
            ulValueLen: key_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: key_label.as_mut_ptr().cast(),
            ulValueLen: key_label.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
    ];
    let mut private_template = [
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: key_id.as_mut_ptr().cast(),
            ulValueLen: key_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_LABEL as CK_ATTRIBUTE_TYPE,
            pValue: key_label.as_mut_ptr().cast(),
            ulValueLen: key_label.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_DERIVE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut derive as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE,
            pValue: allowed.as_mut_ptr().cast(),
            ulValueLen: std::mem::size_of_val(&allowed) as CK_ULONG,
        },
    ];
    let mut generate = CK_MECHANISM {
        mechanism: CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut source_public = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    let mut source_private = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKeyPair(
            source_session,
            &mut generate,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            private_template.as_mut_ptr(),
            private_template.len() as CK_ULONG,
            &mut source_public,
            &mut source_private,
        ),
        CKR_OK as CK_RV
    );

    let mut source_point_attribute = CK_ATTRIBUTE {
        type_: CKA_EC_POINT as CK_ATTRIBUTE_TYPE,
        pValue: ::std::ptr::null_mut(),
        ulValueLen: 0,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(
            source_session,
            source_public,
            &mut source_point_attribute,
            1,
        ),
        CKR_OK as CK_RV
    );
    let mut source_point = vec![0; source_point_attribute.ulValueLen as usize];
    source_point_attribute.pValue = source_point.as_mut_ptr().cast();
    assert_eq!(
        crate::api::C_GetAttributeValue(
            source_session,
            source_public,
            &mut source_point_attribute,
            1,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(&source_point[..3], &[0x04, 0x41, 0x04]);

    const TARGET_AUTHKEY_ID: u16 = 40;
    let target = std::rc::Rc::new(crate::yubihsm::tests::ProtocolPeer::new());
    target
        .provision_asymmetric_authentication_public_key(TARGET_AUTHKEY_ID, &source_point[2..])
        .unwrap();

    let source_context = test_slot_context(SOURCE_SLOT_ID);
    let mut target_projection = source_context
        .lock()
        .unwrap()
        .resolve_object(source_public)
        .unwrap()
        .unwrap()
        .clone();
    target_projection.slot_id = Some(100);
    target_projection.id = TARGET_AUTHKEY_ID.to_be_bytes().to_vec();
    let auth_slots = std::sync::Arc::new(crate::auth_slots::AuthSlots::default());
    auth_slots.register(&source_context).unwrap();
    let mut target_slot = crate::YubiHsmSlot::with_auth_slots_and_public_discovery(
        target.clone(),
        (2, 4, 1),
        vec![crate::YUBIHSM_ALGO_X25519],
        auth_slots,
        crate::configured_yubihsm_public_discovery_credential(Some("0001password".into())).unwrap(),
    );
    target_slot.recreate_sessions = true;
    crate::Slot::login_user(
        &mut target_slot,
        100,
        b"pkcs11:",
        Some(b""),
        &crate::pinentry::Pinentry::unconfigured(),
        &[target_projection],
    )
    .unwrap();
    let selected = crate::Slot::authenticated_credential_description(&target_slot).unwrap();
    let selected = crate::pkcs11_uri::ClientAuthUri::parse(selected.as_bytes()).unwrap();
    assert_eq!(selected.object.as_deref(), Some(key_label.as_slice()));
    assert_eq!(selected.class, Some(CKO_PRIVATE_KEY as CK_OBJECT_CLASS));
    assert_eq!(selected.authkey_id, Some(TARGET_AUTHKEY_ID));
    assert_eq!(
        crate::send_yubihsm_secure_command(
            target.as_ref(),
            target_slot.session.as_ref(),
            &crate::YubiHsmCommand::get_pseudo_random(16),
        )
        .unwrap()
        .len(),
        16
    );
    target.expire_next_session();
    assert_eq!(
        crate::send_yubihsm_secure_command(
            target.as_ref(),
            target_slot.session.as_ref(),
            &crate::YubiHsmCommand::get_pseudo_random(16),
        )
        .unwrap()
        .len(),
        16
    );
    let source_commands = source_commands.borrow();
    assert_eq!(
        source_commands
            .iter()
            .filter(|(command, _)| { *command == crate::yubihsm::CommandCode::DeriveEcdhKdf as u8 })
            .count(),
        2
    );
    assert!(
        !source_commands
            .iter()
            .any(|(command, _)| { *command == crate::yubihsm::CommandCode::DeriveEcdh as u8 })
    );
    drop(source_commands);
    crate::Slot::logout(&mut target_slot).unwrap();
    assert!(
        source_context
            .lock()
            .unwrap()
            .memory_objects
            .values()
            .all(|object| object.token)
    );

    finalize_for_test();
}

#[test]
fn yubihsm_ed25519_objects_use_edwards_key_type() {
    let label = "ed25519".to_owned();
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x08]),
        id: 0x1236,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_ED25519,
        sequence: 1,
        origin: 1,
        label,
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_ED25519,
        key: vec![0x5a; 32],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
    assert_eq!(objects.len(), 2);
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(private.key_type, CKK_EC_EDWARDS as CK_KEY_TYPE);
    assert!(private.sign);
    assert!(!private.verify);
    assert!(!private.derive);
    assert_eq!(
        private.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
        Some(vec![0x06, 0x03, 0x2b, 0x65, 0x70])
    );
    assert_eq!(
        private.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
        Some(crate::ulong_attribute(
            CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE
        ))
    );
    let public = objects
        .iter()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert!(public.verify);
    assert_eq!(
        public.attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE),
        Some([0x04, 0x20].into_iter().chain([0x5a; 32]).collect())
    );
}

#[test]
fn yubihsm_ed448_objects_use_edwards_key_type() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: crate::yubihsm_capabilities(&[0x08]),
        id: 0x1248,
        length: 57,
        domains: 1,
        object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
        algorithm: crate::YUBIHSM_ALGO_ED448,
        sequence: 1,
        origin: 1,
        label: "ed448".to_owned(),
        delegated_capabilities: [0; 8],
    };
    let public_key = crate::yubihsm::PublicKey {
        algorithm: crate::YUBIHSM_ALGO_ED448,
        key: vec![0x5a; 57],
    };
    let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
    assert_eq!(objects.len(), 2);
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(private.key_type, CKK_EC_EDWARDS as CK_KEY_TYPE);
    assert!(private.sign);
    assert!(!private.derive);
    assert_eq!(
        private.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
        Some(vec![0x06, 0x03, 0x2b, 0x65, 0x71])
    );
    let public = objects
        .iter()
        .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert!(public.verify);
    assert_eq!(
        public.attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE),
        Some([0x04, 0x39].into_iter().chain([0x5a; 57]).collect())
    );
}

#[test]
fn yubihsm_ed448_generation_signing_and_verification_cross_the_provider_path() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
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

    let mut ec_params = [0x06u8, 0x03, 0x2b, 0x65, 0x71];
    let mut key_id = [0, 13];
    let mut token = CK_TRUE as CK_BBOOL;
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut verify = CK_TRUE as CK_BBOOL;
    let mut public_template = [
        CK_ATTRIBUTE {
            type_: CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE,
            pValue: ec_params.as_mut_ptr().cast(),
            ulValueLen: ec_params.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: key_id.as_mut_ptr().cast(),
            ulValueLen: key_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_VERIFY as CK_ATTRIBUTE_TYPE,
            pValue: (&mut verify as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
    ];
    let mut private_template = [
        CK_ATTRIBUTE {
            type_: CKA_ID as CK_ATTRIBUTE_TYPE,
            pValue: key_id.as_mut_ptr().cast(),
            ulValueLen: key_id.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SIGN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut sign as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
    ];
    let mut generate = CK_MECHANISM {
        mechanism: CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut public_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    let mut private_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_GenerateKeyPair(
            session,
            &mut generate,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            private_template.as_mut_ptr(),
            private_template.len() as CK_ULONG,
            &mut public_key,
            &mut private_key,
        ),
        CKR_OK as CK_RV
    );

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_EDDSA as CK_MECHANISM_TYPE,
        pParameter: ::std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut message = b"virtual YubiHSM Ed448 provider test".to_vec();
    assert_eq!(
        crate::api::C_SignInit(session, &mut mechanism, private_key),
        CKR_OK as CK_RV
    );
    let mut signature_length = 0;
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            &mut signature_length,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(signature_length, 114);
    let mut signature = vec![0; signature_length as usize];
    assert_eq!(
        crate::api::C_Sign(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_length,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(session, &mut mechanism, public_key),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            session,
            message.as_mut_ptr(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature_length,
        ),
        CKR_OK as CK_RV
    );
    assert!(
        commands
            .borrow()
            .iter()
            .any(|(command, _)| { *command == crate::yubihsm::CommandCode::SignEddsa as u8 })
    );
    finalize_for_test();
}

#[test]
fn yubihsm_native_identity_depends_on_device_incarnation() {
    let info = crate::yubihsm::ObjectInfo {
        capabilities: [0; 8],
        id: 0x1234,
        length: 32,
        domains: 1,
        object_type: crate::YUBIHSM_AUTHENTICATION_KEY,
        algorithm: crate::YUBIHSM_ALGO_AES128_YUBICO_AUTHENTICATION,
        sequence: 7,
        origin: 1,
        label: "authentication".to_owned(),
        delegated_capabilities: [0; 8],
    };
    let first = crate::yubihsm_token_objects_with_metadata(99, info.clone(), None, None).unwrap();
    let mut replacement = info;
    replacement.sequence += 1;
    let replaced = crate::yubihsm_token_objects_with_metadata(99, replacement, None, None).unwrap();
    assert_ne!(first[0].unique_id, replaced[0].unique_id);
}

#[test]
fn piv_native_identity_changes_with_object_contents() {
    assert_ne!(
        crate::native_object_fingerprint(b"first").unwrap(),
        crate::native_object_fingerprint(b"second").unwrap()
    );
}

#[test]
fn yubihsm_x25519_random_keys_derive_both_directions() {
    yubihsm_montgomery_two_way_derive(
        9,
        10,
        &[
            0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
        ],
        32,
        None,
        false,
    );
}

#[test]
fn yubihsm_x448_random_keys_execute_raw_and_protected_derivation() {
    for protected in [false, true] {
        yubihsm_montgomery_two_way_derive(
            11,
            12,
            &[0x06, 0x03, 0x2b, 0x65, 0x6f],
            56,
            None,
            protected,
        );
    }
}

fn yubihsm_montgomery_two_way_derive(
    first_id: u8,
    second_id: u8,
    curve_parameters: &[u8],
    field_length: usize,
    expected_vectors: Option<(&[u8], &[u8], &[u8])>,
    protected: bool,
) {
    let (expected_first_public, expected_second_public, expected_shared) = expected_vectors
        .map(|(first, second, shared)| (Some(first), Some(second), Some(shared)))
        .unwrap_or((None, None, None));
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(::std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);

    let mut session = CK_INVALID_HANDLE as CK_SESSION_HANDLE;
    assert_eq!(
        crate::api::C_OpenSession(
            SLOT_ID,
            (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
            ::std::ptr::null_mut(),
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

    let generate_montgomery = |id: u8| {
        let mut ec_params = curve_parameters.to_vec();
        let mut key_id = [0, id];
        let mut token = CK_TRUE as CK_BBOOL;
        let mut derive = CK_TRUE as CK_BBOOL;
        let mut public_template = [
            CK_ATTRIBUTE {
                type_: CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE,
                pValue: ec_params.as_mut_ptr().cast(),
                ulValueLen: ec_params.len() as CK_ULONG,
            },
            CK_ATTRIBUTE {
                type_: CKA_ID as CK_ATTRIBUTE_TYPE,
                pValue: key_id.as_mut_ptr().cast(),
                ulValueLen: key_id.len() as CK_ULONG,
            },
            CK_ATTRIBUTE {
                type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
                pValue: (&mut token as *mut CK_BBOOL).cast(),
                ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
            },
        ];
        let mut allowed_mechanisms = [crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE];
        let mut private_template = vec![
            CK_ATTRIBUTE {
                type_: CKA_ID as CK_ATTRIBUTE_TYPE,
                pValue: key_id.as_mut_ptr().cast(),
                ulValueLen: key_id.len() as CK_ULONG,
            },
            CK_ATTRIBUTE {
                type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
                pValue: (&mut token as *mut CK_BBOOL).cast(),
                ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
            },
            CK_ATTRIBUTE {
                type_: CKA_DERIVE as CK_ATTRIBUTE_TYPE,
                pValue: (&mut derive as *mut CK_BBOOL).cast(),
                ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
            },
        ];
        if protected {
            private_template.push(CK_ATTRIBUTE {
                type_: CKA_ALLOWED_MECHANISMS as CK_ATTRIBUTE_TYPE,
                pValue: allowed_mechanisms.as_mut_ptr().cast(),
                ulValueLen: std::mem::size_of_val(&allowed_mechanisms) as CK_ULONG,
            });
        }
        let mut public_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        let mut private_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            pParameter: ::std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let rv = crate::api::C_GenerateKeyPair(
            session,
            &mut mechanism,
            public_template.as_mut_ptr(),
            public_template.len() as CK_ULONG,
            private_template.as_mut_ptr(),
            private_template.len() as CK_ULONG,
            &mut public_key,
            &mut private_key,
        );
        assert_eq!(rv, CKR_OK as CK_RV);
        (public_key, private_key)
    };
    let _ = generate_montgomery(first_id);
    let _ = generate_montgomery(second_id);

    let find_key = |id: u8, class: CK_OBJECT_CLASS| {
        let mut key_id = [0, id];
        let mut class_value = class;
        let mut template = [
            CK_ATTRIBUTE {
                type_: CKA_ID as CK_ATTRIBUTE_TYPE,
                pValue: key_id.as_mut_ptr().cast(),
                ulValueLen: key_id.len() as CK_ULONG,
            },
            CK_ATTRIBUTE {
                type_: CKA_CLASS as CK_ATTRIBUTE_TYPE,
                pValue: (&mut class_value as *mut CK_OBJECT_CLASS).cast(),
                ulValueLen: std::mem::size_of::<CK_OBJECT_CLASS>() as CK_ULONG,
            },
        ];
        assert_eq!(
            crate::api::C_FindObjectsInit(
                session,
                template.as_mut_ptr(),
                template.len() as CK_ULONG,
            ),
            CKR_OK as CK_RV
        );
        let mut object = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        let mut count = 0;
        assert_eq!(
            crate::api::C_FindObjects(session, &mut object, 1, &mut count),
            CKR_OK as CK_RV
        );
        assert_eq!(count, 1);
        assert_eq!(crate::api::C_FindObjectsFinal(session), CKR_OK as CK_RV);
        object
    };
    let public_key_one = find_key(first_id, CKO_PUBLIC_KEY as CK_OBJECT_CLASS);
    let private_handle = find_key(first_id, CKO_PRIVATE_KEY as CK_OBJECT_CLASS);
    let public_key_two = find_key(second_id, CKO_PUBLIC_KEY as CK_OBJECT_CLASS);
    let other_private_handle = find_key(second_id, CKO_PRIVATE_KEY as CK_OBJECT_CLASS);

    let read_ec_point = |object| {
        let mut point = vec![0u8; field_length + 2];
        let mut attribute = CK_ATTRIBUTE {
            type_: CKA_EC_POINT as CK_ATTRIBUTE_TYPE,
            pValue: point.as_mut_ptr().cast(),
            ulValueLen: point.len() as CK_ULONG,
        };
        assert_eq!(
            crate::api::C_GetAttributeValue(session, object, &mut attribute, 1),
            CKR_OK as CK_RV
        );
        point.truncate(attribute.ulValueLen as usize);
        point
    };
    let mut public_data = read_ec_point(public_key_two);
    if let Some(expected) = expected_second_public {
        assert_eq!(&public_data[2..], expected);
    }
    let mut prefix = [0x11; 32];
    let mut shared_data = [0x3c, 0x88, 0x10];
    let mut parameters = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL as CK_EC_KDF_TYPE,
        pSharedData: ::std::ptr::null_mut(),
        ulSharedDataLen: 0,
        pPublicData: public_data.as_mut_ptr(),
        ulPublicDataLen: public_data.len() as CK_ULONG,
    };
    let mut protected_parameters = crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS {
        kdf: CKD_SHA256_KDF as CK_EC_KDF_TYPE,
        ulSharedDataLen: shared_data.len() as CK_ULONG,
        pSharedData: shared_data.as_mut_ptr(),
        ulPublicDataLen: public_data.len() as CK_ULONG,
        pPublicData: public_data.as_mut_ptr(),
        ulPrefixDataLen: prefix.len() as CK_ULONG,
        pPrefixData: prefix.as_mut_ptr(),
    };
    let mut mechanism = if protected {
        CK_MECHANISM {
            mechanism: crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
            pParameter: (&mut protected_parameters
                as *mut crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS)
                .cast(),
            ulParameterLen: std::mem::size_of::<crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS>()
                as CK_ULONG,
        }
    } else {
        CK_MECHANISM {
            mechanism: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            pParameter: (&mut parameters as *mut CK_ECDH1_DERIVE_PARAMS).cast(),
            ulParameterLen: std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>() as CK_ULONG,
        }
    };
    if protected {
        let mut null_parameters = crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS {
            kdf: CKD_NULL as CK_EC_KDF_TYPE,
            ulSharedDataLen: shared_data.len() as CK_ULONG,
            pSharedData: shared_data.as_mut_ptr(),
            ulPublicDataLen: public_data.len() as CK_ULONG,
            pPublicData: public_data.as_mut_ptr(),
            ulPrefixDataLen: prefix.len() as CK_ULONG,
            pPrefixData: prefix.as_mut_ptr(),
        };
        let mut null_mechanism = CK_MECHANISM {
            mechanism: crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
            pParameter: (&mut null_parameters
                as *mut crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS)
                .cast(),
            ulParameterLen: std::mem::size_of::<crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS>()
                as CK_ULONG,
        };
        let mut invalid = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
        assert_eq!(
            crate::api::C_DeriveKey(
                session,
                &mut null_mechanism,
                private_handle,
                ::std::ptr::null_mut(),
                0,
                &mut invalid,
            ),
            CKR_MECHANISM_PARAM_INVALID as CK_RV
        );

        let mut raw_mechanism = CK_MECHANISM {
            mechanism: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            pParameter: (&mut parameters as *mut CK_ECDH1_DERIVE_PARAMS).cast(),
            ulParameterLen: std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>() as CK_ULONG,
        };
        assert_eq!(
            crate::api::C_DeriveKey(
                session,
                &mut raw_mechanism,
                private_handle,
                ::std::ptr::null_mut(),
                0,
                &mut invalid,
            ),
            CKR_MECHANISM_INVALID as CK_RV
        );
    }
    let mut token_object = CK_TRUE as CK_BBOOL;
    let mut token_template = CK_ATTRIBUTE {
        type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
        pValue: (&mut token_object as *mut CK_BBOOL).cast(),
        ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
    };
    let command_count = commands.borrow().len();
    let mut invalid_derived_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut mechanism,
            private_handle,
            &mut token_template,
            1,
            &mut invalid_derived_key,
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );
    assert_eq!(commands.borrow().len(), command_count);

    let mut derived_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut mechanism,
            private_handle,
            ::std::ptr::null_mut(),
            0,
            &mut derived_key,
        ),
        CKR_OK as CK_RV
    );

    let mut token = CK_TRUE as CK_BBOOL;
    let mut private = CK_TRUE as CK_BBOOL;
    let mut sensitive = CK_TRUE as CK_BBOOL;
    let mut extractable = CK_FALSE as CK_BBOOL;
    let mut encrypt = CK_TRUE as CK_BBOOL;
    let mut decrypt = CK_TRUE as CK_BBOOL;
    let mut sign = CK_TRUE as CK_BBOOL;
    let mut verify = CK_TRUE as CK_BBOOL;
    let mut derive = CK_TRUE as CK_BBOOL;
    let mut value = vec![0u8; field_length];
    let mut attributes = [
        CK_ATTRIBUTE {
            type_: CKA_TOKEN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut token as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_PRIVATE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut private as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SENSITIVE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut sensitive as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_EXTRACTABLE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut extractable as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_ENCRYPT as CK_ATTRIBUTE_TYPE,
            pValue: (&mut encrypt as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_DECRYPT as CK_ATTRIBUTE_TYPE,
            pValue: (&mut decrypt as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_SIGN as CK_ATTRIBUTE_TYPE,
            pValue: (&mut sign as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_VERIFY as CK_ATTRIBUTE_TYPE,
            pValue: (&mut verify as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_DERIVE as CK_ATTRIBUTE_TYPE,
            pValue: (&mut derive as *mut CK_BBOOL).cast(),
            ulValueLen: std::mem::size_of::<CK_BBOOL>() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_VALUE as CK_ATTRIBUTE_TYPE,
            pValue: value.as_mut_ptr().cast(),
            ulValueLen: value.len() as CK_ULONG,
        },
    ];
    assert_eq!(
        crate::api::C_GetAttributeValue(
            session,
            derived_key,
            attributes.as_mut_ptr(),
            attributes.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(token, CK_FALSE as CK_BBOOL);
    assert_eq!(private, CK_FALSE as CK_BBOOL);
    assert_eq!(sensitive, CK_FALSE as CK_BBOOL);
    assert_eq!(extractable, CK_TRUE as CK_BBOOL);
    assert_eq!(encrypt, CK_FALSE as CK_BBOOL);
    assert_eq!(decrypt, CK_FALSE as CK_BBOOL);
    assert_eq!(sign, CK_FALSE as CK_BBOOL);
    assert_eq!(verify, CK_FALSE as CK_BBOOL);
    assert_eq!(derive, CK_FALSE as CK_BBOOL);

    // Hardware ECDH output is an ordinary copyable software key; hashing
    // its value locally must not issue another hardware command.
    let mut copy = 0;
    assert_eq!(
        crate::api::C_CopyObject(session, derived_key, std::ptr::null_mut(), 0, &mut copy),
        CKR_OK as CK_RV
    );
    let command_count = commands.borrow().len();
    let mut digest_mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256 as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut digest = [0; 32];
    let mut digest_length = 32;
    assert_eq!(
        crate::api::C_DigestInit(session, &mut digest_mechanism),
        CKR_OK as CK_RV
    );
    assert_eq!(crate::api::C_DigestKey(session, copy), CKR_OK as CK_RV);
    assert_eq!(
        crate::api::C_DigestFinal(session, digest.as_mut_ptr(), &mut digest_length),
        CKR_OK as CK_RV
    );
    assert_eq!(
        digest.as_slice(),
        crate::hash(crate::MessageDigest::Sha256, &value)
            .unwrap()
            .as_slice()
    );
    assert_eq!(commands.borrow().len(), command_count);

    let mut reverse_public_data = read_ec_point(public_key_one);
    if let Some(expected) = expected_first_public {
        assert_eq!(&reverse_public_data[2..], expected);
    }
    let mut reverse_parameters = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL as CK_EC_KDF_TYPE,
        pSharedData: ::std::ptr::null_mut(),
        ulSharedDataLen: 0,
        pPublicData: reverse_public_data.as_mut_ptr(),
        ulPublicDataLen: reverse_public_data.len() as CK_ULONG,
    };
    let mut reverse_protected_parameters = crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS {
        kdf: CKD_SHA256_KDF as CK_EC_KDF_TYPE,
        ulSharedDataLen: shared_data.len() as CK_ULONG,
        pSharedData: shared_data.as_mut_ptr(),
        ulPublicDataLen: reverse_public_data.len() as CK_ULONG,
        pPublicData: reverse_public_data.as_mut_ptr(),
        ulPrefixDataLen: prefix.len() as CK_ULONG,
        pPrefixData: prefix.as_mut_ptr(),
    };
    let mut reverse_mechanism = if protected {
        CK_MECHANISM {
            mechanism: crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
            pParameter: (&mut reverse_protected_parameters
                as *mut crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS)
                .cast(),
            ulParameterLen: std::mem::size_of::<crate::CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS>()
                as CK_ULONG,
        }
    } else {
        CK_MECHANISM {
            mechanism: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            pParameter: (&mut reverse_parameters as *mut CK_ECDH1_DERIVE_PARAMS).cast(),
            ulParameterLen: std::mem::size_of::<CK_ECDH1_DERIVE_PARAMS>() as CK_ULONG,
        }
    };
    let mut reverse_derived_key = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            &mut reverse_mechanism,
            other_private_handle,
            ::std::ptr::null_mut(),
            0,
            &mut reverse_derived_key,
        ),
        CKR_OK as CK_RV
    );
    let mut reverse_value = vec![0u8; field_length];
    let mut reverse_value_attribute = CK_ATTRIBUTE {
        type_: CKA_VALUE as CK_ATTRIBUTE_TYPE,
        pValue: reverse_value.as_mut_ptr().cast(),
        ulValueLen: reverse_value.len() as CK_ULONG,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(
            session,
            reverse_derived_key,
            &mut reverse_value_attribute,
            1,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(value, reverse_value);
    if let Some(expected) = expected_shared {
        if protected {
            let mut prefixed = prefix.to_vec();
            prefixed.extend_from_slice(expected);
            let expected = software_key_core::digest::x963_kdf(
                software_key_core::digest::HashAlgorithm::Sha256,
                &prefixed,
                &shared_data,
                value.len(),
            )
            .unwrap();
            assert_eq!(value.as_slice(), expected.as_slice());
        } else {
            assert_eq!(&value, expected);
        }
    }
    assert!(commands.borrow().iter().any(|(command, _)| {
        *command
            == if protected {
                crate::yubihsm::CommandCode::DeriveEcdhKdf as u8
            } else {
                crate::yubihsm::CommandCode::DeriveEcdh as u8
            }
    }));

    finalize_for_test();
}

#[test]
fn piv_ec_objects_expose_named_curve_and_der_encoded_point() {
    let object = crate::TokenObject {
        slot_id: Some(TEST_SLOT_ID),
        unique_id: "piv-9c-public".to_owned(),
        class: CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
        key_type: CKK_EC as CK_KEY_TYPE,
        label: "PIV slot 9C".to_owned(),
        id: vec![2],
        token: true,
        private: false,
        encrypt: false,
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
        key_gen_mechanism: Some(CK_UNAVAILABLE_INFORMATION as CK_MECHANISM_TYPE),
        allowed_mechanisms: None,
        wrap_with_trusted: false,
        policy_templates: crate::KeyPolicyTemplates::default(),
        creator_session: None,
        public_key: None,
        rp_id: None,
        material: crate::KeyMaterial::Public(crate::PublicKeyMaterial::Ec {
            parameters: crate::piv_ec_parameters(crate::piv::Algorithm::EccP256)
                .expect("P-256 parameters")
                .to_vec(),
            public_key: vec![0x11; 64],
        }),
    };
    assert_eq!(
        object.attribute_value(CKA_EC_PARAMS as CK_ATTRIBUTE_TYPE),
        Some(vec![
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
        ])
    );
    let point = object
        .attribute_value(CKA_EC_POINT as CK_ATTRIBUTE_TYPE)
        .unwrap();
    assert_eq!(point[0], 0x04);
    assert_eq!(point[1], 65);
    assert_eq!(point[2], 0x04);
    assert_eq!(point.len(), 67);
}

#[test]
fn piv_edwards_and_montgomery_parameters_match_ykcs11() {
    assert_eq!(
        crate::piv_ec_parameters(crate::piv::Algorithm::Ed25519),
        Some(
            [
                0x13, 0x0c, 0x65, 0x64, 0x77, 0x61, 0x72, 0x64, 0x73, 0x32, 0x35, 0x35, 0x31, 0x39,
            ]
            .as_slice()
        )
    );
    assert_eq!(
        crate::piv_ec_parameters(crate::piv::Algorithm::X25519),
        Some(
            [
                0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39
            ]
            .as_slice()
        )
    );
    assert_eq!(
        crate::piv_effective_pin_policy(crate::piv::Slot::CardAuthentication, 0),
        1
    );
    assert_eq!(
        crate::piv_effective_pin_policy(crate::piv::Slot::Signature, 0),
        3
    );
    for slot in crate::piv::Slot::all() {
        assert!(!crate::piv_policy_requires_login(*slot, 1));
        assert!(crate::piv_policy_requires_login(*slot, 2));
    }
}

#[test]
fn piv_management_authentication_failure_clears_the_selected_applet_guard() {
    #[derive(Debug)]
    struct SecurityStatusConnector {
        login: std::cell::Cell<crate::CcidLoginState>,
    }

    impl crate::Connector for SecurityStatusConnector {
        fn as_debug(&self) -> &dyn std::fmt::Debug {
            self
        }

        fn manufacturer(&self) -> &str {
            "Test"
        }

        fn product(&self) -> &str {
            "PIV security-status connector"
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
            256
        }

        fn ccid_login_state(&self) -> Option<crate::CcidLoginState> {
            Some(self.login.get())
        }

        fn set_ccid_login_state(&self, state: crate::CcidLoginState) -> Result<(), crate::Error> {
            self.login.set(state);
            Ok(())
        }

        fn transmit<'a>(
            &self,
            _send_buffer: &[u8],
            receive_buffer: &'a mut [u8],
            _timeout: std::time::Duration,
        ) -> Result<&'a [u8], crate::Error> {
            receive_buffer[..2].copy_from_slice(&[0x69, 0x82]);
            Ok(&receive_buffer[..2])
        }
    }

    let connector = std::rc::Rc::new(SecurityStatusConnector {
        login: std::cell::Cell::new(crate::CcidLoginState::Public),
    });
    let mut piv = crate::PivSlot {
        connector: connector.clone(),
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: crate::piv::PIV_AID.to_vec(),
        slot_description: None,
        version: crate::piv::Version {
            major: 5,
            minor: 7,
            patch: 0,
        },
        serial: String::from("TEST0001"),
        keys: Vec::new(),
        certificates: Vec::new(),
        data_objects: Vec::new(),
    };

    crate::Slot::set_login_role(&piv, Some(crate::LoginRole::So)).unwrap();
    assert_eq!(connector.login.get(), crate::CcidLoginState::So);
    assert!(crate::Slot::login_is_active(&piv));

    let error = crate::Slot::piv_generate_key_pair(
        &mut piv,
        crate::piv::Slot::Retired1,
        crate::piv::Algorithm::EccP256,
        2,
        1,
    )
    .unwrap_err();
    assert_eq!(CK_RV::from(error), CKR_USER_NOT_LOGGED_IN as CK_RV);
    assert_eq!(connector.login.get(), crate::CcidLoginState::Public);
    assert!(!crate::Slot::login_is_active(&piv));
}

#[test]
fn piv_and_openpgp_mechanisms_keep_native_ranges_without_unrelated_software_keys() {
    let connector: std::rc::Rc<dyn crate::Connector> = std::rc::Rc::new(FailingConnector);
    let piv = crate::PivSlot {
        connector: connector.clone(),
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: crate::piv::PIV_AID.to_vec(),
        slot_description: None,
        version: crate::piv::Version {
            major: 5,
            minor: 7,
            patch: 0,
        },
        serial: String::from("TEST0001"),
        keys: Vec::new(),
        certificates: Vec::new(),
        data_objects: Vec::new(),
    };
    let mechanism = |mechanisms: std::borrow::Cow<'_, [crate::MechanismDetails]>,
                     type_: CK_MECHANISM_TYPE| {
        mechanisms
            .iter()
            .copied()
            .find(|mechanism| mechanism.type_ == type_)
            .unwrap()
    };
    let piv_eddsa = mechanism(
        crate::Slot::mechanisms(&piv),
        CKM_EDDSA as CK_MECHANISM_TYPE,
    );
    assert_eq!((piv_eddsa.min_key_size, piv_eddsa.max_key_size), (255, 255));
    let piv_ecdh = mechanism(
        crate::Slot::mechanisms(&piv),
        CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
    );
    assert_eq!((piv_ecdh.min_key_size, piv_ecdh.max_key_size), (255, 384));
    assert_ne!(piv_eddsa.flags & CKF_HW as CK_FLAGS, 0);
    assert!(
        !crate::Slot::mechanisms(&piv)
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_ML_DSA as CK_MECHANISM_TYPE)
    );

    let openpgp = crate::OpenPgpSlot {
        connector,
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: Vec::new(),
        authenticated: std::rc::Rc::new(std::cell::Cell::new(false)),
        version: (0, 0),
        serial: String::from("TEST0001"),
        pin_min: 6,
        pin_max: 127,
        admin_pin_min: 8,
        admin_pin_max: 127,
        kdf: None,
        keys: vec![crate::openpgp::KeyInfo {
            key_ref: crate::openpgp::KeyRef::Decipher,
            algorithm: crate::openpgp::Algorithm::Ecdh(crate::openpgp::Curve::X25519),
            public_key: crate::openpgp::PublicKey::Raw {
                curve: crate::openpgp::Curve::X25519,
                key: vec![0; 32],
            },
            pin_policy: 0,
            touch_policy: 1,
            local: true,
        }],
        certificates: Vec::new(),
        data_objects: Vec::new(),
    };
    let openpgp_eddsa = mechanism(
        crate::Slot::mechanisms(&openpgp),
        CKM_EDDSA as CK_MECHANISM_TYPE,
    );
    assert_eq!(
        (openpgp_eddsa.min_key_size, openpgp_eddsa.max_key_size),
        (255, 255)
    );
    let openpgp_ecdh = mechanism(
        crate::Slot::mechanisms(&openpgp),
        CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
    );
    assert_eq!(
        (openpgp_ecdh.min_key_size, openpgp_ecdh.max_key_size),
        (255, 521)
    );
    assert_ne!(openpgp_ecdh.flags & CKF_HW as CK_FLAGS, 0);
}

#[test]
fn virtual_piv_projects_post_quantum_keys_like_yubihsm() {
    let connector: std::rc::Rc<dyn crate::Connector> = std::rc::Rc::new(GadgetConnector);
    let piv = crate::PivSlot {
        connector,
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: crate::piv::PIV_AID.to_vec(),
        slot_description: None,
        version: crate::piv::Version {
            major: 5,
            minor: 8,
            patch: 0,
        },
        serial: String::from("TEST0001"),
        keys: vec![
            crate::PivKey {
                slot: crate::piv::Slot::Signature,
                algorithm: crate::piv::Algorithm::MlDsa44,
                public_key: crate::PivPublicKey::Raw(vec![0x42; 1312]),
                attestation: std::rc::Rc::new(std::cell::RefCell::new(
                    crate::LazyCache::Unattempted,
                )),
                pin_policy: 1,
                touch_policy: 1,
                origin: crate::piv::ORIGIN_GENERATED,
            },
            crate::PivKey {
                slot: crate::piv::Slot::KeyManagement,
                algorithm: crate::piv::Algorithm::MlKem768,
                public_key: crate::PivPublicKey::Raw(vec![0x42; 1184]),
                attestation: std::rc::Rc::new(std::cell::RefCell::new(
                    crate::LazyCache::Unattempted,
                )),
                pin_policy: 1,
                touch_policy: 1,
                origin: crate::piv::ORIGIN_GENERATED,
            },
            crate::PivKey {
                slot: crate::piv::Slot::Authentication,
                algorithm: crate::piv::Algorithm::HybridMlKem768P256,
                public_key: crate::PivPublicKey::Raw(vec![0x42; 1249]),
                attestation: std::rc::Rc::new(std::cell::RefCell::new(
                    crate::LazyCache::Unattempted,
                )),
                pin_policy: 1,
                touch_policy: 1,
                origin: crate::piv::ORIGIN_GENERATED,
            },
        ],
        certificates: Vec::new(),
        data_objects: Vec::new(),
    };
    let mechanisms = crate::Slot::backend_mechanisms(&piv);
    assert!(
        mechanisms
            .iter()
            .any(|m| m.type_ == CKM_ML_DSA as CK_MECHANISM_TYPE
                && m.flags & (CKF_SIGN | CKF_HW) as CK_FLAGS == (CKF_SIGN | CKF_HW) as CK_FLAGS)
    );
    assert!(
        mechanisms
            .iter()
            .any(|m| m.type_ == CKM_ML_KEM as CK_MECHANISM_TYPE
                && m.flags & (CKF_DECAPSULATE | CKF_HW) as CK_FLAGS
                    == (CKF_DECAPSULATE | CKF_HW) as CK_FLAGS)
    );
    assert!(mechanisms.iter().any(|m| {
        m.type_ == crate::CKM_PKCS11RS_MLKEM768_P256
            && m.flags & (CKF_ENCAPSULATE | CKF_DECAPSULATE | CKF_HW) as CK_FLAGS
                == (CKF_ENCAPSULATE | CKF_DECAPSULATE | CKF_HW) as CK_FLAGS
            && (m.min_key_size, m.max_key_size) == (1249, 1249)
    }));
    let objects = crate::Slot::token_objects(&piv, 7).unwrap();
    let dsa = objects
        .iter()
        .find(|object| {
            object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && object.key_type == CKK_ML_DSA as CK_KEY_TYPE
        })
        .unwrap();
    let kem = objects
        .iter()
        .find(|object| {
            object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && object.key_type == CKK_ML_KEM as CK_KEY_TYPE
        })
        .unwrap();
    let hybrid = objects
        .iter()
        .find(|object| {
            object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS
                && object.key_type == crate::CKK_PKCS11RS_MLKEM768_P256
        })
        .unwrap();
    assert!(dsa.sign && !dsa.decapsulate);
    assert!(kem.decapsulate && !kem.sign);
    assert!(hybrid.decapsulate && !hybrid.sign);
    assert_eq!(
        dsa.attribute_value(CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE),
        Some((1 as CK_ULONG).to_ne_bytes().to_vec())
    );
    assert_eq!(
        kem.attribute_value(CKA_PARAMETER_SET as CK_ATTRIBUTE_TYPE),
        Some((2 as CK_ULONG).to_ne_bytes().to_vec())
    );
    let kem_public = objects
        .iter()
        .find(|object| {
            object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                && object.key_type == CKK_ML_KEM as CK_KEY_TYPE
        })
        .unwrap();
    assert!(kem_public.encapsulate && !kem_public.decapsulate);
    let hybrid_public = objects
        .iter()
        .find(|object| {
            object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS
                && object.key_type == crate::CKK_PKCS11RS_MLKEM768_P256
        })
        .unwrap();
    assert!(hybrid_public.encapsulate && !hybrid_public.decapsulate);
    assert_eq!(
        hybrid_public.attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE),
        Some(vec![0x42; 1249])
    );
}

#[test]
fn piv_general_data_objects_expose_pkcs11_data_attributes() {
    let connector: std::rc::Rc<dyn crate::Connector> = std::rc::Rc::new(FailingConnector);
    let piv = crate::PivSlot {
        connector,
        device: std::sync::Arc::new(crate::device::DeviceContext::test()),
        application_aid: crate::piv::PIV_AID.to_vec(),
        slot_description: None,
        version: crate::piv::Version {
            major: 5,
            minor: 7,
            patch: 0,
        },
        serial: String::from("TEST0001"),
        keys: Vec::new(),
        certificates: Vec::new(),
        data_objects: vec![
            crate::PivDataObject {
                object_id: 0x5f_c102,
                value: vec![1, 2, 3],
            },
            crate::PivDataObject {
                object_id: 0x5f_ff10,
                value: vec![4, 5, 6],
            },
        ],
    };
    let objects = crate::Slot::token_objects(&piv, 7).unwrap();
    let object = objects
        .iter()
        .find(|object| object.class == CKO_DATA as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        object.attribute_value(CKA_APPLICATION as CK_ATTRIBUTE_TYPE),
        Some(b"PIV".to_vec())
    );
    assert_eq!(
        object.attribute_value(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE),
        Some(vec![
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x07, 0x02, 0x30, 0x00
        ])
    );
    assert_eq!(object.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE), None);
    assert_eq!(
        object.attribute_value(crate::CKA_PKCS11RS_PIV_OBJECT_TAG),
        Some(vec![0x5f, 0xc1, 0x02])
    );
    assert_eq!(
        object.attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE),
        Some(vec![1, 2, 3])
    );
    assert_eq!(
        object.attribute_value(CKA_DESTROYABLE as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );

    let vendor = objects
        .iter()
        .find(|object| {
            matches!(
                object.material,
                crate::KeyMaterial::PivData {
                    object_id: 0x5f_ff10,
                    ..
                }
            )
        })
        .unwrap();
    assert_eq!(vendor.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE), None);
    assert_eq!(
        vendor.attribute_value(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE),
        None
    );
    assert_eq!(
        vendor.attribute_value(crate::CKA_PKCS11RS_PIV_OBJECT_TAG),
        Some(vec![0x5f, 0xff, 0x10])
    );
}

#[cfg(feature = "abi-tests")]
#[test]
fn piv_key_related_objects_expose_class_appropriate_identifiers() {
    let slot = crate::abi_test_piv_slot().unwrap();
    let objects = crate::Slot::token_objects(&slot, 7).unwrap();
    let related = objects
        .iter()
        .filter(|object| object.token && object.id == [2])
        .collect::<Vec<_>>();
    assert_eq!(related.len(), 4);
    for class in [CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_CERTIFICATE, CKO_DATA] {
        assert_eq!(
            related
                .iter()
                .filter(|object| object.class == class as CK_OBJECT_CLASS)
                .count(),
            1
        );
    }
    for class in [CKO_PUBLIC_KEY, CKO_PRIVATE_KEY, CKO_CERTIFICATE] {
        let object = related
            .iter()
            .find(|object| object.class == class as CK_OBJECT_CLASS)
            .unwrap();
        assert_eq!(
            object.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE),
            Some(vec![2])
        );
    }

    let certificate = related
        .iter()
        .find(|object| object.class == CKO_CERTIFICATE as CK_OBJECT_CLASS)
        .unwrap();
    let certificate_value = certificate
        .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
        .unwrap();
    assert_eq!(certificate_value.first(), Some(&0x30));

    let data = related
        .iter()
        .find(|object| object.class == CKO_DATA as CK_OBJECT_CLASS)
        .unwrap();
    let raw_value = data
        .attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE)
        .unwrap();
    assert_eq!(data.attribute_value(CKA_ID as CK_ATTRIBUTE_TYPE), None);
    assert_eq!(raw_value.first(), Some(&0x70));
    assert_ne!(raw_value, certificate_value);
    assert_eq!(
        data.attribute_value(CKA_OBJECT_ID as CK_ATTRIBUTE_TYPE),
        Some(vec![
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x07, 0x02, 0x01, 0x00,
        ])
    );
    assert_eq!(
        crate::piv::decode_certificate_object(&raw_value).unwrap(),
        certificate_value
    );
}

#[cfg(feature = "abi-tests")]
#[test]
fn piv_key_metadata_controls_provenance_policy_and_firmware_mechanisms() {
    let mut slot = crate::abi_test_piv_slot().unwrap();
    let objects = crate::Slot::token_objects(&slot, 7).unwrap();
    let private = objects
        .iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        private.attribute_value(CKA_PRIVATE as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );
    assert_eq!(
        private.attribute_value(CKA_LOCAL as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_TRUE as CK_BBOOL])
    );
    assert_eq!(
        private.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
        Some(
            (CKM_RSA_PKCS_KEY_PAIR_GEN as CK_ULONG)
                .to_ne_bytes()
                .to_vec()
        )
    );
    assert_eq!(
        private.attribute_value(crate::CKA_YUBICO_PIN_POLICY),
        Some((2 as CK_ULONG).to_ne_bytes().to_vec())
    );
    assert_eq!(
        private.attribute_value(crate::CKA_YUBICO_TOUCH_POLICY),
        Some((1 as CK_ULONG).to_ne_bytes().to_vec())
    );

    slot.keys[0].origin = crate::piv::ORIGIN_IMPORTED;
    let imported = crate::Slot::token_objects(&slot, 7)
        .unwrap()
        .into_iter()
        .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
        .unwrap();
    assert_eq!(
        imported.attribute_value(CKA_LOCAL as CK_ATTRIBUTE_TYPE),
        Some(vec![CK_FALSE as CK_BBOOL])
    );
    assert_eq!(
        imported.attribute_value(CKA_KEY_GEN_MECHANISM as CK_ATTRIBUTE_TYPE),
        Some(
            (CK_UNAVAILABLE_INFORMATION as CK_ULONG)
                .to_ne_bytes()
                .to_vec()
        )
    );

    slot.version = crate::piv::Version {
        major: 5,
        minor: 6,
        patch: 0,
    };
    let mechanisms = crate::Slot::backend_mechanisms(&slot);
    assert!(
        !mechanisms
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_EDDSA as CK_MECHANISM_TYPE)
    );
    let rsa_generation = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(
        (rsa_generation.min_key_size, rsa_generation.max_key_size),
        (1024, 2048)
    );
    // Composition does not introduce an algorithm absent from this firmware or
    // widen a native key-size range.
    let combined = crate::Slot::mechanisms(&slot);
    assert!(
        !combined
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_EDDSA as CK_MECHANISM_TYPE)
    );
    let combined_rsa = combined
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(combined_rsa.type_, rsa_generation.type_);
    assert_eq!(combined_rsa.min_key_size, rsa_generation.min_key_size);
    assert_eq!(combined_rsa.max_key_size, rsa_generation.max_key_size);
    assert_eq!(combined_rsa.flags, rsa_generation.flags);
}

#[test]
fn piv_ecdsa_signatures_are_converted_to_fixed_width_values() {
    let der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
    let signature = crate::piv_ecdsa_signature(&der, 32).unwrap();
    assert_eq!(signature.len(), 64);
    assert_eq!(&signature[31..32], &[1]);
    assert_eq!(&signature[63..64], &[2]);
}

#[test]
fn yubihsm_mechanisms_follow_enabled_device_algorithms() {
    let mechanisms = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_AES128,
        crate::YUBIHSM_ALGO_HMAC_SHA1,
        crate::YUBIHSM_ALGO_HMAC_SHA512,
        crate::YUBIHSM_ALGO_ED25519,
        crate::YUBIHSM_ALGO_ED448,
        crate::YUBIHSM_ALGO_X25519,
        crate::YUBIHSM_ALGO_X448,
        crate::YUBIHSM_ALGO_AES_ECB,
    ]);
    let mechanism = |type_| {
        mechanisms
            .iter()
            .find(|mechanism| mechanism.type_ == type_)
            .copied()
    };
    let rsa_pkcs = mechanism(CKM_RSA_PKCS as CK_MECHANISM_TYPE).unwrap();
    assert_eq!(
        rsa_pkcs.flags & (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS,
        (CKF_WRAP | CKF_UNWRAP) as CK_FLAGS
    );
    let aes = mechanism(CKM_AES_ECB as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((aes.min_key_size, aes.max_key_size), (16, 16));
    let gcm = mechanism(CKM_AES_GCM as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((gcm.min_key_size, gcm.max_key_size), (16, 16));
    assert_eq!(
        gcm.flags & (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS,
        (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
    );
    let gmac = mechanism(CKM_AES_GMAC as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((gmac.min_key_size, gmac.max_key_size), (16, 16));
    assert_eq!(
        gmac.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );
    assert!(mechanism(CKM_AES_CCM as CK_MECHANISM_TYPE).is_none());
    for cmac in [
        CKM_AES_CMAC as CK_MECHANISM_TYPE,
        CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE,
    ] {
        let cmac = mechanism(cmac).unwrap();
        assert_eq!((cmac.min_key_size, cmac.max_key_size), (16, 32));
        assert_eq!(
            cmac.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
            (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
        );
    }
    let hmac = mechanism(CKM_SHA_1_HMAC as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((hmac.min_key_size, hmac.max_key_size), (1, 512));
    assert_eq!(
        hmac.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );
    let hmac = mechanism(CKM_SHA512_HMAC as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((hmac.min_key_size, hmac.max_key_size), (1, 1024));
    assert_eq!(
        hmac.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );
    let generated = mechanism(CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((generated.min_key_size, generated.max_key_size), (20, 64));
    let montgomery = mechanism(CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE).unwrap();
    assert_eq!(
        (montgomery.min_key_size, montgomery.max_key_size),
        (255, 448)
    );
    assert_ne!(montgomery.flags & CKF_EC_CURVENAME as CK_FLAGS, 0);
    let ecdh = mechanism(CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((ecdh.min_key_size, ecdh.max_key_size), (255, 448));
    let edwards = mechanism(CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((edwards.min_key_size, edwards.max_key_size), (255, 448));
    assert_eq!(edwards.flags, montgomery.flags);
    let eddsa = mechanism(CKM_EDDSA as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((eddsa.min_key_size, eddsa.max_key_size), (255, 448));
    assert!(mechanism(CKM_AES_CBC as CK_MECHANISM_TYPE).is_none());
    assert!(mechanism(CKM_AES_CBC_PAD as CK_MECHANISM_TYPE).is_none());
    let kwp = mechanism(CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE).unwrap();
    assert_eq!((kwp.min_key_size, kwp.max_key_size), (16, 16));
    assert_eq!(kwp.flags, (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS);
    assert!(mechanism(CKM_ECDSA as CK_MECHANISM_TYPE).is_none());
    assert!(mechanism(crate::CKM_YUBICO_AES_CCM_WRAP).is_none());
    assert!(mechanism(crate::CKM_YUBICO_RSA_WRAP).is_none());
    assert!(mechanism(CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE).is_none());

    let rsa_sign = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA256,
    ]);
    let rsa_sign = rsa_sign
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_RSA_PKCS as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(
        rsa_sign.flags & (CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );

    let rsa_decrypt = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_PKCS1_DECRYPT,
    ]);
    let rsa_decrypt = rsa_decrypt
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_RSA_PKCS as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(
        rsa_decrypt.flags & (CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
    );

    let wrapping = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA256,
        crate::YUBIHSM_ALGO_AES_KWP,
        crate::YUBIHSM_ALGO_AES128_CCM_WRAP,
        crate::YUBIHSM_ALGO_AES256_CCM_WRAP,
    ]);
    for mechanism_type in [
        crate::CKM_YUBICO_RSA_WRAP,
        CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE,
    ] {
        let details = wrapping
            .iter()
            .find(|mechanism| mechanism.type_ == mechanism_type)
            .unwrap();
        assert_eq!((details.min_key_size, details.max_key_size), (2048, 2048));
        assert_eq!(details.flags, (CKF_HW | CKF_WRAP | CKF_UNWRAP) as CK_FLAGS);
    }
    let ccm = wrapping
        .iter()
        .find(|mechanism| mechanism.type_ == crate::CKM_YUBICO_AES_CCM_WRAP)
        .unwrap();
    assert_eq!((ccm.min_key_size, ccm.max_key_size), (16, 32));
    assert_eq!(
        ccm.flags,
        (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP) as CK_FLAGS
    );
    assert!(
        !wrapping
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE)
    );

    let aes_block_modes = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_AES128,
        crate::YUBIHSM_ALGO_AES_ECB,
        crate::YUBIHSM_ALGO_AES_CBC,
    ]);
    let cbc_pad = aes_block_modes
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_AES_CBC_PAD as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((cbc_pad.min_key_size, cbc_pad.max_key_size), (16, 16));
    assert_eq!(
        cbc_pad.flags,
        (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
    );
    let ctr = aes_block_modes
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_AES_CTR as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((ctr.min_key_size, ctr.max_key_size), (16, 16));
    assert_eq!(ctr.flags, (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS);
    let ccm = aes_block_modes
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_AES_CCM as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((ccm.min_key_size, ccm.max_key_size), (16, 16));
    assert_eq!(ccm.flags, (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS);
    let kwp = aes_block_modes
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((kwp.min_key_size, kwp.max_key_size), (16, 16));
    assert_eq!(kwp.flags, (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS);
    let key_wrap = aes_block_modes
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_AES_KEY_WRAP as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((key_wrap.min_key_size, key_wrap.max_key_size), (16, 16));
    assert_eq!(
        key_wrap.flags,
        (CKF_HW | CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
    );

    let incomplete_rsa_wrap = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA256,
    ]);
    assert!(!incomplete_rsa_wrap.iter().any(|mechanism| matches!(
        mechanism.type_,
        x if x == crate::CKM_YUBICO_RSA_WRAP
            || x == CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE
    )));

    let public_operations = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA256,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA256,
        crate::YUBIHSM_ALGO_EC_P256,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA256,
    ]);
    let flags = |type_| {
        public_operations
            .iter()
            .find(|mechanism| mechanism.type_ == type_)
            .unwrap()
            .flags
    };
    assert_ne!(
        flags(CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE) & CKF_VERIFY as CK_FLAGS,
        0
    );
    assert_ne!(
        flags(CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE) & CKF_ENCRYPT as CK_FLAGS,
        0
    );
    assert_ne!(
        flags(CKM_ECDSA as CK_MECHANISM_TYPE) & CKF_VERIFY as CK_FLAGS,
        0
    );

    let software_assisted = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA1,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA256,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA384,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA512,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA1,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA256,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA384,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA512,
        crate::YUBIHSM_ALGO_EC_P256,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA1,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA256,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA384,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA512,
    ]);
    for mechanism_type in [
        CKM_SHA1_RSA_PKCS,
        CKM_SHA256_RSA_PKCS,
        CKM_SHA384_RSA_PKCS,
        CKM_SHA512_RSA_PKCS,
        CKM_SHA1_RSA_PKCS_PSS,
        CKM_SHA256_RSA_PKCS_PSS,
        CKM_SHA384_RSA_PKCS_PSS,
        CKM_SHA512_RSA_PKCS_PSS,
        CKM_ECDSA_SHA1,
        CKM_ECDSA_SHA256,
        CKM_ECDSA_SHA384,
        CKM_ECDSA_SHA512,
    ] {
        let mechanism = software_assisted
            .iter()
            .find(|mechanism| mechanism.type_ == mechanism_type as CK_MECHANISM_TYPE)
            .unwrap();
        assert_eq!(
            mechanism.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
            (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
        );
    }
    for unsupported in [
        CKM_SHA224_RSA_PKCS_PSS,
        CKM_SHA3_256_RSA_PKCS_PSS,
        CKM_ECDSA_SHA224,
        CKM_ECDSA_SHA3_256,
    ] {
        assert!(
            !software_assisted
                .iter()
                .any(|mechanism| mechanism.type_ == unsupported as CK_MECHANISM_TYPE)
        );
    }

    let without_ecb =
        crate::yubihsm_mechanisms(&[crate::YUBIHSM_ALGO_AES128, crate::YUBIHSM_ALGO_AES_CBC]);
    assert!(
        without_ecb
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_AES_CBC as CK_MECHANISM_TYPE)
    );
    assert!(
        !without_ecb
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_AES_GCM as CK_MECHANISM_TYPE)
    );
    assert!(!without_ecb.iter().any(|mechanism| matches!(
        mechanism.type_,
        x if x == CKM_AES_CMAC as CK_MECHANISM_TYPE
            || x == CKM_AES_CMAC_GENERAL as CK_MECHANISM_TYPE
    )));

    let without_x25519 = crate::yubihsm_mechanisms(&[crate::YUBIHSM_ALGO_EC_P256]);
    assert!(!without_x25519
        .iter()
        .any(|mechanism| mechanism.type_ == CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE));
    assert!(
        !without_x25519
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE)
    );
    assert!(
        !without_x25519
            .iter()
            .any(|mechanism| mechanism.type_ == CKM_EDDSA as CK_MECHANISM_TYPE)
    );
}

#[test]
fn yubihsm_post_quantum_mechanisms_follow_advertised_key_algorithms() {
    let mechanisms = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_ML_DSA_44,
        crate::YUBIHSM_ALGO_ML_DSA_87,
        crate::YUBIHSM_ALGO_ML_KEM_768,
        crate::YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256,
        crate::YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519,
        crate::YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384,
    ]);
    let mechanism = |type_| {
        mechanisms
            .iter()
            .find(|mechanism| mechanism.type_ == type_)
            .copied()
            .unwrap()
    };
    let dsa = mechanism(CKM_ML_DSA as CK_MECHANISM_TYPE);
    assert_eq!((dsa.min_key_size, dsa.max_key_size), (1_312, 2_592));
    assert_eq!(
        dsa.flags & (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );
    let dsa_generation = mechanism(CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE);
    assert_eq!(
        dsa_generation.flags,
        (CKF_HW | CKF_GENERATE_KEY_PAIR) as CK_FLAGS
    );
    let kem = mechanism(CKM_ML_KEM as CK_MECHANISM_TYPE);
    assert_eq!((kem.min_key_size, kem.max_key_size), (1_184, 1_184));
    assert_eq!(
        kem.flags & (CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
        (CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS
    );
    assert_ne!(dsa.flags & CKF_HW as CK_FLAGS, 0);
    assert_ne!(kem.flags & CKF_HW as CK_FLAGS, 0);
    for (type_, key_size) in [
        (crate::CKM_PKCS11RS_MLKEM768_P256, 1_249),
        (crate::CKM_PKCS11RS_MLKEM768_X25519, 1_216),
        (crate::CKM_PKCS11RS_MLKEM1024_P384, 1_665),
    ] {
        let hybrid = mechanism(type_);
        assert_eq!(
            (hybrid.min_key_size, hybrid.max_key_size),
            (key_size, key_size)
        );
        assert_eq!(
            hybrid.flags & (CKF_HW | CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
            (CKF_HW | CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS
        );
    }
}

#[test]
fn yubihsm_post_quantum_objects_preserve_capabilities_and_public_material() {
    for (algorithm, key_type, public_length, capabilities, private_use, public_use) in [
        (
            crate::YUBIHSM_ALGO_ML_DSA_65,
            CKK_ML_DSA as CK_KEY_TYPE,
            1_952,
            crate::yubihsm_capabilities(&[0x3a]),
            CKA_SIGN,
            CKA_VERIFY,
        ),
        (
            crate::YUBIHSM_ALGO_ML_KEM_512,
            CKK_ML_KEM as CK_KEY_TYPE,
            800,
            crate::yubihsm_capabilities(&[0x3b, 0x3c]),
            CKA_DECAPSULATE,
            CKA_ENCAPSULATE,
        ),
        (
            crate::YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256,
            crate::CKK_PKCS11RS_MLKEM768_P256,
            1_249,
            crate::yubihsm_capabilities(&[0x3d, 0x3e]),
            CKA_DECAPSULATE,
            CKA_ENCAPSULATE,
        ),
        (
            crate::YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519,
            crate::CKK_PKCS11RS_MLKEM768_X25519,
            1_216,
            crate::yubihsm_capabilities(&[0x3d, 0x3e]),
            CKA_DECAPSULATE,
            CKA_ENCAPSULATE,
        ),
        (
            crate::YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384,
            crate::CKK_PKCS11RS_MLKEM1024_P384,
            1_665,
            crate::yubihsm_capabilities(&[0x3d, 0x3e]),
            CKA_DECAPSULATE,
            CKA_ENCAPSULATE,
        ),
    ] {
        let info = crate::yubihsm::ObjectInfo {
            capabilities,
            id: 0x1250 + u16::from(algorithm),
            length: if key_type == CKK_ML_KEM as CK_KEY_TYPE {
                64
            } else {
                32
            },
            domains: 1,
            object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
            algorithm,
            sequence: 1,
            origin: 1,
            label: "post-quantum".to_owned(),
            delegated_capabilities: [0; 8],
        };
        let public_key = crate::yubihsm::PublicKey {
            algorithm,
            key: vec![0x5a; public_length],
        };
        let objects = yubihsm_objects_with_persisted_public(99, info, public_key);
        let private = objects
            .iter()
            .find(|object| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
            .unwrap();
        let public = objects
            .iter()
            .find(|object| object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
            .unwrap();
        assert_eq!(private.key_type, key_type);
        assert_eq!(public.key_type, key_type);
        assert_eq!(
            private.attribute_value(private_use as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(true))
        );
        assert_eq!(
            public.attribute_value(public_use as CK_ATTRIBUTE_TYPE),
            Some(crate::bool_attribute(true))
        );
        assert_eq!(
            public.attribute_value(CKA_VALUE as CK_ATTRIBUTE_TYPE),
            Some(vec![0x5a; public_length])
        );
    }
}

#[test]
fn yubihsm_mechanisms_cover_the_yubico_2_8_pkcs11_baseline() {
    // Compatibility baseline from yubihsm-shell 2.8.0
    // pkcs11/util_pkcs11.c:get_mechanism_list(). Standalone digest
    // mechanisms are intentionally excluded from this raw backend list;
    // Slot::mechanisms adds the provider-wide software digests.
    let mechanisms = crate::yubihsm_mechanisms(&[
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA1,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA256,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA384,
        crate::YUBIHSM_ALGO_RSA_PKCS1_SHA512,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA1,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA256,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA384,
        crate::YUBIHSM_ALGO_RSA_PSS_SHA512,
        crate::YUBIHSM_ALGO_RSA_2048,
        crate::YUBIHSM_ALGO_RSA_3072,
        crate::YUBIHSM_ALGO_RSA_4096,
        crate::YUBIHSM_ALGO_RSA_PKCS1_DECRYPT,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA1,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA256,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA384,
        crate::YUBIHSM_ALGO_RSA_OAEP_SHA512,
        crate::YUBIHSM_ALGO_EC_P224,
        crate::YUBIHSM_ALGO_EC_P256,
        crate::YUBIHSM_ALGO_EC_P384,
        crate::YUBIHSM_ALGO_EC_P521,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA1,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA256,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA384,
        crate::YUBIHSM_ALGO_EC_ECDSA_SHA512,
        crate::YUBIHSM_ALGO_EC_ECDH,
        crate::YUBIHSM_ALGO_ED25519,
        crate::YUBIHSM_ALGO_HMAC_SHA1,
        crate::YUBIHSM_ALGO_HMAC_SHA256,
        crate::YUBIHSM_ALGO_HMAC_SHA384,
        crate::YUBIHSM_ALGO_HMAC_SHA512,
        crate::YUBIHSM_ALGO_AES128_CCM_WRAP,
        crate::YUBIHSM_ALGO_AES192_CCM_WRAP,
        crate::YUBIHSM_ALGO_AES256_CCM_WRAP,
        crate::YUBIHSM_ALGO_AES128,
        crate::YUBIHSM_ALGO_AES192,
        crate::YUBIHSM_ALGO_AES256,
        crate::YUBIHSM_ALGO_AES_ECB,
        crate::YUBIHSM_ALGO_AES_CBC,
        crate::YUBIHSM_ALGO_AES_KWP,
    ]);
    let advertised = mechanisms
        .iter()
        .map(|mechanism| mechanism.type_)
        .collect::<std::collections::HashSet<_>>();
    let baseline = [
        CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA1_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA384_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA512_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA1_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA256_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA384_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA512_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS_OAEP as CK_MECHANISM_TYPE,
        CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        CKM_ECDSA as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA1 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA384 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA512 as CK_MECHANISM_TYPE,
        CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
        CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        CKM_EDDSA as CK_MECHANISM_TYPE,
        CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        CKM_SHA_1_HMAC as CK_MECHANISM_TYPE,
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
        CKM_SHA384_HMAC as CK_MECHANISM_TYPE,
        CKM_SHA512_HMAC as CK_MECHANISM_TYPE,
        CKM_AES_KEY_GEN as CK_MECHANISM_TYPE,
        CKM_AES_ECB as CK_MECHANISM_TYPE,
        CKM_AES_CBC as CK_MECHANISM_TYPE,
        CKM_AES_CBC_PAD as CK_MECHANISM_TYPE,
        CKM_AES_KEY_WRAP_KWP as CK_MECHANISM_TYPE,
        crate::CKM_YUBICO_AES_CCM_WRAP,
        crate::CKM_YUBICO_RSA_WRAP,
        CKM_RSA_AES_KEY_WRAP as CK_MECHANISM_TYPE,
    ];
    for expected in baseline {
        assert!(
            advertised.contains(&expected),
            "missing Yubico 2.8 mechanism {:?}",
            crate::mechanism_name(expected)
        );
    }
    for software_only in [CKM_SHA_1, CKM_SHA256, CKM_SHA384, CKM_SHA512] {
        assert!(!advertised.contains(&(software_only as CK_MECHANISM_TYPE)));
    }
}

#[derive(Debug)]
struct TestSlot {
    present: std::cell::Cell<bool>,
    remove_on_refresh: bool,
    login_active: Option<std::rc::Rc<std::cell::Cell<bool>>>,
    stores_software_token_keys: bool,
    kind: crate::SlotKind,
    software_scope: crate::SoftwareMechanismScope,
    software_allowlist: Option<Vec<CK_MECHANISM_TYPE>>,
    mechanisms: Vec<crate::MechanismDetails>,
    token_objects: Vec<crate::TokenObject>,
    session_objects: Vec<crate::TokenObject>,
}

#[derive(Debug)]
struct TestSession {
    slot_id: CK_SLOT_ID,
    flags: CK_FLAGS,
}

#[derive(Debug, Default)]
struct ConcurrentOperationState {
    active: std::sync::atomic::AtomicUsize,
    active_by_slot: [std::sync::atomic::AtomicUsize; 2],
    max_active: std::sync::atomic::AtomicUsize,
    operations_by_slot: [std::sync::atomic::AtomicUsize; 2],
    same_slot_overlap: std::sync::atomic::AtomicBool,
    rendezvous_claimed: std::sync::atomic::AtomicBool,
    changed: std::sync::Condvar,
    wait: std::sync::Mutex<()>,
}

impl ConcurrentOperationState {
    fn overlap(&self, slot_index: usize) {
        let slot_active =
            self.active_by_slot[slot_index].fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if slot_active > 1 {
            self.same_slot_overlap
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        self.operations_by_slot[slot_index].fetch_add(1, std::sync::atomic::Ordering::SeqCst);

        let active = self
            .active
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        self.max_active
            .fetch_max(active, std::sync::atomic::Ordering::SeqCst);
        self.changed.notify_all();

        if active < 2
            && !self
                .rendezvous_claimed
                .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let guard = self.wait.lock().unwrap();
            let _ = self
                .changed
                .wait_timeout_while(guard, std::time::Duration::from_millis(100), |_| {
                    self.max_active.load(std::sync::atomic::Ordering::SeqCst) < 2
                })
                .unwrap();
        }
        self.active
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        self.active_by_slot[slot_index].fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct ConcurrentSlot {
    state: std::sync::Arc<ConcurrentOperationState>,
    slot_index: usize,
    kind: crate::SlotKind,
    device: Option<std::sync::Arc<crate::device::DeviceContext>>,
}

#[derive(Debug)]
struct ConcurrentSession {
    slot_id: CK_SLOT_ID,
    flags: CK_FLAGS,
    state: std::sync::Arc<ConcurrentOperationState>,
    slot_index: usize,
}

#[derive(Debug)]
struct PivSigningTestSession {
    slot_id: CK_SLOT_ID,
    captured: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
}

#[derive(Debug)]
struct CompositeHardwareSigningSession {
    slot_id: CK_SLOT_ID,
    rsa: rsa::PrivateKey,
    ec: p256::ecdsa::SigningKey,
}

#[derive(Debug)]
struct FailingConnector;

#[derive(Debug)]
struct GadgetConnector;

impl crate::Connector for GadgetConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn manufacturer(&self) -> &str {
        "Yubico"
    }
    fn product(&self) -> &str {
        "YubiKey Gadget CCID"
    }
    fn supports_piv_pqc(&self) -> bool {
        true
    }
    fn major(&self) -> u8 {
        5
    }
    fn minor(&self) -> u8 {
        8
    }
    fn is_present(&self) -> bool {
        true
    }
    fn buffer_size(&self) -> usize {
        4096
    }
    fn transmit<'a>(
        &self,
        _send: &[u8],
        _receive: &'a mut [u8],
        _timeout: std::time::Duration,
    ) -> Result<&'a [u8], crate::error::Error> {
        Err(CKR_DEVICE_ERROR.into())
    }
}

impl crate::Connector for FailingConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn manufacturer(&self) -> &str {
        "Test"
    }

    fn product(&self) -> &str {
        "Failing connector"
    }

    fn major(&self) -> u8 {
        1
    }

    fn minor(&self) -> u8 {
        0
    }

    fn is_present(&self) -> bool {
        false
    }

    fn buffer_size(&self) -> usize {
        16
    }

    fn transmit<'a>(
        &self,
        _send_buffer: &[u8],
        _receive_buffer: &'a mut [u8],
        _timeout: std::time::Duration,
    ) -> Result<&'a [u8], crate::error::Error> {
        Err(CKR_DEVICE_ERROR.into())
    }
}

#[derive(Debug)]
struct SelectableConnector {
    present: std::sync::atomic::AtomicBool,
    select_ok: std::sync::atomic::AtomicBool,
    serial: &'static str,
}

#[derive(Debug)]
struct RecordingConnector {
    commands: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl crate::Connector for RecordingConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn manufacturer(&self) -> &str {
        "Test"
    }

    fn product(&self) -> &str {
        "Recording connector"
    }

    fn major(&self) -> u8 {
        1
    }

    fn minor(&self) -> u8 {
        0
    }

    fn is_present(&self) -> bool {
        true
    }

    fn buffer_size(&self) -> usize {
        256
    }

    fn transmit<'a>(
        &self,
        send_buffer: &[u8],
        receive_buffer: &'a mut [u8],
        _timeout: std::time::Duration,
    ) -> Result<&'a [u8], crate::error::Error> {
        self.commands.lock().unwrap().push(send_buffer.to_vec());
        receive_buffer[..2].copy_from_slice(&[0x90, 0x00]);
        Ok(&receive_buffer[..2])
    }
}

impl crate::Connector for SelectableConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn manufacturer(&self) -> &str {
        "Test"
    }

    fn product(&self) -> &str {
        "Selectable connector"
    }

    fn name(&self) -> String {
        format!("Selectable connector {}", self.serial)
    }

    fn major(&self) -> u8 {
        1
    }

    fn minor(&self) -> u8 {
        0
    }

    fn firmware_version(&self) -> Option<(u8, u8, u8)> {
        Some((5, 7, 0))
    }

    fn is_present(&self) -> bool {
        self.present.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn buffer_size(&self) -> usize {
        16
    }

    fn transmit<'a>(
        &self,
        send_buffer: &[u8],
        receive_buffer: &'a mut [u8],
        _timeout: std::time::Duration,
    ) -> Result<&'a [u8], crate::error::Error> {
        if !self.present.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(CKR_DEVICE_ERROR.into());
        }
        if send_buffer.get(1) == Some(&0xa4)
            && !self.select_ok.load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(CKR_DEVICE_ERROR.into());
        }
        receive_buffer[..2].copy_from_slice(&[0x90, 0x00]);
        Ok(&receive_buffer[..2])
    }
}

#[derive(Debug)]
struct CountingConnector {
    transmissions: std::rc::Rc<std::cell::Cell<usize>>,
}

impl crate::Connector for CountingConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn manufacturer(&self) -> &str {
        "Test"
    }

    fn product(&self) -> &str {
        "Counting connector"
    }

    fn major(&self) -> u8 {
        1
    }

    fn minor(&self) -> u8 {
        0
    }

    fn is_present(&self) -> bool {
        true
    }

    fn buffer_size(&self) -> usize {
        16
    }

    fn transmit<'a>(
        &self,
        _send_buffer: &[u8],
        _receive_buffer: &'a mut [u8],
        _timeout: std::time::Duration,
    ) -> Result<&'a [u8], crate::error::Error> {
        self.transmissions.set(self.transmissions.get() + 1);
        Err(CKR_DEVICE_ERROR.into())
    }
}

unsafe extern "C" fn test_create_mutex(_mutex: CK_VOID_PTR_PTR) -> CK_RV {
    CKR_OK as CK_RV
}

unsafe extern "C" fn test_destroy_mutex(_mutex: CK_VOID_PTR) -> CK_RV {
    CKR_OK as CK_RV
}

unsafe extern "C" fn test_lock_mutex(_mutex: CK_VOID_PTR) -> CK_RV {
    CKR_OK as CK_RV
}

unsafe extern "C" fn test_unlock_mutex(_mutex: CK_VOID_PTR) -> CK_RV {
    CKR_OK as CK_RV
}

impl crate::BackendSession for TestSession {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn slotID(&self) -> CK_SLOT_ID {
        self.slot_id
    }

    fn flags(&self) -> CK_FLAGS {
        self.flags
    }

    fn get_session_info(&self) -> Result<(), crate::error::Error> {
        Ok(())
    }
}

impl crate::BackendSession for ConcurrentSession {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn slotID(&self) -> CK_SLOT_ID {
        self.slot_id
    }

    fn flags(&self) -> CK_FLAGS {
        self.flags
    }

    fn get_session_info(&self) -> Result<(), crate::error::Error> {
        Ok(())
    }

    fn generate_random(&self, output: &mut [u8]) -> Result<(), crate::error::Error> {
        self.state.overlap(self.slot_index);
        output.fill(self.slot_id as u8);
        Ok(())
    }
}

impl crate::Slot for ConcurrentSlot {
    fn shared_storage_namespace(&self) -> Option<&'static str> {
        (self.kind == crate::SlotKind::Fido2).then_some("fido2")
    }
    fn refresh_objects_after_discovery(&self) -> bool {
        self.kind == crate::SlotKind::YubiHsm
    }

    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn device_context(&self) -> Option<std::sync::Arc<crate::device::DeviceContext>> {
        self.device.clone()
    }
    fn device_operation_kind(&self) -> crate::device::DeviceOperationKind {
        match self.kind {
            crate::SlotKind::Fido2 => crate::device::DeviceOperationKind::Hid,
            _ => crate::device::DeviceOperationKind::Ccid,
        }
    }
    fn kind(&self) -> crate::SlotKind {
        self.kind
    }
    fn physical_device_key(&self) -> Option<crate::device::PhysicalDeviceKey> {
        (self.kind == crate::SlotKind::Fido2).then(|| {
            crate::device::PhysicalDeviceKey::YubicoSerial(format!("CONCURRENT{}", self.slot_index))
        })
    }

    fn name(&self) -> String {
        match self.kind {
            crate::SlotKind::Synthetic => String::from("Concurrent synthetic token"),
            crate::SlotKind::Software => String::from("Concurrent software token"),
            crate::SlotKind::Host => String::from("Secure Enclave"),
            crate::SlotKind::YubiHsm => String::from("Concurrent YubiHSM"),
            crate::SlotKind::Fido2 => String::from("Concurrent FIDO2"),
            crate::SlotKind::Ccid(application) => {
                format!("Concurrent {}", crate::ccid_application_label(application))
            }
        }
    }

    fn manufacturer(&self) -> &str {
        "Yubico"
    }

    fn product(&self) -> &str {
        match self.kind {
            crate::SlotKind::Synthetic => "Synthetic token",
            crate::SlotKind::Software => "Software token",
            crate::SlotKind::Host => "Secure Enclave",
            crate::SlotKind::YubiHsm => "YubiHSM",
            crate::SlotKind::Ccid(crate::CcidApplication::Piv) => "PIV",
            crate::SlotKind::Ccid(crate::CcidApplication::Oath) => "OATH",
            crate::SlotKind::Ccid(crate::CcidApplication::OpenPgp) => "OpenPGP",
            crate::SlotKind::Ccid(crate::CcidApplication::HsmAuth) => "YubiHSM Auth",
            crate::SlotKind::Ccid(crate::CcidApplication::IssuerSecurityDomain) => "Issuer SD",
            crate::SlotKind::Ccid(crate::CcidApplication::Fido2) => "FIDO2",
            crate::SlotKind::Fido2 => "FIDO2",
        }
    }

    fn serial(&self) -> &str {
        "CONCURRENT"
    }

    fn major(&self) -> u8 {
        2
    }

    fn minor(&self) -> u8 {
        4
    }

    fn is_present(&self) -> bool {
        true
    }

    fn open_session(
        &mut self,
        slotID: CK_SLOT_ID,
        flags: CK_FLAGS,
    ) -> Box<dyn crate::BackendSession> {
        Box::new(ConcurrentSession {
            slot_id: slotID,
            flags,
            state: self.state.clone(),
            slot_index: self.slot_index,
        })
    }

    fn login(
        &mut self,
        _pin: Option<&[u8]>,
        _pinentry: &crate::pinentry::Pinentry,
    ) -> Result<(), crate::error::Error> {
        Ok(())
    }

    fn logout(&mut self) -> Result<(), crate::error::Error> {
        Ok(())
    }

    fn logout_role(&mut self, _role: crate::LoginRole) -> Result<(), crate::error::Error> {
        self.logout()
    }

    fn set_login_role(&self, _role: Option<crate::LoginRole>) -> Result<(), crate::error::Error> {
        Ok(())
    }

    fn clear_session(&mut self) {}

    fn login_is_active(&self) -> bool {
        true
    }

    fn backend_session_is_active(&self) -> bool {
        false
    }

    fn init_slot(&mut self) -> Result<(), crate::error::Error> {
        Ok(())
    }

    fn get_slot_info(&self, info: &mut CK_SLOT_INFO) -> Result<(), crate::error::Error> {
        self.format_slot_info(info);
        Ok(())
    }

    fn get_token_info(&self, info: &mut CK_TOKEN_INFO) -> Result<(), crate::error::Error> {
        self.format_token_info(info);
        Ok(())
    }
}

impl crate::BackendSession for PivSigningTestSession {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn slotID(&self) -> CK_SLOT_ID {
        self.slot_id
    }

    fn flags(&self) -> CK_FLAGS {
        CKF_SERIAL_SESSION as CK_FLAGS
    }

    fn get_session_info(&self) -> Result<(), crate::error::Error> {
        Ok(())
    }

    fn piv_sign(
        &self,
        slot: crate::piv::Slot,
        algorithm: crate::piv::Algorithm,
        input: &[u8],
        _pin_policy: u8,
        _ml_dsa: Option<&crate::MlDsaSignatureParameters>,
    ) -> Result<Vec<u8>, crate::error::Error> {
        assert_eq!(slot, crate::piv::Slot::Signature);
        assert_eq!(algorithm, crate::piv::Algorithm::Rsa1024);
        *self.captured.borrow_mut() = input.to_vec();
        Ok(vec![0x5a; 128])
    }
}

impl crate::BackendSession for CompositeHardwareSigningSession {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }

    fn slotID(&self) -> CK_SLOT_ID {
        self.slot_id
    }

    fn flags(&self) -> CK_FLAGS {
        CKF_SERIAL_SESSION as CK_FLAGS
    }

    fn get_session_info(&self) -> Result<(), crate::error::Error> {
        Ok(())
    }

    fn piv_sign(
        &self,
        _slot: crate::piv::Slot,
        algorithm: crate::piv::Algorithm,
        input: &[u8],
        _pin_policy: u8,
        _ml_dsa: Option<&crate::MlDsaSignatureParameters>,
    ) -> Result<Vec<u8>, crate::error::Error> {
        match algorithm {
            crate::piv::Algorithm::Rsa2048 => crate::rsa_private_operation(&self.rsa, input),
            crate::piv::Algorithm::EccP256 => {
                let signature: p256::ecdsa::DerSignature =
                    signature::hazmat::PrehashSigner::sign_prehash(&self.ec, input)
                        .map_err(|_| crate::error::Error::from(CKR_DATA_LEN_RANGE))?;
                Ok(signature.as_bytes().to_vec())
            }
            _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        }
    }

    fn openpgp_sign(
        &self,
        key_ref: crate::OpenPgpKeyRef,
        input: &[u8],
        _pin_policy: u8,
    ) -> Result<Vec<u8>, crate::error::Error> {
        match key_ref {
            crate::OpenPgpKeyRef::Signature => crate::rsa_pkcs1_sign(&self.rsa, input),
            crate::OpenPgpKeyRef::Authentication => {
                let signature: p256::ecdsa::DerSignature =
                    signature::hazmat::PrehashSigner::sign_prehash(&self.ec, input)
                        .map_err(|_| crate::error::Error::from(CKR_DATA_LEN_RANGE))?;
                Ok(signature.as_bytes().to_vec())
            }
            _ => Err(CKR_KEY_TYPE_INCONSISTENT.into()),
        }
    }

    fn yubihsm_command(
        &self,
        command: &crate::YubiHsmCommand,
    ) -> Result<Vec<u8>, crate::error::Error> {
        let data = command.data();
        if data.len() < 2 {
            return Err(CKR_DATA_LEN_RANGE.into());
        }
        match command.code() {
            crate::YubiHsmCommandCode::SignPkcs1 => crate::rsa_pkcs1_sign(&self.rsa, &data[2..]),
            crate::YubiHsmCommandCode::SignPss => {
                if data.len() < 5 {
                    return Err(CKR_DATA_LEN_RANGE.into());
                }
                let mgf = data[2];
                let salt_length = u16::from_be_bytes([data[3], data[4]]) as usize;
                let digest = &data[5..];
                let hash_mechanism = match digest.len() {
                    20 => CKM_SHA_1 as CK_MECHANISM_TYPE,
                    32 => CKM_SHA256 as CK_MECHANISM_TYPE,
                    48 => CKM_SHA384 as CK_MECHANISM_TYPE,
                    64 => CKM_SHA512 as CK_MECHANISM_TYPE,
                    _ => return Err(CKR_DATA_LEN_RANGE.into()),
                };
                let encoded = crate::encode_rsa_pss(
                    digest,
                    self.rsa.size(),
                    hash_mechanism,
                    mgf,
                    salt_length,
                )?;
                crate::rsa_private_operation(&self.rsa, &encoded)
            }
            crate::YubiHsmCommandCode::SignEcdsa => {
                let signature: p256::ecdsa::DerSignature =
                    signature::hazmat::PrehashSigner::sign_prehash(&self.ec, &data[2..])
                        .map_err(|_| crate::error::Error::from(CKR_DATA_LEN_RANGE))?;
                Ok(signature.as_bytes().to_vec())
            }
            _ => Err(CKR_FUNCTION_NOT_SUPPORTED.into()),
        }
    }
}

impl crate::Slot for TestSlot {
    fn shared_storage_namespace(&self) -> Option<&'static str> {
        match self.kind {
            crate::SlotKind::Software | crate::SlotKind::YubiHsm => None,
            crate::SlotKind::Fido2 | crate::SlotKind::Ccid(crate::CcidApplication::Fido2) => {
                Some("fido2")
            }
            crate::SlotKind::Ccid(crate::CcidApplication::Piv) => Some("piv"),
            crate::SlotKind::Ccid(crate::CcidApplication::Oath) => Some("oath"),
            crate::SlotKind::Ccid(crate::CcidApplication::OpenPgp) => Some("openpgp"),
            crate::SlotKind::Ccid(crate::CcidApplication::HsmAuth) => Some("yubihsm-auth"),
            crate::SlotKind::Ccid(crate::CcidApplication::IssuerSecurityDomain) => {
                Some("issuer-security-domain")
            }
            crate::SlotKind::Host => Some("platform"),
            crate::SlotKind::Synthetic => Some("synthetic"),
        }
    }
    fn supports_yubihsm_management(&self) -> bool {
        self.kind == crate::SlotKind::YubiHsm
    }
    fn supports_security_domain_management(&self) -> bool {
        self.kind == crate::SlotKind::Ccid(crate::CcidApplication::IssuerSecurityDomain)
    }
    fn token_mutations_require_login(&self) -> bool {
        self.kind == crate::SlotKind::YubiHsm
    }
    fn token_objects_copyable(&self) -> bool {
        self.kind != crate::SlotKind::YubiHsm
    }
    fn refresh_objects_after_discovery(&self) -> bool {
        self.kind == crate::SlotKind::YubiHsm
    }
    fn import_public_wrap_key(
        &mut self,
        state: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: &crate::TokenObject,
    ) -> Result<CK_OBJECT_HANDLE, crate::error::Error> {
        if self.kind != crate::SlotKind::YubiHsm {
            return Err((CKR_TEMPLATE_INCONSISTENT as CK_RV).into());
        }
        let (slot_id, _, _) = state.session_details(self, session)?;
        crate::api::native::import_yubihsm_token_object_in_slot(
            self, state, session, slot_id, object,
        )
    }

    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn kind(&self) -> crate::SlotKind {
        self.kind
    }

    fn create_object(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        template: &[CK_ATTRIBUTE],
    ) -> Result<Option<CK_OBJECT_HANDLE>, crate::error::Error> {
        match self.kind {
            crate::SlotKind::Ccid(crate::CcidApplication::Piv) => {
                crate::api::native::create_piv_object_in_slot(self, ctx, session, template)
            }
            crate::SlotKind::Ccid(crate::CcidApplication::OpenPgp) => {
                crate::api::native::create_openpgp_object_in_slot(self, ctx, session, template)
            }
            crate::SlotKind::Fido2 => {
                crate::api::native::create_preview_sign_object_in_slot(self, ctx, session, template)
            }
            _ => Ok(None),
        }
    }
    fn store_token_key(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: crate::TokenObject,
        id_supplied: bool,
    ) -> Result<CK_OBJECT_HANDLE, crate::error::Error> {
        if self.kind == crate::SlotKind::YubiHsm {
            crate::api::native::store_yubihsm_token_key_in_slot(
                self,
                ctx,
                session,
                object,
                id_supplied,
            )
        } else {
            crate::api::native::store_common_token_key_in_slot(self, ctx, session, object)
        }
    }
    fn store_data(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        object: crate::TokenObject,
        id_supplied: bool,
    ) -> Result<CK_OBJECT_HANDLE, crate::error::Error> {
        if self.kind == crate::SlotKind::YubiHsm {
            crate::api::native::store_yubihsm_data_in_slot(self, ctx, session, object, id_supplied)
        } else {
            crate::api::native::store_common_data_in_slot(self, ctx, session, object)
        }
    }
    fn generate_key(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        template: &[CK_ATTRIBUTE],
    ) -> Result<CK_OBJECT_HANDLE, crate::error::Error> {
        if self.kind == crate::SlotKind::YubiHsm {
            crate::api::native::generate_yubihsm_token_key_in_slot(
                self, ctx, session, mechanism, template,
            )
        } else {
            crate::api::native::generate_software_token_key_in_slot(
                self, ctx, session, mechanism, template,
            )
        }
    }
    fn generate_key_pair(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        public: &[CK_ATTRIBUTE],
        private: &[CK_ATTRIBUTE],
    ) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), crate::error::Error> {
        match self.kind {
            crate::SlotKind::Ccid(crate::CcidApplication::Piv) => {
                crate::api::native::generate_piv_token_pair_in_slot(
                    self, ctx, session, mechanism, public, private,
                )
            }
            crate::SlotKind::Ccid(crate::CcidApplication::OpenPgp) => {
                crate::api::native::generate_openpgp_token_pair_in_slot(
                    self, ctx, session, mechanism, public, private,
                )
            }
            crate::SlotKind::YubiHsm => crate::api::native::generate_yubihsm_token_pair_in_slot(
                self, ctx, session, mechanism, public, private,
            ),
            _ => Err((CKR_FUNCTION_NOT_SUPPORTED as CK_RV).into()),
        }
    }

    fn stores_software_token_keys(&self) -> bool {
        self.stores_software_token_keys
    }

    fn name(&self) -> String {
        String::from("Test Slot")
    }

    fn manufacturer(&self) -> &str {
        "Test"
    }

    fn product(&self) -> &str {
        "Test Token"
    }

    fn serial(&self) -> &str {
        "TEST0001"
    }

    fn major(&self) -> u8 {
        1
    }

    fn minor(&self) -> u8 {
        0
    }

    fn is_present(&self) -> bool {
        self.present.get()
    }

    fn refresh(&self) -> Result<(), crate::error::Error> {
        if self.remove_on_refresh {
            self.present.set(false);
        }
        Ok(())
    }

    fn login_is_active(&self) -> bool {
        self.login_active.as_ref().is_none_or(|active| active.get())
    }

    fn open_session(
        &mut self,
        slotID: CK_SLOT_ID,
        flags: CK_FLAGS,
    ) -> Box<dyn crate::BackendSession> {
        Box::new(TestSession {
            slot_id: slotID,
            flags,
        })
    }

    fn login(
        &mut self,
        pin: Option<&[u8]>,
        _pinentry: &crate::pinentry::Pinentry,
    ) -> Result<(), crate::error::Error> {
        let pin = pin.ok_or(CKR_ARGUMENTS_BAD)?;
        if pin != b"1234" {
            return Err(CKR_PIN_INCORRECT.into());
        }
        TEST_SLOT_LOGGED_IN.store(true, std::sync::atomic::Ordering::SeqCst);
        TEST_SLOT_LOGIN_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn login_so(
        &mut self,
        pin: Option<&[u8]>,
        _pinentry: &crate::pinentry::Pinentry,
    ) -> Result<(), crate::error::Error> {
        let pin = pin.ok_or(CKR_ARGUMENTS_BAD)?;
        if pin != b"12345678" {
            return Err(CKR_PIN_INCORRECT.into());
        }
        TEST_SLOT_LOGGED_IN.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn set_pin(&mut self, old_pin: &[u8], new_pin: &[u8]) -> Result<(), crate::error::Error> {
        if old_pin != b"1234" {
            return Err(CKR_PIN_INCORRECT.into());
        }
        if new_pin.len() < 4 {
            return Err(CKR_PIN_LEN_RANGE.into());
        }
        Ok(())
    }

    fn set_so_pin(&mut self, old_pin: &[u8], new_pin: &[u8]) -> Result<(), crate::error::Error> {
        if old_pin != b"12345678" {
            return Err(CKR_PIN_INCORRECT.into());
        }
        if new_pin.len() < 8 {
            return Err(CKR_PIN_LEN_RANGE.into());
        }
        Ok(())
    }

    fn init_user_pin(&mut self, new_pin: &[u8]) -> Result<(), crate::error::Error> {
        if new_pin.len() < 4 {
            return Err(CKR_PIN_LEN_RANGE.into());
        }
        Ok(())
    }

    fn login_context_specific(
        &mut self,
        pin: &[u8],
        _extended: bool,
        _rp_id: Option<&str>,
    ) -> Result<Option<crate::ctap::CredentialAuthorization>, crate::error::Error> {
        if pin != b"1234" {
            return Err(CKR_PIN_INCORRECT.into());
        }
        TEST_CONTEXT_LOGIN_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(None)
    }

    fn logout(&mut self) -> Result<(), crate::error::Error> {
        TEST_SLOT_LOGOUT_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if TEST_SLOT_FAIL_LOGOUT.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(CKR_DEVICE_ERROR.into());
        }
        TEST_SLOT_LOGGED_IN.store(false, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn logout_role(&mut self, _role: crate::LoginRole) -> Result<(), crate::error::Error> {
        self.logout()
    }

    fn set_login_role(&self, _role: Option<crate::LoginRole>) -> Result<(), crate::error::Error> {
        Ok(())
    }

    fn clear_session(&mut self) {}

    fn backend_session_is_active(&self) -> bool {
        false
    }

    fn init_slot(&mut self) -> Result<(), crate::error::Error> {
        Ok(())
    }

    fn get_slot_info(&self, info: &mut CK_SLOT_INFO) -> Result<(), crate::error::Error> {
        self.format_slot_info(info);
        Ok(())
    }

    fn get_token_info(&self, info: &mut CK_TOKEN_INFO) -> Result<(), crate::error::Error> {
        self.format_token_info(info);
        Ok(())
    }

    fn software_mechanism_enabled(&self, mechanism: CK_MECHANISM_TYPE) -> bool {
        self.software_allowlist
            .as_ref()
            .is_none_or(|allowed| allowed.contains(&mechanism))
    }

    fn supports_software_keys(&self) -> bool {
        true
    }

    fn software_mechanism_scope(&self) -> crate::SoftwareMechanismScope {
        self.software_scope
    }

    fn key_mechanism_operations(
        &self,
        key: &crate::TokenObject,
        mechanism: CK_MECHANISM_TYPE,
    ) -> CK_FLAGS {
        crate::backend::yubihsm_key_mechanism_operations(key, mechanism)
    }
    fn backend_mechanisms(&self) -> Vec<crate::MechanismDetails> {
        self.mechanisms.clone()
    }

    fn backend_token_objects(
        &self,
        _slot_id: CK_SLOT_ID,
    ) -> Result<Vec<crate::TokenObject>, crate::error::Error> {
        Ok(self.token_objects.clone())
    }

    fn session_objects(
        &self,
        _slot_id: CK_SLOT_ID,
    ) -> Result<Vec<crate::TokenObject>, crate::error::Error> {
        Ok(self.session_objects.clone())
    }
}

fn test_slot(present: bool) -> TestSlot {
    TestSlot {
        present: std::cell::Cell::new(present),
        remove_on_refresh: false,
        login_active: None,
        stores_software_token_keys: false,
        kind: crate::SlotKind::Synthetic,
        software_scope: crate::SoftwareMechanismScope::Full,
        software_allowlist: None,
        mechanisms: crate::MECHANISMS.to_vec(),
        token_objects: Vec::new(),
        session_objects: Vec::new(),
    }
}

fn test_slot_with_mechanisms(
    present: bool,
    additional: &[(CK_MECHANISM_TYPE, CK_FLAGS)],
) -> TestSlot {
    let mut slot = test_slot(present);
    slot.mechanisms.extend(
        additional
            .iter()
            .map(|(type_, flags)| crate::MechanismDetails {
                type_: *type_,
                min_key_size: 0,
                max_key_size: CK_UNAVAILABLE_INFORMATION as CK_ULONG,
                flags: *flags,
            }),
    );
    slot
}

#[test]
fn per_slot_software_filter_preserves_native_details_and_removes_unselected_mechanisms() {
    let mut slot = test_slot(true);
    slot.mechanisms = vec![crate::MechanismDetails {
        type_: CKM_ECDSA as CK_MECHANISM_TYPE,
        min_key_size: 256,
        max_key_size: 384,
        flags: (CKF_HW | CKF_SIGN) as CK_FLAGS,
    }];
    slot.software_allowlist = Some(vec![CKM_AES_ECB as CK_MECHANISM_TYPE]);
    let mechanisms = crate::Slot::mechanisms(&slot);
    assert_eq!(mechanisms.len(), 2);
    let native = &mechanisms[0];
    assert_eq!((native.min_key_size, native.max_key_size), (256, 384));
    assert_eq!(native.flags, (CKF_HW | CKF_SIGN) as CK_FLAGS);
    let software = &mechanisms[1];
    assert_eq!(software.type_, CKM_AES_ECB as CK_MECHANISM_TYPE);
    assert_eq!(software.flags, (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS);
    slot.software_allowlist = Some(Vec::new());
    assert_eq!(crate::Slot::mechanisms(&slot).len(), 1);
    slot.software_allowlist = None;
    let maximum = crate::Slot::mechanisms(&slot);
    let types = maximum
        .iter()
        .map(|mechanism| mechanism.type_)
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(types.len(), maximum.len());
    assert!(types.contains(&(CKM_SHA256 as CK_MECHANISM_TYPE)));
}

#[test]
fn software_capabilities_expand_ranges_and_preserve_hardware_capability() {
    let mut slot = test_slot(true);
    slot.stores_software_token_keys = true;
    slot.mechanisms = vec![crate::MechanismDetails {
        type_: CKM_ECDSA as CK_MECHANISM_TYPE,
        min_key_size: 256,
        max_key_size: 384,
        flags: (CKF_HW | CKF_VERIFY) as CK_FLAGS,
    }];

    let mechanisms = crate::Slot::mechanisms(&slot);
    let ecdsa = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_ECDSA as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((ecdsa.min_key_size, ecdsa.max_key_size), (224, 521));
    assert_ne!(ecdsa.flags & CKF_HW as CK_FLAGS, 0);
    assert_ne!(ecdsa.flags & CKF_SIGN as CK_FLAGS, 0);
    assert_ne!(ecdsa.flags & CKF_VERIFY as CK_FLAGS, 0);

    let eddsa = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_EDDSA as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(eddsa.flags & CKF_HW as CK_FLAGS, 0);
    assert_ne!(eddsa.flags & CKF_SIGN as CK_FLAGS, 0);
    assert_ne!(eddsa.flags & CKF_VERIFY as CK_FLAGS, 0);
}

#[test]
fn composition_overlay_only_extends_backend_linked_mechanisms() {
    let mut slot = test_slot(true);
    slot.software_scope = crate::SoftwareMechanismScope::Composition;
    slot.mechanisms = vec![
        crate::MechanismDetails {
            type_: CKM_ECDSA as CK_MECHANISM_TYPE,
            min_key_size: 256,
            max_key_size: 384,
            flags: (CKF_HW | CKF_SIGN) as CK_FLAGS,
        },
        crate::MechanismDetails {
            type_: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
            min_key_size: 2048,
            max_key_size: 4096,
            flags: (CKF_HW | CKF_DECRYPT) as CK_FLAGS,
        },
        crate::MechanismDetails {
            type_: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            min_key_size: 256,
            max_key_size: 384,
            flags: (CKF_HW | CKF_DERIVE) as CK_FLAGS,
        },
    ];

    let mechanisms = crate::Slot::mechanisms(&slot);
    let ecdsa = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_ECDSA as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!((ecdsa.min_key_size, ecdsa.max_key_size), (256, 384));
    assert_eq!(
        ecdsa.flags,
        (CKF_HW | CKF_SIGN | CKF_VERIFY | CKF_EC_F_P | CKF_EC_NAMEDCURVE) as CK_FLAGS
    );
    let rsa_pkcs = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_RSA_PKCS as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(
        rsa_pkcs.flags & (CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
    );
    let hashed_ecdsa = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(
        hashed_ecdsa.flags & (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
        (CKF_HW | CKF_SIGN | CKF_VERIFY) as CK_FLAGS
    );
    let prefixed_ecdh = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE)
        .unwrap();
    assert_eq!(
        prefixed_ecdh.flags & (CKF_HW | CKF_DERIVE) as CK_FLAGS,
        (CKF_HW | CKF_DERIVE) as CK_FLAGS
    );
    let hkdf = mechanisms
        .iter()
        .find(|mechanism| mechanism.type_ == CKM_HKDF_DERIVE as CK_MECHANISM_TYPE)
        .unwrap();
    assert_eq!(hkdf.flags & CKF_HW as CK_FLAGS, 0);
    for absent in [
        CKM_RSA_X_509 as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        CKM_PKCS5_PBKD2 as CK_MECHANISM_TYPE,
    ] {
        assert!(!mechanisms.iter().any(|mechanism| mechanism.type_ == absent));
    }
    for composed in [
        crate::CKM_PKCS11RS_PREFIXED_ECDH_DERIVE,
        CKM_HKDF_DERIVE as CK_MECHANISM_TYPE,
        CKM_AES_GCM as CK_MECHANISM_TYPE,
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
        CKM_SHA256 as CK_MECHANISM_TYPE,
    ] {
        assert!(
            mechanisms
                .iter()
                .any(|mechanism| mechanism.type_ == composed)
        );
    }
    assert!(
        mechanisms
            .iter()
            .any(|mechanism| mechanism.type_ == crate::CKM_PKCS11RS_PROJECT_PUBLIC_KEY)
    );
}

#[test]
fn composition_overlay_adds_keyless_digests_without_a_secret_producer() {
    let mut slot = test_slot(true);
    slot.software_scope = crate::SoftwareMechanismScope::Composition;
    slot.mechanisms = vec![crate::MechanismDetails {
        type_: crate::CKM_PKCS11RS_FIDO_ASSERTION,
        min_key_size: 256,
        max_key_size: 256,
        flags: (CKF_HW | CKF_SIGN) as CK_FLAGS,
    }];

    let mechanisms = crate::Slot::mechanisms(&slot);
    for digest in crate::SOFTWARE_DIGEST_MECHANISMS {
        let advertised = mechanisms
            .iter()
            .find(|mechanism| mechanism.type_ == digest.type_)
            .unwrap();
        assert_eq!(advertised.flags, CKF_DIGEST as CK_FLAGS);
    }
    for keyed in [
        CKM_SHA256_HMAC as CK_MECHANISM_TYPE,
        CKM_AES_GCM as CK_MECHANISM_TYPE,
        CKM_GENERIC_SECRET_KEY_GEN as CK_MECHANISM_TYPE,
        CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
        CKM_PKCS5_PBKD2 as CK_MECHANISM_TYPE,
    ] {
        assert!(!mechanisms.iter().any(|mechanism| mechanism.type_ == keyed));
    }
}

#[test]
fn hardware_composite_signing_matches_advertisement_in_both_directions() {
    #[derive(Clone, Copy)]
    enum Backend {
        Piv,
        OpenPgp,
        YubiHsm,
    }

    fn token_object(
        slot_id: CK_SLOT_ID,
        unique_id: &str,
        class: CK_OBJECT_CLASS,
        key_type: CK_KEY_TYPE,
        material: crate::KeyMaterial,
        public_key: Option<crate::PublicKeyMaterial>,
    ) -> crate::TokenObject {
        crate::TokenObject {
            slot_id: Some(slot_id),
            unique_id: unique_id.to_owned(),
            class,
            key_type,
            label: unique_id.to_owned(),
            id: unique_id.as_bytes().to_vec(),
            token: true,
            private: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            encrypt: false,
            decrypt: false,
            sign: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            verify: class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            derive: false,
            wrap: false,
            unwrap: false,
            encapsulate: false,
            decapsulate: false,
            sensitive: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            extractable: class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
            always_sensitive: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            never_extractable: class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
            local: true,
            key_gen_mechanism: None,
            allowed_mechanisms: None,
            wrap_with_trusted: false,
            policy_templates: crate::KeyPolicyTemplates::default(),
            creator_session: None,
            public_key,
            rp_id: None,
            material,
        }
    }

    fn exercise_backend(
        slot_id: CK_SLOT_ID,
        session_handle: CK_SESSION_HANDLE,
        backend: Backend,
        expected: &[CK_MECHANISM_TYPE],
    ) {
        let rsa = crate::certificate_builder::rsa_key();
        let rsa_public = rsa.to_public_key();
        let ec = crate::certificate_builder::p256_key();
        let ec_public = crate::PublicKeyMaterial::Ec {
            parameters: crate::piv_ec_parameters(crate::piv::Algorithm::EccP256)
                .unwrap()
                .to_vec(),
            public_key: crate::certificate_builder::p256_public_point(ec.verifying_key())[1..]
                .to_vec(),
        };
        let additional = expected
            .iter()
            .map(|mechanism| (*mechanism, (CKF_SIGN | CKF_VERIFY) as CK_FLAGS))
            .collect::<Vec<_>>();
        install_test_slot_with_backend(
            slot_id,
            Box::new(test_slot_with_mechanisms(true, &additional)),
        );

        let (rsa_material, ec_material) = match backend {
            Backend::Piv => (
                crate::KeyMaterial::PivPrivate {
                    slot: crate::piv::Slot::Signature,
                    algorithm: crate::piv::Algorithm::Rsa2048,
                    pin_policy: 0,
                    touch_policy: 0,
                },
                crate::KeyMaterial::PivPrivate {
                    slot: crate::piv::Slot::Authentication,
                    algorithm: crate::piv::Algorithm::EccP256,
                    pin_policy: 0,
                    touch_policy: 0,
                },
            ),
            Backend::OpenPgp => (
                crate::KeyMaterial::OpenPgpPrivate {
                    key_ref: crate::OpenPgpKeyRef::Signature,
                    algorithm: crate::OpenPgpAlgorithm::Rsa { bits: 2048 },
                    pin_policy: crate::openpgp::PW1_MULTIPLE_SIGNATURES,
                    touch_policy: 0,
                },
                crate::KeyMaterial::OpenPgpPrivate {
                    key_ref: crate::OpenPgpKeyRef::Authentication,
                    algorithm: crate::OpenPgpAlgorithm::Ecdsa(crate::openpgp::Curve::P256),
                    pin_policy: crate::openpgp::PW1_MULTIPLE_SIGNATURES,
                    touch_policy: 0,
                },
            ),
            Backend::YubiHsm => (
                crate::KeyMaterial::YubiHsm {
                    id: 1,
                    object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
                    algorithm: crate::YUBIHSM_ALGO_RSA_2048,
                    length: 256,
                    domains: 0xffff,
                    capabilities: crate::yubihsm_capabilities(&[0x05, 0x06]),
                    delegated_capabilities: [0; 8],
                    public_key: rsa_public.n().to_be_bytes_trimmed_vartime().into_vec(),
                    value: std::rc::Rc::new(std::cell::RefCell::new(None)),
                },
                crate::KeyMaterial::YubiHsm {
                    id: 2,
                    object_type: crate::YUBIHSM_ASYMMETRIC_KEY,
                    algorithm: crate::YUBIHSM_ALGO_EC_P256,
                    length: 32,
                    domains: 0xffff,
                    capabilities: crate::yubihsm_capabilities(&[0x07]),
                    delegated_capabilities: [0; 8],
                    public_key: match &ec_public {
                        crate::PublicKeyMaterial::Ec { public_key, .. } => public_key.clone(),
                        _ => unreachable!(),
                    },
                    value: std::rc::Rc::new(std::cell::RefCell::new(None)),
                },
            ),
        };

        let rsa_public_material = crate::PublicKeyMaterial::Rsa(rsa_public);
        let child = test_slot_context(slot_id);
        {
            let mut context = child.lock().unwrap();
            context.sessions.insert(
                session_handle,
                crate::SessionContext::new(Box::new(CompositeHardwareSigningSession {
                    slot_id,
                    rsa,
                    ec,
                })),
            );
            context.login_role = Some(crate::LoginRole::User);
            context.memory_objects.insert(
                100,
                token_object(
                    slot_id,
                    "rsa-private",
                    CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                    CKK_RSA as CK_KEY_TYPE,
                    rsa_material,
                    Some(rsa_public_material.clone()),
                ),
            );
            context.memory_objects.insert(
                101,
                token_object(
                    slot_id,
                    "rsa-public",
                    CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                    CKK_RSA as CK_KEY_TYPE,
                    crate::KeyMaterial::Public(rsa_public_material.clone()),
                    None,
                ),
            );
            context.memory_objects.insert(
                102,
                token_object(
                    slot_id,
                    "ec-private",
                    CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                    CKK_EC as CK_KEY_TYPE,
                    ec_material,
                    Some(ec_public.clone()),
                ),
            );
            context.memory_objects.insert(
                103,
                token_object(
                    slot_id,
                    "ec-public",
                    CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                    CKK_EC as CK_KEY_TYPE,
                    crate::KeyMaterial::Public(ec_public),
                    None,
                ),
            );
        }
        crate::register_session_slot(session_handle, slot_id).unwrap();

        let candidates = crate::HASHED_RSA_PKCS_MECHANISMS
            .into_iter()
            .chain(crate::HASHED_RSA_PSS_MECHANISMS)
            .chain(crate::HASHED_ECDSA_MECHANISMS);
        for mechanism_type in candidates {
            let (private, public) = if crate::HASHED_ECDSA_MECHANISMS.contains(&mechanism_type) {
                (102, 103)
            } else {
                (100, 101)
            };
            let mut mechanism = CK_MECHANISM {
                mechanism: mechanism_type,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            };
            let mut parameters = CK_RSA_PKCS_PSS_PARAMS {
                hashAlg: crate::pss_hash_mechanism(mechanism_type)
                    .unwrap_or(CKM_SHA256 as CK_MECHANISM_TYPE),
                mgf: CKG_MGF1_SHA256 as CK_RSA_PKCS_MGF_TYPE,
                sLen: 17,
            };
            if crate::HASHED_RSA_PSS_MECHANISMS.contains(&mechanism_type) {
                mechanism.pParameter = (&mut parameters as *mut CK_RSA_PKCS_PSS_PARAMS).cast();
                mechanism.ulParameterLen = std::mem::size_of_val(&parameters) as CK_ULONG;
            }
            let init = crate::api::C_SignInit(session_handle, &mut mechanism, private);
            if !expected.contains(&mechanism_type) {
                assert_eq!(init, CKR_MECHANISM_INVALID as CK_RV);
                continue;
            }
            assert_eq!(init, CKR_OK as CK_RV);
            let mut message = b"hardware composite contract".to_vec();
            let mut signature_length = 0;
            assert_eq!(
                crate::api::C_Sign(
                    session_handle,
                    message.as_mut_ptr(),
                    message.len() as CK_ULONG,
                    std::ptr::null_mut(),
                    &mut signature_length,
                ),
                CKR_OK as CK_RV
            );
            let mut signature = vec![0; signature_length as usize];
            assert_eq!(
                crate::api::C_Sign(
                    session_handle,
                    message.as_mut_ptr(),
                    message.len() as CK_ULONG,
                    signature.as_mut_ptr(),
                    &mut signature_length,
                ),
                CKR_OK as CK_RV
            );
            assert_eq!(
                crate::api::C_VerifyInit(session_handle, &mut mechanism, public),
                CKR_OK as CK_RV
            );
            let verify = crate::api::C_Verify(
                session_handle,
                message.as_mut_ptr(),
                message.len() as CK_ULONG,
                signature.as_mut_ptr(),
                signature_length,
            );
            assert_eq!(
                verify, CKR_OK as CK_RV,
                "verification failed for composite mechanism {mechanism_type:#x}"
            );
        }
    }

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );

    let piv = crate::HASHED_RSA_PKCS_MECHANISMS
        .into_iter()
        .chain(crate::HASHED_RSA_PSS_MECHANISMS)
        .chain(crate::HASHED_ECDSA_MECHANISMS)
        .collect::<Vec<_>>();
    exercise_backend(91, 901, Backend::Piv, &piv);

    let openpgp = [
        CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA384_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA512_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA384 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA512 as CK_MECHANISM_TYPE,
    ];
    exercise_backend(92, 902, Backend::OpenPgp, &openpgp);

    let yubihsm = [
        CKM_SHA1_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA384_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA512_RSA_PKCS as CK_MECHANISM_TYPE,
        CKM_SHA1_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA256_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA384_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_SHA512_RSA_PKCS_PSS as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA1 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA384 as CK_MECHANISM_TYPE,
        CKM_ECDSA_SHA512 as CK_MECHANISM_TYPE,
    ];
    exercise_backend(93, 903, Backend::YubiHsm, &yubihsm);

    install_test_slot_with_backend(94, Box::new(test_slot_with_mechanisms(true, &[])));
    install_test_session(94, 904);
    for mechanism_type in crate::HASHED_RSA_PKCS_MECHANISMS
        .into_iter()
        .chain(crate::HASHED_RSA_PSS_MECHANISMS)
        .chain(crate::HASHED_ECDSA_MECHANISMS)
    {
        let mut mechanism = CK_MECHANISM {
            mechanism: mechanism_type,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut parameters = CK_RSA_PKCS_PSS_PARAMS {
            hashAlg: crate::pss_hash_mechanism(mechanism_type)
                .unwrap_or(CKM_SHA256 as CK_MECHANISM_TYPE),
            mgf: CKG_MGF1_SHA256 as CK_RSA_PKCS_MGF_TYPE,
            sLen: 17,
        };
        if crate::HASHED_RSA_PSS_MECHANISMS.contains(&mechanism_type) {
            mechanism.pParameter = (&mut parameters as *mut CK_RSA_PKCS_PSS_PARAMS).cast();
            mechanism.ulParameterLen = std::mem::size_of_val(&parameters) as CK_ULONG;
        }
        assert_eq!(
            crate::api::C_SignInit(904, &mut mechanism, CK_INVALID_HANDLE as CK_OBJECT_HANDLE,),
            CKR_KEY_HANDLE_INVALID as CK_RV
        );
    }
    finalize_for_test();
}

fn install_test_slot(slot_id: CK_SLOT_ID) {
    let existing_is_test_slot = crate::lock_context()
        .unwrap()
        .as_ref()
        .unwrap()
        .slot_contexts
        .read()
        .unwrap()
        .get(&slot_id)
        .cloned()
        .and_then(|context| context.lock().ok().map(|context| context.slot.name()))
        .is_some_and(|name| name == "Test Slot");
    if existing_is_test_slot {
        return;
    }
    install_test_slot_with_backend(slot_id, Box::new(test_slot(true)));
}

fn new_test_slot_context(slot_id: CK_SLOT_ID) -> crate::SlotContext {
    new_test_slot_context_with_handles(slot_id, std::sync::Arc::new(crate::HandleCounters::new()))
}

fn new_test_slot_context_with_handles(
    slot_id: CK_SLOT_ID,
    handles: std::sync::Arc<crate::HandleCounters>,
) -> crate::SlotContext {
    let slot: Box<dyn crate::Slot> = Box::new(test_slot(true));
    let mut context = crate::SlotContext::new(
        slot_id,
        slot,
        Vec::new(),
        handles,
        std::sync::Arc::new(crate::pinentry::Pinentry::unconfigured()),
        std::sync::Arc::new(crate::yubihsm::trust::TrustStore::new_with_prefix(
            std::ffi::OsString::new(),
        )),
    )
    .unwrap();
    for (_, object) in crate::default_objects().unwrap() {
        context.insert_object(object).unwrap();
    }
    context
}

fn install_test_slot_with_backend(slot_id: CK_SLOT_ID, slot: Box<dyn crate::Slot>) {
    let mut module = crate::lock_context().unwrap();
    let context = module.as_mut().unwrap();
    let handles = context.handles.clone();
    let pinentry = context.pinentry.clone();
    let trust_store = context.trust_store.clone();
    let mut child =
        crate::SlotContext::new(slot_id, slot, Vec::new(), handles, pinentry, trust_store).unwrap();
    if slot_id == TEST_SLOT_ID {
        let existing_objects = context
            .slot_contexts
            .read()
            .unwrap()
            .get(&slot_id)
            .cloned()
            .and_then(|context| {
                context
                    .lock()
                    .ok()
                    .map(|context| context.memory_objects.clone())
            });
        if let Some(objects) = existing_objects.filter(|objects| !objects.is_empty()) {
            child.memory_objects = objects;
        } else {
            let mut objects = crate::default_objects()
                .unwrap()
                .into_iter()
                .collect::<Vec<_>>();
            objects.sort_by_key(|(handle, _)| *handle);
            for (_, mut object) in objects {
                object.slot_id = Some(slot_id);
                child.insert_object(object).unwrap();
            }
        }
    }
    context
        .slot_contexts
        .get_mut()
        .unwrap()
        .insert(slot_id, std::sync::Arc::new(std::sync::Mutex::new(child)));
}

fn test_slot_context(slot_id: CK_SLOT_ID) -> std::sync::Arc<std::sync::Mutex<crate::SlotContext>> {
    crate::lock_context()
        .unwrap()
        .as_ref()
        .unwrap()
        .slot_contexts
        .read()
        .unwrap()
        .get(&slot_id)
        .cloned()
        .unwrap()
}

fn with_test_slot_context<T>(
    slot_id: CK_SLOT_ID,
    operation: impl FnOnce(&mut crate::SlotContext) -> T,
) -> T {
    let child = test_slot_context(slot_id);
    let mut context = child.lock().unwrap();
    operation(&mut context)
}

fn install_test_session(slot_id: CK_SLOT_ID, session_handle: CK_SESSION_HANDLE) {
    install_test_session_with_state(
        slot_id,
        session_handle,
        (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS,
        true,
    );
}

fn install_software_private_test_session(slot_id: CK_SLOT_ID, session_handle: CK_SESSION_HANDLE) {
    install_test_slot_with_backend(
        slot_id,
        Box::new(crate::SoftwareSlot::new(String::from("test software"), 0)),
    );
    with_test_slot_context(slot_id, |context| {
        context.memory_objects.clear();
        let flags = (CKF_SERIAL_SESSION | CKF_RW_SESSION) as CK_FLAGS;
        let backend = context.slot.open_session(slot_id, flags);
        context
            .sessions
            .insert(session_handle, crate::SessionContext::new(backend));
    });
    crate::register_session_slot(session_handle, slot_id).unwrap();
    let mut pin = b"test software pin".to_vec();
    assert_eq!(
        crate::api::C_Login(
            session_handle,
            CKU_USER as CK_USER_TYPE,
            pin.as_mut_ptr(),
            pin.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );
}

fn install_public_test_session(slot_id: CK_SLOT_ID, session_handle: CK_SESSION_HANDLE) {
    install_test_session_with_state(
        slot_id,
        session_handle,
        CKF_SERIAL_SESSION as CK_FLAGS,
        false,
    );
}

fn install_test_session_with_state(
    slot_id: CK_SLOT_ID,
    session_handle: CK_SESSION_HANDLE,
    flags: CK_FLAGS,
    logged_in: bool,
) {
    install_test_slot(slot_id);
    let child = test_slot_context(slot_id);
    let mut context = child.lock().unwrap();
    context.sessions.insert(
        session_handle,
        crate::SessionContext::new(Box::new(TestSession { slot_id, flags })),
    );
    if logged_in {
        context.login_role = Some(crate::LoginRole::User);
    }
    crate::register_session_slot(session_handle, slot_id).unwrap();
}

fn assert_function_slots_present<T>(function_list: *const T, function_count: usize) {
    assert!(!function_list.is_null());
    let first_function_offset = ::std::mem::offset_of!(CK_FUNCTION_LIST, C_Initialize);
    let pointer_size = ::std::mem::size_of::<*const ::std::os::raw::c_void>();

    for index in 0..function_count {
        let slot = unsafe {
            (function_list as *const u8).add(first_function_offset + index * pointer_size)
                as *const *const ::std::os::raw::c_void
        };
        assert!(
            !unsafe { *slot }.is_null(),
            "function slot {index} should be present"
        );
    }
}

fn assert_session_entry_points_return(session: CK_SESSION_HANDLE, expected: CK_RV) {
    let mut data = [0u8; 8];
    let mut data_len = data.len() as CK_ULONG;
    let mut object = 0;
    let mut second_object = 0;
    let mut flags = 0;
    let mut async_data = CK_ASYNC_DATA {
        ulVersion: 0,
        pValue: ::std::ptr::null_mut(),
        ulValue: 0,
        hObject: 0,
        hAdditionalObject: 0,
    };

    macro_rules! assert_stub {
        ($name:literal, $call:expr) => {
            assert_eq!($call, expected, "{} should validate session state", $name);
        };
    }

    assert_stub!(
        "C_InitPIN",
        crate::api::C_InitPIN(session, data.as_mut_ptr(), data.len() as CK_ULONG)
    );
    assert_stub!(
        "C_SetPIN",
        crate::api::C_SetPIN(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            data.len() as CK_ULONG
        )
    );
    assert_stub!(
        "C_GetOperationState",
        crate::api::C_GetOperationState(session, data.as_mut_ptr(), &mut data_len)
    );
    assert_stub!(
        "C_SetOperationState",
        crate::api::C_SetOperationState(session, data.as_mut_ptr(), data.len() as CK_ULONG, 0, 0)
    );
    assert_stub!(
        "C_CreateObject",
        crate::api::C_CreateObject(session, ::std::ptr::null_mut(), 0, &mut object)
    );
    assert_stub!(
        "C_CopyObject",
        crate::api::C_CopyObject(session, 0, ::std::ptr::null_mut(), 0, &mut object)
    );
    assert_stub!("C_DestroyObject", crate::api::C_DestroyObject(session, 0));
    assert_stub!(
        "C_GetObjectSize",
        crate::api::C_GetObjectSize(session, 0, &mut data_len)
    );
    assert_stub!(
        "C_GetAttributeValue",
        crate::api::C_GetAttributeValue(session, 0, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_SetAttributeValue",
        crate::api::C_SetAttributeValue(session, 0, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_EncryptInit",
        crate::api::C_EncryptInit(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_Encrypt",
        crate::api::C_Encrypt(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_EncryptUpdate",
        crate::api::C_EncryptUpdate(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_EncryptFinal",
        crate::api::C_EncryptFinal(session, data.as_mut_ptr(), &mut data_len)
    );
    assert_stub!(
        "C_DecryptInit",
        crate::api::C_DecryptInit(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_Decrypt",
        crate::api::C_Decrypt(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_DecryptUpdate",
        crate::api::C_DecryptUpdate(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_DecryptFinal",
        crate::api::C_DecryptFinal(session, data.as_mut_ptr(), &mut data_len)
    );
    assert_stub!(
        "C_SignInit",
        crate::api::C_SignInit(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_Sign",
        crate::api::C_Sign(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_SignRecoverInit",
        crate::api::C_SignRecoverInit(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_SignRecover",
        crate::api::C_SignRecover(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_VerifyInit",
        crate::api::C_VerifyInit(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_Verify",
        crate::api::C_Verify(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            data.len() as CK_ULONG
        )
    );
    assert_stub!(
        "C_VerifyRecoverInit",
        crate::api::C_VerifyRecoverInit(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_VerifyRecover",
        crate::api::C_VerifyRecover(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_DigestEncryptUpdate",
        crate::api::C_DigestEncryptUpdate(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_DecryptDigestUpdate",
        crate::api::C_DecryptDigestUpdate(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_SignEncryptUpdate",
        crate::api::C_SignEncryptUpdate(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_DecryptVerifyUpdate",
        crate::api::C_DecryptVerifyUpdate(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_GenerateKeyPair",
        crate::api::C_GenerateKeyPair(
            session,
            ::std::ptr::null_mut(),
            ::std::ptr::null_mut(),
            0,
            ::std::ptr::null_mut(),
            0,
            &mut object,
            &mut second_object
        )
    );
    assert_stub!(
        "C_WrapKey",
        crate::api::C_WrapKey(
            session,
            ::std::ptr::null_mut(),
            0,
            0,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_UnwrapKey",
        crate::api::C_UnwrapKey(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            0,
            &mut object
        )
    );
    assert_eq!(
        crate::api::C_DeriveKey(
            session,
            ::std::ptr::null_mut(),
            0,
            ::std::ptr::null_mut(),
            0,
            &mut object
        ),
        CKR_ARGUMENTS_BAD as CK_RV,
        "C_DeriveKey validates its mechanism arguments"
    );
    assert_stub!(
        "C_GetFunctionStatus",
        crate::api::C_GetFunctionStatus(session)
    );
    assert_stub!("C_CancelFunction", crate::api::C_CancelFunction(session));
    assert_stub!(
        "C_LoginUser",
        crate::api::C_LoginUser(
            session,
            CKU_USER as CK_USER_TYPE,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            data.len() as CK_ULONG
        )
    );
    assert_stub!("C_SessionCancel", crate::api::C_SessionCancel(session, 0));
    assert_stub!(
        "C_MessageEncryptInit",
        crate::api::C_MessageEncryptInit(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_EncryptMessage",
        crate::api::C_EncryptMessage(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_EncryptMessageBegin",
        crate::api::C_EncryptMessageBegin(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG
        )
    );
    assert_stub!(
        "C_EncryptMessageNext",
        crate::api::C_EncryptMessageNext(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len,
            0
        )
    );
    assert_stub!(
        "C_MessageEncryptFinal",
        crate::api::C_MessageEncryptFinal(session)
    );
    assert_stub!(
        "C_MessageDecryptInit",
        crate::api::C_MessageDecryptInit(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_DecryptMessage",
        crate::api::C_DecryptMessage(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_DecryptMessageBegin",
        crate::api::C_DecryptMessageBegin(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG
        )
    );
    assert_stub!(
        "C_DecryptMessageNext",
        crate::api::C_DecryptMessageNext(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len,
            0
        )
    );
    assert_stub!(
        "C_MessageDecryptFinal",
        crate::api::C_MessageDecryptFinal(session)
    );
    assert_stub!(
        "C_MessageSignInit",
        crate::api::C_MessageSignInit(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_SignMessage",
        crate::api::C_SignMessage(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_SignMessageBegin",
        crate::api::C_SignMessageBegin(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_SignMessageNext",
        crate::api::C_SignMessageNext(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_MessageSignFinal",
        crate::api::C_MessageSignFinal(session)
    );
    assert_stub!(
        "C_MessageVerifyInit",
        crate::api::C_MessageVerifyInit(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_VerifyMessage",
        crate::api::C_VerifyMessage(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            data.len() as CK_ULONG
        )
    );
    assert_stub!(
        "C_VerifyMessageBegin",
        crate::api::C_VerifyMessageBegin(session, ::std::ptr::null_mut(), 0)
    );
    assert_stub!(
        "C_VerifyMessageNext",
        crate::api::C_VerifyMessageNext(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            data.len() as CK_ULONG
        )
    );
    assert_stub!(
        "C_MessageVerifyFinal",
        crate::api::C_MessageVerifyFinal(session)
    );
    assert_stub!(
        "C_VerifySignatureInit",
        crate::api::C_VerifySignatureInit(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG
        )
    );
    assert_stub!(
        "C_VerifySignature",
        crate::api::C_VerifySignature(session, data.as_mut_ptr(), data.len() as CK_ULONG)
    );
    assert_stub!(
        "C_VerifySignatureUpdate",
        crate::api::C_VerifySignatureUpdate(session, data.as_mut_ptr(), data.len() as CK_ULONG)
    );
    assert_stub!(
        "C_VerifySignatureFinal",
        crate::api::C_VerifySignatureFinal(session)
    );
    assert_stub!(
        "C_GetSessionValidationFlags",
        crate::api::C_GetSessionValidationFlags(session, 0, &mut flags)
    );
    assert_stub!(
        "C_AsyncComplete",
        crate::api::C_AsyncComplete(session, data.as_mut_ptr(), &mut async_data)
    );
    assert_stub!(
        "C_AsyncGetID",
        crate::api::C_AsyncGetID(session, data.as_mut_ptr(), &mut data_len)
    );
    assert_stub!(
        "C_AsyncJoin",
        crate::api::C_AsyncJoin(
            session,
            data.as_mut_ptr(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG
        )
    );
    assert_stub!(
        "C_WrapKeyAuthenticated",
        crate::api::C_WrapKeyAuthenticated(
            session,
            ::std::ptr::null_mut(),
            0,
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            data.as_mut_ptr(),
            &mut data_len
        )
    );
    assert_stub!(
        "C_UnwrapKeyAuthenticated",
        crate::api::C_UnwrapKeyAuthenticated(
            session,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            ::std::ptr::null_mut(),
            0,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            &mut object
        )
    );
}

#[test]
fn public_key_projection_creates_an_independent_operational_session_object() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE + 1);

    let (base_private, software_private) = with_test_slot_context(TEST_SLOT_ID, |context| {
        let (handle, object) = context
            .memory_objects
            .iter()
            .find(|(_, object)| object.class == CKO_PRIVATE_KEY as CK_OBJECT_CLASS)
            .unwrap();
        let private = match &object.material {
            crate::KeyMaterial::SoftwarePrivate(crate::SoftwarePrivateKeyMaterial::Signing(
                crate::SoftwareSigningKey::Rsa(private),
            )) => private.as_ref().clone(),
            _ => panic!("default private key must be RSA"),
        };
        (*handle, private)
    });
    let base_public = with_test_slot_context(TEST_SLOT_ID, |context| {
        context
            .memory_objects
            .iter()
            .find_map(|(handle, object)| {
                (object.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS).then_some(*handle)
            })
            .unwrap()
    });
    let base_reports_derive = with_test_slot_context(TEST_SLOT_ID, |context| {
        context
            .resolve_object(base_private)
            .unwrap()
            .unwrap()
            .attribute_value(CKA_DERIVE as CK_ATTRIBUTE_TYPE)
            .unwrap()
    });
    assert_eq!(base_reports_derive, [CK_TRUE as CK_BBOOL]);

    let mut mechanism = CK_MECHANISM {
        mechanism: crate::CKM_PKCS11RS_PROJECT_PUBLIC_KEY,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut verify = CK_TRUE as CK_BBOOL;
    let mut encrypt = CK_TRUE as CK_BBOOL;
    let mut template = [
        scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut verify),
        scalar_attribute(CKA_ENCRYPT as CK_ATTRIBUTE_TYPE, &mut encrypt),
    ];
    let mut projected = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    let mut unexpected_parameter = 0u8;
    mechanism.pParameter = (&mut unexpected_parameter as *mut u8).cast();
    mechanism.ulParameterLen = 1;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut projected,
        ),
        CKR_MECHANISM_PARAM_INVALID as CK_RV
    );
    mechanism.pParameter = std::ptr::null_mut();
    mechanism.ulParameterLen = 0;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut projected,
        ),
        CKR_OK as CK_RV
    );

    with_test_slot_context(TEST_SLOT_ID, |context| {
        let object = context.resolve_object(projected).unwrap().unwrap();
        assert_eq!(object.class, CKO_PUBLIC_KEY as CK_OBJECT_CLASS);
        assert_eq!(object.key_type, CKK_RSA as CK_KEY_TYPE);
        assert!(!object.token);
        assert!(!object.private);
        assert!(object.encrypt);
        assert!(object.verify);
        assert!(!object.local);
        assert_eq!(object.key_gen_mechanism, None);
        assert!(object.id.is_empty());
        assert!(object.label.is_empty());
        assert!(object.public_key_info().is_some());
    });

    let message = b"projected public keys perform ordinary public operations";
    let mut sign_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, &mut sign_mechanism, base_private),
        CKR_OK as CK_RV
    );
    let mut signature_len = 0;
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    let mut signature = vec![0u8; signature_len as usize];
    assert_eq!(
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            &mut signature_len,
        ),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, &mut sign_mechanism, projected),
        CKR_OK as CK_RV
    );
    assert_eq!(
        crate::api::C_Verify(
            TEST_SESSION_HANDLE,
            message.as_ptr().cast_mut(),
            message.len() as CK_ULONG,
            signature.as_mut_ptr(),
            signature.len() as CK_ULONG,
        ),
        CKR_OK as CK_RV
    );

    let plaintext = b"public projection";
    let mut encryption_mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS as CK_MECHANISM_TYPE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        crate::api::C_EncryptInit(TEST_SESSION_HANDLE, &mut encryption_mechanism, projected,),
        CKR_OK as CK_RV
    );
    let mut ciphertext_len = 0;
    assert_eq!(
        crate::api::C_Encrypt(
            TEST_SESSION_HANDLE,
            plaintext.as_ptr().cast_mut(),
            plaintext.len() as CK_ULONG,
            std::ptr::null_mut(),
            &mut ciphertext_len,
        ),
        CKR_OK as CK_RV
    );
    let mut ciphertext = vec![0u8; ciphertext_len as usize];
    assert_eq!(
        crate::api::C_Encrypt(
            TEST_SESSION_HANDLE,
            plaintext.as_ptr().cast_mut(),
            plaintext.len() as CK_ULONG,
            ciphertext.as_mut_ptr(),
            &mut ciphertext_len,
        ),
        CKR_OK as CK_RV
    );
    let recovered = software_private
        .decrypt(Pkcs1v15Encrypt, &ciphertext)
        .unwrap();
    assert_eq!(recovered, plaintext);

    let mut invalid = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_public,
            std::ptr::null_mut(),
            0,
            &mut invalid,
        ),
        CKR_KEY_TYPE_INCONSISTENT as CK_RV
    );
    let mut token = CK_TRUE as CK_BBOOL;
    let mut token_template = [
        scalar_attribute(CKA_TOKEN as CK_ATTRIBUTE_TYPE, &mut token),
        scalar_attribute(CKA_VERIFY as CK_ATTRIBUTE_TYPE, &mut verify),
        scalar_attribute(CKA_ENCRYPT as CK_ATTRIBUTE_TYPE, &mut encrypt),
    ];
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            token_template.as_mut_ptr(),
            token_template.len() as CK_ULONG,
            &mut invalid,
        ),
        CKR_TOKEN_WRITE_PROTECTED as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        context
            .set_token_storage_provider(Box::new(crate::storage::MemoryStorageProvider::new()))
            .unwrap();
    });
    let mut token_projected = CK_INVALID_HANDLE as CK_OBJECT_HANDLE;
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            token_template.as_mut_ptr(),
            token_template.len() as CK_ULONG,
            &mut token_projected,
        ),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        let object = context.resolve_object(token_projected).unwrap().unwrap();
        assert!(object.token);
        assert_eq!(object.class, CKO_PUBLIC_KEY as CK_OBJECT_CLASS);
        context.refresh_slot_token_objects(TEST_SLOT_ID).unwrap();
        assert!(context.resolve_object(token_projected).unwrap().is_some());
    });
    let mut persisted_label = b"persisted projection".to_vec();
    let mut label_attribute = bytes_attribute(
        CKA_LABEL as CK_ATTRIBUTE_TYPE,
        persisted_label.as_mut_slice(),
    );
    assert_eq!(
        crate::api::C_SetAttributeValue(
            TEST_SESSION_HANDLE,
            token_projected,
            &mut label_attribute,
            1,
        ),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        context.refresh_slot_token_objects(TEST_SLOT_ID).unwrap();
        assert_eq!(
            context
                .resolve_object(token_projected)
                .unwrap()
                .unwrap()
                .label,
            "persisted projection"
        );
    });
    assert_eq!(
        crate::api::C_DestroyObject(TEST_SESSION_HANDLE, token_projected),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        assert!(context.resolve_object(token_projected).unwrap().is_none());
        context
            .set_token_storage_provider(Box::new(crate::storage::UnavailableStorageProvider))
            .unwrap();
    });
    let mut matching_modulus = software_private
        .n()
        .to_be_bytes_trimmed_vartime()
        .into_vec();
    let mut intrinsic_template = bytes_attribute(
        CKA_MODULUS as CK_ATTRIBUTE_TYPE,
        matching_modulus.as_mut_slice(),
    );
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            &mut intrinsic_template,
            1,
            &mut invalid,
        ),
        CKR_OK as CK_RV
    );
    let duplicate_projection = invalid;
    assert_eq!(
        crate::api::C_DestroyObject(TEST_SESSION_HANDLE + 1, duplicate_projection),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        assert!(context.resolve_object(projected).unwrap().is_some());
    });
    let mut shared_label = b"shared projection".to_vec();
    let mut shared_label_attribute =
        bytes_attribute(CKA_LABEL as CK_ATTRIBUTE_TYPE, shared_label.as_mut_slice());
    assert_eq!(
        crate::api::C_SetAttributeValue(
            TEST_SESSION_HANDLE + 1,
            projected,
            &mut shared_label_attribute,
            1,
        ),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        assert_eq!(
            context.resolve_object(projected).unwrap().unwrap().label,
            "shared projection"
        );
    });
    matching_modulus[0] ^= 1;
    intrinsic_template = bytes_attribute(
        CKA_MODULUS as CK_ATTRIBUTE_TYPE,
        matching_modulus.as_mut_slice(),
    );
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            &mut intrinsic_template,
            1,
            &mut invalid,
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );
    let mut sensitive = CK_TRUE as CK_BBOOL;
    let mut sensitive_template =
        scalar_attribute(CKA_SENSITIVE as CK_ATTRIBUTE_TYPE, &mut sensitive);
    assert_eq!(
        crate::api::C_DeriveKey(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            base_private,
            &mut sensitive_template,
            1,
            &mut invalid,
        ),
        CKR_TEMPLATE_INCONSISTENT as CK_RV
    );

    assert_eq!(
        crate::api::C_CloseSession(TEST_SESSION_HANDLE),
        CKR_OK as CK_RV
    );
    with_test_slot_context(TEST_SLOT_ID, |context| {
        assert!(context.resolve_object(projected).unwrap().is_none());
        assert!(context.resolve_object(base_private).unwrap().is_some());
    });
    assert_eq!(
        crate::api::C_CloseSession(TEST_SESSION_HANDLE + 1),
        CKR_OK as CK_RV
    );
    finalize_for_test();
}

#[test]
fn pkcs11_auth_prepares_an_existing_yubihsm_slot_without_copying_its_credential() {
    use crate::key_scope::{BoundKey, Pkcs11KeyScope};
    use crate::pkcs11_auth::Pkcs11Auth;
    use crate::pkcs11_provider::{Pkcs11Provider, ProviderSession};
    use software_key_core::counter_kdf::{CounterKdfField, IntegerFormat};

    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        crate::api::C_Initialize(std::ptr::null_mut()),
        CKR_OK as CK_RV
    );
    const SLOT_ID: CK_SLOT_ID = 99;
    let (slot, commands, _, _trust) = crate::yubihsm::tests::make_yubihsm_test_slot();
    install_test_slot_with_backend(SLOT_ID, slot);
    let source_session =
        crate::api::rust::open_session(SLOT_ID, (CKF_SERIAL_SESSION | CKF_RW_SESSION) as _)
            .unwrap();
    let source = insert_yubihsm_aes_test_object(SLOT_ID, crate::yubihsm::tests::NIST_AES_KEY_ID);
    with_test_slot_context(SLOT_ID, |ctx| {
        let key = ctx.memory_objects.get_mut(&source).unwrap();
        key.derive = true;
        key.sign = false;
        key.encrypt = false;
        key.allowed_mechanisms = Some(vec![CKM_SP800_108_COUNTER_KDF as _]);
    });
    let provider = Pkcs11Provider::from_slot(test_slot_context(SLOT_ID)).unwrap();
    let session = ProviderSession::open(provider.clone()).unwrap();
    let fields = [CounterKdfField::Counter(IntegerFormat {
        width_bits: 8,
        little_endian: false,
    })];
    let output = || crate::TokenObjectTemplate {
        class: Some(CKO_SECRET_KEY as _),
        key_type: Some(CKK_AES as _),
        private: true,
        sensitive: Some(false),
        extractable: Some(true),
        ..Default::default()
    };
    // Preparation neither logs in nor changes authorization on the existing slot.
    assert!(
        session
            .derive(
                source,
                crate::pkcs11_auth::Derivation::Counter(&fields),
                output(),
                16
            )
            .is_err()
    );
    crate::api::rust::login(source_session, CKU_USER as _, b"0001password".as_ptr(), 12).unwrap();
    let credential = BoundKey::from_session(session.clone(), source).unwrap();
    let mut scope = Pkcs11KeyScope::for_key(&credential).unwrap();
    let base = scope.bind(&credential).unwrap();
    commands.borrow_mut().clear();
    // This path must not reacquire the public module lock during source crypto.
    let global = crate::lock_context().unwrap();
    let derived = scope.derive_counter(&base, &fields, output(), 16).unwrap();
    let result = scope.read_aes128(&derived).unwrap();
    let expected = crate::software_key_ops::software_aes_cmac(
        &crate::parse_hex("2b7e151628aed2a6abf7158809cf4f3c").unwrap(),
        &[1],
    )
    .unwrap();
    assert_eq!(result.as_slice(), expected.as_slice());
    assert!(!commands.borrow().is_empty());
    assert!(
        commands
            .borrow()
            .iter()
            .all(|(command, _)| *command == crate::YubiHsmCommandCode::EncryptEcb as u8)
    );
    assert!(session.attribute(source, CKA_VALUE).is_err());
    drop(scope);
    drop(credential);
    assert_eq!(
        session.attribute(source, CKA_TOKEN).unwrap().as_slice(),
        &[CK_TRUE as u8]
    );
    drop(session);
    drop(provider);
    drop(global);
    // The public session and token credential survive the temporary auth sessions.
    with_test_slot_context(SLOT_ID, |ctx| {
        assert!(ctx.sessions.contains_key(&source_session));
        assert_eq!(ctx.sessions.len(), 1);
        assert!(ctx.resolve_object(source).unwrap().is_some());
        assert!(
            ctx.memory_objects
                .values()
                .all(|object| object.creator_session.is_none())
        );
    });
    crate::api::rust::close_session(source_session).unwrap();
    finalize_for_test();
}

#[test]
fn failed_backed_replacement_reloads_or_blocks_stale_state() {
    use crate::storage::{ContentReference, MemoryStorageProvider, StorageError, StorageProvider};
    struct FailDelete {
        inner: std::rc::Rc<MemoryStorageProvider>,
        calls: std::cell::Cell<usize>,
        mode: usize,
    }
    impl StorageProvider for FailDelete {
        fn list(&self) -> Result<Vec<ContentReference>, StorageError> {
            self.inner.list()
        }
        fn get(&self, r: &ContentReference) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.get(r)
        }
        fn put(&self, v: &[u8]) -> Result<ContentReference, StorageError> {
            self.inner.put(v)
        }
        fn delete(&self, r: &ContentReference) -> Result<bool, StorageError> {
            let call = self.calls.get();
            self.calls.set(call + 1);
            if call == 0 || self.mode == 1 {
                if self.mode == 2 {
                    self.inner.delete(r)?;
                }
                if self.mode == 3 {
                    return Ok(false);
                }
                return Err(StorageError::Provider("injected deletion failure".into()));
            }
            self.inner.delete(r)
        }
    }
    let _guard = TEST_LOCK.lock().unwrap();
    for mode in 0..4 {
        finalize_for_test();
        assert_eq!(
            crate::api::C_Initialize(std::ptr::null_mut()),
            CKR_OK as CK_RV
        );
        install_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
        let storage = std::rc::Rc::new(MemoryStorageProvider::new());
        with_test_slot_context(TEST_SLOT_ID, |context| {
            context
                .set_token_storage_provider(Box::new(FailDelete {
                    inner: storage.clone(),
                    calls: std::cell::Cell::new(0),
                    mode,
                }))
                .unwrap();
            let mut object = context
                .memory_objects
                .values()
                .find(|o| o.class == CKO_PUBLIC_KEY as CK_OBJECT_CLASS)
                .unwrap()
                .clone();
            object.token = true;
            let handle = context
                .store_backed_object(TEST_SESSION_HANDLE, object)
                .unwrap();
            let previous = context.resolve_object(handle).unwrap().unwrap();
            let mut replacement = previous.clone();
            replacement.label = "updated metadata".into();
            assert!(
                context
                    .replace_backed_object(handle, &previous, replacement)
                    .is_err()
            );
            if mode == 1 {
                assert_eq!(storage.list().unwrap().len(), 2);
                assert!(
                    matches!(context.resolve_object(handle), Err(crate::Error::Generic(rv)) if rv == CKR_DEVICE_ERROR as CK_RV)
                );
                // Explicit repair followed by refresh restores the existing handle.
                for (reference, object) in storage.read_all().unwrap() {
                    if crate::backed_object::decode_backed_object(
                        storage.as_ref(),
                        TEST_SLOT_ID,
                        true,
                        &object,
                    )
                    .unwrap()
                    .unwrap()
                    .label
                        == "updated metadata"
                    {
                        storage.delete(&reference).unwrap();
                    }
                }
                context.refresh_slot_token_objects(TEST_SLOT_ID).unwrap();
            } else {
                assert_eq!(storage.list().unwrap().len(), 1);
            }
            let restored = context.resolve_object(handle).unwrap().unwrap();
            assert_eq!(restored.unique_id, previous.unique_id);
            assert_eq!(
                restored.label,
                if mode == 2 {
                    "updated metadata"
                } else {
                    &previous.label
                }
            );
        });
    }
    finalize_for_test();
}
