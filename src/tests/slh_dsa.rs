use super::*;
use crate::slh_dsa_mechanisms::parameter_set_id;
use crate::{SlhDsaParameterSet, SlhDsaPrivateKey};
use zeroize::Zeroizing;

const MESSAGE: &[u8] = b"Software token SLH-DSA signature";

fn generate_slh_dsa(parameter_set: SlhDsaParameterSet) -> (CK_OBJECT_HANDLE, CK_OBJECT_HANDLE) {
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SLH_DSA_KEY_PAIR_GEN as _,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut id = parameter_set_id(parameter_set);
    let mut yes = CK_TRUE as CK_BBOOL;
    let mut public_template = [
        scalar_attribute(CKA_PARAMETER_SET as _, &mut id),
        scalar_attribute(CKA_VERIFY as _, &mut yes),
    ];
    let mut private_template = [scalar_attribute(CKA_SIGN as _, &mut yes)];
    let (mut public, mut private) = (0, 0);
    assert_eq!(
        crate::api::C_GenerateKeyPair(
            TEST_SESSION_HANDLE,
            &mut mechanism,
            public_template.as_mut_ptr(),
            public_template.len() as _,
            private_template.as_mut_ptr(),
            private_template.len() as _,
            &mut public,
            &mut private,
        ),
        CKR_OK as CK_RV,
    );
    (public, private)
}

fn sign_slh_dsa(
    mechanism: &mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
    data: &[u8],
    expected_size: usize,
) -> Vec<u8> {
    assert_eq!(
        crate::api::C_SignInit(TEST_SESSION_HANDLE, mechanism, key),
        CKR_OK as CK_RV,
    );
    let mut length = 0;
    let sign = |output, length| {
        crate::api::C_Sign(
            TEST_SESSION_HANDLE,
            data.as_ptr().cast_mut(),
            data.len() as _,
            output,
            length,
        )
    };
    assert_eq!(sign(std::ptr::null_mut(), &mut length), CKR_OK as CK_RV);
    assert_eq!(length as usize, expected_size);
    let mut signature = vec![0; expected_size];
    length -= 1;
    assert_eq!(
        sign(signature.as_mut_ptr(), &mut length),
        CKR_BUFFER_TOO_SMALL as CK_RV,
    );
    assert_eq!(sign(signature.as_mut_ptr(), &mut length), CKR_OK as CK_RV);
    assert_eq!(length as usize, expected_size);
    signature
}

fn verify_slh_dsa(
    mechanism: &mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
    data: &[u8],
    signature: &mut [u8],
) -> CK_RV {
    assert_eq!(
        crate::api::C_VerifyInit(TEST_SESSION_HANDLE, mechanism, key),
        CKR_OK as CK_RV,
    );
    crate::api::C_Verify(
        TEST_SESSION_HANDLE,
        data.as_ptr().cast_mut(),
        data.len() as _,
        signature.as_mut_ptr(),
        signature.len() as _,
    )
}

fn slh_dsa_session() -> std::sync::MutexGuard<'static, ()> {
    let guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        initialize_with_configuration(serde_json::json!({
            "version":1, "hardware":{"discovery":false}, "platform":{"enabled":false},
            "yubihsm":{"urls":[]}
        })),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    guard
}

#[test]
#[cfg_attr(debug_assertions, ignore = "all FIPS 205 sets run with --release")]
fn slh_dsa_software_token_signs_with_all_parameter_sets() {
    let _guard = slh_dsa_session();
    let mut context = b"FIPS 205 context".to_vec();
    let mut parameters = CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: CKH_DETERMINISTIC_REQUIRED as _,
        pContext: context.as_mut_ptr(),
        ulContextLen: context.len() as _,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SLH_DSA as _,
        pParameter: std::ptr::from_mut(&mut parameters).cast(),
        ulParameterLen: std::mem::size_of_val(&parameters) as _,
    };
    for set in SlhDsaParameterSet::ALL {
        let (public, private) = generate_slh_dsa(set);
        let mut attribute = CK_ATTRIBUTE {
            type_: CKA_VALUE as _,
            pValue: std::ptr::null_mut(),
            ulValueLen: 0,
        };
        assert_eq!(
            crate::api::C_GetAttributeValue(TEST_SESSION_HANDLE, public, &mut attribute, 1),
            CKR_OK as CK_RV,
        );
        assert_eq!(attribute.ulValueLen as usize, set.public_key_length());
        let mut signature = sign_slh_dsa(&mut mechanism, private, MESSAGE, set.signature_length());
        assert_eq!(
            verify_slh_dsa(&mut mechanism, public, MESSAGE, &mut signature),
            CKR_OK as CK_RV,
        );
        signature[0] ^= 1;
        assert_eq!(
            verify_slh_dsa(&mut mechanism, public, MESSAGE, &mut signature),
            CKR_SIGNATURE_INVALID as CK_RV,
        );
        for key in [public, private] {
            assert_eq!(
                crate::api::C_DestroyObject(TEST_SESSION_HANDLE, key),
                CKR_OK as CK_RV
            );
        }
    }
    finalize_for_test();
}

#[test]
fn slh_dsa_software_token_import_and_prehash_interoperate() {
    let _guard = slh_dsa_session();
    let set = SlhDsaParameterSet::Shake128f;
    let key = SlhDsaPrivateKey::generate(set).unwrap();
    let mut raw = Zeroizing::new(key.serialized().to_vec());
    let mut class = CKO_PRIVATE_KEY as CK_OBJECT_CLASS;
    let mut key_type = CKK_SLH_DSA as CK_KEY_TYPE;
    let mut id = parameter_set_id(set);
    let mut yes = CK_TRUE as CK_BBOOL;
    let mut template = [
        scalar_attribute(CKA_CLASS as _, &mut class),
        scalar_attribute(CKA_KEY_TYPE as _, &mut key_type),
        scalar_attribute(CKA_PARAMETER_SET as _, &mut id),
        scalar_attribute(CKA_SIGN as _, &mut yes),
        bytes_attribute(CKA_VALUE as _, &mut raw),
    ];
    let mut private = 0;
    let import = |template: &mut [CK_ATTRIBUTE], handle: &mut CK_OBJECT_HANDLE| {
        crate::api::C_CreateObject(
            TEST_SESSION_HANDLE,
            template.as_mut_ptr(),
            template.len() as _,
            handle,
        )
    };
    let last = raw.len() - 1;
    raw[last] ^= 1;
    template[4] = bytes_attribute(CKA_VALUE as _, &mut raw);
    assert_eq!(
        import(&mut template, &mut private),
        CKR_ATTRIBUTE_VALUE_INVALID as CK_RV
    );
    raw[last] ^= 1;
    template[4] = bytes_attribute(CKA_VALUE as _, &mut raw);
    assert_eq!(import(&mut template, &mut private), CKR_OK as CK_RV);

    let mut public_value = key.public_key().to_vec();
    class = CKO_PUBLIC_KEY as _;
    template[0] = scalar_attribute(CKA_CLASS as _, &mut class);
    template[3] = scalar_attribute(CKA_VERIFY as _, &mut yes);
    template[4] = bytes_attribute(CKA_VALUE as _, &mut public_value);
    let mut public = 0;
    assert_eq!(import(&mut template, &mut public), CKR_OK as CK_RV);

    let mut generic_params = CK_HASH_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: CKH_DETERMINISTIC_REQUIRED as _,
        pContext: std::ptr::null_mut(),
        ulContextLen: 0,
        hash: CKM_SHA256 as _,
    };
    let mut generic = CK_MECHANISM {
        mechanism: CKM_HASH_SLH_DSA as _,
        pParameter: std::ptr::from_mut(&mut generic_params).cast(),
        ulParameterLen: std::mem::size_of_val(&generic_params) as _,
    };
    let mut hash_params = CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: CKH_DETERMINISTIC_REQUIRED as _,
        pContext: std::ptr::null_mut(),
        ulContextLen: 0,
    };
    let mut hashed = CK_MECHANISM {
        mechanism: CKM_HASH_SLH_DSA_SHA256 as _,
        pParameter: std::ptr::from_mut(&mut hash_params).cast(),
        ulParameterLen: std::mem::size_of_val(&hash_params) as _,
    };

    let digest = software_key_core::post_quantum::MlDsaPrehash::from_id(1)
        .unwrap()
        .digest(MESSAGE);
    let mut signature = sign_slh_dsa(&mut generic, private, &digest, set.signature_length());
    assert_eq!(
        verify_slh_dsa(&mut hashed, public, MESSAGE, &mut signature),
        CKR_OK as CK_RV
    );
    assert_eq!(
        sign_slh_dsa(&mut hashed, private, MESSAGE, set.signature_length()),
        signature,
    );

    let mut pure = CK_MECHANISM {
        mechanism: CKM_SLH_DSA as _,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(
        verify_slh_dsa(&mut pure, public, MESSAGE, &mut signature),
        CKR_SIGNATURE_INVALID as CK_RV,
    );
    assert_eq!(
        verify_slh_dsa(&mut generic, public, &digest[..31], &mut signature),
        CKR_DATA_LEN_RANGE as CK_RV,
    );

    let mut pure_signature = sign_slh_dsa(&mut pure, private, MESSAGE, set.signature_length());
    assert_eq!(
        crate::api::C_VerifySignatureInit(
            TEST_SESSION_HANDLE,
            &mut pure,
            public,
            pure_signature.as_mut_ptr(),
            pure_signature.len() as _,
        ),
        CKR_OK as CK_RV,
    );
    pure_signature[0] ^= 1;
    for part in MESSAGE.chunks(5) {
        assert_eq!(
            crate::api::C_VerifySignatureUpdate(
                TEST_SESSION_HANDLE,
                part.as_ptr().cast_mut(),
                part.len() as _,
            ),
            CKR_OK as CK_RV,
        );
    }
    assert_eq!(
        crate::api::C_VerifySignatureFinal(TEST_SESSION_HANDLE),
        CKR_OK as CK_RV,
    );
    assert_eq!(
        crate::api::C_VerifySignatureInit(
            TEST_SESSION_HANDLE,
            &mut pure,
            public,
            pure_signature.as_mut_ptr(),
            pure_signature.len() as _,
        ),
        CKR_OK as CK_RV,
    );
    assert_eq!(
        crate::api::C_VerifySignature(
            TEST_SESSION_HANDLE,
            MESSAGE.as_ptr().cast_mut(),
            MESSAGE.len() as _,
        ),
        CKR_SIGNATURE_INVALID as CK_RV,
    );
    finalize_for_test();
}
