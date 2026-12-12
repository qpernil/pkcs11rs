//! RFC 10073 vectors and PKCS #11 composite-signature lifecycle contracts.
use super::*;
use crate::{composite_ml_dsa_key_type, composite_ml_dsa_mechanism};
use base64::{Engine, engine::general_purpose::STANDARD};

const MECHANISMS: [(CK_MECHANISM_TYPE, CK_MECHANISM_TYPE); 4] = [
    (
        crate::CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN,
        crate::CKM_PKCS11RS_MLDSA44_P256,
    ),
    (
        crate::CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN,
        crate::CKM_PKCS11RS_MLDSA65_P384,
    ),
    (
        crate::CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN,
        crate::CKM_PKCS11RS_MLDSA87_P384,
    ),
    (
        crate::CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN,
        crate::CKM_PKCS11RS_MLDSA44_ED25519,
    ),
];

fn value(session: CK_SESSION_HANDLE, key: CK_OBJECT_HANDLE) -> Vec<u8> {
    let mut attribute = CK_ATTRIBUTE {
        type_: CKA_VALUE as _,
        pValue: std::ptr::null_mut(),
        ulValueLen: 0,
    };
    assert_eq!(
        crate::api::C_GetAttributeValue(session, key, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    let mut value = vec![0; attribute.ulValueLen as usize];
    attribute.pValue = value.as_mut_ptr().cast();
    assert_eq!(
        crate::api::C_GetAttributeValue(session, key, &mut attribute, 1),
        CKR_OK as CK_RV
    );
    value
}

fn import(
    session: CK_SESSION_HANDLE,
    mechanism: CK_MECHANISM_TYPE,
    private: bool,
    mut bytes: Vec<u8>,
) -> CK_OBJECT_HANDLE {
    let suite = composite_ml_dsa_mechanism(mechanism).unwrap();
    let mut key_type = composite_ml_dsa_key_type(suite);
    let mut class = if private {
        CKO_PRIVATE_KEY
    } else {
        CKO_PUBLIC_KEY
    } as CK_OBJECT_CLASS;
    let mut yes = CK_TRUE as CK_BBOOL;
    let mut template = [
        scalar_attribute(CKA_CLASS as _, &mut class),
        scalar_attribute(CKA_KEY_TYPE as _, &mut key_type),
        scalar_attribute(if private { CKA_SIGN } else { CKA_VERIFY } as _, &mut yes),
        bytes_attribute(CKA_VALUE as _, &mut bytes),
    ];
    let mut key = 0;
    assert_eq!(
        crate::api::C_CreateObject(
            session,
            template.as_mut_ptr(),
            template.len() as _,
            &mut key
        ),
        CKR_OK as CK_RV
    );
    key
}

fn sign(
    session: CK_SESSION_HANDLE,
    mechanism: &mut CK_MECHANISM,
    private: CK_OBJECT_HANDLE,
    message: &mut [u8],
    multipart: bool,
) -> Vec<u8> {
    assert_eq!(
        crate::api::C_SignInit(session, mechanism, private),
        CKR_OK as CK_RV
    );
    if multipart {
        for part in message.chunks_mut(7) {
            assert_eq!(
                crate::api::C_SignUpdate(session, part.as_mut_ptr(), part.len() as _),
                CKR_OK as CK_RV
            );
        }
    }
    let mut length = 0;
    let call = |output, length| {
        if multipart {
            crate::api::C_SignFinal(session, output, length)
        } else {
            crate::api::C_Sign(
                session,
                message.as_mut_ptr(),
                message.len() as _,
                output,
                length,
            )
        }
    };
    let mut call = call;
    assert_eq!(call(std::ptr::null_mut(), &mut length), CKR_OK as CK_RV);
    let maximum = composite_ml_dsa_mechanism(mechanism.mechanism)
        .unwrap()
        .signature_max_length();
    assert_eq!(length as usize, maximum);
    let mut signature = vec![0; maximum];
    length = (maximum - 1) as _;
    assert_eq!(
        call(signature.as_mut_ptr(), &mut length),
        CKR_BUFFER_TOO_SMALL as CK_RV
    );
    assert_eq!(length as usize, maximum);
    assert_eq!(call(signature.as_mut_ptr(), &mut length), CKR_OK as CK_RV);
    signature.truncate(length as usize);
    signature
}

pub(super) fn assert_signatures(
    session: CK_SESSION_HANDLE,
    operation: CK_MECHANISM_TYPE,
    public: CK_OBJECT_HANDLE,
    private: CK_OBJECT_HANDLE,
) {
    for context_length in [0, 255] {
        for hedge in [
            CKH_DETERMINISTIC_REQUIRED,
            CKH_HEDGE_REQUIRED,
            CKH_HEDGE_PREFERRED,
        ] {
            let mut context = vec![0x62; context_length];
            let mut parameters = CK_SIGN_ADDITIONAL_CONTEXT {
                hedgeVariant: hedge as _,
                pContext: context.as_mut_ptr(),
                ulContextLen: context.len() as _,
            };
            let mut mechanism = CK_MECHANISM {
                mechanism: operation,
                pParameter: (&mut parameters as *mut CK_SIGN_ADDITIONAL_CONTEXT).cast(),
                ulParameterLen: std::mem::size_of_val(&parameters) as _,
            };
            let mut message = b"composite provider matrix".to_vec();
            let signature = sign(session, &mut mechanism, private, &mut message, false);
            let mut multipart = sign(session, &mut mechanism, private, &mut message, true);
            if hedge == CKH_DETERMINISTIC_REQUIRED {
                assert_eq!(signature, multipart);
            }
            let suite = composite_ml_dsa_mechanism(operation).unwrap();
            software_key_core::composite_ml_dsa::verify(
                suite,
                &value(session, public),
                &message,
                &context,
                &multipart,
            )
            .unwrap();
            assert_eq!(
                crate::api::C_VerifyInit(session, &mut mechanism, public),
                CKR_OK as CK_RV
            );
            for part in message.chunks_mut(5) {
                assert_eq!(
                    crate::api::C_VerifyUpdate(session, part.as_mut_ptr(), part.len() as _),
                    CKR_OK as CK_RV
                );
            }
            assert_eq!(
                crate::api::C_VerifyFinal(session, multipart.as_mut_ptr(), multipart.len() as _),
                CKR_OK as CK_RV
            );
            for offset in [0, multipart.len() - 1] {
                multipart[offset] ^= 1;
                assert_eq!(
                    crate::api::C_VerifyInit(session, &mut mechanism, public),
                    CKR_OK as CK_RV
                );
                assert_eq!(
                    crate::api::C_Verify(
                        session,
                        message.as_mut_ptr(),
                        message.len() as _,
                        multipart.as_mut_ptr(),
                        multipart.len() as _
                    ),
                    CKR_SIGNATURE_INVALID as CK_RV
                );
                multipart[offset] ^= 1;
            }
        }
    }
}

#[test]
fn composite_ml_dsa_rfc10073_provider_vectors_and_multipart() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        initialize_with_configuration(
            serde_json::json!({"version":1,"hardware":{"discovery":false},"platform":{"enabled":false},"yubihsm":{"urls":[]}})
        ),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let session = TEST_SESSION_HANDLE;
    let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../software-key-core/tests/vectors/rfc10073.json"
    )))
    .unwrap();
    let decode = |value: &serde_json::Value| STANDARD.decode(value.as_str().unwrap()).unwrap();
    let tests = vectors["tests"].as_array().unwrap();
    assert_eq!(MECHANISMS.len(), tests.len());
    for ((_, operation), test) in MECHANISMS.iter().zip(tests) {
        let public = import(session, *operation, false, decode(&test["pk"]));
        let private = import(session, *operation, true, decode(&test["sk"]));
        assert_eq!(value(session, public), decode(&test["pk"]));
        for (field, mut context) in [("s", vec![]), ("sWithContext", decode(&vectors["ctx"]))] {
            let mut parameters = CK_SIGN_ADDITIONAL_CONTEXT {
                hedgeVariant: CKH_DETERMINISTIC_REQUIRED as _,
                pContext: context.as_mut_ptr(),
                ulContextLen: context.len() as _,
            };
            let mut mechanism = CK_MECHANISM {
                mechanism: *operation,
                pParameter: (&mut parameters as *mut CK_SIGN_ADDITIONAL_CONTEXT).cast(),
                ulParameterLen: std::mem::size_of_val(&parameters) as _,
            };
            let mut message = decode(&vectors["m"]);
            let mut signature = decode(&test[field]);
            assert_eq!(
                crate::api::C_VerifyInit(session, &mut mechanism, public),
                CKR_OK as CK_RV
            );
            assert_eq!(
                crate::api::C_Verify(
                    session,
                    message.as_mut_ptr(),
                    message.len() as _,
                    signature.as_mut_ptr(),
                    signature.len() as _
                ),
                CKR_OK as CK_RV
            );
            let generated = sign(session, &mut mechanism, private, &mut message, false);
            let multipart = sign(session, &mut mechanism, private, &mut message, true);
            assert_eq!(generated, multipart);
            let mut multipart = multipart;
            assert_eq!(
                crate::api::C_VerifyInit(session, &mut mechanism, public),
                CKR_OK as CK_RV
            );
            for part in message.chunks_mut(5) {
                assert_eq!(
                    crate::api::C_VerifyUpdate(session, part.as_mut_ptr(), part.len() as _),
                    CKR_OK as CK_RV
                );
            }
            assert_eq!(
                crate::api::C_VerifyFinal(session, multipart.as_mut_ptr(), multipart.len() as _),
                CKR_OK as CK_RV
            );
            for offset in [0, signature.len() - 1] {
                signature[offset] ^= 1;
                assert_eq!(
                    crate::api::C_VerifyInit(session, &mut mechanism, public),
                    CKR_OK as CK_RV
                );
                assert_eq!(
                    crate::api::C_Verify(
                        session,
                        message.as_mut_ptr(),
                        message.len() as _,
                        signature.as_mut_ptr(),
                        signature.len() as _
                    ),
                    CKR_SIGNATURE_INVALID as CK_RV
                );
                signature[offset] ^= 1;
            }
        }
        assert_eq!(
            crate::api::C_DestroyObject(session, public),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_DestroyObject(session, private),
            CKR_OK as CK_RV
        );
    }
    finalize_for_test();
}

#[test]
fn composite_ml_dsa_provider_generation_policy_and_projection() {
    let _guard = TEST_LOCK.lock().unwrap();
    finalize_for_test();
    assert_eq!(
        initialize_with_configuration(
            serde_json::json!({"version":1,"hardware":{"discovery":false},"platform":{"enabled":false},"yubihsm":{"urls":[]}})
        ),
        CKR_OK as CK_RV
    );
    install_software_private_test_session(TEST_SLOT_ID, TEST_SESSION_HANDLE);
    let session = TEST_SESSION_HANDLE;
    for (generation, operation) in MECHANISMS {
        let mut mechanism = CK_MECHANISM {
            mechanism: generation,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut yes = CK_TRUE as CK_BBOOL;
        let mut public_template = [scalar_attribute(CKA_VERIFY as _, &mut yes)];
        let mut private_template = [scalar_attribute(CKA_SIGN as _, &mut yes)];
        let (mut public, mut private) = (0, 0);
        assert_eq!(
            crate::api::C_GenerateKeyPair(
                session,
                &mut mechanism,
                public_template.as_mut_ptr(),
                1,
                private_template.as_mut_ptr(),
                1,
                &mut public,
                &mut private
            ),
            CKR_OK as CK_RV
        );
        let mut projection = CK_MECHANISM {
            mechanism: crate::CKM_PKCS11RS_PROJECT_PUBLIC_KEY,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut projected = 0;
        assert_eq!(
            crate::api::C_DeriveKey(
                session,
                &mut projection,
                private,
                public_template.as_mut_ptr(),
                1,
                &mut projected
            ),
            CKR_OK as CK_RV
        );
        assert_eq!(value(session, projected), value(session, public));
        assert_eq!(
            crate::api::C_DestroyObject(session, projected),
            CKR_OK as CK_RV
        );
        let mut sensitive = CK_ATTRIBUTE {
            type_: CKA_VALUE as _,
            pValue: std::ptr::null_mut(),
            ulValueLen: 0,
        };
        assert_eq!(
            crate::api::C_GetAttributeValue(session, private, &mut sensitive, 1),
            CKR_ATTRIBUTE_SENSITIVE as CK_RV
        );
        mechanism.mechanism = operation;
        let mut message = b"generated composite".to_vec();
        let mut signature = sign(session, &mut mechanism, private, &mut message, false);
        assert_eq!(
            crate::api::C_VerifyInit(session, &mut mechanism, public),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_Verify(
                session,
                message.as_mut_ptr(),
                message.len() as _,
                signature.as_mut_ptr(),
                signature.len() as _
            ),
            CKR_OK as CK_RV
        );
        for (_, other) in MECHANISMS {
            if other == operation {
                continue;
            }
            mechanism.mechanism = other;
            assert_eq!(
                crate::api::C_SignInit(session, &mut mechanism, private),
                CKR_KEY_TYPE_INCONSISTENT as CK_RV
            );
            assert_eq!(
                crate::api::C_VerifyInit(session, &mut mechanism, public),
                CKR_KEY_TYPE_INCONSISTENT as CK_RV
            );
        }
        assert_eq!(
            crate::api::C_DestroyObject(session, public),
            CKR_OK as CK_RV
        );
        assert_eq!(
            crate::api::C_DestroyObject(session, private),
            CKR_OK as CK_RV
        );
    }
    finalize_for_test();
}
