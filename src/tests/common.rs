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

#[path = "aes_gcm.rs"]
mod aes_gcm;
#[path = "aes_modes.rs"]
mod aes_modes;
#[path = "api_contracts.rs"]
mod api_contracts;
#[path = "attribute_reader.rs"]
mod attribute_reader;
#[path = "composite_ml_dsa.rs"]
mod composite_ml_dsa;
#[path = "composition.rs"]
mod composition;
#[path = "crypto.rs"]
mod crypto;
#[path = "discovery_configuration.rs"]
mod discovery_configuration;
#[path = "general.rs"]
mod general;
#[path = "hardware.rs"]
#[cfg(feature = "native-hardware")]
mod hardware;
#[path = "hsmauth_administration.rs"]
mod hsmauth_administration;
#[path = "interfaces.rs"]
mod interfaces;
#[path = "key.rs"]
mod key;
#[path = "object.rs"]
mod object;
#[path = "persistence.rs"]
mod persistence;
#[path = "piv_objects.rs"]
mod piv_objects;
#[path = "platform_credentials.rs"]
mod platform_credentials;
#[path = "pqc_matrix.rs"]
mod pqc_matrix;
#[cfg(all(feature = "embedded-virtual-yubikey", not(feature = "abi-tests")))]
#[path = "preview_sign_embedded.rs"]
mod preview_sign_embedded;
#[path = "profiles_and_digests.rs"]
mod profiles_and_digests;
#[path = "projection_and_recovery.rs"]
mod projection_and_recovery;
#[path = "slh_dsa.rs"]
mod slh_dsa;
#[path = "wrap.rs"]
mod wrap;
#[path = "yubihsm_capabilities.rs"]
mod yubihsm_capabilities;
#[path = "yubihsm_commands.rs"]
mod yubihsm_commands;
#[path = "yubihsm_curves.rs"]
mod yubihsm_curves;
#[path = "yubihsm_login.rs"]
mod yubihsm_login;
#[path = "yubihsm_mechanisms.rs"]
mod yubihsm_mechanisms;
#[path = "yubihsm_metadata.rs"]
mod yubihsm_metadata;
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
            let mut info = CK_MECHANISM_INFO::default();
            assert_eq!(
                crate::C_GetMechanismInfo(slot_id, mechanism_type, &mut info),
                CKR_OK as CK_RV
            );
            (mechanism_type, info)
        })
        .collect()
}

fn finalize_for_test() {
    let _ = crate::api::C_Finalize(::std::ptr::null_mut());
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
    fn supports_virtual_piv_pqc(&self) -> bool {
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
        input: crate::piv::SignInput<'_>,
        _pin_policy: u8,
        _ml_dsa: Option<&crate::PqcSignatureParameters>,
    ) -> Result<Vec<u8>, crate::error::Error> {
        let crate::piv::SignInput::Data(input) = input else {
            panic!("expected classical signing input")
        };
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
        input: crate::piv::SignInput<'_>,
        _pin_policy: u8,
        _ml_dsa: Option<&crate::PqcSignatureParameters>,
    ) -> Result<Vec<u8>, crate::error::Error> {
        let crate::piv::SignInput::Data(input) = input else {
            panic!("expected classical signing input")
        };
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

    assert!(first_function_offset + function_count * pointer_size <= std::mem::size_of::<T>());
    for index in 0..function_count {
        let slot = function_list
            .cast::<u8>()
            .wrapping_add(first_function_offset + index * pointer_size)
            .cast::<*const std::ffi::c_void>();
        assert!(
            // SAFETY: the size assertion bounds this aligned function pointer
            // within the provider's initialized static function table.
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
