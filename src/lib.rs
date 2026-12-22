#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
// The portable build deliberately removes the native hardware discovery roots,
// leaving their shared protocol implementation dormant but available to tests.
#![cfg_attr(not(feature = "native-hardware"), allow(dead_code, unused_imports))]
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

use num_bigint_dig::BigUint;
use rsa::{
    PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey,
    traits::{PrivateKeyParts, PublicKeyParts},
};
#[cfg(test)]
pub(crate) use software_key_core::software_signing::SignatureScheme;
pub(crate) use software_key_core::{
    composite_ml_dsa::{CompositeMlDsaConstruction, CompositeMlDsaPrivateKey},
    hybrid_kem::{HybridKemConstruction, HybridKemPrivateKey},
    post_quantum::{MlDsaParameterSet, SlhDsaParameterSet, SlhDsaPrivateKey},
    software_key_agreement::{MontgomeryCurve, SoftwareMontgomeryKey},
    software_signing::{EcCurve, EdwardsCurve, KeyKind, SoftwarePublicKey, SoftwareSigningKey},
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    ffi::CStr,
    ptr,
    rc::Rc,
    slice,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use zeroize::Zeroizing;

const MODULE_MANUFACTURER: &str = "Nilsson Crypto Systems";
const MODULE_DESCRIPTION: &str = "pkcs11rs native PKCS#11 module";

type MessageDigest = software_key_core::digest::HashAlgorithm;

fn hash(digest: MessageDigest, data: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(digest.digest(data))
}

fn is_multiple_of<T>(value: T, divisor: T) -> bool
where
    T: Copy + Eq + From<u8> + std::ops::Rem<Output = T>,
{
    divisor != T::from(0) && value % divisor == T::from(0)
}

/// Emit diagnostic output when the configured level includes the message.
macro_rules! log {
    (1, $($arg:tt)*) => {{ tracing::warn!($($arg)*) }};
    (2, $($arg:tt)*) => {{ tracing::trace!($($arg)*) }};
}

macro_rules! ffi_entry_point {
    ($(#[$attribute:meta])* pub fn $name:ident ( $($arg:ident : $typ:ty),* $(,)? ) -> CK_RV $body:block) => {
        $(#[$attribute])*
        #[unsafe(no_mangle)]
        pub extern "C" fn $name($($arg: $typ),*) -> CK_RV {
            crate::logging::ffi_call(stringify!($name), || crate::ffi_boundary(|| $body))
        }
    };
}

pub mod error;
use error::*;

#[cfg(target_os = "ios")]
mod apple;
mod composite_ml_dsa;
use composite_ml_dsa::*;
mod configuration;
mod logging;
#[cfg(any(target_os = "ios", test))]
mod nested_session;
use configuration::{
    JsonConfiguration, ModuleConfiguration, ReservedConfiguration, Scp03KeyMaterialConfiguration,
    SecureChannelConfiguration,
};

mod auth_slots;
mod ccid_auth;
mod key_mechanisms;
mod key_scope;
mod pkcs11_auth;
mod pkcs11_provider;
mod pkcs11_uri;
mod platform_crypto;
mod secure_channel_crypto;
mod slh_dsa_mechanisms;
mod software_key_ops;
mod software_storage;
pub(crate) use software_storage::SoftwareTokenStore;

mod encrypted_private_key;
mod pinentry;
mod private_key;

mod yubico_kdf;
use yubico_kdf::yubico_password_kdf;

#[cfg(any(test, feature = "abi-tests"))]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod certificate_builder;
mod certificate_bundle;
mod certificate_chain;

mod iso7816;
use iso7816::ApduCapabilities;

mod scp03;
mod scp_key_provider;
#[cfg(test)]
use scp03::select_application;
use scp03::{CommandApdu, ResponseApdu, Scp03KeySet, Scp03Session, parse_hex};

mod scp11;
use scp11::{Scp11CertificateCacheKey, Scp11KeySet, Scp11Variant};

mod security_domain;
use security_domain::{
    Client as SecurityDomainClient, Scp03ProvisioningKeys, Scp11Administration, SecurityDomainInfo,
};

mod hsmauth;
use hsmauth::{
    Administration as HsmAuthAdministration, Algorithm as HsmAuthAlgorithm,
    Client as HsmAuthClient, Credential as HsmAuthCredential, Info as HsmAuthInfo,
};

mod ctap;
mod ctap_hid;
mod device;
use ctap::{AuthenticatorInfo, Client as CtapClient, CtapError, CtapTransport};

mod backed_object;
pub mod key_metadata;
pub mod preview_sign;
pub mod storage;

mod piv;
use piv::{Client as PivClient, DeviceInfo as PivDeviceInfo, MetadataPublicKey};

mod oath;
mod openpgp;
use openpgp::{
    Algorithm as OpenPgpAlgorithm, Client as OpenPgpClient, KeyRef as OpenPgpKeyRef,
    PublicKey as OpenPgpPublicKey,
};

mod yubikey;
use yubikey::Client as YubiKeyClient;

mod yubihsm;
use yubihsm::{
    Command as YubiHsmCommand, CommandCode as YubiHsmCommandCode,
    DelegatedObjectParameters as YubiHsmDelegatedObjectParameters,
    DirectAuthenticationAlgorithm as YubiHsmAuthAlgorithm, ObjectInfo as YubiHsmObjectInfo,
    ObjectParameters as YubiHsmObjectParameters,
    Pkcs11AuthenticationMaterial as YubiHsmPkcs11AuthenticationMaterial,
    PublicKey as YubiHsmPublicKey, RsaWrapParameters as YubiHsmRsaWrapParameters,
    SESSION_OBJECT_DERIVE, SESSION_OBJECT_READABLE, SESSION_OBJECT_VERIFY,
    SecureSession as YubiHsmSecureSession, SessionObjectKind as YubiHsmSessionObjectKind,
    SessionObjectSource as YubiHsmSessionObjectSource,
    device_public_key_bytes as get_yubihsm_device_public_key,
    get_device_info as get_yubihsm_device_info, parse_object_id as parse_yubihsm_object_id,
    parse_object_list as parse_yubihsm_object_list,
};

#[allow(dead_code)]
mod yubihsm_object_type {
    pub(super) const YUBIHSM_OPAQUE: u8 = 0x01;
    pub(super) const YUBIHSM_AUTHENTICATION_KEY: u8 = 0x02;
    pub(super) const YUBIHSM_ASYMMETRIC_KEY: u8 = 0x03;
    pub(super) const YUBIHSM_WRAP_KEY: u8 = 0x04;
    pub(super) const YUBIHSM_HMAC_KEY: u8 = 0x05;
    pub(super) const YUBIHSM_TEMPLATE: u8 = 0x06;
    pub(super) const YUBIHSM_OTP_AEAD_KEY: u8 = 0x07;
    pub(super) const YUBIHSM_SYMMETRIC_KEY: u8 = 0x08;
    pub(super) const YUBIHSM_PUBLIC_WRAP_KEY: u8 = 0x09;
    pub(super) const YUBIHSM_PUBLIC_KEY: u8 = YUBIHSM_ASYMMETRIC_KEY | 0x80;
    pub(super) const YUBIHSM_WRAP_KEY_PUBLIC: u8 = YUBIHSM_WRAP_KEY | 0x80;
}
use yubihsm_object_type::*;
#[allow(dead_code)]
mod yubihsm_algorithm {
    pub(super) const YUBIHSM_ALGO_RSA_PKCS1_SHA1: u8 = 1;
    pub(super) const YUBIHSM_ALGO_RSA_PKCS1_SHA256: u8 = 2;
    pub(super) const YUBIHSM_ALGO_RSA_PKCS1_SHA384: u8 = 3;
    pub(super) const YUBIHSM_ALGO_RSA_PKCS1_SHA512: u8 = 4;
    pub(super) const YUBIHSM_ALGO_RSA_PSS_SHA1: u8 = 5;
    pub(super) const YUBIHSM_ALGO_RSA_PSS_SHA256: u8 = 6;
    pub(super) const YUBIHSM_ALGO_RSA_PSS_SHA384: u8 = 7;
    pub(super) const YUBIHSM_ALGO_RSA_PSS_SHA512: u8 = 8;
    pub(super) const YUBIHSM_ALGO_RSA_2048: u8 = 9;
    pub(super) const YUBIHSM_ALGO_RSA_3072: u8 = 10;
    pub(super) const YUBIHSM_ALGO_RSA_4096: u8 = 11;
    pub(super) const YUBIHSM_ALGO_EC_P256: u8 = 12;
    pub(super) const YUBIHSM_ALGO_EC_P384: u8 = 13;
    pub(super) const YUBIHSM_ALGO_EC_P521: u8 = 14;
    pub(super) const YUBIHSM_ALGO_EC_K256: u8 = 15;
    pub(super) const YUBIHSM_ALGO_EC_BP256: u8 = 16;
    pub(super) const YUBIHSM_ALGO_EC_BP384: u8 = 17;
    pub(super) const YUBIHSM_ALGO_EC_BP512: u8 = 18;
    pub(super) const YUBIHSM_ALGO_HMAC_SHA1: u8 = 19;
    pub(super) const YUBIHSM_ALGO_HMAC_SHA256: u8 = 20;
    pub(super) const YUBIHSM_ALGO_HMAC_SHA384: u8 = 21;
    pub(super) const YUBIHSM_ALGO_HMAC_SHA512: u8 = 22;
    pub(super) const YUBIHSM_ALGO_EC_ECDSA_SHA1: u8 = 23;
    pub(super) const YUBIHSM_ALGO_EC_ECDH: u8 = 24;
    pub(super) const YUBIHSM_ALGO_RSA_OAEP_SHA1: u8 = 25;
    pub(super) const YUBIHSM_ALGO_RSA_OAEP_SHA256: u8 = 26;
    pub(super) const YUBIHSM_ALGO_RSA_OAEP_SHA384: u8 = 27;
    pub(super) const YUBIHSM_ALGO_RSA_OAEP_SHA512: u8 = 28;
    pub(super) const YUBIHSM_ALGO_AES128_CCM_WRAP: u8 = 29;
    pub(super) const YUBIHSM_ALGO_OPAQUE_DATA: u8 = 30;
    pub(super) const YUBIHSM_ALGO_OPAQUE_X509_CERTIFICATE: u8 = 31;
    pub(super) const YUBIHSM_ALGO_MGF1_SHA1: u8 = 32;
    pub(super) const YUBIHSM_ALGO_MGF1_SHA256: u8 = 33;
    pub(super) const YUBIHSM_ALGO_MGF1_SHA384: u8 = 34;
    pub(super) const YUBIHSM_ALGO_MGF1_SHA512: u8 = 35;
    pub(super) const YUBIHSM_ALGO_TEMPLATE_SSH: u8 = 36;
    pub(super) const YUBIHSM_ALGO_AES128_YUBICO_OTP: u8 = 37;
    pub(super) const YUBIHSM_ALGO_AES128_YUBICO_AUTHENTICATION: u8 = 38;
    pub(super) const YUBIHSM_ALGO_AES192_YUBICO_OTP: u8 = 39;
    pub(super) const YUBIHSM_ALGO_AES256_YUBICO_OTP: u8 = 40;
    pub(super) const YUBIHSM_ALGO_AES192_CCM_WRAP: u8 = 41;
    pub(super) const YUBIHSM_ALGO_AES256_CCM_WRAP: u8 = 42;
    pub(super) const YUBIHSM_ALGO_EC_ECDSA_SHA256: u8 = 43;
    pub(super) const YUBIHSM_ALGO_EC_ECDSA_SHA384: u8 = 44;
    pub(super) const YUBIHSM_ALGO_EC_ECDSA_SHA512: u8 = 45;
    pub(super) const YUBIHSM_ALGO_ED25519: u8 = 46;
    pub(super) const YUBIHSM_ALGO_EC_P224: u8 = 47;
    pub(super) const YUBIHSM_ALGO_RSA_PKCS1_DECRYPT: u8 = 48;
    pub(super) const YUBIHSM_ALGO_EC_P256_YUBICO_AUTHENTICATION: u8 = 49;
    pub(super) const YUBIHSM_ALGO_AES128: u8 = 50;
    pub(super) const YUBIHSM_ALGO_AES192: u8 = 51;
    pub(super) const YUBIHSM_ALGO_AES256: u8 = 52;
    pub(super) const YUBIHSM_ALGO_AES_ECB: u8 = 53;
    pub(super) const YUBIHSM_ALGO_AES_CBC: u8 = 54;
    pub(super) const YUBIHSM_ALGO_AES_KWP: u8 = 55;
    pub(super) const YUBIHSM_ALGO_X25519: u8 = 56;
    pub(super) const YUBIHSM_ALGO_X448: u8 = 57;
    pub(super) const YUBIHSM_ALGO_ED448: u8 = 58;
    pub(super) const YUBIHSM_ALGO_ML_DSA_44: u8 = 59;
    pub(super) const YUBIHSM_ALGO_ML_DSA_65: u8 = 60;
    pub(super) const YUBIHSM_ALGO_ML_DSA_87: u8 = 61;
    pub(super) const YUBIHSM_ALGO_ML_KEM_512: u8 = 62;
    pub(super) const YUBIHSM_ALGO_ML_KEM_768: u8 = 63;
    pub(super) const YUBIHSM_ALGO_ML_KEM_1024: u8 = 64;
    pub(super) const YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256: u8 = 65;
    pub(super) const YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519: u8 = 66;
    pub(super) const YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384: u8 = 67;
}
use yubihsm_algorithm::*;

const YUBICO_BASE_VENDOR: CK_KEY_TYPE = 0x5955_4200;
const CKK_YUBICO_AES128_CCM_WRAP: CK_KEY_TYPE = CKK_VENDOR_DEFINED as CK_KEY_TYPE
    | YUBICO_BASE_VENDOR
    | YUBIHSM_ALGO_AES128_CCM_WRAP as CK_KEY_TYPE;
const CKK_YUBICO_AES192_CCM_WRAP: CK_KEY_TYPE = CKK_VENDOR_DEFINED as CK_KEY_TYPE
    | YUBICO_BASE_VENDOR
    | YUBIHSM_ALGO_AES192_CCM_WRAP as CK_KEY_TYPE;
const CKK_YUBICO_AES256_CCM_WRAP: CK_KEY_TYPE = CKK_VENDOR_DEFINED as CK_KEY_TYPE
    | YUBICO_BASE_VENDOR
    | YUBIHSM_ALGO_AES256_CCM_WRAP as CK_KEY_TYPE;
const CKM_YUBICO_AES_CCM_WRAP: CK_MECHANISM_TYPE = CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE
    | YUBICO_BASE_VENDOR as CK_MECHANISM_TYPE
    | YUBIHSM_WRAP_KEY as CK_MECHANISM_TYPE;
const CKM_YUBICO_RSA_WRAP: CK_MECHANISM_TYPE = CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE
    | YUBICO_BASE_VENDOR as CK_MECHANISM_TYPE
    | YUBIHSM_PUBLIC_WRAP_KEY as CK_MECHANISM_TYPE;

#[repr(C)]
#[derive(Debug, Copy, Clone)]
struct CKM_YUBICO_AES_CCM_WRAP_PARAMS {
    format: CK_ULONG,
}

const CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_SYMMETRIC: CK_KEY_TYPE =
    CKK_VENDOR_DEFINED as CK_KEY_TYPE | YUBICO_BASE_VENDOR | 38;
const CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_ASYMMETRIC: CK_KEY_TYPE =
    CKK_VENDOR_DEFINED as CK_KEY_TYPE | YUBICO_BASE_VENDOR | 39;
const CKK_YUBICO_HSMAUTH_CREDENTIAL_SYMMETRIC: CK_KEY_TYPE =
    CKK_VENDOR_DEFINED as CK_KEY_TYPE | YUBICO_BASE_VENDOR | 0x100;
const CKK_YUBICO_HSMAUTH_CREDENTIAL_ASYMMETRIC: CK_KEY_TYPE =
    CKK_VENDOR_DEFINED as CK_KEY_TYPE | YUBICO_BASE_VENDOR | 0x101;
const CKA_YUBICO_HSMAUTH_RETRIES: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE | 0x5902;
const CKA_YUBICO_HSMAUTH_TOUCH_REQUIRED: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE | 0x5903;
const CKA_YUBICO_TOUCH_POLICY: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE + YUBICO_BASE_VENDOR + 1;
const CKA_YUBICO_PIN_POLICY: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE + YUBICO_BASE_VENDOR + 2;
const CKA_PKCS11RS_PIV_OBJECT_TAG: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE | 0x5056;

/// Generate a FIDO credential carrying an experimental previewSign
/// registration.
pub const CKM_PKCS11RS_PREVIEW_SIGN_KEY_PAIR_GEN: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0001;
/// Derive one software-described previewSign verification/signing key.
pub const CKM_PKCS11RS_PREVIEW_SIGN_DERIVE: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0002;
/// Sign caller-supplied bytes through a previewSign GetAssertion operation.
pub const CKM_PKCS11RS_PREVIEW_SIGN: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0003;
/// Project the public component of a private key into a public session object.
pub const CKM_PKCS11RS_PROJECT_PUBLIC_KEY: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0004;
/// Return one exact CTAP GetAssertion response for a resident FIDO credential.
pub const CKM_PKCS11RS_FIDO_ASSERTION: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0005;
/// Generate a TOTP using the standard OTP parameter and result structures.
pub const CKM_PKCS11RS_TOTP: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0007;
/// Generate SHA1/SHA256/SHA512 HOTP using the standard OTP parameter/result structures.
pub const CKM_PKCS11RS_HOTP: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0008;
/// TOTP credentials held by the OATH application.
pub const CKK_PKCS11RS_TOTP: CK_KEY_TYPE = CKK_VENDOR_DEFINED as CK_KEY_TYPE | 0x5053_0002;
/// Uniform SHA1/SHA256/SHA512 HOTP view; SHA1 also retains its standard view.
pub const CKK_PKCS11RS_HOTP: CK_KEY_TYPE = CKK_VENDOR_DEFINED as CK_KEY_TYPE | 0x5053_0003;
/// OATH hash algorithm: CKM_SHA_1, CKM_SHA256, or CKM_SHA512.
pub const CKA_PKCS11RS_OATH_HASH: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE | 0x5053_0007;
/// Require physical touch for OATH calculations (creation only).
pub const CKA_PKCS11RS_OATH_TOUCH_REQUIRED: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE | 0x5053_0008;
/// Atomically prefix an ECDH secret and apply a mandatory ANSI X9.63 KDF.
pub const CKM_PKCS11RS_PREFIXED_ECDH_DERIVE: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0006;
pub const CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0020;
pub const CKM_PKCS11RS_MLDSA44_P256: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0021;
pub const CKK_PKCS11RS_MLDSA44_P256: CK_KEY_TYPE = CKK_VENDOR_DEFINED as CK_KEY_TYPE | 0x5053_0020;
pub const CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0022;
pub const CKM_PKCS11RS_MLDSA65_P384: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0023;
pub const CKK_PKCS11RS_MLDSA65_P384: CK_KEY_TYPE = CKK_VENDOR_DEFINED as CK_KEY_TYPE | 0x5053_0021;
pub const CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0024;
pub const CKM_PKCS11RS_MLDSA87_P384: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0025;
pub const CKK_PKCS11RS_MLDSA87_P384: CK_KEY_TYPE = CKK_VENDOR_DEFINED as CK_KEY_TYPE | 0x5053_0022;
pub const CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0026;
pub const CKM_PKCS11RS_MLDSA44_ED25519: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0027;
pub const CKK_PKCS11RS_MLDSA44_ED25519: CK_KEY_TYPE =
    CKK_VENDOR_DEFINED as CK_KEY_TYPE | 0x5053_0023;

pub const CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0010;
pub const CKM_PKCS11RS_MLKEM768_P256: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0011;
pub const CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0012;
pub const CKM_PKCS11RS_MLKEM768_X25519: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0013;
pub const CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0014;
pub const CKM_PKCS11RS_MLKEM1024_P384: CK_MECHANISM_TYPE =
    CKM_VENDOR_DEFINED as CK_MECHANISM_TYPE | 0x5053_0015;

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct PKCS11RS_BYTE_BUFFER {
    pub pValue: *const CK_BYTE,
    pub ulValueLen: CK_ULONG,
}

impl PKCS11RS_BYTE_BUFFER {
    fn from_slice(value: &[CK_BYTE]) -> Self {
        Self {
            pValue: value.as_ptr(),
            ulValueLen: value.len() as CK_ULONG,
        }
    }

    /// # Safety
    /// Each buffer must satisfy the readability contract of as_slice.
    unsafe fn read_three<'a>(
        first: &'a Self,
        second: &'a Self,
        third: &'a Self,
    ) -> Result<[&'a [CK_BYTE]; 3], Error> {
        // SAFETY: all three ranges are covered by the caller for the same borrow.
        unsafe { Ok([first.as_slice()?, second.as_slice()?, third.as_slice()?]) }
    }

    /// # Safety
    /// A nonempty buffer must point to initialized bytes that are readable
    /// and remain valid and immutable for the lifetime of the returned slice.
    unsafe fn as_slice(&self) -> Result<&[CK_BYTE], Error> {
        // SAFETY: The caller guarantees the declared buffer is readable for the borrow of self.
        unsafe { from_raw_parts(self.pValue, self.ulValueLen as usize) }
    }
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS {
    pub kdf: CK_EC_KDF_TYPE,
    pub sharedData: PKCS11RS_BYTE_BUFFER,
    pub publicData: PKCS11RS_BYTE_BUFFER,
    pub prefixData: PKCS11RS_BYTE_BUFFER,
}

/// Key type used by generated and imported previewSign registration objects.
pub const CKK_PKCS11RS_PREVIEW_SIGN_REGISTRATION: CK_KEY_TYPE =
    CKK_VENDOR_DEFINED as CK_KEY_TYPE | 0x5053_0001;
pub const CKK_PKCS11RS_MLKEM768_P256: CK_KEY_TYPE = CKK_VENDOR_DEFINED as CK_KEY_TYPE | 0x5053_0010;
pub const CKK_PKCS11RS_MLKEM768_X25519: CK_KEY_TYPE =
    CKK_VENDOR_DEFINED as CK_KEY_TYPE | 0x5053_0011;
pub const CKK_PKCS11RS_MLKEM1024_P384: CK_KEY_TYPE =
    CKK_VENDOR_DEFINED as CK_KEY_TYPE | 0x5053_0012;
/// Import: canonical registration CBOR or versioned WebAuthn export JSON.
/// Readback: canonical `PreviewSignRegistration` CBOR wrapper.
pub const CKA_PKCS11RS_PREVIEW_SIGN_REGISTRATION: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE | 0x5053_0001;
/// Canonical `PreviewSignDerivedKeyRecord` CBOR wrapper.
pub const CKA_PKCS11RS_PREVIEW_SIGN_DERIVED_KEY: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE | 0x5053_0002;
/// UTF-8 relying-party identifier required by CTAP GetAssertion.
pub const CKA_PKCS11RS_FIDO_RP_ID: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE | 0x5053_0003;
/// RFC 7512 URI computed for an existing object in its containing slot.
pub const CKA_PKCS11RS_URI: CK_ATTRIBUTE_TYPE =
    CKA_VENDOR_DEFINED as CK_ATTRIBUTE_TYPE | 0x5053_0004;

fn is_hmac_key_type(key_type: CK_KEY_TYPE) -> bool {
    matches!(
        key_type,
        x if x == CKK_SHA_1_HMAC as CK_KEY_TYPE
            || x == CKK_SHA224_HMAC as CK_KEY_TYPE
            || x == CKK_SHA256_HMAC as CK_KEY_TYPE
            || x == CKK_SHA384_HMAC as CK_KEY_TYPE
            || x == CKK_SHA512_HMAC as CK_KEY_TYPE
    )
}

fn is_montgomery_key_type(key_type: CK_KEY_TYPE) -> bool {
    key_type == CKK_EC_MONTGOMERY as CK_KEY_TYPE
}

fn is_yubihsm_ccm_wrap(algorithm: u8) -> bool {
    matches!(
        algorithm,
        YUBIHSM_ALGO_AES128_CCM_WRAP | YUBIHSM_ALGO_AES192_CCM_WRAP | YUBIHSM_ALGO_AES256_CCM_WRAP
    )
}

fn is_yubihsm_aes(algorithm: u8) -> bool {
    matches!(
        algorithm,
        YUBIHSM_ALGO_AES128 | YUBIHSM_ALGO_AES192 | YUBIHSM_ALGO_AES256
    )
}

fn is_yubihsm_hmac(algorithm: u8) -> bool {
    matches!(
        algorithm,
        YUBIHSM_ALGO_HMAC_SHA1
            | YUBIHSM_ALGO_HMAC_SHA256
            | YUBIHSM_ALGO_HMAC_SHA384
            | YUBIHSM_ALGO_HMAC_SHA512
    )
}

fn yubihsm_capability(capabilities: &[u8; 8], bit: usize) -> bool {
    capabilities[7 - bit / 8] & (1 << (bit % 8)) != 0
}

fn set_yubihsm_capability(capabilities: &mut [u8; 8], bit: usize, enabled: bool) {
    let mask = 1 << (bit % 8);
    if enabled {
        capabilities[7 - bit / 8] |= mask;
    } else {
        capabilities[7 - bit / 8] &= !mask;
    }
}

fn yubihsm_capabilities(bits: &[usize]) -> [u8; 8] {
    let mut capabilities = [0; 8];
    for bit in bits {
        capabilities[7 - bit / 8] |= 1 << (bit % 8);
    }
    capabilities
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct YubiHsmPkcs11Attributes {
    encapsulate: bool,
    decapsulate: bool,
    encrypt: bool,
    decrypt: bool,
    sign: bool,
    verify: bool,
    derive: bool,
    wrap: bool,
    unwrap: bool,
    extractable: bool,
}

/// Software operations on public material, independent of native private permissions.
fn yubihsm_public_defaults(key_type: CK_KEY_TYPE) -> YubiHsmPkcs11Attributes {
    YubiHsmPkcs11Attributes {
        encrypt: key_type == CKK_RSA as CK_KEY_TYPE,
        verify: matches!(key_type, x if x == CKK_RSA as CK_KEY_TYPE
            || x == CKK_EC as CK_KEY_TYPE || x == CKK_EC_EDWARDS as CK_KEY_TYPE
            || composite_ml_dsa_key_construction(x).is_some()
            || x == CKK_ML_DSA as CK_KEY_TYPE),
        encapsulate: matches!(key_type, x if x == CKK_ML_KEM as CK_KEY_TYPE
            || x == CKK_PKCS11RS_MLKEM768_P256 || x == CKK_PKCS11RS_MLKEM768_X25519
            || x == CKK_PKCS11RS_MLKEM1024_P384),
        extractable: true,
        ..YubiHsmPkcs11Attributes::default()
    }
}

fn yubihsm_capabilities_to_attributes(
    object_type: u8,
    algorithm: u8,
    capabilities: &[u8; 8],
) -> YubiHsmPkcs11Attributes {
    let mut attributes = YubiHsmPkcs11Attributes {
        extractable: yubihsm_capability(capabilities, 0x10),
        ..YubiHsmPkcs11Attributes::default()
    };
    match object_type {
        YUBIHSM_ASYMMETRIC_KEY => {
            if is_yubihsm_rsa(algorithm) {
                attributes.sign = yubihsm_capability(capabilities, 0x05)
                    || yubihsm_capability(capabilities, 0x06);
                attributes.decrypt = yubihsm_capability(capabilities, 0x09)
                    || yubihsm_capability(capabilities, 0x0a);
            } else if yubihsm_composite_ml_dsa(algorithm).is_some() {
                attributes.sign = yubihsm_capability(capabilities, 0x3f);
            } else if yubihsm_ml_dsa(algorithm).is_some() {
                attributes.sign = yubihsm_capability(capabilities, 0x3a);
            } else if yubihsm_ml_kem(algorithm).is_some() {
                attributes.decapsulate = yubihsm_capability(capabilities, 0x3c);
            } else if yubihsm_hybrid_kem(algorithm).is_some() {
                attributes.decapsulate = yubihsm_capability(capabilities, 0x3e);
            } else if is_yubihsm_edwards(algorithm) {
                attributes.sign = yubihsm_capability(capabilities, 0x08);
            } else if is_yubihsm_ec(algorithm) {
                attributes.sign = yubihsm_capability(capabilities, 0x07);
                attributes.derive = yubihsm_capability(capabilities, 0x0b)
                    || yubihsm_capability(capabilities, 0x38);
            } else if is_yubihsm_montgomery(algorithm) {
                attributes.derive = yubihsm_capability(capabilities, 0x0b)
                    || yubihsm_capability(capabilities, 0x38);
            }
        }
        YUBIHSM_PUBLIC_KEY | YUBIHSM_WRAP_KEY_PUBLIC => {
            attributes = yubihsm_public_defaults(crate::backend::yubihsm_key_type(algorithm));
        }
        YUBIHSM_WRAP_KEY if is_yubihsm_rsa(algorithm) || is_yubihsm_ccm_wrap(algorithm) => {
            attributes.wrap = yubihsm_capability(capabilities, 0x0c);
            attributes.unwrap = yubihsm_capability(capabilities, 0x0d);
            if is_yubihsm_ccm_wrap(algorithm) {
                attributes.encrypt = yubihsm_capability(capabilities, 0x25);
                attributes.decrypt = yubihsm_capability(capabilities, 0x26);
            }
        }
        YUBIHSM_PUBLIC_WRAP_KEY => {
            attributes.extractable = true;
            if is_yubihsm_rsa(algorithm) {
                attributes.wrap = yubihsm_capability(capabilities, 0x0c);
            }
        }
        YUBIHSM_HMAC_KEY if is_yubihsm_hmac(algorithm) => {
            attributes.sign = yubihsm_capability(capabilities, 0x16);
            attributes.verify = yubihsm_capability(capabilities, 0x17);
        }
        YUBIHSM_SYMMETRIC_KEY if is_yubihsm_aes(algorithm) => {
            attributes.encrypt =
                yubihsm_capability(capabilities, 0x33) || yubihsm_capability(capabilities, 0x35);
            attributes.decrypt = yubihsm_capability(capabilities, 0x32)
                || yubihsm_capability(capabilities, 0x34)
                || yubihsm_capability(capabilities, 0x33);
            attributes.sign = yubihsm_capability(capabilities, 0x33);
            attributes.verify = attributes.sign;
            attributes.derive = attributes.sign;
        }
        _ => {}
    }
    attributes
}

fn yubihsm_attributes_to_capabilities(
    object_type: u8,
    algorithm: u8,
    attributes: YubiHsmPkcs11Attributes,
) -> [u8; 8] {
    let mut bits = Vec::new();
    match object_type {
        YUBIHSM_ASYMMETRIC_KEY => {
            if attributes.sign {
                if is_yubihsm_rsa(algorithm) {
                    bits.extend([0x05, 0x06]);
                } else if yubihsm_composite_ml_dsa(algorithm).is_some() {
                    bits.push(0x3f);
                } else if yubihsm_ml_dsa(algorithm).is_some() {
                    bits.push(0x3a);
                } else if is_yubihsm_edwards(algorithm) {
                    bits.push(0x08);
                } else if is_yubihsm_ec(algorithm) {
                    bits.push(0x07);
                }
            }
            if yubihsm_ml_kem(algorithm).is_some() {
                if attributes.encapsulate {
                    bits.push(0x3b);
                }
                if attributes.decapsulate {
                    bits.push(0x3c);
                }
            }
            if yubihsm_hybrid_kem(algorithm).is_some() {
                if attributes.encapsulate {
                    bits.push(0x3d);
                }
                if attributes.decapsulate {
                    bits.push(0x3e);
                }
            }
            if attributes.decrypt && is_yubihsm_rsa(algorithm) {
                bits.extend([0x09, 0x0a]);
            }
            if attributes.derive && (is_yubihsm_ec(algorithm) || is_yubihsm_montgomery(algorithm)) {
                bits.push(0x0b);
            }
        }
        YUBIHSM_WRAP_KEY if is_yubihsm_rsa(algorithm) || is_yubihsm_ccm_wrap(algorithm) => {
            if attributes.wrap {
                bits.push(0x0c);
            }
            if attributes.unwrap {
                bits.push(0x0d);
            }
            if attributes.encrypt && is_yubihsm_ccm_wrap(algorithm) {
                bits.push(0x25);
            }
            if attributes.decrypt && is_yubihsm_ccm_wrap(algorithm) {
                bits.push(0x26);
            }
        }
        YUBIHSM_PUBLIC_WRAP_KEY => {
            if attributes.wrap && is_yubihsm_rsa(algorithm) {
                bits.push(0x0c);
            }
        }
        YUBIHSM_HMAC_KEY if is_yubihsm_hmac(algorithm) => {
            if attributes.sign {
                bits.push(0x16);
            }
            if attributes.verify {
                bits.push(0x17);
            }
        }
        YUBIHSM_SYMMETRIC_KEY if is_yubihsm_aes(algorithm) => {
            if attributes.encrypt {
                bits.extend([0x33, 0x35]);
            }
            if attributes.decrypt {
                bits.extend([0x32, 0x34]);
            }
            if attributes.sign || attributes.verify || attributes.derive {
                bits.push(0x33);
            }
        }
        _ => {}
    }
    if attributes.extractable
        && !matches!(
            object_type,
            YUBIHSM_PUBLIC_KEY | YUBIHSM_WRAP_KEY_PUBLIC | YUBIHSM_PUBLIC_WRAP_KEY
        )
    {
        bits.push(0x10);
    }
    yubihsm_capabilities(&bits)
}

fn is_yubihsm_rsa(algorithm: u8) -> bool {
    matches!(
        algorithm,
        YUBIHSM_ALGO_RSA_2048 | YUBIHSM_ALGO_RSA_3072 | YUBIHSM_ALGO_RSA_4096
    )
}

fn is_yubihsm_ec(algorithm: u8) -> bool {
    matches!(
        algorithm,
        YUBIHSM_ALGO_EC_P224
            | YUBIHSM_ALGO_EC_P256
            | YUBIHSM_ALGO_EC_P384
            | YUBIHSM_ALGO_EC_P521
            | YUBIHSM_ALGO_EC_K256
            | YUBIHSM_ALGO_EC_BP256
            | YUBIHSM_ALGO_EC_BP384
            | YUBIHSM_ALGO_EC_BP512
    )
}

fn is_yubihsm_montgomery(algorithm: u8) -> bool {
    matches!(algorithm, YUBIHSM_ALGO_X25519 | YUBIHSM_ALGO_X448)
}

fn yubihsm_ml_dsa(algorithm: u8) -> Option<software_key_core::post_quantum::MlDsaParameterSet> {
    use software_key_core::post_quantum::MlDsaParameterSet::*;
    match algorithm {
        YUBIHSM_ALGO_ML_DSA_44 => Some(MlDsa44),
        YUBIHSM_ALGO_ML_DSA_65 => Some(MlDsa65),
        YUBIHSM_ALGO_ML_DSA_87 => Some(MlDsa87),
        _ => None,
    }
}
fn yubihsm_ml_kem(algorithm: u8) -> Option<software_key_core::post_quantum::MlKemParameterSet> {
    use software_key_core::post_quantum::MlKemParameterSet::*;
    match algorithm {
        YUBIHSM_ALGO_ML_KEM_512 => Some(MlKem512),
        YUBIHSM_ALGO_ML_KEM_768 => Some(MlKem768),
        YUBIHSM_ALGO_ML_KEM_1024 => Some(MlKem1024),
        _ => None,
    }
}
fn yubihsm_hybrid_kem(algorithm: u8) -> Option<HybridKemConstruction> {
    match algorithm {
        YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256 => Some(HybridKemConstruction::MlKem768P256),
        YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519 => Some(HybridKemConstruction::MlKem768X25519),
        YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384 => Some(HybridKemConstruction::MlKem1024P384),
        _ => None,
    }
}

fn yubihsm_has_virtual_extensions(algorithms: &[u8]) -> bool {
    algorithms.iter().any(|algorithm| {
        yubihsm_composite_ml_dsa(*algorithm).is_some()
            || matches!(
                *algorithm,
                YUBIHSM_ALGO_X25519
                    | YUBIHSM_ALGO_X448
                    | YUBIHSM_ALGO_ED448
                    | YUBIHSM_ALGO_ML_DSA_44
                    | YUBIHSM_ALGO_ML_DSA_65
                    | YUBIHSM_ALGO_ML_DSA_87
                    | YUBIHSM_ALGO_ML_KEM_512
                    | YUBIHSM_ALGO_ML_KEM_768
                    | YUBIHSM_ALGO_ML_KEM_1024
                    | YUBIHSM_ALGO_HYBRID_ML_KEM_768_P256
                    | YUBIHSM_ALGO_HYBRID_ML_KEM_768_X25519
                    | YUBIHSM_ALGO_HYBRID_ML_KEM_1024_P384
            )
    })
}

fn is_yubihsm_edwards(algorithm: u8) -> bool {
    matches!(algorithm, YUBIHSM_ALGO_ED25519 | YUBIHSM_ALGO_ED448)
}

fn yubihsm_ec_parameters(algorithm: u8) -> Option<&'static [u8]> {
    match algorithm {
        YUBIHSM_ALGO_EC_P224 => Some(&[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x21]),
        YUBIHSM_ALGO_EC_P256 => Some(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
        YUBIHSM_ALGO_EC_P384 => Some(&[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]),
        YUBIHSM_ALGO_EC_P521 => Some(&[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23]),
        YUBIHSM_ALGO_EC_K256 => Some(&[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a]),
        YUBIHSM_ALGO_EC_BP256 => Some(&[
            0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07,
        ]),
        YUBIHSM_ALGO_EC_BP384 => Some(&[
            0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b,
        ]),
        YUBIHSM_ALGO_EC_BP512 => Some(&[
            0x06, 0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d,
        ]),
        YUBIHSM_ALGO_ED25519 => Some(&[0x06, 0x03, 0x2b, 0x65, 0x70]),
        YUBIHSM_ALGO_ED448 => Some(&[0x06, 0x03, 0x2b, 0x65, 0x71]),
        YUBIHSM_ALGO_X25519 => Some(&[
            0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
        ]),
        YUBIHSM_ALGO_X448 => Some(&[0x06, 0x03, 0x2b, 0x65, 0x6f]),
        _ => None,
    }
}

fn der_octet_string(value: &[u8]) -> Option<Vec<u8>> {
    let mut encoded = Vec::with_capacity(value.len() + 3);
    encoded.push(0x04);
    if value.len() < 128 {
        encoded.push(value.len() as u8);
    } else if value.len() <= u8::MAX as usize {
        encoded.extend_from_slice(&[0x81, value.len() as u8]);
    } else {
        return None;
    }
    encoded.extend_from_slice(value);
    Some(encoded)
}

fn der_octet_string_value(value: &[u8]) -> Option<&[u8]> {
    if value.first().copied()? != 0x04 {
        return None;
    }
    let (length, offset) = match value.get(1).copied()? {
        length @ 0..=127 => (length as usize, 2usize),
        0x81 => (value.get(2).copied()? as usize, 3usize),
        _ => return None,
    };
    value
        .get(offset..offset.checked_add(length)?)
        .filter(|_| offset + length == value.len())
}

fn piv_ecdsa_signature(signature: &[u8], coordinate_length: usize) -> Result<Vec<u8>, Error> {
    ecdsa_der_to_raw(signature, coordinate_length)
}

pub mod pkcs11 {
    #![allow(
        dead_code,
        non_camel_case_types,
        non_snake_case,
        non_upper_case_globals
    )]

    include!("pkcs11.rs");
}
use pkcs11::*;

// These pointer-free bindgen records accept an all-zero default.
macro_rules! default_info {
    ($($ty:ty),+) => { $(
        impl Default for $ty {
            fn default() -> Self {
                // SAFETY: the listed records contain only integers, byte
                // arrays and CK_VERSION pairs. All permit the zero bit pattern.
                unsafe { std::mem::zeroed() }
            }
        }
    )+ };
}
default_info!(
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CK_SESSION_INFO,
    CK_MECHANISM_INFO
);

#[cfg(test)]
mod test;

fn str_pad(src: &str, dst: &mut [u8]) {
    let end = src.floor_char_boundary(dst.len());
    dst[..end].copy_from_slice(&src.as_bytes()[..end]);
    dst[end..].fill(b' ');
}

#[test]
fn fixed_fields_truncate_on_utf8_boundaries() {
    let mut field = [0; 4];
    for (input, expected) in [
        ("ab€", "ab  "),
        ("a€!", "a€"),
        ("abcde", "abcd"),
        ("x", "x   "),
    ] {
        str_pad(input, &mut field);
        assert_eq!(std::str::from_utf8(&field).unwrap(), expected);
    }
}

fn lock_context_read() -> Result<pkcs11_provider::ContextRead, Error> {
    if let Some(context) = pkcs11_provider::selected_context() {
        return Ok(pkcs11_provider::ContextRead::Private(context));
    }
    match MODULE_CONTEXT.try_read() {
        Ok(guard) => Ok(pkcs11_provider::ContextRead::Global(guard)),
        Err(std::sync::TryLockError::WouldBlock) => Err(CKR_CRYPTOKI_NOT_INITIALIZED.into()),
        Err(std::sync::TryLockError::Poisoned(_)) => Err(CKR_MUTEX_BAD.into()),
    }
}

fn lock_context_write() -> Result<std::sync::RwLockWriteGuard<'static, Option<ModuleContext>>, Error>
{
    match MODULE_CONTEXT.try_write() {
        Ok(guard) => Ok(guard),
        Err(std::sync::TryLockError::WouldBlock) => Err(CKR_FUNCTION_FAILED.into()),
        Err(std::sync::TryLockError::Poisoned(_)) => Err(CKR_MUTEX_BAD.into()),
    }
}

#[cfg(test)]
fn lock_context() -> Result<std::sync::RwLockWriteGuard<'static, Option<ModuleContext>>, Error> {
    MODULE_CONTEXT
        .write()
        .map_err(|_| Error::from(CKR_MUTEX_BAD))
}

fn with_context<T>(f: impl FnOnce(&ModuleContext) -> Result<T, Error>) -> Result<T, Error> {
    let guard = lock_context_read()?;
    let ctx = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    f(ctx)
}

fn register_session_slot_in_context(
    ctx: &ModuleContext,
    session_handle: CK_SESSION_HANDLE,
    slot_id: CK_SLOT_ID,
) -> Result<(), Error> {
    ctx.slot_contexts
        .write()
        .map_err(|_| Error::from(CKR_MUTEX_BAD))?
        .register_session(session_handle, slot_id)
}

#[cfg(test)]
fn register_session_slot(
    session_handle: CK_SESSION_HANDLE,
    slot_id: CK_SLOT_ID,
) -> Result<(), Error> {
    with_context(|ctx| register_session_slot_in_context(ctx, session_handle, slot_id))
}

fn unregister_session_slot_in_context(
    ctx: &ModuleContext,
    session_handle: CK_SESSION_HANDLE,
) -> Result<(), Error> {
    ctx.slot_contexts
        .write()
        .map_err(|_| Error::from(CKR_MUTEX_BAD))?
        .unregister_session(session_handle);
    Ok(())
}

fn unregister_session_slots_in_context(
    ctx: &ModuleContext,
    session_handles: &HashSet<CK_SESSION_HANDLE>,
) -> Result<(), Error> {
    let mut slot_contexts = ctx
        .slot_contexts
        .write()
        .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
    for session_handle in session_handles {
        slot_contexts.unregister_session(*session_handle);
    }
    Ok(())
}

fn slot_context(
    ctx: &ModuleContext,
    slot_id: CK_SLOT_ID,
    missing: CK_RV,
) -> Result<Arc<Mutex<SlotContext>>, Error> {
    // A client may use a known slot ID immediately after C_Initialize.
    // C_GetSlotList is not a prerequisite for other slot operations.
    ctx.init()?;
    let child = ctx
        .slot_contexts
        .read()
        .map_err(|_| Error::from(CKR_MUTEX_BAD))?
        .get(&slot_id)
        .cloned()
        .ok_or_else(|| Error::from(missing))?;
    if !ctx.slot_is_visible(&*child.lock().map_err(|_| CKR_MUTEX_BAD)?) {
        return Err(missing.into());
    }
    Ok(child)
}

fn session_slot_context(
    ctx: &ModuleContext,
    session_handle: CK_SESSION_HANDLE,
) -> Result<Arc<Mutex<SlotContext>>, Error> {
    let slot_contexts = ctx
        .slot_contexts
        .read()
        .map_err(|_| Error::from(CKR_MUTEX_BAD))?;
    let slot_id = slot_contexts
        .session_slot(session_handle)
        .ok_or(CKR_SESSION_HANDLE_INVALID)?;
    slot_contexts
        .get(&slot_id)
        .cloned()
        .ok_or(CKR_SESSION_HANDLE_INVALID.into())
}

fn with_slot_context<T: Send>(
    slot_id: CK_SLOT_ID,
    f: impl FnOnce(&SlotContext) -> Result<T, Error>,
) -> Result<T, Error> {
    let guard = lock_context_read()?;
    let ctx = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let child = slot_context(ctx, slot_id, CKR_SLOT_ID_INVALID as CK_RV)?;
    let child = child.lock().map_err(|_| Error::from(CKR_MUTEX_BAD))?;
    let device = child.device.clone();
    let device_operation_kind = child.slot.device_operation_kind();
    let _device_operation = device
        .as_ref()
        .map(|device| device.lock_operation(device_operation_kind))
        .transpose()?;
    f(&child)
}

fn with_slot_context_mut<T: Send>(
    slot_id: CK_SLOT_ID,
    f: impl FnOnce(&mut SlotContext) -> Result<T, Error>,
) -> Result<T, Error> {
    let guard = lock_context_read()?;
    let ctx = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    with_slot_context_mut_in_context(ctx, slot_id, f)
}

fn with_slot_context_mut_in_context<T: Send>(
    ctx: &ModuleContext,
    slot_id: CK_SLOT_ID,
    f: impl FnOnce(&mut SlotContext) -> Result<T, Error>,
) -> Result<T, Error> {
    let child = slot_context(ctx, slot_id, CKR_SLOT_ID_INVALID as CK_RV)?;
    let mut child = child.lock().map_err(|_| Error::from(CKR_MUTEX_BAD))?;
    let device = child.device.clone();
    let device_operation_kind = child.slot.device_operation_kind();
    let _device_operation = device
        .as_ref()
        .map(|device| device.lock_operation(device_operation_kind))
        .transpose()?;
    f(&mut child)
}

fn with_session_context<T: Send>(
    session_handle: CK_SESSION_HANDLE,
    f: impl FnOnce(&SlotContext) -> Result<T, Error>,
) -> Result<T, Error> {
    let guard = lock_context_read()?;
    let ctx = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    let child = session_slot_context(ctx, session_handle)?;
    let child = child.lock().map_err(|_| Error::from(CKR_MUTEX_BAD))?;
    let device = child.device.clone();
    let device_operation_kind = child.slot.device_operation_kind();
    let _device_operation = device
        .as_ref()
        .map(|device| device.lock_operation(device_operation_kind))
        .transpose()?;
    f(&child)
}

fn with_session_context_mut<T: Send>(
    session_handle: CK_SESSION_HANDLE,
    f: impl FnOnce(&mut SlotContext) -> Result<T, Error>,
) -> Result<T, Error> {
    let guard = lock_context_read()?;
    let ctx = guard.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
    with_session_context_mut_in_context(ctx, session_handle, f)
}

fn with_session_context_mut_in_context<T: Send>(
    ctx: &ModuleContext,
    session_handle: CK_SESSION_HANDLE,
    f: impl FnOnce(&mut SlotContext) -> Result<T, Error>,
) -> Result<T, Error> {
    let child = session_slot_context(ctx, session_handle)?;
    let mut child = child.lock().map_err(|_| Error::from(CKR_MUTEX_BAD))?;
    let device = child.device.clone();
    let device_operation_kind = child.slot.device_operation_kind();
    let _device_operation = device
        .as_ref()
        .map(|device| device.lock_operation(device_operation_kind))
        .transpose()?;
    f(&mut child)
}

fn ffi_boundary(call: impl FnOnce() -> CK_RV) -> CK_RV {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)) {
        Ok(rv) => rv,
        Err(_) => CKR_FUNCTION_FAILED as CK_RV,
    }
}

fn valid_raw_slice_length<T>(len: usize) -> bool {
    let element_size = std::mem::size_of::<T>();
    element_size == 0 || len <= isize::MAX as usize / element_size
}

/// Converts a caller-owned pointer to a shared reference.
///
/// # Safety
///
/// Null and misaligned pointers are rejected without dereferencing them.
/// Otherwise `ptr` must point to an initialized `T` that remains
/// valid and is not mutated for the returned reference's complete lifetime.
unsafe fn _as_ref<'a, T>(ptr: *const T) -> Result<&'a T, Error> {
    if ptr.is_null() || !ptr.is_aligned() {
        return Err(CKR_ARGUMENTS_BAD.into());
    }
    // SAFETY: The checks above exclude null and misaligned pointers. The caller supplies the
    // documented lifetime and access rights.
    unsafe { ptr.as_ref() }.ok_or(CKR_ARGUMENTS_BAD.into())
}

/// Converts a caller-owned pointer to an exclusive reference.
///
/// # Safety
///
/// Null and misaligned pointers are rejected without dereferencing them.
/// Otherwise `ptr` must point to an initialized `T` that remains
/// valid and is exclusively accessible for the returned reference's complete
/// lifetime.
unsafe fn as_mut<'a, T>(ptr: *mut T) -> Result<&'a mut T, Error> {
    if ptr.is_null() || !ptr.is_aligned() {
        return Err(CKR_ARGUMENTS_BAD.into());
    }
    // SAFETY: The checks above exclude null and misaligned pointers. The caller supplies the
    // documented lifetime and access rights.
    unsafe { ptr.as_mut() }.ok_or(CKR_ARGUMENTS_BAD.into())
}

/// Converts a caller-owned pointer and element count to a shared slice.
///
/// # Safety
///
/// Empty ranges are accepted. Null, misaligned and oversized nonempty ranges
/// are rejected before access. Otherwise `ptr` must point to `len` initialized,
/// contiguous `T` values whose total size does not exceed `isize::MAX`. The
/// memory must remain valid and must not be mutated for the returned slice's
/// complete lifetime.
unsafe fn from_raw_parts<'a, T>(ptr: *const T, len: usize) -> Result<&'a [T], Error> {
    if len == 0 {
        Ok(&[])
    } else if ptr.is_null() || !ptr.is_aligned() || !valid_raw_slice_length::<T>(len) {
        Err(CKR_ARGUMENTS_BAD.into())
    } else {
        // SAFETY: The checks above establish alignment and bounds. The caller supplies the
        // documented lifetime and access rights.
        Ok(unsafe { slice::from_raw_parts(ptr, len) })
    }
}

/// Converts a caller-owned pointer and element count to an exclusive slice.
///
/// # Safety
///
/// Empty ranges are accepted. Null, misaligned and oversized nonempty ranges
/// are rejected before access. Otherwise `ptr` must point to `len` initialized,
/// contiguous `T` values whose total size does not exceed `isize::MAX`. The
/// memory must remain valid and be exclusively accessible for the returned
/// slice's complete lifetime.
unsafe fn _from_raw_parts_mut<'a, T>(ptr: *mut T, len: usize) -> Result<&'a mut [T], Error> {
    if len == 0 {
        Ok(&mut [])
    } else if ptr.is_null() || !ptr.is_aligned() || !valid_raw_slice_length::<T>(len) {
        Err(CKR_ARGUMENTS_BAD.into())
    } else {
        // SAFETY: The checks above establish alignment and bounds. The caller supplies the
        // documented lifetime and access rights.
        Ok(unsafe { slice::from_raw_parts_mut(ptr, len) })
    }
}

#[cfg(test)]
mod ffi_boundary_tests {
    use super::*;

    #[test]
    fn panic_is_mapped_to_function_failed() {
        assert_eq!(
            ffi_boundary(|| panic!("test FFI boundary panic")),
            CKR_FUNCTION_FAILED as CK_RV
        );
    }

    #[test]
    fn oversized_raw_slice_is_rejected() {
        let pointer = std::ptr::NonNull::<u16>::dangling().as_ptr();
        let oversized = isize::MAX as usize / std::mem::size_of::<u16>() + 1;
        // SAFETY: The isize bound rejects this length before forming a slice from the sentinel.
        let error = unsafe { from_raw_parts(pointer, oversized) }.unwrap_err();
        let rv: CK_RV = error.into();
        assert_eq!(rv, CKR_ARGUMENTS_BAD as CK_RV);
    }

    #[test]
    fn misaligned_raw_pointers_are_rejected_before_dereference() {
        let mut storage = [0u16; 2];
        let pointer = storage
            .as_mut_ptr()
            .cast::<u8>()
            .wrapping_add(1)
            .cast::<u16>();
        assert!(!pointer.is_aligned());

        // SAFETY: all four checked conversions reject misalignment before
        // forming a reference. Each result is consumed before the next call.
        let errors = unsafe {
            [
                _as_ref(pointer.cast_const()).unwrap_err(),
                as_mut(pointer).unwrap_err(),
                from_raw_parts(pointer.cast_const(), 1).unwrap_err(),
                _from_raw_parts_mut(pointer, 1).unwrap_err(),
            ]
        };
        for error in errors {
            assert_eq!(CK_RV::from(error), CKR_ARGUMENTS_BAD as CK_RV);
        }
    }
}

mod backend;
pub(crate) use backend::*;

#[cfg(any(test, feature = "abi-tests"))]
const ABI_TEST_SLOT_ID: CK_SLOT_ID = 77;

#[cfg(feature = "abi-tests")]
const ABI_TEST_PIV_SLOT_ID: CK_SLOT_ID = 78;

#[cfg(feature = "abi-tests")]
const ABI_TEST_SCP03_SLOT_ID: CK_SLOT_ID = 79;

#[cfg(feature = "abi-tests")]
const ABI_TEST_YUBIHSM_SLOT_ID: CK_SLOT_ID = 80;

#[cfg(feature = "abi-tests")]
const ABI_TEST_SCP11_SLOT_ID: CK_SLOT_ID = 81;

#[cfg(feature = "abi-tests")]
const ABI_TEST_SECOND_YUBIHSM_SLOT_ID: CK_SLOT_ID = 82;

#[cfg(feature = "abi-tests")]
#[allow(clippy::unwrap_used)]
mod abi_test_backend;
#[cfg(feature = "abi-tests")]
use abi_test_backend::*;

mod connector;
pub(crate) use connector::{
    CcidDeviceConnector, CcidLoginState, Connector, HttpConnector, HttpConnectorEndpoint,
    HttpConnectorTlsConfig, PcscAppletConnector, PcscReaderState, SharedConnector,
};
#[cfg(feature = "native-hardware")]
pub(crate) use connector::{PcscConnector, UsbConnector};
#[cfg(all(test, feature = "native-hardware"))]
pub(crate) use connector::{ensure_complete_write, needs_zero_length_packet, usb_bcd_version};

#[cfg(feature = "embedded-virtual-yubikey")]
mod embedded_virtual_yubikey;
#[cfg(feature = "embedded-virtual-yubikey")]
pub(crate) use embedded_virtual_yubikey::EmbeddedVirtualYubiKeyConnector;

mod context;
pub(crate) use context::*;

mod object;
pub(crate) use object::*;

mod mechanism;
mod names;
pub(crate) use mechanism::*;
#[cfg(test)]
use mechanism::{C_GetMechanismInfo, C_GetMechanismList};

mod api;
#[cfg(feature = "abi-tests")]
use api::AES_BLOCK_LENGTH;
use api::DigestOperation;
#[cfg(test)]
use api::{
    YubiHsmEnrollment, aes_gcm, encode_pkcs1_v1_5_signature_input,
    openpgp_generate_key_pair_parameters, openpgp_private_import, parse_create_object_template,
    parse_gcm_parameters, parse_yubihsm_wrap_mechanism, rsa_oaep_pad, rsa_oaep_unpad,
    rsa_pkcs1_v1_5_unpad, yubihsm_ec_algorithm, yubihsm_enroll_device,
    yubihsm_generate_key_pair_command,
};
