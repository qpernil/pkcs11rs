//! Apple Keychain/Secure Enclave backend.

use super::{
    AuthenticationCredentialProvider, AuthenticationCredentialStore, EcdhCredential,
    PlatformAuthenticationCredential, PlatformCredentialAlgorithm, PlatformCredentialInfo,
    PlatformCryptoError, validate_platform_credential_name,
};
use core_foundation::{
    array::CFArray,
    base::{CFGetTypeID, CFType, CFTypeRef, TCFType, ToVoid},
    boolean::CFBoolean,
    data::CFData,
    dictionary::{CFDictionary, CFMutableDictionary},
    number::CFNumber,
    string::{CFString, CFStringRef},
};
use security_framework::{
    access_control::{ProtectionMode, SecAccessControl},
    certificate::SecCertificate,
    key::{Algorithm, SecKey},
};
use security_framework_sys::{
    access_control::kSecAccessControlPrivateKeyUsage,
    base::errSecItemNotFound,
    certificate::SecCertificateCopyKey,
    item::{
        kSecAttrAccessControl, kSecAttrIsPermanent, kSecAttrKeyClass, kSecAttrKeyClassPrivate,
        kSecAttrKeySizeInBits, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrTokenID,
        kSecAttrTokenIDSecureEnclave, kSecClass, kSecClassKey, kSecMatchLimit, kSecMatchLimitAll,
        kSecPrivateKeyAttrs, kSecReturnAttributes, kSecReturnRef,
    },
    key::{SecKeyCreateRandomKey, SecKeyCreateWithData},
    keychain_item::SecItemCopyMatching,
};
use software_key_core::software_signing::{EcCurve, SoftwarePublicKey};
use std::{ptr, sync::Arc};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
use security_framework_sys::item::kSecUseDataProtectionKeychain;

const APPLICATION_TAG_PREFIX: &[u8] = b"pkcs11rs.yubihsm-auth.";

// security-framework-sys does not currently expose this public
// Security.framework constant.
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrApplicationTag: CFStringRef;
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ApplePlatformCryptoProvider;

impl AuthenticationCredentialProvider for ApplePlatformCryptoProvider {
    fn resolve(&self, name: &str) -> Result<PlatformAuthenticationCredential, PlatformCryptoError> {
        validate_platform_credential_name(name)?;
        let key = find_secure_enclave_key(name)?;
        Ok(PlatformAuthenticationCredential::Asymmetric(Arc::new(
            AppleEcdhCredential {
                key,
                name: Some(name.to_owned()),
            },
        )))
    }
}

impl AuthenticationCredentialStore for ApplePlatformCryptoProvider {
    fn generate(&self, name: &str) -> Result<SoftwarePublicKey, PlatformCryptoError> {
        validate_platform_credential_name(name)?;
        match find_secure_enclave_key(name) {
            Err(PlatformCryptoError::NotFound) => {}
            Ok(_) | Err(PlatformCryptoError::Ambiguous) => {
                return Err(PlatformCryptoError::AlreadyExists);
            }
            Err(error) => return Err(error),
        }

        let key = generate_secure_enclave_key(name)?;
        public_key(&key)
    }

    fn list(&self) -> Result<Vec<PlatformCredentialInfo>, PlatformCryptoError> {
        let mut credentials = secure_enclave_key_names()?
            .into_iter()
            .map(|name| PlatformCredentialInfo {
                name,
                algorithm: PlatformCredentialAlgorithm::P256,
            })
            .collect::<Vec<_>>();
        credentials.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        Ok(credentials)
    }

    fn public_key(&self, name: &str) -> Result<SoftwarePublicKey, PlatformCryptoError> {
        validate_platform_credential_name(name)?;
        public_key(&find_secure_enclave_key(name)?)
    }

    fn delete(&self, name: &str) -> Result<(), PlatformCryptoError> {
        validate_platform_credential_name(name)?;
        let keys = matching_secure_enclave_keys(name)?;
        if keys.is_empty() {
            return Err(PlatformCryptoError::NotFound);
        }
        for key in keys {
            key.delete()
                .map_err(|error| backend_error(format!("Keychain deletion failed: {error}")))?;
        }
        Ok(())
    }
}

struct AppleEcdhCredential {
    key: SecKey,
    name: Option<String>,
}

impl EcdhCredential for AppleEcdhCredential {
    fn certificates(&self) -> Result<Vec<Vec<u8>>, PlatformCryptoError> {
        let expected = self.public_key()?;
        matching_certificates(&expected)
    }

    fn public_key(&self) -> Result<SoftwarePublicKey, PlatformCryptoError> {
        public_key(&self.key)
    }

    fn ecdh(
        &self,
        peer_public_key: &SoftwarePublicKey,
    ) -> Result<Zeroizing<Vec<u8>>, PlatformCryptoError> {
        // A retained OS handle must not silently outlive deletion or bind to a
        // replacement under the same label. Check identity before each use.
        if let Some(name) = &self.name {
            let current = find_secure_enclave_key(name)?;
            if public_key(&current)? != public_key(&self.key)? {
                return Err(PlatformCryptoError::NotFound);
            }
        }
        let SoftwarePublicKey::Ec {
            curve: EcCurve::P256,
            uncompressed,
        } = peer_public_key
        else {
            return Err(PlatformCryptoError::InvalidPublicKey);
        };
        peer_public_key
            .validate()
            .map_err(|_| PlatformCryptoError::InvalidPublicKey)?;
        let peer = sec_key_from_p256_public(uncompressed)?;
        let shared_secret = Zeroizing::new(
            self.key
                .key_exchange(Algorithm::ECDHKeyExchangeStandard, &peer, 32, None)
                .map_err(|error| backend_error(format!("Secure Enclave ECDH failed: {error}")))?,
        );
        Ok(shared_secret)
    }
}

fn generate_secure_enclave_key(name: &str) -> Result<SecKey, PlatformCryptoError> {
    let tag = application_tag(name);
    let key_size = CFNumber::from(256_i32);
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
        kSecAccessControlPrivateKeyUsage,
    )
    .map_err(|error| backend_error(format!("create key access control: {error}")))?;
    // SAFETY: Security's immutable attribute constants are process-lived CF objects.
    // Both dictionaries retain their keys and the live values supplied here.
    let mut attributes = unsafe {
        let private_attributes = CFMutableDictionary::from_CFType_pairs(&[
            (
                kSecAttrIsPermanent.to_void(),
                CFBoolean::true_value().to_void(),
            ),
            (kSecAttrApplicationTag.to_void(), tag.to_void()),
            (kSecAttrAccessControl.to_void(), access.to_void()),
        ]);
        CFMutableDictionary::from_CFType_pairs(&[
            (
                kSecAttrKeyType.to_void(),
                kSecAttrKeyTypeECSECPrimeRandom.to_void(),
            ),
            (kSecAttrKeySizeInBits.to_void(), key_size.to_void()),
            (
                kSecAttrTokenID.to_void(),
                kSecAttrTokenIDSecureEnclave.to_void(),
            ),
            (kSecPrivateKeyAttrs.to_void(), private_attributes.to_void()),
        ])
    };
    use_data_protection_keychain(&mut attributes);
    let mut error = ptr::null_mut();
    // SAFETY: attributes stays live and Security returns owned key/error references.
    unsafe {
        let key = SecKeyCreateRandomKey(attributes.as_concrete_TypeRef(), &mut error);
        created_key(key, error, "Secure Enclave key generation failed", || {
            backend_error("Secure Enclave key generation failed")
        })
    }
}

/// # Safety
/// Pass the unconsumed Create-rule output pair of a Security key constructor.
unsafe fn created_key(
    key: security_framework_sys::base::SecKeyRef,
    error: core_foundation::error::CFErrorRef,
    operation: &str,
    missing_error: impl FnOnce() -> PlatformCryptoError,
) -> Result<SecKey, PlatformCryptoError> {
    // SAFETY: each non-null output is owned by the caller and adopted once.
    unsafe {
        if !key.is_null() {
            return Ok(SecKey::wrap_under_create_rule(key));
        }
        if error.is_null() {
            return Err(missing_error());
        }
        let error = core_foundation::error::CFError::wrap_under_create_rule(error);
        Err(backend_error(format!("{operation}: {error}")))
    }
}

fn application_tag(name: &str) -> CFData {
    let mut tag = Vec::with_capacity(APPLICATION_TAG_PREFIX.len() + name.len());
    tag.extend_from_slice(APPLICATION_TAG_PREFIX);
    tag.extend_from_slice(name.as_bytes());
    CFData::from_buffer(&tag)
}

fn application_name(attributes: &CFDictionary) -> Option<String> {
    // SAFETY: the Keychain dictionary holds CF objects. Check the borrowed
    // tag's type before retaining it while its dictionary is still alive.
    let tag = unsafe {
        let value = attributes.find(kSecAttrApplicationTag.to_void())?;
        if CFGetTypeID((*value).cast()) != CFData::type_id() {
            return None;
        }
        CFData::wrap_under_get_rule((*value).cast_mut().cast())
    };
    let name = tag.bytes().strip_prefix(APPLICATION_TAG_PREFIX)?;
    let name = std::str::from_utf8(name).ok()?;
    validate_platform_credential_name(name).ok()?;
    Some(name.to_owned())
}

fn find_secure_enclave_key(name: &str) -> Result<SecKey, PlatformCryptoError> {
    let mut matches = matching_secure_enclave_keys(name)?.into_iter();
    let key = matches.next().ok_or(PlatformCryptoError::NotFound)?;
    if matches.next().is_some() {
        return Err(PlatformCryptoError::Ambiguous);
    }
    Ok(key)
}

fn matching_secure_enclave_keys(name: &str) -> Result<Vec<SecKey>, PlatformCryptoError> {
    let tag = application_tag(name);
    secure_enclave_keys(Some(&tag))
}

fn matching_certificates(
    expected: &SoftwarePublicKey,
) -> Result<Vec<Vec<u8>>, PlatformCryptoError> {
    // SAFETY: the query retains Security's immutable class and match constants.
    let query = unsafe {
        CFMutableDictionary::from_CFType_pairs(&[
            (
                kSecClass.to_void(),
                security_framework_sys::item::kSecClassCertificate.to_void(),
            ),
            (kSecReturnRef.to_void(), CFBoolean::true_value().to_void()),
            (kSecMatchLimit.to_void(), kSecMatchLimitAll.to_void()),
        ])
    };
    let mut certificates = Vec::new();
    for value in keychain_matches(query, "Certificate")? {
        let certificate = value
            .downcast_into::<SecCertificate>()
            .ok_or_else(|| backend_error("Keychain returned a non-certificate"))?;
        let Some(key) = certificate_public_key(&certificate) else {
            continue;
        };
        let Some(encoded) = key.external_representation() else {
            continue;
        };
        let candidate = SoftwarePublicKey::Ec {
            curve: EcCurve::P256,
            uncompressed: encoded.to_vec(),
        };
        if &candidate == expected {
            certificates.push(certificate.to_der());
        }
    }
    certificates.sort();
    certificates.dedup();
    Ok(certificates)
}

fn certificate_public_key(certificate: &SecCertificate) -> Option<SecKey> {
    // SecCertificate::public_key() evaluates OS trust. Discovery only associates
    // the public certificate with its key; the consuming protocol validates trust.
    // SAFETY: the borrowed certificate is live. Adopt the Copy result once if present.
    unsafe {
        let key = SecCertificateCopyKey(certificate.as_concrete_TypeRef());
        (!key.is_null()).then(|| SecKey::wrap_under_create_rule(key))
    }
}

fn keychain_matches(
    mut query: CFMutableDictionary,
    description: &str,
) -> Result<Vec<CFType>, PlatformCryptoError> {
    use_data_protection_keychain(&mut query);
    let mut result: CFTypeRef = ptr::null();
    // SAFETY: the query lives through the call and result is a writable out pointer.
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
    if status == errSecItemNotFound {
        return Ok(Vec::new());
    }
    if status != 0 {
        return Err(backend_error(format!(
            "{description} lookup failed with OSStatus {status}"
        )));
    }
    if result.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: a successful Copy returns one owned, non-null CF object.
    let result = unsafe { CFType::wrap_under_create_rule(result) };
    Ok(if result.type_of() == CFArray::<CFType>::type_id() {
        // SAFETY: the type check identifies an array, and SecItemCopyMatching
        // returns CF objects as elements. Retain each before dropping the result.
        let array = unsafe { CFArray::<CFType>::wrap_under_get_rule(result.as_CFTypeRef().cast()) };
        array
            .iter()
            .map(|value| (*value).clone())
            .collect::<Vec<_>>()
    } else {
        vec![result]
    })
}

fn enclave_matches(
    tag: Option<&CFData>,
    attributes: bool,
) -> Result<Vec<CFType>, PlatformCryptoError> {
    // SAFETY: Security exports immutable CFString constants. The dictionary
    // retains them and the optional live tag for the duration of the query.
    let query = unsafe {
        let return_type = if attributes {
            kSecReturnAttributes
        } else {
            kSecReturnRef
        };
        let mut query = CFMutableDictionary::from_CFType_pairs(&[
            (kSecClass.to_void(), kSecClassKey.to_void()),
            (
                kSecAttrKeyClass.to_void(),
                kSecAttrKeyClassPrivate.to_void(),
            ),
            (
                kSecAttrKeyType.to_void(),
                kSecAttrKeyTypeECSECPrimeRandom.to_void(),
            ),
            (
                kSecAttrTokenID.to_void(),
                kSecAttrTokenIDSecureEnclave.to_void(),
            ),
            (return_type.to_void(), CFBoolean::true_value().to_void()),
            (kSecMatchLimit.to_void(), kSecMatchLimitAll.to_void()),
        ]);
        if let Some(tag) = tag {
            query.set(kSecAttrApplicationTag.to_void(), tag.to_void());
        }
        query
    };
    keychain_matches(query, "Keychain")
}

fn secure_enclave_key_names() -> Result<Vec<String>, PlatformCryptoError> {
    enclave_matches(None, true)?
        .iter()
        .map(application_name_from_cf_type)
        .collect()
}

fn application_name_from_cf_type(attributes: &CFType) -> Result<String, PlatformCryptoError> {
    let attributes = attributes
        .downcast::<CFDictionary>()
        .ok_or_else(|| backend_error("Keychain returned non-dictionary attributes"))?;
    application_name(&attributes)
        .ok_or_else(|| backend_error("Keychain key has an invalid application tag"))
}

fn secure_enclave_keys(
    application_tag: Option<&CFData>,
) -> Result<Vec<SecKey>, PlatformCryptoError> {
    enclave_matches(application_tag, false)?
        .into_iter()
        .map(|value| {
            value
                .downcast_into::<SecKey>()
                .ok_or_else(|| backend_error("Keychain returned a non-key reference"))
        })
        .collect()
}

fn use_data_protection_keychain(_dictionary: &mut CFMutableDictionary) {
    #[cfg(target_os = "macos")]
    // SAFETY: kSecUseDataProtectionKeychain is a process-lived CFString.
    unsafe {
        _dictionary.set(
            kSecUseDataProtectionKeychain.to_void(),
            CFBoolean::true_value().to_void(),
        );
    }
}

fn public_key(key: &SecKey) -> Result<SoftwarePublicKey, PlatformCryptoError> {
    let public = key
        .public_key()
        .ok_or_else(|| backend_error("Secure Enclave did not return a public key"))?;
    let encoded = public
        .external_representation()
        .ok_or_else(|| backend_error("Secure Enclave public key is not exportable"))?
        .to_vec();
    let public = SoftwarePublicKey::Ec {
        curve: EcCurve::P256,
        uncompressed: encoded,
    };
    public
        .validate()
        .map_err(|_| PlatformCryptoError::InvalidPublicKey)?;
    Ok(public)
}

fn sec_key_from_p256_public(encoded: &[u8]) -> Result<SecKey, PlatformCryptoError> {
    let encoded = CFData::from_buffer(encoded);
    let key_size = CFNumber::from(256_i32);
    // SAFETY: Security exports these borrowed CFString constants for the process lifetime.
    let attributes = unsafe {
        CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecAttrKeyType),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeyClass),
                CFString::wrap_under_get_rule(security_framework_sys::item::kSecAttrKeyClassPublic)
                    .into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeySizeInBits),
                key_size.into_CFType(),
            ),
        ])
    };
    let mut error = ptr::null_mut();
    // SAFETY: both CF inputs live through the call and Security supplies
    // the owned output pair required by created_key.
    unsafe {
        let key = SecKeyCreateWithData(
            encoded.as_concrete_TypeRef(),
            attributes.as_concrete_TypeRef(),
            &mut error,
        );
        created_key(key, error, "failed to import peer P-256 public key", || {
            PlatformCryptoError::InvalidPublicKey
        })
    }
}

fn backend_error(message: impl Into<String>) -> PlatformCryptoError {
    PlatformCryptoError::Backend(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefixed_x963_kdf;
    use security_framework::key::{GenerateKeyOptions, KeyType, Token};
    use software_key_core::digest::HashAlgorithm;
    use software_key_core::{
        software_key_agreement::derive_with_signing_key,
        software_signing::{KeyKind, SoftwareSigningKey},
    };

    #[test]
    fn untrusted_oce_certificate_public_key_is_available_without_os_trust() {
        let certificate =
            SecCertificate::from_der(include_bytes!("../tests/fixtures/oce-critical-policy.der"))
                .expect("parse OCE certificate");
        let key = certificate_public_key(&certificate).expect("extract public key directly");
        let point = key.external_representation().expect("export public point");
        assert_eq!(
            point
                .bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "0418dc314288296fcb081e152ae50b1bf354d424d22a608d1a5372c5a8582fd3b99d760b80c20f64411f9aeefabffa1ba1c7428e0d88e70203301953d640a45bd9"
        );
        sec_key_from_p256_public(point.bytes()).expect("valid P-256 public point");
    }

    #[test]
    #[ignore = "requires unsandboxed access to the host Secure Enclave"]
    fn secure_enclave_ecdh_matches_software_peer_and_prefixed_kdf() {
        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256)
            .set_token(Token::SecureEnclave);
        let credential = AppleEcdhCredential {
            key: SecKey::new(&options).expect("generate ephemeral Secure Enclave key"),
            name: None,
        };

        let enclave_public = credential.public_key().expect("read public key");
        let peer = SoftwareSigningKey::generate_for_kind(KeyKind::Ec(EcCurve::P256))
            .expect("generate peer key");
        let peer_public = peer.public_key();
        let derived = credential
            .derive_prefixed_x963(
                &peer_public,
                HashAlgorithm::Sha256,
                b"ephemeral-secret-prefix",
                b"shared-info",
                64,
            )
            .expect("derive in Secure Enclave");
        let SoftwarePublicKey::Ec {
            curve: EcCurve::P256,
            uncompressed,
        } = enclave_public
        else {
            panic!("Secure Enclave returned a non-P256 public key");
        };
        let software_secret = derive_with_signing_key(&peer, &uncompressed).expect("software ECDH");
        let expected = prefixed_x963_kdf(
            HashAlgorithm::Sha256,
            b"ephemeral-secret-prefix",
            &software_secret,
            b"shared-info",
            64,
        )
        .expect("software KDF");
        assert_eq!(derived, expected);
    }
}
