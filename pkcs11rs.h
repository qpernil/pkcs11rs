#ifndef PKCS11RS_H
#define PKCS11RS_H 1

#include "pkcs11.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned, read-only bytes borrowed for the duration of the call. */
typedef struct PKCS11RS_BYTE_BUFFER {
  const CK_BYTE *pValue;
  CK_ULONG ulValueLen;
} PKCS11RS_BYTE_BUFFER;

typedef struct PKCS11RS_SCP03_KEY_SET {
  PKCS11RS_BYTE_BUFFER encKey;
  PKCS11RS_BYTE_BUFFER macKey;
  PKCS11RS_BYTE_BUFFER dekKey;
} PKCS11RS_SCP03_KEY_SET;

#define PKCS11RS_YUBICO_BASE_VENDOR 0x59554200UL
#define CKK_YUBICO_AES128_CCM_WRAP \
  (CKK_VENDOR_DEFINED | PKCS11RS_YUBICO_BASE_VENDOR | 29UL)
#define CKK_YUBICO_AES192_CCM_WRAP \
  (CKK_VENDOR_DEFINED | PKCS11RS_YUBICO_BASE_VENDOR | 41UL)
#define CKK_YUBICO_AES256_CCM_WRAP \
  (CKK_VENDOR_DEFINED | PKCS11RS_YUBICO_BASE_VENDOR | 42UL)
#define CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_SYMMETRIC \
  (CKK_VENDOR_DEFINED | PKCS11RS_YUBICO_BASE_VENDOR | 38UL)
#define CKK_YUBICO_YUBIHSM_AUTHENTICATION_KEY_ASYMMETRIC \
  (CKK_VENDOR_DEFINED | PKCS11RS_YUBICO_BASE_VENDOR | 39UL)
#define CKK_YUBICO_HSMAUTH_CREDENTIAL_SYMMETRIC \
  (CKK_VENDOR_DEFINED | PKCS11RS_YUBICO_BASE_VENDOR | 0x100UL)
#define CKK_YUBICO_HSMAUTH_CREDENTIAL_ASYMMETRIC \
  (CKK_VENDOR_DEFINED | PKCS11RS_YUBICO_BASE_VENDOR | 0x101UL)
#define CKA_YUBICO_HSMAUTH_RETRIES (CKA_VENDOR_DEFINED | 0x5902UL)
#define CKA_YUBICO_HSMAUTH_TOUCH_REQUIRED (CKA_VENDOR_DEFINED | 0x5903UL)
#define CKM_YUBICO_AES_CCM_WRAP \
  (CKM_VENDOR_DEFINED | PKCS11RS_YUBICO_BASE_VENDOR | 4UL)
#define CKM_YUBICO_RSA_WRAP \
  (CKM_VENDOR_DEFINED | PKCS11RS_YUBICO_BASE_VENDOR | 9UL)

#define PKCS11RS_VENDOR_BASE 0x50530000UL
#define CKM_PKCS11RS_PREVIEW_SIGN_KEY_PAIR_GEN \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 1UL)
#define CKM_PKCS11RS_PREVIEW_SIGN_DERIVE \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 2UL)
#define CKM_PKCS11RS_PREVIEW_SIGN \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 3UL)
#define CKM_PKCS11RS_PROJECT_PUBLIC_KEY \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 4UL)
#define CKM_PKCS11RS_FIDO_ASSERTION \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 5UL)
#define CKM_PKCS11RS_PREFIXED_ECDH_DERIVE \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 6UL)
/* TOTP uses CK_OTP_PARAMS and CK_OTP_SIGNATURE_INFO like standard HOTP. */
#define CKM_PKCS11RS_TOTP (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 7UL)
/* Uniform SHA1/SHA256/SHA512 HOTP view using the same OTP structures.
 * SHA1 credentials also retain their standard CKK_HOTP/CKM_HOTP view. */
#define CKM_PKCS11RS_HOTP (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 8UL)
#define CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x20UL)
#define CKM_PKCS11RS_MLDSA44_P256 (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x21UL)
#define CKK_PKCS11RS_MLDSA44_P256 (CKK_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x20UL)
#define CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x22UL)
#define CKM_PKCS11RS_MLDSA65_P384 (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x23UL)
#define CKK_PKCS11RS_MLDSA65_P384 (CKK_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x21UL)
#define CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x24UL)
#define CKM_PKCS11RS_MLDSA87_P384 (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x25UL)
#define CKK_PKCS11RS_MLDSA87_P384 (CKK_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x22UL)
#define CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x26UL)
#define CKM_PKCS11RS_MLDSA44_ED25519 (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x27UL)
#define CKK_PKCS11RS_MLDSA44_ED25519 (CKK_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x23UL)

#define CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x10UL)
#define CKM_PKCS11RS_MLKEM768_P256 \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x11UL)
#define CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x12UL)
#define CKM_PKCS11RS_MLKEM768_X25519 \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x13UL)
#define CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x14UL)
#define CKM_PKCS11RS_MLKEM1024_P384 \
  (CKM_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x15UL)
#define CKK_PKCS11RS_PREVIEW_SIGN_REGISTRATION \
  (CKK_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 1UL)
#define CKK_PKCS11RS_TOTP (CKK_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 2UL)
#define CKK_PKCS11RS_HOTP (CKK_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 3UL)
#define CKK_PKCS11RS_MLKEM768_P256 \
  (CKK_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x10UL)
#define CKK_PKCS11RS_MLKEM768_X25519 \
  (CKK_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x11UL)
#define CKK_PKCS11RS_MLKEM1024_P384 \
  (CKK_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 0x12UL)
/* C_CreateObject accepts canonical registration CBOR or the versioned
 * WebAuthn server-export JSON package. C_GetAttributeValue returns CBOR. */
#define CKA_PKCS11RS_PREVIEW_SIGN_REGISTRATION \
  (CKA_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 1UL)
#define CKA_PKCS11RS_PREVIEW_SIGN_DERIVED_KEY \
  (CKA_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 2UL)
#define CKA_PKCS11RS_FIDO_RP_ID \
  (CKA_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 3UL)
#define CKA_PKCS11RS_URI \
  (CKA_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 4UL)

#define CKA_PKCS11RS_OATH_HASH (CKA_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 7UL)
#define CKA_PKCS11RS_OATH_TOUCH_REQUIRED (CKA_VENDOR_DEFINED | PKCS11RS_VENDOR_BASE | 8UL)

/*
 * On a YubiHSM slot, C_LoginUser accepts an RFC 7512 PKCS #11 URI in
 * pUsername to select the client-authentication credential. "pkcs11:" is the
 * total wildcard. The standard URI path attributes select the source token
 * and object; the vendor query attributes "pkcs11rs-authkey" and
 * "pkcs11rs-direct" select a target Authentication Key or request a temporary
 * direct-password credential. Supply the source PIN/password separately in
 * pPin. Other slot types retain their documented C_LoginUser username rules.
 */

typedef struct CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS {
  CK_EC_KDF_TYPE kdf;
  PKCS11RS_BYTE_BUFFER sharedData;
  PKCS11RS_BYTE_BUFFER publicData;
  PKCS11RS_BYTE_BUFFER prefixData;
} CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS;

typedef CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS CK_PTR
  CK_PKCS11RS_PREFIXED_ECDH_DERIVE_PARAMS_PTR;

/*
 * Return the canonical CKM_* name for a mechanism recognized by this build.
 * The returned string is NUL-terminated, immutable, owned by the library, and
 * valid for the lifetime of the process. An unknown mechanism returns NULL.
 */
CK_DECLARE_FUNCTION(const char *, PKCS11RS_GetMechanismName)(
  CK_MECHANISM_TYPE type
);

/*
 * Return canonical names for other enum-like PKCS #11 values. These functions
 * use the same ownership, lifetime, and unknown-value contract as
 * PKCS11RS_GetMechanismName.
 */
CK_DECLARE_FUNCTION(const char *, PKCS11RS_GetReturnValueName)(CK_RV value);
CK_DECLARE_FUNCTION(const char *, PKCS11RS_GetObjectClassName)(
  CK_OBJECT_CLASS value
);
CK_DECLARE_FUNCTION(const char *, PKCS11RS_GetKeyTypeName)(CK_KEY_TYPE value);
CK_DECLARE_FUNCTION(const char *, PKCS11RS_GetAttributeTypeName)(
  CK_ATTRIBUTE_TYPE value
);
CK_DECLARE_FUNCTION(const char *, PKCS11RS_GetProfileIdName)(
  CK_PROFILE_ID value
);

/*
 * Return the UTF-8 PKCS #11 URI of the credential that established the current
 * token login. The first call may pass NULL for pDescription to
 * obtain the required byte count. The count excludes a NUL terminator.
 * Return the literal string "none" with CKR_OK when no credential is
 * available, including unauthenticated or unsupported backends.
 */
CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_GetAuthenticatedCredential)(
  CK_SESSION_HANDLE hSession,
  CK_UTF8CHAR_PTR pDescription,
  CK_ULONG_PTR pulDescriptionLen
);

/*
 * Query the session's live channel: scp03, scp11a, scp11b, scp11c,
 * or scp11 (YubiHSM asymmetric). "none" with CKR_OK means no active
 * channel. This performs no device I/O and
 * does not establish, refresh, or authenticate a channel. Status describes
 * known local state, not a fresh device liveness check. Use the same two-call
 * UTF-8 buffer convention as PKCS11RS_GetAuthenticatedCredential.
 */
CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_GetSecureChannel)(
  CK_SESSION_HANDLE hSession,
  CK_UTF8CHAR_PTR pDescription,
  CK_ULONG_PTR pulDescriptionLen
);

/*
 * Refresh one slot's token-object inventory from its backend. Unlike ordinary
 * object search, this bypasses connection-scoped inventory caches. For a CCID
 * slot it can therefore select that slot's applet and invalidate the login or
 * secure-channel state associated with a previously selected applet.
 */
CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_RefreshTokenObjects)(CK_SLOT_ID slotID);

typedef struct CKM_YUBICO_AES_CCM_WRAP_PARAMS {
  CK_ULONG format;
} CKM_YUBICO_AES_CCM_WRAP_PARAMS;

typedef CKM_YUBICO_AES_CCM_WRAP_PARAMS CK_PTR
  CKM_YUBICO_AES_CCM_WRAP_PARAMS_PTR;

#define PKCS11RS_SCP11A_KID 0x11
#define PKCS11RS_SCP11B_KID 0x13
#define PKCS11RS_SCP11C_KID 0x15

#define PKCS11RS_SCP11_CURVE_SECP256R1 0x00
#define PKCS11RS_SCP11_CURVE_SECP384R1 0x01
#define PKCS11RS_SCP11_CURVE_SECP521R1 0x02
#define PKCS11RS_SCP11_CURVE_BRAINPOOLP256R1 0x03
#define PKCS11RS_SCP11_CURVE_BRAINPOOLP384R1 0x05
#define PKCS11RS_SCP11_CURVE_BRAINPOOLP512R1 0x07

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_SecurityDomainPutScp03KeySet)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE newKvn,
  CK_BYTE replaceKvn,
  const PKCS11RS_SCP03_KEY_SET *pKeys
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_SecurityDomainDeleteScp03KeySet)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE kvn,
  CK_BBOOL deleteLast
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_SecurityDomainGenerateScp11Key)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE kid,
  CK_BYTE newKvn,
  CK_BYTE replaceKvn,
  CK_BYTE curve,
  CK_BYTE_PTR pPublicKey,
  CK_ULONG_PTR pulPublicKeyLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_SecurityDomainPutScp11PrivateKey)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE kid,
  CK_BYTE newKvn,
  CK_BYTE replaceKvn,
  const CK_BYTE *pKey,
  CK_ULONG ulKeyLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_SecurityDomainPutScp11PublicKey)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE kid,
  CK_BYTE newKvn,
  CK_BYTE replaceKvn,
  const CK_BYTE *pKey,
  CK_ULONG ulKeyLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_SecurityDomainStoreScp11CertificateChain)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE kid,
  CK_BYTE kvn,
  const PKCS11RS_BYTE_BUFFER *pCertificates,
  CK_ULONG ulCertificateCount
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_SecurityDomainStoreScp11CaIssuer)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE kid,
  CK_BYTE kvn,
  const CK_BYTE *pSubjectKeyIdentifier,
  CK_ULONG ulSubjectKeyIdentifierLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_SecurityDomainSetScp11Allowlist)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE kid,
  CK_BYTE kvn,
  const PKCS11RS_BYTE_BUFFER *pSerials,
  CK_ULONG ulSerialCount
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_SecurityDomainDeleteScp11Key)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE kid,
  CK_BYTE kvn,
  CK_BBOOL deleteLast
);

#define PKCS11RS_YUBIHSM_DEVICE_FINGERPRINT_SIZE 32

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_YubiHsmEnrollDeviceAttestation)(
  CK_SESSION_HANDLE hSession,
  CK_ULONG ulAttestationKeyId,
  CK_BYTE_PTR pFingerprint,
  CK_ULONG_PTR pulFingerprintLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_YubiHsmEnrollDeviceYubicoAttestation)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE_PTR pFingerprint,
  CK_ULONG_PTR pulFingerprintLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_YubiHsmEnrollDevicePublicKey)(
  CK_SESSION_HANDLE hSession,
  CK_BYTE_PTR pFingerprint,
  CK_ULONG_PTR pulFingerprintLen
);

#define PKCS11RS_PLATFORM_CREDENTIAL_NAME_CAPACITY 128
#define PKCS11RS_PLATFORM_CREDENTIAL_ALGORITHM_P256 1UL

typedef struct PKCS11RS_PLATFORM_CREDENTIAL_INFO {
  CK_ULONG ulAlgorithm;
  CK_ULONG ulNameLen;
  CK_UTF8CHAR name[PKCS11RS_PLATFORM_CREDENTIAL_NAME_CAPACITY];
} PKCS11RS_PLATFORM_CREDENTIAL_INFO;

typedef PKCS11RS_PLATFORM_CREDENTIAL_INFO CK_PTR
  PKCS11RS_PLATFORM_CREDENTIAL_INFO_PTR;

/*
 * Platform credential lifecycle. Public-key outputs use an uncompressed SEC1
 * point and ordinary two-call buffer semantics. List uses the same convention
 * with pulCredentialCount as an element count.
 */
CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_PlatformCredentialGenerate)(
  const CK_UTF8CHAR *pName,
  CK_ULONG ulNameLen,
  CK_BYTE_PTR pPublicKey,
  CK_ULONG_PTR pulPublicKeyLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_PlatformCredentialGetPublicKey)(
  const CK_UTF8CHAR *pName,
  CK_ULONG ulNameLen,
  CK_BYTE_PTR pPublicKey,
  CK_ULONG_PTR pulPublicKeyLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_PlatformCredentialList)(
  PKCS11RS_PLATFORM_CREDENTIAL_INFO_PTR pCredentials,
  CK_ULONG_PTR pulCredentialCount
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_PlatformCredentialDelete)(
  const CK_UTF8CHAR *pName,
  CK_ULONG ulNameLen
);

#define PKCS11RS_PLATFORM_PROVISIONED 1UL
#define PKCS11RS_PLATFORM_ALREADY_PROVISIONED 2UL
#define PKCS11RS_PLATFORM_REPAIRED 3UL

/*
 * Idempotently provision a named platform credential into the YubiHSM behind
 * an authenticated read/write session. Capability values are the canonical
 * eight-byte YubiHSM bitsets. Existing objects are accepted only when their
 * complete visible policy and public projection match the request.
 */
CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_YubiHsmProvisionPlatformCredential)(
  CK_SESSION_HANDLE hSession,
  const CK_UTF8CHAR *pCredentialName,
  CK_ULONG ulCredentialNameLen,
  CK_ULONG ulAuthenticationKeyId,
  const CK_UTF8CHAR *pLabel,
  CK_ULONG ulLabelLen,
  CK_ULONG ulDomains,
  const CK_BYTE *pCapabilities,
  CK_ULONG ulCapabilitiesLen,
  const CK_BYTE *pDelegatedCapabilities,
  CK_ULONG ulDelegatedCapabilitiesLen,
  CK_ULONG_PTR pulProvisioningResult
);

/*
 * Idempotently remove the matching Authentication Key and public projection
 * from the YubiHSM behind an authenticated read/write session. The named
 * platform credential remains in the platform key store.
 */
CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_YubiHsmUnprovisionPlatformCredential)(
  CK_SESSION_HANDLE hSession,
  const CK_UTF8CHAR *pCredentialName,
  CK_ULONG ulCredentialNameLen,
  CK_ULONG ulAuthenticationKeyId
);

#define PKCS11RS_HSMAUTH_P256_PUBLIC_KEY_SIZE 65

/* HSM Auth administration uses an RW session without C_Login. Each mutation
 * supplies its management password: NULL/0 prompts for this call; non-NULL/0
 * supplies an explicitly empty password. No management credential is cached.
 * Reset follows the native protocol and takes no management credential. */

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_HsmAuthPutSymmetricCredential)(
  CK_SESSION_HANDLE hSession,
  const CK_UTF8CHAR *pManagementPassword,
  CK_ULONG ulManagementPasswordLen,
  const CK_UTF8CHAR *pLabel,
  CK_ULONG ulLabelLen,
  const CK_BYTE *pEncKey,
  CK_ULONG ulEncKeyLen,
  const CK_BYTE *pMacKey,
  CK_ULONG ulMacKeyLen,
  const CK_UTF8CHAR *pCredentialPassword,
  CK_ULONG ulCredentialPasswordLen,
  CK_BBOOL touchRequired
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_HsmAuthPutDerivedSymmetricCredential)(
  CK_SESSION_HANDLE hSession,
  const CK_UTF8CHAR *pManagementPassword,
  CK_ULONG ulManagementPasswordLen,
  const CK_UTF8CHAR *pLabel,
  CK_ULONG ulLabelLen,
  const CK_UTF8CHAR *pDerivationPassword,
  CK_ULONG ulDerivationPasswordLen,
  const CK_UTF8CHAR *pCredentialPassword,
  CK_ULONG ulCredentialPasswordLen,
  CK_BBOOL touchRequired
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_HsmAuthPutAsymmetricCredential)(
  CK_SESSION_HANDLE hSession,
  const CK_UTF8CHAR *pManagementPassword,
  CK_ULONG ulManagementPasswordLen,
  const CK_UTF8CHAR *pLabel,
  CK_ULONG ulLabelLen,
  const CK_BYTE *pPrivateKey,
  CK_ULONG ulPrivateKeyLen,
  const CK_UTF8CHAR *pCredentialPassword,
  CK_ULONG ulCredentialPasswordLen,
  CK_BBOOL touchRequired,
  CK_BYTE_PTR pPublicKey,
  CK_ULONG_PTR pulPublicKeyLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_HsmAuthPutDerivedAsymmetricCredential)(
  CK_SESSION_HANDLE hSession,
  const CK_UTF8CHAR *pManagementPassword,
  CK_ULONG ulManagementPasswordLen,
  const CK_UTF8CHAR *pLabel,
  CK_ULONG ulLabelLen,
  const CK_UTF8CHAR *pDerivationPassword,
  CK_ULONG ulDerivationPasswordLen,
  const CK_UTF8CHAR *pCredentialPassword,
  CK_ULONG ulCredentialPasswordLen,
  CK_BBOOL touchRequired,
  CK_BYTE_PTR pPublicKey,
  CK_ULONG_PTR pulPublicKeyLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_HsmAuthGenerateAsymmetricCredential)(
  CK_SESSION_HANDLE hSession,
  const CK_UTF8CHAR *pManagementPassword,
  CK_ULONG ulManagementPasswordLen,
  const CK_UTF8CHAR *pLabel,
  CK_ULONG ulLabelLen,
  const CK_UTF8CHAR *pCredentialPassword,
  CK_ULONG ulCredentialPasswordLen,
  CK_BBOOL touchRequired,
  CK_BYTE_PTR pPublicKey,
  CK_ULONG_PTR pulPublicKeyLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_HsmAuthDeleteCredential)(
  CK_SESSION_HANDLE hSession,
  const CK_UTF8CHAR *pManagementPassword,
  CK_ULONG ulManagementPasswordLen,
  const CK_UTF8CHAR *pLabel,
  CK_ULONG ulLabelLen
);

/* Requires YubiKey firmware 5.8.0 or later. */
CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_HsmAuthChangeCredentialPassword)(
  CK_SESSION_HANDLE hSession,
  const CK_UTF8CHAR *pManagementPassword,
  CK_ULONG ulManagementPasswordLen,
  const CK_UTF8CHAR *pLabel,
  CK_ULONG ulLabelLen,
  const CK_UTF8CHAR *pNewCredentialPassword,
  CK_ULONG ulNewCredentialPasswordLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_HsmAuthChangeManagementPassword)(
  CK_SESSION_HANDLE hSession,
  const CK_UTF8CHAR *pManagementPassword,
  CK_ULONG ulManagementPasswordLen,
  const CK_UTF8CHAR *pNewManagementPassword,
  CK_ULONG ulNewManagementPasswordLen
);

CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_HsmAuthReset)(
  CK_SESSION_HANDLE hSession
);

/*
 * Export an extractable software private key from any slot as a DER
 * PKCS #8 EncryptedPrivateKeyInfo. The session must have an active CKU_USER
 * login. The export password must contain 8 through 1024 bytes.
 *
 * PBES2 uses scrypt (N=16384, r=8, p=1) and AES-256-CBC. The decrypted
 * OneAsymmetricKey includes PKCS #9 friendlyName/localKeyId attributes and
 * pkcs11rs' private attribute payload.
 *
 * If pEncryptedKey is NULL, pulEncryptedKeyLen receives the required length.
 * If the supplied buffer is too small, the function returns
 * CKR_BUFFER_TOO_SMALL and updates pulEncryptedKeyLen.
 */
CK_DECLARE_FUNCTION(CK_RV, PKCS11RS_SoftwareExportPrivateKey)(
  CK_SESSION_HANDLE hSession,
  CK_OBJECT_HANDLE hKey,
  const CK_UTF8CHAR *pPassword,
  CK_ULONG ulPasswordLen,
  CK_BYTE_PTR pEncryptedKey,
  CK_ULONG_PTR pulEncryptedKeyLen
);

#ifdef __cplusplus
}
#endif

#endif /* PKCS11RS_H */
