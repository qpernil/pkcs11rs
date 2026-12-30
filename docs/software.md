# Named software slots

pkcs11rs can expose independent software tokens, but only through explicit
configuration:

```sh
export PKCS11RS_SOFTWARE_SLOTS='build signing,key exchange'
```

The comma-separated entries are token names. Leading and trailing whitespace
is removed. Every name must be nonempty, unique, valid UTF-8, and at most 32
bytes. Invalid configuration makes `C_Initialize` return
`CKR_ARGUMENTS_BAD`. When the variable is absent, the module exposes no
software slots.

For a software-focused process, set `PKCS11RS_HARDWARE_DISCOVERY=0`. This
prevents automatic local USB, HID, and native CCID discovery without affecting
the named software slots.
Explicit `PKCS11RS_YUBIHSM_URLS` HTTP(S) connectors also remain enabled because
they are opt-in rather than locally discovered. The only accepted
hardware-discovery values are `0` and `1`.

Each entry creates a separate slot context with separate object handles and
sessions. The configured name is the initial `CK_TOKEN_INFO.label` and the
stable storage identity. An initialized persistent token reports the label
supplied to `C_InitToken`, including after reopening the store. Generated object
URIs and source-credential selectors use that current token label, with trailing
space padding removed. The slot description remains
`pkcs11rs software slot: <name>`. The token model is `Software token`, the
manufacturer is `pkcs11rs`, and its deterministic serial is the decimal
configuration-list ordinal (`0`, `1`, and so on).
`CK_SLOT_INFO.flags` contains only `CKF_TOKEN_PRESENT`; it never contains
`CKF_HW_SLOT`. Mechanism flags never contain `CKF_HW`.

The token reports `CKF_RNG | CKF_LOGIN_REQUIRED`. Without persistent storage,
it also reports both `CKF_TOKEN_INITIALIZED` and `CKF_USER_PIN_INITIALIZED`
because its ephemeral PIN gate is ready immediately. With storage, a fresh
token reports neither flag: `C_InitToken` sets `CKF_TOKEN_INITIALIZED`, and the
first `C_InitPIN` separately sets `CKF_USER_PIN_INITIALIZED`. Software tokens
report `CKF_PROTECTED_AUTHENTICATION_PATH` when a prompt provider is configured.
Passing a null PIN and zero length to USER or SO login obtains that role's PIN
through the provider. PINs contain 8–1024 UTF-8 bytes.

The slot advertises Baseline, Extended Provider, Authentication Token, and
Public Certificates Token with the default software mechanisms. These are
capability claims: empty tokens, temporary direct-auth slots, and the current
provisioning do not change them. Public Certificates qualification requires
publicly discoverable certificates with matching key IDs and public-key
objects. A deployment using the encrypted store configures public discovery
for that purpose. Explicitly private certificates remain supported; there is
no automatic publication or storage migration.

## Login and PIN initialization

`C_Login(CKU_USER)` is required before private objects can be created, found,
or used. Login state is token-wide, as required by PKCS #11.

Without a backing store, login accepts any well-formed PIN in the reported
length range. The token saves no PIN verifier and rejects persistent
token-object requests. A JSON slot with `persistent: false` uses this behavior
even when the module has a token storage directory.

With storage, `C_InitToken` creates the public realm, records the supplied
32-byte label, and sets the SO PIN. With no sessions open, the caller then
opens a read/write session, logs in as SO, and calls `C_InitPIN`; this creates
an independent private master key and USER wrappers for both realms. A later
`C_InitPIN` is rejected because SO deliberately cannot unwrap the private key.
A lost USER PIN therefore requires destructive `C_InitToken` reinitialization.
Reinitialization requires the current SO PIN, is rejected while any session is
open, destroys both public and private token objects, replaces the public
master key, and returns the token to the state before its first `C_InitPIN`.

SO login unlocks only public objects. USER login unlocks public and private
objects. `C_SetPIN` preserves login: SO rewraps only the public key, while USER
rewraps both keys. It never rewrites object records.

Pre-login discovery is configured through each `software.slots` entry's
`discovery_pin` in the JSON initialization configuration. Discovery grants read-only object
access and unwraps only the public master key. The first successful use
of a legacy discovery credential also migrates its header wrapper. Without it, logout returns to profile objects only; with
it, logout restores the encrypted public-object view. The credential must be
configured when `C_InitToken` creates the token. Changing or adding it later
cannot unwrap that token's public master key; reinitialize the token to adopt
the new credential. A missing or incorrect discovery credential never blocks
SO or USER login. Each public-storage read or mutation resolves its public
master key once and releases the zeroizing call-local copy when the call ends.
Discovery does not populate a reusable plaintext-key cache.

The internal direct YubiHSM authentication provider uses this same software-slot
implementation with no backing store. It is hidden from the public slot registry
and uses session objects for both credentials and derivation intermediates. A
credential-owning session outlives separate handshake sessions; closing each
session performs ordinary creator-object cleanup. It has no special in-memory
token-object mode. See [SCP provider preparation](scp-key-provider/README.md).

## Key lifecycle

The session-object implementation is shared by ordinary slots, but only named
software slots expose it as a general-purpose software provider. Device slots
expose the narrower composition surface needed to consume results from their
native operations and reject arbitrary software private- and secret-key
imports. The native-only HSM Auth and Issuer Security Domain slots expose no
software cryptographic mechanisms. Named software slots additionally supply
the persistent encrypted-key backend described here. See the
[shared session layer and mechanism policy](architecture.md#shared-software-session-objects-and-mechanism-discovery).

`C_GenerateKeyPair` and `C_CreateObject` accept session software private keys
when `CKA_TOKEN=CK_FALSE`, which is the PKCS #11 default. Each session key
belongs to the session that created it and is destroyed when that session
closes. Other logged-in sessions on the same slot can use it while its creator
remains open; another named software slot cannot.

When `PKCS11RS_TOKEN_STORAGE` is configured, those APIs also accept
`CKA_TOKEN=CK_TRUE`. The encrypted object is visible only after successful
login, survives logout and module or process restart, and is removed durably by
`C_DestroyObject`. Without storage, the same request returns
`CKR_TOKEN_WRITE_PROTECTED`.

Generation and import preserve client-supplied `CKA_LABEL` and `CKA_ID`
exactly. Slot identity comes from `CK_SLOT_INFO` and `CK_TOKEN_INFO`; pkcs11rs
does not replace object labels or IDs with the configured slot name.

Generated public counterparts use the shared public-key projection and
operation implementation. Session public keys have the same creator-session
lifetime. When `PKCS11RS_TOKEN_STORAGE` is configured, supported public token
objects are stored below a directory derived from the configured token name
and are restored when that same name is configured again. Without a configured
provider, a requested public token object fails with
`CKR_TOKEN_WRITE_PROTECTED`.

Stored public-key metadata uses the shared [identity fallback and conservative
boolean defaults](storage.md). New attribute maps omit default
flags. Legacy identity fallbacks emit warnings; applied defaults are logged at
debug level. Malformed explicit values remain errors.

Software token keys support label/ID updates and one-way tightening of
sensitivity and extractability through `C_SetAttributeValue`. Updates preserve
key history flags and the caller's object handle; rejected templates leave the
stored object unchanged.

Private key material and the unwrapped private master key are held only while
the USER role is logged in. `C_Logout`, closing the last session,
`C_CloseAllSessions`, module finalization, and failed login/loading release
that material and clear active private-key operations. PIN changes preserve
the authenticated role and its already-unwrapped keys.

AES, legacy 3DES, generic-secret, and SHA-1/SHA-224/SHA-256/SHA-384/SHA-512
HMAC keys follow the same session or encrypted-token lifecycle. Persistent
secret keys must set both `CKA_TOKEN=CK_TRUE` and `CKA_PRIVATE=CK_TRUE`; they
are stored only in the USER realm. Generation, import, copy, derivation,
unwrapping, destruction, and restart restoration share the same publication
and rollback boundary as asymmetric private keys.

Persistent objects have stable `CKA_UNIQUE_ID` values independent of their
content-addressed storage references. Creation and copying assign fresh
identities; attribute updates and restart preserve them. Software asymmetric
private keys support copying to session or encrypted token storage under the
same access and policy checks as creation.

## Data and certificates

`C_CreateObject` accepts `CKO_DATA` and DER X.509 `CKO_CERTIFICATE` objects.
Session objects use the shared lifecycle on every slot. With token storage
configured, `CKA_TOKEN=true` persists them across module and process restarts.
Public objects use the encrypted public realm; `CKA_PRIVATE=true` objects use
the separate USER realm and are unavailable to SO or public discovery.

Data preserves `CKA_APPLICATION`, `CKA_OBJECT_ID`, and `CKA_VALUE`; all three
can be updated. Certificates preserve `CKA_ID` and expose subject, issuer,
serial number, public-key information, and check value from the DER. Creation
requires `CKA_CERTIFICATE_TYPE=CKC_X_509` and a valid `CKA_VALUE`. Supplied
descriptive attributes must agree with the DER; trusted certificates and
nondefault certificate-category/URL metadata are unsupported. Both classes
support label updates, independent copies to session or token storage, and
durable deletion. Certificate values are immutable after creation.

Public data records use canonical `pkcs11rs.data-object` CBOR inside the public
provider's encrypted envelope. Private data records use the same plaintext
schema inside a `pkcs11rs-software-private-data` envelope under the private
master key. Payload buffers and private plaintext encodings use zeroizing
storage. Logout releases private token payloads; the encrypted records remain.

## Encrypted storage format

Persistent private records use envelope encryption. A PIN is not applied
independently to every PKCS #8 key:

- Version 4 uses scrypt with an independent random salt per wrapper. New
  wrappers use `N=32768`, `r=8`, `p=3` and a 32-byte key. Each wrapper
  records its own KDF and parameters. Only `log2(N)=15` or `16` with
  `r=8` and `p=3` are accepted for scrypt. Checks precede key derivation.
- AES-256-GCM wraps independent random public and private master keys. SO and
  discovery have only public wrappers; USER has both.
- Public provider records and private records use fresh AES-256-GCM nonces
  under their respective master keys.
- Header and record associated data include the configured software-token
  name and format context, preventing ciphertext from being moved between
  names.

Headers and record envelopes are strict canonical CBOR with explicit schema,
version, KDF, AEAD, and parameter identifiers.

### Header migration and PIN security

Upgrade every reader before opening a shared store. Readers limited to
version 3 cannot open version 4. Legacy wrappers use PBKDF2-HMAC-SHA-256
with exactly 10,000 iterations. Successful SO or USER authentication, a
PIN change, or use of the configured discovery PIN upgrades that role's
legacy wrappers with fresh salts and nonces. USER unlocks both realms.
Publication is atomic and requires a writable store. Authentication failure
leaves the header unchanged. A version-4 header may carry older generations'
legacy wrappers until their own credentials are used. An unused discovery
wrapper can remain in this state indefinitely.

The scrypt working array is about 32 MiB at the default. On an Apple M5 Pro,
five single-derivation runs with optimized dependencies had a median of
104 ms at the default and 222 ms at `N=65536`. A regular USER login performs
two sequential derivations. Migration adds the cost of rewrapping. These
figures do not measure iOS or Raspberry Pi performance. There is no online
retry limit or additional delay. Use high-entropy credentials and restrict
access to the store and its backups.

**Changing a PIN or upgrading the KDF preserves the master keys.** Someone
with a copied header and its old PIN can still decrypt records in the
corresponding realms, including records written after that change. Removing
old generations from the live directory cannot revoke snapshots or prevent
rollback. If a master key may be compromised, provision an independent token
and replace affected credentials. There is no in-place master-key rotation.

### Encrypted records

Version-5 private-record plaintext is canonical CBOR `[unique_id, payload]`,
where `unique_id` is text and `payload` is a byte string. The envelope version
is included in the authenticated associated data. Asymmetric key payloads are
DER-encoded PKCS #8 `OneAsymmetricKey` version 0:

- the algorithm-specific private key is the normal PKCS #8 private-key value;
- PKCS #9 `friendlyName` mirrors `CKA_LABEL` when it fits the standard
  BMPString syntax;
- PKCS #9 `localKeyId` mirrors `CKA_ID`; and
- private OID `2.25.143450012756208704387410405620256874559` contains a
  canonical versioned encoding of all authoritative PKCS #11 attributes,
  including the exact label and ID.

Private-key attribute metadata is written as version 5 with explicit wrapping
and unwrapping permissions. The recognized version-4 attribute layout omits
those two permissions; readers default them to false and log a warning.
Version-4 encrypted envelopes are authenticated with their original
version-bound associated data and retain the historical `software-private-`
identity derived from the ciphertext record's SHA3-256 digest. Version-1 private
data payloads use that outer encrypted-record identity. The next explicit
update writes version 5 and embeds the same identity. Reading a record never rewrites it. Unknown versions, malformed records, empty explicit identities, and
failed authenticated decryption remain errors; there is no automatic reset.

The private attribute preserves labels outside PKCS #9's BMPString range.
Conflicting, duplicate, unknown, noncanonical, or malformed attributes are
rejected.

Secret payloads use a distinct canonical CBOR schema containing the
raw secret and its authoritative PKCS #11 attributes. All private record kinds are
encrypted and authenticated under the private master key before publication.

## Password-encrypted PKCS #8 export

The low-level `PKCS11RS_SoftwareExportPrivateKey` extension exports an
extractable software private key as a DER-encoded PKCS #8
`EncryptedPrivateKeyInfo`. It is deliberately not part of the standard
PKCS #11 function table.

The selected session must have an active `CKU_USER` login. The target must be
a visible software private key with `CKA_EXTRACTABLE=CK_TRUE`; it can be a
session key on any ordinary slot. A false `CKA_EXTRACTABLE` returns
`CKR_KEY_UNEXTRACTABLE`. Native hardware keys are rejected by their material
type; this extension does not export native private-key values.

The export password is supplied directly to the extension and can be the same
bytes the caller passed to `C_Login` if that is the desired interface. It is
not recovered from or retained by the login implementation. It must contain
8–1024 bytes. The output uses:

- PBES2;
- scrypt with `N=16384`, `r=8`, `p=1`, and a fresh 16-byte salt; and
- AES-256-CBC with a fresh 16-byte IV.

The encrypted plaintext is the complete attributed `OneAsymmetricKey`
described above, so caller-supplied `CKA_LABEL` and `CKA_ID` remain available
in its PKCS #9 and private attributes. Consumers which do not understand the
private pkcs11rs OID can still import and use the standard key material.
OpenSSL's `pkey` decode/re-encode path retains that key material but emits a
new PKCS #8 object without the input attributes. Consequently, a key
round-tripped through OpenSSL must be given its label, ID, and other PKCS #11
policy attributes again when it is imported. Copying the encrypted DER
unchanged retains all attributes.

The function follows the normal PKCS #11 output convention: pass
`pEncryptedKey=NULL` to query the DER length. A short buffer returns
`CKR_BUFFER_TOO_SMALL` and the required length.

For example, after writing the returned bytes to `exported-key.der`, OpenSSL 3
can inspect the envelope and import the key:

```sh
openssl asn1parse -inform DER -in exported-key.der -i
openssl pkey -inform DER -in exported-key.der -passin pass:'export password' \
  -outform DER -out imported-key.der
openssl pkey -inform DER -in imported-key.der -check -text -noout
```

An incorrect login PIN, or corruption that prevents authentication of the
wrapped master key, returns `CKR_PIN_INCORRECT` without exposing which case
occurred. Structurally malformed headers and malformed or unauthentic private
records fail closed with `CKR_DATA_INVALID`. If records exist in either the
public or private realm but the header is missing, `C_InitToken` returns
`CKR_DATA_INVALID` before clearing either realm or creating a replacement
header. Existing encrypted records remain available for recovery with the
original header. A genuinely empty store can be initialized normally.

Encrypted private records are limited to 1 MiB, including the serialized
attributes and encryption envelope. Creation or replacement exceeding that limit
returns `CKR_DEVICE_MEMORY` before publishing a record. Rejection preserves the
existing inventory and does not leave an object that a later login cannot load.

## Durability and concurrency

The shared `durable-state` file-publication helper publishes immutable header
generations and local object files without overwriting existing entries.
The private directory and its subdirectories are mode `0700` on Unix; header
and record files are mode `0600`. New immutable files are written under unique
temporary names, flushed, and atomically published with a hard link. Publication
and deletion sync the containing directory on Unix. Other targets sync file
contents without the same directory-entry durability guarantee. Persistent
software-token storage requires a filesystem with hard-link support; local
NTFS, APFS, and common Linux filesystems are suitable, while removable
filesystems such as exFAT and network filesystems are not assumed to be.

PIN changes use monotonically increasing immutable header generations. The
new generation is published durably before older generations are removed.
After a crash, either the old header remains current or the new, higher
generation wins; a partially written header is never selected.

Record files are immutable and content-addressed. Concurrent identical reads
are safe. Concurrent creates publish distinct nonce-bearing records.
Concurrent deletion or PIN changes are first-writer-wins at their atomic
publication point; another process may retain already-unlocked key material
until its own logout or teardown, and sees filesystem changes after its next
login/reload.

An attribute update publishes its replacement before deleting the previous
record. A crash between these steps can leave two records with the same object
identity; loading rejects that ambiguity rather than selecting one arbitrarily.
Reported deletion failures use the shared
[replacement and recovery rules](storage.md#provider-boundary). The encrypted
private-object cache is reloaded after failure; an unreadable or ambiguous
private store releases its unlocked state and requires fresh authentication.

## Supported keys and operations

The private-key material and cryptographic operations are the shared typed
implementations also used by the module's projection code; the software-slot
backend does not duplicate cryptography.

RSA, ML-DSA, and ML-KEM private-key handles share immutable key material through
`Arc`. Cloning a PKCS #11 object copies its metadata and policy while sharing
the parsed key and its precomputed values. Each object's authorization and
lifecycle remain independent; the key allocation is released and zeroized when
its last owner is dropped. This does not change persisted key encodings.

- RSA: 1024 through 4096 bits in 256-bit increments; PKCS #1 v1.5, raw RSA,
  OAEP decryption, PKCS #1 signatures, and PSS signatures.
- Weierstrass EC: NIST P-224, P-256, P-384, P-521, secp256k1,
  brainpoolP256r1, brainpoolP384r1, and brainpoolP512r1; ECDSA and ECDH.
- Edwards: Ed25519 and Ed448 signing. Private imports use 32-byte and 57-byte
  seeds; every correctly sized seed is valid input. Shared public-key validation
  rejects weak and noncanonical points; Ed25519 verification uses Dalek strict
  verification and Ed448 uses checked subgroup validation. See the
  [Edwards validation policy](https://github.com/qpernil/software-key-core/blob/main/docs/edwards-key-validation.md)
  for the precise checks and RFC 8032 references.
- Montgomery: X25519 and X448 key agreement.
- ML-DSA: FIPS 204 parameter sets ML-DSA-44, ML-DSA-65, and ML-DSA-87;
  key-pair generation plus pure and prehashed signing and verification with
  optional context and deterministic or hedged signing.
- [Composite ML-DSA](post-quantum-hybrid-signatures.md) pairs ML-DSA with
  ECDSA or Ed25519 in four RFC 10073 suites.
- [SLH-DSA](#slh-dsa-parameters-and-key-attributes) supports all twelve
  FIPS 205 parameter sets for pure and prehashed signing and verification.
- ML-KEM: FIPS 203 parameter sets ML-KEM-512, ML-KEM-768, and ML-KEM-1024;
  key-pair generation plus PKCS #11 3.2 encapsulation and decapsulation.
- [Hybrid KEMs](#concrete-hybrid-kems) combine ML-KEM with P-256, X25519
  or P-384.
- AES: 128, 192, and 256-bit keys with ECB, CBC, CBC-PAD, CTR, CCM, GCM,
  AES-KW, AES-KWP, CMAC, CMAC-GENERAL, and GMAC.
- Legacy 3DES: three-key 24-byte keys with ECB, CBC, and CBC-PAD. This is a
  host software compatibility facility exposed in full by named software slots;
  a device composition surface may expose only consuming operations for a
  backend-produced secret. Its mechanism entries do not claim hardware support.
  `CKM_DES3_KEY_GEN` supplies the fixed 24-byte length
  when `CKA_VALUE_LEN` is omitted and sets odd parity on each generated byte.
  An explicit length must be 24; variable-length key generators still require
  `CKA_VALUE_LEN`.
- HMAC: generic or hash-specific keys with SHA-1, SHA-224, SHA-256, SHA-384,
  and SHA-512, including the fixed-length and `*_HMAC_GENERAL` one-shot and
  multipart signing and verification mechanisms.
  Generic generation accepts an explicit hash-specific HMAC key type. The
  SHA-1, SHA-256, SHA-384, and SHA-512 generation mechanisms imply their
  corresponding key type; a conflicting template type is rejected. They
  require `CKA_VALUE_LEN`, accept no mechanism parameters, and record the
  requested mechanism in `CKA_KEY_GEN_MECHANISM`.
- PBKDF2: generic-secret generation with HMAC-SHA-1, SHA-224, SHA-256,
  SHA-384, or SHA-512.
- Derivation: ECDH with `CKD_NULL` or SHA-1/SHA-2/SHA-3 X9.63 KDFs, and HKDF
  extract, expand, or extract-and-expand with SHA-1, SHA-256, SHA-384, or
  SHA-512. ECDH accepts raw peer public keys and DER OCTET STRING wrappers;
  inputs matching the curve's raw public-key length are interpreted as raw,
  even if their bytes also resemble a DER wrapper.
  Secret-key composition supports `CKM_CONCATENATE_BASE_AND_KEY`,
  `CKM_CONCATENATE_BASE_AND_DATA`, `CKM_EXTRACT_KEY_FROM_KEY`, and
  `CKM_SHA256_KEY_DERIVATION` through the shared session layer. Named software
  slots expose them generally; device slots expose them only when a native
  operation can produce a session secret for them to consume.
  `CKM_SP800_108_COUNTER_KDF` supports AES-CMAC with one output key per call,
  ordered public input fields, and explicit counter/length encodings. The same
  KDF engine accepts software keys and protected YubiHSM AES keys via a CMAC
  callback. YubiHSM bases use device AES-ECB; derived session objects use the
  common module layer. See the [KDF profile](scp-key-provider/operation-matrix.md#implemented-cmac-counter-kdf-profile).
- Wrapping: AES-KW, AES-KWP, RSA PKCS #1 v1.5, RSA-OAEP, and hybrid
  RSA-AES. Secret keys and, where the representation permits it, canonical
  bare-PKCS #8 asymmetric private keys can be wrapped and unwrapped.

AES and 3DES ECB, CBC, and CBC-PAD encryption and decryption emit complete blocks during
`C_EncryptUpdate` and `C_DecryptUpdate`. CBC chaining carries across updates;
partial blocks remain buffered. CBC-PAD decryption additionally retains the
last ciphertext block until `C_DecryptFinal` validates padding. Length queries
and `CKR_BUFFER_TOO_SMALL` do not consume input or advance the IV. GCM and CCM
remain buffered until Final, so decryption releases no unauthenticated
plaintext. Other cipher mechanisms retain their buffered multipart behavior.

The slot advertises these exact mechanism groups:

The software provider accepts GCM and GMAC tags of 96, 104, 112, 120 or 128
bits. Shorter and nonstandard tag lengths return `CKR_MECHANISM_PARAM_INVALID`.
The PKCS #11 interface has no short-tag opt-in.

Hash-specific RSA PKCS/PSS and ECDSA signatures use the same incremental
hashing for single-part and multipart calls. The private operation consumes
one digest (or RSA DigestInfo). Raw RSA/ECDSA and EdDSA retain complete inputs.

Software, PIV and virtual YubiHSM keys share the same streaming ML-DSA
signing and verification code. Pure ML-DSA streams the original message
into the [FIPS 204 representative μ](piv.md#streaming-ml-dsa-through-external-μ).
Each [composite signature suite](post-quantum-hybrid-signatures.md) streams
its specified message hash and uses the resulting digest for both components.
Memory use is independent of message length.

Both raw and hashed RSA-PSS mechanisms require `CK_RSA_PKCS_PSS_PARAMS`.
For a hashed mechanism, `hashAlg` must match the mechanism's message hash;
`mgf` and `sLen` select the MGF1 hash and salt length independently.

| Mechanisms | Key-size range | Flags |
| --- | ---: | --- |
| `CKM_RSA_PKCS_KEY_PAIR_GEN` | 1024–4096 | `CKF_GENERATE_KEY_PAIR` |
| `CKM_RSA_X_509` | 1024–4096 | `CKF_ENCRYPT \| CKF_DECRYPT \| CKF_SIGN \| CKF_VERIFY` |
| `CKM_RSA_PKCS` | 1024–4096 | `CKF_ENCRYPT \| CKF_DECRYPT \| CKF_SIGN \| CKF_VERIFY \| CKF_WRAP \| CKF_UNWRAP` |
| `CKM_RSA_PKCS_OAEP` | 1024–4096 | `CKF_ENCRYPT \| CKF_DECRYPT \| CKF_WRAP \| CKF_UNWRAP` |
| `CKM_RSA_PKCS_PSS`, hashed RSA PKCS and PSS variants for SHA-1, SHA-2, and SHA-3 | 1024–4096 | `CKF_SIGN \| CKF_VERIFY` |
| `CKM_EC_KEY_PAIR_GEN` | 224–521 | `CKF_GENERATE_KEY_PAIR \| CKF_EC_F_P \| CKF_EC_NAMEDCURVE` |
| `CKM_ECDSA` and hashed ECDSA variants for SHA-1, SHA-2, and SHA-3 | 224–521 | `CKF_SIGN \| CKF_VERIFY \| CKF_EC_F_P \| CKF_EC_NAMEDCURVE` |
| `CKM_ECDH1_DERIVE`, `CKM_ECDH1_COFACTOR_DERIVE` | 224–521 | `CKF_DERIVE` |
| `CKM_EC_EDWARDS_KEY_PAIR_GEN`, `CKM_EC_MONTGOMERY_KEY_PAIR_GEN` | 255–448 | `CKF_GENERATE_KEY_PAIR \| CKF_EC_NAMEDCURVE \| CKF_EC_CURVENAME` |
| `CKM_EDDSA` | 255–448 | `CKF_SIGN \| CKF_VERIFY` |
| `CKM_ML_DSA_KEY_PAIR_GEN` | 1312–2592 bytes | `CKF_GENERATE_KEY_PAIR` |
| `CKM_ML_DSA` | 1312–2592 bytes | `CKF_SIGN \| CKF_VERIFY` |
| `CKM_HASH_ML_DSA` | 1312–2592 bytes | `CKF_SIGN \| CKF_VERIFY` |
| `CKM_HASH_ML_DSA_SHA224/256/384/512`, `CKM_HASH_ML_DSA_SHA3_224/256/384/512`, `CKM_HASH_ML_DSA_SHAKE128/256` | 1312–2592 bytes | `CKF_SIGN \| CKF_VERIFY` |
| `CKM_SLH_DSA_KEY_PAIR_GEN` | 32–64 bytes | `CKF_GENERATE_KEY_PAIR` |
| `CKM_SLH_DSA`, `CKM_HASH_SLH_DSA` and the ten hash-specific variants | 32–64 bytes | `CKF_SIGN \| CKF_VERIFY` |
| `CKM_ML_KEM_KEY_PAIR_GEN` | 800–1568 bytes | `CKF_GENERATE_KEY_PAIR` |
| `CKM_ML_KEM` | 800–1568 bytes | `CKF_ENCAPSULATE \| CKF_DECAPSULATE` |
| `CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN`, `CKM_PKCS11RS_MLDSA44_P256` | 1377 bytes | `CKF_GENERATE_KEY_PAIR` or `CKF_SIGN \| CKF_VERIFY` |
| `CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN`, `CKM_PKCS11RS_MLDSA65_P384` | 2049 bytes | `CKF_GENERATE_KEY_PAIR` or `CKF_SIGN \| CKF_VERIFY` |
| `CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN`, `CKM_PKCS11RS_MLDSA87_P384` | 2689 bytes | `CKF_GENERATE_KEY_PAIR` or `CKF_SIGN \| CKF_VERIFY` |
| `CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN`, `CKM_PKCS11RS_MLDSA44_ED25519` | 1344 bytes | `CKF_GENERATE_KEY_PAIR` or `CKF_SIGN \| CKF_VERIFY` |
| `CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN`, `CKM_PKCS11RS_MLKEM768_P256` | 1249 bytes | `CKF_GENERATE_KEY_PAIR` or `CKF_ENCAPSULATE \| CKF_DECAPSULATE` |
| `CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN`, `CKM_PKCS11RS_MLKEM768_X25519` | 1216 bytes | `CKF_GENERATE_KEY_PAIR` or `CKF_ENCAPSULATE \| CKF_DECAPSULATE` |
| `CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN`, `CKM_PKCS11RS_MLKEM1024_P384` | 1665 bytes | `CKF_GENERATE_KEY_PAIR` or `CKF_ENCAPSULATE \| CKF_DECAPSULATE` |
| `CKM_PKCS11RS_PROJECT_PUBLIC_KEY` | 0 | `CKF_DERIVE` |
| `CKM_GENERIC_SECRET_KEY_GEN` | 1–1024 bytes | `CKF_GENERATE` |
| `CKM_SHA_1_KEY_GEN`, `CKM_SHA256_KEY_GEN`, `CKM_SHA384_KEY_GEN`, `CKM_SHA512_KEY_GEN` | 1–1024 bytes | `CKF_GENERATE` |
| `CKM_AES_KEY_GEN` | 16–32 bytes | `CKF_GENERATE` |
| `CKM_DES3_KEY_GEN` | 24 bytes | `CKF_GENERATE` |
| `CKM_PKCS5_PBKD2` | 1–1024 bytes | `CKF_GENERATE` |
| `CKM_AES_ECB`, `CKM_AES_CBC`, `CKM_AES_CBC_PAD`, `CKM_AES_CTR`, `CKM_AES_CCM`, `CKM_AES_GCM` | 16–32 bytes | `CKF_ENCRYPT \| CKF_DECRYPT` |
| `CKM_AES_KEY_WRAP`, `CKM_AES_KEY_WRAP_KWP` | 16–32 bytes | `CKF_ENCRYPT \| CKF_DECRYPT \| CKF_WRAP \| CKF_UNWRAP` |
| `CKM_AES_CMAC`, `CKM_AES_CMAC_GENERAL`, `CKM_AES_GMAC` | 16–32 bytes | `CKF_SIGN \| CKF_VERIFY` |
| `CKM_DES3_ECB`, `CKM_DES3_CBC`, `CKM_DES3_CBC_PAD` | 24 bytes | `CKF_ENCRYPT \| CKF_DECRYPT` |
| SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512 HMAC and `*_HMAC_GENERAL` | 1–1024 bytes | `CKF_SIGN \| CKF_VERIFY` |
| `CKM_HKDF_DERIVE` | 20–64 bytes | `CKF_DERIVE` |
| `CKM_SP800_108_COUNTER_KDF` (AES-CMAC) | 128–256 bits | `CKF_DERIVE` |
| `CKM_CONCATENATE_BASE_AND_KEY`, `CKM_CONCATENATE_BASE_AND_DATA` | 1–1024 bytes | `CKF_DERIVE` |
| `CKM_EXTRACT_KEY_FROM_KEY`, `CKM_SHA256_KEY_DERIVATION` | 1–1024 bytes | `CKF_DERIVE` |
| `CKM_RSA_AES_KEY_WRAP` | 1024–4096 | `CKF_WRAP \| CKF_UNWRAP` |
| SHA-1, SHA-2, and SHA-3 digest mechanisms | 0 | `CKF_DIGEST` |

The numeric range is the envelope representable by `C_GetMechanismInfo`;
`CKA_EC_PARAMS` selects and validates the exact named curve. For ML-DSA,
SLH-DSA and ML-KEM, the range is the encoded public-key size and `CKA_PARAMETER_SET`
selects the exact parameter set.

### ML-DSA parameters and key attributes

`CKM_ML_DSA_KEY_PAIR_GEN` takes no mechanism parameter. The public-key
template must contain `CKA_PARAMETER_SET` with `CKP_ML_DSA_44`,
`CKP_ML_DSA_65`, or `CKP_ML_DSA_87`. Generated public and private objects use
`CKK_ML_DSA`; both expose `CKA_PARAMETER_SET`. Public `CKA_VALUE` is the raw
FIPS 204 encoded public key. Private `CKA_SEED` is the 32-byte generation seed
and private `CKA_VALUE` is the expanded FIPS 204 private key; the normal
PKCS #11 sensitive-attribute rules protect both private values. Software import
accepts `CKA_SEED`, expanded `CKA_VALUE`, or both; when both are present the
complete expanded encoding must match the seed expansion. Expanded ML-DSA
imports check coefficient ranges, `tr`/`t0` algebraic consistency and a
signing/verification pairwise test in
[software-key-core](https://github.com/qpernil/software-key-core/blob/main/docs/ml-dsa-key-validation.md).
Expanded-only keys have no recoverable `CKA_SEED`. Software tokens, virtual
PIV, and virtual YubiHSM use the same shared import validation and retain the
seed when available or the expanded key otherwise. Their native transport
encodings are documented in [PIV](piv.md) and
[virtual YubiHSM PQC keys](yubihsm-post-quantum.md).

`CKM_ML_DSA` without a parameter uses an empty context and hedge-preferred
signing. A `CK_SIGN_ADDITIONAL_CONTEXT` parameter may supply a context of at
most 255 bytes and select `CKH_HEDGE_PREFERRED`, `CKH_HEDGE_REQUIRED`, or
`CKH_DETERMINISTIC_REQUIRED`. Verification uses the supplied context and
ignores the hedge choice. Persistent generated keys are stored using the
standard ML-DSA PKCS #8 seed encoding inside the software token's existing
encrypted private-key record. Expanded-only imports use the RFC 9881 expanded
encoding in that same record. PKCS #8 import also accepts the combined form
and checks all supplied seed, expanded and public material for consistency.

`CKM_HASH_ML_DSA` signs and verifies an already-computed digest using FIPS 204
HashML-DSA. It requires `CK_HASH_SIGN_ADDITIONAL_CONTEXT`: the same context and
hedging fields as pure ML-DSA, plus `hash`. Supported values are `CKM_SHA224`,
`CKM_SHA256`, `CKM_SHA384`, `CKM_SHA512`, and `CKM_SHA3_224/256/384/512`.
The digest must have the selected hash's exact output length. Verification
ignores the hedging field. This mechanism supports single-part operations only;
`C_SignUpdate/Final` and `C_VerifyUpdate/Final` return
`CKR_FUNCTION_NOT_SUPPORTED` and terminate the operation. Passing a digest to
pure `CKM_ML_DSA` produces a pure signature over those bytes, not HashML-DSA.

The hash-specific `CKM_HASH_ML_DSA_<hash>` mechanisms take the original message
and compute its prehash in the module. All ten PKCS #11 3.2 variants are
supported: SHA-224/256/384/512, SHA3-224/256/384/512, SHAKE128 (32-byte digest),
and SHAKE256 (64-byte digest). They accept optional
`CK_SIGN_ADDITIONAL_CONTEXT`, with the same defaults, context limit, and
hedging modes as pure ML-DSA; verification ignores the hedging field.
Single-part and multipart signing and verification are supported. Multipart
operations hash each part at `C_SignUpdate` or `C_VerifyUpdate` and retain
only the hash state. Length queries and short-output retries preserve the
live hash state. For both HashML-DSA interfaces the module constructs μ
from the public key, HashML-DSA domain, context, hash OID and digest. Signing
and verification use this 64-byte value on all three backends.

### SLH-DSA parameters and key attributes

The software token uses `software-key-core` for all twelve FIPS 205 SHA-2 and
SHAKE parameter sets. Use `CKA_PARAMETER_SET` in the public template with
`CKM_SLH_DSA_KEY_PAIR_GEN` and omit it from the private template. Both objects
expose the selected parameter set and use `CKK_SLH_DSA`. Public `CKA_VALUE`
holds `PK.seed || PK.root`. Private `CKA_VALUE` holds
`SK.seed || SK.prf || PK.seed || PK.root` and follows the normal sensitive
attribute rules. Private imports validate that the supplied root matches the
seeds. Public-key info and encrypted private-key storage use the RFC 9909
encodings.

`CKM_SLH_DSA` takes the original message. `CKM_HASH_SLH_DSA` takes a
caller-computed SHA-2 or SHA-3 digest in a single-part operation and uses
`CK_HASH_SIGN_ADDITIONAL_CONTEXT` to select the hash. The ten
`CKM_HASH_SLH_DSA_<hash>` variants hash the message on the software token,
including SHAKE128 and SHAKE256, and support multipart sign and verify.
Pure SLH-DSA and the hash-specific variants accept optional
`CK_SIGN_ADDITIONAL_CONTEXT` with up to 255 context bytes. Signing supports
all three hedge modes. Verification ignores the hedge mode. For pure
SLH-DSA, use `C_Verify` for a single part or the PKCS #11 3.2
`C_VerifySignature*` interface for multipart verification.

Signature sizes range from 7,856 to 49,856 bytes. The mechanisms are
advertised on the software token. PKCS #11 tests cover all parameter sets,
malformed imports, and output-buffer retries. The shared crate verifies a
deterministic HashSLH-DSA known-answer vector from NIST ACVP.

#### SLH-DSA buffering and the proposed RustCrypto API

For pure `CKM_SLH_DSA`, the provider buffers the entire message for both
multipart signing and multipart verification. The hash-specific
`CKM_HASH_SLH_DSA_<hash>` mechanisms process each chunk incrementally and
use memory independent of message length. Switching to HashSLH-DSA changes
the signed input, so both parties must agree to use it.

RustCrypto's [`slh-dsa` 0.2.0 verifier](https://github.com/RustCrypto/signatures/blob/69d25bc5ba2f1512104e0341e1155801af28d053/slh-dsa/src/verifying_key.rs#L55-L119)
computes `H_msg` and verifies the resulting digest in one call.
[`MultipartVerifier`](https://github.com/RustCrypto/signatures/blob/69d25bc5ba2f1512104e0341e1155801af28d053/slh-dsa/src/verifying_key.rs#L190-L194)
accepts separate slices, but the caller must supply all of them at once.

An **incremental, signature-first verifier** in RustCrypto would let
`software-key-core` stream pure verification for all twelve parameter sets.
The crate could keep [FIPS 205, Algorithm 20](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=46)
internal and expose just three operations.

| PKCS #11 call | Proposed RustCrypto operation |
| --- | --- |
| `C_VerifySignatureInit` | Create an opaque verifier from the public key, signature and context. Extract `R` from the signature and initialize `H_msg` with the key and context prefix. |
| `C_VerifySignatureUpdate` | Absorb each message chunk without retaining it. |
| `C_VerifySignatureFinal` | Consume the state, finish `H_msg` and reuse the crate's existing digest splitting, FORS and hypertree verification. |

The verifier would absorb `R || PK.seed || PK.root || 0x00 || len(ctx) || ctx`
before the first message byte, encoding the context length in one byte.
RustCrypto could split `HashSuite::h_msg` into initialization, update and
finalization, keeping the SHA-2 MGF1 step or SHAKE256 output extraction
in finalization. The existing one-shot verifier could use the same code.
This keeps domain separation inside RustCrypto and avoids exposing an API
that accepts an arbitrary digest.

This change would only address verification. [Pure signing](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf#page=45)
first reads the message to derive `R`, then reads it again to compute
`H_msg`. The PKCS #11 signing interface cannot request a second pass.

### ML-KEM parameters and key attributes

`CKM_ML_KEM_KEY_PAIR_GEN` takes no mechanism parameter. The public-key
template must contain `CKA_PARAMETER_SET` with `CKP_ML_KEM_512`,
`CKP_ML_KEM_768`, or `CKP_ML_KEM_1024`. Generated public and private objects
use `CKK_ML_KEM`; both expose `CKA_PARAMETER_SET`. Public `CKA_VALUE` is the
raw FIPS 203 encapsulation key. Private `CKA_SEED` is the 64-byte generation
seed and private `CKA_VALUE` is the expanded FIPS 203 decapsulation key; the
normal PKCS #11 sensitive-attribute rules protect both private values. Software import
accepts `CKA_SEED`, expanded `CKA_VALUE`, or both; when both are present the
complete expanded encoding must match the seed expansion.
Expanded-only keys have no recoverable `CKA_SEED`. Software tokens, virtual
PIV, and virtual YubiHSM use the same shared import validation and retain the
seed when available or the expanded key otherwise. Their native transport
encodings are documented in [PIV](piv.md) and
[virtual YubiHSM PQC keys](yubihsm-post-quantum.md).

Expanded private imports through `CKA_VALUE` use the shared
[ML-KEM import validation](https://github.com/qpernil/software-key-core/blob/main/docs/ml-kem-key-validation.md).
Encoding/hash checks precede a randomized encapsulation/decapsulation pairwise
test for every parameter set. Inconsistent pairs return
`CKR_ATTRIBUTE_VALUE_INVALID`; unavailable randomness returns `CKR_RANDOM_NO_RNG`.
Seed imports derive the complete pair internally.

`CKM_ML_KEM` takes no mechanism parameter. `C_EncapsulateKey` requires a
public key with `CKA_ENCAPSULATE=CK_TRUE`, returns the parameter-set-sized
ciphertext, and creates a 32-byte shared-secret object. `C_DecapsulateKey`
requires the corresponding private key with `CKA_DECAPSULATE=CK_TRUE` and
creates the same secret. The output template may select `CKK_GENERIC_SECRET`
at its full 32-byte length or `CKK_AES` at 16, 24, or 32 bytes.

The KEM operations use the PKCS #11 3.2 function-table entries. The mechanisms
and key-pair generation remain discoverable through every supported interface,
but the 2.40, 3.0, and 3.1 tables have no KEM operation slots. Persistent
generated keys use the standard ML-KEM PKCS #8 seed encoding inside the
software token's existing encrypted private-key record; expanded-only keys use
the RFC 9935 expanded encoding. PKCS #8 and attribute imports also accept both
seed and expanded forms together and require a complete match, including `z`.
Public ML-KEM objects
use the existing software-backed public-object record.

### Concrete hybrid KEMs

The three vendor key types and six mechanisms implement exactly the profile in
[Post-quantum hybrid key exchange](post-quantum-hybrid-key-exchange.md):
concrete-hybrid-kems draft-04, hybrid-kems draft-12, X-Wing draft-10,
FIPS 203, FIPS 202, SEC 1 version 2.0, and RFC 7748. Generation takes no
parameter. Public `CKA_VALUE` is the construction's combined public encoding;
private `CKA_SEED` and extractable private `CKA_VALUE` are the inseparable
32-byte seed. Software persistence uses private OIDs
`1.3.6.1.4.1.41482.10.1` through `.10.3`, absent parameters, and the combined
public encoding in `CKA_PUBLIC_KEY_INFO`.

### PBKDF2 parameters

`CKM_PKCS5_PBKD2` is accepted only by `C_GenerateKey` on a named software
slot. It uses `CK_PKCS5_PBKD2_PARAMS2`, requires `CKZ_SALT_SPECIFIED`, a
positive iteration count representable as `u32`, and no PRF data. Supported
PRFs are `CKP_PKCS5_PBKD2_HMAC_SHA1`, `_SHA224`, `_SHA256`, `_SHA384`, and
`_SHA512`. `CKA_VALUE_LEN` selects an output from 1 through 1024 bytes. The
default output is `CKK_GENERIC_SECRET`; a template may instead select any
supported software secret-key type whose length constraints the requested
output satisfies. Invalid parameters return `CKR_MECHANISM_PARAM_INVALID`.

## Key policy

Software keys persist and enforce explicit `CKA_ALLOWED_MECHANISMS` restrictions,
while queries report their intersection with the key's actual operation capabilities.
The computed list is not stored as additional policy. Software keys also enforce
`CKA_WRAP_TEMPLATE`, `CKA_UNWRAP_TEMPLATE`, `CKA_DERIVE_TEMPLATE`, and
`CKA_WRAP_WITH_TRUSTED`. An absent allowed-mechanisms list is unrestricted; an
explicit empty list permits no mechanism. Nested policy templates are merged
or matched according to their PKCS #11 roles and are returned through the
nested `C_GetAttributeValue` buffer protocol.

Software-token SO administration does not yet create trusted wrapping keys.
Consequently `CKA_TRUSTED=CK_TRUE` is unsupported and a target with
`CKA_WRAP_WITH_TRUSTED=CK_TRUE` fails closed.

Composite signature objects, contexts, variable-length outputs and standard OIDs
are specified in [Composite ML-DSA signatures](post-quantum-hybrid-signatures.md).
