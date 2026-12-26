# Composite ML-DSA signatures

PKCS11RS implements four Composite ML-DSA constructions from
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html). Each construction is
one inseparable keypair, one signing operation, and one verification operation.
The combined signature contains both component signatures, and verification
requires both to succeed. Component keys cannot be selected or projected as
standalone keys. PKCS #11 3.2 does not assign composite signature identifiers,
so the PKCS #11 mechanisms and key types are private extensions; the algorithm
OIDs, cryptographic construction and serialized encodings are standardized.

| PKCS11RS construction | RFC 10073 algorithm | OID | Public bytes | Private bytes | Maximum signature bytes |
| --- | --- | --- | ---: | ---: | ---: |
| `MLDSA44_P256` | `id-MLDSA44-ECDSA-P256-SHA256` | `1.3.6.1.5.5.7.6.40` | 1377 | 83 | 2492 |
| `MLDSA65_P384` | `id-MLDSA65-ECDSA-P384-SHA512` | `1.3.6.1.5.5.7.6.46` | 2049 | 96 | 3413 |
| `MLDSA87_P384` | `id-MLDSA87-ECDSA-P384-SHA512` | `1.3.6.1.5.5.7.6.49` | 2689 | 96 | 4731 |
| `MLDSA44_ED25519` | `id-MLDSA44-Ed25519-SHA512` | `1.3.6.1.5.5.7.6.39` | 1344 | 64 | 2484 |

## Mechanisms and objects

`PKCS11RS_VENDOR_BASE` is `0x50530000`. The offsets below are combined with
that base and `CKM_VENDOR_DEFINED` or `CKK_VENDOR_DEFINED` as appropriate.
Definitions are published in `pkcs11rs.h`.

| Construction | Key type | Key-pair generation | Signing and verification |
| --- | --- | --- | --- |
| `MLDSA44_P256` | `CKK_PKCS11RS_MLDSA44_P256`, offset `0x20` | `CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN`, offset `0x20` | `CKM_PKCS11RS_MLDSA44_P256`, offset `0x21` |
| `MLDSA65_P384` | `CKK_PKCS11RS_MLDSA65_P384`, offset `0x21` | `CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN`, offset `0x22` | `CKM_PKCS11RS_MLDSA65_P384`, offset `0x23` |
| `MLDSA87_P384` | `CKK_PKCS11RS_MLDSA87_P384`, offset `0x22` | `CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN`, offset `0x24` | `CKM_PKCS11RS_MLDSA87_P384`, offset `0x25` |
| `MLDSA44_ED25519` | `CKK_PKCS11RS_MLDSA44_ED25519`, offset `0x23` | `CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN`, offset `0x26` | `CKM_PKCS11RS_MLDSA44_ED25519`, offset `0x27` |

Generation takes no mechanism parameters. The operation fixes the component
algorithms and prehash; `CKA_PARAMETER_SET` is not used. Public `CKA_VALUE` is
the FIPS 204 ML-DSA public key followed by the 32-byte Ed25519 public key or
the uncompressed SEC 1 ECDSA point. Private `CKA_VALUE` is the 32-byte ML-DSA
seed followed by the 32-byte Ed25519 seed or DER `ECPrivateKey` with its named
curve present and optional publicKey absent. `CKA_SEED` is not
a composite private-key import format. Normal sensitivity, extractability,
usage flags and `CKA_ALLOWED_MECHANISMS` apply. Cross-construction use returns
`CKR_KEY_TYPE_INCONSISTENT`.

`C_SignInit` and `C_VerifyInit` accept either no parameters or
`CK_SIGN_ADDITIONAL_CONTEXT`. The context is limited to 255 bytes. Hedging
controls apply to ML-DSA. The classical component signs deterministically.
`C_Sign`/`C_Verify` and their multipart counterparts take the original message.
The module incrementally computes PH(M), using SHA-256 for `MLDSA44_P256` and
SHA-512 for the other constructions. Signing and verification retain only
the hash state as the message arrives. The same PH(M) binds both components,
so standalone ML-DSA μ cannot serve as the composite signing input. There is
no client-prehashed PKCS #11 variant.

The signature is the fixed-width ML-DSA signature followed by the 64-byte
Ed25519 signature or a variable-length DER ECDSA signature. Length queries
return the table's maximum without performing a private operation. A shorter buffer returns
`CKR_BUFFER_TOO_SMALL` and preserves the operation for retry. A successful
operation reports the actual signature length; callers must use that length.

`CKA_PUBLIC_KEY_INFO` and software-token PKCS #8 use the RFC's OID with absent
algorithm parameters. Public projection retains the whole composite key.
Encrypted software-token persistence preserves the combined private encoding.

## Shared cryptography and backend mappings

`software-key-core::composite_ml_dsa` composes the existing RustCrypto ML-DSA,
Ed25519, P-256/P-384 and SHA-2 implementations. Independent fresh component keys are
generated together. Runtime objects cache typed keys in shared ownership and
zeroize their secret material when the final owner drops.

The signed representative is
`Prefix || Label || len(context) || context || PH(M)`, with the fixed RFC prefix
and per-construction label. Both components sign that representative. The
ML-DSA component uses pure ML-DSA with the suite label as its FIPS context;
this is distinct from HashML-DSA. DER ECDSA signatures and key encodings follow
the RFC, including rejection of malformed or trailing data.

Software slots advertise generation and signing/verification without `CKF_HW`.
Capable virtual PIV and virtual YubiHSM slots perform both private components
inside the device. Public verification uses the projected combined public key.
Physical devices do not receive these virtual commands or advertise these
native algorithms.

| Construction | Virtual PIV algorithm | Virtual YubiHSM algorithm |
| --- | --- | ---: |
| `MLDSA44_P256` | `EB` | 68 |
| `MLDSA65_P384` | `EC` | 69 |
| `MLDSA87_P384` | `ED` | 70 |
| `MLDSA44_ED25519` | `EE` | 71 |

Virtual PIV generation returns `7F49 { 87 composite-public-key }`. Import uses
tag `09` containing the complete composite private encoding. Signing uses
`GENERAL AUTHENTICATE` with `7C { 82 empty, 81 PH(M) }`, optional
context tag `88`, and the existing hedging tag `89`. The algorithm fixes PH(M) to
SHA-256 for `EB` or SHA-512 for `EC`/`ED`/`EE`. Generated keys can be
attested with the standard composite SPKI OID; composite keys are not supported
as PIV F9 attestation issuers.

Virtual YubiHSM uses `SignCompositeMlDsa` (`0x12`) and capability
`sign-composite-ml-dsa` (`0x3f`). The request is
`key-id (u16 BE) | hedge-mode | prehash-id | context-length | context | PH(M)`.
Hedge modes are 0 deterministic, 1 required randomization, and 2 preferred
randomization. Prehash identifiers are `1` for SHA-256 and `3` for SHA-512, as fixed by the suite.
Generation, complete private import, public retrieval, persistence and
generated-key attestation reuse the asymmetric-object lifecycle. Only the
`firmware-full` profile exposes this extension.

## Verification and scope

Offline tests use the RFC 10073 Appendix E vectors for all four profiles:
published signatures with empty and nonempty contexts, complete public/private
and PKCS #8 encodings, SPKI, and self-signed certificate verification. Provider
tests apply those vectors through the PKCS #11 API. The PQC matrices exercise
software, virtual PIV APDUs and authenticated virtual YubiHSM sessions, including
multipart equivalence, all hedge modes, 255-byte contexts and buffer retries.
For each suite they sign and verify a 1 MiB + 1 byte message with different
chunk sizes and check that the message buffer stays unallocated.
Device tests cover import, persistence, authorization and attestation. Corruption
of either signature component is rejected.

Composite ML-DSA follows the RFC's EUF-CMA security model; it does not provide
the stronger SUF-CMA property. This implementation does not enable composite
certificate trust in the separate certificate-chain validator or add CMS/TLS
protocol negotiation.

### Historical deployment qualification

This result applies to the listed revisions. It predates the external μ
request format for standalone ML-DSA and the Ed25519 composite profile.

The release matrix passed all twelve profiles on 2026-12-03 against virtual
YubiHSM `99000001`, embedded in the AArch64 connector on `ubuntu4`. The
connector used PKCS11RS `0a7eabb` and virtual-yubihsm-core `65b073b` with
`firmware-full`. The signed macOS test client used the same PKCS11RS revision,
connected through an SSH tunnel to the deployed HTTP connector, and
authenticated with the enrolled Secure Enclave `reserve` key at Authentication
Key `1003`.

All three composite profiles passed single-part and multipart signing and
verification, empty and 255-byte contexts, all three hedging modes, and
rejection of corruption in either signature component. The matrix also
passed the standalone ML-DSA and ML-KEM cases and all three hybrid KEMs. It
checked the temporary object IDs `0x7e60`–`0x7e6b` before generation and
verified cleanup of both public and private objects.
