# Post-quantum keys on a virtual YubiHSM

Virtual YubiHSMs with `firmware-full` support standalone and composite ML-DSA,
ML-KEM and hybrid KEMs. These keys use the same token objects, metadata,
permissions, persistence and authenticated sessions as other asymmetric keys.
Physical YubiHSM slots do not advertise these virtual algorithms.

The mapping is:

| Parameter set or construction | YubiHSM algorithm |
| --- | ---: |
| ML-DSA-44 | 59 |
| ML-DSA-65 | 60 |
| ML-DSA-87 | 61 |
| ML-KEM-512 | 62 |
| ML-KEM-768 | 63 |
| ML-KEM-1024 | 64 |
| MLKEM768-P256 | 65 |
| MLKEM768-X25519 | 66 |
| MLKEM1024-P384 | 67 |
| MLDSA44_P256 | 68 |
| MLDSA65_P384 | 69 |
| MLDSA87_P384 | 70 |
| MLDSA44_ED25519 | 71 |

## Standalone ML-DSA and ML-KEM

A device contributes `CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA`, `CKM_HASH_ML_DSA`,
the ten `CKM_HASH_ML_DSA_<hash>` variants,
`CKM_ML_KEM_KEY_PAIR_GEN`, or `CKM_ML_KEM` to the slot mechanism list only when
it reports a corresponding algorithm from 59 through 64. Normal slot-mechanism
checks, per-object usage flags, and `CKA_ALLOWED_MECHANISMS` select the transport
path without a separate command filter.

Key-pair generation uses the existing `GenerateAsymmetricKey` command. Private
seed, expanded, or combined imports use `PutAsymmetricKey`, and public
projection uses `GetPublicKey`. Raw native import accepts the exact-length
seed, expanded key, or seed followed by expanded key; shared software-key-core
validation rejects malformed and inconsistent material. PKCS #11 imports accept
`CKA_SEED`, expanded `CKA_VALUE`, or both, and send a validated seed when
available or the expanded key otherwise. Device persistence uses the same
seed-preferred representation and restores existing seed records as well as
expanded-only keys. Reported object lengths remain the logical seed lengths.

Standalone ML-DSA uses virtual command `SignMlDsa` (`0x0d`). The request
body is exactly 67 bytes, `key ID (u16 BE) | hedge mode (u8) | μ (64 bytes)`.
Modes 0, 1 and 2 select deterministic signing, required randomization and
preferred randomization respectively. The HSM enforces key permissions and
performs the private operation, including any randomization. The response is
the raw signature. This internal protocol requires matching client and device
builds.

PKCS11RS uses the same [streaming μ computation](piv.md#streaming-ml-dsa-through-external-μ)
for software, PIV and virtual YubiHSM keys. Pure ML-DSA streams the message
into the representative. The ten hash-specific HashML-DSA mechanisms stream
the selected hash. Generic `CKM_HASH_ML_DSA` takes a single caller-supplied
digest. PKCS11RS checks the digest length and incorporates the hash OID for
both HashML-DSA paths. All three paths bind the public key, domain and context
on the host. The HSM cannot check those inputs from μ alone. Verification
computes μ locally from the expected inputs and projected public key.

PKCS #11 ML-KEM encapsulation runs locally using the public material. Native
decapsulation uses command `0x0f`, whose request is the key ID followed by the
ciphertext. The shared secret is published as the requested PKCS #11 session
secret object; the ML-KEM private key never leaves the HSM.

The virtual protocol also offers encapsulation command `0x0e` with capability
`0x3b`, but projected public operations do not use it. Native ML-DSA signing uses
`0x3a`, and ML-KEM decapsulation uses `0x3c`. Private templates map through the
[native capability mapping](yubihsm-capability-mapping.md) without permission-only
metadata. Public encapsulation defaults to enabled and honors explicit public
template restrictions independently. Stored native permission overrides are
ignored; public restrictions remain effective.

## Hybrid KEMs and composite signatures

Algorithms 65–67 implement the exact specification profile in
[Post-quantum hybrid key exchange](post-quantum-hybrid-key-exchange.md).
The protocol provides `EncapsulateHybridKem` (`0x10`), `DecapsulateHybridKem` (`0x11`),
and capability bits `0x3d` and `0x3e`. PKCS #11 encapsulation runs locally; native
decapsulation uses `0x11` with capability `0x3e`. `PutAsymmetricKey` imports exactly the
draft's inseparable 32-byte seed; `GetPublicKey` returns the combined public
encoding. Their construction-specific mechanisms appear only when the device
reports the corresponding algorithm, so physical YubiHSM firmware retains its
ordinary mechanism surface.

Algorithms 68–71 pair ML-DSA with ECDSA or Ed25519 in one inseparable key.
The provider streams the message into the suite's hash and sends the digest
and context to `SignCompositeMlDsa` (`0x12`, capability `0x3f`). Both components
sign inside the HSM. See [Composite ML-DSA](post-quantum-hybrid-signatures.md)
for the RFC 10073 encodings, hash selection and request layout.
