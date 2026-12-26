# Provider implementation proposals

**Status** — Proposed.

The [provider boundary](../provider-abstraction-plan.md) describes the current architecture.

## Harden the established boundaries

Add adversarial and fuzz coverage around untrusted binary inputs: CTAP CBOR,
YubiHSM frames, SCP responses, certificate bundles, canonical storage records,
and semantic PKCS #11 templates. Seed fuzz corpora from the protocol vectors
and malformed-input tests. ABI fuzzing must use valid allocated memory with
adversarial shapes and lengths rather than arbitrary invalid pointers.

Keep protocol parsing, size limits, canonical encoding, and secret
zeroization close to the focused component that owns them. Promote regression
inputs into ordinary tests when a failure is found.

## Improve internal adapters opportunistically

The size of `Slot` or `BackendSession` alone is not a reason to introduce a
public provider model. Split an internal capability when doing so removes
duplicated policy, clarifies ownership or locking, or allows materially
different backends to share a correct implementation.

Translate a `CK_*` mechanism or template into a typed operation at the point
where that translation improves validation or enables reuse. Avoid mechanical
conversions that merely move Cryptoki vocabulary behind a new type name.

## Migrate connector TLS to AWS-LC

Evaluate AWS-LC for the HTTPS client, connector server and CLI certificate
validation. Rustls [deprecated the ring provider constructor in 0.23.48](https://github.com/rustls/rustls/releases/tag/v%2F0.23.48).
The goal is hybrid TLS key exchange with compatible peers. PKCS #11 PQC
mechanisms are independent of the TLS provider.

Update Rustls and ureq together, select the provider explicitly, and check
the resolved features of rustls-webpki, including those enabled by
software-key-core. Verify hybrid negotiation, classical interoperability,
custom trust roots and mutual TLS. Check Linux ARM64 and Windows builds.
On iOS, build both release XCFramework slices, link the Swift and Objective-C
apps, compare linked sizes and test HTTPS on a device and the simulator.

## Prompt for credentials on iOS

An application callback could receive the same prompt metadata as the desktop
provider and return a secret or cancellation. The application would display a
native dialog while the synchronous PKCS #11 call runs off the UI thread.

## Extend focused components for concrete backends

The platform-credential crate defines a symmetric CMAC-pair capability.
Implement it when an operating-system provider can keep both keys
non-exportable and the complete YubiHSM authentication path can be qualified.
Apple Secure Enclave and Windows CNG/TPM implement the same protected P-256
credential lifecycle and ECDH contracts without changing selectors or session
policy. Additional backends should use those contracts; hardware capability
qualification remains distinct from software-provider CI.

[The Linux TPM2/ESAPI plan](linux-tpm2-plan.md) applies these contracts through
the native TPM stack. Its proposed store persists random child keys in TPM NVM
and retains public management records, with deletion qualified separately from
HSM access revocation. It is proposed work; Linux platform credentials remain
unsupported in the current implementation.

New protocol clients and transports should follow the YubiHSM Auth and CTAP
pattern: share the protocol state machine or exchange vocabulary while leaving
discovery and application policy with the caller.

## Explore external PKCS #11 integration

An optional future integration is an external PKCS #11 module used as
an authentication source. General module aggregation remains outside this
scope; p11-kit already provides a proxy for that purpose.
The [external source proposal](external-pkcs11-sources.md)
records its capability fallbacks and lifetime constraints. This does not require
publishing the internal Rust traits or introducing a universal provider API.

## Prepare releasable artifacts

Add reproducible binary packaging, system installation guidance, and
platform-specific loader examples. Define a small alpha release boundary
around the C ABI and tools without making the internal Rust traits public.
