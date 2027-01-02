# pkcs11rs

Hostnames and device/account identifiers below are illustrative; replace them with your own configured values.

[![CI](https://github.com/qpernil/pkcs11rs/actions/workflows/ci.yml/badge.svg)](https://github.com/qpernil/pkcs11rs/actions/workflows/ci.yml)

`pkcs11rs` is a Rust PKCS #11 provider for YubiKey CCID and FIDO HID
applications, YubiHSM devices, and explicitly configured in-memory software
tokens. Device-backed slots expose only software operations that directly
complete a native operation or consume a secret produced by that backend;
named software slots provide the complete software mechanism set. The native
HSM Auth and Issuer Security Domain slots expose only their management roles.
Operations with hardware-held private keys remain on the device. Dedicated
software slots also support encrypted persistent keys, data, and certificates when local token storage
is configured. See the [shared session layer](docs/architecture.md#shared-software-session-objects-and-mechanism-discovery).

The project currently implements PKCS #11 2.40, 3.0, 3.1, and 3.2 function
tables. Unsupported entry points are present in the ABI and return the
appropriate PKCS #11 error instead of being omitted.

The minimum supported Rust version is 1.95.

RSA generation and new private/public software-key imports use the common
[`software-key-core` RSA API](https://github.com/qpernil/software-key-core/blob/main/docs/rsa-key-validation.md).
The software slot and both virtual devices share size-dependent quality
validation, CRT recalculation and private-key pairwise tests. Protocol-specific
size/exponent acceptance remains separate. Trusted persistence restoration
reconstructs existing keys without repeating import-time tests.

Ordinary login PINs and passwords are not retained for later operations by
default. Scoped authorization tokens and session keys have backend-specific
lifetimes; opt-in session recovery and configured discovery credentials are
explicit exceptions. See the [authentication secret retention policy](docs/authentication-secrets.md).

## Architecture at a glance

![Architecture of pkcs11rs and the related virtual-device projects](docs/diagrams/architecture.svg)

Start with the [project ecosystem](docs/architecture.md#project-ecosystem)
for the full project directory, embedded cores, workspace components, and
runtime boundaries. The stack spans PKCS #11, platform-protected keys,
post-quantum cryptography, secure channels, iOS integration, virtual USB
devices, and experimental I2C HSM access. For the
USB kernel and privilege boundary, see the existing
[USB gadget architecture diagram](https://github.com/qpernil/virtual-yubikey/blob/main/docs/usb-gadget-architecture.md)
and its [printable PDF](https://github.com/qpernil/virtual-yubikey/blob/main/output/pdf/usb-gadget-architecture.pdf).

The two optional in-process backends have distinct roles:
[named software slots](docs/software.md) expose general-purpose software
PKCS #11 tokens; [embedded virtual YubiKeys](#embedded-virtual-yubikeys)
emulate YubiKey applets and protocol state. Both use host-held keys. See the
[backend comparison](docs/architecture.md#optional-software-slots-and-embedded-virtual-yubikeys).

For each component's purpose and use cases, see
[choosing pkcs11rs components](docs/component-guide.md).

## Feature map

One PKCS #11 module can present YubiKey applets,
local and remote YubiHSMs, FIDO authenticators, and full software tokens through
the same ABI. Each device slot combines its native capabilities with the
[software operations that complement them](docs/architecture.md#shared-software-session-objects-and-mechanism-discovery).
Named software slots expose the full software mechanism set.

### Standards and provider architecture

- Complete PKCS #11 **2.40, 3.0, 3.1, and 3.2 function tables**, including
  stable behavior for unsupported entry points, standard session and object
  lifecycles, multipart operations, and PKCS #11 3.2 profile objects. See
  [Architecture](docs/architecture.md) and
  [PKCS11RS extensions](docs/extensions.md).
- Independently locked slots and sessions, shared physical-device coordination,
  hot-plug reconciliation, deterministic object identity, and concurrent work
  across different devices. See [Architecture](docs/architecture.md).
- Strict JSON initialization through `CK_C_INITIALIZE_ARGS.pReserved`, with
  environment fallbacks for conventional PKCS #11 loaders. See
  [Initialization configuration](docs/configuration.md).
- Canonical names for mechanisms, return values, object classes, key types,
  attributes, and profiles, exposed through small C helper functions. See
  [Vendor extensions](docs/extensions.md).

### YubiKey applications

- **PIV** over native CCID, with RSA, ECDSA, Ed25519, ECDH/X25519,
  certificates, metadata, attestation, PIN and management-key administration,
  touch/PIN policy, and hardware random generation. Standalone ML-DSA,
  HashML-DSA and ML-KEM are enabled on virtual cards and firmware 6.0.0 or
  later, with physical PQC qualification pending. See
  [YubiKey PIV](docs/piv.md).
- **OpenPGP** signing, RSA deciphering, ECDH, certificates, key generation and
  import, PIN administration, and OpenPGP PIN KDFs. See
  [YubiKey OpenPGP](docs/openpgp.md).
- **OATH** credential discovery, standard SHA1 HOTP, uniform extended
  SHA1/SHA256/SHA512 HOTP, TOTP generation, import/deletion,
  access-password authentication, and touch policies. See
  [YubiKey OATH](docs/oath.md).
- **YubiHSM Auth** credential discovery and administration, with symmetric and
  asymmetric credentials that can open local or remote YubiHSM sessions. See
  [YubiHSM Auth](docs/yubihsm-auth.md#yubihsm-auth-administration).
- **Issuer Security Domain** discovery, CPLC and CA metadata, SCP11 certificate
  chains, plus explicit SCP03 and SCP11 administration. See
  [CCID applets](docs/ccid.md), [SCP03](docs/scp03.md), and
  [SCP11](docs/scp11.md).
- Exclusive PC/SC ownership and sensitive CryptoTokenKit sessions preserve the
  selected applet and live secure channel per physical card. Each slot owns its
  logical login role, and different readers remain concurrent. See
  [CCID applets](docs/ccid.md).

### FIDO2 as PKCS #11

- Native USB HID and CTAP-over-CCID/NFC discovery, PIN initialization and
  changes, resident-credential inventory, and public-key metadata. See
  [FIDO2 support](docs/fido2.md).
- A one-shot GetAssertion signing mechanism after context-specific PIN login.
  See [FIDO2 signing](docs/fido2.md#getassertion-signing).
- An opt-in **previewSign** lifecycle with registration, offline key derivation,
  persistent protocol metadata, and hardware signing on devices that advertise
  the extension. See [previewSign](docs/preview-sign.md).

### YubiHSM

- Direct native USB and remote HTTP(S) access, authenticated encrypted sessions,
  session expiry, reconnection, device identity and trust, public pre-login
  discovery, audit behavior, and the supported device-advertised object and
  cryptographic command surface. See
  [YubiHSM and YubiHSM Auth](docs/yubihsm-auth.md).
- Asymmetric and symmetric authentication, including direct Authentication
  Keys, YubiHSM Auth credentials, protected platform credentials, pinentry, and
  `C_LoginUser` selectors that can automatically match a public projection to
  any available local credential provider. See
  [YubiHSM login](docs/yubihsm-auth.md#yubihsm-login).
- Hardware-backed asymmetric and symmetric operations, AES, HMAC, opaque
  objects, AES-CCM wrapping, RSA wrapping, public RSA wrap keys, and canonical
  PKCS #11 metadata. See
  [YubiHSM objects and mechanisms](docs/yubihsm-auth.md#slot-layout).
- Virtual YubiHSMs with `firmware-full` advertise
  [ML-DSA, Composite ML-DSA, ML-KEM and hybrid KEMs](docs/yubihsm-post-quantum.md).
  All three deployment profiles support
  [RSA, ECDSA and Ed25519 attestation signers](docs/yubihsm-auth.md#virtual-yubihsm-attestation).
- Public-key projection can recover an independent public object from a private
  key, including persistent YubiHSM public objects. See the
  [public-key projection extension](docs/extensions.md#public-key-projection).
- Protected prefixed ECDH keeps the reusable static agreement inside the key
  provider while producing session-specific KDF output. See
  [protected prefixed ECDH](docs/prefixed-ecdh-derive.md).
- Device-public-key enrollment and trust remain independent of connector TLS
  trust, allowing both the network service and the HSM itself to be
  authenticated. See
  [YubiHSM device trust](docs/yubihsm-auth.md#asymmetric-device-key-trust).

### Platform-protected login

- The configurable [platform ECDH slot](docs/platform.md) exposes protected
  private keys and matching public-key objects. Enable `platform.enabled=true`
  to use them for general PKCS #11 operations or YubiHSM authentication through
  the shared derivation path. See
  [Platform credential architecture](docs/yubihsm-auth.md#platform-credential-login-architecture).
- macOS and iOS use permanent P-256 keys in Apple's Secure Enclave. Named
  credentials can be generated, listed, inspected, deleted, provisioned into a
  YubiHSM, matched automatically at login, and safely unprovisioned. See
  [iPhone provisioning](docs/yubihsm-auth.md#provisioning-an-iphone-platform-credential)
  and [credential tooling](docs/pkcs11rs-tool.md#platform-credentials).
- Windows uses current-user, non-exportable P-256 ECDH keys in the TPM-backed
  Microsoft Platform Crypto Provider through the same credential management
  API and host slot. It has no software fallback or Windows Hello prompt;
  native access follows the Windows user context. See
  [Windows CNG store](docs/platform.md#windows-cng-store) for requirements and
  hardware qualification.
- Linux has no native platform-credential backend. See the proposed
  [Linux TPM2/ESAPI backend](docs/proposals/linux-tpm2-plan.md) for its scope and
  requirements on PCs and Raspberry Pi devices.

### Software tokens and shared crypto core

- [Named software slots](docs/software.md) support RSA, ordinary EC curves,
  Ed25519 and Ed448, X25519 and X448, AES, HMAC, generic-secret and legacy
  3DES keys. They also support ML-DSA, Composite ML-DSA, ML-KEM, hybrid KEMs
  and all twelve [SLH-DSA parameter sets](docs/software.md#slh-dsa-parameters-and-key-attributes).
- Parsed runtime keys are retained after generation, import, or restore.
  Parsing and key expansion occur at those boundaries; repeated use performs
  only the requested cryptographic operation.
- Session keys are login-gated and scoped to their creating session. Token keys
  use encrypted persistence when storage is configured, and extractable private
  keys can be exported as password-encrypted, OpenSSL-compatible PKCS #8. See
  [Software slots](docs/software.md) and
  [Content-addressed CBOR storage](docs/storage.md).
- Cryptographic key representation and implementations live in the focused
  sibling `software-key-core` crate and are shared by the providers.

### Secure transport, remote access, and virtual devices

- SCP03 and SCP11a/b/c secure messaging share the same retained CCID applet
  state.
  See [SCP03](docs/scp03.md) and [SCP11](docs/scp11.md).
- The asynchronous multi-device connector exposes every attached YubiHSM by
  verified serial, serializes requests per device, runs different devices
  concurrently, handles detach/reconnect without unsafe replay, and supports
  HTTPS plus optional mutual TLS. Connection and concurrent TLS-handshake limits
  reject overload before per-connection tasks are spawned. See
  [Multi-device connector](docs/connector.md).
- A connector build can host persisted `virtual-yubihsm-core` instances beside
  physical USB devices. Independent actor threads adapt the core's shared
  persistent runtime to the connector registry; USB, I2C, and embedded
  frontends therefore share atomic state updates, mutation ordering, and
  ownership locks. See
  [Embedded virtual YubiHSMs](docs/connector.md#embedded-virtual-yubihsms)
  and the [Raspberry Pi deployment guide](deployment/raspberrypi-1/README.md).

### Apple integration, tools, and validation

- The iOS XCFramework contains the same C ABI and an iOS-native
  CryptoTokenKit transport. Applications get USB CCID, NFC, software slots,
  remote YubiHSMs, and Secure Enclave credentials without implementing a
  transport callback. See [iOS integration](docs/ios-integration.md).
- Checked-in [Swift](examples/ios/PKCS11RSPhoneSmoke) and
  [Objective-C](examples/ios/PKCS11RSObjCSmoke) smoke apps exercise discovery,
  PIV and FIDO2 over USB CCID or NFC, post-quantum operations,
  automatic YubiHSM login, and idempotent platform-credential provisioning.
- `pkcs11rs-tool` authors and validates canonical certificate bundles and
  manages Apple Secure Enclave and Windows TPM platform credentials. See
  [Authoring and credential management](docs/pkcs11rs-tool.md).
- Linux, Windows, macOS, iOS, MSRV, ABI, profile, advisory, license, protocol
  vector, virtual-device, and explicitly gated live-hardware validation are all
  represented in the test and CI matrix below.

The vendor `CKM_PKCS11RS_PROJECT_PUBLIC_KEY` mechanism provides a reference
implementation of public-key projection through `C_DeriveKey`: a private key
with recoverable public metadata can produce an independent public session
object for ordinary software verification or RSA encryption. YubiHSM private
keys can additionally produce persistent public token objects backed by
pkcs11rs-owned canonical metadata. See the
[public-key projection extension](docs/extensions.md#public-key-projection)
for supported keys and storage requirements. YubiHSM
RSA wrap keys add an explicit native-public-wrap case; its complete
`C_GenerateKeyPair`, `C_CreateObject`, and `C_DeriveKey` template matrices are
documented under [RSA public wrap keys](docs/yubihsm-auth.md#rsa-public-wrap-keys).
The vendor
[`CKM_PKCS11RS_PREFIXED_ECDH_DERIVE`](docs/prefixed-ecdh-derive.md) mechanism
keeps a reusable static ECDH agreement inside a supporting YubiHSM while
deriving session-specific key material. Virtual YubiHSMs that advertise the
native session-key extension can also keep chainable derivation intermediates
inside the device; the placement and fallback rules are documented there.

## PKCS #11 3.2 profiles

Every present slot advertises a public, immutable, token-resident
`CKP_BASELINE_PROVIDER` object. Additional `CKO_PROFILE` objects describe the
slot's combined native and software session capabilities:

| Slot | Profiles |
| --- | --- |
| Platform (Secure Enclave, Windows CNG) | Baseline, Public Certificates Token |
| Software, including temporary direct-auth slots | Baseline, Extended Provider, Authentication Token, Public Certificates Token |
| PIV, OpenPGP | Baseline, Authentication Token, Public Certificates Token |
| YubiHSM | Baseline; Authentication Token when RSA-2048 SHA-256 signing is exposed; Extended Provider only when the actual native/composed surface satisfies it; Public Certificates Token when public discovery is configured |
| FIDO2, Issuer Security Domain, YubiKey HSM Auth | Baseline; Public Certificates Token when token backing storage is enabled |

Extended Provider requires login support, including `C_LoginUser`, and the
SHA-512/RSA operations required by its mandatory OASIS test. Authentication
Token requires login support and RSA-2048 `CKM_SHA256_RSA_PKCS` signing.
Eligibility uses the native and selectively composed mechanism list. HSM Auth exposes native authentication credentials
through dedicated credential key types; it has no software key operations or
USER login. Platform login accepts only an omitted or explicitly empty
PIN; OS authorization still controls native key use.

By module convention, all single-user slots (software, PIV, OpenPGP, FIDO2,
HSM Auth, Issuer Security Domain, and Platform) accept an empty username in
`C_LoginUser`, with the same PIN, user-role, and
session-state behavior as `C_Login`. PIV, OpenPGP, FIDO2 over CCID, and Issuer SD
also accept provider-key URIs for [dynamic SCP login](docs/ccid.md#login-selected-secure-channels),
while their PIN argument authenticates the target applet. Other single-user
slots reject nonempty usernames. YubiHSM slots retain their named credential
selectors. Neither Complete
Provider nor HKDF TLS Token is claimed;
the complete function/mechanism set and `CKM_HKDF_DATA`, respectively, are absent.

Each profile object identifies one profile through `CKA_PROFILE_ID` and has a
stable, distinct `CKA_UNIQUE_ID`. Claims describe enabled capabilities, not the
current inventory or the outcome of a discovery attempt. Correctly provisioned
objects and access settings are prerequisites for a conforming deployment and
its qualification tests. In particular, Public Certificates requires public
certificate discovery and matching key IDs/public-key objects. Software slots
retain their capability claim even when empty or provisioned with private
certificates; their encrypted storage and configured public-discovery behavior
are unchanged. Platform certificate lookup is intrinsic to the enabled slot.

The device-slot composition layer adds standalone keyless digests plus
backend-linked operations: public counterparts, composite hashing, the
YubiHSM-auth ECDH paths, and consumers for backend-produced session secrets.
Native token-key operations remain limited by device capabilities. A merged
mechanism's `CKF_HW` flag does not imply that every advertised operation is
native. Composite hashing and prefixed ECDH also
carry `CKF_HW` when their security-sensitive private-key operation terminates
in the backend; consumers of a materialized host secret do not. See
[profile test execution and qualification](conformance/README.md).

## Threading

The module uses its own synchronization when `C_Initialize` permits native
locking through `CKF_OS_LOCKING_OK`. Application-provided mutex callbacks are
not used; when both callbacks and `CKF_OS_LOCKING_OK` are supplied, native
locking is selected. Each PKCS #11 slot has an independently locked child
context containing its sessions, login state, and object-handle state.
Searches and active cryptographic operations belong to their individual
sessions.

For integrations that can forward provider configuration,
`CK_C_INITIALIZE_ARGS.pReserved` accepts a direct NUL-terminated UTF-8 JSON
string. pkcs11rs reads the configuration during `C_Initialize` and does not
retain its pointer. Explicit JSON fields take precedence, while omitted fields
retain the documented environment-variable and built-in fallbacks. A null or
empty string selects environment and built-in defaults.
For compatibility with providers such as OpenSSL, a nonempty direct string
whose first non-whitespace character is not `{` is accepted as opaque
application data and ignored; JSON-looking input is validated strictly. See
[Initialization configuration](docs/configuration.md) for the complete schema,
validation rules, and C examples. `C_Finalize` still requires its
reserved argument to be null.

Initialization and finalization are nonblocking lifecycle transitions. They
return `CKR_FUNCTION_FAILED` if another PKCS #11 call is executing; ordinary
calls return `CKR_CRYPTOKI_NOT_INITIALIZED` while either transition is active.

Applet connectors on a reader share one `PcscReaderState`, which owns the card
connection, APDU capabilities, selected AID, live SCP03/SCP11 state,
selected-applet guard, validated SCP11 trust cache, and complete APDU-exchange
lock. The authoritative logical login role belongs to the slot context, while
RO/RW belongs to each session. Repeated operations on the selected applet send
no extra SELECT.
PKCS #11 calls targeting different applet slots may overlap while working with
their independent slot and session state, but their card interactions cannot.
Different YubiHSMs and different native CCID readers can execute concurrently.
When Yubico's
device-information commands report the same physical serial over HID and CCID,
pkcs11rs additionally prevents its own HID and CCID operations from
overlapping. HID remains shared with other HID clients; no exclusive HID lock
is requested.

See [Architecture](docs/architecture.md) for the object graph, lifecycle
locking, session ownership, transport sharing, and cache boundaries.

## Compatibility and Validation

| Area | Status |
| --- | --- |
| PKCS #11 ABI | Function-list layouts and behavior for 2.40, 3.0, 3.1, and 3.2 are covered by Rust and Python tests. |
| Linux | The complete hardware-independent Rust and Python suites run in GitHub Actions. |
| Windows | Rust tests, Python ABI tests, and OASIS profile cases run with warnings denied on a native Windows runner. |
| macOS | The `.dylib`, Rust tests, Python ABI tests, OASIS profile cases, Clippy, generated bindings, and synthetic ABI backend are checked in GitHub Actions. |
| iOS | Release device and Apple Silicon Simulator libraries are packaged as an XCFramework in GitHub Actions. Local CCID access uses CryptoTokenKit directly from Rust. |
| MSRV | An all-features build is checked with Rust 1.95. |
| Dependencies | Advisories and accepted licenses are checked with `cargo-deny`. |
| Live hardware | Ignored and explicitly gated Rust tests cover discovery, login, PIN changes, provisioning, and selected cross-device cryptographic operations on attached YubiKey and YubiHSM devices. Python tests cover production slot and token metadata plus an independently gated, self-cleaning previewSign cycle through the dynamic-library ABI. |

CI runs the complete platform suites on 64-bit `x86_64` Linux and Windows and
`aarch64` macOS. Additional all-features compilation checks cover `aarch64`
Linux and `x86_64` macOS. Other architectures, including 32-bit targets and
Windows ARM64, are not currently qualified.

Protocol tests use deterministic mock transports and official cryptographic
test vectors where available. Live-device tests are deliberately excluded from
normal CI and are not a substitute for qualifying the exact hardware and
firmware used in a deployment.

## Prerequisites

Building requires a Rust toolchain plus the development files for:

- PC/SC
- libudev on Linux

The exact package names depend on the operating system and package manager.
Direct YubiHSM USB access uses native OS APIs through the pure-Rust `nusb`
crate: usbfs on Linux, IOKit on macOS, and WinUSB on Windows. It does not
require libusb. On Windows, the YubiHSM interface must be bound to WinUSB,
which is its default Windows USB driver binding.
The `hidapi` Rust dependency compiles its bundled hidraw backend on Linux and
its bundled IOKit backend on macOS; Windows uses its native Windows HID
backend. No separately installed `libhidapi` is required.
Remote YubiHSM Connector HTTPS uses rustls and does not require OpenSSL or
libcurl.

Dependency-policy checks cover every Cargo workspace member, all features,
and the checked-in lockfile:

```sh
cargo deny --workspace --all-features --locked check advisories licenses
cargo deny --manifest-path xtask/Cargo.toml --workspace --all-features --locked check advisories licenses
```

`cargo xtask deps` (or `deps --check`) reports available dependency updates and
runs advisory and license checks for both workspaces. The same implementation
can check the related projects or additional Cargo workspaces:

```sh
cargo xtask deps --all
cargo xtask deps --manifest-path ../another-project/Cargo.toml
cargo xtask deps --all --manifest-path ../another-project/Cargo.toml
```

`--all` includes pkcs11rs, its xtask workspace, and the sibling repositories
`software-key-core`, `virtual-yubikey`, `virtual-yubihsm`,
`usb-gadget-supervisor`, `display-backends`, `raspberry-pi-i2c-target`, and
`swedish-tax`. Swedish Tax's xtask belongs to its main workspace and shares
that lockfile; it is covered by the workspace check.
Repeated `--manifest-path` options select additional workspaces; without
`--all`, they replace the default selection. Paths are relative to the calling
directory. Missing manifests are failures, and remaining checks still run.
The command prints each result and an aggregate summary.

The command requires `cargo-deny` and leaves manifests and lockfiles unchanged.
It uses the nearest `deny.toml` in each selected manifest's directory or its
ancestors, falling back to pkcs11rs's policy when none is present. The selected
policy path is printed, and its exceptions apply. Available updates alone do
not fail the command; failed checks do. Project-local `deny.exceptions.toml`
files add crate-specific license exceptions to that base policy. Git revision
pins, vendored dependencies, and non-Cargo projects require separate upstream review.

## Build

For local optimized iteration, use `cargo build --profile dev-fast --locked -p pkcs11rs`.
Use `--release` for distribution and benchmarks. Add `-p pkcs11rs` to build only
the library. See [build profiles](docs/build-performance.md).

The first-party `software-key-core`, `virtual-yubikey-core`, and
`virtual-yubihsm-core` crates are sibling path dependencies. Keep all four working repositories in the same
parent directory. The virtual device cores also depend directly on the
`durable-state` workspace crate inside `software-key-core/crates/`:

```text
works/
├── pkcs11rs/
├── software-key-core/
├── virtual-yubikey/
└── virtual-yubihsm/
```

Software private-key objects retain the typed `software-key-core` runtime key
after login or restore. `KeyKind` identifies the stored key material, while
`SignatureScheme` specifies an individual signing operation, including its RSA
padding and digest choices. PKCS#8, EC scalars, Edwards-curve seeds, and ML
seeds are persistence/export DTOs only; parsing, validation, expansion, and RSA
CRT precomputation happen once at the boundary.
PKCS11RS uses the shared `SoftwarePrivateKey` union and curve identities
directly; only PKCS #11 public projections, attributes, and error mapping remain
provider-specific adapters.

```sh
cargo build --locked
```

The root workspace's default members include the provider, connector,
certificate-bundle authoring utility, and supporting library crates, including
`pinentry-client`. Ordinary provider builds produce only the
shared PKCS #11 module; the iOS build task explicitly requests a static library.
Typical output paths are:

```text
target/debug/libpkcs11rs.so       Linux
target/debug/libpkcs11rs.dylib    macOS
target/debug/pkcs11rs.dll         Windows
target/debug/pkcs11rs-tool        Authoring utility (with .exe on Windows)
target/debug/pkcs11rs-connector   Connector daemon (with .exe on Windows)
```

`cargo build --workspace` additionally selects the internal
`pkcs11rs-local-hardware` package as a top-level workspace member; an ordinary
build already compiles it as a dependency with the features required by the
provider and connector. The separate `xtask` utility intentionally has its own
workspace and is invoked through the checked-in `cargo xtask` alias for builds
such as the iOS XCFramework and generated-binding checks.

`pkcs11rs-tool` imports canonical DER certificates or one or more PEM
`CERTIFICATE` blocks into canonical CBOR bundles and verifies bundles according
to their configured TLS, SCP11 OCE, or collection purpose. See
[Certificate-bundle authoring](docs/pkcs11rs-tool.md).

On Apple platforms and Windows it also manages named platform-protected YubiHSM
authentication credentials. On macOS, build its signed app-like CLI bundle
through Xcode so that the development provisioning profile accompanies the
executable:

```sh
cargo xtask macos-tool
target/macos-tool/debug/pkcs11rs-tool.app/Contents/MacOS/pkcs11rs-tool \
  platform-credential generate reserve
```

`PKCS11RS_APPLE_DEVELOPMENT_TEAM` or `--team TEAM` selects another Apple
development team. The bundle is only a signing and provisioning container; the
contained program remains a normal command-line tool. The checked-in
`tools/pkcs11rs-tool/macos/PKCS11RSTool.xcodeproj` can also be opened directly;
its shared Debug scheme builds the Rust workspace component and runs a
read-only credential listing in Xcode's console.

### iOS XCFramework

The PKCS #11 API is already a C ABI, so an iOS build can expose the existing
entry points and headers directly without another Rust FFI adapter. Build
static ARM64 libraries for an iPhone and Apple Silicon Simulator and package
them with the standard and pkcs11rs extension headers by running:

```sh
cargo xtask ios
```

The default output is `target/ios/PKCS11RS.xcframework`. Pass `--release` for
optimized libraries or `--output PATH` to select another XCFramework location.
The default deployment target is iOS 18.0; set `IPHONEOS_DEPLOYMENT_TARGET`
when invoking the command to override it.
The command also includes an iOS umbrella header with the platform macros
required by the standard PKCS #11 headers and a Clang module map, allowing a
Swift target that links the XCFramework to use `import PKCS11RS`. The artifact
omits the desktop native USB, HID, and PC/SC transports. It contains an
iOS-native CCID provider that loads Apple's public CryptoTokenKit framework
internally when reader discovery first runs. An embedding app therefore needs
no CryptoTokenKit linker setting, callbacks, or platform transport code.
CryptoTokenKit provides smart-card APDU transport; this backend does not expose
general USB interfaces or bulk endpoints to pkcs11rs.
Software slots and configured remote YubiHSM HTTP connectors also remain
available.

Optional NFC discovery requests one card through Apple's system UI during the
first `C_GetSlotList`, registers its applets as ordinary stable slots, and
binds those slots to the discovered serial. The logical mount retains that
identity until finalization, while PKCS #11 token presence follows whether
CryptoTokenKit currently reports the card. A retained operation can reacquire
only the same serial. USB CCID and NFC therefore share the same applet,
transaction, secure-channel, and PKCS #11 implementation rather than using an
application-supplied transport shim. The
[iOS integration guide](docs/ios-integration.md#when-the-nfc-ui-appears)
summarizes which initial and later calls can present the system NFC UI.

The [iPhone smoke-test app](examples/ios/PKCS11RSPhoneSmoke) demonstrates
linking the XCFramework from Swift while pkcs11rs itself enumerates local
CryptoTokenKit smart-card readers and transmits their APDUs. The app passes
only a direct JSON configuration string through
`CK_C_INITIALIZE_ARGS.pReserved`; it contains no CryptoTokenKit, CCID
transport, or logging callback code. It uses the
`PKCS11RS_GetObjectClassName` and `PKCS11RS_GetKeyTypeName` extensions while
rendering its object inventory. Parallel helpers provide canonical `CKM_*`,
`CKR_*`, `CKA_*`, and `CKP_*` names for mechanisms, return values, attribute
types, and profile IDs. Deprecated aliases resolve to their current canonical
names, and every returned string remains owned by the library for the lifetime
of the process.

The Swift and Objective-C apps match each slot's advertised mechanisms to the
[shared PQC profiles](examples/ios/SmokePQCProfiles.h). Each refresh uses
fresh session keypairs on the in-memory software slot. On devices, the apps
reuse matching token keys or attempt generation at empty IDs. PIV USER
login alone cannot authorize key generation.

On supported hardware FIDO2 slots both apps create and persist a previewSign
ARKG-P256 registration and derived-key chain on the first refresh. Subsequent
refreshes request a new authenticator signature and verify it through the
projected public key and ordinary `CKM_ECDSA` without recreating the
credential. The physical smoke-test YubiKey uses prototype FIDO2 PIN `123456`
for user login and fresh signing authorization. The smoke profiles configure
no embedded virtual YubiKeys.

The [iOS application integration guide](docs/ios-integration.md) gives the
complete Xcode setup, initialization, threading, lifecycle, transport, NFC,
storage, and diagnostics guidance for both Swift and Objective-C applications.
The [Objective-C smoke-test app](examples/ios/PKCS11RSObjCSmoke) demonstrates
direct calls to the same statically linked C ABI and mirrors the Swift app's
configuration, object inventory, hardware FIDO2 previewSign, post-quantum, YubiHSM
Auth, and platform-credential coverage.

### Asynchronous multi-device connector

The workspace also builds `pkcs11rs-connector`, a fully asynchronous HTTP(S)
gateway for YubiHSMs attached to the connector host over USB or configured I2C
endpoints on Linux. It uses Tokio and Axum for HTTP, Rustls for HTTPS and
optional mutual TLS, and nusb's native asynchronous transfers for USB devices.
The connector registry uses the device-reported serial as the stable remote
identity.

> **Deployment status:** this daemon is currently intended for loopback,
> trusted private networks, or use behind a controlled VPN or reverse proxy.
> It is not yet Internet-grade and must not be exposed directly on a public
> interface. The remaining protocol validation, authorization, admission
> control, recovery, and operational work is tracked in the
> [connector Internet-readiness checklist](docs/connector.md#internet-readiness-work).

Start a loopback HTTP connector with:

```sh
cargo run -p pkcs11rs-connector
```

An optional `experimental-i2c` feature supports niche Linux I2C experiments.
Setup and limitations are described under
[experimental I2C endpoints](docs/connector.md#experimental-i2c-yubihsms).

On Unix hosts, including Linux and macOS, a firmware-profile feature lets the
same connector serve one or more headless `virtual-yubihsm-core` devices
alongside physical USB devices. This example selects the full virtual firmware:

```sh
cargo run -p pkcs11rs-connector \
  --features firmware-full -- \
  --virtual-yubihsm 12345678=/var/lib/pkcs11rs/virtual-yubihsm-12345678 \
  --virtual-yubihsm 87654321=/var/lib/pkcs11rs/virtual-yubihsm-87654321
```

For deployment, build the connector with `--release` and the same firmware
feature. `firmware-yubihsm2`, `firmware-protected-derivation`, and `firmware-full`
select the same profiles as the standalone USB and I2C frontends.
The complete configuration, persistence, locking, and recompilation behavior
is documented in
[Embedded virtual YubiHSMs](docs/connector.md#embedded-virtual-yubihsms).
The distinction between firmware commands, provider-side session objects, and
PKCS #11 mechanisms is documented in
[YubiHSM firmware and provider capabilities](docs/yubihsm-capability-layers.md).

Each configured device runs on its own blocking actor thread, while HTTP tasks
await bounded Tokio channels and remain asynchronous. The actor calls the
optional `virtual-yubihsm-core/persistent-runtime` API also used by the USB and
I2C frontends. That API owns the CBOR state format, persistence coordinator,
atomic replacement, mutation accounting, and sidecar lock. Persistence batches
changes for at most 500 ms by default. Use
`--virtual-yubihsm-persistence immediate`, or change the shared batching limit
with `--virtual-yubihsm-batch-delay-ms MILLISECONDS`.

The state directories must be absolute and unique, and configured serials must
be unique. A USB worker and connector cannot own the same persisted device at
the same time. When the connector is compiled without embedded support, these
configuration options are still accepted but ignored with a warning. The
physical-only connector therefore has no virtual-HSM or persistence dependency
in its compiled binary.

When embedded support is compiled in, physical discovery is independently
configurable and defaults to enabled, as before. Pass
`--hardware-discovery false` for a virtual-only or deliberately empty embedded
connector. A connector built without embedded support accepts but ignores this
setting with a warning and always retains normal physical discovery. This keeps
one configuration file portable without allowing a physical-only build to
silently expose no devices.

The multi-device API enumerates and addresses each device explicitly:

```text
GET  /v1/devices
GET  /v1/devices/{serial}
POST /v1/devices/{serial}/commands
```

PKCS11RS uses this API directly. Each URL in `PKCS11RS_YUBIHSM_URLS`
identifies one connector service, and each device returned with status
`claimed` becomes an independent PKCS #11 slot. Enumerated devices that the
connector did not claim remain visible as `unclaimed`; devices excluded by its
`--serials` allowlist are visible as `filtered`. A serial reserved by
`--legacy-serial` outside that list is claimed as `legacy_only`. All three
statuses are ignored by the client. Each v1 inventory entry also reports whether its transport is `usb` or
`embedded` and a process-local connection generation. Those fields support
passive diagnostics; PKCS11RS does not use them for slot identity. PKCS11RS
does not use the legacy single-device endpoints.

System sleep pauses the connector without rebuilding its HTTP listener, USB
watcher, registry, or claimed YubiHSM handles. A two-minute macOS sleep test
confirmed that the original claimed handle and a complete release/reacquire
sequence both answered a cleartext `DeviceInfo` command immediately after
wake. YubiHSM secure sessions remain subject to the device's independent
30-second inactivity timeout and must be authenticated again after expiry.

A `virtual-yubihsm` USB gadget on a separate Linux host provides a reproducible
disconnect test for a connector running on macOS. Reload the gadget service
with `systemctl reload usb-gadget-supervisor@virtual-yubihsm.service` while the
Mac connector is idle or has a command in flight. The unit's `ExecReload`
signals only the supervisor `MAINPID`: that PID remains stable while the
supervisor unbinds USB and replaces the worker process. Do not use a generic
`systemctl kill` whose default target can include the complete service cgroup.
The host-side test must observe actual detach and attach events instead of
assuming a fixed interval between them.

If detach interrupts a command, the connector returns a device-transport error,
does not replay the request, and reopens only for a later request. The original
command has an uncertain outcome: for example, interrupted key generation may
still have created its object. A test must inspect and clean up that outcome
after reconnecting with a new authenticated session.

Command request and response bodies are native YubiHSM frames with
`application/octet-stream`. Each device has an independent asynchronous access
gate, so only one request at a time reaches a particular YubiHSM while requests
for different serials can proceed concurrently. The HTTP edge rejects bodies
above 8,192 bytes. After device selection, the shared local-hardware transport
validates the native frame length and enforces the firmware-specific 2,048-byte
or 3,136-byte USB limit before submission. The same hardware-boundary checks
protect direct USB access by the PKCS #11 provider.

The existing single-device YubiHSM Connector protocol remains available at
`/connector/status` and `/connector/api`. Without configuration it remembers
the serial of the first successfully discovered device and behaves as though a
client used that serial with the multi-device API. USB re-enumeration therefore
does not change the selected HSM. If that serial is absent, the legacy endpoint
reports no device instead of failing over. Select a different compatibility
device explicitly:

```sh
cargo run -p pkcs11rs-connector -- --legacy-serial 12345678
```

Enable HTTPS, and optionally require client certificates, with PEM files:

```sh
cargo run -p pkcs11rs-connector -- \
  --listen 0.0.0.0:12345 \
  --tls-certificate /etc/pkcs11rs/server-chain.pem \
  --tls-key /etc/pkcs11rs/server-key.pem \
  --tls-client-ca /etc/pkcs11rs/client-ca.pem
```

Plain HTTP defaults to loopback. A non-loopback HTTP listener requires the
explicit `--allow-insecure-http` switch. HTTPS without `--tls-client-ca`
encrypts traffic but does not authenticate clients. See
[Multi-device connector](docs/connector.md) for the API, security model, and
deployment details.

For example, using OpenSC `pkcs11-tool` on macOS:

```sh
pkcs11-tool \
  --module ./target/debug/libpkcs11rs.dylib \
  --list-slots
```

No configuration is required for normal discovery. The module probes supported
YubiHSM USB devices and the default CCID applets available through PC/SC.

Disable all automatic local hardware discovery with:

```sh
export PKCS11RS_HARDWARE_DISCOVERY=0
```

This skips direct YubiHSM USB, native FIDO HID, and native CCID reader
discovery, including PIV, OpenPGP, YubiHSM Auth, Issuer SD, and
FIDO2 applets.
It does not disable named software slots or URLs explicitly configured through
`PKCS11RS_YUBIHSM_URLS`; remote HTTP(S) connectors are already opt-in. The
setting defaults to `1`. Any value other than `0` or `1` makes
`C_Initialize` return `CKR_ARGUMENTS_BAD`. If neither software slots nor
remote connectors are configured, disabling local discovery can legitimately
leave the module with zero slots.

Add one or more independent in-memory software tokens with a comma-separated
list of names:

```sh
export PKCS11RS_SOFTWARE_SLOTS='build signing,key exchange'
```

The variable is absent by default, so no software slot is normally exposed.
Each configured name creates one present slot and is reported in
`CK_SLOT_INFO.slotDescription` and `CK_TOKEN_INFO.label`. Names are trimmed,
must be unique and nonempty, and may contain at most 32 UTF-8 bytes. An empty
entry, duplicate name, overlong name, or non-UTF-8 value makes `C_Initialize`
return `CKR_ARGUMENTS_BAD`.

Software slots never advertise `CKF_HW` or `CKF_HW_SLOT`. `C_Login(CKU_USER)`
unlocks private and secret-key operations. Session keys are removed with their
creating session. With `PKCS11RS_TOKEN_STORAGE` configured, supported
`CKA_TOKEN=CK_TRUE` public, private, AES, HMAC, generic-secret, and legacy 3DES
keys are encrypted below a name-scoped root and survive restart; without that
configuration the request returns `CKR_TOKEN_WRITE_PROTECTED` and never falls
back to session storage. Extractable software private keys can be exported
through `PKCS11RS_SoftwareExportPrivateKey` as password-encrypted,
OpenSSL-compatible PKCS #8 while a user login is active. This capability is
not enabled on any hardware or applet slot. See
[Named software slots](docs/software.md) for the exact PIN, export, storage,
format, mechanism, metadata, and lifecycle semantics.

Add remote multi-device connector services with a comma-separated URL list:

```sh
export PKCS11RS_YUBIHSM_URLS=http://hsm-a:12345,http://hsm-b:12345
```

Every attached YubiHSM enumerated by each service becomes a separate slot; a
host with two attached devices therefore needs only one configured URL.

HTTPS connectors verify the server certificate and hostname against the
Mozilla roots embedded by the locked `webpki-roots` dependency. To
authenticate the module to HTTPS connectors with one mutual-TLS identity, set
both paths:

```sh
export PKCS11RS_YUBIHSM_URLS=https://hsm-a.example:12345
export PKCS11RS_YUBIHSM_TLS_CLIENT_CERTIFICATE_BUNDLE=/etc/pkcs11rs/client-chain.cbor
export PKCS11RS_YUBIHSM_TLS_CLIENT_PRIVATE_KEY=/etc/pkcs11rs/client-key.der
```

The certificate file is a canonical CBOR certificate bundle ordered leaf
first. The key is password-encrypted PKCS #8 DER and is unlocked through the
configured `PKCS11RS_PINENTRY`. Both settings are required together;
unreadable, malformed, noncanonical, or mismatched material makes
`C_Initialize` fail. The identity is offered only to `https://` connector URLs.
Redirects are disabled whenever a client identity is configured.
Create and validate the pair with the `yubihsm-tls-client` purpose described in
[Certificate-bundle authoring](docs/pkcs11rs-tool.md).

For a connector whose server certificate is issued by a private CA, configure
a canonical CBOR certificate bundle:

```sh
export PKCS11RS_YUBIHSM_TLS_CA_CERTIFICATE_BUNDLE=/etc/pkcs11rs/connector-ca.cbor
```

The bundle replaces the embedded Mozilla roots for every configured HTTPS
connector; it is not merged with them. Every certificate in the bundle is
parsed and accepted as a trust anchor during `C_Initialize`; an empty,
malformed, or unreadable bundle fails initialization. Certificate-chain,
hostname, and IP-address verification occurs when the HTTPS connection is
made. The setting can be used with or without a client identity.
Create this bundle with the `yubihsm-tls-ca` purpose so every entry is checked
as an independent TLS trust anchor.

Remote connector slots are added alongside directly attached USB devices.
Each fresh `C_GetSlotList` enumeration reconciles each configured connector
inventory. Calls share a configurable module-wide reconciliation window (500 ms by default); see
[slot discovery lifecycle](docs/architecture.md#discovery-lifecycle-and-stable-slots). A newly
reported serial gets a new slot; a known serial keeps its slot ID, remains
registered while absent, and becomes present again when it reappears. A
connector that is unreachable before its first successful inventory contributes
no slot yet. Successful rediscovery also replaces the slot's pooled HTTP client
so a connection left stale by network loss or host sleep is not reused.
Repeated URL entries intentionally remain separate endpoints, each with its own
slots, connector client, and YubiHSM secure session.

Direct YubiHSM USB discovery follows the same serial-based reconciliation on
each fresh `C_GetSlotList` enumeration: a newly attached serial gets a slot, detaching it marks
that slot absent, and reattaching the same serial refreshes the existing slot's
transport even if the operating system assigned a different USB device ID.

Direct YubiHSM USB discovery follows `PKCS11RS_HARDWARE_DISCOVERY`, together
with the other local hardware discovery mechanisms. Configured remote slots
remain enabled when local hardware discovery is disabled.

Experimental I2C YubiHSMs are accessed through `pkcs11rs-connector` on a Linux host.
Configure its `--i2c-yubihsm` endpoints and point the PKCS #11 module at that
connector with `PKCS11RS_YUBIHSM_URLS` or `yubihsm.urls`. See
[Experimental I2C YubiHSMs](docs/connector.md#experimental-i2c-yubihsms).

Optionally expose YubiHSM public objects before PKCS #11 login with one
low-privilege discovery Authentication Key:

```sh
# Direct YubiHSM Authentication Key
export PKCS11RS_YUBIHSM_DISCOVERY='00a5service-owned-password'

# Or a YubiHSM Auth credential used with target Authentication Key 00a5
export PKCS11RS_YUBIHSM_DISCOVERY=':00a5public discovery@12345678:credential-password'

```

The credential is tried independently on every YubiHSM. The module retains all
objects whose effective `CKA_PRIVATE` is false; internal PKCS #11 metadata
companions remain hidden. The public-certificate profile is advertised only on
slots with public discovery configured, independently of successful login or the
currently provisioned object inventory. Invalid stored metadata keeps the HSM
visible but blocks object access with an explicit error; see
[metadata failure and recovery](docs/storage.md#yubihsm-backend-metadata).
The discovery session is retained and reused until login, cleanup,
reconnection, or secure-session invalidation. `C_Login`
closes it and installs the user session; after `C_Logout`, the discovery session
is reopened lazily by the next public hardware read. While the profile is
active, user-login Authentication Keys must have exactly the same domains as
the discovery Authentication Key. The value accepts the same direct or named
source selector as `C_Login`. The password may be omitted when
`PKCS11RS_PINENTRY` is configured; each YubiHSM slot requests it lazily after
selecting its source. Prompted passwords are not cached by default. Explicit
session recreation retains only the source's documented reauthentication
material; explicitly configured discovery passwords remain in zeroizing
configuration storage. CCID applets, including YubiHSM Auth
providers, are discovered before this YubiHSM discovery pass.

For an asymmetric YubiHSM Auth credential, a provisioner can also persist its
public point as an ordinary `CKO_PUBLIC_KEY` on each matching YubiHSM, using
the Authentication Key ID as `CKA_ID`. A `C_LoginUser` caller supplies an RFC
7512 PKCS #11 URI as its username. `pkcs11:` matches any eligible public
credential to these target projections. Path attributes such as `token`,
`serial`, `object` (`CKA_LABEL`), `id` (`CKA_ID`), and `type` narrow the source
set. `pkcs11rs-authkey=AAAA` names a target Authentication Key explicitly.
`pkcs11rs-direct=<label>` derives a temporary, algorithm-neutral credential
from the supplied password and requires `pkcs11rs-authkey`.
An ordinary symmetric credential is selected explicitly by its ENC object's
full label `<name>.enc`; the credential layer requires the corresponding
`<name>.mac` object.

Wildcard matches are searched in a fixed protection order: native HSM Auth,
token-native derivation, platform hardware, other hardware-held credentials, then
software. Current slot capabilities determine this order, including after a
retained slot reconnects. Ordinary source slots participate only after the
application has logged them in, and a match must resolve to the corresponding
private key. A target-only public projection is skipped when no private key
exists. The target login never forwards its PIN to an ordinary source; native
HSM Auth and direct authentication consume it according to their own contracts.
Automatic matching requires
successful public discovery. A missing match fails. For example, a platform
credential can be selected explicitly with
`pkcs11:token=Secure%20Enclave;object=reserve;type=private?pkcs11rs-authkey=1003`,
or matched automatically with
`pkcs11:token=Secure%20Enclave;object=reserve;type=public`.

See [YubiHSM public discovery](docs/yubihsm-auth.md#public-object-discovery)
for credential provisioning, metadata, caching, and logout behavior.

Enable protected password entry for PIN-requiring slot backends by naming a
compatible pinentry executable:

```sh
export PKCS11RS_PINENTRY=pinentry
export PKCS11RS_PINENTRY=pinentry-mac
```

Bare executable names are resolved through the process's inherited `PATH`; an
explicit path may be used to select a particular installation. Terminal
frontends on Unix use `GPG_TTY` when set and otherwise fall back to the
process's controlling terminal at `/dev/tty`. No terminal name is sent on
Windows. On macOS, `pinentry-mac` is recommended because Homebrew's plain
`pinentry` is a curses frontend.

Callers request the protected path from `C_Login` or `C_LoginUser` with a null
PIN pointer and zero PIN length. Each backend decides whether that operation
needs a secret and invokes the shared prompt helper when it does. A nonnull
pointer with zero length is an explicitly empty PIN. Compact YubiHSM `C_Login`
has no separate selector parameter, so an exact packed selector without its
password requests the same helper. Wildcard YubiHSM
authentication selectors belong only in the separate `C_LoginUser` username;
they are rejected in the packed `C_Login` PIN field. See
[YubiHSM and YubiHSM Auth login](docs/yubihsm-auth.md) for the exact forms.

## Token Storage

Slots use no durable software storage by default. Set `PKCS11RS_TOKEN_STORAGE`
to an absolute path to opt into local persistence for provider-backed public
token objects on every slot with a stable physical Yubico serial:

```sh
export PKCS11RS_TOKEN_STORAGE="$HOME/.local/share/pkcs11rs"
```

The configured root is created during `C_Initialize`. Objects are separated by
physical token identity and applet, stored below a versioned directory, and
restored automatically on the next module initialization. FIDO registration
and derived signing-key records use the same provider.

`CKA_TOKEN=CK_FALSE` remains session-only; `CKA_TOKEN=CK_TRUE` selects the slot
provider. Tokens without a stable identity continue to return
`CKR_TOKEN_WRITE_PROTECTED` for provider-backed token-object creation.
Named software slots use the configured root for their encrypted public and
private realms. Their supported asymmetric, AES, HMAC, generic-secret, and
legacy 3DES keys can be persistent token objects. Secret keys must be private.
Other applet and hardware slots still require a private-key token request to be
fulfilled as a real device object; generic local storage never turns such a
request into a software key.

Named software-slot key material and attributes are envelope-encrypted. Other
providers may store only public objects or unencrypted private previewSign
protocol metadata. On Unix, new object files use mode `0600`, but the caller
remains responsible for protecting and backing up the configured directory.
Storage corruption is reported instead of silently ignored. The serial
binding across reconnects and durable-store restoration still requires
hardware qualification. The two-key previewSign lifecycle passes on a
physical YubiKey 5C NFC with firmware 5.8.0 through both Rust and external
dynamic-library tests; see [qualification scope](docs/preview-sign.md#hardware-status).
See [Named software slots](docs/software.md) and
[Content-addressed CBOR storage](docs/storage.md).

## CCID Configuration

The default CCID discovery set contains PIV, OpenPGP, OATH, YubiHSM Auth,
Issuer SD, and FIDO2. Each selectable applet is exposed as its own PKCS #11 slot.
Native builds enumerate readers through PC/SC on desktop platforms and
CryptoTokenKit on iOS.

Each fresh `C_GetSlotList` enumeration queries the current native reader
names, but uses them only to locate candidates. PC/SC names are not portable or
persistent: implementations use different naming and disambiguation rules, and
USB re-enumeration can rename the same reader. The validated YubiKey serial
instead owns the applet topology and slot IDs for the module lifetime. A new
serial is probed once; a different PC/SC, CryptoTokenKit USB, or NFC locator for
a known serial is rebound without repeating applet discovery. Later listings
refresh presence without probing or deselecting an authenticated applet.
Removing the token marks its existing slots absent without forgetting them.

pkcs11rs opens each desktop PC/SC card with `SCARD_SHARE_EXCLUSIVE` and retains
that connection for the reader connector's lifetime. This prevents another
process from changing the selected applet or invalidating card authentication
between PKCS #11 calls. Stop competing owners such as GnuPG `scdaemon` before
using the module; `pcsc-shared` does not make it coexist with pkcs11rs's
exclusive connection. Native FIDO HID discovery is independent and may still
expose the authenticator. `PKCS11RS_LOG=warn` logs reader-open
failures, `debug` adds successful discovery and phase timing, and `trace` adds
per-request transport timing.
See [CCID applet configuration](docs/ccid.md#pcsc-ownership-and-external-daemons)
for the exact `scdaemon` configuration boundary.

Limit discovery to selected applets with:

```sh
export PKCS11RS_CCID_APPLICATIONS=piv,openpgp
```

See [FIDO2 support](docs/fido2.md) for the USB HID and smart-card transport
boundaries, PIN-management mapping, read-only credential mapping, and
compatibility-test commands.

Enable secure messaging for selected applets with one of:

```sh
export PKCS11RS_CCID_SECURE_CHANNEL=scp03
export PKCS11RS_CCID_SECURE_CHANNEL=scp11a
export PKCS11RS_CCID_SECURE_CHANNEL=scp11b
export PKCS11RS_CCID_SECURE_CHANNEL=scp11c
```

Detailed configuration:

- [Initialization configuration](docs/configuration.md)
- [iOS application integration for Swift and Objective-C](docs/ios-integration.md)
- [Multi-device YubiHSM connector](docs/connector.md)
- [Post-quantum hybrid key exchange](docs/post-quantum-hybrid-key-exchange.md)
- [Composite ML-DSA signatures](docs/post-quantum-hybrid-signatures.md)
- [Experimental I2C transport requirements and validation](docs/i2c-stability.md)
- [Named software slots](docs/software.md)
- [Vendor extension API index](docs/extensions.md)
- [iPhone smoke test](examples/ios/PKCS11RSPhoneSmoke/README.md)
- [Objective-C iPhone smoke test](examples/ios/PKCS11RSObjCSmoke/README.md)
- [Software secret-key design](docs/software-secret-keys-plan.md)
- [Provider boundary direction](docs/provider-abstraction-plan.md)
- [CCID discovery, AID overrides, and diagnostics](docs/ccid.md)
- [YubiHSM and YubiHSM Auth login](docs/yubihsm-auth.md)
- [PIV backend](docs/piv.md)
- [OpenPGP backend](docs/openpgp.md)
- [SCP03](docs/scp03.md)
- [SCP11a, SCP11b, and SCP11c](docs/scp11.md)
- [Internal architecture and object graph](docs/architecture.md)
- [Certificate-bundle authoring and validation](docs/pkcs11rs-tool.md)
- [Binary object formats](docs/formats.md)
- [Content-addressed CBOR storage boundary](docs/storage.md)
- [FIDO2 and previewSign](docs/fido2.md)
- [previewSign persistence and wire format](docs/preview-sign.md)
- [Public-key projection](docs/extensions.md#public-key-projection)

### Proposals

- [Provider implementation proposals](docs/proposals/provider-follow-up.md)
- [External PKCS #11 authentication sources](docs/proposals/external-pkcs11-sources.md)
- [Linux TPM2 platform credentials](docs/proposals/linux-tpm2-plan.md)
- [Standardizing public-key projection](docs/proposals/public-key-projection-proposal.md)
- [SCP requirements and applet key authorization](docs/proposals/scp-applet-authorization-proposal.md)
- [YubiHSM clustering](docs/proposals/yubihsm-clustering.md)

## Diagnostics

`logging.level` in initialization JSON, or its `PKCS11RS_LOG` environment
fallback, accepts `off`, `error`, `warn`, `info`, `debug`, or `trace`. An
explicit level writes to Apple Unified Logging on iOS and standard error on
other platforms. With no configured level, pkcs11rs installs no subscriber and
participates in an ambient Rust `tracing` subscriber. Debug output explains named reader/device discovery,
applet outcomes, slot registration and retention, deduplication decisions,
phase durations, and every PKCS #11 entry point with its return value and
duration. Authentication transitions use the `pkcs11rs::auth` target. For PIV,
debug records cover the authoritative token-wide PKCS #11 role and the separate
CCID applet-selection guard; the backend retains no PIN or management-key
authentication flags. Records include the old state, new state, and reason and
never include credential material. Trace output adds API state diagnostics and
per-request connector, APDU, and transport timing.

## Testing

`HeaderExtensionHardwareTests` in `test_hardware.py` exercises every export in
`pkcs11rs.h` using explicitly selected YubiKey and YubiHSM serials. It runs
hardware functions on their corresponding device, platform credentials through
the native provider, and private-key export on its supported software backend.
Use a Python environment with `cryptography` and `ykman` on the command path:

```sh
PKCS11RS_RUN_HEADER_HARDWARE_TESTS=1 \
PKCS11RS_HEADER_TEST_YUBIKEY=YUBIKEY_E_SERIAL \
PKCS11RS_HEADER_TEST_YUBIHSM=HSM_A_SERIAL \
PKCS11RS_HEADER_TEST_ALLOW_RESET=1 \
python3 -m unittest -v test_hardware.HeaderExtensionHardwareTests
```

The reset flag authorizes erasing the selected YubiKey's YubiHSM Auth and Issuer
Security Domain applets. Use disposable devices and factory authentication
credentials. Temporary HSM authentication objects and native credentials are
deleted; enrollment pins and software tokens use temporary directories. The
per-test and per-function results are written to
`target/header-hardware-results.json`. Successful complete runs also assert
that every header export was called. Credential-password changes require
YubiKey 5.8.0; the 5.7.4 qualification asserts `CKR_FUNCTION_NOT_SUPPORTED`.

Physical qualification on YubiKey YUBIKEY_E_SERIAL (5.7.4) and YubiHSM HSM_A_SERIAL
passes six qualification groups and calls all 37 exports: 36 have successful
operations and credential-password change has the expected firmware rejection.
If PC/SC reports a sharing violation, release the competing smart-card client
before retrying; GnuPG's `scdaemon` can hold an exclusive connection.

The focused `test_07_hsmauth_credential_password_change_authentication` requires
firmware 5.8.0 and skips on older keys. It uses fresh management authentication
through `PKCS11RS_PINENTRY`, creates one temporary symmetric credential for the
selected HSM's factory authentication key `0001`, verifies login before changing
the password, then requires the old password to fail and the new one to work.
It deletes the credential without changing the management password or resetting
the applet. For a confirmed factory-default management key, explicitly set
`PKCS11RS_HEADER_TEST_HSMAUTH_FACTORY_MANAGEMENT=1` to use the public all-zero
factory key instead of pinentry; the test wipes its input buffer after login.
Run it separately with a distinct results path:

```sh
PKCS11RS_PINENTRY=/path/to/pinentry \
PKCS11RS_RUN_HEADER_HARDWARE_TESTS=1 \
PKCS11RS_HEADER_TEST_YUBIKEY=YUBIKEY_C_SERIAL \
PKCS11RS_HEADER_TEST_YUBIHSM=HSM_A_SERIAL \
PKCS11RS_HEADER_TEST_RESULTS=target/header-password-change-5.8-results.json \
python3 -m unittest -v test_hardware.HeaderExtensionHardwareTests.test_07_hsmauth_credential_password_change_authentication
```

Physical YubiKey YUBIKEY_C_SERIAL (5.8.0), with YubiHSM HSM_A_SERIAL, passes this focused
test using the factory management key: password change returns `CKR_OK`, the
old credential password returns `CKR_PIN_INCORRECT`, and the new password
establishes an authenticated SCP03 HSM session. The temporary credential is
deleted after verification.

On macOS, native credential tests require a signed executable with the project's
Keychain entitlements and a valid provisioning profile, as described in
[`docs/pkcs11rs-tool.md`](docs/pkcs11rs-tool.md). The C harness
`src/fixtures/platform-extension-driver.c` can replace the executable in a copy
of that provisioned app; compile it with
`clang -I. src/fixtures/platform-extension-driver.c -o target/header-platform-driver`, embed the
built module, and sign the module and app with the matching identity and
entitlements. Set `PKCS11RS_HEADER_TEST_PLATFORM_DRIVER` to the signed harness
and `PKCS11RS_HEADER_TEST_PLATFORM_MODULE` to its embedded module. The harness
checks all six platform exports and removes its disposable native/HSM objects.

### Rust test prerequisites

The hardware-independent Rust test suite has the following external
requirements:

| Platform | Requirements |
| --- | --- |
| Linux | Rust 1.95 or newer, a working C compiler/linker, `pkg-config`, PC/SC development files, libudev development files, and `/bin/sh` |
| macOS | Rust 1.95 or newer, Xcode Command Line Tools, `pkg-config`, and `/bin/sh`; PC/SC and IOKit are system frameworks |
| Windows | Rust 1.95 or newer using the MSVC target, Visual Studio C++ Build Tools, and the Windows SDK; no separately installed PC/SC, HID, or libudev package is required |

For example, on Debian or Ubuntu:

```sh
sudo apt-get install build-essential pkg-config libpcsclite-dev libudev-dev
cargo test --locked
```

The first Cargo invocation needs access to the crate registry unless all
dependencies are already cached or vendored. Once the dependencies are
available, the Rust tests require no Internet access, although loopback TCP
connections must be permitted for the in-process HTTP and TLS test servers.
Unix tests use `/bin/sh` to emulate `pinentry`.

Neither normal nor all-features Rust test runs require:

- Python or a Python environment
- the OpenSSL executable or OpenSSL libraries
- OpenSC or `pkcs11-tool`
- Clang or libclang
- libusb
- a separately installed `hidapi`
- physical hardware
- a running `pcscd`

The Linux CI image additionally installs Clang, libclang, and OpenSC because
the complete validation job also checks regenerated PKCS #11 bindings and runs
the Python ABI, OpenSSL, and OpenSC tests. Those packages are not prerequisites
for the Rust test suite itself. Clang and libclang are required only when
running `cargo xtask bindings` or `cargo xtask bindings --check`.

Run the Rust test suite:

```sh
cargo test --locked
cargo test --locked --all-features
```

These default-workspace commands test the PKCS #11 provider, platform
credential provider, connector, `pinentry-client`, and `pkcs11rs-tool`. Add
`--workspace` to also run the internal local-hardware crate's package tests
directly.

Rust unit-test initialization defaults local hardware discovery to off.
An explicit JSON `hardware.discovery` setting takes precedence over
`PKCS11RS_HARDWARE_DISCOVERY`; either can enable discovery for deliberate
hardware testing. Ignored live-hardware tests opt in explicitly through their
initialization configuration or dedicated hardware configuration helper.
Production module builds retain their ordinary default-on discovery.

To test the production shared library with the operating system's native
dynamic loader, without Python, build it and run the explicit loader smoke
test:

```sh
cargo build --locked
cargo xtask load-shared-library
```

The smoke test resolves the exported PKCS #11 entry points, initializes the
module with local hardware discovery disabled, queries its slots, finalizes
it, and unloads it. It lives outside Cargo's integration-test discovery, so
ordinary and all-features `cargo test` runs do not compile a second library
test target.

For native virtual-HSM algorithm timings and memory measurements, see the
[reproducible RSA/ECC/PQC and hybrid benchmarks](docs/virtual-hsm-benchmarks.md).

Run the hardware-independent Python ABI tests:

```sh
python3 test_pkcs11.py
```

The Python ABI suite loads the shared library and exercises its exported
PKCS #11 entry points. CI builds its `abi-tests` and hardware-free
`embedded-virtual-yubikey` configurations with
`python test_libraries.py --github-env`, then supplies `PKCS11RS_ABI_TEST_LIBRARY` and
`PKCS11RS_EMBEDDED_VIRTUAL_YUBIKEY_TEST_LIBRARY` to Python and OASIS tests.
A supplied path must exist; tests never silently rebuild a missing supplied
library. Local runs build any unspecified configuration automatically.

All configurations and the production software client fixtures share Cargo's
build directory and dependency artifacts. Libraries loaded by ctypes use
separate content-addressed copies, so rebuilding another feature configuration
does not overwrite an open DLL or alias a previously loaded library. CI caches
Cargo dependencies and compilation artifacts, excluding test-library copies,
cloned client sources, token state and logs. A newer CI run cancels an older
run of the same workflow on the same branch or pull request.

Linux Rust configurations, PQC qualification, lint/binding checks, and Linux
client/ABI tests run as independent CI jobs. macOS desktop tests, client/ABI
tests, and iOS framework/example builds also run independently on GitHub-hosted
runners. Each job has its own Cargo compilation cache. Checks that reuse a
feature configuration or a running connector remain sequential within their
job; no Cargo build directory or token fixture is shared between concurrent jobs.

Run the production-module external client suite with OpenSC and libp11's
OpenSSL 3 provider:

```sh
python3 integration/run_clients.py
```

It uses disposable persistent software tokens to test RSA/ECDSA signing,
RSA decryption, streaming AES, PIN and object lifecycles, JSON initialization
through OpenSSL, and certificate requests. `--client opensc` runs the OpenSC
cases without requiring the OpenSSL PKCS #11 provider. An opt-in hardware mode
performs public discovery and public-key comparison without modifying token
objects. Selecting `--hardware-login-pin-env` instead runs authenticated RSA,
EC, and AES cases using an existing YubiHSM Auth credential, with temporary
keys and verified cleanup. See [external client integration tests](integration/README.md) for
dependencies, case selection, safety boundaries, and JSON result reports.

`python3 integration/run_pkcs11test.py` runs the full installed upstream
`pkcs11test` suite, including SO and token-reset cases, on a fresh production
software token per case. It records failures and unsupported cases without
inheriting `yubihsm-shell` exclusions. A dedicated Linux CI job builds the pinned
`qpernil/pkcs11test` fork, runs the full suite on pushes and pull requests, and
uploads its JSON report even on failure. See the
[upstream compatibility baseline](integration/README.md#full-upstream-pkcs11test)
for current results and remaining gaps.

The four final OASIS PKCS #11 3.2 mandatory provider profile artifacts are
also executable as four separate tests against either the deterministic ABI
backend or a selected production module and slot:

```sh
python3 conformance/run_oasis.py --results target/oasis-results
```

See the [OASIS profile test runner](conformance/README.md) for individual test
commands, live-module provisioning requirements, result provenance, and the
qualification boundary.

Live hardware tests are excluded from normal test runs. Run the Python smoke
tests explicitly:

```sh
PKCS11RS_RUN_HARDWARE_TESTS=1 python3 test_hardware.py
```

Those tests remain read-only unless a mutating test's additional variables are
set. The previewSign dynamic-library test requires an exact
`PKCS11RS_FIDO2_TEST_SOURCE` serial and `PKCS11RS_FIDO2_TEST_PIN`; it creates one
parent credential, derives and exercises two signing keys, and deletes the
parent before returning. Its exact command and qualification boundary are in
[Experimental FIDO previewSign](docs/preview-sign.md#hardware-status).

Rust hardware tests are individually ignored. Run a named test rather than
the entire ignored set: several tests provision, change, or deliberately
retain persistent device objects. Each mutating test documents and checks its
own environment-variable gate; the FIDO2 tests are documented in
[FIDO2 support](docs/fido2.md), and YubiHSM Auth and SCP11 provisioning tests
are documented in their backend guides.

Running an ignored hardware test also requires the selected device, its
platform driver, and access permissions. The Rust hardware-test harness
explicitly enables local hardware discovery and ignores ordinary
`PKCS11RS_YUBIHSM_URLS`, so YubiHSM hardware tests use direct USB rather than a
configured HTTP connector. PC/SC-backed tests require the platform smart-card
service (`pcscd` on Linux). Direct YubiHSM USB tests on Windows use the default
WinUSB binding for the YubiHSM interface. These requirements do not apply to
the default `cargo test` run.

The read-only FIDO cross-interface diagnostic deliberately overlaps HID and
CCID operations on the same serial-numbered YubiKey and reports whether the
interfaces interfere:

```sh
cargo test diagnoses_yubikey_hid_ccid_cross_interface_concurrency \
  -- --ignored --nocapture
```

The corresponding protected-path test is
`serializes_yubikey_hid_ccid_cross_interface_operations`.
`pkcs11_dispatch_serializes_fido_hid_login_against_piv_ccid` additionally
exercises automatic device correlation and the exported PKCS #11 dispatch
path; it is gated by `PKCS11RS_FIDO2_TEST_PIN` and verifies that PIN once.

The direct YubiHSM USB smoke test performs only discovery and metadata reads
through `nusb`. Leave `PKCS11RS_YUBIHSM_URLS` unset so every reported YubiHSM
slot must be a directly attached USB device:

```sh
cargo test direct_yubihsm_usb_slot_reports_metadata \
  -- --ignored --nocapture
```

The direct-hardware lifecycle test covers finalize-before-initialize, repeated
initialize and finalize calls, a cycle that discovers a YubiHSM, and three
immediate initialize/finalize cycles with no intervening PKCS #11 operation:

```sh
cargo test direct_hardware_survives_initialize_finalize_orderings \
  -- --ignored --nocapture
```

The non-mutating session-expiry test enables session recreation, logs in with a
direct YubiHSM Authentication Key, waits 35 seconds without sending a device
command, and verifies that the next random-generation command recreates the
expired secure session while the PKCS #11 session remains logged in:

```sh
cargo test recreates_expired_yubihsm_session_on_hardware \
  -- --ignored --nocapture
```

The complementary default-policy test opens two PKCS #11 sessions, lets their
shared YubiHSM secure session expire, and verifies that the expiry failure logs
the entire slot out so both PKCS #11 sessions become public sessions:

```sh
cargo test expired_yubihsm_session_logs_out_every_pkcs11_session_on_hardware \
  -- --ignored --nocapture
```

It uses authentication key `0001` and password `password` by default. Override
them with `PKCS11RS_TEST_YUBIHSM_ADMIN_ID` and
`PKCS11RS_TEST_YUBIHSM_ADMIN_PASSWORD`; select one device with
`PKCS11RS_TEST_YUBIHSM_SOURCE` when more than one is present.

The ignored `provisions_symmetric_qualification_login_from_platform` test adds
the known qualification login (`1007`, `reserve-symmetric`, password `password`)
using an existing full-access macOS platform credential. It requires
`PKCS11RS_TEST_QUALIFICATION_LOGIN_APPLY=1`, one explicit
`PKCS11RS_TEST_QUALIFICATION_TARGET` serial, `PKCS11RS_TEST_QUALIFICATION_URL`,
and `PKCS11RS_TEST_QUALIFICATION_ADMIN_URI`. Run it in the signed application
scope that owns the source key. Local hardware discovery is disabled. It never
replaces an occupied credential; an existing `1007` must have the expected
policy and pass authentication. Existing objects and discovery permissions are
preserved. This deliberately known full-access password is for test devices.

The two-device concurrency tests first run one RSA signing workload on one HSM
and one client thread. The second phase runs the identical workload on two
freely scheduled client threads, one per HSM, without any client-side lock or
barrier. Each workload makes ten native RSA-2048 signatures by default. Before
each HSM is first used, the test authenticates directly with the password-derived,
full-capability symmetric Authentication Key `1007` (`reserve-symmetric`) and
its deliberately known qualification password `password`. Override the compact
login with `PKCS11RS_TEST_YUBIHSM_CONCURRENCY_LOGIN` for another installation.
The test creates one temporary token RSA key pair on each HSM and deletes both
pairs before logging out. Because an interrupted process could leave those
objects behind, the test requires the explicit mutation gate
`PKCS11RS_TEST_YUBIHSM_RSA_CONCURRENCY=1`.

Run the local-discovery case while both HSMs are attached directly:

```sh
PKCS11RS_TEST_YUBIHSM_RSA_CONCURRENCY=1 \
PKCS11RS_TEST_LOCAL_YUBIHSM_SERIALS=12345678,23456789 \
cargo test one_then_two_yubihsm_clients_work_with_local_discovery \
  -- --ignored --nocapture --test-threads=1
```

Then run the same workload against two HSMs discovered through one HTTP
connector:

```sh
PKCS11RS_TEST_YUBIHSM_RSA_CONCURRENCY=1 \
PKCS11RS_TEST_YUBIHSM_CONCURRENCY_CONNECTOR_URL=http://connector.example:12345 \
PKCS11RS_TEST_CONNECTOR_YUBIHSM_SERIALS=34567890,45678901 \
cargo test one_then_two_yubihsm_clients_work_through_connector \
  -- --ignored --nocapture --test-threads=1
```

Each serial variable is optional but, when set, must contain exactly two
comma-separated target management serials. The compact login is passed directly
to each target's `C_Login`; keep non-qualification passwords out of checked-in
files. The connector case disables local hardware discovery and therefore has
no YubiKey or PC/SC dependency. Each client performs ten signatures by default;
set
`PKCS11RS_TEST_YUBIHSM_CONCURRENCY_CYCLES` to a positive integer for a longer
stress run. The test does not compare elapsed times: connector transports can
serialize parts of their I/O even though the PKCS #11 clients and target
devices execute independently. Completion verifies that parallel dispatch,
sessions, and responses remain isolated.

The destructive-path YubiHSM RSA wrapping test is separately gated. It uses
only exported PKCS #11 calls to generate an exportable P-256 target and an
RSA-2048 private wrap key. It materializes the distinct YubiHSM RSA public wrap
key through `C_GenerateKeyPair`, `C_CreateObject`, and `C_DeriveKey`, restores
the wrapped target, and removes every created object before returning:

```sh
PKCS11RS_TEST_YUBIHSM_RSA_WRAP=1 \
cargo test generated_ec_key_round_trips_through_rsa_public_wrap_key_on_hardware \
  -- --ignored --nocapture
```

The test uses authentication key `0001` and password `password` by default.
Override them with `PKCS11RS_TEST_YUBIHSM_ADMIN_ID` and
`PKCS11RS_TEST_YUBIHSM_ADMIN_PASSWORD`. Set
`PKCS11RS_TEST_YUBIHSM_SOURCE` to a serial number or full slot name when more
than one YubiHSM is present.

An X25519 interoperability test generates one persistent key in an empty PIV
slot and one auto-allocated persistent YubiHSM key, derives the shared secret in
both directions, and intentionally leaves both keys provisioned:

```sh
PKCS11RS_TEST_X25519_INTEROP=1 \
cargo test piv_and_yubihsm_x25519_hardware_keys_derive_the_same_secret \
  -- --ignored --nocapture
```

The test defaults to PIV `CKA_ID=24` (retired slot 20), the factory PIV
management key and PIN, and YubiHSM authentication key `0001` with password
`password`. It refuses to overwrite an occupied PIV slot. Select devices with
`PKCS11RS_TEST_PIV_SOURCE` and `PKCS11RS_TEST_YUBIHSM_SOURCE`; override the PIV
slot, management key, and PIN with `PKCS11RS_TEST_PIV_X25519_CKA_ID`,
`PKCS11RS_TEST_PIV_MANAGEMENT_KEY`, and `PKCS11RS_TEST_PIV_PIN`.

### Post-quantum tests and known-answer vectors

Published cryptographic KATs run offline in `software-key-core` and are also
required by this repository's CI:

```console
cargo test --release --manifest-path ../software-key-core/Cargo.toml --locked --features slh-dsa kat_
```

The [coverage inventory](https://github.com/qpernil/software-key-core/blob/main/docs/known-answer-tests.md)
includes FIPS 203/204 for all ML-KEM/ML-DSA parameter sets, NIST hash and
Triple-DES vectors, and Wycheproof RSA, ECDSA, EdDSA, ECDH, Montgomery,
HMAC/HKDF and AES corpora. The `slh-dsa` feature adds a FIPS 205
HashSLH-DSA signature vector. Provider tests separately exercise mechanism
parameters, direct/multipart equivalence, hash-state lifetime and embedded
PIV/YubiHSM signing transports.

CI runs the `pqc_matrix` provider suite in release builds across software
slots, virtual PIV APDUs and the virtual YubiHSM secure channel. Debug runs
include focused key-validation regression tests and skip the full matrix.

The [13 profiles](src/tests/pqc_matrix.rs) shared by all three backends cover
the following cases. Software-only SLH-DSA has a
[separate test suite](src/tests/slh_dsa.rs).

- ML-DSA-44/65/87 with pure signing, every supported client-prehashed
  `CKM_HASH_ML_DSA` hash and all ten hash-specific signing mechanisms
- RFC 10073 Composite ML-DSA-44/P-256, ML-DSA-44/Ed25519, ML-DSA-65/P-384
  and ML-DSA-87/P-384
- Streaming signing and verification of 1 MiB + 1 byte inputs for pure ML-DSA,
  all ten hash-specific variants and every composite suite, with checks that
  the message buffer stays unallocated
- ML-KEM-512/768/1024 and all three concrete hybrid KEMs
  (`MLKEM768-P256`, `MLKEM768-X25519`, `MLKEM1024-P384`)
- Single-part and multipart signatures, empty and 255-byte contexts, all signing
  hedging modes, signature corruption and pure/prehash domain separation
- KEM output sizes, buffer retries, shared-secret agreement, truncated and
  corrupted ciphertexts, and rejection of mismatched hybrid constructions

The shared core tests use the published RFC 10073 encodings, signatures, and
certificates. Focused provider tests also verify the published signatures
through the PKCS #11 API.

Run the complete provider matrix without discovering physical hardware:

```console
cargo test --release --locked -p pkcs11rs --lib --no-default-features \
  --features embedded-virtual-yubikey pqc_matrix -- --test-threads=1
```

CI starts the actual `pkcs11rs-connector` process with `firmware-full`, an
isolated persistent virtual YubiHSM, and hardware discovery disabled. It runs
the same full matrix through HTTP and the authenticated secure channel. CI also
requires the virtual YubiKey core's persisted credential/assertion test for all
three FIDO ML-DSA variants.

#### Testing a deployed virtual YubiHSM

The ignored `pqc_matrix_deployed_yubihsm` test runs this matrix against an
explicitly selected lab HSM. Set `PKCS11RS_PQC_SERIAL` and
`PKCS11RS_PQC_ENDPOINT` (an HTTP URL or `usb`). Set `PKCS11RS_PQC_AUTH_URI` to
an enrolled Secure Enclave identity, or explicitly select the existing factory
authentication of a virtual test device with `PKCS11RS_PQC_FACTORY_AUTH=1`.
Secure Enclave authentication requires a test executable in a signed app
container with the provisioning identity's Keychain access group; an unsigned
Cargo test process cannot access that identity. The runner authorizes the
platform source with an empty PIN before authenticating the HSM. It refuses
to overwrite existing object IDs. Reserve **13 consecutive IDs**. The default
range is `0x7e40`–`0x7e4c`. Set `PKCS11RS_PQC_ID_BASE` to select a different
hexadecimal base. The runner deletes temporary public and private objects on completion
and attempts cleanup if an assertion fails.

```console
PKCS11RS_PQC_SERIAL=12345678 PKCS11RS_PQC_ENDPOINT=usb \
  PKCS11RS_PQC_FACTORY_AUTH=1 cargo test --release --locked -p pkcs11rs --lib \
  pqc_matrix_deployed_yubihsm -- --ignored --nocapture --test-threads=1
```

When testing a deployed virtual HSM, use matching client and firmware builds
for the [ML-DSA signing request](docs/yubihsm-post-quantum.md). The
[historical connector results](docs/post-quantum-hybrid-signatures.md#historical-deployment-qualification)
and [single-target I2C results](docs/i2c-stability.md#pqc-provider-qualification)
cover earlier versions of the matrix.

### Synthetic ABI slots

The `abi-tests` Cargo feature adds synthetic slots used by the test suite. It
is not intended for a normal module build.

## Embedded virtual YubiKeys

The `embedded-virtual-yubikey` Cargo feature links `virtual-yubikey-core` into
the module as configurable virtual YubiKeys with in-process CCID connectors.
Each device follows the normal CCID discovery path: pkcs11rs reads its Management
identity, probes the configured application AIDs, and constructs the same PIV, FIDO2, OpenPGP,
OATH, YubiHSM Auth, and Issuer Security Domain slots used for external readers.
Management is always installed because it provides the device identity; every
PKCS #11 applet is opt-in. Multiple virtual YubiKeys may be configured for
multi-device tests, while ordinary applications normally need only one.

Embedded virtual YubiKeys share applet and cryptographic behavior with the USB
worker. Joystick sampling, blink indication, blocking touch deadlines, and HID
cancellation belong to the USB worker and are not provided by the in-process
CCID transport.

The feature remains useful for CI without native USB, HID, or PC/SC support:

```sh
cargo test --locked --no-default-features \
  --features embedded-virtual-yubikey preview_sign_embedded
```

A loadable module can be built the same way for external-client testing:

```sh
cargo build --release --no-default-features \
  --features embedded-virtual-yubikey
pkcs11-tool --module target/release/libpkcs11rs.dylib --list-slots
```

Building the feature without `--no-default-features` retains ordinary hardware
discovery and makes embedded virtual YubiKeys additive. No device exists merely
because the feature was compiled; `embedded.yubikeys` is the runtime opt-in:

```json
{
  "version": 1,
  "storage": {"tokens": "/var/lib/pkcs11rs"},
  "embedded": {"yubikeys": [{
    "id": "local-test",
    "name": "pkcs11rs embedded virtual YubiKey",
    "serial": 1,
    "persistent": true,
    "applets": ["piv", "fido2"]
  }]}
}
```

`id`, current reader `name`, and `serial` must each be unique within the
embedded YubiKey list. The ID is the stable internal identity; the reader name
is the current CCID route and may be treated like a PC/SC name rather than a
device identity. Supported applet names are `piv`, `fido2`, `openpgp`,
`oath`, `hsmauth`, and `issuer-sd`. The ordinary `ccid.applications` allowlist still
controls which installed applets pkcs11rs publishes as slots, and
`slots.serials` applies to the Management-reported serial.

The logical authenticator is provided by `virtual-yubikey-core` from the
[`virtual-yubikey`](https://github.com/qpernil/virtual-yubikey) repository.
The neutral sibling `software-key-core` crate supplies the software key
ownership, signing, verification, key agreement, X.509 validation, AES/SCP03
helpers, password KDFs, and ARKG-P256 derivation used by pkcs11rs and the virtual devices. Its general RSA layer
covers raw signatures, caller-controlled PKCS #1 v1.5 payloads, all supported
SHA-1/SHA-2/SHA-3 DigestInfo encodings, and PSS with independent message hash,
MGF1 hash, and salt length. PKCS #11-specific mechanism parsing, policy, and
error mapping, COSE/CBOR, object storage, and session state remain in this repository. The required sibling layout described
under [Build](#build) means ordinary Cargo commands, tests, and IDE analysis
always see first-party edits immediately; there is no dependency-source switch
or generated override. CI clones each first-party dependency's default branch
into the same sibling layout, including `virtual-yubikey` from `main`. Related
repositories are maintained together so their applet contracts, manifests and
standalone lockfiles remain compatible; CI also runs the virtual-device
persistence tests in that workspace.

The initial FIDO and PIV PIN is `123456`. Devices are ephemeral by default, so
each `C_Initialize` receives factory applet state. With `persistent: true`,
`storage.tokens` is required on Unix-family targets and the complete durable
PIV, FIDO2, OpenPGP, OATH, YubiHSM Auth, and Issuer Security Domain state uses the
same seven per-applet CBOR records as the USB worker, including Management USB
settings, in an ID-scoped directory.
`virtual-yubikey-core::storage` owns the exclusive device lock, record validation,
and one writer that batches dirty applets for up to 500 ms. FIDO mutations,
OATH mutations and Management settings are flushed before returning. OATH
credentials, application ID/access key and HOTP counters survive restart; see
[OATH](docs/oath.md). OpenPGP keys, certificates, PIN verifiers, retry state,
and metadata survive restart. Applet selection, login state, presence grants,
and secure-channel sessions are never persisted. See
[embedded configuration](docs/configuration.md#embedded-virtual-yubikeys)
and [shared device storage](https://github.com/qpernil/virtual-yubikey/blob/main/docs/storage.md).
Whole-device `state.cbor` files are not imported; explicitly clear previous
virtual-device state when replacing that layout, and preserve state on ordinary
updates.
The device begins without resident credentials. Tests can create a
resident credential through previewSign registration and then
exercise credential-management enumeration, RP-bound
context-specific login, a genuine ES256 GetAssertion response, and verification
through its projected public key. It also implements the complete experimental
previewSign PKCS #11 flow: directly derivable generated registrations, browser
registration JSON import, canonical registration-attribute export/import, offline
ARKG derivation, derived-key metadata export and strict
re-import, GetAssertion signing, public-key projection, and PKCS #11
verification with the derived public key.

## Persistence boundary

Each PKCS #11 session owns an in-memory `StorageProvider`, and each slot owns a
token provider. Generic public projections and previewSign registration and
derived-key objects are encoded as canonical, content-addressed CBOR and routed
by `CKA_TOKEN`: session objects use the current session's memory provider,
while token objects use the slot provider. Slots without configured or native
storage use `UnavailableStorageProvider`, so unsupported token persistence
fails explicitly instead of silently becoming session-local. When
`PKCS11RS_TOKEN_STORAGE` is configured, slots with a stable Yubico physical
serial install separate durable local providers for each applet and
automatically restore their saved backed objects. Applications can also restore
exported previewSign registration or derived-key wrappers manually through
`C_CreateObject`. The registration attribute also accepts the versioned
browser/server WebAuthn JSON export; pkcs11rs normalizes it internally and uses
the same derivation and signing paths as locally generated registrations. Only
the original generating handle can delete the hardware parent credential;
imported records affect host storage only. See [the import format](docs/preview-sign.md#browser-server-registration-import).

YubiHSM native keys map usage flags and allowed mechanisms to hardware
capabilities and report the effective permissions without permission-only
companions. See the [mapping tables and behavioral tradeoffs](docs/yubihsm-capability-mapping.md).
Native permission overrides in old companions are ignored with a diagnostic;
projected public objects retain explicit restrictions relative to their
algorithm-based defaults.

YubiHSM implements the token-provider boundary with pkcs11rs-owned opaque
metadata objects on the device. Its canonical CBOR uses the distinct
`pkcs11rs metadata ...` namespace. Legacy `MDB1` companions under Yubico's
`Meta object for ...` namespace are read-only compatibility input, used only
when no pkcs11rs metadata exists for the target; pkcs11rs never rewrites or
deletes them. Generated YubiHSM asymmetric keys expose a public token half without metadata;
non-generated imports default to private-only. Canonical aspects record
exceptions to those defaults. Linked public material comes from the native
key and is not duplicated in metadata. For native token-pair generation,
`C_GenerateKeyPair` defaults the public half to a token object; an explicit
`CKA_TOKEN=CK_FALSE` requests a session public key. Software session-key
generation and `CKM_PKCS11RS_PROJECT_PUBLIC_KEY` retain their session-object
defaults. Destroying that public object removes
only that aspect, retaining an absence marker when required. Destroying the
hardware private object first preserves its public half as a standalone record;
this requires storage headroom when no companion exists. See the measured
[capacity and deletion constraints](docs/yubihsm-storage-capacity.md). See
[Content-addressed CBOR storage](docs/storage.md) and
[Experimental FIDO previewSign boundary](docs/preview-sign.md) for the exact
integration limits.

`C_CopyObject` is unsupported for YubiHSM token objects, including public keys
whose implementation backing is an internal opaque record. Such objects report
`CKA_COPYABLE=CK_FALSE`; use `C_CreateObject` to create an independent public
key explicitly.

The module has typed software private-key implementations for RSA, NIST P-224,
P-256, P-384 and P-521, secp256k1, brainpoolP256r1, brainpoolP384r1,
brainpoolP512r1, Ed25519, Ed448, X25519, and X448. Ordinary slots expose these
only when they belong to the slot's native or selectively composed mechanism
surface. Named software slots expose the complete set; device slots do not gain
unrelated software key algorithms, and management-only slots exclude software
cryptography. Shared public-key implementations support projected and imported
public objects.
A private template with `CKA_TOKEN=CK_TRUE` never falls back to software
session storage. Encrypted persistent software private keys exist only in an
explicitly named software slot with `PKCS11RS_TOKEN_STORAGE` configured.
The low-level `PKCS11RS_SoftwareExportPrivateKey` extension exports only
`CKA_EXTRACTABLE=CK_TRUE` software private keys after `CKU_USER` login. Its
standard PKCS #8 `EncryptedPrivateKeyInfo` uses PBES2 with scrypt and
AES-256-CBC and retains the inner PKCS #9 label and ID attributes.

## Known Limitations

- Mechanisms and objects are advertised dynamically, so availability depends
  on the selected backend, installed keys, device firmware, and policy.
- Live-hardware coverage includes discovery, authentication, provisioning,
  PIN management, and selected cryptographic interoperability paths, but it
  does not qualify every supported operation, platform, or firmware.
- OpenPGP key generation and private-key import are restricted to references
  that the card reports as empty, so PKCS #11 operations cannot overwrite an
  existing OpenPGP key. Readable OpenPGP data objects are exported read-only.
- YubiHSM native object properties are cached per slot and invalidated by object
  sequence changes and transport reconnection. A replacement with a different
  serial is discovered as a new slot by the next `C_GetSlotList`; changing the
  domains available to an authentication credential still requires module
  reinitialization.
- Secure-channel credential provisioning and trust-anchor selection are
  deployment responsibilities.
- Binary packaging, system installation, and platform-specific PKCS #11 loader
  configuration are not yet provided by this repository.

## SCP03/SCP11 through PKCS #11 key operations

The [key-provider design](docs/scp-key-provider/README.md) uses the common
session-object layer for SCP03/SCP11 derivation. Long-term keys, ECDH
agreements, and intermediate objects remain in the provider; only the final
working keys are exported once for local AES and CMAC message crypto.

The protocol uses PKCS #11 key handles and operations. Software-backed session
objects provide the common contract. A virtual YubiHSM advertising actual
virtual key algorithms uses protected device-session objects for supported
generation, agreement, composition, KDF, extraction, and verification
operations. Native coverage is reported with `CKF_HW`; a readable result
needing a software-only operation is materialized once into the common layer.
Complete-channel regressions select a persistent virtual-YubiHSM credential
through the production lookup path, authenticate an independent virtual
target, force session recreation, and verify the selected native derivation
route and cleanup.

## Vendored Headers

[`pkcs11.h`](pkcs11.h), [`pkcs11f.h`](pkcs11f.h), and
[`pkcs11t.h`](pkcs11t.h) are byte-for-byte copies of the final OASIS PKCS #11
3.2 Standard header artifacts and retain the OASIS notices. The generated Rust
bindings are checked in at [`src/pkcs11.rs`](src/pkcs11.rs), so normal builds do
not require Clang or libclang.

[`pkcs11rs.h`](pkcs11rs.h) is the separately maintained public header for
vendor mechanisms, attributes, constants, and extension functions. See the
[vendor extension API index](docs/extensions.md) for ownership and usage
contracts and links to each feature's detailed documentation.

Maintainers can regenerate the bindings with `cargo xtask bindings`. This
explicit command requires Clang/libclang. Run `cargo xtask bindings --check` to
verify that the checked-in bindings match the vendored headers; CI performs the
same check.

See [Third-Party Notices](THIRD_PARTY_NOTICES.md) for provenance and licensing
details.

## References

### PKCS #11 and CCID

- [OASIS PKCS #11 Specification Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html)
- [OASIS PKCS #11 Usage Guide Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-ug/v3.2/pkcs11-ug-v3.2.html)
- [OASIS PKCS #11 Profiles Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/pkcs11-profiles-v3.2.html)
- [USB-IF Smart Card CCID Specification Revision 1.1](https://www.usb.org/sites/default/files/DWG_Smart-Card_CCID_Rev110.pdf)

### YubiKey Applications

- [NIST SP 800-73-5 Part 2: PIV Card Application Card Command Interface](https://csrc.nist.gov/pubs/sp/800/73/pt2/5/final)
- [YubiKey PIV Application](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-piv.html)
- [OpenPGP Card Application Version 3.4.1](https://gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.1.pdf)
- [YubiKey OpenPGP Application](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-openpgp.html)

### Secure Channels and YubiHSM

- [GlobalPlatform Secure Channel Protocol '03', Amendment D Version 1.2](https://globalplatform.org/specs-library/secure-channel-protocol-03-amendment-d-v1-2/)
- [GlobalPlatform Secure Channel Protocol '11', Amendment F Version 1.4](https://globalplatform.org/specs-library/secure-channel-protocol-11-amendment-f/)
- [YubiKey SCP03 and SCP11 Specifics](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-scp.html)
- [YubiHSM 2 Command Reference](https://docs.yubico.com/hardware/yubihsm-2/hsm-2-user-guide/hsm2-cmd-reference.html)

## Security Notes

- Private and secret keys are treated as non-extractable unless an operation
  explicitly produces a readable session object, such as a derived secret.
- SCP03 factory test keys are publicly known provisioning values and must not
  be treated as production credentials. See the [SCP03 documentation](docs/scp03.md).
- Secure-channel trust anchors, key provisioning, card policy, and deployment
  validation remain the responsibility of the integrator.

The project is under active development. Test the exact hardware, firmware,
mechanisms, and client software used by a deployment before relying on it in a
production environment.

Security issues should be reported according to the
[security policy](.github/SECURITY.md). This project is distributed under the
[MIT License](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option, except for third-party
material identified separately.
