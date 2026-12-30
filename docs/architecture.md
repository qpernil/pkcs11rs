# Architecture

## Project ecosystem

![Architecture of pkcs11rs and the related virtual-device projects](diagrams/architecture.svg)

[Open the full-size diagram](diagrams/architecture.svg). Solid arrows show
protocol or API paths; replies return over the same path. Dashed arrows show
the supervisor's resource and lifecycle control. Shared-library consumers are
listed in their cards instead of drawing dependency arrows across the runtime
paths. This is a project map, not a deployment inventory: optional components
and alternative device profiles do not all run on one machine.

For why and when to use each component, see
[choosing pkcs11rs components](component-guide.md).

Platform key stores supply credentials for YubiHSM login and SCP11a/c.
See the [component guide](component-guide.md#access-and-administration) for
credential roles and requirements.

### Optional software slots and embedded virtual YubiKeys

These are separate in-process backends. Both use host-held software keys, but
they expose different token behavior:

| | Named software slots | Embedded virtual YubiKey |
| --- | --- | --- |
| Purpose | General-purpose software PKCS #11 tokens. | Emulate YubiKey applets, protocols, and device state. |
| Slot model | Each configured token name creates one independent software slot. | Each embedded virtual YubiKey follows normal CCID discovery and exposes its configured, supported applet slots. |
| Cryptographic behavior | Full software mechanism set and general-purpose software private/secret keys. | YubiKey applet capabilities and policy, with the same scoped software composition used by device/applet slots. |
| Enablement | Explicit `software.slots` configuration or `PKCS11RS_SOFTWARE_SLOTS`; no named slots by default. | The `embedded-virtual-yubikey` build feature plus explicit `embedded.yubikeys` configuration; no embedded virtual YubiKeys by default. |
| Persistence | Session objects; encrypted token objects when token storage is configured. | Persistent logical-device and applet state. |

Neither path needs a USB gadget worker or supervisor, and neither gives
private keys physical YubiKey protection. `software-key-core` is the shared
cryptographic library beneath these backends, not an additional token or slot.
See [named software slots](software.md) and
[embedded virtual YubiKey configuration](configuration.md#embedded-virtual-yubikeys).

### Projects and ownership

| Project | Implemented role and connections |
| --- | --- |
| [pkcs11rs](https://github.com/qpernil/pkcs11rs) | PKCS #11 provider, platform credentials, tooling, iOS examples, and the separate connector executable. Local devices and HTTP(S) YubiHSM endpoints become slots; named software tokens use the shared software provider. |
| [software-key-core](https://github.com/qpernil/software-key-core) | Workspace containing the `software-key-core` cryptographic crate and the independent `durable-state` crate for portable file publication, Unix locking, and persistence scheduling. Cryptography is shared by pkcs11rs, platform credentials, and the virtual device cores; file-publication mechanics also serve the provider's local storage and device-trust records. Protocol authorization and object policy remain with each consumer. |
| [virtual-yubikey](https://github.com/qpernil/virtual-yubikey) | YubiKey-compatible USB worker and transport-neutral `virtual-yubikey-core`. Implements Management, FIDO, PIV, OpenPGP, OATH, HSM Auth, Issuer Security Domain, secure messaging, and applet state. The core also provides pkcs11rs's optional embedded virtual YubiKeys. |
| [virtual-yubihsm](https://github.com/qpernil/virtual-yubihsm) | YubiHSM protocol core, USB worker, and experimental I2C frontend. Its shared persistent runtime also backs virtual HSMs embedded in the connector; the core is used directly by tests. |
| [usb-gadget-supervisor](https://github.com/qpernil/usb-gadget-supervisor) | Privileged ConfigFS, FunctionFS, UDC, process, and typed-resource lifecycle. Its `usb-gadget-worker` crate supplies the shared USB personality and control contract. Workers own protocol payloads, device state, and UI. |

### Components inside the pkcs11rs workspace

| Component | Responsibility |
| --- | --- |
| `pkcs11rs` | C ABI, initialization, discovery, slots, sessions, objects, backend routing, secure messaging, and software composition. |
| `pkcs11rs-connector` | Independent HTTP(S) server with per-device command gates, native USB, optional experimental I2C endpoints, and optional embedded virtual YubiHSMs. Its async runtime is separate from the provider and iOS XCFramework. |
| `pkcs11rs-local-hardware` | Shared native YubiHSM USB implementation with blocking provider and asynchronous connector frontends. |
| `platform-credential` | Platform-protected P-256 keys and credential management: Apple Secure Enclave and Windows TPM-backed CNG. Linux native TPM credentials remain [planned](proposals/linux-tpm2-plan.md). |
| `yubihsm-auth-client` | Transport-independent YubiHSM Auth applet protocol client. |
| `pinentry-client` | Shared blocking Assuan subprocess client for the desktop provider and administration tool; returns zeroizing secret buffers. |
| `pkcs11rs-tool` | Certificate-bundle authoring/validation and platform-credential management. |
| iOS examples, integration/conformance tests, and `xtask` | Application integration, validation, and build support. |

The external [pkcs11-tester](https://github.com/qpernil/pkcs11-tester) and
[pkcs11test](https://github.com/qpernil/pkcs11test) projects are PKCS #11
validation clients. [libusb-tester](https://github.com/qpernil/libusb-tester)
contains separate USB/PKCS #11 experiments and an HTTP bridge. Upstream clients
such as ykman, yubico-piv-tool, GnuPG, and yubihsm-shell exercise
their respective device protocols; they are not dependencies of the provider.

The upstream [RustCrypto/signatures](https://github.com/RustCrypto/signatures)
repository supplies the ML-DSA implementation used by software-key-core and
pkcs11rs validation, including row-allocated matrices that limit stack usage.
The workspace [lockfile](../Cargo.lock) selects the crates.io release of
`ml-dsa`. The shared core's tests qualify all three parameter sets on
512 KiB stacks in debug and release builds. Expanded-key import validation belongs to
[software-key-core](https://github.com/qpernil/software-key-core/blob/main/docs/ml-dsa-key-validation.md)
and uses the dependency's existing public API. This is a cryptographic
dependency rather than a deployed service.

### Runtime and security boundaries

- Physical and virtual YubiKeys and YubiHSMs use the same host USB transports;
  the virtual USB worker supplies the device-side protocol implementation.
  Platform credentials instead use the operating system's protected-key API;
  named software slots use host software cryptography and configured storage.
- A YubiHSM reached through the connector uses pkcs11rs → HTTP(S) connector →
  a physical or virtual USB YubiHSM, an experimental I2C endpoint, or a
  `virtual-yubihsm-core` hosted inside the connector. The authenticated YubiHSM secure
  session terminates in the device/core, independently of connector TLS.
  The connector is a [private-network component](connector.md#deployment-boundary).
- An embedded virtual YubiKey runs its logical core and state directly inside
  pkcs11rs. An embedded virtual YubiHSM runs inside the connector. Neither
  embedded path needs USB gadget setup or the supervisor.
- For USB workers, the supervisor owns FunctionFS `ep0`, publishes descriptors,
  binds the UDC, and passes data-endpoint descriptors to the worker. Ordinary
  USB protocol traffic travels directly between the Linux endpoints and worker.
  A single UDC serves one selected device profile at a time.
- Virtual-device keys and state are software-held; protocol compatibility does
  not provide the hardware protection of a physical security token or HSM.

The existing
[USB gadget architecture guide and Mermaid diagram](https://github.com/qpernil/virtual-yubikey/blob/main/docs/usb-gadget-architecture.md)
([PDF](https://github.com/qpernil/virtual-yubikey/blob/main/output/pdf/usb-gadget-architecture.pdf))
explains the host, UDC, ConfigFS, FunctionFS, supervisor, and worker path in
detail. Related ownership references are the
[supervisor architecture](https://github.com/qpernil/usb-gadget-supervisor/blob/main/docs/architecture.md)
and [YubiHSM architecture](https://github.com/qpernil/virtual-yubihsm#architecture).

The SVG is generated with Python's standard library from
[render_architecture.py](diagrams/render_architecture.py):

```sh
python3 docs/diagrams/render_architecture.py
```

Update its labels and routes with the project table when ownership or supported
paths change. The overview describes the local manifests and architecture
references; it does not claim hardware qualification beyond those references.

## Provider ownership

pkcs11rs separates the process-wide PKCS #11 lifecycle, independently locked
slot state, session-owned operations, backend behavior, and physical
transports. The current ownership graph is:

```text
MODULE_CONTEXT: RwLock<Option<ModuleContext>>
└── ModuleContext
    ├── process configuration and shared services
    ├── global handle counters
    └── slot_contexts: RwLock<SlotContextRegistry>
        ├── slot ID -> Arc<Mutex<SlotContext>>
        │   └── SlotContext
        │       ├── Box<dyn Slot>
        │       └── SlotState
        │           ├── slot login role
        │           ├── token StorageProvider
        │           ├── token and session object handles
        │           └── session handle -> SessionContext
        │               ├── Box<dyn BackendSession>
        │               ├── memory StorageProvider
        │               ├── find operation
        │               ├── digest operation
        │               ├── encrypt/decrypt operation
        │               └── sign/verify operation
        └── session handle -> owning slot ID
```

The [context modules](../src/context/) handle initialization, CCID discovery,
slot reconciliation and per-slot state. The [YubiHSM backend](../src/backend/yubihsm/)
separates authentication, discovery, caching, metadata, object projection
and persistence. The [provider tests](../src/tests/) group API coverage by
mechanism and device behavior.

## Shared software session objects and mechanism discovery

All slots share the session-object lifecycle, but they do not all expose the
complete software cryptographic provider. `CKA_TOKEN=CK_FALSE` (the default)
creates generic data, X.509 certificates, public projections, and the
host-held secret results deliberately produced by native derivation,
decapsulation, or unwrap operations. The creator session owns each object;
other sessions on that slot can see it subject to login policy. Closing the
creator destroys it, and logout destroys private session objects. Another slot
cannot access it. Secret material uses zeroizing storage.

Named software slots expose the complete software mechanism set and accept
arbitrary software private and secret session keys. Device and applet slots use
the composition scope described below and reject unrelated software private or
secret session-key imports. Native token-key imports remain available when the
backend supports them. HSM Auth and Issuer Security Domain are management-only
slots and expose no software cryptographic mechanisms. The [OATH](oath.md)
slot likewise exposes only native OTP mechanisms and persistent OTP credentials;
it does not inherit the software composition mechanisms.

Generic operation routing uses advertised mechanisms, object material, and
backend capabilities. Software-token persistence uses
`stores_software_token_keys`. Login passes the optional PIN through the common
session path. Secret-bearing backends validate or use it according to their
authentication contract; backends without a slot login secret accept only an
omitted or explicitly empty PIN.

`C_Login` and `C_LoginUser` preserve the distinction between a null PIN and an
explicitly empty PIN. A null PIN reaches the backend as `None`. A backend that
needs a secret calls the shared protected-prompt helper. Token flags report
this backend capability when a prompt provider is installed and do not control
the login path. Desktop builds
implement the provider with the `pinentry-client` workspace crate, which also
serves `pkcs11rs-tool`. Callers retain executable selection, prompt metadata,
prompt synchronization, and error mapping. iOS does not
advertise or accept a protected authentication path. Prompted secrets use
zeroizing storage and are not retained beyond the backend's documented
authorization lifetime.
Native object import, token storage, and key generation dispatch through methods
on the main `Slot` trait. `SlotContext` owns that backend alongside `SlotState`,
which holds sessions, handles, and storage bookkeeping. The fields can be borrowed
separately for an operation; backend state is neither copied nor temporarily
removed. Existing validation, publication, and failure cleanup remain shared.
Native HSM Auth discovery and execution use the backend's
`supports_native_hsmauth` capability and dedicated credential key types; see
[HSM Auth discovery](yubihsm-auth.md#hsm-auth-slot-discovery-and-execution).
Authentication source discovery excludes the target by weak-reference equality
before locking candidates, so two distinct slots with the same serial remain
distinct sources.

Storage namespaces, native administration support, token mutation policy, and
discovery refresh behavior are backend-declared `Slot` capabilities. Ordinary
source selection uses labels and serials uniformly; it has no platform-only
selector or backend-kind filter. Slot kinds remain diagnostic metadata.

`CKO_DATA` session objects support `CKA_APPLICATION`, `CKA_OBJECT_ID`, `CKA_VALUE`,
and common storage attributes. Their payload and application metadata are
mutable; copy creates independent content owned by the copying session.
`CKO_CERTIFICATE` session objects accept DER X.509 values with
`CKA_CERTIFICATE_TYPE=CKC_X_509`; descriptive attributes are derived from the
certificate and supplied values must agree. Certificates support label/ID
updates and independent copies; their DER value is immutable.

Token data and certificates use the slot's persistence backend. Software slots
store public objects in the public realm and private objects in the USER realm.
YubiHSM imports use native `Opaque` objects: `opaque-data` for `CKO_DATA`, and
`opaque-x509-certificate` for `CKO_CERTIFICATE`. Their stored values are the raw
payload or DER certificate. Native opaque objects are public PKCS #11 objects;
HSM domains and authentication capabilities govern device access. They retain
the native non-copyable policy and support label/ID metadata updates and
deletion, but payload replacement is read-only. Native data reports
`CKA_APPLICATION="Opaque object"` and an empty `CKA_OBJECT_ID`; creation rejects
other nonempty values and rejects `CKA_PRIVATE=true` rather than losing these
attributes. PIV token imports retain their native slot/tag rules.

Hardware ECDH and protected prefixed ECDH normally return ordinary software secret keys.
The template selects the supported key type, usage, sensitivity, and
extractability; the result can be copied, used for host cryptography, and
removed through the same APIs as an imported or generated session key. There
is no separate synthetic-result key type or forced read-only usage policy.

A virtual YubiHSM advertising actual virtual key algorithms can instead back
supported P-256, generic-secret, and AES session objects with its secure session. Native commands
cover P-256 generation and ECDH, key/data concatenation, extraction, SHA-256,
SP 800-108 counter KDF, AES-CMAC verification, reads, and deletion. The PKCS #11
creator session still owns the object, while all sessions on the slot can use
its handle. The backing secure session remains alive for that lifetime; loss or
recreation invalidates native handles rather than rebinding them.

Native outputs preserve the requested readability, derivation, and verification
policy. A readable result requesting an operation outside the native command set
is read once and published as a software session key. A protected result cannot
be materialized and fails if its requested operations cannot be honored
natively. Mechanisms covered by the native command family retain `CKF_HW` in
the merged slot advertisement.

`CKA_TOKEN=CK_TRUE` selects persistent backend storage. Hardware generation and
import retain their native mechanism, key-size, curve, and authorization limits;
unsupported requests fail instead of creating a host session object. Named
software tokens use their encrypted store for supported persistent keys.
Operations dispatch from the key's actual material: device-held keys use their
backend, while host-held keys use the software implementation.

Mechanism discovery starts with the slot's native `backend_mechanisms()` list
and applies one of three host-software scopes:

1. `Full` adds the complete software private, secret, public, and digest set;
   only named software slots and explicit test providers use it.
2. `Composition`, the device/applet default, adds only mechanisms connected to
   a backend data flow plus standalone keyless digests: public operations
   paired with native private operations, composite hashed signatures, public
   projection, prefixed ECDH, the P-256 ephemeral generation needed by YubiHSM
   authentication, and consumers for session secrets produced by the backend.
3. `None` adds nothing and is used by management-only slots.

The composition scope does not introduce an unrelated keyed algorithm or widen
a native asymmetric key-size range. Standalone SHA-1, SHA-2, and SHA-3 digests
are available on every cryptographic slot and never carry `CKF_HW` when supplied
by the common provider. Secret consumers are added only when
the backend advertises a derivation, decapsulation, or unwrap operation that can
produce a session secret. They include KDF, digest-key, MAC, and symmetric
operations, but not independent secret generation or password-based key
derivation. The merge deduplicates IDs and combines operation flags.
Entries that operate entirely on host-held material omit `CKF_HW`. A composed
hashed signature or prefixed ECDH entry inherits `CKF_HW` when its
security-sensitive private-key operation terminates in the backend, even when
pkcs11rs performs hashing or framing. A merged entry likewise retains the
native flag. These are total slot capabilities: one PKCS #11 range and flags
field cannot express separate native and composed operations. Every request
still undergoes backend and per-key validation.

The scoped P-256 generation used by YubiHSM authentication is deliberately a
session-key exception: it may create a one-use host key even when the same slot
also supports native persistent EC generation. `CKF_HW` on the merged
`CKM_EC_KEY_PAIR_GEN` entry describes the native slot capability, not every
template-selectable placement; `CKA_TOKEN=CK_FALSE` is the explicit ephemeral
host mode. No other software asymmetric generation is admitted by composition
scope.

### Per-key mechanism discovery

`CKA_ALLOWED_MECHANISMS` is a computed view of the key type, class, usage flags,
slot mechanism set, and explicit per-key restrictions. The shared `Slot` trait
provides the default calculation and an operation-filter override for native
keys. YubiHSM applies its actual per-object capability bitmap; PIV and OpenPGP
reuse their native signing restrictions. Software session keys keep the common
software capabilities regardless of the surrounding slot's native restrictions.
Native HSM Auth credential types expose no ordinary cryptographic mechanisms.
OATH OTP keys expose their native HOTP or TOTP signing mechanism only.

`C_GetAttributeValue`, `C_FindObjects` attribute matching, and authentication's
mechanism selection use the same sorted list. Queries do no device I/O beyond
normal object resolution. The calculated list is not persisted or copied back
as policy. An absent configured list imposes no additional restriction; an
explicitly empty list permits no mechanisms. An explicit list can only narrow
actual capabilities. Mechanism-specific parameter constraints and current
session authorization remain checked when an operation is attempted.

Attribute reads share a reader that borrows resident bytes and guarded lazy
cache values, while derived encodings retain their existing parsing and error
paths. `C_GetAttributeValue` performs visibility, supported-attribute, and
sensitivity checks before selecting a length or value read. Lengths are exact:
native YubiHSM opaque values use their recorded lengths without
reading the payload, and mechanism arrays use their element count. Cached
payload lengths take precedence over discovery metadata. Unknown-length lazy
values are fetched once using the existing missing-value policy. Actual native
reads still propagate backend errors. Volatile session-value queries retain
their live read and length validation so expired sessions and stale native
handles remain observable even during sizing.
Attribute copying, object-size calculations, and search comparisons reuse the
same byte views. Read-only object queries borrow memory and backed objects;
native backends retain their existing object-resolution contracts.

## Module lifecycle and locking

`MODULE_CONTEXT` is the lifecycle state. `None` means that Cryptoki is not
initialized; `Some(ModuleContext)` means it is initialized. Ordinary API calls
retain a shared read guard for their full duration. `C_Initialize` and
`C_Finalize` use the exclusive write guard, so neither transition can race an
active call.

Lifecycle calls use nonblocking lock acquisition. A concurrent lifecycle
transition returns `CKR_FUNCTION_FAILED`; an ordinary call that overlaps a
transition returns `CKR_CRYPTOKI_NOT_INITIALIZED`. A poisoned lifecycle or
slot lock is reported as `CKR_MUTEX_BAD`.

The registry lock protects lazy slot discovery and session-handle routing.
Operations release it before locking the selected `SlotContext`, avoiding one
global lock around backend work. Each slot mutex serializes mutable token state
shared by its sessions. Operation state itself lives in `SessionContext`, so
two sessions do not share an in-progress find, digest, encrypt, decrypt, sign,
or verify operation.

AES ECB/CBC/CBC-PAD multipart operations emit complete blocks from Update for
both software keys and YubiHSM keys. The runtime retains partial blocks and
the CBC chaining value; padded decryption also retains its final ciphertext
block for padding validation. Length queries and short-buffer retries do not
advance this state. YubiHSM updates split large inputs into bounded device
commands and preserve chaining across those commands. GCM/CCM keep their
buffered authenticated-final behavior and release no unauthenticated plaintext.

Backend slots contain an `Rc`-based graph for slot-local state. That graph is
confined behind its `SlotContext` mutex. State shared between slots uses
synchronized `Arc` handles instead.

## Discovery lifecycle and stable slots

`C_Initialize` creates the module context from configuration, but normal slot
discovery begins lazily on the first `C_GetSlotList` or slot-ID lookup.
The initial discovery establishes the slot registry; slot listing also refreshes
registered transports and performs any opt-in iOS NFC discovery:

- configured software slots are created and their stored objects are loaded;
- current PC/SC or CryptoTokenKit readers are enumerated, their configured
  applet AIDs are probed, and each recognized applet becomes a separate slot;
- native FIDO HID devices are enumerated and reconciled with equivalent CCID
  FIDO applets using the validated physical serial. One serial-owned FIDO slot
  prefers HID when its CCID route has no configured secure-channel protocol,
  but retains CCID as its fallback when HID is unavailable, such as after the
  YubiKey moves to a desktop NFC reader. CCID remains preferred when a protocol
  is configured because HID cannot provide SCP03 or SCP11. HID is otherwise
  preferred because it is the common USB transport across FIDO authenticators,
  has broader hardware coverage in pkcs11rs, and remains available
  independently of PC/SC reader ownership. Discovery retains only the slot ID
  and secure-channel policy for each serial. It installs a new HID route
  under the registered slot’s mutex, which also guards access by sessions.
  A subsequent operation establishes the secure channel on demand.
- on iOS, opt-in NFC discovery makes its single initial card request, scans a
  stable serial, and registers the recognized applets against that serial; and
- direct USB and configured HTTP YubiHSM inventories are reconciled and all
  registered transports and presence states are refreshed.

Fresh `C_GetSlotList` enumerations refresh the established model rather than repeating
the complete initial pass. Reader inventory is enumerated again, but reader
names are only transient locators. A newly encountered locator is identified
by its physical serial: a known serial is rebound to its existing slots without
re-probing applets, while a new serial is probed once and may append slots. USB
and HTTP YubiHSM inventories are reconciled again, and registered transports
are refreshed. Provider-wide
native FIDO HID enumeration is initial-only, and the initial NFC identity scan
is not repeated; a registered NFC transport may still reacquire and verify its
bound serial when a slot-list refresh or device operation needs the card. The
[iOS integration guide](ios-integration.md#when-the-nfc-ui-appears) distinguishes
the exact UI triggers from the no-prompt reuse path.

`C_GetSlotList` batches discovery reconciliation in a module-wide window,
defaulting to 500 ms. Configure `discovery.refresh_interval_ms` or its environment
fallback `PKCS11RS_DISCOVERY_REFRESH_INTERVAL_MS`; `0` disables batching.
The first call reconciles; calls within the period after the completed pass skip
reconciliation, including count-only calls, different filters, short-buffer
retries, and calls from other threads. Every call reads the current registry,
applies its own `tokenPresent` filter, and checks the supplied buffer capacity;
there is no saved slot-list snapshot or count matching.

The monotonic completion timestamp shares the discovery mutex, so concurrent
callers wait for an active pass and then reuse its result. Skipped calls do not
advance the timestamp; sustained polling therefore cannot indefinitely postpone
a refresh. A returned reconciliation error does not update the timestamp. There
is no background refresh: the first call after the window expires performs the
next pass. Device arrivals/removals discovered by polling may remain unobserved
until that pass. `C_Finalize` discards the timestamp with the module context, so
the next initialization starts without a previous refresh. No FFI-wide hook or
thread-local state participates in batching.

The optional `slots.serials` allowlist rejects excluded devices as soon as
their serial is known, before applet probes or HSM object discovery. This also
excludes HSM Auth credential providers: helper devices must be explicitly
included. Public enumeration and direct slot-ID access enforce the same list.
Source and applet settings still determine which providers exist; see
[configuration](configuration.md) for their interaction. The allowlist and
refresh interval are resolved once per module lifetime.

An inventory provider reports an opaque, provider-defined identity and current
presence. Reconciliation combines that identity with the provider instance:
known identities retain their PKCS #11 slot IDs while absent, reappearing
identities reuse those slots, and new identities receive new slots. Successful
slot registration is therefore stable until `C_Finalize`, while token presence
is dynamic. `C_GetSlotList(CK_FALSE, ...)` includes retained absent slots;
`C_GetSlotList(CK_TRUE, ...)` includes only slots currently reporting
`CKF_TOKEN_PRESENT`. Initial CCID/HID reconciliation selects routes before the
resulting slot list is exposed; later route availability does not change the
serial-owned FIDO slot ID.

`C_Finalize` drops the registry. A later initialization constructs a new one,
so slot IDs are stable only within one initialize/finalize lifetime. Whether a
slot reports `CKF_REMOVABLE_DEVICE` remains PKCS #11 backend metadata and is
not part of discovery identity.

Configured HTTP inventories use configuration-entry ordinal as their provider
instance and YubiHSM serial as their stable slot ID, so duplicate configured
URLs remain independent. Direct YubiHSM USB inventory uses the device serial;
reattachment replaces the transport behind the existing slot even when the OS
assigns a new USB device ID. Inventory requests and new-slot HSM initialization
run without holding the slot-registry write lock; only registry snapshots and
final insertion use it. Native PC/SC or iOS CryptoTokenKit reader inventory is
enumerated on every reconciliation pass, so newly attached serials can append applet slots
and known serials can acquire a different transport locator. Existing PC/SC
and HID slots refresh their transports on every reconciliation pass. Native
HID provider-wide new-device inventory is still created only during module
initialization.

## Slots, backends, and mechanisms

`SlotContext` owns the backend and `SlotState`, which implements common session
ownership, login role, and object-handle bookkeeping. The main `Slot` trait
supplies object operations and backend capabilities. Its implementation supplies the device- or applet-specific token metadata,
objects, login behavior, mechanisms, random generation, and backend sessions.

Backend mechanism lists describe native slot operations. The composition
scope may add software preprocessing, such as hashing, around a backend
private-key command. It also supplies standalone keyless digests. The resulting
composite mechanism carries `CKF_HW` when
the private-key command is native because the long-term secret never leaves
the backend. Standalone digest mechanisms are keyless common operations; their
mechanism flags do not include `CKF_HW`. `C_DigestKey` can additionally consume
a session secret produced by the backend. Software public-key processing adds a
public-operation flag only to a mechanism already exposed with its paired private operation:
`CKF_SIGN` enables `CKF_VERIFY`, and `CKF_DECRYPT` enables `CKF_ENCRYPT`. It does
not introduce a mechanism that the backend's private keys cannot perform. The
public-projection mechanism remains available because it is itself an operation
on a private key. Generic software private-key support remains confined to
named software slots. The one exception is scoped P-256 ephemeral generation
for the YubiHSM-auth client construction on an ECDH-capable slot.

Digest operations retain a streaming hash state rather than the complete input.
`C_DigestKey` feeds secret bytes directly from zeroizing key storage into that
state without an additional plaintext key buffer. Digest output-length queries
and short-buffer calls inspect the algorithm's fixed digest size without
updating or finalizing the hash. They leave the operation available for a later
output call or further multipart input.

Signing and verification updates share input validation. An accepted update,
including an empty one, selects multipart mode. Complete the operation with
`C_SignFinal`, `C_VerifyFinal` or, when the signature was supplied at
initialization, `C_VerifySignatureFinal`. Single-part
completion after an update returns `CKR_OPERATION_ACTIVE` and terminates the
operation. Null and misaligned output-length pointers are terminal argument
errors for signing, digests, and ciphers; cleanup affects only the selected
operation. Fixed-size signature length queries and short-buffer calls inspect
key and mechanism metadata without cloning the operation or hashing its input.

For software, PIV and virtual YubiHSM keys, the provider streams pure
[ML-DSA](piv.md#streaming-ml-dsa-through-external-μ) into the 64-byte
representative μ. Hash-specific ML-DSA and [composite signatures](post-quantum-hybrid-signatures.md)
stream the selected hash. Pure [SLH-DSA](software.md#slh-dsa-parameters-and-key-attributes)
buffers the message and requires the signature-first `C_VerifySignature*`
interface for multipart verification. Generic `CKM_HASH_ML_DSA` and
`CKM_HASH_SLH_DSA` take a caller-supplied digest in a single part.

For [FIDO assertions](fido2.md#getassertion-signing), a size query returns
the response upper bound without consuming authorization. Executing the
assertion consumes authorization even if the response does not fit. The
provider discards that response and requires fresh context-specific login
before a retry.

Common secret composition calculates sensitivity, extractability, and history
inheritance once before choosing native or software execution. Both paths use
the same effective policy and reject explicit weakening for reversible
composition; SHA-256 derivation follows its separate one-way derivation rules.

Encryption and decryption cannot be active together in one session. Attempting
to initialize the conflicting direction returns `CKR_OPERATION_ACTIVE` and
preserves the active operation. Cancellation, completion, and ordinary errors
affect only their selected direction. Cipher output-length queries inspect
metadata and buffered lengths without cloning keys or input or issuing a device
command. Execution consumes the operation; a short output buffer retains the
completed result for retries, avoiding repeated device commands or randomized
encryption.

YubiHSM `C_WrapKey` output-length queries return a conservative upper bound of
65,535 bytes without issuing a wrap/export command. This is the wire format's
16-bit response payload limit, independent of firmware-specific message limits;
a successful wrapped result cannot exceed it. A buffered call performs the
command, copies the result, and returns its actual length. Device-enforced
policy errors are therefore reported on that call. A caller supplying less
than the query bound may receive `CKR_BUFFER_TOO_SMALL` after the command and
must retry; the usual query/allocate/fill sequence issues one command.

Every advertised mechanism flag is a tested slot contract. Deterministic tests
must execute each advertised operation with compatible key material for every
slot family that exposes it. Exact mechanism-set tests guard slots that expose
only a restricted surface, so adding a mechanism requires adding its successful
behavioral test in the same change.

The typed implementation covers RSA, every
Weierstrass curve supported by the hardware backends (NIST
P-224/P-256/P-384/P-521, secp256k1, and brainpoolP256r1/P384r1/P512r1),
Ed25519, Ed448, X25519, and X448. `PKCS11RS_SOFTWARE_SLOTS` creates one independent
`SoftwareSlot` and `SoftwareSession` backend for each configured name. These
slots have no transport or hardware flags. They use token-wide user login to
gate private material. A configured generic token-storage root is scoped by
software-token name and supplies an encrypted, master-key-protected PKCS #8
store for persistent software private keys in addition to supported
non-private backed objects. `CKA_TOKEN=CK_TRUE` never falls back to session
storage, and no hardware or applet slot enables this store. FIDO2 adds an explicit vendor
GetAssertion mechanism for operational resident credentials; it cannot be
confused with a bare EC or RSA signing mechanism because its input and
structured output are separately defined.

Reusable protocol-neutral signing, verification, key serialization, and raw
key-agreement operations live in the sibling `software-key-core` crate.
pkcs11rs retains mechanism parsing, attribute and authorization policy,
persistence, operation state, and `CKR_*` error mapping. Device protocol cores
retain their identifiers, wire encodings, and device-specific policy.

The `abi-tests` feature uses synthetic slots that identify the real backend
kind they model. Production dispatch therefore does not contain a generic
test-slot branch.

## CCID applet topology

The dependency-free `yubikey-apdu` crate in the sibling `virtual-yubikey`
repository supplies the ISO command/response wire codec and `ApduSpec`
definitions. Each applet owns a separate command set, including its CLA/INS,
P1/P2 constraints, payload/response lengths, continuation instruction, and any
additional SCP-protected response status. Host applet clients validate against
the same definitions as the virtual card's applet handlers. The wire codec and
ISO fragmentation layer preserve P1/P2 without interpreting them. TLV grammar,
key support, authorization, and state transitions remain in the applet code;
PKCS #11 error mapping remains in the host. A defined command envelope does not
imply that every card profile implements that command.

One physical native CCID reader has one shared `PcscReaderState`. Every
selected applet gets a separate logical PKCS #11 slot
and a slot-local connector facade, while all facades share:

- the card connection, complete APDU-exchange lock, and APDU capabilities;
- a connection-epoch-scoped physical `DeviceContext`;
- public certificate bundles and validated SCP11 public keys scoped to that connection.

Calls on different applet slots may overlap while using their independent slot
and session state, but their interactions with one physical reader are
serialized for the complete device-backed PKCS #11 operation. The shared card
state is either empty or contains one selected AID, the response of the SELECT
that selected it, its live SCP03/SCP11 session, and a selected-applet guard.
Applet clients reuse that response; they do not select again merely to read
selection metadata. Only the currently selected applet has a retained SELECT
response. Raw SELECT commands replace that state and are sent once without
wrapping them in the channel they invalidate.
The authoritative logical PKCS #11 role belongs to each slot context, not to
this guard. Selecting another applet discards the old live channel and can
invalidate applet authorization; each backend reconciles its login state
according to its own policy. PIV keeps its logical role separate from the
card's authentication facts; see [PIV authentication](piv.md#pkcs-11-role-and-piv-authentication).
Reconnection clears the card-wide state and the separately connection-scoped
certificate and validated SCP11 public-key caches. Issuer SD discovery shares
its public certificate bundles with SCP11 establishment, which validates them
against the selected trust policy. Security domain mutations invalidate the
shared certificate caches. A local operation guard covers the APDUs of
one device-backed PKCS #11 call, while native card ownership and applet state
survive the call; see [operation granularity](ccid.md#applet-state-and-operation-granularity).

Native PC/SC and native iOS CryptoTokenKit produce the same internal transport
records. A reader or CryptoTokenKit slot name is only an enumeration locator,
never PKCS #11 identity. PC/SC implementations use different naming and
disambiguation rules, USB re-enumeration may change a name, and CryptoTokenKit
NFC names are session-scoped. pkcs11rs therefore reads the YubiKey management
serial and makes that serial own the stable applet topology and slot IDs.

The first encounter with a serial probes its configured applet AIDs once. A
later locator for the same serial is attached to those existing slots without
repeating applet discovery; this includes movement between NFC and USB CCID.
An established connection performs no discovery APDUs during an ordinary
refresh. An authenticated selection prevents inventory refresh from probing
other applets. After reconnection, pkcs11rs reads only enough management
information to validate the serial, and the next real operation selects its
applet. Removal marks the serial's slots absent, while a
different serial at a reused locator is treated as a different token. See
[CCID applet configuration](ccid.md).

The native iOS connector starts a worker lazily for each retained reader. The
worker confines its retained `TKSmartCard` and all of that card's session and
transmit operations to one thread, marks it sensitive before beginning the
native session, reuses the session while the card remains valid, and serializes
APDU requests. Reader enumeration itself still uses the current
`TKSmartCardSlotManager` inventory on every slot-list refresh. CryptoTokenKit
provides smart-card APDU transport rather than general USB bulk access.

The desktop connector likewise gives each reader a worker that owns its PC/SC
card handle. Reader workers share the provider's PC/SC context, but connections
to different readers remain independent. Each handle uses
`SCARD_SHARE_EXCLUSIVE` and remains open for the connector lifetime; per-call
PC/SC transactions are unnecessary.

## FIDO transports

`Fido2Slot` owns a transport-independent FIDO endpoint and the shared CTAP
client. A CCID endpoint wraps the ISO 7816 CTAP binding and its optional secure
channel. A USB HID endpoint wraps a CTAPHID channel over `hidapi`. Both deliver
the same `command byte || CBOR` request and `status byte || CBOR` response to
the CTAP client, so PIN/UV, credential-management, assertion, previewSign, and
object-projection code is shared.

USB HID discovery selects Usage Page `0xF1D0`, Usage `0x01`, allocates a
channel with `CTAPHID_INIT`, requires the CBOR capability, and then runs
`authenticatorGetInfo`. Yubico device information is read through the
read-only vendor command before the slot is registered. If the same serial is
already represented by a successfully selected smart-card FIDO applet, that
same serial-owned slot prefers native HID when no secure-channel protocol is
configured and falls back to CCID when HID is unavailable. An explicitly
configured CCID secure-channel protocol reverses that preference because HID
cannot provide SCP03 or SCP11.
HID is the common USB transport across FIDO authenticators and has broader
hardware validation in pkcs11rs. It is also independent of PC/SC reader
ownership: another process holding the reader exclusively can prevent access
to every CCID applet, even when that process is using a different applet, while
the native HID interface may remain usable.
Unknown or unvalidated identities remain separate rather than being merged.
Applet serials remain applet metadata and cannot overwrite the physical
device identity used for correlation. A native HID authenticator absent from
initial module discovery creates no slot; a previously discovered endpoint can
reopen the same device and allocate a fresh channel after reinsertion. FIDO
over CCID follows the dynamic reader inventory described above, so a FIDO
applet on a newly discovered reader can append a slot later.

When `PKCS11RS_TOKEN_STORAGE` is configured, a stable physical Yubico serial
selects a versioned local token provider separately for each applet. Stored
canonical backed objects are decoded and reconciled during slot construction.
An endpoint without a stable identity retains an unavailable provider, so durable objects
cannot accidentally cross tokens or applets.

The validated Yubico physical serial also associates the HID endpoint with the
shared PC/SC `DeviceContext`, even when the FIDO CCID applet is unavailable or
its slot is removed by transport deduplication. PKCS #11 operations through
those HID and CCID views cannot overlap. HID-to-HID access remains shareable;
pkcs11rs does not request `CTAPHID_LOCK` or an operating-system-exclusive HID
open, and cannot serialize unrelated browser or process access. PC/SC uses an
exclusive retained connection, so another PC/SC or direct USB CCID owner can
prevent discovery or reconnection.

CTAPHID report exchange is also serialized inside each FIDO slot. A response
on an invalid channel causes one fresh channel allocation and retry because
the authenticator rejected the original request. I/O failures and timeouts are
not retried, since a mutating or signing operation may have executed before
the connection failed. HID has no SCP03 or SCP11 layer; configured CCID secure
channels apply only to the smart-card endpoint.

## YubiHSM transports and caches

Each YubiHSM slot owns one secure-session role at a time: retained public
discovery or ordinary PKCS #11 user login. Public and private enumeration
enrich one native object cache rather than maintaining competing views.
Object-type, ID, and sequence identify a native cache entry; sequence changes
discard stale derived properties. PKCS #11 projections are indexed by unique ID
in an ordered map: a handle lookup clones only its selected object, while
inventory enumeration preserves deterministic unique-ID ordering. Metadata
updates reuse that index for primary/public aspect selection; hidden objects
retain their reconstruction path.

Native creation and metadata writes refresh the inventory at their existing
publication boundaries. Handle resolution against that reconciled inventory
does not issue another `LIST OBJECTS`. Refresh failures still block object
access, and failed publication still rolls back the created native object.
Ordinary searches retain their live discovery behavior.

The merged YubiHSM mechanism table is borrowed from a per-slot cache. Slot
initialization replaces the device algorithm inventory and invalidates the
table; backends with changing capabilities retain dynamic table construction.
Per-key permissions and authentication are evaluated separately from this cache.

`C_GetObjectSize` retains its attribute-storage size definition and sensitivity
rules. Resident byte values contribute their length without copying the
payload; derived encodings and lazy values use their existing readers.
`C_GenerateRandom` validates the session and output buffer before treating a
zero-length output as a no-op, without reopening a backend read session.
`C_GetSessionInfo` retains its authenticated backend liveness check so session
expiry and secure-channel errors keep their existing reporting behavior.

USB and HTTP are connector implementations behind the same backend boundary.
Experimental I2C device access belongs to the Linux connector daemon; the PKCS #11 module
uses its existing HTTP discovery and command paths for these devices. The
connector owns the blocking I2C implementation in `src/i2c/`, including
whole-bus exchange locking and the required READY handshake. Qualification tools
use the same HTTP command path. See
[the exchange contract](i2c-stability.md#exchange-contract).

Each configured HTTP service URL is discovered through `/v1/devices`; every
returned serial becomes its own slot and routes commands through that serial's
endpoint. All slots from one configured service entry share its HTTP agent and
connection pool, while duplicate configuration entries remain independent.
Endpoint transport recovery advances a shared connection epoch; individual
device disappearance or version changes advance device state separately. The
YubiHSM slot observes the combined epoch and clears device-bound object,
metadata, attestation, inferred authentication-algorithm, public-discovery,
and device-public-key state. The device-key projection is rebuilt from a fresh
device read after reconnection; repeated enumeration within one epoch reuses it.

A future applet cache-coherence extension should return a persistent,
monotonic provisioning epoch in every successful `SELECT` response. Each
applet would advance its own epoch when a persistent change affects its exposed
token view, including object creation, import, deletion, certificate or
metadata replacement, policy changes, and reset. Authentication attempts and
session-only state would leave it unchanged. Since applet selection occurs when
a backend first uses or switches to the applet, comparing this value with the
cached epoch would detect provisioning performed by another process without an
inventory probe. Virtual applets can implement the contract
directly; physical applets require corresponding firmware support.

YubiHSM slots find native HSM Auth and ordinary source credentials through a
weak index of PKCS #11 slots. Selected bindings hold a provider session and
object handle. Credential selectors identify the target YubiHSM authentication-key
ID, source credential and token, and password separately; public-discovery runtime state is held by the target
YubiHSM slot, not globally.

The focused `yubihsm-auth-client` crate uses the shared HSM Auth APDU definitions
and owns the transport-independent TLV exchange that produces YubiHSM session keys. PKCS11RS supplies its shared
CCID connector as the transport; external qualification tools can supply PC/SC
without copying the credential protocol. Applet discovery, reader selection,
PKCS #11 error mapping, and target-session policy remain in their respective
callers.

Symmetric authentication obtains the host challenge from the selected applet.
Its calculation request contains the challenge context and credential password;
the asymmetric receipt field is omitted. The host verifies the HSM card
cryptogram with the returned session MAC key before accepting the secure
session. See [YubiHSM authentication](yubihsm-auth.md).

An asymmetric credential's public point may be persisted as an ordinary public
object on each matching YubiHSM, with the Authentication Key ID in `CKA_ID`.
An RFC 7512 URI passed to `C_LoginUser` compares those public projections with
public P-256 credentials from already-authorized ordinary source slots and
native HSM Auth slots
when `pkcs11rs-authkey` is omitted. The comparison uses the slot context's merged public token-object view,
including generic persisted objects and backend-native objects. The first match
in the backend-provided protection order is selected. Native HSM Auth is searched first, followed by token-native
derivation, platform hardware, other hardware-held credentials, and software. No
match returns `CKR_USER_TYPE_INVALID`. The target PIN is consumed only by native
HSM Auth or direct authentication and is never submitted to an ordinary source.
Authentication is attempted only for the selected match and never falls through
to another credential. Public matching
requires successful target public discovery; a URI with
`pkcs11rs-authkey=AAAA` can instead name the target ID and select private or
symmetric source objects directly.

## Companion multi-device connector

The `pkcs11rs-connector` executable is a separate Cargo package rather than a
server embedded in the PKCS #11 provider. It owns the Tokio and Axum runtime,
the server-side Rustls configuration, an nusb hot-plug registry, and one
asynchronous command gate per attached YubiHSM. Different physical serials can
execute concurrently; a single device processes one complete request at a
time.

The provider and daemon share `pkcs11rs-local-hardware`. Its default blocking
frontend uses nusb's blocking waits and introduces no Tokio runtime into a
process that loads the PKCS #11 library. The daemon enables the optional
`async-tokio` frontend. Both frontends share device construction, connection
state, endpoints, complete-write checks, dynamic zero-length-packet decisions,
and response copying; only waiting for USB completion differs. Portable builds
and the iOS XCFramework omit the native local-hardware crate. The iOS build has
a native CryptoTokenKit CCID provider, while remote HTTP(S) connector slots
remain available to the provider.

The daemon is currently a private-network component, not a public security
boundary. It implements TLS and optional mTLS, bounded TCP connections and TLS
handshakes, bounded request bodies and global in-flight admission, firmware-aware
frame validation, serial routing, per-device serialization, and hot-plug discovery.
It preserves its listener and claimed USB handles across system suspend and
recovers after an uncertain USB failure. A failed command is never replayed;
its handle is discarded and a later request reopens the same transient USB
device, verifies its serial, and claims it inside the per-device gate before
submitting a new command. The
daemon deliberately has no complete-handler deadline that could race an active
USB command. Device-aware client authorization and per-client fairness remain
future work. See the
[connector deployment boundary and Internet-readiness checklist](connector.md#deployment-boundary)
for the authoritative status.

## Failure boundaries

Applet selection establishes slot identity. A later applet initialization or
object-discovery error does not delete that slot; token operations report the
stored or refreshed failure. Malformed individual device objects are skipped
where a backend can safely preserve the rest of the inventory.

Hardware-independent tests exercise protocol codecs, official vectors,
malformed responses, cache invalidation, reconnect behavior, login variants,
and the synthetic ABI. Ignored hardware tests remain the boundary for exact
reader, device, firmware, touch, and persistent-mutation validation.
