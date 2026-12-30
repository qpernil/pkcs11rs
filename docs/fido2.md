# FIDO2 support

The slot uses the [selective composition layer](architecture.md#shared-software-session-objects-and-mechanism-discovery).
Its mechanism list contains the FIDO operations, their directly associated
public behavior, public projection, and the common standalone keyless digests.
It does not inherit unrelated software key generation, keyed signing, or
symmetric cryptography.

`C_GenerateRandom` uses the host operating system's cryptographic random
source for both HID and CCID FIDO sessions. It does not require login or issue
`GET CHALLENGE` to the authenticator; the FIDO applet does not provide that
generic ISO 7816 operation.

## Verified transport boundaries

FIDO CTAP defines both USB HID and smart-card bindings. USB HID uses Usage
Page `0xF1D0`, Usage `0x01`, 64-byte reports, and a channel allocated with
`CTAPHID_INIT`. CTAP CBOR requests are carried by `CTAPHID_CBOR`; keepalive and
error frames are consumed by the transport before the `status byte || CBOR`
response reaches the common CTAP client.

The smart-card binding uses application identifier
`A0 00 00 06 47 2F 00 01`. Selection uses `00 A4 04 00`; a selected FIDO
application normally returns `U2F_V2`. CTAP CBOR messages use
`80 10 80 00`, with the CTAP command byte followed by its CBOR parameters.
The CTAP status byte and optional CBOR response are returned with ISO 7816
status `90 00`. ISO status `91 00` is a keepalive indication and is followed
by `80 11 00 00` GET RESPONSE. The transport waits 100 ms between keepalive
polls, matching Yubico's maintained `SmartCardCtapDevice` behavior and leaving
time for user-presence interaction.

With SCP03 or SCP11 enabled, `91 00` continuation responses undergo the
same response-MAC verification and negotiated decryption as final `90 00`
responses. Only the CTAP processing (`01`) and user-presence-needed (`02`)
notifications trigger polling. An unauthenticated or malformed notification
cannot bypass secure-channel validation.

YubiKey firmware 5.8 exposes the smart-card binding over USB CCID. Read-only
probes of physical firmware 5.8.0 verified FIDO SELECT, U2F VERSION and CTAP2
GetInfo through the shared AID; firmware 5.7.4 rejected that AID over USB CCID.
Both keys accepted U2F VERSION and CTAP2 GetInfo over HID. NFC uses the
smart-card binding. pkcs11rs implements the HID and smart-card CTAP2 transports
directly; it does not add a platform WebAuthn transport.

The shared `virtual-yubikey-core` also implements U2F REGISTER, AUTHENTICATE and
VERSION. U2F uses HID `CTAPHID_MSG` or direct APDUs under the same FIDO AID;
it has no separate CCID application. Its authenticated wrapped handles require
no per-credential store and cannot be enumerated. An explicit CTAP2 allow list
can use a U2F handle when the RP ID hash matches its AppID hash. The PKCS #11
backend continues to expose its documented CTAP2 operations; this does not add
a general CTAP1 API or automatic discovery of U2F credentials. Virtual USB
U2F and FIDO2 enablement is independently controlled by persistent Management
configuration over CCID or HID. Disabling either protocol preserves credentials;
the virtual device has no NFC transport.

Primary references:

- [FIDO Alliance CTAP 2.2 proposed standard](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html)
- [FIDO Alliance CTAP 2.1 standard](https://fidoalliance.org/specs/fido-v2.1-rd-20210309/fido-client-to-authenticator-protocol-v2.1-rd-20210309.html)
- [Yubico `SmartCardCtapDevice` source](https://developers.yubico.com/yubikey-manager/API_Documentation/_modules/yubikit/core/fido.html)
- [Yubico hardware interfaces](https://developers.yubico.com/Developer_Program/Guides/YubiKey_Hardware.html)
- [YubiKey FIDO over CCID](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html#fido-over-ccid)
- [Yubico `Fido2Session` transport documentation](https://docs.yubico.com/yesdk/yubikey-api/Yubico.YubiKey.Fido2.Fido2Session.html)

## Slot discovery and compatibility probe

Native FIDO HID discovery is automatic. To reduce the independent PC/SC probe
to the FIDO smart-card application and enable diagnostics:

```sh
export PKCS11RS_CCID_APPLICATIONS=fido2
export PKCS11RS_LOG=trace
pkcs11-tool --module ./target/debug/libpkcs11rs.dylib --list-slots
pkcs11-tool --module ./target/debug/libpkcs11rs.dylib --show-info
```

Set `PKCS11RS_HARDWARE_DISCOVERY=0` to disable native FIDO HID discovery and
the FIDO probe over native CCID, along with all other
automatic local hardware discovery.

On macOS, HIDAPI attaches its enumeration manager to the caller's run loop
only for the duration of discovery. This permits discovery from short-lived
threads without retaining a stale CFRunLoop. The scoped lifetime fix is kept
in the [patched HIDAPI dependency](../vendor/README.md).

A FIDO2 slot is created when the FIDO AID can be selected. As with the other
CCID applets, the slot remains registered if subsequent initialization or
`authenticatorGetInfo` discovery fails. In that state `C_GetSlotInfo` still
reports the reader, YubiKey identity, firmware, and the FIDO2 application
label; `C_GetTokenInfo` reports the stored discovery failure.

For USB HID, a slot is created after the HID interface can be opened, a
CTAPHID channel can be allocated, and the CBOR capability is advertised. The
endpoint can reopen the same HID path and allocate a new channel after device
reinsertion. Each fresh `C_GetSlotList` enumeration refreshes the presence of
registered HID and CCID FIDO slots. Calls within the module-wide
[configurable refresh window (500 ms by default)](architecture.md#discovery-lifecycle-and-stable-slots)
skip reconciliation. Native HID device inventory remains initial-only, so a new HID
authenticator requires module reinitialization. CCID reader inventory is
enumerated on each fresh listing. A newly identified physical serial can append a
FIDO smart-card slot without reinitialization; a new reader name for a known
serial merely rebinds its established applet topology and does not create
another slot.

Yubico's read-only configuration command supplies the physical serial used to
correlate a YubiKey exposed through both USB interfaces. When both endpoints
have the same validated physical serial, one stable FIDO slot prefers native
HID when its CCID route has no configured secure-channel protocol. The slot
retains CCID as a fallback, so moving the YubiKey from USB to a desktop NFC
reader does not change its slot ID even though FIDO is then available only
through the smart-card binding. A CCID FIDO route with an explicitly configured
protocol instead takes precedence because HID cannot provide SCP03 or SCP11.

Without that requirement, HID has three practical advantages: it is the
native USB FIDO transport supported by far more authenticators, it has broader
hardware validation in pkcs11rs, and it does not depend on PC/SC access to the
smart-card reader. An exclusive PC/SC owner, such as a GnuPG `scdaemon`
configuration that claims the reader exclusively, can make every CCID applet
on that reader unavailable even when it is interested in the OpenPGP applet
rather than FIDO. The separate native HID interface may remain available.

If a stable physical identity is unavailable, both endpoints remain visible
rather than risking an incorrect merge. Applet-specific serials are not used
as physical-device identities.

The same validated physical serial establishes an internal cross-interface
operation gate for every pkcs11rs CCID applet on that YubiKey, not only a FIDO
CCID slot. This matters on devices whose FIDO applet is HID-only. HID and CCID
operations issued through this module do not overlap. HID itself remains
shared: pkcs11rs does not request `CTAPHID_LOCK` or an exclusive HID open, so
HID-to-HID access by browsers or other processes is unaffected and remains the
authenticator's responsibility. Desktop PC/SC uses a retained
`SCARD_SHARE_EXCLUSIVE` connection, so other PC/SC applications cannot access
that card between pkcs11rs calls. The per-operation gate serializes this
module's commands; it does not release the native connection. Native HID
discovery is independent of that reader ownership; see
[PC/SC ownership and external daemons](ccid.md#pcsc-ownership-and-external-daemons)
and [operation granularity](ccid.md#applet-state-and-operation-granularity).

When GetInfo succeeds, the primary CTAP version is included in the slot
description and token label. Debug level 2 prints the reported versions,
extensions, AAGUID, options, maximum message size, PIN/UV protocols, and
transports. A discovered FIDO2 slot advertises the vendor
`CKM_PKCS11RS_FIDO_ASSERTION` signing mechanism. A device advertising the
experimental `previewSign` extension additionally exposes the explicit vendor
registration, derivation, and signing mechanisms described in
[previewSign mapping](preview-sign.md). PreviewSign registrations can also be
imported with `C_CreateObject` from a cooperating RP's saved browser result;
see [browser/server import](preview-sign.md#browser-server-registration-import).

The default embedded virtual YubiKey advertises `credProtect`, `previewSign`
and `minPinLength` over CCID. Its `authnrCfg` and `setMinPINLength` options
are enabled, the minimum PIN length starts at four, and the default profile
omits the enterprise attestation option (`ep`).

The ignored compatibility test is another local probe:

```sh
cargo test fido2_hid_read_only_get_info -- --ignored --nocapture
```

If multiple compatible keys are attached, select one by serial number or full
slot name with `PKCS11RS_FIDO2_TEST_SOURCE`.

## Resident-credential enumeration

`C_Login(CKU_USER)` accepts the configured FIDO2 PIN. This phase supports
PIN/UV protocols 1 and 2. The client selects the first implementation it
supports from the authenticator's `pinUvAuthProtocols` list, which GetInfo
orders by decreasing authenticator preference. Protocol 1 derives one
SHA-256 key from the ECDH x-coordinate, uses AES-256-CBC with an all-zero IV,
and truncates HMAC-SHA-256 authentication parameters to 16 bytes. Protocol 2
uses separate HKDF-derived HMAC and AES keys, a fresh transmitted IV, and
32-byte authentication parameters.

On authenticators reporting `pinUvAuthToken`, the selected protocol obtains a
permission-scoped token and requests the
persistent-credential-management-read-only (`pcmr`) permission when the
authenticator reports `perCredMgmtRO`; otherwise it requests the standard
credential-management permission but sends only enumeration subcommands.
Older CTAP 2.0 and `FIDO_2_1_PRE` authenticators without `pinUvAuthToken` use
the superseded `getPINToken` ClientPIN subcommand and
`credentialMgmtPreview`. That token is not permission-scoped, but production
code still uses it only for read-only enumeration. The PIN and auth token are
never exposed through PKCS #11. The auth token is zeroized after the one
login-time enumeration, and cached credential metadata is cleared at logout.

PKCS #11's `CKU_USER` is an authorization role here, not a named FIDO account.
The ClientPIN is authenticator-wide, so successful PIN/UV token acquisition is
the FIDO verification operation underlying `C_Login`. An empty `C_LoginUser`
username follows the same PIN/UV authorization path as `C_Login`. FIDO2 over
CCID also accepts a provider-key URI to establish SCP before that verification;
the PIN remains the target ClientPIN. Authorize the source separately. HID
login accepts only an empty username. See
[CCID login-selected channels](ccid.md#login-selected-secure-channels).
When a merged FIDO slot prefers HID, configure the SCP protocol to select its
CCID route before using provider credentials.
When a prompt provider is configured, the token reports
`CKF_PROTECTED_AUTHENTICATION_PATH`; a null PIN and zero length prompts for the
authenticator-wide ClientPIN.
The `user.id`, `user.name`, and `displayName` values returned with discoverable
credentials are relying-party-scoped credential metadata, not authenticator
login identities. Likewise, CTAP provides no Security Officer identity, so
`C_Login(CKU_SO)` is unsupported.

The token reports a stable 4-through-63-byte PIN envelope. Four is the CTAP
baseline minimum for an existing PIN, while 63 bytes is the protocol maximum.
An authenticator's current `minPINLength` is a policy for setting a new PIN and
may be higher than an existing PIN, so it does not raise the token-wide
minimum or reject that existing PIN during `C_Login`.

This mapping follows the distinction between
[PKCS #11 `C_Login` and `C_LoginUser`](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html)
and FIDO's
[authenticator-wide ClientPIN verification](https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html).

The resident-credential discovery and PIN-management paths issue:

- `authenticatorGetInfo`;
- `authenticatorClientPIN/getKeyAgreement`;
- `authenticatorClientPIN/setPIN` and `changePIN`;
- `authenticatorClientPIN/getPINToken` on the legacy CTAP 2.0 path;
- `authenticatorClientPIN/getPinUvAuthTokenUsingPinWithPermissions`;
- `authenticatorCredentialManagement` or
  `authenticatorCredentialManagementPreview`, using only `enumerateRPsBegin` and
  `enumerateRPsGetNextRP`;
- the same read-only credential-management command, using only
  `enumerateCredentialsBegin` and
  `enumerateCredentialsGetNextCredential`;
- `authenticatorGetAssertion` only after an application explicitly initializes
  `CKM_PKCS11RS_FIDO_ASSERTION`, performs context-specific PIN login, and calls
  `C_Sign`.

They never send make-credential through the ordinary credential objects, nor
update-user-information, delete-credential, authenticator-configuration, or
reset. Discoverable credentials and their metadata remain immutable. The
separate, application-selected previewSign vendor mechanisms do send
MakeCredential and GetAssertion; those operations cannot be reached through
ordinary credential enumeration or assertion objects.

Each sufficiently complete response becomes a private, token-resident,
immutable `CKO_DATA` object:

| Attribute | Value |
| --- | --- |
| `CKA_ID` | credential ID |
| `CKA_OBJECT_ID` | 32-byte RP ID hash |
| `CKA_LABEL` | RP and user names when available, or a credential-ID fallback |
| `CKA_APPLICATION` | `FIDO2 discoverable credential` |
| `CKA_VALUE` | authenticator credential-management response CBOR |
| `CKA_PRIVATE` | true |
| `CKA_MODIFIABLE`, `CKA_COPYABLE`, `CKA_DESTROYABLE` | false |

`CKA_VALUE` is the credential response body returned by
`enumerateCredentialsBegin` or `enumerateCredentialsGetNextCredential`,
without the leading CTAP success status byte. The bytes are retained exactly
as returned by the authenticator, including unknown fields. CTAP currently
defines these response fields:

| Key | Type | Meaning |
| --- | --- | --- |
| `0x06` | map | user entity |
| `0x07` | map | credential descriptor |
| `0x08` | map | COSE public key |
| `0x09` | unsigned integer | total credential count; begin response only |
| `0x0a` | unsigned integer | credential-protection policy |
| `0x0b` | bytes | large-blob key |
| `0x0c` | boolean | third-party-payment credential |

The object is private because credential enumeration requires FIDO PIN/UV
authorization. After login, an application may read all returned response
fields, including `largeBlobKey`, through `CKA_VALUE`.

When the COSE public key has a lossless PKCS #11 representation, the backend
also creates linked immutable `CKO_PUBLIC_KEY` and `CKO_PRIVATE_KEY` objects.
The data and key objects share the credential ID in `CKA_ID`. EC2 P-256,
P-384, and P-521, OKP Ed25519, and RSA public keys are projected. Other COSE
key types leave the data object available without creating misleading key
objects.

The projected public key exposes its standard EC or RSA parameters and
`CKA_PUBLIC_KEY_INFO`. It does not cause ordinary EC or RSA mechanisms to be
advertised because the authenticator cannot perform their corresponding
private-key operations. The private object exposes no private key value. When
credential management returns the RP ID, the private object has `CKA_SIGN=true`,
`CKA_ALWAYS_AUTHENTICATE=true`, and supports only
`CKM_PKCS11RS_FIDO_ASSERTION`. If only an RP ID hash is available, the private
projection remains non-operational because GetAssertion cannot be addressed
safely.

### GetAssertion signing

`CKM_PKCS11RS_FIDO_ASSERTION` deliberately returns the exact successful CTAP
GetAssertion response CBOR, not only its signature field. The `C_Sign` input
must be the 32-byte `clientDataHash`. After `C_SignInit`, the application must
call `C_Login(CKU_CONTEXT_SPECIFIC)` with the FIDO PIN; this obtains one
RP-bound `ga` permission token. An output-producing `C_Sign` sends an allow-list
containing only that credential and requests user presence. The response
validator requires the expected credential ID, RP ID hash, UP and UV flags, and a
nonempty assertion signature. After context-specific login, a size query
returns the accepted CBOR response limit of 65,535 bytes without contacting the
authenticator, consuming authorization, or binding the operation to that
`clientDataHash`. The limit is independent of the active HID/CCID route.

A buffer smaller than the known credential ID length plus 66 bytes cannot hold
the mandatory response fields. Such capacities return `CKR_BUFFER_TOO_SMALL`
with the upper bound before contacting the authenticator or consuming
authorization. This minimum conservatively counts the credential descriptor,
37-byte authenticator data, a nonempty signature, and CBOR framing; it does not
assume a typical signature length.

A non-null output buffer at least that minimum triggers the assertion even if
its capacity is below the upper bound. On success, the returned length is the
actual CBOR length; callers must use that length rather than the allocated
capacity. If the result does not fit, `C_Sign` returns `CKR_BUFFER_TOO_SMALL`,
reports the actual required length,
and leaves the caller's buffer untouched. The completed response is discarded
and its authorization has been consumed. The pending operation requires a fresh
`C_Login(CKU_CONTEXT_SPECIFIC, PIN)` before another attempt, which can require
another touch and produce a different response length. Allocating the reported
upper bound avoids this case. Unlike ordinary PKCS #11 short-buffer retries,
this vendor mechanism does not preserve authorization after an executed
assertion. No completed assertion is cached.

Successful return or any device/protocol failure destroys the operation and
its authorization. Calling `C_Sign` without fresh authorization also terminates
the operation; start again with `C_SignInit` in that case. Multipart signing is
unsupported, and neither the PIN nor the PIN/UV token is retained for another
assertion.

The returned CBOR contains the authenticator data, ordinary WebAuthn signature,
credential descriptor, and any firmware-defined fields. An application can
verify the ordinary assertion using the linked public-key object. This is a
vendor mechanism because a CTAP assertion is a structured, RP-bound protocol
result rather than a bare PKCS #11 signature.

Authenticator support for the experimental `previewSign` extension does not
show that an arbitrary enumerated credential carries saved registration
metadata. previewSign registrations created through the vendor
`C_GenerateKeyPair` mechanism are therefore augmented in memory rather than
inferred from credential-management output. The separate [previewSign
mapping](preview-sign.md) defines the explicit registration, import,
derivation, and signing lifecycle.

An object is not created unless the RP ID hash, user ID, credential ID, and
encoded public key are all available. Object handles are reconciled from the
RP hash plus credential ID and object kind, so repeated logins retain handles
for unchanged credentials.

The ignored enumeration test is read-only but requires the FIDO2 PIN:

```sh
PKCS11RS_FIDO2_TEST_PIN='your PIN' \
  cargo test fido2_read_only_resident_credential_enumeration \
  -- --ignored --nocapture
```

## Synthetic discoverable-credential hardware fixture

The ordinary resident-credential objects never send
`authenticatorMakeCredential`. A test-only hook, compiled only into Rust test
builds, can create one persistent discoverable credential so the read-only
PKCS #11 mapping can be exercised against a nonempty authenticator. The
explicit previewSign key-pair mechanism has its own production
MakeCredential operation and is unrelated to this fixture.

The fixture uses deliberately synthetic values:

| Field | Value |
| --- | --- |
| RP ID | `pkcs11rs.invalid` |
| RP name | `pkcs11rs synthetic relying party` |
| User ID | `pkcs11rs-fido2-hardware-user-v1` |
| User name | `pkcs11rs-test` |
| Display name | `pkcs11rs synthetic user` |
| Algorithm | ES256 (`-7`) |
| Discoverable | `rk=true` |

The test obtains a PIN/UV token using the authenticator's preferred supported
protocol with only the RP-bound `mc` permission, authenticates a fixed
synthetic client-data hash, sends
`authenticatorMakeCredential`, and validates the returned attested credential
ID. It then calls the exported `C_Login(CKU_USER)` path and requires the same
credential ID and display name to appear as a read-only PKCS #11 object.

```sh
PKCS11RS_FIDO2_TEST_PIN='your PIN' \
  cargo test creates_and_rediscovers_synthetic_fido2_credential \
  -- --ignored --nocapture
```

This test requires user presence, permanently writes a credential, and does
not delete it. The PIN variable itself is the execution gate. Repeated runs use
the same RP and user identifiers so authenticators that replace an existing
discoverable credential for that account need not consume another logical
account entry. The test has passed on the pre-release hardware described below,
and the standalone read-only enumeration test subsequently found the resulting
object.

## HID and CCID concurrency diagnostic

YubiKeys can expose HID FIDO and CCID through separate USB interfaces, but that
does not imply that applications inside one physical key can execute
concurrently. An ignored diagnostic deliberately bypasses the normal FIDO
transport deduplication and overlaps raw operations on endpoints whose
Yubico-reported serial numbers match:

```sh
cargo test diagnoses_yubikey_hid_ccid_cross_interface_concurrency \
  -- --ignored --nocapture
```

The diagnostic performs 50 synchronized, read-only rounds of HID
`authenticatorGetInfo` against each CCID application that can be selected:
Management, PIV, and FIDO. After each phase it opens both interfaces again and
requires sequential health checks to succeed. It never submits a PIN and does
not create, modify, or delete any device object. If several dual-interface
keys are attached, select one by serial or endpoint name with
`PKCS11RS_FIDO2_TEST_SOURCE`.

Concurrent-operation failures are reported rather than treated as a failed
test when both interfaces recover afterward. This distinguishes unsupported
overlap from lasting transport damage. The output records the firmware
reported by the selected key, host platform, per-interface success counts,
timing, and grouped errors.

One run against an attached pre-release YubiKey on macOS produced:

| Concurrent operations | HID successes | CCID successes |
| --- | ---: | ---: |
| HID GetInfo / CCID Management | 50/50 | 0/50 |
| HID GetInfo / CCID PIV | 50/50 | 0/50 |
| HID GetInfo / CCID FIDO | 4/50 | 46/50 |

The CCID side returned device errors in the first two phases. Concurrent access
to FIDO through both transports produced device errors, device-removal
indications, and a PC/SC `NotTransacted` result. Every sequential post-overlap
health check succeeded. This is evidence for serializing pkcs11rs operations
across HID and CCID slots belonging to the same validated physical YubiKey; it
is not a compatibility claim for other firmware, operating systems, or
readers.

A second run against an older production YubiKey on the same host produced:

| Concurrent operations | HID successes | CCID successes |
| --- | ---: | ---: |
| HID GetInfo / CCID Management | 50/50 | 50/50 |
| HID GetInfo / CCID PIV | 50/50 | 50/50 |
| HID GetInfo / CCID FIDO | unsupported | unsupported |

Both supported phases and every sequential health check succeeded. The
contrast demonstrates that cross-interface behavior varies between YubiKey
generations. It does not establish that arbitrary stateful operations can
safely overlap on the older key; the production boundary therefore remains
conservative unless broader testing and a documented device guarantee justify
a narrower policy.

The production boundary is therefore:

- a Yubico-reported serial must match exactly after leading-zero
  normalization before endpoints share a physical-device context;
- CCID operations take the exclusive side of that context's cross-interface
  gate, while HID operations take its shared side;
- consequently HID and CCID cannot overlap inside pkcs11rs, while HID and HID
  may overlap;
- devices without a validated matching serial remain independent rather than
  being guessed together.

The ignored diagnostic intentionally bypasses this gate so it remains useful
for qualifying future devices and firmware.

The complementary hardware test applies the production gate and requires all
50 HID and CCID operations in every supported read-only phase to succeed:

```sh
cargo test serializes_yubikey_hid_ccid_cross_interface_operations \
  -- --ignored --nocapture
```

An end-to-end variant exercises the same boundary through exported PKCS #11
entry points. It performs exactly one `C_Login` PIN verification on the
automatically correlated HID FIDO slot while another thread repeatedly opens
and closes sessions on the paired PIV slot, causing real PC/SC applet
selection. It does not change the PIN or persistent objects:

```sh
PKCS11RS_FIDO2_TEST_PIN=123456 \
  cargo test pkcs11_dispatch_serializes_fido_hid_login_against_piv_ccid \
  -- --ignored --nocapture
```

Replace the example PIN with the attached authenticator's current PIN. A wrong
PIN is submitted only once.

## PIN management through PKCS #11

An application can provision the first FIDO2 PIN through `C_SetPIN` in an R/W
public session:

```c
C_SetPIN(session, NULL_PTR, 0, new_pin, new_pin_len);
```

The empty old PIN represents the authenticator's uninitialized PIN state.
Either `NULL_PTR, 0` or a non-null pointer to an empty string with length zero
is accepted, covering GUI clients that always supply a string buffer. A
nonempty old PIN on an uninitialized authenticator returns
`CKR_PIN_INCORRECT`.

Once GetInfo reports `clientPin=true`, the standard PKCS #11 change operation
maps to CTAP `changePIN`:

```c
C_SetPIN(session, old_pin, old_pin_len, new_pin, new_pin_len);
```

An empty old PIN in that state returns `CKR_PIN_INCORRECT`. The CTAP wrong-PIN
and blocked-PIN statuses map to the corresponding PKCS #11 PIN errors. This
mapping never invokes CTAP reset. `C_InitPIN` remains unsupported for FIDO2
because PKCS #11 requires it to run in an authenticated SO session, while CTAP
has no Security Officer identity.

New PINs are validated as UTF-8, normalized to Unicode NFC, checked against the
authenticator's reported `minPINLength`, and limited to CTAP's 63-byte maximum.
FIDO2 PIN login and the current PIN supplied for a change apply the same NFC
normalization before hashing. The current PIN is not checked against the
present `minPINLength`, because CTAP permits policy changes that leave an
existing PIN shorter than a newly raised minimum.

The ignored hardware test provisions through the exported `C_SetPIN` entry
point, verifies `CKF_USER_PIN_INITIALIZED`, then authenticates through
`C_Login(CKU_USER)` with the new PIN and logs out. The presence of the new-PIN
variable is the mutation gate:

```sh
PKCS11RS_FIDO2_NEW_PIN='new test PIN' \
  cargo test provisions_initial_fido2_pin -- --ignored --nocapture
```

The test adds a stricter printable-ASCII input restriction for predictable
shell invocation. If multiple compatible keys are attached, set
`PKCS11RS_FIDO2_TEST_SOURCE` as described above.

Provisioning changes persistent authenticator configuration. Run this test only
against the intended test key and store the selected PIN securely. The PIN is
read from the environment, is not printed, and is held in zeroizing memory by
the test process.

The separate ignored change test calls `C_SetPIN` with the current and new PIN,
then verifies the new PIN through `C_Login(CKU_USER)`:

```sh
PKCS11RS_FIDO2_TEST_PIN='current test PIN' \
PKCS11RS_FIDO2_NEW_PIN='new test PIN' \
  cargo test changes_existing_fido2_pin -- --ignored --nocapture
```

This test permanently changes the selected authenticator's PIN and does not
restore it. The change test runs only when both PIN variables are present. Both
mutation tests require printable ASCII PINs for predictable shell invocation;
production callers may use any valid UTF-8 PIN accepted by the CTAP
normalization rules.

## CBOR implementation

Protocol encoding and strict definite-length response parsing use
[`minicbor`](https://docs.rs/minicbor/latest/minicbor/), a maintained native
Rust implementation with an allocation feature and no Serde data-model
translation. This keeps integer CTAP map keys, raw embedded COSE keys, duplicate
field checks, and response bounds explicit.

## Hardware validation and remaining questions

The implementation has been exercised over NFC, native USB HID, and
pre-release USB CCID hardware. The hardware coverage includes CTAPHID channel
allocation and reconnect, `authenticatorGetInfo`, PIN/UV protocols 1 and 2,
PIN initialization and change through `C_SetPIN`, `C_Login`, resident
credential creation through the gated fixture, read-only enumeration, and a
one-shot GetAssertion. A dual-interface YubiKey has also verified that the
validated physical serial collapses a CCID view without a configured
secure-channel protocol and its HID view to one slot. Additional
robustness validation remains useful for:

- USB CCID selection and the `U2F_V2` selection response on each pre-release,
  FIPS, and Security Key model of interest;
- HID report behavior on Linux and Windows, and more removal/reinsertion
  sequences;
- PC/SC behavior and APDU response sizes on macOS, Linux, and Windows;
- keepalive timing, cancellation, removal, reinsertion, multiple applets on one
  reader, and multiple simultaneous YubiKeys;
- additional GetInfo option combinations for `credMgmt`,
  `credentialMgmtPreview`, `pinUvAuthToken`, `perCredMgmtRO`, and mixed or
  unknown PIN/UV protocol preference lists;
- PIN retry, temporary block, permanent block, and no-PIN status mapping;
- credential responses with long or truncated RP/user fields, multiple RPs,
  empty stores, and firmware-added fields;
- persistent PIN/UV auth-token lifetime and invalidation. This implementation
  intentionally does not retain a PPUAT across PKCS #11 logins;
- `encCredStoreState` behavior on pre-release firmware and whether it should
  later be used only as a cache-invalidation hint;
- physical interaction with configured or dynamic SCP03/SCP11 channels.
  Dynamic SCP03 login, ClientPIN verification, and read-only enumeration are
  covered by the embedded virtual card. Yubico documents FIDO2 SCP over USB
  CCID for pre-release firmware; physical qualification remains outstanding.

Yubico SDK 1.17 added the WebAuthn `previewSign` extension and explicitly warns
that the associated ARKG preview code is experimental, not production
cryptographic guidance. pkcs11rs has an isolated request encoder,
structural registration parser, canonical
[previewSign persistence model](preview-sign.md), protocol vectors, and an
ignored capability-gated registration test. It also exposes an experimental
vendor PKCS #11 flow and a configurable embedded virtual YubiKey whose opt-in FIDO2
applet uses the same discovery and slot path as an external reader.
Registration and derived metadata use the
[content-addressed CBOR storage boundary](storage.md).
Applications can export and strictly re-import both wrappers with
`C_CreateObject`. Setting `PKCS11RS_TOKEN_STORAGE` installs an applet- and
serial-scoped local provider on validated YubiKey slots.
Backed token objects are restored automatically after module finalization.
The two-key previewSign lifecycle passes on a physical YubiKey 5C NFC with
firmware 5.8.0 through the serial-selected production HID slot, using both
Rust and external dynamic-library tests. Hardware qualification of durable
storage and serial binding across reconnects remains deferred; see
[qualification scope](preview-sign.md#hardware-status).

See Yubico's [SDK release notes](https://docs.yubico.com/yesdk/users-manual/getting-started/whats-new.html)
and [credential-management documentation](https://docs.yubico.com/yesdk/users-manual/application-fido2/fido2-cred-mgmt.html)
for the firmware-specific features that motivate these deferred tests.
