# Initialization configuration

Hostnames and device/account identifiers below are illustrative; replace them with your own configured values.

pkcs11rs accepts a versioned JSON configuration through
`CK_C_INITIALIZE_ARGS.pReserved`. The pointer is the direct JSON string
described below and uses the same PKCS #11 C ABI on iOS, macOS, Linux, and
Windows.

In the direct form, the value must be a NUL-terminated UTF-8 string whose
terminator occurs within the first 64 KiB. pkcs11rs reads the string only during
the call and does not retain the pointer. A nonempty value whose first
non-whitespace character is `{` is treated as pkcs11rs JSON: the object must
contain `"version": 1`, and invalid JSON, unknown fields, or an unsupported
version makes `C_Initialize` return `CKR_ARGUMENTS_BAD`. Invalid UTF-8 or a
missing terminator also returns `CKR_ARGUMENTS_BAD`.

Non-null `pReserved` addresses 1–255 return `CKR_ARGUMENTS_BAD` without being
dereferenced. This catches small integer sentinels such as `(void *)1`; it does
not validate arbitrary addresses. Other non-null pointers must refer to readable
string storage for the duration of the call.

A nonempty value whose first non-whitespace character is not `{` is accepted
as opaque provider initialization data and ignored. This preserves
compatibility with applications such as OpenSSL that place their own text in
`pReserved`; it is not interpreted as partial or permissive pkcs11rs
configuration. JSON-looking input always receives strict validation.

A null `pReserved`, an empty string, or a whitespace-only string means that no
explicit configuration was supplied. Each missing JSON field falls back to its
existing environment variable and then its built-in default. A supplied JSON
value takes precedence over the corresponding environment variable. Empty
arrays are therefore useful for explicitly disabling configured URL or
software-slot lists, while `false` explicitly disables a switch.

## Complete schema

This example shows one valid choice for every configuration group. SCP03 direct
keys and its batch master key are mutually exclusive, and SCP11 accepts either
a public key or CA certificate.

```json
{
  "version": 1,
  "logging": {
    "level": "info"
  },
  "pinentry": "pinentry-mac",
  "hardware": {
    "discovery": true
  },
  "discovery": {
    "refresh_interval_ms": 500
  },
  "slots": {
    "serials": ["HSM_B_SERIAL", "HSM_C_SERIAL", "YUBIKEY_A_SERIAL"]
  },
  "storage": {
    "tokens": "/var/lib/pkcs11rs"
  },
  "software": {
    "slots": [
      {
        "name": "build signing",
        "discovery_pin": "a sufficiently long discovery PIN"
      }
    ]
  },
  "embedded": {
    "yubikeys": [
      {
        "id": "local-test",
        "name": "pkcs11rs embedded virtual YubiKey",
        "serial": 1,
        "persistent": true,
        "applets": ["piv", "fido2"]
      }
    ]
  },
  "platform": {
    "enabled": true
  },
  "yubihsm": {
    "urls": ["https://connector.example:12345"],
    "recreate_sessions": false,
    "public_discovery": "0001password",
    "device_trust_prefix": "/var/lib/pkcs11rs/trusted-yubihsm-",
    "tls": {
      "client_certificate_bundle": "/etc/pkcs11rs/client-chain.cbor",
      "client_private_key": "/etc/pkcs11rs/client-key.der",
      "ca_certificate_bundle": "/etc/pkcs11rs/connector-ca.cbor"
    }
  },
  "ccid": {
    "applications": ["piv", "openpgp", "oath", "hsmauth", "issuer-sd", "fido2"],
    "secure_channel": "scp11b",
    "recreate_sessions": true,
    "aids": {
      "piv": "a000000308000010000100",
      "openpgp": "d27600012401",
      "oath": "a0000005272101",
      "hsmauth": "a000000527210701",
      "issuer_sd": "a000000151000000",
      "fido2": "a0000006472f0001"
    }
  },
  "nfc": {
    "discovery": false
  },
  "scp03": {
    "bmk": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    "key_version": 1,
    "key_id": 0,
    "security_level": 51
  },
  "scp11": {
    "sd_public_key": "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
    "key_version": 1,
    "oce_private_key": "/etc/pkcs11rs/oce-key.der",
    "oce_certificate_bundle": "/etc/pkcs11rs/oce-chain.cbor",
    "oce_intermediate_bundle": "/etc/pkcs11rs/oce-intermediates.cbor",
    "oce_key_version": 0,
    "oce_key_id": 0
  }
}
```

For SCP03 direct keys, replace `bmk` with `enc_key`, `mac_key`, and optionally
`dek_key`. Hexadecimal byte fields are strings without a required `0x` prefix.
For SCP11 CA trust, replace `sd_public_key` with `sd_ca_certificate` containing
the certificate path. `scp11.sd_intermediate_bundle` may supply a canonical
CBOR collection of card CA intermediates; it does not add trusted roots.
The distinct `oce_intermediate_bundle` supplies the host chain uploaded to the card.
Numeric byte fields are JSON integers from 0 through 255. `security_level` must
be a supported SCP03 security-level bit combination. The detailed SCP rules
remain documented in [SCP03 configuration](scp03.md), and SCP11 trust and OCE
rules in [SCP11 configuration](scp11.md).

`ccid.recreate_sessions` defaults to `true` and applies to both configured
credentials and dynamic `C_LoginUser` provider credentials. Set it to `false`
to require fresh login after a channel is lost. Recreation preserves only the
SCP credential binding and channel authorization; it does not retain or replay
the target applet PIN. The public `scp11.oce_intermediate_bundle` supplies
issuers for a dynamically selected OCE leaf certificate. It is independent of
the configured private-key/full-chain pair. See
[CCID login-selected channels](ccid.md#login-selected-secure-channels).

`ccid.client_uri`, or `PKCS11RS_CCID_CLIENT_URI`, selects an already authorized
provider credential for `C_Login` and empty-username `C_LoginUser`. A nonempty
username overrides the configured selector. The PIN remains the target applet
PIN; authorize the source slot separately. This selector takes precedence over
configured SCP key files and a lookup or handshake failure does not fall back
to them. PIN attributes and direct-password derivation are rejected.
SCP11c requires explicit protocol configuration; for example:

```json
{
  "version": 1,
  "ccid": {
    "secure_channel": "scp11c",
    "client_uri": "pkcs11:token=client%20keys;object=OCE;type=private"
  },
  "scp11": {
    "oce_intermediate_bundle": "/etc/pkcs11rs/oce-intermediates.cbor"
  }
}
```

SCP11b has no host credential and rejects `ccid.client_uri`. With no protocol
configured, an AES secret-key selector implies SCP03 and a private-key selector
implies SCP11a. Existing configurations without `client_uri` retain their
configured-credential behavior.

Experimental I2C YubiHSMs use the same `yubihsm.urls` configuration as USB devices hosted
by a connector. Configure the bus, address, and required READY GPIO on the
Linux connector with `--i2c-yubihsm`; see
[connector configuration](connector.md#experimental-i2c-yubihsms).

`hardware.discovery` controls every local hardware discovery mechanism,
including direct YubiHSM USB, native FIDO HID, native PC/SC, and iOS
CryptoTokenKit. It does not affect explicitly configured
`yubihsm.urls`. `yubihsm.recreate_sessions` defaults to `false`; its security
and retry semantics are described in [YubiHSM authentication](yubihsm-auth.md).
The first-pass and later-refresh behavior is summarized in
[Discovery lifecycle and stable slots](architecture.md#discovery-lifecycle-and-stable-slots).

`discovery.refresh_interval_ms` sets the module-wide reconciliation batching
period in milliseconds (default `500`). It accepts a nonnegative integer;
`0` disables batching, so every `C_GetSlotList` call reconciles discovery.
The period starts when a successful pass completes and polling does not extend
it. JSON takes precedence over `PKCS11RS_DISCOVERY_REFRESH_INTERVAL_MS`;
the resolved setting lasts until `C_Finalize`. Invalid values fail initialization
with `CKR_ARGUMENTS_BAD`.

`slots.serials` is an optional allowlist of serial strings exposed through
PKCS #11. Omitting it allows every serial-bearing slot; `[]` allows none of
those slots. Its environment
fallback, `PKCS11RS_SLOTS_SERIALS`, is comma-separated; an empty value allows
none. Surrounding whitespace is trimmed and duplicates are ignored. Use strings
in JSON, including for numeric serials. Empty entries are invalid. YubiHSM
decimal serials match with or without leading zeros, accommodating padded USB
descriptor strings and unpadded protocol serials. Other slot serials retain
exact, case-sensitive string matching, preserving leading zeros.

For a YubiKey, the filter uses its official whole-device serial from the
Management applet, registered during discovery. Other serial-bearing devices
use their registered device serial when available, otherwise the backend's full serial
string before PKCS #11 token-info padding or truncation.
All applet slots sharing a device serial match together, even when an applet
reports it differently; software tokens match by their generated serial.
Hidden slots are omitted from
both count and buffered `C_GetSlotList` calls, regardless of `tokenPresent`, and
direct slot-ID calls return `CKR_SLOT_ID_INVALID` for them. The explicitly
enabled platform token (Secure Enclave or Windows CNG) has no serial and is outside this filter.

Source and applet controls determine where to look and which applets to probe;
`slots.serials` narrows that selection. An excluded device stops at serial
identification: no further applet probes, HSM commands, object loading, or
HSM Auth credential discovery are performed. Identified excluded CCID devices
are remembered so repeated enumeration does not restart applet discovery;
a reconnected transport still needs serial verification. Management information
pages stop once an excluded serial is found. An empty allowlist skips
serial-bearing discovery entirely. A filtered CCID reader without a discoverable Management serial is
omitted rather than probing applets to guess an identity.

For YubiHSM Auth login, include both the HSM serial and the helper YubiKey
serial. Local hardware discovery and the `hsmauth` applet must also be enabled.
There is no implicit helper-device exception. Serial selection never enables
a disabled source or applet. Explicit JSON lists replace their environment
fallback rather than intersecting with it. `ccid.applications` restricts CCID
applet probes; native FIDO HID discovery is a separate path.

On iOS, `nfc.discovery` opts into one NFC card request during the first
`C_GetSlotList` after initialization. It defaults to `false`. Successful
discovery registers stable, applet-specific slots whose token presence is
tracked independently; later operations request the same physical card again
when needed. Cancellation or an unrecognized card is an isolated
discovery miss and does not fail slot listing or retry automatically.
After an operation, the NFC session remains idle until the card is removed,
the user cancels, or another operation reuses it. This field has no effect on
other platforms. Because PKCS #11 is synchronous, the first `C_GetSlotList`
blocks until the NFC request completes; applications must make that call away
from their main UI thread. Later UI triggers are summarized in
[When the NFC UI appears](ios-integration.md#when-the-nfc-ui-appears).

## Rust test isolation

Rust unit-test builds default local hardware discovery to off. The usual
precedence applies: explicit JSON `hardware.discovery`, then
`PKCS11RS_HARDWARE_DISCOVERY`, then the default. Setting the environment switch
to `1` enables discovery for deliberate hardware testing; leave it unset for
ordinary tests. Ignored live-hardware tests explicitly opt in when their
documented device-selection gates are satisfied. Normal module and application
builds retain the default-on behavior.

## Embedded virtual YubiKeys

`embedded.yubikeys` is the only setting for embedded virtual YubiKeys.
ID-scoped `embedded-reader-id-<encoded-id>` storage directories hold their
persistent device state independently of the configuration field name.

`embedded.yubikeys` is available when pkcs11rs is compiled with the
`embedded-virtual-yubikey` feature. Omitting it or using an empty array creates
no embedded virtual YubiKeys. Supplying devices to a build without the feature
makes initialization fail with `CKR_ARGUMENTS_BAD` rather than silently ignoring the
configuration.

Each entry describes one complete virtual YubiKey exposed through an in-process
CCID connector. `id` is a stable configuration identity containing only ASCII
letters, digits, `-`, or `_`; `name` is the current reader name exposed in slot
descriptions; and `serial` is the nonzero Management serial reported by the virtual device. IDs, names, and serials must
be unique within the list. Reader names are routing identities, not durable
card identities; pkcs11rs learns the serial and firmware through the implicit
Management applet and keeps each embedded virtual YubiKey in a discovery
namespace distinct from external USB, NFC, and PC/SC readers.

`applets` is a nonempty allowlist using the same names as
`ccid.applications`: `piv`, `openpgp`, `oath`, `hsmauth`, `issuer-sd`, and `fido2`.
Management is always installed and must not be listed. An installed applet is
published only when it is also present in the global `ccid.applications`
allowlist.

`persistent` defaults to `false`. Ephemeral devices start from factory state on
each module initialization, which is suitable for isolated tests. Persistent
virtual YubiKeys are currently supported on Unix-family targets and require
`storage.tokens`; each device's applet state is stored below that root in
an ID-scoped directory using an exclusive lock, batched writes, and atomic file
replacement. Durable state includes PIV keys and data, FIDO credentials and PIN
state and attestation identity, OpenPGP keys, certificates, PIN verifiers and
retry policy, OATH credentials, application ID/access key and moving factors,
YubiHSM Auth credentials, and Issuer Security Domain keys and policy.
Selecting `fido2` installs both FIDO2 and U2F in the embedded device. Its USB
Management settings can disable or enable either protocol independently without
deleting credentials. There is no virtual NFC transport. Management changes
force durability before returning.

All forms use `virtual-yubikey-core::storage`: seven independent
`fido-<serial>.cbor`, `piv-<serial>.cbor`, `openpgp-<serial>.cbor`,
`hsmauth-<serial>.cbor`, `security-domain-<serial>.cbor`,
`management-<serial>.cbor`, and `oath-<serial>.cbor` records protected by
`yubikey-<serial>.lock`. One writer batches dirty applets for up to 500 ms and
flushes on shutdown; FIDO mutations, OATH mutations and Management settings force durability
before returning.
These filenames and applet encodings are identical to the USB worker's storage.
Only the host-selected directory differs. Whole-device `state.cbor` files are
not imported; clear the previous virtual-device state when deploying this layout.
Invalid applet records fail startup rather than being overwritten.
Transport selection, applet selection, PKCS #11 login state, presence grants,
and secure-channel sessions are connection state and are not restored.

## Platform slot

`platform.enabled` opts into the [generic platform ECDH slot](platform.md).
It defaults to false and also gates platform credentials used for YubiHSM
login. Native hardware discovery and the serial allowlist are independent.
Private and public key objects share their managed name as `CKA_LABEL` for exact
lookup.

Native platform credentials are implemented on macOS, iOS, and Windows.
Enabling this slot on Linux returns `CKR_FUNCTION_NOT_SUPPORTED`; see
[the proposed Linux TPM2 backend](proposals/linux-tpm2-plan.md).

## Environment mapping

`pinentry` names an Assuan-compatible executable on desktop platforms. iOS
rejects this process-based setting; protected login there requires the planned
native application prompt provider.

| JSON field | Environment fallback |
| --- | --- |
| `logging.level` | `PKCS11RS_LOG` |
| `pinentry` | `PKCS11RS_PINENTRY` |
| `hardware.discovery` | `PKCS11RS_HARDWARE_DISCOVERY` |
| `discovery.refresh_interval_ms` | `PKCS11RS_DISCOVERY_REFRESH_INTERVAL_MS` |
| `slots.serials` | `PKCS11RS_SLOTS_SERIALS` |
| `storage.tokens` | `PKCS11RS_TOKEN_STORAGE` |
| `software.slots` | `PKCS11RS_SOFTWARE_SLOTS` for slot names only |
| `platform.enabled` | `PKCS11RS_PLATFORM_ENABLED` |
| `yubihsm.urls` | `PKCS11RS_YUBIHSM_URLS` |
| `yubihsm.recreate_sessions` | `PKCS11RS_YUBIHSM_RECREATE_SESSIONS` |
| `yubihsm.public_discovery` | `PKCS11RS_YUBIHSM_DISCOVERY` |
| `yubihsm.device_trust_prefix` | `PKCS11RS_YUBIHSM_DEVICE_TRUST_PREFIX` |
| `yubihsm.tls.client_certificate_bundle` | `PKCS11RS_YUBIHSM_TLS_CLIENT_CERTIFICATE_BUNDLE` |
| `yubihsm.tls.client_private_key` | `PKCS11RS_YUBIHSM_TLS_CLIENT_PRIVATE_KEY` |
| `yubihsm.tls.ca_certificate_bundle` | `PKCS11RS_YUBIHSM_TLS_CA_CERTIFICATE_BUNDLE` |
| `ccid.applications` | `PKCS11RS_CCID_APPLICATIONS` |
| `ccid.secure_channel` | `PKCS11RS_CCID_SECURE_CHANNEL` |
| `ccid.client_uri` | `PKCS11RS_CCID_CLIENT_URI` |
| `ccid.recreate_sessions` | `PKCS11RS_CCID_RECREATE_SESSIONS` |
| `ccid.aids.piv` | `PKCS11RS_PIV_AID` |
| `ccid.aids.openpgp` | `PKCS11RS_OPENPGP_AID` |
| `ccid.aids.oath` | `PKCS11RS_OATH_AID` |
| `ccid.aids.hsmauth` | `PKCS11RS_HSMAUTH_AID` |
| `ccid.aids.issuer_sd` | `PKCS11RS_ISSUER_SD_AID` |
| `ccid.aids.fido2` | `PKCS11RS_FIDO2_AID` |
| `nfc.discovery` | `PKCS11RS_NFC_DISCOVERY` |
| `scp03.bmk` | `PKCS11RS_SCP03_BMK` |
| `scp03.enc_key` | `PKCS11RS_SCP03_ENC_KEY` |
| `scp03.mac_key` | `PKCS11RS_SCP03_MAC_KEY` |
| `scp03.dek_key` | `PKCS11RS_SCP03_DEK_KEY` |
| `scp03.key_version` | `PKCS11RS_SCP03_KEY_VERSION` |
| `scp03.key_id` | `PKCS11RS_SCP03_KEY_ID` |
| `scp03.security_level` | `PKCS11RS_SCP03_SECURITY_LEVEL` |
| `scp11.sd_public_key` | `PKCS11RS_SCP11_SD_PUBLIC_KEY` |
| `scp11.sd_ca_certificate` | `PKCS11RS_SCP11_SD_CA_CERTIFICATE` |
| `scp11.sd_intermediate_bundle` | `PKCS11RS_SCP11_SD_INTERMEDIATE_BUNDLE` |
| `scp11.key_version` | `PKCS11RS_SCP11_KEY_VERSION` |
| `scp11.oce_private_key` | `PKCS11RS_SCP11_OCE_PRIVATE_KEY` |
| `scp11.oce_certificate_bundle` | `PKCS11RS_SCP11_OCE_CERTIFICATE_BUNDLE` |
| `scp11.oce_intermediate_bundle` | `PKCS11RS_SCP11_OCE_INTERMEDIATE_BUNDLE` |
| `scp11.oce_key_version` | `PKCS11RS_SCP11_OCE_KEY_VERSION` |
| `scp11.oce_key_id` | `PKCS11RS_SCP11_OCE_KEY_ID` |

`software.slots` is intentionally structured rather than reproducing the
environment variable's dynamic names. Each entry carries its own optional
`discovery_pin`. Set `persistent: false` on a slot to keep it in memory even
when `storage.tokens` is configured. The default is `true`, which uses the
module's token store when available. The discovery PIN applies only to a slot
with a backing store. Omitting it leaves pre-login public discovery disabled.

An explicitly configured `discovery_pin` is retained in zeroizing storage for
the software-token store's lifetime, independently of user login/logout. It is
a configured discovery credential, not a cached user login PIN. See the
[authentication secret retention policy](authentication-secrets.md) for this
and the YubiHSM configuration exceptions.

## Direct JSON C example

```c
static const char config[] =
    "{\"version\":1,\"hardware\":{\"discovery\":false},"
    "\"yubihsm\":{\"urls\":[\"https://connector.example:12345\"]}}";

CK_C_INITIALIZE_ARGS args = {0};
args.flags = CKF_OS_LOCKING_OK;
args.pReserved = (CK_VOID_PTR)config;

CK_RV rv = C_Initialize(&args);
```

The application owns `config` and only needs to keep it alive until
`C_Initialize` returns. Passing a null argument to `C_Initialize`, rather than
a `CK_C_INITIALIZE_ARGS` structure, uses environment variables and built-in
defaults. Rust unit-test builds use the hardware-discovery default described in
[Rust test isolation](#rust-test-isolation).

When `hardware.discovery` is true, desktop builds enumerate CCID readers with
PC/SC and iOS builds use CryptoTokenKit. If it is false, native local hardware
discovery does not run.

## Diagnostics

`logging.level` and its `PKCS11RS_LOG` fallback accept `off`, `error`, `warn`,
`info`, `debug`, or `trace`. An explicit level installs a module-local
subscriber. It writes to Apple Unified Logging on iOS and standard error on
other platforms. If no level is configured, pkcs11rs installs no subscriber
and its events flow to an ambient `tracing` subscriber when the Rust host has
one. Object-search trace events report attribute types and lengths without
including template values.

The `pkcs11rs::scp` target reports successful SCP establishment at `info` and
failed handshakes at `warn`, with the protocol and application AID. Success is
reported after the channel has been established, rather than when configuration
is read or public discovery runs. Reusing a channel emits no additional
establishment record.

On iOS the logging subsystem is configured by the library, and each Rust tracing
target is used as the Unified Logging category. Rust `trace` and `debug` map to
Apple `debug`, `info` maps to `info`, `warn` maps to `default`, and `error` maps
to `error`; ordinary errors are not promoted to Apple `fault`. Unified Logging
already records timestamp, level, subsystem, and category, so the formatted
message does not repeat them. Diagnostic text is submitted as public data so
it remains useful in Console and Xcode.

The iOS emitter has no C compiler or host callback dependency. It calls the
system logging ABI directly from Rust and reproduces Clang's fixed
`%{public}s` argument encoding for `_os_log_impl`. That encoded-buffer entry
point is an Apple implementation ABI rather than a documented source API; the
encoding is deliberately confined to the iOS logging adapter.

Debug output explains discovery results and slot inventory: named readers and
devices, applet probes and outcomes, stable slot registration, presence and
deduplication decisions, and phase timing. Every exported PKCS #11 call emits
debug-level entry and return events with its duration and return value. Trace
adds API state diagnostics and per-request connector, CCID, APDU, PC/SC, USB,
and CTAP HID timing. Existing warnings and diagnostics use the corresponding
standard tracing levels. New events do not include PINs, key material,
plaintext, or raw APDU contents.
