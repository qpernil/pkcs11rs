# PKCS11RS Objective-C smoke test

Hostnames and device/account identifiers below are illustrative; replace them with your own configured values.

This UIKit application demonstrates direct integration with the statically
linked PKCS #11 C ABI from Objective-C. It imports the generated `PKCS11RS`
Clang module and implements the same configuration, slot ordering,
authentication flows, and functional smoke coverage as the
[Swift UIKit smoke app](../PKCS11RSPhoneSmoke/README.md). The only intentional
differences are the client language and its representation of C structures and
buffers, plus the app-scoped bundle and platform-credential identities that let
both signed apps remain installed and provisioned at the same time.

Both apps configure an in-memory software slot, CryptoTokenKit NFC discovery,
the remote YubiHSM connector, prototype YubiHSM public discovery, the Secure
Enclave host slot, host token storage, and `ccid.secure_channel = "scp11b"`.
Physical FIDO2 devices are selected for
PreviewSign by their advertised generation, derivation, and signing mechanisms.

The inventory lists public objects and summarizes advertised PQC families for
every present slot. It reports login and authenticated objects for slots the app can
log into. The Secure Enclave uses no-secret USER login, and YubiHSM targets use
`C_LoginUser(CKU_USER, "pkcs11:", "password")`. YubiHSM targets with native
hardware session-key providers are processed first. Successful sessions remain
open so an earlier authorized YubiHSM can supply a credential to a later one.
Retained sessions close in reverse dependency order.

These are dedicated test-device apps. Each Refresh attempts PIV and OpenPGP
USER login once with factory PIN `123456`, then lists authenticated objects on
success. The configured secure channel is established inside the module before
applet PIN verification. A rejected PIN is reported without retrying during
that Refresh. PIN buffers are erased after the call. This inventory login
submits no SO/admin PIN and changes no PINs or credentials.

OATH uses this same slot and object inventory. Credential rows include the
standard or extended OTP key type, hash, and allowed signing mechanism using
the module's canonical names. SHA1 HOTP appears in both standard and extended
views sharing one device credential and counter. OTP keys are private and
appear only after USER login. Refresh attempts USER login
with an explicitly empty test PIN, reports secure-channel
diagnostics, and enumerates authenticated objects. It does not generate OATH
codes or advance HOTP counters. The empty password succeeds for passwordless
OATH. If rejected, the app reports that the actual application password is
required, without retrying or changing the password.
The Swift app's [persistent OATH sample guide](../PKCS11RSPhoneSmoke/README.md#persistent-oath-samples)
documents the six sample credentials and provisioning helper used by both apps.

Every login performed during Refresh has the same terse report format in both
apps: the PKCS #11 entry point, user type, selector when applicable, named
return value, and selected credential when available. Login secrets are
zeroized after each call.

The launch environment can override the default channel with
`PKCS11RS_CCID_SECURE_CHANNEL`, as in the Swift app. The
[SCP11 iPhone qualification guide](../../../docs/scp11-ios-smoke.md) describes
the SCP11a trust and client credential configuration; each app uses its own
platform credential and must have a certificate provisioned for that key.

Refresh explicitly calls `C_Login(session, CKU_USER, NULL, 0)` for each
Issuer SD slot to exercise the configured secure channel without a PIN
(SCP11b by default). It reports the
login result and both diagnostics. This smoke check is independent of
post-quantum mechanisms. PIV and OpenPGP use the factory USER-PIN login
described above and report the same diagnostics and authenticated inventory.

After logins, the inventory queries `PKCS11RS_GetSecureChannel` and
`PKCS11RS_GetAuthenticatedCredential`. It prints the returned channel mode and credential URI, or the literal `none`
when no channel or credential is available. These queries do not
log into additional applets and do not depend on PQC support.

**Refresh** exercises the [shared PQC profiles](../SmokePQCProfiles.h) that
match each slot's advertised mechanisms, flags, and key size ranges. Each slot
shows its results under **DSA (signatures)** and **KEM (key encapsulation)**
after the authenticated object list when available.
The in-memory software slot generates fresh session keypairs on each Refresh
and releases them when the test session closes.

Signature profiles sign a repeated message in 256 updates and verify it in
512 half-size updates. Pure SLH-DSA uses `C_VerifySignatureInit` to provide
the signature before the first update. The generic `CKM_HASH_ML_DSA` and
`CKM_HASH_SLH_DSA` mechanisms use single-part calls with the SHA-256 digest
of the same message. Each advertised prehash mechanism runs once per slot.
KEM profiles encapsulate, decapsulate, and compare the shared secrets.
The report shows timings and the actual signature or ciphertext lengths.

On supported devices, the apps share persistent PIV IDs 5–17 and YubiHSM IDs starting at 0x7e20,
including the original three smoke IDs. An authorized session reuses a
matching keypair or generates one at an empty ID. An occupied ID with a
mismatched or incomplete keypair is preserved. Use lab tokens with the
[smoke IDs reserved](../PKCS11RSPhoneSmoke/README.md).

The FIDO2 PreviewSign flow creates or reuses the persisted registration and
ARKG-P256 derived-key wrapper, requests `C_Login(CKU_CONTEXT_SPECIFIC)`, projects
the public key, and verifies the signature with `CKM_ECDSA`. The physical
smoke-test YubiKey must already have FIDO2 PIN `123456`. The apps use that
explicit prototype credential for USER login and fresh context-specific
signing authorization. Each call builds and erases its mutable UTF-8 PIN
buffer; the module does not cache the PIN or reuse signing authorization. The
literal test PIN remains in the sample app binary. Touch the authenticator
when it flashes. Unsupported devices are skipped before login. The apps do not
set or change the device PIN and do not depend on the module's unimplemented
iOS protected authentication path.

The first run creates a persistent credential and signing seed on hardware and
saves its registration and derived ticket in the app's token-storage directory.
Later refreshes and app relaunches reuse the derived key. Physical PIV slots
receive public inventory and mechanism reports without automatic factory login
or provisioning.

The platform-credential button exercises the same idempotent lifecycle as the
Swift app: bootstrap login, provision or repair every present YubiHSM, logout,
fresh platform-backed login, and an authenticated random operation.
Unprovisioning removes only matching target objects and deletes the local key
only after all present targets succeed. Because iOS scopes Keychain items to
the signed application, the Objective-C app uses credential
`iphone-client-objc` and Authentication Key `1005`; the Swift app uses
`iphone-client` and `1004`.

The app initializes on a serial background queue and waits until the first
Refresh before calling `C_GetSlotList`, so NFC presentation and lifecycle
match the Swift app. The configuration requests debug logging under Apple
Unified Logging using the configured library subsystem. An elapsed
`Working…` indicator remains visible while synchronous discovery or
authentication is running.

The `pkcs11rs::scp` log category reports `SCP established` after a successful
handshake and `SCP establishment failed` after an unsuccessful handshake, with
the protocol and application AID. View these records in Xcode's console or
macOS Console with the device selected. Public discovery does not establish
SCP, and channel reuse does not emit another establishment record. The records
contain no authentication secrets or APDU payloads.

Build the shared XCFramework before opening the project:

```sh
cargo xtask ios --release
```

Open `PKCS11RSObjCSmoke.xcodeproj` and run the `PKCS11RSObjCSmoke` scheme.
The project links `target/ios/PKCS11RS.xcframework` statically and uses
automatic signing. Select your development team and configure a unique
bundle identifier in Xcode. A command-line device build that may
need to create or refresh its automatic profile must pass
`-allowProvisioningUpdates`; add `-allowProvisioningDeviceRegistration` when
the target device may also need registration. Developers using another Apple
account should select their own team in Xcode.

See the [iOS integration guide](../../../docs/ios-integration.md) for the
shared integration model, lifecycle, NFC setup, and platform limitations.
