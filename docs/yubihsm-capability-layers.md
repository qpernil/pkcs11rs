# YubiHSM firmware and provider capabilities

The YubiHSM integration has three capability layers. Keeping them separate is
important because only the first layer describes commands implemented by the
device.

## 1. Firmware profile

A firmware profile defines the algorithms, commands, and capability bits that
a Virtual YubiHSM exposes on the YubiHSM protocol. All virtual transports use
the same `virtual-yubihsm-core` build, so USB, I2C, an embedded connector, and
the in-process qualification transport do not create different kinds of HSM.

There are three deployment profiles:

| Cargo feature | Firmware surface | Intended use |
| --- | --- | --- |
| `firmware-yubihsm2` | YubiHSM 2-compatible baseline, without virtual extension commands | Compatibility with a physical YubiHSM command surface |
| `firmware-protected-derivation` | Baseline plus prefixed ECDH and protected native session objects | Client-side secure-channel credentials whose ephemeral private keys and intermediate agreements should remain in the device |
| `firmware-full` | Protected-derivation profile plus extended curves, ML-DSA, ML-KEM, concrete hybrid PQ/T KEMs, RFC 10073 composite signatures, and direct RSA wrapping | Fully featured virtual deployments and interoperability work |

`firmware-full` is the default for the standalone Virtual YubiHSM binaries.
Every profile includes the ordinary authenticated, encrypted YubiHSM session
protocol. `firmware-protected-derivation` names the additional device-side
derivation commands and protected volatile objects; it does not select SCP03
or SCP11. These extensions can keep client-side SCP11 ephemeral keys and
intermediate agreements inside the virtual HSM.

Select either of the other profiles with `--no-default-features`. The connector
does not embed a virtual device by default; selecting one of these three
features both enables the embedded runtime and chooses its firmware profile.

Two additional features, `test-firmware-prefixed-ecdh` and
`test-firmware-session-objects`, deliberately expose only one protected-derivation
extension. They are CI fixtures used to prove fallback ordering. They are not
deployment profiles.

The resulting count is therefore three deployment profiles and two test-only
fixtures. The four transports do not multiply that count, and provider-side
composition below is selected from key location and policy rather than another
firmware build matrix.

The configurability serves three concrete purposes:

1. The baseline profile catches accidental dependencies on virtual-only
   commands and algorithms.
2. The protected-derivation profile provides the smallest device extension that
   protects client-side SCP11 ephemeral and intermediate secrets.
3. The full profile supports post-quantum and extended-algorithm experiments
   without suggesting that physical YubiHSM firmware implements them.

Persisted object state is portable between profiles. On restore, the running
firmware profile filters algorithms, command-audit entries, algorithm-toggle
entries, and extension capability bits. A state file therefore cannot make a
restricted build advertise a command that was not compiled into it.

## 2. Provider-side objects and composition

`pkcs11rs` can provide behavior that is not a single YubiHSM firmware command.
This layer is independent of the firmware profile.

There are two distinct kinds of PKCS #11 session object:

- A **native session object** is held inside a Virtual YubiHSM secure session
  and addressed through the `SessionObject` command. Its private value and
  intermediate derivation results remain behind the virtual device boundary.
- A **provider session object** is held in the `pkcs11rs` process. It is used
  for software keys, readable derivation results, and operations that the
  selected device does not implement as native session objects.

The provider can also compose a PKCS #11 operation from narrower HSM
primitives. For example, a mode or KDF may use HSM AES operations while the
provider performs framing, counters, hashing, or other public-data processing.
The long-term key can remain in the HSM even though the complete operation is
not one firmware command. Other operations involving software or readable
session keys execute entirely in provider memory.

These facilities remain useful with a physical YubiHSM. They are therefore not
part of a virtual firmware profile and do not cause virtual extension commands
to be sent to a physical device.

## 3. PKCS #11 mechanisms

The mechanism list is the provider's API surface, not a copy of the firmware
command registry. The implementation selected for a mechanism depends on the
slot, the key's location, its capabilities, and `CKA_ALLOWED_MECHANISMS`:

```text
PKCS #11 mechanism
    -> native YubiHSM command
    -> virtual-firmware command
    -> protected composition around HSM primitives
    -> provider operation on a software or readable session object
```

Consequently, seeing a mechanism in `C_GetMechanismList` does not by itself
mean that a physical YubiHSM has a matching command. Per-key policy determines
whether that mechanism is usable for a particular object. New persistent native
keys use [hardware-granularity permission mapping](yubihsm-capability-mapping.md):
creation maps usage and allowed mechanisms to native bits, and reads report the
effective operations rather than preserving the input template in metadata.
Old native permission overrides are ignored with a diagnostic. Projected public
objects and software objects retain their own policy; local public operations
do not require private native capabilities.
Firmware discovery
uses device algorithms and object capability bits; it does not use invented
algorithm markers or speculative command probes.

The virtual protocol keeps direct operations and volatile-object operations
separate. ML-DSA, ML-KEM, and one-shot prefixed ECDH have direct top-level
commands. Protected intermediate values use the `SessionObject` namespace,
whose first payload byte selects a typed nested operation. Ordinary command
numbers are reused there only for the same conceptual action: asymmetric-key
generation, ECDH, and deletion. The nested payload remains session-specific so
it can carry volatile handles and output policy. This lets future operations
create session results without defining a new top-level command for every
variant.

For HSM-backed SCP11 client authentication, the provider chooses one path
before deriving either agreement:

1. native session-object generation and ECDH;
2. prefixed ECDH with a host-held ephemeral agreement;
3. basic ECDH with provider-side composition.

An operation failure in the selected path is not retried through a weaker path.
The two test-only firmware profiles exist specifically to verify these choices.
