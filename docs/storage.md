# Content-addressed CBOR storage

The public `storage` module defines persistence infrastructure for backed key
metadata. Each PKCS #11 session owns an in-memory provider, each slot owns a
token provider, and `CKA_TOKEN` selects between them for supported
provider-backed objects. It is also usable as a standalone Rust API through the
local provider. YubiHSM implements the same boundary with its internal opaque
metadata objects. `PKCS11RS_TOKEN_STORAGE` installs applet-separated local
providers on slots with a stable physical Yubico serial.

## Provider boundary

`StorageProvider` exposes these operations:

- `list` returns all valid content references in stable order;
- `get` retrieves an object and verifies its content hash;
- `read_all` reads references and contents together for a refresh;
- `put` stores one CBOR item idempotently and returns its reference;
- `delete` removes one referenced object and reports whether it existed.

Content references always identify the exact logical bytes returned by `get`.
The local provider treats object bytes as opaque and checks only that they
contain exactly one well-formed CBOR item. A device-specific provider may
additionally validate its own backing schema or translate a legacy physical
representation to canonical logical bytes. Providers do not re-encode
canonical records submitted to `put`.

The default bulk read uses `list` and `get`. Local storage overrides it with one
directory traversal that reads and verifies each object once and returns the
results in reference order. Software public storage and YubiHSM also provide
bulk reads, avoiding a complete store scan for each object during refresh.
Software public and private loaders consume the verified local bulk read.
Public storage resolves its decryption key once per operation and releases the
zeroizing call-local copy when the call ends. It retains no plaintext discovery
cache; returned records follow their caller's object lifetime. Bulk reads do not
provide an atomic filesystem snapshot; a concurrent deletion can still produce
an integrity error.

PKCS #11 object identity is distinct from content addressing. Persistent
backed-key metadata stores `CKA_UNIQUE_ID`; new objects and copies receive
fresh random IDs, while attribute updates retain them. For legacy backed-key
records with no `CKA_UNIQUE_ID`, readers retain the old identity calculation:
`pkcs11rs stored ` followed by the SHA3-256 digest of the original record bytes.
This fallback emits a warning and never writes during discovery. The next
explicit update embeds that same identity, making later content changes
independent of identity. An explicitly empty or malformed ID is rejected.

Backed-object attribute maps omit boolean flags equal to these conservative defaults:

| Attribute kind | Missing value |
| --- | --- |
| Usage permissions and `CKA_EXTRACTABLE` | `false` |
| `CKA_PRIVATE`, `CKA_SENSITIVE` | `true` |
| `CKA_ALWAYS_SENSITIVE`, `CKA_NEVER_EXTRACTABLE`, `CKA_LOCAL` | `false` (no unproven historical claim) |
| `CKA_WRAP_WITH_TRUSTED` on private/secret keys | `true` |

Readers log the defaulted attribute names at debug level; legacy identity
fallbacks emit warnings. Logs contain no attribute values or key material.
Present attributes must still have the correct type. Positional formats retain
explicit fields; a recognized historical format can supply only its documented
missing defaults. Refresh rejects multiple records with the same object ID,
including an interrupted replacement. Replacement failures trigger a reload;
rollback removes the replacement only when the original still exists. If
cleanup leaves ambiguous records or the store cannot be read, stale token
handles and active key operations remain blocked until a successful refresh.
Native-key companion deltas and policy templates retain their own omission
semantics; these defaults do not replace native capabilities or remove template
restrictions.

The trait has no `Send` or `Sync` supertrait. A provider follows its owning
context's concurrency model: the local provider is independently thread-safe,
each memory provider is reached through its owning session context, and the
YubiHSM provider is reached through the module and slot locks that already
serialize access to its single secure-session state.

`MemoryStorageProvider` supplies the same immutable, content-addressed
semantics without filesystem persistence. A fresh instance belongs to each
session, so two equal session objects may share stored bytes without sharing
PKCS #11 handles or lifetimes. Closing the session drops its provider and all
objects created by that session.

Every slot also owns one token provider. The default is
`UnavailableStorageProvider`, whose mutation operations fail explicitly. A
backend may expose a native provider, as YubiHSM does, or slot construction may
supply another implementation. Discovery selects a local provider when
`PKCS11RS_TOKEN_STORAGE` contains an absolute path and the slot has a stable
physical Yubico serial. The provider path includes both the physical identity
and the applet kind, so PIV, OpenPGP, YubiHSM Auth, issuer security-domain, and
FIDO objects cannot collide. Slots without stable identity retain the unavailable provider rather than sharing an
ambiguously addressed store.

For YubiKey HSM Auth, FIDO2, and issuer security-domain slots, installing token
backing storage enables the Public Certificates Token profile. The configured
store may be empty; successful reads and existing certificates are not the
capability gate. Provision conforming public certificate/public-key objects
with matching IDs when using or qualifying that profile.

Named software slots use the configured token name as their stable storage
identity. When `PKCS11RS_TOKEN_STORAGE` is set, each name receives a distinct
`software-name-<hex-encoded-name>` directory below `tokens-v1`. The provider
stores encrypted backed public objects below `public-objects-v1`. It also
supplies that named token's isolated root to the private realm below
`private-keys-v1`, where the USER-PIN-wrapped private master key protects
attributed PKCS #8 asymmetric records and canonical secret-key records with
AES-256-GCM. Independent public and private master keys keep SO and discovery
access out of the private realm. No hardware or applet slot installs this
software-token store. See [Named software slots](software.md) for its format,
PIN, permissions, corruption, durability, and concurrency semantics.

## Backed-key metadata

The public `key_metadata` module defines the provider-neutral canonical schema
for one backing object and its PKCS #11 aspects. Storage location is
not part of the record, so identical model bytes can be held by a local
provider, the YubiHSM opaque-object provider, or a future FIDO large-blob
provider.

The outer canonical CBOR map is:

| Key | Value |
| --- | --- |
| `1` | schema string `pkcs11rs.backed-key` |
| `2` | schema version `1` |
| `3` | provider identifier |
| `4` | exact provider-owned backing CBOR, wrapped as a byte string |
| `5` | map from `CKO_DATA`, `CKO_CERTIFICATE`, `CKO_PUBLIC_KEY`, `CKO_PRIVATE_KEY`, or `CKO_SECRET_KEY` to an attribute map |

An aspect map uses numeric `CKA_*` values as keys and architecture-independent
CBOR values. Booleans are CBOR booleans, Cryptoki unsigned values and
mechanisms are CBOR unsigned integers, byte attributes are byte strings, text
attributes are text strings, mechanism lists are arrays, and nested attribute
templates are maps using the same representation. Maps are encoded in numeric
key order.

`CKA_CLASS` is represented by the aspect-map key and cannot occur inside an
attribute map. `CKA_TOKEN` is structural and is not encoded in the aspect:
the selected provider supplies the lifetime. The same canonical logical object
can therefore be held in a session memory provider or a slot token provider.
Aspect presence alone does not prove that a provider can reconstruct an
object: each provider must validate the stable material required by its backing
model. For example, YubiHSM derives default public presence from native origin;
a companion records presence exceptions and sparse attribute deltas. Public
material comes from the linked native key. A standalone public-key record instead contains the complete
public material because it has no native source.

The generic layer validates the CBOR representation and the semantic type of
every standard key attribute supported by pkcs11rs. Provider-specific
attributes use byte strings. It retains the provider-owned backing CBOR
byte-for-byte; the named provider owns that embedded schema and its semantic
validation.

The experimental [`previewSign` protocol model](preview-sign.md) supplies two
such canonical schema layers: one for exact registration material and one for
an offline-derived public key plus its algorithm-specific signing arguments.
Those protocol records can be embedded in the backing data of a backed-key
record. The PKCS #11 lifecycle writes those wrappers to the provider selected
by `CKA_TOKEN`; a derived record's registration dependency is stored before the
record that references it.

The generic object layer currently recognizes three provider identifiers:

| Provider | Logical object |
| --- | --- |
| `pkcs11rs.public-key` | RSA or EC public-key projection with normalized public material |
| `pkcs11rs.preview-sign-registration` | imported previewSign registration private object |
| `pkcs11rs.preview-sign-derived` | derived previewSign signing private object |

Unknown well-formed CBOR objects are ignored by PKCS #11 discovery. A record
that declares the `pkcs11rs.backed-key` schema but is malformed is reported as
invalid data rather than silently disappearing.

`ContentReference` is algorithm-tagged for hash agility. The currently
implemented algorithm is SHA3-256. Its canonical CBOR form is the two-element
array:

```text
["sha3-256", h'<32-byte digest>']
```

Decoding rejects indefinite or noncanonical reference encodings, wrong digest
lengths, unsupported algorithm names, and trailing CBOR data.

## Local provider

`LocalStorageProvider::open(root)` creates this layout:

```text
root/
└── objects/
    └── sha3-256-<lowercase digest>.cbor
```

For generic token-storage configuration, the provider root is derived as:

```text
$PKCS11RS_TOKEN_STORAGE/
└── tokens-v1/
    └── yubico-serial-<lowercase hex UTF-8 serial>/
        └── <applet>/
            └── objects/
                └── sha3-256-<lowercase digest>.cbor
```

`<applet>` is one of `fido2`, `piv`, `openpgp`, `yubihsm-auth`, or
`issuer-security-domain`.
Hex encoding makes the physical identity a safe, reversible path component on
every supported platform. The version directory permits a future binding
scheme to coexist without silently reinterpreting an existing store.

Object filenames are derived only from validated references. Listing ignores
temporary files and unrelated non-CBOR files, but treats a malformed
`.cbor` filename or a referenced file with invalid CBOR or mismatched content
as an error rather than silently hiding corruption.

Publishing uses the independent `durable-state` crate's no-overwrite file
publication helper. It creates a mode-`0600` temporary file on Unix, writes and
flushes the complete object with `sync_all`, and then creates the final name
with a hard link. The link cannot overwrite an existing immutable object.
Concurrent identical writes are idempotent; different bytes under the same
reference are a conflict. After publication or deletion, the objects directory
is synchronized on Unix so the directory entry reaches durable storage. On
non-Unix systems the file is synchronized, but there is currently no
directory-sync operation. The configured storage location must therefore be
on a filesystem that supports hard links. Local NTFS, APFS, and common Linux
filesystems satisfy this requirement; removable filesystems such as exFAT and
network filesystems are not assumed to do so.

Deletion removes the content-named file. There are no tombstones, mutable
aliases, garbage collection, or reference tracking. References between future
schema objects can use the algorithm-tagged content reference, but the provider
does not interpret or traverse them.

## YubiHSM backend metadata

YubiHSM implements `StorageProvider` over pkcs11rs-owned internal opaque-data
objects. The provider's logical interface remains immutable and
content-addressed: `list` returns references for canonical records, `get`
returns their exact canonical CBOR, `put` validates and idempotently creates a
matching internal object, and `delete` removes the object identified by a
reference.

There are two physical forms. Metadata companions retain YubiHSM's useful
back-pointer addressing: they are labelled for the native target and can be
found and understood in `yubihsm-shell`; content references do not replace
that device-level relationship. Standalone public token keys created through
`C_CreateObject` have no native target and are stored under an internal
`pkcs11rs stored ...` label as complete `pkcs11rs.public-key` records. The
opaque record is hidden from PKCS #11 enumeration; only the reconstructed
`CKO_PUBLIC_KEY` is exposed. Backend-native hardware keys remain
backend-native rather than being reconstructed by the generic provider
decoder.

The provider-owned backing inside the canonical record identifies the native
object by type, ID, sequence, and domains and records its primary PKCS #11 object
class. These fields are checked against the live target and companion label
before a record is accepted. A stale record cannot attach to a newly created
object that reuses the same ID.

Legacy `MDB1` key metadata is decoded into the canonical logical model only as
read-only compatibility input. It is selected only when no metadata in the
pkcs11rs namespace exists for the target. pkcs11rs never writes, rewrites, or
deletes MDB1 companions, including when their target is deleted; their target
sequence makes resulting orphans inert if an object ID is reused.

Legacy inspection, migration, and removal are reserved for separate maintenance
tooling with an explicit apply step. Runtime PKCS #11 operations never perform
that normalization implicitly.

pkcs11rs-owned records are canonical CBOR. Target-linked metadata uses the
`pkcs11rs metadata 0x...` label, standalone public keys use
`pkcs11rs stored ...`, and MDB1 objects retain Yubico's
`Meta object for 0x...` label. The separate namespaces make ownership clear in
`yubihsm-shell` listings and prevent Yubico's PKCS #11 module from treating
unfamiliar canonical CBOR as MDB1.

Invalid pkcs11rs metadata does not remove a connected YubiHSM from
`C_GetSlotList`, including token-present queries, or prevent `C_GetTokenInfo`.
Object loading fails explicitly: `C_FindObjectsInit` reports `CKR_DEVICE_ERROR`
for invalid metadata instead of returning a partial inventory. Failed refreshes
also block access through previously issued token-object handles and cancel
active searches and key operations; applications must initialize them again
after recovery. Session cleanup and token information remain available.
Diagnostics
identify the slot and content reference, or the physical opaque-object ID.
Repair is explicit and preserves native keys; after repair, a successful object
refresh clears the error. Reinitialization also reloads the metadata.

Provider mutation requires a secure session with the applicable YubiHSM
capabilities. Metadata replacement first submits the new value under one
existing canonical companion's ID and exact object policy. A device that
accepts replacement updates that companion directly. An Object Exists response
selects a create-before-delete fallback; any other failure leaves the existing
companions untouched. Successful replacement removes redundant pkcs11rs
companions. Legacy companions are not part of the provider's list, get, put,
delete, or replacement lifecycle.
Canonical metadata can contain sparse private-key overrides and a complete
public aspect. Presence of validated public key material creates a genuine
public token object; removing that public object removes only the public aspect
and leaves the hardware private key and unrelated metadata intact. A
standalone public key instead has its own stable object identity and lifecycle: it
survives rediscovery without any private key, and destroying it removes only
its own internal record.

## Current integration boundary

Provider-backed session object lifecycle is complete for public projections
and previewSign registration and derived-key objects: create/copy or derive,
read, update where permitted, refresh, and destroy all operate through the
session memory provider. The same operations use the slot provider when
`CKA_TOKEN=CK_TRUE`. YubiHSM is intentionally stricter: `C_CopyObject` is
unsupported for the entire slot, including internally backed standalone public
objects, so all objects exposed by that slot report `CKA_COPYABLE=CK_FALSE`.

Applications can restore an exported previewSign derived private key with
`C_CreateObject` by supplying both its registration and derived-key vendor
attributes. Restoration validates the immutable content reference and the
canonical public key and signing arguments before the object enters either
provider. This manual import path is independent of automatic slot discovery.

YubiHSM installs its native provider and therefore supports persistent public
projections without filesystem configuration. Other slots use
`UnavailableStorageProvider` unless `PKCS11RS_TOKEN_STORAGE` is configured and
discovery establishes a stable physical Yubico serial. A configured slot loads
valid backed records while its `SlotContext` is constructed, so public
projections—and, on FIDO, previewSign registration and derived signing
keys—reappear as token objects after `C_Finalize`/`C_Initialize`. The provider
does not invent metadata for ordinary resident credentials or attach
previewSign data to a credential merely because their identifiers look
similar.

Failure is closed: a configured object with a malformed reference, invalid
CBOR, or mismatched content digest prevents that applet slot from being
registered. It is never treated as an empty store. An unavailable or
unidentified slot remains usable for its hardware objects, but provider-backed
`CKA_TOKEN=CK_TRUE` creation returns `CKR_TOKEN_WRITE_PROTECTED`.

There is no Git, HTTP, cloud, or passkey-authenticated provider.
Because local objects are immutable content-named files, an application may
place the store in a separately managed Git repository, but pkcs11rs performs
no Git operations and defines no synchronization or merge policy.

The current token binding uses the validated physical Yubico serial. The
two-key previewSign lifecycle passes on a serial-selected physical YubiKey
5C NFC with firmware 5.8.0, but durable-store restoration and serial binding
across reconnects still require hardware qualification. See
[qualification scope](preview-sign.md#hardware-status). Local files are
not encrypted; access control, backup, synchronization, and private-data
protection are deployment responsibilities. The provider has no garbage
collector, so deleting backed objects can leave unreferenced dependency blobs.
The current PKCS #11 mapping is documented in [Experimental FIDO previewSign
boundary](preview-sign.md).

## Stored data and certificate records

Standalone public data and certificate objects use a canonical CBOR array:
`["pkcs11rs.data-object", 2, class, label, id, private, application, object_id, value, unique_id]`.
Class is an unsigned PKCS #11 class number, label is text, private is a boolean,
and `unique_id` is text; the remaining attributes are byte strings. The stable
object ID keeps separate creations and copies distinct even when their visible
attributes are identical. Version-1 records have a 16-byte instance field in
place of the text ID. Readers validate that exact historical format and preserve
its original content-derived identity, with a warning; the next explicit update
writes version 2 with the same ID. Certificate records require empty
application/object-ID fields and valid DER X.509 in value. Decoders
reject unsupported versions, classes, trailing bytes, and noncanonical input.
Public providers reject records declaring private visibility. Software USER
storage encrypts private records separately; see [software slots](software.md).

Native YubiHSM data and certificates do not use this payload wrapper. They
store raw opaque data or DER with the corresponding native opaque algorithm;
canonical companion metadata preserves extended labels and certificate IDs.
