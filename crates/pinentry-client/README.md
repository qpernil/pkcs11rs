# pinentry-client

`pinentry-client` is a blocking Assuan client shared by the desktop PKCS #11
provider and `pkcs11rs-tool`. It has one external dependency, `zeroize`, and no
dependency on PKCS #11, cryptography, or device persistence.

`request` starts the configured executable directly, sends the caller's title,
description, and field label, and returns a UTF-8 secret as
`Zeroizing<Vec<u8>>`. Every request starts a fresh subprocess. The client handles
protocol escaping, terminal options, cancellation, invalid responses, and child
process cleanup. It does not cache returned secrets or log protocol data.

Callers choose the executable and prompt text, coordinate concurrent prompts,
and map errors to their own API. On Unix, the caller's configured terminal takes
precedence over `/dev/tty`; other platforms omit that terminal option. The
current `TERM` is forwarded when representable as UTF-8.

The provider retains its configuration and prompt synchronization policy in
`src/pinentry.rs`. Its iOS build uses its own prompt boundary and has no
dependency on this subprocess client. The administration tool retains its
`PKCS11RS_PINENTRY` selection and private-key prompt wording. Secret lifetime
follows the [authentication secret retention policy](../../docs/authentication-secrets.md).

Run the crate's tests from the workspace root:

```console
cargo test --locked -p pinentry-client
```

Tests cover Assuan encoding and decoding, terminal selection, and a real process
exchange using `/bin/sh` on Unix. The crate is not currently published.
