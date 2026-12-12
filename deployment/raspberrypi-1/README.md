# Raspberry Pi connector

The `raspberrypi-1` service hosts virtual YubiHSM `99000002` with the
`firmware-full` profile. Its state lives under the unit's persistent
`StateDirectory`. Preserve that directory across service updates so enrolled
credentials and HSM objects survive.

## Install or update

Use the checked-in Linux AArch64 release binary from the canonical Git
checkout. Fetch the verified revision before installing. The Pi needs no Rust
toolchain for installation or operation.

Before enabling the forwarded listener, bootstrap the HSM over loopback
through SSH. Enroll both phone public keys with their public projections and
verify that key `0001` is limited to `get-opaque` with no delegated
capabilities. The service requires a nonempty state file at startup.

```sh
(cd prebuilt/aarch64 && sha256sum -c SHA256SUMS)
sudo install -m 0755 prebuilt/aarch64/pkcs11rs-connector /usr/local/bin/pkcs11rs-connector
sudo install -m 0644 deployment/raspberrypi-1/pkcs11rs-connector.service /etc/systemd/system/pkcs11rs-connector.service
sudo systemd-analyze verify /etc/systemd/system/pkcs11rs-connector.service
sudo systemctl daemon-reload
sudo systemctl enable pkcs11rs-connector
sudo systemctl restart pkcs11rs-connector
systemctl is-active pkcs11rs-connector
curl --fail http://127.0.0.1:12345/v1/devices
```

The inventory should report serial `99000002` as claimed. The test service
listens on IPv4 port `12345` and serves the embedded HSM with USB discovery
disabled. The lab port forward provides the HTTP endpoint used by the iOS
smoke apps.

## Update the prebuilt

Build on the Mac with the Rust `aarch64-unknown-linux-gnu` target, Zig 0.15.2,
and a sysroot containing Debian 13 ARM64 `libc6`, `libc6-dev`, `libgcc-s1`,
and `libgcc-14-dev`. Verify the package hashes against the APT index for the
target. The merged `/usr` sysroot needs the Pi's `/lib` to `usr/lib` symlink.

- Set `CC_aarch64_unknown_linux_gnu` to a wrapper that calls
  `zig cc -target aarch64-linux-gnu.2.28`. The wrapper drops any
  `--target=aarch64-unknown-linux-gnu` supplied by the Rust C build helper.
- Set `AR_aarch64_unknown_linux_gnu` to a wrapper that calls `zig ar`.
- Set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER` to a wrapper that calls
  `clang --target=aarch64-linux-gnu --sysroot=...` with
  `--gcc-install-dir` pointing at `usr/lib/gcc/aarch64-linux-gnu/14` inside
  the sysroot and `--ld-path` pointing at the Rust toolchain's `ld.lld`.
  This linker supports the Cortex-A53 erratum fix emitted by Rust.

```sh
cargo rustc --locked --release -p pkcs11rs-connector \
  --features firmware-full --target aarch64-unknown-linux-gnu -- -C strip=symbols
install -m 0755 target/aarch64-unknown-linux-gnu/release/pkcs11rs-connector \
  prebuilt/aarch64/pkcs11rs-connector
(cd prebuilt/aarch64 && shasum -a 256 pkcs11rs-connector > SHA256SUMS)
```

Commit the binary and checksum together before deploying the new revision.
