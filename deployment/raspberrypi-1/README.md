# Raspberry Pi connector

The `raspberrypi-1` service hosts virtual YubiHSM `99000002` with the
`firmware-full` profile. Its state lives under the unit's persistent
`StateDirectory`. Preserve that directory across service updates so enrolled
credentials and HSM objects survive.

## Install or update

Use the checked-in Linux AArch64 release binary from the canonical Git
checkout. Fetch the verified revision before installing. Both lab Pis use
the same binary.
The service file and serial below are specific to `raspberrypi-1`. On
`raspberrypi-2`, preserve that host's own unit, serial and state directory.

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

Build on `ubuntu4` from clean, published revisions of the
[required sibling checkouts](../../README.md#build). The Pis have insufficient
memory for this Rust build. Use the Linux AArch64 target and select
`firmware-full` for the embedded HSM. Both Pis use Cortex-A53 r0p4.

Run Cargo from this workspace so it loads the [target settings](../../.cargo/config.toml).
For `aarch64-unknown-linux-gnu`, two independent workarounds apply.

- **835769** — Cargo requests `+fix-cortex-a53-835769` for Rust code compiled
  for this target, including dependencies. LLVM separates memory accesses
  from certain 64-bit multiply-accumulate instructions. This does not rewrite
  precompiled libraries or handwritten assembly. Cargo also sets
  `CFLAGS_aarch64_unknown_linux_gnu` for C sources built by `ring`. If you
  override those flags, preserve `-mfix-cortex-a53-835769`.
- **843419** — The [connector build script](../../crates/pkcs11rs-connector/build.rs)
  passes `--fix-cortex-a53-843419` to the linker to handle sequences that
  depend on page layout. Use a GCC or Clang driver with GNU ld or LLD.

`RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` override the Cargo target flags.
If setting either, include `-Ctarget-feature=+fix-cortex-a53-835769`.
Rust 1.101 warns that this LLVM feature is unstable but passes it through.
After toolchain changes, check the compiler arguments with `cargo rustc -vv`
and verify the generated instructions against
[Arm's errata notice, pages 20–21](https://documentation-service.arm.com/static/5fa29fddb209f547eebd361d#page=20).

```sh
cargo rustc --locked --release -p pkcs11rs-connector \
  --features firmware-full --target aarch64-unknown-linux-gnu -- -C strip=symbols
cd target/aarch64-unknown-linux-gnu/release
sha256sum pkcs11rs-connector
```

Transfer the binary to a staging path on the Mac and set `ARTIFACT` to
that path. From the canonical repository root, install the artifact and
compare its checksum with the build host's output.

```sh
install -m 0755 "$ARTIFACT" prebuilt/aarch64/pkcs11rs-connector
(cd prebuilt/aarch64 && shasum -a 256 pkcs11rs-connector > SHA256SUMS)
cat prebuilt/aarch64/SHA256SUMS
```

Commit the binary and checksum together. Record the source revisions in
the commit message because the embedded core comes from a sibling checkout.
Push the verified commit and update each Pi through Git before installing.
Verify the checksum, service status and expected serial on each host.

To identify the source revisions and toolchain for the checked-in artifact,
run `git log -1 --format=%B -- prebuilt/aarch64/pkcs11rs-connector`.
