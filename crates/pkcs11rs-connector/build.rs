fn main() {
    // The Pi targets use Cortex-A53 r0p4. Only the linker knows the final page layout.
    if std::env::var("TARGET").as_deref() == Ok("aarch64-unknown-linux-gnu") {
        println!("cargo::rustc-link-arg-bin=pkcs11rs-connector=-Wl,--fix-cortex-a53-843419");
    }

    println!("cargo::rustc-check-cfg=cfg(embedded_virtual_yubihsm)");
    if [
        "CARGO_FEATURE_FIRMWARE_YUBIHSM2",
        "CARGO_FEATURE_FIRMWARE_PROTECTED_DERIVATION",
        "CARGO_FEATURE_FIRMWARE_FULL",
        "CARGO_FEATURE_TEST_FIRMWARE_PREFIXED_ECDH",
        "CARGO_FEATURE_TEST_FIRMWARE_SESSION_OBJECTS",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some())
    {
        println!("cargo::rustc-cfg=embedded_virtual_yubihsm");
    }
}
