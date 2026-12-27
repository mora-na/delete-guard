fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" {
        // Set 16 MiB main-thread stack on macOS executable only (proc-macro dylibs reject -stack_size).
        println!("cargo::rustc-link-arg-bin=delete-guard=-Wl,-stack_size,0x1000000");
    }
}
