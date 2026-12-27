//! Build script enforcing strict symbol hiding for `libecho_storage` cdylib so zero
//! `sqlite3_*` symbols leak into the host process (preventing system `libsqlite3.so` collision).

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=echo_storage.map");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" || target_os == "android" {
        let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let version_script = PathBuf::from(manifest_dir).join("echo_storage.map");
        println!("cargo:rustc-cdylib-link-arg=-Wl,--exclude-libs,ALL");
        println!(
            "cargo:rustc-cdylib-link-arg=-Wl,--version-script={}",
            version_script.display()
        );
    } else if target_os == "macos" || target_os == "ios" {
        if let Ok(out_dir) = env::var("OUT_DIR") {
            let exp_path = PathBuf::from(out_dir).join("echo_storage_darwin.exp");
            // Apple ld64 supports glob wildcards in `-exported_symbols_list` (with leading `_`).
            if fs::write(&exp_path, "_echo_storage_*\n").is_ok() {
                println!(
                    "cargo:rustc-cdylib-link-arg=-Wl,-exported_symbols_list,{}",
                    exp_path.display()
                );
            }
        }
    }
}
