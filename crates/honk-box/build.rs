use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(honk_embedded_wintun)");
    println!("cargo:rerun-if-env-changed=HONK_WINTUN_DLL");

    if let Ok(raw_path) = env::var("HONK_WINTUN_DLL") {
        let src = PathBuf::from(raw_path.trim());
        if !src.as_os_str().is_empty() {
            println!("cargo:rerun-if-changed={}", src.display());
            let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
            let dst = out_dir.join("wintun.dll");
            fs::copy(&src, &dst).unwrap_or_else(|err| {
                panic!(
                    "failed to copy HONK_WINTUN_DLL '{}' to '{}': {err}",
                    src.display(),
                    dst.display()
                )
            });
            println!("cargo:rustc-cfg=honk_embedded_wintun");
        }
    }
}
