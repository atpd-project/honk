//! Build script for honk-ebpf-runtime.
//!
//! When the `ebpf` feature is enabled, ensures the eBPF object file is available
//! and copies it into `OUT_DIR` so `lib.rs` can embed it via `include_bytes!`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(feature = "ebpf")]
    embed_ebpf_object();
}

#[cfg(feature = "ebpf")]
fn embed_ebpf_object() {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    // A shared target can reuse a build-script binary compiled in another checkout.
    let manifest_dir = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("Cargo must provide CARGO_MANIFEST_DIR"),
    );
    let ebpf_crate = manifest_dir.join("../honk-ebpf");
    let ebpf_common_crate = manifest_dir.join("../honk-ebpf-common");
    let ebpf_target = ebpf_crate.join("target/bpfel-unknown-none/release/honk-ebpf");
    let toolchain_file = ebpf_crate.join("rust-toolchain.toml");
    println!("cargo:rerun-if-changed={}", toolchain_file.display());
    let toolchain =
        std::fs::read_to_string(&toolchain_file).expect("failed to read eBPF rust-toolchain.toml");
    let channel = toolchain
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(key, _)| key.trim() == "channel")
        .and_then(|(_, value)| value.trim().strip_prefix('"')?.strip_suffix('"'))
        .filter(|channel| !channel.is_empty())
        .expect("eBPF rust-toolchain.toml must contain a quoted channel");

    /// aya refuses objects without a `.BTF` section ("no BTF parsed for
    /// object"). Cheap guard: section names live verbatim in the section
    /// header string table, so a byte search for the NUL-terminated name is
    /// sufficient.
    fn object_has_btf(path: &Path) -> bool {
        std::fs::read(path)
            .map(|data| {
                data.windows(5).any(|w| w == b".BTF\0") || data.windows(5).any(|w| w == b".BTF.")
            })
            .unwrap_or(false)
    }

    /// Remove DWARF `.debug_*` / `.rel.debug_*` sections from the embedded eBPF
    /// object when `rust-objcopy` is installed, keeping `.BTF` and `.BTF.ext`.
    fn strip_ebpf_dwarf(channel: &str, obj: &Path) {
        let Ok(sysroot_out) = Command::new("rustc")
            .arg(format!("+{channel}"))
            .args(["--print", "sysroot"])
            .env_remove("RUSTC")
            .output()
        else {
            return;
        };
        if !sysroot_out.status.success() {
            return;
        }
        let sysroot = PathBuf::from(String::from_utf8_lossy(&sysroot_out.stdout).trim());
        let lib_dir = sysroot.join("lib");
        let rustlib_bin = sysroot.join("lib/rustlib");
        let Ok(entries) = std::fs::read_dir(&rustlib_bin) else {
            return;
        };
        let Some(objcopy) = entries
            .flatten()
            .map(|entry| entry.path().join("bin/rust-objcopy"))
            .find(|candidate| candidate.is_file())
        else {
            return;
        };
        let ld_path = match std::env::var_os("LD_LIBRARY_PATH") {
            Some(existing) => {
                let mut combined = lib_dir.into_os_string();
                combined.push(":");
                combined.push(existing);
                combined
            }
            None => lib_dir.into_os_string(),
        };
        let _ = Command::new(objcopy)
            .args(["--remove-section=.debug_*", "--remove-section=.rel.debug_*"])
            .arg(obj)
            .env("LD_LIBRARY_PATH", ld_path)
            .status();
    }

    /// Newest mtime under `dir` (recursive). The eBPF object is built by a
    /// separate cargo invocation, so cargo's own change tracking never
    /// rebuilds it — without this check a stale object from hours ago gets
    /// embedded while the sources have moved on (observed twice: missing maps
    /// at runtime while the build looks green).
    fn newest_mtime(dir: &Path) -> Option<std::time::SystemTime> {
        if dir.is_file() {
            return dir.metadata().ok()?.modified().ok();
        }
        let mut newest = None;
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).ok()?.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if let Ok(meta) = path.metadata()
                    && let Ok(mtime) = meta.modified()
                    && newest.is_none_or(|n| mtime > n)
                {
                    newest = Some(mtime);
                }
            }
        }
        newest
    }

    fn object_stale(obj: &Path, src_dirs: &[&Path]) -> bool {
        let Ok(obj_mtime) = obj.metadata().and_then(|m| m.modified()) else {
            return true;
        };
        src_dirs
            .iter()
            .filter_map(|d| newest_mtime(d))
            .any(|src_mtime| src_mtime > obj_mtime)
    }

    let candidates = [
        ebpf_target.clone(),
        manifest_dir.join("../../target/honk-core.o"),
    ];

    let obj = candidates.iter().find(|p| p.exists()).cloned();
    let src_dirs = [
        ebpf_crate.join("src"),
        ebpf_common_crate.join("src"),
        toolchain_file,
    ];

    let obj = match obj {
        Some(p)
            if object_has_btf(&p)
                // A restored object may have a newer mtime than the changed pin.
                && std::fs::read_to_string(p.with_extension("toolchain"))
                    .is_ok_and(|built_channel| built_channel == channel)
                && !object_stale(
                    &p.with_extension("toolchain"),
                    &[manifest_dir.join("build.rs").as_path()],
                )
                && !object_stale(
                    &p,
                    &src_dirs.iter().map(|d| d.as_path()).collect::<Vec<_>>(),
                ) =>
        {
            println!("cargo:rerun-if-changed={}", p.display());
            p
        }
        stale => {
            if let Some(p) = &stale
                && p.exists()
                && object_has_btf(p)
            {
                println!(
                    "cargo:warning=eBPF object at {} has stale sources or toolchain — rebuilding with {channel}",
                    p.display()
                );
            }
            // Missing, or stale without .BTF (e.g. built while an environment
            // RUSTFLAGS overrode crates/honk-ebpf/.cargo/config.toml): (re)build.
            println!("cargo:warning=Building eBPF object with {channel}...");
            let status = {
                let mut command = Command::new("cargo");
                for (key, _) in std::env::vars_os() {
                    if key.as_encoded_bytes().starts_with(b"CARGO_PROFILE_") {
                        command.env_remove(key);
                    }
                }
                command
            }
            .arg(format!("+{channel}"))
            .args([
                "build",
                "--release",
                "-Zbuild-std=core",
                "--target",
                "bpfel-unknown-none",
            ])
            // Cargo exports its absolute host rustc path to build scripts.
            // Let the selected nightly resolve its own compiler and sysroot.
            .env_remove("RUSTC")
            // An inherited RUSTFLAGS would override the crate's
            // .cargo/config.toml rustflags (--btf, debuginfo) and silently
            // produce a BTF-less object again.
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            // Parent workspace analysis must not turn this separate build into clippy.
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .env_remove("CLIPPY_ARGS")
            .env("CARGO_TARGET_DIR", ebpf_crate.join("target"))
            .current_dir(&ebpf_crate)
            .status()
            .expect("failed to build eBPF object");

            if !status.success() {
                panic!(
                    "eBPF build failed. Build manually:\n  \
                     cd crates/honk-ebpf && cargo +{channel} build --release \
                     -Zbuild-std=core --target bpfel-unknown-none"
                );
            }
            strip_ebpf_dwarf(channel, &ebpf_target);
            if !object_has_btf(&ebpf_target) {
                panic!(
                    "eBPF object at {} has no .BTF section — aya cannot load it. \
                     Rebuild manually:\n  \
                     cd crates/honk-ebpf && cargo +{channel} build --release \
                     -Zbuild-std=core --target bpfel-unknown-none",
                    ebpf_target.display()
                );
            }
            std::fs::write(ebpf_target.with_extension("toolchain"), channel)
                .expect("failed to record eBPF object toolchain");
            println!("cargo:rerun-if-changed={}", ebpf_target.display());
            ebpf_target
        }
    };

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let dest = out_dir.join("honk-ebpf.o");
    std::fs::copy(&obj, &dest)
        .unwrap_or_else(|e| panic!("copy {} -> {}: {}", obj.display(), dest.display(), e));

    println!(
        "cargo:rerun-if-changed={}",
        ebpf_crate.join("src").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        ebpf_common_crate.join("src").display()
    );
    println!("cargo:rustc-env=HONK_EBPF_OBJECT={}", dest.display());
    println!(
        "cargo:warning=eBPF object embedded ({} bytes)",
        obj.metadata().map(|m| m.len()).unwrap_or(0)
    );
}
