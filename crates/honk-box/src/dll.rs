//! Single-binary `wintun.dll` resolution & SHA-256 verified extraction.
//!
//! Resolution order on Windows:
//! 1. Side-by-side `<exe_dir>/wintun.dll` (allows explicit user override).
//! 2. Embedded official WHQL-signed `wintun.dll` (`HONK_WINTUN_DLL` at build time),
//!    extracted once into `%LOCALAPPDATA%\honk\wintun.dll` with SHA-256 verification.

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

#[cfg(honk_embedded_wintun)]
const EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wintun.dll"));

/// Resolve the path to `wintun.dll` (side-by-side override or extracted embedded copy).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn resolve_wintun_dll_path() -> anyhow::Result<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let side_by_side = dir.join("wintun.dll");
        if side_by_side.is_file() {
            return Ok(side_by_side);
        }
    }

    #[cfg(honk_embedded_wintun)]
    {
        let cache_dir = default_cache_dir();
        let target = cache_dir.join("wintun.dll");
        ensure_extracted_bytes(&target, EMBEDDED_WINTUN_DLL)?;
        return Ok(target);
    }

    #[cfg(not(honk_embedded_wintun))]
    {
        anyhow::bail!(
            "wintun.dll not found next to executable and binary was built without HONK_WINTUN_DLL; \
             place official signed wintun.dll beside honk.exe"
        )
    }
}

#[cfg(honk_embedded_wintun)]
fn default_cache_dir() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA")
        && !local_app_data.trim().is_empty()
    {
        return PathBuf::from(local_app_data).join("honk");
    }
    std::env::temp_dir().join("honk")
}

/// Write `bytes` to `target` atomically only when `target` is absent or its
/// SHA-256 digest differs from `bytes`.
#[cfg_attr(not(any(honk_embedded_wintun, test)), allow(dead_code))]
pub fn ensure_extracted_bytes(target: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let expected = Sha256::digest(bytes);
    if let Ok(existing) = fs::read(target)
        && Sha256::digest(&existing) == expected
    {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension("dll.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_verifies_sha256_idempotently() {
        let dir = std::env::temp_dir().join(format!("honk-wintun-test-{}", std::process::id()));
        let target = dir.join("wintun.dll");
        let payload = b"mock-signed-wintun-dll-payload";
        ensure_extracted_bytes(&target, payload).unwrap();
        assert_eq!(fs::read(&target).unwrap(), payload);
        // Second call is a verified no-op.
        ensure_extracted_bytes(&target, payload).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
