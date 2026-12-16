//! Runtime `wintun.dll` path resolution on Windows.
//!
//! Callers with an embedded `wintun.dll` (such as `honk-wintun`) pass the extracted
//! path via `TunOptions::wintun_path`; otherwise we look for `wintun.dll` beside
//! the running executable.

use std::io;
use std::path::PathBuf;

pub(crate) fn install() -> io::Result<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let side_by_side = dir.join("wintun.dll");
        if side_by_side.is_file() {
            return Ok(side_by_side);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "wintun.dll not found beside executable; set TunOptions::wintun_path or place signed wintun.dll next to the binary",
    ))
}
