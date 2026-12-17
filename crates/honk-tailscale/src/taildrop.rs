//! Taildrop file-receive handler (Tailscale PeerAPI `PUT /v0/put/{filename}`).

use std::io;
use std::path::{Path, PathBuf};

/// Sanitize a Taildrop target filename against path traversal and control chars.
///
/// Allows only single-segment basenames with ASCII printable characters excluding
/// `/` and `\` and rejects `.` / `..`.
pub fn sanitize_taildrop_filename(raw: &str) -> io::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.len() > 255
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Taildrop filename",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Atomically persist a received Taildrop payload into `dest_dir/<filename>` via
/// a sibling `.part` file + rename.
pub fn write_taildrop_file(dest_dir: &Path, filename: &str, payload: &[u8]) -> io::Result<PathBuf> {
    let safe_name = sanitize_taildrop_filename(filename)?;
    std::fs::create_dir_all(dest_dir)?;
    let final_path = dest_dir.join(&safe_name);
    let tmp_path = dest_dir.join(format!(".{safe_name}.honk-taildrop.part"));
    std::fs::write(&tmp_path, payload)?;
    std::fs::rename(&tmp_path, &final_path)?;
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn taildrop_sanitizes_traversal_and_writes_atomically() {
        assert!(sanitize_taildrop_filename("../etc/passwd").is_err());
        assert!(sanitize_taildrop_filename("a/b").is_err());
        assert!(sanitize_taildrop_filename("a\\b").is_err());
        assert!(sanitize_taildrop_filename("..").is_err());
        assert!(sanitize_taildrop_filename("").is_err());
        assert_eq!(
            sanitize_taildrop_filename("report.pdf").unwrap(),
            "report.pdf"
        );

        let dir = std::env::temp_dir().join(format!("honk-taildrop-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let written = write_taildrop_file(&dir, "hello.txt", b"taildrop-data").unwrap();
        assert_eq!(std::fs::read(&written).unwrap(), b"taildrop-data");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
