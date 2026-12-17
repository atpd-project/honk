//! Taildrop file-receive handler (Tailscale PeerAPI `PUT /v0/put/{filename}`).

use std::io;
use std::path::{Path, PathBuf};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_TAILDROP_BYTES: usize = 256 * 1024 * 1024;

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

/// Handle a single Tailscale PeerAPI HTTP `PUT /v0/put/<filename>` upload stream.
pub async fn handle_peerapi_http<S>(mut stream: S, dest_dir: &Path) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        head_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if head_buf.len() > 16 * 1024 {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            return Ok(());
        }
    };

    let head = String::from_utf8_lossy(&head_buf[..header_end]);
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let Some(raw_name) = target.strip_prefix("/v0/put/") else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    };
    if method != "PUT" {
        let _ = stream
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }

    let content_len: usize = head
        .lines()
        .skip(1)
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    if content_len > MAX_TAILDROP_BYTES {
        let _ = stream
            .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }

    let mut body = head_buf[header_end..].to_vec();
    while body.len() < content_len {
        let need = (content_len - body.len()).min(16 * 1024);
        let start = body.len();
        body.resize(start + need, 0);
        let n = stream.read(&mut body[start..]).await?;
        if n == 0 {
            body.truncate(start);
            break;
        }
        body.truncate(start + n);
    }
    body.truncate(content_len);

    match write_taildrop_file(dest_dir, raw_name, &body) {
        Ok(_) => {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        }
        Err(_) => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    }
    Ok(())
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
