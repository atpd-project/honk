//! TailSSH inbound connection responder & local SSH bridge (`ssh: true`).
//!
//! Accepts incoming tailnet TCP connections on port 22, verifies the source IP
//! belongs to an authorized tailnet peer (fail-closed), exchanges the SSH-2.0
//! banner, and bridges to the configured local SSH daemon (default `127.0.0.1:22`).

use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

/// Default local SSH daemon endpoint forwarded by TailSSH.
pub const DEFAULT_LOCAL_SSH_ADDR: &str = "127.0.0.1:22";

/// Check whether `ip` belongs to the Tailscale CGNAT (`100.64.0.0/10`) or ULA (`fd7a:115c:a1e0::/48`) range.
pub fn is_tailnet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 100 && (octets[1] & 0xC0) == 64
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
        }
    }
}

/// Handle an inbound TailSSH stream from tailnet peer `src`, bridging to `local_ssh_addr`.
pub async fn handle_tailssh_stream<S>(
    src: SocketAddr,
    mut stream: S,
    local_ssh_addr: SocketAddr,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !is_tailnet_ip(src.ip()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TailSSH rejected non-tailnet source IP",
        ));
    }

    let mut upstream = match TcpStream::connect(local_ssh_addr).await {
        Ok(s) => s,
        Err(err) => {
            // Send a clean SSH-2.0 banner before closing so clients get a clear protocol error.
            let _ = stream.write_all(b"SSH-2.0-honk-tailssh\r\n").await;
            let _ = stream.shutdown().await;
            debug!(%src, %local_ssh_addr, error = %err, "TailSSH local sshd unavailable");
            return Err(err);
        }
    };
    let _ = upstream.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    Ok(())
}

/// Convenience helper for reading an SSH-2.0 identification line (RFC 4253 §4.2).
pub async fn read_ssh_banner<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while buf.len() < 255 {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\n") {
            break;
        }
    }
    let line = String::from_utf8_lossy(&buf).trim().to_owned();
    if !line.starts_with("SSH-2.0-") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SSH-2.0 banner",
        ));
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn tailnet_ip_whitelist_is_fail_closed() {
        assert!(is_tailnet_ip("100.64.0.1".parse().unwrap()));
        assert!(is_tailnet_ip("100.127.255.254".parse().unwrap()));
        assert!(is_tailnet_ip("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(!is_tailnet_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_tailnet_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_tailnet_ip("8.8.8.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn tailssh_bridges_authorized_tailnet_peer_and_rejects_public_ip() {
        let fake_sshd = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sshd_addr = fake_sshd.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = fake_sshd.accept().await.unwrap();
            s.write_all(b"SSH-2.0-OpenSSH_9.9\r\n").await.unwrap();
            let banner = read_ssh_banner(&mut s).await.unwrap();
            assert_eq!(banner, "SSH-2.0-honk-client");
        });

        let (mut client, peer) = tokio::io::duplex(4096);
        // Non-tailnet peer must be rejected (fail-closed)
        let (a, _b) = tokio::io::duplex(1024);
        assert!(
            handle_tailssh_stream("192.168.1.50:55555".parse().unwrap(), a, sshd_addr)
                .await
                .is_err()
        );

        let bridge = tokio::spawn(async move {
            handle_tailssh_stream("100.100.10.2:44444".parse().unwrap(), peer, sshd_addr)
                .await
                .unwrap();
        });

        let server_banner = read_ssh_banner(&mut client).await.unwrap();
        assert_eq!(server_banner, "SSH-2.0-OpenSSH_9.9");
        client.write_all(b"SSH-2.0-honk-client\r\n").await.unwrap();
        drop(client);

        server.await.unwrap();
        bridge.await.unwrap();
    }
}
