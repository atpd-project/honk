//! Unified outbound dialer modeled after sing-box `N.Dialer`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;
use tokio::net::{TcpStream, UdpSocket};

use crate::util::{
    SocketDialOptions, bypass_mark, connect_addr_with_options, connect_addrs_with_options,
    connect_with_options, marked_udp_socket_with_options,
};

/// Abstract dialer interface for TCP/UDP outbound connection establishment.
#[async_trait]
pub trait Dialer: Send + Sync {
    async fn dial_tcp(&self, addr: &str) -> io::Result<TcpStream>;
    async fn dial_tcp_addr(&self, addr: SocketAddr) -> io::Result<TcpStream>;
    async fn dial_tcp_addrs(&self, addrs: &[SocketAddr]) -> io::Result<TcpStream>;
    fn bind_udp_std(&self, ipv6: bool) -> io::Result<std::net::UdpSocket>;
    fn bind_udp(&self, bind_addr: SocketAddr) -> io::Result<UdpSocket>;
}

/// Concrete dialer carrying per-node socket options (`bind_interface`,
/// `inet4_bind_address`, `inet6_bind_address`, `routing_mark`, `connect_timeout`,
/// `tcp_fast_open`, `tcp_multi_path`, `udp_fragment`).
#[derive(Clone, Debug)]
pub struct OutboundDialer {
    socket: SocketDialOptions,
    connect_timeout: Duration,
}

impl Default for OutboundDialer {
    fn default() -> Self {
        Self {
            socket: SocketDialOptions {
                mark: Some(bypass_mark()),
                ..Default::default()
            },
            connect_timeout: Duration::from_secs(5),
        }
    }
}

impl OutboundDialer {
    /// Build a dialer for a proxy `Node`, inheriting `node.dialer` and `node.mark`
    /// and falling back to the global bypass mark and `default_timeout`.
    pub fn from_node(node: &Node, default_timeout: Duration) -> Self {
        Self::from_node_with_mark(node, None, default_timeout)
    }

    /// Build a dialer for a direct/routed flow where an explicit route/rule mark
    /// overrides `node.dialer.routing_mark` / `node.mark`.
    pub fn from_node_with_mark(
        node: &Node,
        explicit_mark: Option<u32>,
        default_timeout: Duration,
    ) -> Self {
        let d = &node.dialer;
        let connect_timeout = d
            .connect_timeout_ms()
            .map(Duration::from_millis)
            .unwrap_or(default_timeout);
        let mark = explicit_mark
            .or(d.routing_mark)
            .or(node.mark)
            .or_else(|| Some(bypass_mark()));
        Self {
            socket: SocketDialOptions {
                mark,
                bind_interface: d.bind_interface.clone(),
                bind_addr_v4: d.inet4_bind_address,
                bind_addr_v6: d.inet6_bind_address,
                tcp_fast_open: d.tcp_fast_open,
                tcp_multi_path: d.tcp_multi_path,
                udp_fragment: d.udp_fragment,
            },
            connect_timeout,
        }
    }

    #[cfg(test)]
    pub(crate) fn socket_options(&self) -> &SocketDialOptions {
        &self.socket
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Dial a proxy server TCP socket with `ProxyConnectFailure` provenance wrapping.
    pub(crate) async fn connect_proxy_tcp(&self, addr: &str) -> io::Result<TcpStream> {
        connect_with_options(addr, &self.socket, self.connect_timeout, true).await
    }

    /// Dial an already-resolved proxy server socket with `ProxyConnectFailure` provenance.
    pub(crate) async fn connect_proxy_addr(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        connect_addr_with_options(addr, &self.socket, self.connect_timeout, true).await
    }

    /// Create a fresh QUIC `quinn::Endpoint` bound with this dialer's socket options.
    pub fn quic_endpoint(
        &self,
        ipv6: bool,
        max_udp_payload_size: u16,
    ) -> io::Result<quinn::Endpoint> {
        crate::quic::client_endpoint_with_dialer(ipv6, max_udp_payload_size, self)
    }

    /// Whether this dialer applies any non-default socket binding/flags beyond bypass mark.
    pub fn has_custom_socket_options(&self) -> bool {
        self.socket.bind_interface.is_some()
            || self.socket.bind_addr_v4.is_some()
            || self.socket.bind_addr_v6.is_some()
            || self.socket.mark != Some(bypass_mark())
            || self.socket.udp_fragment.is_some()
    }
}

#[async_trait]
impl Dialer for OutboundDialer {
    async fn dial_tcp(&self, addr: &str) -> io::Result<TcpStream> {
        connect_with_options(addr, &self.socket, self.connect_timeout, false).await
    }

    async fn dial_tcp_addr(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        connect_addr_with_options(addr, &self.socket, self.connect_timeout, false).await
    }

    async fn dial_tcp_addrs(&self, addrs: &[SocketAddr]) -> io::Result<TcpStream> {
        connect_addrs_with_options(addrs, &self.socket, self.connect_timeout, false).await
    }

    fn bind_udp_std(&self, ipv6: bool) -> io::Result<std::net::UdpSocket> {
        let bind_addr = if ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        marked_udp_socket_with_options(bind_addr, &self.socket)
    }

    fn bind_udp(&self, bind_addr: SocketAddr) -> io::Result<UdpSocket> {
        let std_sock = marked_udp_socket_with_options(bind_addr, &self.socket)?;
        UdpSocket::from_std(std_sock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn from_node_resolves_mark_and_timeout_precedence() {
        let node = Node {
            mark: Some(100),
            dialer: honk_config::node::DialerOptions {
                routing_mark: Some(200),
                connect_timeout: Some("1500ms".into()),
                bind_interface: Some("lo".into()),
                inet4_bind_address: Some(Ipv4Addr::LOCALHOST),
                tcp_fast_open: true,
                tcp_multi_path: true,
                udp_fragment: Some(false),
                ..Default::default()
            },
            ..Default::default()
        };

        let dialer = OutboundDialer::from_node(&node, Duration::from_secs(5));
        assert_eq!(dialer.socket_options().mark, Some(200));
        assert_eq!(dialer.connect_timeout(), Duration::from_millis(1500));
        assert_eq!(
            dialer.socket_options().bind_interface.as_deref(),
            Some("lo")
        );
        assert!(dialer.socket_options().tcp_fast_open);
        assert!(dialer.socket_options().tcp_multi_path);
        assert_eq!(dialer.socket_options().udp_fragment, Some(false));
        assert!(dialer.has_custom_socket_options());

        let marked = OutboundDialer::from_node_with_mark(&node, Some(300), Duration::from_secs(5));
        assert_eq!(marked.socket_options().mark, Some(300));
    }

    #[tokio::test]
    async fn dialer_tcp_loopback_and_udp_bind_with_options() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, peer) = listener.accept().await.unwrap();
            assert_eq!(peer.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
            s.write_all(b"pong").await.unwrap();
        });

        let mut node = Node::default();
        node.dialer.inet4_bind_address = Some(Ipv4Addr::LOCALHOST);
        node.dialer.tcp_fast_open = true;
        node.dialer.udp_fragment = Some(false);
        let dialer = OutboundDialer::from_node(&node, Duration::from_secs(3));

        let mut stream = dialer.dial_tcp_addr(addr).await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        server.await.unwrap();

        let udp = dialer
            .bind_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            .unwrap();
        assert_eq!(
            udp.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }
}
