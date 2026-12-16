//! Self-contained runtime, address, flow, DNS hijack, and platform primitives used by `honk-tun`.

use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite};

pub mod dns_relay;
#[cfg(target_os = "macos")]
mod msg_x;
pub mod process;
pub mod sparse;
pub mod task;
#[cfg(target_os = "macos")]
pub mod utun;

pub use honk_netstack::compat::{SocketObserver, sync};
pub use process::run_quiet;
pub use sparse::SparseBuf;
pub use task::Tasks;
#[cfg(target_os = "macos")]
pub use utun::{UTUN_BATCH, UTUN_BATCH_FRAME, utun_recv_batch, utun_send_batch, utun_tune};

#[cfg(target_os = "macos")]
pub(crate) static SPAWN_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub mod packet {
    /// Maximum datagrams received in a single UDP reply batch.
    pub const RECV_MAX: usize = 32;
}

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + ?Sized> AsyncReadWrite for T {}

pub type BoxStream = Box<dyn AsyncReadWrite>;

pub type SendFuture<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

pub type IcmpAnswer = Box<dyn FnOnce() + Send>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    Socket(SocketAddr),
    Domain(String, u16),
}

impl Address {
    pub fn port(&self) -> u16 {
        match self {
            Address::Socket(addr) => addr.port(),
            Address::Domain(_, port) => *port,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Address::Socket(addr) => Some(addr.ip()),
            Address::Domain(..) => None,
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Socket(addr) => write!(f, "{addr}"),
            Address::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(addr: SocketAddr) -> Self {
        Address::Socket(addr)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub network: Network,
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InboundKind {
    Tun,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundInfo {
    pub kind: InboundKind,
    pub name: Arc<str>,
    pub addr: Option<SocketAddr>,
}

impl InboundInfo {
    pub fn new(kind: InboundKind) -> Self {
        Self {
            kind,
            name: Arc::from(""),
            addr: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FlowMeta {
    pub dscp: u8,
    pub network: Network,
    pub inbound: InboundInfo,
    pub src: SocketAddr,
    pub dst: Address,
}

#[derive(Clone, Debug)]
pub struct UdpFlow<'a> {
    pub inbound: &'a InboundInfo,
    pub src: SocketAddr,
    pub conn: u64,
    pub dst: Address,
    pub dscp: u8,
}

pub enum UdpPayload<'a> {
    Borrowed(&'a [u8]),
}

impl<'a> UdpPayload<'a> {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            UdpPayload::Borrowed(slice) => slice,
        }
    }
}

pub trait FlowHandler: Send + Sync + 'static {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream);
    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>);

    fn handle_icmp(&self, _dst: IpAddr, _message: &[u8], _answer: IcmpAnswer) -> bool {
        false
    }

    fn udp_round(&self, round: &mut dyn FnMut()) {
        round();
    }
}

pub trait UdpReply: Send + Sync + 'static {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>>;

    fn write_back<'a>(&'a self, payload: &'a [u8], from: &'a Address) -> SendFuture<'a> {
        Box::pin(poll_fn(move |cx| self.poll_write_back(cx, payload, from)))
    }

    fn session_ended(&self) {}

    fn open_session(&self) -> Option<Arc<dyn UdpReply>> {
        None
    }

    fn adopt(&self, source: Arc<dyn ReplySource>) -> Result<(), Arc<dyn ReplySource>> {
        Err(source)
    }
}

pub trait ReplySource: Send + Sync + 'static {
    fn poll_replies(&self, cx: &mut Context<'_>, out: &mut dyn ReplyOut) -> Poll<Replies>;
    fn watch(&self, _watcher: &dyn SocketWatcher) {}
}

pub trait SocketWatch: Send + Sync {
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn try_read(&self, read: &mut dyn FnMut() -> io::Result<usize>) -> io::Result<usize>;
}

pub trait SocketWatcher {
    fn watch(&self, socket: Arc<std::net::UdpSocket>) -> io::Result<Arc<dyn SocketWatch>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replies {
    Received,
    Drained,
    Ended,
}

pub trait ReplyOut {
    fn room(&mut self) -> usize;
    fn fits(&mut self, len: usize) -> bool;
    fn put(&mut self, payload: &[u8], from: &Address) -> io::Result<()>;
}

#[cfg(windows)]
pub struct DefaultInterface {
    pub index: u32,
}

#[cfg(windows)]
pub fn default_interface(excluded: &[String]) -> Option<DefaultInterface> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias, GetBestInterface,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH};

    let mut index: u32 = 0;
    // Query best route to 1.1.1.1 in network byte order.
    let dest = u32::from_ne_bytes([1, 1, 1, 1]);
    // SAFETY: `index` is a valid out pointer.
    if unsafe { GetBestInterface(dest, &mut index) } != NO_ERROR || index == 0 {
        return None;
    }
    if !excluded.is_empty() {
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: valid out pointer.
        if unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } == NO_ERROR {
            let mut alias = [0u16; IF_MAX_STRING_SIZE as usize + 1];
            // SAFETY: valid writable buffer with exact length.
            if unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) }
                == NO_ERROR
            {
                let name = String::from_utf16_lossy(
                    alias.split(|&unit| unit == 0).next().unwrap_or_default(),
                );
                if excluded.iter().any(|ex| ex.eq_ignore_ascii_case(&name)) {
                    return None;
                }
            }
        }
    }
    Some(DefaultInterface { index })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) async fn in_test_process<F: Future<Output = ()>>(name: &str, body: F) {
    const ENV: &str = "HONK_TUN_TEST_CHILD";
    if std::env::var(ENV).as_deref() == Ok(name) {
        body.await;
        return;
    }
    let executable = std::env::current_exe().unwrap();
    let status = std::process::Command::new(executable)
        .args(["--exact", name, "--test-threads=1", "--nocapture"])
        .env(ENV, name)
        .status()
        .unwrap();
    assert!(status.success(), "child test {name} failed: {status}");
}
