use super::*;

/// tun-rs answers from wintun's rings without drawing on Tokio's cooperative budget, which only
/// its wait on an empty read ring does (`vendor/tun-rs/src/async_device/windows/mod.rs`,
/// `poll_recv`, `poll_send`). The driver ends a busy pass on that budget, so each call draws one
/// unit, as Tokio's own I/O does.
impl Device for TunDevice {
    const BATCH: usize = 32;

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let budget = ready!(tokio::task::coop::poll_proceed(cx));
        let read = ready!(self.inner.poll_recv(cx, buf));
        budget.made_progress();
        Poll::Ready(read)
    }

    fn poll_send(&self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        let budget = ready!(tokio::task::coop::poll_proceed(cx));
        let sent = ready!(self.inner.poll_send(cx, packet));
        budget.made_progress();
        Poll::Ready(sent)
    }

    fn try_send_parts(&self, parts: &[IoSlice<'_>], segment: u16) -> io::Result<usize> {
        if segment != 0 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.inner.try_send_vectored(parts)
    }

    fn poll_recv_batch(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        stride: usize,
        lens: &mut [usize],
    ) -> Poll<io::Result<usize>> {
        if lens.is_empty() || stride == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut slots = buf.chunks_exact_mut(stride);
        let Some(first_slot) = slots.next() else {
            return Poll::Ready(Ok(0));
        };
        let Some((first_len, rest_lens)) = lens.split_first_mut() else {
            return Poll::Ready(Ok(0));
        };
        let budget = ready!(tokio::task::coop::poll_proceed(cx));
        let first = match ready!(self.inner.poll_recv(cx, first_slot)) {
            Ok(n) => n,
            Err(err) => return Poll::Ready(Err(err)),
        };
        *first_len = first;
        let mut count = 1usize;
        for (slot, out_len) in slots.zip(rest_lens.iter_mut()) {
            match self.inner.try_recv(slot) {
                Ok(n) => {
                    *out_len = n;
                    count += 1;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        budget.made_progress();
        Poll::Ready(Ok(count))
    }

    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        packets: &[&[u8]],
        failed: &mut usize,
    ) -> Poll<usize> {
        let Some(&first) = packets.first() else {
            return Poll::Ready(0);
        };
        let budget = ready!(tokio::task::coop::poll_proceed(cx));
        match ready!(self.inner.poll_send(cx, first)) {
            Ok(_) => {}
            Err(_) => *failed += 1,
        }
        let mut consumed = 1usize;
        for &packet in packets.iter().skip(1) {
            match self.inner.try_send(packet) {
                Ok(_) => consumed += 1,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    *failed += 1;
                    consumed += 1;
                }
            }
        }
        budget.made_progress();
        Poll::Ready(consumed)
    }
}

/// The interface resolves through the DNS hijack address only with `auto-route`, as in sing-tun.
pub(super) fn set_windows_dns(
    device: &tun_rs::AsyncDevice,
    options: &TunOptions,
) -> io::Result<()> {
    for (addresses, is_v4) in [
        (&options.inet4_address, true),
        (&options.inet6_address, false),
    ] {
        let Some(first) = addresses.first() else {
            continue;
        };
        match first.next_host().filter(|_| options.auto_route) {
            Some(server) => device.set_dns_servers(&[server])?,
            None => device.clear_dns_servers(is_v4)?,
        }
    }
    Ok(())
}

pub(super) fn wintun_path(options: &TunOptions) -> io::Result<String> {
    let path = match &options.wintun_path {
        Some(path) => path.clone(),
        None => crate::wintun::install()?,
    };
    Ok(path.to_string_lossy().into_owned())
}

/// Adds the IPv4 prefixes after the first through IP Helper, as tun-rs does for IPv6
/// (`vendor/tun-rs/src/platform/windows/ffi.rs`, `add_address`); tun-rs reaches it for IPv4
/// only through its `address-management` feature.
pub(super) fn add_ipv4_addresses(
    index: u32,
    prefixes: &[crate::options::Prefix],
) -> io::Result<()> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, IpDadStatePreferred, SOCKADDR_IN,
    };

    for prefix in prefixes.iter().skip(1) {
        let std::net::IpAddr::V4(addr) = prefix.addr() else {
            continue;
        };
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        #[allow(unsafe_code, reason = "IP Helper fills the row's defaults")]
        // SAFETY: `row` is a valid, writable MIB_UNICASTIPADDRESS_ROW.
        unsafe {
            InitializeUnicastIpAddressEntry(&mut row);
        }
        row.InterfaceIndex = index;
        row.Address.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(addr.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        row.OnLinkPrefixLength = prefix.len();
        row.DadState = IpDadStatePreferred;
        #[allow(unsafe_code, reason = "IP Helper adds the address")]
        // SAFETY: `row` was initialized above and outlives the call, which only reads it.
        let status = unsafe { CreateUnicastIpAddressEntry(&row) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
    }
    Ok(())
}
