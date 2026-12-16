//! Process-name (`pname`) lookup for accepted connections on Windows using
//! `iphlpapi.dll` (`GetExtendedTcpTable` / `GetExtendedUdpTable`) and
//! `kernel32.dll` (`OpenProcess` / `QueryFullProcessImageNameW`).

use std::net::SocketAddr;

/// Look up the executable basename (e.g. `"chrome.exe"`) owning `local_addr`.
#[cfg(windows)]
pub fn lookup_process_name(local_addr: SocketAddr, is_udp: bool) -> Option<String> {
    let pid = if is_udp {
        find_udp_pid(local_addr)?
    } else {
        find_tcp_pid(local_addr)?
    };
    pid_to_process_name(pid)
}

#[cfg(not(windows))]
pub fn lookup_process_name(_local_addr: SocketAddr, _is_udp: bool) -> Option<String> {
    None
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::net::{IpAddr, SocketAddr};
    use std::path::Path;

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const UDP_TABLE_OWNER_PID: u32 = 1;
    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcpRowOwnerPid {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcp6RowOwnerPid {
        local_addr: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        remote_addr: [u8; 16],
        remote_scope_id: u32,
        remote_port: u32,
        state: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdpRowOwnerPid {
        local_addr: u32,
        local_port: u32,
        owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdp6RowOwnerPid {
        local_addr: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        owning_pid: u32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;

        fn GetExtendedUdpTable(
            p_udp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    fn port_from_dw(dw: u32) -> u16 {
        u16::from_be((dw & 0xffff) as u16)
    }

    pub(super) fn find_tcp_pid(local: SocketAddr) -> Option<u32> {
        let af = match local.ip() {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        let mut size: u32 = 0;
        let rc = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc != NO_ERROR {
            return None;
        }
        let count = u32::from_ne_bytes(buf[..4].try_into().ok()?) as usize;
        match local.ip() {
            IpAddr::V4(v4) => {
                let target_ip = u32::from_ne_bytes(v4.octets());
                let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
                for i in 0..count {
                    let off = 4 + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<MibTcpRowOwnerPid>())
                    };
                    if port_from_dw(row.local_port) == local.port()
                        && (row.local_addr == target_ip || row.local_addr == 0)
                    {
                        return Some(row.owning_pid);
                    }
                }
            }
            IpAddr::V6(v6) => {
                let target_ip = v6.octets();
                let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
                for i in 0..count {
                    let off = 4 + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<MibTcp6RowOwnerPid>())
                    };
                    if port_from_dw(row.local_port) == local.port()
                        && (row.local_addr == target_ip || row.local_addr == [0u8; 16])
                    {
                        return Some(row.owning_pid);
                    }
                }
            }
        }
        None
    }

    pub(super) fn find_udp_pid(local: SocketAddr) -> Option<u32> {
        let af = match local.ip() {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        let mut size: u32 = 0;
        let rc = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                af,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                af,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc != NO_ERROR {
            return None;
        }
        let count = u32::from_ne_bytes(buf[..4].try_into().ok()?) as usize;
        match local.ip() {
            IpAddr::V4(v4) => {
                let target_ip = u32::from_ne_bytes(v4.octets());
                let row_size = std::mem::size_of::<MibUdpRowOwnerPid>();
                for i in 0..count {
                    let off = 4 + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<MibUdpRowOwnerPid>())
                    };
                    if port_from_dw(row.local_port) == local.port()
                        && (row.local_addr == target_ip || row.local_addr == 0)
                    {
                        return Some(row.owning_pid);
                    }
                }
            }
            IpAddr::V6(v6) => {
                let target_ip = v6.octets();
                let row_size = std::mem::size_of::<MibUdp6RowOwnerPid>();
                for i in 0..count {
                    let off = 4 + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off).cast::<MibUdp6RowOwnerPid>())
                    };
                    if port_from_dw(row.local_port) == local.port()
                        && (row.local_addr == target_ip || row.local_addr == [0u8; 16])
                    {
                        return Some(row.owning_pid);
                    }
                }
            }
        }
        None
    }

    pub(super) fn pid_to_process_name(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut wide = vec![0u16; 1024];
        let mut len = wide.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, wide.as_mut_ptr(), &mut len) };
        unsafe { CloseHandle(handle) };
        if ok == 0 || len == 0 {
            return None;
        }
        let path_str = String::from_utf16_lossy(&wide[..len as usize]);
        Path::new(&path_str)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned)
    }
}

#[cfg(windows)]
use win::{find_tcp_pid, find_udp_pid, pid_to_process_name};
