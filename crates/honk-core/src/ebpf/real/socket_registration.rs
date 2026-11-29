//! Register only this process's live sockets in native socket-local storage.

use std::io;
use std::os::fd::{AsFd, BorrowedFd};

use aya::maps::{Map, MapData, MapError, SkStorage};
use honk_ebpf_common::SocketIdentity;
use honk_outbound::util::SocketRegistrar;
use parking_lot::Mutex;

pub(super) struct OwnedSocketRegistrar {
    storage: Mutex<SkStorage<MapData, SocketIdentity>>,
    pid: u32,
}

impl OwnedSocketRegistrar {
    pub(super) fn from_map(map: &Map) -> anyhow::Result<Self> {
        let original = super::syscall::map_data(map);
        let data = MapData::from_fd(original.fd().as_fd().try_clone_to_owned()?)?;
        Ok(Self {
            storage: Mutex::new(SkStorage::try_from(Map::from_map_data(data)?)?),
            pid: std::process::id(),
        })
    }
}

fn map_io(error: MapError) -> io::Error {
    match error {
        MapError::SyscallError(error) => error.io_error,
        MapError::IoError(error) => error,
        error => io::Error::other(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    #[test]
    #[ignore = "requires disposable VM, root and a real eBPF object"]
    fn userspace_registration_preserves_socket_lifetime_and_first_owner() {
        let (_, btf) = crate::ebpf::real::btf::load_kernel().unwrap();
        let bpf =
            super::super::preflight::diagnostic_object(crate::DEFAULT_BPF_OBJECT, &btf).unwrap();
        let registrar =
            OwnedSocketRegistrar::from_map(bpf.map("SOCKET_IDENTITY").unwrap()).unwrap();
        // The registrar owns its duplicate, independently of the loader.
        drop(bpf);
        let socket =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        assert!(matches!(
            registrar.storage.lock().get(&socket, 0),
            Err(MapError::KeyNotFound)
        ));
        registrar.register(socket.as_fd()).unwrap();
        let mut sentinel = SocketIdentity {
            pid: std::process::id(),
            pname: *b"first-owner-name",
        };
        registrar
            .storage
            .lock()
            .insert(&socket, &sentinel, 0)
            .unwrap();
        registrar.register(socket.as_fd()).unwrap();
        assert_eq!(
            registrar.storage.lock().get(&socket, 0).unwrap().pname,
            sentinel.pname
        );
        sentinel.pid = sentinel.pid.checked_add(1).unwrap();
        registrar
            .storage
            .lock()
            .insert(&socket, &sentinel, 0)
            .unwrap();
        assert_eq!(
            registrar.register(socket.as_fd()).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            registrar.storage.lock().get(&socket, 0).unwrap().pid,
            sentinel.pid
        );
        let number = socket.as_raw_fd();
        drop(socket);
        let replacement =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        // Retain a real socket at the exact retired descriptor number.
        let reused = if replacement.as_raw_fd() == number {
            OwnedFd::from(replacement)
        } else {
            let result =
                unsafe { libc::fcntl(replacement.as_raw_fd(), libc::F_DUPFD_CLOEXEC, number) };
            assert_eq!(result, number);
            unsafe { OwnedFd::from_raw_fd(result) }
        };
        assert!(matches!(
            registrar.storage.lock().get(&reused, 0),
            Err(MapError::KeyNotFound)
        ));
        registrar.register(reused.as_fd()).unwrap();
        let identity = registrar.storage.lock().get(&reused, 0).unwrap();
        assert_eq!(identity.pid, std::process::id());
        assert_eq!(identity.pname, [0; 16]);
        let file = std::fs::File::open("/dev/null").unwrap();
        let error = registrar.register(file.as_fd()).unwrap_err();
        assert!(
            error.raw_os_error().is_some(),
            "preserve non-EEXIST syscall errors"
        );
        ownership_probe_without_external_route();
    }

    fn ownership_probe_without_external_route() {
        std::thread::spawn(|| {
            nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
            let mut netlink = crate::netlink::NlSock::new().unwrap();
            let (loopback, _) = netlink.get_link("lo").unwrap();
            netlink.set_link_up(loopback, true).unwrap();
            let external = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )
            .unwrap();
            let address: std::net::SocketAddr = "1.1.1.1:53".parse().unwrap();
            assert_eq!(
                external
                    .connect(&address.into())
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENETUNREACH)
            );
            let (_, btf) = crate::ebpf::real::btf::load_kernel().unwrap();
            let bpf = super::super::preflight::diagnostic_object(crate::DEFAULT_BPF_OBJECT, &btf)
                .unwrap();
            check_round_trip(bpf.map("SOCKET_IDENTITY").unwrap(), 256)
                .expect("ownership probe must not require an external route");
        })
        .join()
        .unwrap();
    }
}

impl SocketRegistrar for OwnedSocketRegistrar {
    fn register(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
        let mut storage = self.storage.lock();
        let identity = SocketIdentity {
            pid: self.pid,
            pname: [0; honk_ebpf_common::TASK_COMM_LEN],
        };
        match storage.insert(&socket, &identity, aya_obj::generated::BPF_NOEXIST.into()) {
            Ok(()) => Ok(()),
            Err(MapError::SyscallError(error))
                if error.io_error.raw_os_error() == Some(libc::EEXIST) =>
            {
                let existing = storage.get(&socket, 0).map_err(map_io)?;
                if existing.pid == self.pid {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "socket identity belongs to another process",
                    ))
                }
            }
            Err(error) => Err(map_io(error)),
        }
    }
}

#[cfg(any(target_os = "android", test))]
pub(super) fn check_round_trip(map: &Map, mark: u32) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let registrar = OwnedSocketRegistrar::from_map(map)?;
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_mark(mark).context("set Android probe SO_MARK")?;
    registrar
        .register(socket.as_fd())
        .context("register Android probe socket")?;
    socket
        .connect(
            &"127.0.0.1:9"
                .parse::<std::net::SocketAddr>()
                .unwrap()
                .into(),
        )
        .context("connect Android ownership probe without sending")?;
    let observed = socket.mark().context("read Android probe SO_MARK")?;
    println!(
        "Android SO_MARK: configured=0x{mark:08x} connected=0x{observed:08x}; ownership uses socket storage"
    );
    let identity = registrar.storage.lock().get(&socket, 0)?;
    anyhow::ensure!(
        identity.pid == registrar.pid,
        "socket identity changed across connect"
    );
    Ok(())
}
