//! Optional socket ownership admission, independent of SO_MARK.

use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, BorrowedFd};
#[cfg(unix)]
use std::sync::{Arc, OnceLock};

#[cfg(unix)]
use parking_lot::Mutex;

/// Register a live socket before it can originate traffic.
#[cfg(unix)]
pub trait SocketRegistrar: Send + Sync {
    fn register(&self, socket: BorrowedFd<'_>) -> io::Result<()>;
}

#[cfg(unix)]
#[derive(Default)]
struct Registry {
    current: Option<Arc<dyn SocketRegistrar>>,
    closed: bool,
}

#[cfg(unix)]
static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

/// Retains registration until the owning datapath has detached its hooks.
#[cfg(unix)]
pub struct SocketRegistrationGuard {
    registrar: Arc<dyn SocketRegistrar>,
}

/// Install before the first startup network operation. A process owns one datapath.
#[cfg(unix)]
pub fn install_socket_registrar(
    registrar: Arc<dyn SocketRegistrar>,
) -> io::Result<SocketRegistrationGuard> {
    let mut registry = REGISTRY.get_or_init(Mutex::default).lock();
    if registry.current.is_some() || registry.closed {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "socket ownership registrar was already installed",
        ));
    }
    registry.current = Some(Arc::clone(&registrar));
    Ok(SocketRegistrationGuard { registrar })
}

#[cfg(unix)]
impl Drop for SocketRegistrationGuard {
    fn drop(&mut self) {
        let mut registry = REGISTRY.get().expect("installed socket registrar").lock();
        if registry
            .current
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &self.registrar))
        {
            registry.current = None;
            registry.closed = true;
        }
    }
}

/// Standalone utilities need no registrar; a closed real datapath rejects late I/O.
#[cfg(unix)]
pub fn register_socket(socket: &impl AsFd) -> io::Result<()> {
    let Some(registry) = REGISTRY.get() else {
        return Ok(());
    };
    let registrar = {
        let registry = registry.lock();
        if registry.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "socket ownership registrar is closed",
            ));
        }
        registry.current.clone()
    };
    if let Some(registrar) = registrar {
        registrar.register(socket.as_fd())?;
    }
    Ok(())
}

/// Windows/non-Unix targets do not install a Linux eBPF socket ownership registrar.
#[cfg(not(unix))]
pub fn register_socket<S>(_socket: &S) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct Recorder {
        calls: AtomicUsize,
        refuse: AtomicBool,
    }

    impl SocketRegistrar for Recorder {
        fn register(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
            let socket = socket2::SockRef::from(&socket);
            // Inspect the borrowed socket itself, without keeping its FD number.
            assert!(socket.local_addr().is_ok());
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.refuse.load(Ordering::Relaxed) {
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn socket_registration_owns_admission_and_teardown() {
        if crate::bootstrap::run_global_test_in_child(
            "util::socket_registration::tests::socket_registration_owns_admission_and_teardown",
        ) {
            return;
        }
        let socket =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        register_socket(&socket).unwrap();
        let recorder = Arc::new(Recorder {
            calls: AtomicUsize::new(0),
            refuse: AtomicBool::new(false),
        });
        let guard =
            install_socket_registrar(Arc::clone(&recorder) as Arc<dyn SocketRegistrar>).unwrap();
        assert!(
            install_socket_registrar(Arc::clone(&recorder) as Arc<dyn SocketRegistrar>).is_err()
        );
        register_socket(&socket).unwrap();
        assert_eq!(recorder.calls.load(Ordering::Relaxed), 1);
        recorder.refuse.store(true, Ordering::Relaxed);
        let error = super::super::new_tcp_socket_with_options(
            &"127.0.0.1:9".parse().unwrap(),
            &super::super::SocketDialOptions::default(),
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        let error = super::super::marked_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        assert_eq!(recorder.calls.load(Ordering::Relaxed), 3);
        drop(guard);
        assert_eq!(
            register_socket(&socket).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert!(install_socket_registrar(recorder).is_err());
        assert!(socket.local_addr().is_ok());
    }
}
