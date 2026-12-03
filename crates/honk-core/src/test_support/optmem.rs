use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

const PATH: &str = "/proc/sys/net/core/optmem_max";

fn require_legacy_guest(
    lane: Option<&str>,
    expected: Option<&str>,
    actual: &str,
    initial_netns: bool,
) -> anyhow::Result<()> {
    let matches_guest = match (lane, expected, actual.trim()) {
        (Some("android66-full"), Some("6.6.0-060600-generic"), "6.6.0-060600-generic") => true,
        (Some("android61-full"), Some("6.1.0-060100-generic"), "6.1.0-060100-generic") => true,
        _ => false,
    };
    anyhow::ensure!(
        matches_guest && initial_netns,
        "global optmem fault injection requires the exact disposable Android 6.1/6.6 guest in init_net"
    );
    Ok(())
}

pub(crate) fn retain_legacy() -> anyhow::Result<Option<File>> {
    let actual = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let mut components = actual.split(['.', '-']);
    let major: u32 = components.next().unwrap_or_default().parse()?;
    let minor: u32 = components.next().unwrap_or_default().parse()?;
    if (major, minor) >= (6, 12) {
        return Ok(None);
    }
    require_legacy_guest(
        std::env::var("HONK_CI_VM_LANE").ok().as_deref(),
        std::env::var("HONK_CI_EXPECTED_KERNEL").ok().as_deref(),
        &actual,
        std::fs::read_link("/proc/thread-self/ns/net")? == std::fs::read_link("/proc/1/ns/net")?,
    )?;
    // The old kernel charges globally and exposes the control only in init_net.
    Ok(Some(File::options().read(true).write(true).open(PATH)?))
}

pub(crate) struct Denied {
    file: File,
    original: String,
}

impl Denied {
    pub(crate) fn new(legacy: Option<File>) -> anyhow::Result<Self> {
        Self::from_file(match legacy {
            Some(file) => file,
            None => {
                anyhow::ensure!(
                    std::fs::read_link("/proc/thread-self/ns/net")?
                        != std::fs::read_link("/proc/1/ns/net")?,
                    "private optmem fault injection requires an owned network namespace"
                );
                File::options().read(true).write(true).open(PATH)?
            }
        })
    }

    fn from_file(mut file: File) -> anyhow::Result<Self> {
        let mut original = String::new();
        file.read_to_string(&mut original)?;
        let mut guard = Self { file, original };
        guard.file.seek(SeekFrom::Start(0))?;
        guard.file.write_all(b"0")?;
        Ok(guard)
    }
}

impl Drop for Denied {
    fn drop(&mut self) {
        if let Err(error) = self
            .file
            .seek(SeekFrom::Start(0))
            .and_then(|_| self.file.write_all(self.original.as_bytes()))
        {
            eprintln!("fatal: could not restore disposable VM optmem_max: {error}");
            if std::thread::panicking() {
                std::process::abort();
            }
            panic!("could not restore disposable VM optmem_max: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_global_control_requires_every_guest_marker_and_init_net() {
        let release = "6.6.0-060600-generic";
        let release61 = "6.1.0-060100-generic";
        require_legacy_guest(Some("android66-full"), Some(release), release, true).unwrap();
        require_legacy_guest(Some("android61-full"), Some(release61), release61, true).unwrap();
        for (lane, expected, actual, initial) in [
            (None, Some(release), release, true),
            (Some("floor"), Some(release), release, true),
            (Some("android66-full"), None, release, true),
            (Some("android66-full"), Some("6.6.118"), "6.6.118", true),
            (Some("android66-full"), Some(release), "6.6.0-other", true),
            (Some("android66-full"), Some(release), release, false),
        ] {
            assert!(require_legacy_guest(lane, expected, actual, initial).is_err());
        }
    }

    fn fixture() -> (tempfile::NamedTempFile, File) {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "4").unwrap();
        let descriptor = file.reopen().unwrap();
        (file, descriptor)
    }

    #[test]
    fn retained_control_restores_on_success_error_unwind_and_cancellation() {
        let (file, descriptor) = fixture();
        let guard = Denied::from_file(descriptor).unwrap();
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), "0");
        drop(guard);
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), "4");

        let (file, descriptor) = fixture();
        let result = (|| -> anyhow::Result<()> {
            let _guard = Denied::from_file(descriptor)?;
            anyhow::bail!("failed handshake");
        })();
        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), "4");

        let (file, descriptor) = fixture();
        assert!(
            std::panic::catch_unwind(|| {
                let _guard = Denied::from_file(descriptor).unwrap();
                panic!("cancelled fixture");
            })
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), "4");

        let (file, descriptor) = fixture();
        let mut future = Box::pin(async {
            let _guard = Denied::from_file(descriptor).unwrap();
            std::future::pending::<()>().await;
        });
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(future.as_mut(), &mut context).is_pending());
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), "0");
        drop(future);
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), "4");
    }
}
