//! Unix process resource limits, host memory/interface probing, and single-instance locking.

#[cfg(test)]
use std::path::PathBuf;

use crate::control;
#[cfg(feature = "ebpf")]
use honk_ebpf_runtime::ebpf;
use honk_platform as platform;
use tracing::{info, warn};

/// Raise the soft descriptor limit toward the hard maximum, then return the
/// one startup snapshot used to size every control-plane descriptor owner.
pub(crate) fn raise_nofile_rlimit() -> anyhow::Result<usize> {
    use nix::sys::resource::{RLIM_INFINITY, Resource, getrlimit, setrlimit};

    let (original_soft, hard) = getrlimit(Resource::RLIMIT_NOFILE)
        .map_err(|error| anyhow::anyhow!("getrlimit(RLIMIT_NOFILE): {error}"))?;
    let desired_soft = if hard == RLIM_INFINITY {
        1_048_576
    } else {
        hard
    };
    let active_soft = if original_soft < desired_soft {
        match setrlimit(Resource::RLIMIT_NOFILE, desired_soft, hard) {
            Ok(()) => {
                info!("Raised NOFILE rlimit to {} (hard={})", desired_soft, hard);
                desired_soft
            }
            Err(error) => {
                warn!(
                    "Failed to raise NOFILE rlimit to {}: {}; using soft limit {}",
                    desired_soft, error, original_soft
                );
                original_soft
            }
        }
    } else {
        info!(
            "NOFILE rlimit already {} (soft) / {} (hard)",
            original_soft, hard
        );
        original_soft
    };

    Ok(usize::try_from(active_soft)
        .unwrap_or(control::MAX_EFFECTIVE_NOFILE)
        .min(control::MAX_EFFECTIVE_NOFILE))
}

#[cfg(feature = "ebpf")]
pub(crate) fn apply_memlock_rlimit<T, E, G, S>(
    infinity: T,
    get_limit: G,
    mut set_limit: S,
) -> Result<Option<String>, String>
where
    T: Copy + Ord + std::fmt::Display,
    E: std::fmt::Display,
    G: FnOnce() -> Result<(T, T), E>,
    S: FnMut(T, T) -> Result<(), E>,
{
    let (soft, hard) = get_limit().map_err(|error| {
        format!("Failed to read MEMLOCK rlimit ({error}); continuing with kernel defaults")
    })?;
    if soft == infinity && hard == infinity {
        return Ok(None);
    }
    match set_limit(infinity, infinity) {
        Ok(()) => Ok(Some(format!(
            "Raised MEMLOCK rlimit to unlimited (was soft={soft}, hard={hard})"
        ))),
        Err(unlim_err) if soft < hard && hard != infinity => match set_limit(hard, hard) {
            Ok(()) => Err(format!(
                "Failed to raise MEMLOCK rlimit to unlimited ({unlim_err}); raised soft limit to hard={hard}"
            )),
            Err(hard_err) => Err(format!(
                "Failed to raise MEMLOCK rlimit from soft={soft}, hard={hard} ({hard_err}); continuing with existing limit"
            )),
        },
        Err(error) => Err(format!(
            "Failed to raise MEMLOCK rlimit to unlimited ({error}; soft={soft}, hard={hard}); continuing with existing limit"
        )),
    }
}

/// Best-effort raise `RLIMIT_MEMLOCK` once per process before loading eBPF
/// programs or maps so hosts with tight shell defaults (such as 64 KiB on
/// rooted Android) do not fail map creation on kernels accounting locked pages
/// against `RLIMIT_MEMLOCK`. Returns any warning message so callers running
/// before tracing initialization (such as `android-check`) can surface it.
#[cfg(feature = "ebpf")]
pub(crate) fn raise_memlock_rlimit() -> Option<&'static str> {
    use std::sync::OnceLock;

    use nix::sys::resource::{RLIM_INFINITY, Resource, getrlimit, setrlimit};

    static MEMLOCK_WARNING: OnceLock<Option<String>> = OnceLock::new();
    MEMLOCK_WARNING
        .get_or_init(|| {
            match apply_memlock_rlimit(
                RLIM_INFINITY,
                || getrlimit(Resource::RLIMIT_MEMLOCK),
                |soft, hard| setrlimit(Resource::RLIMIT_MEMLOCK, soft, hard),
            ) {
                Ok(Some(message)) => {
                    info!("{message}");
                    None
                }
                Ok(None) => None,
                Err(warning) => {
                    warn!("{warning}");
                    Some(warning)
                }
            }
        })
        .as_deref()
}

// ponytail: MemTotal ignores cgroup memory.max; read it if limited containers appear.
pub(crate) fn total_memory_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kib = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(kib.saturating_mul(1024))
}

/// The interface `auto` resolves to; None when unresolved or unreadable.
#[cfg(all(target_os = "android", feature = "ebpf"))]
pub(crate) fn detect_default_interface() -> Option<String> {
    let links = ebpf::interface::dump_links().ok()?;
    ebpf::interface::default_route_interface(&links)
        .ok()
        .flatten()
}

pub(crate) fn publish_instance_pid(file: &mut std::fs::File) -> anyhow::Result<()> {
    use std::io::{Seek as _, Write as _};

    file.set_len(0)
        .map_err(|error| anyhow::anyhow!("truncate instance lock: {error}"))?;
    file.rewind()
        .map_err(|error| anyhow::anyhow!("seek truncated instance lock: {error}"))?;
    writeln!(file, "{}", std::process::id())
        .map_err(|error| anyhow::anyhow!("write instance PID: {error}"))
}

fn read_instance_pid(
    mut file: std::fs::File,
    path: &std::path::Path,
) -> anyhow::Result<libc::pid_t> {
    use std::io::{Read as _, Seek as _};

    file.rewind()
        .map_err(|error| anyhow::anyhow!("seek instance lock {}: {error}", path.display()))?;
    let mut value = String::new();
    file.read_to_string(&mut value)
        .map_err(|error| anyhow::anyhow!("read instance lock {}: {error}", path.display()))?;
    let value = value.trim();
    if value.is_empty() {
        anyhow::bail!(
            "running honk-core instance has no PID in {}; restart it with this binary",
            path.display()
        );
    }
    let pid = value
        .parse::<libc::pid_t>()
        .map_err(|error| anyhow::anyhow!("invalid instance PID in {}: {error}", path.display()))?;
    if pid <= 0 {
        anyhow::bail!("invalid instance PID {pid} in {}", path.display());
    }
    Ok(pid)
}

fn running_instance_pid_file(
    file: std::fs::File,
    directory: Option<&std::fs::File>,
    path: &std::path::Path,
) -> anyhow::Result<libc::pid_t> {
    use nix::fcntl::{Flock, FlockArg};

    let file = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
        Ok(_) => anyhow::bail!("no running honk-core instance holds {}", path.display()),
        Err((file, error)) if error == nix::errno::Errno::EWOULDBLOCK => {
            if let Some(directory) = directory {
                platform::verify_instance_lock(directory, &file, path)?;
            }
            file
        }
        Err((_, error)) => {
            anyhow::bail!("inspect instance lock {}: {error}", path.display())
        }
    };
    read_instance_pid(file, path)
}

#[cfg(test)]
pub(crate) fn running_instance_pid(path: &std::path::Path) -> anyhow::Result<libc::pid_t> {
    let file = std::fs::File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!(
                "no running honk-core instance; {} does not exist",
                path.display()
            )
        } else {
            anyhow::anyhow!("open instance lock {}: {error}", path.display())
        }
    })?;
    running_instance_pid_file(file, None, path)
}

pub(crate) fn request_reload_file(
    opened: platform::OpenedInstanceLock,
) -> anyhow::Result<libc::pid_t> {
    let platform::OpenedInstanceLock {
        file,
        directory: _directory,
        path,
    } = opened;
    let pid = running_instance_pid_file(file, Some(&_directory), &path)?;
    // SAFETY: libc::kill has no pointer or lifetime requirements.
    if unsafe { libc::kill(pid, libc::SIGHUP) } == -1 {
        anyhow::bail!(
            "send SIGHUP to honk-core process {pid}: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(pid)
}

/// Take the process-wide instance lock: the datapath uses fixed names
/// (dae0, daens, TC hooks) and a stopping instance's cleanup destroys
/// them, so a second instance must never start while the first is still
/// draining (its late cleanup would rip the fresh datapath out from
/// under it — the restart race that hung the lab for a day). Waits up
/// to 240s for the previous instance to exit (busy gateways can take
/// well over 90s to drain), then fails loudly.
///
/// It is taken before the configuration or the state db is opened, so a
/// successor that fails to take it leaves nothing behind.
#[derive(Debug)]
pub(crate) struct InstanceLockGuard {
    _lock: nix::fcntl::Flock<std::fs::File>,
    _directory: Option<std::fs::File>,
}

#[cfg(test)]
pub(crate) fn acquire_instance_lock(
    path: &std::path::Path,
    wait: std::time::Duration,
) -> anyhow::Result<InstanceLockGuard> {
    let file = std::fs::File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| anyhow::anyhow!("open instance lock {}: {}", path.display(), e))?;
    acquire_instance_lock_file(file, None, path, wait)
}

pub(crate) fn acquire_instance_lock_file(
    mut file: std::fs::File,
    directory: Option<std::fs::File>,
    path: &std::path::Path,
    wait: std::time::Duration,
) -> anyhow::Result<InstanceLockGuard> {
    use nix::fcntl::{Flock, FlockArg};

    let deadline = std::time::Instant::now() + wait;
    let mut logged = false;
    loop {
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(mut flock) => {
                if let Some(directory) = directory.as_ref() {
                    platform::verify_instance_lock(directory, &flock, path)?;
                }
                publish_instance_pid(&mut flock)?;
                return Ok(InstanceLockGuard {
                    _lock: flock,
                    _directory: directory,
                });
            }
            Err((f, _)) if std::time::Instant::now() < deadline => {
                file = f; // the failed lock hands the file back for the retry
                if !logged {
                    let holder = file.try_clone().ok().and_then(|file| {
                        read_instance_pid(file, path)
                            .ok()
                            .map(|pid| format!(" (PID {pid})"))
                    });
                    // Logging is not set up yet.
                    eprintln!(
                        "honk-core: another honk-core instance{} is shutting down; \
                         waiting up to {}s for the datapath lock at {}",
                        holder.as_deref().unwrap_or(""),
                        wait.as_secs(),
                        path.display()
                    );
                    logged = true;
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            Err((file, e)) => {
                let holder = file.try_clone().ok().and_then(|file| {
                    read_instance_pid(file, path)
                        .ok()
                        .map(|pid| format!(" (PID {pid})"))
                });
                anyhow::bail!(
                    "another honk-core instance{} did not release {} within {}s ({}); \
                     refusing to start",
                    holder.as_deref().unwrap_or(""),
                    path.display(),
                    wait.as_secs(),
                    e
                )
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_INSTANCE_LOCK: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Only the real datapath owns fixed dae0/daens/TC resources. Mock mode must
/// remain usable without access to the process-global /run lock.
pub(crate) fn instance_lock(mock_mode: bool) -> anyhow::Result<Option<InstanceLockGuard>> {
    #[cfg(test)]
    if let Some(path) = TEST_INSTANCE_LOCK.with(|path| path.borrow().clone()) {
        return acquire_instance_lock(&path, std::time::Duration::ZERO).map(Some);
    }
    if mock_mode {
        return Ok(None);
    }
    // /run, not the bpffs pin root, which rejects regular files.
    let platform::OpenedInstanceLock {
        file,
        directory,
        path,
    } = platform::open_instance_lock(true)?;
    acquire_instance_lock_file(
        file,
        Some(directory),
        &path,
        std::time::Duration::from_secs(240),
    )
    .map(Some)
}
