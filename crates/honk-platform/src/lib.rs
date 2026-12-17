pub mod interface;
pub use interface::{DefaultInterface, DefaultInterfaceMonitor, detect_default_interface};

#[cfg(unix)]
use anyhow::Context as _;
#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(unix)]
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use nix::errno::Errno;
#[cfg(unix)]
use nix::fcntl::{AtFlags, OFlag, open, openat};
#[cfg(unix)]
use nix::sys::stat::{Mode, mkdirat};

#[cfg(unix)]
const LINUX_INSTANCE_LOCK: &str = "/run/honk-core.lock";
#[cfg(unix)]
const ANDROID_RUNTIME_DIR: &str = "/data/adb/honk/run";
#[cfg(unix)]
const RUNTIME_DIR_ENV: &str = "HONK_RUNTIME_DIR";

pub fn is_android_host() -> bool {
    cfg!(target_os = "android")
}

pub fn validate_android_datapath_config(
    config: &honk_config::Config,
    android_real: bool,
) -> anyhow::Result<()> {
    if !android_real {
        return Ok(());
    }
    anyhow::ensure!(
        config.routing.rules.iter().all(|rule| {
            rule.condition.process_name.is_empty() && rule.condition.not.process_name.is_empty()
        }),
        "Android cannot capture client process names without replacing netd hooks; pname routing is unsupported"
    );
    anyhow::ensure!(
        config.routing.default_mark == 0 && config.routing.rules.iter().all(|rule| rule.mark == 0),
        "Android netd rewrites socket marks; nonzero direct routing marks are unsupported"
    );
    Ok(())
}

#[cfg(unix)]
const DIR_FLAGS: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

#[cfg(unix)]
fn validate_absolute_path(path: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(path.is_absolute(), "runtime directory must be absolute");
    for component in path.components() {
        match component {
            Component::RootDir | Component::Normal(_) => {}
            _ => anyhow::bail!("runtime directory must be lexically normal"),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_directory(path: &Path) -> anyhow::Result<File> {
    validate_absolute_path(path)?;
    let mut directory =
        File::from(open(Path::new("/"), DIR_FLAGS, Mode::empty()).context("open filesystem root")?);
    for component in path.components() {
        let Component::Normal(name) = component else {
            continue;
        };
        directory = File::from(
            openat(&directory, name, DIR_FLAGS, Mode::empty()).with_context(|| {
                format!(
                    "open runtime directory component {}",
                    Path::new(name).display()
                )
            })?,
        );
    }
    Ok(directory)
}

#[cfg(unix)]
fn open_private_child(
    parent: &File,
    name: &OsStr,
    path: &Path,
    create: bool,
    exact_mode: bool,
) -> anyhow::Result<File> {
    let created = if create {
        match mkdirat(parent, name, Mode::S_IRWXU) {
            Ok(()) => true,
            Err(Errno::EEXIST) => false,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("create runtime directory {}", path.display()));
            }
        }
    } else {
        false
    };
    let directory = File::from(
        openat(parent, name, DIR_FLAGS, Mode::empty())
            .with_context(|| format!("open runtime directory {}", path.display()))?,
    );
    let metadata = directory
        .metadata()
        .with_context(|| format!("inspect runtime directory {}", path.display()))?;
    let entry = nix::sys::stat::fstatat(parent, name, AtFlags::AT_SYMLINK_NOFOLLOW)
        .with_context(|| format!("recheck runtime directory {}", path.display()))?;
    anyhow::ensure!(
        entry.st_dev == metadata.dev() && entry.st_ino == metadata.ino(),
        "runtime directory {} changed while it was opened",
        path.display()
    );
    anyhow::ensure!(
        metadata.is_dir(),
        "runtime directory {} must be a real directory",
        path.display()
    );
    // SAFETY: geteuid has no arguments or memory-safety preconditions.
    let euid = unsafe { libc::geteuid() };
    anyhow::ensure!(
        metadata.uid() == euid,
        "runtime directory {} must be owned by uid {}",
        path.display(),
        euid
    );
    let mode = metadata.mode() & 0o777;
    if exact_mode {
        anyhow::ensure!(
            mode == 0o700,
            "runtime directory {} must have mode 0700",
            path.display()
        );
    } else {
        anyhow::ensure!(
            mode & 0o022 == 0,
            "runtime directory {} must not be group/world writable",
            path.display()
        );
    }
    if created {
        parent
            .sync_all()
            .with_context(|| format!("sync runtime directory parent of {}", path.display()))?;
    }
    Ok(directory)
}

#[cfg(unix)]
fn open_private_runtime_dir(path: &Path, create: bool) -> anyhow::Result<File> {
    validate_absolute_path(path)?;
    let parent_path = path.parent().context("runtime directory has no parent")?;
    let name = path
        .file_name()
        .context("runtime directory must name a directory")?;
    let parent = open_directory(parent_path)?;
    open_private_child(&parent, name, path, create, true)
}

#[cfg(unix)]
fn open_android_runtime_dir_from(
    mut directory: File,
    base: &Path,
    create: bool,
) -> anyhow::Result<File> {
    let mut path = base.to_path_buf();
    path.push("honk");
    directory = open_private_child(&directory, OsStr::new("honk"), &path, create, false)?;
    path.push("run");
    open_private_child(&directory, OsStr::new("run"), &path, create, true)
}

#[cfg(unix)]
fn open_android_runtime_dir(create: bool) -> anyhow::Result<File> {
    let base = Path::new("/data/adb");
    open_android_runtime_dir_from(open_directory(base)?, base, create)
}

#[cfg(unix)]
fn runtime_lock_path(runtime_override: Option<&OsStr>, android: bool) -> Option<PathBuf> {
    if let Some(runtime_dir) = runtime_override {
        return Some(PathBuf::from(runtime_dir).join("honk-core.lock"));
    }
    if android {
        return Some(Path::new(ANDROID_RUNTIME_DIR).join("honk-core.lock"));
    }
    None
}

#[cfg(unix)]
#[derive(Debug)]
pub struct OpenedInstanceLock {
    pub file: File,
    pub directory: File,
    pub path: PathBuf,
}

#[cfg(unix)]
pub fn verify_instance_lock(directory: &File, file: &File, path: &Path) -> anyhow::Result<()> {
    let name = path.file_name().context("instance lock has no filename")?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect instance lock {}", path.display()))?;
    let entry = nix::sys::stat::fstatat(directory, name, AtFlags::AT_SYMLINK_NOFOLLOW)
        .with_context(|| format!("recheck instance lock {}", path.display()))?;
    anyhow::ensure!(
        entry.st_dev == metadata.dev() && entry.st_ino == metadata.ino(),
        "instance lock {} changed while it was opened",
        path.display()
    );
    Ok(())
}

#[cfg(unix)]
fn open_lock_file(
    path: &Path,
    private_parent: bool,
    create: bool,
) -> anyhow::Result<OpenedInstanceLock> {
    let parent_path = path.parent().context("instance lock has no parent")?;
    let parent = if private_parent {
        open_private_runtime_dir(parent_path, create)?
    } else {
        open_directory(parent_path)?
    };
    open_lock_in_directory(parent, path, create)
}

#[cfg(unix)]
fn open_lock_in_directory(
    parent: File,
    path: &Path,
    create: bool,
) -> anyhow::Result<OpenedInstanceLock> {
    let name = path.file_name().context("instance lock has no filename")?;
    let mut flags = OFlag::O_RDWR | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    if create {
        flags |= OFlag::O_CREAT;
    }
    let descriptor = match openat(&parent, name, flags, Mode::S_IRUSR | Mode::S_IWUSR) {
        Ok(descriptor) => descriptor,
        Err(Errno::ENOENT) if !create => {
            anyhow::bail!(
                "no running honk-core instance; {} does not exist",
                path.display()
            )
        }
        Err(error) => {
            return Err(error).with_context(|| format!("open instance lock {}", path.display()));
        }
    };
    let file = File::from(descriptor);
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect instance lock {}", path.display()))?;
    verify_instance_lock(&parent, &file, path)?;
    anyhow::ensure!(
        metadata.is_file(),
        "instance lock {} must be a regular file",
        path.display()
    );
    // SAFETY: geteuid has no arguments or memory-safety preconditions.
    let euid = unsafe { libc::geteuid() };
    anyhow::ensure!(
        metadata.uid() == euid,
        "instance lock {} must be owned by uid {}",
        path.display(),
        euid
    );
    anyhow::ensure!(
        metadata.mode() & 0o022 == 0,
        "instance lock {} must not be group/world writable",
        path.display()
    );
    Ok(OpenedInstanceLock {
        file,
        directory: parent,
        path: path.to_path_buf(),
    })
}

#[cfg(unix)]
pub fn open_instance_lock(create: bool) -> anyhow::Result<OpenedInstanceLock> {
    let runtime_override = std::env::var_os(RUNTIME_DIR_ENV);
    let android = is_android_host();
    let path = runtime_lock_path(runtime_override.as_deref(), android)
        .unwrap_or_else(|| PathBuf::from(LINUX_INSTANCE_LOCK));
    if runtime_override.is_none() && android {
        return open_lock_in_directory(open_android_runtime_dir(create)?, &path, create);
    }
    let private_parent = runtime_override.is_some() || android;
    open_lock_file(&path, private_parent, create)
}

#[cfg(unix)]
fn android_ca_dir() -> Option<&'static str> {
    [
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    ]
    .into_iter()
    .find(|path| Path::new(path).is_dir())
}

/// Tune Android Bionic Scudo page decay and purge free pages back to Linux.
#[cfg(target_os = "android")]
mod android_malloc {
    // Documented Android Bionic <malloc.h> parameters (API 28+/33+).
    const M_DECAY_TIME: libc::c_int = -100;
    const M_PURGE: libc::c_int = -101;
    const M_PURGE_ALL: libc::c_int = -104;

    unsafe extern "C" {
        fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
    }

    pub(super) fn configure_decay() {
        // SAFETY: Bionic `mallopt` accepts fixed integer constants; unsupported options return 0.
        unsafe {
            mallopt(M_DECAY_TIME, 1);
        }
    }

    pub(super) fn purge() {
        // SAFETY: Bionic `mallopt` purges allocator caches without invalidating live allocations.
        unsafe {
            if mallopt(M_PURGE_ALL, 0) == 0 {
                mallopt(M_PURGE, 0);
            }
        }
    }
}

/// Return freed allocator dirty pages to the OS after startup/reload spikes on Android.
pub fn reclaim_heap_pages() {
    #[cfg(target_os = "android")]
    android_malloc::purge();
}

/// When `main` began, for the startup timings in the log.
pub static PROCESS_ENTRY: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// RAII guard that raises the Windows system timer resolution to 1 ms
/// (`timeBeginPeriod(1)`) for the process lifetime to avoid 15.625 ms sleep/timeout
/// jitter, and restores it via `timeEndPeriod(1)` on drop. No-op on non-Windows.
#[derive(Debug)]
pub struct TimerResolutionGuard {
    #[cfg(target_os = "windows")]
    period_ms: Option<u32>,
}

/// Request 1 ms timer resolution on Windows; returns a zero-cost no-op guard elsewhere.
pub fn enable_high_resolution_timer() -> TimerResolutionGuard {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "winmm")]
        unsafe extern "system" {
            fn timeBeginPeriod(period_ms: u32) -> u32;
        }
        // SAFETY: Requests 1 ms timer resolution for this process on Windows 10+.
        let period_ms = (unsafe { timeBeginPeriod(1) } == 0).then_some(1);
        TimerResolutionGuard { period_ms }
    }
    #[cfg(not(target_os = "windows"))]
    {
        TimerResolutionGuard {}
    }
}

#[cfg(target_os = "windows")]
impl Drop for TimerResolutionGuard {
    fn drop(&mut self) {
        if let Some(period_ms) = self.period_ms.take() {
            #[link(name = "winmm")]
            unsafe extern "system" {
                fn timeEndPeriod(period_ms: u32) -> u32;
            }
            // SAFETY: Paired with a successful `timeBeginPeriod(period_ms)`.
            let _ = unsafe { timeEndPeriod(period_ms) };
        }
    }
}

/// Must run at process entry, before Tokio creates worker threads.
pub fn configure_process_environment() {
    PROCESS_ENTRY.get_or_init(std::time::Instant::now);
    #[cfg(target_os = "android")]
    android_malloc::configure_decay();
    #[cfg(unix)]
    presize_fd_table();

    #[cfg(unix)]
    {
        if !is_android_host()
            || std::env::var_os("SSL_CERT_FILE").is_some()
            || std::env::var_os("SSL_CERT_DIR").is_some()
        {
            return;
        }
        if let Some(directory) = android_ca_dir() {
            // SAFETY: main calls this before creating any worker thread, and no
            // other thread can concurrently read or mutate the process environment.
            unsafe { std::env::set_var("SSL_CERT_DIR", directory) };
        }
    }
}

/// Grows the descriptor table while the process has one thread. Once threads
/// share it, every growth past 64, 128, ... descriptors waits out an RCU grace
/// period (`expand_fdtable`), which landed on the eBPF load's critical path.
#[cfg(unix)]
fn presize_fd_table() {
    const SLOTS: libc::rlim_t = 1024;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 || limit.rlim_cur < 2 {
        return;
    }
    let highest = (SLOTS.min(limit.rlim_cur) - 1) as libc::c_int;
    let fd = unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_DUPFD_CLOEXEC, highest) };
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    #[cfg(target_os = "linux")]
    #[test]
    fn presized_fd_table_has_room_for_startup_descriptors() {
        presize_fd_table();
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let size: usize = status
            .lines()
            .find_map(|line| line.strip_prefix("FDSize:"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(size >= 1024, "FDSize {size}");
    }

    #[test]
    fn high_resolution_timer_guard_acquires_and_drops_cleanly() {
        let _guard = enable_high_resolution_timer();
    }

    #[test]
    fn android_datapath_rejects_unsupported_routing_semantics() {
        let valid = honk_config::Config::from_json_str(
            r#"{"inbounds":[{"type":"ebpf","tag":"ebpf-in","wan_interface":["auto"],"lan_interface":["ap0"]}],"route":{"final":"direct"}}"#,
        )
        .unwrap();
        validate_android_datapath_config(&valid, true).unwrap();
        for source in [
            r#"{"route":{"rules":[{"process_name":["app"],"outbound":"direct"}],"final":"direct"}}"#,
            r#"{"route":{"rules":[{"not":{"process_name":["app"]},"outbound":"direct"}],"final":"direct"}}"#,
            r#"{"route":{"final":"direct","default_mark":66}}"#,
            r#"{"route":{"rules":[{"ip_cidr":["1.1.1.1"],"outbound":"direct","mark":66}],"final":"direct"}}"#,
        ] {
            let config = honk_config::Config::from_json_str(source).unwrap();
            assert!(
                validate_android_datapath_config(&config, true).is_err(),
                "{source}"
            );
            validate_android_datapath_config(&config, false).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn explicit_runtime_directory_is_private_and_selects_one_lock() {
        let root = tempfile::tempdir().unwrap();
        let runtime = root.path().join("run");
        let lock = runtime_lock_path(Some(runtime.as_os_str()), false).unwrap();
        open_lock_file(&lock, true, true).unwrap();
        assert_eq!(
            std::fs::metadata(runtime).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn android_runtime_creation_owns_each_missing_descendant() {
        let base = tempfile::tempdir().unwrap();
        let directory = std::fs::File::open(base.path()).unwrap();
        drop(open_android_runtime_dir_from(directory, base.path(), true).unwrap());
        // SAFETY: geteuid has no arguments or memory-safety preconditions.
        let euid = unsafe { libc::geteuid() };
        for path in [base.path().join("honk"), base.path().join("honk/run")] {
            let metadata = std::fs::metadata(path).unwrap();
            assert_eq!(metadata.uid(), euid);
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        }
    }

    #[cfg(unix)]
    #[test]
    fn android_runtime_accepts_a_root_owned_non_writable_install_directory() {
        let base = tempfile::tempdir().unwrap();
        let install = base.path().join("honk");
        std::fs::create_dir(&install).unwrap();
        std::fs::set_permissions(&install, std::fs::Permissions::from_mode(0o755)).unwrap();
        let directory = std::fs::File::open(base.path()).unwrap();
        drop(open_android_runtime_dir_from(directory, base.path(), true).unwrap());
        assert_eq!(
            std::fs::metadata(install.join("run"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn runtime_directory_refuses_symlinks_and_weak_permissions() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target");
        let linked = root.path().join("linked");
        std::fs::create_dir(&target).unwrap();
        symlink(&target, &linked).unwrap();
        let linked_lock = linked.join("honk-core.lock");
        assert!(open_lock_file(&linked_lock, true, true).is_err());

        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let error = open_lock_file(&target.join("honk-core.lock"), true, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("0700"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn lock_open_refuses_symlinks_and_reload_does_not_create_state() {
        let root = tempfile::tempdir().unwrap();
        let runtime = root.path().join("run");
        let lock = runtime.join("honk-core.lock");
        assert!(open_lock_file(&lock, true, false).is_err());
        assert!(!runtime.exists());

        std::fs::create_dir(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = runtime.join("target");
        std::fs::write(&target, "unchanged").unwrap();
        symlink(&target, &lock).unwrap();
        assert!(open_lock_file(&lock, true, true).is_err());
        assert_eq!(std::fs::read_to_string(target).unwrap(), "unchanged");
    }

    #[cfg(unix)]
    #[test]
    fn existing_lock_must_not_be_writable_by_other_users() {
        let root = tempfile::tempdir().unwrap();
        let runtime = root.path().join("run");
        std::fs::create_dir(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let lock = runtime.join("honk-core.lock");
        std::fs::write(&lock, "").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o666)).unwrap();
        let error = open_lock_file(&lock, true, false).unwrap_err().to_string();
        assert!(error.contains("group/world writable"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn ordinary_linux_keeps_the_historical_lock_path() {
        assert!(runtime_lock_path(None, false).is_none());
        assert_eq!(
            Path::new(LINUX_INSTANCE_LOCK),
            Path::new("/run/honk-core.lock")
        );
    }
}
