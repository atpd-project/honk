use anyhow::Context as _;
use std::ffi::OsStr;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Component, Path, PathBuf};

const LINUX_INSTANCE_LOCK: &str = "/run/honk-core.lock";
const ANDROID_RUNTIME_DIR: &str = "/data/adb/honk/run";
const RUNTIME_DIR_ENV: &str = "HONK_RUNTIME_DIR";

pub(crate) fn is_android_host() -> bool {
    if cfg!(target_os = "android") {
        return true;
    }
    let android_environment = std::env::var_os("ANDROID_ROOT")
        .is_some_and(|value| value == "/system")
        && std::env::var_os("ANDROID_DATA").is_some_and(|value| value == "/data");
    android_environment
        || (Path::new("/system/bin/getprop").is_file()
            && (Path::new("/system/build.prop").is_file()
                || Path::new("/system/etc/build.prop").is_file()))
}

fn reject_symlink_components(path: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(path.is_absolute(), "runtime directory must be absolute");
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(component) => current.push(component),
            _ => anyhow::bail!("runtime directory must be lexically normal"),
        }
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                anyhow::ensure!(
                    !metadata.file_type().is_symlink(),
                    "runtime directory component {} is a symlink",
                    current.display()
                );
                anyhow::ensure!(
                    metadata.is_dir(),
                    "runtime directory component {} is not a directory",
                    current.display()
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspect runtime directory {}", current.display()));
            }
        }
    }
    Ok(())
}

fn prepare_private_runtime_dir(path: &Path) -> anyhow::Result<()> {
    reject_symlink_components(path)?;
    if !path.exists() {
        let parent = path.parent().context("runtime directory has no parent")?;
        anyhow::ensure!(
            parent.is_dir(),
            "runtime directory parent {} does not exist",
            parent.display()
        );
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(path)
            .with_context(|| format!("create runtime directory {}", path.display()))?;
    }

    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect runtime directory {}", path.display()))?;
    anyhow::ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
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
    anyhow::ensure!(
        metadata.mode() & 0o777 == 0o700,
        "runtime directory {} must have mode 0700",
        path.display()
    );
    Ok(())
}

fn instance_lock_path_for(
    runtime_override: Option<&OsStr>,
    android: bool,
) -> anyhow::Result<PathBuf> {
    if let Some(runtime_dir) = runtime_override {
        let runtime_dir = PathBuf::from(runtime_dir);
        prepare_private_runtime_dir(&runtime_dir)?;
        return Ok(runtime_dir.join("honk-core.lock"));
    }
    if android {
        let runtime_dir = Path::new(ANDROID_RUNTIME_DIR);
        prepare_private_runtime_dir(runtime_dir)?;
        return Ok(runtime_dir.join("honk-core.lock"));
    }
    Ok(PathBuf::from(LINUX_INSTANCE_LOCK))
}

pub(crate) fn instance_lock_path() -> anyhow::Result<PathBuf> {
    instance_lock_path_for(
        std::env::var_os(RUNTIME_DIR_ENV).as_deref(),
        is_android_host(),
    )
}

fn android_ca_dir() -> Option<&'static str> {
    [
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    ]
    .into_iter()
    .find(|path| Path::new(path).is_dir())
}

/// Must run at process entry, before Tokio creates worker threads.
pub fn configure_process_environment() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    #[test]
    fn explicit_runtime_directory_is_private_and_selects_one_lock() {
        let root = tempfile::tempdir().unwrap();
        let runtime = root.path().join("run");
        let lock = instance_lock_path_for(Some(runtime.as_os_str()), false).unwrap();
        assert_eq!(lock, runtime.join("honk-core.lock"));
        assert_eq!(
            std::fs::metadata(runtime).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn runtime_directory_refuses_symlinks_and_weak_permissions() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target");
        let linked = root.path().join("linked");
        std::fs::create_dir(&target).unwrap();
        symlink(&target, &linked).unwrap();
        assert!(instance_lock_path_for(Some(linked.as_os_str()), true).is_err());

        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let error = instance_lock_path_for(Some(target.as_os_str()), true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("0700"), "{error}");
    }

    #[test]
    fn ordinary_linux_keeps_the_historical_lock_path() {
        assert_eq!(
            instance_lock_path_for(None, false).unwrap(),
            Path::new(LINUX_INSTANCE_LOCK)
        );
    }
}
