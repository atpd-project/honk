use super::{
    ClashCommand, Cli, RotatingLogFile, acquire_instance_lock, acquire_instance_lock_file,
    load_operator_config, prepare_nfqueue_startup, prepare_runtime_data_dir,
    prepare_runtime_data_dir_with_fallback, publish_instance_pid, running_instance_pid,
};
use crate::logging::open_log_file;
use clap::Parser;

#[tokio::test]
async fn android_check_refuses_mock_before_reading_any_paths() {
    let directory = tempfile::tempdir().unwrap();
    let absent = directory.path().join("absent");
    let cli = Cli::try_parse_from([
        "honk-core",
        "--mock-ebpf",
        "--config",
        absent.to_str().unwrap(),
        "--bpf-object",
        absent.to_str().unwrap(),
        "--store",
        "db",
        "--data-dir",
        absent.to_str().unwrap(),
        "android-check",
        "--so-mark",
        "2097152",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Some(ClashCommand::AndroidCheck { so_mark: 2097152 })
    ));
    let error = super::handle_clash_command(&cli).await.unwrap_err();
    assert_eq!(error.to_string(), "android-check cannot use --mock-ebpf");
    assert!(!absent.exists());
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[cfg(not(all(feature = "ebpf", target_os = "android")))]
#[tokio::test]
async fn android_check_refuses_unsupported_build_without_config_or_database() {
    let directory = tempfile::tempdir().unwrap();
    let absent = directory.path().join("absent");
    let cli = Cli::try_parse_from([
        "honk-core",
        "--config",
        absent.to_str().unwrap(),
        "--store",
        "db",
        "--data-dir",
        absent.to_str().unwrap(),
        "android-check",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Some(ClashCommand::AndroidCheck { so_mark: 256 })
    ));
    let error = super::handle_clash_command(&cli).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "android-check requires an Android build with the ebpf feature"
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn a_reset_that_cannot_run_leaves_honk_running_without_persistence() {
    let directory = tempfile::tempdir().unwrap();
    drop(honk_provider::state::StateDb::open(directory.path()).unwrap());
    let held = honk_provider::state::StateDb::open(directory.path()).unwrap();
    let degradations = honk_ebpf_runtime::degradations::Degradations::default();
    assert!(
        honk_provider::state::startup::reset_non_strict(directory.path(), &degradations).is_none()
    );
    let issue = degradations
        .get(honk_ebpf_runtime::degradations::Component::Persistence)
        .expect("the failed reset is reported");
    // The reset's own failure is the cause, not the corruption.
    assert_eq!(issue.reason, "in_use");
    drop(held);
}

#[cfg(feature = "ebpf")]
#[test]
fn memlock_rlimit_raises_android_cap_and_falls_back_on_eperm() {
    use std::cell::Cell;

    let infinity = u64::MAX;

    // Already unlimited is a zero-syscall no-op.
    let attempts = Cell::new(0usize);
    let outcome = super::apply_memlock_rlimit(
        infinity,
        || Ok::<_, &str>((infinity, infinity)),
        |_, _| {
            attempts.set(attempts.get() + 1);
            Ok(())
        },
    );
    assert_eq!(attempts.get(), 0);
    assert_eq!(outcome, Ok(None));

    // getrlimit failure skips setrlimit and surfaces a warning.
    let get_err_attempts = Cell::new(0usize);
    let get_err = super::apply_memlock_rlimit(
        infinity,
        || Err::<(u64, u64), _>("EFAULT"),
        |_, _| {
            get_err_attempts.set(get_err_attempts.get() + 1);
            Ok(())
        },
    );
    assert_eq!(get_err_attempts.get(), 0);
    assert!(get_err.is_err());

    // Typical rooted Android shell 64 KiB soft/hard cap lifts to unlimited.
    let mut recorded = Vec::new();
    let lifted = super::apply_memlock_rlimit(
        infinity,
        || Ok::<_, &str>((65_536, 65_536)),
        |soft, hard| {
            recorded.push((soft, hard));
            Ok(())
        },
    );
    assert_eq!(recorded, vec![(infinity, infinity)]);
    assert!(matches!(lifted, Ok(Some(_))));

    // Without CAP_SYS_RESOURCE, fall back from unlimited to raising soft -> hard.
    let mut fallback = Vec::new();
    let raised_to_hard = super::apply_memlock_rlimit(
        infinity,
        || Ok::<_, &str>((65_536, 1_048_576)),
        |soft, hard| {
            fallback.push((soft, hard));
            if soft == infinity {
                Err("EPERM")
            } else {
                Ok(())
            }
        },
    );
    assert_eq!(fallback, vec![(infinity, infinity), (1_048_576, 1_048_576)]);
    assert!(raised_to_hard.is_err());

    // When raising soft -> hard also fails, report the error without retrying further.
    let mut both_fail = Vec::new();
    let fallback_err = super::apply_memlock_rlimit(
        infinity,
        || Ok::<_, &str>((65_536, 1_048_576)),
        |soft, hard| {
            both_fail.push((soft, hard));
            Err("EPERM")
        },
    );
    assert_eq!(
        both_fail,
        vec![(infinity, infinity), (1_048_576, 1_048_576)]
    );
    assert!(fallback_err.is_err());

    // Equal non-unlimited soft/hard limits skip the redundant fallback attempt.
    let mut equal_fail = Vec::new();
    let equal_err = super::apply_memlock_rlimit(
        infinity,
        || Ok::<_, &str>((65_536, 65_536)),
        |soft, hard| {
            equal_fail.push((soft, hard));
            Err("EPERM")
        },
    );
    assert_eq!(equal_fail, vec![(infinity, infinity)]);
    assert!(equal_err.is_err());
}

#[test]
fn a_failed_reopen_bounds_the_log_to_twice_the_limit() {
    use std::io::Write as _;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("honk.log");
    let mut log = RotatingLogFile::open(&path, 100).unwrap();
    log.fail_reopen = true;
    for _ in 0..20 {
        log.write_all(format!("{}\n", "x".repeat(59)).as_bytes())
            .unwrap();
    }
    let rotated = std::fs::metadata(directory.path().join("honk.log.1")).unwrap();
    assert!(
        rotated.len() <= 200,
        "{} bytes after a failed reopen",
        rotated.len()
    );
    assert!(!path.exists());
}

#[test]
fn two_writers_sharing_the_log_rotate_it_once() {
    use std::io::Write as _;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("honk.log");
    let mut first = RotatingLogFile::open(&path, 100).unwrap();
    let mut second = RotatingLogFile::open(&path, 100).unwrap();
    let line = |text: &str| format!("{}\n", text.repeat(59));
    first.write_all(line("a").as_bytes()).unwrap();
    second.write_all(line("b").as_bytes()).unwrap();
    first.write_all(line("c").as_bytes()).unwrap();
    second.write_all(line("d").as_bytes()).unwrap();
    let rotated = std::fs::read_to_string(directory.path().join("honk.log.1")).unwrap();
    assert_eq!(rotated, format!("{}\n{}\n", "a".repeat(59), "b".repeat(59)));
    let current = std::fs::read_to_string(&path).unwrap();
    assert_eq!(current, format!("{}\n{}\n", "c".repeat(59), "d".repeat(59)));
}

#[test]
fn the_log_file_rotates_into_one_private_copy() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("honk.log");
    let rotated = directory.path().join("honk.log.1");
    let mut log = RotatingLogFile::open(&path, 100).unwrap();
    for line in ["a", "b", "c", "d"] {
        log.write_all(line.repeat(59).as_bytes()).unwrap();
        log.write_all(b"\n").unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "d".repeat(59) + "\n"
    );
    assert_eq!(
        std::fs::read_to_string(&rotated).unwrap(),
        "c".repeat(59) + "\n"
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
    for file in [&path, &rotated] {
        assert_eq!(
            std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn a_non_strict_state_db_that_cannot_be_used_leaves_honk_running() {
    use std::os::unix::fs::PermissionsExt as _;

    let mut config = honk_config::Config::default();
    config.experimental.cache_file.enabled = Some(true);

    let unsafe_dir = tempfile::tempdir().unwrap();
    let state = unsafe_dir.path().join(honk_provider::state::STATE_DIR);
    std::fs::create_dir(&state).unwrap();
    // Only a writable directory is still refused; readable ones are tightened.
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o775)).unwrap();
    let reason = |degradations: &honk_ebpf_runtime::degradations::Degradations| {
        degradations
            .get(honk_ebpf_runtime::degradations::Component::Persistence)
            .map(|issue| issue.reason)
    };
    let degradations = honk_ebpf_runtime::degradations::Degradations::default();
    let (db, reset) =
        super::open_state_db(false, &config, unsafe_dir.path(), &degradations).unwrap();
    assert!(db.is_none() && !reset);
    assert_eq!(reason(&degradations), Some("unsafe"));
    let entry = degradations.snapshot().pop().unwrap();
    assert_eq!(entry.rule, Some("group_or_other_bits"));

    let locked_dir = tempfile::tempdir().unwrap();
    drop(honk_provider::state::StateDb::open(locked_dir.path()).unwrap());
    let held = nix::fcntl::Flock::lock(
        std::fs::File::open(locked_dir.path().join(honk_provider::state::STATE_DIR)).unwrap(),
        nix::fcntl::FlockArg::LockExclusiveNonblock,
    )
    .unwrap();
    let degradations = honk_ebpf_runtime::degradations::Degradations::default();
    let (db, reset) =
        super::open_state_db(false, &config, locked_dir.path(), &degradations).unwrap();
    assert!(db.is_none() && !reset);
    assert_eq!(reason(&degradations), Some("locked"));
    drop(held);

    // Password mode makes the db strict: the same unsafe directory refuses startup.
    config.experimental.native_api.password_auth = true;
    assert!(super::open_state_db(false, &config, unsafe_dir.path(), &Default::default()).is_err());

    // A newer schema refuses startup either way.
    config.experimental.native_api.password_auth = false;
    let newer_dir = tempfile::tempdir().unwrap();
    drop(honk_provider::state::StateDb::open(newer_dir.path()).unwrap());
    rusqlite::Connection::open(
        newer_dir
            .path()
            .join(honk_provider::state::STATE_DIR)
            .join(honk_provider::state::DB_FILE),
    )
    .unwrap()
    .execute_batch(&format!(
        "PRAGMA user_version = {}",
        honk_provider::state::SCHEMA_VERSION + 1
    ))
    .unwrap();
    assert!(super::open_state_db(false, &config, newer_dir.path(), &Default::default()).is_err());
}

#[test]
fn nfqueue_requested_with_mock_backend_falls_back_to_disabled() {
    let mut config = honk_config::Config::default();
    config.ebpf_inbound_mut().nfqueue_enable = true;
    assert!(prepare_nfqueue_startup(&mut config, true));
    assert!(!config.ebpf_inbound().nfqueue_enable);
}

#[cfg(not(feature = "ebpf"))]
#[test]
fn nfqueue_requested_without_ebpf_falls_back_to_disabled() {
    let mut config = honk_config::Config::default();
    config.ebpf_inbound_mut().nfqueue_enable = true;
    assert!(prepare_nfqueue_startup(&mut config, false));
    assert!(!config.ebpf_inbound().nfqueue_enable);
}

#[test]
fn config_reserved_mark_mask_matches_datapath_abi() {
    assert_eq!(
        honk_config::routing::DATAPATH_RESERVED_MARK_MASK,
        honk_ebpf_common::SKB_MARK_RESERVED_MASK,
    );
}

#[test]
fn missing_runtime_data_directory_is_created() {
    let root = tempfile::tempdir().expect("create temporary directory");
    let data_dir = root.path().join("nested/data");
    assert!(!data_dir.exists());

    let (effective, error) =
        prepare_runtime_data_dir(&data_dir).expect("prepare runtime data directory");

    assert_eq!(effective, data_dir);
    assert!(error.is_none());
    assert!(effective.is_dir());
    assert_eq!(std::fs::read_dir(&effective).unwrap().count(), 0);
}

#[test]
fn runtime_data_directory_symlink_remains_usable() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().expect("create temporary directory");
    let target = root.path().join("data");
    let link = root.path().join("data-link");
    std::fs::create_dir(&target).expect("create data directory");
    symlink(&target, &link).expect("create data directory symlink");

    let (effective, error) =
        prepare_runtime_data_dir_with_fallback(&link, || Ok(root.path().join("unused-fallback")))
            .expect("prepare symlinked runtime data directory");
    assert_eq!(effective, link);
    assert!(error.is_none());
}

#[test]
fn existing_read_only_data_directory_uses_writable_fallback() {
    let fallback = tempfile::tempdir().expect("create fallback directory");

    let (effective, error) =
        prepare_runtime_data_dir_with_fallback(std::path::Path::new("/proc"), || {
            Ok(fallback.path().to_path_buf())
        })
        .expect("prepare fallback data directory");

    assert_eq!(effective, fallback.path());
    assert!(error.is_some());
}

#[test]
fn unusable_data_directory_and_fallback_preserve_both_errors() {
    let root = tempfile::tempdir().expect("create temporary directory");
    let invalid = root.path().join("not-a-directory");
    std::fs::write(&invalid, "file").expect("create blocking file");

    let error =
        prepare_runtime_data_dir_with_fallback(&invalid, || Ok(std::path::PathBuf::from("/proc")))
            .expect_err("reject unusable fallback");
    let message = error.to_string();
    assert!(message.contains(&invalid.display().to_string()));
    assert!(message.contains("/proc"));
    assert!(message.contains("fallback"));
}

#[test]
fn new_log_file_is_private_regular_and_existing_mode_is_preserved() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().expect("create temporary directory");
    let path = root.path().join("logs/honk.log");
    drop(open_log_file(&path).expect("create log file"));
    let metadata = std::fs::metadata(&path).expect("read log metadata");
    assert!(metadata.is_file());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
        .expect("set existing log permissions");
    drop(open_log_file(&path).expect("reopen existing log file"));
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[test]
fn log_symlink_is_rejected_without_touching_target() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().expect("create temporary directory");
    let target = root.path().join("target.log");
    let link = root.path().join("honk.log");
    std::fs::write(&target, "unchanged").expect("create target");
    symlink(&target, &link).expect("create log symlink");

    assert!(open_log_file(&link).is_err());
    assert_eq!(std::fs::read_to_string(target).unwrap(), "unchanged");
}

#[test]
fn non_regular_log_destination_is_rejected() {
    assert!(open_log_file(std::path::Path::new("/dev/null")).is_err());
}

#[test]
fn log_file_option_parses() {
    let cli = Cli::try_parse_from(["honk-core", "--log-file", "/var/log/honk/cli.log", "reload"])
        .expect("parse log file option");
    assert_eq!(
        cli.log_file.as_deref(),
        Some(std::path::Path::new("/var/log/honk/cli.log"))
    );
}

#[test]
fn reload_command_targets_only_a_locked_instance() {
    let cli = Cli::try_parse_from(["honk-core", "reload"]).expect("parse reload command");
    assert!(matches!(cli.command, Some(ClashCommand::Reload)));

    let directory = tempfile::tempdir().expect("create temporary directory");
    let path = directory.path().join("honk-core.lock");
    let file = std::fs::File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .expect("open instance lock");
    let mut lock = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
        .expect("acquire instance lock");
    publish_instance_pid(&mut lock).expect("publish instance PID");

    assert_eq!(
        running_instance_pid(&path).expect("read locked instance PID"),
        std::process::id() as libc::pid_t
    );
    drop(lock);
    assert!(running_instance_pid(&path).is_err());
}

#[test]
fn a_refused_instance_lock_names_the_holder_and_the_wait() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let path = directory.path().join("honk-core.lock");
    let wait = std::time::Duration::ZERO;
    let _held = acquire_instance_lock(&path, wait).expect("take instance lock");
    let error = acquire_instance_lock(&path, wait).unwrap_err().to_string();
    assert!(
        error.contains(&format!("PID {}", std::process::id())),
        "{error}"
    );
    assert!(error.contains("within 0s"), "{error}");
}

#[test]
fn waited_instance_handoff_publishes_a_parseable_pid() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let path = directory.path().join("honk-core.lock");
    let file = std::fs::File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .expect("open old instance lock");
    let mut old = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
        .expect("lock old instance");
    publish_instance_pid(&mut old).expect("publish old PID");

    let contender_path = path.clone();
    let contender = std::thread::spawn(move || {
        acquire_instance_lock(&contender_path, std::time::Duration::from_secs(2))
    });
    std::thread::sleep(std::time::Duration::from_millis(600));
    drop(old);
    let new = contender.join().unwrap().expect("complete waited handoff");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("{}\n", std::process::id())
    );
    drop(new);
}

#[test]
fn locked_instance_rechecks_the_retained_directory_entry() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let path = directory.path().join("honk-core.lock");
    let stale = directory.path().join("stale.lock");
    let file = std::fs::File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)
        .expect("open candidate lock");
    std::fs::rename(&path, &stale).expect("replace candidate lock");
    std::fs::write(&path, "replacement").expect("create replacement lock");
    let directory_fd = std::fs::File::open(directory.path()).unwrap();

    let error =
        acquire_instance_lock_file(file, Some(directory_fd), &path, std::time::Duration::ZERO)
            .unwrap_err()
            .to_string();
    assert!(error.contains("changed while it was opened"), "{error}");
}

#[test]
fn startup_load_reports_duplicate_node_identity() {
    let file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    std::fs::write(
        file.path(),
        r#"{"outbounds":[{"tag":"a","type":"socks","server":"127.0.0.1","server_port":1080},{"tag":"b","type":"socks","server":"127.0.0.1","server_port":1080}]}"#,
    )
    .unwrap();

    let mut diagnostics = Vec::new();
    let error = load_operator_config(file.path().to_str().unwrap(), &mut diagnostics)
        .expect_err("duplicate node IDs must reject startup");
    assert_eq!(error.diagnostic.code, "duplicate-node-id");
    assert_eq!(error.diagnostic.setting.to_string(), "nodes[2]");
    assert_eq!(error.diagnostic.related_indices, [1]);
    let rendered = error.to_string();
    assert!(rendered.contains("node ID duplicates another node"));
    assert!(!rendered.contains("configuration validation failed"));
}

#[tokio::test]
async fn delay_without_a_url_refuses_a_chain() {
    let front = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    front.set_nonblocking(true).unwrap();
    let front_addr = front.local_addr().unwrap();
    let file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    let port = front_addr.port();
    let ip = front_addr.ip();
    std::fs::write(
        file.path(),
        serde_json::json!({
            "outbounds": [
                {"tag":"front","type":"socks","server":ip.to_string(),"server_port":port},
                {"tag":"land","type":"socks","server":"127.0.0.1","server_port":1},
                {"tag":"via","type":"chain","hops":["front","land"]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let config = file.path().to_str().unwrap();
    let cli = Cli::try_parse_from(["honk-core", "-c", config, "delay", "via"]).unwrap();
    let error = super::handle_clash_command(&cli)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("proxy chain") && error.contains("URL"),
        "{error}"
    );
    assert_eq!(
        front.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = target.local_addr().unwrap().to_string();
    let cli =
        Cli::try_parse_from(["honk-core", "-c", config, "delay", "via", "--url", &url]).unwrap();
    super::handle_clash_command(&cli).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), target.accept())
        .await
        .unwrap()
        .unwrap();
}
