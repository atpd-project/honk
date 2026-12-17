use clap::Parser as _;
use std::path::{Path, PathBuf};

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

fn legacy_store(root: &Path, subscriptions: &[&honk_config::subscription::Subscription]) {
    std::fs::create_dir_all(root).unwrap();
    for sub in subscriptions {
        let path = root.join(crate::subscription::SubscriptionStore::key(sub));
        std::fs::write(path, b"legacy-body").unwrap();
    }
}

fn subscription(name: &str) -> honk_config::subscription::Subscription {
    honk_config::subscription::Subscription {
        url: format!("https://example.invalid/{name}"),
        ..Default::default()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_successor_without_the_instance_lock_leaves_the_state_alone() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let lock_path = directory.path().join("honk-core.lock");
    let _held = nix::fcntl::Flock::lock(
        std::fs::File::create(&lock_path).unwrap(),
        nix::fcntl::FlockArg::LockExclusiveNonblock,
    )
    .unwrap();
    crate::TEST_INSTANCE_LOCK.with(|path| *path.borrow_mut() = Some(lock_path.clone()));

    // One data directory without a db, and one whose db and legacy store
    // belong to the running instance.
    let empty = directory.path().join("empty");
    let running = directory.path().join("running");
    for data_dir in [&empty, &running] {
        std::fs::create_dir(data_dir).unwrap();
        std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let sub = subscription("kept");
    legacy_store(&running.join(".sub"), &[&sub]);
    drop(crate::state::StateDb::open(&running).unwrap());
    let snapshot = |data_dir: &std::path::Path| {
        let mut entries: Vec<_> = walk(data_dir);
        entries.sort();
        entries
    };
    let before = snapshot(&running);

    for data_dir in [&empty, &running] {
        let config = directory.path().join(format!(
            "{}.json",
            data_dir.file_name().unwrap().to_string_lossy()
        ));
        std::fs::write(
            &config,
            serde_json::json!({
                "global": {
                    "data_dir": data_dir.display().to_string(),
                    "store_subscribe": true
                },
                "subscriptions": [{ "name": "sub", "url": sub.url }]
            })
            .to_string(),
        )
        .unwrap();
        let cli =
            crate::Cli::parse_from(["honk-core", "--mock-ebpf", "-c", config.to_str().unwrap()]);
        let error = crate::run(cli).await.unwrap_err();
        assert!(error.to_string().contains("refusing to start"), "{error:#}");
    }
    assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
    assert_eq!(snapshot(&running), before);
    crate::TEST_INSTANCE_LOCK.with(|path| *path.borrow_mut() = None);
}

fn walk(root: &std::path::Path) -> Vec<(PathBuf, u64, std::time::SystemTime)> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let metadata = entry.metadata().unwrap();
        if metadata.is_dir() {
            entries.extend(walk(&entry.path()));
        }
        entries.push((entry.path(), metadata.len(), metadata.modified().unwrap()));
    }
    entries
}

#[test]
fn a_reset_state_db_backs_the_subscription_store() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let state_dir = directory.path().join(crate::state::STATE_DIR);
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = state_dir.join(crate::state::DB_FILE);
    std::fs::write(&file, vec![0x5a; 8192]).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut config = honk_config::Config::default();
    config.global.store_subscribe = true;

    let degradations = crate::degradations::Degradations::default();
    let (db, reset) =
        super::open_state_db(false, &config, directory.path(), &degradations).unwrap();
    assert!(db.is_none() && reset);
    let claimed = super::claim_state(
        db,
        reset,
        &config,
        directory.path(),
        [directory.path().join(".sub")],
        &degradations,
    );
    assert!(claimed.state_db.is_some());
    assert!(
        degradations.snapshot().is_empty(),
        "a successful reset degrades nothing"
    );
    assert!(claimed.subscriptions.is_some());
    assert!(state_dir.join("honk.db.corrupt").exists());
}

#[cfg(feature = "native-api")]
#[tokio::test(flavor = "current_thread")]
async fn a_native_bind_failure_rolls_back_started_owners_before_returning() {
    const CHILD: &str = "HONK_NATIVE_BIND_ROLLBACK_CHILD";
    const NAME: &str = "experimental::state::startup::state_claim_tests::a_native_bind_failure_rolls_back_started_owners_before_returning";
    // Startup installs a process-wide data directory, unlike the other state fixtures.
    if crate::test_support::run_exact_in_child(CHILD, NAME) {
        return;
    }

    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::tempdir().unwrap();
    let data_dir = directory.path().join("data");
    std::fs::create_dir(&data_dir).unwrap();
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let lock_path = directory.path().join("honk-core.lock");
    crate::TEST_INSTANCE_LOCK.with(|path| *path.borrow_mut() = Some(lock_path.clone()));
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let config = directory.path().join("config.json");
    std::fs::write(
        &config,
        serde_json::json!({
            "global": { "data_dir": data_dir.display().to_string() },
            "experimental": {
                "native_api": {
                    "enabled": true,
                    "listen": occupied.local_addr().unwrap().to_string(),
                    "allow_anonymous_loopback": true
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let cli = crate::Cli::parse_from(["honk-core", "--mock-ebpf", "-c", config.to_str().unwrap()]);

    let error = crate::run(cli)
        .await
        .expect_err("an occupied native listener must refuse startup");
    assert!(
        error
            .to_string()
            .contains("native API listener bind failed"),
        "{error:#}"
    );
    let _lock = nix::fcntl::Flock::lock(
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap(),
        nix::fcntl::FlockArg::LockExclusiveNonblock,
    )
    .expect("startup rollback retained the instance lock");
    crate::TEST_INSTANCE_LOCK.with(|path| *path.borrow_mut() = None);
}
