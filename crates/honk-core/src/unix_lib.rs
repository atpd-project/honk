#[cfg(test)]
pub(crate) mod test_support {
    #[global_allocator]
    pub(crate) static GLOBAL: &stats_alloc::StatsAlloc<std::alloc::System> =
        &stats_alloc::INSTRUMENTED_SYSTEM;

    #[cfg(feature = "ebpf")]
    pub(crate) mod optmem;
    pub(crate) mod routed_udp;

    pub(crate) fn run_exact_in_child(env: &str, name: &str) -> bool {
        if std::env::var(env).as_deref() == Ok(name) {
            return false;
        }
        let executable = std::env::current_exe().unwrap();
        let listed = std::process::Command::new(&executable)
            .args(["--exact", name, "--list", "--format", "terse"])
            .output()
            .unwrap();
        assert!(listed.status.success());
        assert_eq!(
            String::from_utf8(listed.stdout).unwrap().trim(),
            format!("{name}: test")
        );
        assert!(
            std::process::Command::new(executable)
                .args(["--exact", name, "--test-threads=1", "--nocapture"])
                .env(env, name)
                .status()
                .unwrap()
                .success()
        );
        true
    }

    /// A no-auth SOCKS5 server that relays IPv4 CONNECT requests over real
    /// sockets and records each requested target.
    pub(crate) struct Socks5Relay {
        pub(crate) addr: std::net::SocketAddr,
        pub(crate) requests: std::sync::Arc<parking_lot::Mutex<Vec<std::net::SocketAddr>>>,
    }

    pub(crate) async fn socks5_relay() -> Socks5Relay {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests: std::sync::Arc<parking_lot::Mutex<Vec<_>>> = std::sync::Arc::default();
        let log = std::sync::Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let (mut client, _) = listener.accept().await.unwrap();
                let log = std::sync::Arc::clone(&log);
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    client.read_exact(&mut greeting).await.unwrap();
                    let mut methods = vec![0u8; greeting[1] as usize];
                    client.read_exact(&mut methods).await.unwrap();
                    client.write_all(&[5, 0]).await.unwrap();
                    let mut request = [0u8; 10];
                    client.read_exact(&mut request).await.unwrap();
                    assert_eq!(request[..4], [5, 1, 0, 1], "IPv4 CONNECT");
                    let target = std::net::SocketAddr::from((
                        [request[4], request[5], request[6], request[7]],
                        u16::from_be_bytes([request[8], request[9]]),
                    ));
                    log.lock().push(target);
                    let mut upstream = tokio::net::TcpStream::connect(target).await.unwrap();
                    client
                        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        Socks5Relay { addr, requests }
    }

    /// A chain `via` from a SOCKS5 `front` to a SOCKS5 `land`, then its hops.
    pub(crate) fn socks5_chain(
        front: &Socks5Relay,
        land: &Socks5Relay,
    ) -> [honk_config::node::Node; 3] {
        use honk_config::node::{Node, OutboundConfig};

        let socks5 = |name: &str, relay: &Socks5Relay| {
            let mut node = Node {
                name: name.into(),
                address: relay.addr.to_string(),
                port: relay.addr.port(),
                outbound: OutboundConfig::Socks5(Default::default()),
                ..Default::default()
            };
            node.id = node.derive_id();
            node
        };
        let front = socks5("front", front);
        let land = socks5("land", land);
        let via = Node::chain_from_nodes("via", &[&front, &land]).unwrap();
        [via, front, land]
    }

    /// Minimal RFC 9849 (`0xfe0d`) ECHConfigList accepted by both `honk-config` and BoringSSL.
    pub(crate) const VALID_ECH_CONFIG_B64: &str =
        "AD7+DQA6AQAgACBCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQgAEAAEAAUALZXhhbXBsZS5jb20AAA==";
}

pub use honk_outbound::alive as outbound;
pub use honk_outbound::group;
pub use honk_outbound::proxy;

/// Build-time release tag or Git description; package version without Git metadata.
pub const VERSION: &str = env!("HONK_VERSION");
/// The commit this binary was built from; empty when the build had no Git checkout.
pub const REVISION: &str = env!("HONK_REVISION");
/// The target triple this binary was built for.
pub const TARGET: &str = env!("HONK_TARGET");

pub use platform::configure_process_environment;

use clap::Parser;
use honk_config::Config;
use honk_config::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SettingPath, finish_attempt, report_detailed_diagnostics,
};
use honk_config::error::{DetailedConfigError, ErrorCategory};
use logging::{
    LOG_FILE_LIMIT, LocalTime, QUIET_LOG_TARGETS, RotatingLogFile, console_ansi, console_log_layer,
    resolved_log_file_path,
};
#[cfg(test)]
use state::startup::open_state_db;
use state::startup::{DeferredClaimSpec, claim_state, claim_state_with_spec, spawn_open_state_db};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{error, info, warn};

/// Raise the soft descriptor limit toward the hard maximum, then return the
/// one startup snapshot used to size every control-plane descriptor owner.
fn raise_nofile_rlimit() -> anyhow::Result<usize> {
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
fn apply_memlock_rlimit<T, E, G, S>(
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
fn total_memory_bytes() -> Option<u64> {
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
#[cfg(feature = "ebpf")]
fn detect_default_interface() -> Option<String> {
    let links = ebpf::interface::dump_links().ok()?;
    ebpf::interface::default_route_interface(&links)
        .ok()
        .flatten()
}

/// Default eBPF object file embedded into the binary.
/// Built-in eBPF object embedded at compile time by build.rs.
/// `--bpf-object` CLI flag overrides this at runtime.
#[cfg(feature = "ebpf")]
const DEFAULT_BPF_OBJECT: &[u8] = include_bytes!(env!("HONK_EBPF_OBJECT"));

#[derive(clap::Subcommand, Debug)]
pub enum ClashCommand {
    /// Check Android kernel prerequisites without attaching a datapath
    AndroidCheck {
        /// Bypass SO_MARK to check, expressed as a decimal integer
        #[arg(long, default_value_t = honk_ebpf_common::DAE_BYPASS_MARK)]
        so_mark: u32,
    },
    /// Set clash mode (rule / global / direct)
    Mode {
        /// Mode value: rule, global, or direct
        mode: String,
    },
    /// Set selector group proxy choice
    Proxy {
        /// Selector group name
        group: String,
        /// Node name to select
        node: String,
    },
    /// Test per-node TCP connect latency
    Delay {
        /// Node name to test
        node: String,
        /// Optional target URL (defaults to node address:port)
        #[arg(short, long)]
        url: Option<String>,
    },
    /// Ask the running instance to reload its configured file
    Reload,
    /// Read the configuration db
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Manage the password-mode administrator
    Admin {
        #[command(subcommand)]
        action: AdminCommand,
    },
    /// Run the built-in MCP stdio server
    #[cfg(feature = "mcp")]
    Mcp(honk_mcp::McpArgs),
}

#[derive(clap::Subcommand, Debug)]
pub enum AdminCommand {
    /// Delete the administrator record so that setup opens again; refused while honk-core runs
    Reset,
}

#[derive(clap::Subcommand, Debug)]
pub enum ConfigCommand {
    /// Write the active revision as one dae file, listener secrets included
    Export {
        /// New file to write; an existing one is refused
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// Leave the listener secrets out
        #[arg(long)]
        without_secrets: bool,
    },
}

#[derive(Parser, Debug)]
#[command(author, version = VERSION, about, long_about = None, disable_version_flag = true)]
#[command(arg(clap::Arg::new("version")
    .short('v')
    .long("version")
    .action(clap::ArgAction::Version)
    .help("Print version")))]
pub struct Cli {
    /// Subcommand (reload, mode, proxy, delay)
    #[command(subcommand)]
    pub command: Option<ClashCommand>,

    /// Path to configuration file
    #[arg(short, long, default_value = "/etc/honk/config.json")]
    pub config: PathBuf,

    /// Append operational logs to this path, overriding `global.log_file`
    #[arg(long, value_name = "PATH")]
    pub log_file: Option<PathBuf>,

    /// Path to an external eBPF object file (for real eBPF backend).
    /// If omitted, the built-in object file is used.
    #[arg(short = 'b', long)]
    pub bpf_object: Option<PathBuf>,

    /// BPF pin root directory
    #[arg(long, default_value = "/sys/fs/bpf")]
    pub bpf_pin_root: PathBuf,

    /// Run in debug mode with verbose logging
    #[arg(short, long)]
    pub debug: bool,

    /// Omit timestamps from console log lines, for journald or another
    /// logger that stamps them itself. The log file keeps its timestamps.
    #[arg(long)]
    pub disable_timestamp: bool,

    /// Use mock eBPF backend (for testing without kernel support)
    #[arg(long)]
    pub mock_ebpf: bool,

    /// Where the administered configuration lives: the `-c` file tree, or the
    /// revisions in `<data-dir>/state/honk.db`
    #[arg(long, value_enum, default_value = "file")]
    pub store: ConfigStore,

    /// Runtime data directory holding the state db; must equal `global.data_dir`
    #[arg(long, value_name = "PATH", default_value = honk_config::paths::DEFAULT_DATA_DIR, global = true)]
    pub data_dir: PathBuf,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigStore {
    File,
    Db,
}

/// Starts kernel BTF parsing and embedded eBPF layout validation before Tokio
/// worker initialization or configuration parsing runs.
pub fn preload_startup_btf(cli: &Cli) {
    #[cfg(feature = "ebpf")]
    if cli.command.is_none() && !cli.mock_ebpf && cli.bpf_object.is_none() {
        ebpf::real::preload_default_btf(DEFAULT_BPF_OBJECT, Some(&cli.data_dir));
    }
    #[cfg(not(feature = "ebpf"))]
    let _ = cli;
}

pub async fn handle_clash_command(cli: &Cli) -> anyhow::Result<()> {
    use std::time::Duration;

    let cmd = cli.command.as_ref().expect("subcommand required");
    let read_config = || -> anyhow::Result<Config> {
        match cli.store {
            ConfigStore::File => Ok(Config::from_file(cli.config.to_str().unwrap())?),
            #[cfg(feature = "native-api")]
            ConfigStore::Db => {
                let text = native_api::store::db::export(&cli.data_dir, true)
                    .map_err(|error| anyhow::anyhow!("configuration db: {error}"))?;
                Ok(Config::from_json_str(&text)?)
            }
            #[cfg(not(feature = "native-api"))]
            ConfigStore::Db => anyhow::bail!("--store db needs the native-api feature"),
        }
    };

    match cmd {
        #[cfg(feature = "mcp")]
        ClashCommand::Mcp(args) => service::mcp::run_from_args(args.clone()).await?,
        ClashCommand::AndroidCheck { so_mark } => android_check(cli, *so_mark)?,
        #[cfg(feature = "native-api")]
        ClashCommand::Config {
            action:
                ConfigCommand::Export {
                    out,
                    without_secrets,
                },
        } => {
            native_api::store::db::export_to(&cli.data_dir, out, !without_secrets)?;
            println!(
                "Exported the active configuration revision to {}",
                out.display()
            );
        }
        #[cfg(not(feature = "native-api"))]
        ClashCommand::Config { .. } => anyhow::bail!("config export needs the native-api feature"),
        ClashCommand::Admin {
            action: AdminCommand::Reset,
        } => {
            let deleted = state::reset_admin(&cli.data_dir)
                .map_err(|error| anyhow::anyhow!("admin reset: {error}"))?;
            if deleted {
                println!("Deleted the administrator; setup is open again");
            } else {
                println!("No administrator was set up");
            }
        }
        ClashCommand::Reload => {
            let pid = request_reload_file(platform::open_instance_lock(false)?)?;
            println!("Reload requested for honk-core process {pid}");
        }
        ClashCommand::Mode { mode } => {
            anyhow::ensure!(
                cli.store == ConfigStore::File,
                "mode edits the -c file; with --store db, change default_mode through the native API"
            );
            let mut config = Config::from_file(cli.config.to_str().unwrap())?;
            let modes = config.experimental.clash_api.effective_modes();
            let Some(id) = honk_config::experimental::clash_mode_id(&modes, mode) else {
                anyhow::bail!("Invalid mode '{}'. Valid modes: {}", mode, modes.join(", "));
            };
            let mode = &modes[usize::from(id)];
            config.experimental.clash_api.default_mode = mode.clone();
            config.validate()?;
            config.to_file(cli.config.to_str().unwrap())?;
            println!("Mode set to {}", mode);
        }
        ClashCommand::Proxy { group, node } => {
            let config = read_config()?;
            let group_exists = config.groups.iter().any(|g| g.name == *group);
            if !group_exists {
                anyhow::bail!("Group '{}' not found in configuration", group);
            }
            let node_exists = config.nodes.iter().any(|n| n.name == *node);
            if !node_exists {
                anyhow::bail!("Node '{}' not found in configuration", node);
            }
            println!("Proxy group '{}' set to '{}'", group, node);
        }
        ClashCommand::Delay { node, url } => {
            let config = read_config()?;
            config.validate()?;
            honk_outbound::util::init_bypass_mark(config.global.effective_so_mark())?;
            honk_outbound::bootstrap::set_global(
                honk_outbound::bootstrap::BootstrapResolver::parse(
                    &config.global.bootstrap_resolver,
                ),
            );
            let target_node = config
                .nodes
                .iter()
                .find(|n| n.name == *node)
                .ok_or_else(|| anyhow::anyhow!("Node '{}' not found in configuration", node))?;

            let addr = if let Some(u) = url {
                u.clone()
            } else if target_node.chain_hops().is_some() {
                anyhow::bail!(
                    "Node '{}' is a proxy chain with no address of its own; pass a URL",
                    node
                );
            } else {
                format!("{}:{}", target_node.host(), target_node.port)
            };

            let start = std::time::Instant::now();
            let timeout = Duration::from_secs(5);
            match honk_outbound::util::connect_outbound(&addr, timeout).await {
                Ok(stream) => {
                    let elapsed = start.elapsed();
                    drop(stream);
                    println!("{}: {}ms", node, elapsed.as_millis());
                }
                Err(e) => {
                    anyhow::bail!("Failed to connect to {} ({}): {}", node, addr, e);
                }
            }
        }
    }
    Ok(())
}

fn android_check(cli: &Cli, so_mark: u32) -> anyhow::Result<()> {
    anyhow::ensure!(!cli.mock_ebpf, "android-check cannot use --mock-ebpf");
    #[cfg(all(feature = "ebpf", target_os = "android"))]
    {
        let object = match &cli.bpf_object {
            Some(path) => std::fs::read(path).map_err(|error| {
                anyhow::anyhow!("read diagnostic eBPF object {}: {error}", path.display())
            }),
            None => Ok(DEFAULT_BPF_OBJECT.to_vec()),
        };
        if let Some(warning) = raise_memlock_rlimit() {
            eprintln!("[warn] {warning}");
        }
        ebpf::real::android_check(object, so_mark)
    }
    #[cfg(not(all(feature = "ebpf", target_os = "android")))]
    {
        let _ = so_mark;
        anyhow::bail!("android-check requires an Android build with the ebpf feature")
    }
}

fn publish_instance_pid(file: &mut std::fs::File) -> anyhow::Result<()> {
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
fn running_instance_pid(path: &std::path::Path) -> anyhow::Result<libc::pid_t> {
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

fn request_reload_file(opened: platform::OpenedInstanceLock) -> anyhow::Result<libc::pid_t> {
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
struct InstanceLockGuard {
    _lock: nix::fcntl::Flock<std::fs::File>,
    _directory: Option<std::fs::File>,
}

#[cfg(test)]
fn acquire_instance_lock(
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

fn acquire_instance_lock_file(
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
    static TEST_INSTANCE_LOCK: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Only the real datapath owns fixed dae0/daens/TC resources. Mock mode must
/// remain usable without access to the process-global /run lock.
fn instance_lock(mock_mode: bool) -> anyhow::Result<Option<InstanceLockGuard>> {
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

/// Returns whether NFQUEUE was requested but disabled because it is unavailable.
fn prepare_nfqueue_startup(config: &mut Config, mock_mode: bool) -> bool {
    if !config.global.nfqueue_enable {
        return false;
    }

    let reason = if platform::is_android_host() {
        Some("rooted Android supports device-local interception without NFQUEUE".to_string())
    } else if mock_mode {
        Some("the mock eBPF backend was selected".to_string())
    } else {
        #[cfg(not(feature = "ebpf"))]
        {
            Some("honk-core was built without the ebpf feature".to_string())
        }
        #[cfg(feature = "ebpf")]
        {
            honk_nfqueue::preflight()
                .err()
                .map(|error| error.to_string())
        }
    };

    if let Some(reason) = reason {
        warn!(
            requested = true,
            %reason,
            "NFQUEUE is unavailable at startup; continuing with NFQUEUE staging disabled"
        );
        config.global.nfqueue_enable = false;
        return true;
    }
    false
}

fn probe_runtime_data_dir(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;

    std::fs::create_dir_all(path)?;
    if !std::fs::metadata(path)?.is_dir() {
        return Err(std::io::Error::other(
            "runtime data path is not a directory",
        ));
    }

    let probe = path.join(format!(
        ".honk-write-probe-{}",
        uuid::Uuid::new_v4().as_simple()
    ));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&probe)?;
    drop(file);
    std::fs::remove_file(probe)
}

fn prepare_runtime_data_dir_with_fallback(
    requested: &std::path::Path,
    fallback: impl FnOnce() -> std::io::Result<PathBuf>,
) -> anyhow::Result<(PathBuf, Option<std::io::Error>)> {
    let requested_error = match probe_runtime_data_dir(requested) {
        Ok(()) => return Ok((requested.to_path_buf(), None)),
        Err(error) => error,
    };
    let fallback = fallback().map_err(|fallback_error| {
        anyhow::anyhow!(
            "runtime data directory {} is unusable: {requested_error}; determine fallback working directory: {fallback_error}",
            requested.display()
        )
    })?;
    probe_runtime_data_dir(&fallback).map_err(|fallback_error| {
        anyhow::anyhow!(
            "runtime data directory {} is unusable: {requested_error}; fallback {} is unusable: {fallback_error}",
            requested.display(),
            fallback.display()
        )
    })?;
    Ok((fallback, Some(requested_error)))
}

fn prepare_runtime_data_dir(
    requested: &std::path::Path,
) -> anyhow::Result<(PathBuf, Option<std::io::Error>)> {
    prepare_runtime_data_dir_with_fallback(requested, std::env::current_dir)
}

/// A cached Clash mode still in `modes`, else `default_mode`, else `Rule`.
#[cfg(feature = "clash-api")]
fn startup_clash_mode(
    mode_db: Option<&state::cache::CacheDb>,
    modes: &[String],
    default_mode: &str,
) -> String {
    let known = |mode: &str| honk_config::experimental::clash_mode_id(modes, mode).is_some();
    mode_db
        .and_then(|db| db.load_clash_mode())
        .filter(|mode| known(mode))
        .or_else(|| known(default_mode).then(|| default_mode.to_owned()))
        .unwrap_or_else(|| "Rule".to_owned())
}

fn load_operator_config(
    path: &str,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<Config, DetailedConfigError> {
    let start = diagnostics.len();
    // The file loader already owns parse failures; only validation finishes here.
    let config = Config::from_file_with_detailed_diagnostics(path, diagnostics)?;
    let source = diagnostics.get(start).map_or_else(
        || DiagnosticSources::new(Some(path.into())).root(),
        |diagnostic| diagnostic.source.sources().root(),
    );
    admit_operator_config(config, source, diagnostics)
}

fn admit_operator_config(
    config: Config,
    source: honk_config::diagnostic::SourceRef,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<Config, DetailedConfigError> {
    config.append_diagnostics(source.clone(), diagnostics);
    let result = config.validate_detailed().and_then(|()| {
        subscription::validate_subscription_ids(&config.subscriptions).map_err(|_| {
            DetailedConfigError::new(
                ErrorCategory::Validation,
                "invalid-subscription-id",
                source.clone(),
                SettingPath::new("subscriptions").field("id"),
                "subscription IDs must be non-nil and unique",
            )
        })
    });
    let result = result.map_err(|mut error| {
        error.diagnostic.source = source;
        error
    });
    finish_attempt(result.map(|()| config), diagnostics)
}

#[cfg(feature = "native-api")]
fn load_operator_config_captured(
    path: &std::path::Path,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<(Config, Option<configuration::SourceUpdate>), DetailedConfigError> {
    if !path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
    {
        return load_operator_config(path.to_str().unwrap_or(""), diagnostics)
            .map(|config| (config, None));
    }
    let start = diagnostics.len();
    let loaded = match Config::from_json_file_with_sources(
        path,
        &std::collections::HashMap::new(),
        honk_config::sources::SourceLimits::default(),
        diagnostics,
    ) {
        Ok(loaded) => loaded,
        Err(captured_error) => {
            diagnostics.truncate(start);
            let config = load_operator_config(path.to_str().unwrap_or(""), diagnostics)?;
            if config.experimental.native_api.config_write {
                return Err(captured_error);
            }
            return Ok((config, None));
        }
    };
    let source = loaded.sources[0].source.clone();
    let config = admit_operator_config(loaded.config, source, diagnostics)?;
    Ok((
        config,
        Some(configuration::SourceUpdate {
            sources: loaded.sources,
            dependencies: Vec::new(),
            geo_sources: None,
        }),
    ))
}

fn report_startup_failure(diagnostics: &[DetailedDiagnostic]) {
    for diagnostic in diagnostics.iter().filter(|diagnostic| !diagnostic.terminal) {
        eprintln!(
            "{:?} code={} setting={} value={}: {}",
            diagnostic.severity,
            diagnostic.code,
            diagnostic.setting,
            diagnostic.value,
            diagnostic.message,
        );
    }
}

/// Render one runtime admission rejection at the process reporting boundary.
pub(crate) fn report_runtime_admission_error(error: &DetailedConfigError) {
    let diagnostic = error.diagnostic.as_ref();
    tracing::warn!(
        code = diagnostic.code,
        setting = %diagnostic.setting,
        value = %diagnostic.value,
        "runtime configuration rejected: {}",
        diagnostic.message
    );
}

/// Startup failed after the backend, watcher and maintenance owners went live;
/// the singleton lock must outlive their joined cleanup.
async fn abort_startup(
    control_plane: &mut control::ControlPlane,
    subscriptions: subscription::SubscriptionSupervisor,
    error: anyhow::Error,
) -> anyhow::Error {
    let error = control_plane.abort_startup(error).await;
    if let Err(shutdown) = subscriptions.shutdown().await {
        warn!(%shutdown, "subscription startup state failed to stop");
    }
    error
}

async fn prepare_startup_subscriptions(
    config: &mut honk_config::Config,
    store: Option<subscription::SubscriptionStore>,
    diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
) -> anyhow::Result<(
    subscription::SubscriptionSupervisor,
    config_diagnostics::DiagnosticBuckets,
)> {
    let mut supervisor =
        subscription::SubscriptionSupervisor::prepare(config, store, diagnostics).await?;
    let diagnostics = supervisor.take_startup_diagnostics();
    *config = config
        .clone()
        .assemble(honk_config::resolve_group_filters)
        .map_err(|error| anyhow::anyhow!("invalid assembled configuration: {error}"))?;
    for group in &config.groups {
        info!(
            "Group '{}' resolved {} node(s)",
            group.name,
            group.nodes.len()
        );
    }
    info!(
        "Loaded {} nodes, {} groups, {} routing rules",
        config.nodes.len(),
        config.groups.len(),
        config.routing.rules.len()
    );
    Ok((supervisor, diagnostics))
}

async fn prepare_control_plane_inputs(
    mut config: honk_config::Config,
    dns_socket_budget: dns::transport::DnsSocketBudget,
    resource_budget: control::ResourceBudget,
) -> anyhow::Result<control::PreparedControlPlane> {
    let queued = std::time::Instant::now();
    dns::ecs::resolve_client_subnet(&mut config.dns).await;
    rule_set_remote::prepare_remote_rule_sets(&mut config).await?;
    tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        let dns_client_subnet = config
            .dns
            .effective_client_subnet()
            .map_err(anyhow::Error::new)?;
        let traffic_geo = routing::GeoRequirements::for_traffic(&config.routing.rules);
        let dns_geo = dns::routing::DnsRouter::geo_requirements(&config.dns);
        let geo_sources = routing::GeoSourceSet::load(&traffic_geo.union(&dns_geo));
        let mut shared = routing::SharedMatchers::default();
        let router = routing::Router::from_config_sharing(
            &config.routing,
            &config.experimental.clash_api.effective_modes(),
            &geo_sources,
            &mut shared,
        )?;
        info!(
            queue_ms = format_args!("{:.1}", (started - queued).as_secs_f64() * 1000.0),
            compile_ms = format_args!("{:.1}", started.elapsed().as_secs_f64() * 1000.0),
            "Router ready with {} compiled routes",
            router.route_count()
        );

        let proxy_registry = std::sync::Arc::new(proxy::ProxyRegistry::default_resolver()?);
        info!(
            "Proxy registry ready ({} handlers)",
            proxy_registry.handler_count()
        );

        let dns_cache = std::sync::Arc::new(tokio::sync::Mutex::new(dns::cache::DnsCache::new(
            config.dns.cache.max_size,
        )));
        let dns_router = std::sync::Arc::new(dns::routing::DnsRouter::new_sharing(
            &config.dns,
            &config.experimental.clash_api.effective_modes(),
            &geo_sources,
            &mut shared,
        )?);
        drop((geo_sources, shared));
        platform::reclaim_heap_pages();
        let dns_upstream_pool = std::sync::Arc::new(
            dns::upstream_pool::UpstreamPool::new_with_proxy_and_bootstrap(
                &config.dns.upstream,
                dns_router.clone(),
                Some(proxy_registry.clone()),
                config.nodes.clone(),
                config.groups.clone(),
                honk_outbound::bootstrap::BootstrapResolver::parse(
                    &config.global.bootstrap_resolver,
                ),
                config.dns.strategy,
            )?
            .with_socket_budget(dns_socket_budget.clone())
            .with_client_subnet(dns_client_subnet)
            .with_timeouts(
                std::time::Duration::from_millis(config.global.dns_resolve_timeout_ms),
                std::time::Duration::from_millis(config.global.connect_timeout_ms),
            ),
        );
        for u in &config.dns.upstream {
            info!(
                "DNS upstream config: name={} addr={} proto={:?} outbound={:?}",
                u.name, u.address, u.protocol, u.outbound
            );
        }
        let hosts_sources = dns::forwarder::HostsSourceSet::load(&config.dns)?;
        let dns_policy = dns::policy::PolicyId::from_config_with_artifacts(
            &config.dns,
            &hosts_sources.fingerprint(),
            &dns_router.geo_fingerprint(),
        )?;
        let hosts_snapshot = hosts_sources.parse()?;
        let dns_forwarder = std::sync::Arc::new(
            dns::forwarder::DnsForwarder::new(
                dns_upstream_pool.clone() as std::sync::Arc<dyn dns::forwarder::DnsUpstreamPool>,
                dns_cache,
                dns_router,
            )
            .with_socket_budget(dns_socket_budget)
            .with_configured_upstreams(&config.dns)
            .with_timeouts(
                std::time::Duration::from_millis(config.global.dns_resolve_timeout_ms),
                std::time::Duration::from_millis(config.global.connect_timeout_ms),
            )
            .with_strategy(config.dns.strategy)
            .with_cache_enabled(config.dns.cache.enabled)
            .with_cache_ttl(config.dns.cache.ttl.min(u64::from(u32::MAX)) as u32)
            .with_stale_reply_ttl(config.dns.cache.stale_reply_ttl)
            .with_fakeip_config(config.dns.fakeip.as_ref(), None)
            .with_policy_id(dns_policy)
            .with_hosts_snapshot(hosts_snapshot)
            .with_node_hosts(dns::node_host::index(&config)),
        );
        info!("DNS forwarder ready");

        control::PreparedControlPlane::prepare(
            config,
            router,
            proxy_registry,
            dns_forwarder,
            dns_upstream_pool,
            resource_budget,
        )
    })
    .await
    .map_err(|error| anyhow::anyhow!("control-plane preparation blocking task panicked: {error}"))?
}

pub async fn run(cli: Cli) -> anyhow::Result<()> {
    #[cfg(feature = "native-api")]
    let started_at = std::time::SystemTime::now();
    #[cfg(feature = "native-api")]
    let started = std::time::Instant::now();
    // Load the configuration before initializing logging so `log_level` in
    // the config file is honored (previously only --debug/RUST_LOG had any
    // effect and config log_level was silently ignored).
    let mut diagnostics = Vec::new();
    #[cfg(feature = "native-api")]
    let mut native_sources = None;
    #[cfg(not(feature = "native-api"))]
    anyhow::ensure!(
        cli.store == ConfigStore::File,
        "--store db needs the native-api feature"
    );
    let mock_mode = cli.mock_ebpf || cfg!(not(feature = "ebpf"));
    // Everything else in `run` drops before it.
    let _instance_lock = instance_lock(mock_mode)?;
    #[cfg(feature = "ebpf")]
    let btf_preload = (!mock_mode).then(|| {
        ebpf::real::spawn_kernel_btf_load_with_object_and_cache(
            cli.bpf_object.is_none().then_some(DEFAULT_BPF_OBJECT),
            Some(&cli.data_dir),
        )
    });
    #[cfg(feature = "native-api")]
    let mut database = None;
    let startup = (|| -> anyhow::Result<_> {
        #[cfg(feature = "native-api")]
        let mut config = if cli.store == ConfigStore::Db {
            // DbStore needs an absolute, lexically normal entry; a missing -c
            // is fine once the db holds a revision.
            let entry =
                std::fs::canonicalize(&cli.config).or_else(|_| std::path::absolute(&cli.config))?;
            let startup =
                native_api::store::DatabaseStartup::open(&entry, &cli.data_dir, &mut diagnostics)?;
            native_sources = Some(startup.sources.clone());
            let config = startup.config.clone();
            database = Some(startup);
            config
        } else {
            let (config, sources) = load_operator_config_captured(&cli.config, &mut diagnostics)?;
            anyhow::ensure!(
                sources.is_some() || !config.experimental.native_api.config_write,
                "native configuration administration requires a dae source file"
            );
            native_sources = sources;
            config
        };
        #[cfg(not(feature = "native-api"))]
        let mut config = load_operator_config(cli.config.to_str().unwrap(), &mut diagnostics)?;
        #[cfg(not(feature = "native-api"))]
        anyhow::ensure!(
            !config.experimental.native_api.enabled,
            "native-api feature is required"
        );
        #[cfg(not(feature = "dns-syslog"))]
        audit::validate_config(&config.global)?;
        platform::validate_android_datapath_config(
            &config,
            cfg!(target_os = "android") && !mock_mode,
        )?;
        let requested_data_dir = PathBuf::from(&config.global.data_dir);
        let (runtime_data_dir, data_dir_creation_error) =
            prepare_runtime_data_dir(&requested_data_dir)?;
        #[cfg(feature = "native-api")]
        anyhow::ensure!(
            cli.store == ConfigStore::File || runtime_data_dir == requested_data_dir,
            "the configuration db needs its data directory {}; refusing to fall back to {}",
            requested_data_dir.display(),
            runtime_data_dir.display()
        );
        #[cfg(feature = "native-api")]
        anyhow::ensure!(
            !(config.experimental.native_api.enabled
                && config.experimental.native_api.password_auth
                && runtime_data_dir != requested_data_dir),
            "native API password login needs its configured data directory {}; refusing to fall back to {}",
            requested_data_dir.display(),
            runtime_data_dir.display()
        );
        honk_config::paths::set_data_dir(runtime_data_dir).map_err(|requested| {
            anyhow::anyhow!(
                "runtime data directory is already {}; cannot switch to {}",
                honk_config::paths::data_dir().display(),
                requested.display()
            )
        })?;
        // Make `direct`/`block` usable as group members without declaring them
        // in the config (Direct/Block protocols → DirectHandler/BlockHandler).
        config.ensure_builtin_nodes();

        // Effective log level: --debug flag > RUST_LOG env > config log_level >
        // "info".
        let config_level = match config.global.log_level.trim() {
            "" => "info",
            other => other,
        };
        let default_level = if cli.debug { "debug" } else { config_level };
        let env_filter =
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(format!("{default_level},{QUIET_LOG_TARGETS}"))
            });

        let log_file_path = resolved_log_file_path(&config, cli.log_file.as_deref());
        let (log_file_layer, log_file_level) = if let Some(path) = log_file_path.as_ref() {
            let file = RotatingLogFile::open(path, LOG_FILE_LIMIT)?;
            let (filter, level) = tracing_subscriber::reload::Layer::new(env_filter.clone());
            (
                Some(
                    tracing_subscriber::fmt::layer()
                        .with_timer(LocalTime)
                        .with_ansi(false)
                        .with_writer(std::sync::Mutex::new(file))
                        .with_filter(filter),
                ),
                Some(level),
            )
        } else {
            (None, None)
        };
        Ok((
            config,
            requested_data_dir,
            data_dir_creation_error,
            log_file_path,
            log_file_layer,
            log_file_level,
            env_filter,
        ))
    })();
    let (
        mut config,
        requested_data_dir,
        data_dir_creation_error,
        log_file_path,
        log_file_layer,
        log_file_level,
        env_filter,
    ) = match startup {
        Ok(startup) => startup,
        Err(error) => {
            report_startup_failure(&diagnostics);
            return Err(error);
        }
    };

    // Console, optional file, and Clash API output use independent layers.
    // With no `/logs` subscription, the API layer contributes no callsite interest.
    #[cfg(feature = "clash-api")]
    let (clash_log_layer, clash_log_handle) = clash_api::logs::layer();
    #[cfg(feature = "native-api")]
    let (native_log_layer, native_log_binding) = native_api::logs::tracing_layer();

    use tracing_subscriber::prelude::*;
    let (console_filter, console_level) =
        tracing_subscriber::reload::Layer::new(env_filter.clone());
    let registry = tracing_subscriber::registry()
        .with(console_log_layer(
            cli.disable_timestamp,
            console_ansi(
                std::io::IsTerminal::is_terminal(&std::io::stdout()),
                std::env::var_os("NO_COLOR").as_deref(),
            ),
            std::io::stdout,
            console_filter,
        ))
        .with(log_file_layer);
    #[cfg(feature = "clash-api")]
    let registry = registry.with(clash_log_layer);
    #[cfg(feature = "native-api")]
    let registry = registry.with(native_log_layer);
    registry.init();
    #[cfg(feature = "native-api")]
    let engine_level = {
        let mut engine = native_api::logs::EngineLevel::default();
        engine.push(console_level, env_filter.clone());
        if let Some(level) = log_file_level {
            engine.push(level, env_filter);
        }
        engine
    };
    #[cfg(not(feature = "native-api"))]
    let _ = (console_level, log_file_level, env_filter);

    info!(
        since_main_ms = format_args!(
            "{:.1}",
            platform::PROCESS_ENTRY
                .get()
                .map_or(0.0, |entry| entry.elapsed().as_secs_f64() * 1000.0)
        ),
        "honk-core {} starting", VERSION
    );
    info!("Config: {}", cli.config.display());
    if let Some(error) = data_dir_creation_error {
        warn!(
            requested = %requested_data_dir.display(),
            fallback = %honk_config::paths::data_dir().display(),
            %error,
            "Runtime data directory is unusable; using process working directory"
        );
    }
    report_detailed_diagnostics(&diagnostics);
    info!(directory = %honk_config::paths::data_dir().display(), "Runtime data directory configured");
    let degradations = Arc::new(degradations::Degradations::default());
    #[cfg(all(feature = "ebpf", not(target_os = "android")))]
    let (mut _dae0_guard, daens_cfg_tx, mut daens_setup_task) = if !mock_mode {
        let (pending, tx, handle) = daens::spawn_startup_daens()?;
        (Some(pending), Some(tx), Some(handle))
    } else {
        (None, None, None)
    };
    #[cfg(all(feature = "ebpf", target_os = "android"))]
    let (mut _dae0_guard, mut daens_setup_task): (
        Option<daens::Dae0Guard>,
        Option<std::thread::JoinHandle<anyhow::Result<()>>>,
    ) = (None, None);
    #[cfg(feature = "native-api")]
    let db_store_state = database.as_ref().map(|database| database.store.state());
    #[cfg(not(feature = "native-api"))]
    let db_store_state: Option<Arc<state::StateDb>> = None;
    let state_db_task = if db_store_state.is_none() {
        spawn_open_state_db(
            &cli,
            &config,
            honk_config::paths::data_dir().to_path_buf(),
            Arc::clone(&degradations),
        )
    } else {
        None
    };
    let legacy_cache = {
        let (path, cache_id) = config.experimental.cache_file.legacy_cache_file();
        let config_dir = cli.config.parent();
        #[cfg(feature = "native-api")]
        let config_dir = database
            .as_ref()
            .map_or(config_dir, |database| database.store.entry().parent());
        state::import::LegacyCache::locate(path, cache_id, config_dir)
    };
    if let Some(path) = log_file_path.as_ref() {
        info!(path = %path.display(), "File logging enabled");
    }

    let effective_nofile = match raise_nofile_rlimit() {
        Ok(limit) => limit,
        Err(error) => {
            warn!(%error, "Failed to read NOFILE rlimit; using conservative budget");
            1_024
        }
    };
    let mut resource_budget = control::ResourceBudget::for_nofile(effective_nofile);
    match total_memory_bytes() {
        Some(memory) => resource_budget = resource_budget.with_memory(memory),
        None => warn!(
            "Failed to read MemTotal; using descriptor-only UDP endpoints and the default DNS query ceiling"
        ),
    }
    let dns_socket_budget = dns::transport::DnsSocketBudget::new(resource_budget.dns_sockets);
    let tcp_flow_max = resource_budget.active_tcp_flows.saturating_mul(2);
    if tcp_flow_max < 256 {
        warn!(
            nofile = resource_budget.effective_nofile,
            tcp_floor = resource_budget.active_tcp_flows,
            tcp_max = tcp_flow_max,
            "Low TCP flow admission ceiling; raise RLIMIT_NOFILE in the service limits to avoid gateway-wide backpressure"
        );
    }

    honk_outbound::util::init_bypass_mark(config.global.effective_so_mark())?;
    #[cfg(all(target_os = "android", feature = "ebpf"))]
    honk_outbound::util::set_wan_device(detect_default_interface().as_deref());

    #[cfg(feature = "ebpf")]
    let bpf_object_bytes: Option<std::borrow::Cow<'static, [u8]>> = if cli.mock_ebpf {
        None
    } else {
        Some(match &cli.bpf_object {
            Some(path) => {
                info!("Loading real eBPF backend from {}", path.display());
                std::borrow::Cow::Owned(std::fs::read(path).map_err(|e| {
                    anyhow::anyhow!("failed to read eBPF object file {}: {}", path.display(), e)
                })?)
            }
            None => {
                info!("Loading real eBPF backend from built-in object");
                std::borrow::Cow::Borrowed(DEFAULT_BPF_OBJECT)
            }
        })
    };

    #[cfg(feature = "ebpf")]
    if bpf_object_bytes.is_some() {
        raise_memlock_rlimit();
    }

    #[cfg(all(feature = "ebpf", target_os = "android"))]
    if let Some(object) = bpf_object_bytes.as_deref() {
        ebpf::real::android_preflight(object, config.global.effective_so_mark())
            .map_err(|error| error.context("Android eBPF phase-0 preflight"))?;
        info!("Android eBPF phase-0 preflight passed without network mutations");
    }

    // Install the bootstrap resolver for proxy-server hostname lookups so
    // node dials never depend on the (potentially self-intercepted) regular
    // DNS path — without it a restart can deadlock: nodes are unreachable
    // because their hostnames do not resolve, and the hostnames do not
    // resolve because no node is reachable yet.
    honk_outbound::bootstrap::set_global(honk_outbound::bootstrap::BootstrapResolver::parse(
        &config.global.bootstrap_resolver,
    ));
    if !config.global.bootstrap_resolver.is_empty() {
        info!("Bootstrap resolver: {}", config.global.bootstrap_resolver);
    }

    #[cfg(feature = "native-api")]
    if let Some(database) = database.as_mut() {
        database.record()?;
    }
    let deferred_subscriptions = cfg!(target_os = "android") && !mock_mode;
    let strict_state_db =
        cli.store == ConfigStore::Db || config.experimental.native_api.password_auth;
    let defer_state_claim = db_store_state.is_none()
        && state_db_task.is_some()
        && !strict_state_db
        && (deferred_subscriptions || config.subscriptions.is_empty());
    let (state_db, claimed_subscriptions, deferred_state_claim) = if defer_state_claim {
        (
            None,
            None,
            Some((
                state_db_task.expect("checked above"),
                DeferredClaimSpec::from_config(&config),
            )),
        )
    } else {
        let (opened_db, state_reset) = match state_db_task {
            Some(task) => task
                .join()
                .map_err(|_| anyhow::anyhow!("state database loader thread panicked"))??,
            None => (None, false),
        };
        let claimed = claim_state(
            db_store_state.or(opened_db),
            state_reset,
            &config,
            honk_config::paths::data_dir(),
            subscription::legacy_store_roots(),
            &degradations,
        );
        (claimed.state_db, claimed.subscriptions, None)
    };
    let mut subscription_inputs = Some((claimed_subscriptions, diagnostics));
    let mut prepared_subscriptions = if deferred_subscriptions {
        None
    } else {
        let (store, diagnostics) = subscription_inputs.take().unwrap();
        Some(prepare_startup_subscriptions(&mut config, store, diagnostics).await?)
    };

    // The old instance owns queue 320 until this lock is released. Check
    // NFQUEUE only after the handoff so a transient busy result cannot turn
    // a healthy restart into a permanently degraded process.
    let nfqueue_unavailable = prepare_nfqueue_startup(&mut config, mock_mode);
    #[cfg(feature = "ebpf")]
    let nfqueue_prebind =
        (!mock_mode && !platform::is_android_host() && config.global.nfqueue_enable)
            .then(|| {
                std::thread::Builder::new()
                    .name("honk-nfq-prep".into())
                    .spawn(honk_nfqueue::NfqueueService::prepare)
                    .ok()
            })
            .flatten();
    #[cfg(feature = "native-api")]
    let native_enabled = config.experimental.native_api.enabled;
    #[cfg(feature = "ebpf")]
    let (startup_tproxy_port, startup_lan_interface, startup_wan_interface) = (
        config.global.tproxy_port,
        config.global.lan_interface.clone(),
        config.global.wan_interface.clone(),
    );
    let startup_tproxy_mark = config.global.tproxy_mark;
    #[cfg(all(feature = "ebpf", not(target_os = "android")))]
    if let Some(tx) = daens_cfg_tx {
        let _ = tx.send((startup_tproxy_mark, startup_tproxy_port));
    }
    let mut deferred_config = None;
    let control_plane_prep = if !mock_mode && prepared_subscriptions.is_some() {
        // A task spawned here waits in this worker's LIFO slot, which no other
        // worker steals, until the synchronous eBPF startup below yields.
        let runtime = tokio::runtime::Handle::current();
        let prep = prepare_control_plane_inputs(config, dns_socket_budget.clone(), resource_budget);
        Some(tokio::task::spawn_blocking(move || runtime.block_on(prep)))
    } else {
        deferred_config = Some(config);
        None
    };

    #[cfg(feature = "ebpf")]
    let mut interface_handoff = None;
    let ebpf_backend: Box<dyn ebpf::EbpfBackend> = if cli.mock_ebpf {
        #[cfg(feature = "ebpf")]
        {
            _dae0_guard = None;
        }
        info!("Using mock eBPF backend");
        Box::new(ebpf::mock::MockEbpfBackend::new())
    } else {
        #[cfg(feature = "ebpf")]
        {
            let bpf_object_bytes = bpf_object_bytes
                .as_deref()
                .expect("real eBPF startup has phase-0 object bytes");
            #[cfg(target_os = "android")]
            let (guard, dae0_setup) = {
                let (guard, dae0_setup) = daens::create_dae0_link()?;
                info!(
                    "dae0 link created before eBPF load (ifindex={})",
                    dae0_setup.ifindex()
                );
                daens_setup_task = Some(std::thread::spawn(move || {
                    daens::setup_daens_namespace(startup_tproxy_mark, startup_tproxy_port)
                }));
                (guard, dae0_setup)
            };
            #[cfg(target_os = "android")]
            {
                _dae0_guard = Some(guard);
            }
            #[cfg(not(target_os = "android"))]
            let dae0_source = daens::Dae0Source::Pending(
                _dae0_guard
                    .as_mut()
                    .expect("real eBPF startup initialized pending dae0 guard"),
            );
            #[cfg(target_os = "android")]
            let dae0_source = daens::Dae0Source::Ready(&dae0_setup);
            let (backend, handoff) = ebpf::real::start_interfaces_with_btf(
                bpf_object_bytes,
                &cli.bpf_pin_root,
                startup_tproxy_port,
                dae0_source,
                &startup_lan_interface,
                &startup_wan_interface,
                &degradations,
                ebpf::interface::read_topology,
                btf_preload,
                daens_setup_task.take(),
                Some(honk_config::paths::data_dir()),
            )
            .await?;
            interface_handoff = Some(handoff);

            Box::new(backend)
        }
        #[cfg(not(feature = "ebpf"))]
        {
            info!("eBPF feature not compiled in, using mock backend");
            Box::new(ebpf::mock::MockEbpfBackend::new())
        }
    };
    #[cfg(feature = "ebpf")]
    let mut ebpf_backend = ebpf_backend;

    let (state_db, deferred_subscriptions_store) = if let Some((task, spec)) = deferred_state_claim
    {
        let (opened_db, state_reset) = task
            .join()
            .map_err(|_| anyhow::anyhow!("state database loader thread panicked"))??;
        let claimed = claim_state_with_spec(
            opened_db,
            state_reset,
            &spec,
            honk_config::paths::data_dir(),
            subscription::legacy_store_roots(),
            &degradations,
        );
        (claimed.state_db, claimed.subscriptions)
    } else {
        (state_db, None)
    };

    // First-fetch tasks may outlive the startup grace period. The Android
    // registrar must therefore exist before any subscription opens a socket.
    let (mut subscription_supervisor, startup_diagnostics) =
        if let Some(mut prepared) = prepared_subscriptions.take() {
            if deferred_subscriptions_store.is_some() {
                prepared.0.set_store(deferred_subscriptions_store);
            }
            prepared
        } else {
            let (store, diagnostics) = subscription_inputs.take().unwrap();
            let store = deferred_subscriptions_store.or(store);
            let cfg = deferred_config
                .as_mut()
                .expect("deferred subscriptions retain mutable startup config");
            prepare_startup_subscriptions(cfg, store, diagnostics).await?
        };

    if !mock_mode {
        #[cfg(feature = "ebpf")]
        {
            // Attach dae0_ingress on dae0 in the host namespace, then ensure the
            // concurrent daens namespace setup succeeded before attaching sk_lookup
            // and dae0peer_ingress inside daens.
            ebpf_backend.attach_dae0_programs()?;
            info!("dae0 programs attached");

            if let Some(handle) = daens_setup_task.take() {
                handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("daens namespace setup thread panicked"))??;
            }
            info!("dae0peer configured in daens netns");

            // Attach the sk_lookup program in daens (scoped switch inside
            // the backend).  It overrides socket selection for proxy-bound
            // packets arriving on dae0peer and delivers them to the TPROXY
            // listener while keeping the original destination intact.
            ebpf_backend.attach_sk_lookup()?;
            info!("tproxy_sk_lookup attached in daens");

            // Attach the dae0peer TC ingress program (scoped switch inside
            // the backend).  It uses bpf_sk_assign() to hand proxy-bound
            // packets to the transparent listener socket while preserving
            // the original destination.
            ebpf_backend.attach_dae0peer_ingress()?;
            info!("dae0peer_ingress attached in daens");
        }
    } else {
        info!("Skipping real interface binding (mock mode)");
    }

    // We follow Go dae-core: no global iptables PREROUTING rules. Proxy-bound
    // traffic is selected by the LAN ingress TC eBPF program and redirected to
    // the dae0 link; dae0peer_ingress / tproxy_sk_lookup in daens then assign
    // it (bpf_sk_assign) to the TPROXY listener sockets bound inside daens.
    // Accepted connections are handled on host-netns worker threads, and
    // replies to the client egress dae0peer and take the host dae0_ingress
    // rewrite path. Direct traffic bypasses userspace.
    if !mock_mode {
        info!(
            "Using eBPF TC redirect datapath (tproxy_mark=0x{:x})",
            startup_tproxy_mark
        );
    } else {
        info!("Skipping eBPF datapath setup (mock mode)");
    }

    let prep_wait = std::time::Instant::now();
    let prepared_cp = match control_plane_prep {
        Some(handle) => handle
            .await
            .map_err(|error| anyhow::anyhow!("control-plane preparation panicked: {error}"))??,
        None => {
            prepare_control_plane_inputs(
                deferred_config.expect("startup config available for control-plane prep"),
                dns_socket_budget,
                resource_budget,
            )
            .await?
        }
    };
    info!(
        wait_ms = format_args!("{:.1}", prep_wait.elapsed().as_secs_f64() * 1000.0),
        "Control-plane preparation joined"
    );
    ebpf::record_pname_routing(prepared_cp.router(), ebpf_backend.as_ref(), &degradations);
    let dns_upstream_pool = prepared_cp.dns_upstream_pool();
    let finish_started = std::time::Instant::now();
    let mut control_plane = control::ControlPlane::finish_with_ebpf(
        prepared_cp,
        ebpf_backend,
        Arc::clone(&degradations),
    )?;
    honk_outbound::bootstrap::set_node_host_resolver(Some(dns::node_host::resolver(
        &control_plane.dns_service(),
    )));
    if nfqueue_unavailable {
        control_plane
            .startup_downgrades()
            .record_nfqueue_unavailable();
    }
    #[cfg(feature = "native-api")]
    let native_observation = if native_enabled {
        Some(native_api::observation::NativeObservation::attach(&mut control_plane).await)
    } else {
        None
    };
    control_plane
        .install_startup_diagnostics(startup_diagnostics)
        .await;
    control_plane.set_log_file_override(cli.log_file.clone(), log_file_path);
    #[cfg(feature = "ebpf")]
    control_plane.set_nfqueue_prebind(nfqueue_prebind);
    #[cfg(feature = "ebpf")]
    control_plane.set_iface_watcher(interface_handoff.map(|handoff| {
        ebpf::real::IfaceWatcher::spawn(
            control_plane.ebpf_handle(),
            control_plane.config_handle(),
            control_plane.command_sender(),
            Arc::clone(&degradations),
            handoff,
        )
    }));

    // Wire GroupManager into DNS outbound selection (Selector/URLTest/…).
    dns_upstream_pool.set_group_manager(Some(control_plane.group_manager()));
    dns_upstream_pool.set_traffic_router(Some(control_plane.traffic_router()));
    info!(
        finish_ms = format_args!("{:.1}", finish_started.elapsed().as_secs_f64() * 1000.0),
        "DNS upstream pool attached to SharedGroupManager + traffic Router"
    );
    let wiring_started = std::time::Instant::now();

    // Runtime state (selector choices, clash mode): with
    // `experimental.cache_file` enabled, imports a legacy cache.db, restores
    // Selector choices, and wires change persistence into the group manager.
    control_plane
        .init_cache_db(state_db.clone(), Some(legacy_cache))
        .await;

    #[cfg(feature = "tailscale")]
    let tailscale_manager = {
        let config_handle = control_plane.config_handle();
        let cfg = config_handle.read().await;
        if cfg.tailscales.is_empty() {
            None
        } else {
            let alive = control_plane.alive_set();
            let shared_outbounds = download_route::SharedOutbounds {
                router: control_plane.traffic_router(),
                config: Arc::clone(&config_handle),
                group_manager: control_plane.group_manager(),
                proxy_registry: control_plane.proxy_registry(),
                runtime_registry: control_plane.runtime_registry(),
            };
            let manager = tailscale::TailscaleManager::start_all_with_outbounds(
                &cfg,
                state_db.clone(),
                Some(shared_outbounds),
                Arc::new(move |_| {
                    alive.notify_policy_change();
                }),
            )
            .await?;
            manager.register_outbounds(&control_plane.proxy_registry());
            dns_upstream_pool.sync_tailscale_manager(&manager);
            drop(cfg);
            control_plane.set_tailscale_manager(Arc::clone(&manager));
            Some(manager)
        }
    };
    // The initial runtime owns the pool now; keeping this handle would pin the
    // startup traffic router snapshot after that runtime retires.
    drop(dns_upstream_pool);

    #[cfg(feature = "server")]
    let box_rt = {
        let config_handle = control_plane.config_handle();
        let cfg_snapshot = config_handle.read().await.clone();
        let has_tailscale_endpoints = {
            #[cfg(feature = "tailscale")]
            {
                tailscale_manager.is_some() && !cfg_snapshot.tailscales.is_empty()
            }
            #[cfg(not(feature = "tailscale"))]
            {
                false
            }
        };
        if cfg_snapshot.inbounds.is_empty()
            && cfg_snapshot.endpoints.is_empty()
            && cfg_snapshot.subscriptions.is_empty()
            && !has_tailscale_endpoints
        {
            None
        } else {
            let shared_outbounds = download_route::SharedOutbounds {
                router: control_plane.traffic_router(),
                config: Arc::clone(&config_handle),
                group_manager: control_plane.group_manager(),
                proxy_registry: control_plane.proxy_registry(),
                runtime_registry: control_plane.runtime_registry(),
            };
            #[cfg_attr(not(feature = "tailscale"), allow(unused_mut))]
            let mut ep_mgr = honk_endpoint::EndpointManager::from_configs(&cfg_snapshot.endpoints)?;
            #[cfg(feature = "tailscale")]
            if let Some(ts_mgr) = &tailscale_manager {
                for ts in &cfg_snapshot.tailscales {
                    if let Some(handle) = ts_mgr.get(&ts.name)
                        && ep_mgr.get(&ts.name).is_none()
                    {
                        let ep = honk_endpoint::TailscaleEndpoint::new(
                            honk_config::endpoint::EndpointConfig {
                                name: ts.name.clone(),
                                kind: honk_config::endpoint::EndpointType::Tailscale,
                                listen: String::new(),
                                local_address: Vec::new(),
                                private_key: None,
                                peers: Vec::new(),
                                mtu: None,
                                advertise_routes: Vec::new(),
                                tls_cert: None,
                                tls_key: None,
                                path: None,
                                username: None,
                                password: None,
                            },
                        );
                        ep.attach_handle(handle);
                        let _ = ep_mgr.register(Arc::new(ep));
                    }
                }
            }
            let ep_mgr = Arc::new(ep_mgr);
            let router: Arc<dyn honk_inbound::InboundRouter> = Arc::new(
                inbound::CoreInboundRouter::new(shared_outbounds)
                    .with_dns_service(control_plane.dns_service())
                    .with_endpoints(Arc::clone(&ep_mgr))
                    .with_connection_tracker(control_plane.connection_tracker()),
            );
            let mut rt = box_runtime::BoxRuntime::from_config(&cfg_snapshot)?;
            for sub in &cfg_snapshot.subscriptions {
                if !sub.name.trim().is_empty() {
                    let _ = rt.providers.register(Arc::new(
                        box_runtime::SubscriptionProviderAdapter::new(
                            sub.name.clone(),
                            sub.url.clone(),
                        ),
                    ));
                }
            }
            if !cfg_snapshot.inbounds.is_empty() {
                rt.register_component(Arc::new(box_runtime::InboundComponent::new(
                    cfg_snapshot.inbounds.clone(),
                    Arc::clone(&router),
                )));
            }
            if !ep_mgr.is_empty() {
                rt.register_component(Arc::new(box_runtime::EndpointComponent::new(
                    Arc::clone(&ep_mgr),
                    Arc::clone(&router),
                )));
            }
            rt.start().await?;
            Some(rt)
        }
    };

    #[cfg(feature = "clash-api")]
    let clash_cfg = control_plane
        .config_handle()
        .read()
        .await
        .experimental
        .clash_api
        .clone();
    let clash_modes: std::sync::Arc<[String]> = control_plane
        .config_handle()
        .read()
        .await
        .experimental
        .clash_api
        .effective_modes()
        .into();
    let native_mode = cfg!(feature = "native-api")
        && control_plane
            .config_handle()
            .read()
            .await
            .experimental
            .native_api
            .enabled;
    let mode_value = match native_mode {
        #[cfg(feature = "native-api")]
        true => mode::ModeState::native(clash_modes.clone()),
        #[cfg(not(feature = "native-api"))]
        true => unreachable!("native mode needs the native-api feature"),
        false => {
            let mode_db = control_plane.mode_db();
            #[cfg(feature = "clash-api")]
            let mode =
                startup_clash_mode(mode_db.as_deref(), &clash_modes, &clash_cfg.default_mode);
            #[cfg(not(feature = "clash-api"))]
            let mode = "Rule".to_owned();
            let (default_selection, valid_global_selections) = {
                let config = control_plane.config_handle();
                let config = config.read().await;
                let selections = config
                    .groups
                    .iter()
                    .map(|group| group.name.clone())
                    .chain(config.nodes.iter().map(|node| node.name.clone()))
                    .collect::<Vec<_>>();
                (selections.first().cloned().unwrap_or_default(), selections)
            };
            let global_selection = mode_db
                .as_ref()
                .and_then(|db| db.load_clash_global())
                .filter(|selection| {
                    valid_global_selections
                        .iter()
                        .any(|valid| valid == selection)
                })
                .unwrap_or(default_selection);
            mode::ModeState::with_modes(clash_modes.clone(), &mode, global_selection)
        }
    };
    let mode_state: mode::SharedModeState =
        std::sync::Arc::new(parking_lot::RwLock::new(mode_value));
    control_plane.set_mode_state(mode_state.clone());
    if let Err(error) = control_plane.start_datapath_flags_coordinator() {
        return Err(abort_startup(&mut control_plane, subscription_supervisor, error).await);
    }

    #[cfg(feature = "native-api")]
    let mut native = match native_observation {
        Some(observation) => {
            match native_api::NativeRuntime::start(
                &mut control_plane,
                observation,
                started_at,
                started,
                engine_level,
                &native_log_binding,
            )
            .await
            {
                Ok(native) => Some(native),
                Err(error) => {
                    return Err(
                        abort_startup(&mut control_plane, subscription_supervisor, error).await,
                    );
                }
            }
        }
        None => None,
    };

    // Starts only when external_controller is configured; bind/parse
    // failures are logged and never abort startup.
    #[cfg(feature = "clash-api")]
    if !clash_cfg.external_controller.is_empty() {
        let external_ui = if clash_cfg.external_ui.is_empty() {
            String::new()
        } else {
            honk_config::paths::resolve_dependency_path(&clash_cfg.external_ui)
                .to_string_lossy()
                .into_owned()
        };
        // A bare ":port" listens on all IPv4 interfaces.
        let listen_str = if clash_cfg.external_controller.starts_with(':') {
            format!("0.0.0.0{}", clash_cfg.external_controller)
        } else {
            clash_cfg.external_controller.clone()
        };
        match listen_str.parse::<std::net::SocketAddr>() {
            Ok(listen) => {
                let stream_samplers = std::sync::Arc::new(clash_api::StreamSamplers::new());
                let connection_tracker = control_plane.connection_tracker();
                let state = std::sync::Arc::new(clash_api::ClashState {
                    diagnostics: control_plane.diagnostics_handle(),
                    config: control_plane.config_handle(),
                    stats: control_plane.stats_handle(),
                    alive_set: control_plane.alive_set(),
                    group_manager: control_plane.group_manager(),
                    cache_db: control_plane.cache_db(),
                    connection_tracker,
                    proxy_registry: control_plane.proxy_registry(),
                    runtime_registry: control_plane.runtime_registry(),
                    mode_state,
                    datapath_flags: control_plane
                        .datapath_flags_handle()
                        .expect("datapath flags writer started above"),
                    control: Some(control_plane.control_client()),
                    ui_download: control_plane.ui_download_handle(),
                    secret: clash_cfg.secret.clone(),
                    connection_pool: control_plane.connection_pool(),
                    external_ui,
                    router: control_plane.traffic_router(),
                    log_handle: clash_log_handle.clone(),
                    dns_service: control_plane.dns_service(),
                    stream_samplers,
                });
                let ready_rx = control_plane.subscribe_clash_api_ready();
                tokio::spawn(clash_api::serve_when_ready(state, listen, ready_rx));
            }
            Err(error) => {
                warn!(
                    "invalid clash_api external_controller '{}': {}",
                    clash_cfg.external_controller, error
                );
            }
        }
    }

    info!(
        wiring_ms = format_args!("{:.1}", wiring_started.elapsed().as_secs_f64() * 1000.0),
        "Starting control plane listeners and accept loop"
    );

    let cmd_tx = control_plane.command_sender();

    let updater_outbounds = download_route::SharedOutbounds {
        router: control_plane.traffic_router(),
        config: control_plane.config_handle(),
        group_manager: control_plane.group_manager(),
        proxy_registry: control_plane.proxy_registry(),
        runtime_registry: control_plane.runtime_registry(),
    };
    subscription_supervisor.route_through(updater_outbounds.clone());
    subscription_supervisor.start(cmd_tx.clone());
    let _rule_set_updater_handle =
        rule_set_remote::spawn_rule_set_updater(updater_outbounds, cmd_tx.clone());
    #[cfg(feature = "native-api")]
    control_plane.attach_subscriptions(subscription_supervisor.handle());
    let reload_subscription_supervisor = subscription_supervisor.handle();
    #[cfg(feature = "native-api")]
    let native_configuration = match native.as_mut() {
        Some(native) => Some(
            native
                .start_configuration(
                    &mut control_plane,
                    database.take(),
                    native_sources,
                    &cli.config,
                    cmd_tx.clone(),
                    reload_subscription_supervisor.clone(),
                )
                .await,
        ),
        None => None,
    };

    // SIGHUP handler: reload configuration from disk and push it to the
    // control plane without interrupting established connections.
    let config_path = cli.config.clone();
    let reload_tx = cmd_tx.clone();
    let mut activation =
        configuration::Activation::new(reload_tx.clone(), reload_subscription_supervisor);
    let sighup_handle = tokio::spawn(async move {
        let mut sighup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            Ok(s) => s,
            Err(e) => {
                warn!("failed to register SIGHUP handler: {}", e);
                return;
            }
        };
        let mut request_id = 0u64;
        loop {
            sighup.recv().await;
            request_id = request_id.wrapping_add(1).max(1);
            info!("SIGHUP reload request {request_id} received");
            #[cfg(feature = "native-api")]
            if let Some(service) = &native_configuration {
                if service.request_sighup().is_err() {
                    warn!("SIGHUP reload coordinator is unavailable or busy");
                }
                continue;
            }
            let mut diagnostics = Vec::new();
            let result = load_operator_config(
                config_path.to_str().unwrap_or("/etc/honk/config.json"),
                &mut diagnostics,
            );
            report_detailed_diagnostics(&diagnostics);
            match result {
                Ok(mut new_config) => {
                    new_config.ensure_builtin_nodes();
                    match activation
                        .activate(configuration::ActivationRequest {
                            candidate: new_config,
                            diagnostics,
                            #[cfg(feature = "native-api")]
                            sources: None,
                            #[cfg(feature = "native-api")]
                            expected_group_revision: None,
                            #[cfg(feature = "native-api")]
                            deferred_provider: None,
                        })
                        .await
                    {
                        Ok(_) | Err(configuration::ActivationFailure::Rejected) => {}
                        Err(configuration::ActivationFailure::Degraded(generation)) => {
                            warn!(generation, "SIGHUP reload committed with degraded datapath");
                        }
                        Err(configuration::ActivationFailure::Reconciliation(generation)) => {
                            error!(generation, "SIGHUP reload worker reconciliation failed");
                            break;
                        }
                        Err(failure) => {
                            error!(?failure, "SIGHUP reload request {request_id} failed");
                            let _ = reload_tx.send(control::ControlCommand::Shutdown).await;
                            break;
                        }
                    }
                }
                Err(error) => {
                    warn!("SIGHUP reload request {request_id} rejected: {error}")
                }
            }
        }
    });

    let shutdown_intent = control_plane.shutdown_intent();
    let sig_handle = tokio::spawn(async move {
        // The shell may start us with SIGINT/SIGTERM ignored (e.g. background
        // job). Reset them to the default disposition so tokio can install its
        // own handlers.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGTERM, libc::SIG_DFL);
        }

        let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .expect("failed to register SIGINT handler");
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to register SIGTERM handler");

        tokio::select! {
            _ = sigint.recv() => {
                info!("Received SIGINT, shutting down...");
            }
            _ = sigterm.recv() => {
                info!("Received SIGTERM, shutting down...");
            }
        }
        shutdown_intent.store(true, std::sync::atomic::Ordering::Release);
        let _ = cmd_tx.send(control::ControlCommand::Shutdown).await;
    });

    // Under a service manager nobody is at a terminal to press it.
    if std::io::IsTerminal::is_terminal(&std::io::stdin())
        || std::io::IsTerminal::is_terminal(&std::io::stdout())
    {
        info!("honk-core is running. Press Ctrl+C to stop.");
    } else {
        info!("honk-core is running.");
    }
    let control_result = control_plane.run().await;
    #[cfg(feature = "native-api")]
    native_api::NativeRuntime::shutdown(native, &control_plane, control_result.is_err()).await;

    // Signal systemd that we're stopping (Type=notify)
    #[cfg(target_os = "linux")]
    let _ = libsystemd::daemon::notify(false, &[libsystemd::daemon::NotifyState::Stopping]);

    sig_handle.abort();
    sighup_handle.abort();
    let _ = sig_handle.await;
    let _ = sighup_handle.await;
    let subscription_result = subscription_supervisor.shutdown().await;
    #[cfg(feature = "server")]
    if let Some(rt) = box_rt {
        let _ = rt.close().await;
    }
    #[cfg(feature = "tailscale")]
    if let Some(manager) = &tailscale_manager {
        manager.shutdown().await;
    }
    info!("honk-core stopped");

    control_result?;
    anyhow::ensure!(
        subscription_result? == 0,
        "subscription tasks remained after shutdown"
    );
    Ok(())
}

#[cfg(test)]
mod startup_lifecycle_tests {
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
        drop(crate::state::StateDb::open(directory.path()).unwrap());
        let held = crate::state::StateDb::open(directory.path()).unwrap();
        let degradations = crate::degradations::Degradations::default();
        assert!(crate::state::startup::reset_non_strict(directory.path(), &degradations).is_none());
        let issue = degradations
            .get(crate::degradations::Component::Persistence)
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

        let cli = Cli::parse_from(["honk-core"]);
        let mut config = honk_config::Config::default();
        config.experimental.cache_file.enabled = Some(true);

        let unsafe_dir = tempfile::tempdir().unwrap();
        let state = unsafe_dir.path().join(crate::state::STATE_DIR);
        std::fs::create_dir(&state).unwrap();
        // Only a writable directory is still refused; readable ones are tightened.
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o775)).unwrap();
        let reason = |degradations: &crate::degradations::Degradations| {
            degradations
                .get(crate::degradations::Component::Persistence)
                .map(|issue| issue.reason)
        };
        let degradations = crate::degradations::Degradations::default();
        let (db, reset) =
            super::open_state_db(&cli, &config, unsafe_dir.path(), &degradations).unwrap();
        assert!(db.is_none() && !reset);
        assert_eq!(reason(&degradations), Some("unsafe"));
        let entry = degradations.snapshot().pop().unwrap();
        assert_eq!(entry.rule, Some("group_or_other_bits"));

        let locked_dir = tempfile::tempdir().unwrap();
        drop(crate::state::StateDb::open(locked_dir.path()).unwrap());
        let held = nix::fcntl::Flock::lock(
            std::fs::File::open(locked_dir.path().join(crate::state::STATE_DIR)).unwrap(),
            nix::fcntl::FlockArg::LockExclusiveNonblock,
        )
        .unwrap();
        let degradations = crate::degradations::Degradations::default();
        let (db, reset) =
            super::open_state_db(&cli, &config, locked_dir.path(), &degradations).unwrap();
        assert!(db.is_none() && !reset);
        assert_eq!(reason(&degradations), Some("locked"));
        drop(held);

        // Password mode makes the db strict: the same unsafe directory refuses startup.
        config.experimental.native_api.password_auth = true;
        assert!(
            super::open_state_db(&cli, &config, unsafe_dir.path(), &Default::default()).is_err()
        );

        // A newer schema refuses startup either way.
        config.experimental.native_api.password_auth = false;
        let newer_dir = tempfile::tempdir().unwrap();
        drop(crate::state::StateDb::open(newer_dir.path()).unwrap());
        rusqlite::Connection::open(
            newer_dir
                .path()
                .join(crate::state::STATE_DIR)
                .join(crate::state::DB_FILE),
        )
        .unwrap()
        .execute_batch(&format!(
            "PRAGMA user_version = {}",
            crate::state::SCHEMA_VERSION + 1
        ))
        .unwrap();
        assert!(
            super::open_state_db(&cli, &config, newer_dir.path(), &Default::default()).is_err()
        );
    }

    #[test]
    fn nfqueue_requested_with_mock_backend_falls_back_to_disabled() {
        let mut config = honk_config::Config::default();
        config.global.nfqueue_enable = true;
        assert!(prepare_nfqueue_startup(&mut config, true));
        assert!(!config.global.nfqueue_enable);
    }

    #[cfg(not(feature = "ebpf"))]
    #[test]
    fn nfqueue_requested_without_ebpf_falls_back_to_disabled() {
        let mut config = honk_config::Config::default();
        config.global.nfqueue_enable = true;
        assert!(prepare_nfqueue_startup(&mut config, false));
        assert!(!config.global.nfqueue_enable);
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

        let (effective, error) = prepare_runtime_data_dir_with_fallback(&link, || {
            Ok(root.path().join("unused-fallback"))
        })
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

        let error = prepare_runtime_data_dir_with_fallback(&invalid, || {
            Ok(std::path::PathBuf::from("/proc"))
        })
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
        let cli =
            Cli::try_parse_from(["honk-core", "--log-file", "/var/log/honk/cli.log", "reload"])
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
        let cli = Cli::try_parse_from(["honk-core", "-c", config, "delay", "via", "--url", &url])
            .unwrap();
        super::handle_clash_command(&cli).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), target.accept())
            .await
            .unwrap()
            .unwrap();
    }
}
