//! Unix CLI subcommands, argument schema, and Clash/admin/android-check dispatch.

use std::path::PathBuf;

use clap::Parser;
use honk_config::Config;

#[cfg(all(feature = "ebpf", target_os = "android"))]
use super::process::raise_memlock_rlimit;
use super::process::request_reload_file;
use crate::VERSION;
#[cfg(feature = "ebpf")]
use honk_ebpf_runtime::DEFAULT_BPF_OBJECT;
#[cfg(feature = "ebpf")]
use honk_ebpf_runtime::ebpf;
use honk_platform as platform;
use honk_provider::state;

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
    handle_clash_command_with_native(
        cli,
        #[cfg(feature = "native-api")]
        None,
    )
    .await
}

pub async fn handle_clash_command_with_native(
    cli: &Cli,
    #[cfg(feature = "native-api")] native_bridge: Option<
        &dyn crate::native_bridge::NativeApiBridge,
    >,
) -> anyhow::Result<()> {
    use std::time::Duration;

    let cmd = cli.command.as_ref().expect("subcommand required");
    let read_config = || -> anyhow::Result<Config> {
        let parse_strict = |text: &str| -> anyhow::Result<Config> {
            let mut diagnostics = Vec::new();
            let result = Config::check_sing_box_strict_with_diagnostics(text, &mut diagnostics);
            for d in diagnostics.iter().filter(|d| !d.terminal) {
                tracing::warn!(code = d.code, setting = %d.setting, "{}", d.message);
            }
            Ok(result.map_err(|e| e.into_legacy())?)
        };
        match cli.store {
            ConfigStore::File => {
                let text = std::fs::read_to_string(&cli.config)?;
                parse_strict(&text)
            }
            #[cfg(feature = "native-api")]
            ConfigStore::Db => {
                let bridge = native_bridge.ok_or_else(|| {
                    anyhow::anyhow!("--store db requires a registered native-api bridge")
                })?;
                let text = bridge.export_db(&cli.data_dir, true)?;
                parse_strict(&text)
            }
            #[cfg(not(feature = "native-api"))]
            ConfigStore::Db => anyhow::bail!("--store db needs the native-api feature"),
        }
    };

    match cmd {
        #[cfg(feature = "mcp")]
        ClashCommand::Mcp(args) => crate::service::mcp::run_from_args(args.clone()).await?,
        ClashCommand::AndroidCheck { so_mark } => android_check(cli, *so_mark)?,
        #[cfg(feature = "native-api")]
        ClashCommand::Config {
            action:
                ConfigCommand::Export {
                    out,
                    without_secrets,
                },
        } => {
            let bridge = native_bridge.ok_or_else(|| {
                anyhow::anyhow!("config export requires a registered native-api bridge")
            })?;
            bridge.export_db_to(&cli.data_dir, out, !without_secrets)?;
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
            let group_exists = config.groups().any(|g| g.name == *group);
            if !group_exists {
                anyhow::bail!("Group '{}' not found in configuration", group);
            }
            let node_exists = config.nodes().any(|n| n.name == *node);
            if !node_exists {
                anyhow::bail!("Node '{}' not found in configuration", node);
            }
            println!("Proxy group '{}' set to '{}'", group, node);
        }
        ClashCommand::Delay { node, url } => {
            let config = read_config()?;
            config.validate()?;
            honk_transport::util::init_bypass_mark(config.ebpf_inbound().effective_so_mark())?;
            honk_transport::bootstrap::set_global(
                honk_transport::bootstrap::BootstrapResolver::parse(
                    config.routing.default_domain_resolver_server(),
                ),
            );
            let target_node = config
                .nodes()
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
            match honk_transport::util::connect_outbound(&addr, timeout).await {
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
