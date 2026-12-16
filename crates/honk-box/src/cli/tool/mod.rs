//! Linux/Android gateway diagnostic & registration backends migrated from the
//! retired `honk-tool` crate and exposed strictly under `sing-box`-aligned
//! subcommands (`api ebpf`, `api tailscale`, `generate warp-masque`, `tools sub`).

mod bpf;
mod diagnose;
mod tailscale;
mod warp;

use clap::Parser;

#[derive(Parser)]
#[command(name = "honk-box api ebpf")]
struct BpfCli {
    #[command(flatten)]
    args: bpf::BpfArgs,
}

#[derive(Parser)]
#[command(name = "honk-box api ebpf diagnose")]
struct DiagnoseCli {
    #[command(flatten)]
    args: diagnose::DiagnoseArgs,
}

#[derive(Parser)]
#[command(name = "honk-box api tailscale")]
struct TailscaleCli {
    #[command(flatten)]
    args: tailscale::TailscaleArgs,
}

#[derive(Parser)]
#[command(name = "honk-box generate warp-masque")]
struct WarpCli {
    #[command(flatten)]
    args: warp::WarpArgs,
}

fn block_on<F: std::future::Future<Output = anyhow::Result<()>>>(fut: F) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(fut)
}

fn argv_with_prog(prog: &str, args: &[String]) -> Vec<String> {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push(prog.to_owned());
    full.extend(args.iter().cloned());
    full
}

pub fn run_ebpf(args: &[String]) -> anyhow::Result<()> {
    if args.first().map(String::as_str) == Some("diagnose") {
        let cli = DiagnoseCli::try_parse_from(argv_with_prog("diagnose", &args[1..]))?;
        return block_on(diagnose::run(cli.args));
    }
    let cli = BpfCli::try_parse_from(argv_with_prog("ebpf", args))?;
    block_on(bpf::run(cli.args))
}

pub fn run_tailscale(args: &[String]) -> anyhow::Result<()> {
    let cli = TailscaleCli::try_parse_from(argv_with_prog("tailscale", args))?;
    block_on(tailscale::run(cli.args))
}

pub fn run_warp_masque(args: &[String]) -> anyhow::Result<()> {
    let cli = WarpCli::try_parse_from(argv_with_prog("warp-masque", args))?;
    block_on(warp::run(cli.args))
}
