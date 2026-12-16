use anyhow::Result;
use clap::Parser;
use honk_mcp::McpArgs;

#[derive(Debug, Parser)]
#[command(
    name = "honk-mcp",
    version,
    about = "MCP stdio server for diagnosing and controlling honk / Hurge instances over Tailscale or LAN"
)]
struct Cli {
    #[command(flatten)]
    mcp: McpArgs,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    honk_mcp::run_from_args(cli.mcp).await
}
