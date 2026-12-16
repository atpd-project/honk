pub mod client;
pub mod config;
pub mod tools;

use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::config::McpConfig;

pub const PROTOCOL_VERSION: &str = "2024-11-05";

/// CLI options for running the MCP stdio server (shared by `honk-mcp` and `honk-core mcp`).
#[derive(Debug, Clone, Args)]
pub struct McpArgs {
    /// Path to JSON or TOML config file (defaults to ~/.config/honk-mcp/config.json or config.toml if present).
    #[arg(long, env = "HONK_MCP_CONFIG")]
    pub config: Option<PathBuf>,

    /// Direct honk Native API base URL (e.g. http://100.64.0.10:9080 or http://192.168.1.50:9080).
    #[arg(long, env = "HONK_API_URL")]
    pub url: Option<String>,

    /// Optional Bearer secret (leave unset for passwordless LAN/Tailscale access).
    #[arg(long, env = "HONK_API_SECRET")]
    pub secret: Option<String>,

    /// Default device profile name to target.
    #[arg(long, env = "HONK_DEVICE")]
    pub device: Option<String>,

    /// Expose only read-only diagnostic and validation tools.
    #[arg(long, env = "HONK_MCP_READ_ONLY")]
    pub read_only: bool,
}

/// Load [`McpConfig`] from [`McpArgs`] and serve JSON-RPC MCP requests over stdio until EOF.
pub async fn run_from_args(args: McpArgs) -> Result<()> {
    let cfg = McpConfig::load(
        args.config.as_deref(),
        args.url,
        args.secret,
        args.device,
        args.read_only,
    )?;
    run_stdio(&cfg).await
}

/// Serve JSON-RPC MCP requests over stdio until EOF.
pub async fn run_stdio(cfg: &McpConfig) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(response) = handle_line(cfg, trimmed).await else {
            continue;
        };
        let mut encoded = serde_json::to_string(&response)?;
        encoded.push('\n');
        stdout.write_all(encoded.as_bytes()).await?;
        stdout.flush().await?;
    }
    Ok(())
}

pub async fn handle_line(cfg: &McpConfig, line: &str) -> Option<Value> {
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(err) => {
            return Some(json_rpc_error(
                Value::Null,
                -32700,
                &format!("parse error: {err}"),
            ));
        }
    };

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    // Notifications carry no `id` and expect no response.
    if id.is_none() || method == "notifications/initialized" || method.starts_with("notifications/")
    {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let response = match method {
        "initialize" => json_rpc_result(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "honk-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        ),
        "ping" => json_rpc_result(id, json!({})),
        "tools/list" => json_rpc_result(
            id,
            json!({
                "tools": tools::list_tools_json(cfg.read_only),
            }),
        ),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match tools::dispatch_tool(cfg, tool_name, &arguments).await {
                Ok(result) => {
                    let text = serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|_| result.to_string());
                    json_rpc_result(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false,
                        }),
                    )
                }
                Err(err) => json_rpc_result(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": err.to_string() }],
                        "isError": true,
                    }),
                ),
            }
        }
        other => json_rpc_error(id, -32601, &format!("method not found: {other}")),
    };

    Some(response)
}

fn json_rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn json_rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handles_initialize_ping_and_tools_list() {
        let cfg = McpConfig::load(
            None,
            Some("http://100.64.0.10:9080".into()),
            None,
            None,
            false,
        )
        .unwrap();

        let init = handle_line(
            &cfg,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .await
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(init["result"]["serverInfo"]["name"], "honk-mcp");

        let ping = handle_line(&cfg, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#)
            .await
            .unwrap();
        assert_eq!(ping["id"], 2);

        let notif = handle_line(
            &cfg,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .await;
        assert!(notif.is_none());

        let list = handle_line(&cfg, r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#)
            .await
            .unwrap();
        assert!(list["result"]["tools"].as_array().unwrap().len() >= 18);
    }
}
