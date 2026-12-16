//! MCP stdio control-plane service (`service/mcp`), wrapping `honk-mcp`.

use async_trait::async_trait;
use honk_adapter::{Service, StartStage};
use honk_mcp::McpArgs;
use honk_mcp::config::McpConfig;

/// Run the MCP stdio JSON-RPC server directly from CLI arguments (`honk-core mcp`).
pub async fn run_from_args(args: McpArgs) -> anyhow::Result<()> {
    honk_mcp::run_from_args(args).await
}

/// First-class [`Service`] adapter for hosting `honk-mcp` inside a [`honk_adapter::ServiceManager`].
pub struct McpService {
    tag: String,
    args: McpArgs,
    config: Option<McpConfig>,
}

impl McpService {
    pub fn new(tag: impl Into<String>, args: McpArgs) -> Self {
        Self {
            tag: tag.into(),
            args,
            config: None,
        }
    }

    pub fn config(&self) -> Option<&McpConfig> {
        self.config.as_ref()
    }
}

#[async_trait]
impl Service for McpService {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn service_type(&self) -> &'static str {
        "mcp"
    }

    async fn start(&mut self, stage: StartStage) -> anyhow::Result<()> {
        if stage == StartStage::Initialize {
            let cfg = McpConfig::load(
                self.args.config.as_deref(),
                self.args.url.clone(),
                self.args.secret.clone(),
                self.args.device.clone(),
                self.args.read_only,
            )?;
            self.config = Some(cfg);
        }
        Ok(())
    }

    async fn close(&mut self) -> anyhow::Result<()> {
        self.config = None;
        Ok(())
    }
}
