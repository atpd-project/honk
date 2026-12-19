use serde_json::{Value, json};

struct ToolSpec {
    name: &'static str,
    description: &'static str,
    schema: fn() -> Value,
}

fn empty_schema() -> Value {
    json!({ "type": "object", "properties": {} })
}

const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "get_status",
        description: "Get live honk runtime status: version, uptime, active mode, memory, traffic, and health.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "get_datapath_diagnostics",
        description: "Inspect eBPF datapath health, hooks, interfaces, counters, and kernel diagnostics.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "detail": { "type": "string", "enum": ["summary", "deep"], "default": "summary" }
                }
            })
        },
    },
    ToolSpec {
        name: "get_tailscale_status",
        description: "Inspect embedded Tailscale instances, self IPs, DERP region, peers, and exit node status.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "list_groups",
        description: "List all outbound proxy groups, policy types, selected nodes, and member counts.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "get_group",
        description: "Get detailed members, active selection, and delay status of a specific proxy group.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "group_id": { "type": "string" } },
                "required": ["group_id"]
            })
        },
    },
    ToolSpec {
        name: "list_connections",
        description: "List active tracked connections with host, destination, UID/process, rule, and proxy chain.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "filter": { "type": "string" }
                }
            })
        },
    },
    ToolSpec {
        name: "get_dns_logs",
        description: "Read recent DNS query logs from honk.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 500 } }
            })
        },
    },
    ToolSpec {
        name: "trace_route",
        description: "Dry-run honk's routing engine for a given domain/IP, port, protocol, and optional process name.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string" },
                    "dst_ip": { "type": "string" },
                    "dst_port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 443 },
                    "network": { "type": "string", "enum": ["tcp", "udp"], "default": "tcp" },
                    "pname": { "type": "string" },
                    "resolve": { "type": "string", "enum": ["none", "live"], "default": "none" }
                }
            })
        },
    },
    ToolSpec {
        name: "get_logs",
        description: "Fetch recent honk core logs (newest last) from the in-memory ring buffer.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "level": { "type": "string", "enum": ["error", "warn", "info", "debug", "trace"] }
                }
            })
        },
    },
    ToolSpec {
        name: "get_config",
        description: "Read active config metadata and optionally redacted config source text (auth_keys, secrets, and subscription tokens are always redacted).",
        schema: || {
            json!({
                "type": "object",
                "properties": { "include_source": { "type": "boolean", "default": false } }
            })
        },
    },
    ToolSpec {
        name: "validate_config",
        description: "Dry-run validate a JSON configuration string without applying it.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "content": { "type": "string" } },
                "required": ["content"]
            })
        },
    },
    ToolSpec {
        name: "set_mode",
        description: "Switch honk runtime routing mode (Rule, Global, Direct, or custom) without restarting.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "mode": { "type": "string" } },
                "required": ["mode"]
            })
        },
    },
    ToolSpec {
        name: "select_group_node",
        description: "Select a member node inside a selector proxy group.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "group_id": { "type": "string" },
                    "member_id": { "type": "string" },
                    "network": { "type": "string", "enum": ["all", "tcp", "udp"], "default": "all" }
                },
                "required": ["group_id", "member_id"]
            })
        },
    },
    ToolSpec {
        name: "probe_delay",
        description: "Start a latency/connectivity probe for a node or proxy group.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "target_type": { "type": "string", "enum": ["group", "node"], "default": "group" },
                    "target_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["http", "tcp_connect", "dns"], "default": "http" }
                },
                "required": ["target_id"]
            })
        },
    },
    ToolSpec {
        name: "set_tailscale_exit_node",
        description: "Set or clear the Tailscale exit node for a named Tailscale instance (pass null or empty string to clear).",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "exit_node": { "type": ["string", "null"] }
                },
                "required": ["name"]
            })
        },
    },
    ToolSpec {
        name: "flush_dns_cache",
        description: "Flush honk's DNS cache.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "close_connection",
        description: "Terminate a specific active connection by its connection ID.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "connection_id": { "type": "string" } },
                "required": ["connection_id"]
            })
        },
    },
    ToolSpec {
        name: "close_all_connections",
        description: "Terminate all active tracked connections.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "reload_config",
        description: "Trigger a hot reload of honk's active configuration.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "update_config_source",
        description: "Validate and atomically replace a config source file (defaults to the primary config.json). Automatically supplies If-Match from the current revision if omitted.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "content": { "type": "string" },
                    "source_id": { "type": "string" },
                    "if_match": { "type": "string" }
                },
                "required": ["content"]
            })
        },
    },
    ToolSpec {
        name: "patch_config_source",
        description: "Search-and-replace a text snippet directly inside the live config source (defaults to primary config.json) without touching redacted secrets, then validate and atomically save.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string" },
                    "replacement": { "type": "string" },
                    "source_id": { "type": "string" },
                    "replace_all": { "type": "boolean", "default": false }
                },
                "required": ["target", "replacement"]
            })
        },
    },
    ToolSpec {
        name: "list_config_revisions",
        description: "List stored configuration revisions available for rollback.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "activate_config_revision",
        description: "Roll back / activate a previously stored configuration revision by revision number.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "number": { "type": "integer", "minimum": 1 } },
                "required": ["number"]
            })
        },
    },
    ToolSpec {
        name: "patch_group_config",
        description: "Patch runtime/source settings of a single proxy group (e.g. policy, check_url, interrupt_connections, tolerance).",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "group_id": { "type": "string" },
                    "patch": { "type": "object" }
                },
                "required": ["group_id", "patch"]
            })
        },
    },
    ToolSpec {
        name: "list_providers",
        description: "List all subscription/inline providers with traffic usage, expiry, and node counts.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
                }
            })
        },
    },
    ToolSpec {
        name: "refresh_provider",
        description: "Trigger an asynchronous refresh of a subscription provider by provider ID.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "provider_id": { "type": "string" } },
                "required": ["provider_id"]
            })
        },
    },
    ToolSpec {
        name: "list_nodes",
        description: "List outbound nodes with protocol, provider/subscription tag, group membership, and health latency samples.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "group_id": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000 },
                    "cursor": { "type": "string" }
                }
            })
        },
    },
    ToolSpec {
        name: "get_node",
        description: "Get detailed information and health observations for a single outbound node by ID.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "node_id": { "type": "string" } },
                "required": ["node_id"]
            })
        },
    },
    ToolSpec {
        name: "list_rules",
        description: "List active traffic routing rules.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "list_dns_rules",
        description: "List active DNS routing rules.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "query_dns",
        description: "Execute a live DNS query through honk's internal DNS router and inspect upstream routing and answers.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string" },
                    "types": { "type": "array", "items": { "type": "string" } },
                    "detail": { "type": "string", "enum": ["summary", "full"], "default": "full" }
                },
                "required": ["domain"]
            })
        },
    },
    ToolSpec {
        name: "list_dns_cache",
        description: "Inspect cached DNS entries in honk.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "detail": { "type": "string", "enum": ["summary", "full"], "default": "summary" }
                }
            })
        },
    },
    ToolSpec {
        name: "list_flows",
        description: "List recent historical/active flows with routing decisions, outbound chain, and byte counters.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000 },
                    "cursor": { "type": "string" },
                    "detail": { "type": "string", "enum": ["summary", "full"], "default": "summary" }
                }
            })
        },
    },
    ToolSpec {
        name: "get_flow",
        description: "Get detailed trace and metadata for a single flow by flow ID.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "flow_id": { "type": "string" } },
                "required": ["flow_id"]
            })
        },
    },
    ToolSpec {
        name: "get_memory",
        description: "Get live process memory statistics (RSS, PSS, allocator stats).",
        schema: empty_schema,
    },
    ToolSpec {
        name: "get_outbounds",
        description: "Get live outbound runtime summary and per-outbound statistics.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "get_runtime_settings",
        description: "Read current runtime settings (such as dynamic log level).",
        schema: empty_schema,
    },
    ToolSpec {
        name: "patch_runtime_settings",
        description: "Update runtime settings dynamically (e.g. {\"log\":{\"level\":\"debug\"}}) without restarting.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "settings": { "type": "object" } },
                "required": ["settings"]
            })
        },
    },
    ToolSpec {
        name: "get_operation",
        description: "Poll the status and result of an asynchronous honk operation (probe, provider refresh, reload).",
        schema: || {
            json!({
                "type": "object",
                "properties": { "operation_id": { "type": "string" } },
                "required": ["operation_id"]
            })
        },
    },
    ToolSpec {
        name: "suspend",
        description: "Suspend honk traffic interception temporarily without exiting the daemon.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "resume",
        description: "Resume honk traffic interception after a suspend.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "reauth_tailscale",
        description: "Trigger re-authentication for a named embedded Tailscale instance.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            })
        },
    },
];

pub(super) fn list_tools_json() -> Vec<Value> {
    TOOLS
        .iter()
        .map(|spec| {
            json!({
                "name": spec.name,
                "description": spec.description,
                "inputSchema": (spec.schema)(),
            })
        })
        .collect()
}
