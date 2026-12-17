# Pure-Rust Tailscale architecture

`honk` embeds a zero-TUN Tailscale and Headscale client in [`honk-tailscale`](../../../crates/honk-tailscale/src/lib.rs) (`#![forbid(unsafe_code)]`) wired into outbound dispatch, DNS routing, and native observability by [`honk-core`](../../../crates/honk-core/src/tailscale/mod.rs).

## Scope and boundaries

- **Userspace-only**: honk never creates a kernel `tailscale0` TUN device, touches OS routing tables, or edits `/etc/resolv.conf`.
- **Reserved §2 isolation**: Tailscale logic stays in userspace crates (`honk-tailscale`, `honk-config`, `honk-outbound/src/proxy/tailscale.rs`, and `honk-core/src/tailscale/`); eBPF datapath programs (`honk-ebpf`, `crates/honk-core/src/ebpf/`) and reload transaction ordering (`control/reload/transaction.rs`) are unchanged.
- **Feature gating**: `tailscale` is enabled by default in `honk-outbound` and `honk-core`. Disabling `--no-default-features` excludes `honk-tailscale` while retaining syntax parsing (`honk-config`) and an empty instance list from `GET /api/v1/x-honk/tailscale`.

## Subsystem layers

```mermaid
flowchart TB
    CFG["tailscale block + tailscale:// DNS"] --> CORE["TailscaleManager + honk.db v4"]
    CORE -->|"bypass_mark or detour TCP"| XPORT["CoreTailscaleTransport"]
    CORE -->|"advertise_exit_node / advertise_routes"| FWD["CoreInboundForwarder"]
    CORE --> ENGINE["TailscaleEngine + ShardedNetstack"]
    XPORT --> CTRL["ts2021 Noise_IK over H2 + DERP v2 + UDP STUN/Disco"]
    ENGINE --> WG["Noise_IKpsk2 + Hybrid ML-KEM-768 WireGuard + AllowedIPs"]
    WG --> CTRL
    FWD -->|"routing rules (TCP) / direct-only UDP"| NET["Target / Internet"]
```

1. **Control plane (`control/`)**: upgrades HTTP/1.1 to HTTP/2 over `Noise_IK_25519_ChaChaPoly_BLAKE2s` (`snow`) using `tokio-boring` TLS (or plaintext `http://` for Headscale / loopback). `/machine/map` runs one streaming long-poll while non-streaming endpoint updates push STUN-observed IPv4/IPv6 endpoints (`CallMeMaybe` and live endpoint lists). Interactive login preserves `AuthURL` in logs and API snapshots without blocking non-Tailscale traffic.
2. **Relay and P2P path discovery (`derp/`, `disco/`)**: `DerpPool` maintains DERP v2 connections across regions; IPv4 and IPv6 UDP underlay sockets perform RFC 5389 STUN and encrypted Disco `Ping`/`Pong`/`CallMeMaybe` probes so `PathSelector` promotes direct UDP paths and falls back to DERP seamlessly.
3. **WireGuard and sharded `stack_go` netstack (`wg/`, `netstack/`)**:
   - `WgRouter` drives per-peer safe-Rust WireGuard state machines (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` and Tailscale v1.106+ `Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s` via `boring::mlkem`, with `HANDSHAKE_RETRY_MASK` mirrored over DERP), enforces longest-prefix `AllowedIPs` lookup, and rejects spoofed peer source IPs before delivering decrypted packets. (`gotatun` remains a `dev-dependencies` interop oracle for classical WireGuard tests.)
   - `ShardedNetstack` shards TCP state by 4-tuple hash (`conn_id` + `by_tuple`) across coalesced `AtomicBool` event loops with a hierarchical 1 ms timer wheel, SACK/RACK/TLP recovery, and BBR pacing. It supports both active outbound dials (`SynSent`) and passive inbound connections (`SynReceived -> Established -> Accept`). Direct UDP frames bypass TCP shards via stack-allocated headers and reject payloads above MTU 1280.
4. **Outbound and Core integration (`honk-outbound`, `honk-core`)**:
   - Each `tailscale` block synthesizes a reserved internal outbound (`TailscaleHandler` implementing TCP, UDP, and probe checks) usable by explicit routing rules and `filter: name('...')`.
   - `CoreTailscaleTransport` applies `bypass_mark()` to all underlay TCP/UDP sockets when `detour` is `direct`, or delegates TCP through `SharedOutbounds` when `detour` targets an outbound node/group while returning `Unsupported` for raw direct UDP so traffic never leaks around the detour chain. A detour that resolves to a Tailscale outbound is refused, so control and DERP never depend on a tailnet. Control and DERP hostnames resolve through honk's marked bootstrap resolver, not libc NSS.
   - Machine, node, and Disco keys persist in `<data_dir>/state/honk.db` (`SCHEMA_VERSION = 4`, table `tailscale_state`) when `ephemeral` is `false`.

## Security and routing invariants

- **Fail-closed readiness**: before `SelfNode` and `MapSnapshot` arrive, `TailscaleHandle::is_ready()` stays `false`; outbound dials, health probes, and IPv4/IPv6 source selection (`pick_src_ip_for_target`) fail closed without falling back to `direct`. `AuthEvent::Disconnected` (a lost control connection) keeps the last map and readiness; only `AuthEvent::Rejected` (registration refused), an interactive-auth prompt or shutdown clears it.
- **Exit Node default-route isolation**: `filter_peer_allowed_ips` strips `0.0.0.0/0` and `::/0` from every peer unless that peer matches configured `exit_node` (`100.x`/IPv6 literal, FQDN, or unique short hostname). Peers without `exit_node` selection can never inject a default route.
- **Tailnet ACLs**: `filter.rs` compiles `MapResponse.PacketFilter` / `PacketFilters` (tailcfg named-filter semantics). Every new inbound TCP SYN and every UDP datagram that does not belong to a flow this node opened must match it; until control sends a filter, inbound flows are denied.
- **Inbound forwarding admission**: decrypted packets addressed *outside* the local node's self IPs require a configured `TailscaleInboundHandler` (`CoreInboundForwarder`). Destinations must match `advertise_exit_node` or a CIDR in `advertise_routes`, and loopback, unspecified, link-local, multicast/broadcast, IPv4-mapped and `fd00:686f:6e6b::/64` targets are never forwarded. TCP is dialed through honk's routing rules (refusing a route back into the same instance) and relayed with `relay_tcp`, at most 1024 connections per instance; UDP is sent only when the rules choose `direct`, through a bounded 512-entry LRU NAT map (`60s` idle timeout).
- **MagicDNS isolation**: [`tailscale://<name>`](../reference/dns.md#server-types-and-defaults) serves `A`/`AAAA`/`PTR`/search-suffix answers directly from memory, projecting resolved tailnet IPs into eBPF `DomainRouting`. While an instance is unready, queries return an error so `DnsCache` never negative-caches `SERVFAIL`.
- **Reload stability**: all [`tailscale { ... }`](../reference/tailscale.md) fields are marked `restart-required`; routine `routing`, `group`, or DNS reloads keep running engines and `honk.db` identity intact.

## Unimplemented and deferred items

- **Capability ACLs & host-bound services**: `PacketFilter` / `PacketFilters` are enforced, but `cap:` selectors and peer capability grants match nothing, and honk does not terminate Tailscale SSH, Taildrop, Serve, Funnel, or general peer-to-host listeners.
- **Runtime `advertise_*` / instance topology mutations**: dynamically adding/removing `tailscale` instances or modifying `advertise_*` without restarting remains deferred (`exit_node` hot-switching and `reauth` are live via the Native API and `honk-box api tailscale`).
- **Live SaaS / Headscale interoperability tests**: CI tests use loopback TS2021/DERP/STUN servers and deterministic in-memory packet impairment rather than live internet accounts.

## Related docs

- [Tailscale configuration reference](../reference/tailscale.md)
- [Native API reference (`/api/v1/x-honk/tailscale`)](../reference/api.md#tailscale-status-x-honk)
- [Outbound stack design](./outbound.md)
- [Architecture overview](./overview.md)
