# Architecture overview

`honk-box` is a transparent-proxy platform: a Linux/Android eBPF gateway datapath, a Windows Wintun userspace TUN datapath, and a standalone userspace server mode, in one binary. It is experimental alpha, licensed `GPL-3.0-only`, and developed in `atpd-project/honk-box`. This page describes its architecture and runtime invariants; the datapath sections below describe the Linux eBPF gateway path unless stated otherwise.

The TC datapath derives from dae. Configuration is JSON (canonical `honk` JSON and native `sing-box` JSON); the legacy `.dae` DSL parser has been removed. Outbound handlers, groups, and the Clash API follow sing-box designs. `honk` is an independent implementation and has diverged substantially from both.

## Goals and non-goals

### Goals

- Intercept Linux/Android LAN-forwarded and host-originated traffic with an eBPF transparent-proxy datapath, and Windows traffic through a Wintun userspace TUN datapath.
- Use JSON configuration (canonical `honk` JSON and native `sing-box` JSON) as the only documented configuration format.
- Provide multi-protocol outbounds and inbounds, Selector/URLTest/LoadBalance/Fallback/Score groups, health checks, a FakeIP DNS server, and Clash-compatible and native control APIs.
- Ship one `honk-box` binary (gateway, userspace server, endpoint, and management CLI) rather than a separate GraphQL service; optionally embed the pinned doona client with `native-ui`.

### Non-goals

- Full Clash Meta/mihomo parity.
- A macOS datapath or release build. (Windows is supported through Wintun userspace TUN, not eBPF; the eBPF datapath is Linux/Android-only.)

## Crate map

The root workspace contains 15 crates. `honk-ebpf` is a separate Cargo project because it targets `bpfel-unknown-none`; it is excluded from the workspace and keeps its own `Cargo.lock`, for 16 crates in total.

| Crate | Workspace | Responsibility |
| --- | --- | --- |
| `honk-box` | member | Unified cross-platform CLI entrypoint binary (`run`/`check`/`format`/`merge`/`schema`/`rule-set`/`generate`/`geoip`/`geosite`/`api`/`tools`). |
| `honk-config` | member | Shared configuration model, canonical/sing-box JSON loaders, share-link parsing, and subscription decoding. |
| `honk-router` | member | Routing rule compilation and matching. |
| `honk-inbound` | member | Multi-protocol proxy server inbounds. |
| `honk-endpoint` | member | WireGuard / MASQUE / Tailscale L3 endpoints. |
| `honk-tun` | member | Cross-platform TUN devices (Linux/Android, Windows Wintun), routes, and stack driver. |
| `honk-netstack` | member | Userspace TCP/IP stack. |
| `honk-adapter` | member | sing-box/adapter-style lifecycle and service interfaces. |
| `honk-platform` | member | Platform helpers: interface detection, instance lock, runtime directories, Android constraints. |
| `honk-mcp` | member | MCP stdio server for diagnosing/controlling instances. |
| `honk-ebpf-common` | member | `no_std`, `#[repr(C)]` constants and ABI types shared by kernel programs and userspace map writers. |
| `honk-nfqueue` | member | Raw `NETLINK_NETFILTER` queue `320`, verdict ownership, and the owned nftables transaction. |
| `honk-tailscale` | member | Pure-Rust zero-TUN Tailscale/Headscale client (`ts2021` Noise/H2 control, DERP, STUN/Disco, `gotatun` WireGuard, and sharded `stack_go` TCP+BBR/UDP netstack). |
| `honk-outbound` | member | Protocol handlers, per-node runtimes, outbound groups, health state, URLTest probing, and the always-compiled Score scorer. |
| `honk-core` | member | Engine library (no standalone binary): eBPF/NFQUEUE runtime, control plane, DNS, Tailscale supervisor, routing, relay, and Clash/native APIs. |
| `honk-ebpf` | excluded | TC, `sk_lookup`, and cgroup eBPF programs; built separately and embedded when real eBPF is enabled. |

```mermaid
flowchart LR
  CFG[honk-config] --> CORE[honk-core]
  CFG --> OUT[honk-outbound]
  COMMON[honk-ebpf-common] --> CORE
  COMMON --> OUT
  COMMON --> EBPF[honk-ebpf]
  TS[honk-tailscale] -->|optional tailscale feature| CORE
  TS -->|optional tailscale feature| OUT
  CORE --> OUT
  CORE -->|optional ebpf feature| NFQ[honk-nfqueue]
  CORE -->|build.rs embeds object| EBPF
  BOX[honk-box] --> CFG
  BOX --> CORE
```

Changes to shared map keys, values, constants, or layouts must move together across `honk-ebpf-common`, `honk-ebpf`, and the `honk-core` map writers.

`honk-config` holds the shared configuration schema and JSON loaders (canonical `honk` JSON and native `sing-box` JSON). The legacy `.dae` DSL parser has been removed; see `changes/sing-box-alignment.md`.

- Configuration loading is JSON-only: canonical `honk` JSON and native `sing-box` JSON, including multi-file merge via `-c`/`-C` in the `honk-box` CLI. The legacy `.dae` DSL parser, its oracle, and `.dae` fixtures were removed (see `changes/sing-box-alignment.md`).
- `src/subscription.rs`, `src/types.rs` (`NodeProtocol`, including the Direct and Block built-ins and Chain for proxy chains, plus `DialMode` ip/domain/domain+/domain++, `SubscriptionType`, `DnsProtocol`, and the `default_true`/`parse_duration_secs` helpers), `src/error.rs` (`ConfigError`).

## High-level data path

```mermaid
flowchart TB
  PACKET[LAN-forwarded or host-originated TCP/UDP] --> TC[TC classification]
  TC -->|special, non-DNS local, LAN or unmarked direct must, or safe non-DNS direct| NATIVE[Native Linux path]
  TC -->|block must or non-DNS block/dead outbound| DROP[Drop]
  TC -->|non-must DNS after ordered policy| DAE0[dae0]
  TC -->|raw DNS group must, marked WAN direct, proxy, or userspace decision| DAE0
  TC -->|ambiguous non-DNS LAN UDP, optional| NFQ[NFQUEUE 320]
  DAE0 --> SK[daens sk_lookup]
  SK --> LISTEN[Transparent TCP/UDP listeners]
  LISTEN --> CP[Original destination and generation-bound route metadata]
  NFQ --> CP
  CP -->|non-must DNS| DNS[DnsController]
  CP -->|ordinary or raw group transport| DECIDE[Sniff when eligible, route fallback, mode, group leaf]
  DECIDE --> DIAL[Outbound dial and relay]
  DIAL -->|configured bypass or classified direct mark| WAN[WAN egress]
  DIAL -->|anyfrom| REPLY[UDP reply from original destination]
```

### Packet walk

1. The [datapath](./datapath.md) classifies LAN-forwarded traffic at LAN TC and host-originated TCP/UDP at WAN TC. Ingress and control-plane exclusions run first. Ordinary LAN port-53 traffic cannot bypass policy through a local socket. Non-DNS local-socket handling is unchanged. LAN `direct(must)` and route-time-safe non-DNS direct decisions stay native. A nonzero marked WAN direct decision needs a userspace socket for a new marked route lookup.
2. [Traffic-rule ownership](../reference/routing.md#outbound-targets-and-must) decides which port-53 queries enter the [DNS pipeline](./dns.md). Admitted transparent queries, the optional host-netns `dns.bind`, and flow-associated reality/target lookups all share the generation-pinned DNS policy, cache and singleflight, upstream pools, and routing projection.
3. The [datapath](./datapath.md) redirects ordinary proxy and userspace decisions through `dae0`. Inside `daens`, `sk_lookup` assigns them to the [control plane's](./control-plane.md) transparent TCP or UDP listener.
4. [NFQUEUE staging](./nfqueue.md) is enabled by default through `global.nfqueue_enable` when the startup prerequisites pass ([Configuration](../configuration.md)). It holds only ambiguous LAN-forwarded UDP, after LAN TC and before conntrack/NAT. Each staged flow allocates a persistent, unique decision token and publishes token-bound Pending before fixed queue `320`. Host-originated WAN traffic stays on canonical TPROXY. Direct, proxy, and block completion follows `honk-core`'s `control/nfqueue/`. A direct result creates no userspace socket, copy, retransmission, `Ready` endpoint, or connection entry.
5. The [control plane](./control-plane.md) recovers the original destination. For TCP it uses `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST`, with a transparent-`local_addr` fallback. For UDP it reads the IPv4 `IP_ORIGDSTADDR` or IPv6 `IPV6_ORIGDSTADDR` cmsg. TCP validates accepted-FD SYN ownership before using its immutable handoff. UDP reads identity-checked tuple metadata without consuming it. Owned unresolved decisions may use `Router::route_action`. Port-53 flows keep their distinct [TCP handoff and UDP per-packet admission rules](./control-plane.md#transparent-ingress).
6. The [routing path](./routing.md) may sniff TCP TLS SNI or HTTP Host, or decrypt UDP QUIC Initial SNI. It then runs the userspace `Router` when the kernel result is not final. Sniffing skips must-rules, `dial_mode: ip`, and negative-cache hits. `dial_mode: domain` runs a DNS reality check.
7. The [group layer](./groups.md) applies the Clash mode override but leaves final `must` and `block` results unchanged. `SharedGroupManager` then resolves the authoritative policy pick to a leaf. Score ranks only health-eligible members, using per-target TCP/UDP evidence. TCP and UDP normally use one authoritative leaf. Only a cold top-level URLTest initially staggers contenders, and only its winner commits an endpoint or source transport.
8. The [outbound layer](./outbound.md) dials that leaf through `TcpOutbound` or a fallible prepared UDP commit. An ordinary packet path binds one `PacketTransport` to the endpoint. A source-shared protocol (XUDP/Mux.Cool, Hysteria2, TUIC, and every `MultiTargetTransport`) may instead commit a core-owned source association shared by several canonical five-tuple endpoint views. Sniffed TCP bytes are forwarded first. Plain TCP then uses splice, and wrapped streams use copy. An unencrypted Vision TLS/REALITY carrier may lend its socket to splice once both directions are Direct.
9. Control-plane egress uses `global.so_mark_from_dae`; zero selects the default `0x100`. A marked direct flow uses its rule mark plus `CLASSIFIED_MARK`. WAN TC recognizes both forms without adding the default bypass bit. Proxied UDP and transparent port-53 replies use [anyfrom sockets](./control-plane.md) bound to the original destination. This lets the [return datapath](./datapath.md) preserve the source address.

## Runtime invariants

- Bypass-mark discipline: dials, probes, DNS upstreams, HTTP downloads, QUIC endpoints, and transparent listeners carry the process-configured bypass mark. A nonzero direct rule mark replaces the mark's low 30 bits and adds `CLASSIFIED_MARK`; policy rules must mask with `0x3fffffff`. Accepted TCP sockets have the listener mark cleared. Ordinary host-netns `dns.bind` ingress sockets are deliberately unmarked.
- Anyfrom UDP replies: proxied UDP and transparent port-53 DNS replies use transparent sockets created inside `daens` and bound to the flow's original destination. A reply from the TPROXY listener exposes the `dae0` source and fails on the return path. A reply from an alternate full-cone source returns through the client-only `CLIENT_REPLY_TRACK` framing instead of host forwarding. It never teaches the datapath a native reverse direction for the client's next packet to that source.
- DNS source boundary: the transparent and `dns.bind` adapters derive the logical client source from the socket peer. Flow-associated lookups use the admitted flow's source. Cache reuse starts only after routing materializes the selected source-neutral scope. Each policy generation's domain-predicate projection stays global and source-independent.
- UDP source boundary: source-shared protocol reuse is indexed by reused runtime, normalized client, protocol/UDP path, and actual-peer/original-destination reply projection. The full five-tuple endpoint map still owns routing, token/generation, and per-flow Score. The source association owns its one receiver and transport health. Source ownership of every protocol other than VLESS and VMess remains available without `rprx`.
- Network-namespace discipline: the process remains in the host netns. It enters `daens` only through scoped, fully synchronous `with_daens_netns` calls. No `.await` may occur across `setns`. Failure to restore the original namespace aborts the process.
- Datapath admission: `DATAPATH_STATE_MAP[0]` stays closed until every listener FD is published and every receive loop is running. It closes before listener teardown. TC passes traffic unchanged while the gate is closed.
- NFQUEUE readiness and ownership: enabled-but-not-ready staging drops only new flows that require staging. honk exclusively owns queue `320` and nftables `inet honk_nfqueue` / `udp_decision`. Readiness changes are fenced and lifecycle ambiguity is fatal. Same-netns firewall managers must not mutate those objects.
- Token-checked terminal state: a staged UDP token must agree across the skb mark, kernel state, handoff, redirect track, userspace verdict state, lease/endpoint, and backend transition. Direct follows Arm → all marked verdicts → Activate. Proxy publishes final state before its one canonical dial/send path.
- `must`/`block` finality: Clash mode overrides never replace a `block` result or a dae `(must)` result.
- `lan_ingress` drops new flows routed to a dead outbound. A TCP group with one unique leaf and no `final` can keep that proxy as a userspace last resort. TCP and UDP port `53` are exempt from health drops on LAN ingress and WAN egress and still follow terminal `must` rules. Gateway management follows [explicit local rules](../reference/routing.md#explicit-local-rules).
- Ordinary groups publish the OR of their eligible leaf states. Groups with exit routes, and UDP groups with capable configured chains, publish the availability of a path allowed by the current policy. A selected `block` keeps the slot open for userspace rejection. See [outbound liveness](datapath.md#outbound-liveness).
- Score isolation and reasons: health filtering and business-target family stay independent. First-choice utility stays heuristic. Healthy promotion compares every eligible challenger with a fixed incumbent, using shared target/time evidence rather than unrelated aggregate/setup averages. The evaluation set is bounded and sized by demand. Optional trials share a retained group/network/family budget funded by original business starts, never by elapsed time. Trials do not become committed incumbents. Real-flow streaks retain backoff and three-failure exclusion. Exact and aggregate evidence use separate 4,096-entry LRUs. Comparison storage is capped at 512 cells and 1 MiB of logical allocation, not process RSS. Overlapping counts are not added. Reload preserves admitted business outcomes while revoking recent usability and probe baselines. Public summaries and counters stay scope-limited and never expose raw scorer target keys; see [group design](./groups.md#score-scoring-and-lifecycle).
- Demand-driven Score feedback: setup/response and bounded directional progress publish before terminal settlement, without extra Beta completions. Traffic, configured health, and warm-up sources have separate roles. An arbitrary manual delay measurement never becomes business reliability or a configured baseline. Score TCP setup can recover once through a different permitted leaf under the original deadline, without new final edges, Selector escape, or payload replay.
- Conditional verification surface: Score proxy objects publish aggregate provisional/usable state, fresh pairwise challenger response relations, and evidence questions and wait reasons with the same readonly selected member. There is no group-wide comparison claim. `/stats` adds fixed group/network verification and budget/cost fields, plus a nested-deduplicated root business count. Observed trial failures are not causal extra failures. Neither surface exports raw target keys or a probability of optimality. See [API verification](../reference/api.md#score-verification).
- Internal and special traffic: honk's link-internal ranges `169.254.0.0/16` and `fd00:686f:6e6b::/64` are never proxied. L2 broadcast/multicast, IPv4 broadcast/multicast/unspecified destinations, and IPv6 multicast pass through before routing or conntrack.
- Explicit local routing: users [configure gateway management access](../reference/routing.md#explicit-local-rules) explicitly; no generated interface rules provide it. WAN egress still bypasses destinations matching `PARAM.local_ip`. This is not a general management-access guarantee. `PARAM.local_ip` is a startup snapshot. It selects the first resolved, existing LAN entry with a bindable canonical root, skipping refused roots. If there is none, it falls back to WAN. It then takes that root's first IPv4 address. Canonicalization follows the interface planner: bond/bridge members use their canonical master, while `vrf`/`openvswitch` members stay themselves. If no root is selectable, or the selected root has no IPv4 address, the value is 0 and that bypass stays off. Later interface or address changes do not update the snapshot. A WAN address chosen while the LAN is absent also stays for the process lifetime. Interface observation still serves topology/ECS/health, and the existing non-DNS TCP pure-SYN local-probe skip remains.

## Build features and mock mode

`honk-core` defaults to `clash-api`, `jemalloc`, `rprx`, and `tailscale`; real eBPF is opt-in.

| Feature | Default | Effect |
| --- | --- | --- |
| `ebpf` | no | Pulls in `aya`, `aya-obj`, `aya-log`, and optional `honk-nfqueue`. `build.rs` embeds the static `honk-ebpf` object, and userspace compiles policy extensions at runtime. Requires Linux kernel 6.12+ at runtime. |
| `clash-api` | yes | Pulls in optional `axum` and `tower-http` for the Clash-compatible REST/WebSocket service. |
| `native-api` | no | Independent HTTP/1.1 native observations, opt-in accepted-source administration, and a local-directory UI. It owns bounded connections, checks bearer/Host/Origin strictly, and does not depend on Clash. |
| `native-ui` | no | Includes `native-api` and embeds assets from the pinned doona distribution for `ui: embedded`. `ui: embedded-lite` selects the lighter doona lite edition (preview) with the same feature requirement. No runtime extraction, download, or frontend build. |
| `jemalloc` | yes | Pulls in `tikv-jemallocator` and installs jemalloc as the `honk-core` binary allocator; the crate builds jemalloc from C source. On Linux, startup disables transparent huge pages for the process before starting Tokio. Runtime options use `_RJEM_MALLOC_CONF`, not `MALLOC_CONF`, because the crate prefixes jemalloc symbols with `_rjem_`. |
| `rprx` | yes | Enables `honk-outbound/rprx`, which registers the VLESS and VMess handlers, including the supported VLESS Encryption and `xtls-rprx-vision` paths. |
| `tailscale` | yes | Enables `honk-outbound/tailscale` and links `honk-tailscale` for pure-Rust zero-TUN Tailscale/Headscale outbounds, MagicDNS, `exit_node`, and inbound forwarding; see [Tailscale design](./tailscale.md). |

`mock-ebpf` is not a Cargo feature. A build without `ebpf` uses `MockEbpfBackend`, and `--mock-ebpf` selects the unprivileged development path explicitly. If `global.nfqueue_enable = true` is requested, startup logs a warning and disables NFQUEUE staging for that process. The config file is unchanged.

When embedding eBPF, `build.rs` rebuilds with the kernel crate's pinned compiler and standalone release policy. It does not inherit host `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, or `CARGO_PROFILE_*` profiling overrides. The compiler sidecar must be no older than the embedding build script, so an embedding-policy change invalidates previously built objects. Explicit `--bpf-object` artifacts and manual kernel builds remain the caller's responsibility.

## Authorship disclosure

- The eBPF datapath (`honk-ebpf`, `honk-ebpf-common`, and the attach/map path in `honk-core`) is the project maintainer's primary human design, implementation-review, and verification focus.
- Most remaining userspace subsystems (configuration parsers, outbound handlers, groups and health checks, userspace DNS, Clash API, and much of the control-plane glue) were largely authored with AI assistance. The maintainer performed partial code review rather than line-by-line ownership.

## Related docs

- [Configuration guide](../configuration.md)
- [Datapath design](./datapath.md)
- [Tailscale design](./tailscale.md)
- [Global configuration reference](../reference/global.md)
