# Tailscale Pure-Rust Client Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Embed a pure-Rust Tailscale/Headscale client into `honk` as a high-throughput userspace outbound endpoint and MagicDNS resolver without creating a host TUN device or modifying kernel eBPF programs.

**Architecture:** A new `crates/honk-tailscale` crate implements the `ts2021` Noise-over-HTTP/2 control client, `tokio-boring` DERP relay client, STUN/Disco P2P path discovery, `gotatun::noise::Tunn` sans-I/O WireGuard state machines, and a custom safe-Rust `stack_go`-inspired userspace TCP/IP engine (destination-sharded event loops, coalesced `AtomicBool` wakeups, 1ms hierarchical timer wheel, SACK/RACK + BBR pacing for TCP, and header-only direct framing for UDP). `honk-config` adds a top-level `tailscale { ... }` section and `tailscale://<name>` DNS upstream scheme; `honk-core` persists keys in `honk.db` (`synchronous = FULL`), runs Tailscale instances asynchronously with fail-closed readiness across non-identity config reloads, and routes outbound TCP/UDP and MagicDNS queries into the tailnet via `bypass_mark()` (with a transport trait seam reserved for `dial_over`).

**Tech Stack:** Rust 2024, Tokio, `gotatun` (`noise::Tunn` + `packet`, sans-I/O without OS TUN device runner, reusing `ring` already in `Cargo.lock`), custom safe-Rust `stack_go` TCP+BBR & UDP direct engine, `h2` + `tokio-boring` + `snow` (TS2021 Noise & DERP), `rusqlite` (`honk.db`), `honk-config`, `honk-outbound`, `honk-core`.

**Risk Class & Governance (`honk-change` / `CONTRIBUTING.md`):**
- **Risk Class:** **High** (adds a stateful outbound protocol, custom TCP+BBR state machine, config section, persistent key table in `state.rs`, and `SO_MARK` self-loop boundary).
- **Deliberately Left Alone:** `crates/honk-ebpf/`, `crates/honk-ebpf-common/`, `crates/honk-core/src/ebpf/`, `crates/honk-core/src/control/reload/transaction.rs` (no §2 datapath/reload-transaction changes), host `tun` interfaces, Exit Node (`0.0.0.0/0`), inbound Subnet Router traffic, and passive TCP `Listen`/`Accept` inside the userspace stack (outbound `DialTCP` + UDP only).
- **Timezone rule:** All commits use `TZ=Asia/Tokyo git commit ...`.

## Global Constraints

- **No host TUN device & zero new `unsafe`:** Intercepted traffic enters from existing `honk` eBPF/TPROXY paths; `honk` never creates `tailscale0` or touches kernel routing tables/netns for Tailscale. Timer wheels, rings, and packet codecs use safe Rust index/slice ownership (`#![forbid(unsafe_code)]` in `honk-tailscale`).
- **Self-loop prevention:** All outbound control (`ts2021`), DERP, STUN, and WireGuard UDP sockets created by `honk-tailscale` must route through an injected `TailscaleTransport` trait backed by `honk_outbound::util::bypass_mark()` (with a hook for future `dial_over` proxy chaining).
- **Fail-closed readiness:** Before `SelfNode` + `MapResponse` arrives (including while awaiting interactive `AuthURL` login), the Tailscale outbound reports dead/unready to group connectivity and fails new dials without falling back to `direct`.
- **Identity reload boundary:** Changes to `tailscale { ... }` identity/transport fields (`control_url`, `hostname`, `auth_key`, `ephemeral`, `detour`, `advertise_tags`, instance add/remove) are `restart-required` in `reload/policy.rs`, allowing `routing` and `dns` rules to reload without dropping active tailnet sessions.
- **Key persistence:** Machine, Node, and Disco private keys are stored in `state/honk.db` (strict table, `synchronous = FULL`), inheriting `dirfd`/`0700` ownership checks for Linux and Android.
- **Cross-target hygiene:** Must compile cleanly for Linux glibc, Linux static musl (`zig cc`), and Android NDK (`aarch64-linux-android`); no `libsystemd`, no `/etc/resolv.conf` reliance.

## Review Focus

1. **Self-capture routing loop:** Any unmarked TCP/UDP socket opened by control, DERP, STUN, or WireGuard (`0.0.0.0:0`) when `honk` proxies host egress — pinned by a transport trait test asserting every socket builder receives `bypass_mark()`.
2. **Fail-closed during pending auth / disconnect:** Routing a connection to a `tailscale` node while awaiting `AuthURL` confirmation or when control/DERP is disconnected must return a typed error, never fall back to `direct` — pinned by a readiness-gate test in `honk-outbound`/`honk-core`.
3. **Reload preservation vs identity change rejection:** Reloading `routing`/`dns` rules with identical `tailscale` config must keep the running instance alive, while modifying `control_url`/`auth_key`/`hostname` must be rejected by `restart_required_changes` — pinned by reload policy tests.
4. **Custom TCP+BBR state-machine correctness under impairment:** Packet loss, reordering, zero-window stalls, half-close after FIN, and MTU 1280 UDP `InvalidSize` rejections must behave cleanly without timer leaks or ring deadlocks — pinned by Task 4a's deterministic net-impairment suite before touching `gotatun` or `ts2021`.
5. **Key persistence across restarts without permission leaks:** Restarting with an existing `honk.db` must reuse the exact `MachineKey`/`NodeKey` (never re-registering a duplicate node) and enforce `SCHEMA_VERSION` migration safely — pinned by `state.rs` migration and round-trip tests.

---

### Task 1: `crates/honk-tailscale` Crate Skeleton, Key Primitives & `honk.db` Schema Migration

**Files:**
- Modify: `Cargo.toml` (add `crates/honk-tailscale` to `[workspace.members]` & `[workspace.dependencies]`, plus `gotatun` with minimal sans-I/O features, `snow`, `x25519-dalek` if not transitive)
- Create: `crates/honk-tailscale/Cargo.toml`
- Create: `crates/honk-tailscale/src/lib.rs`
- Create: `crates/honk-tailscale/src/keys.rs`
- Modify: `crates/honk-core/src/state.rs` (bump `SCHEMA_VERSION` from `3` to `4`, add `tailscale_state` table to `SCHEMA` and `MIGRATIONS`)
- Test: `crates/honk-tailscale/src/keys.rs` (`#[cfg(test)]`), `crates/honk-core/src/state.rs` (existing schema/migration tests)

**Interfaces:**
- Produces in `honk_tailscale::keys`:
  - `pub struct KeyPair32 { pub private: [u8; 32], pub public: [u8; 32] }`
  - `pub struct NodeIdentity { pub machine: KeyPair32, pub node: KeyPair32, pub disco: KeyPair32, pub node_id: Option<u64> }`
  - `impl NodeIdentity { pub fn generate() -> Self; pub fn rotate_node_key(&mut self); pub fn to_json_bytes(&self) -> serde_json::Result<Vec<u8>>; pub fn from_json_bytes(bytes: &[u8]) -> serde_json::Result<Self>; }`
- Produces in `honk_core::state`:
  - `pub(crate) fn load_tailscale_identity(db: &StateDb, name: &str) -> Result<Option<Vec<u8>>, StateError>`
  - `pub(crate) fn save_tailscale_identity(db: &StateDb, name: &str, payload: &[u8]) -> Result<(), StateError>`

- [ ] **Step 1: Write failing tests for `NodeIdentity` serialization and `honk.db` v3 -> v4 migration**
  - In `crates/honk-tailscale/src/keys.rs`: test `node_identity_roundtrip_and_rotation` (generates distinct machine/node/disco keys, rotates `node` while preserving `machine`, round-trips JSON without leaking invalid lengths).
  - In `crates/honk-core/src/state.rs` tests: test `migrates_v3_database_to_v4_and_persists_tailscale_state` (opens a v3 schema db, upgrades to v4, writes/reads `tailscale_state` row for `"ts-home"`).

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p honk-tailscale keys` and `cargo test -p honk-core state::tests::migrates_v3`
  - Expected: FAIL (`honk-tailscale` missing, `tailscale_state` table missing).

- [ ] **Step 3: Implement `crates/honk-tailscale/src/keys.rs` and `honk.db` schema v4**
  - Create `crates/honk-tailscale` (`edition = "2024"`, `license = "GPL-3.0-only"`, `#![forbid(unsafe_code)]`). Verify `gotatun` disables OS TUN/device runner features so no platform TUN crate is pulled in.
  - Implement X25519 key generation (clamp private key, derive public key) and JSON codec with explicit 32-byte key validation.
  - In `crates/honk-core/src/state.rs`: update `SCHEMA_VERSION` to `4`, add `CREATE TABLE tailscale_state (name TEXT PRIMARY KEY, updated_at INTEGER NOT NULL, record BLOB NOT NULL CHECK (length(record) <= 65536));` to `SCHEMA` and `MIGRATIONS`, and add strict-table read/write helpers.

- [ ] **Step 4: Run tests**
  - Run: `cargo test -p honk-tailscale && cargo test -p honk-core state::`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `TZ=Asia/Tokyo git commit -m "feat(tailscale): add honk-tailscale crate keys and honk.db schema v4"`

---

### Task 2: `ts2021` Control Plane Client (Noise-over-H2, `auth_key` + `AuthURL`, Headscale)

**Files:**
- Create: `crates/honk-tailscale/src/transport.rs`
- Create: `crates/honk-tailscale/src/control/mod.rs`
- Create: `crates/honk-tailscale/src/control/noise.rs`
- Create: `crates/honk-tailscale/src/control/types.rs`
- Create: `crates/honk-tailscale/src/control/tests.rs`

**Interfaces:**
- Consumes: `crate::keys::NodeIdentity`
- Produces in `honk_tailscale::transport`:
  - `#[async_trait::async_trait] pub trait TailscaleTransport: Send + Sync + 'static { async fn connect_tcp(&self, addr: SocketAddr, timeout: Duration) -> io::Result<Box<dyn AsyncReadWrite>>; async fn bind_udp(&self, ipv6: bool) -> io::Result<Arc<tokio::net::UdpSocket>>; }`
  - `pub struct MarkedDirectTransport { pub mark: u32 }` (with `Option<String>` detour reservation for future `dial_over` wiring)
- Produces in `honk_tailscale::control`:
  - `pub struct ControlConfig { pub control_url: String, pub hostname: String, pub auth_key: Option<String>, pub ephemeral: bool }`
  - `pub enum AuthEvent { Authenticated, NeedsInteractiveAuth { url: String }, Disconnected(String) }`
  - `pub struct MapSnapshot { pub self_addresses: Vec<ipnet::IpNet>, pub peers: Vec<PeerInfo>, pub derp_map: DerpMap, pub dns_config: Option<DnsMapConfig> }`
  - `pub struct ControlSession` with `pub async fn run(&mut self, events: mpsc::Sender<ControlEvent>) -> anyhow::Result<()>`

- [ ] **Step 1: Write failing tests for `ts2021` Noise framing, `RegisterRequest` (`auth_key` + `AuthURL`), and `MapResponse` streaming**
  - `ts2021_noise_upgrade_and_register_with_auth_key`: loopback HTTP/2 + Noise_IK server fixture verifies control-key fetch (`/key?v=...`), HTTP Upgrade (`Upgrade: tailscale-control-protocol`), `Noise_IK_25519_ChaChaPoly_BLAKE2s` handshake, and `RegisterResponse` decoding.
  - `ts2021_emits_auth_url_and_waits_for_completion`: mock control server replies with `AuthURL`, verifies `AuthEvent::NeedsInteractiveAuth { url }` is emitted immediately without blocking, followed by `Authenticated` once follow-up long-poll completes.
  - `ts2021_headscale_custom_control_url_and_map_delta`: verifies custom `control_url` path prefix preservation and `MapResponse` full + delta peer updates (`Peers`, `PeersRemoved`, `DERPMap`, `DNSConfig`).

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p honk-tailscale control::`
  - Expected: FAIL (`control` module not implemented).

- [ ] **Step 3: Implement `TailscaleTransport` and `ts2021` Noise/H2 control client**
  - Use `snow` (`Noise_IK_25519_ChaChaPoly_BLAKE2s`) over `h2::client` on top of TLS (`tokio-boring` + `webpki-root-certs`) or plaintext HTTP/2 (explicit loopback / `http://` Headscale test only), dialing solely through `TailscaleTransport::connect_tcp`.
  - Implement capability-versioned `/key?v=106`, `/ts2021` Noise upgrade, `RegisterRequest` (`AuthKey`, `Ephemeral`, `Hostinfo`), and streaming `MapRequest` (`Stream: true`, `KeepAlive` handling, exponential backoff reconnect).

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p honk-tailscale control::`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `TZ=Asia/Tokyo git commit -m "feat(tailscale): implement ts2021 Noise over H2 control client"`

---

### Task 3: DERP Relay Client & STUN/Disco P2P Discovery

**Files:**
- Create: `crates/honk-tailscale/src/derp/mod.rs`
- Create: `crates/honk-tailscale/src/derp/codec.rs`
- Create: `crates/honk-tailscale/src/derp/tests.rs`
- Create: `crates/honk-tailscale/src/disco/mod.rs`
- Create: `crates/honk-tailscale/src/disco/stun.rs`
- Create: `crates/honk-tailscale/src/disco/tests.rs`

**Interfaces:**
- Consumes: `crate::transport::TailscaleTransport`, `crate::keys::NodeIdentity`, `crate::control::DerpMap`
- Produces in `honk_tailscale::derp`:
  - `pub struct DerpPool` with `send_packet(region_id: u16, dst_node_key: [u8; 32], pkt: &[u8]) -> Result<(), DerpError>`, `recv_packet() -> (u16, [u8; 32], Bytes)`
- Produces in `honk_tailscale::disco`:
  - `pub struct PathSelector` managing per-peer direct UDP endpoints vs `home_derp`, handling STUN binding requests (RFC 5389 XOR-MAPPED-ADDRESS) and encrypted Disco `Ping`/`Pong`/`CallMeMaybe` probes (`0x5453f09f92f900` magic).

- [ ] **Step 1: Write failing tests for DERP frame codec, loopback DERP relay, STUN parsing, and Disco Ping/Pong switching**
  - `derp_frame_roundtrip_and_relay`: loopback TLS server performing `Upgrade: DERP`, server-key + client-info handshake, `SendPacket`/`RecvPacket`, and keepalive frames.
  - `stun_rfc5389_xor_mapped_ipv4_ipv6`: verifies STUN binding request encoding and IPv4/IPv6 `XOR-MAPPED-ADDRESS` decoding.
  - `disco_promotes_direct_endpoint_and_falls_back_to_derp`: tests that a peer starts on DERP, promotes to direct UDP upon Disco `Pong`, and falls back to DERP after probe timeout without dropping the WireGuard session.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p honk-tailscale derp::` and `cargo test -p honk-tailscale disco::`
  - Expected: FAIL.

- [ ] **Step 3: Implement DERP client and STUN/Disco engine**
  - Implement DERP v2 wire framing (`FRAME_SERVER_KEY`, `FRAME_CLIENT_INFO`, `FRAME_SERVER_INFO`, `FRAME_SEND_PACKET`, `FRAME_RECV_PACKET`, `FRAME_NOTE_PREFERRED`, `FRAME_KEEP_ALIVE`) over `TailscaleTransport::connect_tcp` + `tokio-boring`.
  - Bind IPv4/IPv6 UDP sockets via `TailscaleTransport::bind_udp`, run periodic STUN against home/nearest DERP STUN ports, and exchange Disco `Ping`/`Pong`/`CallMeMaybe` to maintain best active endpoint per peer.

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p honk-tailscale derp::` and `cargo test -p honk-tailscale disco::`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `TZ=Asia/Tokyo git commit -m "feat(tailscale): add DERP relay client and STUN/Disco path discovery"`

---

### Task 4a: Standalone Rust `stack_go`-Style Sharded TCP+BBR Engine & UDP Direct Codec

**Files:**
- Create: `crates/honk-tailscale/src/netstack/mod.rs`
- Create: `crates/honk-tailscale/src/netstack/wire.rs` (IPv4/IPv6 + TCP/UDP header parser/serializer, pseudo-header checksum, TCP options: MSS/WindowScale/SACK/Timestamps)
- Create: `crates/honk-tailscale/src/netstack/wheel.rs` (2-level 1ms hierarchical timer wheel: 128 × 64 slots + overflow, index-based in safe Rust)
- Create: `crates/honk-tailscale/src/netstack/ring.rs` (bounded chunked send/recv buffers, SACK scoreboarding & retransmit queue)
- Create: `crates/honk-tailscale/src/netstack/bbr.rs` (Linux/sing-tun `BbrState`: `Startup`/`Drain`/`ProbeBw`/`ProbeRtt`, min-RTT window, `extra_acked`, pacing rate & cwnd gain)
- Create: `crates/honk-tailscale/src/netstack/tcp.rs` (sharded `TcpShard` event loops, coalesced `AtomicBool` event posting, active-dial RFC 9293 + SACK/RACK/TLP + pacing state machine, `AsyncRead`/`AsyncWrite` stream handle)
- Create: `crates/honk-tailscale/src/netstack/udp.rs` (`UdpFrameCodec`: stack-allocated 48-byte IPv6+UDP header builder bypassing the TCP shards, MTU 1280 check -> typed `InvalidSize`)
- Create: `crates/honk-tailscale/src/netstack/tests.rs`

**Interfaces:**
- Produces in `honk_tailscale::netstack`:
  - `pub trait L3PacketSink: Send + Sync + 'static { fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError>; }`
  - `pub struct ShardedNetstack` (constructed with `mtu: u16` = 1280, `shard_count: usize`, `sink: Arc<dyn L3PacketSink>`):
    - `pub fn deliver_inbound(&self, pkt: &[u8])` (demuxes TCP by 4-tuple hash to owning shard; demuxes UDP directly to `UdpEndpointTable`)
    - `pub async fn dial_tcp(&self, src_ip: IpAddr, dst: SocketAddr, timeout: Duration) -> io::Result<NetstackTcpStream>`
    - `pub fn open_udp(&self, src_ip: IpAddr, dst: SocketAddr) -> Result<NetstackUdpSocket, NetstackError>`
    - `pub async fn shutdown(&self)`

- [ ] **Step 1: Write failing deterministic net-impairment tests for `stack_go` TCP+BBR and UDP direct codec**
  - `tcp_lifecycle_ipv4_ipv6_and_half_close`: covers active dial handshake, empty close, `pending_data`, `acknowledged_data` drain before FIN, `peer_first`, half-close read/write after remote FIN, and RST abort across both IPv4 and IPv6.
  - `tcp_recovers_from_loss_reordering_and_zero_window`: runs an in-memory impaired L3 bus (5% packet drop, out-of-order delivery, zero-window advertisement followed by reopen) and asserts 1 MiB stream completes intact without timer leaks.
  - `tcp_bbr_enters_probe_bw_and_paces_high_bdp_link`: simulates an 80ms RTT, bandwidth-capped link with 1% random loss; asserts `BbrState` transitions `Startup -> Drain -> ProbeBw`, pacing rate stays bounded, and sustained goodput beats single-MSS stop-and-wait.
  - `udp_direct_codec_roundtrip_and_mtu_rejection`: tests IPv4/IPv6 UDP encapsulation/decapsulation with valid pseudo-header checksums and asserts payload exceeding `mtu - header_len` returns typed `InvalidSize`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p honk-tailscale netstack::`
  - Expected: FAIL (`netstack` not implemented).

- [ ] **Step 3: Implement `wire.rs`, `wheel.rs`, `ring.rs`, `bbr.rs`, `tcp.rs`, and `udp.rs`**
  - Keep scope strictly to active-dial TCP (`SYN -> SYN-ACK -> ACK`, `ESTABLISHED`, `FIN_WAIT`/`CLOSE_WAIT`/`LAST_ACK`/`TIME_WAIT`) + direct UDP framing; omit passive `Listen`, `Splice`, and `CUBIC`.
  - Use destination-hashed shards (`select_shard`) with `AtomicBool` coalesced wakeup flags (`Transmit`, `WindowUpdate`, `Retransmit`, `Pacing`, `Close`) and batched L3 packet emission (`batch = 32`).

- [ ] **Step 4: Run net-impairment tests to verify pass**
  - Run: `cargo test -p honk-tailscale netstack::`
  - Expected: PASS (all loss/reorder/zero-window/BBR/UDP tests green).

- [ ] **Step 5: Commit**
  - `TZ=Asia/Tokyo git commit -m "feat(tailscale): implement safe-Rust sharded stack_go TCP+BBR and direct UDP engine"`

---

### Task 4b: Wire `gotatun::noise::Tunn` + `ShardedNetstack` + `MagicSock` into `TailscaleEngine`

**Files:**
- Create: `crates/honk-tailscale/src/wg.rs` (peer table, `AllowedIPs` longest-prefix lookup + anti-spoof check, batched `gotatun::noise::Tunn` encapsulate/decapsulate)
- Create: `crates/honk-tailscale/src/engine.rs` (`TailscaleEngine` & `TailscaleHandle` orchestrating `ControlSession`, `DerpPool`, `PathSelector`, `WgRouter`, and `ShardedNetstack`)
- Create: `crates/honk-tailscale/src/engine_tests.rs`

**Interfaces:**
- Consumes: `gotatun::noise::Tunn`, `crate::netstack::ShardedNetstack`, `crate::control::ControlSession`, `crate::derp::DerpPool`, `crate::disco::PathSelector`
- Produces in `honk_tailscale::engine`:
  - `pub struct TailscaleEngine`
  - `pub struct TailscaleHandle` (clonable handle):
    - `pub fn is_ready(&self) -> bool`
    - `pub fn auth_url(&self) -> Option<String>`
    - `pub fn self_ips(&self) -> Vec<IpAddr>`
    - `pub fn resolve_magic_dns(&self, qname: &str, qtype: u16) -> Option<MagicDnsAnswer>`
    - `pub async fn dial_tcp(&self, target: SocketAddr, timeout: Duration) -> anyhow::Result<Box<dyn AsyncReadWrite>>`
    - `pub async fn open_udp(&self, target: SocketAddr) -> anyhow::Result<NetstackUdpSocket>`
    - `pub async fn shutdown(&self)`

- [ ] **Step 1: Write failing end-to-end tests for two `gotatun` + `ShardedNetstack` peers and fail-closed gating**
  - `two_peers_tcp_and_udp_over_gotatun_and_stack_go`: connects Peer A and Peer B via `gotatun::noise::Tunn` over an impaired in-memory DERP/UDP bus, transfers 512 KiB TCP and 64 UDP datagrams, and asserts zero corruption and anti-spoof rejection for spoofed peer source IPs.
  - `dial_before_ready_fails_closed`: verifies `dial_tcp` and `open_udp` return an explicit unready error before `SelfNode` + `MapResponse` admission.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p honk-tailscale engine_tests`
  - Expected: FAIL.

- [ ] **Step 3: Implement `wg.rs` and `engine.rs`**
  - Implement batched `MemoryTun`-style `L3PacketSink` feeding `WgRouter` (`gotatun::noise::Tunn::handle_outgoing_packet`) -> `PathSelector` (direct UDP or `DerpPool`), and inbound decryption (`handle_incoming_packet` + peer `AllowedIPs` source check) -> `ShardedNetstack::deliver_inbound`.
  - Keep `TailscaleEngine` non-blocking at startup; flip `is_ready()` only after `SelfNode` + `MapResponse` installs self IPs and peers.

- [ ] **Step 4: Run all `honk-tailscale` tests**
  - Run: `cargo test -p honk-tailscale`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `TZ=Asia/Tokyo git commit -m "feat(tailscale): wire gotatun WireGuard tunnels with stack_go engine and MagicSock"`

---

### Task 5: `honk-config` Top-Level `tailscale { ... }` Syntax, Validation & Reload Policy

**Files:**
- Modify: `crates/honk-config/src/parser/cursor.rs` (add `Root::Tailscale`, update `Root::ALL` & `UNKNOWN_BLOCK`)
- Create: `crates/honk-config/src/tailscale.rs`
- Create: `crates/honk-config/src/parser/tailscale.rs`
- Modify: `crates/honk-config/src/parser/mod.rs` (dispatch `Root::Tailscale`)
- Modify: `crates/honk-config/src/config.rs` (add `pub tailscales: Vec<TailscaleConfig>`, collision validation against `nodes`/`groups`/`direct`/`block`, deterministic `derive_tailscale_id`)
- Modify: `crates/honk-config/src/dns.rs` & `crates/honk-config/src/dns/validation.rs` (support `tailscale://<name>` upstream scheme and validate `<name>` exists in `config.tailscales`)
- Modify: `crates/honk-core/src/control/reload/policy.rs` (mark `tailscale` config diffs as `restart-required`)
- Test: `crates/honk-config/src/parser/tests.rs`, `crates/honk-config/src/dns/validation.rs`, `crates/honk-core/src/control/reload/` tests

**Interfaces:**
- Produces in `honk_config::tailscale`:
  - `pub struct TailscaleConfig { pub name: String, pub control_url: String, pub auth_key: Option<String>, pub hostname: Option<String>, pub ephemeral: bool, pub detour: Option<String>, pub accept_routes: bool, pub id: uuid::Uuid }`
  - `dae` syntax:
    ```dae
    tailscale {
        ts-home {
            control_url: 'https://controlplane.tailscale.com'
            auth_key: 'tskey-auth-...'
            hostname: 'honk-router'
            ephemeral: false
            accept_routes: true
            detour: 'direct'
        }
    }
    ```
  - `dns.upstream`: `ts-dns: 'tailscale://ts-home'`

- [ ] **Step 1: Write failing config parser, validation, and reload-policy tests**
  - `parses_tailscale_section_and_dns_scheme`: parses `tailscale { ts-home { ... } }` and `dns { upstream { ts: 'tailscale://ts-home' } }`, checking defaults and derived UUID.
  - `rejects_tailscale_name_collision_and_unknown_dns_target`: rejects `ts-home` colliding with a `node`/`group`/`direct`/`block`, and rejects `tailscale://missing` in `dns.upstream`.
  - `reload_requires_restart_when_tailscale_changes_and_allows_routing_only_reload`: verifies `restart_required_changes` emits `tailscale` when any `TailscaleConfig` field changes, and stays empty when only `routing`/`dns` rules change.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p honk-config tailscale` and `cargo test -p honk-core restart_required`
  - Expected: FAIL.

- [ ] **Step 3: Implement `honk-config` parsing/validation and `reload/policy.rs` check**
  - Update `Root` exhaustively in `cursor.rs`.
  - Validate `detour` (if present) references a valid node/group/`direct` without cycles, validate `name` uniqueness across `nodes`, `groups`, `tailscales`, `direct`, `block`, and update `ConfigSeed`/serde serialization (`#[serde(default)]`).
  - Add `if current.tailscales != candidate.tailscales { changed.push(field!("tailscale")); }` in `crates/honk-core/src/control/reload/policy.rs`.

- [ ] **Step 4: Run config & reload policy tests**
  - Run: `cargo test -p honk-config && cargo test -p honk-core restart_required`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `TZ=Asia/Tokyo git commit -m "feat(config): add tailscale section, tailscale:// dns scheme, and restart policy"`

---

### Task 6: Wire `honk-outbound` & `honk-core` Supervisor (Fail-Closed Outbound, `honk.db` Persistence, `AuthURL`)

**Files:**
- Modify: `crates/honk-outbound/Cargo.toml` (optional `tailscale` feature depending on `honk-tailscale`, enabled in default features)
- Create: `crates/honk-outbound/src/proxy/tailscale.rs` (implements `TcpOutbound`, `PacketOutbound`, `SharedSourceOutbound`, `ProbeableOutbound` backed by an injected `Arc<dyn TailscaleOutboundBackend>` trait / `TailscaleHandle`)
- Modify: `crates/honk-outbound/src/proxy/registry.rs`, `crates/honk-config/src/types.rs` (internal `NodeProtocol::Tailscale`)
- Create: `crates/honk-core/src/tailscale/mod.rs` (supervisor managing process-scoped `TailscaleEngine` instances, `honk.db` key load/save, `MarkedDirectTransport` with `bypass_mark()`, `AuthURL` logging + optional `native-api` status exposure, readiness callback feeding `GroupManager`/eBPF liveness)
- Modify: `crates/honk-core/src/lib.rs` & `crates/honk-core/src/control/reload/mod.rs` (`resolve_outbound_nodes` resolves configured `tailscales` by name)
- Test: `crates/honk-core/src/tailscale/tests.rs`

**Interfaces:**
- Consumes: `honk_tailscale::engine::TailscaleEngine`, `honk_core::state::{load_tailscale_identity, save_tailscale_identity}`, `honk_outbound::util::bypass_mark`
- Produces in `honk_core::tailscale`:
  - `pub struct TailscaleManager` (process-owned, survives `SIGHUP`/native reload when `tailscales` unchanged, shuts down cleanly on process exit)
  - `impl TailscaleManager { pub async fn start_all(config: &Config, state: Option<&StateDb>, notify_liveness: ...) -> anyhow::Result<Arc<Self>>; pub fn get(&self, name: &str) -> Option<TailscaleHandle>; pub async fn shutdown(&self); }`

- [ ] **Step 1: Write failing integration tests for outbound dispatch, `bypass_mark()`, fail-closed liveness, and reload survival**
  - `tailscale_outbound_uses_bypass_mark_and_fails_closed_before_ready`: verifies `TcpOutbound::dial` and `PacketOutbound::dial_udp_transport` fail closed when `is_ready() == false`, and succeed over mock loopback backend once ready with `bypass_mark()` applied to transport sockets.
  - `tailscale_manager_preserves_instance_across_routing_reload`: verifies `TailscaleManager` keeps the exact same `TailscaleHandle` / `NodeIdentity` across a simulated routing-only reload and shuts down cleanly on `shutdown()`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `cargo test -p honk-outbound tailscale` and `cargo test -p honk-core tailscale`
  - Expected: FAIL.

- [ ] **Step 3: Implement `TailscaleHandler`, `TailscaleManager`, and `resolve_outbound_nodes` integration**
  - Map each `TailscaleConfig` to a synthetic internal `Node` (stable `id` from `TailscaleConfig.id`) so `routing` rules and `group` members work seamlessly without altering `control/reload/transaction.rs` lock order.
  - Ensure `TailscaleManager::start_all` loads/generates `NodeIdentity` via `honk.db`, spawns background engines non-blockingly, logs `AuthURL` prominently via `tracing::warn!` (and exposes via status snapshot when `native-api` is enabled), and triggers group connectivity re-evaluation when readiness transitions.
  - Implement `ProbeableOutbound` so `urltest`/health checks accurately reflect Tailnet readiness instead of marking the node permanently dead during initial `AuthURL` wait.

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p honk-outbound tailscale && cargo test -p honk-core tailscale`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `TZ=Asia/Tokyo git commit -m "feat(core): integrate Tailscale outbound, honk.db persistence, and fail-closed supervisor"`

---

### Task 7: MagicDNS Integration, Bilingual Docs, Rules Sync & Verification Gates

**Files:**
- Modify: `crates/honk-core/src/dns/forwarder/exchange.rs` & `crates/honk-core/src/dns/transport/` (handle `tailscale://<name>` upstream: query `TailscaleHandle::resolve_magic_dns` for A/AAAA/PTR/Split-DNS without touching host DNS, feeding `RoutingProjection` -> eBPF `DomainRouting`)
- Modify: `doc/en/reference/dns.md`, `doc/zh/reference/dns.md`, `doc/zh-TW/reference/dns.md` (document `tailscale://<name>` DNS upstream)
- Create: `doc/en/reference/tailscale.md`, `doc/zh/reference/tailscale.md`, `doc/zh-TW/reference/tailscale.md` (document `tailscale { ... }` syntax, `auth_key`/`AuthURL`, Headscale, fail-closed semantics, and current non-goals: Exit Node / inbound Subnet Router)
- Modify: `.agents/rules/configuration.md` & `.agents/rules/outbound.md` (record new `Root::Tailscale`, `honk-tailscale` crate, and `bypass_mark` invariant)
- Create: `changes/<branch-slug>.md` (changelog fragment per `CONTRIBUTING.md`)
- Test: `crates/honk-core/src/dns/forwarder/tests/` (new MagicDNS unit/projection test)

**Interfaces:**
- Consumes: `TailscaleHandle::resolve_magic_dns(qname, qtype)`
- Produces: MagicDNS answers (`A`/`AAAA`/`PTR`/`NXDOMAIN`/`NODATA`) inside `DnsForwarder`, automatically projected into `RoutingProjection` so domain-based routing to the `tailscale` outbound matches resolved `100.64.0.0/10` / `fd7a:115c:a1e0::/48` peers.

- [ ] **Step 1: Write failing tests for MagicDNS resolution and `DomainRouting` projection**
  - `magic_dns_resolves_ts_net_and_search_domain_without_upstream_io`: configures `dns.upstream` with `tailscale://ts-home`, queries `nas.tailnet.ts.net` and short name `nas` (via search domain), verifies A/AAAA wire responses and `RoutingProjection` entry emission, and verifies non-tailnet names return `NXDOMAIN` (when no fallback upstream matches) or `SERVFAIL` when Tailscale is unready.

- [ ] **Step 2: Run test to verify failure**
  - Run: `cargo test -p honk-core magic_dns`
  - Expected: FAIL.

- [ ] **Step 3: Implement MagicDNS upstream handler and update docs/rules**
  - Wire `DnsProtocol::Tailscale` / `tailscale://<name>` into `DnsForwarder` exchange path, preserving `DnsRequestMeta`, EDNS/RCODE handling, and generation-scoped cancellation.
  - Update `doc/{en,zh,zh-TW}/reference/tailscale.md`, `doc/{en,zh,zh-TW}/reference/dns.md`, `.agents/rules/{configuration,outbound}.md`, and `changes/`.

- [ ] **Step 4: Run full workspace verification & link checks**
  - Run: `cargo fmt --all -- --check`
  - Run: `cargo clippy --workspace --all-targets --features honk-core/native-ui,honk-core/dns-syslog,honk-core/udp-bench,honk-core/dns-bench -- -D warnings`
  - Run: `env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY cargo test --workspace --no-fail-fast`
  - Run cross-compile sanity checks if toolchains are installed locally (Linux `musl` via `just build-musl`, or check Android target `cargo check --target aarch64-linux-android` if NDK configured).
  - Note: Real-kernel eBPF VM tests (`just test-routing` / `just test-netns`) remain marked as **eBPF VM tests: not run (needs Linux root or a VM)** unless explicitly executed in a prepared VM.

- [ ] **Step 5: Commit**
  - `TZ=Asia/Tokyo git commit -m "feat(dns): integrate Tailscale MagicDNS and complete docs"`

---

## Self-Review Summary

- **Spec Coverage:** Covers pure-Rust `gotatun::noise::Tunn` + custom `stack_go`-inspired sharded TCP+BBR & direct UDP engine + `ts2021` + DERP + STUN/Disco, top-level `tailscale { ... }` syntax, `bypass_mark()` + reserved `dial_over` seam, `restart-required` reload policy, `honk.db` v4 persistence, async fail-closed startup with `auth_key` + `AuthURL`, and explicit `tailscale://<name>` MagicDNS.
- **Boundary Safety:** Leaves `honk-ebpf`, `honk-ebpf-common`, `ebpf/`, and `control/reload/transaction.rs` untouched; `#![forbid(unsafe_code)]` in `honk-tailscale`.
- **No Placeholders:** Every task defines exact file paths, public types/signatures, failing test names, and deterministic verification commands.
