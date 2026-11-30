# Pure-Rust Tailscale Integration — Code Review Dossier

Prepared for deep review (Risk Class: **High**, per [AGENTS.md](../../../AGENTS.md) and [.agents/rules/review.md](../../../.agents/rules/review.md)).

## 1. Review Scope & Commit Range

- **Base revision (`android` branch point):** `e329e56d`
- **Implementation commits on `feat/tailscale`:**
  1. `2ed5300e` — `docs(tailscale): add pure-Rust Tailscale migration plan` ([tailscale-migration-plan.md](./tailscale-migration-plan.md))
  2. `58f43eda` — `feat(tailscale): add honk-tailscale crate keys and honk.db schema v4`
  3. `79c88365` — `feat(tailscale): implement ts2021 Noise over H2 control client`
  4. `be5fefde` — `feat(tailscale): add DERP relay client and STUN/Disco path discovery`
  5. `08d1d91e` — `feat(tailscale): implement safe-Rust sharded stack_go TCP+BBR and direct UDP engine`
  6. `15ad169b` — `feat(tailscale): wire gotatun WireGuard tunnels with stack_go engine and MagicSock`
  7. `66b5a3d8` — `feat(config): add tailscale section, tailscale:// dns scheme, and restart policy`
  8. `12058f99` — `feat(core): integrate Tailscale outbound, honk.db persistence, and fail-closed supervisor`
  9. `4f811246` — `feat(dns): integrate Tailscale MagicDNS, docs, and Rust 1.100 clippy fixes`
  10. `ed67f89a` — `docs(agents): prefer GitHub Actions CI over local test runs`
  11. `3db1b808` — `feat(tailscale): add P2P Disco/STUN pump, IPv6 UDP, and accept_routes filtering`
  12. `a67a6b3c` — `feat(core): wire Tailscale detour proxy dialing and native API status`
  13. `eba4c593` — `fix(tailscale): clear clippy type_complexity and add Host header in native API test`
  14. `acca9c20` — `feat(config): add tailscale exit_node and advertise_routes options`
  15. `48666949` — `feat(tailscale): add exit_node, dynamic endpoints, and passive inbound stack`
  16. `eb9105de` — `feat(core): wire Tailscale exit_node and inbound subnet/exit forwarding`
  17. `0abd30d3` — `docs(tailscale): add Claude deep code-review dossier`
  18. `2792a66c` — `fix(tailscale): repair serde_ipnets, netstack imports, and test cleanups`
  19. `6878d869` — `fix(tailscale): satisfy clippy type_complexity and while_let_loop in core forwarder`
  20. `793b20a7` — `docs: complete English Tailscale documentation and remove Chinese docs`
  21. `cb9cdfdf` — `docs(tailscale): document unimplemented and deferred scope`
  22. `HEAD` — `docs(tailscale): fix CI job count in review ledger`

## 2. Boundary & Invariant Constraints

- **No host TUN & zero `unsafe` in `honk-tailscale`:** `crates/honk-tailscale/src/lib.rs` enforces `#![forbid(unsafe_code)]`; `gotatun` uses sans-I/O `noise::Tunn` + `packet` without OS TUN adapters.
- **Reserved §2 areas untouched:** `crates/honk-ebpf/`, `crates/honk-core/src/ebpf/`, and `crates/honk-core/src/control/reload/transaction.rs` have no behavioral edits. The only touch in `crates/honk-ebpf-common/src/conn.rs` (`4f811246`) is a Rust `1.100.0` lint adaptation (`#[allow(clippy::int_plus_one)]` + `.is_multiple_of(2)`).
- **Self-loop isolation (`SO_MARK`):** All underlay control (`ts2021`), DERP, STUN and WireGuard UDP sockets use `honk_outbound::util::bypass_mark()` (except when a non-direct `detour` delegates TCP via `SharedOutbounds` and explicitly suppresses direct UDP); control/DERP hostnames resolve through the marked bootstrap resolver. Inbound forwarded TCP follows the routing rules (a `direct` decision dials with `bypass_mark()`), forwarded UDP is sent only on a `direct` decision, and a detour or inbound route back into a tailnet loop is refused.
- **Fail-closed semantics:** Before `SelfNode` + `MapSnapshot` installs self IPs and peers, `TailscaleHandle::is_ready()` stays `false` and `dial_tcp` / `open_udp` / `ProbeableOutbound::test_connectivity` fail closed without falling back to `direct`.

## 3. Architecture & File Map

### `crates/honk-tailscale`
- `src/keys.rs` — X25519 `KeyPair32` / `NodeIdentity` (`machine`, `node`, `disco`) generation, rotation, and length-checked JSON codec.
- `src/transport.rs` — `TailscaleTransport` trait (`connect_tcp`, `bind_udp`) and standalone `MarkedDirectTransport`.
- `src/control/{mod,noise,types,tests}.rs` — TS2021 Noise_IK (`snow`) upgrade over HTTP/1.1 -> H2 (`h2`) client (`tokio-boring` TLS or `http://` for Headscale/loopback), streaming `/machine/map` accumulator, interactive `AuthURL` handling, `Hostinfo.RoutableIPs`, and `endpoints_rx` non-streaming `/machine/map` endpoint updates.
- `src/derp/{mod,codec,tests}.rs` — DERP v2 multi-region relay pool over `TailscaleTransport::connect_tcp` + `tokio-boring`, extracting STUN endpoints (`DerpPool::stun_targets`).
- `src/disco/{mod,stun,tests}.rs` — RFC 5389 STUN Binding codec, encrypted Disco `Ping`/`Pong`/`CallMeMaybe` box, IPv4/IPv6 `UdpProbeSockets`, and `PathSelector` (`DERP` <-> `Direct`).
- `src/netstack/{mod,wire,wheel,ring,bbr,tcp,udp,tests}.rs` — Safe-Rust destination-sharded `stack_go`-style TCP+BBR engine and header-only IPv4/IPv6 UDP codec:
  - Unified `conn_id: u64` + `by_tuple: HashMap<TcpTuple, u64>` inside `TcpShard` supporting both active `Dial` (`SynSent`) and passive `Accept` (`SynReceived -> Established -> InboundTcpConn`).
  - Zero-shard active UDP (`UdpTable`) + fallback `InboundUdpPacket` channel + `ShardedNetstack::send_udp_packet`.
- `src/wg.rs` — Per-peer `gotatun::noise::Tunn`, longest-prefix `AllowedIPs` lookup (`peer_for_dst`), and strict anti-spoof inner source IP validation (`decapsulate_incoming`).
- `src/engine.rs` & `src/engine_tests.rs` — `TailscaleEngine`, `TailscaleHandle`, `EngineOptions`, `TailscaleInboundHandler`:
  - IPv4 + IPv6 UDP pump, STUN response tracking (`observed_endpoints`), live endpoint `watch` publishing + `CallMeMaybe` emission, and periodic Disco probing.
  - `exit_node` matching (`peer_matches_exit_node`), `filter_peer_allowed_ips` default-route isolation, fail-closed `pick_src_ip_for_target`, and `inbound_dst_permitted` L3 admission gate.

### `crates/honk-config`
- `src/tailscale.rs`, `src/parser/tailscale.rs`, `src/parser/mod.rs`, `src/parser/cursor.rs` — Top-level `tailscale { <name> { ... } }` (`control_url`, `auth_key`, `hostname`, `ephemeral`, `accept_routes`, `exit_node`, `advertise_exit_node`, `advertise_routes`, `detour`) + `derive_id` + collision/route validation.
- `src/config.rs`, `src/types.rs`, `src/parser/dns.rs` — Synthesized `NodeProtocol::Tailscale` built-in outbound nodes (`Config::ensure_builtin_nodes`, `Config::builtin_tailscale_node`) and `tailscale://<instance>` DNS upstream validation.

### `crates/honk-outbound`
- `src/proxy/tailscale.rs`, `src/proxy/registry.rs`, `src/proxy/mod.rs` — `TailscaleOutboundBackend` trait, `TailscaleHandler` (`TcpOutbound`, `PacketOutbound`, `ProbeableOutbound`), optional `tailscale` feature (enabled by default).

### `crates/honk-core`
- `src/state.rs` & `src/state/tests.rs` — `SCHEMA_VERSION` bumped `3 -> 4`, strict `tailscale_state` table with `length(record) <= 65536`.
- `src/tailscale/{mod,tests}.rs` — `TailscaleManager`, `CoreTailscaleTransport` (direct `bypass_mark()` or `detour` TCP chaining via `SharedOutbounds` + direct-UDP suppression), `CoreInboundForwarder` (TCP through the routing rules + `relay_tcp`, direct-only UDP through a bounded 512-entry LRU NAT with 60 s idle timeout, host-local targets refused), `AuthURL` warn logging, and `snapshots()` status structs.
- `src/download_route.rs` — `Tunnel::dial_with_guard` preserving `EphemeralRuntimeGuard` over dialed `DetourStream` lifetimes.
- `src/dns/{forwarder,upstream_pool,upstream_pool/query,upstream_pool/routing}.rs` — In-memory `tailscale://<name>` MagicDNS (`A`/`AAAA`/`PTR`/search domain/`NXDOMAIN`/`NODATA`) feeding `DomainRouting` projection; unready returns `Err` so `DnsCache` (`pipeline/cache.rs`) does not negative-cache `SERVFAIL`.
- `src/control/{mod,bootstrap,reload/dns,reload/policy}.rs` & `src/lib.rs` — Startup/shutdown lifecycle, `restart_required_fields` covering `tailscales` diffs while preserving active engines across routing/DNS reloads.
- `src/native_api.rs` & `src/native_api/handlers.rs` — `GET /api/v1/x-honk/tailscale` reporting live instance readiness, `auth_url`, `exit_node`, `exit_node_active`, `advertise_*`, `self_ips`, `observed_endpoints`, and peer paths (gated cleanly when `tailscale` feature is disabled).

### Docs & Changelog
- User references & design: [tailscale.md](../reference/tailscale.md), [dns.md](../reference/dns.md), [tailscale design](./tailscale.md), [overview.md](./overview.md), [outbound.md](./outbound.md), [api.md](../reference/api.md#tailscale-status-x-honk), [configuration.md](../configuration.md), [dialect.md](../reference/dialect.md), and [doc/README.md](../../README.md) (English-only documentation).
- Agent rules & changelog: `.agents/rules/configuration.md`, `.agents/rules/outbound.md`, `.agents/rules/test-locations.md`, `.agents/rules/release.md`, `AGENTS.md`, `changes/feat-tailscale.md`.

## 4. Critical Review Checklist for Claude

Please inspect these high-risk invariants and potential edge cases carefully:

1. **Exit Node Default-Route Anti-Hijack (`crates/honk-tailscale/src/engine.rs`):**
   - Check `filter_peer_allowed_ips` and `peer_matches_exit_node`: can any peer NOT matching `exit_node` install `0.0.0.0/0` or `::/0`? Can a short-hostname `exit_node` selector mismatch or collide if multiple peers share a short prefix?
   - Check `pick_src_ip_for_target`: if `exit_node` only advertises IPv4 `0.0.0.0/0` (no `::/0`), or if the local node only has an IPv4 tailnet IP while dialing an IPv6 target, verify fail-closed errors and `exit_node_active` reporting.
2. **Inbound Subnet/Exit Forwarding & Self-Loop Guard (`engine.rs`, `tailscale/mod.rs`):**
   - Trace `inbound_dst_permitted` -> `ShardedNetstack::deliver_inbound` -> `CoreInboundForwarder::is_permitted`: verify replies to local *outbound* dials (`dst in self_addresses`) work without requiring `inbound_handler`, while packets destined *outside* `self_addresses` are dropped fail-closed unless `advertise_exit_node` or matching `advertise_routes` is enabled.
   - Verify what happens when a peer connects to `self_addresses` while `inbound_handler.is_some()` — `CoreInboundForwarder::is_permitted` checks only `advertise_exit_node || advertise_routes` (intentionally not dialing back into loopback/host tailnet IP unless explicitly covered by `advertise_routes`!). Check whether peer-to-self connections are handled intentionally.
   - Check `CoreInboundForwarder::udp_nat` eviction/idle loop and TCP copy cleanup under slow/half-closed peers or socket exhaustion.
3. **Userspace TCP State Machine (`crates/honk-tailscale/src/netstack/tcp.rs`):**
   - Trace `TcpState::SynReceived -> Established`: verify `RecvRing::new(tcp.seq, MAX_RECV_BUF)`, duplicate `SYN` handling, piggybacked data on completing `ACK`, `try_send` backpressure/RST on full `accept_tx`, and `by_tuple` cleanup on `Closed` / `RST` / `TimeWait` / `OrphanGrace`.
   - Check lock ordering (`conns`, `by_tuple`, `shard.cmds`, `shard.pending_conns`, `conn.shared.io`) and timer leaks.
4. **Control Plane Streaming & Endpoint Updates (`crates/honk-tailscale/src/control/mod.rs`, `engine.rs`):**
   - Verify H2 concurrent streams (`stream_map` long-poll + spawned `stream: false` POST `/machine/map` endpoint updates) and cancellation/shutdown cleanup when `ControlSession::run` disconnects or reconnects.
   - Check `Disco` `CallMeMaybe` / `Ping` / `Pong` key lookup and `observed_endpoints` growth caps (`MAX_OBSERVED_ENDPOINTS`).
5. **Detour Chaining (`crates/honk-core/src/tailscale/mod.rs`, `download_route.rs`):**
   - Verify `CoreTailscaleTransport::connect_tcp` across `Route::Direct` / `Route::Block` / `Route::Proxy` (`DetourStream` holding `EphemeralRuntimeGuard` and using `parking_lot::Mutex` for `Sync`), and `bind_udp` returning `Unsupported` for non-direct `detour` so UDP never bypasses the proxy chain.
   - Check startup ordering in `crates/honk-core/src/lib.rs`: `ControlPlane` is built before `TailscaleManager::start_all_with_outbounds`, and verify what happens if `detour` points to a subscription-backed group that is still empty at early startup (control session retry/backoff vs fail-closed).
6. **MagicDNS & Reload Policy (`dns/upstream_pool/query.rs`, `control/reload/policy.rs`):**
   - Verify `query_tailscale` returns `Err` when unready so `DnsCache` never negative-caches `SERVFAIL`, and `DomainRouting` projections stay isolated cleanly.
   - Verify `restart_required_fields` covers all new `TailscaleConfig` fields (`exit_node`, `advertise_exit_node`, `advertise_routes`).
7. **Feature Matrix Safety:**
   - Check `--no-default-features`, `--features native-api` without `tailscale`, `--features ebpf`, `--features rprx` on/off, Android target gating (`non-unix` / `android` `default_hostname`, `SO_MARK` permissions).

### Review findings resolved

The review of this checklist found and fixed (each with a test that fails without the fix):

- `3f203f55` netstack: RFC 5961 RST/challenge-ACK, SYN and RTO backoff with give-up, FIN retransmit, half-open and accept-queue caps, full-tuple UDP demux, out-of-order caps, IPv4 fragment drop, ephemeral-port collisions.
- `4b97723c` inbound: control `PacketFilter`/`PacketFilters` enforcement (default deny), routed inbound TCP via `relay_tcp`, direct-only UDP with LRU NAT, host-local targets refused; `exit_node` requires a unique, online peer advertising `/0`; `exit_node` + `advertise_exit_node` rejected.
- `7942fe77` wire formats: TS2021 controlbase framing and `X-Tailscale-Handshake`, DERP ClientInfo and Disco NaCl box/binary messages matching upstream Tailscale; Disco from unknown senders dropped before decryption.
- `ee09ba0d` reliability: DERP reader task (cancel-safe reads) and handshake timeout, non-blocking DERP shutdown, control connect timeout, 120 s map idle watchdog, backoff reset, AuthURL poll pacing, superseded endpoint updates with `OmitPeers`, `PeersChangedPatch`/`OnlineChange`, expiring STUN endpoints, marked DNS.
- `99d284ce` built-in tailscale nodes are admitted by the runtime registry (previously rejected for port 0).
- `4d83af7a` detour/inbound tailnet loop guard; `c090ea7b` private and auth keys redacted from `Debug`.

### Known Unimplemented & Deferred Items

- Deliberately omitted by architecture: host `tailscale0` TUN adapter, OS route table mutation, and `/etc/resolv.conf` takeover.
- Not yet implemented (documented in [tailscale.md](../reference/tailscale.md#not-yet-implemented) and [tailscale design](./tailscale.md#unimplemented-and-deferred-items)):
  - Peer capability ACLs (`cap:` selectors match nothing; the TS2021 `PacketFilter` itself is enforced).
  - Peer-to-host local listeners, Tailscale SSH, Taildrop, Serve, and Funnel.
  - Runtime writable Native API actions (hot-switching `exit_node`, runtime logout/re-auth); `tailscale { ... }` stays `restart-required`.
  - `advertise_tags` config key, automatic key-expiry rotation loop (`rotate_node_key` helper exists), and `honk-tool` CLI `tailscale` subcommands.
  - Automated E2E tests against live `controlplane.tailscale.com` or live Headscale servers.

## 5. Verification Ledger (GitHub Actions CI)

Per [AGENTS.md](../../../AGENTS.md) (`Current validation guidance`), heavy builds and test suites run on GitHub Actions rather than locally on constrained hardware:

- **Previous commit `eba4c593` (`ci.yml` Run `46369280071`):**
  - Passed: `changes`, `docs` (`lychee`), `fmt + clippy`, `dae-config parser`, `eBPF feature compile guard`, `DNS smoke`, `cargo nextest (workspace)`, `cargo nextest (aarch64)`, `Independent feature sets`, `x86_64 musl release path`, `eBPF object + real VM kernel tests`.
  - Android workflow (`android.yml` Run `46369284597` on `eba4c593`): triggered and running (`build same-revision eBPF object` passed; remaining Android/VM jobs queued/running at handoff).
- **Commit `2792a66c` (`ci.yml` Run `46371991789` & `android.yml` Run `46371996335`):**
  - Passed in `46371991789`: `changes`, `docs`, `dae-config parser (conformance + fuzz replay)`, `x86_64 musl release path`, `cargo nextest (aarch64)`, `cargo nextest (workspace)`, `eBPF feature compile guard`, `DNS smoke (release honk-core)`, `Independent feature sets`. (`eBPF real VM tests (recent kernel)` and `eBPF object + real VM kernel tests` were still in progress at inspection time.)
  - Failed in `46371991789`: `fmt + clippy` (ID `141690802187`) due to two clippy warnings in `crates/honk-core/src/tailscale/mod.rs` (`clippy::type_complexity` on `CoreInboundForwarder::udp_nat` and `clippy::while_let_loop` in its UDP reader task); `cargo fmt --all -- --check` passed.
  - Passed in `46371996335` at inspection time: `build same-revision eBPF object`, `test Android runtime portability`, `test kernel android61-map in VM` (remaining Android arm64 / VM jobs still running).
- **Commit `6878d869` (`ci.yml` Run `46373752142` & `android.yml` Run `46373756968`):**
  - `ci.yml` Run `46373752142` **ALL PASSED** (`ci-ok`: `success`): `changes`, `docs` (`lychee`), `fmt + clippy`, `dae-config parser (conformance + fuzz replay)`, `x86_64 musl release path`, `cargo nextest (aarch64)`, `cargo nextest (workspace)`, `eBPF feature compile guard`, `DNS smoke (release honk-core)`, `Independent feature sets`, `eBPF real VM tests (recent kernel)`, and `eBPF object + real VM kernel tests` (`mechanical PR review` skipped before PR open).
  - `android.yml` Run `46373756968` **ALL PASSED** (6/6 jobs): `build same-revision eBPF object`, `test Android runtime portability`, `test kernel android61-map in VM`, `build honk-core for Android arm64`, `test kernel android66-full in VM`, and `test kernel floor in VM`.
- **Documentation cleanup & English-only docs (`793b20a7`, `ci.yml` Run `46377660291` & `android.yml` Run `46377665148`):**
  - `ci.yml` Run `46377660291`: **11/12 active check jobs passed** (`changes`, `docs` (`lychee`), `fmt + clippy`, `dae-config parser`, `cargo nextest (workspace)`, `eBPF feature compile guard`, `DNS smoke`, `Independent feature sets`, `x86_64 musl release path`, `eBPF real VM tests (recent kernel)`, `eBPF object + real VM kernel tests`); `cargo nextest (aarch64)` hit 1 failure (`4100/4101 passed`, pre-existing timing-sensitive `honk-core control::tcp_sniff::tests::test_prune_expired_shrinks_oversized_capacity_with_hysteresis`, which passed on `6878d869`).
  - `android.yml` Run `46377665148`: `build same-revision eBPF object`, `test Android runtime portability`, `build honk-core for Android arm64`, `test kernel android61-map in VM`, and `test kernel floor in VM` passed (`test kernel android66-full in VM` still running at inspection time).
- **Review fixes (`3f203f55..52878476`, `ci.yml` Run `46383731321` & `android.yml` Run `46383735713`):**
  - `ci.yml` Run `46383731321` **ALL PASSED** (`ci-ok`: `success`): `changes`, `docs` (`lychee`), `fmt + clippy`, `dae-config parser (conformance + fuzz replay)`, `x86_64 musl release path`, `cargo nextest (aarch64)`, `cargo nextest (workspace)`, `eBPF feature compile guard`, `DNS smoke (release honk-core)`, `Independent feature sets`, `eBPF real VM tests (recent kernel)`, and `eBPF object + real VM kernel tests` (`mechanical PR review` skipped before PR open).
  - `android.yml` Run `46383735713` **ALL PASSED** (6/6 jobs).
  - Not verified: live interop against `controlplane.tailscale.com` or Headscale.
- **Earlier documentation update (`cb9cdfdf`):**
  - Recorded intentional non-goals and currently unimplemented/deferred items in `doc/en/reference/tailscale.md`, `doc/en/design/tailscale.md`, and this dossier.
