# Changelog

This changelog follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Entries live in [changes/](changes/) until release.

## [0.1.0-beta.19] - 2026-12-15

### Performance Highlights

Verified head-to-head benchmark gains of `honk` (`release-perf` fat LTO) against `sing-box` and `shoes` on the release tip (`f4cc432f`):

- **AWS Full-Protocol Stress Suite (Kernel `7.0.0-1018-aws`, 100% win across all 14 `honk` vs. `sing-box` eBPF/TUN pairwise comparisons)**:
  - **Direct**: **131.099 Gbps** 8-stream TCP (+63.1% vs. `sing-box` eBPF `80.379`, +67.2% vs. TUN Go `78.431`), **192,014.1 RPS** HTTP Keep-Alive (`P99` **2.75 ms**), **25,449.0 RPS** HTTP CPS (3.27x `sing-box` eBPF `7,785.3`), **95,139.4 QPS** Direct DNS (2.52x `37,800.6`), and **52.2 MiB** Peak HWM (-53.8% vs. `113.02 MiB`).
  - **SS-2022**: **31.185 Gbps** 8-stream upload (+54.5% vs. `sing-box` eBPF `20.191`), **85,249.8 RPS** HTTP KA, **13,608.1 RPS** HTTP CPS (+53.1% vs. `8,885.7`), and **60.34 MiB** Peak HWM (-33.5% vs. `90.74 MiB`).
  - **SS-AEAD**: **30.442 Gbps** upload (+67.2% vs. `sing-box` eBPF `18.206`, +17.6% vs. `shoes` `25.896`), **23.321 Gbps** download (+12.4% vs. `shoes` `20.744`), **8,364.2 RPS** HTTP CPS (+54.6% vs. `shoes` `5,409.5`), and **55.13 MiB** Peak HWM (-36.9%).
  - **VLESS+TLS**: **29.835 Gbps** upload (+59.5% vs. `sing-box` eBPF `18.702`, +29.0% vs. `shoes` `23.126`), **89,269.6 RPS** HTTP KA (`P99` **3.32 ms**, +13.1% vs. `sing-box`, +4.2% vs. `shoes`), **3,758.8 RPS** HTTP CPS (+77.9% vs. `sing-box` `2,113.4`), and **56.88 MiB** Peak HWM (-48.6% vs. `110.70 MiB`).
  - **VLESS+Vision**: **25.217 Gbps** upload / **23.768 Gbps** download (+38.7% vs. `sing-box` eBPF, +17.5% / +6.3% vs. `shoes`), **84,844.1 RPS** HTTP KA (+8.0% vs. `sing-box`, +2.3% vs. `shoes`), and **67.81 MiB** Peak HWM (-40.4% vs. `113.71 MiB`).
  - **Snell v6**: **22.289 Gbps** upload / **15.837 Gbps** download (+42.2% vs. `sing-box` eBPF, +18.4% DL vs. `shoes`), **6,113.1 RPS** HTTP CPS (+33.1% vs. `sing-box`, +161.8% vs. `shoes` `2,335.2`).
  - **Hysteria2**: **6.165 Gbps** upload / **6.400 Gbps** download (+69.8% vs. `sing-box` eBPF `3.631`, +14.2% DL vs. `shoes` `5.606`), **78,434.1 RPS** HTTP KA (+14.7% vs. `sing-box`), and **16,365.9 RPS** HTTP CPS (+20.1% vs. `sing-box`, +4.9% vs. `shoes`).
- **Loopback E2E Throughput & Binary Footprint (Linux & Windows)**:
  - **Linux (`AMD EPYC 7763`)**: **21/21** functional interop checks pass, **30/30** clean sweep vs. `sing-box` across all 10 protocols (1-Stream, 4-Stream, and `P50` latency), and **8/8** 4-Stream sweep vs. `shoes` (+9.4% to +41.6%, including `ss-aes256` **1787.9 MB/s** / +41.6%, `vless-plain` **2955.0 MB/s** / +13.5%, `ss-2022` **1822.9 MB/s** / +22.3%, `ss-chacha20` **1263.0 MB/s** / +20.2%, `vless-tls-vision` **1817.2 MB/s** / +22.6%, `trojan-tls` **1749.2 MB/s** / +22.5%, `snell-v6` **1087.1 MB/s** / +17.9%, `hysteria2` **338.0 MB/s** / +9.4%).
  - **Windows Client (`AMD EPYC 9V45`, `honk.exe` 15.53 MiB vs. `sing-box.exe` 81.65 MiB)**: **11/11** functional pass, sub-millisecond end-to-end `P50` across `ss-chacha20` (**0.94 ms**), `vless-plain` (**0.94 ms**), `hysteria2` (**0.97 ms**), and `ss-2022` (**0.98 ms**), **1867.9 / 2217.6 MB/s** on `ss-2022` (+165.7% / +32.2%), **3985.8 MB/s** 4-Stream on `vless-plain` (+6.8%), and **1020.9 / 1393.9 MB/s** on `vless-tls-vision` (+45.2% / +16.5%).

### Added

- Add the `[profile.release-perf]` fat-LTO / single-codegen-unit build profile and publish static musl `honk-server` Debian packages (`honk-server-linux-x86_64.deb`, `honk-server-linux-aarch64.deb`) with `honk-server.service`.

- `experimental.clash_api.mode_list` declares custom Clash modes after `Rule`, `Global` and `Direct`; the Clash API lists them in `mode-list`, switches to them with `PATCH /configs`, and the mode cache restores them while they are still declared.
- `clash_mode(...)` and `!clash_mode(...)` match the active Clash mode in `routing` rules, in both the eBPF datapath and userspace, and in `dns.routing.request` rules, as in sing-box.
- Add `honk-core android-check` to load anonymous programs and inspect rooted Android kernel prerequisites without attaching or changing network configuration. Passing these checks does not establish Android datapath support.
- Fall back from `TCX` to owned `clsact` direct-action `cls_bpf` filters on kernels without `TCX`, preserving foreign filters and `clsact` qdiscs.
- Admit Android Linux 6.1+ kernels alongside `6.6+` via the `clsact` TC datapath and extend the Linux 6.1 VM test gate (`android61-full`) to cover real eBPF hooks, routing extensions, and netns forwarding.
- The NDK-built arm64 honk-core admits rooted Android kernels from Linux 6.1, subject to the required runtime capabilities. Ordinary Linux retains its 6.12 floor.
- Android real-eBPF startup now checks the running-kernel BTF, embedded object relocation, root-cgroup multi-program coexistence, TCX availability, and marked socket ownership before changing network state; it refuses exclusive foreign cgroup hooks instead of detaching them.
- Android runtime and instance-lock paths are opened relative to retained directory descriptors, reject symlink components and foreign ownership, and keep the private runtime directory at mode 0700.
- Clash API `/proxies` node objects report `alive`, the TCP health state of the address families that have a probe or traffic result, so dashboards can tell a dead node from one showing its last successful delay. (#545)
- `GET /api/v1/x-honk/datapath/diagnostics?detail=summary|deep` reports datapath flags, kernel counters, per-CPU map occupancy with janitor-watermark pressure and, in `deep` mode, the loaded programs and maps.
- `GET /api/v1/datapath?detail=full` reports `conn_state` occupancy and lists the cgroup, `dae0peer_ingress` and `tproxy_sk_lookup` attachments.
- `GET` and `PUT /api/v1/x-honk/runtime/mode` inspect and switch `clash_mode` using `native-api` alone without requiring `clash-api`.
- Kernel eBPF datapath verification for `dae0peer_ingress` and `tproxy_sk_lookup` inside the isolated `daens` namespace, plus automatic `kprobe`/`kretprobe` fallback for UDP receive tracing when `fentry`/`fexit` trampolines are unsupported (`ENOTSUPP`).
- Expanded `/api/v1/x-honk/datapath/diagnostics` with structured `tc`, `policy`, `udp_trace`, `janitor`, and `backend_selections` views, per-map semantic metadata/thresholds and bounded small-map counts, and live TCP/UDP/sk_lookup/fragment activity telemetry counters.
- Snell connection reuse (`snell_reuse`, Clash `reuse: true`) for v4 and later.
- Snell simple-obfs (`snell_obfs` http/tls, Clash `obfs-opts`) for v3–v5. Surge's official `snell-server` only accepts `http`.
- Snell v3–v6 outbound with UDP over TCP, configurable with `snell_psk`/`snell_version`/`snell_mode` and importable from Clash subscriptions. Connection reuse and obfs are not supported yet.
- Pure-Rust, zero-TUN Tailscale/Headscale client integration (`tailscale { ... }` config block with `exit_node`, `advertise_exit_node`, `advertise_routes`, `advertise_tags`, `detour`, and `accept_routes`, `tailscale://<name>` MagicDNS upstream, `ts2021` Noise over HTTP/2 control client with dynamic endpoint updates and automatic/on-demand NodeKey rotation, DERP/STUN/Disco path discovery, `gotatun` WireGuard + safe-Rust sharded userspace netstack, inbound subnet-router/exit-node forwarding that enforces tailnet ACLs and follows honk's routing rules, `honk.db` schema v4 identity persistence, fail-closed `TailscaleHandler`/`TailscaleManager`, Native API `GET /api/v1/x-honk/tailscale`, `PUT .../exit-node`, and `POST .../reauth` endpoints, plus `honk-tool tailscale` CLI commands).
- VMess nodes can opt into UDP-over-TCP v2 with a compatible peer. Single nodes and configured chains can share one association across destinations. Existing TCP-only nodes keep their IDs. (#565)
- VMess TCP streams and UoT associations can use up to 65,536 AES-GCM record nonces per direction. The next record that needs a nonce returns `BrokenPipe` to prevent reuse. Open a new session to continue. (#565)
- WebSocket upgrades now bracket IPv6 literals in the URI and Host header and accept relative paths. TLS uses the unbracketed IPv6 address from the WebSocket Host or endpoint for certificate verification. (#565)
- VPN server bypass for a VPN app on the same host: once its tunnel is ready, new flows to `vpn_server_ip`/`vpn_server_port` go direct (`vpn_server_l4proto`, `vpn_interface_address`).
- Enforce `connect_timeout` on SOCKS5 handshakes and UDP associate exchanges.
- Cache precomputed `AesBlock` header ciphers across Shadowsocks 2022 UDP packets per session.
- Fill VLESS Vision padding frames with cryptographically random bytes and select Chrome 133+ ALPS `0x44cd` when configured via `utls_imitate`.
- Support VMess `chacha20-poly1305`, `none`, and `zero` ciphers as well as native `CMD_UDP` and `CMD_MUX` (`packet_encoding`).
- Add Snell v3 ciphers (`aes-256-gcm`, `chacha20-ietf-poly1305`), per-user `userkey` authentication headers, and HTTP `obfs_uri`.
- Support randomized Hysteria2 hop intervals (`hop_interval_max` / `min-max`) and server `Hysteria-CC-RX` congestion negotiation.
- Expose TUIC `udp_relay_mode` (`quic` UDP-over-stream), QUIC 0-RTT early data, configurable `heartbeat_interval`, and AnyTLS `padding_scheme` and `disable_reuse`.
- Verify REALITY ML-DSA-65 extension signatures (`pqv` / `reality_mldsa65_verify`) and enforce TLS 1.3 `reality_cipher_suites` post-handshake.
- Support WebSocket 0-RTT early data (`ws_max_early_data`, `ws_early_data_header`, `?ed=`) and `httpupgrade` stream transport.
- Extend XHTTP with HTTP/1.1 (`http/1.1` ALPN) and HTTP/3 (`h3` ALPN over QUIC), runtime `xmux` session/request/keepalive bounds, IPv6 and independent `none`/`tls`/`reality` `downloadSettings`, and `xPaddingObfsMode`.
- Add protocol-agnostic `h2mux`/`smux`/`yamux` `multiplex` support across Shadowsocks, Trojan, and VMess, Shadowsocks TLS/stream transports/`udp_over_tcp`, Trojan inner Shadowsocks AEAD (`ss-opts`), and SOCKS5 UoT v2 (`udp_over_tcp`).
- HTTP/HTTPS CONNECT (`http://`, `https://`), pooled NaiveProxy H2 CONNECT with Variant 1 padding (`naive://`, `naive+https://`), and ShadowTLS v3 (`shadowtls` standalone/chainable plus Shadowsocks `plugin: shadow-tls`) outbounds and subscription imports.
- `sudoku_mask` outermost TCP byte masking, Snell v5/v6 QUIC proxy (`quic_proxy`), generic `transport: "quic"` TCP stream transport, and configurable TLS/QUIC `key_exchange_groups` (including PQ hybrid groups).
- Standalone `wireguard` (`wg`) outbound powered by the pure-Rust WireGuard handshake and sharded userspace netstack.

### Changed

- On TCX kernels, the `dae0` and `dae0peer` ingress hooks also start as pass-through placeholder links during verification and swap in their programs in place.
- Startup creates `ROUTE_TRACE_MAP` with the other preallocated LRU maps before the eBPF object loads.
- The packet parser publishes its parsed headers from one shared BPF subprogram, so the verifier checks that copy once per program.
- eBPF startup is faster: the datapath programs no longer contain byte-at-a-time zeroing loops the kernel verifier had to walk, and the preallocated per-CPU `NEW_FLOW_RATE` and `FLOW_EXPIRY_HINT` maps are created in parallel with kernel BTF loading instead of on the loader's critical path. Map types, sizes and new-flow limits are unchanged. Startup interface links are created concurrently, the last one no longer holds up the rest of startup, and `dae0peer` is created inside `daens` instead of being moved there.
- Geosite matching stores each selector's domains in one packed index, keys routing predicates by selector, and expands or decodes a selector once per build for traffic and DNS routing, which cuts honk-core memory with large geosite categories. Different selectors with identical contents no longer share one routing domain fact.
- On Android, a missing `/sys/kernel/btf/vmlinux` now names the requirement: the kernel must be built with working BTF, because the 6.1 verifier types the TC programs' global subprogram arguments through it.
- Control-plane preparation runs on its own thread while the eBPF datapath loads, instead of waiting for the load to yield.
- The early preallocated LRU maps are created in parallel, and startup no longer installs the retirement grace map, which waited out an RCU grace period before attaching.
- Startup sizes the descriptor table for 1024 descriptors before it starts threads, so the eBPF load no longer waits out an RCU grace period each time the table grows.
- On TCX kernels, startup creates each interface link with a pass-through placeholder while the programs verify, then swaps in the verified program in place, so attach grace periods no longer follow verification.
- VLESS Vision over TLS reads up to 128 KiB per socket read instead of two reads per TLS record.
- The SS-2022 server reads up to four chunks from the target with one vectored read on Unix.
- Trojan and VLESS over TLS 1.3 cache the server's session tickets, so later handshakes to the same server resume instead of running in full.
- On non-Linux hosts the plain TCP relay uses 256 KiB buffers and allocates them only once a connection carries data.
- The honk_inbound::tls_trace log target, at debug, records each VLESS and Trojan server TLS handshake timeline.
- A Snell inbound client that half-closes its upload no longer ends the relay with a "zero chunk" warning; the download direction stays open.
- The VLESS Vision server relay keeps reading while a write is pending after the padding phase, with 256 KiB buffers as the Trojan relay uses.
- The VLESS Vision client returns every TLS record already buffered above the socket in one read after the padding phase, instead of one record per read.
- Validate inline `ech_config` and file-backed `ech_config_path` Base64 and RFC 9849 `ECHConfigList` wire syntax fail-closed (up to 65,537 decoded bytes) at node admission, file load, registry preflight, and QUIC client initialization; plaintext nodes outside QUIC, AnyTLS, and REALITY reject active ECH fields, QUIC and AnyTLS nodes with `tls: false` share TLS preflight and native offline-dependency validation with ordinary non-REALITY TCP TLS, and offline validation authorizes active `ech_config_path` entries only when actually used (excluding REALITY and inline-overridden paths). (#568)
- Preserve literal `+` in share-link ECH query parameters (`ech_config`, `echconfig`, `ech`), trim stored static values, accept static Base64 `ECHConfigList` values in `ech=<base64>`, and enforce `ech_config` > `echconfig` > `ech` precedence while rejecting empty values and conflicts with `ech=0`/`false`. Breaking: unrecognized share-link `ech=...` values (such as `ech=https://...` or `ech=name+https://...`) are now rejected fail-closed instead of being silently treated as disabled. (#568)
- Import Clash `ech-opts` (`enable`, `config`, `query-server-name`) and sing-box `tls.ech` (`enabled`, single `ECH CONFIGS` PEM `config`) in subscriptions, skipping malformed or unsupported ECH entries individually without rejecting healthy siblings. (#568)
- Ignore and negatively cache (5 minutes) malformed DNS HTTPS RR `ech` payloads during discovery, align QUIC ECH discovery with `uses_ech_discovery()` and `tls_server_name()`, and keep Chrome (`utls`) ECH GREASE enabled when a valid `ECHConfigList` offers no supported parameters. (#568)
- Build static musl binaries natively in Alpine 3.24 (`ci/build-musl.sh`), replacing the Zig wrappers and enabling native `aarch64` release builds and startup checks. (#547)
- Shrink expanded TCP copy-relay buffers to 8 KiB after 60–120 seconds idle with writes flushed, and drop them on EOF before draining. (#547)
- Share BoringSSL contexts across DoT/DoH DNS and HTTP probes, cap the ECH discovery cache at 256 entries, shrink oversized TCP sniff negative-cache storage on prune, and add the opt-in `jemalloc-stats` Cargo feature. (#547)
- On Android, the eBPF load reuses the kernel BTF read started at process launch instead of reading it again and fully parsing it, which removes tens of MiB from the startup peak on phones, and the early read no longer stays held for the life of the process.
- Tailscale control and DERP connections share one parsed copy of the Mozilla root certificates instead of building their own store of about 150 certificates on every dial and keeping it for the life of the connection.
- Inline `regex:` and wildcard `full:` routing rules are compiled only into their matcher's regex set instead of first one by one; an invalid pattern still fails the router build with the same message.
- Each UDP listener receives into one zeroed buffer of eight 64 KiB slots instead of eight separate buffers, so only the pages datagrams reach become resident; on Android the eight transparent listeners kept about 4 MiB of zero pages resident.
- A bulk write through a TLS outbound stages at most 64 KiB per call, so AnyTLS's 256 KiB batches no longer grow each connection's write stage to about 272 KiB for the life of the connection.
- A Shadowsocks stream allocates its 272 KiB receive buffer already zeroed instead of writing zeros through it, so a connection keeps resident only the pages its reads reach; on Android each such buffer had stayed fully resident for the life of the connection.
- The flow retirement worker grows its batch buffers on demand instead of reserving room for 1,024 retirements at startup, which kept about 400 KiB resident.
- On Android, startup no longer parses the full kernel BTF in the preflight or the eBPF load when the embedded object needs no CO-RE relocation, which removes tens of MiB of short-lived allocations on phones.
- The kernel UDP receive trace parses the kernel BTF only when the kernel declares its `__skb_recv_udp` target, so ThinLTO kernels that rename it skip the parse.
- Geoip decoding reads each country code before its CIDRs, so building the traffic and DNS routers no longer allocates a list of every CIDR in geoip.dat (about 34 MB per router with the full v2fly asset).
- Geo assets are read straight into their shared buffer instead of being copied out of a temporary one, halving the load's peak (about 25 MB less with the full v2fly geoip.dat).
- Geosite entries are no longer copied per entry while the routers are built: decoded entries borrow from geosite.dat, expansion shares them, and regexes are compiled only into each matcher's `RegexSet` instead of first one by one (174 regexes in a common profile churned about 36 MB). An invalid geosite regex is still skipped with a warning, and asset validation still rejects it.
- Cache domain-upstream bootstrap DNS addresses per DNS runtime generation with TTL clamping (30–300 s), stale fallback, same-family affinity, and invalidation on network changes or full DNS cache flush. (#550)
- Harden bootstrap DNS with UDP retransmits, policy-aware dual-stack completion windows, RCODE validation, and non-blocking system resolver fallback. (#550)
- Sized bulk TCP copy buffers to `144 KiB` (`147,456` bytes) to fit two maximum SS-2022 wire chunks (`2 × 65,569` bytes) plus carry headroom, deferred Shadowsocks batch-buffer allocations until active I/O, and added `TlsBatchStream` / `ObservedTcp` write coalescing to batch bulk TLS record writes into a single socket write.
- Added vectored scatter-writes (`write_vectored_spans`) to the `honk-inbound` Shadowsocks server, `coop::unconstrained` task scheduling hints on Hysteria2 relays, a shared `bind_tcp_listener` helper across TCP inbound listeners, and RAII 1 ms Windows timer resolution (`timeBeginPeriod(1)`) in `honk-wintun`.
- TCP relay wakes only the copy direction whose socket became ready, so an idle TLS side is no longer re-polled on every wake of the other side.
- Compiled `honk-inbound` at `opt-level = 2` (matching `honk-outbound`) and `quinn` / `quinn-udp` at `opt-level = 3` (matching `quinn-proto`) in release builds.
- Reused a `1 MiB` `BytesMut` slab once Hysteria2 server upstream-to-client reads ramp to `256 KiB` so bulk QUIC streams avoid per-chunk jemalloc arena allocations.
- Hysteria2 server connections relay streams via zero-copy `read_chunks` / `write_chunk` with a 12 MiB `send_window`, while keeping `8 MiB` stream / `20 MiB` connection receive windows and a `256 KiB` Cubic initial window.
- Hysteria2 outbound configures a `20 ms` `initial_rtt` and a `256 KiB` initial congestion window, while keeping `client_config`'s default DPLPMTUD start unless `quic.mtu` is configured.
- Tuned Hysteria2 inbound memory footprint (`SLAB_U2C_BUF` `1 MiB -> 512 KiB`, QUIC conn/stream receive windows `20/8 MiB -> 12/6 MiB`, UDP receive/datagram buffers `8/2 MiB -> 4/1 MiB`).
- Switched default unhinted Hysteria2 client congestion control from `Bbr3Config` to `CubicConfig` (`256 KiB` initial window) to remove BBRv3 pacing ceilings on high-speed uplinks while preserving loss-based congestion control.
- Optimize Hysteria2 UDP receive and send hot paths with zero-copy single-fragment datagram demux and defragmentation, single-lock receive state, and lazy fragmentation planning while keeping multi-fragment reassembly memory strictly bounded. (#571)
- Precompute Salamander BLAKE2b-256 password prefix blocks and XOR payloads in 32-byte word chunks while redacting the password from debug output. (#571)
- Enable Linux UDP GSO `sendmsg` (capped at 16 segments and 65,507 bytes per batch with automatic single-packet fallback) and `recvmmsg` batching on Hysteria2 Salamander and port-hopping sockets, and avoid port-hopping lock overhead when hopping is disabled. (#571)
- Snell v6 server connections read through a 256 KiB buffer and return consecutive records from one read, while datagram paths keep one record per read.
- The Hysteria2 server uses Cubic congestion control instead of BBRv3, keeping its 256 KiB initial window.
- Extended `honk-outbound`'s `record13` zero-BIO BoringSSL TLS 1.3 data plane to inbound TCP listeners (`VLESS+TLS`, `VLESS+Vision`, `Trojan`) via `honk_outbound::tls::accept_fast_tcp`, replacing `HandshakeBufferedStream` and `TlsCoalescedStream` while preserving TLS 1.2 fallback.
- Added `CoalescedRead` multi-record coalescing for bulk BoringSSL inbound TLS reads (`VLESS+TLS`, `VLESS+Vision`, `Trojan`).
- Removed `tokio::io::split` mutex contention and `copy_one_way` overhead from steady-state `VLESS+Vision` server relay.
- Shadowsocks AEAD and SS-2022 uploads decrypt every chunk of a read in place and forward them in one write; the read buffer starts at one chunk and grows to 256 KiB only while reads fill it.
- A Shadowsocks client that closes mid-chunk now ends the relay with an error instead of a clean upstream half-close.
- Added `TlsCoalescedStream` for BoringSSL inbound TLS streams (`VLESS+TLS`, `VLESS+Vision`, `Trojan`) with lazy 128 KiB post-handshake read-ahead, same-call bulk TLS record write coalescing (`> 16 KiB` writes staged up to 128 KiB), and buffer release on EOF and shutdown while keeping small HTTP keep-alive flows unbuffered.
- Added `VISION_CMD_DIRECT` outer-TLS bypass and Linux `splice(2)` kernel handoff to `honk-inbound` `VLESS+Vision`, with fail-closed `try_into_direct_tcp` state checks on `Tls13RecordStream<TcpStream>` and `VISION_CMD_END` fallback for non-TLS/TLS 1.2 flows.
- Raised the per-source, per-CPU new-flow rate limit (`NEW_FLOW_LIMIT_PER_CPU_SECOND`) from `1024` to `8192` and allowed stateless UDP/53 queries whose tuple is already cached in `REDIRECT_TRACK` to refresh in place without consuming new-flow budget.
- Added an opt-in `[profile.release-perf]` (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`) and `build_profile` workflow dispatch inputs while keeping the shipping `[profile.release]` binary compact.
- Used `write_vectored` spans in `honk-inbound` Shadowsocks AEAD/2022 uploads, removed the legacy `ss-2022` dual-read path in `SsStream`, coalesced legacy Shadowsocks AEAD salt and address writes, and unconstrained Tokio coop budgeting on Hysteria2 QUIC stream relays.
- Bounded background TCP pool replenishment (`try_begin_bare_replenish` / `try_begin_ready_replenish`) before task spawn to prevent full-pool connect-and-drop storms and `dial_semaphore` contention on high-CPS TCP workloads.
- Requested 1 ms Windows multimedia timer resolution (`timeBeginPeriod(1)`) on `honk` startup and unified inbound TCP listeners on `bind_tcp_listener`.
- The standalone `honk` binary uses jemalloc on Unix instead of the system allocator; on musl builds this removes the allocator bottleneck in Hysteria2 and other per-packet server paths.
- The Shadowsocks legacy inbound seals uploaded AEAD chunks in place via vectored target reads on Unix, matching SS-2022.
- The Shadowsocks outbound coalesces consecutive large decrypted chunks per read so SS-2022 and legacy streams batch across 16 KiB+ payloads.
- Windows mixed and VLESS listeners and outbound/direct TCP sockets set a 512 KiB `SO_RCVBUF` before the handshake, so the negotiated receive window starts larger; `SO_SNDBUF` keeps Winsock dynamic send buffering.
- Replaced per-handshake TLS 1.3 secret heap allocations in `record13` with stack `SecretBuf` storage, switched `honk-inbound` protocol header reads to a `512 B` inline `HeadBuf`, moved inbound VLESS/Trojan bidirectional copy to a `4 KiB`-stack / `288 KiB`-lazy adaptive relay, coalesced `[0x00, 0x00]` VLESS response headers with initial upstream data, and passed borrowed leftover slices into `relay_vision`.
- Used stack-allocated `IoSliceMut` vectored reads on `honk-inbound` SS-2022 (`2` slots / `131 KiB` matching the `144 KiB` outbound relay buffer), capped ChaCha20-Poly1305 inbound batches at `8` slots (`128 KiB`) for L2 cache locality, and tuned Linux `splice(2)` pipes to `128 KiB` with a `1 MiB` cooperative Tokio yield boundary.

### Fixed

- Non-Linux builds of `honk-core` no longer compile `libsystemd` for daemon notifications. (#532)
- Android clsact datapaths remove `honk_*` filters a crashed honk left behind before attaching, and rebind or shutdown deletes a filter at honk's handle only while it is still a `honk_*` filter; deletion failures are logged.
- Clear per-packet conntrack arguments with fixed stores to avoid another older-kernel verifier loop. Android 6.6 datapath support remains under validation.
- The Android build defaults `data_dir` to `/data/adb/honk`, as documented.
- DNS replies echo the client's own question-name case, so case-randomizing (0x20) clients accept answers from upstreams that change it.
- Initialize flow-expiry events with fixed stores to avoid a byte-clearing loop in older Linux eBPF verifiers. Lower-kernel Android runtime support remains under validation.
- Android sock_ops uses zero cgroup link-create flags, matching the kernel's internal multi-attach behavior instead of failing with EINVAL.
- Android socket-ownership preflight uses a loopback UDP connect, so missing external routes do not prevent startup.
- Android configuration defaults NFQUEUE off; startup continues to disable explicit enablement without probing or installing NFQUEUE/nftables.
- NFQUEUE nftables transactions no longer wait indefinitely for batch-end acknowledgements that Linux 6.6 does not send.
- DNS responses that preserve a question but change its ASCII letter case are accepted.
- Android kernel release suffixes are accepted after either the minor or patch version.
- Android routing descriptor maps retain their BTF metadata so Linux 6.1 can publish them through the map-in-map routing root.
- Packet parse, tuple, and routing scratch are cleared with fixed volatile stores so older Android GKI verifiers do not expand byte-wise `memset` loops across packet branches.
- LAN ingress parsing, TCP, UDP socket probing, and UDP routing use sibling global eBPF frames so Linux 6.6 does not reject their combined stack depth.
- On Android, subscription, geodata and external UI downloads verify TLS against the bundled WebPKI root certificates instead of the platform verifier, which needs a JVM that a standalone binary does not have. CA certificates installed on the device are not trusted for these downloads.
- Raise `RLIMIT_MEMLOCK` toward `RLIM_INFINITY` (falling back to the hard limit on `EPERM`) before loading real eBPF programs or maps, preventing map-creation failures on rooted Android shells capped at 64 KiB.
- Initialize redirect snapshots with fixed stores to reduce Linux 6.6 verifier complexity on raw-IP WAN interfaces.
- Preserve Android netd hooks and identify honk-owned sockets independently of rewritten socket marks, with explicit rejection of unsupported Android routing configurations.
- Preserve Android host network sysctls during WAN-only startup and shutdown.
- Tailscale keeps its DERP connection when a server reports a departed peer with a trailing reason byte, instead of dropping the connection and every packet in flight on it.
- Tailscale no longer starts a WireGuard handshake with every peer in the netmap every 25 seconds; idle and offline peers stay quiet until traffic needs them.
- Tailscale checks mac1 and the per-source handshake rate on UDP WireGuard handshakes before any key exchange, and answers a flooding source with a cookie reply.
- The Tailscale netstack re-ACKs duplicate segments, retransmits after an RTO even when the peer had SACKed the whole flight, counts every RTO toward the abort limit, reopens the receive window after small reads, paces with sub-millisecond credit instead of one segment per millisecond, and fails dials immediately after shutdown.
- Tailscale drops peers whose node key has expired, caps control-server response bodies, and pings at most 64 endpoints from one CallMeMaybe message.
- Oversized Tailscale UDP datagrams are reported as a local size rejection rather than a transport failure, and a Tailscale identity that fails to load no longer leaves earlier instances running without an owner.
- Keep TCP connection insertion values in typed per-CPU scratch storage to avoid exceeding Linux 6.6's combined BPF call-stack limit.
- Initialize TCP publication snapshots with fixed stores to reduce Linux 6.6 verifier complexity on raw-IP WAN interfaces.
- Pooled TLS connections (Trojan, plain TLS transport and VLESS over TLS) are now checked for a server-side close before reuse, as plain TCP connections already were; a tunnel the server had closed could previously be handed to a new flow.
- Initialize UDP snapshots with fixed stores to avoid a libc-call spill that exceeds the Linux 6.6 BPF call-stack limit.
- VPN server bypass re-decides gated UDP flows when the VPN goes down even if the earlier ready-edge retirement failed, and rescans once more after each readiness change so packets routed across the flag update cannot keep a stale bypass.
- VPN server bypass scans connection state on a blocking thread, and its watcher is aborted when shutdown times out.
- `wan_interface: auto` resolves on Android and other policy-routed hosts whose main table has no IPv4 default route, by following the IPv4 policy rules to the active network's table, and re-plans when a Wi-Fi/cellular switch changes only a rule.
- On Android, honk binds its own outbound sockets to the resolved WAN interface, so Google VPN and other uid-range VPN rules no longer capture or blackhole honk's proxy, DNS and probe connections.
- Reuse fixed stores for absent WAN process names to reduce Linux 6.6 verifier complexity.
- Isolate WAN parsing, TCP and UDP verifier states in sibling global subprograms to address Android 6.6 verifier complexity without changing packet policy. Lower-kernel support still requires complete VM and device validation.
- Dead `DataUdp` and `DnsUdp` health states require two consecutive successful probes to recover instead of reviving on a single probe success, and clear stale failure backoff on the first recovery probe so the recovery cycle can confirm the second. (#551)
- Accept CRLF lines, whitespace around separators, and `stop=-1` in AnyTLS padding schemes while rejecting invalid or overflowing `stop` counts.
- Avoid premature EOF and preserve inline body bytes on HTTP `simple-obfs` responses whose headers arrive separately or on zero-capacity reads.
- Clash subscriptions coalesce equivalent Hysteria2 `ports`, `mport`, `port-hopping`, and `port_hopping` port-hopping aliases instead of dropping nodes that supply multiple aliases. (#544)
- Ready-pool liveness checks now detect idle peer-closed TLS tunnels (such as TLS 1.3 Trojan connections left in `CLOSE-WAIT` behind unread post-handshake records) before reuse, preventing immediate connection resets on checkout. (#585)
- Consume the server ready byte in Snell v3 UDP handshakes.
- Accept Go `ParseBool` truthy strings in Hysteria2 `Hysteria-UDP` headers.
- Use `https` and SNI authority for gRPC over REALITY with a `grpc-go` user-agent.
- Encode `HttpObfs` `Sec-WebSocket-Key` with standard Base64.
- Clash accepts `disable-mtu-discovery: true` on TUIC and Juicity nodes, fixing the Hysteria2-only import error. Both protocols honor the same QUIC path MTU discovery setting as Hysteria2 in sing-box subscriptions, client records, and share links. (#567)
- REALITY connections report client version 1.8.2, as sing-box and mihomo do, so servers that set `minClientVer` up to 1.8.2 accept them. (#591)

### Internal

- The bond failover test counts only frames toward the test server on each member, so unrelated member traffic no longer fails it.
- Run the complete Android-branch eBPF datapath VM suite on pinned Linux 6.6 as well as 6.12. The lower test-only floor does not change the shipped runtime requirement.
- Production and test builds use only the ring rustls provider; `aws-lc-rs` and `aws-lc-sys` are no longer built, including for the test-only reqwest HTTP client.
- Add a head-to-head `honk` server versus `shoes` 1v1 comparison mode (`upload`, `download`, `KeepAlive`, and `CPS`) to `stress-compare`.

## [0.1.0-beta.7] - 2026-11-24

### Added

- Define a TCP proxy chain of two to four supported nodes with `via: front -> mid -> land` in `node {}`. Later hops must support an existing stream and cannot use hostname-based TLS ECH discovery. Groups can select a chain, and the native API reports it as `chain` with its own health and Score. Its ID stays stable across display-name changes and changes when a hop's physical identity or order changes. (#510)
- Hysteria2 chain entries keep the opener and first payload in one scatter write when observation is enabled. Only submitted payload bytes count toward the final request's send milestone. (#510)
- A completed VMess exchange no longer counts as a relay failure when its physical WebSocket peer closes normally before the empty upload terminator. (#510)
- Queued native probes keep their admitted DNS and bootstrap configuration across reload, including separate XHTTP download peers. They skip physical peer lookups when the destination has no eligible address. (#510)
- A successful Clash delay test of an unregistered ordinary node updates its display history without changing health or Score. (#510)
- `honk-outbound` builds with `rprx` and `owned-tasks` enabled together without `flow-observation`. (#510)
- Groups accept `exit`: TCP dials the selected leaf, then each nested exit from the innermost group out, up to four physical hops. A failed path to a shared exit does not mark other paths to that exit down. Recovery uses an existing configured HTTP check through the affected path. A group exit does not forward UDP; an explicit `block` remains terminal. (#511)
- Chains and group exits can carry UDP when every hop supports tunneled TCP and the last hop supports Trojan or native VLESS UDP. Configured Trojan chains may share an association across a client’s destinations. Multi-hop group exits open one association per flow. Group exits, including one-node collapses, cancel a pending first datagram if its selected path is withdrawn before the transport accepts it. (#512)
- Routed UDP failures affect the identified carrier, framing operation or ordered prefix in the matching UDP domain and address family. Active recovery uses an explicitly configured `udp_check_dns` target on the original path. Removing that path ends its active checks. (#512)
- A reload that reassigns a group slot or changes its composed UDP capability can raise its minimum routing generation. Cached flows that need a new endpoint on that slot are dropped before dialing if their generation is missing or too old. (#512)
- `use_host` rule files support domain aliases: A/AAAA replies include the CNAME chain and target records, and bootstrap-hook lookups such as node server and download URL hosts follow matching aliases. (#485)

### Changed

- Automatic geodata updates run daily at 03:00 local time, plus the existing random delay of up to an hour, instead of every 24 hours. A schedule stored with `interval_hours` keeps its interval. (#484)
- `assets.geodata` takes `auto_update`, `cron` and `checksum`, written into the stored geodata settings at startup like the download URLs and route. (#484)
- The native API's geodata `auto_update` accepts a `cron` expression in place of `interval_hours` and reports it in `cron`. (#484)
- Cron schedules skip nonexistent local times and use the first occurrence of a repeated time. Startup and API changes reject a schedule with no future occurrence in the local time zone; a later time-zone change is reported without dropping pending failure retries. (#484)
- `docker-compose.yml` mounts the host's `/etc/localtime` read-only, so the container uses the host's time zone for log timestamps and the geodata schedule instead of UTC. (#484)
- Full builds embed doona 0.1.0-rc.7 with both editions. (#536)
- Health checks pause for every idle group policy after `idle_timeout` (default 1800 seconds) without traffic. Automatic groups resume probing their direct members on the next selection while keeping unselected Selector branches suspended; a Selector's current TCP and UDP picks, manually pinned automatic-group members (including custom `check_url`), and non-builtin `final` nodes keep being probed and wake immediately on change, and idle automatic groups still recover when all members fail TCP, data UDP, or a custom `check_url`. (#527)

### Fixed

- honk-core loads its eBPF programs on Linux 7.4 again; the 7.4 verifier rejected how packet headers were copied. (#488)
- Held-first-packet UDP is no longer disabled at startup when the `nfnetlink_queue` module is built but not loaded, as on Debian 13: honk binds the queue and the kernel loads the module. When the module cannot be loaded, the startup warning says so. (#520)
- A `routing` line holding only a vertical tab is ignored with a warning instead of crashing the parser. (#535)
- The native API accepts provider names outside `[A-Za-z0-9_.-]`, such as `机场`, and writes them quoted. (#518)
- After a userspace TCP relay reads EOF, its 30-second idle timeout covers the final flush and write-side shutdown. Delayed polling no longer extends an idle drain. On timeout, the returned byte totals count only bytes accepted by the destination. (#526)
- Kernel route trace keeps decoding rule hits on large policies: the per-policy and retained rule-text dictionary budgets grow from 64 KiB / 1 MiB to 128 KiB / 2 MiB; an oversized dictionary previously turned kernel route tracing off, with a warning at startup and reload. (#502)
- Routing traces from the native API (`POST /api/v1/routing/trace`) no longer fail with `413 request_too_large` on larger policies; the step limit now covers the whole loaded policy. (#504)
- WebSocket TLS nodes without an explicit `sni` offer the WebSocket `Host` name as SNI, so CDN-fronted nodes addressed by edge IP connect instead of failing certificate verification. (#514)

### Security

- Update `url` to 2.5.9 for RUSTSEC-2026-0592, a stack overflow in `Url::origin()` on nested `blob:` URLs. (#534)

### Internal

- SOCKS5, Shadowsocks, Trojan, VMess and VLESS outbounds can run their handshake over an already connected stream, in preparation for proxy chains. XHTTP, TLS that discovers its ECH configuration through DNS, and VLESS with Vision, encryption or TCP multiplexing are refused. Nothing changes for users yet. (#509)
- Build with Rust 1.100. (#533)
- Parser conformance cases follow the reordered reference examples. (#506)
- Parser conformance cases point at the start guide fences after the guide gained new examples. (#522)
- Tests that free an ephemeral port and rebind it, or open TCP and UDP on one port number, now use a loopback address of their own, which keeps them off the shared 127.0.0.1 port pool and narrows the AddrInUse race with parallel tests; a wildcard bind elsewhere can still take a freed port. (#498)
- The UDP endpoint closure tests check that the endpoint released its socket through a weak handle instead of rebinding the freed port. (#498)
- Janitor tests that count candidates per tick no longer trip the wall-clock scan budget on a loaded debug build, and password-mode API tests give the PBKDF2 derivation its own request timeout. (#486)

## [0.1.0-beta.6] - 2026-11-09

### Added

- DNS request rules accept `subtag(...)`, which resolves the server hosts of nodes from matching subscriptions through a chosen `-> direct` upstream (for example a provider's own DoH) instead of the bootstrap resolver. Each DNS generation precomputes host policy outcomes; native flow traces explicitly mark consumption of these decisions as incomplete evidence (`not_instrumented`). (#463)
- Add default-off `dns-syslog` Cargo support to send client DNS outcomes to a configured TCP syslog receiver with `global.syslog_dns_enabled` and `global.syslog_addr`, independently of native API history. (#462)
- Preserve complete DNS answers and include deduplicated IP, CNAME and record-type arrays for search. (#462)
- Include monotonic processing time as numeric `duration_ms` and final upstream name as `upstream` in DNS audit events; cache responses use `cache`, and results without upstream metadata use null. (#462)
- Configure sender hostname and application name only in syslog headers using `global.syslog_hostname` and `global.syslog_app_name`, avoiding duplicate fields when receivers parse the JSON body. (#462)
- Reuse one TCP connection with octet-counted whole events, bounded batching and reconnect backoff. (#462)
- Emit a fixed RFC 5424 header and JSON schema; optionally prefix CEE with `global.syslog_cee_enabled` (default false), and reject obsolete format-template settings. (#462)
- Preserve final-upstream and response-source metadata when a concurrent DNS query reuses an in-flight result without a cache hit, including stale-cache fallback. (#462)
- Include a readable `message` in DNS audit JSON so CEE syslog receivers can display each event; VictoriaLogs maps it to `_msg` instead of using its missing-message placeholder. (#462)
- Keep the DNS audit event when a delivered response's answers cannot be rendered, with `answers: null` and the reason in `answers_omitted`. (#462)

### Changed

- The shipped `honk-core` binary now allocates through jemalloc instead of mimalloc; `-stock` archives still use the system allocator. (#455)
- The `honk-core` Cargo feature formerly named `mimalloc` is now `jemalloc`; builds with `--no-default-features` keep the system allocator. (#455)
- Release downloads label the default allocator `jemalloc-*` instead of `mimalloc-*`. (#455)
- Removed the mimalloc-only `HONK_MI_COLLECT_SECS` and `MIMALLOC_PURGE_DELAY` environment variables and the worker idle-collection machinery they controlled. (#455)
- Runtime jemalloc options use `_RJEM_MALLOC_CONF`, not `MALLOC_CONF`: the crate prefixes jemalloc symbols and the environment variable with `_rjem_`. (#455)
- Startup verifies only the TC programs the configured interfaces bind (plus one routing target when they bind none), so a WAN-only Ethernet host no longer loads the LAN or L3 variants. Later variants are verified outside the shared backend lock and become bindable only after receiving the current routing generation; a failed variant does not block independent variants. Logging and event-consumer cancellation preserve the original map FDs required by deferred loads. (#450)
- Full builds embed doona 0.1.0-rc.6 with both editions. (#472)

### Fixed

- Bound each DNS cache shard's answer bytes to `max(entry capacity × 1 KiB, 65,535 bytes)`, evicting LRU entries when large answers fill the budget. (#454)
- Inline DNS cache insert/remove accounting in size-optimized builds. (#454)
- Group probes measure up to 10 members at once, so a slow member no longer leaves later members at `deadline`. (#459)
- Probe target resolution failures are logged with the host and DNS error instead of appearing only as `address_unavailable`. (#459)
- Probe targets fall back to bootstrap DNS when the running DNS configuration cannot answer, so `asis` routing no longer reports every probe as `address_unavailable`. (#459)
- A refused `--store db` start no longer leaves an empty state database, or its data directory, behind. (#467)
- Subscription connection and HTTP status failures name the selected node and group in the log. Classified fetch failures report their stage and available outbound attribution in native API provider `last_error.details`, including completed failures retained during shutdown; unusable subscription content reports `parse_failed`. (#451)

### Internal

- Move the aya family to userspace `aya` 0.16, `aya-obj` 0.6, `aya-log` 0.4 and kernel-side `aya-ebpf` 0.3, adapting call sites to the new map, loader and TC context APIs while preserving programs, map names and shared binary layouts. (#436)
- Make shared payload padding explicit and restrict locked-value `Pod` implementations to the three audited payloads; reject stale BTF schemas without changing existing field offsets or map-value sizes. (#436)

## [0.1.0-beta.5] - 2026-11-03

### Added

- Formal releases attach `.deb`, `.rpm` and Arch Linux packages for `x86_64` and `aarch64`, which install `honk-core`, `honk-core.service` and an example configuration. (#417)

### Changed

- Full builds embed doona 0.1.0-rc.5 with both editions.
- Add reloadable `global.shutdown_wait_connections` (default `false`). Set `true` to retain the previous five-second connection grace; mandatory cleanup and native HTTP shutdown are unchanged. (#410)

### Fixed

- AnyTLS nodes with `min_idle_session` above one now keep that many idle sessions open. The pool janitor previously reused the idle session it already had and never dialed the rest ([#260](https://github.com/daeuniverse/honk/issues/260)). (#405)
- Clash subscriptions that pin a server certificate with `fingerprint` now import it as `tls_pin_sha256` instead of failing the TLS handshake. (#420)
- Clash and Clash-compatible subscriptions keep VMess nodes whose `udp: true` claim honk cannot honor; the node now imports for TCP instead of being dropped. (#443)
- Clash and sing-box subscriptions import WebSocket upgrade headers other than `Host`, so nodes that require `ws-opts.headers.User-Agent` are no longer dropped. The headers participate in node identity and are sent on the upgrade. (#421)
- Direct and supplied-TCP WebSocket dials enforce the same header limits and reserved-name rules as subscription admission, before network I/O. (#421)
- sing-box keeps empty WebSocket header strings and rejects invalid or conflicting claims instead of silently dropping them. (#421)
- Structured node errors retain the actual transport or header field instead of being mislabeled as XHTTP errors. (#421)
- Clash WebSocket Host extraction retains its first-usable scalar and lazy fallback behavior while additional headers remain strictly checked. (#421)
- Subscription stream-normalization failures retain their canonical field alongside the original entry index, preserving transport context without exposing supplied header names or values. (#421)
- A TCP health-check cooldown no longer skips a node's due UDP probe, and an emergency TCP probe no longer clears UDP cooldowns. (#408)
- Health-check cycles skip worker creation when both TCP and UDP probes are cooling down. (#408)
- When NFQUEUE is unavailable at startup, configuration writes and reloads are no longer refused because `global.nfqueue_enable` needs a restart; the reloaded configuration keeps NFQUEUE disabled. (#407)
- A subscription that shares a node with another subscription now loads its other nodes; the shared node stays with the subscription that published it first. (#406)
- Retry failed subscription fetches with exponential backoff instead of waiting for the full refresh interval. (#412)
- Traffic on L3-typed interfaces whose driver still sends Ethernet frames (for example RAWIP cellular modems) is intercepted again. (#427)

### Security

- AES-GCM no longer uses a `ctutils` release whose mask generation and `u128` comparisons are not constant-time (RUSTSEC-2026-0385); `ctutils` is now 0.4.7. (#441)

## [0.1.0-beta.4] - 2026-10-30

### Added

- `ui: 'embedded-lite'` serves doona lite from the binary, and full builds embed doona 0.1.0-rc.4 with both editions. (#363)

### Changed

- Negative cache-hit outcome expiry uses the stored deadline, excluding preferred-family waits without reconstructing the deadline from a rounded TTL. Wire TTLs and routing behavior are unchanged. (#390)
- Clash `/stats.dns` reports DNS socket admission refusals and timeouts, proxy admission timeouts, and idle resources selected for pressure retirement, without per-query warnings. (#390)
- DNS UDP client admission now shares one process-wide budget across reloads; requests in retiring generations keep their permits until they finish instead of receiving a fresh quota each generation. (#390)
- Tests that replace the process-global bootstrap resolver run in an isolated child process. (#390)
- The lint gates compile the DNS benchmarks. (#390)

### Fixed

- WebSocket and gRPC nodes whose path or service name contains a space now connect instead of failing with "invalid uri character"; non-ASCII text is now normalized to percent-encoded UTF-8 ([#378](https://github.com/daeuniverse/honk/issues/378)). (#382)
- The standalone `dns.bind` UDP listener handles much higher concurrent query load. Up to four supervisors, bounded by the Tokio worker count, receive datagrams in batches of up to eight, and an answer that is ready on its first poll is sent without spawning a task. A recent cache hit with an unchanged address set skips the route-projection locks for up to one second, so its route may expire up to one second later than the cache entry. (#381)
- Sockets owned by upstream DNS use one bounded budget that persists across reloads. Under pressure, idle transports are reclaimed and a busy direct UDP upstream spreads over up to four sockets per address. A query whose upstream cannot obtain a socket is answered with `SERVFAIL`. (#381)
- Concurrent UDP DNS client queries per DNS generation are capped at `min(1536, MemTotal / 4 / 256 KiB)`, replacing the previous cap of at most 256, with a fallback of 1536 when `MemTotal` is unreadable. Above the cap, `dns.bind` answers `REFUSED` and transparent port-53 UDP drops the query. (#381)
- The startup descriptor-budget log replaces `dns_slow` with `dns_sockets` and `dns_udp_queries`. (#381)

### Internal

- Changelog entries come from per-PR fragments in `changes/`, and release notes list the released CHANGELOG section with the embedded doona version. (#364)
- The README follows the doona README layout, with a table of release builds and both kinds of web UI. (#364)
- CI path filters list only the files each lane reads, the release-script tests run on every PR, and the CI report shows unfinished runs as pending. (#364)

## [0.1.0-beta.3] - 2026-10-27

Summarised from the [release notes](https://github.com/daeuniverse/honk/releases/tag/v0.1.0-beta.3), which list every change. Interface and VLAN handling changed for existing configurations: see the [migration guide](doc/migration/en/v0.1.0-beta.3.md).

### Changed

- honk plans and owns interface hooks per interface index, with type-aware framing and lazy reconciliation. (#352, #353)
- A missing or late interface no longer aborts startup, and TCX links follow device deletion and recreation. (#353)
- Per-device sysctl paths and the `interface_binding` degradation report interface setup failures explicitly.

### Fixed

- Bond interception and replies stay on the logical master, so active-backup failover keeps working while LAN bridge ports remain covered. (#354)
- VLAN-tagged and unsupported frames go to their own upper device. To manage a VLAN subnet, list the VLAN subinterface (for example `eth1.20`); a parent-only configuration no longer black-holes that subnet. (#355)

## [0.1.0-beta.2] - 2026-10-25

Summarised from the [release notes](https://github.com/daeuniverse/honk/releases/tag/v0.1.0-beta.2), which list every change.

### Changed

- The per-source UDP new-flow budget is 1024/s per CPU.
- The UDP endpoint pool scales with RAM: a quarter of `MemTotal` at 64 KiB per endpoint, capped at 32,768.
- The 64 KiB UDP receive buffers moved out of endpoint and source task futures, cutting per-source and per-destination memory.
- BBRv3 is the default BBR for QUIC, and direct QUIC dials bind fresh sockets to recover from carrier loss.

### Fixed

- All client sources share one reply-socket pool per peer, so more than seven foreign peers no longer kill an ordinary full-cone endpoint or drop replies; flows that end by themselves are no longer fenced.

## [0.1.0-beta.1] - 2026-10-23

Summarised from the [release notes](https://github.com/daeuniverse/honk/releases/tag/v0.1.0-beta.1), which list every change. Configuration moved since `v0.0.1.beta.84`: see the [migration guide](doc/migration/en/v0.1.0-beta.1.md).

### Added

- The opt-in native API (`native-api`) serves authenticated HTTP and SSE over runtime, sources, DNS, probes and lifecycle, and `native-ui` embeds the web UI. The Clash API remains the default.

### Changed

- AnyTLS uses eight carriers per node, a 1 MiB per-session write budget and single-copy frame serialization, raising upload throughput and lowering CPU and new-stream latency.
- Release archives are split by API (`full`, `clash-api`, `native-api`) and ship with `SHA256SUMS` and build provenance.
- Runtime state lives in `<data_dir>/state/honk.db`, `cache_file.enabled` changed meaning, and download defaults moved to the new `assets` block.

### Fixed

- Bounded `replenish_tcp_pool` concurrency via `ReplenishSlot` tokens so bursty proxies no longer flood the dial semaphore or thrash host sockets (lifting AWS HTTP CPS from ~3,100 RPS to 6,000–13,200+ RPS), removed legacy dual-read fallback overhead on `ss-2022` streams, and coalesced legacy Shadowsocks salt and header writes.
- A cancelled AnyTLS write no longer sends a payload the caller never accepted, and a spread re-election no longer fails a healthy pool or trips its dial breaker.
- OpenWrt kernels start from their external BTF.
- Shared UDP sources survive malformed SOCKS5, Trojan and Juicity datagrams.
- QUIC session tickets honour `skip_cert_verify`, and a reload restores warm carriers and probes.

[Unreleased]: https://github.com/atpd-project/honk/compare/v0.1.0-beta.19...HEAD
[0.1.0-beta.19]: https://github.com/atpd-project/honk/compare/v0.1.0-beta.18...v0.1.0-beta.19
[0.1.0-beta.7]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.6...v0.1.0-beta.7
[0.1.0-beta.6]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.5...v0.1.0-beta.6
[0.1.0-beta.5]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.4...v0.1.0-beta.5
[0.1.0-beta.4]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.3...v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.2...v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/daeuniverse/honk/compare/v0.0.1.beta.84...v0.1.0-beta.1
