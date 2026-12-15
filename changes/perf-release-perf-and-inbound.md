Changed
- Added an opt-in `[profile.release-perf]` (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`) and `build_profile` workflow dispatch inputs while keeping the shipping `[profile.release]` binary compact.
- Used `write_vectored` spans in `honk-inbound` Shadowsocks AEAD/2022 uploads, removed the legacy `ss-2022` dual-read path in `SsStream`, coalesced legacy Shadowsocks AEAD salt and address writes, and unconstrained Tokio coop budgeting on Hysteria2 QUIC stream relays.
- Bounded background TCP pool replenishment (`try_begin_bare_replenish` / `try_begin_ready_replenish`) before task spawn to prevent full-pool connect-and-drop storms and `dial_semaphore` contention on high-CPS TCP workloads.
- Requested 1 ms Windows multimedia timer resolution (`timeBeginPeriod(1)`) on `honk` startup and unified inbound TCP listeners on `bind_tcp_listener`.
