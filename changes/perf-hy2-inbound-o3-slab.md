Changed

- Compiled `honk-inbound` at `opt-level = 2` (matching `honk-outbound`) and `quinn` / `quinn-udp` at `opt-level = 3` (matching `quinn-proto`) in release builds.
- Reused a `1 MiB` `BytesMut` slab once Hysteria2 server upstream-to-client reads ramp to `256 KiB` so bulk QUIC streams avoid per-chunk jemalloc arena allocations.
