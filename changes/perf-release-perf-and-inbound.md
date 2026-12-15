Changed
- Added an opt-in `[profile.release-perf]` (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`) and `build_profile` workflow dispatch inputs while keeping the shipping `[profile.release]` binary compact.
- Used `write_vectored` spans in `honk-inbound` Shadowsocks AEAD/2022 uploads to eliminate extra plaintext `copy_within` copies and unconstrained Tokio coop budgeting on Hysteria2 QUIC stream relays.
