Changed

- Added `CoalescedRead` multi-record coalescing for bulk BoringSSL inbound TLS reads (`VLESS+TLS`, `VLESS+Vision`, `Trojan`).
- Removed `tokio::io::split` mutex contention and `copy_one_way` overhead from steady-state `VLESS+Vision` server relay.
- Buffered and coalesced Shadowsocks AEAD and SS-2022 client-to-upstream chunk decryption into 256 KiB writes via `relay_aead_c2u`.
