Changed

- Added `CoalescedRead` multi-record coalescing for bulk BoringSSL inbound TLS reads (`VLESS+TLS`, `VLESS+Vision`, `Trojan`).
- Removed `tokio::io::split` mutex contention and `copy_one_way` overhead from steady-state `VLESS+Vision` server relay.
- Shadowsocks AEAD and SS-2022 uploads decrypt every chunk of a read in place and forward them in one write; the read buffer starts at one chunk and grows to 256 KiB only while reads fill it.
- A Shadowsocks client that closes mid-chunk now ends the relay with an error instead of a clean upstream half-close.
