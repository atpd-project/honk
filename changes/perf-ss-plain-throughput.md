Changed

- The Shadowsocks legacy inbound seals uploaded AEAD chunks in place via vectored target reads on Unix, matching SS-2022.
- The Shadowsocks outbound coalesces consecutive large decrypted chunks per read so SS-2022 and legacy streams batch across 16 KiB+ payloads.
