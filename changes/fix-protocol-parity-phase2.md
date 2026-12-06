Added

- Enforce `connect_timeout` on SOCKS5 handshakes and UDP associate exchanges.
- Cache precomputed `AesBlock` header ciphers across Shadowsocks 2022 UDP packets per session.
- Fill VLESS Vision padding frames with cryptographically random bytes and select Chrome 133+ ALPS `0x44cd` when configured via `utls_imitate`.
- Support VMess `chacha20-poly1305`, `none`, and `zero` ciphers as well as native `CMD_UDP` and `CMD_MUX` (`packet_encoding`).
- Add Snell v3 ciphers (`aes-256-gcm`, `chacha20-ietf-poly1305`), per-user `userkey` authentication headers, and HTTP `obfs_uri`.
- Support randomized Hysteria2 hop intervals (`hop_interval_max` / `min-max`) and server `Hysteria-CC-RX` congestion negotiation.
- Expose TUIC `udp_relay_mode` (`quic` UDP-over-stream), QUIC 0-RTT early data, configurable `heartbeat_interval`, and AnyTLS `padding_scheme` and `disable_reuse`.
