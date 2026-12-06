Added

- Verify REALITY ML-DSA-65 extension signatures (`pqv` / `reality_mldsa65_verify`) and enforce TLS 1.3 `reality_cipher_suites` post-handshake.
- Support WebSocket 0-RTT early data (`ws_max_early_data`, `ws_early_data_header`, `?ed=`) and `httpupgrade` stream transport.
- Extend XHTTP with HTTP/1.1 (`http/1.1` ALPN) and HTTP/3 (`h3` ALPN over QUIC), runtime `xmux` session/request/keepalive bounds, IPv6 and independent `none`/`tls`/`reality` `downloadSettings`, and `xPaddingObfsMode`.
- Add protocol-agnostic `h2mux`/`smux`/`yamux` `multiplex` support across Shadowsocks, Trojan, and VMess, Shadowsocks TLS/stream transports/`udp_over_tcp`, Trojan inner Shadowsocks AEAD (`ss-opts`), and SOCKS5 UoT v2 (`udp_over_tcp`).
