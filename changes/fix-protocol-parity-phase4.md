Added

- HTTP/HTTPS CONNECT (`http://`, `https://`), pooled NaiveProxy H2 CONNECT with Variant 1 padding (`naive://`, `naive+https://`), and ShadowTLS v3 (`shadowtls` standalone/chainable plus Shadowsocks `plugin: shadow-tls`) outbounds and subscription imports.
- `sudoku_mask` outermost TCP byte masking, Snell v5/v6 QUIC proxy (`quic_proxy`), generic `transport: "quic"` TCP stream transport, and configurable TLS/QUIC `key_exchange_groups` (including PQ hybrid groups).
- Standalone `wireguard` (`wg`) outbound powered by the pure-Rust WireGuard handshake and sharded userspace netstack.
