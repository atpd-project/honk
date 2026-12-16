Changed

- Tune Windows QUIC/UDP socket receive and send buffers up to 8 MiB in `marked_udp_socket_with_mark`, coalesce ready Windows QUIC datagrams via `RecvMeta::stride` using `try_recv_from`, fast-path single-packet Windows sends via `try_send_to`, and use `ConnectEx` with a 512 KiB relay poll budget on Windows.
- On Windows, Hysteria2 QUIC connections, their drivers and the relays of their streams run on one dedicated thread while other proxy relays keep the multi-threaded runtime; small Hysteria2 reads yield once so each relay write carries more packets.
- Optimize TCP relay and cipher hot paths: 256 KiB coalesced reads and 128 KiB batched writes on Snell v6, Shadowsocks-2022 partial-read coalescing, 260 KiB TLS 1.3 record buffers, and Linux `splice(2)` with 256 KiB pipes for plain TCP streams with reply prefixes.
