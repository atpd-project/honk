Changed

- Tune Windows QUIC/UDP socket receive and send buffers up to 8 MiB in `marked_udp_socket_with_mark`, coalesce ready Windows QUIC datagrams via `RecvMeta::stride` using `try_recv_from`, fast-path single-packet Windows sends via `try_send_to`, and default `honk-wintun` on Windows to a single `current_thread` Tokio runtime (eliminating IOCP/lock thrashing while honoring `TOKIO_WORKER_THREADS`).
- Enable 256 KiB coalesced stream reads (`Snell::new_v6_stream`) on Snell v6 TCP outbound connections.
- On Windows, Hysteria2 TCP streams yield once past the I/O driver after a read under 16 KiB, so each loopback relay write carries more QUIC packets.
