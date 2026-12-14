Changed

- Hysteria2 server connections relay streams via zero-copy `read_chunks` / `write_chunk` with a 12 MiB `send_window`, while keeping `8 MiB` stream / `20 MiB` connection receive windows and a `256 KiB` Cubic initial window.
- Hysteria2 outbound configures a `20 ms` `initial_rtt` and a `256 KiB` initial congestion window, while keeping `client_config`'s default DPLPMTUD start unless `quic.mtu` is configured.
