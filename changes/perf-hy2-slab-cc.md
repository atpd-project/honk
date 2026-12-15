Changed

- Tuned Hysteria2 inbound memory footprint (`SLAB_U2C_BUF` `1 MiB -> 512 KiB`, QUIC conn/stream receive windows `20/8 MiB -> 12/6 MiB`, UDP receive/datagram buffers `8/2 MiB -> 4/1 MiB`).
- Switched default unhinted Hysteria2 client congestion control from `Bbr3Config` to `CubicConfig` (`256 KiB` initial window) to remove BBRv3 pacing ceilings on high-speed uplinks while preserving loss-based congestion control.
