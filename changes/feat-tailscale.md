Added

- Pure-Rust, zero-TUN Tailscale/Headscale client integration (`tailscale { ... }` config block, `tailscale://<name>` MagicDNS upstream, `ts2021` Noise over HTTP/2 control client, DERP/STUN/Disco path discovery, `gotatun` WireGuard + safe-Rust sharded userspace netstack, `honk.db` schema v4 identity persistence, and fail-closed `TailscaleHandler`/`TailscaleManager`).
