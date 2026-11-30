Added

- Pure-Rust, zero-TUN Tailscale/Headscale client integration (`tailscale { ... }` config block with `exit_node`, `advertise_exit_node`, `advertise_routes`, `detour`, and `accept_routes`, `tailscale://<name>` MagicDNS upstream, `ts2021` Noise over HTTP/2 control client with dynamic endpoint updates, DERP/STUN/Disco path discovery, `gotatun` WireGuard + safe-Rust sharded userspace netstack with passive inbound forwarding, `honk.db` schema v4 identity persistence, fail-closed `TailscaleHandler`/`TailscaleManager`, and `GET /api/v1/x-honk/tailscale` status endpoint).
