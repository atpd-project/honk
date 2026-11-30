# Tailscale configuration reference

`tailscale { ... }` configures pure-Rust, zero-TUN Tailscale and Headscale client instances in dae syntax. Each declared instance joins a tailnet completely inside honk userspace (`honk-tailscale`: `ts2021` Noise-over-H2 control, DERP relay, STUN/Disco hole-punching, `gotatun` WireGuard, and a sharded safe-Rust userspace netstack) without creating a kernel `tailscale0` TUN device or modifying host routes.

## Example

```dae
tailscale {
    ts-home {
        control_url: 'https://controlplane.tailscale.com'
        auth_key: 'tskey-auth-...'
        hostname: 'honk-router'
        ephemeral: false
        accept_routes: true
        detour: 'direct'
    }
}

dns {
    upstream {
        alidns: 'udp://223.5.5.5:53'
        ts_dns: 'tailscale://ts-home'
    }
    routing {
        request {
            qname(suffix: ts.net) -> ts_dns
            fallback: alidns
        }
    }
}

routing {
    ip(100.64.0.0/10, fd7a:115c:a1e0::/48) -> ts-home
    domain(suffix: ts.net) -> ts-home
}
```

## Fields

| Key | Default | Meaning |
| --- | --- | --- |
| `control_url` | `'https://controlplane.tailscale.com'` | Coordination server base URL (`http://` or `https://`). Set to your Headscale URL when self-hosting. |
| `auth_key` | `omitted` (`none`) | Pre-authentication key (`tskey-auth-...`). When omitted on an unauthenticated node, honk logs the interactive `AuthURL` at startup without blocking proxy traffic. |
| `hostname` | `omitted` (`<host>-<name>`) | Machine hostname registered with the coordination server. |
| `ephemeral` | `false` | When `true`, keys are generated ephemerally in memory per run instead of persisted in `honk.db` (`tailscale_state`), and the node registers as ephemeral. |
| `accept_routes` | `false` | Accept peer-advertised subnet routes into the instance's `AllowedIPs` table. |
| `detour` | `omitted` (`direct`) | Optional outbound tag (`direct`, a `node`, or a `group`) for TS2021 control and DERP TCP dialing. Direct UDP STUN/Disco underlay sockets are suppressed when non-direct so traffic stays inside the proxy chain. |

All `tailscale { ... }` fields are **restart-required** on reload (`SIGHUP` or Native API): routing, group, and DNS-rule reloads leave running Tailscale engines, WireGuard sessions, and persistent `honk.db` keys intact.

## Outbound and fail-closed semantics

- Each `tailscale` block registers a reserved synthetic outbound sharing its `<name>` (for example `ts-home`).
- `<name>` must not duplicate any `node`, `group`, `direct`, `block`, or another `tailscale` instance.
- Route rules (`... -> ts-home`) and explicit group filters (`filter: name('ts-home')`) can target it directly; wildcard/unfiltered groups do not sweep it in.
- **Fail-closed startup**: control registration runs asynchronously so non-Tailscale traffic starts immediately, while dials and probes targeting `ts-home` fail closed until `SelfNode` and peer `MapResponse` state are installed.
- **Socket mark isolation**: all TS2021, DERP, STUN, and WireGuard transport sockets carry honk's `bypass_mark()` (`global.so_mark_from_dae`) so eBPF never re-captures tailnet underlay packets.
- **Identity persistence**: persistent machine, node, and Disco X25519 keys are stored in `<data_dir>/state/honk.db` (`tailscale_state`).
- **Observability**: when `native-api` is enabled, `GET /api/v1/x-honk/tailscale` exposes live readiness, pending `AuthURL`, self IPs, STUN-observed endpoints, and peer DERP/direct routes.

## MagicDNS

Declare a DNS upstream using [`tailscale://<name>`](./dns.md#uri-schemes-and-defaults) and match `.ts.net` (or short hostnames via your tailnet search suffix) in `dns.routing.request`. MagicDNS runs purely against in-memory control map state—no host `/etc/resolv.conf` modifications—and feeds resolved `100.64.0.0/10` / `fd7a:115c:a1e0::/48` addresses into eBPF `DomainRouting` projection.

## Current scope and non-goals

- Exit Node forwarding (`0.0.0.0/0` peer default routes) and inbound Subnet Router advertisement (`AdvertiseRoutes`) are out of scope in this initial release.
- Host-kernel TUN interfaces (`tailscale0`) and OS DNS takeover are intentionally omitted.
