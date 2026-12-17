<div align="center">

# honk-box

**A high-performance universal proxy platform (Linux eBPF, Windows Wintun, Android), written in Rust.**

**[Documentation](doc/README.md)** / **[Web UI demo](https://demo.daeuniverse.org/)** / **[Releases](https://github.com/atpd-project/honk-box/releases)**

English / [简体中文](README.zh.md)

[Capabilities](#capabilities) / [Install](#install) / [Web interface](#web-interface) / [Report problems](#report-problems)

</div>

> **Early alpha, not recommended for production.** Expect breaking changes, incomplete features, and limited real-world validation.

`honk-box` (internal Rust crates `honk-*`) combines dae-inspired TC eBPF transparent proxying on Linux/Android, a high-performance userspace TUN/netstack (`honk-tun` + `honk-netstack`) on Linux and Windows, and `sing-box`-aligned JSON configuration, outbound groups, and Clash/Native APIs. It is an independent implementation, not a port of either project.

## Capabilities

- Transparent TCP/UDP for LAN-forwarded and host-originated traffic through TC eBPF, `dae0`/`daens`, and compiled routing.
- Outbounds include SOCKS5, Shadowsocks/2022, Trojan, AnyTLS, Hysteria2, TUIC, VMess, VLESS, `direct`, and `block`, plus pure-Rust zero-TUN [Tailscale / Headscale](doc/en/reference/tailscale.md) clients (`exit_node`, `advertise_exit_node`, `advertise_routes`, `detour`, and MagicDNS `tailscale://<name>`). Trojan, VMess, and VLESS support H2 XHTTP (`packet-up`, `stream-up`, `stream-one`). VMess carries UDP when UoT v2 is explicitly enabled on a compatible peer. [Proxy chains](doc/en/reference/nodes.md#proxy-chains) (`front -> land`) carry TCP through two to four supported proxies. For UDP, every hop must qualify for tunneled TCP, including the entry, and the exit must be an eligible Trojan, VMess UoT v2, or native-UDP VLESS node. See [protocol limits](doc/en/reference/nodes.md).
- Groups: Selector (the default), URLTest, LoadBalance, Fallback, and Score. Score uses business observations and bounded validation; see [group policies](doc/en/reference/groups.md#score-policy). A group [`exit`](doc/en/reference/groups.md#exit) appends a fixed exit to the selected path. Multi-hop UDP follows the same hop requirements as a chain.
- DNS: UDP, TCP, DoT, DoH, DoQ, and DoH3 upstreams, optionally through a node or group, with routing and caching.
- Configuration and control: canonical `honk` JSON & `sing-box` JSON configs, subscriptions, reload, a Clash-compatible REST/WebSocket API, and the `honk-box` management CLI (`run`, `check`, `format`, `merge`, `schema`, `rule-set`, `generate`, `geoip`, `geosite`, `api`, `tools`).

A FakeIP DNS server (`"type": "fakeip"` with `inet4_range`/`inet6_range`, persistent mappings and reverse lookup) is available; there is no full mihomo parity and no macOS datapath or release build. Windows uses a Wintun userspace TUN datapath, not eBPF.

## Install

Download an archive for your platform from [Releases](https://github.com/atpd-project/honk-box/releases):

| Archive | Contents |
| --- | --- |
| `honk-box-linux-x86_64-musl.tar.gz` / `honk-box-linux-aarch64-musl.tar.gz` | Linux eBPF gateway build (static musl `honk-box`, example JSON configs) |
| `honk-box-server-linux-x86_64-musl.tar.gz` / `honk-box-server-linux-aarch64-musl.tar.gz` | Standalone userspace server build (static musl, no eBPF) |
| `honk-box-server-linux-x86_64.deb` / `honk-box-server-linux-aarch64.deb` | Debian package of the server build (`/usr/bin/honk-box`, `honk-box-server.service`, `/etc/honk-box/server.json`) |
| `honk-box-windows-x86_64.zip` | Windows Wintun build (`honk-box.exe`) |
| `honk-box-android-arm64.tar.gz` | Android arm64 build |

Each release also publishes `SHA256SUMS`. For OpenWrt, use the [daeuniverse package feed](https://daeuniverse.org/openwrt/); see the [startup guide](doc/en/how-to-start.md) for installation details.

For source builds, follow [Build from source](doc/en/how-to-start.md#build-from-source). Release binaries embed eBPF; plain `cargo build --release` does not enable the real datapath.

Follow the [startup guide](doc/en/how-to-start.md) for kernel checks, installation, and connectivity verification. Initial deployment changes network hooks, namespaces, and sysctls; keep an out-of-band management path available.

## Web interface

honk works with two kinds of web UI:

- [doona](https://github.com/Zakkaus/doona) uses the native API, which adds observations, diagnostics and configuration editing. doona lite is a lighter preview edition. Try the [demo](https://demo.daeuniverse.org/) or the [lite demo](https://demo.daeuniverse.org/lite/).
- Clash dashboards such as [zashboard](https://github.com/Zephyruso/zashboard) use the Clash-compatible API.

![doona Activity page with traffic charts and status cards](https://daeuniverse.org/doona/screenshots/en/activity-light.webp)

![doona lite Nodes page](https://daeuniverse.org/doona/images/lite-nodes-light.webp)

For doona, enable `experimental.native_api` and set `ui: 'embedded'` in a `native-ui` build, or `ui: 'embedded-lite'` for doona lite; the [doona quick start](https://daeuniverse.org/doona/quick-start) walks through it. A `native-api` build can serve a separately [installed doona](https://daeuniverse.org/doona/install) from its directory instead. For a Clash dashboard, set `experimental.clash_api`; honk downloads zashboard on first start. The [experimental settings](doc/en/reference/experimental.md) list every field of both.

## Documentation

The [documentation index](doc/README.md) links configuration guides, native and Clash API references, subsystem designs, and operations guides in both languages.

## Versions and compatibility

- Releases follow [SemVer](https://semver.org/) from `v0.1.0`; `-alpha.N`, `-beta.N`, and `-rc.N` tags are prereleases. Before `1.0`, minor releases may change configuration or behaviour; read the release notes before upgrading.
- Transparent proxying requires root, Linux 6.12+ (Android NDK builds: 6.1+, using clsact where TCX is unavailable), the required kernel options, and bpffs. Android supports device-local WAN interception with NFQUEUE disabled. See the startup guide linked above.
- Configuration uses [JSON format](doc/en/configuration.md) (canonical `honk` JSON or `sing-box` JSON). See [NFQUEUE operation](doc/en/design/nfqueue.md) and [VLESS migration](doc/en/reference/nodes.md#migration-from-vless_mode) before changing an existing deployment.
- The native API uses `/api/v1`; before `1.0` its contract may change in a minor release. `GET /api/v1/version` reports the contract identity.

## Development

The workspace contains 15 crates (adapter, config, eBPF-common, netstack, TUN, NFQUEUE, outbound, inbound, endpoint, platform, router, Tailscale, core, MCP, and the `honk-box` entrypoint); `crates/honk-ebpf` builds separately, for 16 crates in total. See the [Justfile](Justfile) and [contribution policy](CONTRIBUTING.md).

Use [mock mode](doc/en/how-to-start.md#unprivileged-development) for unprivileged userspace development. `--mock-ebpf` does not intercept traffic or test the datapath.

## Report problems

Report proxy, routing, and DNS problems in [honk-box issues](https://github.com/atpd-project/honk-box/issues); report web interface problems in [doona issues](https://github.com/Zakkaus/doona/issues).

For vulnerabilities, follow [SECURITY.md](.github/SECURITY.md).

## Acknowledgments

- [dae](https://github.com/daeuniverse/dae) / daed-rs: eBPF transparent proxy lineage
- [sing-box](https://github.com/SagerNet/sing-box): outbound group and Clash API patterns
- [daeuniverse/outbound](https://github.com/daeuniverse/outbound): protocol reference
- [meow-rs](https://github.com/meow-rs/meow-rs) (MIT): Snell codecs and simple-obfs client ported into `honk-outbound/src/proxy/snell/` (see [Third-party notices](#third-party-notices))
- [aya-rs](https://github.com/aya-rs/aya): Rust eBPF

## License

[GPL-3.0-only](LICENSE).

```text
SPDX-License-Identifier: GPL-3.0-only
Copyright (c) 2025, glassyiris <honk@catmint.cc> and honk contributors
```

### Third-party notices

The Snell codecs and simple-obfs client in `crates/honk-outbound/src/proxy/snell/` are ported from [meow-rs](https://github.com/meow-rs/meow-rs), whose Snell client is itself derived from [opensnell](https://github.com/missuo/opensnell) (GPLv3). opensnell ports its TCP protocol layer from [mihomo](https://github.com/MetaCubeX/mihomo) (GPL-3.0, PR #2817), and its obfs code originates from the open-snell / [clash](https://github.com/Dreamacro/clash) projects. Those GPL-licensed portions are distributed here under this repository's GPL-3.0-only license, which the MIT grant below does not replace. meow-rs is distributed under the following license:

```text
Copyright (c) 2026 Max Lv

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

## TODO

- [ ] Evaluate AF_XDP and XDP paths for further performance gains
- [ ] Explore macOS support; there is currently no macOS TUN/datapath or release build (Linux/Android use eBPF, Windows uses Wintun)
