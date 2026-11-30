# Documentation

The **honk** design, configuration, reference, migration, and operations docs live under [en/](./en/) and [migration/en/](./migration/en/).

Start with the Startup guide to install honk and choose a minimal configuration, then use the Configuration guide to add routing, DNS, Tailscale, and subscriptions. Use Reference for exact fields, Operations for deployment checks, and Migration when upgrading. The root [README.md](../README.md) gives the project overview.

## Guide

| Document | Link |
| --- | --- |
| Startup guide | [en/how-to-start.md](./en/how-to-start.md) |
| Configuration guide | [en/configuration.md](./en/configuration.md) |

## Reference

Field-by-field configuration and API reference.

| Document | Link |
| --- | --- |
| `global { }` | [en/reference/global.md](./en/reference/global.md) |
| `node { }` + share links | [en/reference/nodes.md](./en/reference/nodes.md) |
| `subscription { }` | [en/reference/subscription.md](./en/reference/subscription.md) |
| `group { }` | [en/reference/groups.md](./en/reference/groups.md) |
| `routing { }` | [en/reference/routing.md](./en/reference/routing.md) |
| `dns { }` | [en/reference/dns.md](./en/reference/dns.md) |
| `tailscale { }` | [en/reference/tailscale.md](./en/reference/tailscale.md) |
| `assets { }` | [en/reference/assets.md](./en/reference/assets.md) |
| `experimental { }` | [en/reference/experimental.md](./en/reference/experimental.md) |
| Native API, Clash API and `/stats` | [en/reference/api.md](./en/reference/api.md) |
| CLI (`honk-core` + `honk-tool`) | [en/reference/cli.md](./en/reference/cli.md) |
| dae syntax and compatibility | [en/reference/dialect.md](./en/reference/dialect.md) |

## Migration

Per-release configuration changes that affect an existing configuration. One file per release tag, named after the tag.

| Release | Link |
| --- | --- |
| `v0.1.0-beta.1` | [en/v0.1.0-beta.1.md](./migration/en/v0.1.0-beta.1.md) |
| `v0.1.0-beta.3` | [en/v0.1.0-beta.3.md](./migration/en/v0.1.0-beta.3.md) |

## Operations

| Document | Link |
| --- | --- |
| DNS canary and rollback runbook | [en/operations/dns-rollout.md](./en/operations/dns-rollout.md) |
| Long connections and keepalive | [en/operations/long-connections.md](./en/operations/long-connections.md) |

## Design

How honk works, by subsystem.

| Document | Link |
| --- | --- |
| Architecture overview | [en/design/overview.md](./en/design/overview.md) |
| eBPF datapath | [en/design/datapath.md](./en/design/datapath.md) |
| Routing engine | [en/design/routing.md](./en/design/routing.md) |
| Held-first-packet UDP (NFQUEUE) | [en/design/nfqueue.md](./en/design/nfqueue.md) |
| Userspace control plane | [en/design/control-plane.md](./en/design/control-plane.md) |
| DNS subsystem | [en/design/dns.md](./en/design/dns.md) |
| Client DNS audit over TCP syslog | [en/design/dns-syslog.md](./en/design/dns-syslog.md) |
| Outbound stack | [en/design/outbound.md](./en/design/outbound.md) |
| Pure-Rust Tailscale | [en/design/tailscale.md](./en/design/tailscale.md) |
| Groups, health, warm-up | [en/design/groups.md](./en/design/groups.md) |
| Tailscale code review dossier | [en/design/tailscale-code-review.md](./en/design/tailscale-code-review.md) |

---

Conventions:

- Reference files are exhaustive for their config section; design files explain mechanisms and invariants.
- [AGENTS.md](../AGENTS.md) at the repo root carries agent-oriented layout notes.
