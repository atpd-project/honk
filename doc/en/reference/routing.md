# Routing reference

The top-level `route` object in the JSON configuration defines ordered traffic rules (`route.rules[]`) and the fallback outbound (`route.final`). Each rule carries matcher fields, an `outbound` target, and optionally `"must": true`.

Matcher fields verified against the example configuration are `process_name`, `network`, `port`, `geoip`, `geosite`, `domain_suffix`, `domain_keyword`, `source_ip_cidr`, `dscp`, `outbound` and `must`. The remaining condition kinds below (`domain`, `domain_regex`, `ip`, `source_port`, `mac`, `ip_version`, `clash_mode`, and negation via `not`) keep their internal-model (`RoutingCondition`) field names in this page; their exact JSON spelling is not yet verified against the schema.

## Full example

```json
{
  "route": {
    "rules": [
      { "domain_suffix": ["doubleclick.net"], "outbound": "block" },
      { "process_name": ["NetworkManager", "systemd-resolved"], "network": ["udp"],
        "port": ["53"], "outbound": "direct", "must": true },
      { "geoip": ["private"], "outbound": "direct", "must": true },
      { "source_ip_cidr": ["10.10.10.24/32", "10.10.10.25/32"],
        "not": { "port": ["53"] }, "outbound": "direct", "must": true },
      { "mac": ["aa:bb:cc:dd:ee:ff"], "ip_version": [4], "outbound": "direct" },
      { "domain": ["api.example.com"], "domain_suffix": ["example.org"],
        "domain_keyword": ["tracker"], "domain_regex": ["^bad[0-9]+\\.example$"],
        "geosite": ["category-games@cn"], "outbound": "proxy" },
      { "geoip": ["cn"], "ip": ["203.0.113.0/24"], "source_port": ["1024-65535"],
        "dscp": ["46"], "outbound": "hk" },
      { "network": ["tcp"], "port": ["80", "443", "8080-8090"], "outbound": "proxy" },
      { "not": { "geosite": ["category-ads-all"], "geoip": ["cn"] },
        "outbound": "resilient" }
    ],
    "final": "resilient"
  }
}
```

`proxy`, `hk`, and `resilient` are group tags (see [Group reference](./groups.md)). A broad private-network rule with `"must": true` also bypasses private DNS; add a negated port-53 condition if interception is wanted.

## Rule fields

| JSON field | Arguments | Internal `RoutingCondition` field |
| --- | --- | --- |
| [`domain_suffix`](#domain), `domain_keyword`, `domain`, `domain_regex`, `geosite` | Match the flow's domain by suffix, substring, whole-name glob, regular expression, or geosite category. | `domain_suffix`, `domain_keyword`, `domain`, `domain_regex`, `geosite` |
| `geoip`, [`ip`](#ip-and-geoip) | Match the destination by GeoIP code, or by IP address or CIDR. | `geo_ip`, `ip` |
| `source_ip_cidr` | Match the source IP address or CIDR, read as in [`ip`](#ip-and-geoip). | `source_ip` |
| `port` | Match a destination port or an inclusive `\"start-end\"` range from `0` to `65535`, with `start <= end`. Values are strings in the example configuration. | `port` |
| `source_port` | Match a source port or an inclusive `\"start-end\"` range from `0` to `65535`, with `start <= end`. | `source_port` |
| `network` | Match `\"tcp\"` or `\"udp\"`. | `protocol` |
| [`process_name`](#process_name) | Match the executable basename from `argv[0]` against substring patterns normalized to 15 bytes. | `process_name` |
| `mac` | Match the source MAC address as `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff` or `aabbccddeeff`, in any case. | `mac` |
| `ip_version` | Match `4` or `6`. | `ip_version` |
| `dscp` | Match a DSCP value (string form in the example configuration); packets carry values `0` to `63`. | `dscp` |
| [`clash_mode`](#clash_mode) | Match the active Clash mode by name. | `clash_mode` |

Every positive field has a matching list under the internal model's `RoutingCondition.not`, where negated conditions land; this page writes that as a `not` object. Within one field, listed values are alternatives; different fields in one rule must all match.

### domain

The domain fields match the flow's domain: `domain_suffix` for a raw suffix, `domain_keyword` for a substring, `domain` for a whole-name glob supporting `*` and `?`, `domain_regex` for a Rust regular expression, and `geosite` for a geosite code.

All domain fields in one rule share one condition, so a rule with `"geosite": ["netflix"]` and `"domain_suffix": ["imgur.com"]` matches either.

`domain`, `domain_suffix` and `domain_keyword` are case-sensitive. `domain` matches the whole name: `*` stands for any run of characters, `?` for one character, and every other character is literal. `domain_suffix` compares raw text, so `"example.com"` also matches `notexample.com`. To match a domain and its subdomains on label boundaries, use `"domain_regex": ["(^|\\.)example\\.com$"]`. Geosite entries compare case-insensitively and match suffixes on label boundaries.

`domain_regex` uses [Rust regex syntax](https://docs.rs/regex/latest/regex/#syntax), not glob syntax. An invalid pattern fails when honk builds the router. An empty suffix value is kept: `"domain_suffix": [""]` matches every domain, unlike an absent field.

Negation is expressed per field through the internal model's `not` lists, written here as a `not` object holding the same field names.

```json
{
  "route": {
    "rules": [
      { "domain": ["*.example.com"], "outbound": "proxy" },
      { "domain_regex": ["(^|\\.)example\\.com$"], "outbound": "proxy" },
      { "domain_suffix": ["example.com"], "outbound": "proxy" },
      { "not": { "geosite": ["cn"] }, "outbound": "proxy" }
    ],
    "final": "direct"
  }
}
```

The glob above matches subdomains but not the apex `example.com`; the regex includes both. Unlike a raw `domain_suffix` of `example.com`, neither matches `notexample.com`.

### `ip` and `geoip`

`ip` matches the destination by an IPv4/IPv6 address or CIDR, and `geoip` by a GeoIP code such as `"cn"`. Neither accepts a hostname. An address becomes `/32` or `/128`; CIDR host bits are cleared. `source_ip_cidr` reads source addresses the same way.

```json
{
  "route": {
    "rules": [
      { "geoip": ["cn"], "ip": ["203.0.113.0/24"], "outbound": "proxy" }
    ]
  }
}
```

### `process_name`

`process_name` matches the process name by substring patterns normalized to 15 bytes, against the executable basename from `argv[0]`.

Without runtime BTF offsets or verifier-safe kernel argv access, the cgroup hook uses the calling thread's `comm` synchronously. Matches processes on the honk host only, not applications on LAN clients.

```json
{
  "route": {
    "rules": [
      { "process_name": ["NetworkManager", "systemd-resolved"], "network": ["udp"],
        "port": ["53"], "outbound": "direct", "must": true }
    ]
  }
}
```

### clash_mode

`clash_mode` matches when the active Clash mode is any listed name, as sing-box's `clash_mode` rule item does. Names are `Rule`, `Global`, `Direct` or an [`experimental.clash_api.mode_list`](./experimental.md#clash_apimode_list) entry, compared ASCII case-insensitively; another name fails validation with `unknown-clash-mode`.

```json
{
  "experimental": { "clash_api": { "mode_list": ["Google VPN"] } },
  "route": {
    "rules": [
      { "clash_mode": ["Google VPN"], "geoip": ["google"], "outbound": "direct" },
      { "not": { "clash_mode": ["Google VPN"] }, "geoip": ["google"],
        "outbound": "proxy" }
    ],
    "final": "proxy"
  }
}
```

The eBPF datapath and userspace evaluate the same mode: a mode switch through the Clash API applies to new flows at once without republishing rules. An established flow keeps its decision. The built-in `Global` and `Direct` overrides still apply after rule evaluation, so a rule with `"clash_mode": ["Direct"], "outbound": "proxy"` is still sent direct, unlike in sing-box; custom modes have no override.

## Rule structure

A rule is one object in `route.rules[]`: matcher fields, an `outbound` target, and optionally `"must": true` (and, for `direct`, a policy-routing `mark`; see [Policy-routing marks](#policy-routing-marks)). `route.final` names the fallback outbound used when no rule finalizes; it defaults to `direct` when omitted.

- Rules are evaluated in array order; the JSON loader assigns the internal model's `priority` values `0, 1, ...` in that order. honk inserts no local-interface routing rules of its own.
- Listed values within one field are alternatives. Every populated field on a rule must match.
- Negation is per field through the internal model's `not` lists: a rule matches when every positive field matches and no negated field hits.
- When traffic lacks domain, process-name, MAC or DSCP metadata, the field does not hit and its negated form matches. An unsniffed domain therefore satisfies a negated domain/geosite condition, and traffic without a process name satisfies a negated `process_name`.
- Unknown matcher fields and unsupported conditions reject the configuration with a located diagnostic; honk never drops an unsupported condition from a rule. (The exact JSON spelling of the unverified fields named at the top of this page is still to be confirmed against the schema.)
- A rule with no matcher fields never matches, so use `route.final` for a catch-all.
- honk drops invalid addresses in `ip` and `source_ip_cidr`, invalid MAC or DSCP values, and unsupported `network` or `ip_version` values without an error. A field left with no valid value matches nothing, so its negated form matches all traffic the rule's other conditions allow.
- A malformed port fails with `Invalid port`. The kernel routing policy compiler rejects a reversed range such as `\"443-80\"`.

```json
{
  "route": {
    "rules": [
      { "source_ip_cidr": ["10.10.10.24/32", "10.10.10.25/32"],
        "not": { "port": ["53"] }, "outbound": "direct", "must": true }
    ],
    "final": "proxy"
  }
}
```

## Outbound targets and `must`

| Target | Meaning |
| --- | --- |
| `direct` | Built-in direct outbound |
| `block` | Built-in blocking outbound |
| Group name | Resolve through that outbound group and its policy |

`Config::validate` rejects a bare node name as an outbound target. Wrap the node in a group, for example `"filters": ["name('node')"]`, and reference the group. A group and a node may not share a name. A configuration may define at most 250 top-level user groups; higher routing ordinals are reserved by the ABI.

### `must`

Setting `"must": true` on a rule makes a matched result terminal: honk skips sniffing and later domain rerouting (`no_sniff` semantics). It keeps the selected direct, block, or group action; it is not a blanket bypass of honk. Clash `Global` and `Direct` modes never override a must result or `block`. `"must": true` is not the historical internal `MustRules` opcode, which continued scanning.

### Port 53 ownership

A matching `mac` rule with `"outbound": "direct", "must": true` can exempt a client from transparent DNS; ordinary `direct` does not. For LAN/WAN TCP/UDP destination port `53`, honk evaluates the normal ordered traffic policy once, after the existing ingress and control-plane exclusions; there is no separate must-only scan. honk skips local-socket probing for LAN port `53`, even when dnsmasq or `dns.bind` listens on the destination.

| Ordered policy result | DNS ownership |
| --- | --- |
| `direct` with `"must": true` | No DNS controller. LAN traffic and unmarked WAN traffic use native Linux delivery; a nonzero marked WAN result uses a marked direct socket for a new policy-route lookup. |
| `block` with `"must": true` | Drop. |
| group with `"must": true` | Carry the original TCP/UDP through the group's normal raw transport (TCP relay or UDP `PacketTransport`). This bypasses `DnsController`, cache, hosts, request/response policy, and routing projection. |
| Any result without `"must": true`, including ordinary `block` | Valid DNS queries enter `DnsController`. Clash Direct-mode offload cannot take this ownership. |

Malformed non-must UDP53 payloads keep the generic UDP fallback instead of entering `DnsController`. The controller row does not claim that every port-53 payload is DNS. Route-metadata admission follows the [TCP/UDP distinction](../design/control-plane.md#transparent-ingress).

LAN local-socket precedence applies only to non-53 destinations, independently per transport. Wildcard ownership also requires a full FIB `NOT_FWDED` result, and the non-DNS TCP pure-SYN probe skip remains. Bound `:53` sockets cannot preempt the policy results above. See [DNS ownership](../design/dns.md#dns-ownership-state-machine) for transparent LAN versus native/loopback delivery.

Admission and policy-size limits: [LAN per-source new-flow budget](../design/datapath.md#per-source-new-flow-limit) and [compiled-policy capacity](../design/routing.md#restricted-native-backend).

## Sniffing

honk sniffs only flows that the datapath hands to the control plane. Flows that the TC hooks keep on the native Linux path are never sniffed.

- TCP: honk reads at most 4096 bytes and extracts the TLS SNI or HTTP `Host`. It writes those bytes to the selected outbound before relaying, so sniffing consumes no application data.
- UDP: honk decrypts QUIC v1/v2 Initial packets and extracts the TLS ClientHello SNI.

honk skips sniffing in these cases:

- `dial_mode` is `ip`.
- The datapath handoff is already a final `direct` or `block`.
- The matched rule sets `"must": true`.
- TCP only: three consecutive failures put the destination/outbound signature in a negative cache for ten minutes.

`dial_mode` decides what honk does with a sniffed name; see [Dial modes](./global.md#dial-modes). In `domain` mode the name must first pass a DNS reality check. `sniffing_timeout` is a compatibility key that the control plane does not read. Limits and timeouts are in [Sniffing and flow initialization](../design/control-plane.md#sniffing-and-flow-initialization).

## Policy-routing marks

A `direct` rule may carry a policy-routing mark (internal-model field `mark`; its exact JSON spelling is not yet verified — this page writes `"mark": 512`, the decimal form of `0x200`). The range is `0..=0x3fffffff`; bits `0xc0000000` belong to the datapath, not user policy. Out-of-range or malformed marks reject the configuration; unlike the global mark setting, a malformed direct mark never silently becomes zero. Marks apply to `direct` only, not to proxy or group targets.

`mark` combines with `"must": true` on the same rule, and `route.final` accepts the same marked-direct form in the internal model. The fallback applies after every ordinary rule.

For IPv4/IPv6 TCP and UDP, a nonzero direct mark replaces the global socket-mark payload. It is not OR-ed with `so_mark_from_dae` or `0x100`. On native direct, NFQUEUE-approved direct and userspace direct sockets, honk retains `CLASSIFIED_MARK` (`0x40000000`) alongside this low-30-bit policy payload. For example, a configured `0x200` can appear as `0x40000200`, so Linux policy rules must mask off the reserved bits. A mark of `0` means unspecified: userspace-originated direct sockets use the global mark, while native direct adds no user mark. Proxy carriers, bootstrap and DNS-controller upstreams use the global mark, not a mark from the intercepted traffic rule.

For example, with the global socket mark set to `0x200` (512; see the [global reference](./global.md)), select two externally configured WAN routing tables:

```json
{
  "route": {
    "rules": [
      { "domain_suffix": ["example.net"], "outbound": "direct", "mark": 768 }
    ],
    "final": { "outbound": "direct", "mark": 512 }
  }
}
```

```sh
ip -4 rule add pref 10000 fwmark 0x200/0x3fffffff lookup 100
ip -6 rule add pref 10000 fwmark 0x200/0x3fffffff lookup 100
ip -4 rule add pref 10001 fwmark 0x300/0x3fffffff lookup 200
ip -6 rule add pref 10001 fwmark 0x300/0x3fffffff lookup 200
```

Populate tables `100` and `200` with the family-specific connected and default routes, and configure source addresses, NAT and firewall permissions for each WAN. honk does not manage these tables. LAN native direct marks are applied before the Linux forwarding lookup. A nonzero marked host/WAN direct result uses userspace direct relay, so the new socket performs a marked route lookup. This also applies to `must`, including raw port-53 traffic, and it does not preserve the client's original source socket. `must` still bypasses the DNS controller, and unmarked native `direct` with `"must": true` keeps its source-preserving path. Changing the global mark requires a restart; traffic rules can be reloaded. The compiled policy admits at most 256 distinct nonzero marked `direct` values with `"must": true`, including a marked must fallback. WAN raw UDP/53 carries an immutable mark-table index with its routing generation and never takes a mark from another packet's tuple handoff.

## Geo assets

`geoip` and `geosite` conditions use `geoip.dat` and `geosite.dat`. The engine selects the first existing regular file in this order:

| Priority | Location |
| --- | --- |
| 1 | `$DAE_LOCATION_ASSET/<file>` |
| 2 | `<data_dir>/<file>` |
| 3 | `/var/share/honk/<file>` (`LEGACY_DATA_DIR`) |
| 4 | `./<file>` in the process working directory |
| 5 | `/usr/local/share/honk/<file>` |
| 6 | `/usr/share/honk/<file>` |
| 7 | `/usr/local/share/dae/<file>` |
| 8 | `/usr/share/dae/<file>` |
| 9 | `/etc/dae/<file>` |

See the [global reference](./global.md) for runtime asset resolution. `"geoip": ["private"]` uses a built-in CIDR set and does not require `geoip.dat`.

`private` covers more than RFC 1918 LAN addresses, including CGNAT, loopback, link-local, documentation and multicast ranges:

| Family | CIDRs |
| --- | --- |
| IPv4 | `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32` |
| IPv6 | `::1/128`, `fc00::/7`, `fe80::/10` |

If a referenced geo asset is missing, the engine logs a warning naming the file and starts with that matcher empty. Unused assets do not produce missing-file warnings. An empty geo matcher matches nothing, so a negated `geosite` or `geoip` condition then matches all traffic the rule's other conditions allow. A missing asset therefore widens a negated rule instead of disabling it.

Geosite categories and GeoIP codes are case-insensitive. A geosite code may select an attribute with `category@attr`. Attribute keys compare case-insensitively. Everything after the first `@` is the selector, including any later `@`. When a geosite category is unknown, a GeoIP code is unknown, or a selector matches no entries, honk logs a warning and the matcher matches nothing. Negated rules behave the same way.

## Explicit local rules

honk does not inject interface-address `direct` rules with `"must": true` at startup, SIGHUP/reload, or network events. There is no hidden kernel replacement allowlist: `route.rules` order stays user-authored. honk still observes local interface addresses for topology, ECS, and health events, but never synthesizes routing rules from them. If gateway management should stay native independently of proxy health, add an explicit rule at the intended position in `route.rules`, for example:

```json
{
  "route": {
    "rules": [
      { "ip": ["192.168.50.1", "fd00:50::1"], "not": { "port": ["53"] },
        "outbound": "direct", "must": true }
    ]
  }
}
```

This is optional user configuration, not an inserted rule. It leaves port `53` available for transparent DNS unless another terminal must result takes ownership. Existing non-53 local-socket ownership remains a pre-routing exclusion, including the non-DNS TCP pure-SYN probe skip; the probe uses the packet's current network namespace. There is no unconditional gateway-management reachability guarantee without explicit routing.

With real LAN bindings, honk warns when the compiled rule order cannot confirm unconditional `direct` coverage with `"must": true`. The check covers TCP and UDP destination ports `1–65535` except `53`, on the observed addresses of configured LAN/WAN interfaces; a `direct` fallback with `"must": true` counts as coverage. honk runs the check at startup, after a successful traffic-policy change and on observed network changes. No-op and node-only reloads skip it. honk reconsiders missing interfaces and unavailable addresses once it discovers them.

The warning is advisory: startup, reload, explicit blocking and routing order stay unchanged. Source-, domain- or process-dependent rules and split port coverage can be intentional and still warn as unconfirmed. The check does not prove listener, firewall or end-to-end management reachability.

A broad `"geoip": ["private"], "outbound": "direct", "must": true` rule also bypasses LAN private DNS. If that DNS should be intercepted, add a negated port-53 condition to the rule explicitly; honk does not rewrite the rule. Native `direct` with `"must": true` leaves the original source IP/port untouched by honk, subject to external firewall/NAT. For bypassed-answer projection and the difference from `as_is`, see [DNS source boundaries](../design/dns.md#ingress-paths).

## Fail-closed behavior

When health checking marks an outbound dead, the eBPF datapath normally drops new flows routed to it with `TC_ACT_SHOT`. The configured outbound remains authoritative. A TCP group with one unique leaf and no `final` can still try that proxy so real traffic can prove recovery. A reachable `direct` or `block` keeps an ordinary group's slot open. For exit routes and UDP-capable chains, the current policy must admit a path. A selected `block` reaches userspace for rejection. See [outbound liveness](../design/datapath.md#outbound-liveness).

TCP and UDP destination port `53` are exempt from health drops on LAN ingress and WAN egress. Terminal `must` rules still apply. Other DNS traffic can reach the control plane.

For an outage-tolerant gateway:

- Add an explicit private-network `direct` rule with `"must": true` where appropriate; decide whether it should also bypass private DNS, as described above.
- Point `route.final` at a [`"type": "fallback"` group](./groups.md) containing at least two nodes, not at one node.
- Keep at least one DNS upstream on a direct path.

## Related docs

- [Routing design](../design/routing.md)
- [Global reference](./global.md)
- [Group reference](./groups.md)
