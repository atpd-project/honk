# Command-Line Reference

`honk-box` is the sole binary: it runs the engine (`honk-core` is a library crate, not an executable) and carries the management/diagnostic subcommands that used to live in the retired `honk-tool` crate.

## `honk-box run` (engine)

With no management subcommand (or with `run`), `honk-box` loads the JSON configuration, initializes the control plane, and selects either the real eBPF backend or the mock backend.

### Invocation

```text
honk-box [GLOBAL OPTIONS] [run] [OPTIONS] [COMMAND]
```

Global options (accepted before or after the subcommand; see `crates/honk-box/src/cli/mod.rs`):

| Key | Meaning |
| --- | --- |
| `-D`, `--directory DIR` | Create if missing and switch working directory. |
| `-c`, `--config PATH` | JSON configuration file (repeatable; fragments deep-merge). |
| `-C`, `--config-directory DIR` | Directory of `*.json` fragments (repeatable). |
| `--disable-color` | Disable ANSI color output (sets `NO_COLOR`). |

Engine options:

| Key | Default | Meaning |
| --- | --- | --- |
| `-c`, `--config PATH` | Omitted; `/etc/honk/config.json` | Configuration entry file. See [`--config`](#--config). |
| `--log-file PATH` | Omitted; unset | Override `global.log_file` for this engine process. See [`--log-file`](#--log-file). |
| `-b`, `--bpf-object PATH` | Omitted; embedded object | Replace the object embedded by an `ebpf` build; only the real backend reads it. |
| `--bpf-pin-root PATH` | Omitted; `/sys/fs/bpf` | Root for pinned eBPF maps, passed to the real backend. |
| `--disable-timestamp` | Omitted; off | Omit the timestamp from console log lines. See [`--disable-timestamp`](#--disable-timestamp). |
| `-d`, `--debug` | Omitted; off | Use `debug` as the default console filter when `RUST_LOG` gives no valid filter. |
| `--mock-ebpf` | Omitted; off | Use `MockEbpfBackend` instead of loading kernel eBPF. See [`--mock-ebpf`](#--mock-ebpf). |
| `--store file\|db` | Omitted; `file` | Run from the revisions in `<data-dir>/state/honk.db`. See [`--store`](#--store). |
| `--data-dir PATH` | Omitted; `/var/lib/honk` | Data directory holding `state/honk.db`. See [`--data-dir`](#--data-dir). |

`honk-box version` prints the version, environment, and build tags; `-h`/`--help` is available on the engine and diagnostic subcommands.

### --config

```text
honk-box --config /etc/honk/config.json
```

Configuration entry file.

With `--store db`, the file is read only while the db is empty, or by an API import. `mode`, `proxy`, and `delay` also read this path in file mode.

`reload` ignores it and signals the running instance, which reloads its own startup path.

### --log-file

```text
honk-box --log-file honk.log
```

Overrides `global.log_file` for this engine process without rewriting the configuration. Relative paths resolve below `global.data_dir`.

Console logging remains enabled.

While set, SIGHUP ignores changes to the overridden config value unless the effective destination changes.

### --disable-timestamp

```text
honk-box --disable-timestamp
```

Omits the timestamp from console log lines. Use it under systemd or another logger that stamps each line itself.

The file selected by `--log-file` or `global.log_file` keeps its timestamps.

### --mock-ebpf

```text
honk-box --mock-ebpf
```

Uses `MockEbpfBackend` instead of loading kernel eBPF.

If the configuration requests `global.nfqueue_enable: true`, honk logs a warning and disables NFQUEUE staging for this process.

### --store

```text
honk-box --store db --data-dir /var/lib/honk
```

`db` runs from the revisions in `<data-dir>/state/honk.db` and imports `-c` into an empty db. It needs a `native-api` build. See the [configuration db](./api.md#configuration-db---store-db).

### --data-dir

```text
honk-box --store db --data-dir /var/lib/honk
```

Data directory holding the state db, `state/honk.db`. Used by `--store db`, `config export`, and `admin reset`.

With `--store db` the value must equal `global.data_dir`. A file-mode start ignores it.

### Log-level precedence

A valid `RUST_LOG` wins over the other log-level settings. The executable chooses the debug or config default, then calls `EnvFilter::try_from_default_env()`.

The source comment describes the intended order as `--debug` → `RUST_LOG` → `global.log_level` → `info`. The current priority is:

| Current priority | Source | Behavior |
| --- | --- | --- |
| 1 | `RUST_LOG` | A valid tracing filter overrides every default, including `--debug`. |
| 2 | `--debug` | Uses `debug` when `RUST_LOG` is absent or invalid. |
| 3 | `global.log_level` | Used without `--debug` and without a valid `RUST_LOG`. |
| 4 | `info` | Used when `global.log_level` is empty. |

See the [global configuration reference](./global.md) for `log_level`.

Levels carry fixed meanings, so the default `info` stays low-rate:

| Level | Meaning |
| --- | --- |
| `error` | Configured function is lost until an operator acts: activation committed degraded, the process stops, a subsystem stops permanently, or an internal invariant breaks. |
| `warn` | Degraded but running, logged once when the state is entered: a fallback, a resource ceiling, a node or group becoming unavailable, a rejected configuration while the previous one keeps running. A failure repeated per DNS query (SERVFAIL, singleflight saturation) warns at most every 10 seconds. |
| `info` | Start, stop, activation, operator actions and recovery from a warned state. |
| `debug` | Single connection, request and DNS query outcomes, including individual dial and relay failures, and periodic maintenance results. Native flows record the same per-flow outcomes. |

### Subcommands

| Key | Meaning |
| --- | --- |
| `android-check` | Load anonymous kernel programs and inspect Android prerequisites without attaching. See [`android-check`](#android-check). |
| `reload` | Send `SIGHUP` to the process that holds the engine lock. See [`reload`](#reload). |
| `mode` | Write the supplied mode into `experimental.clash_api.default_mode` in the JSON config file. See [`mode`](#mode). |
| `proxy` | Print the requested selection for a group and a node. See [`proxy`](#proxy). |
| `config export` | Write the active configuration revision as one JSON file. See [`config export`](#config-export). |
| `admin reset` | Delete the password-mode administrator from the state db. See [`admin reset`](#admin-reset). |
| `delay` | Time a direct TCP dial to a node. See [`delay`](#delay). |

With `--store db`, `proxy` and `delay` read the active revision and need a `native-api` build; `mode` refuses.

#### android-check

```text
honk-box android-check --so-mark 256
honk-box --bpf-object /data/local/tmp/honk-ebpf android-check --so-mark 2097152
```

Requires a rooted Android build with `ebpf`. `--so-mark` is a decimal integer,
default 256 (`0x100`); choose the mark intended for your configuration. The
command ignores config/database paths and exits after checking. Place parent
options such as `--bpf-object` before `android-check`; `--mock-ebpf` is refused.

It validates object layouts and running-kernel BTF, loads 17 mandatory programs,
queries six root-cgroup hooks and both loopback TCX directions, and checks a
marked UDP socket's identity storage across a loopback connect without sending a
datagram or requiring an external route. This does not test external routing. Each independent
failure is printed, including verifier output, and any failed check gives a
nonzero exit status. Program checks use synthetic comm parameters with IPv6
enabled, namespace ID 0, cookie 1 and `redirect_peer=0`; argv capture and other
runtime parameter combinations remain untested. The Android socket-ownership
branch is enabled with a nonzero PID. Mark rewriting is reported, not treated
as a failure when the socket identity survives.

Maps/programs are anonymous and released on exit. The command creates no pins,
links, namespaces, routes or firewall rules and changes no sysctls or SELinux
settings. The five netd identity hooks are informational; only an exclusive
foreign sock_ops hook is a coexistence failure. It does not
test routing extensions, attachment or forwarding, and does not bypass the
normal runtime kernel floor (Android NDK builds: 6.1; ordinary Linux: 6.12).

Android real startup supports device-local WAN interception only. It rejects
LAN interfaces, positive/negative process-name rules and nonzero direct routing
marks at startup and reload. It registers only honk-owned sockets before I/O
and retains netd's identity hooks. Host forwarding, buffer ceilings and WAN
accept_ra/rp_filter remain unchanged; owned dae0/daens settings are still applied.
Version admission and anonymous loads do not establish Android forwarding
support. Actual engine forwarding, reload and cleanup need separate device
evidence; see [the Android 6.6 evidence](../../../ANDROID-66-EVIDENCE.md).

#### reload

```text
honk-box reload
```

Reads the PID from the locked `/run/honk-core.lock` and sends `SIGHUP`.

It reports successful signal delivery only. The running process later logs `applied` or `rejected`. Mock instances do not own the lock.

A real-datapath process holds the lock for its lifetime, and `reload` verifies that the file is still locked before trusting its PID. Successful `kill(2)` delivery does not mean the candidate configuration passed validation or restart-required checks.

#### mode

```text
honk-box mode <rule|global|direct|CUSTOM>
```

Loads `--config`, resolves the supplied string case-insensitively against `Rule`, `Global`, `Direct` and `experimental.clash_api.mode_list`, assigns the declared spelling to `experimental.clash_api.default_mode`, and validates before rewriting the JSON file.

Only JSON configuration files are supported; the `.dae` dialect parser has been removed.

The command is file-only. It does not contact the running engine or change dial mode. The accepted strings differ from the normal dial-mode values `ip`, `domain`, `domain+`, and `domain++`.

#### proxy

```text
honk-box proxy <group> <node>
```

Checks that the group and node names each exist, then prints the requested selection. It does not check membership.

Nothing is written and no running engine is contacted.

#### config export

```text
honk-box config export --out PATH [--without-secrets]
```

Needs a `native-api` build. Writes the active revision of the configuration db as one JSON file, with listener secrets restored unless `--without-secrets`.

The command reads the db through a query-only connection that opens read-write, whether or not a daemon runs. Closing the connection never checkpoints or deletes `honk.db-wal`. Apart from the `-shm` index SQLite may create, the only write it can cause is rolling back a journal a crash left.

It publishes the file only once it is complete. It creates `PATH` with mode 0600 and refuses an existing file.

#### admin reset

```text
honk-box admin reset
```

Deletes the password-mode administrator from the state db under `--data-dir`, so the next start opens setup again.

Refused while any honk-box engine process, mock mode included, has that state db open.

#### delay

```text
honk-box delay <node> [-u|--url HOST:PORT]
```

Resolves the address, connects over direct TCP and prints the elapsed milliseconds, resolution included. Without `--url`, it uses the node server address. A [proxy chain](./nodes.md#proxy-chains) has no server address of its own, so `delay` refuses one without `--url`.

Resolved addresses are raced at most two at a time, 250 ms apart, and each attempt times out after five seconds.

The dial is not proxied and is not an HTTP URLTest. No running engine is contacted.

### Restart requirements

An exhausted [compiled-routing publication counter](../design/routing.md#synchronous-slots-and-atomic-publication) requires a restart. This is separate from ordinary SIGHUP and DNS runtime reloads.

## Environment variables

| Key | Default | Meaning |
| --- | --- | --- |
| `RUST_LOG` | Omitted; unset | Tracing filter. See [log-level precedence](#log-level-precedence). |
| `NO_COLOR` | Omitted; unset | Console: a nonempty value disables ANSI color. Otherwise color is on only when stdout is a terminal. |
| `HONK_UI_DOWNLOAD_URL` | Omitted; unset | Highest-precedence dashboard ZIP URL; overrides `assets.ui.url`. See [`HONK_UI_DOWNLOAD_URL`](#honk_ui_download_url). |
| `HONK_POOL_DISABLE` | Omitted; unset | Bypass the ready-stream and bare-TCP pools. See [`HONK_POOL_DISABLE`](#honk_pool_disable). |
| `HONK_QUIC_GSO` | Omitted; unset | Force UDP GSO on or off for QUIC outbounds. See [`HONK_QUIC_GSO`](#honk_quic_gso). |
| `HONK_QUIC_BBR` | Omitted; `v3` | Select the BBR implementation behind `congestion_control: bbr`. See [`HONK_QUIC_BBR`](#honk_quic_bbr). |
| `TOKIO_WORKER_THREADS` | Omitted; core count | Tokio worker count. See [`TOKIO_WORKER_THREADS`](#tokio_worker_threads). |
| `HONK_VMLINUX_BTF` | Omitted; `/sys/kernel/btf/vmlinux`, then `/usr/lib/debug/boot/vmlinux` | Raw kernel BTF override for process-name routing and native UDP receive tracing. See [`HONK_VMLINUX_BTF`](#honk_vmlinux_btf). |
| `DAE_LOCATION_ASSET` | Omitted; unset | Directory checked first for `geoip.dat` and `geosite.dat`. |

### HONK_UI_DOWNLOAD_URL

```text
HONK_UI_DOWNLOAD_URL=https://example.org/dashboard.zip honk-box
```

Highest-precedence dashboard ZIP URL with `clash-api`. It overrides `assets.ui.url` when a configured external-UI directory needs downloading.

### HONK_POOL_DISABLE

```text
HONK_POOL_DISABLE=1 honk-box
```

Bypasses both ready-stream and bare-TCP pools and performs fresh dials.

The value is cached on first use. `1` and case-insensitive `true` enable it.

### HONK_QUIC_GSO

```text
HONK_QUIC_GSO=1 honk-box
```

`1` or case-insensitive `true` forces UDP GSO on. Any other value, empty included, forces it off. The value is cached on first use.

Without an override, GSO is enabled by default with batches capped at 16 segments (falling back to single-packet sends when unsupported by the kernel). Set `HONK_QUIC_GSO=0` on PPPoE uplinks that drop trailing GSO segments. On Linux Hysteria2 obfuscation and port-hopping sockets, batches are additionally bounded by the 65,507-byte UDP limit.

### HONK_QUIC_BBR

```text
HONK_QUIC_BBR=v1 honk-box
```

Selects the controller behind the `bbr` congestion setting: TUIC `congestion_control: bbr` and Hysteria2 without an upload rate.

`v3` is BBRv3. `v1` is quinn's original BBR, which ignores loss; quinn-proto 0.11.16+ receivers can abort its uploads on high-BDP paths with `too many gaps in stream buffer`.

The default is `v3`. Other values warn and keep the default.

### TOKIO_WORKER_THREADS

```text
TOKIO_WORKER_THREADS=4 honk-box
```

Tokio's own worker count. `honk-box` builds a default multi-thread runtime, so the count follows the core count.

The value must be a positive integer: `0` or a non-number makes Tokio panic at startup.

Every worker keeps its own allocator heap, so a lower value reduces RSS on many-core gateways. In a lab measurement with 120 connections plus DNS on a 4-core host, RSS was about 85 MiB with 16 workers, 66 MiB with 8, and 60 MiB with 4. CPU differences were within noise.

The relay path runs on these workers, so size the value to the traffic.

### HONK_VMLINUX_BTF

```text
HONK_VMLINUX_BTF=/path/to/vmlinux.btf honk-box
```

Overrides the raw kernel BTF shared by process-name routing and native UDP receive tracing. The file must match the running kernel.

An explicit unreadable or invalid override refuses real-backend startup rather than falling back to another file. TCP ownership proof reads no kernel structures and does not depend on it.

### UDP NFQUEUE

UDP NFQUEUE has no environment-variable switch. It is enabled by default through `global.nfqueue_enable`; set that key to `false` to disable it. See the [global configuration reference](./global.md) and [NFQUEUE design](../design/nfqueue.md).

## eBPF and runtime paths

| Key | Meaning |
| --- | --- |
| eBPF object | Object the real backend loads. See [eBPF object](#ebpf-object). |
| Kernel BTF | Kernel type information for routing and receive tracing. See [Kernel BTF](#kernel-btf). |
| Bypass mark | Exact socket mark for dials, probes, DNS and downloads. See [Bypass mark](#bypass-mark). |
| TPROXY mark | `TPROXY_MARK = 0x08000000`; `global.tproxy_mark` must equal this value. |
| Geo assets | `geoip.dat` and `geosite.dat` search order. See [Geo assets](#geo-assets). |

### eBPF object

With the `ebpf` feature, `build.rs` supplies the object embedded by `include_bytes!`. The `--bpf-object` option replaces those bytes at runtime.

Object-declared `ByName` pinning is refused before probe/loading: rebuild with unpinned maps, leaving pin paths to core. Builds without `ebpf` use the mock backend.

### Kernel BTF

Without an override, honk reads `/sys/kernel/btf/vmlinux`. If that file is unreadable, it reads `/usr/lib/debug/boot/vmlinux` (OpenWrt's `vmlinux-btf` package). Only raw BTF is accepted. For an ELF debug vmlinux, extract its `.BTF` section and point the override at it.

The selected BTF supplies kernel-field offsets, the Aya loader target and receive-trace function signatures. Missing or invalid BTF refuses startup. If kernel argv capture is unavailable, honk can still fall back to the thread `comm`. Android accepts only the running kernel's `/sys/kernel/btf/vmlinux` and has no fallback: on 6.1 the verifier needs the kernel's own BTF to type the TC programs' global subprogram arguments, so a kernel whose build left `.BTF` empty (no `/sys/kernel/btf`, even with `CONFIG_DEBUG_INFO_BTF=y`) cannot run honk.

Native UDP receive tracing additionally needs the in-kernel BTF and ftrace, and degrades without them. An external file does not replace them.

### Bypass mark

`global.so_mark_from_dae` sets the exact socket mark for dials, probes, DNS and downloads. Zero selects the default `0x100`.

Changes require a restart. See [socket marks](./global.md#socket-marks).

### Geo assets

honk searches `DAE_LOCATION_ASSET` first, then `global.data_dir`, legacy `/var/share/honk`, the working directory, `/usr/local/share/honk`, `/usr/share/honk`, `/usr/local/share/dae`, `/usr/share/dae`, and `/etc/dae`. Each candidate must be a regular file.

See the [global configuration reference](./global.md).

## Management and diagnostic subcommands

The former `honk-tool` toolbox is merged into `honk-box` (see `crates/honk-box/src/cli/mod.rs`, `cli/api.rs`, `cli/tool/mod.rs`):

| Subcommand | Meaning |
| --- | --- |
| `check` | Merge `-c`/`-C` JSON sources, validate, and dry-run route/runtime assembly. Parse warnings for ignored or unsupported settings print to stderr; warnings alone keep the exit status 0. |
| `format [-w]` | Pretty-print JSON config fragments (`-w` writes in place). |
| `merge [PATH]` | Deep-merge JSON fragments to PATH or stdout. |
| `version` | Print version, environment, and build tags. |
| `schema` | Print the JSON Schema for the configuration. |
| `rule-set`, `geoip`, `geosite` | Rule-set and offline Geo asset tools (formerly `honk-tool geoip/geosite`). |
| `generate warp-masque` | WARP/MASQUE registration (formerly part of `honk-tool`). |
| `api [--url URL] [--secret SECRET] <status\|version\|outbounds\|reload\|group\|mode\|connection>` | Clash-API client commands. |
| `api ebpf [diagnose\|--deep\|<map-cmd>]` | Pinned-map inspection and health checks (formerly `honk-tool bpf` / `honk-tool diagnose`); Unix + `core` feature only. |
| `api tailscale <status\|set-exit-node\|reauth>` | Tailscale inspection/control (formerly `honk-tool tailscale`); Unix + `core` feature only. |
| `tools <connect\|dns\|fetch\|stun>` | Small network probes. |

Subscription probing formerly exposed as `honk-tool sub` was retired with `honk-tool` and has no current subcommand equivalent; see below.

### Build and deployment

Diagnostics ship in the same `honk-box` binary and release archives as the engine; there is no separate tool to build or copy. `api ebpf` / `api tailscale` require a Unix build with the `core` feature.

### Command families (former honk-tool names)

| Key | Meaning |
| --- | --- |
| `sub` | Retired with `honk-tool`; no current equivalent (see below). |
| `bpf` | Read and decode maps already pinned by the running engine. |
| `diagnose` | Run a read-only engine, network-plumbing, map, and API health check. |
| `geosite` | List, inspect, and reverse-search `geosite.dat`. |
| `geoip` | List, inspect, and longest-prefix search `geoip.dat`. |
| `tailscale` | Query Native API status, switch/clear `exit_node`, trigger `reauth`, or inspect offline `honk.db` public keys. |

Each command family and action has its own `-h`/`--help`.

### Subscription probing (formerly `sub`, retired)

The former `honk-tool sub` command — fetch or parse a subscription and probe TCP-family, URLTest, and supported UDP paths — was retired with the `honk-tool` crate and has **no current subcommand equivalent** in `honk-box` (`honk-box tools` only provides `connect`, `dns`, `fetch`, and `stun`). Subscription bodies are still parsed by the engine's provider loading path; see the [subscription reference](./subscription.md). Node delay probing is available through the Clash/Native API group delay endpoints.

### `api ebpf` (formerly `bpf`)

```text
honk-box api ebpf show <conn-state|redirect-track|domain-routing|routing-handoff>
                   [--ip IP] [--limit N] [--pin-root PATH]
honk-box api ebpf stats [--pin-root PATH]
```

| Key | Default | Meaning |
| --- | --- | --- |
| `show <map>` | Required | Decode one supported pinned map. |
| `show --ip IP` | Omitted; unset | Filter tuple maps by source or destination IP; filter `domain-routing` by its exact IP key. |
| `show --limit N` | Omitted; `50` | Maximum printed entries; `0` means all. |
| `show --pin-root PATH` | Omitted; `/sys/fs/bpf` | Pin root for the selected map. |
| `stats --pin-root PATH` | Omitted; `/sys/fs/bpf` | Pin root for statistics maps. |

| Key | Decoded contents |
| --- | --- |
| `conn-state` | Tuple, outbound, mark, must flag, state, last-seen timestamp, and trace ID. |
| `redirect-track` | Reply-rewrite source/destination, outbound, WAN direction, interface, and last-seen timestamp. |
| `domain-routing` | Learned IP and active-policy domain-predicate bitmap indices, from DNS or sniffed evidence; known-zero entries remain visible. |
| `routing-handoff` | Tuple, pending eBPF-to-control-plane routing result, last-seen timestamp, routing generation, and trace ID. |

#### Snapshot reads

`conn-state`, `redirect-track` and `routing-handoff` are read with `BPF_MAP_LOOKUP_BATCH` and `BPF_F_LOCK`. A kernel without that support fails with `safe external map snapshot requires BPF_MAP_LOOKUP_BATCH ...`. There is no unlocked fallback.

The commands read pins through raw `bpf(2)` without loading programs or attaching hooks. Reads normally require root or suitable BPF capabilities.

`routing-handoff` validates the [handoff ABI](../design/datapath.md#map-inventory) before reading entries. Upgrade the tool with the engine/object.

#### Statistics

`stats` prints each counter below on its own labeled line, the `CONN_STATE_OCCUPANCY` insert/delete gauge, and non-zero per-outbound packet/byte counts.

`BPF_STATS_MAP` must have nine slots. Mixed tool/engine versions fail with `unexpected map layout for BPF_STATS_MAP: expected max_entries=9 found 7` (reversed for an older tool), rather than mislabelling counters. Upgrade the tool with the engine/object.

`stats` requires a readable, genuine `/sys/devices/system/cpu/possible` export. It sizes per-CPU buffers from that mask's population, never the present/online CPU count.

`CONN_STATE_OCCUPANCY` and `OUTBOUND_STATS` must be per-CPU arrays with 4-byte keys and 8-byte and 32-byte values, respectively. An unreadable or invalid CPU list, or incompatible map metadata, fails before per-CPU lookup. There is no guessed CPU-count fallback.

| Key | Canonical label | Counts |
| --- | --- | --- |
| `0` | `udp_conn_overflow` | UDP conn-state insertion failures with no existing tuple. |
| `1` | `tcp_conn_overflow` | TCP conn-state insertion failures. |
| `2` | `redirect_track_insert_failure` | Redirect-track publication failures: map insertion or unavailable preparation scratch. |
| `3` | `routing_handoff_insert_failure` | Routing-handoff publication failures: map insertion or unavailable preparation scratch. |
| `4` | `socket_identity_capture_failure` | Failures to capture or store a socket's process identity. |
| `5` | `tcp_child_proof_storage_failure` | Failures to store an accepted TCP child's ownership proof. |
| `6` | `tcp_publisher_claim_failure` | TCP SYN publisher-claim insertion failures, excluding ordinary same-tuple collisions (`EEXIST`). |
| `7` | `new_flow_rate_limited` | LAN flow attempts dropped by the per-source, per-CPU new-flow limit. |
| `8` | `udp_reverse_learning_suspended` | Reverse UDP learning attempts skipped under conn pressure after a conn-state lookup miss. |

### `api ebpf diagnose` (formerly `diagnose`)

```text
honk-box api ebpf diagnose [--api URL] [--secret TOKEN] [--pin-root PATH] [--tproxy-mark VALUE]
```

| Key | Default | Meaning |
| --- | --- | --- |
| `--api URL` | Omitted; `http://127.0.0.1:9090` | Clash API base URL. See [`--api`](#--api). |
| `--secret TOKEN` | Omitted; `HONK_API_SECRET`, if set | Bearer token for the Clash API. The flag overrides the environment variable. |
| `--pin-root PATH` | Omitted; `/sys/fs/bpf` | Root used for pinned-map presence and statistics reads. |
| `--tproxy-mark VALUE` | Omitted; `134217728` (`0x08000000`) | Expected fwmark in the `daens` policy rule, as a decimal 32-bit integer; hexadecimal input is rejected. |

#### --api

```text
honk-box api ebpf diagnose --api http://127.0.0.1:9090
```

Plain-HTTP Clash API base URL. The port is required, as in `http://panel.example:80`; HTTPS is not supported.

An empty value skips the API check.

The API check has no timeout, so a stalled peer can hang the command. Wrap it in `timeout(1)`, or pass `--api ''` if that risk is unacceptable.

#### Checks

`diagnose` runs `ip`. If `ip` cannot be executed, it exits nonzero before the remaining checks and the summary.

The check is read-only and inspects:

- an engine process named `honk-box`, `honk-core`, `honk`, or `dae`;
- `/var/run/netns/daens` and `/sys/class/net/dae0`;
- the fwmark rule inside `daens`;
- required pinned maps and readable occupancy/overflow statistics;
- a successful HTTP response from `<api>/version`.

#### Results

| Result | Output |
| --- | --- |
| API returns 2xx | `[ok]` followed by the response body. |
| API returns non-2xx | `[FAIL]` followed by the status text. |
| All checks pass | Standard output ends with `diagnose: all checks passed`; exit status `0`. |
| A check fails | Standard output ends with `diagnose: N issue(s) found`; exit status `1` and an error message containing the issue count. |

The statistics check has the same possible-CPU file and pinned-map layout prerequisites as `bpf stats`. A preparation failure prints `[FAIL] map stats read`, contributes to the issue count, and causes a nonzero exit.

### `geosite` and `geoip`

```text
honk-box geosite [--file PATH] list [FILTER]
honk-box geosite [--file PATH] show <category> [--attr ATTR]
honk-box geosite [--file PATH] find <domain>
honk-box geoip [--file PATH] list [FILTER]
honk-box geoip [--file PATH] show <code>
honk-box geoip [--file PATH] lookup <ip>
```

| Key | Behavior |
| --- | --- |
| `geosite list [FILTER]` | List category codes and entry counts; optional filter is a case-insensitive substring. |
| `geosite show <category> [--attr ATTR]` | Print entries in one category. `--attr` keeps entries containing that attribute key, case-insensitively, matching routing's `category@attr` predicate. |
| `geosite find <domain>` | Print full, suffix, keyword, and regex entries that match the domain, grouped by category. |
| `geoip list [FILTER]` | List codes and CIDR counts; optional filter is a case-insensitive substring. |
| `geoip show <code>` | Print every CIDR in one code. |
| `geoip lookup <ip>` | Return every code/CIDR tie at the longest matching prefix. |
| `--file PATH` | Global per-family override for the corresponding `.dat` file. |

An unknown `show` category or code exits nonzero. A `list`, `find`, or `lookup` that matches nothing prints nothing and exits `0`.

Without `--file`, the tool selects the first existing regular file in this order:

1. `$DAE_LOCATION_ASSET/<name>.dat`
2. `/var/lib/honk/<name>.dat`
3. `/var/share/honk/<name>.dat` (legacy root)
4. `./<name>.dat`
5. `/usr/local/share/honk/<name>.dat`
6. `/usr/share/honk/<name>.dat`
7. `/usr/local/share/dae/<name>.dat`
8. `/usr/share/dae/<name>.dat`
9. `/etc/dae/<name>.dat`

The Geo tools do not load a config to discover a custom `global.data_dir`. Output is one record per line. A closed downstream pipe does not cause a panic.

| Command | Line format |
| --- | --- |
| `geosite list` | `CATEGORY ENTRY_COUNT` |
| `geosite show`, `geosite find` | `CATEGORY KIND VALUE [@ATTR ...]`, where `KIND` is `domain`, `full`, `keyword`, or `regexp` |
| `geoip list` | `CODE CIDR_COUNT` |
| `geoip show`, `geoip lookup` | `CODE CIDR` |

### `api tailscale` (formerly `tailscale`)

```text
honk-box api tailscale status [--api URL] [--secret TOKEN] [--config PATH] [--json]
honk-box api tailscale set-exit-node <NAME> <EXIT_NODE> [--api URL] [--secret TOKEN] [--json]
honk-box api tailscale set-exit-node <NAME> --clear [--api URL] [--secret TOKEN] [--json]
honk-box api tailscale reauth <NAME> [--api URL] [--secret TOKEN] [--json]
```

| Key | Default / Env | Behavior |
| --- | --- | --- |
| `--api URL` | `http://127.0.0.1:9080` (`HONK_NATIVE_API`) | Base HTTP URL for the Native API listener. |
| `--secret TOKEN` | `HONK_NATIVE_API_SECRET` | Bearer token passed in `Authorization: Bearer <TOKEN>`. |
| `--config PATH` | omitted | Read-only offline mode for `status`: parses `<PATH>` (`advertise_tags`, `exit_node`, `control_url`) and reads `<data_dir>/state/honk.db` public keys (`machine_public`, `node_public`, `disco_public`) without calling the API or printing `auth_key` or private scalars. |
| `--clear` | `false` | Clear `exit_node` (`{"exit_node": null}`) in `set-exit-node`. |
| `--json` | `false` | Print machine-readable JSON instead of the human-readable summary. |

## Version and compatibility

The CLI and Clash API share a build-time version. Release builds strip the leading `v` from the GitHub tag name (such as `0.1.0-beta.8` for tag `v0.1.0-beta.8`). Local Git builds strip the leading `v` on an exact `v*` tag, or format `<nearest_tag>-<short_hash>` when ahead of the nearest `v*` tag. Without usable Git metadata, the Cargo package version (plus `-<short_hash>` when `HEAD` is known) is used. Git is not required at runtime.

Diagnostics and engine are one binary, so versions always match. Use a BPF object matching the binary; incompatible objects and pinned handoff layouts are rejected under the [datapath ABI contract](../design/datapath.md#map-inventory).

## Related docs

- [Global configuration reference](./global.md)
- [Experimental configuration reference](./experimental.md)
- [Clash API reference](./api.md)
