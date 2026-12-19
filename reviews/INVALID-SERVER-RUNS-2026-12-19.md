# Invalid `server-*` Benchmark Runs (2026-12-19)

The following archived `server-*` runs on `origin/bench` are **invalid for throughput/latency comparison** because `honk` client `mixed` inbound bypassed the proxy server and connected directly to `127.0.0.1:19999` (`par4_cores_server == 0.0` across all 14 protocols):

| Run | Commit | Protocols Affected | Evidence |
| --- | --- | ---: | --- |
| `server-50283532488` | `3ea78aa890ac15df8498ae72c6a5af9120f0678b` | 14 / 14 | `par4_cores_server == 0.0` on all 14 protocols (flat 7.29–8.06 GB/s ceiling) |
| `server-50317919933` | `f41834830fc199c965cc7ce6e5f246c6e280bfb0` | 14 / 14 | `par4_cores_server == 0.0` on all 14 protocols (flat 4.87–5.48 GB/s ceiling) |

*(Unarchived run `50413498310` was affected by the same bug.)*

## Root Cause (Fixed in `6c245bb6` / `269db01c`)
1. `ci/unified-e2e-stress.py` emitted the removed legacy field `"filters": ["name('target_node')"]` on `selector` groups instead of `"outbounds": ["target_node"]` (fixed in `6c245bb6`).
2. `crates/honk-provider/src/download_route.rs` silently fell back to `Config::builtin_direct_node()` when a non-endpoint outbound tag was not found (fixed to fail closed in `269db01c`).
3. Note: `stress-compare.yml` (eBPF soft-router suite) was **not** affected because empty-filter `selector` groups in `honk-config/src/group.rs` implicitly include the single configured node in each scenario.

## Valid Baseline
Use **`server-50458843868`** (`584176dc`, `par4_cores_server` = `0.59–1.34` cores across protocols) and subsequent runs.
