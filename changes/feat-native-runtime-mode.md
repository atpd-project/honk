Added

- `GET` and `PUT /api/v1/x-honk/runtime/mode` inspect and switch `clash_mode` using `native-api` alone without requiring `clash-api`.
- Kernel eBPF datapath verification for `dae0peer_ingress` and `tproxy_sk_lookup` inside the isolated `daens` namespace, plus automatic `kprobe`/`kretprobe` fallback for UDP receive tracing when `fentry`/`fexit` trampolines are unsupported (`ENOTSUPP`).
- Expanded `/api/v1/x-honk/datapath/diagnostics` with structured `tc`, `policy`, `udp_trace`, `janitor`, and `backend_selections` views, per-map semantic metadata/thresholds and bounded small-map counts, and live TCP/UDP/sk_lookup/fragment activity telemetry counters.
