Fixed

- A sing-box style `services` api entry accepts the split `listen` + `listen_port` form, not only the combined `ip:port` string.
- `honk-box check` prints parse warnings to stderr instead of dropping them before logging starts.
- Settings honk-box accepts but does not implement (`ntp`, `certificate`, `network_namespaces`, unknown top-level keys, unknown service types, sing-box ebpf capture keys, action-only route rules) now produce warnings instead of being silently ignored.
- Documentation states the native API default listen address as `127.0.0.1:9080`, matching the code.
