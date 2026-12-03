Added

- `experimental.clash_api.mode_list` declares custom Clash modes after `Rule`, `Global` and `Direct`; the Clash API lists them in `mode-list`, switches to them with `PATCH /configs`, and the mode cache restores them while they are still declared.
- `clash_mode(...)` and `!clash_mode(...)` match the active Clash mode in `routing` rules, in both the eBPF datapath and userspace, and in `dns.routing.request` rules, as in sing-box.
