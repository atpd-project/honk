Fixed

- VPN server bypass re-decides gated UDP flows when the VPN goes down even if the earlier ready-edge retirement failed, and rescans once more after each readiness change so packets routed across the flag update cannot keep a stale bypass.
- VPN server bypass scans connection state on a blocking thread, and its watcher is aborted when shutdown times out.
