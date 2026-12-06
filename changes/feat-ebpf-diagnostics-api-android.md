Added

- `GET /api/v1/x-honk/datapath/diagnostics?detail=summary|deep` reports datapath flags, kernel counters, per-CPU map occupancy with janitor-watermark pressure and, in `deep` mode, the loaded programs and maps.
- `GET /api/v1/datapath?detail=full` reports `conn_state` occupancy and lists the cgroup, `dae0peer_ingress` and `tproxy_sk_lookup` attachments.
