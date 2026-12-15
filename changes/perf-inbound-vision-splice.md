Changed

- Added `VISION_CMD_DIRECT` outer-TLS bypass and Linux `splice(2)` kernel handoff to `honk-inbound` `VLESS+Vision`, with fail-closed `try_into_direct_tcp` state checks on `Tls13RecordStream<TcpStream>` and `VISION_CMD_END` fallback for non-TLS/TLS 1.2 flows.
