Changed

- Added `TlsCoalescedStream` for BoringSSL inbound TLS streams (`VLESS+TLS`, `VLESS+Vision`, `Trojan`) with lazy 128 KiB post-handshake read-ahead, same-call bulk TLS record write coalescing (`> 16 KiB` writes staged up to 128 KiB), and buffer release on EOF and shutdown while keeping small HTTP keep-alive flows unbuffered.
