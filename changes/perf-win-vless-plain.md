Changed

- Switched the non-Linux plain TCP relay (`relay_plain_tcp`) from split `BufReader` + `copy_buf` to direct `copy_bidirectional_with_sizes` with 256 KiB buffers so Windows `vless-plain` overlaps reads and writes without half-split overhead.
- Configured a 512 KiB `SO_RCVBUF` pre-handshake on Windows TCP listeners and outbound/direct sockets (`honk-inbound`, `honk-outbound`, `honk-core`) while leaving `SO_SNDBUF` at Winsock dynamic send buffering defaults.
