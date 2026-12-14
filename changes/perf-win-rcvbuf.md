Changed

- Windows mixed and VLESS listeners and outbound/direct TCP sockets set a 512 KiB `SO_RCVBUF` before the handshake, so the negotiated receive window starts larger; `SO_SNDBUF` keeps Winsock dynamic send buffering.
