Changed

- VLESS Vision over TLS reads up to 128 KiB per socket read instead of two reads per TLS record.
- The SS-2022 server reads up to four chunks from the target with one vectored read on Unix.
- Trojan and VLESS over TLS 1.3 cache the server's session tickets, so later handshakes to the same server resume instead of running in full.
- On non-Linux hosts the plain TCP relay uses 256 KiB buffers and allocates them only once a connection carries data.
- The honk_inbound::tls_trace log target, at debug, records each VLESS and Trojan server TLS handshake timeline.
- A Snell inbound client that half-closes its upload no longer ends the relay with a "zero chunk" warning; the download direction stays open.
- The VLESS Vision server relay keeps reading while a write is pending after the padding phase, with 256 KiB buffers as the Trojan relay uses.
- The VLESS Vision client returns every TLS record already buffered above the socket in one read after the padding phase, instead of one record per read.
- On non-Linux hosts the plain TCP relay keeps reading while a write is pending, as the Vision server relay does.
