Fixed

- Pooled TLS connections (Trojan, plain TLS transport and VLESS over TLS) are now checked for a server-side close before reuse, as plain TCP connections already were; a tunnel the server had closed could previously be handed to a new flow.
