Fixed

- Tailscale keeps its DERP connection when a server reports a departed peer with a trailing reason byte, instead of dropping the connection and every packet in flight on it.
- Tailscale no longer starts a WireGuard handshake with every peer in the netmap every 25 seconds; idle and offline peers stay quiet until traffic needs them.
- Tailscale checks mac1 and the per-source handshake rate on UDP WireGuard handshakes before any key exchange, and answers a flooding source with a cookie reply.
