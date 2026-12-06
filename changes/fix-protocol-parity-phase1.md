Fixed

- Consume the server ready byte in Snell v3 UDP handshakes.
- Accept Go `ParseBool` truthy strings in Hysteria2 `Hysteria-UDP` headers.
- Use `https` and SNI authority for gRPC over REALITY with a `grpc-go` user-agent.
- Encode `HttpObfs` `Sec-WebSocket-Key` with standard Base64.
