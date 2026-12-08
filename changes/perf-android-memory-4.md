Changed

- A Shadowsocks stream allocates its 272 KiB receive buffer already zeroed instead of writing zeros through it, so a connection keeps resident only the pages its reads reach; on Android each such buffer had stayed fully resident for the life of the connection.
- The flow retirement worker grows its batch buffers on demand instead of reserving room for 1,024 retirements at startup, which kept about 400 KiB resident.
