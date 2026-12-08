Changed

- On Android, the eBPF load reuses the kernel BTF read started at process launch instead of reading it again and fully parsing it, which removes tens of MiB from the startup peak on phones, and the early read no longer stays held for the life of the process.
- Tailscale control and DERP connections share one parsed copy of the Mozilla root certificates instead of building their own store of about 150 certificates on every dial and keeping it for the life of the connection.
- Inline `regex:` and wildcard `full:` routing rules are compiled only into their matcher's regex set instead of first one by one; an invalid pattern still fails the router build with the same message.
- Each UDP listener receives into one zeroed buffer of eight 64 KiB slots instead of eight separate buffers, so only the pages datagrams reach become resident; on Android the eight transparent listeners kept about 4 MiB of zero pages resident.
