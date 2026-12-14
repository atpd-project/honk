Changed

- Snell v6 server connections read through a 256 KiB buffer and return consecutive records from one read, while datagram paths keep one record per read.
- The Hysteria2 server uses Cubic congestion control instead of BBRv3, keeping its 256 KiB initial window.
