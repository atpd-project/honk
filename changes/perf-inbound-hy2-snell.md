Changed

- Snell v6 server connections read through a 256 KiB buffer and return consecutive records from one read, while datagram paths keep one record per read.
- The Hysteria2 server uses default Cubic congestion control with bounded flow windows (`2 MiB` stream, `12 MiB` connection receive/send) to prevent multi-stream UDP drops and client receive-buffer bloat, plus zero-copy `read_chunks`/`write_vectored` uplinks and 256 KiB `write_chunk` downlinks.
