Changed

- Snell v6 server connections read through a 256 KiB buffer and return consecutive records from one read, while datagram paths keep one record per read.
