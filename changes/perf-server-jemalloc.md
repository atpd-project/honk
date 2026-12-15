Changed

- The standalone `honk` binary uses jemalloc on Unix instead of the system allocator; on musl builds this removes the allocator bottleneck in Hysteria2 and other per-packet server paths.
