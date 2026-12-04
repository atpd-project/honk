Changed

- Aligned bulk TCP copy buffers and Shadowsocks batching to `8 × 0x3FFF` (`131,064` bytes), deferred Shadowsocks batch-buffer allocations until active I/O, and added `TlsBatchStream` / `ObservedTcp` write coalescing to batch bulk TLS record writes into a single socket write.
- TCP relay wakes only the copy direction whose socket became ready, so an idle TLS side is no longer re-polled on every wake of the other side.
