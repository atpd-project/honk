Changed

- Startup creates `ROUTE_TRACE_MAP` with the other preallocated LRU maps before the eBPF object loads.
- The packet parser publishes its parsed headers from one shared BPF subprogram, so the verifier checks that copy once per program.
