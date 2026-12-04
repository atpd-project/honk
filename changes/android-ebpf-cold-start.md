Changed

- eBPF startup is faster: the datapath programs no longer contain byte-at-a-time zeroing loops the kernel verifier had to walk, and the preallocated per-CPU `NEW_FLOW_RATE` and `FLOW_EXPIRY_HINT` maps are created in parallel with kernel BTF loading instead of on the loader's critical path. Map types, sizes and new-flow limits are unchanged. Startup interface links are created concurrently, the last one no longer holds up the rest of startup, and `dae0peer` is created inside `daens` instead of being moved there.
