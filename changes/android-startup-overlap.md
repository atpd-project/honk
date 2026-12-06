Changed

- Control-plane preparation runs on its own thread while the eBPF datapath loads, instead of waiting for the load to yield.
- The early preallocated LRU maps are created in parallel, and startup no longer installs the retirement grace map, which waited out an RCU grace period before attaching.
