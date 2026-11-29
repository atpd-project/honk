Fixed

- Preserve Android netd hooks and identify honk-owned sockets independently of rewritten socket marks, with explicit rejection of unsupported Android routing configurations.
- Preserve Android host network sysctls during WAN-only startup and shutdown.
