Added

- Rooted Android devices with Linux 6.12 or newer can run the NDK-built arm64 honk-core binary with the real eBPF datapath.
- Android real-eBPF startup now checks the running-kernel BTF, embedded object relocation, root-cgroup multi-program coexistence, TCX availability, and bypass-mark routing before changing network state; it refuses exclusive foreign cgroup hooks instead of detaching them.
