Added

- The NDK-built arm64 honk-core admits rooted Android kernels from Linux 6.1, subject to the required runtime capabilities. Ordinary Linux retains its 6.12 floor.
- Android real-eBPF startup now checks the running-kernel BTF, embedded object relocation, root-cgroup multi-program coexistence, TCX availability, and marked socket ownership before changing network state; it refuses exclusive foreign cgroup hooks instead of detaching them.
- Android runtime and instance-lock paths are opened relative to retained directory descriptors, reject symlink components and foreign ownership, and keep the private runtime directory at mode 0700.
