Added

- Rooted Android devices with Linux 6.12 or newer can run the NDK-built arm64 honk-core binary with the real eBPF datapath.
- Android real-eBPF startup now checks the running-kernel BTF, embedded object relocation, root-cgroup multi-program coexistence, TCX availability, and bypass-mark routing before changing network state; it refuses exclusive foreign cgroup hooks instead of detaching them.
- Android runtime and instance-lock paths are opened relative to retained directory descriptors, reject symlink components and foreign ownership, and keep the private runtime directory at mode 0700.

Fixed

- Android configuration defaults NFQUEUE off; startup continues to disable explicit enablement without probing or installing NFQUEUE/nftables.
- NFQUEUE nftables transactions no longer wait indefinitely for batch-end acknowledgements that Linux 6.6 does not send.
- DNS responses that preserve a question but change its ASCII letter case are accepted.
- Android kernel release suffixes are accepted after either the minor or patch version.
- Android routing descriptor maps retain their BTF metadata so Linux 6.1 can publish them through the map-in-map routing root.
- Packet parse, tuple, and routing scratch are cleared with fixed volatile stores so older Android GKI verifiers do not expand byte-wise `memset` loops across packet branches.
- LAN ingress parsing, TCP, UDP socket probing, and UDP routing use sibling global eBPF frames so Linux 6.6 does not reject their combined stack depth.
