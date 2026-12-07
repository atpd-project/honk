Changed

- On Android, startup no longer parses the full kernel BTF in the preflight or the eBPF load when the embedded object needs no CO-RE relocation, which removes tens of MiB of short-lived allocations on phones.
- The kernel UDP receive trace parses the kernel BTF only when the kernel declares its `__skb_recv_udp` target, so ThinLTO kernels that rename it skip the parse.
