Fixed

- Keep TCP connection insertion values in typed per-CPU scratch storage to avoid exceeding Linux 6.6's combined BPF call-stack limit.
