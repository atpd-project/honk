Fixed

- Raise `RLIMIT_MEMLOCK` toward `RLIM_INFINITY` (falling back to the hard limit on `EPERM`) before loading real eBPF programs or maps, preventing map-creation failures on rooted Android shells capped at 64 KiB.
