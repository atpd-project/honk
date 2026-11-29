Fixed

- Initialize UDP snapshots with fixed stores to avoid a libc-call spill that exceeds the Linux 6.6 BPF call-stack limit.
