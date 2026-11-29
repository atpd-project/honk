### Fixed

- Isolate WAN parsing, TCP and UDP verifier states in sibling global subprograms
  to address Android 6.6 verifier complexity without changing packet policy.
  Lower-kernel support still requires complete VM and device validation.
