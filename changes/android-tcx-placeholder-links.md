Changed

- On TCX kernels, startup creates each interface link with a pass-through placeholder while the programs verify, then swaps in the verified program in place, so attach grace periods no longer follow verification.
