# WAN verifier decomposition for Android 6.6

Risk: High. Source base: `origin/main`
`467cfa77167ca06e202dfaf1b45d24023d2756b8`; failing head:
`b4d6069e9a1b8ba3232ff8004922e54292eedbfb`.

The OnePlus Android 16 GKI 6.6.118 unattached load accepts 16 mandatory
programs but rejects `wan_egress_l3` at 1,000,001 processed instructions,
55,708 states and peak 4,802. Its WAN frame is 328 bytes. At the main base,
`crates/honk-ebpf/src/egress.rs::do_tproxy_wan_egress` combines parsing and
TCP/UDP routing in one inlined verifier state space. Fixed-store changes alone
have not resolved this failure.

## Commit and boundaries

Commit: Split WAN parsing, TCP and UDP into sibling global subprograms.

Reuse the LAN extern-C ABI: raw TC context plus `is_l2`, returning only i32
actions or private continuation sentinels. Each global derives a bounded
Ethernet length from `is_l2`; L3 wrappers retain `l3_link_h_len` detection.
Prelude retains the exact parse, fragment/NDP, queue-carrier, VLAN, readiness,
special/local destination, forwarded and mark/self-identity ordering. TCP
owns publisher construction, SYN acquisition, the existing handler and Drop
within one global. UDP owns its tuple fence and handler. The inline dispatcher
calls siblings, never nesting them; wrappers record fragment outcome once.
Preserve the non-TCP/UDP fallback fence even though successful parsing admits
only those protocols. Do not move a Rust reference, Result or publisher across
the global ABI.

No policy, map/struct ABI, marks, helpers, hook, token, lock or userspace loader
change. Existing slot0/slot1 routing globals keep their ABI and remain reachable
from both TCP/UDP. The loader resolves slots from each classifier's BTF/FD.
Keep the independent socket-ownership implementation in its own commit.

## Impact and proof

- Changed: WAN egress function boundaries; object-shape gate and its fixtures;
  changelog. Checked unaffected: routing loader/EXT publication, shared ABI,
  Linux/Android packet decisions and docs describing packet semantics.
- Pre-code independent review approved this design with the conditions above.
- Require both WAN entrypoints to call the three STB_GLOBAL/BTF FUNC_GLOBAL
  siblings directly, with matching BTF.ext entries and no sibling reachability.
  Inspect generated call chains and frame-pointer accesses as static diagnostics;
  these are not a verifier stack proof. Require the actual VM/device verifier to
  accept the <=512-byte stack and <=8 call-depth limits. The object report does
  not automatically gate those limits. Do not infer stack reduction from source
  annotations.
- Build only in the Android Action; run the complete 6.6 and 6.12 VM gates,
  including all routing targets, EXT attach and reload. Repeat all 17 mandatory
  loads on the device without attaching. The failing b4 object is the verifier
  shape ablation; retain explicit gaps for semantic hunk ablation and device
  forwarding. No throughput claim without repeated same-device measurements.
- Never modify SELinux, foreign hooks or host networking during load diagnostics.
  Keep the production 6.12 floor until complete lower-kernel evidence exists.
