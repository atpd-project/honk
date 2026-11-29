# Android 6.6 runtime admission

Risk: High. Base: `origin/main`
`467cfa77167ca06e202dfaf1b45d24023d2756b8`; implementation parent:
`1db4e2f426584bba7b48d779452e5331f6a9136e`.

Failing input: the Android NDK binary on GKI 6.6.118. At the base,
`crates/honk-core/src/ebpf/real/attach.rs:38` rejects kernels below 6.12.
The current shared `real/kernel.rs::require_supported` retains that rejection
for both initial attachment and routing publication. Anonymous program loading
now succeeds on the device, but does not exercise those paths.

## Commit and prerequisites

Commit: Admit Android 6.6 while retaining the Linux 6.12 boundary and all
capability, object, attachment and routing-publication checks.

Implement a pure constant platform-floor selector. Production selects it with
`cfg!(target_os = "android")`; no environment override or new feature. Keep
the exact three-field disposable 6.6 guest guard in test builds. Unit tests
cover both platform boundaries, patch releases, higher majors and mismatched
guest markers. Verify the selected production path in the remote NDK build.

Do not apply this change until the complete 6.6 and 6.12 VM gates pass at the
parent, including EXT/link installation, lazy targets, publication preservation,
TCX coexistence/finality and the existing map-in-map grace contracts. The
device's global=1 embedded-object diagnostics have passed for both default
and custom marks; preserve their artifact hashes in `ANDROID-66-EVIDENCE.md`.
The separate 6.1 descriptor test is additional evidence, not a 6.6 substitute.

## Impact and verification

- Changed: shared kernel admission, boundary tests, Android CLI/quick-start
  documentation in English, Simplified and Traditional Chinese, real-eBPF
  rules, changelog and evidence. No config syntax or schema change.
- Checked unaffected: ordinary Linux floor, mock backend, map/packet ABI,
  ownership registration, netd hooks, routing code generation and policy,
  sysctls, NFQUEUE, release builds and packaging.
- Run the relevant unit tests and an Android-floor boundary ablation remotely;
  rebuild with NDK/Bionic and rerun the full kernel gates. No local compilation.
- Then run a timeout-bounded real engine in a device-private network namespace,
  using only owned links, pins, state and loopback peers. A namespace does not
  isolate root-cgroup hooks: sock_ops remains a shared attachment and must be
  verified empty beforehand, restricted by the owned namespace cookie, and
  released afterward. Never replace foreign programs or change SELinux.
- Confirm actual startup/attachment, direct/proxy TCP, UDP/DNS, reload and
  cleanup separately. Program loading and version admission alone establish
  neither forwarding support nor compatibility with every Android 6.6 kernel.

The platform-specific approach received an independent conditional pre-code
approval; the full parent gates remain the condition for implementation.

## Prerequisite fixture repair

The parent run `46258661414` passed userspace tests and the NDK artifact gates,
but the 6.6 real-backend suite had 51 passes and two fixture failures. Before
implementing the floor change, commit the test-only classifier admission and
legacy `optmem_max` corrections described in `ANDROID-66-EVIDENCE.md`, plus the
IPv6 and configured-policy socket evidence. Rerun the complete kernel gates.
These corrections must not change the production listener-admission guard or
permit a global sysctl write outside the exact disposable 6.6 guest.

Run `46260930766` exercises both repaired fixtures successfully, but the new
binary-info link counter reports zero for links created through
`bpf_link_prime`. At `fdc6e75d`, `real/tests.rs` recognizes only
`anon_inode:bpf-link`; upstream v6.6 `kernel/bpf/syscall.c:2972` uses
`bpf_link` for primed links and line 3000 uses `bpf-link` for reopened FDs.
Commit: Recognize both exact BPF-link descriptor names without restoring the
unsafe fdinfo read. Keep all lifecycle/count assertions; their ten failures
in this run are the regression baseline. Rerun the complete remote gates.
Production behavior, link attachment and kernel admission remain unchanged.
