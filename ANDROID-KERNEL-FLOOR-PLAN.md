# Android 6.6 runtime admission

## Android optional kernel facilities

Risk: Medium, configuration default only. At parent `354baea6`,
`honk-config/src/config.rs` defaults NFQUEUE to true in both serde and
`GlobalConfig::default`. Android startup already disables even explicit true
before `honk_nfqueue::preflight`, and existing reload normalization preserves
that process downgrade. Android supports WAN device-local interception, not
LAN NFQUEUE staging.

Commit: Default NFQUEUE off on Android in both config constructors, retain
Linux's true default and the existing Android startup/reload safeguard.
Use one const target-selected default helper with an Android compile-time
false assertion. Update parser tests to cover omitted/explicit values through
dae, JSON, TOML and YAML; explicit and legacy values remain source intent.
Inventory: config constructors/parsers/tests, three global reference pages,
configuration rules, Android changelog and remote config test selection.
Core startup/reload, packet ABI, queue lifecycle and Linux VM gates are checked
unaffected; do not remove NFQUEUE from Linux or add new kernel knobs. Without
a recorded downgrade, default-false startup followed by explicit-true reload
remains restart-required. Explicit true at Android startup still records the
downgrade, so later true requests normalize to false.
The remote NDK build checks the target default. Its ablation restores the
old true helper and must fail the exact compile-time assertion. No local build.
The two constructor wiring hunks require Android-target parser execution or
must remain explicitly static-only, not covered by the helper ablation.
Other optional facilities will be inventoried against their actual fallback;
mandatory TCX, BTF, EXT and socket-assignment failures stay explicit.

## Remaining 6.6 TCP fault fixture

At `354baea6`, run `46267757099` passes the complete 6.12 gate. The 6.6
guest passes real backend, routing, datapath and NFQUEUE, then fails two TCP
fault-injection cases with ENOENT at `tcp_binding.rs:842`. Their shared
`release_without_storage` still reads the per-netns `optmem_max`, which Linux
6.6 does not expose. The earlier identity fault test already handles this
kernel difference with an exact-guest-guarded init-netns FD.

Risk: High for the disposable-VM global sysctl boundary, test-only.
Commit: Share the guarded retained-FD optmem fault fixture between identity
and TCP child-proof tests, restoring the original value on error, unwind and
future cancellation. Retain the legacy FD before creating namespaces, and only
for the two TCP cases needing it. Keep 6.12 on the private daens control.
Share the helper at crate test_support, not between sibling test suites.
Verify pure exact-guest guard negative cases and restoration with an ordinary
temporary file; full 6.6 and 6.12 gates must pass without relaxing any ownership
or fail-closed assertion. Existing ENOENT is the before-change reproduction.
No production behavior or device sysctl changes. No local compilation.

Risk: High. Base: `origin/main`
`467cfa77167ca06e202dfaf1b45d24023d2756b8`; implementation parent:
`1db4e2f426584bba7b48d779452e5331f6a9136e`.

Failing input: the Android NDK binary on GKI 6.6.118. At the base,
`crates/honk-core/src/ebpf/real/attach.rs:38` rejects kernels below 6.12.
The current shared `real/kernel.rs::require_supported` retains that rejection
for initial backend loading and the test routing fixture. Anonymous program loading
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

Run `46270883410` at `5290055c` satisfied this condition: all jobs, including
the complete 6.6 and 6.12 gates, passed before the floor change was implemented.
The repeated independent pre-code review confirmed the bounded platform change
and the phase-0 placement. Native boundary and Android target-selection hunks
are ablated independently; the separate preflight mutant remains a device-only
regression artifact, never the normal package. Local validation uses formatting,
syntax and subprocess stubs only; no local Rust/NDK compilation.

The repeated pre-code review at `25044130` also requires target-specific
compile-time assertions against the literal floors. Both production and test
fallback consume one selected constant; the NDK build must therefore check
the actual Android selection, not just compile an unused pure helper. Preserve
the Linux guest's exact three-field guard and test every mismatched marker
against both platform defaults. Remotely ablate the Android helper branch and
the production target selection separately, restoring each source before the
next build. Neither ablation may alter the guest guard or Linux floor.

The admission inventory also found the Android-only phase-0 guard at
`crates/honk-core/src/ebpf/real/preflight.rs:289` (`25044130`). The actual
startup path from `lib.rs:1226` reaches that literal 6.12 check before backend
attachment. Replace this duplicate with the same `kernel::require_supported`
call used by backend loading and the test routing fixture; otherwise changing the shared floor
would still reject the 6.6 device. Keep this check before object/BTF loading
and every network mutation. The existing device refusal at this guard is the
regression baseline; verify the corrected path with final-artifact startup.

The independent preflight hunk also gets an exact binary ablation: after
packaging the normal NDK binary, temporarily restore only that phase-0 literal
6.12 guard, rebuild remotely and package it under a separate, explicitly named
preflight-ablation artifact with provenance and hashes. Restore original source
bytes in a finally block and rebuild the correct binary. On the 6.6 device,
require the ablated binary to reject at kernel admission before mutation; the
normal binary must pass that same phase and exercise the isolated engine.
Never substitute the ablated artifact for the normal download. For the target
selector ablation, require the NDK compiler's literal-floor assertion to fail,
not an arbitrary compilation error. Packaging and upload consume the normal
dist path and its unchanged hash, not the last temporary target executable.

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

## Independent remote kernel feedback

Risk: Medium, CI-only. At `25044130`, `.github/workflows/android.yml`
serializes the 6.6, 6.12 and 6.1 gates in one job. A failure or timeout in 6.6
skips both other kernels, withholding independent regression evidence.
Commit: Run the three existing kernel launchers in independent matrix jobs.
Keep fail-fast disabled, the complete setup/unit/object gates and the exact
guest guards. Use lane-specific failure artifact names and log paths. Allow
65 minutes for the 6.6 full guest, retain 45 for 6.12 and 15 for 6.1, with a
100-minute setup-inclusive job budget. A timeout is still a failure, never a
test quarantine. Check the workflow structure and exact command/lane mapping;
no production behavior is changed, so packet hunk ablation is inapplicable.
Do not push while the current parent run can still supply evidence.

The independent pre-code review found that the 6.1 launcher depends on the
earlier lanes to create `target/kernel-test-bins.env`. Make it invoke the
existing compiler-only executable preparation itself before booting its guest.
Verify this with the existing preparation stub, shell syntax checks and static
matrix/step-preservation assertions; do not run ignored tests on the host.

## Linux 6.6 nftables transaction acknowledgements

Risk: High. Parent `25044130`; upstream base `467cfa77` has the same
`crates/honk-nfqueue/src/rules.rs` contract. The first fragmented-DNS test
starts NFQUEUE, which installs a three-operation nftables batch and waits for
four ACKs. Linux v6.6 `net/netfilter/nfnetlink.c::nfnetlink_rcv_batch` jumps
directly to commit on BATCH_END and does not acknowledge successful batch
ends. Linux v6.12 acknowledges them. The 6.6 watchdog shows a netlink receive
wait before the listener thread exists; it is not slow packet validation.

Commit: Request and await ACKs only for the nftables operations, preserving the
atomic batch and conservative error handling on both kernels. Request no ACK
on BATCH_END and expect three for installation, one for deletion. Keep BEGIN
without ACK. All ACKs are delivered after commit; commit errors retain their
existing fatal response path. Do not change queue flags, signatures, rules,
producer fencing, teardown order or packet checksums. Update the wire-contract
tests, changelog and evidence, and run the complete 6.6/6.12 guests remotely.
Before implementation obtain independent review of both kernel response paths.
For the changed ACK flag prove the wire-contract assertion rejects the old
flag; for the wait counts use bounded remote regression/ablation against the
real guest, preserving no-ACK-at-END behavior. No local compilation.

Independent pre-code review approved the operation-only protocol after checking
both kernel sources and commit-error delivery order. Use one private
`install_on_socket` constructor to exercise the unchanged production exchange
with a bounded Unix-datagram peer. Its independent wire responses cover initial
ENOENT, three installation ACKs, one deletion ACK, and commit error preceding
successful operation ACKs. The remote unit tests can then ablate both wait
counts separately without leaving a VM blocked. Inventory: change the nft
owner, wire tests, Android workflow unit/ablation gate and changelog; check
unchanged queue/config/core consumers, nft payload expressions, API/packet ABI,
and the documented NFQUEUE fencing/teardown contracts. No user-facing syntax or
documented lifecycle semantics change.

## Ownership probe without an external route

Risk: High, Android startup prerequisite. At Android parent
`4dcd33d795006d493f793e3c417a513515eba031`,
`crates/honk-core/src/ebpf/real/socket_registration.rs:157` connects its UDP
ownership probe to `1.1.1.1:53`. The isolated 6.6.118 device run
`1e3d723ceec042c0b44ad05b319d9a6f` passes kernel admission and then exits with
`Network is unreachable (os error 101)` before attachment. Ownership storage
does not require an external route. This path was introduced on this branch
and is absent from the pinned upstream base `467cfa77`.

Commit: Check Android socket ownership across a loopback UDP connect without
requiring an external route or sending packets. Retain SO_MARK, registration,
post-connect identity validation and every failure. Expose the same function
only to Android and test builds. Extend the existing VM registration test with
a fresh private network namespace, loopback up, a proven ENETUNREACH external
destination and the actual production check; keep the existing exact VM
selection. Inventory: startup and android-check share this function; neither
caller needs a signature change. Map ABI, hooks, socket ownership, Linux
production code, packet routing and namespace lifetime stay unchanged.

Run the complete 6.6/6.12 VM gates and NDK build remotely. Repeat the same
route-isolated device lab with the new final package. The retained parent
binary is the failing old-address control; normal startup must pass this
same prerequisite, followed by forwarding/reload/cleanup checks. No local
compilation, added device default route, SELinux or host sysctl change.
Update the Android evidence/changelog and the three CLI references to state
the local-only probe boundary. Independent plan and actual-diff deep review
are required before committing.

The remote 6.6 lane also prepares an old-address test executable on the host
without executing it: temporarily restore only the destination, compile the
existing exact registration test, copy its uniquely selected executable, then
restore source bytes in finally. The VM launcher passes that optional absolute
path into its guest. The guest first requires the exact ignored test to fail
with status 101, the local-probe assertion and ENETUNREACH, then runs the normal
test and the unchanged full gate. A zero/ambiguous selection or unrelated
failure is not ablation evidence. Other lanes do not consume this executable.
Rebuild the normal executable after restoring the source before guest boot.

## Cgroup link creation flags

Risk: High, required TCP child-proof attachment. On the same parent, the
diagnostic-only run `fdff0cbe759f458c86abf1596575d1b2` adds only a private
`1.1.1.1/32` route for the no-send old probe; it passes phase 0, then fails
`tcp_binding.rs::attach` with `bpf_link_create` EINVAL. Netd hooks and the empty
sock_ops slot are unchanged afterward. The Linux v6.6
`kernel/bpf/cgroup.c::cgroup_bpf_link_attach` rejects nonzero link-create flags,
then internally supplies BPF_F_ALLOW_MULTI. Aya 0.16 passes CgroupAttachMode
directly as link-create flags. This branch selects AllowMultiple on Android
and Single (zero) on Linux, contradicting its existing link-ownership comment.

Commit: Use zero cgroup link-create flags for the required sock_ops link on
Android, matching the existing Linux path and kernel-internal multi-attach.
Remove the platform-specific attach-mode branch; retain Aya link ownership,
all errors, exclusive legacy-slot refusal and the namespace-cookie filter.
Do not modify the skipped Android identity hooks, introduce legacy fallback,
or detach any foreign program. Inventory: tcp_binding attach, initial backend
load and existing attachment/coexistence/lifecycle VM tests; no ABI, routing,
lock ordering or config changes. Update changelog and evidence separately.

Prepare a second independently compiled host mutant restoring nonzero flags
at this one production call, then require the exact existing
`ebpf::real::tests::bare_load_holds_no_tracing_links` to fail inside the 6.6
guest with status 101, one failed test and the exact EINVAL child-proof cause.
The restored common zero-flags implementation must pass the complete 6.6 and
6.12 gates and the final NDK device test. Keep both mutants distinct and
restore original bytes after each compilation. No local compilation.
