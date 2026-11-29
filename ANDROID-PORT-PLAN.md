# Android port plan

Status date: 2026-11-29

## Current checkpoint

`android` at `8da0f91b` passes all six jobs in
[run 46277678406](https://github.com/CHIZI-0618/honk/actions/runs/46277678406),
including NDK/ELF/package and complete 6.6/6.12 VM gates. The downloaded final
NDK binary also passes isolated TCP IPv4/IPv6 through SOCKS5, userspace UDP
direct relay over both families, intercepted DNS, block/restore reload and
graceful cleanup on the connected Android 6.6.118 device. Exact hashes,
flow/generation evidence, optional-feature degradations, safety checks and
unverified cases are in [ANDROID-66-EVIDENCE.md](ANDROID-66-EVIDENCE.md).

The reference inventory below is the original planning snapshot, not current
completion status. Current dispositions superseding its pending entries:

- NDK/Bionic, Android runtime paths, running-kernel BTF admission, FD-owned
  daens lifecycle and host-sysctl preservation are implemented. The isolated
  device path is verified; external TLS/bootstrap and real network changes
  remain open.
- Keep the configured bypass mark. Honk registers its own sockets in native
  socket storage instead of replacing netd's five exclusive identity hooks;
  device hook IDs/flags remain unchanged. LAN/pname/nonzero direct marks are
  rejected. Read-only conflict refusal remains for required sock_ops ownership.
- WAN verifier reductions load on the exact device, and full 6.6 VM routing and
  ownership gates pass. Android's shared startup floor is now 6.6; ordinary
  Linux remains 6.12. The 6.1 descriptor test passes but is not full 6.1 support.
- NFQUEUE/nftables defaults off on Android and is disabled before probing even
  when requested. Host forwarding/buffer/interface tuning is skipped; only
  owned dae0/daens configuration is permitted. UDP receive tracing degrades
  explicitly without blocking forwarding.
- TCX fallback, automatic Android egress selection, complete hook observation,
  Wi-Fi/mobile handover, raw-IP rmnet, VPN and hotspot/USB testing remain open.
  No BoxProxy, APK, Magisk service or musl integration was added.

## Follow-up 6.6 repair: TCP publication initialization

Risk: High. Baseline: `c57d9597418de614eff29c2d1f3c7308a26a7509`.
The GKI 6.6.118 unattached WAN L3 load still processes 1,000,001 instructions.
The log resolves the last byte loop to `publish_fresh_tcp`'s 72-byte ConnState
clear (`crates/honk-ebpf/src/contrack/tcp.rs:344` at upstream `467cfa77`).
Commit: initialize the existing TCP publication scratch with fixed stores.
Reuse the audited aligned volatile initializer before forming the payload borrow;
keep header stores, field values, claims, locks, NOEXIST, occupancy and publication
order unchanged. No map ABI or userspace consumer changes. This follows the UDP
initializer and preserves every payload byte, including reserved padding.
Independent pre-code High review approved this scope. Use the actual c57 failure
as the ablation baseline; require remote object comparison (nine u64 stores,
no byte-loop call, TCP frame <=80, composed stack <=512), device mandatory loads,
NDK build and full 6.6/6.12 VM gates. Do not infer forwarding from program load.

## Follow-up 6.6 repair: absent WAN process-name initialization

Risk: High. Baseline: `cb50691b85b667ae61ecf15128a07eb888749d46`.
The same GKI WAN L3 load still exceeds 1,000,000 processed instructions. The
retained log revisits TCP routing and a 48-byte process-name byte loop; this is
an observed contributor, not a claim that the final logged instruction caused
all state growth. `route.rs:173` at this head resets absent names through memset.
Commit: reuse the existing fixed-store process-name subprogram for WAN routing.
Keep normalization, descriptor features, metadata, rule results and the input
ABI unchanged. LAN already uses this implementation; the canonical test input
still bypasses normalization. No new map, hook, helper or wrapper stack frame.
Independent pre-code review approved this slice. Require remote machine-code
comparison for both WAN callsites (12 u32 stores, no byte loop, stack unchanged),
actual device loads and the complete VM gates. The old object supplies ablation
evidence; do not claim this slice alone resolves total complexity before load.

## Scope and pinned inputs

- Risk: **High**. This work changes privileged startup, eBPF verifier shape,
  attachment ownership, marks, network namespaces, and Android routing behavior.
- Upstream/base: `origin/main` at
  `467cfa77167ca06e202dfaf1b45d24023d2756b8`.
- Android branch at inventory time:
  `9a68aa1eddb18fef114c17d2c50a66ec3ed00f27`.
- Status snapshot: `android` at
  `33ffe29d06ac83381c5358bfce0b309f54d1cfd3`.
  [Run 46118835347](https://github.com/CHIZI-0618/honk/actions/runs/46118835347)
  passed the same-revision eBPF build, Android portability tests, NDK arm64
  build/ELF/package checks, and the complete Linux 6.12 VM datapath gate. This
  is build and Linux-kernel evidence, not Android-device datapath evidence.
- Reference: `Wcoom/honk-android` `main` at
  `e58099d207aab0144e251b804f774c801880235d`; its bundled `src/` and exported
  `patches/honk-android.patch` declare the same `467cfa77` honk base.
- Reference: `V1Eerie/honk4magisk` `main` at
  `78bda0da1428cfd092308b2879892606f0c6f22f`. It is a Magisk/KernelSU
  packaging and device-integration project built from a different honk tag;
  its patches and device reports are evidence to re-derive against this tree,
  not a source tree or service layer to import.
- Failing input at the base: rooted Android GKI 6.1/6.6 running the real eBPF
  backend. `crates/honk-core/src/ebpf/real/attach.rs:38` rejects every kernel
  below 6.12 before capability checks, while
  `crates/honk-core/src/ebpf/real/bindings.rs:1-10` owns only TCX links. On GKI
  6.6, the large TC programs can additionally exhaust the one-million-state
  verifier budget; on GKI 6.1 TCX is unavailable.
- Target outcome: one NDK/Bionic `aarch64-linux-android` honk binary that starts
  without BoxProxy on each **explicitly tested** Android kernel, keeps Android
  netd/vendor state intact, loads the embedded same-revision eBPF object,
  intercepts device-local TCP/UDP, and shuts down without leaving honk-owned
  hooks, links, routes, namespaces, filters, or global settings. GKI 6.1/6.6
  support is not claimed until both have final-artifact device evidence.

## Reference inventory and disposition

The reference patch touches 61 honk files. Items below are the independently
reviewable capabilities behind those hunks; files are not copied merely because
the reference changed them.

| # | Reference capability | Status | Disposition | Proof required before complete |
|---|---|---|---|---|
| 1 | NDK/Bionic userspace build | Current-head NDK/ELF/package and Linux 6.12 VM jobs passed; device runtime open | Keep our NDK r29 implementation; do not import the reference's musl/zig toolchain | Android Action builds, ELF interpreter is `/system/bin/linker64`, and `NEEDED` contains only Android system libraries |
| 2 | Linux syscalls/constants and platform cfg on Android | Implemented; device proof open | Audit and retain the existing branch adaptation | Targeted unit/compile checks plus device startup reaching real-backend initialization |
| 3 | Android CA and private runtime/lock paths | Partial; hardening and device proof open | Replace pathname check-then-open with retained directory-FD `openat`/`mkdirat` ownership; no BoxProxy paths and no Linux runtime detection by filesystem heuristics | Clean-device creation, root-owned 0700 checks, component replacement/weak-permission rejection, one retained lock inode, TLS bootstrap smoke test |
| 4 | Android netd bypass mark candidate (`0x10000000`) | Blocked on exact-device read-only inventory | Keep Linux default `0x100`. Select an Android default only after an exact-device read-only `ip rule`/route/mask inventory and set-mark → connect → `SO_MARK` round trip; configured override remains authoritative | Cover bypass, TPROXY, classified, NFQUEUE, and direct marks; direct DNS/TCP without `ENETUNREACH`; no self-capture loop or vendor-bit collision |
| 4a | Android socket-owned bypass when `skb->mark` is zero | Investigation; reference device report only | Reproduce against this baseline before changing dispatch. TCP/UDP already have socket-storage PID bypass, but storage capture is best-effort. A socket fallback must also account for classified direct sockets and must never override an skb's pending queue carrier. Do not change the configured/default mark | Test-owned pre-WAN classifier clears skb mark while retaining socket mark; exact, non-exact, zero, classified and pending cases; hunk ablation; same-revision object/VM gates; final Android TCP/UDP/DNS without recursive interception |
| 5 | `wan_interface: auto` through Android policy tables | Not implemented | Do not take the first `fib_trie` table. Inventory every eligible active egress and either bind all supported paths or reject ambiguous multi-network/VPN topology; retain explicit interface configuration | Fixed fixtures plus Wi-Fi+cell, VPN/underlying, handover, ifindex reuse, and IPv4/IPv6 device evidence |
| 6 | GKI 6.1/6.6 verifier reductions: volatile zero/copy, scratch snapshots, sibling global subprograms | `parse_slow` volatile-zero slice under remote object verification; remaining slices planned below | Absorb as a semantic-preserving eBPF series, one verifier multiplier per commit. Use a typed scratch-slot API rather than pointer subtraction, initialize `MaybeUninit<T>` before `assume_init`, use byte stores for `[u8; 6]`, and retain the upstream bypass mark and packet decisions | ABI/layout assertions, generated-object call/stack inspection, every shipped program loaded on pinned 6.6 and the target GKI, differential packet-policy tests, and TCP/UDP datapath checks |
| 7 | Minimum-kernel relaxation | Gated; 6.12 floor retained | Keep the 6.12 floor until every required lower-kernel object/map/helper/attach path is probed and tested. Version remains only a deny/floor guard, never positive capability evidence | Final artifact loads every selectable program before admission on each claimed kernel; lazy interface changes cannot discover an unverified variant |
| 8 | TCX fallback to Netlink `clsact`/`cls_bpf` | Deferred pending owned-filter design | Defer until ownership includes `TCA_COOKIE`, a fixed collision-refusing priority/handle, program ID/tag revalidation before replace/delete, and startup recovery of only same-installation stale filters. Never delete `clsact` itself | TCX regressions; fallback attach/replace/verify/detach; foreign-filter replacement; `SIGKILL` fail-safe or bounded supervisor recovery; stale-filter recovery |
| 9 | Routing map-in-map BTF compatibility for 6.1 | Next implementation slice | Absorb with exact map-layout tests | Inner-map creation and routing publication/rollback on a 6.1 kernel |
| 10 | Android root-cgroup legacy-hook coexistence | Read-only refusal implemented; device proof open | **Do not absorb the reference's detach/reattach conversion.** The first support scope is option A: only devices whose required root hooks already permit non-destructive coexistence. Phase-0 performs read-only queries and refuses every legacy/exclusive conflict before side effects. An owned-leaf design, process-name degradation, and any maintenance-time conversion are outside this first port | Before/after foreign program IDs, flags and order stay byte-for-byte unchanged; an exclusive target produces a phase-0 refusal and no dae0, TC, route, sysctl, pin, or filter change |
| 11 | Android self-contained daens/netns lifecycle | Partial; device lifecycle proof open | Reconcile with the existing FD-owned namespace and optional compat mount; do not depend on `/var/run` | Start/stop/restart leaves no duplicate `dae0`, stale namespace mount, route, or rule |
| 12 | DNS QNAME case-insensitive response validation | Implemented; device proof open | Absorb as an independent protocol fix | RFC-derived unit case and device DNS smoke test |
| 13 | Bootstrap DNS retransmit/fallback | Upstream retry/cache present; Android proof open | Absorb only the portions still applicable to this base; preserve one deadline and marked sockets | Deterministic loss/fallback tests and post-network-switch lookup |
| 14 | ARM64 kprobe/kretprobe UDP receive-trace fallback | Deferred; optional degradation accepted | Defer. Forwarding already treats receive tracing as a truthful optional degradation; the reference's vendor-symbol/ARM64 ABI hooks expand risk without being required for the first working datapath | If later requested: symbol/ABI probes, both-family attach failure/cleanup, nested receive, map reclamation, and flow-recorder evidence |
| 15 | Datapath hook observation for cgroup/sk_lookup/TCX/clsact | Deferred until attachment ownership is final | Absorb after attachment ownership is final | Status reports the path actually attached and detects externally removed owned links |
| 16 | Host-tproxy/device-local scope and USB/hotspot behavior | Device-local first scope selected | Keep device-local support explicit. Do not claim hotspot/forwarded traffic until a separate matrix passes | Device-local TCP/UDP first; hotspot/USB is reported as unsupported/unverified rather than silently intercepted |
| 17 | Android Action artifacts and diagnostics | Same-revision object/report retention on object-shape failure confirmed by run 46133548174; runtime diagnostics remain open | Keep the branch-only NDK Action's source/object consistency and artifact metadata; do not run a local full build | Remote build, BTF/layout checks, ELF gates, checksums, artifact upload, and downloadable failure diagnostics |
| 18 | Real-device validation | GKI 6.6.118 startup safely refused at the 6.12 floor; datapath untested | Perform only reversible honk-owned operations; do not change SELinux | Preflight inventory, verifier/attach, direct/proxy TCP, DNS/UDP, network switch, graceful cleanup, foreign-hook equality |
| 18a | Host/global sysctls and socket-buffer ceilings | Not implemented | Inventory `ip_forward`, IPv6 forwarding, per-interface `accept_ra`/`rp_filter`, and `rmem_max`/`wmem_max`. Skip writes unnecessary for device-local mode; every necessary write is explicit, snapshots the original, and conditionally restores only if the value is still honk's | Early-failure, graceful-stop, external-change, and restart evidence; `SIGKILL` recovery limitations documented |
| 18b | Running-kernel BTF | Startup preflight implemented; device proof open | Require readable `/sys/kernel/btf/vmlinux` from the running Android boot before all attach/mutation. Embedded or operator-supplied BTF is not a substitute | Record the running release and `/sys/kernel/btf/vmlinux` identity; reject missing running-kernel BTF before side effects |
| 19 | BoxProxy/boxctl/APK/service integration | Excluded | **Exclude** by user request | None |
| 20 | musl/zig toolchain and prebuilt C++ archives | Excluded | **Exclude**; NDK/Bionic is the required target | None |
| 21 | Doona fork, anonymous-loopback admin escalation, automatic DB/recording changes | Excluded | **Exclude**; unrelated and weakens the existing management boundary | None |
| 22 | Wcoom-specific self-updater and release endpoint | Excluded | **Exclude**; unrelated remote-code/update authority | None |
| 23 | Automatic process migration into `/sys/fs/cgroup/honk` and memory telemetry extensions | Excluded unless required later | **Exclude** unless later proven necessary for the datapath | None |
| 24 | Reference production config, private nodes/assets, and device-specific policy | Excluded | **Exclude**; tests use a minimal documented configuration | None |
| 25 | 16 KiB-page Android executable compatibility | Current NDK artifact has 0x4000-aligned load segments; packaging gate planned | Check every `PT_LOAD` alignment and file/virtual-address congruence before packaging. Keep NDK r29 rather than import the reference's static musl linker workaround | Positive real-artifact check; planted 4 KiB alignment and incongruent-offset failures; empty/truncated input refusal. Execution on a 16 KiB-page device remains untested |
| 26 | Android Private DNS management | Excluded | Do not change system Private DNS settings; distinguish encrypted resolver traffic from transparent port-53 coverage | Device DNS tests use explicit controlled TCP/UDP targets, without claiming interception of DoT/DoH |
| 27 | SELinux, OEM firewall flushing and broad process/resource cleanup | Excluded | Never switch SELinux mode, flush vendor chains, kill unrelated processes, or remove resources by name alone | Before/after device state and ownership checks |

### Device evidence at `598d8e32`

- Artifact from [run 46230557903](https://github.com/CHIZI-0618/honk/actions/runs/46230557903):
  `source_commit=598d8e32c708124126647a1a7c185b62c3840288`, NDK
  `29.0.14206865`, API 29, `aarch64-linux-android`, features
  `ebpf,rprx,clash-api,native-api`. The user-downloaded archive's SHA-256
  matched the GitHub artifact digest; its packaged `SHA256SUMS` also passed.
- The NDK binary has interpreter `/system/bin/linker64` and needs only
  `libdl.so`, `libm.so`, and `libc.so`. All four `PT_LOAD` segments have
  `p_align=0x4000`. This is ELF evidence, not execution on a 16 KiB device.
- OnePlus PKX110, Android 16/API 36,
  `6.6.118-android15-8-g93e223c276e7-abogki500782043-4k`; adb shell is root
  in `u:r:ksu:s0`. SELinux stayed **Enforcing**. Running-kernel BTF is
  readable, cgroup2 and bpffs are mounted. Foreign netd pins exist; their
  actual attachment flags/IDs/order have not yet been queried.
- `--version` and `--help` executed successfully. A minimal real-backend
  configuration used explicit `wlan0`, no LAN, NFQUEUE disabled, no automatic
  sysctl setup, no warm/probe traffic, and an explicit test mark `0x200000`.
  Startup refused with `compiled routing currently requires Linux 6.12 or
  newer (running 6.6.118)` before creating a datapath. This proves the early
  refusal path, not program-load, attach, TCP, UDP, DNS, or proxy operation.
- Before/after snapshots matched for links, routes/rules, wlan0 qdisc/TC,
  forwarding sysctls, SELinux, and absence of honk pins/dae0/compat daens.
  Only the private `/data/local/tmp/honk-test-598d8e32` test directory was
  created; no system network settings were changed.
- Read-only IPv4 `ip route get 1.1.1.1` resolved to wlan0 with no mark, with
  `0x100`, and with `0x200000`; this device has an explicit `0x100/0xfff`
  rule. Therefore the reference's `0x100 -> ENETUNREACH` result is not assumed
  here. A real set-mark/connect/`SO_MARK` round trip remains open. IPv6 route
  lookup returned network-unreachable, and multiple active interfaces make
  network-wide/handover claims premature.

### Next packaging slice: 16 KiB ELF gate

- Risk: **Medium**, CI-only. `ci/build-android.sh` at Android head
  `598d8e32` checks machine, interpreter and dynamic dependencies but does not
  reject 4 KiB-only `PT_LOAD` segments. The reference's Android notes identify
  16 KiB page compatibility as a separate executable-loader requirement.
- Add a narrow ELF64 program-header checker and run it from the NDK build
  script before packaging. Require a nonempty `PT_LOAD` set, power-of-two
  alignment of at least 16384, and congruent file/virtual addresses for every
  segment. Invalid/truncated ELF is an unavailable check, never success.
- Exercise it with the downloaded artifact and independently constructed
  positive/negative ELF headers, including a mixed-alignment object where
  only the final load segment violates the contract. Run those fixtures in
  the branch Action before any Rust build. No local Rust/NDK compilation.
- Commit: `test(android): gate executable page alignment`. Existing NDK
  architecture/interpreter/dependency checks, production eBPF code, runtime
  floor, socket marks and Linux release workflows remain unchanged.
- This adds a check rather than runtime behavior; production-hunk ablation
  does not apply. Planted invalid binaries and a workflow wiring check prove
  the gate rejects its intended violations and cannot pass an empty scan.

### Completed slice: expiry-event instruction shape

- `792b0c7e` in run 46234182757 passed the NDK/ELF/package checks, portability
  suite, unchanged object ceilings, complete Linux 6.12 VM gate, and 6.1 map
  publication gate. The generated expiry function has ten aligned u64 zero
  stores, no libc call or backward branch, and the same 16-byte local stack.
  The only call-graph change is removal of its `memset` edge. Other functions
  remain identical except layout-dependent callback relocations.
- Linux 6.6 still rejects `wan_egress_l2` after 1,000,001 instructions
  (44,975 total states; 4,314 peak). Its final walk passes through a 40-byte
  `ConntrackArgs::set` zeroing loop before entering `__mark_udp_seen`.
  This is progress through one known multiplier, not complete compatibility.

### Active slice: fixed conntrack argument initialization

- Risk: **High**. At `origin/main` `467cfa77`,
  `crates/honk-ebpf/src/contrack.rs:78` assigns `mem::zeroed()` to the
  per-CPU `ConntrackArgs`. The new 6.6 log above shows LLVM's surviving
  40-byte clear loop. Replace only this assignment with the existing fixed
  volatile-zero primitive; assert the existing 56-byte/8-aligned layout.
  All fields are integers/arrays with a valid zero representation. The
  exclusive `&mut self` is initialized before optional routing/MAC/pname
  fields and before downstream readers. Keep all flags and publication rules.
- Commit: `fix(ebpf): clear conntrack arguments with fixed stores`.
  Consumers are TCP and UDP `args.set` calls; `tcp_binding` scratch reuse,
  maps, ABI, kernel hooks, policy decisions and userspace are checked unchanged.
  Existing VM routing/retirement/TCP ownership suites are non-regression
  coverage; no new semantic behavior is claimed. No config/doc contract changes.
- Compare same-toolchain parent and candidate objects: exactly seven u64 zero
  stores at each affected initialization, no new loop, out-of-line zero helper
  or stack frame, unchanged ceilings, and every changed libc caller explained.
  Parent 792b0c7e's object and failing verifier log are the production-hunk
  ablation baseline. Run every mandatory program on 6.6 and the complete 6.12
  VM gate plus NDK build; continue from any next concrete verifier failure.

### CI slice: prepare VM executables before the 6.6 gate

- Risk: **Medium**, CI-only. Currently `run-vm-gate.sh:16-28` is the sole
  producer of `target/kernel-test-bins.env`, which the 6.6 guest consumes.
  Moving the 6.6 workflow step alone would fail on a clean runner.
- Commit: `test(android): run the verifier gate before the full datapath suite`.
  Extract the existing three Cargo invocations and four-executable manifest
  generation into one helper used by the full and 6.6 launchers. Explicitly
  propagate every Cargo failure. Preserve command/feature sets, guest isolation,
  checksums, timeouts and diagnostic uploads, then move 6.6 ahead of 6.12.
- Verify with Cargo stubs and real jq: four unique executables succeed, each
  Cargo failure aborts, missing/empty/ambiguous selections fail. Compare workflow
  step mappings as a multiset and require only the intended ordering change.
  This is extraction/scheduling, so packet-behavior ablation does not apply.
  Exercise the fixture checks in the Android Action before compiling Rust.

### Active CI slice: distinguish loops from block layout

- Risk: **Medium**, static object gate only. Run 46236413602 at `f189d984`
  stopped before VM/NDK: WAN L3 has 258 backward jumps against the 257 cap.
  The parent `792b0c7e` and candidate have identical cyclic control-flow
  components and cycle ranks in every function; WAN L2/L3 each have four
  cyclic components with total rank ten. The extra negative-offset L3 edge
  is acyclic. A jump to an earlier block is not necessarily a loop.
- Commit: `test(android): gate cyclic control flow independently of layout`.
  Keep raw backward-jump counts as diagnostics. Gate the sum of cycle ranks
  `internal edges - vertices + 1` in each cyclic strongly connected component,
  with fixed ceilings measured from parent `792b0c7e`, instead of the old
  raw-offset cap. Unlike component count alone, rank detects an extra cycle
  nested in an existing component. Keep all libc, forbidden-function, BTF,
  global-subprogram and exact-root checks. Do not alter production code.
  Rank is a static complexity proxy: compensating removals or larger loop
  bodies can leave it unchanged, so actual verifier/VM gates remain required.
- Decode per-function instruction successors, skipping `LD_IMM64` payloads,
  treating calls as fallthrough and exits as terminal; reject targets outside
  the function or into a payload. Use iterative graph traversal to avoid a
  Python recursion-limit dependency on large WAN functions.
- Test independently constructed backward acyclic layouts, conditional and
  unconditional loops, self-loops, nested and separate cycles, 64-bit loads,
  and invalid/truncated targets. Require planted cycles to exceed the gate.
  Compare the downloaded parent and candidate, then rerun remote Action.
  This corrects the check's metric; packet-behavior ablation does not apply.

### Next slice: unattached Android kernel diagnostics

- Risk: **High**, privileged object loading with a new CLI contract. At
  `origin/main` `467cfa77`, `crates/honk-core/src/lib.rs:303` exposes the
  engine CLI but has no unattached kernel-check command. Android phase-0 at
  the current branch rejects 6.6 before it can report actual capabilities.
- Add `honk-core android-check --so-mark <decimal>`; default 256 matches the
  existing bypass default. Dispatch it as a subcommand before `run`, without
  reading config, opening the instance lock or database, creating runtime
  directories, or entering/creating a namespace. Honor the existing parent
  `--bpf-object` override; reject mock mode and unsupported build/platforms.
- Validate object layouts and running-kernel BTF, load all 17 mandatory
  programs (including the required `tproxy_sk_lookup`, absent from the old
  16-program helper test) with the comm identity variant and a nonzero
  sock-ops cookie, `tcp_daens_netns_id=0`, and
  report every independent load outcome with verifier errors. Query all six
  root-cgroup hooks (IDs and flags), query TCX support, and perform one marked
  UDP connect/getsockopt round trip without sending a datagram. Report kernel
  version as information, not permission to run below the production floor.
  Each independent check contributes to a final nonzero status on failure.
- Reuse phase-0's existing queries and loading code rather than duplicate raw
  syscalls. All maps/programs are anonymous and FD-owned; no attach, pin,
  sysctl, route, firewall, SELinux, or foreign BPF changes. Do not call the
  production backend constructor or dynamic routing publication. Success is
  capability evidence only, not permission or proof of transparent forwarding.
- Commit: `feat(android): inspect kernel prerequisites without attaching`.
  Consumers: CLI dispatcher/parser, real preflight module, CLI docs in all
  three languages, Android portability test selection. Map ABI, production
  floor, attach/bypass behavior, routing and teardown are checked unchanged.
- Verify parser/error dispatch remotely, including missing config/database
  paths, `--mock-ebpf` refusal and no-ebpf/other-platform refusal. Add a VM
  test of the shared mandatory loader and confirm no new links/root-cgroup
  attachments before/after. Run the NDK Action and then the exact-device
  command with before/after network/foreign-hook snapshots. No local builds.

### Prior plan: Linux 6.6 expiry-event initialization

- Risk: **High**; a kernel-program instruction-shape change, with the event
  bytes, ABI, flow retirement, hint suppression and routing policy unchanged.
  Packaging and socket-mark investigations above are deferred behind this
  reproduced loader failure.
- Failing input: production object at
  `598d8e32c708124126647a1a7c185b62c3840288`, pinned compiler
  `nightly-2026-10-20`, loaded by the mandatory-program fixture on
  `6.6.0-060600-generic` in run 46230557903. `wan_egress_l2` fails at
  `1,000,001` processed instructions, `43,284` total states and `4,473` peak
  states. The final path is `lookup_udp_seen_at -> send_flow_expired ->
  memset`, clearing 64 bytes of a ring reservation with a byte loop.
  Reaching the limit there identifies a removable multiplier, not proof that
  this is the only remaining multiplier.
- At `origin/main` `467cfa77167ca06e202dfaf1b45d24023d2756b8`,
  `crates/honk-ebpf/src/event.rs:69` clears the 80-byte `DaeEvent` with
  `write_bytes` before `assume_init_mut`. Replace only this call with the
  existing alignment-aware fixed volatile-zero primitive. The ring reservation
  is exclusively owned, aligned for `DaeEvent` (8), exactly 80 bytes, and its
  all-zero representation is valid. Initialization completes before any
  reference is formed or event submitted. Keep `send_dae_event` separate until
  independent evidence requires it.
- Commit: `fix(ebpf): initialize expiry events without verifier loops`.
  Inspect the generated `send_flow_expired` function: ten aligned u64 zero
  stores, no new loop or libc call, and no added stack frame. Preserve all
  existing object ceilings and compare per-caller libc counts with the failing
  artifact. The existing byte-safe zero-helper tests already cover this
  primitive; expand the existing IPv4 expiry-hint assertions to include every
  payload field, length and explicit padding as non-regression coverage.
- Impact: `DaeEvent` and its userspace event consumer are checked unchanged;
  event layout constants stay authoritative. `event.rs` and the owning
  `expiry_hints.rs` VM test change. Same-revision Android object, NDK, 6.6
  mandatory-loader and 6.12 full VM gates apply. No map, helper, attach, mark,
  netns, pin, cgroup or configuration contract changes. No end-user API/docs
  change; record the verifier compatibility fix in a new changelog fragment.
- Proof: the existing 6.6 mandatory-loader is already red at the parent; its
  green result is required, or its next precise failure becomes the next
  independent slice. Reverting the one production call must restore the
  `send_flow_expired -> memset` edge; the retained parent artifact is the
  object/verifier ablation baseline. The 6.12 expiry-hint and full VM suites
  verify event bytes, suppression and conservative flow refusal. Ring-full
  failed-reservation behavior is checked unchanged in source, not exercised by
  that fixture. IPv6 event coverage remains unverified. No throughput
  improvement is claimed; no device datapath or
  lower runtime floor is claimed from these checks.

### Next slice: typed routing descriptor for Linux 6.1

- Production scope: only
  `crates/honk-core/src/ebpf/real/routing.rs`. At `origin/main`
  `467cfa77167ca06e202dfaf1b45d24023d2756b8`,
  `publish_routing_descriptor` creates a BTF-less descriptor array and then
  publishes it to `ROUTING_POLICY_ROOT`. Linux 6.1 compares the inner-map BTF
  metadata and rejects the root update with `EINVAL` because the template and
  candidate have different `timer_off` states.
- Create the Android descriptor inner array with a minimal BTF whose key is
  `u32` and whose value is exactly `RoutingPolicyDescriptor`, including the
  structure size, member types, and byte offsets. Do not use the reference's
  untyped fallback on Android: typed BTF load, map creation, descriptor write,
  or root publication failure returns an error.
- Preserve the previously committed descriptor, routing generation, root map,
  program, links, and slot on every failure. The candidate remains locally
  owned until the root update succeeds; normal drop cleanup handles it.
- Add a pure BTF layout/parser regression and a narrowly scoped privileged 6.1
  map-publication fixture that creates only the routing root/template and
  descriptor maps. That fixture proves initial publication, fence
  publication, and failed-publication preservation without loading or
  attaching the production datapath and without relaxing the production 6.12
  runtime floor. The Android Action will run it in a pinned disposable 6.1 VM
  lane before lower-kernel support is claimed.
- Ablation: restoring `RoutingDescriptor::create(1, 0)` must reproduce the 6.1
  `EINVAL`; corrupting any BTF member type/offset must fail the pure layout
  test. Linux 6.12 VM routing publication remains the non-regression gate.

### Next slice: GKI verifier compatibility

- Risk: **High**. This changes kernel packet programs, shared map value layout,
  generated instruction shape, and unsafe initialization. The packet policy,
  marks, routing ABI, map ownership, attachment path, userspace relay, and
  production Linux 6.12 floor are deliberately unchanged.
- Pinned failing input: the `origin/main` object at
  `467cfa77167ca06e202dfaf1b45d24023d2756b8` loaded on Android GKI
  `6.6.118`. The reference recorded `wan_egress_l2` reaching `1,000,001`
  processed instructions with `44,810` total and `4,483` peak states. Our
  reproducible substitute is a checksum-pinned upstream Linux 6.6 disposable
  VM that loads the exact same-revision production object. Its current result
  is unknown: reproduction supplies a local red/green gate; a successful load
  instead supplies only a non-regression lane and leaves the Android GKI log as
  the sole failing verifier input. Either result is supporting verifier
  evidence, not a claim about Android vendor-kernel equivalence.
- Current source multipliers at the pinned base are
  `crates/honk-ebpf/src/egress.rs:771-853` (one inlined WAN dispatcher),
  `egress.rs:646,748` (two UDP `fast_path_decision` tails),
  `ingress.rs:473` (one inlined LAN dispatcher), and
  `maps.rs:279` plus `contrack/{tcp.rs,udp.rs}` (a `ConnState` scratch followed
  by stack construction of the locked flow value). The remaining
  `write_bytes`/`zeroed` sites in `auxiliary.rs`, `contrack*.rs`, `event.rs`,
  `fragment.rs`, `ingress.rs`, `egress.rs`, `route.rs`, `tcp_binding.rs`, and
  `transport.rs` are generated-code candidates, not presumed defects until an
  object/disassembly check shows calls on a shipped TC call chain.
- Commit 1: add a pinned Linux 6.6 VM gate that exact-selects the existing
  mandatory-program loader, loads all ten required TC programs plus five
  cgroup and one sockops program from the same-revision object, and retains
  verifier output on failure. Prove the gate itself by an empty-selection
  failure. If the current object fails, record the exact program,
  processed-instruction, total-state, peak-state, and stack values as the pinned
  ablation baseline. If it loads, record that outcome and do not manufacture a
  failure: the Android GKI 6.6.118 log remains the ablation input and final
  red/green proof needs the device. Do not relax the runtime floor.
- Commits 2a-2c: introduce one alignment-aware fixed-size volatile zero
  primitive, then replace only the existing reset in `parse_slow`, the existing
  whole reset in `parse_fast`, and the existing `Tuples` reset in
  `fill_tuples`, one unsigned commit and one remote object comparison per call
  site. The helper accepts only `Copy` types of 1 through 128 bytes whose
  all-zero bit pattern is valid; its pointer must be non-null, aligned for the
  selected store width, valid for exclusive writes of exactly the type size,
  and unaliased until every volatile store completes. A stronger caller-proven
  field-address modulo additionally requires an even value size. Compile-time
  layout assertions prove the scratch base is four-byte aligned, `ethh` is at
  modulo zero, and the other five selected headers are at modulo two. A prefix
  u16 aligns fixed u32 stores without an unaligned access. Tests cover guarded
  values at alignments 1/2/4/8, both address modulos, and prove that bytes
  outside the value stay unchanged. The slow-path hunk
  preserves its current field set exactly, including the existing `frag_id`
  behavior, rather than widening the reset to the complete scratch value.
  Generated-object gates prove the helper is fully inlined, introduce no
  reachable backward branch, and record the exact per-program/caller
  `memset` delta after each commit. Every excluded `memset` and all `memmove`
  counts stay pinned. Non-aligned copies, redirect scratch, and every other
  Wcoom reset remain separate later changes. These commits do not split
  dispatch or change map layouts.
- Remote object evidence from run 46133548174 at `66a73d42`: the helper was
  fully inlined, every `memmove` count stayed unchanged, and reachable `memset`
  calls fell by one or two on each affected chain. The sole gate failure was
  `wan_egress_l3` backward jumps `257 -> 258`; disassembly showed no new loop,
  but byte-width stores added 84 instructions and changed late basic-block
  direction for a net `+1`. Run 46199332923 reduced that growth to 37
  instructions with two-byte stores but retained the layout-only `+1`; DWARF
  mapped it to `route::capture` error-return blocks, not a new loop. The next
  follow-up uses the compile-time-proven modulo of the same six header resets
  to align fixed u32 stores; it does not touch `route::capture` or relax the
  ceiling.
- Routing-input reset follow-up at `5b50973e`: runs 46209063539,
  46209676714, and 46211644518 isolate two independent object-shape effects.
  Replacing the 48-byte process-name assignment with twelve inline volatile
  u32 stores reduced LAN reachable `memset` from 78 to 74 but raised
  `wan_egress_l2` backward jumps from 260 to 264, all four in that entry
  function. Moving the separate 128-byte `RoutingInput` reset into a private
  subprogram did not reduce the WAN count and raised the LAN UDP routing frame
  from 76 to 80 backward jumps. The next unsigned commit therefore restores
  the whole-input fixed stores to `build_input` and isolates only the
  process-name stores in one private zero-stack subprogram. It must emit one
  local `FUNC_STATIC` with exactly twelve aligned u32 stores and no branch,
  stack access, libc call, clone, or nested call. No ABI, route decision,
  process normalization, ceiling, runtime floor, attachment path, or map
  changes are included. Object ablation must restore each measured regression;
  the 6.1, 6.6, 6.12, and Android GKI load gates remain required because source
  reasoning cannot prove vendor-verifier acceptance of the derived map-value
  pointer across a BPF-to-BPF call.
- Run 46229182976 at `ff29a1db` confirmed the process-name subprogram contract:
  one local `FUNC_STATIC`, twelve aligned u32 stores, no stack, branch, libc, or
  nested call, and matching BTF.ext function info. It reduced LAN L2 backward
  jumps from 300 to 281 and reachable `memset` from 74 to 71, but WAN L2
  remained at 264. The remaining four WAN jumps therefore belong to the
  whole-input volatile expansion. The next unsigned commit restores only
  `RoutingInput::default()` in `build_input`, retains the proven process-name
  subprogram, and removes the now-unused import. It is accepted only if WAN L2
  returns to at most 260, every other backward-jump ceiling holds, LAN
  reachable `memset` stays at most 74 with an explained caller distribution,
  and the lower-kernel load gates pass. No ceiling is raised.
- Run 46229953070 at `818ee137` kept LAN within its limits at 299 backward
  jumps and 73 reachable `memset` calls, but WAN L2 remained at 264. Across the
  five fixed-toolchain objects, WAN returns to its 223-entry/260-total shape
  only when its no-process path retains the original 48-byte array assignment,
  while LAN needs the proven private store subprogram to remain below its
  `memset` ceiling. The next unsigned commit therefore monomorphizes only that
  equivalent clear choice: WAN and canonical routing retain the assignment;
  the two LAN callers use a no-pname wrapper selecting the private subprogram.
  The whole input remains `RoutingInput::default()`. The object must prove the
  unselected branches disappear, WAN cannot reach the helper, LAN reaches one
  zero-stack local helper, WAN L2 returns exactly to 223 entry/at most 260
  total backward jumps, and every existing LAN and libc-call ceiling holds.
- Commit 3: make the conntrack per-CPU scratch value a typed
  `#[repr(C)] ConnSnapshotSlot` whose lock, padding, and `ConnState` exactly
  match `FlowMapValue<ConnState>`. Callers pass the slot itself to map updates;
  they never recover its address by subtracting from `ConnState *`. Before any
  reference is formed or map update is called, volatile stores initialize the
  slot's lock, padding, and every byte of `ConnState`. The only cast is from the
  live map-value pointer to the layout-identical `FlowMapValue<ConnState>` for
  the duration of one map-update call; no second mutable reference exists, no
  reference escapes, and no lookup/update/delete that can invalidate the
  pointer occurs inside that lifetime. Add compile-time size/alignment/offset
  assertions and userspace BTF/map-layout assertions. This commit does not
  change conntrack keys, values, state transitions, capacity, or cleanup.
- Commit 4: merge the two WAN UDP fast-path tails while preserving the cache-hit
  and miss inputs, decision order, mark writes, and error direction. Existing
  packet-policy test vectors must be byte-for-byte identical; ablation restores
  the higher generated instruction count.
- Commit 5: split WAN egress and LAN ingress into sibling global BPF
  subprograms with verifier-stable scalar ABIs. Prelude, TCP, and UDP frames are
  siblings rather than a nested call chain; each input is recovered from the
  existing per-CPU packet scratch after a successful prelude. Object inspection
  must show `BTF_FUNC_GLOBAL`, the expected signatures, maximum composed stack
  depth at or below 512 bytes, and no accidental dead argument.
  `fragment::record` becomes a global subprogram only when object inspection
  shows that its local verification multiplies the selected call states;
  otherwise it stays local. No tail calls, new maps, packet reparsing, or
  attachment changes are introduced.
- Commit 6: mask the volatile process-name write offset only if the pinned 6.1
  load gate reproduces the reference's inverted scalar bounds. The mask must be
  proven equivalent for every admitted offset and is excluded from earlier
  commits so an unneeded workaround can be dropped independently.
- Ablation: before production changes, commit 1 records a fixed object manifest
  for each shipped TC program: reachable libc calls, local/global subprograms,
  composed stack depth, instruction count, and the Linux 6.6 verifier result.
  Each zero replacement is isolated by the preceding incremental object and
  packet-policy baseline; reverting it must restore its exact
  `(program, caller, memset-count)` delta without changing the pinned excluded
  `memset` or `memmove` counts. Fixed packet inputs cover L2/L3, IPv4/IPv6,
  TCP/UDP/ICMPv6, first/later fragments, fast success, fast-to-slow fallback,
  and malformed/unsupported exits, comparing every observable output byte
  (including explicit padding and `frag_id`) before and after. Redirect scratch
  and conntrack scratch each have a
  distinct layout/initialization failure plus their named stack temporary.
  Reverting only the UDP control-flow hunk must restore two generated
  `fast_path_decision` tails. Reverting WAN and LAN global dispatch separately
  must remove their exact `BTF_FUNC_GLOBAL` symbol set and exceed the fixed
  post-change verifier-state/instruction caps recorded by the first successful
  candidate; the caps are then committed as constants, not recomputed from the
  tested object. If upstream Linux 6.6 never reproduces the failure, only the
  object caps and final Android GKI rerun are claimed as verifier ablation.
  Reverting an admitted process-name mask must reproduce its exact 6.1 scalar
  bounds failure; if that failure was never reproduced, commit 6 is omitted.
  Each semantic hunk also replays its existing packet-policy owner tests, even
  when unchanged output is expected. The Linux 6.12 complete VM gate is the
  semantic/lifecycle non-regression test for every commit.
- Final proof remains a rooted Android device using the NDK artifact: all
  selectable programs load, attach, carry direct/proxy TCP and UDP/DNS, survive
  network switching, and clean up honk-owned resources while foreign hooks and
  SELinux remain unchanged. Until then, the result is verifier compatibility
  evidence only, not Android datapath completion.

## Commit sequence

Each imperative below is one unsigned commit. A step is not marked complete from
compilation alone.

1. Document the pinned Android port inventory, exclusions, and validation matrix.
2. Add exact-device phase-0 preflight before every network side effect: parse
   running-kernel BTF, parse and relocate the selected object, query required
   cgroup hook flags/IDs/order, determine TCX versus deferred clsact
   requirements, and
   verify the currently configured mark survives a connect/`SO_MARK` round
   trip. Refuse unsupported or ambiguous results without network mutation.
3. Reconcile Android/Bionic platform and runtime-path behavior already present on
   the branch, removing assumptions not supported by tests.
4. Inventory Android policy rules and masks, select the Android-safe bypass
   mark, and discover netd policy-table interfaces.
5. Snapshot and conditionally restore every Android global network setting the
   device-local datapath proves it still needs.
6. Reshape the eBPF programs for the GKI verifier without changing packet policy
   or shared ABI.
7. Attach exact BTF to Android routing descriptor inner maps and preserve the
   committed generation on every failed publication.
8. Complete lower-kernel object, map, helper, program-load, and attachment
   probes without relaxing the production floor.
9. Add truthful hook observation without converting foreign cgroup programs.
10. Add a cookie/identity-owned `clsact` fallback only after its crash contract is
   implemented; otherwise keep it explicitly deferred.
11. Harden Android bootstrap DNS behavior. Keep the cross-platform QNAME protocol
   fix in its own commit and review boundary.
12. Extend the Android NDK Action with object, ELF, package, diagnostic, and an
    explicit Linux VM dispatch/gap gate.
13. Collect device evidence without changing SELinux or foreign cgroup hooks.
    Any reachable fix returns to its owning commit and repeats review/ablation.
14. Record the exact tested kernels, unsupported topologies, BTF/cgroup
    prerequisites, crash behavior, and operator instructions without BoxProxy.

## Impact inventory

- Kernel/userspace ABI: `honk-ebpf-common`, `honk-ebpf`, real-backend map and
  routing writers, layout tests, embedded object freshness.
- Attachment lifecycle: interface planner, TCX/Netlink binding owner, cgroup and
  sk_lookup links, native datapath observation, cleanup and restart behavior.
- Marks/routing: config default, `DaeParam`, socket marking, policy rules, eBPF
  bypass tests, DNS/bootstrap and all originated outbound sockets.
- Runtime/platform: daemon entry, private lock/run directory, daens FD ownership,
  optional compatibility mount, NFQUEUE downgrade, Bionic socket constants.
- External host state: root cgroup attachments, every sysctl written by daens or
  interface setup, socket-buffer ceilings, policy routes/rules, qdiscs/filters,
  bpffs pins, and running-kernel BTF authority.
- Configuration/docs: `global.so_mark_from_dae` behavior and `wan_interface:
  auto` need matching English, Simplified Chinese, and Traditional Chinese
  reference text if their user-visible contract changes.
- CI: branch-only Android NDK workflow and same-revision eBPF artifact; ordinary
  Linux CI/release workflows are checked unaffected.
- Deliberately left alone: BoxProxy, APK/service management, Doona changes,
  anonymous admin authorization, updater, cgroup memory accounting, musl builds,
  and user/private configuration.

## Device diagnostics at `69309723`

- The NDK artifact from run `46238390543` executed `--version` and
  `android-check` on the same OnePlus 6.6.118 device. An absent external object
  produced an admission error, then all six cgroup, both TCX and SO_MARK
  checks, and exited 1. This verifies continuation after an object-read error.
- Root-cgroup socket identity hooks are exclusive (`flags=0`): create ID 21,
  connect4/6 IDs 25/26 and sendmsg4/6 IDs 29/30. Sock_ops is empty; loopback
  TCX queries succeed. Repeated queries retained the same IDs and flags.
  No hook was detached, replaced or attached.
- UDP connect without sending rewrites default SO_MARK `0x100` to `0xc0093`,
  and explicit `0x200000` to `0x2c0093`. Both fail the existing exact-readback
  prerequisite. An alternative must preserve self-bypass across Android's
  actual socket hooks; changing the version guard alone cannot fix this.
- Embedded-object diagnostics loaded the first six TC variants successfully,
  then reached the 90-second external timeout while checking WAN egress.
  Exit 124 is an incomplete check, not a load success or verifier diagnosis.
  No honk process remained afterward.
- Before/after snapshots matched links, IPv4/IPv6 routes and rules, qdiscs,
  wlan0 TC filters, bpffs names, forwarding and socket-buffer sysctls. SELinux
  remained Enforcing. Only the private root-owned mode-0700 directory
  `/data/local/tmp/honk-test-69309723` and its executable were added.

## Active 6.6 repair: TCP insertion stack

- Risk: **High**. Run [46237508384](https://github.com/CHIZI-0618/honk/actions/runs/46237508384)
  at `9efbb572` passed the object gate, portability tests and NDK packaging,
  but Linux 6.6 rejected `wan_egress_l2`: combined stack 544 bytes for three
  calls, with 916,708 processed instructions. The WAN frame is 328 bytes,
  TCP conntrack is 144, and its callees require at least one 32-byte frame.
  Linux 6.6 rounds them to 352 + 160 + 32. This supersedes the earlier
  complexity failure; it is not a successful lower-kernel load.
- At `origin/main` `467cfa77`, `contrack/tcp.rs::publish_fresh_tcp` constructs
  `FlowMapValue::new(*new_state)` on the stack for NOEXIST insertion. Absorb
  the reference's map-backed insertion idea through a typed snapshot slot,
  without subtracting a header size from a payload pointer. Keep a plain u32
  zero lock prefix, since per-CPU arrays cannot contain a BPF spin-lock type.
- Commit: `fix(ebpf): keep TCP insertion values in typed scratch storage`.
  Assert size/alignment and field offsets against `FlowMapValue<ConnState>`;
  zero the prefix only on fresh TCP publication, keeping the cached TCP/UDP
  paths free of extra stores. Pass the whole typed slot into fresh TCP
  publication and derive payload pointers from its field. Update all TCP/UDP
  snapshot consumers while preserving their lookup/initialization order.
- The snapshot map is anonymous and kernel-private: no userspace map adapter,
  pins or persisted ABI consumes it. Keep live conn-map layout, lock ownership,
  NOEXIST, incarnation checks, TCP/UDP decisions, metrics and failure paths.
  Do not combine a further zeroing rewrite with this stack repair.
- Parent object/log above are the ablation baseline. Compare emitted stack
  frames, call graph and fixed initialization before/after; verify every
  mandatory program on 6.6 and the complete 6.12 VM gate remotely. Keep NDK,
  portability and object ceilings. No local Rust/NDK compilation. Device
  diagnostics and full Android forwarding remain separate evidence gaps.

## Verification policy

### Follow-up 6.6 repair: redirect snapshot initialization

- Risk: **High**. On the OnePlus GKI 6.6.118 device, unattached diagnostic
  loading of the exact `b4885085` object accepts WAN L2 but rejects WAN L3 at
  1,000,001 processed instructions, 51,241 states and peak 4,666. The verifier
  repeatedly walks a 40-byte byte-store clear at scratch offset 48 (map value
  size 240). This is `auxiliary.rs::prep_redirect_to_control_plane`'s
  `RedirectEntry` initialization, `origin/main` `467cfa77` line 581. Its stack
  repair is independently confirmed: maximum generated call chain is 512 bytes.
- Commit: `fix(ebpf): initialize redirect snapshots with fixed stores`.
  Replace only that payload clear with the existing volatile-zero primitive.
  `RedirectEntry` is repr(C), 40 bytes, eight-byte aligned, at scratch offset
  48. Five aligned u64 stores initialize the same bytes before field population.
  Keep header, keys, handoff clears, MAC copies, lock/publication ordering,
  occupancy and failure paths unchanged. No map or userspace ABI changes.
- Compare the remote object's libc call sites, local stack and call chains;
  rerun all 17 mandatory programs on the device without attachment, and the
  complete 6.6/6.12 VM gates remotely. The current object and actual verifier
  failure are the ablation baseline. Existing primitive bounds tests and packet
  policy tests cover byte initialization and unchanged semantics; no local
  compilation or performance claim. Socket ownership work remains separate.

### Follow-up 6.6 repair: UDP scratch initialization

- Risk: **High**. Run `46239196791` at `01c918ea` confirms TCP's frame shrank
  from 144 to 80 bytes, but UDP grew from 128 to 136 after the slot's payload
  moved to offset 8. Linux 6.6 rejects the WAN + UDP + leaf chain at 544
  bytes after 918,077 processed instructions. The generated UDP function spills
  routing flags at FP-136 across its final 72-byte `memset` call.
- Commit: `fix(ebpf): initialize UDP snapshots with fixed stores`.
  Replace only `__mark_udp_seen`'s final payload `write_bytes` with the
  existing volatile-zero primitive. It writes nine aligned u64 zeros before
  the payload borrow, without a libc call or clear loop. Existing 72-byte,
  eight-byte-aligned ConnState assertions and slot offset 8 justify the stores.
- Preserve the preceding UDP claim, final publication, token/state transitions,
  lock and failure ordering. No change to claim's stack temporary, TCP clears,
  policy, marks or persistent maps. Parent object and failing VM log are the
  ablation input. Confirm emitted frame <=128 and chain <=512; then run both
  kernel gates and the NDK build remotely. No throughput claim without a
  same-device measurement; full Android forwarding remains unverified.

### Next verification slice: complete Linux 6.6 VM gate

- Risk: **High**, test-only admission and CI. At `467cfa77`, the backend
  `attach.rs:38` and routing fixture `routing.rs` reject 6.6 before the full
  datapath suite can exercise it. Merely loading mandatory programs cannot
  validate compiled routing publication, retirement, TCX ownership or forwarding.
- Commit: `test(android): exercise the complete datapath on Linux 6.6`.
  Centralize these two version checks. Production builds retain 6.12; only
  `cfg(test)` may select 6.6 when the lane is exactly `android66-full` and the
  expected and actual full kernel releases both match the existing pinned
  `6.6.0-060600-generic`. No production environment escape or Cargo feature.
  Preserve all existing VM-only fixture guards unchanged.
- Upgrade the existing checksum-pinned 6.6 guest launcher to execute the same
  complete guest script as the 6.12 lane, with its required four executables,
  routing-test object, 4 GiB RAM and 45-minute timeout. Retain its working
  `--force-9p` boot option, independent full 6.12 gate and 6.1 publication gate.
  Adjust failure-log paths and total job budget. No host execution of ignored
  tests and no local compilation.
- Pure admission fixtures cover 6.6/6.12 boundaries and absent, wrong-lane,
  wrong-expected and wrong-actual releases. CI performs production compilation
  independently, so a test-only bypass cannot lower the shipped floor.
  Guest selection remains exact and nonempty; all full-gate failures remain red.
- Upstream v6.6 `kernel/bpf/syscall.c::maybe_wait_bpf_programs` synchronously
  calls `synchronize_rcu()` for map-in-map updates; this supports testing the
  already pinned 6.6.0 kernel instead of building a new 6.6.118 guest. It is
  source evidence, not proof of an OEM kernel. 6.6.0 disables redirect_peer;
  the exact device's enabled branch needs separate coverage.

- No local full Rust/NDK build: this machine is intentionally excluded because
  it can hang. Compilation and packaging run in the `android` branch Action.
- The first production code change is phase-0 preflight and startup reordering.
  BTF/object admission, cgroup coexistence, TC attachment-path selection and
  mark viability complete before `setup_daens_namespace`, sysctl writes, link or
  namespace creation, routes/rules, qdiscs/filters, pins, or admission. Every
  intermediate commit preserves that no-side-effect failure boundary.
- Safe local checks are limited to diff review, formatting of edited text, and
  lightweight source/static checks that do not compile the workspace.
- Android/GKI behavior requires the rooted device. Before and after each
  attachment test, record foreign cgroup program IDs/flags/order, qdisc/filter
  cookies/slots/program IDs, relevant sysctls, routes/rules, links/namespaces,
  and pins. Stop on ambiguous ownership. Never alter SELinux.
- Each behavior hunk gets an ablation that fails when the production hunk is
  removed. Verifier-shape changes also record processed instructions and
  same-device TCP/UDP throughput, latency, CPU and drop counters before/after.
- The final NDK artifact must load all variants and actual attach/map paths
  before claiming a kernel supported. A build-only Action is not runtime proof.
- Linux real-eBPF VM coverage remains a separate gap unless its disposable VM
  lane is explicitly dispatched for the exact Android head. Required report
  text when unavailable: **eBPF VM tests: not run (needs Linux root or a VM; CI
  runs them)**. The last clause may be used only with a linked run for this head.
- Final documentation updates the applicable repository rules plus English,
  Simplified Chinese, and Traditional Chinese support/limitations, BTF, cgroup,
  marks, clsact/crash, deployment, and test instructions.

