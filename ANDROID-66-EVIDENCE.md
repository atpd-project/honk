# Android 6.6 repair evidence

Status: 2026-11-29. At `8da0f91b`, all six remote jobs pass and the final NDK
artifact passes isolated forwarding, rule reload and cleanup on the exact
Android 6.6.118 device below. This is a bounded device-local lab result, not
support certification for every vendor kernel. Earlier checkpoints below the
current result are historical, including their then-pending statements.

## Current result at 8da0f91b

[Run 46277678406](https://github.com/CHIZI-0618/honk/actions/runs/46277678406)
passed the same-revision object, Android runtime/config, NDK r29/API 29
build/ELF/package, complete 6.6 and 6.12 VM, and independent 6.1 descriptor
jobs. The 6.1 descriptor job does not establish Android 6.1 datapath support.
The complete 6.6 guest includes 53 real-backend, 100 routing, eight datapath
and 61 netns tests, plus the queue, lifecycle and exact socket selections.

Two independently compiled startup mutants failed exactly one selected test
each in the disposable 6.6 guest. Restoring Android's old `AllowMultiple`
link-create flags produced `bpf_link_create` EINVAL (22); restoring the old
external ownership-probe address produced ENETUNREACH (101). Normal tests
passed after source restoration. These specifically cover `8da0f91b` and
`e9c27453`; they do not retroactively ablate every earlier ownership slice.
The NFQUEUE-default, kernel-boundary and separate phase-0 guard checks also
passed, with the restored normal artifact retained separately from mutants.

| Artifact | SHA-256 |
|---|---|
| Final normal NDK binary | `3c9e9b1bfff7e9848bf23d4a8edf111fe72feb281597d44fb77b0529930d28cf` |
| Normal archive | `af3372b6eafb838f8197c9454782fd87a0b19928191a26301b8d205936a8ac4d` |
| Embedded/external object | `8b1ece572d9ef7ff3fd405ef8c97b746f80699d4ac92f84b4dcb3864cf43d948` |

`BUILD_INFO` identifies source `8da0f91bf644cd782b1aaf8db4190d8f0d2aecd8`,
target `aarch64-linux-android`, NDK `29.0.14206865`, API 29 and features
`ebpf,rprx,clash-api,native-api`. The ELF uses `/system/bin/linker64` and
only `libdl.so`, `libm.so`, `libc.so`. Archive checksums, mutant provenance,
exactly one embedded byte-identical object and the pushed device binary hash
were checked. No local Rust, Cargo or NDK build ran.

### Final-artifact device lab

Run token: `0d4d13716dfd41e19b54e8b1ce26326f`. The device is the OnePlus
PKX110 described below. The engine ran in private network/mount namespaces
with a separate private peer, no external/default route and no diagnostic
route for the old ownership probe. The config omitted `nfqueue_enable`.
API access was explicitly anonymous on private loopback only.

| Check | Actual result |
|---|---|
| Startup | Loopback ownership probe, required sock_ops, internal sk_lookup/TCX and h66w WAN hooks succeeded; compiled routing published. |
| TCP IPv4/IPv6 | Direct controls on ports 18080/18082 and transparent proxy requests on 18081/18083 returned the exact HTTP body `honk-android-66-private-peer`. |
| Proxy provenance | Business flows selected `proxy → lab-socks`, carried transport address `198.18.66.2:1080` and recorded first replies; the independent SOCKS5 peer recorded both target families. |
| UDP IPv4/IPv6 | Ports 19001/19002 returned exact `honk-66-udp`; flows selected `relay → direct`, recorded first replies and successful client delivery. This is userspace direct relay, not SOCKS5 UDP. |
| DNS interception | `lab66.example` returned `198.18.66.2`; flow evidence identifies the intercepted A query, local UDP upstream success and delivery. |
| Block reload | Active generation advanced from `:0` to `:1`; fresh requests to both proxy ports timed out with curl 28/HTTP 000 while direct controls and explicit SOCKS5 requests still worked. |
| Restore reload | Generation advanced to `:2`; both transparent proxy requests succeeded again, with fresh flow IDs and the restored generation's rule 0. |
| Shutdown | The owned engine stopped on TERM, logged `honk-core stopped`, removed dae0, and required no SIGKILL or outer timeout. |
| Host checks | All seven driver exit-status files were zero; before/after invariant and six cgroup-query snapshots matched. Netd hook IDs/flags were unchanged, sock_ops returned to empty, host dae0/h66w were absent and no live process retained the experiment's mount namespace. |
| Pins | Only the intentionally persistent `UDP_DECISION_SEQUENCE` and `ROUTING_GENERATION_SEQUENCE` remained under this run's unique pin root; no daemon map pins remained. |

Evidence was pulled to the local temporary directory
`honk-device-69309723/honk-core-8da0f91b-0d4d13716dfd41e19b54e8b1ce26326f/`,
including payload output, per-flow JSON, three runtime generations, source
configs, peer/engine logs, and before/after/cleanup results. Offline assertions
checked actual leaf selection, first replies, UDP delivery, DNS answers and
restored rule-generation identity, rather than counting API requests or probes
as business traffic. The initial proxy/UDP flow IDs are respectively
`2e69c2a2-e6ac-4b3c-b6e2-a253a1ec8a52`,
`e71851e1-d893-42e5-844d-9fd9d7a00e34`,
`2856441a-6540-4460-81ee-bca4731664d9` and
`c2c3685d-1937-41fc-af4c-4687019fd8c1`.

Two earlier attempts exposed lab errors, not further production defects.
Token `44073f35484a491880d3d4a39e781ebc` reached a running engine but the
script incorrectly required overall API datapath state `active`.
`observation.rs` deliberately retains `unknown` for unverified internal hooks;
the corrected lab requires the real backend, loaded programs, published routing,
all three expected interface attachments and an empty error list, followed by
actual forwarding and block/restore controls. Token
`561dff8e62214ba69defab6713a448f9` passed TCP/DNS but reused BusyBox's UDP
listener after its baseline client. BusyBox connects that socket to its first
sender; persistent `-k` handling is TCP-only. The final lab explicitly stopped
and recreated only its own UDP listeners before the engine test. Both earlier
attempts also shut down cleanly and passed the driver cleanup checks.

### Remaining boundaries

- SELinux stayed Enforcing. No SELinux, netd or foreign hook was changed, and
  no host forwarding, buffer-limit or interface sysctl was written by the lab.
  Compared host snapshots are bounded checks, not a byte-identical snapshot
  of all independently changing device routes, counters or processes.
- Native UDP receive tracing failed optional attachment with errno 524 and
  reported `udp_trace_unavailable`. Forwarding continued. Initial flow traces
  honestly remain partial (`not_instrumented`); restored TCP traces are complete
  only through their observed frontier. Overall API hook health stays unknown.
- Android defaults NFQUEUE to false and disables even explicit requests before
  nftables/NFQUEUE probing. LAN, pname and nonzero direct marks remain rejected;
  required datapath capabilities still fail startup when absent.
- Not tested here: real Wi-Fi/mobile interfaces, raw-IP rmnet, network handover,
  VPN coexistence, hotspot/USB forwarding, external TLS/bootstrap, every proxy
  protocol, sustained load, crash recovery, or another vendor/kernel. Android
  6.1 remains outside the admitted floor; this result covers the exact 6.6.118
  device and the isolated topology only.

## Reproduction and repair

Device: OnePlus PKX110, Android 16/API 36, ARM64,
`6.6.118-android15-8-g93e223c276e7-abogki500782043-4k`.
SELinux remained Enforcing throughout these diagnostics.

At `b4d6069e9a1b8ba3232ff8004922e54292eedbfb`, anonymous loading rejected
`wan_egress_l3` after 1,000,001 processed instructions (limit 1,000,000),
55,708 states and peak 4,802. The other 16 mandatory programs loaded.
The pinned 6.6 VM also rejected this program at the same instruction limit.

`6109f6b71e35a2e112fae6a17613779e0afbbf7e` separates the WAN prelude, TCP
and UDP into sibling global subprograms. `ce0f32eb` independently introduces
userspace registration of honk-owned sockets while preserving netd hooks.

## Artifacts and checks

[Action 46246361712](https://github.com/CHIZI-0618/honk/actions/runs/46246361712)
built the NDK r29/API 29 binary and its embedded same-revision object.

| Artifact | SHA-256 |
|---|---|
| NDK `honk-core` | `145e404cb0f0cb4997851aebe99dfe88458fe29953849158b943077c6b8f4b23` |
| Embedded/external `honk-ebpf` | `8b1ece572d9ef7ff3fd405ef8c97b746f80699d4ac92f84b4dcb3864cf43d948` |

- NDK build, ELF checks, packaging and Android portability tests passed.
  The ELF interpreter is `/system/bin/linker64`; dependencies are `libdl.so`,
  `libm.so` and `libc.so`.
- Object ELF/BTF/global-call checks passed. All 11 report tests ran against
  the real object, including planted local-symbol, cycle and invalid-input cases.
- Static direct-frame-pointer call-chain estimation changed from 512 to 480
  bytes on WAN L2. This estimate is not a verifier stack proof or a benchmark.
- The shipped binary's embedded `android-check` passed with both the default
  mark 256 and custom mark 2097152. All 17 programs loaded with the Android
  ownership global enabled and a nonzero PID. No payload was sent.
- UDP connect changed the marks to `0x000c0094` and `0x002c0094` respectively;
  socket storage retained the current process identity across connect.
- Netd's five hook IDs remained 21/25/26/29/30 with flags zero. Sock-ops was
  empty, and both loopback TCX queries succeeded. These queries attach nothing.
- Host IPv4 and IPv6 forwarding were zero after the checks. No SELinux setting
  was changed. Qdisc counters and network routes can change independently;
  these results do not claim a byte-identical whole-device snapshot.

## Outstanding proof

The first VM job stopped at three new test-fixture compilation errors;
`1db4e2f4` fixes the sentinel width, Aya interface argument and loader-borrow
lifetime. Neither kernel gate ran in that failed job. The remote rerun must
complete the full 6.6/6.12 tests, routing extensions, publication/reload and
socket-storage cases before changing the production floor.

[Action 46258661414](https://github.com/CHIZI-0618/honk/actions/runs/46258661414)
passed the object, Android runtime portability and NDK build/ELF/package jobs.
The 6.6 guest reached the real-backend suite: 51 passed and two failed. The
Android classifier-only fixture incorrectly used the production admission API
without publishing listeners. The existing Linux identity allocation-failure
fixture expected a per-netns `optmem_max`, absent in a private 6.6 netns. Neither
failure is a successful complete gate; routing/netns and 6.12 were not reached.

The next test-only repair initializes classifier readiness directly, matching
existing packet fixtures, without relaxing production admission. For the exact
disposable 6.6 guest only, retain an init-netns `optmem_max` FD before switching
namespaces and restore its original value through that FD on all unwinding exits.
Upstream v6.6 `net/core/bpf_sk_storage.c::bpf_sk_storage_charge` reads the global
`sysctl_optmem_max`; the 6.12 case continues to use only its private netns limit.
The exact lane, expected release, actual release and initial-netns identity are
checked before opening the legacy global control. This is never a device test.

The same 6.6.0 guest reported a kernel UBSAN warning in
`bpf_link_show_fdinfo`: TCX link type 11 indexed a ten-element name table.
The test link counters read every FD's textual info, triggering the old kernel
bug. Replace only those test counters with `BPF_OBJ_GET_INFO_BY_FD` after
selecting `anon_inode:bpf-link` descriptors. Native memory telemetry already
filters for map/program descriptors before reading their info, and does not
read link info. The rerun must preserve the exact link lifecycle assertions
and confirm this warning is gone. No claim about all older vendor kernels
follows from avoiding the diagnostic path.

Real-device engine startup, TCX/EXT attachment, IPv4/IPv6 TCP/UDP/DNS forwarding,
network changes and cleanup remain untested. Behavioral hunk ablations for the
socket-ownership slices remain unrun. The old failing object supplies the WAN
verifier reproduction, not an independent ablation of every earlier initializer.
The original VM socket negative cases require a missing routing descriptor to
fail closed; they do not prove execution of a configured rule for a foreign
socket. The pending test expansion adds IPv6 TCP, unconnected/connected UDP,
then actual direct and block policy publications for missing/foreign identities.
These additional cases are not yet remotely executed.
The production floor remains 6.12 until the lower-kernel gates pass.

[Action 46260930766](https://github.com/CHIZI-0618/honk/actions/runs/46260930766)
passed the object, portability and NDK/ELF/package jobs. In the 6.6 real-backend
suite, the Android IPv4/IPv6 socket-ownership and configured direct/block cases
passed, as did the allocation-failure fixture. No UBSAN warning was present.
The suite still failed: 43 passed and ten link-lifecycle assertions saw zero
links. The binary-info helper filtered for only `anon_inode:bpf-link`, whereas
`bpf_link_prime` creates `anon_inode:bpf_link`. Recognize both exact names,
retain the binary info query and all assertions, then repeat the full gates.
Routing/netns, 6.12 and 6.1 were not reached in this run.

## Prepared device forwarding lab

At `25044130`, the complete remote 6.6 gate is still running in
[Action 46262240377](https://github.com/CHIZI-0618/honk/actions/runs/46262240377).
Its object, Android portability and NDK/ELF/package jobs passed. This is not a
completed VM gate, and the production admission floor remains unchanged.

The exact device again passed the 17 anonymous program loads with Android
socket ownership enabled and default mark 256. Netd hook IDs remain
21/25/26/29/30, flags zero, and sock_ops is empty. These checks attach nothing.

A private network/mount-namespace baseline has verified exact HTTP payloads
over IPv4 and IPv6, UDP echo over both families, and an A-record lookup against
the test-only DNS server. A bounded, address/port-restricted test SOCKS5 peer
also carried IPv4 and IPv6 HTTP payloads to those same private targets. Its
reply alone is not target-connect evidence; the matching HTTP body is required.
After the SOCKS5 baseline, no process retained the experiment's mount namespace
`mnt:[4026536035]`. Host dae0/h66w were absent, IPv4/IPv6 forwarding were zero,
and SELinux remained Enforcing. No honk engine ran in these baseline checks.

The lab now prepares actual-engine TCP proxy and UDP direct-relay evidence,
flow-demand activation and per-flow detail capture before shutdown, a block and
restore reload sequence, and outer finally-based hook/system/namespace checks.
The early Android preflight still has its own literal 6.12 guard; it must use
shared admission when the planned Android floor change is implemented.
# Parent gate result at 25044130

Run `46262240377` completed with the NDK/ELF/package, runtime portability and
same-revision object jobs passing. The complete 6.6 guest passed all 53 real
backend tests, socket registration, receive tracing and the exact TCP/UDP
route-health selections. Its routing suite then blocked in
`fragmented_dns_bad_checksum_drops_without_poisoning_the_queue` and hit the
45-minute step timeout. The watchdog artifact shows a test thread blocked in
`netlink_recvmsg`, not continued verifier work. The guest also reported an
LPM-trie UBSAN warning; this remains an unresolved kernel-specific finding.
Neither the complete 6.6 gate nor 6.12/6.1 gates passed in this run (the latter
two were skipped by the serial job). Production kernel admission is unchanged.

Source comparison of Linux v6.6 and v6.12 `net/netfilter/nfnetlink.c` identifies
the netlink wait: v6.6 does not acknowledge successful BATCH_END, whereas v6.12
does when requested. The owner previously awaited four ACKs for three install
operations and two for one delete operation. The operation-only correction
retains commit-error delivery, which both versions send before operation ACKs.
Remote tests/ablations and complete kernel gates remain pending for this fix.

At `354baea6`, run `46267757099` passed the runtime-portability job, including
the nftables regressions and all three independently reverted behavior hunks.
The old installation count failed with `install with operation ACKs` and
`WouldBlock`; the old deletion count failed with `delete with one operation
ACK` and `WouldBlock`; the old END flag failed the explicit delimiter wire
assertion. Each run selected exactly one failing test and returned test status
101. The independent 6.1 routing-descriptor VM lane also passed. The complete
6.6/6.12 lanes were still running at that checkpoint; the NDK job passed.

The LPM warning is separate from this wait. Static inspection is consistent
with v6.6.0's zero-length `bpf_lpm_trie_key.data[0]` instrumentation: the word
comparison is bounded by the allocated trie data size. Later v6.6.118 and
v6.12 sources use the flexible-array `bpf_lpm_trie_key_u8` instead. This is not
proof that every 6.6 kernel is safe; retain the original warning artifact and
distinguish the 6.6.0 guest from the 6.6.118 Android device. No kernel,
sanitizer, SELinux or isolation setting was changed to hide it.

Run `46267757099` has now completed: 6.12's complete VM gate passed, as did
the independent 6.1 descriptor gate. On 6.6, all 53 real-backend tests, all
100 routing tests, eight datapath tests and the real NFQUEUE contract passed.
The netns suite had 59 passes and two failures. Both failures occur before
their fault assertion: `release_without_storage` reads daens-local
`/proc/sys/net/core/optmem_max`, which does not exist on 6.6. The test-only
repair shares the already guarded init-netns FD fixture used by the identity
allocation-failure test, with RAII restoration on error/unwind/cancellation.
The gate is still failed; later lifecycle selections have not run on 6.6.

## Android optional facilities

Android startup already unconditionally disables requested NFQUEUE before
probing or installing it. The pending default change also sets omitted
configuration to false on Android in both serde and ordinary constructors;
Linux remains true. Explicit values remain source intent. Helper ablation is
checked by the remote NDK compile-time assertion; the two constructor wiring
hunks are statically reviewed, not independently ablated or executed on Android
at this checkpoint. Host config tests and final target compilation are pending.

| Facility | Android policy and evidence boundary |
|---|---|
| NFQUEUE/nftables | Disabled before probe/installation, including explicit true; WAN-local interception needs neither. |
| netd socket identity hooks | Preserved; honk registers its own sockets before I/O instead of competing for the five hooks. |
| LAN/pname/nonzero direct marks | Rejected by the Android config admission contract, including reload. |
| Interface RA/rp_filter and host forwarding/buffer tuning | Android preserves host settings; only owned daens settings may be configured. |
| Native UDP receive tracing | Optional; existing attachment failure reports unavailable/partial evidence without authorizing fabricated observations. |
| TCX, EXT routing, sk_lookup, sock_ops, socket storage and matching BTF | Required; missing capability fails startup/publication. Disabling these would remove interception or ownership proof. |

This inventory does not establish that every vendor kernel supports the required
features. The production floor is still unchanged, and device forwarding remains
pending the complete parent gate and final-artifact admission correction.

## Complete parent gate at 5290055c

[Run 46270883410](https://github.com/CHIZI-0618/honk/actions/runs/46270883410)
passed all six jobs: complete 6.6 and 6.12 VM gates, the independent 6.1
descriptor gate, runtime/config tests, same-revision object build and NDK
build/ELF/package. The old Android NFQUEUE default independently failed with
E0080 and `Android NFQUEUE must default to disabled`; restored source built and
packaged successfully. This proves the target default helper, not independent
execution or ablation of each Android parser constructor wiring hunk.

With the parent condition satisfied, the next slice selects Android 6.6 and
ordinary Linux 6.12 through one constant, shared by initial backend load,
test routing fixtures and Android phase-0 admission. It preserves every
capability and ownership check. The remote boundary, NDK target-selection and
separate preflight-binary ablations are pending. Final-artifact device
forwarding, reload and cleanup are still unverified.

The two new gate scripts were checked with pure in-memory subprocess/path
stubs, not a local build. The independent review found and repaired empty
restored test selection, stale mutant binaries and skipped cleanup on errors.
Runtime behavior and real rebuild hashes still require remote execution.

## Final floor artifact and device startup

[Run 46273264099](https://github.com/CHIZI-0618/honk/actions/runs/46273264099)
at `4dcd33d795006d493f793e3c417a513515eba031` passed all six jobs, including
the complete 6.6/6.12 gates, 6.1 descriptor lane and NDK r29/API 29 build,
ELF checks and package. The Android boundary old-floor mutant failed the
specific boundary assertion; the target-selection mutant failed E0080 with
`Android kernel floor must be 6.6`. Restoring the source rebuilt the exact
normal binary hash without changing its already packaged archive.

| Artifact | SHA-256 |
|---|---|
| Normal NDK binary | `7c138762bdab55c8081d831dd0422f06e99ce03c9f6aecbff4fe4475d039f4d0` |
| Old phase-0 6.12 guard binary | `16de915877665c9841cf268ee1f3eec7b70a61dfc95700701b7d01535e6203dd` |
| Normal archive | `940f06a26e5ead2b6e352af6157c01959ed42a6a07513a45adde000b24ed058e` |

Both downloaded binaries contain exactly one byte-identical copy of the
object with SHA-256 `8b1ece572d9ef7ff3fd405ef8c97b746f80699d4ac92f84b4dcb3864cf43d948`.
Their source commit, source hash and artifact hashes match the separate mutant
provenance; the pushed device copies match their respective binary hashes.

The isolated device runs retained SELinux Enforcing. Run tokens and results:

- `34239445c864474da6dc157f08f1fbff`: the old phase-0 mutant rejected 6.6.118
  with the exact former 6.12 error before pins, daemon hooks or dae0 creation.
- `1e3d723ceec042c0b44ad05b319d9a6f`: the normal binary passed kernel admission,
  then its ownership probe failed `connect` to `1.1.1.1:53` with ENETUNREACH.
  The test namespace deliberately has no external route. No pins remained.
- `fdff0cbe759f458c86abf1596575d1b2`: an explicit diagnostic-only private
  `1.1.1.1/32` route let that no-send probe pass. Startup then failed required
  sock_ops `bpf_link_create` with EINVAL. Aya passed Android's AllowMultiple
  as nonzero link-create flags; Linux 6.6 and 6.12 require zero and enable
  multi-attach internally. This run is diagnosis, not a corrected-artifact test.

Every run compared the same six root-cgroup hook queries before and after:
netd's five IDs and flags were unchanged, and sock_ops returned to empty.
Host forwarding and buffer limits were unchanged, host dae0/h66w were absent,
and no live process retained the captured experimental mount namespace.
The third run retained only the two intentionally persistent sequence pins;
no daemon map pins remained. Its route existed only in the private namespace.
No SELinux, host sysctl, netd program or foreign hook was changed.

The next repair uses a loopback no-send ownership probe and zero cgroup
link-create flags. Each behavior gets an independently compiled old-behavior
mutant in the disposable 6.6 guest. Full gates, target rebuild and final-package
device forwarding/reload/cleanup remain pending for those changes.
