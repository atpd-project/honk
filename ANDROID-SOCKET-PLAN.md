# Android socket ownership without netd hook replacement

Risk: High. Base: `origin/main` `467cfa77167ca06e202dfaf1b45d24023d2756b8`;
implementation starts at `b488508593fa2e8728e5613ecf2337c0e41a15df` on `android`.

Failing input: rooted Android 16, GKI 6.6.118. The five identity hooks in
`crates/honk-core/src/ebpf/real/attach.rs` are exclusively owned by netd.
The original exact-mark bypass at `crates/honk-ebpf/src/egress.rs:834`
cannot recognize a socket whose configured `0x100` became `0xc0093` on connect.
These are independent of verifier stack repairs. Never detach foreign programs,
change their flags, or change SELinux.

## Commit sequence

1. Register honk-owned sockets in the existing socket-local identity map before
   network I/O, skip Android's five identity hooks, and reject unsupported Android
   routing configurations at startup and reload.
2. Lower only Android's runtime floor after the complete 6.6 VM gate and actual
   device program loading pass; keep ordinary Linux's 6.12 floor.
3. Record exact-device forwarding and cleanup evidence, fixing failures in their
   owning code rather than relaxing checks.

## Ownership and admission

- Reuse `SOCKET_IDENTITY` and its existing `SocketIdentity` ABI. Write only the
  current PID and an empty process name. Use NOEXIST; accept an existing value
  only when its PID matches, without modifying immutable storage. A borrowed
  live socket FD is consumed synchronously; never retain raw socket FD numbers.
- The outbound utility exposes a process registrar with an owned guard. The
  real Android backend installs it using a duplicate map FD before startup
  networking. Registration failure propagates before connect/send/listener
  publication, independently of best-effort SO_MARK. No backend lock or await
  occurs in registration. Closing registration must fail closed while sockets
  may still encounter hooks; remove it only after hook detachment. Guard drop
  handles failed startup and releases the duplicated map.
- Register util's TCP constructors even with `mark=None`, all util-marked UDP
  sockets (including DNS pool and asis constructors), audit TCP and the host
  `dns.bind` UDP listener. Keep that listener's SO_MARK zero. Do not register
  client sockets or infer their process identities.
- Move subscription prepare/assemble after real backend/registrar readiness but
  before admission. Its background first-fetch work can survive the startup
  grace period, so recording only newly created sockets is insufficient if a
  fetch began before installation. Preserve mock behavior and failure cleanup.
- Check own socket identity in WAN dispatcher before tuple fences, TCP publisher
  and cached conntrack. Preserve earlier queue-carrier drop, unsupported traffic,
  readiness, special destinations and forwarded-traffic handling. No broad skb
  mark mask. Existing exact and classified mark behavior stays in force. Do not
  admit own-PID bypass for any pending queue mark, including ordinary tokens;
  drop an owned pending-mark packet before tuple publication.
  Return TCX PASS for other owned sockets. A default-zero read-only object global,
  enabled only by the Android loader/diagnostic, lets Linux prune this extra
  lookup. Do not add a wrapper frame around dispatcher/conntrack. Recheck actual
  generated stack <=512 and enable the new branch in real program-load gates;
  inlining alone cannot prove the absence of register spills.
- Android skips create/connect4/connect6/sendmsg4/sendmsg6 identity attachment
  and its unused argv probe. Keep root-cgroup sock_ops mandatory and unchanged.
  Diagnostic hook queries report skipped identity hooks as information; sock_ops
  coexistence remains required. The unattached diagnostic still loads every
  listed program, independently of whether startup selects its hook.
- Replace exact mark readback as the Android ownership prerequisite with actual
  socket-storage registration/readback across UDP connect, preserving mark
  rewrite reporting. This sends no payload and attaches nothing.

## Configuration boundary

Before Android real startup preflight and at the shared reload admission boundary,
reject LAN interfaces (including lo), positive and negative process-name routing,
and every nonzero direct rule/fallback mark. Netd still owns policy-routing mark
semantics; socket identity only fixes self-capture. Keep ordinary Linux and mock
configuration behavior unchanged. No new config key, package-name inference,
BoxProxy, APK or Magisk service integration.

## Impact inventory

- Changed: outbound socket utilities and registration lifecycle; core startup,
  Android attach/preflight, audit and host DNS UDP construction; shared reload
  admission; WAN ownership check; Android configuration diagnostics and docs.
- Checked unaffected: existing socket map ABI and unpinned lifetime, conntrack
  state/lock/token transitions, routing generations, NFQUEUE, TCX ownership,
  daens scoped switches and TCP accepted-child proof, Linux attachment semantics.
- daens listeners/accepted sockets/anyfrom replies use dae0peer to host
  dae0_ingress; their forwarded ingress-ifindex excludes WAN classification.
  Host DNS TCP and management accepted sockets keep the existing non-SYN/no-state
  behavior (identity storage is already non-cloned on Linux). Verify actual
  listener responses; stale accepted-tuple authority is an existing separate gap.
- CI: remote unprivileged registrar/config tests, same-revision object/NDK build,
  complete 6.6 and 6.12 VM gates. No local Rust or NDK compilation. Update English,
  Simplified and Traditional Chinese deployment/CLI references and relevant rules.

## Proof and review

Android WAN-only startup must preserve host forwarding, receive/send buffer
ceilings and WAN accept_ra/rp_filter. Skip only those host writes on Android;
retain dae0/daens-owned configuration. The from_wan reply path reinjects at the
original WAN RX using PACKET_HOST and BPF_F_INGRESS, without host forwarding.
Independent pre-code review approved this scope; real IPv4/IPv6 TCP/UDP replies
must still prove that path before an Android forwarding claim.

Test missing storage insertion, same-PID NOEXIST collision preserving a nonempty
name sentinel, foreign-PID collision preserving its value, and propagation of
non-EEXIST insertion errors. Test live-FD authority, install collision, guard
teardown, mark=None TCP and self-owned unmarked UDP coverage. Test Android-only
positive/negative pname, direct rule/fallback mark and LAN rejections, including
reload rejection preserving the active generation. Add an isolated VM case that
populates actual socket storage from userspace while the five identity hooks
have never been attached, and observes WAN bypass before TCP conn state and
incarnation publication; absent/foreign storage must enter the configured
policy, and pending marks must not gain self-bypass. Close and reuse an FD and
prove the new socket has no inherited storage.
Use current failing exclusive-hook/mark diagnostics as the device baseline.
Ablate each behavioral slice remotely; keep unrun ablations explicit. Generated
object stack/complexity and full VM gates remain required after WAN edits.
Before/after device snapshots must preserve foreign hook IDs/flags, routes/rules,
qdiscs/filters, sysctls and SELinux. Build/ELF/load success is not forwarding proof.
No performance claim without repeated same-device measurements.
