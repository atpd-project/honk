//! Single owner of the TCX links on configured interfaces.
//!
//! The backend holds the loaded TC program FDs and one owned link per
//! `(ifindex, direction)`. [`apply`] turns one validated [`InterfacePlan`] into
//! a [`BindingCommit`] without any lock held: it creates links by interface
//! index, updates a link in place when the program changes, and proves a
//! retained link is still on the namespace-local chain with `BPF_PROG_QUERY`
//! (a link FD alone survives its device being deleted or moved). Aya's
//! `attach_to_link` neither checks the expected old program nor preserves the
//! old link on failure. Every `unsafe` syscall of the module is here.

use std::collections::HashMap;
use std::ffi::c_long;
use std::io;
use std::mem::size_of;
use std::num::NonZeroU32;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::Context as _;
use aya::Ebpf;
use aya::programs::{ProgramError, SchedClassifier};
use aya_obj::generated::{
    BPF_F_AFTER, BPF_F_REPLACE, bpf_attach_type, bpf_attr, bpf_cmd, bpf_link_info, bpf_prog_info,
    bpf_prog_type,
};

use super::routing::Target;
use super::syscall::bpf_syscall;
use crate::ebpf::interface::{
    ApplyReport, Binding, BindingCommit, BindingSnapshot, ClsactBinding, Direction, InterfacePlan,
    OwnedLink, RetiredLink, TcAttachMode, TcProgram, Topology,
};
use crate::netlink::{LinkSnapshot, NlSock};

#[cfg(test)]
mod tests;

/// Kernel mprog chains hold at most 64 programs.
const CHAIN_CAPACITY: usize = 64;

pub(super) const HONK_CLSACT_PRIORITY: u16 = 1;
const HONK_CLSACT_HANDLE_BASE: u32 = 0x484b_0001;
const HONK_CLSACT_HANDLE_SPAN: u32 = 0x0000_fffe;
const HONK_CLSACT_FILTER_PREFIX: &str = crate::netlink::HONK_FILTER_PREFIX;
static NEXT_CLSACT_HANDLE_OFFSET: AtomicU32 = AtomicU32::new(0);

pub(super) fn next_clsact_handle() -> u32 {
    let offset =
        NEXT_CLSACT_HANDLE_OFFSET.fetch_add(1, Ordering::Relaxed) % HONK_CLSACT_HANDLE_SPAN;
    HONK_CLSACT_HANDLE_BASE + offset
}

pub(super) fn clsact_filter_name(program_name: &str) -> String {
    format!("{HONK_CLSACT_FILTER_PREFIX}{program_name}")
}

type Key = (NonZeroU32, Direction);

/// A verified TC variant with the routing extension targets it carries.
pub struct PreparedTcProgram {
    pub(super) program: TcProgram,
    pub(super) fd: OwnedFd,
    pub(super) routing: Option<[Target; 2]>,
}

impl PreparedTcProgram {
    fn load_classifier_cached(
        program: TcProgram,
        classifier: &mut SchedClassifier,
        target_cache: &super::routing::TargetBtfCache,
    ) -> anyhow::Result<Self> {
        let fd = load_sched_classifier(classifier, program.name())?;
        let routing = if program.routes() {
            Some(super::routing::prepare_targets_cached(
                classifier,
                target_cache,
            )?)
        } else {
            None
        };
        Ok(Self {
            program,
            fd,
            routing,
        })
    }
}

enum VerifyTask<'a> {
    Tc {
        slot: usize,
        program: TcProgram,
        classifier: &'a mut SchedClassifier,
    },
    Extra {
        name: &'static str,
        program: &'a mut aya::programs::Program,
    },
}

fn load_extra_program(
    name: &str,
    prog: &mut aya::programs::Program,
) -> anyhow::Result<Option<OwnedFd>> {
    use aya::programs::Program;

    let mut tc_fd = None;
    let res = match prog {
        Program::SchedClassifier(p) => {
            let r = p.load();
            if matches!(r, Ok(()) | Err(ProgramError::AlreadyLoaded))
                && (name == "dae0_ingress" || name == "dae0peer_ingress")
            {
                tc_fd = Some(p.fd()?.as_fd().try_clone_to_owned()?);
            }
            r
        }
        Program::CgroupSock(p) => p.load(),
        Program::CgroupSockAddr(p) => p.load(),
        Program::SockOps(p) => p.load(),
        Program::SkLookup(p) => p.load(),
        _ => anyhow::bail!("unsupported preloaded program type '{name}'"),
    };
    match res {
        Ok(()) | Err(ProgramError::AlreadyLoaded) => Ok(tc_fd),
        Err(error) => Err(anyhow::Error::new(error)),
    }
}

pub(super) struct StartupPrebindPlan {
    pub mode: TcAttachMode,
    pub dae0_ifindex: u32,
    pub dae0peer_ifindex: u32,
    pub bindings: Vec<Binding>,
    pub daens_setup: Option<std::thread::JoinHandle<anyhow::Result<()>>>,
    pub held: Option<HeldLinks>,
}

type DaensSetup = std::thread::JoinHandle<anyhow::Result<()>>;
type HeldLink = std::sync::mpsc::Receiver<Option<OwnedFd>>;

/// TCX links created ahead of verification, each running a pass-through
/// placeholder. Every TCX attach holds rtnl through its own RCU grace period, so
/// creates serialize however many threads issue them; one thread started before
/// the ELF load finishes them while the programs verify. Dropping this joins the
/// thread, and every link nobody received is closed, detaching its placeholder.
pub(super) struct HeldLinks {
    placeholder: std::sync::Arc<OwnedFd>,
    paused: std::sync::Arc<std::sync::atomic::AtomicBool>,
    dae0: Option<HeldLink>,
    dae0peer: Option<std::sync::mpsc::Receiver<(anyhow::Result<()>, Option<OwnedFd>)>>,
    bindings: Vec<Option<HeldLink>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HeldLinks {
    /// Starts creating placeholder links for `dae0`, then every binding, with
    /// `dae0peer` between them as soon as `daens_setup` (which this takes)
    /// finishes.
    pub(super) fn spawn(
        dae0_ifindex: u32,
        dae0peer_ifindex: u32,
        bindings: &[Binding],
        daens_setup: &mut Option<DaensSetup>,
    ) -> Option<Self> {
        let placeholder = load_tcx_placeholder()
            .inspect_err(|error| tracing::debug!(%error, "TCX placeholder unavailable"))
            .ok()?;
        let placeholder = std::sync::Arc::new(placeholder);
        let (dae0_tx, dae0) = std::sync::mpsc::channel();
        let (peer_tx, dae0peer) = std::sync::mpsc::channel();
        let setup = daens_setup.take();
        let has_daens = setup.is_some();
        let (targets, receivers): (Vec<_>, Vec<_>) = bindings
            .iter()
            .map(|binding| {
                let (tx, rx) = std::sync::mpsc::channel();
                ((binding.ifindex.get(), binding.direction, tx), Some(rx))
            })
            .unzip();
        let hold = std::sync::Arc::clone(&placeholder);
        let paused = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gate = std::sync::Arc::clone(&paused);
        let thread = std::thread::Builder::new()
            .name("honk-tcx-hold".into())
            .spawn(move || {
                let create = |ifindex, direction| {
                    while gate.load(std::sync::atomic::Ordering::Acquire) {
                        std::thread::park();
                    }
                    link_create(&hold, ifindex, direction).ok()
                };
                let hold_peer = |setup| {
                    let setup = join_daens_setup(setup);
                    let link = setup.is_ok().then(|| {
                        crate::daens::with_daens_netns("hold dae0peer_ingress", || {
                            Ok(create(dae0peer_ifindex, Direction::Ingress))
                        })
                        .ok()
                        .flatten()
                    });
                    let _ = peer_tx.send((setup, link.flatten()));
                };
                let mut setup = setup;
                if setup.is_some() {
                    let _ = dae0_tx.send(create(dae0_ifindex, Direction::Ingress));
                }
                for (ifindex, direction, tx) in targets {
                    if let Some(ready) = setup.take_if(|setup| setup.is_finished()) {
                        hold_peer(ready);
                    }
                    let _ = tx.send(create(ifindex, direction));
                }
                if let Some(setup) = setup {
                    hold_peer(setup);
                }
            })
            .expect("spawn TCX placeholder thread");
        Some(Self {
            placeholder,
            paused,
            dae0: has_daens.then_some(dae0),
            dae0peer: has_daens.then_some(dae0peer),
            bindings: receivers,
            thread: Some(thread),
        })
    }

    /// Holds new link creates back until the guard drops: TCX attaches running
    /// alongside the ELF load slowed it from about 9 ms to 15-19 ms, measured
    /// before startup presized the descriptor table.
    pub(super) fn pause(&self) -> impl Drop + '_ {
        self.paused
            .store(true, std::sync::atomic::Ordering::Release);
        PauseGuard(self)
    }

    fn resume(&self) {
        self.paused
            .store(false, std::sync::atomic::Ordering::Release);
        if let Some(thread) = &self.thread {
            thread.thread().unpark();
        }
    }
}

struct PauseGuard<'a>(&'a HeldLinks);

impl Drop for PauseGuard<'_> {
    fn drop(&mut self) {
        self.0.resume();
    }
}

impl Drop for HeldLinks {
    fn drop(&mut self) {
        self.resume();
        self.dae0 = None;
        self.dae0peer = None;
        self.bindings.clear();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The startup binder, still creating links after verification returns so the
/// last attach's RCU grace period overlaps the rest of startup. Dropping it
/// joins the thread, so an aborted startup releases every link it made.
pub(crate) struct PendingPrebind {
    handle: Option<std::thread::JoinHandle<StartupPrebindResult>>,
    ready: Option<StartupPrebindResult>,
}

impl PendingPrebind {
    pub(super) fn ready(result: StartupPrebindResult) -> Self {
        Self {
            handle: None,
            ready: Some(result),
        }
    }

    pub(super) fn join(mut self) -> StartupPrebindResult {
        match self.handle.take() {
            Some(handle) => handle.join().expect("eBPF prebind thread panicked"),
            None => self.ready.take().unwrap_or_default(),
        }
    }
}

impl Drop for PendingPrebind {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[derive(Default)]
pub(super) struct StartupPrebindResult {
    pub dae0_ingress_link: Option<anyhow::Result<super::InternalTcLink>>,
    pub dae0peer_ingress_link: Option<anyhow::Result<super::InternalTcLink>>,
    pub daens_setup_result: Option<anyhow::Result<()>>,
    pub daens_setup_remaining: Option<std::thread::JoinHandle<anyhow::Result<()>>>,
    pub created: Vec<(Binding, u32, OwnedLink)>,
    pub failed: Vec<(Binding, anyhow::Error)>,
    pub topology_changed: bool,
}

enum PrebindMsg {
    Tc(TcProgram, OwnedFd),
    Dae0Ingress(OwnedFd),
    Dae0PeerIngress(OwnedFd),
}

/// Verify TC variants (plus optional startup cgroup/aux programs) in parallel
/// across CPU cores so startup does not pay sequential kernel-verifier latency.
pub(super) fn load_tc_and_extras(
    bpf: &mut Ebpf,
    tc_programs: &[TcProgram],
    extras: &[&'static str],
) -> (
    super::programs::TcProgramBatch,
    HashMap<&'static str, anyhow::Result<()>>,
) {
    let (batch, extra, _) = load_tc_and_extras_with_prebind(bpf, tc_programs, extras, None);
    (batch, extra)
}

pub(super) fn load_tc_and_extras_with_prebind(
    bpf: &mut Ebpf,
    tc_programs: &[TcProgram],
    extras: &[&'static str],
    prebind: Option<StartupPrebindPlan>,
) -> (
    super::programs::TcProgramBatch,
    HashMap<&'static str, anyhow::Result<()>>,
    Option<PendingPrebind>,
) {
    let mut tc_slots: Vec<Option<anyhow::Result<PreparedTcProgram>>> =
        (0..tc_programs.len()).map(|_| None).collect();
    let mut tasks: Vec<VerifyTask<'_>> = Vec::with_capacity(tc_programs.len() + extras.len());

    for (name, prog) in bpf.programs_mut() {
        if let Some(slot) = tc_programs.iter().position(|p| p.name() == name) {
            match prog.try_into() {
                Ok(classifier) => tasks.push(VerifyTask::Tc {
                    slot,
                    program: tc_programs[slot],
                    classifier,
                }),
                Err(error) => {
                    tc_slots[slot] = Some(Err(anyhow::Error::new(error)));
                }
            }
        } else if let Some(&extra_name) = extras.iter().find(|&&wanted| wanted == name) {
            tasks.push(VerifyTask::Extra {
                name: extra_name,
                program: prog,
            });
        }
    }

    // TCX attaches serialize on rtnl, one RCU grace period each, so the binder
    // queue must start early: the tiny dae0peer hook verifies first, then the
    // heaviest verifies, then the remaining hooks the binder attaches meanwhile.
    tasks.sort_by_key(|task| match task {
        VerifyTask::Extra { name, .. } if *name == "dae0peer_ingress" => 0u8,
        VerifyTask::Tc { program, .. } if program.routes() => 1u8,
        VerifyTask::Extra { name, .. } if *name == "dae0_ingress" => 2u8,
        VerifyTask::Tc { .. } => 3u8,
        VerifyTask::Extra { .. } => 4u8,
    });

    let task_count = tasks.len();
    let tc_done = parking_lot::Mutex::new(&mut tc_slots);
    let extra_done = parking_lot::Mutex::new(HashMap::with_capacity(extras.len()));
    let timings = parking_lot::Mutex::new(Vec::<(&'static str, f64)>::with_capacity(task_count));
    let phase_t0 = std::time::Instant::now();
    let target_btf_cache: super::routing::TargetBtfCache = parking_lot::Mutex::new(None);
    // `tx` is declared after `pending` so it drops first on unwind: joining
    // the binder while its sender lives would hang.
    let (pending, tx) = match prebind {
        Some(ctx) => {
            let (tx, rx) = std::sync::mpsc::channel::<PrebindMsg>();
            let handle = std::thread::Builder::new()
                .name("honk-prebind".into())
                .spawn(move || {
                    raise_thread_priority();
                    run_prebind_loop(ctx, rx)
                })
                .expect("spawn eBPF prebind thread");
            let pending = PendingPrebind {
                handle: Some(handle),
                ready: None,
            };
            (Some(pending), Some(tx))
        }
        None => (None, None),
    };
    {
        let run_task =
            |task: VerifyTask<'_>, tx: Option<&std::sync::mpsc::Sender<PrebindMsg>>| match task {
                VerifyTask::Tc {
                    slot,
                    program,
                    classifier,
                } => {
                    let t0 = std::time::Instant::now();
                    let res = PreparedTcProgram::load_classifier_cached(
                        program,
                        classifier,
                        &target_btf_cache,
                    );
                    record_verify(&timings, program.name(), phase_t0, t0);
                    if let (Some(tx), Ok(prepared)) = (tx, &res)
                        && let Ok(fd) = prepared.fd.try_clone()
                    {
                        let _ = tx.send(PrebindMsg::Tc(program, fd));
                    }
                    tc_done.lock()[slot] = Some(res);
                }
                VerifyTask::Extra { name, program } => {
                    let t0 = std::time::Instant::now();
                    let res = load_extra_program(name, program);
                    record_verify(&timings, name, phase_t0, t0);
                    let extra_res = match res {
                        Ok(Some(fd)) => {
                            if let Some(tx) = tx {
                                let msg = if name == "dae0_ingress" {
                                    Some(PrebindMsg::Dae0Ingress(fd))
                                } else if name == "dae0peer_ingress" {
                                    Some(PrebindMsg::Dae0PeerIngress(fd))
                                } else {
                                    None
                                };
                                if let Some(msg) = msg {
                                    let _ = tx.send(msg);
                                }
                            }
                            Ok(())
                        }
                        Ok(None) => Ok(()),
                        Err(err) => Err(err),
                    };
                    extra_done.lock().insert(name, extra_res);
                }
            };

        if task_count <= 1 {
            for task in tasks {
                run_task(task, tx.as_ref());
            }
        } else {
            let workers = std::thread::available_parallelism()
                .map_or(4, |n| n.get())
                .clamp(2, 8)
                .min(task_count);
            let queue = parking_lot::Mutex::new(tasks.into_iter());
            let tx_ref = tx.as_ref();
            let queue_ref = &queue;
            let run_task_ref = &run_task;
            std::thread::scope(|ws| {
                for _ in 0..workers {
                    ws.spawn(move || {
                        while let Some(task) = {
                            let mut guard = queue_ref.lock();
                            guard.next()
                        } {
                            run_task_ref(task, tx_ref);
                        }
                    });
                }
            });
        }
    }
    drop(tx);
    let verify_wall_ms = phase_t0.elapsed().as_secs_f64() * 1000.0;

    let timings = timings.into_inner();
    if let Some((slowest_prog, slowest_ms)) =
        timings.iter().max_by(|a, b| a.1.total_cmp(&b.1)).copied()
    {
        let cpu_ms: f64 = timings.iter().map(|(_, ms)| ms).sum();
        tracing::info!(
            slowest_prog,
            slowest_ms = format_args!("{slowest_ms:.1}"),
            wall_ms = format_args!("{verify_wall_ms:.1}"),
            sum_ms = format_args!("{cpu_ms:.1}"),
            programs = task_count,
            "eBPF parallel verification finished"
        );
    }

    let batch = tc_programs
        .iter()
        .enumerate()
        .map(|(slot, &program)| {
            let result = tc_slots[slot].take().unwrap_or_else(|| {
                Err(anyhow::anyhow!("TC program '{}' not found", program.name()))
            });
            (program, result)
        })
        .collect();
    (batch, extra_done.into_inner(), pending)
}

fn record_verify(
    timings: &parking_lot::Mutex<Vec<(&'static str, f64)>>,
    name: &'static str,
    phase_t0: std::time::Instant,
    t0: std::time::Instant,
) {
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    tracing::debug!(
        program = name,
        start_ms = format_args!("{:.1}", (t0 - phase_t0).as_secs_f64() * 1000.0),
        ms = format_args!("{ms:.1}"),
        "eBPF program verified"
    );
    timings.lock().push((name, ms));
}

enum PrebindDone {
    Dae0(anyhow::Result<super::InternalTcLink>),
    Dae0Peer(
        Option<anyhow::Result<()>>,
        Option<anyhow::Result<super::InternalTcLink>>,
    ),
    Tc(Binding, anyhow::Result<OwnedLink>),
}

/// Attaches each program as soon as it verifies. TCX attaches run on their own
/// threads: each waits out an RCU grace period, and concurrent waits share one.
/// With [`HeldLinks`], an in-place update swaps each verified program into its
/// placeholder link without another grace period.
fn run_prebind_loop(
    mut ctx: StartupPrebindPlan,
    rx: std::sync::mpsc::Receiver<PrebindMsg>,
) -> StartupPrebindResult {
    let mut result = StartupPrebindResult::default();
    let mut report = ApplyReport::default();
    let mut held = ctx.held.take();
    let has_daens =
        ctx.daens_setup.is_some() || held.as_ref().is_some_and(|h| h.dae0peer.is_some());
    let parallel = ctx.mode == TcAttachMode::Tcx;
    let (mode, dae0_ifindex, dae0peer_ifindex) = (ctx.mode, ctx.dae0_ifindex, ctx.dae0peer_ifindex);
    let placeholder = held.as_ref().map(|h| std::sync::Arc::clone(&h.placeholder));
    let placeholder = placeholder.as_deref();
    let receive = |link: Option<HeldLink>| link.and_then(|link| link.recv().ok().flatten());

    let done = std::thread::scope(|s| {
        let mut running = Vec::new();
        let mut done = Vec::new();
        let mut dae0_held = held.as_mut().and_then(|h| h.dae0.take());
        let mut dae0peer_held = held.as_mut().and_then(|h| h.dae0peer.take());
        for msg in rx {
            match msg {
                PrebindMsg::Dae0Ingress(fd) if has_daens => {
                    let held = dae0_held.take();
                    dispatch(s, parallel, &mut running, &mut done, move || {
                        let t0 = std::time::Instant::now();
                        let held = receive(held);
                        let link = adopt_placeholder(
                            held,
                            placeholder,
                            &fd,
                            super::InternalTcLink::TcxFd,
                            || {
                                super::attach_internal_tc_fd(
                                    mode,
                                    &fd,
                                    "dae0_ingress",
                                    dae0_ifindex,
                                    false,
                                )
                            },
                        )
                        .map_err(|error| error.context("attach dae0_ingress"));
                        if link.is_ok() {
                            tracing::info!(
                                ms = format_args!("{:.1}", elapsed_ms(t0)),
                                "dae0_ingress attached and link held"
                            );
                        }
                        PrebindDone::Dae0(link)
                    })
                }
                PrebindMsg::Dae0PeerIngress(fd) if has_daens => {
                    let daens_setup = ctx.daens_setup.take();
                    let held = dae0peer_held.take();
                    dispatch(s, parallel, &mut running, &mut done, move || {
                        let t0 = std::time::Instant::now();
                        let (setup, held) = match held {
                            Some(held) => match held.recv() {
                                Ok((setup, link)) => (Some(setup), link),
                                Err(_) => (
                                    Some(Err(anyhow::anyhow!("TCX placeholder thread stopped"))),
                                    None,
                                ),
                            },
                            None => (daens_setup.map(join_daens_setup), None),
                        };
                        let wait_ms = elapsed_ms(t0);
                        let link = setup.as_ref().is_none_or(Result::is_ok).then(|| {
                            let t0 = std::time::Instant::now();
                            let link = adopt_placeholder(
                                held,
                                placeholder,
                                &fd,
                                super::InternalTcLink::TcxFd,
                                || {
                                    crate::daens::with_daens_netns(
                                        "attach dae0peer_ingress",
                                        || {
                                            super::attach_internal_tc_fd(
                                                mode,
                                                &fd,
                                                "dae0peer_ingress",
                                                dae0peer_ifindex,
                                                true,
                                            )
                                        },
                                    )
                                },
                            )
                            .map_err(|error| error.context("attach dae0peer_ingress"));
                            if link.is_ok() {
                                tracing::info!(
                                    daens_wait_ms = format_args!("{wait_ms:.1}"),
                                    ms = format_args!("{:.1}", elapsed_ms(t0)),
                                    "dae0peer_ingress attached and link held"
                                );
                            }
                            link
                        });
                        PrebindDone::Dae0Peer(setup, link)
                    });
                }
                PrebindMsg::Tc(program, fd) => {
                    let fd = std::sync::Arc::new(fd);
                    for (index, binding) in ctx
                        .bindings
                        .iter()
                        .enumerate()
                        .filter(|(_, b)| b.program == program)
                    {
                        let fd = std::sync::Arc::clone(&fd);
                        let held = held
                            .as_mut()
                            .and_then(|h| h.bindings.get_mut(index)?.take());
                        dispatch(s, parallel, &mut running, &mut done, move || {
                            let t0 = std::time::Instant::now();
                            let held = receive(held);
                            let created =
                                adopt_placeholder(held, placeholder, &fd, OwnedLink::Tcx, || {
                                    link_with_fd(mode, &fd, binding)
                                });
                            tracing::debug!(
                                program = binding.program.name(),
                                interface = %binding.interface,
                                ms = format_args!("{:.1}", elapsed_ms(t0)),
                                "startup TC link created"
                            );
                            PrebindDone::Tc(binding.clone(), created)
                        });
                    }
                }
                PrebindMsg::Dae0Ingress(_) | PrebindMsg::Dae0PeerIngress(_) => {}
            }
        }
        // With no dae0peer program to attach, daens setup still reports through
        // the placeholder thread that joined it.
        if let Some(held) = dae0peer_held.take() {
            let setup = held.recv().map_or_else(
                |_| Err(anyhow::anyhow!("TCX placeholder thread stopped")),
                |(setup, _)| setup,
            );
            done.push(PrebindDone::Dae0Peer(Some(setup), None));
        }
        done.extend(
            running
                .into_iter()
                .map(|handle| handle.join().expect("eBPF prebind attach thread panicked")),
        );
        done
    });

    for item in done {
        match item {
            PrebindDone::Dae0(link) => result.dae0_ingress_link = Some(link),
            PrebindDone::Dae0Peer(setup, link) => {
                result.daens_setup_result = setup;
                result.dae0peer_ingress_link = link;
            }
            PrebindDone::Tc(binding, created) => {
                record_create_result(
                    &binding,
                    created.and_then(with_link_id),
                    &mut result.created,
                    &mut report,
                );
            }
        }
    }
    result.daens_setup_remaining = ctx.daens_setup;
    result.failed = report.failed;
    result.topology_changed = report.topology_changed;
    result
}

fn join_daens_setup(handle: DaensSetup) -> anyhow::Result<()> {
    handle
        .join()
        .map_err(|_| anyhow::anyhow!("daens namespace setup thread panicked"))
        .and_then(|inner| inner)
}

/// Swaps `program` into a held placeholder link in place, without another RCU
/// grace period; with no placeholder, or if the swap fails, attaches afresh.
fn adopt_placeholder<T>(
    held: Option<OwnedFd>,
    placeholder: Option<&OwnedFd>,
    program: &OwnedFd,
    wrap: impl FnOnce(OwnedFd) -> T,
    attach: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    if let (Some(link), Some(placeholder)) = (held, placeholder)
        && link_update(
            link.as_raw_fd(),
            program.as_raw_fd(),
            placeholder.as_raw_fd(),
        )
        .is_ok()
    {
        return Ok(wrap(link));
    }
    attach()
}

fn dispatch<'scope>(
    s: &'scope std::thread::Scope<'scope, '_>,
    parallel: bool,
    running: &mut Vec<std::thread::ScopedJoinHandle<'scope, PrebindDone>>,
    done: &mut Vec<PrebindDone>,
    job: impl FnOnce() -> PrebindDone + Send + 'scope,
) {
    if parallel {
        running.push(s.spawn(job));
    } else {
        done.push(job());
    }
}

/// One verify worker per CPU otherwise starves the binder until a worker
/// exits. The binder and the attach threads it spawns (which inherit its nice)
/// mostly sleep on rtnl, so the boost costs the verifier little; without
/// `CAP_SYS_NICE` it is skipped.
fn raise_thread_priority() {
    // Linux applies nice to the calling thread alone.
    unsafe { libc::setpriority(libc::PRIO_PROCESS, libc::gettid() as libc::id_t, -5) };
}

fn elapsed_ms(t0: std::time::Instant) -> f64 {
    t0.elapsed().as_secs_f64() * 1000.0
}

pub(super) fn load_tc_batch(
    bpf: &mut Ebpf,
    programs: &[TcProgram],
) -> super::programs::TcProgramBatch {
    load_tc_and_extras(bpf, programs, &[]).0
}

#[derive(Default)]
pub(crate) struct InterfaceBindings {
    mode: TcAttachMode,
    programs: Vec<PreparedTcProgram>,
    owned: Vec<(Binding, u32, OwnedLink)>,
}

impl Drop for InterfaceBindings {
    fn drop(&mut self) {
        self.release();
    }
}

impl InterfaceBindings {
    /// Load `programs` and keep a dup of each program FD, so `apply` itself
    /// never runs the verifier. A variant needed later is added by [`Self::add`].
    #[cfg(test)]
    pub(super) fn preload(bpf: &mut Ebpf, programs: &[TcProgram]) -> anyhow::Result<Self> {
        let mode = detect_tc_attach_mode()?;
        Self::preload_with_mode(bpf, programs, mode)
    }

    #[cfg(test)]
    pub(super) fn preload_with_mode(
        bpf: &mut Ebpf,
        programs: &[TcProgram],
        mode: TcAttachMode,
    ) -> anyhow::Result<Self> {
        let batch = load_tc_batch(bpf, programs);
        Self::from_preloaded(mode, batch)
    }

    pub(super) fn from_preloaded(
        mode: TcAttachMode,
        batch: super::programs::TcProgramBatch,
    ) -> anyhow::Result<Self> {
        let mut bindings = Self {
            mode,
            programs: Vec::new(),
            owned: Vec::new(),
        };
        for (_, prepared) in batch {
            bindings.add(prepared?);
        }
        Ok(bindings)
    }

    pub(super) fn mode(&self) -> TcAttachMode {
        self.mode
    }

    /// Make a loaded variant bindable. A routing target must already carry the
    /// active routing extension.
    pub(super) fn add(&mut self, prepared: PreparedTcProgram) {
        if !self.has(prepared.program) {
            self.programs.push(prepared);
        }
    }

    pub(super) fn routing_targets(&self, slot: usize) -> impl Iterator<Item = &Target> {
        self.programs
            .iter()
            .filter_map(move |program| program.routing.as_ref().map(|targets| &targets[slot]))
    }

    pub(super) fn owned(&self) -> &[(Binding, u32, OwnedLink)] {
        &self.owned
    }

    pub(super) fn has(&self, program: TcProgram) -> bool {
        self.programs.iter().any(|held| held.program == program)
    }

    pub(super) fn missing(&self, plan: &InterfacePlan) -> Vec<TcProgram> {
        TcProgram::ALL
            .into_iter()
            .filter(|program| {
                !self.has(*program) && plan.bindings.iter().any(|b| b.program == *program)
            })
            .collect()
    }

    pub(super) fn snapshot(&self) -> anyhow::Result<BindingSnapshot> {
        let dup_fd = |fd: &OwnedFd| fd.try_clone().context("duplicate TC program fd");
        let dup_link = |link: &OwnedLink| link.try_clone().context("duplicate TC link");
        Ok(BindingSnapshot {
            mode: self.mode,
            programs: self
                .programs
                .iter()
                .map(|prepared| Ok((prepared.program, dup_fd(&prepared.fd)?)))
                .collect::<anyhow::Result<_>>()?,
            owned: self
                .owned
                .iter()
                .map(|(binding, id, link)| Ok((binding.clone(), *id, dup_link(link)?)))
                .collect::<anyhow::Result<_>>()?,
        })
    }

    pub(super) fn commit(&mut self, commit: BindingCommit) -> Vec<RetiredLink> {
        commit.apply_to(&mut self.owned)
    }

    /// Drops every link / detaches every owned `clsact` filter. Program FDs stay.
    pub(super) fn release(&mut self) {
        for (_, _, link) in self.owned.drain(..) {
            drop(link.into_retired());
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Held {
    key: Key,
    program: TcProgram,
    link_id: u32,
    interface: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Step<'a> {
    Remove(Key),
    Create(&'a Binding),
    /// Same key, other program: update in place once the link is proven live.
    Reprogram {
        to: &'a Binding,
        from: TcProgram,
        link_id: u32,
    },
    /// Same key and program; only emitted when verifying.
    Check {
        binding: &'a Binding,
        link_id: u32,
    },
    /// Same key, the device has another name now. Bookkeeping only; may come
    /// with a `Reprogram` or `Check` of the same key.
    Rename(&'a Binding),
}

/// The whole diff between what is held and what the plan wants, by
/// `(ifindex, direction)`. Unchanged keys cost nothing unless `verify`.
fn diff<'a>(held: &[Held], wanted: &'a [Binding], verify: bool) -> Vec<Step<'a>> {
    let mut steps: Vec<Step> = held
        .iter()
        .filter(|h| !wanted.iter().any(|b| b.key() == h.key))
        .map(|h| Step::Remove(h.key))
        .collect();
    for binding in wanted {
        let Some(h) = held.iter().find(|h| h.key == binding.key()) else {
            steps.push(Step::Create(binding));
            continue;
        };
        if h.interface != binding.interface {
            steps.push(Step::Rename(binding));
        }
        if h.program != binding.program {
            steps.push(Step::Reprogram {
                to: binding,
                from: h.program,
                link_id: h.link_id,
            });
        } else if verify {
            steps.push(Step::Check {
                binding,
                link_id: h.link_id,
            });
        }
    }
    steps
}

/// What identifies a device for the plan: not its flags or addresses.
fn same_device(a: &LinkSnapshot, b: &LinkSnapshot) -> bool {
    a.name == b.name && a.arphrd == b.arphrd && a.master == b.master && a.kind == b.kind
}

/// Blocking, no lock held. Applies `plan` against the snapshot and returns the
/// commit for the owner plus whatever could not be bound. Partial results are
/// reported as they are; one failure never clears an unrelated binding.
pub(crate) fn apply(
    snapshot: BindingSnapshot,
    plan: &InterfacePlan,
    topology: &Topology,
    verify: bool,
) -> ApplyReport {
    apply_with_prebound(snapshot, plan, topology, verify, None)
}

pub(super) fn apply_with_prebound(
    snapshot: BindingSnapshot,
    plan: &InterfacePlan,
    topology: &Topology,
    verify: bool,
    prebound: Option<(
        Vec<(Binding, u32, OwnedLink)>,
        Vec<(Binding, anyhow::Error)>,
        bool,
    )>,
) -> ApplyReport {
    let BindingSnapshot {
        mode,
        programs,
        owned,
    } = snapshot;
    let held: Vec<Held> = owned
        .iter()
        .map(|(binding, link_id, _)| Held {
            key: binding.key(),
            program: binding.program,
            link_id: *link_id,
            interface: binding.interface.clone(),
        })
        .collect();
    let links: HashMap<Key, OwnedLink> = owned
        .into_iter()
        .map(|(binding, _, link)| (binding.key(), link))
        .collect();

    let mut report = ApplyReport::default();
    // Created or updated this round; confirmed against a fresh dump below.
    let mut created: Vec<(Binding, u32, OwnedLink)> = Vec::new();
    let mut prebound_keys: Vec<Key> = Vec::new();
    if let Some((pre_created, pre_failed, pre_topo_changed)) = prebound {
        for (binding, link_id, link) in pre_created {
            prebound_keys.push(binding.key());
            created.push((binding, link_id, link));
        }
        for (binding, error) in pre_failed {
            prebound_keys.push(binding.key());
            report.failed.push((binding, error));
        }
        if pre_topo_changed {
            report.topology_changed = true;
        }
    }
    let mut updated: Vec<(&Binding, TcProgram, OwnedLink)> = Vec::new();

    let mut create_targets: Vec<&Binding> = Vec::new();
    for step in diff(&held, &plan.bindings, verify) {
        match step {
            Step::Remove(key) => report.commit.remove.push(key),
            Step::Rename(binding) => report.commit.rename.push((
                binding.ifindex,
                binding.direction,
                binding.interface.clone(),
            )),
            Step::Create(binding) => {
                if !prebound_keys.contains(&binding.key()) {
                    create_targets.push(binding);
                }
            }
            Step::Check { binding, link_id } => {
                match chain_has(mode, &programs, &links, binding, binding.program, link_id) {
                    Ok(true) => {}
                    // The device went away or moved: the old link is dead.
                    Ok(false) => replace_dead(mode, &programs, binding, &mut created, &mut report),
                    // Not proof of absence: keep the binding, never recreate.
                    Err(error) => report.failed.push((binding.clone(), error)),
                }
            }
            Step::Reprogram { to, from, link_id } => {
                match chain_has(mode, &programs, &links, to, from, link_id) {
                    Ok(true) => match update(mode, &programs, &links, to, from) {
                        Ok(()) => {
                            let active = links
                                .get(&to.key())
                                .and_then(|l| l.try_clone().ok())
                                .expect("checked link exists in snapshot");
                            updated.push((to, from, active));
                        }
                        // The old owner and program stay as they were.
                        Err(error) => report.failed.push((to.clone(), error)),
                    },
                    Ok(false) => replace_dead(mode, &programs, to, &mut created, &mut report),
                    Err(error) => report.failed.push((to.clone(), error)),
                }
            }
        }
    }

    if create_targets.len() > 1 && mode == TcAttachMode::Tcx {
        let results: Vec<_> = std::thread::scope(|s| {
            let programs = &programs;
            create_targets
                .into_iter()
                .map(|binding| s.spawn(move || (binding, create(mode, programs, binding))))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| handle.join().expect("TC interface binding thread panicked"))
                .collect()
        });
        for (binding, result) in results {
            record_create_result(binding, result, &mut created, &mut report);
        }
    } else {
        for binding in create_targets {
            create_into(mode, &programs, binding, &mut created, &mut report);
        }
    }

    if !created.is_empty() || !updated.is_empty() {
        let fresh = crate::ebpf::interface::dump_links();
        for (binding, link_id, link) in created {
            match confirm(mode, &programs, &binding, &link, link_id, &fresh, topology) {
                Ok(true) => report.commit.add.push((binding, link_id, link)),
                confirmation => {
                    // Drop/detach the new link and forget any dead owner it would
                    // have replaced. Other healthy keys are untouched.
                    drop(link.into_retired());
                    if links.contains_key(&binding.key()) {
                        report.commit.remove.push(binding.key());
                    }
                    match confirmation {
                        Ok(false) => report.topology_changed = true,
                        Err(error) => report.failed.push((binding, error)),
                        Ok(true) => unreachable!(),
                    }
                }
            }
        }
        for (binding, from, active_link) in updated {
            let link_id = match &active_link {
                OwnedLink::Tcx(_) => held
                    .iter()
                    .find(|h| h.key == binding.key())
                    .map(|h| h.link_id)
                    .unwrap_or(0),
                OwnedLink::Clsact(cls) => cls.handle,
            };
            match confirm(
                mode,
                &programs,
                binding,
                &active_link,
                link_id,
                &fresh,
                topology,
            ) {
                Ok(true) => report.commit.reprogram.push((
                    binding.ifindex,
                    binding.direction,
                    binding.program,
                )),
                confirmation => {
                    match confirmation {
                        Ok(false) => report.topology_changed = true,
                        Err(error) => report.failed.push((binding.clone(), error)),
                        Ok(true) => unreachable!(),
                    }
                    // Restore the previous program before keeping the old owner.
                    let mut previous = binding.clone();
                    previous.program = from;
                    if let Err(error) = update(mode, &programs, &links, &previous, binding.program)
                    {
                        // Even a failed rollback must leave the owner truthful.
                        report.commit.reprogram.push((
                            binding.ifindex,
                            binding.direction,
                            binding.program,
                        ));
                        report.failed.push((
                            binding.clone(),
                            error.context("restore program after topology changed"),
                        ));
                    }
                }
            }
        }
    }
    report
}

/// `BPF_PROG_LOAD` (the verifier run) of one TC variant; returns a dup of its FD.
fn load_sched_classifier(classifier: &mut SchedClassifier, name: &str) -> anyhow::Result<OwnedFd> {
    match classifier.load() {
        Ok(()) | Err(ProgramError::AlreadyLoaded) => {}
        Err(error) => anyhow::bail!("load TC program '{name}': {error}"),
    }
    classifier
        .fd()?
        .as_fd()
        .try_clone_to_owned()
        .with_context(|| format!("duplicate TC program '{name}' fd"))
}

fn program_fd(programs: &[(TcProgram, OwnedFd)], program: TcProgram) -> anyhow::Result<&OwnedFd> {
    programs
        .iter()
        .find(|(p, _)| *p == program)
        .map(|(_, fd)| fd)
        .ok_or_else(|| anyhow::anyhow!("TC program {} is not preloaded", program.name()))
}

fn record_create_result(
    binding: &Binding,
    result: anyhow::Result<(u32, OwnedLink)>,
    created: &mut Vec<(Binding, u32, OwnedLink)>,
    report: &mut ApplyReport,
) -> bool {
    match result {
        Ok((link_id, link)) => {
            created.push((binding.clone(), link_id, link));
            true
        }
        // The device vanished between the dump and the attach: not a failure
        // of the attach, the next dump simply no longer has it.
        Err(error) if device_gone(&error) => {
            report.topology_changed = true;
            false
        }
        Err(error) => {
            report.failed.push((binding.clone(), error));
            false
        }
    }
}

fn create_into(
    mode: TcAttachMode,
    programs: &[(TcProgram, OwnedFd)],
    binding: &Binding,
    created: &mut Vec<(Binding, u32, OwnedLink)>,
    report: &mut ApplyReport,
) -> bool {
    record_create_result(binding, create(mode, programs, binding), created, report)
}

fn device_gone(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|io| io.raw_os_error() == Some(libc::ENODEV))
    })
}

/// The held link is gone from this namespace's chain. Release that owner even
/// if creating or confirming the replacement fails.
fn replace_dead(
    mode: TcAttachMode,
    programs: &[(TcProgram, OwnedFd)],
    binding: &Binding,
    created: &mut Vec<(Binding, u32, OwnedLink)>,
    report: &mut ApplyReport,
) {
    if !create_into(mode, programs, binding, created, report) {
        report.commit.remove.push(binding.key());
    }
}

pub(super) fn program_id(fd: &OwnedFd) -> io::Result<u32> {
    let mut info: bpf_prog_info = unsafe { core::mem::zeroed() };
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.info.bpf_fd = fd.as_raw_fd() as u32;
    attr.info.info_len = size_of::<bpf_prog_info>() as u32;
    attr.info.info = (&mut info as *mut bpf_prog_info) as u64;
    unsafe { bpf_syscall(bpf_cmd::BPF_OBJ_GET_INFO_BY_FD as c_long, &mut attr) }.map_err(errno)?;
    Ok(info.id)
}

pub(super) fn clsact_has(
    ifindex: u32,
    direction: Direction,
    handle: u32,
    priority: u16,
    expected_program_id: u32,
) -> io::Result<bool> {
    let filters = crate::netlink::dump_cls_bpf_filters(ifindex, direction == Direction::Ingress)?;
    Ok(filters.into_iter().any(|filter| {
        filter.handle == handle
            && filter.priority == priority
            && filter.prog_id == expected_program_id
    }))
}

/// clsact filters outlive a crashed process, unlike TCX links. The first attach
/// to an interface in this process removes `honk_*` filters a previous process
/// left; the instance lock rules out a live owner.
// shortcut: two instances with separate runtime directories would sweep each other; upgrade to per-install TCA_COOKIE tags if that is supported.
fn sweep_stale_clsact(ifindex: u32) -> io::Result<()> {
    static SWEPT: parking_lot::Mutex<Vec<(u64, u32)>> = parking_lot::Mutex::new(Vec::new());
    let key = (crate::daens::current_netns_cookie()?, ifindex);
    let mut swept = SWEPT.lock();
    if swept.contains(&key) {
        return Ok(());
    }
    for ingress in [true, false] {
        let removed = crate::netlink::tc_del_named_bpf(
            ifindex,
            ingress,
            HONK_CLSACT_PRIORITY,
            HONK_CLSACT_FILTER_PREFIX,
        )?;
        if removed > 0 {
            tracing::warn!(
                ifindex,
                ingress,
                removed,
                "removed stale honk clsact filters"
            );
        }
    }
    swept.push(key);
    Ok(())
}

pub(super) fn attach_clsact_filter(
    ifindex: u32,
    direction: Direction,
    program_fd: &OwnedFd,
    program_name: &str,
) -> io::Result<(u32, u16)> {
    let ingress = direction == Direction::Ingress;
    let filter_name = clsact_filter_name(program_name);
    sweep_stale_clsact(ifindex)?;
    let mut nl = NlSock::new()?;
    nl.tc_ensure_clsact(ifindex)?;
    for _ in 0..16 {
        let handle = next_clsact_handle();
        match nl.tc_attach_bpf(
            ifindex,
            ingress,
            program_fd.as_raw_fd(),
            &filter_name,
            HONK_CLSACT_PRIORITY,
            handle,
            true,
        ) {
            Ok(()) => return Ok((handle, HONK_CLSACT_PRIORITY)),
            Err(error) if error.raw_os_error() == Some(libc::EEXIST) => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::from_raw_os_error(libc::EEXIST))
}

fn create(
    mode: TcAttachMode,
    programs: &[(TcProgram, OwnedFd)],
    binding: &Binding,
) -> anyhow::Result<(u32, OwnedLink)> {
    let program = program_fd(programs, binding.program)?;
    create_with_fd(mode, program, binding)
}

fn create_with_fd(
    mode: TcAttachMode,
    program: &OwnedFd,
    binding: &Binding,
) -> anyhow::Result<(u32, OwnedLink)> {
    link_with_fd(mode, program, binding).and_then(with_link_id)
}

/// Reading a TCX link's id takes rtnl, so startup reads it after the burst of
/// concurrent attaches rather than queueing behind them.
fn with_link_id(link: OwnedLink) -> anyhow::Result<(u32, OwnedLink)> {
    let id = match &link {
        OwnedLink::Tcx(fd) => {
            link_info(fd.as_raw_fd())
                .context("read the new TCX link")?
                .id
        }
        OwnedLink::Clsact(cls) => cls.handle,
    };
    Ok((id, link))
}

fn link_with_fd(
    mode: TcAttachMode,
    program: &OwnedFd,
    binding: &Binding,
) -> anyhow::Result<OwnedLink> {
    match mode {
        TcAttachMode::Tcx => {
            let fd = link_create(program, binding.ifindex.get(), binding.direction).with_context(
                || {
                    format!(
                        "attach {} to {} (ifindex {}, {:?})",
                        binding.program.name(),
                        binding.interface,
                        binding.ifindex,
                        binding.direction
                    )
                },
            )?;
            Ok(OwnedLink::Tcx(fd))
        }
        TcAttachMode::Clsact => {
            let (handle, priority) = attach_clsact_filter(
                binding.ifindex.get(),
                binding.direction,
                program,
                binding.program.name(),
            )
            .with_context(|| {
                format!(
                    "attach {} clsact filter to {} (ifindex {}, {:?})",
                    binding.program.name(),
                    binding.interface,
                    binding.ifindex,
                    binding.direction
                )
            })?;
            Ok(OwnedLink::Clsact(ClsactBinding {
                ifindex: binding.ifindex,
                direction: binding.direction,
                handle,
                priority,
            }))
        }
    }
}

fn update(
    mode: TcAttachMode,
    programs: &[(TcProgram, OwnedFd)],
    links: &HashMap<Key, OwnedLink>,
    to: &Binding,
    from: TcProgram,
) -> anyhow::Result<()> {
    let new = program_fd(programs, to.program)?;
    let old = program_fd(programs, from)?;
    let link = links
        .get(&to.key())
        .ok_or_else(|| anyhow::anyhow!("owned link is missing from the snapshot"))?;
    match (mode, link) {
        (TcAttachMode::Tcx, OwnedLink::Tcx(fd)) => {
            link_update(fd.as_raw_fd(), new.as_raw_fd(), old.as_raw_fd()).with_context(|| {
                format!(
                    "replace {} with {} on {} (ifindex {}, {:?})",
                    from.name(),
                    to.program.name(),
                    to.interface,
                    to.ifindex,
                    to.direction
                )
            })
        }
        (TcAttachMode::Clsact, OwnedLink::Clsact(cls)) => {
            let filter_name = clsact_filter_name(to.program.name());
            NlSock::new()?
                .tc_attach_bpf(
                    to.ifindex.get(),
                    to.direction == Direction::Ingress,
                    new.as_raw_fd(),
                    &filter_name,
                    cls.priority,
                    cls.handle,
                    false,
                )
                .with_context(|| {
                    format!(
                        "replace {} with {} clsact filter on {} (ifindex {}, {:?})",
                        from.name(),
                        to.program.name(),
                        to.interface,
                        to.ifindex,
                        to.direction
                    )
                })
        }
        _ => anyhow::bail!("TC attach mode does not match held link"),
    }
}

/// Is the held link / filter still on the chain of the calling thread's network namespace?
fn chain_has(
    mode: TcAttachMode,
    programs: &[(TcProgram, OwnedFd)],
    links: &HashMap<Key, OwnedLink>,
    binding: &Binding,
    expected_program: TcProgram,
    link_id: u32,
) -> anyhow::Result<bool> {
    let link = links
        .get(&binding.key())
        .ok_or_else(|| anyhow::anyhow!("owned link is missing from the snapshot"))?;
    match (mode, link) {
        (TcAttachMode::Tcx, OwnedLink::Tcx(_)) => {
            let chain =
                query_chain(binding.ifindex.get(), binding.direction).with_context(|| {
                    format!(
                        "verify {} (ifindex {}, {:?}): query TCX chain",
                        binding.interface, binding.ifindex, binding.direction
                    )
                })?;
            Ok(chain.contains_link(link_id))
        }
        (TcAttachMode::Clsact, OwnedLink::Clsact(cls)) => {
            anyhow::ensure!(
                cls.handle == link_id,
                "clsact handle mismatch during verification"
            );
            let expected_id = program_id(program_fd(programs, expected_program)?)
                .context("read expected TC program ID")?;
            clsact_has(
                binding.ifindex.get(),
                binding.direction,
                cls.handle,
                cls.priority,
                expected_id,
            )
            .with_context(|| {
                format!(
                    "verify {} (ifindex {}, {:?}): query clsact filters",
                    binding.interface, binding.ifindex, binding.direction
                )
            })
        }
        _ => anyhow::bail!("TC attach mode does not match held link"),
    }
}

/// After a create or update: the device must still be the planned one and the
/// link/filter must be on its chain. `Ok(false)` means the topology moved on.
fn confirm(
    mode: TcAttachMode,
    programs: &[(TcProgram, OwnedFd)],
    binding: &Binding,
    link: &OwnedLink,
    link_id: u32,
    fresh: &io::Result<Vec<LinkSnapshot>>,
    planned: &Topology,
) -> anyhow::Result<bool> {
    let fresh = fresh
        .as_ref()
        .map_err(|error| anyhow::anyhow!("re-read links after attach: {error}"))?;
    let before = planned.links.iter().find(|l| l.ifindex == binding.ifindex);
    let after = fresh.iter().find(|l| l.ifindex == binding.ifindex);
    match (before, after) {
        (Some(before), Some(after)) if same_device(before, after) => {}
        _ => return Ok(false),
    }
    match (mode, link) {
        (TcAttachMode::Tcx, OwnedLink::Tcx(_)) => {
            let chain =
                query_chain(binding.ifindex.get(), binding.direction).with_context(|| {
                    format!(
                        "verify {} (ifindex {}, {:?}): query TCX chain",
                        binding.interface, binding.ifindex, binding.direction
                    )
                })?;
            Ok(chain.contains_link(link_id))
        }
        (TcAttachMode::Clsact, OwnedLink::Clsact(cls)) => {
            let expected_id = program_id(program_fd(programs, binding.program)?)
                .context("read expected TC program ID")?;
            clsact_has(
                binding.ifindex.get(),
                binding.direction,
                cls.handle,
                cls.priority,
                expected_id,
            )
            .with_context(|| {
                format!(
                    "verify {} (ifindex {}, {:?}): query clsact filters",
                    binding.interface, binding.ifindex, binding.direction
                )
            })
        }
        _ => anyhow::bail!("TC attach mode does not match created link"),
    }
}

/// Program and link IDs on one hook chain, in order; 0 in `links` marks a legacy (non-link) attachment.
#[derive(Debug, Default)]
pub(super) struct Chain {
    pub programs: Vec<u32>,
    pub links: Vec<u32>,
}

impl Chain {
    pub(super) fn contains_link(&self, link_id: u32) -> bool {
        link_id != 0 && self.links.contains(&link_id)
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct LinkInfo {
    pub id: u32,
    pub program_id: u32,
    pub ifindex: u32,
    pub attach_type: u32,
}

fn errno(code: c_long) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

pub(super) fn tcx_attach_type(direction: Direction) -> u32 {
    (match direction {
        Direction::Ingress => bpf_attach_type::BPF_TCX_INGRESS,
        Direction::Egress => bpf_attach_type::BPF_TCX_EGRESS,
    }) as u32
}

/// `BPF_LINK_CREATE` on an interface index, appended last (`BPF_F_AFTER` with
/// relative fd 0: the order `SchedClassifier::attach` uses).
pub(super) fn link_create(
    program: &OwnedFd,
    ifindex: u32,
    direction: Direction,
) -> io::Result<OwnedFd> {
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.link_create.__bindgen_anon_1.prog_fd = program.as_raw_fd() as u32;
    attr.link_create.__bindgen_anon_2.target_ifindex = ifindex;
    attr.link_create.attach_type = tcx_attach_type(direction);
    attr.link_create.flags = BPF_F_AFTER;
    let fd =
        unsafe { bpf_syscall(bpf_cmd::BPF_LINK_CREATE as c_long, &mut attr) }.map_err(errno)?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Loads a classifier that returns `TCX_NEXT`, so a link running it acts as if
/// absent.
fn load_tcx_placeholder() -> io::Result<OwnedFd> {
    // r0 = -1; exit
    let insns: [u64; 2] = [0xffff_ffff_0000_00b7, 0x95];
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    let load = unsafe { &mut attr.__bindgen_anon_3 };
    load.prog_type = bpf_prog_type::BPF_PROG_TYPE_SCHED_CLS as u32;
    load.insn_cnt = insns.len() as u32;
    load.insns = insns.as_ptr() as u64;
    load.license = c"GPL".as_ptr() as u64;
    for (dst, &src) in load.prog_name.iter_mut().zip(b"honk_tcx_hold") {
        *dst = src as core::ffi::c_char;
    }
    let fd = unsafe { bpf_syscall(bpf_cmd::BPF_PROG_LOAD as c_long, &mut attr) }.map_err(errno)?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// `BPF_LINK_UPDATE` that fails unless the link still runs `old`.
fn link_update(link: RawFd, new: RawFd, old: RawFd) -> io::Result<()> {
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.link_update.link_fd = link as u32;
    attr.link_update.__bindgen_anon_1.new_prog_fd = new as u32;
    attr.link_update.flags = BPF_F_REPLACE;
    attr.link_update.__bindgen_anon_2.old_prog_fd = old as u32;
    unsafe { bpf_syscall(bpf_cmd::BPF_LINK_UPDATE as c_long, &mut attr) }
        .map(|_| ())
        .map_err(errno)
}

pub(super) fn link_info(link: RawFd) -> io::Result<LinkInfo> {
    let mut info: bpf_link_info = unsafe { core::mem::zeroed() };
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.info.bpf_fd = link as u32;
    attr.info.info_len = size_of::<bpf_link_info>() as u32;
    attr.info.info = (&mut info as *mut bpf_link_info) as u64;
    unsafe { bpf_syscall(bpf_cmd::BPF_OBJ_GET_INFO_BY_FD as c_long, &mut attr) }.map_err(errno)?;
    let tcx = unsafe { info.__bindgen_anon_1.tcx };
    Ok(LinkInfo {
        id: info.id,
        program_id: info.prog_id,
        ifindex: tcx.ifindex,
        attach_type: tcx.attach_type,
    })
}

#[derive(Clone, Copy)]
enum QueryTarget {
    Ifindex(u32),
    Fd(RawFd),
}

fn query_bpf_chain(target: QueryTarget, attach_type: u32) -> io::Result<Chain> {
    let mut capacity = CHAIN_CAPACITY;
    for attempt in 0..2 {
        let mut programs = vec![0u32; capacity];
        let mut links = vec![0u32; capacity];
        let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
        match target {
            QueryTarget::Ifindex(ifindex) => {
                attr.query.__bindgen_anon_1.target_ifindex = ifindex;
            }
            QueryTarget::Fd(fd) => {
                attr.query.__bindgen_anon_1.target_fd = fd as u32;
            }
        }
        attr.query.attach_type = attach_type;
        attr.query.__bindgen_anon_2.prog_cnt = capacity as u32;
        attr.query.prog_ids = programs.as_mut_ptr() as u64;
        attr.query.link_ids = links.as_mut_ptr() as u64;
        let result = unsafe { bpf_syscall(bpf_cmd::BPF_PROG_QUERY as c_long, &mut attr) };
        let count = unsafe { attr.query.__bindgen_anon_2.prog_cnt } as usize;
        match result {
            Ok(_) => {
                programs.truncate(count);
                links.truncate(count);
                return Ok(Chain { programs, links });
            }
            Err(code) if code == libc::ENOSPC as c_long && attempt == 0 && count > capacity => {
                capacity = count;
            }
            Err(code) => return Err(errno(code)),
        }
    }
    unreachable!("the second attempt returns")
}

/// `BPF_PROG_QUERY` by interface index. Both ID buffers are required: without
/// `prog_ids` the kernel returns before filling `link_ids`. `ENOSPC` carries
/// the real count, so one retry with that size is exact.
pub(super) fn query_chain(ifindex: u32, direction: Direction) -> io::Result<Chain> {
    query_bpf_chain(QueryTarget::Ifindex(ifindex), tcx_attach_type(direction))
}

/// `BPF_PROG_QUERY` for `BPF_SK_LOOKUP` attached to a network namespace FD.
pub(super) fn query_sk_lookup(netns_fd: RawFd) -> io::Result<Chain> {
    query_bpf_chain(
        QueryTarget::Fd(netns_fd),
        bpf_attach_type::BPF_SK_LOOKUP as u32,
    )
}

fn tcx_unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
    )
}

pub(super) fn detect_tc_attach_mode() -> anyhow::Result<TcAttachMode> {
    let loopback = nix::net::if_::if_nametoindex("lo").context("resolve loopback interface")?;
    let mut need_clsact = false;
    for direction in [Direction::Ingress, Direction::Egress] {
        match query_chain(loopback, direction) {
            Ok(_) => {}
            Err(error) if tcx_unsupported(&error) => need_clsact = true,
            Err(error) => {
                return Err(anyhow::Error::new(error)
                    .context(format!("query {:?} TCX support on loopback", direction)));
            }
        }
    }
    if need_clsact {
        for direction in [Direction::Ingress, Direction::Egress] {
            crate::netlink::dump_cls_bpf_filters(loopback, direction == Direction::Ingress)
                .with_context(|| format!("probe {:?} clsact filter dump on loopback", direction))?;
        }
        return Ok(TcAttachMode::Clsact);
    }
    Ok(TcAttachMode::Tcx)
}

#[cfg(target_os = "android")]
pub(super) fn require_tc_attach() -> anyhow::Result<TcAttachMode> {
    detect_tc_attach_mode()
}

pub(super) fn commit_program_batch(
    batch: super::programs::TcProgramBatch,
    mut publish: impl FnMut(PreparedTcProgram) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut first_error = None;
    for (_, result) in batch {
        if let Err(error) = result.and_then(&mut publish) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

impl super::RealEbpfBackend {
    /// Verify and commit in place; only for a backend not yet shared.
    pub(crate) fn load_tc_programs(&mut self, programs: &[TcProgram]) -> anyhow::Result<()> {
        let prepare = self.prepare_tc_programs(programs)?;
        self.commit_tc_programs(prepare())
    }

    pub(super) fn prepare_tc_programs(
        &self,
        programs: &[TcProgram],
    ) -> anyhow::Result<super::programs::TcProgramPreparation> {
        let missing = programs
            .iter()
            .copied()
            .filter(|program| !self.bindings.has(*program))
            .collect();
        Ok(self
            .programs
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("eBPF object not loaded"))?
            .prepare(missing))
    }

    pub(super) fn commit_tc_programs(
        &mut self,
        batch: super::programs::TcProgramBatch,
    ) -> anyhow::Result<()> {
        commit_program_batch(batch, |prepared| {
            let program = prepared.program;
            if !self.bindings.has(program) {
                self.extend_routing_target(&prepared)?;
                self.bindings.add(prepared);
                tracing::info!(program = program.name(), "loaded TC program on first use");
            }
            Ok(())
        })
    }

    /// Startup bind overlapped with `dae0`/`daens`/`sk_lookup` setup.
    pub(crate) fn bind_interfaces_with_daens(
        &mut self,
        plan: &InterfacePlan,
        topology: &Topology,
        daens_setup: Option<std::thread::JoinHandle<anyhow::Result<()>>>,
        prebound: Option<PendingPrebind>,
    ) -> anyhow::Result<ApplyReport> {
        let prebound = prebound.map(PendingPrebind::join);
        let (daens_handle, prebound_apply, prebound_daens_res, pre_dae0, pre_dae0peer) =
            match prebound {
                Some(pre) => (
                    daens_setup.or(pre.daens_setup_remaining),
                    Some((pre.created, pre.failed, pre.topology_changed)),
                    pre.daens_setup_result,
                    pre.dae0_ingress_link,
                    pre.dae0peer_ingress_link,
                ),
                None => (daens_setup, None, None, None, None),
            };
        if let Some(res) = pre_dae0 {
            self.dae0_ingress_link = Some(res?);
        }
        if let Some(res) = pre_dae0peer {
            self.dae0peer_ingress_link = Some(res?);
        }
        if daens_handle.is_none() && prebound_daens_res.is_none() {
            return Ok(self.bind_interfaces_with_prebound(plan, topology, prebound_apply));
        }
        use crate::ebpf::EbpfBackend as _;

        let finish_daens = |this: &mut Self| -> anyhow::Result<()> {
            this.attach_dae0_programs()?;
            if let Some(res) = prebound_daens_res {
                res?;
            }
            if let Some(handle) = daens_handle {
                handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("daens namespace setup thread panicked"))??;
            }
            this.attach_sk_lookup()?;
            this.attach_dae0peer_ingress()?;
            Ok(())
        };

        if let Err(error) = self.load_tc_programs(&self.bindings.missing(plan)) {
            tracing::warn!("load TC programs for the interface plan: {error:#}");
        }
        let snapshot = match self.bindings.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                finish_daens(self)?;
                return Ok(Self::snapshot_failure_report(plan, error));
            }
        };
        let (mut report, daens_res) = std::thread::scope(|s| {
            let apply_handle =
                s.spawn(|| apply_with_prebound(snapshot, plan, topology, false, prebound_apply));
            let daens_res = finish_daens(self);
            let report = apply_handle
                .join()
                .expect("TC interface binding thread panicked");
            (report, daens_res)
        });
        drop(self.bindings.commit(std::mem::take(&mut report.commit)));
        daens_res?;
        Ok(report)
    }

    fn snapshot_failure_report(plan: &InterfacePlan, error: anyhow::Error) -> ApplyReport {
        ApplyReport {
            failed: plan
                .bindings
                .iter()
                .map(|binding| {
                    (
                        binding.clone(),
                        anyhow::anyhow!("snapshot interface bindings: {error:#}"),
                    )
                })
                .collect(),
            ..ApplyReport::default()
        }
    }

    /// Startup bind, before the backend is shared, using the watcher's apply.
    pub(crate) fn bind_interfaces(
        &mut self,
        plan: &InterfacePlan,
        topology: &Topology,
    ) -> ApplyReport {
        self.bind_interfaces_with_prebound(plan, topology, None)
    }

    fn bind_interfaces_with_prebound(
        &mut self,
        plan: &InterfacePlan,
        topology: &Topology,
        prebound: Option<(
            Vec<(Binding, u32, OwnedLink)>,
            Vec<(Binding, anyhow::Error)>,
            bool,
        )>,
    ) -> ApplyReport {
        if let Err(error) = self.load_tc_programs(&self.bindings.missing(plan)) {
            tracing::warn!("load TC programs for the interface plan: {error:#}");
        }
        let snapshot = match self.bindings.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => return Self::snapshot_failure_report(plan, error),
        };
        let mut report = apply_with_prebound(snapshot, plan, topology, false, prebound);
        drop(self.bindings.commit(std::mem::take(&mut report.commit)));
        report
    }

    pub(crate) fn owned_bindings(&self) -> impl Iterator<Item = &Binding> {
        self.bindings.owned().iter().map(|(binding, ..)| binding)
    }
}
