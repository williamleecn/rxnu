#![forbid(unsafe_code)]

//! Phase LIX (`M292`) — Darwin 25 (`25G342` / XNU `25.6.0`) `EVFILT_PROC` (`-5`) Full Process
//! Hierarchy Lifecycle (`NOTE_TRACK` / `NOTE_CHILD` / `NOTE_TRACKERR` / `NOTE_REAP`) and
//! `posix_spawnattr_t` (`POSIX_SPAWN_CLOEXEC_DEFAULT` / `POSIX_SPAWN_SETSID`) Planning Engine.

use crate::errno::{BsdResult, Errno};
use crate::kqueue_consts::{EV_EOF, EV_ONESHOT, Kevent64Wire};
use crate::posix_spawn_abi::PosixSpawnFileAction;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

pub const EVFILT_PROC: i16 = -5;
pub const NOTE_EXIT: u32 = 0x8000_0000;
pub const NOTE_FORK: u32 = 0x4000_0000;
pub const NOTE_EXEC: u32 = 0x2000_0000;
pub const NOTE_REAP: u32 = 0x1000_0000;
pub const NOTE_SIGNAL: u32 = 0x0800_0000;
pub const NOTE_EXITSTATUS: u32 = 0x0400_0000;
pub const NOTE_EXIT_DETAIL: u32 = 0x0200_0000;
pub const NOTE_TRACK: u32 = 0x0000_0001;
pub const NOTE_TRACKERR: u32 = 0x0000_0002;
pub const NOTE_CHILD: u32 = 0x0000_0004;

pub const NOTE_PDATAMASK: u32 = 0x000f_ffff;
pub const NOTE_EXIT_DECRYPTFAIL: u32 = 0x0001_0000;
pub const NOTE_EXIT_MEMORY: u32 = 0x0002_0000;
pub const NOTE_EXIT_CSERROR: u32 = 0x0004_0000;

pub const EVFILT_PROC_REGISTER_MASK: u32 = NOTE_EXIT | NOTE_FORK | NOTE_EXEC | NOTE_REAP
    | NOTE_SIGNAL | NOTE_EXITSTATUS | NOTE_EXIT_DETAIL | NOTE_TRACK;
pub const DEFAULT_MAX_EVFILT_PROC_KNOTES: usize = 4096;

pub const POSIX_SPAWN_RESETIDS: u16 = 0x0001;
pub const POSIX_SPAWN_SETPGROUP: u16 = 0x0002;
pub const POSIX_SPAWN_SETSIGDEF: u16 = 0x0004;
pub const POSIX_SPAWN_SETSIGMASK: u16 = 0x0008;
pub const POSIX_SPAWN_SETEXEC: u16 = 0x0040;
pub const POSIX_SPAWN_START_SUSPENDED: u16 = 0x0080;
pub const POSIX_SPAWN_SETSID: u16 = 0x0400;
pub const POSIX_SPAWN_CLOEXEC_DEFAULT: u16 = 0x4000;

pub const POSIX_SPAWN_DARWIN25_KNOWN_FLAGS: u16 = POSIX_SPAWN_RESETIDS | POSIX_SPAWN_SETPGROUP
    | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETEXEC
    | POSIX_SPAWN_START_SUSPENDED | POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT;

/// Encodes Darwin `wait4(2)` status into `kevent.data` for `NOTE_EXIT | NOTE_EXITSTATUS`:
/// signal `sig > 0` -> `(sig & 0x7f) as i64`, normal exit `code` -> `((code & 0xff) << 8) as i64`.
#[inline]
pub const fn encode_wait4_exit_data(exit_code: i32, term_sig: Option<i32>) -> i64 {
    match term_sig {
        Some(sig) if sig > 0 => (sig & 0x7f) as i64,
        _ => ((exit_code & 0xff) << 8) as i64,
    }
}

/// Emitted `EVFILT_PROC` lifecycle event queued onto a specific `kqueue` (`kq_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvfiltProcEvent {
    pub kq_id: u64,
    pub ident_pid: u32,
    pub flags: u16,
    pub fflags: u32,
    pub data: i64,
    pub udata: u64,
}

impl EvfiltProcEvent {
    #[inline]
    pub const fn new(kq_id: u64, ident_pid: u32, flags: u16, fflags: u32, data: i64, udata: u64) -> Self {
        Self { kq_id, ident_pid, flags, fflags, data, udata }
    }

    #[inline]
    pub const fn to_kevent64_wire(self) -> Kevent64Wire {
        Kevent64Wire {
            ident: self.ident_pid as u64,
            filter: EVFILT_PROC,
            flags: self.flags,
            fflags: self.fflags,
            data: self.data,
            udata: self.udata,
            ext: [0; 2],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrackedProcState {
    Alive { parent_pid: u32 },
    Zombie { wait4_data: i64, exit_detail: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcKnoteEntry {
    kq_id: u64,
    ident_pid: u32,
    watch_fflags: u32,
    udata: u64,
    oneshot: bool,
    exit_delivered: bool,
}

/// Darwin 25 `EVFILT_PROC` (`-5`) process lifecycle & `NOTE_TRACK` child-hierarchy tracker.
#[derive(Debug, Clone)]
pub struct EvfiltProcTracker {
    max_knotes: usize,
    knotes: BTreeMap<(u64, u32, u64), ProcKnoteEntry>,
    procs: BTreeMap<u32, TrackedProcState>,
    reaped_pids: BTreeSet<u32>,
    queues: BTreeMap<u64, VecDeque<EvfiltProcEvent>>,
}

impl Default for EvfiltProcTracker {
    fn default() -> Self { Self::new() }
}

impl EvfiltProcTracker {
    pub fn new() -> Self { Self::with_max_knotes(DEFAULT_MAX_EVFILT_PROC_KNOTES) }

    pub fn with_max_knotes(max_knotes: usize) -> Self {
        Self {
            max_knotes,
            knotes: BTreeMap::new(),
            procs: BTreeMap::new(),
            reaped_pids: BTreeSet::new(),
            queues: BTreeMap::new(),
        }
    }

    pub fn note_proc_alive(&mut self, pid: u32, parent_pid: u32) -> BsdResult<()> {
        if pid == 0 { return Err(Errno::Einval); }
        self.reaped_pids.remove(&pid);
        self.procs.insert(pid, TrackedProcState::Alive { parent_pid });
        Ok(())
    }

    #[inline]
    pub fn active_knote_count(&self) -> usize { self.knotes.len() }

    pub fn knote_count_for_pid(&self, pid: u32) -> usize {
        self.knotes.keys().filter(|&&(_, p, _)| p == pid).count()
    }

    pub fn pending_count(&self, kq_id: u64) -> usize {
        self.queues.get(&kq_id).map_or(0, VecDeque::len)
    }

    /// Registers `(kq_id, ident_pid, fflags, udata, oneshot)`, immediately queuing
    /// `NOTE_EXIT` (+ `NOTE_EXITSTATUS`) if `ident_pid` is already an unreaped zombie.
    pub fn register(
        &mut self, kq_id: u64, ident_pid: u32, fflags: u32, udata: u64, oneshot: bool,
    ) -> BsdResult<()> {
        if ident_pid == 0 || (fflags & !EVFILT_PROC_REGISTER_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if self.reaped_pids.contains(&ident_pid) {
            return Err(Errno::Esrch);
        }
        let watch_fflags = if fflags == 0 { NOTE_EXIT } else { fflags };
        let key = (kq_id, ident_pid, udata);
        if !self.knotes.contains_key(&key) && self.knotes.len() >= self.max_knotes {
            return Err(Errno::Enomem);
        }
        if let Some(&TrackedProcState::Zombie { wait4_data, exit_detail }) = self.procs.get(&ident_pid) {
            let mut exit_delivered = false;
            if let Some((ev_fflags, ev_data)) = Self::build_exit_payload(watch_fflags, wait4_data, exit_detail) {
                let flags = EV_EOF | if oneshot { EV_ONESHOT } else { 0 };
                self.push_event(EvfiltProcEvent::new(kq_id, ident_pid, flags, ev_fflags, ev_data, udata));
                exit_delivered = true;
                if oneshot {
                    self.knotes.remove(&key);
                    return Ok(());
                }
            }
            self.knotes.insert(key, ProcKnoteEntry { kq_id, ident_pid, watch_fflags, udata, oneshot, exit_delivered });
            return Ok(());
        }
        self.procs.entry(ident_pid).or_insert(TrackedProcState::Alive { parent_pid: 1 });
        self.knotes.insert(key, ProcKnoteEntry { kq_id, ident_pid, watch_fflags, udata, oneshot, exit_delivered: false });
        Ok(())
    }

    pub fn unregister(&mut self, kq_id: u64, ident_pid: u32, udata: Option<u64>) -> BsdResult<usize> {
        let keys: Vec<_> = self.knotes.keys().copied()
            .filter(|&(k, p, u)| k == kq_id && p == ident_pid && udata.is_none_or(|w| w == u))
            .collect();
        if keys.is_empty() { return Err(Errno::Enoent); }
        for k in &keys { self.knotes.remove(k); }
        Ok(keys.len())
    }

    /// Emits `NOTE_FORK` on `parent_pid` and, when `NOTE_TRACK` is set, attaches a child knote
    /// on `child_pid` carrying `NOTE_CHILD` (`data = parent_pid as i64`) or `NOTE_TRACKERR` if full.
    pub fn on_fork(&mut self, parent_pid: u32, child_pid: u32) -> usize {
        if parent_pid == 0 || child_pid == 0 || parent_pid == child_pid { return 0; }
        self.reaped_pids.remove(&parent_pid);
        self.reaped_pids.remove(&child_pid);
        self.procs.entry(parent_pid).or_insert(TrackedProcState::Alive { parent_pid: 1 });
        self.procs.insert(child_pid, TrackedProcState::Alive { parent_pid });

        let (mut emitted, mut to_remove, mut child_attaches) = (0usize, Vec::new(), Vec::new());
        for key in self.keys_for_pid(parent_pid) {
            let Some(&kn) = self.knotes.get(&key) else { continue };
            if kn.exit_delivered { continue; }
            let mut parent_fflags = if (kn.watch_fflags & NOTE_FORK) != 0 { NOTE_FORK } else { 0 };
            if (kn.watch_fflags & NOTE_TRACK) != 0 {
                let child_key = (kn.kq_id, child_pid, kn.udata);
                if self.knotes.contains_key(&child_key) || (self.knotes.len() + child_attaches.len()) < self.max_knotes {
                    child_attaches.push(ProcKnoteEntry {
                        kq_id: kn.kq_id, ident_pid: child_pid, watch_fflags: kn.watch_fflags,
                        udata: kn.udata, oneshot: kn.oneshot, exit_delivered: false,
                    });
                } else {
                    parent_fflags |= NOTE_TRACKERR;
                }
            }
            if parent_fflags != 0 {
                let flags = if kn.oneshot { EV_ONESHOT } else { 0 };
                self.push_event(EvfiltProcEvent::new(kn.kq_id, parent_pid, flags, parent_fflags, 0, kn.udata));
                emitted += 1;
                if kn.oneshot { to_remove.push(key); }
            }
        }
        for key in to_remove { self.knotes.remove(&key); }
        for ckn in child_attaches {
            let flags = if ckn.oneshot { EV_ONESHOT } else { 0 };
            self.push_event(EvfiltProcEvent::new(ckn.kq_id, child_pid, flags, NOTE_CHILD, parent_pid as i64, ckn.udata));
            emitted += 1;
            if !ckn.oneshot {
                self.knotes.insert((ckn.kq_id, ckn.ident_pid, ckn.udata), ckn);
            }
        }
        emitted
    }

    pub fn on_exec(&mut self, pid: u32) -> usize { self.deliver_simple_event(pid, NOTE_EXEC, 0) }

    pub fn on_signal(&mut self, pid: u32, sig: i32) -> usize {
        if sig <= 0 { 0 } else { self.deliver_simple_event(pid, NOTE_SIGNAL, (sig & 0x7f) as i64) }
    }

    pub fn on_exit(&mut self, pid: u32, exit_code: i32, term_sig: Option<i32>) -> usize {
        self.on_exit_with_detail(pid, exit_code, term_sig, 0)
    }

    pub fn on_exit_with_detail(
        &mut self, pid: u32, exit_code: i32, term_sig: Option<i32>, exit_detail: u32,
    ) -> usize {
        if pid == 0 { return 0; }
        let wait4_data = encode_wait4_exit_data(exit_code, term_sig);
        let clean_detail = exit_detail & NOTE_PDATAMASK;
        self.reaped_pids.remove(&pid);
        self.procs.insert(pid, TrackedProcState::Zombie { wait4_data, exit_detail: clean_detail });

        let (mut emitted, mut to_remove) = (0usize, Vec::new());
        for key in self.keys_for_pid(pid) {
            let Some(kn) = self.knotes.get_mut(&key) else { continue };
            if kn.exit_delivered { continue; }
            if let Some((ev_fflags, ev_data)) = Self::build_exit_payload(kn.watch_fflags, wait4_data, clean_detail) {
                let flags = EV_EOF | if kn.oneshot { EV_ONESHOT } else { 0 };
                let ev = EvfiltProcEvent::new(kn.kq_id, pid, flags, ev_fflags, ev_data, kn.udata);
                kn.exit_delivered = true;
                let remove_now = kn.oneshot;
                self.push_event(ev);
                emitted += 1;
                if remove_now { to_remove.push(key); }
            }
        }
        for key in to_remove { self.knotes.remove(&key); }
        emitted
    }

    pub fn on_reap(&mut self, pid: u32) -> usize {
        if pid == 0 { return 0; }
        let mut emitted = 0usize;
        for key in self.keys_for_pid(pid) {
            if let Some(kn) = self.knotes.remove(&key) {
                if (kn.watch_fflags & NOTE_REAP) != 0 {
                    self.push_event(EvfiltProcEvent::new(kn.kq_id, pid, EV_EOF | EV_ONESHOT, NOTE_REAP, 0, kn.udata));
                    emitted += 1;
                }
            }
        }
        self.procs.remove(&pid);
        self.reaped_pids.insert(pid);
        emitted
    }

    pub fn drain_events(&mut self, kq_id: u64) -> Vec<EvfiltProcEvent> {
        self.queues.remove(&kq_id).map_or_else(Vec::new, |q| q.into_iter().collect())
    }

    pub fn drain_kevent64(&mut self, kq_id: u64) -> Vec<Kevent64Wire> {
        self.drain_events(kq_id).into_iter().map(EvfiltProcEvent::to_kevent64_wire).collect()
    }

    fn keys_for_pid(&self, pid: u32) -> Vec<(u64, u32, u64)> {
        self.knotes.keys().copied().filter(|&(_, p, _)| p == pid).collect()
    }

    fn build_exit_payload(watch_fflags: u32, wait4_data: i64, exit_detail: u32) -> Option<(u32, i64)> {
        if (watch_fflags & (NOTE_EXIT | NOTE_EXITSTATUS)) == 0 { return None; }
        let mut out_fflags = NOTE_EXIT;
        let mut out_data = 0i64;
        if (watch_fflags & NOTE_EXITSTATUS) != 0 {
            out_fflags |= NOTE_EXITSTATUS;
            out_data = wait4_data;
        }
        if (watch_fflags & NOTE_EXIT_DETAIL) != 0 {
            out_fflags |= NOTE_EXIT_DETAIL | (exit_detail & NOTE_PDATAMASK);
        }
        Some((out_fflags, out_data))
    }

    fn deliver_simple_event(&mut self, pid: u32, event_bit: u32, data: i64) -> usize {
        if pid == 0 || matches!(self.procs.get(&pid), Some(TrackedProcState::Zombie { .. })) { return 0; }
        let (mut emitted, mut to_remove) = (0usize, Vec::new());
        for key in self.keys_for_pid(pid) {
            let Some(&kn) = self.knotes.get(&key) else { continue };
            if !kn.exit_delivered && (kn.watch_fflags & event_bit) != 0 {
                let flags = if kn.oneshot { EV_ONESHOT } else { 0 };
                self.push_event(EvfiltProcEvent::new(kn.kq_id, pid, flags, event_bit, data, kn.udata));
                emitted += 1;
                if kn.oneshot { to_remove.push(key); }
            }
        }
        for key in to_remove { self.knotes.remove(&key); }
        emitted
    }

    fn push_event(&mut self, ev: EvfiltProcEvent) {
        self.queues.entry(ev.kq_id).or_default().push_back(ev);
    }
}

/// Parent file descriptor entry prior to `posix_spawn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentOpenFd {
    pub fd: i32,
    pub cloexec: bool,
}

impl ParentOpenFd {
    #[inline]
    pub const fn new(fd: i32, cloexec: bool) -> Self { Self { fd, cloexec } }
}

/// Deterministic child FD table plan produced for Darwin 25 `posix_spawn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildFdTablePlan {
    pub surviving_fds: Vec<i32>,
    pub closed_on_spawn_fds: Vec<i32>,
    pub cloexec_default_applied: bool,
}

/// Parent process credentials and session/pgroup identifiers for `PosixSpawnFlagsPlan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PosixSpawnParentContext {
    pub parent_pid: u32,
    pub parent_pgid: u32,
    pub parent_sid: u32,
    pub allocated_child_pid: u32,
    pub ruid: u32,
    pub euid: u32,
    pub rgid: u32,
    pub egid: u32,
}

/// Darwin 25 `posix_spawnattr_t` execution, session/pgroup, credential, signal & FD policy plan.
///
/// Session/pgroup rules (`xnu/bsd/kern/kern_exec.c`):
/// - Combining `POSIX_SPAWN_SETSID (0x0400)` with `POSIX_SPAWN_SETPGROUP (0x0002)` returns
///   `Errno::Einval (22)` due to conflicting session-leader vs explicit process-group setup.
/// - `POSIX_SPAWN_SETSID` creates a new session and pgroup (`sid = pgid = effective_pid`) and
///   detaches any controlling terminal; combining with `POSIX_SPAWN_SETEXEC` when already a
///   pgroup/session leader returns `Errno::Eperm (1)` matching `setsid(2)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PosixSpawnFlagsPlan {
    pub flags: u16,
    pub effective_pid: u32,
    pub child_pgid: u32,
    pub child_sid: u32,
    pub detached_controlling_tty: bool,
    pub in_place_setexec: bool,
    pub start_suspended: bool,
    pub cloexec_default: bool,
    pub child_euid: u32,
    pub child_egid: u32,
    pub reset_sigdefault_mask: Option<u32>,
    pub applied_sigmask: Option<u32>,
}

impl PosixSpawnFlagsPlan {
    pub fn evaluate(
        flags: u16, requested_pgroup: i32, sigdefault: u32, sigmask: u32, ctx: &PosixSpawnParentContext,
    ) -> BsdResult<Self> {
        if (flags & !POSIX_SPAWN_DARWIN25_KNOWN_FLAGS) != 0 { return Err(Errno::Einval); }
        let (has_setsid, has_setpgroup) = ((flags & POSIX_SPAWN_SETSID) != 0, (flags & POSIX_SPAWN_SETPGROUP) != 0);
        if (has_setsid && has_setpgroup) || (has_setpgroup && requested_pgroup < 0) {
            return Err(Errno::Einval);
        }
        let in_place_setexec = (flags & POSIX_SPAWN_SETEXEC) != 0;
        let effective_pid = if in_place_setexec { ctx.parent_pid } else { ctx.allocated_child_pid };
        if effective_pid == 0 { return Err(Errno::Einval); }

        let (child_sid, child_pgid, detached_controlling_tty) = if has_setsid {
            if in_place_setexec && (ctx.parent_pid == ctx.parent_pgid || ctx.parent_pid == ctx.parent_sid) {
                return Err(Errno::Eperm);
            }
            (effective_pid, effective_pid, true)
        } else if has_setpgroup {
            let pgid = if requested_pgroup == 0 { effective_pid } else { requested_pgroup as u32 };
            (ctx.parent_sid, pgid, false)
        } else {
            (ctx.parent_sid, ctx.parent_pgid, false)
        };
        let reset_ids = (flags & POSIX_SPAWN_RESETIDS) != 0;
        Ok(Self {
            flags, effective_pid, child_pgid, child_sid, detached_controlling_tty, in_place_setexec,
            start_suspended: (flags & POSIX_SPAWN_START_SUSPENDED) != 0,
            cloexec_default: (flags & POSIX_SPAWN_CLOEXEC_DEFAULT) != 0,
            child_euid: if reset_ids { ctx.ruid } else { ctx.euid },
            child_egid: if reset_ids { ctx.rgid } else { ctx.egid },
            reset_sigdefault_mask: ((flags & POSIX_SPAWN_SETSIGDEF) != 0).then_some(sigdefault),
            applied_sigmask: ((flags & POSIX_SPAWN_SETSIGMASK) != 0).then_some(sigmask),
        })
    }

    pub fn plan_fd_table(&self, open_fds: &[ParentOpenFd], explicit_fds: &[i32]) -> BsdResult<ChildFdTablePlan> {
        plan_child_fd_table(open_fds, explicit_fds, self.flags)
    }
}

/// Computes deterministic FD inheritance for `posix_spawn`: when `POSIX_SPAWN_CLOEXEC_DEFAULT`
/// (`0x4000`) is set, closes every inherited FD not listed in `explicit_keep_or_target_fds` while
/// preserving all explicit `open` / `dup2` / `fileport_dup2` / `PSFA_INHERIT` targets.
pub fn plan_child_fd_table(
    open_fds: &[ParentOpenFd], explicit_keep_or_target_fds: &[i32], flags: u16,
) -> BsdResult<ChildFdTablePlan> {
    if (flags & !POSIX_SPAWN_DARWIN25_KNOWN_FLAGS) != 0 { return Err(Errno::Einval); }
    let mut parent_map = BTreeMap::new();
    for entry in open_fds {
        if entry.fd < 0 { return Err(Errno::Ebadf); }
        parent_map.insert(entry.fd, entry.cloexec);
    }
    let mut explicit_set = BTreeSet::new();
    for &fd in explicit_keep_or_target_fds {
        if fd < 0 { return Err(Errno::Ebadf); }
        explicit_set.insert(fd);
    }
    let cloexec_default = (flags & POSIX_SPAWN_CLOEXEC_DEFAULT) != 0;
    let (mut surviving, mut closed_on_spawn) = (BTreeSet::new(), BTreeSet::new());
    for (&fd, &is_cloexec) in &parent_map {
        if explicit_set.contains(&fd) {
            surviving.insert(fd);
        } else if cloexec_default || is_cloexec {
            closed_on_spawn.insert(fd);
        } else {
            surviving.insert(fd);
        }
    }
    for &target_fd in &explicit_set { surviving.insert(target_fd); }
    Ok(ChildFdTablePlan {
        surviving_fds: surviving.into_iter().collect(),
        closed_on_spawn_fds: closed_on_spawn.into_iter().collect(),
        cloexec_default_applied: cloexec_default,
    })
}

/// Evaluates ordered `PosixSpawnFileAction` operations followed by `POSIX_SPAWN_CLOEXEC_DEFAULT`.
pub fn plan_child_fd_table_with_actions(
    open_fds: &[ParentOpenFd], actions: &[PosixSpawnFileAction], flags: u16,
) -> BsdResult<ChildFdTablePlan> {
    let (mut initial_parent_fds, mut live_fds) = (BTreeSet::new(), BTreeMap::new());
    for entry in open_fds {
        if entry.fd < 0 { return Err(Errno::Ebadf); }
        initial_parent_fds.insert(entry.fd);
        live_fds.insert(entry.fd, entry.cloexec);
    }
    let (mut explicit_keep, mut action_closed_parent) = (BTreeSet::new(), BTreeSet::new());
    for act in actions {
        match *act {
            PosixSpawnFileAction::Open { target_fd, .. } => {
                if target_fd < 0 { return Err(Errno::Ebadf); }
                live_fds.insert(target_fd, false);
                explicit_keep.insert(target_fd);
                action_closed_parent.remove(&target_fd);
            }
            PosixSpawnFileAction::Close { fd } => {
                if fd < 0 || live_fds.remove(&fd).is_none() { return Err(Errno::Ebadf); }
                explicit_keep.remove(&fd);
                if initial_parent_fds.contains(&fd) { action_closed_parent.insert(fd); }
            }
            PosixSpawnFileAction::Dup2 { src_fd, new_fd } => {
                if src_fd < 0 || new_fd < 0 || !live_fds.contains_key(&src_fd) { return Err(Errno::Ebadf); }
                live_fds.insert(new_fd, false);
                explicit_keep.insert(new_fd);
                action_closed_parent.remove(&new_fd);
            }
            PosixSpawnFileAction::FileportDup2 { new_fd, .. } => {
                if new_fd < 0 { return Err(Errno::Ebadf); }
                live_fds.insert(new_fd, false);
                explicit_keep.insert(new_fd);
                action_closed_parent.remove(&new_fd);
            }
            PosixSpawnFileAction::Inherit { fd } => {
                if fd < 0 || !live_fds.contains_key(&fd) { return Err(Errno::Ebadf); }
                live_fds.insert(fd, false);
                explicit_keep.insert(fd);
            }
            PosixSpawnFileAction::Chdir { .. } => {}
            PosixSpawnFileAction::Fchdir { fd } => {
                if fd < 0 || !live_fds.contains_key(&fd) { return Err(Errno::Ebadf); }
            }
        }
    }
    let cur: Vec<ParentOpenFd> = live_fds.into_iter().map(|(fd, c)| ParentOpenFd::new(fd, c)).collect();
    let keep: Vec<i32> = explicit_keep.into_iter().collect();
    let mut plan = plan_child_fd_table(&cur, &keep, flags)?;
    for fd in action_closed_parent {
        if !plan.surviving_fds.contains(&fd) && !plan.closed_on_spawn_fds.contains(&fd) {
            plan.closed_on_spawn_fds.push(fd);
        }
    }
    plan.closed_on_spawn_fds.sort_unstable();
    Ok(plan)
}
