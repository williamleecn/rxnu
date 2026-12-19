#![forbid(unsafe_code)]

//! Phase LXIV (`M317`, `v63.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Darwin 25 `#336 proc_info` `PROC_PIDLISTUPTRS (26)` (`proc_list_uptrs`),
//! `PROC_PIDARCHINFO (19)` (`struct proc_archinfo`), `PROC_PIDPLATFORMINFO (30)`,
//! `PROC_INFO_CALL_DIRTYCONTROL`, and Extended `RegisteredProcMeta` Helpers.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rxnu_hal::sync::IrqSpinLock;

use crate::errno::{BsdResult, Errno};
use crate::kqueue::{EV_ADD, EV_DELETE, EV_ENABLE, EV_ERROR, EV_ONESHOT, EV_UDATA_SPECIFIC, KqueueInstance};
use crate::proc::BsdProcess;
use crate::syscall::proc_info_consts::*;
use crate::vfs::types::{PROC_THREAD_MAP, ProcThreadTelemetryEntry};
use crate::vfs::{RamFs, RegisteredProcMeta, VfsEntry};

#[derive(Default)]
struct ProcExtraKqueues {
    workq: Option<Weak<KqueueInstance>>,
    workloops: BTreeMap<u64, Weak<KqueueInstance>>,
}

static PROC_EGID_ARC_MAP: IrqSpinLock<BTreeMap<usize, Arc<AtomicU32>>> =
    IrqSpinLock::new(BTreeMap::new());
static PROC_EXTRA_KQUEUES_MAP: IrqSpinLock<BTreeMap<usize, ProcExtraKqueues>> =
    IrqSpinLock::new(BTreeMap::new());
static NEXT_UPTR_SEQ: AtomicU64 = AtomicU64::new(1);

#[allow(clippy::type_complexity)]
static KQUEUE_UPTR_SHADOW_MAP: IrqSpinLock<
    BTreeMap<usize, BTreeMap<(i16, u64, u64), (u64, u64)>>,
> = IrqSpinLock::new(BTreeMap::new());

fn resolve_shadow_knote_key(
    g: &BTreeMap<(i16, u64, u64), (u64, u64)>,
    filter: i16,
    ident: u64,
    flags: u16,
    udata: u64,
) -> (i16, u64, u64) {
    if (flags & EV_UDATA_SPECIFIC) != 0 {
        return (filter, ident, udata);
    }
    if g.contains_key(&(filter, ident, 0)) {
        return (filter, ident, 0);
    }
    if (flags & EV_ADD) == 0 {
        if udata != 0 && g.contains_key(&(filter, ident, udata)) {
            return (filter, ident, udata);
        }
        if let Some((&k, _)) = g.range((filter, ident, 0)..=(filter, ident, u64::MAX)).next() {
            return k;
        }
    }
    (filter, ident, 0)
}

impl RegisteredProcMeta {
    #[inline]
    pub fn effective_gid(&self) -> u32 {
        let key = self.proc_instance_key();
        let arc_opt = PROC_EGID_ARC_MAP.lock().get(&key).cloned();
        arc_opt.map_or_else(
            || self.gid.load(Ordering::Acquire),
            |a| a.load(Ordering::Acquire),
        )
    }

    pub fn set_thread_name_bytes(&self, pid: u32, tid: u64, raw_name: &[u8]) {
        let eff_tid = if tid == 0 { ((pid as u64) << 16) | 1 } else { tid };
        self.register_thread_telemetry(pid, eff_tid);
        let key = self.proc_instance_key();
        let mut g = PROC_THREAD_MAP.lock();
        if let Some(map) = g.get_mut(&key) {
            if let Some(ent) = map.get_mut(&eff_tid) {
                ent.name = [0u8; 64];
                let nul_end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
                let take = nul_end.min(63);
                ent.name[..take].copy_from_slice(&raw_name[..take]);
                ent.has_explicit_name = true;
                ent.system_time_ns = ent.system_time_ns.saturating_add(25_000);
            }
        }
    }

    pub fn add_thread_cpu_time_ns(&self, pid: u32, tid: u64, user_ns: u64, sys_ns: u64) {
        let eff_tid = if tid == 0 { ((pid as u64) << 16) | 1 } else { tid };
        self.register_thread_telemetry(pid, eff_tid);
        let key = self.proc_instance_key();
        let mut g = PROC_THREAD_MAP.lock();
        if let Some(map) = g.get_mut(&key) {
            if let Some(ent) = map.get_mut(&eff_tid) {
                ent.user_time_ns = ent.user_time_ns.saturating_add(user_ns);
                ent.system_time_ns = ent.system_time_ns.saturating_add(sys_ns);
            }
        }
    }

    pub fn set_thread_qos_priority(&self, pid: u32, tid: u64, qos: u8, base_pri: i32, cur_pri: i32) {
        let eff_tid = if tid == 0 { ((pid as u64) << 16) | 1 } else { tid };
        self.register_thread_telemetry(pid, eff_tid);
        let key = self.proc_instance_key();
        let mut g = PROC_THREAD_MAP.lock();
        if let Some(map) = g.get_mut(&key) {
            if let Some(ent) = map.get_mut(&eff_tid) {
                ent.qos_tier = qos;
                ent.base_priority = base_pri.clamp(1, 63);
                ent.cur_priority = cur_pri.clamp(1, 63);
            }
        }
    }

    pub fn live_thread_ids(&self, pid: u32) -> Vec<u64> {
        let main_tid = ((pid as u64) << 16) | 1;
        self.register_thread_telemetry(pid, main_tid);
        let key = self.proc_instance_key();
        let g = PROC_THREAD_MAP.lock();
        let mut out = vec![main_tid];
        if let Some(map) = g.get(&key) {
            for &t in map.keys() {
                if t != main_tid {
                    out.push(t);
                }
            }
        }
        out
    }

    pub(crate) fn thread_telemetry_snapshot(
        &self,
        pid: u32,
        tid: u64,
    ) -> Option<ProcThreadTelemetryEntry> {
        let main_tid = ((pid as u64) << 16) | 1;
        self.register_thread_telemetry(pid, main_tid);
        let target = if tid == 0 { main_tid } else { tid };
        let key = self.proc_instance_key();
        PROC_THREAD_MAP
            .lock()
            .get(&key)
            .and_then(|m| m.get(&target).copied())
    }
}

impl RamFs {
    pub fn bind_proc_egid_and_workq(
        &self,
        pid: u32,
        egid: &Arc<AtomicU32>,
        workq_kq: &Arc<KqueueInstance>,
    ) {
        let key_opt = {
            let g = self.proc_signals.lock();
            g.get(&pid).map(|m| m.proc_instance_key())
        };
        if let Some(key) = key_opt {
            PROC_EGID_ARC_MAP.lock().insert(key, Arc::clone(egid));
            PROC_EXTRA_KQUEUES_MAP.lock().entry(key).or_default().workq =
                Some(Arc::downgrade(workq_kq));
        }
    }

    pub fn bind_proc_workloop_kqueue(&self, pid: u32, wl_id: u64, kq: &Arc<KqueueInstance>) {
        let key_opt = {
            let g = self.proc_signals.lock();
            g.get(&pid).map(|m| m.proc_instance_key())
        };
        if let Some(key) = key_opt {
            PROC_EXTRA_KQUEUES_MAP
                .lock()
                .entry(key)
                .or_default()
                .workloops
                .insert(wl_id, Arc::downgrade(kq));
        }
    }

    /// Mirrors applied `(filter, ident, flags, udata)` changelist items and `(filter, ident, flags, udata, data)`
    /// delivered/error events for `kq` into the `PROC_PIDLISTUPTRS` shadow table.
    pub(crate) fn record_kqueue_uptr_tuples(
        kq: &Arc<KqueueInstance>,
        changes: &[(i16, u64, u16, u64)],
        delivered: &[(i16, u64, u16, u64, i64)],
        is_workloop_id: bool,
    ) {
        let kq_ptr = Arc::as_ptr(kq) as usize;
        let mut g = KQUEUE_UPTR_SHADOW_MAP.lock();
        let notes = g.entry(kq_ptr).or_default();

        for &(filter, ident, flags, udata) in changes {
            let failed = delivered.iter().any(|&(ef, eid, efl, eud, edata)| {
                (efl & EV_ERROR) != 0
                    && edata != 0
                    && ef == filter
                    && eid == ident
                    && ((flags & EV_UDATA_SPECIFIC) == 0 || eud == udata)
            });
            if failed {
                continue;
            }
            let key = resolve_shadow_knote_key(notes, filter, ident, flags, udata);
            if (flags & EV_DELETE) != 0 {
                notes.remove(&key);
            } else if (flags & EV_ADD) != 0 {
                let seq = notes
                    .get(&key)
                    .map_or_else(|| NEXT_UPTR_SEQ.fetch_add(1, Ordering::Relaxed), |&(s, _)| s);
                notes.insert(key, (seq, udata));
            } else if (flags & EV_ENABLE) != 0 && udata != 0 {
                if let Some(ent) = notes.get_mut(&key) {
                    if key.2 == 0 {
                        ent.1 = udata;
                    }
                }
            }
        }

        for &(ef, eid, efl, eud, _) in delivered {
            if (efl & EV_ERROR) == 0 && (efl & (EV_ONESHOT | EV_DELETE)) != 0 {
                let key = resolve_shadow_knote_key(notes, ef, eid, efl, eud);
                notes.remove(&key);
            }
        }

        if !is_workloop_id && kq.is_empty() {
            g.remove(&kq_ptr);
        }
    }

    /// Collects live non-zero `u64` `udata` pointers across all open kqueues of `(pid, meta)`
    /// without locking `self.proc_signals` (safe inside `query_proc_pidinfo_extended`).
    pub(in crate::vfs::proc_info_fd) fn collect_kqueue_uptrs_from_meta(
        &self,
        pid: u32,
        meta: &RegisteredProcMeta,
    ) -> Vec<u64> {
        let mut live_kqs: Vec<(usize, bool)> = Vec::new();
        if let Some(fds_arc) = meta.fds.upgrade() {
            let fg = fds_arc.lock();
            for ent in fg.table.values() {
                if let VfsEntry::Kqueue(ref kq) = ent.file.entry {
                    let ptr = Arc::as_ptr(kq) as usize;
                    if !live_kqs.iter().any(|&(p, _)| p == ptr) {
                        live_kqs.push((ptr, kq.is_empty()));
                    }
                }
            }
        }
        let key = meta.proc_instance_key();
        let (wq_weak, wl_weaks): (Option<Weak<KqueueInstance>>, Vec<(u64, Weak<KqueueInstance>)>) = {
            let eg = PROC_EXTRA_KQUEUES_MAP.lock();
            if let Some(ex) = eg.get(&key) {
                (
                    ex.workq.clone(),
                    ex.workloops
                        .iter()
                        .map(|(&id, w)| (id, w.clone()))
                        .collect(),
                )
            } else {
                (None, Vec::new())
            }
        };
        if let Some(wq) = wq_weak.and_then(|w| w.upgrade()) {
            let ptr = Arc::as_ptr(&wq) as usize;
            if !live_kqs.iter().any(|&(p, _)| p == ptr) {
                live_kqs.push((ptr, wq.is_empty()));
            }
        }
        for (wl_id, w) in wl_weaks {
            if let Some(kq) = w.upgrade() {
                let ptr = Arc::as_ptr(&kq) as usize;
                if !live_kqs.iter().any(|&(p, _)| p == ptr) {
                    let empty = kq.is_empty()
                        && !self.phase26.kqueue_gcd_v25.has_workloop(pid, wl_id);
                    live_kqs.push((ptr, empty));
                }
            }
        }

        let mut seq_uptrs: Vec<(u64, u64)> = Vec::new();
        {
            let mut sg = KQUEUE_UPTR_SHADOW_MAP.lock();
            for (kq_ptr, is_empty) in live_kqs {
                if is_empty {
                    sg.remove(&kq_ptr);
                    continue;
                }
                if let Some(notes) = sg.get(&kq_ptr) {
                    for &(seq, udata) in notes.values() {
                        if udata != 0 {
                            seq_uptrs.push((seq, udata));
                        }
                    }
                }
            }
        }
        seq_uptrs.sort_unstable_by_key(|&(seq, _)| seq);
        let mut out = Vec::with_capacity(seq_uptrs.len());
        for (_, udata) in seq_uptrs {
            if !out.contains(&udata) {
                out.push(udata);
            }
        }
        out
    }

    pub(in crate::vfs::proc_info_fd) fn query_proc_arch_platform_or_uptrs(
        &self,
        pid: u32,
        meta: &RegisteredProcMeta,
        flavor: i32,
        buffersize: usize,
    ) -> Option<BsdResult<(Vec<u8>, i64)>> {
        match flavor {
            PROC_PIDARCHINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_ARCHINFO as i64)));
                }
                let mut ai = [0u8; SIZEOF_PROC_ARCHINFO];
                ai[0..4].copy_from_slice(&CPU_TYPE_X86_64_DARWIN.to_le_bytes());
                ai[4..8].copy_from_slice(&CPU_SUBTYPE_X86_64_ALL_DARWIN.to_le_bytes());
                let take = ai.len().min(buffersize);
                Some(Ok((ai[..take].to_vec(), take as i64)))
            }
            PROC_PIDPLATFORMINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_PLATFORMINFO as i64)));
                }
                let bytes = DARWIN_PLATFORM_MACOS.to_le_bytes();
                let take = bytes.len().min(buffersize);
                Some(Ok((bytes[..take].to_vec(), take as i64)))
            }
            PROC_PIDLISTUPTRS => {
                let uptrs = self.collect_kqueue_uptrs_from_meta(pid, meta);
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), (uptrs.len() * SIZEOF_PROC_UPTR) as i64)));
                }
                let max_items = buffersize / SIZEOF_PROC_UPTR;
                let take_items = uptrs.len().min(max_items);
                let mut out = Vec::with_capacity(take_items * SIZEOF_PROC_UPTR);
                for uptr in uptrs.into_iter().take(take_items) {
                    out.extend_from_slice(&uptr.to_le_bytes());
                }
                let ret = out.len() as i64;
                Some(Ok((out, ret)))
            }
            _ => None,
        }
    }

    pub(super) fn handle_proc_dirtycontrol(
        &self,
        proc: &BsdProcess,
        pid: i32,
        flavor: i32,
        flags: u32,
    ) -> BsdResult<i64> {
        if pid <= 0 {
            return Err(Errno::Einval);
        }
        let target_pid = pid as u32;
        let g = self.proc_signals.lock();
        let Some(meta) = g.get(&target_pid) else {
            drop(g);
            if flavor == PROC_DIRTYCONTROL_GET {
                let exited_opt = self.exited_dirty.lock().get(&target_pid).cloned();
                if let Some((d, _, _)) = exited_opt {
                    return Ok(d as i64);
                }
            }
            return Err(Errno::Esrch);
        };
        if meta.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        let target_uid = meta.uid.load(Ordering::Acquire);
        let caller_euid = proc.euid.load(Ordering::Acquire);
        if flavor != PROC_DIRTYCONTROL_GET
            && caller_euid != 0
            && target_pid != proc.pid
            && caller_euid != target_uid
        {
            return Err(Errno::Eperm);
        }
        match flavor {
            PROC_DIRTYCONTROL_TRACK => {
                let mut mapped = 0u32;
                if (flags & PROC_DIRTY_TRACK) != 0 { mapped |= PROC_DIRTY_TRACKED; }
                if (flags & PROC_DIRTY_ALLOW_IDLE_EXIT) != 0 { mapped |= PROC_DIRTY_ALLOWS_IDLE_EXIT; }
                if (flags & PROC_DIRTY_LAUNCH_IN_PROGRESS) != 0 { mapped |= PROC_DIRTY_LAUNCH_IS_IN_PROGRESS; }
                let prev = meta.dirty_state.load(Ordering::Acquire) & PROC_DIRTY_IS_DIRTY;
                meta.dirty_state.store(mapped | prev, Ordering::Release);
                Ok(0)
            }
            PROC_DIRTYCONTROL_SET => {
                if (flags & 1) != 0 {
                    let cur = meta.dirty_state.load(Ordering::Acquire);
                    meta.dirty_state.store(
                        (cur | PROC_DIRTY_IS_DIRTY) & !PROC_DIRTY_LAUNCH_IS_IN_PROGRESS,
                        Ordering::Release,
                    );
                } else {
                    meta.dirty_state.fetch_and(!PROC_DIRTY_IS_DIRTY, Ordering::AcqRel);
                }
                Ok(0)
            }
            PROC_DIRTYCONTROL_GET => Ok(meta.dirty_state.load(Ordering::Acquire) as i64),
            PROC_DIRTYCONTROL_CLEAR => {
                meta.dirty_state.fetch_and(!flags, Ordering::AcqRel);
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }
}
