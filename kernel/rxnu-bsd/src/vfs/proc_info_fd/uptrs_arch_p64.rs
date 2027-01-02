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

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::BsdResult;
use crate::kqueue::{EV_ADD, EV_DELETE, EV_ENABLE, EV_ERROR, EV_ONESHOT, EV_UDATA_SPECIFIC, KqueueInstance};
use crate::syscall::proc_info_consts::*;
use crate::vfs::types::{PROC_THREAD_MAP, ProcThreadTelemetryEntry};
use crate::vfs::{RamFs, RegisteredProcMeta, VfsEntry};

#[derive(Default)]
pub(in crate::vfs::proc_info_fd) struct ProcExtraKqueues {
    pub(in crate::vfs::proc_info_fd) workq: Option<Weak<KqueueInstance>>,
    pub(in crate::vfs::proc_info_fd) workloops: BTreeMap<u64, Weak<KqueueInstance>>,
}

pub(in crate::vfs::proc_info_fd) struct ProcExtraKqueuesRwMap(
    IrqRwLock<BTreeMap<usize, ProcExtraKqueues>>,
);

impl ProcExtraKqueuesRwMap {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }

    #[inline]
    pub(in crate::vfs::proc_info_fd) fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<usize, ProcExtraKqueues>> {
        self.0.read()
    }

    #[inline]
    pub(in crate::vfs::proc_info_fd) fn write(&self) -> IrqRwWriteGuard<'_, BTreeMap<usize, ProcExtraKqueues>> {
        self.0.write()
    }
}

const PROC_EGID_MAP_SHARDS: usize = 16;

#[repr(align(64))]
struct ProcEgidShard(IrqRwLock<BTreeMap<usize, Arc<AtomicU32>>>);

impl ProcEgidShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
const fn proc_egid_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn proc_egid_shard_idx(key: usize) -> usize {
    (proc_egid_splitmix64(key as u64) as usize) & (PROC_EGID_MAP_SHARDS - 1)
}

static PROC_EGID_ARC_MAP: [ProcEgidShard; PROC_EGID_MAP_SHARDS] =
    [const { ProcEgidShard::new() }; PROC_EGID_MAP_SHARDS];
pub(in crate::vfs::proc_info_fd) static PROC_EXTRA_KQUEUES_MAP: ProcExtraKqueuesRwMap =
    ProcExtraKqueuesRwMap::new();
static NEXT_UPTR_SEQ: AtomicU64 = AtomicU64::new(1);

pub const KQUEUE_UPTR_SHARDS: usize = 32;
type KqueueUptrShardMap = BTreeMap<usize, BTreeMap<(i16, u64, u64), (u64, u64)>>;

#[repr(align(64))]
struct AlignedKqueueUptrShard(IrqRwLock<KqueueUptrShardMap>);

impl AlignedKqueueUptrShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

static KQUEUE_UPTR_SHADOW_MAP: [AlignedKqueueUptrShard; KQUEUE_UPTR_SHARDS] =
    [const { AlignedKqueueUptrShard::new() }; KQUEUE_UPTR_SHARDS];

#[inline]
fn kqueue_uptr_shard(kq_uid: usize) -> &'static IrqRwLock<KqueueUptrShardMap> {
    &KQUEUE_UPTR_SHADOW_MAP[(kq_uid ^ (kq_uid >> 7)) & (KQUEUE_UPTR_SHARDS - 1)].0
}

pub(crate) fn purge_kqueue_uptr_shadow_uid(kq_uid: usize) {
    let shard = kqueue_uptr_shard(kq_uid);
    if shard.read().contains_key(&kq_uid) {
        shard.write().remove(&kq_uid);
    }
}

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
        let arc_opt = PROC_EGID_ARC_MAP[proc_egid_shard_idx(key)]
            .0
            .read()
            .get(&key)
            .cloned();
        arc_opt.map_or_else(
            || self.gid.load(Ordering::Acquire),
            |a| a.load(Ordering::Acquire),
        )
    }

    pub fn set_thread_name_bytes(&self, pid: u32, tid: u64, raw_name: &[u8]) {
        let eff_tid = if tid == 0 { ((pid as u64) << 16) | 1 } else { tid };
        self.register_thread_telemetry(pid, eff_tid);
        let key = self.proc_instance_key();
        let mut g = PROC_THREAD_MAP.write_for_key(key);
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
        let mut g = PROC_THREAD_MAP.write_for_key(key);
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
        let mut g = PROC_THREAD_MAP.write_for_key(key);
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
        let g = PROC_THREAD_MAP.read_for_key(key);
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
            .read_for_key(key)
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
            let g = self.proc_signals.read();
            g.get(&pid).map(|m| m.proc_instance_key())
        };
        if let Some(key) = key_opt {
            PROC_EGID_ARC_MAP[proc_egid_shard_idx(key)]
                .0
                .write()
                .insert(key, Arc::clone(egid));
            PROC_EXTRA_KQUEUES_MAP.write().entry(key).or_default().workq =
                Some(Arc::downgrade(workq_kq));
        }
    }

    pub fn bind_proc_workloop_kqueue(&self, pid: u32, wl_id: u64, kq: &Arc<KqueueInstance>) {
        let key_opt = {
            let g = self.proc_signals.read();
            g.get(&pid).map(|m| m.proc_instance_key())
        };
        if let Some(key) = key_opt {
            PROC_EXTRA_KQUEUES_MAP
                .write()
                .entry(key)
                .or_default()
                .workloops
                .insert(wl_id, Arc::downgrade(kq));
        }
    }

    /// Returns the addresses of all `KQUEUE_UPTR_SHARDS` cache-aligned shadow-map shards.
    pub fn kqueue_uptr_shard_addrs() -> [usize; KQUEUE_UPTR_SHARDS] {
        let mut addrs = [0usize; KQUEUE_UPTR_SHARDS];
        let mut i = 0;
        while i < KQUEUE_UPTR_SHARDS {
            addrs[i] = (&KQUEUE_UPTR_SHADOW_MAP[i] as *const AlignedKqueueUptrShard) as usize;
            i += 1;
        }
        addrs
    }

    /// Mirrors applied `(filter, ident, flags, udata)` changelist items and `(filter, ident, flags, udata, data)`
    /// delivered/error events for `kq` into the `PROC_PIDLISTUPTRS` shadow table.
    pub fn record_kqueue_uptr_tuples(
        kq: &Arc<KqueueInstance>,
        changes: &[(i16, u64, u16, u64)],
        delivered: &[(i16, u64, u16, u64, i64)],
        is_workloop_id: bool,
    ) {
        let kq_ptr = kq.uptr_uid();
        let has_effective_change = changes.iter().any(|&(filter, ident, flags, udata)| {
            let mutates = (flags & (EV_ADD | EV_DELETE)) != 0
                || ((flags & EV_ENABLE) != 0 && udata != 0);
            if !mutates {
                return false;
            }
            !delivered.iter().any(|&(ef, eid, efl, eud, edata)| {
                (efl & EV_ERROR) != 0
                    && edata != 0
                    && ef == filter
                    && eid == ident
                    && ((flags & EV_UDATA_SPECIFIC) == 0 || eud == udata)
            })
        });
        let has_delivery_removal = delivered
            .iter()
            .any(|&(_, _, efl, _, _)| (efl & EV_ERROR) == 0 && (efl & (EV_ONESHOT | EV_DELETE)) != 0);

        let shard = kqueue_uptr_shard(kq_ptr);
        if !has_effective_change && !has_delivery_removal {
            if !is_workloop_id && kq.is_empty() {
                let present = shard.read().contains_key(&kq_ptr);
                if present {
                    shard.write().remove(&kq_ptr);
                }
            }
            return;
        }

        kq.mark_uptr_shadow();
        let mut g = shard.write();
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
            let fg = fds_arc.read();
            for ent in fg.table.values() {
                if let VfsEntry::Kqueue(ref kq) = ent.file.entry {
                    let ptr = kq.uptr_uid();
                    if !live_kqs.iter().any(|&(p, _)| p == ptr) {
                        live_kqs.push((ptr, kq.is_empty()));
                    }
                }
            }
        }
        let key = meta.proc_instance_key();
        let (wq_weak, wl_weaks): (Option<Weak<KqueueInstance>>, Vec<(u64, Weak<KqueueInstance>)>) = {
            let eg = PROC_EXTRA_KQUEUES_MAP.read();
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
            let ptr = wq.uptr_uid();
            if !live_kqs.iter().any(|&(p, _)| p == ptr) {
                live_kqs.push((ptr, wq.is_empty()));
            }
        }
        for (wl_id, w) in wl_weaks {
            if let Some(kq) = w.upgrade() {
                let ptr = kq.uptr_uid();
                if !live_kqs.iter().any(|&(p, _)| p == ptr) {
                    let empty = kq.is_empty()
                        && !self.phase26.kqueue_gcd_v25.has_workloop(pid, wl_id);
                    live_kqs.push((ptr, empty));
                }
            }
        }

        let mut seq_uptrs: Vec<(u64, u64)> = Vec::new();
        for (kq_ptr, is_empty) in live_kqs {
            let shard = kqueue_uptr_shard(kq_ptr);
            if is_empty {
                let present = shard.read().contains_key(&kq_ptr);
                if present {
                    shard.write().remove(&kq_ptr);
                }
                continue;
            }
            let sg = shard.read();
            if let Some(notes) = sg.get(&kq_ptr) {
                for &(seq, udata) in notes.values() {
                    if udata != 0 {
                        seq_uptrs.push((seq, udata));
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
}
