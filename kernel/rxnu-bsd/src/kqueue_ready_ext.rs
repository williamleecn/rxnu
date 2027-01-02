#![forbid(unsafe_code)]

//! Lock-unnested snapshot probes and incremental ready-index helpers (`KnoteTable`)
//! for `KqueueInstance`. Keeps maximum `IrqSpinLock` depth at 1 across `fds`, `ipc`,
//! `kq.notes`, and `vm` during `kevent`/`kevent64`/`kevent_qos`/`kevent_id`.

use super::{
    EVFILT_MACHPORT, EVFILT_READ, EVFILT_SOCK, EVFILT_TIMER, EVFILT_VNODE, EVFILT_WORKLOOP,
    EVFILT_WRITE, EV_DELETE, EV_EXTIDX_WL_ADDR, KeventQosWire, Knote, KqueueInstance,
    MACH_RCV_MSG_FFLAG,
};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::Ordering;
use rxnu_mach::PortName;

/// Pre-probed Mach port readiness captured under `proc.task.ipc.lock()` alone.
#[derive(Debug, Clone, Default)]
pub struct MachPortPollSnapshot {
    pub first_ready: Vec<(u32, Option<u32>)>,
    pub pending_counts: Vec<(u32, usize)>,
}

impl MachPortPollSnapshot {
    pub fn first_ready_member(&self, port: u32) -> Option<PortName> {
        self.first_ready
            .iter()
            .find(|&&(p, _)| p == port)
            .and_then(|&(_, m)| m.map(PortName))
    }

    pub fn pending_count(&self, port: u32) -> usize {
        self.pending_counts
            .iter()
            .find(|&&(p, _)| p == port)
            .map(|&(_, c)| c)
            .unwrap_or(0)
    }
}

/// Watched descriptors and Mach ports collected from `KqueueInstance` without holding
/// `proc.fds`, `proc.task.ipc`, or `proc.task.vm`.
#[derive(Debug, Clone, Default)]
pub struct KqueuePollTargets {
    pub rw_fds: Vec<i32>,
    pub sock_fds: Vec<i32>,
    pub vnode_fds: Vec<i32>,
    pub mach_ports: Vec<(u32, bool)>,
}

impl KqueuePollTargets {
    #[inline]
    pub fn needs_fds(&self) -> bool {
        !self.rw_fds.is_empty() || !self.sock_fds.is_empty() || !self.vnode_fds.is_empty()
    }

    #[inline]
    pub fn needs_ipc(&self) -> bool {
        !self.mach_ports.is_empty()
    }
}

#[inline]
fn push_unique_i32(out: &mut Vec<i32>, val: i32) {
    if !out.contains(&val) {
        out.push(val);
    }
}

#[inline]
fn push_unique_u64(out: &mut Vec<u64>, val: u64) {
    if val >= 0x1000 && !out.contains(&val) {
        out.push(val);
    }
}

/// `BTreeMap` of knotes paired with incremental key sets under the single `notes` lock.
#[derive(Debug, Default)]
pub(super) struct KnoteTable {
    map: BTreeMap<(i16, u64, u64), Knote>,
    pub(super) triggered_keys: BTreeSet<(i16, u64, u64)>,
    pub(super) polled_keys: BTreeSet<(i16, u64, u64)>,
    pub(super) timer_keys: BTreeSet<(i16, u64, u64)>,
}

impl KnoteTable {
    pub(super) fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            triggered_keys: BTreeSet::new(),
            polled_keys: BTreeSet::new(),
            timer_keys: BTreeSet::new(),
        }
    }

    pub(super) fn rebuild_indices(&mut self) {
        self.triggered_keys.clear();
        self.polled_keys.clear();
        self.timer_keys.clear();
        for (&key, kn) in self.map.iter() {
            if !kn.enabled {
                continue;
            }
            if kn.triggered || kn.defer_delete {
                self.triggered_keys.insert(key);
            }
            match kn.filter {
                EVFILT_TIMER if kn.timer_deadline_ns < u64::MAX => {
                    self.timer_keys.insert(key);
                }
                EVFILT_READ | EVFILT_WRITE | EVFILT_SOCK | EVFILT_MACHPORT | EVFILT_WORKLOOP => {
                    self.polled_keys.insert(key);
                }
                _ => {}
            }
        }
    }

    pub(super) fn sync_key_indices(&mut self, key: (i16, u64, u64)) {
        if let Some(kn) = self.map.get(&key) {
            if kn.enabled && (kn.triggered || kn.defer_delete) {
                self.triggered_keys.insert(key);
            } else {
                self.triggered_keys.remove(&key);
            }
            match kn.filter {
                EVFILT_TIMER if kn.enabled && kn.timer_deadline_ns < u64::MAX => {
                    self.timer_keys.insert(key);
                }
                EVFILT_TIMER => {
                    self.timer_keys.remove(&key);
                }
                EVFILT_READ | EVFILT_WRITE | EVFILT_SOCK | EVFILT_MACHPORT | EVFILT_WORKLOOP
                    if kn.enabled =>
                {
                    self.polled_keys.insert(key);
                }
                _ => {
                    self.polled_keys.remove(&key);
                }
            }
        } else {
            self.triggered_keys.remove(&key);
            self.polled_keys.remove(&key);
            self.timer_keys.remove(&key);
        }
    }

    pub(super) fn collect_poll_candidates(
        &self,
        poll_now_ns: u64,
        earliest_timer_ns: u64,
    ) -> Vec<(i16, u64, u64)> {
        let timer_due = earliest_timer_ns < u64::MAX && poll_now_ns >= earliest_timer_ns;
        let cap = self.triggered_keys.len()
            + self.polled_keys.len()
            + if timer_due { self.timer_keys.len() } else { 0 };
        let mut out = Vec::with_capacity(cap);
        for &k in &self.triggered_keys {
            out.push(k);
        }
        for &k in &self.polled_keys {
            if !self.triggered_keys.contains(&k) {
                out.push(k);
            }
        }
        if timer_due {
            for &k in &self.timer_keys {
                if !self.triggered_keys.contains(&k) && !self.polled_keys.contains(&k) {
                    out.push(k);
                }
            }
        }
        out.sort_unstable();
        out
    }
}

impl Deref for KnoteTable {
    type Target = BTreeMap<(i16, u64, u64), Knote>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl DerefMut for KnoteTable {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.map
    }
}

impl KqueueInstance {
    /// Collects user virtual addresses for `EVFILT_WORKLOOP` knotes and pending changes
    /// so the caller can read them under `proc.task.vm.lock()` alone before taking `notes`.
    pub fn collect_workloop_addrs(&self, changes: &[KeventQosWire]) -> Vec<u64> {
        let mut addrs = Vec::new();
        for ch in changes {
            if ch.filter == EVFILT_WORKLOOP {
                push_unique_u64(&mut addrs, ch.ext[EV_EXTIDX_WL_ADDR]);
            }
        }
        let cached = self.wl_state_va.load(Ordering::Acquire);
        if cached >= 0x1000 && (!changes.is_empty() || self.has_triggered()) {
            push_unique_u64(&mut addrs, cached);
        }
        let g = self.notes.read();
        if !g.polled_keys.is_empty() {
            for &key in &g.polled_keys {
                if key.0 == EVFILT_WORKLOOP {
                    if let Some(kn) = g.get(&key) {
                        push_unique_u64(&mut addrs, kn.ext[EV_EXTIDX_WL_ADDR]);
                    }
                }
            }
        }
        addrs
    }

    /// Snapshots FD, socket, vnode, and Mach port identifiers watched by enabled knotes
    /// or incoming `changes` so the caller can probe `fds` and `ipc` with lock depth 1.
    pub fn snapshot_poll_targets(&self, changes: &[KeventQosWire]) -> KqueuePollTargets {
        let mut targets = KqueuePollTargets::default();
        for ch in changes {
            if (ch.flags & EV_DELETE) != 0 {
                continue;
            }
            match ch.filter {
                EVFILT_READ => {
                    let fd = ch.ident as i32;
                    push_unique_i32(&mut targets.rw_fds, fd);
                    push_unique_i32(&mut targets.vnode_fds, fd);
                }
                EVFILT_WRITE => push_unique_i32(&mut targets.rw_fds, ch.ident as i32),
                EVFILT_SOCK => push_unique_i32(&mut targets.sock_fds, ch.ident as i32),
                EVFILT_VNODE => push_unique_i32(&mut targets.vnode_fds, ch.ident as i32),
                EVFILT_MACHPORT => {
                    let item = (ch.ident as u32, (ch.fflags & MACH_RCV_MSG_FFLAG) != 0);
                    if !targets.mach_ports.contains(&item) {
                        targets.mach_ports.push(item);
                    }
                }
                _ => {}
            }
        }
        let g = self.notes.read();
        for &key in &g.polled_keys {
            let Some(kn) = g.get(&key) else {
                continue;
            };
            if !kn.enabled {
                continue;
            }
            match kn.filter {
                EVFILT_READ => {
                    let fd = kn.ident as i32;
                    push_unique_i32(&mut targets.rw_fds, fd);
                    push_unique_i32(&mut targets.vnode_fds, fd);
                }
                EVFILT_WRITE => push_unique_i32(&mut targets.rw_fds, kn.ident as i32),
                EVFILT_SOCK => push_unique_i32(&mut targets.sock_fds, kn.ident as i32),
                EVFILT_MACHPORT => {
                    let item = (kn.ident as u32, (kn.watch_fflags & MACH_RCV_MSG_FFLAG) != 0);
                    if !targets.mach_ports.contains(&item) {
                        targets.mach_ports.push(item);
                    }
                }
                _ => {}
            }
        }
        targets
    }
}
