//! Stage M201 (`v39.1.0`, Phase XLI) — Darwin 24.2 Mach `MACH_PORT_QLIMIT_MAX`
//! Per-Sender Token-Bucket Backpressure, Full-Queue Turnstile QoS Priority Wait
//! Queue & Starvation Guard (`/dev/machqlim`, `sysctl [1, 282]`
//! `kern.mach_port_backpressure_summary`):
//! - Bounded `MQLIM_MAX_PORTS` (`64`) Mach port queue arbiter (`MQLIM_IOC_CONFIG_PORT`,
//!   `0xC030_5101`, `48B`) enforcing `qlimit` in `1..=64`, `per_sender_cap` in
//!   `1..=qlimit`, and owner/root authorization on `DEQUEUE_WAKE` (`2`) and `DESTROY_PORT` (`3`)
//! - Per-sender token-bucket in-flight quota enforcement (`Errno::Eagain` + `sender_quota_throttles`)
//! - Full-queue Turnstile QoS priority wait queue (`MQLIM_SEND_WAIT_TURNSTILE`) with dynamic
//!   `inherited_qos`, `(qos_tier, rel_prio, FIFO)` promotion, `MQLIM_STARVATION_AGE_THRESHOLD`
//!   anti-starvation aging, and root-only `MQLIM_SEND_ALWAYS_PRIV` bypass (`0xC028_5102`, `40B`).

#[path = "mach_port_backpressure_ext.rs"]
mod mach_port_backpressure_ext;

pub use crate::mach_port_backpressure_consts::*;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Process type alias matching `BsdProcess` across RXNU BSD subsystems.
pub type Process = BsdProcess;

/// Global static `/dev/machqlim` Darwin 24.2 Mach `MACH_PORT_QLIMIT_MAX`
/// Per-Sender Token-Bucket Backpressure & Turnstile QoS Wait Queue instance.
pub static GLOBAL_MACH_PORT_BACKPRESSURE: MachPortBackpressureSubsystem =
    MachPortBackpressureSubsystem::new();

/// Read-only diagnostic snapshot of an in-flight queued Mach port message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueuedMachMsgSnapshot {
    pub sender_pid: u32,
    pub sender_tid: u32,
    pub qos_tier: u8,
    pub rel_prio: u8,
    pub msg_bytes: u16,
    pub msg_tag: u64,
    pub bypass_quota: bool,
}

/// Read-only diagnostic snapshot of a parked full-queue Turnstile sender waiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnstileParkedWaiterSnapshot {
    pub sender_pid: u32,
    pub sender_tid: u32,
    pub qos_tier: u8,
    pub effective_qos_tier: u8,
    pub rel_prio: u8,
    pub msg_bytes: u16,
    pub msg_tag: u64,
    pub bypass_rounds: u32,
}

/// Read-only diagnostic snapshot of an active backpressure-managed Mach port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachBackpressurePortSnapshot {
    pub port_id: u32,
    pub owner_pid: u32,
    pub qlimit: u16,
    pub per_sender_cap: u16,
    pub context_cookie: u64,
    pub queued_msgs: u32,
    pub parked_waiters: u32,
    pub inherited_qos: u32,
    pub wake_promotions: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QueuedPortMsg {
    sender_pid: u32,
    sender_tid: u32,
    qos_tier: u8,
    rel_prio: u8,
    msg_bytes: u16,
    msg_tag: u64,
    bypass_quota: bool,
}

impl QueuedPortMsg {
    #[inline]
    const fn to_snapshot(self) -> QueuedMachMsgSnapshot {
        QueuedMachMsgSnapshot {
            sender_pid: self.sender_pid,
            sender_tid: self.sender_tid,
            qos_tier: self.qos_tier,
            rel_prio: self.rel_prio,
            msg_bytes: self.msg_bytes,
            msg_tag: self.msg_tag,
            bypass_quota: self.bypass_quota,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TurnstileParkedWaiter {
    sender_pid: u32,
    sender_tid: u32,
    qos_tier: u8,
    rel_prio: u8,
    msg_bytes: u16,
    msg_tag: u64,
    enqueue_seq: u64,
    bypass_rounds: u32,
}

impl TurnstileParkedWaiter {
    #[inline]
    const fn effective_qos(&self) -> u8 {
        effective_turnstile_waiter_qos(self.qos_tier, self.bypass_rounds)
    }

    #[inline]
    const fn to_snapshot(self) -> TurnstileParkedWaiterSnapshot {
        TurnstileParkedWaiterSnapshot {
            sender_pid: self.sender_pid,
            sender_tid: self.sender_tid,
            qos_tier: self.qos_tier,
            effective_qos_tier: self.effective_qos(),
            rel_prio: self.rel_prio,
            msg_bytes: self.msg_bytes,
            msg_tag: self.msg_tag,
            bypass_rounds: self.bypass_rounds,
        }
    }
}

struct MachBackpressurePort {
    port_id: u32,
    owner_pid: u32,
    qlimit: u16,
    per_sender_cap: u16,
    context_cookie: u64,
    queue: VecDeque<QueuedPortMsg>,
    waiters: Vec<TurnstileParkedWaiter>,
    inherited_qos: u32,
    wake_promotions: u64,
}

impl MachBackpressurePort {
    fn new(port_id: u32, owner_pid: u32, qlimit: u16, per_sender_cap: u16, cookie: u64) -> Self {
        Self {
            port_id,
            owner_pid,
            qlimit,
            per_sender_cap,
            context_cookie: cookie,
            queue: VecDeque::new(),
            waiters: Vec::new(),
            inherited_qos: 0,
            wake_promotions: 0,
        }
    }

    #[inline]
    fn sender_inflight_count(&self, sender_tid: u32) -> usize {
        self.queue.iter().filter(|m| m.sender_tid == sender_tid).count()
    }

    fn recompute_inherited_qos(&mut self) {
        self.inherited_qos = self
            .waiters
            .iter()
            .map(|w| w.effective_qos() as u32)
            .max()
            .unwrap_or(0);
    }

    fn pop_highest_priority_waiter(&mut self) -> Option<TurnstileParkedWaiter> {
        if self.waiters.is_empty() {
            return None;
        }
        let mut best_idx = 0usize;
        for idx in 1..self.waiters.len() {
            let (cand, best) = (&self.waiters[idx], &self.waiters[best_idx]);
            let cand_key = (cand.effective_qos(), cand.rel_prio);
            let best_key = (best.effective_qos(), best.rel_prio);
            if cand_key > best_key || (cand_key == best_key && cand.enqueue_seq < best.enqueue_seq) {
                best_idx = idx;
            }
        }
        let woken = self.waiters.remove(best_idx);
        for rem in &mut self.waiters {
            rem.bypass_rounds = rem.bypass_rounds.saturating_add(1);
        }
        self.recompute_inherited_qos();
        Some(woken)
    }

    #[inline]
    fn to_snapshot(&self) -> MachBackpressurePortSnapshot {
        MachBackpressurePortSnapshot {
            port_id: self.port_id,
            owner_pid: self.owner_pid,
            qlimit: self.qlimit,
            per_sender_cap: self.per_sender_cap,
            context_cookie: self.context_cookie,
            queued_msgs: self.queue.len() as u32,
            parked_waiters: self.waiters.len() as u32,
            inherited_qos: self.inherited_qos,
            wake_promotions: self.wake_promotions,
        }
    }
}

struct MachPortBackpressureState {
    next_waiter_seq: u64,
    ports: BTreeMap<u32, MachBackpressurePort>,
    messages_enqueued: u64,
    sender_quota_throttles: u64,
    turnstile_wake_promotions: u64,
    perm_denials: u64,
}

impl MachPortBackpressureState {
    const fn new() -> Self {
        Self {
            next_waiter_seq: 0,
            ports: BTreeMap::new(),
            messages_enqueued: 0,
            sender_quota_throttles: 0,
            turnstile_wake_promotions: 0,
            perm_denials: 0,
        }
    }
}

/// Kernel-wide Stage M201 (`v39.1.0`) Darwin 24.2 Mach `MACH_PORT_QLIMIT_MAX`
/// Per-Sender Token-Bucket Backpressure, Full-Queue Turnstile QoS Priority Wait
/// Queue & Starvation Guard (`/dev/machqlim`).

struct ActiveTrackedLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: IrqRwWriteGuard<'a, T>,
    active_pid_items: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active_pid_items
            .store((self.count_fn)(&self.guard), Ordering::Release);
    }
}

impl<T> ActiveTrackedLock<T> {
    #[inline]
    const fn new(inner: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: self.inner.write(),
            active_pid_items: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

#[inline]
fn count_active_pid_items(st: &MachPortBackpressureState) -> usize {
    st.ports.len()
}

pub struct MachPortBackpressureSubsystem {
    state: ActiveTrackedLock<MachPortBackpressureState>,
}

impl Default for MachPortBackpressureSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachPortBackpressureSubsystem {
    /// Const-constructible `MachPortBackpressureSubsystem` initialized with an empty port table.
    pub const fn new() -> Self {
        Self {
            state: ActiveTrackedLock::new(MachPortBackpressureState::new(), count_active_pid_items),
        }
    }

    /// Dispatches `/dev/machqlim` buffer-slice `ioctl` commands (`0xC030_5101` & `0xC028_5102`).
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MQLIM_IOC_CONFIG_PORT => self.handle_ioc_config_port(caller_pid, caller_euid, arg_buf),
            MQLIM_IOC_ENQUEUE_ARBITRATE => {
                self.handle_ioc_enqueue_arbitrate(caller_pid, caller_euid, arg_buf)
            }
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_ioc_config_port(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachPortQlimConfigWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if !is_valid_mqlim_config_op(req.op) || req.port_id == 0 {
            return Err(Errno::Einval);
        }

        match req.op {
            MQLIM_OP_CREATE_PORT => {
                if caller_pid == 0 || !is_valid_mqlim_caps(req.qlimit, req.per_sender_cap) {
                    return Err(Errno::Einval);
                }
                let mut st = self.state.write();
                let total_promotions = st.turnstile_wake_promotions;
                if let Some(port) = st.ports.get_mut(&req.port_id) {
                    if port.owner_pid != caller_pid && caller_euid != 0 {
                        st.perm_denials = st.perm_denials.saturating_add(1);
                        return Err(Errno::Eperm);
                    }
                    port.qlimit = req.qlimit;
                    port.per_sender_cap = req.per_sender_cap;
                    port.context_cookie = req.context_cookie;
                    req.out_queued_msgs = port.queue.len() as u32;
                    req.out_parked_waiters = port.waiters.len() as u32;
                    req.out_woken_sender_tid = 0;
                    req.out_inherited_qos = port.inherited_qos;
                    req.out_wake_promotions = total_promotions;
                } else {
                    if st.ports.len() >= MQLIM_MAX_PORTS {
                        return Err(Errno::Enomem);
                    }
                    st.ports.insert(
                        req.port_id,
                        MachBackpressurePort::new(
                            req.port_id,
                            caller_pid,
                            req.qlimit,
                            req.per_sender_cap,
                            req.context_cookie,
                        ),
                    );
                    req.out_queued_msgs = 0;
                    req.out_parked_waiters = 0;
                    req.out_woken_sender_tid = 0;
                    req.out_inherited_qos = 0;
                    req.out_wake_promotions = total_promotions;
                }
                drop(st);
                req.encode_into(arg_buf);
                Ok(MACH_PORT_QLIM_CONFIG_WIRE_LEN)
            }
            MQLIM_OP_DEQUEUE_WAKE => {
                let mut st = self.state.write();
                let Some(owner_pid) = st.ports.get(&req.port_id).map(|p| p.owner_pid) else {
                    return Err(Errno::Enoent);
                };
                if owner_pid != caller_pid && caller_euid != 0 {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }

                let mut woken_tid = 0u32;
                let mut promoted = false;
                let (out_queued, out_parked, out_inh_qos) = {
                    let port = st.ports.get_mut(&req.port_id).ok_or(Errno::Enoent)?;
                    if port.queue.is_empty() {
                        return Err(Errno::Eagain);
                    }
                    port.queue.pop_front();
                    if !port.waiters.is_empty() && port.queue.len() < (port.qlimit as usize) {
                        if let Some(woken) = port.pop_highest_priority_waiter() {
                            woken_tid = woken.sender_tid;
                            port.queue.push_back(QueuedPortMsg {
                                sender_pid: woken.sender_pid,
                                sender_tid: woken.sender_tid,
                                qos_tier: woken.qos_tier,
                                rel_prio: woken.rel_prio,
                                msg_bytes: woken.msg_bytes,
                                msg_tag: woken.msg_tag,
                                bypass_quota: false,
                            });
                            port.wake_promotions = port.wake_promotions.saturating_add(1);
                            promoted = true;
                        }
                    }
                    (port.queue.len() as u32, port.waiters.len() as u32, port.inherited_qos)
                };

                if promoted {
                    st.turnstile_wake_promotions = st.turnstile_wake_promotions.saturating_add(1);
                    st.messages_enqueued = st.messages_enqueued.saturating_add(1);
                }
                req.out_queued_msgs = out_queued;
                req.out_parked_waiters = out_parked;
                req.out_woken_sender_tid = woken_tid;
                req.out_inherited_qos = out_inh_qos;
                req.out_wake_promotions = st.turnstile_wake_promotions;
                drop(st);
                req.encode_into(arg_buf);
                Ok(MACH_PORT_QLIM_CONFIG_WIRE_LEN)
            }
            MQLIM_OP_DESTROY_PORT => {
                let mut st = self.state.write();
                let Some(owner_pid) = st.ports.get(&req.port_id).map(|p| p.owner_pid) else {
                    return Err(Errno::Enoent);
                };
                if owner_pid != caller_pid && caller_euid != 0 {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }
                st.ports.remove(&req.port_id);
                req.out_queued_msgs = 0;
                req.out_parked_waiters = 0;
                req.out_woken_sender_tid = 0;
                req.out_inherited_qos = 0;
                req.out_wake_promotions = st.turnstile_wake_promotions;
                drop(st);
                req.encode_into(arg_buf);
                Ok(MACH_PORT_QLIM_CONFIG_WIRE_LEN)
            }
            _ => Err(Errno::Einval),
        }
    }
}
