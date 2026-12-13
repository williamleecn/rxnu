#![forbid(unsafe_code)]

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

pub use crate::mach_port_backpressure_consts::*;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::sync::IrqRwLock;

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
pub struct MachPortBackpressureSubsystem {
    state: IrqRwLock<MachPortBackpressureState>,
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
            state: IrqRwLock::new(MachPortBackpressureState::new()),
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

    fn handle_ioc_enqueue_arbitrate(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachPortSendThrottleWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if caller_pid == 0
            || req.port_id == 0
            || req.sender_tid == 0
            || !is_valid_mqlim_send_flags(req.send_flags)
            || !is_valid_mqlim_qos_tier(req.qos_tier)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if (req.send_flags & MQLIM_SEND_ALWAYS_PRIV) != 0 && caller_euid != 0 {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }
        if !st.ports.contains_key(&req.port_id) {
            return Err(Errno::Enoent);
        }

        if (req.send_flags & MQLIM_SEND_ALWAYS_PRIV) != 0 {
            let (out_queued, out_inflight, out_inh_qos) = {
                let port = st.ports.get_mut(&req.port_id).ok_or(Errno::Enoent)?;
                port.queue.push_back(QueuedPortMsg {
                    sender_pid: caller_pid,
                    sender_tid: req.sender_tid,
                    qos_tier: req.qos_tier,
                    rel_prio: req.rel_prio,
                    msg_bytes: req.msg_bytes,
                    msg_tag: req.msg_tag,
                    bypass_quota: true,
                });
                (
                    port.queue.len() as u32,
                    port.sender_inflight_count(req.sender_tid) as u32,
                    port.inherited_qos,
                )
            };
            st.messages_enqueued = st.messages_enqueued.saturating_add(1);
            drop(st);
            req.out_verdict = MQLIM_VERDICT_BYPASS_ENQUEUED;
            req.out_queued_msgs = out_queued;
            req.out_sender_inflight = out_inflight;
            req.out_inherited_qos = out_inh_qos;
            req.encode_into(arg_buf);
            return Ok(MACH_PORT_SEND_THROTTLE_WIRE_LEN);
        }

        let (queue_full, sender_inflight, sender_cap_reached, waiter_cap_reached) = {
            let port = st.ports.get(&req.port_id).ok_or(Errno::Enoent)?;
            let inflight = port.sender_inflight_count(req.sender_tid);
            (
                port.queue.len() >= (port.qlimit as usize),
                inflight,
                inflight >= (port.per_sender_cap as usize),
                port.waiters.len() >= MQLIM_MAX_WAITERS_PER_PORT,
            )
        };

        if queue_full {
            let wait_turnstile = (req.send_flags & MQLIM_SEND_WAIT_TURNSTILE) != 0
                && (req.send_flags & MQLIM_SEND_NONBLOCK) == 0;
            if wait_turnstile {
                if waiter_cap_reached {
                    return Err(Errno::Enomem);
                }
                st.next_waiter_seq = st.next_waiter_seq.wrapping_add(1);
                let seq = st.next_waiter_seq;
                let port = st.ports.get_mut(&req.port_id).ok_or(Errno::Enoent)?;
                port.waiters.push(TurnstileParkedWaiter {
                    sender_pid: caller_pid,
                    sender_tid: req.sender_tid,
                    qos_tier: req.qos_tier,
                    rel_prio: req.rel_prio,
                    msg_bytes: req.msg_bytes,
                    msg_tag: req.msg_tag,
                    enqueue_seq: seq,
                    bypass_rounds: 0,
                });
                port.recompute_inherited_qos();
                req.out_verdict = MQLIM_VERDICT_PARKED_TURNSTILE;
                req.out_queued_msgs = port.queue.len() as u32;
                req.out_sender_inflight = sender_inflight as u32;
                req.out_inherited_qos = port.inherited_qos;
                drop(st);
                req.encode_into(arg_buf);
                return Ok(MACH_PORT_SEND_THROTTLE_WIRE_LEN);
            }
            st.sender_quota_throttles = st.sender_quota_throttles.saturating_add(1);
            return Err(Errno::Eagain);
        }

        if sender_cap_reached {
            st.sender_quota_throttles = st.sender_quota_throttles.saturating_add(1);
            return Err(Errno::Eagain);
        }

        let (out_queued, out_inh_qos) = {
            let port = st.ports.get_mut(&req.port_id).ok_or(Errno::Enoent)?;
            port.queue.push_back(QueuedPortMsg {
                sender_pid: caller_pid,
                sender_tid: req.sender_tid,
                qos_tier: req.qos_tier,
                rel_prio: req.rel_prio,
                msg_bytes: req.msg_bytes,
                msg_tag: req.msg_tag,
                bypass_quota: false,
            });
            (port.queue.len() as u32, port.inherited_qos)
        };
        st.messages_enqueued = st.messages_enqueued.saturating_add(1);
        drop(st);

        req.out_verdict = MQLIM_VERDICT_ENQUEUED;
        req.out_queued_msgs = out_queued;
        req.out_sender_inflight = (sender_inflight + 1) as u32;
        req.out_inherited_qos = out_inh_qos;
        req.encode_into(arg_buf);
        Ok(MACH_PORT_SEND_THROTTLE_WIRE_LEN)
    }

    /// Services Darwin `/dev/machqlim` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machqlim(&self, cmd: u64, arg_uptr: u64, proc: &Process) -> BsdResult<i64> {
        let wire_len = match cmd {
            MQLIM_IOC_CONFIG_PORT => MACH_PORT_QLIM_CONFIG_WIRE_LEN,
            MQLIM_IOC_ENQUEUE_ARBITRATE => MACH_PORT_SEND_THROTTLE_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_uptr)?;
        let mut buf = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        let written = self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
        Self::write_user(proc, ptr, &buf[..written])?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/machqlim` status snapshot for VFS `read` / `pread`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status();
        let bytes = status.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machqlim`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the newline-terminated human-readable `/dev/machqlim` character device status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} sysctl_oid={} {}\n",
            DEV_MACHQLIM_PATH,
            KERN_MACH_PORT_BACKPRESSURE_SUMMARY_OID,
            self.format_sysctl_summary(),
        )
    }

    /// Formats `sysctl kern.mach_port_backpressure_summary` (`[1, 282]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_ports={} messages_enqueued={} sender_quota_throttles={} turnstile_wake_promotions={} perm_denials={}",
            st.ports.len(),
            st.messages_enqueued,
            st.sender_quota_throttles,
            st.turnstile_wake_promotions,
            st.perm_denials,
        )
    }

    /// Returns `active_ports=<N> messages_enqueued=<N> sender_quota_throttles=<N> turnstile_wake_promotions=<N> perm_denials=<N>`.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching RXNU phase hub telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active ports owned by `pid` and purges any parked Turnstile waiters belonging
    /// to `pid` on surviving ports, recomputing their Turnstile `inherited_qos`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut st = self.state.write();
        st.ports.retain(|_, port| port.owner_pid != pid);
        for port in st.ports.values_mut() {
            let before = port.waiters.len();
            port.waiters.retain(|w| w.sender_pid != pid);
            if port.waiters.len() != before {
                port.recompute_inherited_qos();
            }
        }
    }

    /// Atomically clears all ports, parked Turnstile waiters, and telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachPortBackpressureState::new();
    }

    #[inline]
    pub fn active_ports_count(&self) -> usize {
        self.state.read().ports.len()
    }

    #[inline]
    pub fn messages_enqueued_count(&self) -> u64 {
        self.state.read().messages_enqueued
    }

    #[inline]
    pub fn sender_quota_throttles_count(&self) -> u64 {
        self.state.read().sender_quota_throttles
    }

    #[inline]
    pub fn turnstile_wake_promotions_count(&self) -> u64 {
        self.state.read().turnstile_wake_promotions
    }

    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }

    /// Returns a diagnostic snapshot of `port_id`, if currently active.
    #[inline]
    pub fn port_snapshot(&self, port_id: u32) -> Option<MachBackpressurePortSnapshot> {
        self.state.read().ports.get(&port_id).map(MachBackpressurePort::to_snapshot)
    }

    /// Returns snapshots of all currently queued messages on `port_id` in FIFO dequeue order.
    pub fn port_queued_snapshots(&self, port_id: u32) -> Option<Vec<QueuedMachMsgSnapshot>> {
        self.state.read().ports.get(&port_id).map(|p| {
            p.queue.iter().copied().map(QueuedPortMsg::to_snapshot).collect()
        })
    }

    /// Returns snapshots of all currently parked Turnstile waiters on `port_id`.
    pub fn port_waiter_snapshots(
        &self,
        port_id: u32,
    ) -> Option<Vec<TurnstileParkedWaiterSnapshot>> {
        self.state.read().ports.get(&port_id).map(|p| {
            p.waiters.iter().copied().map(TurnstileParkedWaiter::to_snapshot).collect()
        })
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task.vm.lock().read_user_bytes(uptr, len).map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task.vm.lock().write_user_bytes(uptr, data).map_err(Errno::from_kern_return)
    }
}
