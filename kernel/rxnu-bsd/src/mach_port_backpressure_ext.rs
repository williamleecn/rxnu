//! Per-sender token-bucket enqueue arbitration, full-queue Turnstile QoS wait-queue
//! parking, `/dev/machqlim` VFS character device operations, `sysctl [1, 282]` summary
//! formatters, process-exit reaping, and diagnostic snapshots for `MachPortBackpressureSubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    is_valid_mqlim_qos_tier, is_valid_mqlim_send_flags, MachBackpressurePort,
    MachBackpressurePortSnapshot, MachPortBackpressureState, MachPortBackpressureSubsystem,
    MachPortSendThrottleWire, Process, QueuedMachMsgSnapshot, QueuedPortMsg, TurnstileParkedWaiter,
    TurnstileParkedWaiterSnapshot, DEV_MACHQLIM_PATH, KERN_MACH_PORT_BACKPRESSURE_SUMMARY_OID,
    MACH_PORT_QLIM_CONFIG_WIRE_LEN, MACH_PORT_SEND_THROTTLE_WIRE_LEN, MQLIM_IOC_CONFIG_PORT,
    MQLIM_IOC_ENQUEUE_ARBITRATE, MQLIM_MAX_WAITERS_PER_PORT, MQLIM_SEND_ALWAYS_PRIV,
    MQLIM_SEND_NONBLOCK, MQLIM_SEND_WAIT_TURNSTILE, MQLIM_VERDICT_BYPASS_ENQUEUED,
    MQLIM_VERDICT_ENQUEUED, MQLIM_VERDICT_PARKED_TURNSTILE,
};

impl MachPortBackpressureSubsystem {
    pub(super) fn handle_ioc_enqueue_arbitrate(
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
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        let has_pid = self.state.read().ports.values().any(|port| {
            port.owner_pid == pid || port.waiters.iter().any(|w| w.sender_pid == pid)
        });
        if !has_pid {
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
