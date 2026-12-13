#![forbid(unsafe_code)]

//! Stage M193 (`v37.3.0`) of Phase XXXIX — Darwin 24.2 IOKit `IOWorkLoop` & `IOCommandGate`
//! Single-Owner Serialized Action Executor, `IOInterruptEventSource` Two-Stage Filter/Action
//! Coalescing & Reentrancy Deadlock Guard (`/dev/iocommandgate`):
//! - Bounded 32-gate (`IOCGATE_MAX_GATES = 32`) serialized `IOWorkLoop` / `IOCommandGate` registry
//!   with kernel real-time priority gating (`IOCGATE_FLAG_KERNEL_RT_PRIORITY` requires
//!   `caller_euid == 0`, incrementing `perm_denials` + `Errno::Eperm` otherwise)
//! - Owner/root enable-state transitions (`ENABLED` vs `DISABLED_DRAINING` returning `Errno::Ebusy`
//!   on `runAction`) and two-stage `IOInterruptEventSource` primary filter burst accumulation +
//!   serialized secondary action coalesced draining
//! - Single-owner non-recursive reentrancy deadlock detection (`simulated_held_tid == caller_tid`
//!   without `IOCGATE_FLAG_ALLOW_RECURSIVE` increments `reentrancy_deadlocks_blocked` and returns
//!   `Errno::Edeadlk`), crash-safe `on_process_exit(pid)` teardown, and `sysctl [1, 274]`
//!   (`kern.iokit_workloop_gate_summary`).

pub use crate::iokit_workloop_gate_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/iocommandgate` IOKit workloop & command-gate executor for kernel, VFS, and sysctl callers.
pub static GLOBAL_IOKIT_WORKLOOP_GATE: IoKitWorkLoopGateSubsystem =
    IoKitWorkLoopGateSubsystem::new();

/// Read-only snapshot of an active `IOWorkLoop` / `IOCommandGate` instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoWorkLoopGateSnapshot {
    pub gate_id: u32,
    pub owner_pid: u32,
    pub flags: u32,
    pub enable_state: u32,
    pub pending_irqs: u32,
    pub actions_executed: u64,
    pub coalesced_irqs: u64,
    pub last_caller_tid: u32,
    pub last_action_tag: u64,
}

/// Complete lock-consistent telemetry snapshot of `IoKitWorkLoopGateSubsystem`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoWorkLoopGateStateSnapshot {
    pub active_gates: usize,
    pub actions_serialized: u64,
    pub coalesced_irqs: u64,
    pub pending_irqs_total: u64,
    pub reentrancy_deadlocks_blocked: u64,
    pub perm_denials: u64,
}

#[derive(Clone, Copy, Debug)]
struct IoWorkLoopGateEntry {
    gate_id: u32,
    owner_pid: u32,
    flags: u32,
    enable_state: u32,
    pending_irqs: u32,
    actions_executed: u64,
    coalesced_irqs: u64,
    last_caller_tid: u32,
    last_action_tag: u64,
}

impl IoWorkLoopGateEntry {
    #[inline]
    const fn to_snapshot(&self) -> IoWorkLoopGateSnapshot {
        IoWorkLoopGateSnapshot {
            gate_id: self.gate_id,
            owner_pid: self.owner_pid,
            flags: self.flags,
            enable_state: self.enable_state,
            pending_irqs: self.pending_irqs,
            actions_executed: self.actions_executed,
            coalesced_irqs: self.coalesced_irqs,
            last_caller_tid: self.last_caller_tid,
            last_action_tag: self.last_action_tag,
        }
    }
}

struct IoKitWorkLoopGateState {
    next_gate_id: u32,
    actions_serialized: u64,
    coalesced_irqs: u64,
    reentrancy_deadlocks_blocked: u64,
    perm_denials: u64,
    gates: Vec<IoWorkLoopGateEntry>,
}

impl IoKitWorkLoopGateState {
    const fn new() -> Self {
        Self {
            next_gate_id: 1,
            actions_serialized: 0,
            coalesced_irqs: 0,
            reentrancy_deadlocks_blocked: 0,
            perm_denials: 0,
            gates: Vec::new(),
        }
    }

    fn alloc_gate_id(&mut self) -> BsdResult<u32> {
        let start = if self.next_gate_id == 0 {
            1
        } else {
            self.next_gate_id
        };
        let mut candidate = start;
        loop {
            if candidate != 0 && !self.gates.iter().any(|g| g.gate_id == candidate) {
                self.next_gate_id = if candidate == u32::MAX {
                    1
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate == u32::MAX {
                1
            } else {
                candidate + 1
            };
            if candidate == start {
                return Err(Errno::Enomem);
            }
        }
    }

    #[inline]
    fn saturating_u32(val: u64) -> u32 {
        if val > (u32::MAX as u64) {
            u32::MAX
        } else {
            val as u32
        }
    }

    #[inline]
    fn total_pending_irqs(&self) -> u64 {
        self.gates
            .iter()
            .fold(0u64, |acc, g| acc.saturating_add(g.pending_irqs as u64))
    }

    #[inline]
    fn to_snapshot(&self) -> IoWorkLoopGateStateSnapshot {
        IoWorkLoopGateStateSnapshot {
            active_gates: self.gates.len(),
            actions_serialized: self.actions_serialized,
            coalesced_irqs: self.coalesced_irqs,
            pending_irqs_total: self.total_pending_irqs(),
            reentrancy_deadlocks_blocked: self.reentrancy_deadlocks_blocked,
            perm_denials: self.perm_denials,
        }
    }
}

/// Kernel-wide Stage M193 (`v37.3.0`) Darwin 24.2 IOKit `IOWorkLoop` & `IOCommandGate`
/// Single-Owner Serialized Action Executor, `IOInterruptEventSource` Two-Stage Filter/Action
/// Coalescing & Reentrancy Deadlock Guard (`/dev/iocommandgate`).
pub struct IoKitWorkLoopGateSubsystem {
    state: IrqRwLock<IoKitWorkLoopGateState>,
}

impl Default for IoKitWorkLoopGateSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IoKitWorkLoopGateSubsystem {
    /// Const-constructible `IoKitWorkLoopGateSubsystem` with an empty 32-slot gate table.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(IoKitWorkLoopGateState::new()),
        }
    }

    /// Dispatches `/dev/iocommandgate` buffer-oriented `ioctl` commands:
    /// - `IOCGATE_IOC_CONFIG_GATE` (`0xC030_4701`, `48` bytes): create gate, update enable/draining
    ///   state, post primary `IOInterruptEventSource` filter bursts, or destroy gate.
    /// - `IOCGATE_IOC_RUN_ACTION` (`0xC028_4702`, `40` bytes): execute serialized `runAction`,
    ///   block non-recursive reentrancy deadlocks (`Errno::Edeadlk`), and drain coalesced IRQs.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            IOCGATE_IOC_CONFIG_GATE => {
                let mut req =
                    IoWorkLoopGateConfigWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    IOCGATE_OP_CREATE => {
                        self.handle_create_gate(caller_pid, caller_euid, &mut req)?;
                    }
                    IOCGATE_OP_SET_STATE => {
                        self.handle_set_state(caller_pid, caller_euid, &mut req)?;
                    }
                    IOCGATE_OP_POST_IRQ_FILTER => {
                        self.handle_post_irq_filter(&mut req)?;
                    }
                    IOCGATE_OP_DESTROY => {
                        self.handle_destroy_gate(caller_pid, caller_euid, &mut req)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..IOWORKLOOP_CONFIG_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(IOWORKLOOP_CONFIG_WIRE_LEN)
            }
            IOCGATE_IOC_RUN_ACTION => self.handle_run_action(arg_buf),
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_create_gate(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoWorkLoopGateConfigWire,
    ) -> BsdResult<()> {
        if caller_pid == 0 || !is_valid_iocgate_flags(req.flags) {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if requires_rt_privilege(req.flags) && caller_euid != 0 {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        if st.gates.len() >= IOCGATE_MAX_GATES {
            return Err(Errno::Enomem);
        }

        let gate_id = st.alloc_gate_id()?;
        st.gates.push(IoWorkLoopGateEntry {
            gate_id,
            owner_pid: caller_pid,
            flags: req.flags,
            enable_state: IOCGATE_STATE_ENABLED,
            pending_irqs: 0,
            actions_executed: 0,
            coalesced_irqs: 0,
            last_caller_tid: 0,
            last_action_tag: 0,
        });

        req.out_gate_id = gate_id;
        req.out_active_gates = st.gates.len() as u32;
        req.out_pending_irqs = 0;
        req.out_coalesced_irqs = IoKitWorkLoopGateState::saturating_u32(st.coalesced_irqs);
        req.reserved_out = 0;
        Ok(())
    }

    fn handle_set_state(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoWorkLoopGateConfigWire,
    ) -> BsdResult<()> {
        if req.gate_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .gates
            .iter()
            .position(|g| g.gate_id == req.gate_id_in)
            .ok_or(Errno::Enoent)?;

        if st.gates[idx].owner_pid != caller_pid && caller_euid != 0 {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        if !is_valid_gate_enable_state(req.enable_state) {
            return Err(Errno::Einval);
        }

        st.gates[idx].enable_state = req.enable_state;

        req.out_gate_id = st.gates[idx].gate_id;
        req.out_active_gates = st.gates.len() as u32;
        req.out_pending_irqs = st.gates[idx].pending_irqs;
        req.out_coalesced_irqs = IoKitWorkLoopGateState::saturating_u32(st.coalesced_irqs);
        req.reserved_out = 0;
        Ok(())
    }

    fn handle_post_irq_filter(&self, req: &mut IoWorkLoopGateConfigWire) -> BsdResult<()> {
        if req.gate_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .gates
            .iter()
            .position(|g| g.gate_id == req.gate_id_in)
            .ok_or(Errno::Enoent)?;

        if !is_valid_irq_burst_count(req.irq_burst_count) {
            return Err(Errno::Einval);
        }

        st.gates[idx].pending_irqs = st.gates[idx]
            .pending_irqs
            .saturating_add(req.irq_burst_count);

        req.out_gate_id = st.gates[idx].gate_id;
        req.out_active_gates = st.gates.len() as u32;
        req.out_pending_irqs = st.gates[idx].pending_irqs;
        req.out_coalesced_irqs = IoKitWorkLoopGateState::saturating_u32(st.coalesced_irqs);
        req.reserved_out = 0;
        Ok(())
    }

    fn handle_destroy_gate(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoWorkLoopGateConfigWire,
    ) -> BsdResult<()> {
        if req.gate_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .gates
            .iter()
            .position(|g| g.gate_id == req.gate_id_in)
            .ok_or(Errno::Enoent)?;

        if st.gates[idx].owner_pid != caller_pid && caller_euid != 0 {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        let removed = st.gates.remove(idx);

        req.out_gate_id = removed.gate_id;
        req.out_active_gates = st.gates.len() as u32;
        req.out_pending_irqs = 0;
        req.out_coalesced_irqs = IoKitWorkLoopGateState::saturating_u32(st.coalesced_irqs);
        req.reserved_out = 0;
        Ok(())
    }

    fn handle_run_action(&self, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = IoCommandActionRunWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if req.caller_tid == 0 || !is_valid_drain_irqs_flag(req.drain_irqs) {
            return Err(Errno::Einval);
        }
        if req.gate_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .gates
            .iter()
            .position(|g| g.gate_id == req.gate_id)
            .ok_or(Errno::Enoent)?;

        if st.gates[idx].enable_state == IOCGATE_STATE_DISABLED_DRAINING {
            return Err(Errno::Ebusy);
        }

        if req.simulated_held_tid == req.caller_tid
            && !allows_recursive_reentrancy(st.gates[idx].flags)
        {
            st.reentrancy_deadlocks_blocked = st.reentrancy_deadlocks_blocked.saturating_add(1);
            req.out_actions_executed =
                IoKitWorkLoopGateState::saturating_u32(st.actions_serialized);
            req.out_drained_irqs = 0;
            req.out_deadlocks_blocked =
                IoKitWorkLoopGateState::saturating_u32(st.reentrancy_deadlocks_blocked);
            req.out_gate_state = st.gates[idx].enable_state;
            drop(st);
            arg_buf[..IOCOMMAND_ACTION_WIRE_LEN].copy_from_slice(&req.encode());
            return Err(Errno::Edeadlk);
        }

        st.actions_serialized = st.actions_serialized.saturating_add(1);
        st.gates[idx].actions_executed = st.gates[idx].actions_executed.saturating_add(1);
        st.gates[idx].last_caller_tid = req.caller_tid;
        st.gates[idx].last_action_tag = req.action_tag;

        let drained = if req.drain_irqs == 1 && st.gates[idx].pending_irqs > 0 {
            let d = st.gates[idx].pending_irqs;
            st.gates[idx].pending_irqs = 0;
            st.gates[idx].coalesced_irqs = st.gates[idx].coalesced_irqs.saturating_add(d as u64);
            st.coalesced_irqs = st.coalesced_irqs.saturating_add(d as u64);
            d
        } else {
            0
        };

        req.out_actions_executed = IoKitWorkLoopGateState::saturating_u32(st.actions_serialized);
        req.out_drained_irqs = drained;
        req.out_deadlocks_blocked =
            IoKitWorkLoopGateState::saturating_u32(st.reentrancy_deadlocks_blocked);
        req.out_gate_state = st.gates[idx].enable_state;
        drop(st);

        arg_buf[..IOCOMMAND_ACTION_WIRE_LEN].copy_from_slice(&req.encode());
        Ok(IOCOMMAND_ACTION_WIRE_LEN)
    }

    /// Services VFS `/dev/iocommandgate` user-VA `ioctl` calls on behalf of `proc`.
    pub fn ioctl_dev_iocommandgate(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            IOCGATE_IOC_CONFIG_GATE => IOWORKLOOP_CONFIG_WIRE_LEN,
            IOCGATE_IOC_RUN_ACTION => IOCOMMAND_ACTION_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        if arg_va == 0 {
            return Err(Errno::Efault);
        }
        let mut raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg_va, wire_len)
            .map_err(Errno::from_kern_return)?;
        let euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, euid, cmd, &mut raw)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg_va, &raw[..wire_len])
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/iocommandgate` character device status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/iocommandgate`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/iocommandgate` human-readable status including pending IRQs & gate telemetry.
    pub fn format_status(&self) -> String {
        let snap = self.state.read().to_snapshot();
        format!(
            "iocommandgate dev={} pending_irqs={} active_gates={} actions_serialized={} coalesced_irqs={} reentrancy_deadlocks_blocked={} perm_denials={}\n",
            DEV_IOCOMMANDGATE_PATH,
            snap.pending_irqs_total,
            snap.active_gates,
            snap.actions_serialized,
            snap.coalesced_irqs,
            snap.reentrancy_deadlocks_blocked,
            snap.perm_denials,
        )
    }

    /// Formats `sysctl kern.iokit_workloop_gate_summary` (`[1, 274]`) exact summary string:
    /// `active_gates={} actions_serialized={} coalesced_irqs={} reentrancy_deadlocks_blocked={} perm_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_gates={} actions_serialized={} coalesced_irqs={} reentrancy_deadlocks_blocked={} perm_denials={}",
            st.gates.len(),
            st.actions_serialized,
            st.coalesced_irqs,
            st.reentrancy_deadlocks_blocked,
            st.perm_denials,
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase39Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase39Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Crash-safe process exit teardown: removes all `IOWorkLoop` / `IOCommandGate` entries owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        self.state.write().gates.retain(|g| g.owner_pid != pid);
    }

    /// Resets `IoKitWorkLoopGateSubsystem` gates, sequence allocator, and telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = IoKitWorkLoopGateState::new();
    }

    /// Returns a complete lock-consistent snapshot of `IoKitWorkLoopGateSubsystem`.
    #[inline]
    pub fn state_snapshot(&self) -> IoWorkLoopGateStateSnapshot {
        self.state.read().to_snapshot()
    }

    /// Returns a read-only snapshot of an active gate by `gate_id`, if present.
    pub fn gate_snapshot(&self, gate_id: u32) -> Option<IoWorkLoopGateSnapshot> {
        if gate_id == 0 {
            return None;
        }
        self.state
            .read()
            .gates
            .iter()
            .find(|g| g.gate_id == gate_id)
            .map(IoWorkLoopGateEntry::to_snapshot)
    }

    /// Returns snapshots of all currently active `IOCommandGate` instances.
    pub fn snapshot_all_gates(&self) -> Vec<IoWorkLoopGateSnapshot> {
        self.state
            .read()
            .gates
            .iter()
            .map(IoWorkLoopGateEntry::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_gates_count(&self) -> usize {
        self.state.read().gates.len()
    }

    #[inline]
    pub fn actions_serialized_count(&self) -> u64 {
        self.state.read().actions_serialized
    }

    #[inline]
    pub fn coalesced_irqs_count(&self) -> u64 {
        self.state.read().coalesced_irqs
    }

    #[inline]
    pub fn pending_irqs_total(&self) -> u64 {
        self.state.read().total_pending_irqs()
    }

    #[inline]
    pub fn reentrancy_deadlocks_blocked_count(&self) -> u64 {
        self.state.read().reentrancy_deadlocks_blocked
    }

    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }
}
