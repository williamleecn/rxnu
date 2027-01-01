#![forbid(unsafe_code)]

//! `/dev/iocommandgate` character device VFS entry points, process-exit teardown,
//! snapshots, and `sysctl [1, 274]` (`kern.iokit_workloop_gate_summary`) telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::*;

impl IoKitWorkLoopGateSubsystem {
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
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().gates.iter().any(|g| g.owner_pid == pid) {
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
