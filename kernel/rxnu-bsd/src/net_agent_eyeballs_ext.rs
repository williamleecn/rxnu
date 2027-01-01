#![forbid(unsafe_code)]

//! `/dev/netagent` character device `ioctl` / `read_at` / `poll_readiness` entry points,
//! `sysctl kern.net_agent_eyeballs_summary` (`[1, 253]`) formatters, `on_process_exit`,
//! and counter accessors for `NetAgentEyeballsSubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    HappyEyeballsRaceWire, NetAgentControlWire, NetAgentEyeballsSubsystem, NetAgentSlot,
    NetAgentSnapshot, HAPPY_EYEBALLS_WIRE_LEN, NAGENT_IOC_CONTROL, NAGENT_IOC_EYEBALLS_RACE,
    NETAGENT_CONTROL_WIRE_LEN, NETAGENT_FLAG_ACTIVE, NETAGENT_FLAG_KERNEL_ACTIVATED,
    NETAGENT_MAX_AGENTS,
};

impl NetAgentEyeballsSubsystem {
    /// Buffer-oriented `/dev/netagent` `ioctl` dispatcher supporting:
    /// - `NAGENT_IOC_CONTROL` (`0xC030_4101`, `48` bytes)
    /// - `NAGENT_IOC_EYEBALLS_RACE` (`0xC028_4102`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            NAGENT_IOC_CONTROL => {
                let mut req = NetAgentControlWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.control_wire(caller_pid, caller_euid, &mut req)?;
                arg_buf[..NETAGENT_CONTROL_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(NETAGENT_CONTROL_WIRE_LEN)
            }
            NAGENT_IOC_EYEBALLS_RACE => {
                let mut race = HappyEyeballsRaceWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.evaluate_eyeballs_race(&mut race)?;
                arg_buf[..HAPPY_EYEBALLS_WIRE_LEN].copy_from_slice(&race.encode());
                Ok(HAPPY_EYEBALLS_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/netagent` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_netagent(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            NAGENT_IOC_CONTROL => NETAGENT_CONTROL_WIRE_LEN,
            NAGENT_IOC_EYEBALLS_RACE => HAPPY_EYEBALLS_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw)?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/netagent` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/netagent`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/netagent` character device status line.
    pub fn format_status(&self) -> String {
        format!("net_agent_eyeballs {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_agent_eyeballs_summary` (`[1, 253]`) telemetry summary string:
    /// `active_agents={} active_assertions={} v6_wins={} v4_fallbacks={} unpriv_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        let (active_agents, active_assertions) = {
            let tbl = self.state.read();
            (tbl.active_agents_count(), tbl.active_assertions)
        };
        format!(
            "active_agents={} active_assertions={} v6_wins={} v4_fallbacks={} unpriv_denials={}",
            active_agents,
            active_assertions,
            self.v6_wins_count(),
            self.v4_fallbacks_count(),
            self.unpriv_denials_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase34Hub` / `Phase35Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Releases all assertions held by `pid` upon process exit and deactivates any registered
    /// `NetworkAgent` whose `assert_count` drops to `0`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        if !self.state.read().assertions.iter().any(|rec| rec.pid == pid) {
            return;
        }
        let mut tbl = self.state.write();
        let mut idx = 0;
        while idx < tbl.assertions.len() {
            if tbl.assertions[idx].pid == pid {
                let rec = tbl.assertions.swap_remove(idx);
                tbl.active_assertions = tbl.active_assertions.saturating_sub(u64::from(rec.count));
                if let Some(slot) = tbl.find_slot_mut(rec.agent_id) {
                    let prev = slot.assert_count;
                    slot.assert_count = slot.assert_count.saturating_sub(rec.count);
                    if prev > 0 && slot.assert_count == 0 {
                        slot.effective_flags &=
                            !(NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED);
                    }
                }
            } else {
                idx += 1;
            }
        }
    }

    /// Resets all registered `NetworkAgent` instances, assertions, and race telemetry for testing.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.state.write();
            tbl.slots = [NetAgentSlot::empty(); NETAGENT_MAX_AGENTS];
            tbl.assertions.clear();
            tbl.next_agent_id = 1;
            tbl.active_assertions = 0;
        }
        self.v6_wins.store(0, Ordering::Relaxed);
        self.v4_fallbacks.store(0, Ordering::Relaxed);
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot vector of all currently registered `NetworkAgent` entries.
    pub fn snapshot_agents(&self) -> Vec<NetAgentSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(NetAgentSlot::to_snapshot)
            .collect()
    }

    /// Count of currently registered kernel `NetworkAgent` entries.
    #[inline]
    pub fn active_agents_count(&self) -> usize {
        self.state.read().active_agents_count()
    }

    /// Count of currently active per-PID assertions across all registered `NetworkAgent`s.
    #[inline]
    pub fn active_assertions_count(&self) -> u64 {
        self.state.read().active_assertions
    }

    /// Cumulative RFC 8305 `Happy Eyeballs v2` races won by native `AF_INET6` (`30`).
    #[inline]
    pub fn v6_wins_count(&self) -> u64 {
        self.v6_wins.load(Ordering::Relaxed)
    }

    /// Cumulative RFC 8305 `Happy Eyeballs v2` races falling back to `AF_INET` (`2`) or `CLAT46` (`46`).
    #[inline]
    pub fn v4_fallbacks_count(&self) -> u64 {
        self.v4_fallbacks.load(Ordering::Relaxed)
    }

    /// Cumulative unprivileged (`euid != 0`) `REGISTER` / `UNREGISTER` attempts rejected with `Eperm`.
    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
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
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
