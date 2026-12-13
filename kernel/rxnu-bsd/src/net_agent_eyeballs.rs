#![forbid(unsafe_code)]

//! Stage M172 (`v33.2.0`, Phase XXXV) — Darwin `NetworkAgent` On-Demand Kernel Assertion Bus
//! (`PF_SYSTEM` `com.apple.net.netagent`) & IETF RFC 8305 `Happy Eyeballs v2` Dual-Stack
//! Connection Race Engine (`/dev/netagent` and `sysctl kern.net_agent_eyeballs_summary` `[1, 253]`).

pub use crate::net_agent_eyeballs_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/netagent` Darwin `NetworkAgent` & RFC 8305 `Happy Eyeballs v2` subsystem.
pub static GLOBAL_NET_AGENT_EYEBALLS: NetAgentEyeballsSubsystem = NetAgentEyeballsSubsystem::new();

/// Read-only snapshot of a registered kernel `NetworkAgent` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetAgentSnapshot {
    pub agent_id: u32,
    pub registrar_pid: u32,
    pub if_index: u32,
    pub agent_uuid: [u8; 16],
    pub effective_flags: u32,
    pub assert_count: u32,
    pub triggers: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NetAgentSlot {
    active: bool,
    agent_id: u32,
    registrar_pid: u32,
    if_index: u32,
    agent_uuid: [u8; 16],
    effective_flags: u32,
    assert_count: u32,
    triggers: u32,
}

impl NetAgentSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            agent_id: 0,
            registrar_pid: 0,
            if_index: 0,
            agent_uuid: [0u8; 16],
            effective_flags: 0,
            assert_count: 0,
            triggers: 0,
        }
    }

    const fn to_snapshot(self) -> NetAgentSnapshot {
        NetAgentSnapshot {
            agent_id: self.agent_id,
            registrar_pid: self.registrar_pid,
            if_index: self.if_index,
            agent_uuid: self.agent_uuid,
            effective_flags: self.effective_flags,
            assert_count: self.assert_count,
            triggers: self.triggers,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PidAssertionRecord {
    agent_id: u32,
    pid: u32,
    count: u32,
}

struct NetAgentTable {
    slots: [NetAgentSlot; NETAGENT_MAX_AGENTS],
    assertions: Vec<PidAssertionRecord>,
    next_agent_id: u32,
    active_assertions: u64,
}

impl NetAgentTable {
    const fn new() -> Self {
        Self {
            slots: [NetAgentSlot::empty(); NETAGENT_MAX_AGENTS],
            assertions: Vec::new(),
            next_agent_id: 1,
            active_assertions: 0,
        }
    }

    #[inline]
    fn active_agents_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    #[inline]
    fn find_slot(&self, agent_id: u32) -> Option<&NetAgentSlot> {
        if agent_id == 0 {
            return None;
        }
        self.slots
            .iter()
            .find(|s| s.active && s.agent_id == agent_id)
    }

    #[inline]
    fn find_slot_mut(&mut self, agent_id: u32) -> Option<&mut NetAgentSlot> {
        if agent_id == 0 {
            return None;
        }
        self.slots
            .iter_mut()
            .find(|s| s.active && s.agent_id == agent_id)
    }

    fn alloc_agent_id(&mut self) -> u32 {
        loop {
            let candidate = if self.next_agent_id == 0 {
                1
            } else {
                self.next_agent_id
            };
            self.next_agent_id = if candidate == u32::MAX {
                1
            } else {
                candidate + 1
            };
            if self.find_slot(candidate).is_none() {
                return candidate;
            }
        }
    }
}

/// Kernel-wide Stage M172 (`v33.2.0`, Phase XXXV) Darwin `NetworkAgent` On-Demand Kernel
/// Assertion Bus & IETF RFC 8305 `Happy Eyeballs v2` Dual-Stack Connection Race Subsystem.
pub struct NetAgentEyeballsSubsystem {
    state: IrqRwLock<NetAgentTable>,
    v6_wins: AtomicU64,
    v4_fallbacks: AtomicU64,
    unpriv_denials: AtomicU64,
}

impl Default for NetAgentEyeballsSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl NetAgentEyeballsSubsystem {
    /// Const-constructible Darwin `NetworkAgent` & RFC 8305 `Happy Eyeballs v2` subsystem.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(NetAgentTable::new()),
            v6_wins: AtomicU64::new(0),
            v4_fallbacks: AtomicU64::new(0),
            unpriv_denials: AtomicU64::new(0),
        }
    }

    /// Registers a new kernel `NetworkAgent` (`NETAGENT_MSG_REGISTER`):
    /// - Requires `caller_euid == 0` (else increments `unpriv_denials` and returns `Err(Errno::Eperm)`).
    /// - Validates `if_index >= 1`, `agent_uuid != [0u8; 16]`, and `(flags & !NETAGENT_FLAGS_VALID_MASK) == 0`
    ///   (else `Err(Errno::Einval)`).
    /// - Allocates `agent_id >= 1` and sets `effective_flags = flags | NETAGENT_FLAG_REGISTERED`
    ///   (`Err(Errno::Enospc)` if all `NETAGENT_MAX_AGENTS` slots are occupied).
    pub fn register_agent(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        flags: u32,
        if_index: u32,
        agent_uuid: [u8; 16],
    ) -> BsdResult<NetAgentSnapshot> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if if_index == 0 || agent_uuid == [0u8; 16] || !is_valid_netagent_flags(flags) {
            return Err(Errno::Einval);
        }

        let mut tbl = self.state.write();
        let Some(free_idx) = tbl.slots.iter().position(|s| !s.active) else {
            return Err(Errno::Enospc);
        };
        let agent_id = tbl.alloc_agent_id();
        let effective_flags = flags | NETAGENT_FLAG_REGISTERED;
        let slot = NetAgentSlot {
            active: true,
            agent_id,
            registrar_pid: caller_pid,
            if_index,
            agent_uuid,
            effective_flags,
            assert_count: 0,
            triggers: 0,
        };
        tbl.slots[free_idx] = slot;
        Ok(slot.to_snapshot())
    }

    /// Unregisters an existing kernel `NetworkAgent` (`NETAGENT_MSG_UNREGISTER`):
    /// - Requires `caller_euid == 0` (else increments `unpriv_denials` and returns `Err(Errno::Eperm)`).
    /// - Removes `agent_id` (`Err(Errno::Enoent)` if missing) and releases any held assertions on it.
    pub fn unregister_agent(&self, caller_euid: u32, agent_id: u32) -> BsdResult<()> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if agent_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut tbl = self.state.write();
        let Some(idx) = tbl
            .slots
            .iter()
            .position(|s| s.active && s.agent_id == agent_id)
        else {
            return Err(Errno::Enoent);
        };
        let prev_asserts = u64::from(tbl.slots[idx].assert_count);
        tbl.slots[idx] = NetAgentSlot::empty();
        tbl.active_assertions = tbl.active_assertions.saturating_sub(prev_asserts);
        tbl.assertions.retain(|r| r.agent_id != agent_id);
        Ok(())
    }

    /// Asserts a registered `NetworkAgent` on behalf of `caller_pid` (`NETAGENT_MSG_ASSERT`):
    /// - Validates `caller_pid != 0` (`Err(Errno::Einval)`).
    /// - Looks up `agent_id` (`Err(Errno::Enoent)` if missing).
    /// - Increments `assert_count` & global `active_assertions`; on `0 -> 1` transition, sets
    ///   `NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED` and increments `triggers`.
    pub fn assert_agent(&self, caller_pid: u32, agent_id: u32) -> BsdResult<NetAgentSnapshot> {
        if caller_pid == 0 {
            return Err(Errno::Einval);
        }
        if agent_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut tbl = self.state.write();
        let Some(slot_idx) = tbl
            .slots
            .iter()
            .position(|s| s.active && s.agent_id == agent_id)
        else {
            return Err(Errno::Enoent);
        };

        let new_assert_count = tbl.slots[slot_idx]
            .assert_count
            .checked_add(1)
            .ok_or(Errno::Eoverflow)?;
        if let Some(rec) = tbl
            .assertions
            .iter_mut()
            .find(|r| r.agent_id == agent_id && r.pid == caller_pid)
        {
            rec.count = rec.count.checked_add(1).ok_or(Errno::Eoverflow)?;
        } else {
            tbl.assertions.push(PidAssertionRecord {
                agent_id,
                pid: caller_pid,
                count: 1,
            });
        }

        let prev_count = tbl.slots[slot_idx].assert_count;
        tbl.slots[slot_idx].assert_count = new_assert_count;
        tbl.active_assertions = tbl.active_assertions.saturating_add(1);
        if prev_count == 0 {
            tbl.slots[slot_idx].effective_flags |=
                NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED;
            tbl.slots[slot_idx].triggers = tbl.slots[slot_idx].triggers.saturating_add(1);
        }
        Ok(tbl.slots[slot_idx].to_snapshot())
    }

    /// Unasserts a registered `NetworkAgent` on behalf of `caller_pid` (`NETAGENT_MSG_UNASSERT`):
    /// - Looks up `agent_id` (`Err(Errno::Enoent)` if missing).
    /// - Requires `caller_pid` holds an assertion on `agent_id` (else `Err(Errno::Einval)`).
    /// - Decrements `assert_count` & global `active_assertions`, clearing
    ///   `NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED` when `assert_count == 0`.
    pub fn unassert_agent(&self, caller_pid: u32, agent_id: u32) -> BsdResult<NetAgentSnapshot> {
        if agent_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut tbl = self.state.write();
        let Some(slot_idx) = tbl
            .slots
            .iter()
            .position(|s| s.active && s.agent_id == agent_id)
        else {
            return Err(Errno::Enoent);
        };
        if caller_pid == 0 {
            return Err(Errno::Einval);
        }

        let Some(rec_idx) = tbl
            .assertions
            .iter()
            .position(|r| r.agent_id == agent_id && r.pid == caller_pid && r.count > 0)
        else {
            return Err(Errno::Einval);
        };

        tbl.assertions[rec_idx].count -= 1;
        if tbl.assertions[rec_idx].count == 0 {
            tbl.assertions.swap_remove(rec_idx);
        }

        tbl.slots[slot_idx].assert_count = tbl.slots[slot_idx].assert_count.saturating_sub(1);
        tbl.active_assertions = tbl.active_assertions.saturating_sub(1);
        if tbl.slots[slot_idx].assert_count == 0 {
            tbl.slots[slot_idx].effective_flags &=
                !(NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED);
        }
        Ok(tbl.slots[slot_idx].to_snapshot())
    }

    /// Queries a read-only snapshot of `agent_id` (`Err(Errno::Enoent)` if not registered).
    pub fn get_agent(&self, agent_id: u32) -> BsdResult<NetAgentSnapshot> {
        self.state
            .read()
            .find_slot(agent_id)
            .copied()
            .map(NetAgentSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Executes a `NAGENT_IOC_CONTROL` (`NetAgentControlWire`, `48` bytes) request in-place.
    pub fn control_wire(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut NetAgentControlWire,
    ) -> BsdResult<()> {
        match req.op {
            NETAGENT_MSG_REGISTER => {
                let snap = self.register_agent(
                    caller_pid,
                    caller_euid,
                    req.flags,
                    req.if_index,
                    req.agent_uuid,
                )?;
                req.agent_id = snap.agent_id;
                req.out_effective_flags = snap.effective_flags;
                req.out_assert_count = 0;
                req.out_triggers = 0;
                Ok(())
            }
            NETAGENT_MSG_UNREGISTER => {
                self.unregister_agent(caller_euid, req.agent_id)?;
                req.out_effective_flags = 0;
                req.out_assert_count = 0;
                req.out_triggers = 0;
                Ok(())
            }
            NETAGENT_MSG_ASSERT => {
                let snap = self.assert_agent(caller_pid, req.agent_id)?;
                req.out_effective_flags = snap.effective_flags;
                req.out_assert_count = snap.assert_count;
                req.out_triggers = snap.triggers;
                Ok(())
            }
            NETAGENT_MSG_UNASSERT => {
                let snap = self.unassert_agent(caller_pid, req.agent_id)?;
                req.out_effective_flags = snap.effective_flags;
                req.out_assert_count = snap.assert_count;
                req.out_triggers = snap.triggers;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Evaluates an IETF RFC 8305 `Happy Eyeballs v2` dual-stack / `CLAT46` connection race
    /// (`NAGENT_IOC_EYEBALLS_RACE`, `40` bytes) in-place.
    pub fn evaluate_eyeballs_race(&self, race: &mut HappyEyeballsRaceWire) -> BsdResult<()> {
        if race.delay_budget_us > HEV2_MAX_DELAY_BUDGET_US {
            return Err(Errno::Einval);
        }
        if race.v6_if_index == 0 && race.v4_if_index == 0 {
            return Err(Errno::Einval);
        }
        if race.v6_reachable == 0 && race.v4_reachable == 0 && race.clat46_available == 0 {
            return Err(Errno::Enetunreach);
        }

        let budget = if race.delay_budget_us == 0 {
            HEV2_CONN_ATTEMPT_DELAY_US
        } else {
            race.delay_budget_us
        };

        if race.v6_reachable != 0
            && ((race.v4_reachable == 0 && race.clat46_available == 0)
                || race.v6_srtt_us <= race.v4_srtt_us.saturating_add(budget))
        {
            race.out_winner_family = HEV2_WINNER_AF_INET6;
            race.out_winner_if_index = race.v6_if_index;
            race.out_effective_latency_us = race.v6_srtt_us;
            race.out_v4_fallback_used = 0;
            self.v6_wins.fetch_add(1, Ordering::Relaxed);
        } else if race.v4_reachable != 0 {
            race.out_winner_family = HEV2_WINNER_AF_INET;
            race.out_winner_if_index = race.v4_if_index;
            race.out_effective_latency_us = if race.v6_reachable != 0 {
                race.v4_srtt_us.saturating_add(budget).min(race.v6_srtt_us)
            } else {
                race.v4_srtt_us
            };
            race.out_v4_fallback_used = 1;
            self.v4_fallbacks.fetch_add(1, Ordering::Relaxed);
        } else {
            race.out_winner_family = HEV2_WINNER_CLAT46;
            race.out_winner_if_index = if race.v6_if_index != 0 {
                race.v6_if_index
            } else {
                race.v4_if_index
            };
            race.out_effective_latency_us = race.v4_srtt_us;
            race.out_v4_fallback_used = 1;
            self.v4_fallbacks.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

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
        if pid == 0 {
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
