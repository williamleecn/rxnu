#![forbid(unsafe_code)]

//! Stage M172 (`v33.2.0`, Phase XXXV) — Darwin `NetworkAgent` On-Demand Kernel Assertion Bus
//! (`PF_SYSTEM` `com.apple.net.netagent`) & IETF RFC 8305 `Happy Eyeballs v2` Dual-Stack
//! Connection Race Engine (`/dev/netagent` and `sysctl kern.net_agent_eyeballs_summary` `[1, 253]`).

#[path = "net_agent_eyeballs_p65.rs"]
mod net_agent_eyeballs_p65;

pub use crate::net_agent_eyeballs_consts::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};
use crate::errno::{BsdResult, Errno};

#[path = "net_agent_eyeballs_ext.rs"]
mod net_agent_eyeballs_ext;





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

struct ActiveTrackedRwLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: Option<IrqRwWriteGuard<'a, T>>,
    active: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard dropped")
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard dropped")
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let count = (self.count_fn)(&*guard);
            self.active.store(count, Ordering::Release);
            drop(guard);
        }
    }
}

impl<T> ActiveTrackedRwLock<T> {
    #[inline]
    const fn new(data: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(data),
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
            guard: Some(self.inner.write()),
            active: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

pub struct NetAgentEyeballsSubsystem {
    state: ActiveTrackedRwLock<NetAgentTable>,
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
            state: ActiveTrackedRwLock::new(NetAgentTable::new(), |tbl| tbl.assertions.len()),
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
}
