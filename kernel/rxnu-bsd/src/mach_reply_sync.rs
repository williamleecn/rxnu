#![forbid(unsafe_code)]

//! Stage M156 (`v30.1.0`, Phase XXXII) — Darwin Mach Strict Reply-Port Defense
//! (`IKOT_SPECIAL_REPLY`, `MPG_FLAGS_STRICT_REPLY` Single-Use Context Guard `EXC_GUARD`) &
//! XPC `MACH_SEND_SYNC_OVERRIDE` Turnstile QoS Priority Inheritance (`/dev/machreply`):
//! - Bounded `SPECIAL_REPLY_MAX_SLOTS` (`64`) single-use `IKOT_SPECIAL_REPLY` port table
//!   allocating unique ports `>= 0x7101` with synchronous Turnstile QoS boost (`max(client, server)`)
//! - Strict single-use reply context redemption (`redeem_strict_reply_raw`) invalidating the port
//!   and reporting `Err(Errno::Eperm)` (`EXC_GUARD_TYPE_MACH_PORT`) on context mismatch
//! - Automatic owner-PID reaping on process exit (`on_process_exit`)
//! - `sysctl [1, 237]` (`kern.mach_reply_sync_summary`).

pub use crate::mach_reply_sync_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/machreply` Mach Strict Reply-Port & Sync QoS Override instance.
pub static GLOBAL_MACH_REPLY_SYNC: MachReplySyncSubsystem = MachReplySyncSubsystem::new();

#[derive(Clone, Copy)]
struct SpecialReplySlot {
    owner_pid: u32,
    guard_context: u64,
    server_qos: u8,
}

struct MachReplySyncState {
    next_port: u32,
    slots: BTreeMap<u32, SpecialReplySlot>,
}

impl MachReplySyncState {
    const fn new() -> Self {
        Self {
            next_port: SPECIAL_REPLY_PORT_BASE,
            slots: BTreeMap::new(),
        }
    }
}

/// Kernel-wide Stage M156 (`v30.1.0`) Darwin Mach Strict Reply-Port Defense
/// (`IKOT_SPECIAL_REPLY`, `MPG_FLAGS_STRICT_REPLY`) & XPC `MACH_SEND_SYNC_OVERRIDE`
/// Turnstile QoS Priority Inheritance subsystem (`/dev/machreply`).
struct MachReplyTrackedRwLock {
    inner: IrqRwLock<MachReplySyncState>,
    active_items: AtomicUsize,
}

struct MachReplyTrackedRwLockWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, MachReplySyncState>,
    active_items: &'a AtomicUsize,
}

impl core::ops::Deref for MachReplyTrackedRwLockWriteGuard<'_> {
    type Target = MachReplySyncState;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for MachReplyTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for MachReplyTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let s = &*self.guard;
        self.active_items.store(s.slots.len(), Ordering::Release);
    }
}

impl MachReplyTrackedRwLock {
    const fn new(inner: MachReplySyncState) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, MachReplySyncState> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> MachReplyTrackedRwLockWriteGuard<'_> {
        MachReplyTrackedRwLockWriteGuard {
            guard: self.inner.write(),
            active_items: &self.active_items,
        }
    }
}

pub struct MachReplySyncSubsystem {
    state: MachReplyTrackedRwLock,
    special_ports_allocated: AtomicU64,
    strict_replies_redeemed: AtomicU64,
    sync_qos_overrides: AtomicU64,
    strict_reply_violations: AtomicU64,
}

impl Default for MachReplySyncSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachReplySyncSubsystem {
    /// Const-constructible `MachReplySyncSubsystem` initialized with an empty 64-slot
    /// `IKOT_SPECIAL_REPLY` port table and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            state: MachReplyTrackedRwLock::new(MachReplySyncState::new()),
            special_ports_allocated: AtomicU64::new(0),
            strict_replies_redeemed: AtomicU64::new(0),
            sync_qos_overrides: AtomicU64::new(0),
            strict_reply_violations: AtomicU64::new(0),
        }
    }

    /// Allocates a unique single-use `IKOT_SPECIAL_REPLY` port (`>= 0x7101`) guarded by
    /// `guard_context` and computes synchronous Turnstile QoS inheritance:
    /// - `Err(Errno::Einval)` if any of `owner_pid`, `thread_id`, `guard_context`,
    ///   `client_qos`, or `server_qos` is `0`
    /// - `Err(Errno::Enomem)` if active slots `>= SPECIAL_REPLY_MAX_SLOTS` (`64`)
    /// - Computes `boosted_qos = client_qos.max(server_qos)`, increments
    ///   `special_ports_allocated`, increments `sync_qos_overrides` if `client_qos > server_qos`,
    ///   and returns `Ok((reply_port, boosted_qos))`.
    pub fn allocate_special_reply_port_raw(
        &self,
        owner_pid: u32,
        thread_id: u32,
        guard_context: u64,
        client_qos: u8,
        server_qos: u8,
    ) -> BsdResult<(u32, u8)> {
        if owner_pid == 0
            || thread_id == 0
            || guard_context == 0
            || client_qos == 0
            || server_qos == 0
        {
            return Err(Errno::Einval);
        }
        let boosted_qos = client_qos.max(server_qos);
        let reply_port = {
            let mut st = self.state.write();
            if st.slots.len() >= SPECIAL_REPLY_MAX_SLOTS {
                return Err(Errno::Enomem);
            }
            let mut candidate = if st.next_port < SPECIAL_REPLY_PORT_BASE {
                SPECIAL_REPLY_PORT_BASE
            } else {
                st.next_port
            };
            while st.slots.contains_key(&candidate) {
                candidate = candidate.wrapping_add(1);
                if candidate < SPECIAL_REPLY_PORT_BASE {
                    candidate = SPECIAL_REPLY_PORT_BASE;
                }
            }
            let next = candidate.wrapping_add(1);
            st.next_port = if next < SPECIAL_REPLY_PORT_BASE {
                SPECIAL_REPLY_PORT_BASE
            } else {
                next
            };
            st.slots.insert(
                candidate,
                SpecialReplySlot {
                    owner_pid,
                    guard_context,
                    server_qos,
                },
            );
            candidate
        };
        self.special_ports_allocated.fetch_add(1, Ordering::Relaxed);
        if client_qos > server_qos {
            self.sync_qos_overrides.fetch_add(1, Ordering::Relaxed);
        }
        Ok((reply_port, boosted_qos))
    }

    /// Redeems a single-use strict-guarded `IKOT_SPECIAL_REPLY` port and restores the server's
    /// baseline QoS:
    /// - `Err(Errno::Einval)` if `reply_port == 0 || sender_pid == 0`
    /// - `Err(Errno::Enoent)` if `reply_port` is not currently active
    /// - If `supplied_context != slot.guard_context`, removes/invalidates `reply_port`,
    ///   increments `strict_reply_violations`, and returns `Err(Errno::Eperm)` (`EXC_GUARD`)
    /// - Otherwise removes the single-use port from active slots, increments
    ///   `strict_replies_redeemed`, and returns `Ok(slot.server_qos)`.
    pub fn redeem_strict_reply_raw(
        &self,
        reply_port: u32,
        sender_pid: u32,
        supplied_context: u64,
    ) -> BsdResult<u8> {
        if reply_port == 0 || sender_pid == 0 {
            return Err(Errno::Einval);
        }
        let slot = {
            let mut st = self.state.write();
            st.slots.remove(&reply_port)
        }
        .ok_or(Errno::Enoent)?;
        if supplied_context != slot.guard_context {
            self.strict_reply_violations.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        self.strict_replies_redeemed.fetch_add(1, Ordering::Relaxed);
        Ok(slot.server_qos)
    }

    /// Serves a newline-terminated human-readable `/dev/machreply` summary snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let line = format!("{}\n", self.format_summary());
        let bytes = line.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machreply`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Darwin `/dev/machreply` character device `ioctl` commands:
    /// - `MREPLY_IOC_ALLOC_SPECIAL` (`0xC018_5201`)
    /// - `MREPLY_IOC_REDEEM_REPLY` (`0xC018_5202`)
    pub fn ioctl_dev_machreply(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            MREPLY_IOC_ALLOC_SPECIAL => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, MACH_SPECIAL_REPLY_WIRE_LEN)?;
                let mut req = MachSpecialReplyWire::decode(&raw).ok_or(Errno::Einval)?;
                let (reply_port, boosted_qos) = self.allocate_special_reply_port_raw(
                    proc.pid,
                    req.thread_id,
                    req.guard_context,
                    req.client_qos,
                    req.server_qos,
                )?;
                req.out_reply_port = reply_port;
                req.out_boosted_qos = u32::from(boosted_qos);
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            MREPLY_IOC_REDEEM_REPLY => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, MACH_REPLY_REDEEM_WIRE_LEN)?;
                let mut req = MachReplyRedeemWire::decode(&raw).ok_or(Errno::Einval)?;
                let sender_pid = if req.sender_pid != 0 {
                    req.sender_pid
                } else {
                    proc.pid
                };
                let restored_qos = self.redeem_strict_reply_raw(
                    req.reply_port,
                    sender_pid,
                    req.supplied_context,
                )?;
                req.sender_pid = sender_pid;
                req.out_restored_qos = u32::from(restored_qos);
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Reaps all active `IKOT_SPECIAL_REPLY` ports owned by `pid` when process `pid` exits.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_count() == 0 {
            return;
        }
        let has_pid = self
            .state
            .read()
            .slots
            .values()
            .any(|slot| slot.owner_pid == pid);
        if !has_pid {
            return;
        }
        let mut st = self.state.write();
        st.slots.retain(|_, slot| slot.owner_pid != pid);
    }

    /// Returns the number of currently active unredeemed `IKOT_SPECIAL_REPLY` port slots.
    #[inline]
    pub fn active_special_ports_count(&self) -> usize {
        self.state.read().slots.len()
    }

    /// Returns the cumulative count of allocated `IKOT_SPECIAL_REPLY` ports.
    #[inline]
    pub fn special_ports_allocated_count(&self) -> u64 {
        self.special_ports_allocated.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of successfully redeemed single-use strict reply ports.
    #[inline]
    pub fn strict_replies_redeemed_count(&self) -> u64 {
        self.strict_replies_redeemed.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of `MACH_SEND_SYNC_OVERRIDE` Turnstile QoS boosts (`client_qos > server_qos`).
    #[inline]
    pub fn sync_qos_overrides_count(&self) -> u64 {
        self.sync_qos_overrides.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of `MPG_FLAGS_STRICT_REPLY` context-mismatch `EXC_GUARD` violations.
    #[inline]
    pub fn strict_reply_violations_count(&self) -> u64 {
        self.strict_reply_violations.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.mach_reply_sync_summary` (`[1, 237]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_reply_ports={} allocated={} redeemed={} sync_overrides={} guard_violations={}",
            self.active_special_ports_count(),
            self.special_ports_allocated_count(),
            self.strict_replies_redeemed_count(),
            self.sync_qos_overrides_count(),
            self.strict_reply_violations_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU subsystem hub telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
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
