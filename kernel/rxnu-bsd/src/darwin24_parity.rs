#![forbid(unsafe_code)]

//! Stage M125 (`v24.0.0` Major Architecture GA — 125th Milestone & 25 Intel VT-d IOMMU Domains) —
//! Darwin 24.2 Mach Port Guard Strict Enforcement (`MPG_STRICT` / `MPG_IMMOVABLE_RECEIVE`,
//! `EXC_GUARD` `Trap -41` / `Trap -42`), 4-Tier `TASK_PORT_FLAVOR_*` Capability Isolation Matrix,
//! `Commpage v14` Continuous Time Calibration, & `sysctl [1, 206]` (`kern.darwin24_parity_summary`).

#[path = "darwin24_parity_ext.rs"]
mod darwin24_parity_ext;

pub use crate::darwin24_parity_consts::*;

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::boot_proto::COMM_PAGE64_BASE_ADDR;
use rxnu_hal::mm::KERNEL_PMAP;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{KernReturn, MACH_PORT_DEAD, MACH_PORT_NULL};

use crate::commpage::COMM_PAGE_CONT_TIMEBASE_OFFSET;

#[derive(Copy, Clone)]
struct ExcGuardRing {
    slots: [Option<MachPortGuardExcRecord>; EXC_GUARD_RING_CAPACITY],
    write_cursor: usize,
    count: usize,
}

impl ExcGuardRing {
    const fn new() -> Self {
        Self {
            slots: [None; EXC_GUARD_RING_CAPACITY],
            write_cursor: 0,
            count: 0,
        }
    }

    #[inline]
    fn push(&mut self, rec: MachPortGuardExcRecord) {
        self.slots[self.write_cursor] = Some(rec);
        self.write_cursor = (self.write_cursor + 1) % EXC_GUARD_RING_CAPACITY;
        if self.count < EXC_GUARD_RING_CAPACITY {
            self.count += 1;
        }
    }

    #[inline]
    fn latest_for_pid(&self, pid: u32) -> Option<MachPortGuardExcRecord> {
        let mut step = 0usize;
        while step < self.count {
            let idx = (self.write_cursor + EXC_GUARD_RING_CAPACITY - 1 - step)
                % EXC_GUARD_RING_CAPACITY;
            if let Some(rec) = self.slots[idx] {
                if rec.pid == pid {
                    return Some(rec);
                }
            }
            step += 1;
        }
        None
    }
}

/// Kernel-wide Stage M125 (`v24.0.0` GA) Darwin 24.2 parity subsystem managing strict Mach Port
/// Guards (`MPG_STRICT` / `MPG_IMMOVABLE_RECEIVE`), the 32-slot `EXC_GUARD` forensic ring,
/// 4-tier `TASK_PORT_FLAVOR_*` capability checks, and `Commpage v14` continuous time calibration.
struct CountedWriteGuard<'a, T> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, T>,
    active: &'a AtomicUsize,
    len_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for CountedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &*self.guard
    }
}

impl<T> core::ops::DerefMut for CountedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.guard
    }
}

impl<T> Drop for CountedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active.store((self.len_fn)(&*self.guard), Ordering::Release);
    }
}

struct CountedRwLock<T> {
    inner: IrqRwLock<T>,
    active: AtomicUsize,
    len_fn: fn(&T) -> usize,
}

impl<T> CountedRwLock<T> {
    const fn new(val: T, len_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(val),
            active: AtomicUsize::new(0),
            len_fn,
        }
    }

    #[inline]
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> CountedWriteGuard<'_, T> {
        CountedWriteGuard {
            guard: self.inner.write(),
            active: &self.active,
            len_fn: self.len_fn,
        }
    }
}

fn guarded_ports_len(m: &BTreeMap<(u32, u32), MachPortGuardEntry>) -> usize { m.len() }
fn guarded_port_kuids_len(m: &BTreeMap<(u32, u32), u64>) -> usize { m.len() }

pub struct Darwin24ParitySubsystem {
    guarded_ports: CountedRwLock<BTreeMap<(u32, u32), MachPortGuardEntry>>,
    guarded_port_kuids: CountedRwLock<BTreeMap<(u32, u32), u64>>,
    exc_ring: IrqRwLock<ExcGuardRing>,
    total_sleep_delta_ns: AtomicU64,
    guard_ops: AtomicU64,
    unguard_ops: AtomicU64,
    guard_violations: AtomicU64,
    cap_checks: AtomicU64,
    cap_denials: AtomicU64,
    commpage_syncs: AtomicU64,
}

impl Default for Darwin24ParitySubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl Darwin24ParitySubsystem {
    /// Constructs a new `Darwin24ParitySubsystem` with empty guard state and zeroed counters.
    pub const fn new() -> Self {
        Self {
            guarded_ports: CountedRwLock::new(BTreeMap::new(), guarded_ports_len),
            guarded_port_kuids: CountedRwLock::new(BTreeMap::new(), guarded_port_kuids_len),
            exc_ring: IrqRwLock::new(ExcGuardRing::new()),
            total_sleep_delta_ns: AtomicU64::new(0),
            guard_ops: AtomicU64::new(0),
            unguard_ops: AtomicU64::new(0),
            guard_violations: AtomicU64::new(0),
            cap_checks: AtomicU64::new(0),
            cap_denials: AtomicU64::new(0),
            commpage_syncs: AtomicU64::new(0),
        }
    }

    #[inline]
    fn record_guard_violation(&self, rec: MachPortGuardExcRecord) {
        self.exc_ring.write().push(rec);
        self.guard_violations.fetch_add(1, Ordering::Relaxed);
    }

    /// Installs a Mach port guard (`context`, `MPG_STRICT`, `MPG_IMMOVABLE_RECEIVE`) on
    /// `(pid, port_name)`. Rejects `port_name == 0 || context == 0` or already-guarded ports
    /// with `Err(KernReturn::InvalidArgument)`.
    pub fn guard_port_raw(
        &self,
        pid: u32,
        port_name: u32,
        context: u64,
        strict: bool,
        immovable: bool,
    ) -> Result<(), KernReturn> {
        if port_name == MACH_PORT_NULL || port_name == MACH_PORT_DEAD || context == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let mut flags = MPG_NONE;
        if strict {
            flags |= MPG_STRICT;
        }
        if immovable {
            flags |= MPG_IMMOVABLE_RECEIVE;
        }

        let mut map = self.guarded_ports.write();
        if map.contains_key(&(pid, port_name)) {
            return Err(KernReturn::InvalidArgument);
        }
        map.insert((pid, port_name), MachPortGuardEntry { context, flags });
        drop(map);

        self.guard_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Verifies and removes an active Mach port guard on `(pid, port_name)`:
    /// - Returns `Err(KernReturn::InvalidRight)` if `(pid, port_name)` is not guarded.
    /// - Records `KGUARD_EXC_INVALID_VALUE` in the 32-slot `EXC_GUARD` ring, increments
    ///   `guard_violations`, and returns `Err(KERN_PORT_GUARD_MISMATCH)` (`InvalidValue`)
    ///   while keeping the guard intact if `entry.context != context`.
    /// - Removes the guard entry and increments `unguard_ops` on exact match.
    pub fn unguard_port_raw(
        &self,
        pid: u32,
        port_name: u32,
        context: u64,
    ) -> Result<(), KernReturn> {
        let mut map = self.guarded_ports.write();
        let Some(&entry) = map.get(&(pid, port_name)) else {
            return Err(KernReturn::InvalidRight);
        };
        if entry.context != context {
            drop(map);
            self.record_guard_violation(MachPortGuardExcRecord {
                pid,
                port_name,
                exc_flavor: KGUARD_EXC_INVALID_VALUE,
                attempted_ctx: context,
            });
            return Err(KERN_PORT_GUARD_MISMATCH);
        }
        map.remove(&(pid, port_name));
        drop(map);
        self.guarded_port_kuids.write().remove(&(pid, port_name));

        self.unguard_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Removes any guard entry tracked for `(pid, port_name)` (used when a port is destroyed
    /// or its name slot is freshly allocated for a new `IpcPort`).
    pub fn clear_port_guard_raw(&self, pid: u32, port_name: u32) {
        if self.guarded_ports.active() > 0
            && self.guarded_ports.read().contains_key(&(pid, port_name))
        {
            self.guarded_ports.write().remove(&(pid, port_name));
        }
        if self.guarded_port_kuids.active() > 0
            && self.guarded_port_kuids.read().contains_key(&(pid, port_name))
        {
            self.guarded_port_kuids.write().remove(&(pid, port_name));
        }
    }

    /// Purges a stale `(pid, port_name)` guard entry if the currently installed port object has
    /// a different `kuid` (e.g. the previous port was destroyed via MIG or `MOVE_RECEIVE` and its
    /// generational slot wrapped around and was recycled).
    fn purge_stale_guard_for_kuid(&self, pid: u32, port_name: u32, live_kuid: u64) {
        if self.guarded_port_kuids.active() == 0 {
            return;
        }
        let prev_kuid = self.guarded_port_kuids.read().get(&(pid, port_name)).copied();
        if matches!(prev_kuid, Some(old) if old != live_kuid) {
            self.clear_port_guard_raw(pid, port_name);
        }
    }

    /// Validates and clears a Mach port guard for `mach_port_destruct(task, name, srdelta, guard)`.
    pub fn destruct_port_guard_raw(
        &self,
        pid: u32,
        port_name: u32,
        guard: u64,
        live_kuid: Option<u64>,
    ) -> Result<(), KernReturn> {
        if let Some(kuid) = live_kuid {
            self.purge_stale_guard_for_kuid(pid, port_name, kuid);
        }
        if self.guarded_ports.active() == 0 {
            return Ok(());
        }
        let mut map = self.guarded_ports.write();
        let Some(&entry) = map.get(&(pid, port_name)) else {
            return Ok(());
        };
        if entry.context == guard {
            map.remove(&(pid, port_name));
            drop(map);
            self.guarded_port_kuids.write().remove(&(pid, port_name));
            return Ok(());
        }
        if (entry.flags & MPG_STRICT) != 0 {
            drop(map);
            self.record_guard_violation(MachPortGuardExcRecord {
                pid,
                port_name,
                exc_flavor: KGUARD_EXC_DESTROY,
                attempted_ctx: guard,
            });
            return Err(KERN_PORT_GUARD_VIOLATION);
        }
        if guard != 0 {
            drop(map);
            self.record_guard_violation(MachPortGuardExcRecord {
                pid,
                port_name,
                exc_flavor: KGUARD_EXC_INVALID_VALUE,
                attempted_ctx: guard,
            });
            return Err(KERN_PORT_GUARD_MISMATCH);
        }
        map.remove(&(pid, port_name));
        drop(map);
        self.guarded_port_kuids.write().remove(&(pid, port_name));
        Ok(())
    }

    /// Enforces `MPG_IMMOVABLE_RECEIVE` (on receive-right move) and `MPG_STRICT` (on unguarded
    /// port destroy/deallocate) for `(pid, port_name)`, recording `KGUARD_EXC_IMMOVABLE` or
    /// `KGUARD_EXC_DESTROY` in the `EXC_GUARD` ring on violation.
    pub fn check_port_destroy_or_move_raw(
        &self,
        pid: u32,
        port_name: u32,
        is_move_receive: bool,
    ) -> Result<(), KernReturn> {
        if self.guarded_ports.active() == 0 {
            return Ok(());
        }
        let maybe_entry = self.guarded_ports.read().get(&(pid, port_name)).copied();
        let Some(entry) = maybe_entry else {
            return Ok(());
        };
        if is_move_receive && (entry.flags & MPG_IMMOVABLE_RECEIVE) != 0 {
            self.record_guard_violation(MachPortGuardExcRecord {
                pid,
                port_name,
                exc_flavor: KGUARD_EXC_IMMOVABLE,
                attempted_ctx: 0,
            });
            return Err(KERN_PORT_GUARD_VIOLATION);
        }
        if !is_move_receive && (entry.flags & MPG_STRICT) != 0 {
            self.record_guard_violation(MachPortGuardExcRecord {
                pid,
                port_name,
                exc_flavor: KGUARD_EXC_DESTROY,
                attempted_ctx: 0,
            });
            return Err(KERN_PORT_GUARD_VIOLATION);
        }
        Ok(())
    }

    /// Enforces the 4-tier Darwin 24.2 `TASK_PORT_FLAVOR_*` (`CONTROL=0`, `READ=1`, `INSPECT=2`,
    /// `NAME=3`) capability matrix against `required_op` (`0..=3`).
    pub fn check_task_flavor_capability_raw(
        &self,
        port_flavor: u32,
        required_op: u32,
    ) -> Result<(), KernReturn> {
        if required_op > TASK_CAP_OP_MAX {
            return Err(KernReturn::InvalidArgument);
        }
        let Some(max_allowed) = max_allowed_op_for_task_flavor(port_flavor) else {
            return Err(KernReturn::InvalidArgument);
        };
        if required_op > max_allowed {
            self.cap_denials.fetch_add(1, Ordering::Relaxed);
            Err(KERN_TASK_CAP_DENIED)
        } else {
            self.cap_checks.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    /// Accumulates `sleep_delta_ns` into the continuous-time sleep compensation offset, mirrors
    /// `COMM_PAGE_CONT_TIMEBASE` (`+0x0C0`) into `Commpage v14` when mapped, increments
    /// `commpage_syncs`, and returns calibrated continuous nanoseconds.
    pub fn calibrate_continuous_time_raw(&self, sleep_delta_ns: u64, mono_now_ns: u64) -> u64 {
        let mut cur = self.total_sleep_delta_ns.load(Ordering::Acquire);
        let total_sleep_delta_ns = loop {
            let next = cur.saturating_add(sleep_delta_ns);
            match self.total_sleep_delta_ns.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break next,
                Err(actual) => cur = actual,
            }
        };
        let _ = KERNEL_PMAP.write_u64_checked(
            COMM_PAGE64_BASE_ADDR + (COMM_PAGE_CONT_TIMEBASE_OFFSET as u64),
            total_sleep_delta_ns,
        );
        self.commpage_syncs.fetch_add(1, Ordering::Relaxed);
        mono_now_ns.saturating_add(total_sleep_delta_ns)
    }

    /// Queries the active `MachPortGuardEntry` for `(pid, port_name)`, if currently guarded.
    #[inline]
    pub fn guard_entry_for_port(&self, pid: u32, port_name: u32) -> Option<MachPortGuardEntry> {
        if self.guarded_ports.active() == 0 {
            return None;
        }
        self.guarded_ports.read().get(&(pid, port_name)).copied()
    }

    /// Returns the most recent `MachPortGuardExcRecord` recorded for `pid` in the 32-slot ring.
    #[inline]
    pub fn latest_guard_exception(&self, pid: u32) -> Option<MachPortGuardExcRecord> {
        self.exc_ring.read().latest_for_pid(pid)
    }
}
