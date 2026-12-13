#![forbid(unsafe_code)]

//! Stage M125 (`v24.0.0` Major Architecture GA — 125th Milestone & 25 Intel VT-d IOMMU Domains) —
//! Darwin 24.2 Mach Port Guard Strict Enforcement (`MPG_STRICT` / `MPG_IMMOVABLE_RECEIVE`,
//! `EXC_GUARD` `Trap -41` / `Trap -42`), 4-Tier `TASK_PORT_FLAVOR_*` Capability Isolation Matrix,
//! `Commpage v14` Continuous Time Calibration, & `sysctl [1, 206]` (`kern.darwin24_parity_summary`).

pub use crate::darwin24_parity_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::boot_proto::COMM_PAGE64_BASE_ADDR;
use rxnu_hal::mm::KERNEL_PMAP;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::{KernReturn, PortName, MACH_PORT_DEAD, MACH_PORT_NULL};

use crate::commpage::COMM_PAGE_CONT_TIMEBASE_OFFSET;
use crate::proc::BsdProcess;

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
pub struct Darwin24ParitySubsystem {
    guarded_ports: IrqRwLock<BTreeMap<(u32, u32), MachPortGuardEntry>>,
    exc_ring: IrqSpinLock<ExcGuardRing>,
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
            guarded_ports: IrqRwLock::new(BTreeMap::new()),
            exc_ring: IrqSpinLock::new(ExcGuardRing::new()),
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
        self.exc_ring.lock().push(rec);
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

        self.unguard_ops.fetch_add(1, Ordering::Relaxed);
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
    /// `NAME=3`) capability matrix against `required_op` (`0..=3`):
    /// - Rejects `port_flavor > 3 || required_op > 3` with `Err(KernReturn::InvalidArgument)`.
    /// - Increments `cap_denials` and returns `Err(KERN_TASK_CAP_DENIED)` when `required_op > max_allowed`.
    /// - Increments `cap_checks` and returns `Ok(())` when allowed.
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
        self.guarded_ports.read().get(&(pid, port_name)).copied()
    }

    /// Returns the most recent `MachPortGuardExcRecord` recorded for `pid` in the 32-slot ring.
    #[inline]
    pub fn latest_guard_exception(&self, pid: u32) -> Option<MachPortGuardExcRecord> {
        self.exc_ring.lock().latest_for_pid(pid)
    }

    /// Handles Mach `Trap -41` (`0x0100_0029` `_kernelrpc_mach_port_guard_trap(target, name, guard, strict)`).
    pub fn handle_trap_port_guard(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let target = frame.arg0_rdi as u32;
        let name = frame.arg1_rsi as u32;
        let guard = frame.arg2_rdx;
        let strict = frame.arg3_r10 != 0;

        if target == MACH_PORT_DEAD {
            return KernReturn::InvalidTask.code() as i64;
        }
        if name == MACH_PORT_NULL || name == MACH_PORT_DEAD || guard == 0 {
            return KernReturn::InvalidArgument.code() as i64;
        }
        let port_obj = match proc.task.ipc.lock().lookup_receive_or_send(PortName(name)) {
            Ok(p) => p,
            Err(kr) => return kr.code() as i64,
        };
        if let Err(kr) = self.guard_port_raw(proc.pid, name, guard, strict, strict) {
            return kr.code() as i64;
        }
        port_obj.set_context(guard);
        KernReturn::Success.code() as i64
    }

    /// Handles Mach `Trap -42` (`0x0100_002A` `_kernelrpc_mach_port_unguard_trap(target, name, guard)`).
    pub fn handle_trap_port_unguard(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let target = frame.arg0_rdi as u32;
        let name = frame.arg1_rsi as u32;
        let guard = frame.arg2_rdx;

        if target == MACH_PORT_DEAD {
            return KernReturn::InvalidTask.code() as i64;
        }
        match self.unguard_port_raw(proc.pid, name, guard) {
            Ok(()) => {
                if let Ok(port_obj) = proc.task.ipc.lock().lookup_receive_or_send(PortName(name)) {
                    port_obj.set_context(0);
                }
                KernReturn::Success.code() as i64
            }
            Err(kr) => kr.code() as i64,
        }
    }

    /// Reclaims all per-process Mach port guard table entries when `pid` exits.
    pub fn on_process_exit(&self, pid: u32) {
        self.guarded_ports
            .write()
            .retain(|&(owner_pid, _), _| owner_pid != pid);
    }

    #[inline]
    pub fn guarded_ports_count(&self) -> usize {
        self.guarded_ports.read().len()
    }

    #[inline]
    pub fn guard_ops_count(&self) -> u64 {
        self.guard_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn unguard_ops_count(&self) -> u64 {
        self.unguard_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn guard_violations_count(&self) -> u64 {
        self.guard_violations.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cap_checks_count(&self) -> u64 {
        self.cap_checks.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cap_denials_count(&self) -> u64 {
        self.cap_denials.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn commpage_syncs_count(&self) -> u64 {
        self.commpage_syncs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn total_sleep_delta_ns(&self) -> u64 {
        self.total_sleep_delta_ns.load(Ordering::Acquire)
    }

    /// Formats `sysctl kern.darwin24_parity_summary` (`[1, 206]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} guarded_ports={} guard_ops={} unguard_ops={} guard_violations={} cap_denials={} commpage_syncs={}",
            RXNU_V24_RELEASE_TAG,
            RXNU_V24_MILESTONE_COUNT,
            RXNU_V24_VTD_DOMAINS,
            RXNU_V24_BSD_SYSCALL_PARITY,
            RXNU_V24_BSD_SYSCALL_PARITY,
            self.guarded_ports_count(),
            self.guard_ops_count(),
            self.unguard_ops_count(),
            self.guard_violations_count(),
            self.cap_denials_count(),
            self.commpage_syncs_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase25Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
