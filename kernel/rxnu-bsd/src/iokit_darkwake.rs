#![forbid(unsafe_code)]

//! Stage M178 (`v34.3.0`) of Phase XXXVI — Darwin 24.2 IOKit `IOPMrootDomain` `DarkWake` /
//! `PowerNap` Thermal-Budgeted Power State Machine, `SleepWakeUUID` Driver Ack Barrier &
//! `WakeReason` Attribution Ledger (`/dev/darkwake`):
//! - 4-Phase `IOPMrootDomain` Power State Machine (`FULL_WAKE = 1`, `SLEEP_PREP = 2`,
//!   `SYSTEM_SLEEP = 3`, `DARK_WAKE = 4`) rotating a deterministic non-zero 16-byte
//!   `SleepWakeUUID` on every `SLEEP_PREP` cycle and gating `DARK_WAKE` against 4-tier
//!   `OSThermalNotificationLevel` pressure (`>= THERMAL_LEVEL_SERIOUS` aborts immediately back
//!   to `SYSTEM_SLEEP` and increments `thermal_aborts`)
//! - Per-PID Driver Sleep-Ack Barrier (`DWAKE_MAX_DRIVERS = 32`, default `5_000 ms` timeout)
//!   blocking `SYSTEM_SLEEP` with `Errno::Ebusy` until all registered drivers acknowledge
//!   (`ACK_PREP`) or are reaped by privileged deadline sweep (`EXPIRE_TARDY`)
//! - `WakeReason` Attribution Ledger (`NONE`, `RTC_ALARM`, `MAGIC_PACKET_WOM`, `HID_LID_OPEN`,
//!   `CXL_VMEM_HOTPLUG`), crash-safe `on_process_exit(pid)` driver teardown preventing wedged
//!   system sleep, and `sysctl [1, 259]` (`kern.iokit_darkwake_summary`).

pub use crate::iokit_darkwake_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/darkwake` `IOPMrootDomain` subsystem instance for kernel, VFS, and sysctl callers.
pub static GLOBAL_IOKIT_DARKWAKE: IoKitDarkWakeSubsystem = IoKitDarkWakeSubsystem::new();

/// Read-only snapshot of a registered `IOPMrootDomain` sleep-ack barrier driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisteredDriverSnapshot {
    pub driver_id: u32,
    pub owner_pid: u32,
    pub ack_cookie: u64,
    pub timeout_ms: u32,
    pub pending_ack: bool,
}

/// Read-only snapshot of the `IOPMrootDomain` `WakeReason` attribution ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeReasonLedgerSnapshot {
    pub last_wake_reason: u32,
    pub counts_by_reason: [u64; WAKE_REASON_SLOT_COUNT],
    pub darkwake_entries: u32,
    pub thermal_aborts: u32,
}

/// Complete lock-consistent snapshot of `IoKitDarkWakeSubsystem` state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DarkWakeStateSnapshot {
    pub phase: u32,
    pub cycle_seq: u64,
    pub sleep_wake_uuid: [u8; 16],
    pub current_ack_cookie: u64,
    pub last_wake_reason: u32,
    pub thermal_level: u32,
    pub registered_drivers: usize,
    pub pending_acks: u32,
    pub darkwake_entries: u32,
    pub thermal_aborts: u32,
    pub tardy_timeouts: u32,
}

#[derive(Clone, Copy, Debug)]
struct RegisteredDriverState {
    driver_id: u32,
    owner_pid: u32,
    ack_cookie: u64,
    timeout_ms: u32,
    pending_ack: bool,
}

impl RegisteredDriverState {
    #[inline]
    const fn to_snapshot(&self) -> RegisteredDriverSnapshot {
        RegisteredDriverSnapshot {
            driver_id: self.driver_id,
            owner_pid: self.owner_pid,
            ack_cookie: self.ack_cookie,
            timeout_ms: self.timeout_ms,
            pending_ack: self.pending_ack,
        }
    }
}

struct IoKitDarkWakeState {
    phase: u32,
    cycle_seq: u64,
    sleep_wake_uuid: [u8; 16],
    current_ack_cookie: u64,
    last_wake_reason: u32,
    thermal_level: u32,
    wake_reason_counts: [u64; WAKE_REASON_SLOT_COUNT],
    darkwake_entries: u32,
    thermal_aborts: u32,
    tardy_timeouts: u32,
    next_driver_id: u32,
    drivers: Vec<RegisteredDriverState>,
}

impl IoKitDarkWakeState {
    const fn new() -> Self {
        Self {
            phase: PM_PHASE_FULL_WAKE,
            cycle_seq: 0,
            sleep_wake_uuid: [0u8; 16],
            current_ack_cookie: DWAKE_INITIAL_ACK_COOKIE,
            last_wake_reason: WAKE_REASON_NONE,
            thermal_level: THERMAL_LEVEL_NOMINAL,
            wake_reason_counts: [0; WAKE_REASON_SLOT_COUNT],
            darkwake_entries: 0,
            thermal_aborts: 0,
            tardy_timeouts: 0,
            next_driver_id: 1,
            drivers: Vec::new(),
        }
    }

    #[inline]
    fn pending_acks_count(&self) -> u32 {
        self.drivers.iter().filter(|d| d.pending_ack).count() as u32
    }

    #[inline]
    fn populate_transition_outputs(&self, wire: &mut DarkWakeTransitionWire) {
        wire.out_sleep_wake_uuid = self.sleep_wake_uuid;
        wire.out_effective_phase = self.phase;
        wire.out_darkwake_entries = self.darkwake_entries;
        wire.out_thermal_aborts = self.thermal_aborts;
        wire.out_pending_acks = self.pending_acks_count();
    }

    fn alloc_driver_id(&mut self) -> BsdResult<u32> {
        let start = if self.next_driver_id == 0 {
            1
        } else {
            self.next_driver_id
        };
        let mut candidate = start;
        loop {
            if candidate != 0 && !self.drivers.iter().any(|d| d.driver_id == candidate) {
                self.next_driver_id = if candidate == u32::MAX {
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
    fn to_snapshot(&self) -> DarkWakeStateSnapshot {
        DarkWakeStateSnapshot {
            phase: self.phase,
            cycle_seq: self.cycle_seq,
            sleep_wake_uuid: self.sleep_wake_uuid,
            current_ack_cookie: self.current_ack_cookie,
            last_wake_reason: self.last_wake_reason,
            thermal_level: self.thermal_level,
            registered_drivers: self.drivers.len(),
            pending_acks: self.pending_acks_count(),
            darkwake_entries: self.darkwake_entries,
            thermal_aborts: self.thermal_aborts,
            tardy_timeouts: self.tardy_timeouts,
        }
    }
}

/// Kernel-wide Stage M178 (`v34.3.0`) Darwin 24.2 IOKit `IOPMrootDomain` `DarkWake` / `PowerNap`
/// Thermal-Budgeted Power State Machine, `SleepWakeUUID` Driver Ack Barrier & `WakeReason`
/// Attribution Ledger (`/dev/darkwake`).
pub struct IoKitDarkWakeSubsystem {
    state: IrqRwLock<IoKitDarkWakeState>,
    unpriv_denials: AtomicU64,
}

impl Default for IoKitDarkWakeSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IoKitDarkWakeSubsystem {
    /// Const-constructible `IoKitDarkWakeSubsystem` starting in `PM_PHASE_FULL_WAKE` (`1`).
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(IoKitDarkWakeState::new()),
            unpriv_denials: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/darkwake` buffer-oriented `ioctl` commands:
    /// - `DWAKE_IOC_TRANSITION` (`0xC030_4401`, `48` bytes): transitions `IOPMrootDomain` power
    ///   phase (`DWAKE_OP_TRANSITION`, requiring `caller_euid == 0`) or reads an unprivileged
    ///   `[16..48]` snapshot (`DWAKE_OP_QUERY`).
    /// - `DWAKE_IOC_DRIVER_ACK` (`0xC020_4402`, `32` bytes): registers a per-PID sleep-ack barrier
    ///   driver (`DWAKE_ACK_OP_REGISTER`), acknowledges `SLEEP_PREP` (`DWAKE_ACK_OP_ACK_PREP`),
    ///   or expires tardy drivers (`DWAKE_ACK_OP_EXPIRE_TARDY`, requiring `caller_euid == 0`).
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            DWAKE_IOC_TRANSITION => {
                let mut req = DarkWakeTransitionWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    DWAKE_OP_TRANSITION => {
                        self.handle_transition(caller_euid, &mut req)?;
                    }
                    DWAKE_OP_QUERY => {
                        self.handle_query(&mut req);
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..DARKWAKE_TRANSITION_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(DARKWAKE_TRANSITION_WIRE_LEN)
            }
            DWAKE_IOC_DRIVER_ACK => {
                let mut req =
                    DriverSleepAckBarrierWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    DWAKE_ACK_OP_REGISTER => {
                        self.handle_driver_register(caller_pid, &mut req)?;
                    }
                    DWAKE_ACK_OP_ACK_PREP => {
                        self.handle_driver_ack_prep(caller_pid, caller_euid, &mut req)?;
                    }
                    DWAKE_ACK_OP_EXPIRE_TARDY => {
                        self.handle_driver_expire_tardy(caller_euid, &mut req)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..DRIVER_SLEEP_ACK_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(DRIVER_SLEEP_ACK_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_transition(
        &self,
        caller_euid: u32,
        req: &mut DarkWakeTransitionWire,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if !is_valid_pm_phase(req.target_phase)
            || !is_valid_wake_reason(req.wake_reason)
            || !is_valid_thermal_level(req.thermal_level)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        match req.target_phase {
            PM_PHASE_SLEEP_PREP => {
                st.cycle_seq = st.cycle_seq.wrapping_add(1);
                if st.cycle_seq == 0 {
                    st.cycle_seq = 1;
                }
                st.sleep_wake_uuid =
                    synthesize_sleep_wake_uuid(st.cycle_seq, req.wake_reason, req.thermal_level);
                let fresh_cookie = synthesize_ack_cookie(st.cycle_seq);
                st.current_ack_cookie = fresh_cookie;
                for drv in st.drivers.iter_mut() {
                    drv.pending_ack = true;
                    drv.ack_cookie = fresh_cookie;
                }
                st.thermal_level = req.thermal_level;
                st.last_wake_reason = req.wake_reason;
                st.phase = PM_PHASE_SLEEP_PREP;
            }
            PM_PHASE_SYSTEM_SLEEP => {
                if st.pending_acks_count() > 0 {
                    return Err(Errno::Ebusy);
                }
                st.thermal_level = req.thermal_level;
                st.last_wake_reason = req.wake_reason;
                st.phase = PM_PHASE_SYSTEM_SLEEP;
            }
            PM_PHASE_DARK_WAKE => {
                st.thermal_level = req.thermal_level;
                st.last_wake_reason = req.wake_reason;
                if req.thermal_level >= THERMAL_LEVEL_SERIOUS {
                    st.phase = PM_PHASE_SYSTEM_SLEEP;
                    st.thermal_aborts = st.thermal_aborts.saturating_add(1);
                } else {
                    st.phase = PM_PHASE_DARK_WAKE;
                    st.darkwake_entries = st.darkwake_entries.saturating_add(1);
                    let slot = req.wake_reason as usize;
                    st.wake_reason_counts[slot] = st.wake_reason_counts[slot].saturating_add(1);
                }
            }
            PM_PHASE_FULL_WAKE => {
                for drv in st.drivers.iter_mut() {
                    drv.pending_ack = false;
                }
                st.thermal_level = req.thermal_level;
                st.last_wake_reason = req.wake_reason;
                let slot = req.wake_reason as usize;
                st.wake_reason_counts[slot] = st.wake_reason_counts[slot].saturating_add(1);
                st.phase = PM_PHASE_FULL_WAKE;
            }
            _ => return Err(Errno::Einval),
        }

        st.populate_transition_outputs(req);
        Ok(())
    }

    fn handle_query(&self, req: &mut DarkWakeTransitionWire) {
        let st = self.state.read();
        st.populate_transition_outputs(req);
    }

    fn handle_driver_register(
        &self,
        caller_pid: u32,
        req: &mut DriverSleepAckBarrierWire,
    ) -> BsdResult<()> {
        if caller_pid == 0 {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if st.drivers.len() >= DWAKE_MAX_DRIVERS {
            return Err(Errno::Enomem);
        }
        let timeout_ms = if req.timeout_ms == 0 {
            DWAKE_DEFAULT_ACK_TIMEOUT_MS
        } else {
            req.timeout_ms
        };
        let driver_id = st.alloc_driver_id()?;
        let ack_cookie = st.current_ack_cookie;
        st.drivers.push(RegisteredDriverState {
            driver_id,
            owner_pid: caller_pid,
            ack_cookie,
            timeout_ms,
            pending_ack: false,
        });

        req.driver_id = driver_id;
        req.ack_cookie = ack_cookie;
        req.timeout_ms = timeout_ms;
        req.out_remaining_acks = st.pending_acks_count();
        req.out_tardy_timeouts = st.tardy_timeouts;
        Ok(())
    }

    fn handle_driver_ack_prep(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut DriverSleepAckBarrierWire,
    ) -> BsdResult<()> {
        if req.driver_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .drivers
            .iter()
            .position(|d| d.driver_id == req.driver_id)
            .ok_or(Errno::Enoent)?;
        if st.drivers[idx].owner_pid != caller_pid && caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        st.drivers[idx].pending_ack = false;
        let cookie = st.drivers[idx].ack_cookie;

        req.ack_cookie = cookie;
        req.out_remaining_acks = st.pending_acks_count();
        req.out_tardy_timeouts = st.tardy_timeouts;
        Ok(())
    }

    fn handle_driver_expire_tardy(
        &self,
        caller_euid: u32,
        req: &mut DriverSleepAckBarrierWire,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let mut st = self.state.write();
        let mut expired = 0u32;
        for drv in st.drivers.iter_mut() {
            if drv.pending_ack && req.elapsed_ms >= drv.timeout_ms {
                drv.pending_ack = false;
                expired = expired.saturating_add(1);
            }
        }
        if expired > 0 {
            st.tardy_timeouts = st.tardy_timeouts.saturating_add(expired);
        }

        req.out_remaining_acks = st.pending_acks_count();
        req.out_tardy_timeouts = st.tardy_timeouts;
        Ok(())
    }

    /// Services VFS `/dev/darkwake` user-VA `ioctl` calls on behalf of `proc`.
    pub fn ioctl_dev_darkwake(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            DWAKE_IOC_TRANSITION => DARKWAKE_TRANSITION_WIRE_LEN,
            DWAKE_IOC_DRIVER_ACK => DRIVER_SLEEP_ACK_WIRE_LEN,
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

    /// Serves a human-readable `/dev/darkwake` character device status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/darkwake`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/darkwake` human-readable subsystem status including wake attribution & thermal level.
    pub fn format_status(&self) -> String {
        let (phase_label, wake_reason, thermal_level, pending_acks, summary) = {
            let st = self.state.read();
            let s = format!(
                "phase={} registered_drivers={} darkwake_entries={} thermal_aborts={} tardy_timeouts={}",
                st.phase,
                st.drivers.len(),
                st.darkwake_entries,
                st.thermal_aborts,
                st.tardy_timeouts,
            );
            (
                pm_phase_name(st.phase),
                wake_reason_name(st.last_wake_reason),
                thermal_level_name(st.thermal_level),
                st.pending_acks_count(),
                s,
            )
        };
        format!(
            "darkwake dev={} state={} wake_reason={} thermal={} pending_acks={} {}\n",
            DEV_DARKWAKE_PATH, phase_label, wake_reason, thermal_level, pending_acks, summary,
        )
    }

    /// Formats `sysctl kern.iokit_darkwake_summary` (`[1, 259]`) exact summary string:
    /// `phase={} registered_drivers={} darkwake_entries={} thermal_aborts={} tardy_timeouts={}`
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "phase={} registered_drivers={} darkwake_entries={} thermal_aborts={} tardy_timeouts={}",
            st.phase,
            st.drivers.len(),
            st.darkwake_entries,
            st.thermal_aborts,
            st.tardy_timeouts,
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase36Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase36Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Crash-safe process exit teardown: removes all registered sleep-ack barrier drivers owned
    /// by `pid` so crashed listeners never wedge `PM_PHASE_SYSTEM_SLEEP`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        self.state
            .write()
            .drivers
            .retain(|drv| drv.owner_pid != pid);
    }

    /// Resets power state back to `PM_PHASE_FULL_WAKE` (`1`), clears all drivers, and zeroes counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = IoKitDarkWakeState::new();
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Returns a complete lock-consistent snapshot of `IoKitDarkWakeSubsystem`.
    #[inline]
    pub fn state_snapshot(&self) -> DarkWakeStateSnapshot {
        self.state.read().to_snapshot()
    }

    /// Returns a read-only snapshot of a registered driver by `driver_id`, if present.
    pub fn driver_snapshot(&self, driver_id: u32) -> Option<RegisteredDriverSnapshot> {
        if driver_id == 0 {
            return None;
        }
        self.state
            .read()
            .drivers
            .iter()
            .find(|d| d.driver_id == driver_id)
            .map(RegisteredDriverState::to_snapshot)
    }

    /// Returns snapshots of all currently registered sleep-ack barrier drivers.
    pub fn snapshot_all_drivers(&self) -> Vec<RegisteredDriverSnapshot> {
        self.state
            .read()
            .drivers
            .iter()
            .map(RegisteredDriverState::to_snapshot)
            .collect()
    }

    /// Returns a lock-consistent snapshot of the `WakeReason` attribution ledger.
    pub fn wake_ledger_snapshot(&self) -> WakeReasonLedgerSnapshot {
        let st = self.state.read();
        WakeReasonLedgerSnapshot {
            last_wake_reason: st.last_wake_reason,
            counts_by_reason: st.wake_reason_counts,
            darkwake_entries: st.darkwake_entries,
            thermal_aborts: st.thermal_aborts,
        }
    }

    /// Returns attributed wake entry count for `wake_reason` (`0..=4`), or `0` if out of range.
    #[inline]
    pub fn wake_reason_count(&self, wake_reason: u32) -> u64 {
        let idx = wake_reason as usize;
        if idx >= WAKE_REASON_SLOT_COUNT {
            return 0;
        }
        self.state.read().wake_reason_counts[idx]
    }

    #[inline]
    pub fn current_phase(&self) -> u32 {
        self.state.read().phase
    }

    #[inline]
    pub fn current_sleep_wake_uuid(&self) -> [u8; 16] {
        self.state.read().sleep_wake_uuid
    }

    #[inline]
    pub fn current_thermal_level(&self) -> u32 {
        self.state.read().thermal_level
    }

    #[inline]
    pub fn last_wake_reason(&self) -> u32 {
        self.state.read().last_wake_reason
    }

    #[inline]
    pub fn registered_drivers_count(&self) -> usize {
        self.state.read().drivers.len()
    }

    #[inline]
    pub fn pending_acks_count(&self) -> u32 {
        self.state.read().pending_acks_count()
    }

    #[inline]
    pub fn darkwake_entries_count(&self) -> u32 {
        self.state.read().darkwake_entries
    }

    #[inline]
    pub fn thermal_aborts_count(&self) -> u32 {
        self.state.read().thermal_aborts
    }

    #[inline]
    pub fn tardy_timeouts_count(&self) -> u32 {
        self.state.read().tardy_timeouts
    }

    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
    }
}
