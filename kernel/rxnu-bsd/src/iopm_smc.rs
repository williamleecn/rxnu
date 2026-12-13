#![forbid(unsafe_code)]

//! Stage M143 (`v27.3.0`, Phase XXIX) — Darwin IOKit `IOPMrootDomain` Power Assertions,
//! 4-Tier Thermal Pressure Engine, and `AppleSMC` (`/dev/smc0`) FourCC Hardware Sensor & Fan
//! Control Bus:
//! - Built-in `AppleSMC` FourCC keys (`TC0P` `sp78` `42.5C`, `F0Ac` `fpe2` `2150 RPM`, `BATP` `1`,
//!   `#KEY`, `OSK0`/`OSK1`) + root-gated fan RPM control (`800..=6500` RPM) & custom keys
//! - `IOPMrootDomain` per-process power assertions (`PreventUserIdleSystemSleep`,
//!   `PreventUserIdleDisplaySleep`, `PreventDiskIdle`) with automatic crash-safe `on_process_exit`
//!   reclamation
//! - 4-Tier `OSThermalNotificationLevel` pressure engine (`NOMINAL`..`CRITICAL`) and
//!   `sysctl [1, 224]` (`kern.iopm_smc_summary`).

pub use crate::iopm_smc_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/smc0` `IOPMrootDomain` + `AppleSMC` subsystem instance.
pub static GLOBAL_IOPM_SMC: IopmSmcSubsystem = IopmSmcSubsystem::new();

/// Read-only inspection snapshot for an active `IOPMrootDomain` power assertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IopmAssertionSnapshot {
    pub assertion_id: u32,
    pub owner_pid: u32,
    pub assertion_mask: u32,
}

#[derive(Clone, Debug)]
struct CustomSmcKeyEntry {
    data_type_fourcc: u32,
    data: Vec<u8>,
}

struct IopmSmcState {
    assertions: BTreeMap<u32, IopmAssertionSnapshot>,
    next_assertion_id: u32,
    tc0p_sp78: u16,
    fan0_rpm: u16,
    batp_ac: u8,
    thermal_level: u32,
    custom_keys: BTreeMap<u32, CustomSmcKeyEntry>,
}

impl IopmSmcState {
    const fn new() -> Self {
        Self {
            assertions: BTreeMap::new(),
            next_assertion_id: 1,
            tc0p_sp78: SMC_TC0P_DEFAULT_SP78,
            fan0_rpm: SMC_F0AC_DEFAULT_RPM,
            batp_ac: SMC_BATP_DEFAULT_AC,
            thermal_level: THERMAL_LEVEL_NOMINAL,
            custom_keys: BTreeMap::new(),
        }
    }

    fn is_builtin_key(key_fourcc: u32) -> bool {
        matches!(
            key_fourcc,
            SMC_KEY_TC0P
                | SMC_KEY_F0AC
                | SMC_KEY_BATP
                | SMC_KEY_NUM_KEYS
                | SMC_KEY_OSK0
                | SMC_KEY_OSK1
        )
    }

    fn total_key_count(&self) -> u32 {
        let extra = self
            .custom_keys
            .keys()
            .filter(|&&k| !Self::is_builtin_key(k))
            .count() as u32;
        SMC_BUILTIN_KEY_COUNT.saturating_add(extra)
    }
}

/// Kernel-wide Stage M143 (`v27.3.0`) Darwin IOKit `IOPMrootDomain` Power Assertion Manager,
/// 4-Tier Thermal Pressure Engine, and `AppleSMC` (`/dev/smc0`) FourCC Sensor & Fan Control Bus.
pub struct IopmSmcSubsystem {
    state: IrqRwLock<IopmSmcState>,
    smc_reads: AtomicU64,
    smc_writes: AtomicU64,
    assertions_created: AtomicU64,
    assertions_released: AtomicU64,
    thermal_transitions: AtomicU64,
}

impl Default for IopmSmcSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IopmSmcSubsystem {
    /// Const-constructible `IopmSmcSubsystem` initialized to nominal thermal pressure (`0`),
    /// `TC0P = 42.5C` (`0x2A80`), `F0Ac = 2150 RPM`, `BATP = 1`, and zero active assertions.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(IopmSmcState::new()),
            smc_reads: AtomicU64::new(0),
            smc_writes: AtomicU64::new(0),
            assertions_created: AtomicU64::new(0),
            assertions_released: AtomicU64::new(0),
            thermal_transitions: AtomicU64::new(0),
        }
    }

    /// Reads an `AppleSMC` FourCC key from the built-in hardware sensor/key table (`TC0P`, `F0Ac`,
    /// `BATP`, `#KEY`, `OSK0`, `OSK1`) or registered custom keys (`Enoent` if unknown),
    /// increments `smc_reads`, and returns `(data_type_fourcc, bytes)`.
    pub fn read_smc_key_raw(&self, key_fourcc: u32) -> BsdResult<(u32, Vec<u8>)> {
        let result = {
            let st = self.state.read();
            if let Some(custom) = st.custom_keys.get(&key_fourcc) {
                (custom.data_type_fourcc, custom.data.clone())
            } else {
                match key_fourcc {
                    SMC_KEY_TC0P => (SMC_TYPE_SP78, encode_smc_sp78(st.tc0p_sp78).to_vec()),
                    SMC_KEY_F0AC => (SMC_TYPE_FPE2, encode_smc_fpe2_rpm(st.fan0_rpm).to_vec()),
                    SMC_KEY_BATP => (SMC_TYPE_FLAG, vec![st.batp_ac]),
                    SMC_KEY_NUM_KEYS => {
                        (SMC_TYPE_UI32, st.total_key_count().to_be_bytes().to_vec())
                    }
                    SMC_KEY_OSK0 => (SMC_TYPE_CH8, SMC_OSK0_DEFAULT_BYTES.to_vec()),
                    SMC_KEY_OSK1 => (SMC_TYPE_CH8, SMC_OSK1_DEFAULT_BYTES.to_vec()),
                    _ => return Err(Errno::Enoent),
                }
            }
        };
        self.smc_reads.fetch_add(1, Ordering::Relaxed);
        Ok(result)
    }

    /// Updates Fan 0 target/actual RPM (`F0Ac`), enforcing root privilege (`caller_euid == 0` ->
    /// `Eperm`) and hardware safety bounds (`800..=6500` RPM -> `Einval`), and increments
    /// `smc_writes`.
    pub fn write_smc_fan_target_raw(&self, caller_euid: u32, rpm: u16) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if !(SMC_FAN_MIN_RPM..=SMC_FAN_MAX_RPM).contains(&rpm) {
            return Err(Errno::Einval);
        }
        self.state.write().fan0_rpm = rpm;
        self.smc_writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Registers or updates a custom `AppleSMC` FourCC key (`Eperm` if `caller_euid != 0`,
    /// `Einval` if `key_fourcc == 0`, `data_type_fourcc == 0`, `data.is_empty()`, or
    /// `data.len() > SMC_MAX_WIRE_DATA_LEN`) and increments `smc_writes`.
    pub fn register_custom_smc_key_raw(
        &self,
        caller_euid: u32,
        key_fourcc: u32,
        data_type_fourcc: u32,
        data: Vec<u8>,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if key_fourcc == 0
            || data_type_fourcc == 0
            || data.is_empty()
            || data.len() > SMC_MAX_WIRE_DATA_LEN
        {
            return Err(Errno::Einval);
        }
        self.state.write().custom_keys.insert(
            key_fourcc,
            CustomSmcKeyEntry {
                data_type_fourcc,
                data,
            },
        );
        self.smc_writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Creates an `IOPMrootDomain` power assertion for `pid` (`Einval` if
    /// `assertion_mask == 0 || (assertion_mask & !0x7) != 0`), allocates a monotonic
    /// `assertion_id >= 1`, increments `assertions_created`, and returns `Ok(assertion_id)`.
    pub fn create_power_assertion_raw(&self, pid: u32, assertion_mask: u32) -> BsdResult<u32> {
        if assertion_mask == 0 || (assertion_mask & !IOPM_ASSERT_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let assertion_id = {
            let mut st = self.state.write();
            if st.next_assertion_id == 0 {
                return Err(Errno::Enomem);
            }
            let id = st.next_assertion_id;
            st.next_assertion_id = st.next_assertion_id.checked_add(1).unwrap_or(0);
            st.assertions.insert(
                id,
                IopmAssertionSnapshot {
                    assertion_id: id,
                    owner_pid: pid,
                    assertion_mask,
                },
            );
            id
        };
        self.assertions_created.fetch_add(1, Ordering::Relaxed);
        Ok(assertion_id)
    }

    /// Releases an active `IOPMrootDomain` power assertion (`Enoent` if `assertion_id` does not
    /// exist or is owned by a different `pid`) and increments `assertions_released`.
    pub fn release_power_assertion_raw(&self, pid: u32, assertion_id: u32) -> BsdResult<()> {
        {
            let mut st = self.state.write();
            let Some(existing) = st.assertions.get(&assertion_id) else {
                return Err(Errno::Enoent);
            };
            if existing.owner_pid != pid {
                return Err(Errno::Enoent);
            }
            st.assertions.remove(&assertion_id);
        }
        self.assertions_released.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Returns `true` whenever at least one active assertion holds
    /// `IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP` (`1 << 0`).
    pub fn is_system_idle_sleep_prevented(&self) -> bool {
        self.state
            .read()
            .assertions
            .values()
            .any(|entry| (entry.assertion_mask & IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP) != 0)
    }

    /// Returns the bitwise OR of all currently active `IOPMrootDomain` assertion masks.
    pub fn aggregate_assertion_mask(&self) -> u32 {
        self.state
            .read()
            .assertions
            .values()
            .fold(0u32, |acc, entry| acc | entry.assertion_mask)
    }

    /// Updates the system-wide 4-tier thermal pressure level (`Eperm` if `caller_euid != 0`,
    /// `Einval` if `level > THERMAL_LEVEL_CRITICAL`) and increments `thermal_transitions`.
    pub fn set_thermal_pressure_level_raw(&self, caller_euid: u32, level: u32) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if level > THERMAL_LEVEL_CRITICAL {
            return Err(Errno::Einval);
        }
        self.state.write().thermal_level = level;
        self.thermal_transitions.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Returns the current 4-tier Darwin thermal pressure level (`0..=3`).
    #[inline]
    pub fn thermal_pressure_level(&self) -> u32 {
        self.state.read().thermal_level
    }

    /// Returns the current Fan 0 speed in RPM (`F0Ac`).
    #[inline]
    pub fn fan0_actual_rpm(&self) -> u16 {
        self.state.read().fan0_rpm
    }

    /// Serves a newline-terminated human-readable `/dev/smc0` summary snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/smc0`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services `AppleSMC` & `IOPMrootDomain` `/dev/smc0` character device `ioctl` commands:
    /// - `SMC_IOC_READ_KEY` (`0xC028_4D01`)
    /// - `SMC_IOC_IOPM_ASSERT` (`0xC010_4D02`)
    /// - `SMC_IOC_THERMAL_LEVEL` (`0xC008_4D03`)
    pub fn ioctl_dev_smc0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            SMC_IOC_READ_KEY => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, SMC_KEY_READ_WIRE_LEN)?;
                let mut req = SmcKeyReadWire::decode(&raw).ok_or(Errno::Einval)?;
                let (dtype, bytes) = self.read_smc_key_raw(req.key_fourcc)?;
                let copy_len = bytes.len().min(SMC_MAX_WIRE_DATA_LEN);
                req.data_type_fourcc = dtype;
                req.data_len = copy_len as u32;
                req.status = SMC_STATUS_OK;
                req.data = [0u8; SMC_MAX_WIRE_DATA_LEN];
                req.data[..copy_len].copy_from_slice(&bytes[..copy_len]);
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            SMC_IOC_IOPM_ASSERT => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, IOPM_ASSERTION_WIRE_LEN)?;
                let mut req = IopmAssertionWire::decode(&raw).ok_or(Errno::Einval)?;
                match req.op {
                    IOPM_ASSERT_OP_CREATE => {
                        req.assertion_id =
                            self.create_power_assertion_raw(proc.pid, req.assertion_mask)?;
                    }
                    IOPM_ASSERT_OP_RELEASE => {
                        self.release_power_assertion_raw(proc.pid, req.assertion_id)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                req.out_sleep_blocked = u32::from(self.is_system_idle_sleep_prevented());
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            SMC_IOC_THERMAL_LEVEL => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, IOPM_THERMAL_WIRE_LEN)?;
                let mut req = IopmThermalWire::decode(&raw).ok_or(Errno::Einval)?;
                match req.set_or_get {
                    IOPM_THERMAL_OP_GET => {
                        req.level = self.thermal_pressure_level();
                    }
                    IOPM_THERMAL_OP_SET => {
                        let caller_euid = proc.euid.load(Ordering::Relaxed);
                        self.set_thermal_pressure_level_raw(caller_euid, req.level)?;
                        req.level = self.thermal_pressure_level();
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Automatic process exit cleanup: reaps all leaked `IOPMrootDomain` sleep assertions held
    /// by exiting `pid` so an unexpected process crash cannot permanently block system idle sleep.
    pub fn on_process_exit(&self, pid: u32) {
        let reaped = {
            let mut st = self.state.write();
            let owned_ids: Vec<u32> = st
                .assertions
                .iter()
                .filter_map(|(&id, entry)| (entry.owner_pid == pid).then_some(id))
                .collect();
            if owned_ids.is_empty() {
                return;
            }
            let mut count = 0u64;
            for id in owned_ids {
                if st.assertions.remove(&id).is_some() {
                    count = count.saturating_add(1);
                }
            }
            count
        };
        if reaped > 0 {
            self.assertions_released.fetch_add(reaped, Ordering::Relaxed);
        }
    }

    /// Returns an immutable snapshot of `assertion_id` if currently active.
    pub fn inspect_assertion(&self, assertion_id: u32) -> Option<IopmAssertionSnapshot> {
        self.state.read().assertions.get(&assertion_id).copied()
    }

    #[inline]
    pub fn active_assertions_count(&self) -> usize {
        self.state.read().assertions.len()
    }

    #[inline]
    pub fn smc_reads_count(&self) -> u64 {
        self.smc_reads.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn smc_writes_count(&self) -> u64 {
        self.smc_writes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn assertions_created_count(&self) -> u64 {
        self.assertions_created.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn assertions_released_count(&self) -> u64 {
        self.assertions_released.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn thermal_transitions_count(&self) -> u64 {
        self.thermal_transitions.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.iopm_smc_summary` (`[1, 224]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_asserts={} sleep_blocked={} thermal_level={} smc_reads={} smc_writes={} asserts_created={} thermal_changes={}",
            self.active_assertions_count(),
            u8::from(self.is_system_idle_sleep_prevented()),
            self.thermal_pressure_level(),
            self.smc_reads_count(),
            self.smc_writes_count(),
            self.assertions_created_count(),
            self.thermal_transitions_count(),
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
