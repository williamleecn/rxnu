#![forbid(unsafe_code)]

//! `/dev/smc0` character-device `read_at` / `ioctl_dev_smc0` handlers, process-exit
//! power-assertion reclamation, and `sysctl [1, 224]` telemetry formatters.

use super::*;
use alloc::format;
use alloc::string::String;

use crate::proc::BsdProcess;

impl IopmSmcSubsystem {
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
        if self.state.active_pid_items() == 0 {
            return;
        }
        if !self
            .state
            .read()
            .assertions
            .values()
            .any(|entry| entry.owner_pid == pid)
        {
            return;
        }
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
