#![forbid(unsafe_code)]

//! `/dev/pvpanic0` character-device I/O, `ioctl`, Darwin `#185 sys_panic_with_data`,
//! and lock-free `SeqLock` telemetry formatters for `PvPanicSubsystem`.

use super::*;
use core::sync::atomic::Ordering;

use crate::errno::BsdResult;
use crate::proc::BsdProcess;

impl PvPanicSubsystem {
    /// Reads 32-byte `[u64; 4]` telemetry bytes when `/dev/pvpanic0` is read via `SYS_READ`.
    pub fn read_bytes(&self, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let snap = self.telemetry_seqlock.read();
        let hw_pci = snap.hw_pci || has_hw_pvpanic_pci();
        let wire = encode_telemetry_words(&snap.telemetry_words(hw_pci));
        let take = dst.len().min(wire.len());
        dst[..take].copy_from_slice(&wire[..take]);
        Ok(take)
    }

    /// Accepts 64-byte `PanicCrumbWire` character writes to `/dev/pvpanic0` without halting the VM.
    pub fn write_bytes(&self, src: &[u8]) -> BsdResult<usize> {
        if src.is_empty() {
            return Ok(0);
        }
        let wire = PanicCrumbWire::decode(src).ok_or(Errno::Einval)?;
        let _ = self.stage_crumb(0, wire.uuid, wire.flags, wire.message_slice());
        Ok(PanicCrumbWire::SIZE)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (PVPANIC_TELEMETRY_WIRE_LEN, true)
    }

    /// Handles Darwin `/dev/pvpanic0` `ioctl` commands:
    /// - `PVPANIC_IOC_GET_CAPS` (`0x4004_5001`)
    /// - `PVPANIC_IOC_ARM_CRASH_LOADED` (`0x2000_5002`)
    /// - `PVPANIC_IOC_STAGE_PANIC_CRUMB` (`0x8040_5003`)
    /// - `PVPANIC_IOC_GET_TELEMETRY` (`0x4020_5004`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> Result<u64, Errno> {
        match cmd {
            PVPANIC_IOC_GET_CAPS => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let hw_caps = (*GLOBAL_PVPANIC_HW_HOOK.lock())
                    .and_then(|hook| hook(PVPANIC_HW_CMD_GET_CAPS, 0))
                    .map(|c| c as u8);
                let caps_u32 = hw_caps.unwrap_or_else(|| self.telemetry_seqlock.read().host_caps) as u32;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &caps_u32.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            PVPANIC_IOC_ARM_CRASH_LOADED => {
                let _ = self.arm_crash_loaded();
                Ok(0)
            }
            PVPANIC_IOC_STAGE_PANIC_CRUMB => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, PVPANIC_CRUMB_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let crumb = PanicCrumbWire::decode(&raw).ok_or(Errno::Einval)?;
                let _ = self.stage_crumb(proc.pid, crumb.uuid, crumb.flags, crumb.message_slice());
                Ok(0)
            }
            PVPANIC_IOC_GET_TELEMETRY => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let snap = self.telemetry_seqlock.read();
                let hw_pci = snap.hw_pci || has_hw_pvpanic_pci();
                let wire = encode_telemetry_words(&snap.telemetry_words(hw_pci));
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Adapter matching `(cmd, arg_uptr, proc) -> BsdResult<i64>` character device dispatch helpers.
    #[inline]
    pub fn ioctl_dev_pvpanic0(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va).map(|v| v as i64)
    }

    /// Handles Darwin BSD syscall `#185 sys_panic_with_data(uuid, data, data_len, flags, msg)`:
    /// enforces root `euid == 0` (`Eperm` otherwise), reads 16-byte `uuid` and bounded diagnostic
    /// `msg` string, stages a diagnostic crumb into the 16-slot ring WITHOUT halting the VM, and returns `0`.
    pub fn handle_sys_panic_with_data(
        &self,
        proc: &BsdProcess,
        frame: &TrapFrame,
    ) -> Result<u64, Errno> {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }

        let uuid_va = frame.arg0_rdi;
        if uuid_va == 0 {
            return Err(Errno::Efault);
        }

        let arg1 = frame.arg1_rsi;
        let arg2 = frame.arg2_rdx;
        let arg3 = frame.arg3_r10;
        let arg4 = frame.arg4_r8;

        let (uuid, flags, msg_bytes) = {
            let mut vm = proc.task.vm.lock();
            let uuid_vec = vm
                .read_user_bytes(uuid_va, PVPANIC_CRUMB_UUID_LEN)
                .map_err(Errno::from_kern_return)?;
            let mut uuid_arr = [0u8; PVPANIC_CRUMB_UUID_LEN];
            uuid_arr.copy_from_slice(&uuid_vec[..PVPANIC_CRUMB_UUID_LEN]);

            if arg4 != 0 {
                if arg2 > (PANIC_WITH_DATA_MAX_DATA_LEN as u64) {
                    return Err(Errno::Einval);
                }
                if arg2 > 0 {
                    if arg1 == 0 {
                        return Err(Errno::Efault);
                    }
                    let _ = vm
                        .read_user_bytes(arg1, arg2 as usize)
                        .map_err(Errno::from_kern_return)?;
                }
                let msg = copyin_bounded_msg(&mut vm, arg4)?;
                (uuid_arr, arg3 as u32, msg)
            } else if arg1 == 0 {
                if arg2 > 0 {
                    return Err(Errno::Efault);
                }
                (uuid_arr, arg3 as u32, Vec::new())
            } else if arg2 == 0 {
                let msg = copyin_bounded_msg(&mut vm, arg1)?;
                (uuid_arr, arg3 as u32, msg)
            } else if arg2 <= (PANIC_WITH_DATA_MAX_DATA_LEN as u64) {
                let data_or_msg = vm
                    .read_user_bytes(arg1, arg2 as usize)
                    .map_err(Errno::from_kern_return)?;
                (uuid_arr, arg3 as u32, data_or_msg)
            } else if (arg2 & (PVPANIC_DIAG_NONFATAL_FLAG as u64)) != 0 && arg3 == 0 {
                let msg = copyin_bounded_msg(&mut vm, arg1)?;
                (uuid_arr, arg2 as u32, msg)
            } else {
                return Err(Errno::Einval);
            }
        };

        let hw_hook_present = has_hw_pvpanic_pci();
        let mut m = self.meta.lock();
        let _ = m.record_crumb_locked(proc.pid, uuid, flags, &msg_bytes);
        m.snap.panic_data_calls = m.snap.panic_data_calls.saturating_add(1);
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
        Ok(0)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PvPanicBsdTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 185]` (`kern.pvpanic_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=21 host_caps=0x<hex> crash_loaded=<n> staged_crumbs=<n> panic_data_calls=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pvpanic_pci();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
