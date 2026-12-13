#![forbid(unsafe_code)]

//! Stage M104 (`v19.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/pvpanic0` QEMU `pvpanic-pci`
//! (`1b36:0011`, Intel VT-d Domain `21`, `IOVA = 0x3E00_0000`) Crash/Panic Telemetry Subsystem,
//! 16-Slot `PanicCrumbRecord` Circular Diagnostic Ring, Non-Fatal `PVPANIC_CRASH_LOADED (0x02)`
//! Handshake Bridge, Root-Gated (`euid == 0`) Darwin `#185 sys_panic_with_data`, and Lock-Free
//! `SeqLock` Summary (`sysctl [1, 185]`).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};
use rxnu_mach::vm::TaskVmSpace;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
pub use crate::pvpanic_consts::*;

/// Syscall trap register frame alias matching `XnuSyscallRouter` BSD syscall handlers.
pub type TrapFrame = rxnu_hal::arch::SyscallFrame;

/// Optional hardware bridge callback to `drv-pvpanic-pci` (`PvPanicPciController`):
/// `cmd: 1 = arm_crash_loaded() -> Some(written_mask), 2 = read_host_caps() -> Some(host_caps)`.
pub type PvPanicHwHookFn = fn(u32, u32) -> Option<u32>;

static GLOBAL_PVPANIC_HW_HOOK: IrqSpinLock<Option<PvPanicHwHookFn>> = IrqSpinLock::new(None);

/// Global static `/dev/pvpanic0` & `#185 sys_panic_with_data` subsystem instance.
pub static GLOBAL_PVPANIC: PvPanicSubsystem = PvPanicSubsystem::new();

/// Registers the live PCIe `1b36:0011` `PvPanicPciController` hardware execution bridge hook.
pub fn register_pvpanic_hw_hook(hook: Option<PvPanicHwHookFn>) {
    *GLOBAL_PVPANIC_HW_HOOK.lock() = hook;
}

/// Returns `true` when a live PCIe `PvPanicPciController` bridge hook is registered.
#[inline]
pub fn has_hw_pvpanic_pci() -> bool {
    GLOBAL_PVPANIC_HW_HOOK.lock().is_some()
}

/// Diagnostic panic crumb retained in the 16-entry circular kernel ring (`PANIC_CRUMB_RING_CAPACITY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PanicCrumbRecord {
    pub seq: u64,
    pub pid: u32,
    pub uuid: [u8; PVPANIC_CRUMB_UUID_LEN],
    pub flags: u32,
    pub msg_len: usize,
    pub msg: [u8; PVPANIC_CRUMB_MSG_MAX_LEN],
}

impl PanicCrumbRecord {
    pub const EMPTY: Self = Self {
        seq: 0,
        pid: 0,
        uuid: [0u8; PVPANIC_CRUMB_UUID_LEN],
        flags: 0,
        msg_len: 0,
        msg: [0u8; PVPANIC_CRUMB_MSG_MAX_LEN],
    };

    #[inline]
    pub fn message_bytes(&self) -> &[u8] {
        &self.msg[..self.msg_len.min(PVPANIC_CRUMB_MSG_MAX_LEN)]
    }

    #[inline]
    pub fn message_lossy(&self) -> String {
        String::from_utf8_lossy(self.message_bytes()).into_owned()
    }
}

struct PanicCrumbRing {
    entries: [PanicCrumbRecord; PANIC_CRUMB_RING_CAPACITY],
    next_idx: usize,
    count: usize,
}

impl PanicCrumbRing {
    const fn new() -> Self {
        Self {
            entries: [PanicCrumbRecord::EMPTY; PANIC_CRUMB_RING_CAPACITY],
            next_idx: 0,
            count: 0,
        }
    }

    #[inline]
    fn push(&mut self, rec: PanicCrumbRecord) -> usize {
        self.entries[self.next_idx] = rec;
        self.next_idx = (self.next_idx + 1) % PANIC_CRUMB_RING_CAPACITY;
        if self.count < PANIC_CRUMB_RING_CAPACITY {
            self.count += 1;
        }
        self.count
    }

    #[inline]
    fn len(&self) -> usize {
        self.count
    }

    #[inline]
    fn latest(&self) -> Option<PanicCrumbRecord> {
        if self.count == 0 {
            return None;
        }
        let idx = if self.next_idx == 0 {
            PANIC_CRUMB_RING_CAPACITY - 1
        } else {
            self.next_idx - 1
        };
        Some(self.entries[idx])
    }

    fn snapshot(&self) -> Vec<PanicCrumbRecord> {
        let mut out = Vec::with_capacity(self.count);
        let start = if self.count < PANIC_CRUMB_RING_CAPACITY {
            0
        } else {
            self.next_idx
        };
        let mut i = 0;
        while i < self.count {
            out.push(self.entries[(start + i) % PANIC_CRUMB_RING_CAPACITY]);
            i += 1;
        }
        out
    }
}

struct PvPanicMeta {
    hw_attached: bool,
    snap: PvPanicBsdTelemetrySnapshot,
    ring: PanicCrumbRing,
}

impl PvPanicMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            snap: PvPanicBsdTelemetrySnapshot::initial(),
            ring: PanicCrumbRing::new(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PvPanicBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }

    fn record_crumb_locked(
        &mut self,
        pid: u32,
        uuid: [u8; PVPANIC_CRUMB_UUID_LEN],
        flags: u32,
        msg: &[u8],
    ) -> usize {
        let raw_take = msg.len().min(PVPANIC_CRUMB_MSG_MAX_LEN);
        let eff_len = msg[..raw_take]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_take);
        let mut msg_buf = [0u8; PVPANIC_CRUMB_MSG_MAX_LEN];
        msg_buf[..eff_len].copy_from_slice(&msg[..eff_len]);
        self.snap.staged_crumbs = self.snap.staged_crumbs.saturating_add(1);
        let rec = PanicCrumbRecord {
            seq: self.snap.staged_crumbs,
            pid,
            uuid,
            flags,
            msg_len: eff_len,
            msg: msg_buf,
        };
        self.ring.push(rec)
    }
}

/// Copies a bounded NUL-terminated diagnostic string (up to `PANIC_WITH_DATA_MAX_MSG_LEN` bytes)
/// from user virtual memory without crossing unmapped pages past a NUL byte.
fn copyin_bounded_msg(vm: &mut TaskVmSpace, msg_va: u64) -> Result<Vec<u8>, Errno> {
    if msg_va == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cur_va = msg_va;
    let mut first_chunk = true;
    while out.len() < PANIC_WITH_DATA_MAX_MSG_LEN {
        let page_off = (cur_va & ((PAGE_SIZE as u64) - 1)) as usize;
        let rem_in_page = PAGE_SIZE - page_off;
        let take = (PANIC_WITH_DATA_MAX_MSG_LEN - out.len()).min(rem_in_page);
        let chunk = match vm.read_user_bytes(cur_va, take) {
            Ok(c) => c,
            Err(kr) => {
                if first_chunk {
                    return Err(Errno::from_kern_return(kr));
                }
                return Ok(out);
            }
        };
        first_chunk = false;
        if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..nul_pos]);
            return Ok(out);
        }
        out.extend_from_slice(&chunk);
        let Some(next_va) = cur_va.checked_add(take as u64) else {
            return Ok(out);
        };
        cur_va = next_va;
    }
    Ok(out)
}

/// Kernel-wide `/dev/pvpanic0` character device & Darwin `#185 sys_panic_with_data` diagnostic
/// crumb capture subsystem backed by `IrqSpinLock` writer serialization and lock-free `SeqLock`.
pub struct PvPanicSubsystem {
    telemetry_seqlock: SeqLock<PvPanicBsdTelemetrySnapshot>,
    meta: IrqSpinLock<PvPanicMeta>,
}

impl Default for PvPanicSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PvPanicSubsystem {
    /// Const-constructible `/dev/pvpanic0` subsystem initialized to VT-d Domain `21`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PvPanicBsdTelemetrySnapshot::initial()),
            meta: IrqSpinLock::new(PvPanicMeta::new()),
        }
    }

    /// Synchronizes PCIe `1b36:0011` (`PvPanicPciController`) presence, BAR0 `host_caps`, and VT-d domain (`21`).
    pub fn attach_pci_presence(&self, online: bool, host_caps: u8, vtd_domain: u16) {
        let hw_hook_present = has_hw_pvpanic_pci();
        let mut m = self.meta.lock();
        m.hw_attached = online;
        m.snap.host_caps = host_caps;
        m.snap.vtd_domain = if vtd_domain == 0 {
            PVPANIC_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Emits a non-fatal `PVPANIC_EVENT_CRASH_LOADED (0x02)` handshake (strictly masking out
    /// `PVPANIC_EVENT_PANICKED (0x01)` so QEMU never pauses) and returns the written event mask (`0x02` or `0x00`).
    pub fn arm_crash_loaded(&self) -> u8 {
        let hw_hook = *GLOBAL_PVPANIC_HW_HOOK.lock();
        let hw_written = hw_hook
            .and_then(|hook| hook(PVPANIC_HW_CMD_ARM_CRASH_LOADED, 0))
            .map(|w| mask_nonfatal_pvpanic_bits(w as u8));

        let mut m = self.meta.lock();
        let effective_mask = if let Some(w) = hw_written {
            w
        } else if m.hw_attached {
            mask_nonfatal_pvpanic_bits(m.snap.host_caps & PVPANIC_EVENT_CRASH_LOADED)
        } else {
            mask_nonfatal_pvpanic_bits(PVPANIC_EVENT_CRASH_LOADED)
        };

        if (effective_mask & PVPANIC_EVENT_CRASH_LOADED) != 0 {
            m.snap.crash_loaded = m.snap.crash_loaded.saturating_add(1);
            let snap = m.sync_snapshot(hw_hook.is_some());
            self.telemetry_seqlock.write(snap);
        }
        effective_mask
    }

    /// Stages a diagnostic `PanicCrumbRecord` into the 16-entry circular ring without halting the VM,
    /// returning the current number of crumbs retained in the ring (`1..=16`).
    pub fn stage_crumb(
        &self,
        pid: u32,
        uuid: [u8; PVPANIC_CRUMB_UUID_LEN],
        flags: u32,
        msg: &[u8],
    ) -> usize {
        let hw_hook_present = has_hw_pvpanic_pci();
        let mut m = self.meta.lock();
        let ring_count = m.record_crumb_locked(pid, uuid, flags, msg);
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
        ring_count
    }

    /// Returns the most recently staged `PanicCrumbRecord`, or `None` when the ring is empty.
    #[inline]
    pub fn latest_crumb(&self) -> Option<PanicCrumbRecord> {
        self.meta.lock().ring.latest()
    }

    /// Returns a chronological snapshot of all retained crumbs (`<= 16`) in the circular ring.
    pub fn crumbs_snapshot(&self) -> Vec<PanicCrumbRecord> {
        self.meta.lock().ring.snapshot()
    }

    /// Returns the current number of crumbs stored in the circular ring (`0..=16`).
    #[inline]
    pub fn ring_len(&self) -> usize {
        self.meta.lock().ring.len()
    }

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
