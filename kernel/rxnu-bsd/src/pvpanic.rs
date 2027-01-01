#![forbid(unsafe_code)]

//! Stage M104 (`v19.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/pvpanic0` QEMU `pvpanic-pci`
//! (`1b36:0011`, Intel VT-d Domain `21`, `IOVA = 0x3E00_0000`) Crash/Panic Telemetry Subsystem,
//! 16-Slot `PanicCrumbRecord` Circular Diagnostic Ring, Non-Fatal `PVPANIC_CRASH_LOADED (0x02)`
//! Handshake Bridge, Root-Gated (`euid == 0`) Darwin `#185 sys_panic_with_data`, and Lock-Free
//! `SeqLock` Summary (`sysctl [1, 185]`).

#[path = "pvpanic_p63.rs"]
mod pvpanic_p63;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard, SeqLock};
use rxnu_mach::vm::TaskVmSpace;

use crate::errno::Errno;
pub use crate::pvpanic_consts::*;

/// Syscall trap register frame alias matching `XnuSyscallRouter` BSD syscall handlers.
pub type TrapFrame = rxnu_hal::arch::SyscallFrame;

/// Optional hardware bridge callback to `drv-pvpanic-pci` (`PvPanicPciController`):
/// `cmd: 1 = arm_crash_loaded() -> Some(written_mask), 2 = read_host_caps() -> Some(host_caps)`.
pub type PvPanicHwHookFn = fn(u32, u32) -> Option<u32>;

static GLOBAL_PVPANIC_HW_HOOK: IrqRwLock<Option<PvPanicHwHookFn>> = IrqRwLock::new(None);
static HAS_PVPANIC_HW_HOOK: AtomicBool = AtomicBool::new(false);

/// Global static `/dev/pvpanic0` & `#185 sys_panic_with_data` subsystem instance.
pub static GLOBAL_PVPANIC: PvPanicSubsystem = PvPanicSubsystem::new();

/// Registers the live PCIe `1b36:0011` `PvPanicPciController` hardware execution bridge hook.
pub fn register_pvpanic_hw_hook(hook: Option<PvPanicHwHookFn>) {
    *GLOBAL_PVPANIC_HW_HOOK.write() = hook;
    HAS_PVPANIC_HW_HOOK.store(hook.is_some(), Ordering::Release);
}

/// Returns `true` when a live PCIe `PvPanicPciController` bridge hook is registered.
#[inline]
pub fn has_hw_pvpanic_pci() -> bool {
    HAS_PVPANIC_HW_HOOK.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn load_pvpanic_hw_hook() -> Option<PvPanicHwHookFn> {
    if !HAS_PVPANIC_HW_HOOK.load(Ordering::Acquire) {
        return None;
    }
    *GLOBAL_PVPANIC_HW_HOOK.read()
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
/// crumb capture subsystem backed by `IrqRwLock` reader/writer serialization and lock-free `SeqLock`.
pub struct PvPanicSubsystem {
    telemetry_seqlock: SeqLock<PvPanicBsdTelemetrySnapshot>,
    ring_len: AtomicUsize,
    events_mask: AtomicU32,
    meta: IrqRwLock<PvPanicMeta>,
}

struct PvPanicWriteGuard<'a> {
    subsys: &'a PvPanicSubsystem,
    guard: IrqRwWriteGuard<'a, PvPanicMeta>,
}

impl core::ops::Deref for PvPanicWriteGuard<'_> {
    type Target = PvPanicMeta;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for PvPanicWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for PvPanicWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.subsys
            .ring_len
            .store(self.guard.ring.len(), Ordering::Release);
        self.subsys
            .events_mask
            .store(u32::from(self.guard.snap.host_caps), Ordering::Release);
    }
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
            ring_len: AtomicUsize::new(0),
            events_mask: AtomicU32::new(0),
            meta: IrqRwLock::new(PvPanicMeta::new()),
        }
    }

    #[inline]
    fn meta_write(&self) -> PvPanicWriteGuard<'_> {
        PvPanicWriteGuard {
            subsys: self,
            guard: self.meta.write(),
        }
    }

    #[inline]
    pub fn events_mask(&self) -> u32 {
        self.events_mask.load(Ordering::Acquire)
    }

    /// Synchronizes PCIe `1b36:0011` (`PvPanicPciController`) presence, BAR0 `host_caps`, and VT-d domain (`21`).
    pub fn attach_pci_presence(&self, online: bool, host_caps: u8, vtd_domain: u16) {
        let hw_hook_present = has_hw_pvpanic_pci();
        let mut m = self.meta_write();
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
        let hw_hook = load_pvpanic_hw_hook();
        let hw_written = hw_hook
            .and_then(|hook| hook(PVPANIC_HW_CMD_ARM_CRASH_LOADED, 0))
            .map(|w| mask_nonfatal_pvpanic_bits(w as u8));

        let mut m = self.meta_write();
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
        let mut m = self.meta_write();
        let ring_count = m.record_crumb_locked(pid, uuid, flags, msg);
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
        ring_count
    }

    /// Returns the most recently staged `PanicCrumbRecord`, or `None` when the ring is empty.
    #[inline]
    pub fn latest_crumb(&self) -> Option<PanicCrumbRecord> {
        if self.ring_len.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.meta.read().ring.latest()
    }

    /// Returns a chronological snapshot of all retained crumbs (`<= 16`) in the circular ring.
    pub fn crumbs_snapshot(&self) -> Vec<PanicCrumbRecord> {
        if self.ring_len.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.meta.read().ring.snapshot()
    }

    /// Returns the current number of crumbs stored in the circular ring (`0..=16`).
    #[inline]
    pub fn ring_len(&self) -> usize {
        self.ring_len.load(Ordering::Acquire)
    }
}
