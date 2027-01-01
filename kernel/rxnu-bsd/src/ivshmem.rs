#![forbid(unsafe_code)]

//! Stage M109 (`v20.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/ivshmem0` Inter-VM Shared
//! Memory Character Device Subsystem (`1af4:1110`, Intel VT-d Domain `22`, `IOVA = 0x3F00_0000`),
//! Hardware BAR0 Doorbell & BAR2 Shared-Memory Bridge Hooks, Deterministic `64 KiB` Fallback RAM
//! Backing Store, and Lock-Free `SeqLock` Telemetry (`sysctl [1, 190]` `kern.ivshmem_summary`).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::ivshmem_consts::*;
use crate::proc::BsdProcess;

/// Hardware BAR0 `Doorbell` (`0x0C`) callback `(peer_id, vector) -> handled`.
pub type IvshmemHwDoorbellFn = fn(u16, u16) -> bool;

/// Hardware BAR2 shared-memory read callback `(offset, dst) -> Some(bytes_read)`.
pub type IvshmemHwReadFn = fn(usize, &mut [u8]) -> Option<usize>;

/// Hardware BAR2 shared-memory write callback `(offset, src) -> Some(bytes_written)`.
pub type IvshmemHwWriteFn = fn(usize, &[u8]) -> Option<usize>;

#[derive(Clone, Copy)]
struct IvshmemHwHooks {
    doorbell: Option<IvshmemHwDoorbellFn>,
    read_shm: Option<IvshmemHwReadFn>,
    write_shm: Option<IvshmemHwWriteFn>,
}

impl IvshmemHwHooks {
    const fn empty() -> Self {
        Self {
            doorbell: None,
            read_shm: None,
            write_shm: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.doorbell.is_some() || self.read_shm.is_some() || self.write_shm.is_some()
    }
}

static GLOBAL_IVSHMEM_HW_HOOKS: IrqRwLock<IvshmemHwHooks> =
    IrqRwLock::new(IvshmemHwHooks::empty());
static HAS_IVSHMEM_HW_HOOK: AtomicBool = AtomicBool::new(false);

/// Global static `/dev/ivshmem0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_IVSHMEM: IvshmemSubsystem = IvshmemSubsystem::new();

/// Registers live PCIe `1af4:1110` (`ivshmem-plain` / `ivshmem-doorbell`) BAR0 doorbell & BAR2
/// shared-memory bridge callbacks from `ivshmem_boot.rs`.
pub fn register_ivshmem_hw_hooks(
    doorbell: Option<IvshmemHwDoorbellFn>,
    read_shm: Option<IvshmemHwReadFn>,
    write_shm: Option<IvshmemHwWriteFn>,
) {
    let hooks = IvshmemHwHooks {
        doorbell,
        read_shm,
        write_shm,
    };
    let present = hooks.is_present();
    *GLOBAL_IVSHMEM_HW_HOOKS.write() = hooks;
    HAS_IVSHMEM_HW_HOOK.store(present, Ordering::Release);
}

/// Returns `true` when live PCIe `ivshmem` hardware callbacks are registered.
#[inline]
pub fn has_hw_ivshmem_pci() -> bool {
    HAS_IVSHMEM_HW_HOOK.load(Ordering::Acquire)
}

#[inline]
fn load_ivshmem_hw_hooks() -> IvshmemHwHooks {
    if !HAS_IVSHMEM_HW_HOOK.load(Ordering::Acquire) {
        return IvshmemHwHooks::empty();
    }
    *GLOBAL_IVSHMEM_HW_HOOKS.read()
}

struct IvshmemMeta {
    hw_attached: bool,
    fallback_shm: Vec<u8>,
    snap: IvshmemBsdTelemetrySnapshot,
}

impl IvshmemMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            fallback_shm: Vec::new(),
            snap: IvshmemBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> IvshmemBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/ivshmem0` character device subsystem backed by `IrqRwLock` reader/writer
/// serialization, live BAR0/BAR2 hardware bridge hooks (with lazy `64 KiB` fallback storage),
/// and lock-free `SeqLock<IvshmemBsdTelemetrySnapshot>` reader telemetry (`+2` per mutation).
pub struct IvshmemSubsystem {
    telemetry_seqlock: SeqLock<IvshmemBsdTelemetrySnapshot>,
    hw_attached_mirror: AtomicBool,
    doorbell_count: AtomicUsize,
    meta: IrqRwLock<IvshmemMeta>,
}

struct IvshmemWriteGuard<'a> {
    subsys: &'a IvshmemSubsystem,
    guard: IrqRwWriteGuard<'a, IvshmemMeta>,
}

impl core::ops::Deref for IvshmemWriteGuard<'_> {
    type Target = IvshmemMeta;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for IvshmemWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for IvshmemWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.subsys
            .hw_attached_mirror
            .store(self.guard.hw_attached, Ordering::Release);
        self.subsys
            .doorbell_count
            .store(self.guard.snap.doorbells.min(usize::MAX as u64) as usize, Ordering::Release);
    }
}

impl Default for IvshmemSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl IvshmemSubsystem {
    /// Const-constructible `/dev/ivshmem0` subsystem initialized to VT-d Domain `22` and `64 KiB` fallback capacity.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(IvshmemBsdTelemetrySnapshot::initial()),
            hw_attached_mirror: AtomicBool::new(false),
            doorbell_count: AtomicUsize::new(0),
            meta: IrqRwLock::new(IvshmemMeta::new()),
        }
    }

    #[inline]
    fn meta_write(&self) -> IvshmemWriteGuard<'_> {
        IvshmemWriteGuard {
            subsys: self,
            guard: self.meta.write(),
        }
    }

    #[inline]
    pub fn doorbell_count(&self) -> usize {
        self.doorbell_count.load(Ordering::Acquire)
    }

    /// Synchronizes PCIe `1af4:1110` presence, BAR0 `IVPosition`, BAR2 `shm_bytes` (`1 MiB` on QEMU
    /// `ivshmem-plain`), and Intel VT-d IOMMU domain (`22`).
    pub fn attach_pci_presence(&self, online: bool, ivpos: u32, shm_bytes: u64, vtd_domain: u16) {
        let hw_hook_present = has_hw_ivshmem_pci();
        let mut m = self.meta_write();
        m.hw_attached = online;
        m.snap.ivpos = ivpos;
        m.snap.shm_bytes = if shm_bytes == 0 {
            IVSHMEM_FALLBACK_SHM_BYTES as u64
        } else {
            shm_bytes
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            IVSHMEM_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `ivshmem` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.hw_attached_mirror.load(Ordering::Acquire) || has_hw_ivshmem_pci()
    }

    /// Returns the active shared-memory byte capacity (`1 MiB` BAR2 when online, `64 KiB` fallback otherwise).
    #[inline]
    pub fn shm_size_bytes(&self) -> u64 {
        self.telemetry_seqlock.read().shm_bytes
    }

    /// Builds the 16-byte `IvshmemInfoWire` descriptor for `IVSHMEM_IOC_GET_INFO` (`0x4010_5601`).
    #[inline]
    pub fn info_wire(&self) -> IvshmemInfoWire {
        let snap = self.telemetry_seqlock.read();
        let hw_pci = snap.hw_pci || has_hw_ivshmem_pci();
        IvshmemInfoWire::new(
            snap.ivpos,
            snap.vtd_domain,
            u16::from(hw_pci),
            snap.shm_bytes,
        )
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.shm_size_bytes() as usize, true)
    }

    /// Rings the `ivshmem` BAR0 `Doorbell` (`((peer_id as u32) << 16) | (vector as u32)`), delegating
    /// to `IvshmemHwDoorbellFn` when registered and publishing incremented `doorbells` telemetry.
    pub fn ring_doorbell_raw(&self, peer_id: u16, vector: u16) -> BsdResult<u32> {
        let packed = pack_ivshmem_doorbell(peer_id, vector);
        let hooks = load_ivshmem_hw_hooks();
        if let Some(doorbell_fn) = hooks.doorbell {
            let _ = doorbell_fn(peer_id, vector);
        }
        let mut m = self.meta_write();
        m.snap.doorbells = m.snap.doorbells.saturating_add(1);
        let snap = m.sync_snapshot(hooks.is_present());
        self.telemetry_seqlock.write(snap);
        Ok(packed)
    }

    /// Reads shared-memory bytes starting at `offset` into `dst`, delegating to `IvshmemHwReadFn`
    /// when registered or reading the internal `64 KiB` fallback buffer (`Ok(0)` at/after EOF).
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        let hooks = load_ivshmem_hw_hooks();
        let hw_present = hooks.is_present();

        if let Some(read_fn) = hooks.read_shm {
            if let Some(n) = read_fn(offset, dst) {
                let mut m = self.meta_write();
                m.snap.shm_reads = m.snap.shm_reads.saturating_add(1);
                let snap = m.sync_snapshot(hw_present);
                self.telemetry_seqlock.write(snap);
                return Ok(n);
            }
        }

        let mut m = self.meta_write();
        if m.hw_attached && hooks.read_shm.is_some() && offset >= (m.snap.shm_bytes as usize) {
            m.snap.shm_reads = m.snap.shm_reads.saturating_add(1);
            let snap = m.sync_snapshot(hw_present);
            self.telemetry_seqlock.write(snap);
            return Ok(0);
        }

        let n = if dst.is_empty() || offset >= IVSHMEM_FALLBACK_SHM_BYTES {
            0
        } else {
            let take = dst.len().min(IVSHMEM_FALLBACK_SHM_BYTES - offset);
            if m.fallback_shm.is_empty() {
                dst[..take].fill(0);
            } else {
                dst[..take].copy_from_slice(&m.fallback_shm[offset..offset + take]);
            }
            take
        };

        m.snap.shm_reads = m.snap.shm_reads.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(n)
    }

    /// Writes `src` into shared memory at `offset`, delegating to `IvshmemHwWriteFn` when
    /// registered or writing the internal `64 KiB` fallback buffer (`Einval` on overflow,
    /// `Enospc` past capacity).
    pub fn write_at(&self, offset: usize, src: &[u8]) -> BsdResult<usize> {
        let Some(end) = offset.checked_add(src.len()) else {
            return Err(Errno::Einval);
        };

        let hooks = load_ivshmem_hw_hooks();
        let hw_present = hooks.is_present();

        if let Some(write_fn) = hooks.write_shm {
            if let Some(written) = write_fn(offset, src) {
                if !src.is_empty() && written == 0 {
                    return Err(Errno::Enospc);
                }
                let mut m = self.meta_write();
                m.snap.shm_writes = m.snap.shm_writes.saturating_add(1);
                let snap = m.sync_snapshot(hw_present);
                self.telemetry_seqlock.write(snap);
                return Ok(written);
            }
        }

        let mut m = self.meta_write();
        if m.hw_attached && hooks.write_shm.is_some() {
            return Err(Errno::Enospc);
        }
        if end > IVSHMEM_FALLBACK_SHM_BYTES {
            return Err(Errno::Enospc);
        }
        if !src.is_empty() {
            if m.fallback_shm.len() < IVSHMEM_FALLBACK_SHM_BYTES {
                m.fallback_shm.resize(IVSHMEM_FALLBACK_SHM_BYTES, 0);
            }
            m.fallback_shm[offset..end].copy_from_slice(src);
        }
        m.snap.shm_writes = m.snap.shm_writes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(src.len())
    }

    /// Handles Darwin `/dev/ivshmem0` `ioctl` commands:
    /// - `IVSHMEM_IOC_GET_INFO` (`0x4010_5601`)
    /// - `IVSHMEM_IOC_RING_DOORBELL` (`0x8004_5602`)
    /// - `IVSHMEM_IOC_READ_SLOT` (`0xC048_5603`)
    /// - `IVSHMEM_IOC_WRITE_SLOT` (`0x8048_5604`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<u64> {
        match cmd {
            IVSHMEM_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.info_wire().encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            IVSHMEM_IOC_RING_DOORBELL => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, IVSHMEM_DOORBELL_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let (peer_id, vector) = unpack_ivshmem_doorbell(word);
                let _ = self.ring_doorbell_raw(peer_id, vector)?;
                Ok(0)
            }
            IVSHMEM_IOC_READ_SLOT => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, IVSHMEM_SLOT_IO_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut slot = IvshmemSlotIoWire::decode(&raw).ok_or(Errno::Einval)?;
                let req_len = slot.len as usize;
                if req_len > IVSHMEM_SLOT_DATA_MAX {
                    return Err(Errno::Einval);
                }
                slot.data = [0u8; IVSHMEM_SLOT_DATA_MAX];
                let n = self.read_at(slot.offset as usize, &mut slot.data[..req_len])?;
                slot.len = n as u32;
                let out = slot.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            IVSHMEM_IOC_WRITE_SLOT => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, IVSHMEM_SLOT_IO_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let slot = IvshmemSlotIoWire::decode(&raw).ok_or(Errno::Einval)?;
                let req_len = slot.len as usize;
                if req_len > IVSHMEM_SLOT_DATA_MAX {
                    return Err(Errno::Einval);
                }
                let _ = self.write_at(slot.offset as usize, &slot.data[..req_len])?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/ivshmem0`.
    #[inline]
    pub fn ioctl_dev_ivshmem0(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va).map(|v| v as i64)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> IvshmemBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_ivshmem_pci() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 190]` (`kern.ivshmem_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=22 ivpos=<n> shm_bytes=<n> doorbells=<n> shm_reads=<n> shm_writes=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_ivshmem_pci();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
