#![forbid(unsafe_code)]

//! Stage M114 (`v21.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/mmcblk0` SD/MMC Block/Character
//! Storage Subsystem (`sdhci-pci`, Intel VT-d Domain `23`, `IOVA = 0x4000_0000`), Hardware Sector
//! Read/Write Bridge Hooks, Synchronized `64 KiB` (`128` x `512B`) Fallback RAM Mirror, Arbitrary-Offset
//! Sub-Sector / Multi-Sector Read-Modify-Write (`pread`/`pwrite`), and Lock-Free `SeqLock` Telemetry
//! (`sysctl [1, 195]` `kern.sdhci_summary`).

use alloc::string::String;
use alloc::vec::Vec;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
pub use crate::sdhci_mmc_consts::*;

/// Hardware `512`-byte sector read callback `(lba, dst) -> card_ok` registered by `sdhci_boot.rs`.
pub type SdhciHwReadSectorFn = fn(u32, &mut [u8; 512]) -> bool;

/// Hardware `512`-byte sector write callback `(lba, src) -> card_ok` registered by `sdhci_boot.rs`.
pub type SdhciHwWriteSectorFn = fn(u32, &[u8; 512]) -> bool;

#[derive(Clone, Copy)]
struct SdhciHwHooks {
    read_sec: Option<SdhciHwReadSectorFn>,
    write_sec: Option<SdhciHwWriteSectorFn>,
}

impl SdhciHwHooks {
    const fn empty() -> Self {
        Self {
            read_sec: None,
            write_sec: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.read_sec.is_some() || self.write_sec.is_some()
    }
}

static GLOBAL_SDHCI_HW_HOOKS: IrqSpinLock<SdhciHwHooks> =
    IrqSpinLock::new(SdhciHwHooks::empty());

/// Global static `/dev/mmcblk0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_SDHCI_MMC: SdhciMmcSubsystem = SdhciMmcSubsystem::new();

/// Registers live PCIe `sdhci-pci` hardware sector read/write bridge callbacks from `sdhci_boot.rs`.
pub fn register_sdhci_hw_hooks(
    read_sec: Option<SdhciHwReadSectorFn>,
    write_sec: Option<SdhciHwWriteSectorFn>,
) {
    *GLOBAL_SDHCI_HW_HOOKS.lock() = SdhciHwHooks {
        read_sec,
        write_sec,
    };
}

/// Returns `true` when live PCIe `sdhci-pci` hardware sector callbacks are registered.
#[inline]
pub fn has_hw_sdhci_pci() -> bool {
    GLOBAL_SDHCI_HW_HOOKS.lock().is_present()
}

struct SdhciMeta {
    hw_attached: bool,
    fallback_ram: Vec<u8>,
    snap: SdhciBsdTelemetrySnapshot,
}

impl SdhciMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            fallback_ram: Vec::new(),
            snap: SdhciBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> SdhciBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/mmcblk0` SD/MMC block/character device subsystem backed by `IrqSpinLock`
/// writer serialization, live SDHCI DMA sector bridge hooks, synchronized `64 KiB` (`128`-sector)
/// fallback RAM mirror, and lock-free `SeqLock<SdhciBsdTelemetrySnapshot>` telemetry (`+2` per I/O).
pub struct SdhciMmcSubsystem {
    telemetry_seqlock: SeqLock<SdhciBsdTelemetrySnapshot>,
    meta: IrqSpinLock<SdhciMeta>,
}

impl Default for SdhciMmcSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl SdhciMmcSubsystem {
    /// Const-constructible `/dev/mmcblk0` subsystem initialized to VT-d Domain `23` and `128` fallback sectors (`64 KiB`).
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(SdhciBsdTelemetrySnapshot::initial()),
            meta: IrqSpinLock::new(SdhciMeta::new()),
        }
    }

    /// Synchronizes PCIe `sdhci-pci` controller presence, SDHCI specification version, 64-bit
    /// capabilities register, card logical sector capacity, and Intel VT-d IOMMU domain (`23`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        spec_ver: u16,
        caps: u64,
        total_sectors: u64,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_sdhci_pci();
        let mut m = self.meta.lock();
        m.hw_attached = online;
        m.snap.spec_ver = spec_ver;
        m.snap.caps = caps;
        m.snap.total_sectors = if total_sectors == 0 {
            SDHCI_FALLBACK_SECTORS as u64
        } else {
            total_sectors
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            SDHCI_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `sdhci-pci` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.lock().hw_attached || has_hw_sdhci_pci()
    }

    /// Returns the active logical `512`-byte sector count (`128` fallback sectors when offline).
    #[inline]
    pub fn total_sectors(&self) -> u64 {
        self.telemetry_seqlock.read().total_sectors
    }

    /// Returns the active byte capacity (`total_sectors * 512`, `64 KiB` in fallback mode).
    #[inline]
    pub fn total_size_bytes(&self) -> u64 {
        self.telemetry_seqlock
            .read()
            .total_sectors
            .saturating_mul(SDHCI_SECTOR_BYTES as u64)
    }

    /// Builds the 24-byte `SdhciCardInfoWire` descriptor for `SDHCI_IOC_GET_CARD_INFO` (`0x4018_4D01`).
    #[inline]
    pub fn card_info_wire(&self) -> SdhciCardInfoWire {
        let snap = self.telemetry_snapshot();
        SdhciCardInfoWire::new(
            snap.spec_ver,
            snap.vtd_domain,
            u16::from(snap.hw_pci),
            SDHCI_SECTOR_BYTES as u16,
            snap.total_sectors,
            snap.caps,
        )
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.total_size_bytes().min(usize::MAX as u64) as usize, true)
    }

    /// Reads one `512`-byte sector at `lba` (`Einval` when `lba >= total_sectors`), delegating to
    /// `SdhciHwReadSectorFn` when registered and falling back cleanly to the internal `64 KiB` RAM
    /// mirror when no hardware card responds (`false` or unregistered). Increments `read_blks` (`+1`)
    /// and `bytes_xfer` (`+512`) in `SeqLock`.
    pub fn read_sector_raw(&self, lba: u32, dst: &mut [u8; 512]) -> BsdResult<()> {
        if (lba as u64) >= self.telemetry_seqlock.read().total_sectors {
            return Err(Errno::Einval);
        }

        let hooks = *GLOBAL_SDHCI_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let hw_ok = if let Some(read_fn) = hooks.read_sec {
            read_fn(lba, dst)
        } else {
            false
        };

        let mut m = self.meta.lock();
        if (lba as u64) >= m.snap.total_sectors {
            return Err(Errno::Einval);
        }
        if !hw_ok {
            let idx = lba as usize;
            if idx < SDHCI_FALLBACK_SECTORS && !m.fallback_ram.is_empty() {
                let off = idx * SDHCI_SECTOR_BYTES;
                dst.copy_from_slice(&m.fallback_ram[off..off + SDHCI_SECTOR_BYTES]);
            } else {
                dst.fill(0);
            }
        }
        m.snap.read_blks = m.snap.read_blks.saturating_add(1);
        m.snap.bytes_xfer = m.snap.bytes_xfer.saturating_add(SDHCI_SECTOR_BYTES as u64);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(())
    }

    /// Writes one `512`-byte sector at `lba` (`Einval` when `lba >= total_sectors`), delegating to
    /// `SdhciHwWriteSectorFn` when registered and synchronizing the internal `64 KiB` RAM mirror for
    /// `lba < 128`. Increments `write_blks` (`+1`) and `bytes_xfer` (`+512`) in `SeqLock`.
    pub fn write_sector_raw(&self, lba: u32, src: &[u8; 512]) -> BsdResult<()> {
        if (lba as u64) >= self.telemetry_seqlock.read().total_sectors {
            return Err(Errno::Einval);
        }

        let hooks = *GLOBAL_SDHCI_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        if let Some(write_fn) = hooks.write_sec {
            let _ = write_fn(lba, src);
        }

        let mut m = self.meta.lock();
        if (lba as u64) >= m.snap.total_sectors {
            return Err(Errno::Einval);
        }
        let idx = lba as usize;
        if idx < SDHCI_FALLBACK_SECTORS {
            if m.fallback_ram.len() < SDHCI_FALLBACK_BYTES {
                m.fallback_ram.resize(SDHCI_FALLBACK_BYTES, 0);
            }
            let off = idx * SDHCI_SECTOR_BYTES;
            m.fallback_ram[off..off + SDHCI_SECTOR_BYTES].copy_from_slice(src);
        }
        m.snap.write_blks = m.snap.write_blks.saturating_add(1);
        m.snap.bytes_xfer = m.snap.bytes_xfer.saturating_add(SDHCI_SECTOR_BYTES as u64);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok(())
    }

    /// Arbitrary-offset sub-sector / multi-sector read via `read_sector_raw` for POSIX `read` / `pread`.
    /// Returns `Ok(0)` when `dst.is_empty()` or `offset` is at/past `total_size_bytes()`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        let cap = self.total_size_bytes();
        if dst.is_empty() || (offset as u64) >= cap {
            return Ok(0);
        }
        let avail = (cap - (offset as u64)).min(usize::MAX as u64) as usize;
        let max_take = dst.len().min(avail);
        let mut copied = 0usize;
        let mut sec_buf = [0u8; SDHCI_SECTOR_BYTES];

        while copied < max_take {
            let cur_off = (offset + copied) as u64;
            let lba =
                u32::try_from(cur_off / (SDHCI_SECTOR_BYTES as u64)).map_err(|_| Errno::Einval)?;
            let in_sec = (cur_off % (SDHCI_SECTOR_BYTES as u64)) as usize;
            let chunk = (SDHCI_SECTOR_BYTES - in_sec).min(max_take - copied);
            self.read_sector_raw(lba, &mut sec_buf)?;
            dst[copied..copied + chunk].copy_from_slice(&sec_buf[in_sec..in_sec + chunk]);
            copied += chunk;
        }
        Ok(copied)
    }

    /// Arbitrary-offset sub-sector / multi-sector read-modify-write via `read_sector_raw` and
    /// `write_sector_raw` for POSIX `write` / `pwrite`.
    pub fn write_at(&self, offset: usize, src: &[u8]) -> BsdResult<usize> {
        let Some(end) = offset.checked_add(src.len()) else {
            return Err(Errno::Einval);
        };
        let cap = self.total_size_bytes();
        if (end as u64) > cap {
            return Err(Errno::Einval);
        }
        if src.is_empty() {
            return Ok(0);
        }

        let mut written = 0usize;
        let mut sec_buf = [0u8; SDHCI_SECTOR_BYTES];

        while written < src.len() {
            let cur_off = (offset + written) as u64;
            let lba =
                u32::try_from(cur_off / (SDHCI_SECTOR_BYTES as u64)).map_err(|_| Errno::Einval)?;
            let in_sec = (cur_off % (SDHCI_SECTOR_BYTES as u64)) as usize;
            let chunk = (SDHCI_SECTOR_BYTES - in_sec).min(src.len() - written);
            if chunk == SDHCI_SECTOR_BYTES {
                sec_buf.copy_from_slice(&src[written..written + SDHCI_SECTOR_BYTES]);
                self.write_sector_raw(lba, &sec_buf)?;
            } else {
                self.read_sector_raw(lba, &mut sec_buf)?;
                sec_buf[in_sec..in_sec + chunk].copy_from_slice(&src[written..written + chunk]);
                self.write_sector_raw(lba, &sec_buf)?;
            }
            written += chunk;
        }
        Ok(written)
    }

    /// Handles Darwin `/dev/mmcblk0` `ioctl` commands:
    /// - `SDHCI_IOC_GET_CARD_INFO` (`0x4018_4D01`)
    /// - `SDHCI_IOC_READ_SECTOR` (`0xC208_4D02`)
    /// - `SDHCI_IOC_WRITE_SECTOR` (`0x8208_4D03`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            SDHCI_IOC_GET_CARD_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.card_info_wire().encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SDHCI_IOC_READ_SECTOR => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, SDHCI_SECTOR_IO_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = SdhciSectorIoWire::decode(&raw).ok_or(Errno::Einval)?;
                req.data.fill(0);
                self.read_sector_raw(req.lba, &mut req.data)?;
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SDHCI_IOC_WRITE_SECTOR => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, SDHCI_SECTOR_IO_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let req = SdhciSectorIoWire::decode(&raw).ok_or(Errno::Einval)?;
                self.write_sector_raw(req.lba, &req.data)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Block/character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/mmcblk0`.
    #[inline]
    pub fn ioctl_dev_mmcblk0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> SdhciBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_sdhci_pci() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 195]` (`kern.sdhci_summary`) string:
    /// `hw_pci=<0|1> vtd_domain=<n> spec_ver=<n> caps=0x<hex> read_blks=<n> write_blks=<n> bytes_xfer=<n> seqlock_seq=<n>`.
    pub fn format_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_sdhci_pci();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `telemetry_summary()` across BSD block/character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
