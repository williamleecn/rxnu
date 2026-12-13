#![forbid(unsafe_code)]

//! Stage M184 (`v35.4.0`, Phase XXXVII) — 100% `#![forbid(unsafe_code)]` BSD `/dev/vpmem0` VirtIO
//! 1.2 §5.13 Persistent Memory (`virtio-pmem-pci`, `1af4:105b`, Secondary PCIe Bus `04:00.0`
//! behind `00:1e.3` `pcie-root-port` `rp4`, Intel VT-d Domain `37`, `IOVA = 0x4E00_0000`) Device
//! Introspection & DAX Persistent Window Flush Virtqueue Probe Character Device Subsystem,
//! Hardware Bridge Hooks, Deterministic 64-Slot `(window_offset_4k, u64)` Simulated Persistent
//! Cache Fallback, Human-Readable Status `read`/`pread` Snapshot, and Lock-Free `SeqLock`
//! Telemetry (`sysctl [1, 265]` `kern.pci_virtio_pmem_summary`).

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_virtio_pmem_consts::*;
use crate::proc::BsdProcess;

/// Hardware VirtIO-pmem (`1af4:105b`)
/// `(pci_bus, region_base_pa, region_size_bytes, dma_iova_base)`
/// device query callback registered by `virtio_pmem_boot.rs`.
pub type VirtioPmemHwInfoFn = fn() -> Option<(u8, u64, u64, u64)>;

/// Hardware VirtIO-pmem (`1af4:105b`) DAX persistent window write + `req_vq` flush probe callback
/// `(op, window_offset_4k, write_pattern) -> Some((flush_ret, flushes_completed, readback_pattern))`
/// registered by `virtio_pmem_boot.rs`.
pub type VirtioPmemHwProbeFn = fn(u32, u32, u64) -> Option<(u32, u32, u64)>;

#[derive(Clone, Copy)]
struct VirtioPmemHwHooks {
    info_fn: Option<VirtioPmemHwInfoFn>,
    probe_fn: Option<VirtioPmemHwProbeFn>,
}

impl VirtioPmemHwHooks {
    const fn empty() -> Self {
        Self {
            info_fn: None,
            probe_fn: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.info_fn.is_some() || self.probe_fn.is_some()
    }
}

static GLOBAL_PCI_VIRTIO_PMEM_HW_HOOKS: IrqSpinLock<VirtioPmemHwHooks> =
    IrqSpinLock::new(VirtioPmemHwHooks::empty());

/// Global static `/dev/vpmem0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_VIRTIO_PMEM: PciVirtioPmemSubsystem = PciVirtioPmemSubsystem::new();

/// Registers live PCI `1af4:105b` (`virtio-pmem-pci`) device info and DAX persistent window flush
/// probe bridge callbacks from `virtio_pmem_boot.rs`.
pub fn register_pci_virtio_pmem_hw_hooks(
    info_fn: Option<VirtioPmemHwInfoFn>,
    probe_fn: Option<VirtioPmemHwProbeFn>,
) {
    *GLOBAL_PCI_VIRTIO_PMEM_HW_HOOKS.lock() = VirtioPmemHwHooks { info_fn, probe_fn };
}

/// Returns `true` when live PCI `virtio-pmem-pci` (`1af4:105b`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_virtio_pmem() -> bool {
    GLOBAL_PCI_VIRTIO_PMEM_HW_HOOKS.lock().is_present()
}

#[derive(Clone, Copy)]
struct SimPmemCacheEntry {
    valid: bool,
    window_offset_4k: u32,
    pattern: u64,
}

impl SimPmemCacheEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            window_offset_4k: 0,
            pattern: 0,
        }
    }
}

struct PciVirtioPmemMeta {
    hw_attached: bool,
    flushes_completed: u32,
    cache_entries: [SimPmemCacheEntry; VPMEM_SIM_CACHE_SLOTS],
    cache_evict_cursor: usize,
    last_caller_pid: u32,
    last_op: u32,
    last_window_offset_4k: u32,
    last_write_pattern: u64,
    last_flush_ret: u32,
    last_flushes_completed: u32,
    last_readback_pattern: u64,
    snap: PciVirtioPmemBsdTelemetrySnapshot,
}

impl PciVirtioPmemMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            flushes_completed: 0,
            cache_entries: [SimPmemCacheEntry::empty(); VPMEM_SIM_CACHE_SLOTS],
            cache_evict_cursor: 0,
            last_caller_pid: 0,
            last_op: VIRTIO_PMEM_REQ_TYPE_FLUSH,
            last_window_offset_4k: 0,
            last_write_pattern: 0,
            last_flush_ret: VIRTIO_PMEM_FLUSH_RET_OK,
            last_flushes_completed: 0,
            last_readback_pattern: 0,
            snap: PciVirtioPmemBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciVirtioPmemBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }

    fn store_and_readback_cache(&mut self, window_offset_4k: u32, write_pattern: u64) -> u64 {
        let mut target_slot = None;
        let mut first_free = None;
        for (idx, slot) in self.cache_entries.iter().enumerate() {
            if slot.valid && slot.window_offset_4k == window_offset_4k {
                target_slot = Some(idx);
                break;
            }
            if !slot.valid && first_free.is_none() {
                first_free = Some(idx);
            }
        }
        let slot_idx = match (target_slot, first_free) {
            (Some(existing), _) => existing,
            (None, Some(free_idx)) => free_idx,
            (None, None) => {
                let victim = self.cache_evict_cursor % VPMEM_SIM_CACHE_SLOTS;
                self.cache_evict_cursor = (victim + 1) % VPMEM_SIM_CACHE_SLOTS;
                victim
            }
        };
        self.cache_entries[slot_idx] = SimPmemCacheEntry {
            valid: true,
            window_offset_4k,
            pattern: write_pattern,
        };
        self.cache_entries[slot_idx].pattern
    }

    fn lookup_cache(&self, window_offset_4k: u32) -> Option<u64> {
        self.cache_entries
            .iter()
            .find(|slot| slot.valid && slot.window_offset_4k == window_offset_4k)
            .map(|slot| slot.pattern)
    }

    fn valid_cache_count(&self) -> usize {
        self.cache_entries.iter().filter(|slot| slot.valid).count()
    }

    fn eval_fallback_probe(
        &mut self,
        window_offset_4k: u32,
        write_pattern: u64,
    ) -> (u32, u32, u64) {
        let readback = self.store_and_readback_cache(window_offset_4k, write_pattern);
        self.flushes_completed = self.flushes_completed.saturating_add(1);
        (VIRTIO_PMEM_FLUSH_RET_OK, self.flushes_completed, readback)
    }
}

/// Kernel-wide `/dev/vpmem0` character device subsystem backed by `IrqSpinLock` writer
/// serialization, live VirtIO-pmem (`1af4:105b`) secondary PCIe bus MMIO & `req_vq` flush probe
/// bridge hooks, deterministic 64-slot `(window_offset_4k, u64)` simulated persistent cache
/// fallback (`64 MiB` = `16,384` 4-KiB pages), and lock-free
/// `SeqLock<PciVirtioPmemBsdTelemetrySnapshot>` telemetry.
pub struct PciVirtioPmemSubsystem {
    telemetry_seqlock: SeqLock<PciVirtioPmemBsdTelemetrySnapshot>,
    meta: IrqSpinLock<PciVirtioPmemMeta>,
}

impl Default for PciVirtioPmemSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciVirtioPmemSubsystem {
    /// Const-constructible `/dev/vpmem0` subsystem initialized to VirtIO-pmem `1af4:105b`,
    /// secondary PCIe `pci_bus = 4` (`04:00.0` behind `00:1e.3` `rp4`),
    /// `region_base_pa = 0x1_0400_0000` (`4 GiB + 64 MiB`), `region_size_bytes = 64 MiB`,
    /// `dma_iova_base = 0x4E00_0000`, and Intel VT-d Domain `37`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciVirtioPmemBsdTelemetrySnapshot::initial()),
            meta: IrqSpinLock::new(PciVirtioPmemMeta::new()),
        }
    }

    /// Synchronizes PCI `1af4:105b` (`virtio-pmem-pci`) presence, secondary PCIe bus number,
    /// DAX persistent region base PA, region span bytes, VT-d DMA IOVA base, and Intel VT-d
    /// domain (`37`).
    pub fn attach_pci_presence(
        &self,
        online: bool,
        pci_bus: u8,
        region_base_pa: u64,
        region_size_bytes: u64,
        dma_iova_base: u64,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_virtio_pmem();
        let mut m = self.meta.lock();
        m.hw_attached = online;
        m.snap.pci_bus = if pci_bus == 0 {
            VPMEM_SECONDARY_BUS_DEFAULT
        } else {
            pci_bus
        };
        m.snap.region_base_pa = if region_base_pa == 0 {
            VPMEM_REGION_BASE_PA_DEFAULT
        } else {
            region_base_pa
        };
        m.snap.region_size_bytes = if region_size_bytes == 0 {
            VPMEM_REGION_SIZE_BYTES_DEFAULT
        } else {
            region_size_bytes
        };
        m.snap.dma_iova_base = if dma_iova_base == 0 {
            VPMEM_DMA_IOVA_BASE_DEFAULT
        } else {
            dma_iova_base
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            VPMEM_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `virtio-pmem-pci` (`1af4:105b`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.lock().hw_attached || has_hw_pci_virtio_pmem()
    }

    /// Returns the cumulative completed flush count tracked by the subsystem.
    #[inline]
    pub fn flushes_completed(&self) -> u32 {
        self.meta.lock().flushes_completed
    }

    /// Returns the number of populated entries (`0..=64`) in the simulated persistent cache table.
    #[inline]
    pub fn cached_slot_count(&self) -> usize {
        self.meta.lock().valid_cache_count()
    }

    /// Looks up a previously flushed 64-bit pattern by 4-KiB DAX page index in the simulated
    /// 64-slot persistent cache table.
    #[inline]
    pub fn lookup_cached_pattern(&self, window_offset_4k: u32) -> Option<u64> {
        self.meta.lock().lookup_cache(window_offset_4k)
    }

    /// Samples `(pci_bus, region_base_pa, region_size_bytes, dma_iova_base)` via
    /// `VirtioPmemHwInfoFn` when registered, increments `info_queries` in `SeqLock`, and returns
    /// `VirtioPmemInfoWire`.
    pub fn query_device_info_raw(&self) -> VirtioPmemInfoWire {
        let hooks = *GLOBAL_PCI_VIRTIO_PMEM_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.lock();
        if let Some((pci_bus, base_pa, size_bytes, iova_base)) = hw_info {
            if pci_bus != 0 {
                m.snap.pci_bus = pci_bus;
            }
            if base_pa != 0 {
                m.snap.region_base_pa = base_pa;
            }
            if size_bytes != 0 {
                m.snap.region_size_bytes = size_bytes;
            }
            if iova_base != 0 {
                m.snap.dma_iova_base = iova_base;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        VirtioPmemInfoWire::new(
            VPMEM_BSD_VENDOR_ID,
            VPMEM_BSD_DEVICE_ID,
            snap.vtd_domain,
            snap.pci_bus,
            u8::from(snap.hw_pci),
            snap.region_base_pa,
            snap.region_size_bytes,
            snap.dma_iova_base,
        )
    }

    /// Alias matching `query_controller_info_raw()` across BSD PCI character device subsystems.
    #[inline]
    pub fn query_controller_info_raw(&self) -> VirtioPmemInfoWire {
        self.query_device_info_raw()
    }

    /// Superuser-gated (`caller_euid == 0`, else `Errno::Eperm`) VirtIO-pmem DAX persistent window
    /// flush probe: validates `op == VIRTIO_PMEM_REQ_TYPE_FLUSH` (`0`) and
    /// `window_offset_4k < 16384` (`Errno::Einval` otherwise), invokes `VirtioPmemHwProbeFn` when
    /// registered (or deterministic 64-slot simulated persistent cache fallback), increments
    /// `flush_probes`, and updates `SeqLock`.
    pub fn submit_flush_probe_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        op: u32,
        window_offset_4k: u32,
        write_pattern: u64,
    ) -> BsdResult<(u32, u32, u64)> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if op != VIRTIO_PMEM_REQ_TYPE_FLUSH || window_offset_4k >= VPMEM_MAX_WINDOW_4K_PAGES {
            return Err(Errno::Einval);
        }

        let hooks = *GLOBAL_PCI_VIRTIO_PMEM_HW_HOOKS.lock();
        let hw_present = hooks.is_present();
        let hw_res = hooks
            .probe_fn
            .and_then(|f| f(op, window_offset_4k, write_pattern));

        let mut m = self.meta.lock();
        let (flush_ret, flushes_completed, readback_pattern) = match hw_res {
            Some((ret, completed, readback)) => {
                m.flushes_completed = completed;
                (ret, completed, readback)
            }
            None => m.eval_fallback_probe(window_offset_4k, write_pattern),
        };
        m.last_caller_pid = caller_pid;
        m.last_op = op;
        m.last_window_offset_4k = window_offset_4k;
        m.last_write_pattern = write_pattern;
        m.last_flush_ret = flush_ret;
        m.last_flushes_completed = flushes_completed;
        m.last_readback_pattern = readback_pattern;
        m.snap.flush_probes = m.snap.flush_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok((flush_ret, flushes_completed, readback_pattern))
    }

    /// Returns `(caller_pid, op, window_offset_4k, write_pattern, flush_ret, flushes_completed, readback_pattern)`
    /// recorded by the most recent VirtIO-pmem flush probe.
    #[inline]
    pub fn last_probe_record(&self) -> (u32, u32, u32, u64, u32, u32, u64) {
        let m = self.meta.lock();
        (
            m.last_caller_pid,
            m.last_op,
            m.last_window_offset_4k,
            m.last_write_pattern,
            m.last_flush_ret,
            m.last_flushes_completed,
            m.last_readback_pattern,
        )
    }

    /// Buffer-based Darwin `/dev/vpmem0` `ioctl` dispatcher:
    /// - `VPMEM_IOC_GET_INFO` (`0x4020_5001`, `32` bytes)
    /// - `VPMEM_IOC_FLUSH_PROBE` (`0xC020_5002`, `32` bytes, requires `caller_euid == 0`)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            VPMEM_IOC_GET_INFO => {
                if arg_buf.len() < VPMEM_INFO_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let wire = self.query_device_info_raw().encode();
                arg_buf[..VPMEM_INFO_WIRE_LEN].copy_from_slice(&wire);
                Ok(VPMEM_INFO_WIRE_LEN)
            }
            VPMEM_IOC_FLUSH_PROBE => {
                if arg_buf.len() < VPMEM_FLUSH_PROBE_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                if caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                let mut req = VirtioPmemFlushProbeWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (flush_ret, flushes_completed, readback_pattern) = self
                    .submit_flush_probe_raw(
                        caller_pid,
                        caller_euid,
                        req.op,
                        req.window_offset_4k,
                        req.write_pattern,
                    )?;
                req.out_flush_ret = flush_ret;
                req.out_flushes_completed = flushes_completed;
                req.out_readback_pattern = readback_pattern;
                let out = req.encode();
                arg_buf[..VPMEM_FLUSH_PROBE_WIRE_LEN].copy_from_slice(&out);
                Ok(VPMEM_FLUSH_PROBE_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-aware buffer-based `ioctl` wrapper extracting `(pid, euid)` from `proc_opt`.
    pub fn ioctl_for_proc(
        &self,
        proc_opt: Option<&BsdProcess>,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let (caller_pid, caller_euid) = match proc_opt {
            Some(p) => (p.pid, p.euid.load(Ordering::Acquire)),
            None => (0, u32::MAX),
        };
        self.ioctl(caller_pid, caller_euid, cmd, arg_buf)
    }

    /// Virtual-address Darwin `/dev/vpmem0` character device `ioctl` handler operating on `proc`
    /// user memory (`arg_va`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Acquire);
        match cmd {
            VPMEM_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let mut buf = [0u8; VPMEM_INFO_WIRE_LEN];
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            VPMEM_IOC_FLUSH_PROBE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VPMEM_FLUSH_PROBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut buf = [0u8; VPMEM_FLUSH_PROBE_WIRE_LEN];
                buf.copy_from_slice(&raw);
                self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &buf)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Character device `ioctl` entry point `(cmd, arg_va, proc) -> BsdResult<i64>` for `/dev/vpmem0`.
    #[inline]
    pub fn ioctl_dev_vpmem0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching generic `vpmem` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_vpmem(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Alias matching explicit `virtio_pmem` character device dispatch naming.
    #[inline]
    pub fn ioctl_dev_virtio_pmem(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Formats the human-readable `"VPMEM 1af4:105b ...\n"` status snapshot served by
    /// `read` and `pread` on `/dev/vpmem0`.
    pub fn format_status(&self) -> String {
        let snap = self.telemetry_snapshot();
        format!(
            "VPMEM 1af4:105b hw_pci={} vtd_domain={} pci_bus={} iova=0x{:x} base_pa=0x{:x} region_mb={} info_queries={} flush_probes={}\n",
            u8::from(snap.hw_pci),
            snap.vtd_domain,
            snap.pci_bus,
            snap.dma_iova_base,
            snap.region_base_pa,
            snap.region_mb(),
            snap.info_queries,
            snap.flush_probes,
        )
    }

    /// Alias matching `format_status_snapshot()` across BSD PCI character device subsystems.
    #[inline]
    pub fn format_status_snapshot(&self) -> String {
        self.format_status()
    }

    /// Copies up to `dst.len()` bytes of the human-readable `"VPMEM 1af4:105b ...\n"`
    /// status snapshot starting at byte `offset` (`Ok(0)` at/past EOF or when `dst.is_empty()`).
    pub fn read_status_bytes(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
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

    /// VFS `read_at` alias delegating directly to `read_status_bytes`.
    #[inline]
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        self.read_status_bytes(offset, dst)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), false)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> PciVirtioPmemBsdTelemetrySnapshot {
        let mut snap = self.telemetry_seqlock.read();
        if has_hw_pci_virtio_pmem() {
            snap.hw_pci = true;
        }
        snap
    }

    /// Lock-free `SeqLock` sequence counter read (`even` when quiescent, `+2` per write).
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Formats the `sysctl [1, 265]` (`kern.pci_virtio_pmem_summary`) string:
    /// `hw_pci={} vtd_domain={} pci_bus={} region_mb={} info_queries={} flush_probes={} seqlock_seq={}`.
    pub fn format_sysctl_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_pci_virtio_pmem();
        snap.format_sysctl_summary(hw_pci, seq)
    }

    /// Alias matching `format_summary()` across BSD `sysctl` subsystems.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias matching `telemetry_summary()` across BSD character device subsystems.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Resets device presence, 64-slot simulated persistent cache, flush counters, probe history,
    /// and telemetry counters back to initial defaults while preserving monotonic even-parity
    /// `SeqLock` updates.
    pub fn reset_for_test(&self) {
        let hw_present = has_hw_pci_virtio_pmem();
        let mut m = self.meta.lock();
        *m = PciVirtioPmemMeta::new();
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
    }
}
