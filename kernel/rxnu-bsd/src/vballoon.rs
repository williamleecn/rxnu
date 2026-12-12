#![forbid(unsafe_code)]

//! Stage M84 (`v15.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/vballoon0` VirtIO Dynamic
//! Memory Balloon Subsystem, Hardware PCIe `VirtioBalloonController` Bridge Hooks, Real RAII
//! `DmaPage` (`DmaCoherent<[u8; 4096]>`) & Synthetic PFN Page Pool (`MAX_BALLOON_PAGES = 16_384`),
//! Darwin Jetsam `#534 memorystatus_available_memory` Pressure Bridge (`VBALLOON_IOC_JETSAM_RELIEF`),
//! and Lock-Free `SeqLock` Telemetry (`sysctl [1, 165]`).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::io::DmaCoherent;
use rxnu_hal::mm::total_managed_frame_count;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
pub use crate::vballoon_consts::*;

pub type DmaPage = DmaCoherent<[u8; VBALLOON_PAGE_SIZE]>;
pub type HwVballoonInflateFn = fn(&[u32]) -> bool;
pub type HwVballoonDeflateFn = fn(&[u32]) -> bool;
pub type HwVballoonSetActualFn = fn(u32) -> bool;

static GLOBAL_HW_VBALLOON_INFLATE_HOOK: IrqSpinLock<Option<HwVballoonInflateFn>> =
    IrqSpinLock::new(None);
static GLOBAL_HW_VBALLOON_DEFLATE_HOOK: IrqSpinLock<Option<HwVballoonDeflateFn>> =
    IrqSpinLock::new(None);
static GLOBAL_HW_VBALLOON_SET_ACTUAL_HOOK: IrqSpinLock<Option<HwVballoonSetActualFn>> =
    IrqSpinLock::new(None);

/// Aggregate active ballooned bytes across subsystems for global `#534` callers without a `RamFs` handle.
static GLOBAL_INFLATED_BALLOON_BYTES: AtomicU64 = AtomicU64::new(0);

/// Global static `/dev/vballoon0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_VIRTIO_BALLOON: VirtioBalloonSubsystem = VirtioBalloonSubsystem::new();

/// Registers live PCIe `1af4:1045` / `1af4:1002` `VirtioBalloonController` inflate, deflate, and `actual` config hooks.
pub fn register_hw_vballoon_hooks(
    inflate_fn: Option<HwVballoonInflateFn>,
    deflate_fn: Option<HwVballoonDeflateFn>,
    set_actual_fn: Option<HwVballoonSetActualFn>,
) {
    *GLOBAL_HW_VBALLOON_INFLATE_HOOK.lock() = inflate_fn;
    *GLOBAL_HW_VBALLOON_DEFLATE_HOOK.lock() = deflate_fn;
    *GLOBAL_HW_VBALLOON_SET_ACTUAL_HOOK.lock() = set_actual_fn;
}

/// Returns `true` when a live PCIe `VirtioBalloonController` inflate bridge hook is registered.
#[inline]
pub fn has_hw_vballoon_pci() -> bool {
    GLOBAL_HW_VBALLOON_INFLATE_HOOK.lock().is_some()
}

/// Global active ballooned bytes across live `VirtioBalloonSubsystem` instances.
#[inline]
pub fn global_inflated_balloon_bytes() -> u64 {
    GLOBAL_INFLATED_BALLOON_BYTES.load(Ordering::Acquire)
}

#[inline]
fn saturating_sub_atomic_u64(slot: &AtomicU64, delta: u64) {
    let mut cur = slot.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(delta);
        match slot.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

enum HeldBalloonFrame {
    RealDma { pfn: u32, _page: DmaPage },
    Synthetic { pfn: u32 },
}

impl HeldBalloonFrame {
    #[inline]
    const fn pfn(&self) -> u32 {
        match self {
            Self::RealDma { pfn, .. } | Self::Synthetic { pfn } => *pfn,
        }
    }

    #[inline]
    const fn is_synthetic(&self) -> bool {
        matches!(self, Self::Synthetic { .. })
    }
}

struct VballoonInner {
    held_pages: Vec<HeldBalloonFrame>,
    peak_pages: u32,
    next_synth_seq: u32,
    hw_attached: bool,
    tracked_global_bytes: u64,
    snap: VballoonTelemetrySnapshot,
}

impl VballoonInner {
    const fn new() -> Self {
        Self {
            held_pages: Vec::new(),
            peak_pages: 0,
            next_synth_seq: 0,
            hw_attached: false,
            tracked_global_bytes: 0,
            snap: VballoonTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_global_bytes(&mut self) {
        let new_bytes = (self.held_pages.len() as u64).saturating_mul(VBALLOON_PAGE_BYTES);
        if new_bytes > self.tracked_global_bytes {
            let delta = new_bytes - self.tracked_global_bytes;
            GLOBAL_INFLATED_BALLOON_BYTES.fetch_add(delta, Ordering::AcqRel);
        } else if self.tracked_global_bytes > new_bytes {
            let delta = self.tracked_global_bytes - new_bytes;
            saturating_sub_atomic_u64(&GLOBAL_INFLATED_BALLOON_BYTES, delta);
        }
        self.tracked_global_bytes = new_bytes;
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> VballoonTelemetrySnapshot {
        let cur_pages = self.held_pages.len() as u32;
        if cur_pages > self.peak_pages {
            self.peak_pages = cur_pages;
        }
        let balloon_bytes = (cur_pages as u64).saturating_mul(VBALLOON_PAGE_BYTES);
        self.sync_global_bytes();
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap.cur_pages = cur_pages;
        self.snap.peak_pages = self.peak_pages;
        self.snap.balloon_bytes = balloon_bytes;
        self.snap
    }
}

impl Drop for VballoonInner {
    fn drop(&mut self) {
        if self.tracked_global_bytes > 0 {
            let rem = self.tracked_global_bytes;
            self.tracked_global_bytes = 0;
            saturating_sub_atomic_u64(&GLOBAL_INFLATED_BALLOON_BYTES, rem);
        }
    }
}

pub struct VirtioBalloonSubsystem {
    telemetry_seqlock: SeqLock<VballoonTelemetrySnapshot>,
    inner: IrqSpinLock<VballoonInner>,
}

impl Default for VirtioBalloonSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioBalloonSubsystem {
    /// Const-constructible `/dev/vballoon0` subsystem (`MAX_BALLOON_PAGES = 16_384` / `64 MiB` ceiling).
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(VballoonTelemetrySnapshot::initial()),
            inner: IrqSpinLock::new(VballoonInner::new()),
        }
    }

    /// Marks PCIe `VirtioBalloonController` hardware attachment state and refreshes `SeqLock` telemetry.
    pub fn set_hw_attached(&self, attached: bool) {
        let hw_hook = has_hw_vballoon_pci();
        let mut g = self.inner.lock();
        g.hw_attached = attached;
        let snap = g.sync_snapshot(hw_hook);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `VirtioBalloonController` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.inner.lock().hw_attached || has_hw_vballoon_pci()
    }

    /// Active ballooned memory in bytes (`cur_pages * 4096`) subtracted by `#534 memorystatus_available_memory`.
    #[inline]
    pub fn current_inflated_bytes(&self) -> u64 {
        self.telemetry_seqlock.read().balloon_bytes
    }

    /// Active ballooned bytes held in synthetic frames (excluding real `DmaPage` frames already counted in `allocated_frame_count()`).
    #[inline]
    pub fn current_synthetic_inflated_bytes(&self) -> u64 {
        let g = self.inner.lock();
        let synth_pages = g.held_pages.iter().filter(|f| f.is_synthetic()).count() as u64;
        synth_pages.saturating_mul(VBALLOON_PAGE_BYTES)
    }

    /// Current number of inflated 4 KiB pages held inside the VirtIO memory balloon.
    #[inline]
    pub fn current_pages(&self) -> u32 {
        self.telemetry_seqlock.read().cur_pages
    }

    /// High-water mark of inflated 4 KiB pages observed on `/dev/vballoon0`.
    #[inline]
    pub fn peak_pages(&self) -> u32 {
        self.telemetry_seqlock.read().peak_pages
    }

    /// Snapshot of currently held `u32` 4 KiB PFNs inside `/dev/vballoon0`.
    pub fn held_pfns(&self) -> Vec<u32> {
        self.inner
            .lock()
            .held_pages
            .iter()
            .map(HeldBalloonFrame::pfn)
            .collect()
    }

    /// Inflates the memory balloon by `count` (`1..=256`) 4 KiB pages up to `MAX_BALLOON_PAGES` (`16_384`),
    /// allocating real `DmaPage` frames when `hw_online` (with physical RAM initialized) or synthetic PFNs
    /// otherwise, submitting `u32` PFNs to the PCIe VirtIO-Balloon inflate hook, and updating `SeqLock` telemetry.
    pub fn inflate_pages(&self, count: u32) -> BsdResult<u32> {
        if count == 0 || count > MAX_BALLOON_INFLATE_BATCH {
            return Err(Errno::Einval);
        }

        let inflate_hook = *GLOBAL_HW_VBALLOON_INFLATE_HOOK.lock();
        let set_actual_hook = *GLOBAL_HW_VBALLOON_SET_ACTUAL_HOOK.lock();
        let hw_hook_present = inflate_hook.is_some();

        let (use_real_dma, synth_start) = {
            let mut g = self.inner.lock();
            let cur = g.held_pages.len() as u32;
            if cur.saturating_add(count) > MAX_BALLOON_PAGES {
                return Err(Errno::Enomem);
            }
            let hw_online = g.hw_attached || hw_hook_present;
            let real_dma = hw_online && total_managed_frame_count() > 0;
            let base_seq = g.next_synth_seq;
            if !real_dma {
                g.next_synth_seq = g.next_synth_seq.wrapping_add(count);
            }
            (real_dma, base_seq)
        };

        let mut allocated = Vec::with_capacity(count as usize);
        let mut pfns = Vec::with_capacity(count as usize);
        for idx in 0..count {
            if use_real_dma {
                let page = DmaPage::alloc_zeroed().map_err(|_| Errno::Enomem)?;
                let pfn = (page.iova() >> VBALLOON_PFN_SHIFT) as u32;
                pfns.push(pfn);
                allocated.push(HeldBalloonFrame::RealDma { pfn, _page: page });
            } else {
                let pfn = SYNTHETIC_BALLOON_PFN_BASE.wrapping_add(synth_start.wrapping_add(idx));
                pfns.push(pfn);
                allocated.push(HeldBalloonFrame::Synthetic { pfn });
            }
        }

        if let Some(inflate_fn) = inflate_hook {
            if !inflate_fn(&pfns) {
                return Err(Errno::Eio);
            }
        }

        let new_actual = {
            let mut g = self.inner.lock();
            let cur = g.held_pages.len() as u32;
            if cur.saturating_add(count) > MAX_BALLOON_PAGES {
                return Err(Errno::Enomem);
            }
            g.held_pages.extend(allocated);
            g.snap.inflate_ops = g.snap.inflate_ops.saturating_add(1);
            let snap = g.sync_snapshot(hw_hook_present);
            self.telemetry_seqlock.write(snap);
            snap.cur_pages
        };

        if let Some(set_actual_fn) = set_actual_hook {
            let _ = set_actual_fn(new_actual);
        }
        Ok(count)
    }

    fn pop_and_release_pages(&self, max_to_pop: u32, is_jetsam_relief: bool) -> BsdResult<u32> {
        let deflate_hook = *GLOBAL_HW_VBALLOON_DEFLATE_HOOK.lock();
        let set_actual_hook = *GLOBAL_HW_VBALLOON_SET_ACTUAL_HOOK.lock();
        let hw_hook_present = has_hw_vballoon_pci();

        let (popped_frames, pfns, new_actual) = {
            let mut g = self.inner.lock();
            let cur_len = g.held_pages.len();
            let take = if is_jetsam_relief && max_to_pop == 0 {
                cur_len
            } else {
                (max_to_pop as usize).min(cur_len)
            };
            let mut popped = Vec::with_capacity(take);
            let mut pfn_list = Vec::with_capacity(take);
            for _ in 0..take {
                if let Some(frame) = g.held_pages.pop() {
                    pfn_list.push(frame.pfn());
                    popped.push(frame);
                }
            }
            if is_jetsam_relief {
                g.snap.jetsam_reliefs = g.snap.jetsam_reliefs.saturating_add(1);
            } else {
                g.snap.deflate_ops = g.snap.deflate_ops.saturating_add(1);
            }
            let snap = g.sync_snapshot(hw_hook_present);
            self.telemetry_seqlock.write(snap);
            (popped, pfn_list, snap.cur_pages)
        };

        if !pfns.is_empty() {
            if let Some(deflate_fn) = deflate_hook {
                let _ = deflate_fn(&pfns);
            }
            if let Some(set_actual_fn) = set_actual_hook {
                let _ = set_actual_fn(new_actual);
            }
        }

        let reclaimed_count = popped_frames.len() as u32;
        drop(popped_frames);
        Ok(reclaimed_count)
    }

    /// Deflates up to `count` held 4 KiB pages, notifying the PCIe VirtIO-Balloon `deflateq` hook
    /// (`MUST_TELL_HOST`-ordered) before dropping `DmaPage` frames back to the physical frame allocator.
    pub fn deflate_pages(&self, count: u32) -> BsdResult<u32> {
        if count == 0 {
            return Err(Errno::Einval);
        }
        self.pop_and_release_pages(count, false)
    }

    /// Reclaims `requested_pages` (or ALL active balloon pages when `requested_pages == 0`) under
    /// Darwin Jetsam memory pressure, returning the number of 4 KiB pages reclaimed to the guest.
    pub fn jetsam_relief(&self, requested_pages: u32) -> BsdResult<u32> {
        self.pop_and_release_pages(requested_pages, true)
    }

    /// Builds the 24-byte `VballoonInfoWire` descriptor for `VBALLOON_IOC_GET_INFO` (`0x4018_4201`).
    pub fn info_wire(&self) -> VballoonInfoWire {
        let hw_hook = has_hw_vballoon_pci();
        let g = self.inner.lock();
        let hw_online = u32::from(g.hw_attached || hw_hook);
        let cur_pages = g.held_pages.len() as u32;
        let reclaimed_bytes = (cur_pages as u64).saturating_mul(VBALLOON_PAGE_BYTES);
        VballoonInfoWire::new(
            hw_online,
            VIRTIO_BALLOON_VTD_DOMAIN,
            cur_pages,
            g.peak_pages,
            reclaimed_bytes,
        )
    }

    /// Encodes the 24-byte `VballoonInfoWire` payload for `VBALLOON_IOC_GET_INFO`.
    #[inline]
    pub fn encode_info_wire(&self) -> [u8; VBALLOON_INFO_WIRE_LEN] {
        self.info_wire().encode()
    }

    /// Reads the 24-byte `VballoonInfoWire` snapshot when `/dev/vballoon0` is read via `SYS_READ`.
    pub fn read_bytes(&self, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let wire = self.encode_info_wire();
        let take = dst.len().min(wire.len());
        dst[..take].copy_from_slice(&wire[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (VBALLOON_INFO_WIRE_LEN, true)
    }

    /// Handles Darwin character device `ioctl` commands on `/dev/vballoon0`:
    /// - `VBALLOON_IOC_GET_INFO` (`0x4018_4201`)
    /// - `VBALLOON_IOC_INFLATE_PAGES` (`0x8004_4202`)
    /// - `VBALLOON_IOC_DEFLATE_PAGES` (`0x8004_4203`)
    /// - `VBALLOON_IOC_JETSAM_RELIEF` (`0xC004_4204`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            VBALLOON_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.encode_info_wire();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            VBALLOON_IOC_INFLATE_PAGES => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VBALLOON_U32_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let _ = self.inflate_pages(count)?;
                Ok(0)
            }
            VBALLOON_IOC_DEFLATE_PAGES => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VBALLOON_U32_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let _ = self.deflate_pages(count)?;
                Ok(0)
            }
            VBALLOON_IOC_JETSAM_RELIEF => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VBALLOON_U32_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let requested = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let reclaimed = self.jetsam_relief(requested)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &reclaimed.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Alias matching `VirtioConsoleSubsystem::ioctl_dev_hvc0(cmd, arg_va, proc)` argument ordering.
    #[inline]
    pub fn ioctl_dev_vballoon0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> VballoonTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    /// Lock-free `SeqLock` sequence counter read.
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Lock-free `SeqLock`-backed telemetry summary for `sysctl [1, 165]` (`kern.virtio_balloon_summary`).
    pub fn telemetry_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_vballoon_pci();
        snap.format_sysctl_summary(hw_pci, seq)
    }
}
