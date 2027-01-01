#![forbid(unsafe_code)]

//! Stage M203 (`v39.3.0`) of Phase XLI — Darwin 24.2 IOKit `IODMACommand` /
//! `IOMultiVMAddrMapper` 64-Bit Scatter-Gather Segment Coalescer, `4 GiB` / `maxSegmentSize`
//! Boundary Splitter & Zero-Bounce Alignment Auditor (`/dev/iodmasg`):
//! - Bounded 64-entry (`IODMA_MAX_SPECS = 64`) `IODMACommand` specification registry supporting
//!   `32`-bit and `64`-bit addressing modes, power-of-two alignment constraints, `max_segment_size >= 4096`,
//!   and `suser`-gated `IODMA_FLAG_RAW_PHYS_BYPASS` (`caller_euid == 0`, else `Errno::Eperm` + `perm_denials`)
//! - `IODMASG_IOC_GEN_SEGMENTS` 32-bit `4 GiB` IOVA ceiling enforcement and `IODMA_FLAG_ZERO_BOUNCE_STRICT`
//!   base/length alignment auditor (`Errno::Einval` + `alignment_mask_rejects`)
//! - Adjacent two-run IOVA coalescer (`coalesced_merges`) followed by `O(1)` windowed `4 GiB`
//!   (`IODMA_FLAG_NO_4G_CROSS`) and `max_segment_size` boundary splitting (`boundary_splits`),
//!   crash-safe `on_process_exit(pid)` teardown, and `sysctl [1, 284]`
//!   (`kern.iokit_dma_sg_mapper_summary`).

#[path = "iokit_dma_sg_mapper_p65.rs"]
mod iokit_dma_sg_mapper_p65;

pub use crate::iokit_dma_sg_mapper_consts::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

#[path = "iokit_dma_sg_mapper_ext.rs"]
mod iokit_dma_sg_mapper_ext;





/// Process handle alias matching `BsdProcess` across VFS/syscall callers.
pub type Process = BsdProcess;

/// Global static `/dev/iodmasg` IOKit scatter-gather DMA mapper instance for kernel, VFS, and sysctl callers.
pub static GLOBAL_IOKIT_DMA_SG_MAPPER: IoKitDmaSgMapperSubsystem =
    IoKitDmaSgMapperSubsystem::new();

/// Read-only snapshot of an active `IODMACommand` scatter-gather specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoDmaCommandSpecSnapshot {
    pub cmd_id: u32,
    pub owner_pid: u32,
    pub addr_bits: u8,
    pub max_sg_entries: u8,
    pub flags: u16,
    pub alignment_bytes: u32,
    pub max_segment_size: u64,
    pub dma_tag_cookie: u64,
    pub generations_count: u64,
}

/// Complete lock-consistent telemetry snapshot of `IoKitDmaSgMapperSubsystem`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoDmaSgMapperStateSnapshot {
    pub active_specs: usize,
    pub sg_lists_generated: u64,
    pub coalesced_merges: u64,
    pub boundary_splits: u64,
    pub alignment_mask_rejects: u64,
    pub perm_denials: u64,
}

#[derive(Clone, Copy, Debug)]
struct IoDmaCommandSpecEntry {
    cmd_id: u32,
    owner_pid: u32,
    addr_bits: u8,
    max_sg_entries: u8,
    flags: u16,
    alignment_bytes: u32,
    max_segment_size: u64,
    dma_tag_cookie: u64,
    generations_count: u64,
}

impl IoDmaCommandSpecEntry {
    #[inline]
    const fn to_snapshot(&self) -> IoDmaCommandSpecSnapshot {
        IoDmaCommandSpecSnapshot {
            cmd_id: self.cmd_id,
            owner_pid: self.owner_pid,
            addr_bits: self.addr_bits,
            max_sg_entries: self.max_sg_entries,
            flags: self.flags,
            alignment_bytes: self.alignment_bytes,
            max_segment_size: self.max_segment_size,
            dma_tag_cookie: self.dma_tag_cookie,
            generations_count: self.generations_count,
        }
    }
}

struct IoKitDmaSgMapperState {
    sg_lists_generated: u64,
    coalesced_merges: u64,
    boundary_splits: u64,
    alignment_mask_rejects: u64,
    perm_denials: u64,
    specs: Vec<IoDmaCommandSpecEntry>,
}

impl IoKitDmaSgMapperState {
    const fn new() -> Self {
        Self {
            sg_lists_generated: 0,
            coalesced_merges: 0,
            boundary_splits: 0,
            alignment_mask_rejects: 0,
            perm_denials: 0,
            specs: Vec::new(),
        }
    }

    #[inline]
    const fn saturating_u32(val: u64) -> u32 {
        if val > (u32::MAX as u64) {
            u32::MAX
        } else {
            val as u32
        }
    }

    #[inline]
    fn to_snapshot(&self) -> IoDmaSgMapperStateSnapshot {
        IoDmaSgMapperStateSnapshot {
            active_specs: self.specs.len(),
            sg_lists_generated: self.sg_lists_generated,
            coalesced_merges: self.coalesced_merges,
            boundary_splits: self.boundary_splits,
            alignment_mask_rejects: self.alignment_mask_rejects,
            perm_denials: self.perm_denials,
        }
    }
}

/// Splits a single non-empty logical DMA span `[span_base, span_base + span_len)` across `4 GiB`
/// (`0x1_0000_0000`) boundaries (when `no_4g_cross` is `true`) and into segments `<= max_seg_size`,
/// returning `(emitted_segments, boundary_splits_beyond_one, first_segment_byte_len)`.
#[inline]
fn split_logical_dma_span(
    span_base: u64,
    span_len: u64,
    no_4g_cross: bool,
    max_seg_size: u64,
) -> (u64, u64, u64) {
    let mut cur = span_base;
    let mut rem = span_len;
    let mut span_segs: u64 = 0;
    let mut first_seg_len: u64 = 0;

    while rem > 0 {
        let window_len = if no_4g_cross {
            let to_4g = IODMA_BOUNDARY_4G - (cur & IODMA_BOUNDARY_4G_OFFSET_MASK);
            rem.min(to_4g)
        } else {
            rem
        };

        let first_in_window = window_len.min(max_seg_size);
        if span_segs == 0 {
            first_seg_len = first_in_window;
        }
        let segs_in_window = window_len.div_ceil(max_seg_size);
        span_segs = span_segs.saturating_add(segs_in_window);
        cur = cur.wrapping_add(window_len);
        rem -= window_len;
    }

    let splits = span_segs.saturating_sub(1);
    (span_segs, splits, first_seg_len)
}

/// Kernel-wide Stage M203 (`v39.3.0`) Darwin 24.2 IOKit `IODMACommand` /
/// `IOMultiVMAddrMapper` 64-Bit Scatter-Gather Segment Coalescer, `4 GiB` / `maxSegmentSize`
/// Boundary Splitter & Zero-Bounce Alignment Auditor (`/dev/iodmasg`).

struct ActiveTrackedLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: IrqRwWriteGuard<'a, T>,
    active_pid_items: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active_pid_items
            .store((self.count_fn)(&self.guard), Ordering::Release);
    }
}

impl<T> ActiveTrackedLock<T> {
    #[inline]
    const fn new(inner: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: self.inner.write(),
            active_pid_items: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

#[inline]
fn count_active_pid_items(st: &IoKitDmaSgMapperState) -> usize {
    st.specs.len()
}

pub struct IoKitDmaSgMapperSubsystem {
    state: ActiveTrackedLock<IoKitDmaSgMapperState>,
}

impl Default for IoKitDmaSgMapperSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IoKitDmaSgMapperSubsystem {
    /// Const-constructible `IoKitDmaSgMapperSubsystem` with an empty DMA spec table and zeroed counters.
    pub const fn new() -> Self {
        Self {
            state: ActiveTrackedLock::new(IoKitDmaSgMapperState::new(), count_active_pid_items),
        }
    }

    /// Dispatches `/dev/iodmasg` buffer-oriented `ioctl` commands:
    /// - `IODMASG_IOC_PREPARE_SPEC` (`0xC030_4401`, `48` bytes): create/update or complete/release
    ///   an `IODMACommand` scatter-gather specification.
    /// - `IODMASG_IOC_GEN_SEGMENTS` (`0xC028_4402`, `40` bytes): validate 32/64-bit bounds and
    ///   zero-bounce alignment, coalesce adjacent runs, and split across `4 GiB` & `max_segment_size`.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            IODMASG_IOC_PREPARE_SPEC => {
                let mut req = IoDmaCommandSpecWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    IODMA_OP_CREATE_SPEC => {
                        self.handle_create_spec(caller_pid, caller_euid, &mut req)?;
                    }
                    IODMA_OP_COMPLETE_RELEASE => {
                        self.handle_complete_release(caller_pid, caller_euid, &mut req)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..IODMASG_PREPARE_SPEC_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(IODMASG_PREPARE_SPEC_WIRE_LEN)
            }
            IODMASG_IOC_GEN_SEGMENTS => self.handle_gen_segments(arg_buf),
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_create_spec(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoDmaCommandSpecWire,
    ) -> BsdResult<()> {
        if req.cmd_id == 0
            || !is_valid_dma_addr_bits(req.addr_bits)
            || !is_valid_dma_spec_flags(req.flags)
            || !is_valid_dma_alignment(req.alignment_bytes)
            || !is_valid_max_segment_size(req.max_segment_size)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if requires_raw_phys_suser(req.flags) && caller_euid != 0 {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        if let Some(idx) = st.specs.iter().position(|s| s.cmd_id == req.cmd_id) {
            let owner = st.specs[idx].owner_pid;
            if owner != 0 && owner != caller_pid && caller_euid != 0 {
                st.perm_denials = st.perm_denials.saturating_add(1);
                return Err(Errno::Eperm);
            }
            let prev_gens = st.specs[idx].generations_count;
            let effective_owner = if owner != 0 { owner } else { caller_pid };
            st.specs[idx] = IoDmaCommandSpecEntry {
                cmd_id: req.cmd_id,
                owner_pid: effective_owner,
                addr_bits: req.addr_bits,
                max_sg_entries: req.max_sg_entries,
                flags: req.flags,
                alignment_bytes: req.alignment_bytes,
                max_segment_size: req.max_segment_size,
                dma_tag_cookie: req.dma_tag_cookie,
                generations_count: prev_gens,
            };
        } else {
            if st.specs.len() >= IODMA_MAX_SPECS {
                return Err(Errno::Enomem);
            }
            st.specs.push(IoDmaCommandSpecEntry {
                cmd_id: req.cmd_id,
                owner_pid: caller_pid,
                addr_bits: req.addr_bits,
                max_sg_entries: req.max_sg_entries,
                flags: req.flags,
                alignment_bytes: req.alignment_bytes,
                max_segment_size: req.max_segment_size,
                dma_tag_cookie: req.dma_tag_cookie,
                generations_count: 0,
            });
        }

        req.out_active_specs = st.specs.len() as u32;
        req.out_status = IODMA_STATUS_OK;
        req.out_total_generations = st.sg_lists_generated;
        Ok(())
    }

    fn handle_complete_release(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoDmaCommandSpecWire,
    ) -> BsdResult<()> {
        if req.cmd_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .specs
            .iter()
            .position(|s| s.cmd_id == req.cmd_id)
            .ok_or(Errno::Enoent)?;

        let owner = st.specs[idx].owner_pid;
        if owner != 0 && owner != caller_pid && caller_euid != 0 {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        st.specs.remove(idx);
        req.out_active_specs = st.specs.len() as u32;
        req.out_status = IODMA_STATUS_OK;
        req.out_total_generations = st.sg_lists_generated;
        Ok(())
    }
}
