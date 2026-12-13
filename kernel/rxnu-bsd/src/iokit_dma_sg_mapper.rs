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

pub use crate::iokit_dma_sg_mapper_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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
pub struct IoKitDmaSgMapperSubsystem {
    state: IrqRwLock<IoKitDmaSgMapperState>,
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
            state: IrqRwLock::new(IoKitDmaSgMapperState::new()),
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

    fn handle_gen_segments(&self, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = IoDmaSegmentGenWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if req.cmd_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .specs
            .iter()
            .position(|s| s.cmd_id == req.cmd_id)
            .ok_or(Errno::Enoent)?;

        if req.run0_byte_len == 0 {
            return Err(Errno::Einval);
        }

        let spec = st.specs[idx];
        let has_run1 = req.run1_byte_len > 0;

        // 1. Address width / 64-bit overflow audit (`addr_bits == 32` rejects `iova + len > 4 GiB`).
        if spec.addr_bits == IODMA_ADDR_BITS_32 {
            let r0_exceeds =
                (req.run0_iova_base as u128) + (req.run0_byte_len as u128) > (IODMA_BOUNDARY_4G as u128);
            let r1_exceeds = has_run1
                && ((req.run1_iova_base as u128) + (req.run1_byte_len as u128)
                    > (IODMA_BOUNDARY_4G as u128));
            if r0_exceeds || r1_exceeds {
                st.alignment_mask_rejects = st.alignment_mask_rejects.saturating_add(1);
                return Err(Errno::Einval);
            }
        } else {
            let r0_overflow = req.run0_iova_base.checked_add(req.run0_byte_len as u64).is_none();
            let r1_overflow =
                has_run1 && req.run1_iova_base.checked_add(req.run1_byte_len as u64).is_none();
            if r0_overflow || r1_overflow {
                st.alignment_mask_rejects = st.alignment_mask_rejects.saturating_add(1);
                return Err(Errno::Einval);
            }
        }

        // 2. Zero-bounce strict alignment audit (`IODMA_FLAG_ZERO_BOUNCE_STRICT`).
        if has_zero_bounce_strict(spec.flags) {
            let r0_ok = satisfies_zero_bounce_alignment(
                req.run0_iova_base,
                req.run0_byte_len,
                spec.alignment_bytes,
            );
            let r1_ok = !has_run1
                || satisfies_zero_bounce_alignment(
                    req.run1_iova_base,
                    req.run1_byte_len,
                    spec.alignment_bytes,
                );
            if !r0_ok || !r1_ok {
                st.alignment_mask_rejects = st.alignment_mask_rejects.saturating_add(1);
                return Err(Errno::Einval);
            }
        }

        // 3. Coalesce adjacent two-run IOVAs first, then split each logical span across 4 GiB & max_segment_size.
        let run0_len = req.run0_byte_len as u64;
        let run1_len = req.run1_byte_len as u64;
        let no_4g_cross = has_no_4g_cross(spec.flags);

        let (total_emitted, total_splits, merges_in_call, first_seg_len) =
            if has_run1 && req.run0_iova_base.wrapping_add(run0_len) == req.run1_iova_base {
                let merged_len = run0_len + run1_len;
                let (segs, splits, first_len) = split_logical_dma_span(
                    req.run0_iova_base,
                    merged_len,
                    no_4g_cross,
                    spec.max_segment_size,
                );
                (segs, splits, 1u32, first_len)
            } else if has_run1 {
                let (segs0, splits0, first_len0) = split_logical_dma_span(
                    req.run0_iova_base,
                    run0_len,
                    no_4g_cross,
                    spec.max_segment_size,
                );
                let (segs1, splits1, _) = split_logical_dma_span(
                    req.run1_iova_base,
                    run1_len,
                    no_4g_cross,
                    spec.max_segment_size,
                );
                (
                    segs0.saturating_add(segs1),
                    splits0.saturating_add(splits1),
                    0u32,
                    first_len0,
                )
            } else {
                let (segs0, splits0, first_len0) = split_logical_dma_span(
                    req.run0_iova_base,
                    run0_len,
                    no_4g_cross,
                    spec.max_segment_size,
                );
                (segs0, splits0, 0u32, first_len0)
            };

        if merges_in_call > 0 {
            st.coalesced_merges = st.coalesced_merges.saturating_add(merges_in_call as u64);
        }
        if total_splits > 0 {
            st.boundary_splits = st.boundary_splits.saturating_add(total_splits);
        }
        st.sg_lists_generated = st.sg_lists_generated.saturating_add(1);
        st.specs[idx].generations_count = st.specs[idx].generations_count.saturating_add(1);
        drop(st);

        req.out_emitted_segments = IoKitDmaSgMapperState::saturating_u32(total_emitted);
        req.out_coalesced_merges = merges_in_call;
        req.out_first_seg_len = IoKitDmaSgMapperState::saturating_u32(first_seg_len);

        arg_buf[..IODMASG_GEN_SEGMENTS_WIRE_LEN].copy_from_slice(&req.encode());
        Ok(IODMASG_GEN_SEGMENTS_WIRE_LEN)
    }

    /// Services VFS `/dev/iodmasg` user-VA `ioctl` calls on behalf of `proc`.
    pub fn ioctl_dev_iodmasg(
        &self,
        cmd: u64,
        arg_uptr: u64,
        proc: &Process,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            IODMASG_IOC_PREPARE_SPEC => IODMASG_PREPARE_SPEC_WIRE_LEN,
            IODMASG_IOC_GEN_SEGMENTS => IODMASG_GEN_SEGMENTS_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        if arg_uptr == 0 {
            return Err(Errno::Efault);
        }
        let mut raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg_uptr, wire_len)
            .map_err(Errno::from_kern_return)?;
        let euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, euid, cmd, &mut raw)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg_uptr, &raw[..wire_len])
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/iodmasg` character device status snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/iodmasg`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/iodmasg` newline-terminated human-readable character device status.
    pub fn format_status(&self) -> String {
        format!("iodmasg dev={} {}\n", DEV_IODMASG_PATH, self.format_summary())
    }

    /// Formats `sysctl kern.iokit_dma_sg_mapper_summary` (`[1, 284]`) exact summary string:
    /// `active_specs=<N> sg_lists_generated=<N> coalesced_merges=<N> boundary_splits=<N> alignment_mask_rejects=<N> perm_denials=<N>`
    pub fn format_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_specs={} sg_lists_generated={} coalesced_merges={} boundary_splits={} alignment_mask_rejects={} perm_denials={}",
            st.specs.len(),
            st.sg_lists_generated,
            st.coalesced_merges,
            st.boundary_splits,
            st.alignment_mask_rejects,
            st.perm_denials,
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase41Hub` sysctl conventions.
    #[inline]
    pub fn format_sysctl_summary(&self) -> String {
        self.format_summary()
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase41Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    /// Crash-safe process exit teardown: removes all `IODMACommand` specs owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        self.state.write().specs.retain(|s| s.owner_pid != pid);
    }

    /// Resets `IoKitDmaSgMapperSubsystem` registered specs and telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = IoKitDmaSgMapperState::new();
    }

    /// Returns a complete lock-consistent snapshot of `IoKitDmaSgMapperSubsystem`.
    #[inline]
    pub fn state_snapshot(&self) -> IoDmaSgMapperStateSnapshot {
        self.state.read().to_snapshot()
    }

    /// Returns a read-only snapshot of a registered spec by `cmd_id`, if present.
    pub fn spec_snapshot(&self, cmd_id: u32) -> Option<IoDmaCommandSpecSnapshot> {
        if cmd_id == 0 {
            return None;
        }
        self.state
            .read()
            .specs
            .iter()
            .find(|s| s.cmd_id == cmd_id)
            .map(IoDmaCommandSpecEntry::to_snapshot)
    }

    /// Returns snapshots of all currently registered `IODMACommand` specs.
    pub fn snapshot_all_specs(&self) -> Vec<IoDmaCommandSpecSnapshot> {
        self.state
            .read()
            .specs
            .iter()
            .map(IoDmaCommandSpecEntry::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_specs_count(&self) -> usize {
        self.state.read().specs.len()
    }

    #[inline]
    pub fn sg_lists_generated_count(&self) -> u64 {
        self.state.read().sg_lists_generated
    }

    #[inline]
    pub fn coalesced_merges_count(&self) -> u64 {
        self.state.read().coalesced_merges
    }

    #[inline]
    pub fn boundary_splits_count(&self) -> u64 {
        self.state.read().boundary_splits
    }

    #[inline]
    pub fn alignment_mask_rejects_count(&self) -> u64 {
        self.state.read().alignment_mask_rejects
    }

    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }
}
