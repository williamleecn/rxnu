#![forbid(unsafe_code)]

//! SPTM Physical Frame Ownership Bind, Cross-Domain Retype State Machine, & IOMMU DMA Unpin (`TXM_IOC_BIND_RETYPE`).

use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};

use super::*;

impl TxmDomainGuardV40Subsystem {
    /// Executes `TXM_IOC_BIND_RETYPE` (`BIND_FRAME = 1`, `RETYPE_FRAME = 2`, `UNPIN_DMA = 3`):
    /// - `TXM_OP_BIND_FRAME (1)`: validates `caller_pid != 0`, `frame_id != 0`, `target_type` in `1..=4`,
    ///   4 KiB-aligned non-zero `phys_addr`, `vtd_domain <= 41` (and for `IOMMU_DMA_PINNED`,
    ///   `vtd_domain` in `1..=41` & `pin_count >= 1`) (`Einval`); enforces `caller_euid == 0` for
    ///   `KERNEL_RO_PTABLE` and physical frame / `frame_id` exclusivity (`Eperm` + `txm_retype_traps`);
    ///   enforces `TXM_MAX_ACTIVE_FRAMES` (`64`, `Enomem`); returns `(token64, active_frames, traps)`.
    /// - `TXM_OP_RETYPE_FRAME (2)`: validates `caller_pid != 0`, `frame_id != 0`, `target_type <= 4`,
    ///   4 KiB-aligned `phys_addr` (`Einval`); traps (`Eperm` + `txm_retype_traps`) on unknown frame,
    ///   non-owner (unless root), mismatched `phys_addr`, forged `in_ownership_token64`, `pin_count > 0`,
    ///   or direct cross-domain `Typed -> Typed` (`target_type != SPTM_FRAME_FREE_UNTYPED`); on valid
    ///   `Typed (pin_count == 0) -> FREE_UNTYPED (0)`, frees slot and increments `valid_retypes`.
    /// - `TXM_OP_UNPIN_DMA (3)`: clears `pin_count = 0` on an owned `IOMMU_DMA_PINNED` frame given valid
    ///   `in_ownership_token64`; traps (`Eperm` + `txm_retype_traps`) on forged token, non-owner, or non-DMA frame.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_retype_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        op: u32,
        frame_id: u32,
        target_type: u8,
        pin_count: u8,
        vtd_domain: u16,
        flags: u32,
        phys_addr: u64,
        in_ownership_token64: u64,
    ) -> BsdResult<(u64, u32, u32)> {
        if caller_pid == 0 || frame_id == 0 || !is_valid_txm_op(op) {
            return Err(Errno::Einval);
        }

        match op {
            TXM_OP_BIND_FRAME => {
                if !is_valid_typed_sptm_frame(target_type)
                    || !is_page_aligned_nonzero_pa(phys_addr)
                    || vtd_domain > TXM_MAX_VTD_DOMAIN
                {
                    return Err(Errno::Einval);
                }
                if target_type == SPTM_FRAME_IOMMU_DMA_PINNED
                    && (vtd_domain == 0 || pin_count == 0)
                {
                    return Err(Errno::Einval);
                }
                if target_type == SPTM_FRAME_KERNEL_RO_PTABLE && caller_euid != 0 {
                    let traps = self.txm_retype_traps.fetch_add(1, Ordering::Relaxed) + 1;
                    let _ = traps;
                    return Err(Errno::Eperm);
                }

                let (tok, active_cnt) = {
                    let mut tbl = self.table.write();
                    if tbl
                        .active_frames
                        .iter()
                        .any(|r| r.frame_id == frame_id || r.phys_addr == phys_addr)
                    {
                        drop(tbl);
                        self.txm_retype_traps.fetch_add(1, Ordering::Relaxed);
                        return Err(Errno::Eperm);
                    }
                    if tbl.active_frames.len() >= TXM_MAX_ACTIVE_FRAMES {
                        return Err(Errno::Enomem);
                    }
                    tbl.next_seq = tbl.next_seq.wrapping_add(1).max(1);
                    let seq = tbl.next_seq;
                    let token = siphash24_txm_ownership_token(
                        tbl.boot_k0,
                        tbl.boot_k1,
                        caller_pid,
                        frame_id,
                        phys_addr,
                        target_type,
                        vtd_domain,
                        seq,
                    );
                    tbl.active_frames.push(SptmFrameRecord {
                        owner_pid: caller_pid,
                        frame_id,
                        frame_type: target_type,
                        pin_count,
                        vtd_domain,
                        flags,
                        phys_addr,
                        bind_seq: seq,
                        ownership_token64: token,
                    });
                    (token, tbl.active_frames.len() as u32)
                };

                self.frames_bound.fetch_add(1, Ordering::Relaxed);
                Ok((tok, active_cnt, self.txm_retype_traps_count() as u32))
            }
            TXM_OP_RETYPE_FRAME => {
                if !is_valid_sptm_frame_type(target_type)
                    || !is_page_aligned_pa(phys_addr)
                    || vtd_domain > TXM_MAX_VTD_DOMAIN
                {
                    return Err(Errno::Einval);
                }

                let active_after = {
                    let mut tbl = self.table.write();
                    if let Some(idx) = tbl
                        .active_frames
                        .iter()
                        .position(|r| r.frame_id == frame_id)
                    {
                        let rec = tbl.active_frames[idx];
                        let expected_tok = siphash24_txm_ownership_token(
                            tbl.boot_k0,
                            tbl.boot_k1,
                            rec.owner_pid,
                            rec.frame_id,
                            rec.phys_addr,
                            rec.frame_type,
                            rec.vtd_domain,
                            rec.bind_seq,
                        );
                        let owner_ok = rec.owner_pid == caller_pid || caller_euid == 0;
                        let pa_ok =
                            phys_addr == 0 || constant_time_u64_eq(phys_addr, rec.phys_addr);
                        let tok_ok = constant_time_ownership_token_match(
                            rec.ownership_token64,
                            in_ownership_token64,
                            expected_tok,
                        );
                        let unpinned_ok = rec.pin_count == 0;
                        let target_free_ok = target_type == SPTM_FRAME_FREE_UNTYPED;

                        if owner_ok && pa_ok && tok_ok && unpinned_ok && target_free_ok {
                            tbl.active_frames.remove(idx);
                            Some(tbl.active_frames.len() as u32)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };

                match active_after {
                    Some(cnt) => {
                        self.valid_retypes.fetch_add(1, Ordering::Relaxed);
                        Ok((0, cnt, self.txm_retype_traps_count() as u32))
                    }
                    None => {
                        self.txm_retype_traps.fetch_add(1, Ordering::Relaxed);
                        Err(Errno::Eperm)
                    }
                }
            }
            TXM_OP_UNPIN_DMA => {
                if !is_page_aligned_pa(phys_addr) {
                    return Err(Errno::Einval);
                }

                let unpin_res = {
                    let mut tbl = self.table.write();
                    if let Some(idx) = tbl
                        .active_frames
                        .iter()
                        .position(|r| r.frame_id == frame_id)
                    {
                        let rec = tbl.active_frames[idx];
                        let expected_tok = siphash24_txm_ownership_token(
                            tbl.boot_k0,
                            tbl.boot_k1,
                            rec.owner_pid,
                            rec.frame_id,
                            rec.phys_addr,
                            rec.frame_type,
                            rec.vtd_domain,
                            rec.bind_seq,
                        );
                        let owner_ok = rec.owner_pid == caller_pid || caller_euid == 0;
                        let pa_ok =
                            phys_addr == 0 || constant_time_u64_eq(phys_addr, rec.phys_addr);
                        let tok_ok = constant_time_ownership_token_match(
                            rec.ownership_token64,
                            in_ownership_token64,
                            expected_tok,
                        );
                        let dma_type_ok = rec.frame_type == SPTM_FRAME_IOMMU_DMA_PINNED;

                        if owner_ok && pa_ok && tok_ok && dma_type_ok {
                            tbl.active_frames[idx].pin_count = 0;
                            Some((rec.ownership_token64, tbl.active_frames.len() as u32))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };

                match unpin_res {
                    Some((tok, cnt)) => Ok((tok, cnt, self.txm_retype_traps_count() as u32)),
                    None => {
                        self.txm_retype_traps.fetch_add(1, Ordering::Relaxed);
                        Err(Errno::Eperm)
                    }
                }
            }
            _ => Err(Errno::Einval),
        }
    }
}
