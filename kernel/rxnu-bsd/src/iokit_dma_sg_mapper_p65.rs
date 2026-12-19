#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `iokit_dma_sg_mapper.rs`.

use super::*;

impl IoKitDmaSgMapperSubsystem {
    pub(crate) fn handle_gen_segments(&self, arg_buf: &mut [u8]) -> BsdResult<usize> {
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
}
