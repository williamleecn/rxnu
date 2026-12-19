#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `iokit_iomem_pool.rs`.

use super::*;

impl IoKitIoMemPoolSubsystem {
    pub(crate) fn handle_release_desc(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoBufferPoolAllocSliceWire,
    ) -> BsdResult<()> {
        if req.desc_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .descs
            .iter()
            .position(|d| d.desc_id == req.desc_id_in)
            .ok_or(Errno::Enoent)?;

        if st.descs[idx].owner_pid != caller_pid && caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        if st.descs[idx].pinned || st.descs[idx].child_count > 0 {
            st.guard_denials = st.guard_denials.saturating_add(1);
            return Err(Errno::Ebusy);
        }

        let removed = st.descs.remove(idx);
        if removed.parent_desc_id != 0 {
            if let Some(parent) = st
                .descs
                .iter_mut()
                .find(|d| d.desc_id == removed.parent_desc_id)
            {
                parent.child_count = parent.child_count.saturating_sub(1);
            }
        }

        req.out_desc_id = removed.desc_id;
        req.out_active_descs = st.descs.len() as u32;
        req.out_iova_base = removed.iova_base;
        Ok(())
    }

    pub(crate) fn handle_dma_prepare_pin(&self, req: &mut IoDmaCommandSegmentWire) -> BsdResult<()> {
        if req.desc_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .descs
            .iter()
            .position(|d| d.desc_id == req.desc_id)
            .ok_or(Errno::Enoent)?;

        if !is_valid_dma_align_mask(req.align_mask) || req.max_seg_len < IOMPOOL_MIN_DMA_SEG_LEN {
            return Err(Errno::Einval);
        }

        let desc_iova = st.descs[idx].iova_base;
        let desc_len = st.descs[idx].length_bytes;
        if !is_iova_aligned(desc_iova, req.align_mask) {
            return Err(Errno::Einval);
        }

        st.descs[idx].pinned = true;
        st.dma_prepares = st.dma_prepares.saturating_add(1);
        let (seg0_len, seg_count) = compute_dma_segments(desc_len, req.max_seg_len);

        req.out_seg0_iova = desc_iova;
        req.out_seg0_len = seg0_len;
        req.out_segment_count = seg_count;
        req.out_pinned_descs = st.pinned_count() as u32;
        Ok(())
    }

    pub(crate) fn handle_dma_complete_unpin(&self, req: &mut IoDmaCommandSegmentWire) -> BsdResult<()> {
        if req.desc_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .descs
            .iter()
            .position(|d| d.desc_id == req.desc_id)
            .ok_or(Errno::Enoent)?;

        if !st.descs[idx].pinned {
            return Err(Errno::Einval);
        }

        st.descs[idx].pinned = false;
        let desc_iova = st.descs[idx].iova_base;

        req.out_seg0_iova = desc_iova;
        req.out_seg0_len = 0;
        req.out_segment_count = 0;
        req.out_pinned_descs = st.pinned_count() as u32;
        Ok(())
    }
}
