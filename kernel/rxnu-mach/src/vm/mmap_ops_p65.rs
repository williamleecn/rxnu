#![forbid(unsafe_code)]

use super::*;

impl TaskVmSpace {
    pub fn map_mmap_file_lazy(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
        source: Arc<dyn FilePageSource>,
        file_offset: u64,
        valid_bytes: u64,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 || (file_offset & 0xFFF) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let _ = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let target_va = self.resolve_mmap_target_va(addr_hint, fixed_overwrite, aligned_size)?;

        let cid = source.cache_id();
        let avail_in_file = source.file_len().saturating_sub(file_offset);
        let clamped_valid = valid_bytes.min(avail_in_file).min(aligned_size as u64);

        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                user_tag: 0,
                source: VmaSource::LazyFile {
                    source,
                    file_offset,
                    valid_bytes: clamped_valid,
                },
            },
        );

        if self.eager_cached_prefault && !prot.is_none() && cid != 0 && clamped_valid > 0 {
            self.install_eager_mmap_cached_pages(target_va, prot, cid, file_offset, clamped_valid);
        }

        Ok(target_va)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_mmap_shared_shm(
        &mut self,
        addr_hint: u64,
        fixed_overwrite: bool,
        size_bytes: usize,
        prot: VmProt,
        file_offset: u64,
        phys_addrs: Arc<Vec<u64>>,
        keep_alive_frames: Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    ) -> Result<u64, KernReturn> {
        let (perms, aligned_size, base_index, needed_pages) = self.validate_shared_slice_bounds(
            size_bytes,
            prot,
            file_offset,
            &phys_addrs,
            &sim_rw_pages,
        )?;
        let target_va = self.resolve_mmap_target_va(addr_hint, fixed_overwrite, aligned_size)?;
        self.install_shared_pages_vma(
            target_va,
            size_bytes,
            aligned_size,
            prot,
            perms,
            base_index,
            needed_pages,
            phys_addrs,
            keep_alive_frames,
            sim_rw_pages,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_shared_pages_aligned(
        &mut self,
        addr_hint: u64,
        anywhere: bool,
        align_mask: u64,
        size_bytes: usize,
        prot: VmProt,
        file_offset: u64,
        phys_addrs: Arc<Vec<u64>>,
        keep_alive_frames: Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    ) -> Result<u64, KernReturn> {
        let (perms, aligned_size, base_index, needed_pages) = self.validate_shared_slice_bounds(
            size_bytes,
            prot,
            file_offset,
            &phys_addrs,
            &sim_rw_pages,
        )?;
        let eff_mask = Self::normalize_align_mask(align_mask);
        let target_va = if !anywhere {
            let page_va = addr_hint & !0xFFFu64;
            if page_va == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            self.check_no_overlap(page_va, aligned_size)?;
            page_va
        } else if addr_hint != 0
            && (addr_hint & eff_mask) == 0
            && self.check_no_overlap(addr_hint, aligned_size).is_ok()
        {
            addr_hint
        } else {
            self.reserve_va_range_aligned(aligned_size, eff_mask)?
        };
        self.flush_deferred_tlb_if_overlaps(target_va, aligned_size);

        self.install_shared_pages_vma(
            target_va,
            size_bytes,
            aligned_size,
            prot,
            perms,
            base_index,
            needed_pages,
            phys_addrs,
            keep_alive_frames,
            sim_rw_pages,
        )
    }
}
