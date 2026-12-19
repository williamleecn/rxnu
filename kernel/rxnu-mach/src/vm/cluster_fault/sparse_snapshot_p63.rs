#![forbid(unsafe_code)]

//! `O(resident)` Sparse Copy-Remap Snapshot (`SparseFileSlice`, `SparseVmCopySnapshot`) for `mach_vm_remap`.

use super::*;

/// Lazy file slice captured during a `mach_vm_remap(..., copy = TRUE)` snapshot.
pub struct SparseFileSlice {
    pub rel_off: usize,
    pub len: usize,
    pub source: Arc<dyn FilePageSource>,
    pub file_offset: u64,
    pub valid_bytes: u64,
}

/// O(resident) sparse snapshot for `mach_vm_remap` / `mach_vm_remap_new` (`copy == true`),
/// avoiding kernel-heap OOM and zero-page storms when `CoreSymbolication` (`CSCppTaskMemory`)
/// copy-remaps multi-hundred-MiB `MALLOC_NANO` / `STACK` / `dyld` VM regions.
pub struct SparseVmCopySnapshot {
    pub aligned_span: usize,
    pub file_slices: Vec<SparseFileSlice>,
    pub dirty_pages: Vec<(usize, Box<[u8; PAGE_SIZE]>)>,
}

impl TaskVmSpace {
    pub fn export_sparse_copy_snapshot(
        &mut self,
        start_page: u64,
        span: usize,
    ) -> Result<(VmProt, SparseVmCopySnapshot), KernReturn> {
        if span == 0 || (start_page & 0xFFFu64) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let aligned_span = align_up_page(span);
        let end_va = start_page
            .checked_add(aligned_span as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if start_page == 0 || end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        let mut segments: Vec<(u64, u64, VmProt, VmaSource)> = Vec::new();
        let mut cur = start_page;
        let mut saw_any_non_none = false;
        let mut min_prot = VmProt { readable: true, writable: true, executable: true };
        while cur < end_va {
            let Some(vma) = self.find_vma_containing(cur) else {
                return Err(KernReturn::InvalidAddress);
            };
            let ov_end = vma.end_vaddr().min(end_va);
            if !vma.prot.is_none() {
                if !vma.prot.readable && !vma.prot.executable {
                    return Err(KernReturn::ProtectionFailure);
                }
                saw_any_non_none = true;
                min_prot.readable &= vma.prot.readable;
                min_prot.writable &= vma.prot.writable;
                min_prot.executable &= vma.prot.executable;
            } else {
                min_prot = VmProt::NONE;
            }
            segments.push((cur, ov_end, vma.prot, vma.source.clone()));
            cur = ov_end;
        }
        if !saw_any_non_none {
            return Ok((
                VmProt::NONE,
                SparseVmCopySnapshot {
                    aligned_span,
                    file_slices: Vec::new(),
                    dirty_pages: Vec::new(),
                },
            ));
        }
        if min_prot.writable && min_prot.executable {
            min_prot.executable = false;
        }

        let mut file_slices = Vec::new();
        let mut dirty_pages = Vec::new();
        for (ov_start, ov_end, seg_prot, src_kind) in segments {
            if seg_prot.is_none() {
                continue;
            }
            match src_kind {
                VmaSource::AnonymousZero => {
                    let res_vas: Vec<u64> =
                        self.resident.range(ov_start..ov_end).map(|(&va, _)| va).collect();
                    for pva in res_vas {
                        let mut buf = [0u8; PAGE_SIZE];
                        self.read_user_into(pva, &mut buf)?;
                        if buf.iter().any(|&b| b != 0) {
                            dirty_pages.push(((pva - start_page) as usize, Box::new(buf)));
                        }
                    }
                }
                VmaSource::LazyFile { source, file_offset, valid_bytes } => {
                    let vma_base = self
                        .find_vma_containing(ov_start)
                        .map_or(ov_start, |v| v.start_vaddr);
                    let delta = ov_start.saturating_sub(vma_base);
                    let ov_len = (ov_end - ov_start) as usize;
                    file_slices.push(SparseFileSlice {
                        rel_off: (ov_start - start_page) as usize,
                        len: ov_len,
                        source,
                        file_offset: file_offset.saturating_add(delta),
                        valid_bytes: valid_bytes.saturating_sub(delta).min(ov_len as u64),
                    });
                    let res_vas: Vec<u64> =
                        self.resident.range(ov_start..ov_end).map(|(&va, _)| va).collect();
                    for pva in res_vas {
                        let mut buf = [0u8; PAGE_SIZE];
                        self.read_user_into(pva, &mut buf)?;
                        dirty_pages.push(((pva - start_page) as usize, Box::new(buf)));
                    }
                }
                VmaSource::StaticBuffer { .. } | VmaSource::DriverSharedPhys { .. } => {
                    let mut pva = ov_start;
                    while pva < ov_end {
                        let mut buf = [0u8; PAGE_SIZE];
                        self.read_user_into(pva, &mut buf)?;
                        if buf.iter().any(|&b| b != 0) {
                            dirty_pages.push(((pva - start_page) as usize, Box::new(buf)));
                        }
                        pva += PAGE_SIZE as u64;
                    }
                }
            }
        }
        Ok((
            min_prot,
            SparseVmCopySnapshot {
                aligned_span,
                file_slices,
                dirty_pages,
            },
        ))
    }

    pub fn import_sparse_copy_snapshot(
        &mut self,
        dst_page_hint: u64,
        anywhere: bool,
        overwrite: bool,
        mask: u64,
        cur_prot: VmProt,
        snapshot: SparseVmCopySnapshot,
    ) -> Result<u64, KernReturn> {
        if cur_prot.is_none() && snapshot.file_slices.is_empty() && snapshot.dirty_pages.is_empty()
        {
            return self.map_mach_vm_anonymous_lazy(
                dst_page_hint,
                anywhere,
                overwrite,
                snapshot.aligned_span,
                mask,
                VmProt::NONE,
            );
        }
        let needs_rw_stage = !snapshot.dirty_pages.is_empty() && cur_prot != VmProt::RW;
        let init_prot = if needs_rw_stage { VmProt::RW } else { cur_prot };
        let va = self.map_mach_vm_anonymous_lazy(
            dst_page_hint,
            anywhere,
            overwrite,
            snapshot.aligned_span,
            mask,
            init_prot,
        )?;
        for fs in snapshot.file_slices {
            let fs_prot = if needs_rw_stage { VmProt::RW } else { cur_prot };
            self.map_mmap_file_lazy(
                va + (fs.rel_off as u64),
                true,
                fs.len,
                fs_prot,
                fs.source,
                fs.file_offset,
                fs.valid_bytes,
            )?;
        }
        for (rel_off, page_box) in snapshot.dirty_pages {
            self.write_user_bytes(va + (rel_off as u64), &page_box[..])?;
        }
        if needs_rw_stage {
            self.mprotect_region(va, snapshot.aligned_span, cur_prot)?;
        }
        Ok(va)
    }
}
