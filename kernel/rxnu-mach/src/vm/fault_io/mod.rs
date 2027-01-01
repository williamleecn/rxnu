#![forbid(unsafe_code)]

//! `TaskVmSpace` Demand-Paging `#PF` Resolver, Borrowed-RO CoW Split, Shared Slice Installer & Direct-Phys User Copy I/O.

use super::*;

mod user_copy_map;

use core::sync::atomic::AtomicUsize;

/// Number of 64B-cache-line-aligned shards backing `SIM_DRIVER_PHYS_PAGES`.
pub(super) const SIM_DRV_PHYS_SHARDS: usize = 16;
const SIM_DRV_PHYS_PER_SHARD_CAP: usize = 8192 / SIM_DRV_PHYS_SHARDS;

#[repr(align(64))]
struct SimDrvPhysShard {
    inner: rxnu_hal::sync::IrqRwLock<BTreeMap<u64, Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>,
}

impl SimDrvPhysShard {
    const fn new() -> Self {
        Self { inner: rxnu_hal::sync::IrqRwLock::new(BTreeMap::new()) }
    }
}

#[inline]
fn splitmix64_sim_drv(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn sim_drv_shard_index(pa: u64) -> usize {
    (splitmix64_sim_drv(pa >> 12) as usize) & (SIM_DRV_PHYS_SHARDS - 1)
}

static SIM_DRIVER_PHYS_PAGES: [SimDrvPhysShard; SIM_DRV_PHYS_SHARDS] =
    [const { SimDrvPhysShard::new() }; SIM_DRV_PHYS_SHARDS];
static ACTIVE_SIM_DRV_PAGES: AtomicUsize = AtomicUsize::new(0);

#[inline]
#[allow(dead_code)]
pub(super) fn active_sim_driver_pages() -> usize {
    ACTIVE_SIM_DRV_PAGES.load(Ordering::Acquire)
}

pub(super) fn lookup_or_create_sim_driver_page(pa: u64) -> Arc<IrqSpinLock<[u8; PAGE_SIZE]>> {
    let shard = &SIM_DRIVER_PHYS_PAGES[sim_drv_shard_index(pa)].inner;
    if let Some(existing) = shard.read().get(&pa) {
        return Arc::clone(existing);
    }
    let mut g = shard.write();
    if let Some(existing) = g.get(&pa) {
        return Arc::clone(existing);
    }
    if g.len() >= SIM_DRV_PHYS_PER_SHARD_CAP {
        if let Some(&first_k) = g.keys().next() {
            g.remove(&first_k);
            ACTIVE_SIM_DRV_PAGES.fetch_sub(1, Ordering::Release);
        }
    }
    let page = Arc::new(IrqSpinLock::new([0u8; PAGE_SIZE]));
    g.insert(pa, Arc::clone(&page));
    ACTIVE_SIM_DRV_PAGES.fetch_add(1, Ordering::Release);
    page
}

pub(super) fn copy_phys_page(src_pa: u64, dst_pa: u64) -> Result<(), KernReturn> {
    let mut orig = [0u8; PAGE_SIZE];
    if rxnu_hal::mm::copy_from_phys(src_pa, &mut orig).is_err() {
        KERNEL_PMAP
            .copy_from_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + src_pa, &mut orig)
            .map_err(|_| KernReturn::Failure)?;
    }
    if rxnu_hal::mm::copy_to_phys(dst_pa, &orig).is_err() {
        KERNEL_PMAP
            .copy_to_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + dst_pa, &orig)
            .map_err(|_| KernReturn::Failure)?;
    }
    Ok(())
}

impl TaskVmSpace {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn install_shared_pages_vma(
        &mut self,
        target_va: u64,
        size_bytes: usize,
        aligned_size: usize,
        prot: VmProt,
        perms: PagePerms,
        base_index: usize,
        needed_pages: usize,
        phys_addrs: Arc<Vec<u64>>,
        keep_alive_frames: Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    ) -> Result<u64, KernReturn> {
        let is_hw = self.uses_hardware_pmap();
        let mapped_in_pmap = is_hw && !prot.is_none();
        if mapped_in_pmap {
            let slice = &phys_addrs[base_index..base_index + needed_pages];
            self.pmap_mode
                .map_4k_slice(target_va, slice, perms)
                .map_err(|_| KernReturn::ResourceShortage)?;
            for (i, &pa) in slice.iter().enumerate() {
                let page_va = target_va + (i as u64) * (PAGE_SIZE as u64);
                self.resident.insert(
                    page_va,
                    ResidentPage::ExternalPhys { phys_addr: pa, writable: prot.writable },
                );
            }
        } else if !is_hw && !prot.is_none() {
            if let Some(ref sim_vec) = sim_rw_pages {
                for i in 0..needed_pages {
                    let page_va = target_va + (i as u64) * (PAGE_SIZE as u64);
                    if let Some(sp) = sim_vec.get(base_index + i) {
                        self.resident
                            .insert(page_va, ResidentPage::SimulatedSharedRw(Arc::clone(sp)));
                    }
                }
            }
        }

        self.vmas.insert(
            target_va,
            VmaArea {
                start_vaddr: target_va,
                size_bytes: aligned_size,
                unaligned_len: size_bytes,
                prot,
                is_jit: false,
                user_tag: 0,
                source: VmaSource::DriverSharedPhys {
                    phys_addrs,
                    base_index,
                    writable: prot.writable,
                    mapped_in_pmap,
                    keep_alive_frames,
                    sim_rw_pages,
                },
            },
        );
        Ok(target_va)
    }

    pub(super) fn validate_shared_slice_bounds(
        &self,
        size_bytes: usize,
        prot: VmProt,
        file_offset: u64,
        phys_addrs: &Arc<Vec<u64>>,
        sim_rw_pages: &Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    ) -> Result<(PagePerms, usize, usize, usize), KernReturn> {
        if size_bytes == 0 || (file_offset & 0xFFF) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let perms = prot.to_page_perms()?;
        let aligned_size = align_up_page(size_bytes);
        let base_index = (file_offset as usize) / PAGE_SIZE;
        let needed_pages = aligned_size / PAGE_SIZE;
        let avail_pages = if self.uses_hardware_pmap() {
            phys_addrs.len()
        } else {
            sim_rw_pages.as_ref().map(|v| v.len()).unwrap_or(phys_addrs.len())
        };
        if base_index.saturating_add(needed_pages) > avail_pages {
            return Err(KernReturn::InvalidArgument);
        }
        Ok((perms, aligned_size, base_index, needed_pages))
    }

    /// Materializes `page_va` under caller-validated `(vma_prot, vma_is_jit)` (splitting CoW if `for_write`,
    /// including zero-`BTreeMap` `PTE_BORROWED_RO` pages!), returning `Ok(Some(phys_addr))` when backed
    /// by a direct physical or borrowed-RO address without cloning `VmaArea`.
    pub(super) fn ensure_page_resident_with_prot(
        &mut self,
        page_va: u64,
        vma_prot: VmProt,
        vma_is_jit: bool,
        for_write: bool,
    ) -> Result<Option<u64>, KernReturn> {
        if let Some(existing) = self.resident.get(&page_va) {
            match existing {
                ResidentPage::ExclusiveHw(frame) => return Ok(Some(frame.phys_addr())),
                ResidentPage::ExternalPhys { phys_addr, .. } => return Ok(Some(*phys_addr)),
                ResidentPage::SharedHw { frame, cow_writable } => {
                    if !for_write {
                        return Ok(Some(frame.phys_addr()));
                    }
                    if !*cow_writable {
                        return Err(KernReturn::ProtectionFailure);
                    }
                    let src_pa = frame.phys_addr();
                    let perms = vma_prot.to_page_perms_allow_jit(vma_is_jit)?;
                    let priv_frame = cache::alloc_frame_with_reclaim()?;
                    let dst_pa = priv_frame.phys_addr();
                    if let Err(e) = copy_phys_page(src_pa, dst_pa) {
                        dealloc_frame(priv_frame);
                        return Err(e);
                    }
                    if self.pmap_mode.map_4k_for_vma(page_va, dst_pa, perms, vma_is_jit).is_err() {
                        dealloc_frame(priv_frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                    self.inc_cow_fault();
                    return Ok(Some(dst_pa));
                }
                ResidentPage::SimulatedShared { bytes, cow_writable } => {
                    if for_write {
                        if !*cow_writable {
                            return Err(KernReturn::ProtectionFailure);
                        }
                        let copied = Box::new(**bytes);
                        self.resident.insert(page_va, ResidentPage::SimulatedPrivate(copied));
                        self.inc_cow_fault();
                    }
                    return Ok(None);
                }
                ResidentPage::SimulatedPrivate(_) | ResidentPage::SimulatedSharedRw(_) => {
                    return Ok(None);
                }
            }
        }

        if let Some(borrowed_pa) = self.pmap_mode.translate_borrowed_ro_4k(page_va) {
            if !for_write {
                return Ok(Some(borrowed_pa));
            }
            if !vma_prot.writable {
                return Err(KernReturn::ProtectionFailure);
            }
            let perms = vma_prot.to_page_perms_allow_jit(vma_is_jit)?;
            if self.uses_hardware_pmap() {
                let priv_frame = cache::alloc_frame_with_reclaim()?;
                let dst_pa = priv_frame.phys_addr();
                if let Err(e) = copy_phys_page(borrowed_pa, dst_pa) {
                    dealloc_frame(priv_frame);
                    return Err(e);
                }
                if self.pmap_mode.map_4k_for_vma(page_va, dst_pa, perms, vma_is_jit).is_err() {
                    dealloc_frame(priv_frame);
                    return Err(KernReturn::ResourceShortage);
                }
                self.resident.insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(1);
                self.inc_cow_fault();
                return Ok(Some(dst_pa));
            }
            let copied =
                cache::clone_immutable_sim_frame_box(borrowed_pa).ok_or(KernReturn::Failure)?;
            let _ = self.pmap_mode.unmap_4k_no_shootdown(page_va);
            self.resident.insert(page_va, ResidentPage::SimulatedPrivate(copied));
            self.borrowed_ro_pages = self.borrowed_ro_pages.saturating_sub(1);
            self.inc_cow_fault();
            return Ok(None);
        }

        let Some(vma) = self.find_vma_containing(page_va).cloned() else {
            return Err(KernReturn::InvalidAddress);
        };
        let is_hw = self.uses_hardware_pmap();
        let perms = vma.prot.to_page_perms_allow_jit(vma.is_jit)?;
        let rel_off = page_va - vma.start_vaddr;

        match vma.source {
            VmaSource::AnonymousZero => {
                if is_hw {
                    let frame = cache::alloc_frame_with_reclaim()?;
                    let pa = frame.phys_addr();
                    if self.pmap_mode.map_4k_for_vma(page_va, pa, perms, vma.is_jit).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                    self.inc_demand_fault();
                    Ok(Some(pa))
                } else {
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])));
                    self.inc_demand_fault();
                    Ok(None)
                }
            }
            VmaSource::StaticBuffer { data, data_offset } => {
                let start = data_offset.saturating_add(rel_off as usize);
                if is_hw {
                    let slice = if start < data.len() {
                        let take = (data.len() - start).min(PAGE_SIZE);
                        &data[start..start + take]
                    } else {
                        &[]
                    };
                    let frame = cache::alloc_populated_phys_frame(slice)?;
                    let pa = frame.phys_addr();
                    if self.pmap_mode.map_4k_for_vma(page_va, pa, perms, vma.is_jit).is_err() {
                        dealloc_frame(frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                    self.inc_demand_fault();
                    Ok(Some(pa))
                } else {
                    let mut page_buf = [0u8; PAGE_SIZE];
                    if start < data.len() {
                        let take = (data.len() - start).min(PAGE_SIZE);
                        page_buf[..take].copy_from_slice(&data[start..start + take]);
                    }
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedPrivate(Box::new(page_buf)));
                    self.inc_demand_fault();
                    Ok(None)
                }
            }
            VmaSource::LazyFile { source, file_offset, valid_bytes } => {
                if rel_off >= valid_bytes {
                    if is_hw {
                        let frame = cache::alloc_frame_with_reclaim()?;
                        let pa = frame.phys_addr();
                        if self.pmap_mode.map_4k_for_vma(page_va, pa, perms, vma.is_jit).is_err() {
                            dealloc_frame(frame);
                            return Err(KernReturn::ResourceShortage);
                        }
                        self.resident.insert(page_va, ResidentPage::ExclusiveHw(frame));
                        self.inc_demand_fault();
                        return Ok(Some(pa));
                    }
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedPrivate(Box::new([0u8; PAGE_SIZE])));
                    self.inc_demand_fault();
                    return Ok(None);
                }

                if !for_write {
                    self.fault_lazy_file_read_cluster(
                        page_va,
                        vma.start_vaddr,
                        vma.size_bytes,
                        vma.prot,
                        vma.is_jit,
                        source,
                        file_offset,
                        valid_bytes,
                    )?;
                    if let Some(bpa) = self.pmap_mode.translate_borrowed_ro_4k(page_va) {
                        return Ok(Some(bpa));
                    }
                    if is_hw {
                        if let Some(ResidentPage::SharedHw { frame, .. }) =
                            self.resident.get(&page_va)
                        {
                            return Ok(Some(frame.phys_addr()));
                        }
                    }
                    return Ok(None);
                }

                let valid_in_page = ((valid_bytes - rel_off) as usize).min(PAGE_SIZE);
                let file_page_off = file_offset + rel_off;
                if is_hw {
                    let src_pa =
                        super::fetch_or_populate_hw_page_source_pa(&source, file_page_off, valid_in_page)?;
                    let priv_frame = cache::alloc_frame_with_reclaim()?;
                    let dst_pa = priv_frame.phys_addr();
                    if let Err(e) = copy_phys_page(src_pa, dst_pa) {
                        dealloc_frame(priv_frame);
                        return Err(e);
                    }
                    if self.pmap_mode.map_4k_for_vma(page_va, dst_pa, perms, vma.is_jit).is_err() {
                        dealloc_frame(priv_frame);
                        return Err(KernReturn::ResourceShortage);
                    }
                    self.resident.insert(page_va, ResidentPage::ExclusiveHw(priv_frame));
                    self.inc_cow_fault();
                    self.inc_file_fault();
                    self.inc_demand_fault();
                    Ok(Some(dst_pa))
                } else {
                    let sh_bytes =
                        super::fetch_or_populate_sim_page_cache(&source, file_page_off, valid_in_page)?;
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedPrivate(Box::new(*sh_bytes)));
                    self.inc_cow_fault();
                    self.inc_file_fault();
                    self.inc_demand_fault();
                    Ok(None)
                }
            }
            VmaSource::DriverSharedPhys { phys_addrs, base_index, writable, sim_rw_pages, .. } => {
                let idx = base_index + ((rel_off as usize) / PAGE_SIZE);
                if is_hw {
                    let &pa = phys_addrs.get(idx).ok_or(KernReturn::InvalidAddress)?;
                    self.pmap_mode
                        .map_4k_for_vma(page_va, pa, perms, vma.is_jit)
                        .map_err(|_| KernReturn::ResourceShortage)?;
                    self.resident
                        .insert(page_va, ResidentPage::ExternalPhys { phys_addr: pa, writable });
                    Ok(Some(pa))
                } else if let Some(sim_vec) = sim_rw_pages {
                    let sp = sim_vec.get(idx).ok_or(KernReturn::InvalidAddress)?;
                    self.resident
                        .insert(page_va, ResidentPage::SimulatedSharedRw(Arc::clone(sp)));
                    Ok(None)
                } else {
                    let &pa = phys_addrs.get(idx).ok_or(KernReturn::InvalidAddress)?;
                    self.resident
                        .insert(page_va, ResidentPage::ExternalPhys { phys_addr: pa, writable });
                    Ok(None)
                }
            }
        }
    }
}
