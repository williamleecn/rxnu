#![forbid(unsafe_code)]

use super::*;

/// Allocates a single physical 4 KiB frame, first reclaiming idle unmapped file-cache frames
/// (`Arc::strong_count == 1`, immediately returning physical frames without breaking cross-process
/// `dyld_shared_cache` sharing) and falling back to trimming 25% of `GLOBAL_FILE_PAGE_CACHE` on OOM.
pub(crate) fn alloc_frame_with_reclaim() -> Result<PhysFrame, KernReturn> {
    if let Ok(frame) = alloc_frame() {
        return Ok(frame);
    }
    if reclaim_idle_page_cache_frames(2048) > 0 {
        if let Ok(frame) = alloc_frame() {
            return Ok(frame);
        }
    }
    let (cached, _, _) = global_page_cache_stats();
    if cached > 0 {
        let drop_cnt = (cached / 4).max(256);
        let target = cached.saturating_sub(drop_cnt);
        let _ = trim_global_page_cache_to(target);
        if let Ok(frame) = alloc_frame() {
            return Ok(frame);
        }
    }
    Err(KernReturn::ResourceShortage)
}

pub(crate) fn alloc_populated_phys_frame(init_bytes: &[u8]) -> Result<PhysFrame, KernReturn> {
    if init_bytes.len() > PAGE_SIZE {
        return Err(KernReturn::InvalidArgument);
    }
    let frame = alloc_frame_with_reclaim()?;
    let pa = frame.phys_addr();
    if !init_bytes.is_empty()
        && rxnu_hal::mm::copy_to_phys(pa, init_bytes).is_err()
        && KERNEL_PMAP
            .copy_to_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa, init_bytes)
            .is_err()
    {
        dealloc_frame(frame);
        return Err(KernReturn::Failure);
    }
    Ok(frame)
}

/// Scales `IMMUTABLE_RO_HW_POOL` with physical RAM so the full macOS 26 split
/// `dyld_shared_cache` + WebKit/AppKit/SwiftUI working set stays zero-`BTreeMap` `PTE_BORROWED_RO`
/// on desktop RAM sizes (>= 2 GiB -> up to 1/4 of RAM, capped at 1.5 GiB / 393,216 frames)
/// while preserving the 384 MiB cap on compact VMs / unit tests.
#[inline]
pub(crate) fn effective_immutable_ro_frame_limit() -> usize {
    let managed = rxnu_hal::mm::total_managed_frame_count();
    if managed >= 524_288 {
        (managed / 4).max(MAX_IMMUTABLE_RO_CACHE_FRAMES).min(393_216)
    } else {
        MAX_IMMUTABLE_RO_CACHE_FRAMES
    }
}

pub(crate) fn try_promote_hw_frame_to_immutable_pool(frame: PhysFrame) -> Result<u64, PhysFrame> {
    let limit = effective_immutable_ro_frame_limit();
    if (IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Relaxed) as usize) >= limit {
        return Err(frame);
    }
    let mut pool = IMMUTABLE_RO_HW_POOL.lock();
    if (IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Relaxed) as usize) >= limit {
        return Err(frame);
    }
    let pa = frame.phys_addr();
    pool.push(frame);
    IMMUTABLE_RO_TOTAL_FRAMES.fetch_add(1, Ordering::Release);
    Ok(pa)
}

/// Promotes a batch of immutable physical frames into `IMMUTABLE_RO_HW_POOL` under a single
/// lock acquisition. Any frames that could not be promoted (pool full) remain `Some(frame)` in
/// `frames` and have `0` written to `out_pas`.
pub(crate) fn try_promote_hw_frames_batch(frames: &mut [Option<PhysFrame>], out_pas: &mut [u64]) {
    let limit = effective_immutable_ro_frame_limit();
    if (IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Relaxed) as usize) >= limit {
        return;
    }
    let mut pool = IMMUTABLE_RO_HW_POOL.lock();
    let mut cur = IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Relaxed) as usize;
    let mut added = 0u64;
    for (slot, pa_out) in frames.iter_mut().zip(out_pas.iter_mut()) {
        if cur >= limit {
            break;
        }
        if let Some(frame) = slot.take() {
            *pa_out = frame.phys_addr();
            pool.push(frame);
            cur += 1;
            added += 1;
        }
    }
    if added > 0 {
        IMMUTABLE_RO_TOTAL_FRAMES.fetch_add(added, Ordering::Release);
    }
}

pub(crate) fn try_promote_sim_bytes_to_immutable_pool(bytes: &Arc<[u8; PAGE_SIZE]>) -> Option<u64> {
    let limit = effective_immutable_ro_frame_limit();
    if (IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Relaxed) as usize) >= limit {
        return None;
    }
    let mut pool = IMMUTABLE_RO_SIM_POOL.lock();
    if (IMMUTABLE_RO_TOTAL_FRAMES.load(Ordering::Relaxed) as usize) >= limit {
        return None;
    }
    let sim_pa = NEXT_IMMUTABLE_SIM_PA.fetch_add(PAGE_SIZE as u64, Ordering::Relaxed);
    pool.insert(sim_pa, Arc::clone(bytes));
    IMMUTABLE_RO_TOTAL_FRAMES.fetch_add(1, Ordering::Release);
    Some(sim_pa)
}

#[inline]
pub(crate) fn copy_from_immutable_sim_frame(sim_pa: u64, in_page_off: usize, dst: &mut [u8]) -> bool {
    let pool = IMMUTABLE_RO_SIM_POOL.read();
    let Some(bytes) = pool.get(&(sim_pa & !0xFFFu64)) else {
        return false;
    };
    dst.copy_from_slice(&bytes[in_page_off..in_page_off + dst.len()]);
    true
}

pub(crate) fn clone_immutable_sim_frame_box(sim_pa: u64) -> Option<Box<[u8; PAGE_SIZE]>> {
    let pool = IMMUTABLE_RO_SIM_POOL.read();
    let bytes = pool.get(&(sim_pa & !0xFFFu64))?;
    Some(Box::new(**bytes))
}

/// Reference-counted physical frame shared read-only across Copy-on-Write (`CoW`) VMAs and fallback cache entries.
pub struct SharedCowFrame {
    frame: Option<PhysFrame>,
}

impl SharedCowFrame {
    pub fn alloc_with_data(init_bytes: &[u8]) -> Result<Arc<Self>, KernReturn> {
        Ok(Self::from_owned_frame(alloc_populated_phys_frame(init_bytes)?))
    }

    pub fn from_owned_frame(frame: PhysFrame) -> Arc<Self> {
        Arc::new(Self { frame: Some(frame) })
    }

    #[inline]
    pub fn phys_addr(&self) -> u64 {
        self.frame.as_ref().map(|f| f.phys_addr()).unwrap_or(0)
    }
}

impl Drop for SharedCowFrame {
    fn drop(&mut self) {
        if let Some(f) = self.frame.take() {
            dealloc_frame(f);
        }
    }
}
