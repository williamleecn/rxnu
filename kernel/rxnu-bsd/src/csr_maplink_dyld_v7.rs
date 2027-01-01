#![forbid(unsafe_code)]

//! Authentic Apple `xnu-12377.121.6/osfmk/vm/vm_dyld_pager.c` (`MWL_INFO_VERS == 7`)
//! Page-In Chained-Fixup Engine for BSD `#550 map_with_linking_np`.

use crate::csr_maplink::CsrMaplinkSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_mach::vm::{alloc_file_page_cache_id, FilePageSource, VmProt};
use rxnu_mach::KernReturn;

const DYLD_CHAINED_PTR_64: u16 = 2;
const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
const DYLD_CHAINED_PTR_START_NONE: u16 = 0xFFFF;
const VM_PROT_TPRO_BIT: i32 = 0x200;

struct MwlLinkInfoV7 {
    blob: Arc<[u8]>,
    ptr_fmt: u16,
    binds_off: usize,
    binds_cnt: usize,
    chains_off: usize,
    chains_sz: usize,
    slide: u64,
    image_addr: u64,
}

impl MwlLinkInfoV7 {
    fn parse(raw_fixups: Vec<u8>) -> BsdResult<Arc<Self>> {
        let len = raw_fixups.len();
        let ptr_fmt = u16::from_le_bytes([raw_fixups[6], raw_fixups[7]]);
        if ptr_fmt != DYLD_CHAINED_PTR_64 && ptr_fmt != DYLD_CHAINED_PTR_64_OFFSET {
            return Err(Errno::Enotsup);
        }
        let binds_off = u32::from_le_bytes(raw_fixups[8..12].try_into().unwrap()) as usize;
        let binds_cnt = u32::from_le_bytes(raw_fixups[12..16].try_into().unwrap()) as usize;
        let chains_off = u32::from_le_bytes(raw_fixups[16..20].try_into().unwrap()) as usize;
        let chains_sz = u32::from_le_bytes(raw_fixups[20..24].try_into().unwrap()) as usize;
        let slide = u64::from_le_bytes(raw_fixups[24..32].try_into().unwrap());
        let image_addr = u64::from_le_bytes(raw_fixups[32..40].try_into().unwrap());

        let binds_bytes = binds_cnt.checked_mul(8).ok_or(Errno::Einval)?;
        if binds_off.checked_add(binds_bytes).map_or(true, |e| e > len)
            || chains_sz < 4
            || chains_off.checked_add(chains_sz).map_or(true, |e| e > len)
        {
            return Err(Errno::Einval);
        }
        let starts = &raw_fixups[chains_off..chains_off + chains_sz];
        let seg_count = u32::from_le_bytes(starts[0..4].try_into().unwrap()) as usize;
        let tbl_end = 4usize
            .checked_add(seg_count.checked_mul(4).ok_or(Errno::Einval)?)
            .ok_or(Errno::Einval)?;
        if tbl_end > chains_sz {
            return Err(Errno::Einval);
        }
        for i in 0..seg_count {
            let rel = u32::from_le_bytes(starts[4 + i * 4..8 + i * 4].try_into().unwrap()) as usize;
            if rel == 0 {
                continue;
            }
            if rel.checked_add(22).map_or(true, |e| e > chains_sz) {
                return Err(Errno::Einval);
            }
            if u16::from_le_bytes([starts[rel + 4], starts[rel + 5]]) != 0x1000 {
                return Err(Errno::Einval);
            }
            let page_cnt = u16::from_le_bytes([starts[rel + 20], starts[rel + 21]]) as usize;
            let ps_end = 22usize
                .checked_add(page_cnt.checked_mul(2).ok_or(Errno::Einval)?)
                .and_then(|n| rel.checked_add(n))
                .ok_or(Errno::Einval)?;
            if ps_end > chains_sz {
                return Err(Errno::Einval);
            }
        }
        Ok(Arc::new(Self {
            blob: Arc::from(raw_fixups),
            ptr_fmt,
            binds_off,
            binds_cnt,
            chains_off,
            chains_sz,
            slide,
            image_addr,
        }))
    }

    fn fixup_page_4k(&self, user_va: u64, page_buf: &mut [u8]) -> Result<(), KernReturn> {
        let starts = &self.blob[self.chains_off..self.chains_off + self.chains_sz];
        let seg_count = u32::from_le_bytes(starts[0..4].try_into().unwrap()) as usize;
        for i in 0..seg_count {
            let rel = u32::from_le_bytes(starts[4 + i * 4..8 + i * 4].try_into().unwrap()) as usize;
            if rel == 0 {
                continue;
            }
            let seg_fmt = u16::from_le_bytes([starts[rel + 6], starts[rel + 7]]);
            let seg_off = u64::from_le_bytes(starts[rel + 8..rel + 16].try_into().unwrap());
            let page_cnt = u16::from_le_bytes([starts[rel + 20], starts[rel + 21]]) as usize;
            let seg_start = self.image_addr.wrapping_add(seg_off);
            let Some(seg_end) = seg_start.checked_add((page_cnt as u64) * 0x1000) else {
                continue;
            };
            if user_va < seg_start || user_va >= seg_end {
                continue;
            }
            let page_idx = ((user_va - seg_start) / 0x1000) as usize;
            let ps_off = rel + 22 + page_idx * 2;
            let first_start = u16::from_le_bytes([starts[ps_off], starts[ps_off + 1]]);
            if first_start == DYLD_CHAINED_PTR_START_NONE {
                return Ok(());
            }
            let fmt = if seg_fmt == DYLD_CHAINED_PTR_64 || seg_fmt == DYLD_CHAINED_PTR_64_OFFSET {
                seg_fmt
            } else {
                self.ptr_fmt
            };
            let target_adjust = if fmt == DYLD_CHAINED_PTR_64_OFFSET {
                self.image_addr
            } else {
                self.slide
            };
            let mut off = first_start as usize;
            for _ in 0..=1024 {
                if off + 8 > 4096 {
                    return Err(KernReturn::Failure);
                }
                let val = u64::from_le_bytes(page_buf[off..off + 8].try_into().unwrap());
                let is_bind = (val & (1u64 << 63)) != 0;
                let delta = (((val >> 51) & 0xFFF) as usize) * 4;
                let resolved = if is_bind {
                    let ord = (val & 0x00FF_FFFF) as usize;
                    if ord >= self.binds_cnt {
                        return Err(KernReturn::Failure);
                    }
                    let b_pos = self.binds_off + ord * 8;
                    let base_ptr =
                        u64::from_le_bytes(self.blob[b_pos..b_pos + 8].try_into().unwrap());
                    base_ptr.wrapping_add((val >> 24) & 0xFF)
                } else {
                    let target = val & 0x0000_000F_FFFF_FFFF;
                    let high8 = (val >> 36) & 0xFF;
                    target.wrapping_add(target_adjust).wrapping_add(high8 << 56)
                };
                page_buf[off..off + 8].copy_from_slice(&resolved.to_le_bytes());
                if delta == 0 {
                    return Ok(());
                }
                off = off.checked_add(delta).ok_or(KernReturn::Failure)?;
            }
            return Err(KernReturn::Failure);
        }
        Ok(())
    }
}

struct DyldMwlPageSource {
    cache_id: u64,
    inner: Arc<dyn FilePageSource>,
    region_va: u64,
    region_file_off: u64,
    logical_len: u64,
    info: Arc<MwlLinkInfoV7>,
}

impl DyldMwlPageSource {
    fn read_inner_full(&self, mut off: u64, buf: &mut [u8]) -> Result<(), KernReturn> {
        let mut pos = 0usize;
        while pos < buf.len() {
            let n = self.inner.read_at(off, &mut buf[pos..])?;
            if n == 0 {
                buf[pos..].fill(0);
                break;
            }
            pos += n;
            off = off.saturating_add(n as u64);
        }
        Ok(())
    }
}

impl FilePageSource for DyldMwlPageSource {
    fn cache_id(&self) -> u64 {
        self.cache_id
    }

    fn file_len(&self) -> u64 {
        self.logical_len
    }

    fn is_immutable_backing(&self) -> bool {
        false
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() || file_offset >= self.logical_len {
            return Ok(0);
        }
        let want = ((self.logical_len - file_offset) as usize).min(dst.len());
        if (file_offset & 0xFFF) == 0 && (want & 0xFFF) == 0 && file_offset >= self.region_file_off
        {
            self.read_inner_full(file_offset, &mut dst[..want])?;
            let base_rel = file_offset - self.region_file_off;
            for (idx, page) in dst[..want].chunks_exact_mut(4096).enumerate() {
                let pva = self.region_va + base_rel + (idx as u64) * 4096;
                self.info.fixup_page_4k(pva, page)?;
            }
            return Ok(want);
        }
        let mut copied = 0usize;
        while copied < want {
            let cur = file_offset + (copied as u64);
            let pg_off = cur & !0xFFFu64;
            let in_pg = (cur & 0xFFF) as usize;
            let take = (4096 - in_pg).min(want - copied);
            let mut scratch = [0u8; 4096];
            self.read_inner_full(pg_off, &mut scratch)?;
            if let Some(rel) = pg_off.checked_sub(self.region_file_off) {
                self.info.fixup_page_4k(self.region_va + rel, &mut scratch)?;
            }
            dst[copied..copied + take].copy_from_slice(&scratch[in_pg..in_pg + take]);
            copied += take;
        }
        Ok(want)
    }
}

pub(super) fn handle_mwl_v7(
    subsys: &CsrMaplinkSubsystem,
    proc: &BsdProcess,
    raw_regions: &[u8],
    raw_fixups: Vec<u8>,
) -> BsdResult<i64> {
    let region_count = raw_regions.len() / 32;
    if region_count == 0 || region_count > 5 {
        return Err(Errno::Einval);
    }
    let info = MwlLinkInfoV7::parse(raw_fixups)?;
    let first_fd = i32::from_le_bytes(raw_regions[0..4].try_into().unwrap());
    let backing_src = proc.fds.lock().get_file_page_source(first_fd)?;
    let mut mwl_regs = Vec::with_capacity(region_count);
    for chunk in raw_regions.chunks_exact(32) {
        let fd = i32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let prot_bits = i32::from_le_bytes(chunk[4..8].try_into().unwrap());
        let file_off = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        let addr = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
        let size = u64::from_le_bytes(chunk[24..32].try_into().unwrap());
        if fd != first_fd
            || (addr & 0xFFF) != 0
            || size == 0
            || (file_off & 0xFFF) != 0
            || (prot_bits & 0x04) != 0
            || (prot_bits & !(0x03 | VM_PROT_TPRO_BIT)) != 0
            || ((prot_bits & VM_PROT_TPRO_BIT) != 0 && (prot_bits & 0x02) == 0)
            || addr.checked_add(size).map_or(true, |e| e > 0x0000_7FFF_FFFF_0000)
        {
            return Err(Errno::Einval);
        }
        let prot = VmProt::from_mach_prot(prot_bits & 0x03).map_err(Errno::from_kern_return)?;
        mwl_regs.push((addr, size as usize, prot, file_off));
    }
    let mut vm = proc.task.vm.lock();
    for (addr, sz, prot, f_off) in mwl_regs {
        let logical_len = backing_src.file_len().max(f_off.saturating_add(sz as u64));
        let mwl_src: Arc<dyn FilePageSource> = Arc::new(DyldMwlPageSource {
            cache_id: alloc_file_page_cache_id(),
            inner: Arc::clone(&backing_src),
            region_va: addr,
            region_file_off: f_off,
            logical_len,
            info: Arc::clone(&info),
        });
        vm.map_mmap_file_lazy(addr, true, sz, prot, mwl_src, f_off, sz as u64)
            .map_err(Errno::from_kern_return)?;
    }
    subsys.maplink_calls.fetch_add(1, Ordering::Relaxed);
    subsys.active_maplinks.fetch_add(1, Ordering::AcqRel);
    subsys
        .linked_regions
        .fetch_add(region_count as u64, Ordering::Relaxed);
    Ok(0)
}
