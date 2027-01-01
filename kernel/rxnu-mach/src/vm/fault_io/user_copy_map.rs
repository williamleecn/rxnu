#![forbid(unsafe_code)]

//! `TaskVmSpace` Direct-Phys User Copy I/O, Driver/Shared Mapping, Demand-Zero/CoW & `#PF` Handler.

use super::*;

#[path = "driver_fault_p63.rs"]
mod driver_fault_p63;

impl TaskVmSpace {
    pub fn write_user_bytes(&mut self, vaddr: u64, data: &[u8]) -> Result<(), KernReturn> {
        if data.is_empty() {
            if vaddr >= USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            let Some(vma) = self.find_vma_containing(vaddr & !0xFFFu64) else {
                return Err(KernReturn::InvalidAddress);
            };
            return if vma.prot.writable { Ok(()) } else { Err(KernReturn::ProtectionFailure) };
        }

        let end_va = vaddr.checked_add(data.len() as u64).ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }

        let mut p = vaddr & !0xFFFu64;
        let last_page = (end_va - 1) & !0xFFFu64;
        while p <= last_page {
            let Some(vma) = self.find_vma_containing(p) else {
                return Err(KernReturn::InvalidAddress);
            };
            if !vma.prot.writable {
                return Err(KernReturn::ProtectionFailure);
            }
            p = vma.end_vaddr();
        }

        let is_hw = self.uses_hardware_pmap();
        let mut written = 0usize;
        let mut cur_vma_end = 0u64;
        let mut cur_vma_prot = VmProt::NONE;
        let mut cur_vma_jit = false;
        while written < data.len() {
            let cur_va = vaddr + (written as u64);
            let page_va = cur_va & !0xFFFu64;
            if page_va >= cur_vma_end {
                let vma = self.find_vma_containing(page_va).ok_or(KernReturn::InvalidAddress)?;
                cur_vma_end = vma.end_vaddr();
                cur_vma_prot = vma.prot;
                cur_vma_jit = vma.is_jit;
            }
            let page_off = (cur_va & 0xFFFu64) as usize;
            let chunk = (data.len() - written).min(PAGE_SIZE - page_off);
            let src_slice = &data[written..written + chunk];

            let pa_opt =
                self.ensure_page_resident_with_prot(page_va, cur_vma_prot, cur_vma_jit, true)?;
            if is_hw {
                let fast_ok = pa_opt
                    .map(|pa| rxnu_hal::mm::copy_to_phys(pa + (page_off as u64), src_slice).is_ok())
                    .unwrap_or(false);
                if !fast_ok {
                    self.pmap_mode
                        .copy_to_mapped_vaddr(cur_va, src_slice)
                        .map_err(|_| KernReturn::ProtectionFailure)?;
                }
            } else if let Some(ResidentPage::SimulatedPrivate(ref mut buf)) =
                self.resident.get_mut(&page_va)
            {
                buf[page_off..page_off + chunk].copy_from_slice(src_slice);
            } else if let Some(ResidentPage::SimulatedSharedRw(ref sp)) =
                self.resident.get(&page_va)
            {
                sp.write()[page_off..page_off + chunk].copy_from_slice(src_slice);
            } else {
                return Err(KernReturn::ProtectionFailure);
            }
            written += chunk;
        }
        Ok(())
    }

    #[inline]
    fn read_resident_chunk(
        &self,
        cur_va: u64,
        page_va: u64,
        page_off: usize,
        is_hw: bool,
        pa_opt: Option<u64>,
        dst: &mut [u8],
    ) -> Result<(), KernReturn> {
        if is_hw {
            if let Some(pa) = pa_opt {
                if rxnu_hal::mm::copy_from_phys(pa + (page_off as u64), dst).is_ok() {
                    return Ok(());
                }
            }
            self.pmap_mode
                .copy_from_mapped_vaddr(cur_va, dst)
                .map_err(|_| KernReturn::InvalidAddress)
        } else {
            if let Some(sim_pa) = pa_opt {
                if cache::copy_from_immutable_sim_frame(sim_pa, page_off, dst) {
                    return Ok(());
                }
            }
            match self.resident.get(&page_va) {
                Some(ResidentPage::SimulatedPrivate(b)) => {
                    dst.copy_from_slice(&b[page_off..page_off + dst.len()]);
                    Ok(())
                }
                Some(ResidentPage::SimulatedShared { bytes, .. }) => {
                    dst.copy_from_slice(&bytes[page_off..page_off + dst.len()]);
                    Ok(())
                }
                Some(ResidentPage::SimulatedSharedRw(sp)) => {
                    dst.copy_from_slice(&sp.read()[page_off..page_off + dst.len()]);
                    Ok(())
                }
                _ => Err(KernReturn::InvalidAddress),
            }
        }
    }

    pub fn read_user_u64(&mut self, vaddr: u64) -> Result<u64, KernReturn> {
        let end_va = vaddr.checked_add(8).ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }
        let page_va = vaddr & !0xFFFu64;
        let page_off = (vaddr & 0xFFFu64) as usize;
        let (vma0_prot, vma0_jit) = {
            let vma0 = self.find_vma_containing(page_va).ok_or(KernReturn::InvalidAddress)?;
            if vma0.prot.is_none() || (!vma0.prot.readable && !vma0.prot.executable) {
                return Err(KernReturn::ProtectionFailure);
            }
            (vma0.prot, vma0.is_jit)
        };
        let is_hw = self.uses_hardware_pmap();
        let mut buf = [0u8; 8];
        if page_off <= PAGE_SIZE - 8 {
            let pa = self.ensure_page_resident_with_prot(page_va, vma0_prot, vma0_jit, false)?;
            self.read_resident_chunk(vaddr, page_va, page_off, is_hw, pa, &mut buf)?;
        } else {
            let next_page_va = page_va + (PAGE_SIZE as u64);
            let (vma1_prot, vma1_jit) = {
                let vma1 = self
                    .find_vma_containing(next_page_va)
                    .ok_or(KernReturn::InvalidAddress)?;
                if vma1.prot.is_none() || (!vma1.prot.readable && !vma1.prot.executable) {
                    return Err(KernReturn::ProtectionFailure);
                }
                (vma1.prot, vma1.is_jit)
            };
            let first_len = PAGE_SIZE - page_off;
            let pa0 = self.ensure_page_resident_with_prot(page_va, vma0_prot, vma0_jit, false)?;
            self.read_resident_chunk(vaddr, page_va, page_off, is_hw, pa0, &mut buf[..first_len])?;
            let pa1 =
                self.ensure_page_resident_with_prot(next_page_va, vma1_prot, vma1_jit, false)?;
            self.read_resident_chunk(next_page_va, next_page_va, 0, is_hw, pa1, &mut buf[first_len..])?;
        }
        Ok(u64::from_le_bytes(buf))
    }

    fn validate_user_read_range(&self, vaddr: u64, len: usize) -> Result<(), KernReturn> {
        if len == 0 {
            if vaddr >= USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            return self.find_vma_containing(vaddr & !0xFFFu64).map(|_| ()).ok_or(KernReturn::InvalidAddress);
        }
        let end_va = vaddr.checked_add(len as u64).ok_or(KernReturn::InvalidAddress)?;
        if end_va > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }
        let (mut p, last_page) = (vaddr & !0xFFFu64, (end_va - 1) & !0xFFFu64);
        while p <= last_page {
            let vma = self.find_vma_containing(p).ok_or(KernReturn::InvalidAddress)?;
            if vma.prot.is_none() || (!vma.prot.readable && !vma.prot.executable) {
                return Err(KernReturn::ProtectionFailure);
            }
            p = vma.end_vaddr();
        }
        Ok(())
    }

    fn copy_validated_user_into(&mut self, vaddr: u64, dst: &mut [u8]) -> Result<(), KernReturn> {
        let (len, is_hw) = (dst.len(), self.uses_hardware_pmap());
        let (mut copied, mut cur_vma_end, mut cur_vma_prot, mut cur_vma_jit, mut cur_anon_zero) =
            (0usize, 0u64, VmProt::NONE, false, false);
        while copied < len {
            let cur_va = vaddr + (copied as u64);
            let page_va = cur_va & !0xFFFu64;
            if page_va >= cur_vma_end {
                let vma = self.find_vma_containing(page_va).ok_or(KernReturn::InvalidAddress)?;
                cur_vma_end = vma.end_vaddr();
                cur_vma_prot = vma.prot;
                cur_vma_jit = vma.is_jit;
                cur_anon_zero = matches!(vma.source, VmaSource::AnonymousZero);
            }
            let page_off = (cur_va & 0xFFFu64) as usize;
            let chunk = (len - copied).min(PAGE_SIZE - page_off);
            if cur_anon_zero && !self.resident.contains_key(&page_va) {
                dst[copied..copied + chunk].fill(0);
                copied += chunk;
                continue;
            }
            let pa_opt =
                self.ensure_page_resident_with_prot(page_va, cur_vma_prot, cur_vma_jit, false)?;
            self.read_resident_chunk(cur_va, page_va, page_off, is_hw, pa_opt, &mut dst[copied..copied + chunk])?;
            copied += chunk;
        }
        Ok(())
    }

    pub fn read_user_into(&mut self, vaddr: u64, dst: &mut [u8]) -> Result<(), KernReturn> {
        self.validate_user_read_range(vaddr, dst.len())?;
        self.copy_validated_user_into(vaddr, dst)
    }

    pub fn read_user_bytes(&mut self, vaddr: u64, len: usize) -> Result<Vec<u8>, KernReturn> {
        self.validate_user_read_range(vaddr, len)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0u8; len];
        self.copy_validated_user_into(vaddr, &mut out)?;
        Ok(out)
    }

    pub fn read_user_cstring(&mut self, vaddr: u64, max_len: usize) -> Result<String, KernReturn> {
        if vaddr >= USER_CANONICAL_LIMIT || max_len == 0 {
            return Err(KernReturn::InvalidAddress);
        }
        let is_hw = self.uses_hardware_pmap();
        let mut raw: Vec<u8> = Vec::new();
        let mut cur_va = vaddr;
        let mut buf = [0u8; 128];
        while raw.len() < max_len {
            if cur_va >= USER_CANONICAL_LIMIT {
                return Err(KernReturn::InvalidAddress);
            }
            let page_va = cur_va & !0xFFFu64;
            let (vma_prot, vma_jit) = {
                let Some(vma) = self.find_vma_containing(page_va) else {
                    return Err(KernReturn::InvalidAddress);
                };
                if vma.prot.is_none() || (!vma.prot.readable && !vma.prot.executable) {
                    return Err(KernReturn::ProtectionFailure);
                }
                (vma.prot, vma.is_jit)
            };
            let pa_opt = self.ensure_page_resident_with_prot(page_va, vma_prot, vma_jit, false)?;
            let mut page_off = (cur_va & 0xFFFu64) as usize;
            let mut page_rem = (max_len - raw.len()).min(PAGE_SIZE - page_off);

            while page_rem > 0 {
                let take = page_rem.min(buf.len());
                self.read_resident_chunk(cur_va, page_va, page_off, is_hw, pa_opt, &mut buf[..take])?;
                if let Some(nul_pos) = buf[..take].iter().position(|&b| b == 0) {
                    if raw.is_empty() {
                        let s = core::str::from_utf8(&buf[..nul_pos])
                            .map_err(|_| KernReturn::InvalidArgument)?;
                        return Ok(String::from(s));
                    }
                    raw.extend_from_slice(&buf[..nul_pos]);
                    return String::from_utf8(raw).map_err(|_| KernReturn::InvalidArgument);
                }
                raw.extend_from_slice(&buf[..take]);
                cur_va = cur_va.checked_add(take as u64).ok_or(KernReturn::InvalidAddress)?;
                page_off += take;
                page_rem -= take;
            }
        }
        Err(KernReturn::InvalidArgument)
    }
}
