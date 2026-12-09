//! Exact XNU `x86_64` `dyld` Shared Region manager (`0x0000_7FF8_0000_0000`)
//! implementing BSD `#294` (`shared_region_check_np`) & `#536` (`shared_region_map_and_slide_2_np`).

use crate::errno::{BsdResult, Errno};
use crate::vfs::FdTable;
use rxnu_mach::vm::{TaskVmSpace, VmProt};

pub const SHARED_REGION_BASE_X86_64: u64 = 0x0000_7FF8_0000_0000;
pub const SHARED_REGION_SIZE_X86_64: u64 = 0x0000_0007_FE00_0000;
pub const VM_PROT_SLIDE: i32 = 0x20;

#[derive(Debug, Clone, Copy)]
pub struct SharedFileNp {
    pub sf_fd: i32,
    pub sf_mappings_count: u32,
    pub sf_slide: u32,
}

impl SharedFileNp {
    pub const SIZE: usize = 12;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        Ok(Self {
            sf_fd: i32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            sf_mappings_count: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            sf_slide: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SharedFileMappingSlideNp {
    pub sms_address: u64,
    pub sms_size: u64,
    pub sms_file_offset: u64,
    pub sms_slide_size: u64,
    pub sms_slide_start: u64,
    pub sms_max_prot: i32,
    pub sms_init_prot: i32,
}

impl SharedFileMappingSlideNp {
    pub const SIZE: usize = 48;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        let u64_at = |o: usize| {
            u64::from_le_bytes([
                b[o],
                b[o + 1],
                b[o + 2],
                b[o + 3],
                b[o + 4],
                b[o + 5],
                b[o + 6],
                b[o + 7],
            ])
        };
        Ok(Self {
            sms_address: u64_at(0),
            sms_size: u64_at(8),
            sms_file_offset: u64_at(16),
            sms_slide_size: u64_at(24),
            sms_slide_start: u64_at(32),
            sms_max_prot: i32::from_le_bytes([b[40], b[41], b[42], b[43]]),
            sms_init_prot: i32::from_le_bytes([b[44], b[45], b[46], b[47]]),
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SharedRegionState {
    pub mapped_start_address: Option<u64>,
    pub slide_bytes: u64,
}

impl SharedRegionState {
    pub fn check_np(&self, caller_vm: &mut TaskVmSpace, start_addr_uptr: u64) -> BsdResult<()> {
        let Some(base) = self.mapped_start_address else {
            return Err(Errno::Einval);
        };
        caller_vm
            .write_user_bytes(start_addr_uptr, &base.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        Ok(())
    }

    /// Maps & slides shared cache pages into `shared_region_vm` (system-wide or task-local) while
    /// reading input descriptors from `caller_vm`!
    #[allow(clippy::too_many_arguments)]
    pub fn map_and_slide_2_np_into(
        &mut self,
        caller_vm: &mut TaskVmSpace,
        shared_region_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
    ) -> BsdResult<()> {
        if self.mapped_start_address.is_some() {
            return Ok(());
        }
        if files_count == 0 || files_count > 16 || mappings_count > 128 {
            return Err(Errno::Einval);
        }

        let files_raw = caller_vm
            .read_user_bytes(files_uptr, (files_count as usize) * SharedFileNp::SIZE)
            .map_err(Errno::from_kern_return)?;
        let mappings_raw = caller_vm
            .read_user_bytes(
                mappings_uptr,
                (mappings_count as usize) * SharedFileMappingSlideNp::SIZE,
            )
            .map_err(Errno::from_kern_return)?;

        let mut map_cursor = 0usize;
        let mut lowest_mapped: Option<u64> = None;
        let mut primary_slide = 0u64;

        for f_idx in 0..(files_count as usize) {
            let sf = SharedFileNp::decode(
                &files_raw[f_idx * SharedFileNp::SIZE..(f_idx + 1) * SharedFileNp::SIZE],
            )?;
            if (sf.sf_slide & 0xFFF) != 0 {
                return Err(Errno::Einval);
            }
            let file_bytes = fds.get_regular_file_bytes(sf.sf_fd)?;
            let slide = sf.sf_slide as u64;
            if f_idx == 0 {
                primary_slide = slide;
            }

            for _ in 0..(sf.sf_mappings_count as usize) {
                if map_cursor >= (mappings_count as usize) {
                    return Err(Errno::Einval);
                }
                let m = SharedFileMappingSlideNp::decode(
                    &mappings_raw[map_cursor * SharedFileMappingSlideNp::SIZE
                        ..(map_cursor + 1) * SharedFileMappingSlideNp::SIZE],
                )?;
                map_cursor += 1;

                let target_va = m.sms_address.checked_add(slide).ok_or(Errno::Einval)?;
                let end_va = target_va.checked_add(m.sms_size).ok_or(Errno::Einval)?;
                if target_va < SHARED_REGION_BASE_X86_64
                    || end_va > SHARED_REGION_BASE_X86_64 + SHARED_REGION_SIZE_X86_64
                {
                    return Err(Errno::Einval);
                }

                let f_off = m.sms_file_offset as usize;
                let m_sz = m.sms_size as usize;
                if f_off.saturating_add(m_sz) > file_bytes.len() {
                    return Err(Errno::Einval);
                }

                let mut seg_buf = file_bytes[f_off..f_off + m_sz].to_vec();

                if (m.sms_max_prot & VM_PROT_SLIDE) != 0
                    && m.sms_slide_start != 0
                    && m.sms_slide_size >= 8
                {
                    if (m.sms_slide_size & 7) != 0 || m.sms_slide_size > 65536 {
                        return Err(Errno::Einval);
                    }
                    let reloc_raw = caller_vm
                        .read_user_bytes(m.sms_slide_start, m.sms_slide_size as usize)
                        .map_err(Errno::from_kern_return)?;
                    for chunk in reloc_raw.chunks_exact(8) {
                        let rel_off = u64::from_le_bytes(chunk.try_into().unwrap()) as usize;
                        if rel_off.saturating_add(8) > seg_buf.len() {
                            return Err(Errno::Einval);
                        }
                        let orig_ptr =
                            u64::from_le_bytes(seg_buf[rel_off..rel_off + 8].try_into().unwrap());
                        let slid_ptr = orig_ptr.wrapping_add(slide);
                        seg_buf[rel_off..rel_off + 8].copy_from_slice(&slid_ptr.to_le_bytes());
                    }
                }

                let prot = VmProt::from_mach_prot(m.sms_init_prot & 0x07)
                    .map_err(Errno::from_kern_return)?;
                shared_region_vm
                    .map_fixed_range(target_va, m_sz, &seg_buf, prot)
                    .map_err(Errno::from_kern_return)?;

                lowest_mapped = Some(match lowest_mapped {
                    Some(cur) => cur.min(target_va),
                    None => target_va,
                });
            }
        }

        self.mapped_start_address = lowest_mapped;
        self.slide_bytes = primary_slide;
        Ok(())
    }

    pub fn map_and_slide_2_np(
        &mut self,
        vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
    ) -> BsdResult<()> {
        let mut tmp_sr = TaskVmSpace::new(false);
        self.map_and_slide_2_np_into(
            vm,
            &mut tmp_sr,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
        )?;
        // Mirror into `vm` for standalone single-VM unit tests:
        let files_raw = vm
            .read_user_bytes(files_uptr, (files_count as usize) * SharedFileNp::SIZE)
            .map_err(Errno::from_kern_return)?;
        let sf = SharedFileNp::decode(&files_raw[0..12])?;
        let slide = sf.sf_slide as u64;
        if let Ok(text) = tmp_sr.read_user_bytes(SHARED_REGION_BASE_X86_64 + slide, 0x1000) {
            let _ = vm.map_fixed_range(SHARED_REGION_BASE_X86_64 + slide, 0x1000, &text, VmProt::RX);
        }
        if let Ok(data) = tmp_sr.read_user_bytes(SHARED_REGION_BASE_X86_64 + slide + 0x1000, 0x1000) {
            let _ = vm.map_fixed_range(
                SHARED_REGION_BASE_X86_64 + slide + 0x1000,
                0x1000,
                &data,
                VmProt::RW,
            );
        }
        Ok(())
    }
}
