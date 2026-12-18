//! `SharedRegionState` Lazy Shared Cache Bundle Builder & `#536 shared_region_map_and_slide_2_np`
//! Multi-File Split-Cache / `DynamicRegion` Installation Engine.

use super::slide::{
    read_slide_info_bytes, ParsedSlideInfo, SharedRegionSlidePageSource,
    StaticSharedRegionPageSource,
};
use super::{
    attach_lazy_shared_region_bundle, inspect_dyld_cache_header, LazySharedRegionBundle,
    LazySharedSegment, LazySharedSegmentBacking, SharedFileMappingSlideNp, SharedFileNp,
    SharedRegionState, SharedRegionTelemetry,
};
use crate::errno::{BsdResult, Errno};
use crate::shared_region_consts::*;
use crate::vfs::FdTable;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_mach::vm::{FilePageSource, TaskVmSpace, VmProt};

impl SharedRegionState {
    pub fn build_lazy_bundle(
        caller_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
        telemetry: Option<&SharedRegionTelemetry>,
    ) -> BsdResult<Arc<LazySharedRegionBundle>> {
        if files_count == 0
            || files_count > MAX_SHARED_REGION_FILES
            || mappings_count == 0
            || mappings_count > MAX_SHARED_REGION_MAPPINGS
        {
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

        let mut files = Vec::with_capacity(files_count as usize);
        let mut total_declared_maps = 0usize;
        for f_idx in 0..(files_count as usize) {
            let sf = SharedFileNp::decode(
                &files_raw[f_idx * SharedFileNp::SIZE..(f_idx + 1) * SharedFileNp::SIZE],
            )?;
            total_declared_maps = total_declared_maps
                .checked_add(sf.sf_mappings_count as usize)
                .ok_or(Errno::Einval)?;
            files.push(sf);
        }
        if total_declared_maps != (mappings_count as usize) {
            return Err(Errno::Einval);
        }

        let mut all_maps = Vec::with_capacity(mappings_count as usize);
        let mut max_unslid_end = SHARED_REGION_BASE_X86_64;
        for m_idx in 0..(mappings_count as usize) {
            let m = SharedFileMappingSlideNp::decode(
                &mappings_raw[m_idx * SharedFileMappingSlideNp::SIZE
                    ..(m_idx + 1) * SharedFileMappingSlideNp::SIZE],
            )?;
            if m.sms_size == 0 || (m.sms_address & 0xFFF) != 0 {
                return Err(Errno::Einval);
            }
            let end = m.sms_address.checked_add(m.sms_size).ok_or(Errno::Einval)?;
            if end > max_unslid_end {
                max_unslid_end = end;
            }
            all_maps.push(m);
        }

        let is_split_or_dynamic =
            files.len() > 1 || files.iter().any(|sf| sf.sf_fd == SF_FD_DYNAMIC_CONFIG);
        let region_limit = SHARED_REGION_BASE_X86_64 + SHARED_REGION_SIZE_X86_64;
        let region_slide: u64 = if !is_split_or_dynamic {
            if (files[0].sf_slide & 0xFFF) != 0 {
                return Err(Errno::Einval);
            }
            files[0].sf_slide as u64
        } else {
            // In `dyld4` (`mapSplitCacheSystemWide`), `files[0].sf_slide` is `hdr->maxSlide`
            // (a maximum ASLR slide budget), while subcaches and `DynamicRegion` carry `sf_slide = 0`.
            // Choose one uniform slide `<= maxSlide` applied across ALL files and `DynamicRegion`!
            let headroom = region_limit.saturating_sub(max_unslid_end);
            let budget = (files[0].sf_slide as u64).min(headroom);
            if budget >= SHARED_REGION_NESTING_MIN_X86_64 {
                SHARED_REGION_NESTING_MIN_X86_64
            } else {
                budget & !0xFFFu64
            }
        };

        let mut map_cursor = 0usize;
        let mut lowest_mapped: Option<u64> = None;
        let mut cache_uuid = [0u8; 16];
        let mut has_header = false;
        let mut segments = Vec::with_capacity(mappings_count as usize);

        for (f_idx, sf) in files.iter().enumerate() {
            let m_cnt = sf.sf_mappings_count as usize;
            let file_maps = &all_maps[map_cursor..map_cursor + m_cnt];
            map_cursor += m_cnt;

            if sf.sf_fd == SF_FD_DYNAMIC_CONFIG {
                for m in file_maps {
                    let target_va = m
                        .sms_address
                        .checked_add(region_slide)
                        .ok_or(Errno::Einval)?;
                    let end_va = target_va.checked_add(m.sms_size).ok_or(Errno::Einval)?;
                    if target_va < SHARED_REGION_BASE_X86_64 || end_va > region_limit {
                        return Err(Errno::Einval);
                    }
                    let init_bits = m.sms_init_prot & 0x07;
                    let max_bits = m.sms_max_prot & 0x07;
                    if (init_bits & !max_bits) != 0 {
                        return Err(Errno::Einval);
                    }
                    let prot = VmProt::from_mach_prot(init_bits).map_err(Errno::from_kern_return)?;
                    let backing = if (m.sms_max_prot & VM_PROT_ZF) != 0 {
                        if let Some(t) = telemetry {
                            t.zero_fill_segments.fetch_add(1, Ordering::Relaxed);
                        }
                        LazySharedSegmentBacking::AnonymousZero
                    } else {
                        let dyn_sz = m.sms_size as usize;
                        if dyn_sz > MAX_DYNAMIC_CONFIG_BYTES {
                            return Err(Errno::Einval);
                        }
                        let dyn_bytes = caller_vm
                            .read_user_bytes(m.sms_file_offset, dyn_sz)
                            .map_err(Errno::from_kern_return)?;
                        let src: Arc<dyn FilePageSource> =
                            StaticSharedRegionPageSource::new(dyn_bytes);
                        LazySharedSegmentBacking::File {
                            source: src,
                            file_offset: 0,
                            valid_bytes: m.sms_size,
                        }
                    };
                    lowest_mapped = Some(match lowest_mapped {
                        Some(cur) => cur.min(target_va),
                        None => target_va,
                    });
                    segments.push(LazySharedSegment {
                        target_va,
                        size_bytes: m.sms_size as usize,
                        prot,
                        backing,
                    });
                }
                continue;
            }

            let file_src = fds.get_file_page_source(sf.sf_fd)?;
            let file_len = file_src.file_len();
            let mut hdr_probe = [0u8; DYLD_CACHE_HEADER_MIN_SIZE];
            let hdr_n = file_src
                .read_at(0, &mut hdr_probe)
                .map_err(Errno::from_kern_return)?;
            if let Some(hdr) = inspect_dyld_cache_header(&hdr_probe[..hdr_n])? {
                if f_idx == 0 {
                    cache_uuid = hdr.uuid;
                    has_header = true;
                }
                if let Some(t) = telemetry {
                    t.validated_headers.fetch_add(1, Ordering::Relaxed);
                }
            }

            for m in file_maps {
                let target_va = m
                    .sms_address
                    .checked_add(region_slide)
                    .ok_or(Errno::Einval)?;
                let end_va = target_va.checked_add(m.sms_size).ok_or(Errno::Einval)?;
                if target_va < SHARED_REGION_BASE_X86_64 || end_va > region_limit {
                    return Err(Errno::Einval);
                }
                let init_bits = m.sms_init_prot & 0x07;
                let max_bits = m.sms_max_prot & 0x07;
                if (init_bits & !max_bits) != 0 {
                    return Err(Errno::Einval);
                }
                let prot = VmProt::from_mach_prot(init_bits).map_err(Errno::from_kern_return)?;
                let is_zf = (m.sms_max_prot & VM_PROT_ZF) != 0;

                let backing = if is_zf {
                    if let Some(t) = telemetry {
                        t.zero_fill_segments.fetch_add(1, Ordering::Relaxed);
                    }
                    LazySharedSegmentBacking::AnonymousZero
                } else {
                    if (m.sms_file_offset & 0xFFF) != 0 {
                        return Err(Errno::Einval);
                    }
                    let file_limit = if is_split_or_dynamic {
                        (file_len.saturating_add(0xFFF)) & !0xFFFu64
                    } else {
                        file_len
                    };
                    if m.sms_file_offset
                        .checked_add(m.sms_size)
                        .map_or(true, |end| end > file_limit)
                    {
                        return Err(Errno::Einval);
                    }

                    if (m.sms_max_prot & VM_PROT_SLIDE) != 0
                        && m.sms_slide_start != 0
                        && m.sms_slide_size >= 8
                    {
                        let slide_sz = m.sms_slide_size as usize;
                        if slide_sz > MAX_SLIDE_INFO_BYTES {
                            return Err(Errno::Einval);
                        }
                        let slide_raw = read_slide_info_bytes(
                            caller_vm,
                            &file_src,
                            file_maps,
                            region_slide,
                            m.sms_slide_start,
                            slide_sz,
                        )?;
                        let maybe_ver = u32::from_le_bytes(slide_raw[0..4].try_into().unwrap());
                        let maybe_pgsz = if slide_raw.len() >= 8 {
                            u32::from_le_bytes(slide_raw[4..8].try_into().unwrap()) as usize
                        } else {
                            0
                        };
                        let num_pages = (m.sms_size as usize).div_ceil(PAGE_SIZE_FOR_SR_SLIDE);

                        let parsed_slide = if maybe_ver == SLIDE_INFO_VERSION_2
                            && maybe_pgsz == PAGE_SIZE_FOR_SR_SLIDE
                        {
                            let p = ParsedSlideInfo::parse_v2(slide_raw, num_pages)?;
                            if let Some(t) = telemetry {
                                t.v2_slid_segments.fetch_add(1, Ordering::Relaxed);
                            }
                            p
                        } else if maybe_ver == SLIDE_INFO_VERSION_3
                            && maybe_pgsz == PAGE_SIZE_FOR_SR_SLIDE
                        {
                            let p = ParsedSlideInfo::parse_v3(slide_raw, num_pages)?;
                            if let Some(t) = telemetry {
                                t.v3_slid_segments.fetch_add(1, Ordering::Relaxed);
                            }
                            p
                        } else {
                            let p = ParsedSlideInfo::parse_legacy(&slide_raw, m.sms_size)?;
                            if let Some(t) = telemetry {
                                t.legacy_slid_segments.fetch_add(1, Ordering::Relaxed);
                            }
                            p
                        };

                        let slide_src: Arc<dyn FilePageSource> = SharedRegionSlidePageSource::new(
                            Arc::clone(&file_src),
                            m.sms_file_offset,
                            m.sms_size,
                            region_slide as u32,
                            Arc::new(parsed_slide),
                        );
                        LazySharedSegmentBacking::File {
                            source: slide_src,
                            file_offset: 0,
                            valid_bytes: m.sms_size,
                        }
                    } else {
                        LazySharedSegmentBacking::File {
                            source: Arc::clone(&file_src),
                            file_offset: m.sms_file_offset,
                            valid_bytes: m.sms_size,
                        }
                    }
                };

                lowest_mapped = Some(match lowest_mapped {
                    Some(cur) => cur.min(target_va),
                    None => target_va,
                });
                segments.push(LazySharedSegment {
                    target_va,
                    size_bytes: m.sms_size as usize,
                    prot,
                    backing,
                });
            }
        }

        if let Some(t) = telemetry {
            t.map_calls.fetch_add(1, Ordering::Relaxed);
            t.mapped_segments
                .fetch_add(segments.len() as u64, Ordering::Relaxed);
        }

        let lowest = lowest_mapped.ok_or(Errno::Einval)?;
        Ok(Arc::new(LazySharedRegionBundle {
            lowest_mapped: lowest,
            primary_slide: region_slide,
            cache_uuid,
            has_header,
            segments: Arc::from(segments),
        }))
    }

    pub fn install_bundle_into(
        &mut self,
        target_vm: &mut TaskVmSpace,
        bundle: Arc<LazySharedRegionBundle>,
    ) -> BsdResult<()> {
        attach_lazy_shared_region_bundle(target_vm, &bundle)?;
        self.mapped_start_address = Some(bundle.lowest_mapped);
        self.slide_bytes = bundle.primary_slide;
        self.cache_uuid = bundle.cache_uuid;
        self.has_validated_header = bundle.has_header;
        self.segment_count = bundle.segments.len() as u32;
        self.bundle = Some(bundle);
        Ok(())
    }

    /// Lazily maps & registers shared cache segments directly into `caller_vm` (`0` upfront frames!).
    pub fn map_and_slide_2_np_direct(
        &mut self,
        caller_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
        telemetry: Option<&SharedRegionTelemetry>,
    ) -> BsdResult<()> {
        if self.mapped_start_address.is_some() {
            return Ok(());
        }
        let bundle = Self::build_lazy_bundle(
            caller_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            telemetry,
        )?;
        self.install_bundle_into(caller_vm, bundle)
    }

    /// Maps & slides shared cache pages lazily into `shared_region_vm` while reading input
    /// descriptors from `caller_vm`!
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
        self.map_and_slide_2_np_into_with_telemetry(
            caller_vm,
            shared_region_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_and_slide_2_np_into_with_telemetry(
        &mut self,
        caller_vm: &mut TaskVmSpace,
        shared_region_vm: &mut TaskVmSpace,
        fds: &FdTable,
        files_count: u32,
        files_uptr: u64,
        mappings_count: u32,
        mappings_uptr: u64,
        telemetry: Option<&SharedRegionTelemetry>,
    ) -> BsdResult<()> {
        if self.mapped_start_address.is_some() {
            return Ok(());
        }
        let bundle = Self::build_lazy_bundle(
            caller_vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            telemetry,
        )?;
        self.install_bundle_into(shared_region_vm, bundle)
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
        self.map_and_slide_2_np_direct(
            vm,
            fds,
            files_count,
            files_uptr,
            mappings_count,
            mappings_uptr,
            None,
        )
    }
}
