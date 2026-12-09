//! Stage M30 (`v5.0.0` GA) — Bare-Metal `x86_64` Multi-Region Sparse Physical Memory Normalizer (`<= 64 GiB`).
//!
//! Sanitizes fragmented UEFI `GetMemoryMap` / OpenCore memory maps by:
//! 1. Page-aligning usable intervals `[MIN_ALLOC_PHYS_ADDR .. phys_direct_map_limit.min(64 GiB))`.
//! 2. Explicitly carving out any overlapping non-usable intervals (`KernelAndModules`, `PageTables`,
//!    `AcpiReclaimable`, `AcpiNvs`, `Mmio`, `Reserved`, GOP `Framebuffer`, and `BootArchive`),
//!    guaranteeing physical frame allocation never touches firmware/ACPI/PCIe/GPU stolen memory holes!

use rxnu_boot_proto::{PhysMemKind, PhysMemRegion, RustBootInfo, MAX_PHYS_MEM_REGIONS};

pub const PAGE_SIZE_U64: u64 = 4096;
pub const MIN_SPARSE_ALLOC_PHYS: u64 = 0x0010_0000; // Preserve low 1 MiB BIOS/SIPI trampoline/BDA
pub const MAX_SUPPORTED_SPARSE_RAM_BYTES: u64 = 64 * 1024 * 1024 * 1024; // 64 GiB

fn subtract_interval_in_place(
    spans: &mut [(u64, u64); MAX_PHYS_MEM_REGIONS],
    count: &mut usize,
    cut_start: u64,
    cut_end: u64,
) {
    if cut_end <= cut_start {
        return;
    }
    let mut i = 0usize;
    while i < *count {
        let (s, e) = spans[i];
        if cut_end <= s || cut_start >= e {
            i += 1;
            continue;
        }
        if cut_start <= s && cut_end >= e {
            // Entire span covered -> remove
            for j in i..(*count - 1) {
                spans[j] = spans[j + 1];
            }
            *count -= 1;
            continue;
        }
        if cut_start <= s && cut_end < e {
            spans[i].0 = cut_end;
            i += 1;
            continue;
        }
        if cut_start > s && cut_end >= e {
            spans[i].1 = cut_start;
            i += 1;
            continue;
        }
        // Middle split `[s, cut_start)` and `[cut_end, e)`
        spans[i].1 = cut_start;
        if *count < MAX_PHYS_MEM_REGIONS {
            for j in ((i + 1)..*count).rev() {
                spans[j + 1] = spans[j];
            }
            spans[i + 1] = (cut_end, e);
            *count += 1;
            i += 2;
        } else {
            i += 1;
        }
    }
}

/// Normalizes `boot_info` into sorted, non-overlapping 4KiB-aligned `PhysMemKind::Usable` regions
/// strictly below `direct_map_limit.min(64 GiB)` with all firmware/kernel/MMIO holes carved out.
/// Returns `(regions, region_count, total_frames)`.
pub fn normalize_sparse_usable_regions(
    boot_info: &RustBootInfo,
) -> ([PhysMemRegion; MAX_PHYS_MEM_REGIONS], usize, usize) {
    let cap_end = boot_info
        .phys_direct_map_limit
        .min(MAX_SUPPORTED_SPARSE_RAM_BYTES)
        & !0xFFFu64;

    let mut spans = [(0u64, 0u64); MAX_PHYS_MEM_REGIONS];
    let mut count = 0usize;

    for r in boot_info.mem_regions() {
        if r.kind != PhysMemKind::Usable {
            continue;
        }
        let s = (r.phys_start.max(MIN_SPARSE_ALLOC_PHYS) + 0xFFF) & !0xFFFu64;
        let e = (r.phys_end() & !0xFFFu64).min(cap_end);
        if e > s && count < MAX_PHYS_MEM_REGIONS {
            spans[count] = (s, e);
            count += 1;
        }
    }

    // Carve out every non-usable region (`AcpiNvs`, `AcpiReclaimable`, `Mmio`, `Reserved`, `KernelAndModules`, `PageTables`)
    for r in boot_info.mem_regions() {
        if r.kind == PhysMemKind::Usable {
            continue;
        }
        let cs = r.phys_start & !0xFFFu64;
        let ce = (r.phys_end().saturating_add(0xFFF)) & !0xFFFu64;
        subtract_interval_in_place(&mut spans, &mut count, cs, ce);
    }

    // Carve out Kernel image, Boot Archive, and GOP Framebuffer explicitly if listed
    if boot_info.kernel_phys_base != 0 && boot_info.kernel_size_bytes != 0 {
        let ks = boot_info.kernel_phys_base & !0xFFFu64;
        let ke = (boot_info
            .kernel_phys_base
            .saturating_add(boot_info.kernel_size_bytes)
            .saturating_add(0xFFF))
            & !0xFFFu64;
        subtract_interval_in_place(&mut spans, &mut count, ks, ke);
    }
    if boot_info.boot_archive.phys_addr != 0 && boot_info.boot_archive.size_bytes != 0 {
        let bs = boot_info.boot_archive.phys_addr & !0xFFFu64;
        let be = (boot_info
            .boot_archive
            .phys_addr
            .saturating_add(boot_info.boot_archive.size_bytes)
            .saturating_add(0xFFF))
            & !0xFFFu64;
        subtract_interval_in_place(&mut spans, &mut count, bs, be);
    }
    if boot_info.framebuffer.is_present() && boot_info.framebuffer.size_bytes != 0 {
        let fs = boot_info.framebuffer.phys_addr & !0xFFFu64;
        let fe = (boot_info
            .framebuffer
            .phys_addr
            .saturating_add(boot_info.framebuffer.size_bytes)
            .saturating_add(0xFFF))
            & !0xFFFu64;
        subtract_interval_in_place(&mut spans, &mut count, fs, fe);
    }

    // Insertion-sort spans by physical start address & merge adjacent spans
    for i in 1..count {
        let mut j = i;
        while j > 0 && spans[j - 1].0 > spans[j].0 {
            spans.swap(j - 1, j);
            j -= 1;
        }
    }

    let mut out = [PhysMemRegion::EMPTY; MAX_PHYS_MEM_REGIONS];
    let mut out_cnt = 0usize;
    let mut total_frames = 0usize;

    for &(s, e) in &spans[..count] {
        if e <= s {
            continue;
        }
        if out_cnt > 0 {
            let prev = &mut out[out_cnt - 1];
            if prev.phys_end() >= s {
                let merged_end = prev.phys_end().max(e);
                let delta = merged_end - prev.phys_end();
                prev.size_bytes += delta;
                total_frames += (delta / PAGE_SIZE_U64) as usize;
                continue;
            }
        }
        let sz = e - s;
        out[out_cnt] = PhysMemRegion {
            phys_start: s,
            size_bytes: sz,
            kind: PhysMemKind::Usable,
            reserved: 0,
        };
        total_frames += (sz / PAGE_SIZE_U64) as usize;
        out_cnt += 1;
    }

    (out, out_cnt, total_frames)
}
