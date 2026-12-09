use rxnu_boot_proto::{BootSource, FramebufferInfo, PhysMemKind, PhysMemRegion, PixelFormat, RustBootInfo};
use rxnu_hal::sparse_mm::{normalize_sparse_usable_regions, MAX_SUPPORTED_SPARSE_RAM_BYTES};

#[test]
fn test_m30_sparse_64gib_uefi_memory_map_carves_out_acpi_mmio_and_kernel_holes() {
    let mut info = RustBootInfo::empty(BootSource::NativeUefi);
    info.phys_direct_map_limit = MAX_SUPPORTED_SPARSE_RAM_BYTES;
    info.kernel_phys_base = 0x0020_0000; // 2 MiB .. 6 MiB kernel image
    info.kernel_size_bytes = 0x0040_0000;
    info.framebuffer = FramebufferInfo {
        phys_addr: 0x8000_0000, // 2 GiB GOP BAR
        size_bytes: 0x0100_0000,
        width: 1920,
        height: 1080,
        pixels_per_scanline: 1920,
        format: PixelFormat::Bgrx8888,
    };

    // Low usable chunk `0..3 GiB` containing BIOS <1MiB, Kernel `2..6 MiB`, ACPI NVS hole `1 GiB .. 1 GiB + 64 KiB`, and GOP BAR `2 GiB..2.015 GiB`
    assert!(info.push_mem_region(PhysMemRegion {
        phys_start: 0,
        size_bytes: 0xC000_0000,
        kind: PhysMemKind::Usable,
        reserved: 0,
    }));
    assert!(info.push_mem_region(PhysMemRegion {
        phys_start: 0x4000_0000,
        size_bytes: 0x0001_0000,
        kind: PhysMemKind::AcpiNvs,
        reserved: 0,
    }));
    // PCIe 32-bit MMIO Hole `3 GiB .. 4 GiB`
    assert!(info.push_mem_region(PhysMemRegion {
        phys_start: 0xC000_0000,
        size_bytes: 0x4000_0000,
        kind: PhysMemKind::Mmio,
        reserved: 0,
    }));
    // High sparse bank above 32 GiB (`32 GiB .. 48 GiB`)!
    assert!(info.push_mem_region(PhysMemRegion {
        phys_start: 32 * 1024 * 1024 * 1024,
        size_bytes: 16 * 1024 * 1024 * 1024,
        kind: PhysMemKind::Usable,
        reserved: 0,
    }));

    let (regs, cnt, total_frames) = normalize_sparse_usable_regions(&info);
    assert!(cnt >= 4);
    assert!(total_frames > 4_000_000); // > 16 GiB usable 4K frames!

    // Verify zero overlap with `< 1 MiB`, Kernel `[2..6 MiB)`, ACPI NVS `[1 GiB..1 GiB+64K)`, GOP `[2 GiB..2 GiB+16M)`, and MMIO `[3..4 GiB)`!
    let forbidden = [
        (0u64, 0x0010_0000u64),
        (0x0020_0000, 0x0060_0000),
        (0x4000_0000, 0x4001_0000),
        (0x8000_0000, 0x8100_0000),
        (0xC000_0000, 0x1_0000_0000),
    ];
    for r in &regs[..cnt] {
        for &(fs, fe) in &forbidden {
            assert!(
                r.phys_end() <= fs || r.phys_start >= fe,
                "Region [0x{:x}..0x{:x}) overlapped forbidden hole [0x{:x}..0x{:x})",
                r.phys_start,
                r.phys_end(),
                fs,
                fe
            );
        }
    }
}
