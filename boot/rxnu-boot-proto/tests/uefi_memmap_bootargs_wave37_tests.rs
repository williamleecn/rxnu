#![forbid(unsafe_code)]

//! Wave 37 Track 6 (Phase 254): Zero-alloc UEFI `EFI_MEMORY_DESCRIPTOR` normalizer
//! and XNU `PE_parse_boot_argn` / `PE_parse_boot_arg_str` tests.

use rxnu_boot_proto::uefi_memmap_bootargs_parser::*;
use rxnu_boot_proto::{BootSource, PhysMemKind, RustBootInfo};

fn push_desc(
    buf: &mut [u8],
    slot: usize,
    desc_size: usize,
    ty: u32,
    phys: u64,
    pages: u64,
    attr: u64,
) {
    let off = slot * desc_size;
    buf[off..off + 4].copy_from_slice(&ty.to_le_bytes());
    buf[off + 8..off + 16].copy_from_slice(&phys.to_le_bytes());
    buf[off + 24..off + 32].copy_from_slice(&pages.to_le_bytes());
    buf[off + 32..off + 40].copy_from_slice(&attr.to_le_bytes());
}

#[test]
fn efi_memmap_iter_handles_padded_descriptor_size_48() {
    let mut raw = [0u8; 48 * 2];
    push_desc(&mut raw, 0, 48, EFI_CONVENTIONAL_MEMORY, 0x10_0000, 16, EFI_MEMORY_WB);
    push_desc(&mut raw, 1, 48, EFI_RUNTIME_SERVICES_CODE, 0x20_0000, 4, EFI_MEMORY_RUNTIME);

    let mut it = EfiMemoryMapIter::new(&raw, 48).unwrap();
    let d0 = it.next().unwrap();
    assert_eq!(d0.physical_start, 0x10_0000);
    assert_eq!(d0.size_bytes(), 16 * 4096);
    assert!(!d0.is_runtime());
    let d1 = it.next().unwrap();
    assert!(d1.is_runtime());
    assert!(it.next().is_none());

    assert!(EfiMemoryMapIter::new(&raw, 32).is_none());
}

#[test]
fn normalize_uefi_memmap_sorts_and_coalesces_adjacent_regions() {
    let mut raw = [0u8; 40 * 3];
    // Out-of-order adjacent conventional regions + one MMIO region.
    push_desc(&mut raw, 0, 40, EFI_CONVENTIONAL_MEMORY, 0x20_0000, 10, EFI_MEMORY_WB);
    push_desc(&mut raw, 1, 40, EFI_MEMORY_MAPPED_IO, 0xFED0_0000, 1, EFI_MEMORY_UC);
    push_desc(&mut raw, 2, 40, EFI_CONVENTIONAL_MEMORY, 0x1F_0000, 16, EFI_MEMORY_WB);

    let mut bi = RustBootInfo::empty(BootSource::NativeUefi);
    let pushed = normalize_uefi_memmap_into_boot_info(&raw, 40, &mut bi);
    assert_eq!(pushed, 2);
    assert_eq!(bi.mem_region_count, 2);
    assert_eq!(bi.mem_regions[0].phys_start, 0x1F_0000);
    assert_eq!(bi.mem_regions[0].size_bytes, 26 * 4096);
    assert_eq!(bi.mem_regions[0].kind, PhysMemKind::Usable);
    assert_eq!(bi.mem_regions[1].kind, PhysMemKind::Mmio);
}

#[test]
fn plan_runtime_services_virtual_map_assigns_contiguous_vas() {
    let mut raw = [0u8; 40 * 3];
    push_desc(&mut raw, 0, 40, EFI_CONVENTIONAL_MEMORY, 0x10_0000, 10, EFI_MEMORY_WB);
    push_desc(&mut raw, 1, 40, EFI_RUNTIME_SERVICES_CODE, 0x40_0000, 2, EFI_MEMORY_RUNTIME);
    push_desc(&mut raw, 2, 40, EFI_RUNTIME_SERVICES_DATA, 0x50_0000, 3, EFI_MEMORY_RUNTIME);

    let mut out = [EfiMemoryDescriptor {
        type_u32: 0,
        physical_start: 0,
        virtual_start: 0,
        number_of_pages: 0,
        attribute: 0,
    }; 4];
    let n = plan_runtime_services_virtual_map(&raw, 40, 0xFFFF_FF80_1000_0000, &mut out);
    assert_eq!(n, 2);
    assert_eq!(out[0].virtual_start, 0xFFFF_FF80_1000_0000);
    assert_eq!(out[1].virtual_start, 0xFFFF_FF80_1000_2000);
}

#[test]
fn pe_parse_boot_argn_handles_flags_hex_negative_and_prefix_safety() {
    let cmd = "-v -s debug_extra=99 debug=0x14e offset=-12 csr-active-config=0x03 amfi_get_out_of_my_way=1 slide=42";
    assert_eq!(pe_parse_boot_argn(cmd, "-v"), Some(1));
    assert_eq!(pe_parse_boot_argn(cmd, "-s"), Some(1));
    assert_eq!(pe_parse_boot_argn(cmd, "-x"), None);
    assert_eq!(pe_parse_boot_argn(cmd, "debug"), Some(0x14e));
    assert_eq!(pe_parse_boot_argn(cmd, "offset"), Some(-12));
    assert_eq!(extract_boot_arg_csr_active_config(cmd), Some(0x03));
    assert_eq!(extract_boot_arg_amfi_get_out_of_my_way(cmd), Some(1));
    assert_eq!(extract_boot_arg_slide(cmd), Some(42));

    // Prefix boundary safety: "debug" must NOT match "debug_extra".
    assert_eq!(pe_parse_boot_argn("debug_extra=77", "debug"), None);
}

#[test]
fn pe_parse_boot_arg_str_handles_quoted_values() {
    let cmd = r#"rd=uuid msg="hello darwin 25" -v"#;
    assert_eq!(pe_parse_boot_arg_str(cmd, "rd"), Some("uuid"));
    assert_eq!(pe_parse_boot_arg_str(cmd, "msg"), Some("hello darwin 25"));
    assert_eq!(pe_parse_boot_arg_str(cmd, "-v"), Some(""));
    assert_eq!(pe_parse_boot_arg_str(cmd, "missing"), None);
}
