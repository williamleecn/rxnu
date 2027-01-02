#![forbid(unsafe_code)]

//! Wave 42 Track 6 (Phase 304): Universal2 `FAT_MAGIC` / `FAT_MAGIC_64` grading tests.

use rxnu_rkext_loader::macho_fat_fixups::{FAT_MAGIC, FAT_MAGIC_64, MAX_FAT_ARCHES};
use rxnu_rkext_loader::universal2_arch_grading_spec::*;

fn push_fat32_arch(buf: &mut Vec<u8>, cpu: u32, sub: u32, off: u32, size: u32, align: u32) {
    buf.extend_from_slice(&cpu.to_be_bytes());
    buf.extend_from_slice(&sub.to_be_bytes());
    buf.extend_from_slice(&off.to_be_bytes());
    buf.extend_from_slice(&size.to_be_bytes());
    buf.extend_from_slice(&align.to_be_bytes());
}

fn push_fat64_arch(buf: &mut Vec<u8>, cpu: u32, sub: u32, off: u64, size: u64, align: u32) {
    buf.extend_from_slice(&cpu.to_be_bytes());
    buf.extend_from_slice(&sub.to_be_bytes());
    buf.extend_from_slice(&off.to_be_bytes());
    buf.extend_from_slice(&size.to_be_bytes());
    buf.extend_from_slice(&align.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes());
}

#[test]
fn grades_x86_64h_above_x86_64_all_above_rosetta_arm64() {
    assert_eq!(grade_binary(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H, false), 3);
    assert_eq!(grade_binary(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, false), 2);
    assert_eq!(grade_binary(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, false), 0);
    assert_eq!(grade_binary(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, true), 1);
    assert_eq!(grade_binary(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H | CPU_SUBTYPE_LIB64, true), 0);
}

#[test]
fn selects_best_slice_from_universal2_fat32() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    buf.extend_from_slice(&3u32.to_be_bytes());
    push_fat32_arch(&mut buf, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, 0x4000, 0x1000, 12);
    push_fat32_arch(&mut buf, CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, 0x8000, 0x1000, 12);
    push_fat32_arch(&mut buf, CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H, 0xC000, 0x1000, 12);

    let slices = parse_and_validate_fat_slices(&buf, 0x10000).unwrap();
    let (idx, best, grade) = select_best_fat_slice(&slices, true).unwrap();
    assert_eq!(idx, 2);
    assert_eq!(grade, 3);
    assert_eq!(best.offset, 0xC000);
}

#[test]
fn supports_fat_magic_64_and_rosetta_fallback() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
    buf.extend_from_slice(&1u32.to_be_bytes());
    push_fat64_arch(&mut buf, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, 0x4000, 0x2000, 12);

    let slices = parse_and_validate_fat_slices(&buf, 0x10000).unwrap();
    assert_eq!(select_best_fat_slice(&slices, false), Err(FatGradeError::NoCompatibleSlice));
    let (_, _, grade) = select_best_fat_slice(&slices, true).unwrap();
    assert_eq!(grade, 1);
}

#[test]
fn rejects_overlapping_and_unaligned_slices() {
    let mut ov = Vec::new();
    ov.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    ov.extend_from_slice(&2u32.to_be_bytes());
    push_fat32_arch(&mut ov, CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, 0x4000, 0x5000, 12);
    push_fat32_arch(&mut ov, CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H, 0x8000, 0x1000, 12);
    assert_eq!(parse_and_validate_fat_slices(&ov, 0x10000), Err(FatGradeError::OverlappingSlices(0, 1)));

    let mut un = Vec::new();
    un.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    un.extend_from_slice(&1u32.to_be_bytes());
    push_fat32_arch(&mut un, CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, 0x4001, 0x1000, 12);
    assert_eq!(
        parse_and_validate_fat_slices(&un, 0x10000),
        Err(FatGradeError::UnalignedSlice { index: 0, offset: 0x4001, align_pow2: 12 })
    );
}

#[test]
fn rejects_too_many_arches_and_out_of_file_bounds() {
    let mut many = Vec::new();
    many.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    many.extend_from_slice(&((MAX_FAT_ARCHES as u32) + 1).to_be_bytes());
    assert_eq!(
        parse_and_validate_fat_slices(&many, 0x10000),
        Err(FatGradeError::TooManyArches(MAX_FAT_ARCHES + 1))
    );

    let mut oob = Vec::new();
    oob.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    oob.extend_from_slice(&1u32.to_be_bytes());
    push_fat32_arch(&mut oob, CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, 0x4000, 0x8000, 12);
    assert_eq!(parse_and_validate_fat_slices(&oob, 0x6000), Err(FatGradeError::OutOfBounds));
}
