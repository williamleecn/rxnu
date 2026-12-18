//! Phase LVII (`M281a`, `v56.0.0` GA) External Integration Tests (Part 2):
//! `IoMem::diff_and_copy_page_to_ram_u64` (`Bgrx8888` & `Rgbx8888`) and alignment/bounds/overlap guards.

#![forbid(unsafe_code)]

use rxnu_hal::boot_proto::PixelFormat;
use rxnu_hal::io::{swap_rb_lanes_u64, IoMem};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::HalError;

#[test]
fn test_phase57_iomem_diff_and_copy_page_to_ram_u64_bgrx_rgbx_and_guards() {
    let gop = IoMem::alloc_simulated(2 * PAGE_SIZE).unwrap();
    let dst = IoMem::alloc_simulated(PAGE_SIZE).unwrap();

    for idx in 0..512usize {
        let w = ((idx as u64 + 1) * 0x0001_0002_0003_0004) | 0xFF00_0000_FF00_0000;
        gop.write_u64(PAGE_SIZE + idx * 8, w).unwrap();
    }

    gop.copy_page_to_ram_u64(PAGE_SIZE, &dst, PixelFormat::Bgrx8888).unwrap();
    let mut changed = Vec::new();
    let any = gop
        .diff_and_copy_page_to_ram_u64(PAGE_SIZE, &dst, PixelFormat::Bgrx8888, |idx| {
            changed.push(idx);
        })
        .unwrap();
    assert!(!any);
    assert!(changed.is_empty());

    gop.write_u64(PAGE_SIZE + 7 * 8, 0xFF11_2233_FF44_5566).unwrap();
    gop.write_u64(PAGE_SIZE + 511 * 8, 0xFFAA_BBCC_FFDD_EE99).unwrap();
    let any2 = gop
        .diff_and_copy_page_to_ram_u64(PAGE_SIZE, &dst, PixelFormat::Bgrx8888, |idx| {
            changed.push(idx);
        })
        .unwrap();
    assert!(any2);
    assert_eq!(changed, vec![7, 511]);
    assert_eq!(dst.read_u64(7 * 8).unwrap(), 0xFF11_2233_FF44_5566);
    assert_eq!(dst.read_u64(511 * 8).unwrap(), 0xFFAA_BBCC_FFDD_EE99);

    let rgbx_px0 = u32::from_le_bytes([0xE0, 0x40, 0x18, 0xFF]);
    let rgbx_px1 = u32::from_le_bytes([0x12, 0x9A, 0xF4, 0xFF]);
    let expected_bgrx0 = u32::from_le_bytes([0x18, 0x40, 0xE0, 0xFF]);
    let expected_bgrx1 = u32::from_le_bytes([0xF4, 0x9A, 0x12, 0xFF]);
    let packed_rgbx = ((rgbx_px1 as u64) << 32) | (rgbx_px0 as u64);
    let expected_packed_bgrx = ((expected_bgrx1 as u64) << 32) | (expected_bgrx0 as u64);
    assert_eq!(swap_rb_lanes_u64(packed_rgbx), expected_packed_bgrx);

    gop.write_u64(0, packed_rgbx).unwrap();
    let mut rgbx_changed = Vec::new();
    assert!(gop
        .diff_and_copy_page_to_ram_u64(0, &dst, PixelFormat::Rgbx8888, |idx| {
            rgbx_changed.push(idx);
        })
        .unwrap());
    assert!(rgbx_changed.contains(&0));
    assert_eq!(dst.read_u32(0).unwrap(), expected_bgrx0);
    assert_eq!(dst.read_u32(4).unwrap(), expected_bgrx1);

    let mut rgbx_second = Vec::new();
    assert!(
        !gop.diff_and_copy_page_to_ram_u64(0, &dst, PixelFormat::Rgbx8888, |idx| {
            rgbx_second.push(idx);
        })
        .unwrap()
    );
    assert!(rgbx_second.is_empty());

    assert_eq!(
        gop.diff_and_copy_page_to_ram_u64(4, &dst, PixelFormat::Bgrx8888, |_| {}),
        Err(HalError::MisalignedAccess)
    );
    assert_eq!(
        gop.diff_and_copy_page_to_ram_u64(PAGE_SIZE + 8, &dst, PixelFormat::Bgrx8888, |_| {}),
        Err(HalError::OutOfBounds)
    );
    assert_eq!(
        dst.diff_and_copy_page_to_ram_u64(0, &dst, PixelFormat::Bgrx8888, |_| {}),
        Err(HalError::InvalidArgument)
    );
}
