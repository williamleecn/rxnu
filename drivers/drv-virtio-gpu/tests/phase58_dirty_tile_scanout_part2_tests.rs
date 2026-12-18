//! Phase LVIII (`M286a`) External Integration Tests (Part 2):
//! `IoMem::diff_copy_and_hash_scanline_u64` (64-bit FNV-1a + 32x64px Tile Bounds)
//! and `TileSpanBoundingBoxBuilder` unit tests.

#![forbid(unsafe_code)]

use drv_virtio_gpu::{TileSpanBoundingBoxBuilder, GOP_MIRROR_MAX_DAMAGE_RECTS};
use rxnu_hal::boot_proto::PixelFormat;
use rxnu_hal::io::{
    fnv1a64_mix_u64, swap_rb_lanes_u64, IoMem, SCANLINE_FNV1A64_OFFSET_BASIS,
};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::HalError;

#[test]
fn test_phase58_iomem_diff_copy_and_hash_scanline_u64_multipage_fnv1a_and_guards() {
    // 1280px scanline = 5120 bytes = 640 u64 words; placing at dst_row_off = 2048 spans 3 pages!
    let src = IoMem::alloc_simulated(2 * 5120).unwrap();
    let dst_pages = vec![
        IoMem::alloc_simulated(PAGE_SIZE).unwrap(),
        IoMem::alloc_simulated(PAGE_SIZE).unwrap(),
        IoMem::alloc_simulated(PAGE_SIZE).unwrap(),
    ];

    let mut expected_hash = SCANLINE_FNV1A64_OFFSET_BASIS;
    for w_idx in 0..640usize {
        let rgbx_word = ((w_idx as u64 + 1) * 0x0011_2233_0044_5566) | 0xFF00_0000_FF00_0000;
        src.write_u64(5120 + w_idx * 8, rgbx_word).unwrap();
        expected_hash = fnv1a64_mix_u64(expected_hash, swap_rb_lanes_u64(rgbx_word));
    }

    let d0 = src
        .diff_copy_and_hash_scanline_u64(5120, &dst_pages, 2048, 1280, PixelFormat::Rgbx8888)
        .unwrap();
    assert_eq!(d0.row_hash, expected_hash);
    assert_eq!(d0.dirty_words, 640);
    assert_eq!(d0.tile_dirty_mask, 0x000F_FFFF); // 20 x 64px tiles = 1280px
    assert_eq!(
        IoMem::hash_ram_scanline_u64(&dst_pages, 2048, 1280).unwrap(),
        expected_hash
    );

    // Re-running on identical scanline must yield 0 dirty words, 0 dirty mask, and identical hash.
    let d_clean = src
        .diff_copy_and_hash_scanline_u64(5120, &dst_pages, 2048, 1280, PixelFormat::Rgbx8888)
        .unwrap();
    assert_eq!(d_clean.row_hash, expected_hash);
    assert_eq!(d_clean.tile_dirty_mask, 0);
    assert_eq!(d_clean.dirty_words, 0);

    // Mutate 2 distant pixel pairs: word 20 (px 40..41, tile 0) and word 605 (px 1210..1211, tile 18)
    let w20_rgbx = 0xFF10_80E0_FF20_90F0u64;
    let w605_rgbx = 0xFFAA_BBCC_FF33_4455u64;
    src.write_u64(5120 + 20 * 8, w20_rgbx).unwrap();
    src.write_u64(5120 + 605 * 8, w605_rgbx).unwrap();

    let d_two = src
        .diff_copy_and_hash_scanline_u64(5120, &dst_pages, 2048, 1280, PixelFormat::Rgbx8888)
        .unwrap();
    assert_eq!(d_two.dirty_words, 2);
    assert_eq!(d_two.tile_dirty_mask, (1u32 << 0) | (1u32 << 18));
    assert_eq!((d_two.tile_min_x[0], d_two.tile_max_x[0]), (40, 41));
    assert_eq!((d_two.tile_min_x[18], d_two.tile_max_x[18]), (1210, 1211));
    assert_ne!(d_two.row_hash, expected_hash);
    assert_eq!(
        IoMem::hash_ram_scanline_u64(&dst_pages, 2048, 1280).unwrap(),
        d_two.row_hash
    );

    // Verify destination pages received exact R<->B swapped 64-bit words across page boundaries!
    let off20 = 2048 + 20 * 8;
    let off605 = 2048 + 605 * 8;
    assert_eq!(
        dst_pages[off20 / PAGE_SIZE]
            .read_u64(off20 % PAGE_SIZE)
            .unwrap(),
        swap_rb_lanes_u64(w20_rgbx)
    );
    assert_eq!(
        dst_pages[off605 / PAGE_SIZE]
            .read_u64(off605 % PAGE_SIZE)
            .unwrap(),
        swap_rb_lanes_u64(w605_rgbx)
    );

    // Alignment, bounds, and overlap guards
    assert_eq!(
        src.diff_copy_and_hash_scanline_u64(4, &dst_pages, 2048, 1280, PixelFormat::Bgrx8888),
        Err(HalError::MisalignedAccess)
    );
    assert_eq!(
        src.diff_copy_and_hash_scanline_u64(0, &dst_pages, 2052, 1280, PixelFormat::Bgrx8888),
        Err(HalError::MisalignedAccess)
    );
    assert_eq!(
        src.diff_copy_and_hash_scanline_u64(0, &dst_pages[..1], 0, 1280, PixelFormat::Bgrx8888),
        Err(HalError::OutOfBounds)
    );
    let single = vec![IoMem::alloc_simulated(PAGE_SIZE).unwrap()];
    assert_eq!(
        single[0].diff_copy_and_hash_scanline_u64(0, &single, 0, 512, PixelFormat::Bgrx8888),
        Err(HalError::InvalidArgument)
    );
}

#[test]
fn test_phase58_tile_span_bounding_box_builder_horizontal_split_bridge_vertical_merge_and_cap() {
    // 1. Same-scanline distant horizontal spots (x=40..55 and x=1210..1261 on rows 14..28) MUST split!
    let mut builder = TileSpanBoundingBoxBuilder::new(1280, 800);
    for y in 14..28u32 {
        let mut min_x = [u16::MAX; 32];
        let mut max_x = [0u16; 32];
        let mask = (1u32 << 0) | (1u32 << 18) | (1u32 << 19);
        min_x[0] = 40;
        max_x[0] = 55;
        min_x[18] = 1210;
        max_x[18] = 1215;
        min_x[19] = 1216;
        max_x[19] = 1261;
        builder.push_row(y, mask, &min_x, &max_x);
    }
    let rects = builder.finish(GOP_MIRROR_MAX_DAMAGE_RECTS);
    assert_eq!(rects, vec![(40, 14, 16, 14), (1210, 14, 52, 14)]);

    // 2. Bridging 1 clean 64px tile gap (tile 0: 48..63, tile 1 clean, tile 2: 128..143)
    // and vertical merging across a 4-scanline gap (y=100 and y=104), splitting at gap > 4 (y=110).
    let mut b2 = TileSpanBoundingBoxBuilder::new(1280, 800);
    let mut min_x = [u16::MAX; 32];
    let mut max_x = [0u16; 32];
    let bridged_mask = (1u32 << 0) | (1u32 << 2);
    min_x[0] = 48;
    max_x[0] = 63;
    min_x[2] = 128;
    max_x[2] = 143;
    b2.push_row(100, bridged_mask, &min_x, &max_x);
    b2.push_row(104, bridged_mask, &min_x, &max_x); // y <= 100 + 4 -> merges vertically!
    b2.push_row(110, bridged_mask, &min_x, &max_x); // 110 > 104 + 4 -> new box!
    assert_eq!(
        b2.finish(GOP_MIRROR_MAX_DAMAGE_RECTS),
        vec![(48, 100, 96, 5), (48, 110, 96, 1)]
    );

    // 3. Capping > 16 scattered 2D boxes down to GOP_MIRROR_MAX_DAMAGE_RECTS (16) clamped within (1280, 800)
    let mut b3 = TileSpanBoundingBoxBuilder::new(1280, 800);
    for idx in 0..12u32 {
        let y = idx * 60 + 10;
        b3.push_span(y, 20, 35);
        b3.push_span(y + 2, 1220, 1300); // 1300 clamps to 1279 -> width 60
    }
    let capped = b3.finish(GOP_MIRROR_MAX_DAMAGE_RECTS);
    assert_eq!(capped.len(), GOP_MIRROR_MAX_DAMAGE_RECTS);
    for &(rx, ry, rw, rh) in &capped {
        assert!(rx + rw <= 1280 && ry + rh <= 800);
        // Left-cluster and right-cluster boxes never cross-merge into a full-screen 1280px span!
        assert!(rw <= 80, "unexpected cross-screen merge width {}: {:?}", rw, capped);
    }
}
