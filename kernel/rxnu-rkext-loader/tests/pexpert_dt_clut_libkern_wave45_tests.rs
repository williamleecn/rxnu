#![forbid(unsafe_code)]

use rxnu_rkext_loader::pexpert_dt_clut_libkern_darwin25::{
    clut8_nearest_index, clut8_to_bgra8888, dt_get_property, dt_lookup_entry,
    dt_parse_memory_map_ranges, dt_prop_padded_len, os_read_big_int32, os_read_little_int32,
    os_read_swap_int16, os_read_swap_int32, os_read_swap_int64, os_write_swap_int16,
    os_write_swap_int32, os_write_swap_int64, sanitize_stack_chk_guard, verify_stack_chk_guard,
    DtError, OsDebugAccumulator, StackChkFailure, ZFlushMode, ZStreamStatus, APPLE_CLUT8_ENTRIES,
    APPLE_CLUT8_RGB, K_PROP_NAME_LENGTH, OS_REPORT_BACKTRACE_FRAMES, Z_BUF_ERROR, Z_DATA_ERROR,
    Z_ERRNO, Z_FINISH, Z_FULL_FLUSH, Z_MEM_ERROR, Z_NEED_DICT, Z_NO_FLUSH, Z_OK,
    Z_PARTIAL_FLUSH, Z_STREAM_END, Z_STREAM_ERROR, Z_SYNC_FLUSH, Z_VERSION_ERROR,
};

fn build_dt_node(props: &[(&str, &[u8])], children: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(props.len() as u32).to_le_bytes());
    out.extend_from_slice(&(children.len() as u32).to_le_bytes());
    for (name, val) in props {
        let mut name_buf = [0u8; K_PROP_NAME_LENGTH];
        let nb = name.as_bytes();
        let copy_len = nb.len().min(K_PROP_NAME_LENGTH - 1);
        name_buf[..copy_len].copy_from_slice(&nb[..copy_len]);
        out.extend_from_slice(&name_buf);
        out.extend_from_slice(&(val.len() as u32).to_le_bytes());
        out.extend_from_slice(val);
        let pad = dt_prop_padded_len(val.len()).unwrap() - val.len();
        out.resize(out.len() + pad, 0);
    }
    for c in children {
        out.extend_from_slice(c);
    }
    out
}

#[test]
fn test_device_tree_lookup_and_padding() {
    let mut mm_bytes = Vec::new();
    mm_bytes.extend_from_slice(&0x8000_0000u64.to_le_bytes());
    mm_bytes.extend_from_slice(&0x0040_0000u64.to_le_bytes());
    mm_bytes.extend_from_slice(&0x9000_0000u64.to_le_bytes());
    mm_bytes.extend_from_slice(&0x0010_0000u64.to_le_bytes());

    let memory_map = build_dt_node(&[("name", b"memory-map\0"), ("reg", &mm_bytes)], &[]);
    let chosen = build_dt_node(&[("name", b"chosen\0"), ("boot-args", b"-v\0")], &[memory_map]);
    let efi_rt = build_dt_node(&[("name", b"runtime-services\0"), ("ver", &[2, 0, 0])], &[]);
    let efi = build_dt_node(&[("name", b"efi\0")], &[efi_rt]);
    let platform = build_dt_node(&[("name", b"platform\0"), ("model", b"rxnu\0")], &[]);
    let root = build_dt_node(&[("name", b"/\0")], &[chosen, efi, platform]);

    let chosen_ref = dt_lookup_entry(&root, None, "/chosen").unwrap();
    assert_eq!(
        dt_get_property(&root, chosen_ref, "boot-args").unwrap().value,
        b"-v\0"
    );

    let mm_ref = dt_lookup_entry(&root, Some(chosen_ref), "memory-map").unwrap();
    let ranges = dt_parse_memory_map_ranges(dt_get_property(&root, mm_ref, "reg").unwrap().value)
        .unwrap();
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[0].paddr, 0x8000_0000);
    assert_eq!(ranges[1].length, 0x0010_0000);

    let efi_rt_ref = dt_lookup_entry(&root, None, "/efi/runtime-services").unwrap();
    assert_eq!(
        dt_get_property(&root, efi_rt_ref, "ver").unwrap().value,
        &[2, 0, 0]
    );
    assert!(dt_lookup_entry(&root, None, "/platform").is_ok());
    assert_eq!(
        dt_lookup_entry(&root, None, "/missing"),
        Err(DtError::NotFound)
    );
}

#[test]
fn test_apple_clut8_bgra_and_nearest() {
    assert_eq!(APPLE_CLUT8_RGB.len(), APPLE_CLUT8_ENTRIES * 3);
    assert_eq!(clut8_to_bgra8888(0), 0xFFFF_FFFF);
    assert_eq!(clut8_to_bgra8888(15), 0xFF00_0000);
    assert_eq!(clut8_to_bgra8888(35), 0xFFFF_0000);
    assert_eq!(clut8_nearest_index(0xFF, 0xFF, 0xFF), 0);
    assert_eq!(clut8_nearest_index(0x00, 0x00, 0x00), 15);
    assert_eq!(clut8_nearest_index(0xFE, 0x02, 0x01), 35);
}

#[test]
fn test_os_byte_order_unaligned_rw() {
    let mut buf = [0u8; 16];
    assert!(os_write_swap_int16(&mut buf, 1, 0x1234));
    assert_eq!(os_read_swap_int16(&buf, 1), Some(0x1234));
    assert!(os_write_swap_int32(&mut buf, 3, 0x89AB_CDEF));
    assert_eq!(os_read_swap_int32(&buf, 3), Some(0x89AB_CDEF));
    assert!(os_write_swap_int64(&mut buf, 5, 0x0123_4567_89AB_CDEF));
    assert_eq!(os_read_swap_int64(&buf, 5), Some(0x0123_4567_89AB_CDEF));
    assert_eq!(os_read_swap_int64(&buf, 10), None);

    let be = [0xDE, 0xAD, 0xBE, 0xEF];
    assert_eq!(os_read_big_int32(&be, 0), Some(0xDEAD_BEEF));
    assert_eq!(os_read_little_int32(&be, 0), Some(0xEFBE_ADDE));
}

#[test]
fn test_os_debug_rate_limiting_and_frame_cap() {
    let mut acc = OsDebugAccumulator::new(1_000, 2);
    assert!(acc.report_with_backtrace(100, "first", &[1, 2, 3, 4, 5, 6]));
    assert!(!acc.report_with_backtrace(500, "suppressed", &[9]));
    assert!(acc.report_with_backtrace(1_100, "second", &[7, 8]));
    assert!(acc.report_with_backtrace(2_500, "third", &[10]));

    assert_eq!(acc.total_reports(), 4);
    assert_eq!(acc.suppressed_count(), 1);
    assert_eq!(acc.records().len(), 2);
    assert_eq!(acc.records()[0].message, "second");
    assert_eq!(acc.records()[1].message, "third");

    let mut acc2 = OsDebugAccumulator::new(0, 4);
    assert!(acc2.report_with_backtrace(1, "cap", &[1, 2, 3, 4, 5, 6]));
    assert_eq!(acc2.records()[0].frames.len(), OS_REPORT_BACKTRACE_FRAMES);
}

#[test]
fn test_stack_chk_guard_and_zlib_constants() {
    let g_zero = sanitize_stack_chk_guard(0);
    assert_ne!(g_zero, 0);
    assert_eq!(g_zero & 0xFF, 0);
    let g_seed = sanitize_stack_chk_guard(0x1122_3344_5566_7788);
    assert_eq!(g_seed, 0x1122_3344_5566_7700);
    assert_eq!(verify_stack_chk_guard(g_seed, g_seed), Ok(()));
    assert_eq!(
        verify_stack_chk_guard(0, 0),
        Err(StackChkFailure::ExpectedZero)
    );
    assert_eq!(
        verify_stack_chk_guard(g_seed, g_seed ^ 0x100),
        Err(StackChkFailure::Mismatch {
            expected: g_seed,
            observed: g_seed ^ 0x100
        })
    );

    assert_eq!(ZFlushMode::from_code(Z_NO_FLUSH), Some(ZFlushMode::NoFlush));
    assert_eq!(
        ZFlushMode::from_code(Z_PARTIAL_FLUSH),
        Some(ZFlushMode::PartialFlush)
    );
    assert_eq!(ZFlushMode::from_code(Z_SYNC_FLUSH), Some(ZFlushMode::SyncFlush));
    assert_eq!(ZFlushMode::from_code(Z_FULL_FLUSH), Some(ZFlushMode::FullFlush));
    assert_eq!(ZFlushMode::from_code(Z_FINISH), Some(ZFlushMode::Finish));
    assert_eq!(ZFlushMode::from_code(2), None);

    for (code, is_err) in [
        (Z_OK, false),
        (Z_STREAM_END, false),
        (Z_NEED_DICT, false),
        (Z_ERRNO, true),
        (Z_STREAM_ERROR, true),
        (Z_DATA_ERROR, true),
        (Z_MEM_ERROR, true),
        (Z_BUF_ERROR, true),
        (Z_VERSION_ERROR, true),
    ] {
        let st = ZStreamStatus::from_code(code).unwrap();
        assert_eq!(st.code(), code);
        assert_eq!(st.is_error(), is_err);
    }
}
