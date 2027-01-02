#![forbid(unsafe_code)]

use rxnu_bsd::stackshot_consts::stackshot_kas_darwin25::*;
use rxnu_bsd::stackshot_consts::{
    KCDATA_BUFFER_BEGIN_COMPRESSED, KCDATA_BUFFER_BEGIN_STACKSHOT, KCDATA_TYPE_BUFFER_END,
    STACKSHOT_KCTYPE_TASK_SNAPSHOT, validate_kcdata_stackshot,
};

#[test]
fn test_kas_info_selectors_darwin25() {
    assert_eq!(KAS_INFO_KERNEL_TEXT_SLIDE_SELECTOR, 0);
    assert_eq!(KAS_INFO_KERNEL_SEGMENT_VMADDR_SELECTOR, 1);
    assert_eq!(KAS_INFO_SPTM_TEXT_SLIDE_SELECTOR, 2);
    assert_eq!(KAS_INFO_TXM_TEXT_SLIDE_SELECTOR, 3);
    assert_eq!(KAS_INFO_MAX_SELECTOR, 4);
    assert!(kas_info_selector_valid(0));
    assert!(kas_info_selector_valid(3));
    assert!(!kas_info_selector_valid(-1));
    assert!(!kas_info_selector_valid(4));
}

#[test]
fn test_proc_info_private_calls_and_flavors() {
    assert_eq!(PROC_INFO_CALL_LISTPIDS, 0x01);
    assert_eq!(PROC_INFO_CALL_PIDINFO, 0x02);
    assert_eq!(PROC_INFO_CALL_PIDDYNKQUEUEINFO, 0x0D);
    assert_eq!(PROC_PIDDYNKQUEUEINFO, 0x0D);
    assert_eq!(PROC_INFO_CALL_DELEGATE_TERMINATE, 0x14);
    assert_eq!(PROC_PIDWORKQUEUEINFO, 12);
    assert_eq!(PROC_PIDCOALITIONINFO, 20);
    assert_eq!(PROC_PIDNOTEEXIT, 21);
    assert_eq!(PROC_PIDREGIONPATHINFO2, 22);
    assert_eq!(PROC_PIDREGIONPATHINFO3, 23);
    assert_eq!(PROC_PIDEXITREASONINFO, 24);
    assert_eq!(PROC_PIDEXITREASONBASICINFO, 25);
    assert_eq!(PROC_PIDLISTUPTRS, 26);
    assert_eq!(PROC_PIDVMRTFAULTINFO, 29);
    assert_eq!(PROC_PIDIPCTABLEINFO, 32);
    assert_eq!(PROC_IPC_TABLE_SIZE, 8);
    assert_eq!(PROC_PIDTHREADSCHEDINFO, 33);
    assert_eq!(PROC_THREAD_SCHEDINFO, 33);
    assert_eq!(COALITION_NUM_TYPES, 2);
}

#[test]
fn test_wq_flags_and_proc_workqueueinfo_wire_codec() {
    assert_eq!(WQ_FLAG_THREAD_PRIOMASK, 0x0000_0FFF);
    assert_eq!(WQ_FLAG_THREAD_OVERCOMMIT, 0x0001_0000);
    assert_eq!(WQ_FLAG_THREAD_REUSE, 0x0002_0000);
    assert_eq!(WQ_FLAG_THREAD_NEWSPI, 0x0004_0000);
    assert_eq!(WQ_FLAG_THREAD_COOPERATIVE, 0x0100_0000);
    assert_eq!(WQ_EXCEEDED_CONSTRAINED_THREAD_LIMIT, 0x01);
    assert_eq!(WQ_EXCEEDED_TOTAL_THREAD_LIMIT, 0x02);
    assert_eq!(WQ_FLAGS_AVAILABLE, 0x04);

    let info = ProcWorkqueueInfoWire::new(12, 4, 8, WQ_FLAGS_AVAILABLE | WQ_EXCEEDED_TOTAL_THREAD_LIMIT);
    let encoded = info.encode();
    assert_eq!(encoded.len(), 16);
    assert_eq!(ProcWorkqueueInfoWire::decode(&encoded), Some(info));
    assert!(ProcWorkqueueInfoWire::decode(&encoded[..15]).is_none());
}

#[test]
fn test_stackshot_flags_darwin25_disjoint_and_exact() {
    assert_eq!(STACKSHOT_GET_DQ, 0x01);
    assert_eq!(STACKSHOT_SAVE_LOADINFO, 0x02);
    assert_eq!(STACKSHOT_GET_GLOBAL_MEM_STATS, 0x04);
    assert_eq!(STACKSHOT_SAVE_KEXT_LOADINFO, 0x08);
    assert_eq!(STACKSHOT_ACTIVE_KERNEL_THREADS_ONLY, 0x100);
    assert_eq!(STACKSHOT_GET_BOOT_PROFILE, 0x200);
    assert_eq!(STACKSHOT_SAVE_IMP_DONATION_PIDS, 0x2000);
    assert_eq!(STACKSHOT_SAVE_IN_KERNEL_BUFFER, 0x4000);
    assert_eq!(STACKSHOT_RETRIEVE_EXISTING_BUFFER, 0x8000);
    assert_eq!(STACKSHOT_KCDATA_FORMAT, 0x1_0000);
    assert_eq!(STACKSHOT_ENABLE_BT_FAULTING, 0x2_0000);
    assert_eq!(STACKSHOT_COLLECT_DELTA_SNAPSHOT, 0x4_0000);
    assert_eq!(STACKSHOT_COLLECT_SHAREDCACHE_LAYOUT, 0x8_0000);
    assert_eq!(STACKSHOT_NO_IO_STATS, 0x80_0000);
    assert_eq!(STACKSHOT_THREAD_WAITINFO, 0x100_0000);
    assert_eq!(STACKSHOT_DISABLE_LATENCY_INFO, 0x4000_0000);
    assert_eq!(STACKSHOT_INCLUDE_DRIVER_THREADS_IN_KERNEL, 0x1_0000_0000);
    assert_eq!(STACKSHOT_MTEINFO, 0x8_0000_0000);
    assert_eq!(STACKSHOT_GET_MICROSTACKSHOT, 0x0010);
    assert_eq!(STACKSHOT_GLOBAL_MICROSTACKSHOT_ENABLE, 0x0020);
    assert_eq!(STACKSHOT_GLOBAL_MICROSTACKSHOT_DISABLE, 0x0040);
    assert_eq!(STACKSHOT_SET_MICROSTACKSHOT_MARK, 0x0080);
    assert_eq!(STACKSHOT_KNOWN_FLAGS_MASK.count_ones(), 30);
}

#[test]
fn test_kcdata_hdr_wire_codec_and_magic_parity() {
    assert_eq!(KCDATA_BEGIN_STACKSHOT, KCDATA_BUFFER_BEGIN_STACKSHOT);
    assert_eq!(KCDATA_BEGIN_COMPRESSED, KCDATA_BUFFER_BEGIN_COMPRESSED);
    assert_eq!(KCDATA_END_BUFFER, KCDATA_TYPE_BUFFER_END);

    let hdr = KcdataItemHdrWire::new(STACKSHOT_KCTYPE_TASK_SNAPSHOT, 48, 0x80);
    let raw = hdr.encode();
    assert_eq!(raw.len(), 16);
    assert_eq!(KcdataItemHdrWire::decode(&raw), Some(hdr));
    assert_eq!(&raw[0..4], &STACKSHOT_KCTYPE_TASK_SNAPSHOT.to_le_bytes());
    assert_eq!(&raw[4..8], &48u32.to_le_bytes());
    assert_eq!(&raw[8..16], &0x80u64.to_le_bytes());
}

#[test]
fn test_kcdata_stream_roundtrip_and_parent_validator() {
    let payload_a = [0x11u8, 0x22, 0x33, 0x44];
    let payload_b = [0xAAu8; 16];
    let stream = encode_kcdata_stream(
        KCDATA_BEGIN_STACKSHOT,
        &[
            (0x909, 0x01, &payload_a),
            (0x90E, 0x00, &payload_b),
        ],
    )
    .expect("encode stackshot stream");

    let items = walk_kcdata_items(&stream).expect("walk stackshot stream");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0], (0x909, 0x01, &payload_a[..]));
    assert_eq!(items[1], (0x90E, 0x00, &payload_b[..]));
    assert_eq!(validate_kcdata_stackshot(&stream), Some((0, 0)));

    let compressed = encode_kcdata_stream(KCDATA_BEGIN_COMPRESSED, &[(0x90F, 0, b"25A1")])
        .expect("encode compressed stream");
    assert_eq!(walk_kcdata_items(&compressed).unwrap().len(), 1);
}

#[test]
fn test_kcdata_stream_rejects_malformed_inputs() {
    assert!(encode_kcdata_stream(0xDEAD_BEEF, &[]).is_err());
    assert!(walk_kcdata_items(&[]).is_err());

    let mut bad_begin = encode_kcdata_stream(KCDATA_BEGIN_STACKSHOT, &[]).unwrap();
    bad_begin[0] ^= 0xFF;
    assert!(walk_kcdata_items(&bad_begin).is_err());

    let mut missing_end = encode_kcdata_stream(KCDATA_BEGIN_STACKSHOT, &[(0x90F, 0, b"abc")]).unwrap();
    missing_end.truncate(missing_end.len() - KCDATA_HDR_LEN);
    assert!(walk_kcdata_items(&missing_end).is_err());

    let mut trailing = encode_kcdata_stream(KCDATA_BEGIN_STACKSHOT, &[]).unwrap();
    trailing.push(0);
    assert!(walk_kcdata_items(&trailing).is_err());

    let mut bad_end_size = encode_kcdata_stream(KCDATA_BEGIN_STACKSHOT, &[]).unwrap();
    let end_off = bad_end_size.len() - KCDATA_HDR_LEN;
    bad_end_size[end_off + 4..end_off + 8].copy_from_slice(&4u32.to_le_bytes());
    assert!(walk_kcdata_items(&bad_end_size).is_err());
}
