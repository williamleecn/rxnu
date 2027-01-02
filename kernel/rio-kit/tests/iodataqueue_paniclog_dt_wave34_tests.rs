#![forbid(unsafe_code)]

//! Wave 34 Track 3 (Phase 221) integration tests for `rio_kit::iodataqueue_paniclog_dt_darwin25`.

use rio_kit::iodataqueue_paniclog_dt_darwin25::*;

#[test]
fn iodataqueue_enqueue_dequeue_and_notification_transition() {
    let mut buf = [0u8; DATA_QUEUE_MEMORY_HEADER_SIZE + 64];
    let qsize = IoDataQueueRing::init(&mut buf).unwrap();
    assert_eq!(qsize, 64);
    assert!(IoDataQueueRing::peek(&buf).is_none());

    // Empty -> non-empty requests notification.
    assert!(IoDataQueueRing::enqueue(&mut buf, b"hello").unwrap());
    // Non-empty -> non-empty does not request duplicate notification.
    assert!(!IoDataQueueRing::enqueue(&mut buf, b"world!").unwrap());

    assert_eq!(IoDataQueueRing::peek(&buf), Some(&b"hello"[..]));
    assert_eq!(IoDataQueueRing::dequeue(&mut buf), Some(b"hello".to_vec()));
    assert_eq!(IoDataQueueRing::dequeue(&mut buf), Some(b"world!".to_vec()));
    assert!(IoDataQueueRing::dequeue(&mut buf).is_none());
}

#[test]
fn iodataqueue_wraparound_sentinel_and_full_rejection() {
    let mut buf = [0u8; DATA_QUEUE_MEMORY_HEADER_SIZE + 32];
    IoDataQueueRing::init(&mut buf).unwrap();

    // First entry: 4 + 12 = 16 bytes -> tail = 16
    assert!(IoDataQueueRing::enqueue(&mut buf, &[1u8; 12]).unwrap());
    // Second entry: 4 + 8 = 12 bytes -> tail = 28
    assert!(!IoDataQueueRing::enqueue(&mut buf, &[2u8; 8]).unwrap());
    // Full: only 4 bytes left at tail and head == 0
    assert_eq!(
        IoDataQueueRing::enqueue(&mut buf, &[3u8; 6]),
        Err(IoDataQueueError::QueueFull)
    );

    // Free first entry -> head = 16
    assert_eq!(IoDataQueueRing::dequeue(&mut buf), Some(vec![1u8; 12]));
    // Now 10-byte payload (4 + 10 = 14) doesn't fit at tail=28, wraps with sentinel to 0!
    assert!(!IoDataQueueRing::enqueue(&mut buf, &[3u8; 10]).unwrap());
    assert_eq!(IoDataQueueRing::dequeue(&mut buf), Some(vec![2u8; 8]));
    assert_eq!(IoDataQueueRing::dequeue(&mut buf), Some(vec![3u8; 10]));
    assert!(IoDataQueueRing::dequeue(&mut buf).is_none());
}

#[test]
fn iocircular_queue_latest_overwritten_and_torn_detection() {
    let req = IoCircularDataQueueCodec::required_size(4, 8).unwrap();
    let mut buf = vec![0u8; req];
    IoCircularDataQueueCodec::init(&mut buf, 4, 8).unwrap();

    assert_eq!(
        IoCircularDataQueueCodec::read_latest(&buf),
        Err(IoCircularError::Empty)
    );
    for i in 1u8..=6 {
        let seq = IoCircularDataQueueCodec::push(&mut buf, &[i; 8]).unwrap();
        assert_eq!(seq, i as u64);
    }
    assert_eq!(
        IoCircularDataQueueCodec::read_seq(&buf, 1),
        Err(IoCircularError::Overwritten)
    );
    assert_eq!(
        IoCircularDataQueueCodec::read_latest(&buf),
        Ok((6, vec![6u8; 8]))
    );
    // Corrupt slot generation for seq=6 to simulate a torn write.
    let slot_idx = (6 - 1) % 4;
    let gen_off = CIRCULAR_QUEUE_HEADER_SIZE + slot_idx * (CIRCULAR_SLOT_GEN_SIZE + 8);
    buf[gen_off] ^= 0xFF;
    assert_eq!(
        IoCircularDataQueueCodec::read_seq(&buf, 6),
        Err(IoCircularError::TornRead)
    );
}

#[test]
fn ext_paniclog_multi_uuid_roundtrip_and_truncation_guard() {
    let mut log = ExtPaniclogBuffer::new(256);
    let u1 = [0x11u8; 16];
    let u2 = [0x22u8; 16];
    assert!(log.append(u1, "AppleSMC", EXT_PANICLOG_FLAGS_NONE, b"smc-ok"));
    assert!(log.append(
        u2,
        "this-data-id-is-way-longer-than-thirty-two-bytes-total",
        EXT_PANICLOG_FLAGS_ADD_SEPARATE_KEY,
        b"sep-data"
    ));
    // Oversized entry rejected cleanly.
    assert!(!log.append([0x33u8; 16], "too-big", 0, &[0u8; 256]));

    let encoded = log.encode();
    let decoded = ExtPaniclogBuffer::decode(&encoded).unwrap();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].uuid, u1);
    assert_eq!(decoded[0].payload, b"smc-ok");
    assert_eq!(decoded[1].uuid, u2);
    assert_eq!(decoded[1].flags, EXT_PANICLOG_FLAGS_ADD_SEPARATE_KEY);
    assert_eq!(decoded[1].data_id[MAX_DATA_ID_SIZE - 1], 0);
    assert_eq!(decoded[1].payload, b"sep-data");
    assert_eq!(EXT_PANICLOG_VERSION, 2);
    assert_eq!(MAX_DATA_ID_SIZE, 32);
    assert_eq!(MAX_EXT_PANICLOG_SIZE, 32 * 1024);
}

#[test]
fn iodevicetree_path_parser_and_normalizer() {
    assert_eq!(
        parse_iodevicetree_path("IODeviceTree:/chosen"),
        Some(vec!["chosen"])
    );
    assert_eq!(
        parse_iodevicetree_path("IODeviceTree:/efi/platform/"),
        Some(vec!["efi", "platform"])
    );
    assert_eq!(
        parse_iodevicetree_path("IODeviceTree:/options"),
        Some(vec!["options"])
    );
    assert_eq!(parse_iodevicetree_path("/chosen//boot-args"), Some(vec!["chosen", "boot-args"]));
    assert_eq!(parse_iodevicetree_path("relative/path"), None);
    assert_eq!(parse_iodevicetree_path("IODeviceTree:/chosen/../options"), None);
}

#[test]
fn iocatalogue_flags_match_xnu_12377_headers() {
    assert_eq!(K_IO_CATALOG_ADD_DRIVERS, 1);
    assert_eq!(K_IO_CATALOG_ADD_DRIVERS_NO_MATCH, 2);
    assert_eq!(K_IO_CATALOG_REMOVE_DRIVERS, 3);
    assert_eq!(K_IO_CATALOG_REMOVE_DRIVERS_NO_MATCH, 4);
    assert_eq!(K_IO_CATALOG_START_MATCHING_REMOVED, 5);
    assert_eq!(K_IO_CATALOG_REMOVE_KERNEL_LINKER_REMOVED, 6);
    assert_eq!(K_IO_CATALOG_KEXTD_ACTIVE, 7);
    assert_eq!(K_IO_CATALOG_KEXTD_FINISHED_LAUNCHING, 8);
    assert_eq!(K_IO_CATALOG_RESET_DRIVERS, 9);
    assert_eq!(K_IO_CATALOG_RESET_DRIVERS_NO_MATCH, 10);

    assert_eq!(K_IO_CATALOG_GET_CONTENTS, 1);
    assert_eq!(K_IO_CATALOG_RESET_DEFAULT, 1);
    assert_eq!(K_IO_CATALOG_MODULE_UNLOAD, 1);
    assert_eq!(K_IO_CATALOG_MODULE_TERMINATE, 2);
    assert_eq!(K_IO_CATALOG_SERVICE_TERMINATE, 3);
    assert_eq!(K_IODT_ASSOCIATED_SERVICE_KEY, "associated-service");
    assert_eq!(K_IODT_RECURSIVE, 1);
    assert_eq!(K_IODT_EXCLUSIVE, 2);
    assert_eq!(K_IODT_INTERRUPT_SHARED, 1);
}
