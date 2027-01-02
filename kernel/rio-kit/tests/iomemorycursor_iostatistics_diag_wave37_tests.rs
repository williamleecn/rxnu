#![forbid(unsafe_code)]

use rio_kit::iomemorycursor_iostatistics_diag_darwin25::*;

#[test]
fn natural_cursor_splits_max_segment_and_respects_transfer_cap() {
    let cursor = IoMemoryCursor::natural(0x1000, 0x2800);
    let runs = [
        PhysicalSegment { location: 0x10_0000, length: 0x2400 },
        PhysicalSegment { location: 0x20_0000, length: 0x1000 },
    ];
    let (segs, total) = cursor.gen_physical_segments(&runs, 0, 16, 0).unwrap();
    assert_eq!(total, 0x2800);
    assert_eq!(
        segs,
        vec![
            PhysicalSegment { location: 0x10_0000, length: 0x1000 },
            PhysicalSegment { location: 0x10_1000, length: 0x1000 },
            PhysicalSegment { location: 0x10_2000, length: 0x0400 },
            PhysicalSegment { location: 0x20_0000, length: 0x0400 },
        ]
    );
}

#[test]
fn cursor_respects_from_position_boundary_and_4gib_split() {
    // 4 KiB page boundary split
    let page_cursor = IoMemoryCursor::with_specification(0x4000, 0, 1, 0x1000, CursorByteOrder::Natural).unwrap();
    let runs = [PhysicalSegment { location: 0x1_0800, length: 0x1800 }];
    let (segs, total) = page_cursor.gen_physical_segments(&runs, 0x0400, 8, 0).unwrap();
    assert_eq!(total, 0x1400);
    assert_eq!(
        segs,
        vec![
            PhysicalSegment { location: 0x1_0C00, length: 0x0400 },
            PhysicalSegment { location: 0x1_1000, length: 0x1000 },
        ]
    );

    // Implicit 4 GiB boundary split when boundary_size == 0
    let c4g = IoMemoryCursor::natural(0x1_0000, 0);
    let cross = [PhysicalSegment { location: 0xFFFF_F000, length: 0x2000 }];
    let (s4g, t4g) = c4g.gen_physical_segments(&cross, 0, 4, 0).unwrap();
    assert_eq!(t4g, 0x2000);
    assert_eq!(
        s4g,
        vec![
            PhysicalSegment { location: 0xFFFF_F000, length: 0x1000 },
            PhysicalSegment { location: 0x1_0000_0000, length: 0x1000 },
        ]
    );
}

#[test]
fn cursor_big_and_little_endian_wire_encoding_and_errors() {
    let seg = PhysicalSegment { location: 0x0102_0304_0506_0708, length: 0x0000_0000_0000_1234 };
    let be = IoMemoryCursor::big_endian(0x2000, 0).encode_segments(&[seg]);
    assert_eq!(PhysicalSegment::from_be_bytes(&be), Some(seg));
    assert_eq!(&be[0..4], &[0x01, 0x02, 0x03, 0x04]);

    let le = IoMemoryCursor::little_endian(0x2000, 0).encode_segments(&[seg]);
    assert_eq!(PhysicalSegment::from_le_bytes(&le), Some(seg));
    assert_eq!(&le[0..4], &[0x08, 0x07, 0x06, 0x05]);

    assert_eq!(
        IoMemoryCursor::with_specification(0x1000, 0, 3, 0, CursorByteOrder::Natural),
        Err(MemoryCursorError::InvalidAlignment(3))
    );
    let aligned = IoMemoryCursor::with_specification(0x1000, 0, 0x100, 0, CursorByteOrder::Natural).unwrap();
    assert_eq!(
        aligned.gen_physical_segments(&[PhysicalSegment { location: 0x1010, length: 0x100 }], 0, 4, 0),
        Err(MemoryCursorError::UnalignedAddress { location: 0x1010, alignment: 0x100 })
    );
    assert_eq!(
        aligned.gen_physical_segments(&[PhysicalSegment { location: u64::MAX - 0x10, length: 0x100 }], 0, 4, 0),
        Err(MemoryCursorError::AddressOverflow)
    );
}

#[test]
fn iostatistics_header_global_kext_and_class_pack4_roundtrip() {
    assert_eq!(IOSTATISTICS_SIG, 0x494F_5354);
    assert_eq!(IOSTATISTICS_SIG_USERCLIENT, 0x494F_5355);
    assert_eq!(IOSTATISTICS_SIG_WORKLOOP, 0x494F_5357);
    assert_eq!(IOSTATISTICS_VER, 0x2);
    assert_eq!(K_IO_STATISTICS_DRIVER_NAME_LENGTH, 64);
    assert_eq!(K_IO_STATISTICS_CLASS_NAME_LENGTH, 64);
    assert_eq!(K_IO_STATISTICS_PROCESS_NAME_LENGTH, 20);
    assert_eq!(K_IO_STATISTICS_FILTER_INTERRUPT_EVENT_SOURCE_COUNTER, 5);
    assert_eq!(K_IO_STATISTICS_USERCLIENT, 2);

    let hdr = IoStatisticsHeader {
        sig: IOSTATISTICS_SIG,
        ver: IOSTATISTICS_VER,
        seq: 42,
        global_stats_offset: 40,
        kext_stats_offset: 52,
        memory_stats_offset: 84,
        class_stats_offset: 116,
        counter_stats_offset: 128,
        kext_identifiers_offset: 248,
        class_names_offset: 312,
    };
    let wire = hdr.encode();
    assert_eq!(wire.len(), IOSTATISTICS_HEADER_SIZE);
    assert_eq!(IoStatisticsHeader::decode(&wire), Ok(hdr));

    let g = IoStatisticsGlobal { kext_count: 3, class_count: 10, workloops: 2 };
    assert_eq!(IoStatisticsGlobal::decode(&g.encode()), Ok(g));

    let k = IoStatisticsKext { load_tag: 7, load_size: 0x4000, wired_size: 0x2000, class_indexes: vec![0, 2, 5] };
    assert_eq!(IoStatisticsKext::decode(&k.encode()), Ok(k));

    let c = IoStatisticsClass { class_id: 9, super_class_id: 1, class_size: 128 };
    assert_eq!(IoStatisticsClass::decode(&c.encode()), Ok(c));
}

#[test]
fn iostatistics_counter_120_byte_pack4_roundtrip() {
    let ctr = IoStatisticsCounter {
        class_id: 11,
        class_instance_count: 4,
        user_client_created: 2,
        user_client_calls: 99,
        intr_created: 1,
        intr_produced: 500,
        intr_checks_for_work: 505,
        filter_intr_created: 1,
        filter_intr_produced: 20,
        filter_intr_checks_for_work: 22,
        timer_created: 3,
        timer_open_gate_calls: 10,
        timer_close_gate_calls: 10,
        timer_time_on_gate: 0x0123_4567_89AB_CDEF,
        timer_timeouts: 8,
        timer_checks_for_work: 9,
        gate_created: 2,
        gate_open_gate_calls: 30,
        gate_close_gate_calls: 30,
        gate_time_on_gate: 0xDEAD_BEEF_CAFE_BABE,
        gate_action_calls: 29,
        queue_created: 1,
        queue_action_calls: 77,
        derived_created: 1,
        derived_open_gate_calls: 5,
        derived_close_gate_calls: 5,
        derived_time_on_gate: 123_456,
    };
    let wire = ctr.encode();
    assert_eq!(wire.len(), IOSTATISTICS_COUNTER_SIZE);
    assert_eq!(IoStatisticsCounter::decode(&wire), Ok(ctr));
}

#[test]
fn iostatistics_workloop_and_userclient_wire_roundtrip() {
    let wlh = IoStatisticsWorkLoopHeader::new(5, 1);
    assert_eq!(IoStatisticsWorkLoopHeader::decode(&wlh.encode()), Ok(wlh));

    let wl = IoStatisticsWorkLoop {
        attached_event_sources: 4,
        time_on_gate: 0x1122_3344_5566_7788,
        kext_load_tag: 19,
        dependent_kext_load_tags: vec![1, 2, 19],
    };
    assert_eq!(IoStatisticsWorkLoop::decode(&wl.encode()), Ok(wl));

    let mut pname = [0u8; K_IO_STATISTICS_PROCESS_NAME_LENGTH];
    pname[..7].copy_from_slice(b"launchd");
    let uch = IoStatisticsUserClientHeader::new(
        9,
        vec![IoStatisticsUserClientCall { process_name: pname, pid: 1, calls: 42 }],
    );
    let wire = uch.encode();
    assert_eq!(wire.len(), IOSTATISTICS_USERCLIENT_HEADER_PREFIX_SIZE + IOSTATISTICS_USERCLIENT_CALL_SIZE);
    assert_eq!(IoStatisticsUserClientHeader::decode(&wire), Ok(uch));

    let mut bad = wire;
    bad[0] ^= 0xFF;
    assert!(matches!(IoStatisticsUserClientHeader::decode(&bad), Err(IoStatisticsError::InvalidSignature(_))));
}

#[test]
fn diagnostics_snapshot_tracks_instances_and_kext_leaks() {
    let mut diag = IoKitDiagnosticsSnapshot::new();
    diag.record_instance_created("IOService");
    diag.record_instance_created("IOService");
    diag.record_instance_destroyed("IOService");
    assert_eq!(diag.instance_counts.get("IOService"), Some(&1));

    diag.record_kext_alloc("com.example.Clean", 4096);
    diag.record_kext_free("com.example.Clean", 4096);
    diag.record_kext_alloc("com.example.Leaky", 8192);
    diag.record_kext_free("com.example.Leaky", 2048);

    assert_eq!(diag.outstanding_kext_bytes("com.example.Clean"), 0);
    assert_eq!(diag.outstanding_kext_bytes("com.example.Leaky"), 6144);
    assert_eq!(diag.iomalloc_bytes, 6144);
    assert_eq!(diag.leaked_kexts(), vec![("com.example.Leaky".into(), 6144)]);
}
