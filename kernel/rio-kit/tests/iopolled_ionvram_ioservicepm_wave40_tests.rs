#![forbid(unsafe_code)]

use rio_kit::iopolled_ionvram_ioservicepm_darwin25::*;

#[test]
fn polled_file_extent_io_write_read_and_mapping() {
    let mut pio = IoPolledFileIo::new(
        4096,
        vec![
            PolledFileExtent { start: 0x10_0000, length: 64 },
            PolledFileExtent { start: 0x20_0000, length: 64 },
        ],
    )
    .unwrap();
    assert_eq!(pio.capacity(), 128);
    assert_eq!(pio.write_chunk(b"x"), Err(PolledError::NotOpen));

    pio.open(K_IO_POLLED_PREFLIGHT_CORE_DUMP_STATE).unwrap();
    assert_eq!(pio.write_chunk(b"PANIC_DUMP"), Ok(10));
    pio.seek(0);
    let mut buf = [0u8; 10];
    assert_eq!(pio.read_chunk(&mut buf), Ok(10));
    assert_eq!(&buf, b"PANIC_DUMP");

    assert_eq!(pio.map_extent_offset(70), Some((0x20_0006, 58)));
    assert_eq!(pio.map_extent_offset(128), None);
    pio.seek(120);
    assert_eq!(pio.write_chunk(&[0u8; 16]), Err(PolledError::OutOfSpace));
}

#[test]
fn platform_expert_metadata_and_halt_action() {
    let mut pe = PlatformExpertInfo {
        platform_uuid: "00000000-1111-2222-3333-444455556666".into(),
        serial_number: "RXNU0001".into(),
        model: "Mac15,3".into(),
        board_id: "Mac-J504".into(),
        epoch: 1,
        utc_secs: 1_700_000_000,
        coprocessor_version: K_COPROCESSOR_VERSION_2,
        last_action: None,
    };
    assert_eq!(PANIC_FLUSH_BOUNDARY, 16);
    pe.record_halt_restart(K_PE_PANIC_RESTART_CPU);
    assert_eq!(pe.last_action, Some(K_PE_PANIC_RESTART_CPU));
}

#[test]
fn chrp_nvram_header_checksum_roundtrip() {
    let hdr = ChrpNvramHeader::new(CHRP_SIG_COMMON, 128, "common");
    assert!(hdr.is_valid());
    let wire = hdr.encode();
    assert_eq!(wire.len(), CHRP_HEADER_SIZE);
    let decoded = ChrpNvramHeader::decode(&wire).unwrap();
    assert_eq!(decoded, hdr);
    assert!(decoded.is_valid());

    let mut corrupt = wire;
    corrupt[5] ^= 0x01;
    assert!(!ChrpNvramHeader::decode(&corrupt).unwrap().is_valid());
}

#[test]
fn nvram_store_delete_and_sync_special_keys() {
    let mut store = IoNvramStore::new();
    store.set(K_IO_NVRAM_PARTITION_COMMON, "boot-args", b"-v".to_vec());
    store.set(K_IO_NVRAM_PARTITION_SYSTEM, "auto-boot", b"true".to_vec());
    assert_eq!(store.get(K_IO_NVRAM_PARTITION_COMMON, "boot-args"), Some(b"-v".as_slice()));
    assert_eq!(store.get(K_IO_NVRAM_PARTITION_SYSTEM, "auto-boot"), Some(b"true".as_slice()));

    store.set(K_IO_NVRAM_PARTITION_COMMON, K_IO_NVRAM_SYNC_NOW_PROPERTY_KEY, Vec::new());
    store.set(K_IO_NVRAM_PARTITION_COMMON, K_IO_NVRAM_FORCE_SYNC_NOW_PROPERTY_KEY, Vec::new());
    assert_eq!(store.sync_count(), 2);
    assert_eq!(store.force_sync_count(), 1);

    store.set(K_IO_NVRAM_PARTITION_COMMON, K_IO_NVRAM_DELETE_PROPERTY_KEY, b"boot-args".to_vec());
    assert_eq!(store.get(K_IO_NVRAM_PARTITION_COMMON, "boot-args"), None);
}

#[test]
fn service_pm_parent_clamp_and_idle_timer() {
    let states = vec![
        IoPmPowerState { version: 1, capability_flags: 0, output_power_character: 0, input_power_requirement: 0 },
        IoPmPowerState { version: 1, capability_flags: K_PM_REPORT_LOW_POWER, output_power_character: 1, input_power_requirement: 1 },
        IoPmPowerState { version: 1, capability_flags: K_PM_REPORT_POWER_ON | K_PM_REPORT_DEVICE_USABLE, output_power_character: 2, input_power_requirement: 2 },
    ];
    let mut pm = IoServicePmNode::pm_init(states, 1000);
    assert_eq!(pm.current_state, 2);
    assert_eq!(pm.clamp_by_parent(1), 1);
    assert_eq!(pm.change_power_state_to(2), 1);

    pm.clamp_by_parent(2);
    pm.activity_tickle(500);
    assert_eq!(pm.current_state, 2);
    assert!(!pm.poll_idle(1499));
    assert!(pm.poll_idle(1500));
    assert_eq!(pm.current_state, 0);
}

#[test]
fn user_client_dispatch_validates_counts_and_variable_size() {
    let table = [
        IoExternalMethodDispatch {
            check_scalar_input_count: 2,
            check_structure_input_size: 8,
            check_scalar_output_count: 1,
            check_structure_output_size: K_IO_UC_VARIABLE_STRUCTURE_SIZE,
        },
    ];
    let ok = IoExternalMethodArgs {
        selector: 0,
        scalar_input: &[1, 2],
        structure_input: &[0u8; 8],
        scalar_output_count: 1,
        structure_output_size: 128,
        async_wake_port: 0,
    };
    assert!(validate_external_method_dispatch(&table, &ok).is_ok());

    let bad_sel = IoExternalMethodArgs { selector: 5, ..ok };
    assert_eq!(validate_external_method_dispatch(&table, &bad_sel), Err(ExternalMethodError::BadSelector(5)));

    let bad_si = IoExternalMethodArgs { scalar_input: &[1], ..ok };
    assert_eq!(
        validate_external_method_dispatch(&table, &bad_si),
        Err(ExternalMethodError::BadScalarInputCount { got: 1, expected: 2 })
    );

    let bad_struct = IoExternalMethodArgs { structure_input: &[0u8; 4], ..ok };
    assert_eq!(
        validate_external_method_dispatch(&table, &bad_struct),
        Err(ExternalMethodError::BadStructureInputSize { got: 4, expected: 8 })
    );
}

#[test]
fn user_client_dispatch_stats_records_per_selector() {
    let stats = IoUserClientDispatchStats::new(3);
    stats.record(1);
    stats.record(1);
    stats.record(9); // out of bounds safely ignored
    assert_eq!(stats.get(0), 0);
    assert_eq!(stats.get(1), 2);
    assert_eq!(stats.get(9), 0);
}
