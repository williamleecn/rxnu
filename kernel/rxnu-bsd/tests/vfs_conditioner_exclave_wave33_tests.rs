#![forbid(unsafe_code)]

use rxnu_bsd::vfs_conditioner_exclave_darwin25::*;

#[test]
fn test_disk_conditioner_ioc_numbers_and_roundtrip() {
    assert_eq!(DISK_CONDITIONER_INFO_WIRE_LEN, 64);
    assert_eq!(DISK_CONDITIONER_IOC_GET, 0x4040_4112);
    assert_eq!(DISK_CONDITIONER_FSCTL_GET, 0x4000_4112);
    assert_eq!(DISK_CONDITIONER_IOC_SET, 0x8040_4113);
    assert_eq!(DISK_CONDITIONER_FSCTL_SET, 0x8000_4113);

    let info = DiskConditionerInfoWire {
        enabled: 1,
        _pad0: 0,
        access_time_usec: 150,
        read_throughput_mbps: 4000,
        write_throughput_mbps: 2000,
        is_ssd: 1,
        ioqueue_depth: 32,
        maxreadcnt: 1024 * 1024,
        maxwritecnt: 512 * 1024,
        segreadcnt: 64,
        segwritecnt: 32,
        _pad_tail: [0; 8],
    };
    let raw = info.encode();
    assert_eq!(raw.len(), 64);
    let decoded = DiskConditionerInfoWire::decode(&raw).expect("decode disk_conditioner_info");
    assert_eq!(decoded, info);
    assert!(DiskConditionerInfoWire::decode(&raw[..63]).is_none());
}

#[test]
fn test_disk_conditioner_delay_and_clamp() {
    let mut ssd = DiskConditionerInfoWire {
        enabled: 0,
        access_time_usec: 100,
        read_throughput_mbps: 8, // 1 MiB/s
        write_throughput_mbps: 8,
        is_ssd: 1,
        maxreadcnt: 65536,
        maxwritecnt: 32768,
        ..Default::default()
    };
    assert_eq!(estimate_conditioned_io_delay_usec(&ssd, 1024 * 1024, false), 0);
    assert_eq!(clamp_mount_io_count(&ssd, 131072, 131072, false), 131072);

    ssd.enabled = 1;
    // 1 MiB at 8 Mibit/s (= 1 MiB/s) takes 1_000_000 usec + 100 usec access time.
    assert_eq!(
        estimate_conditioned_io_delay_usec(&ssd, 1024 * 1024, false),
        1_000_100
    );
    assert_eq!(clamp_mount_io_count(&ssd, 131072, 131072, false), 65536);
    assert_eq!(clamp_mount_io_count(&ssd, 131072, 131072, true), 32768);

    // HDD with higher access time and slower write throughput.
    let hdd = DiskConditionerInfoWire {
        enabled: 1,
        access_time_usec: 9000,
        read_throughput_mbps: 800,  // 100 MiB/s
        write_throughput_mbps: 400, // 50 MiB/s
        is_ssd: 0,
        ..Default::default()
    };
    let read_delay = estimate_conditioned_io_delay_usec(&hdd, 1024 * 1024, false);
    let write_delay = estimate_conditioned_io_delay_usec(&hdd, 1024 * 1024, true);
    assert_eq!(read_delay, 9000 + 10_000);
    assert_eq!(write_delay, 9000 + 20_000);
}

#[test]
fn test_io_compression_stats_constants_and_wire_roundtrip() {
    assert_eq!(IO_COMPRESSION_STATS_DEFAULT_BLOCK_SIZE, 4096);
    assert_eq!(IO_COMPRESSION_STATS_MIN_BLOCK_SIZE, 4096);
    assert_eq!(IO_COMPRESSION_STATS_MAX_BLOCK_SIZE, 1024 * 1024 * 1024);
    assert_eq!(IO_COMPRESSION_STATS_WIRE_LEN, 360);

    let mut acc = IoCompressionStatsAccumulator::new();
    acc.record_buffer(4096, 1024);
    acc.record_buffer(8192, 4096);
    acc.record_block(1024);
    acc.record_block(99999);

    let raw = acc.stats.encode();
    assert_eq!(raw.len(), IO_COMPRESSION_STATS_WIRE_LEN);
    let decoded = IoCompressionStatsWire::decode(&raw).expect("decode io_compression_stats");
    assert_eq!(decoded, acc.stats);
    assert_eq!(decoded.uncompressed_size, 12288);
    assert_eq!(decoded.compressed_size, 5120);
    assert_eq!(decoded.block_compressed_size_dist[4], 1);
    assert_eq!(
        decoded.block_compressed_size_dist[IOCS_BLOCK_NUM_SIZE_BUCKETS - 1],
        1
    );
    assert!(IoCompressionStatsWire::decode(&raw[..359]).is_none());
}

#[test]
fn test_io_compression_bucket_mapping() {
    assert_eq!(IoCompressionStatsAccumulator::size_bucket(0), 0);
    assert_eq!(IoCompressionStatsAccumulator::size_bucket(4096), 0);
    assert_eq!(IoCompressionStatsAccumulator::size_bucket(4097), 1);
    assert_eq!(IoCompressionStatsAccumulator::size_bucket(8192), 1);
    assert_eq!(IoCompressionStatsAccumulator::size_bucket(8193), 2);
    assert_eq!(
        IoCompressionStatsAccumulator::size_bucket(2 * 1024 * 1024),
        IOCS_BUFFER_MAX_BUCKET
    );

    assert_eq!(IoCompressionStatsAccumulator::compressibility_bucket(4096, 4096), 0);
    assert_eq!(IoCompressionStatsAccumulator::compressibility_bucket(4096, 5000), 0);
    assert_eq!(IoCompressionStatsAccumulator::compressibility_bucket(4096, 2048), 5);
    assert_eq!(IoCompressionStatsAccumulator::compressibility_bucket(4096, 0), 6);
}

#[test]
fn test_exclave_fs_constants_and_dirent_roundtrip() {
    assert_eq!(EXCLAVE_FS_BASEDIR_ROOT_ID, 0);
    assert_eq!(EXCLAVE_FS_SYNC_OP_BARRIER, 0);
    assert_eq!(EXCLAVE_FS_SYNC_OP_FULL, 1);
    assert_eq!(EXCLAVE_FS_SYNC_OP_UBC, 2);
    assert_eq!(
        EXCLAVE_FS_REGISTER_ENTITLEMENT,
        "com.apple.private.vfs.exclave-fs-register"
    );
    assert_eq!(
        EXCLAVE_FS_LIST_ENTITLEMENT,
        "com.apple.private.vfs.exclave-fs-list"
    );
    assert_eq!(EXCLAVE_FS_DIRENT_WIRE_LEN, 52);

    let mut stream = Vec::new();
    push_exclave_dirent(&mut stream, 1, 1001, 4096, [1, 2, 3, 4, 5], b"alpha.bin");
    push_exclave_dirent(&mut stream, 2, 1002, 0, [6, 7, 8, 9, 10], b"dir");

    let entries: Vec<_> = ExclaveFsDirentIter::new(&stream).collect();
    assert_eq!(entries.len(), 2);

    let (h0, n0) = entries[0];
    let len0 = h0.length;
    let fid0 = h0.file_id;
    let dl0 = h0.data_length;
    let ot0 = h0.obj_type;
    let attrs0 = h0.returned_attrs;
    assert_eq!(len0 as usize, (52 + 9 + 3) & !3);
    assert_eq!(fid0, 1001);
    assert_eq!(dl0, 4096);
    assert_eq!(ot0, 1);
    assert_eq!(attrs0, [1, 2, 3, 4, 5]);
    assert_eq!(n0, b"alpha.bin");

    let (h1, n1) = entries[1];
    let fid1 = h1.file_id;
    let ot1 = h1.obj_type;
    assert_eq!(fid1, 1002);
    assert_eq!(ot1, 2);
    assert_eq!(n1, b"dir");
}

#[test]
fn test_exclave_fs_dirent_iter_rejects_truncated_entry() {
    let mut stream = Vec::new();
    push_exclave_dirent(&mut stream, 1, 55, 12, [0; 5], b"file.txt");
    // Truncate by 1 byte -> iterator must safely yield None.
    stream.pop();
    assert!(ExclaveFsDirentIter::new(&stream).next().is_none());
}
