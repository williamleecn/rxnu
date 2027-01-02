#![forbid(unsafe_code)]

use rxnu_fat32::disktab_dkstat_appleraid_spec::{
    crc32c_castagnoli, probe_apple_volume_header, probe_appleraid_header,
    probe_corestorage_header, AppleRaidLevel, DiskIoStatsAccumulator, DisktabEntry,
    DisktabPartition, DkstatCpuTicks, DkstatTtyCounters, ProbedVolumeFormat, VolumeProbeError,
    APPLERAID_MAGIC, CORESTORAGE_SIG, CORESTORAGE_SIG_OFFSET, CPUSTATES, CP_IDLE, CP_INTR, CP_NICE,
    CP_SYS, CP_USER, DISKTAB_NPART, DISKTAB_PATH,
};

fn build_corestorage_fixture(block_size: u32, phys_size: u64, pv_uuid: [u8; 16]) -> [u8; 512] {
    let mut buf = [0u8; 512];
    buf[0x04..0x08].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // crc seed
    buf[0x08..0x0A].copy_from_slice(&1u16.to_le_bytes()); // version
    buf[0x0A..0x0C].copy_from_slice(&0x0010u16.to_le_bytes()); // block_type
    buf[0x38..0x3C].copy_from_slice(&block_size.to_le_bytes());
    buf[0x40..0x48].copy_from_slice(&phys_size.to_le_bytes());
    buf[CORESTORAGE_SIG_OFFSET..CORESTORAGE_SIG_OFFSET + 2].copy_from_slice(CORESTORAGE_SIG);
    buf[0x120..0x130].copy_from_slice(&pv_uuid);
    buf[0x130..0x140].copy_from_slice(&[0xAA; 16]);
    let crc = crc32c_castagnoli(&buf[0x08..512]);
    buf[0x00..0x04].copy_from_slice(&crc.to_le_bytes());
    buf
}

fn build_appleraid_fixture(level: u32, chunk_size: u32, idx: u32, count: u32) -> [u8; 128] {
    let mut buf = [0u8; 128];
    buf[0..APPLERAID_MAGIC.len()].copy_from_slice(APPLERAID_MAGIC);
    buf[0x10..0x14].copy_from_slice(&2u32.to_le_bytes()); // version
    buf[0x14..0x18].copy_from_slice(&level.to_le_bytes());
    buf[0x18..0x1C].copy_from_slice(&chunk_size.to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&idx.to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&count.to_le_bytes());
    buf[0x28..0x30].copy_from_slice(&42u64.to_le_bytes());
    buf[0x30..0x40].copy_from_slice(&[0x11; 16]);
    buf[0x40..0x50].copy_from_slice(&[0x22; 16]);
    buf
}

#[test]
fn test_disktab_geometry_and_partitions() {
    assert_eq!(DISKTAB_PATH, "/etc/disktab");
    let mut parts: [DisktabPartition; DISKTAB_NPART] = core::array::from_fn(|_| DisktabPartition::default());
    parts[0].p_size = 1024;
    parts[0].p_bsize = 4096;
    parts[0].p_mountpt = String::from("/");
    parts[0].p_type = String::from("hfs");
    parts[1].p_base = 1024;
    parts[1].p_size = 512;
    parts[1].p_type = String::from("swap");

    let dt = DisktabEntry {
        d_name: String::from("rxnu0"),
        d_type: String::from("virtio"),
        d_secsize: 512,
        d_ntracks: 16,
        d_nsectors: 63,
        d_ncylinders: 100,
        d_rpm: 7200,
        d_front: 0,
        d_back: 0,
        d_ngroups: 0,
        d_ag_size: 0,
        d_ag_alts: 0,
        d_ag_off: 0,
        d_boot0_blkno: [0, 16],
        d_bootfile: String::from("mach_kernel"),
        d_hostname: String::from("rxnu-host"),
        d_rootpartition: b'a',
        d_rwpartition: b'b',
        d_partitions: parts,
    };
    assert_eq!(dt.total_sectors(), 100_800);
    assert_eq!(dt.active_partitions(), 2);
    assert_eq!(dt.partition(0).unwrap().p_type, "hfs");
    assert!(dt.partition(8).is_none());
}

#[test]
fn test_dkstat_cpu_ticks_tty_and_disk_iops() {
    assert_eq!(CPUSTATES, 5);
    let mut cpu = DkstatCpuTicks::default();
    cpu.record(CP_USER, 300);
    cpu.record(CP_NICE, 50);
    cpu.record(CP_SYS, 100);
    cpu.record(CP_INTR, 50);
    cpu.record(CP_IDLE, 500);
    assert_eq!(cpu.total(), 1000);
    assert_eq!(cpu.busy(), 500);
    assert_eq!(cpu.utilization_permille(), 500);

    let tty = DkstatTtyCounters {
        tk_cancc: 10,
        tk_nin: 20,
        tk_nout: 30,
        tk_rawcc: 40,
    };
    assert_eq!(tty.tk_nin + tty.tk_nout, 50);

    let mut io = DiskIoStatsAccumulator::default();
    io.record_read(4096, 100_000);
    io.record_read(8192, 300_000);
    io.record_write(4096, 500_000);
    io.record_error();
    assert_eq!(io.avg_read_latency_ns(), 200_000);
    assert_eq!(io.avg_write_latency_ns(), 500_000);
    assert_eq!(io.iops_for_window_ns(1_000_000_000), 3);
    assert_eq!(io.errors, 1);
}

#[test]
fn test_corestorage_probe_valid_and_crc_mismatch() {
    let pv_uuid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let mut raw = build_corestorage_fixture(4096, 1024 * 1024 * 1024, pv_uuid);
    let hdr = probe_corestorage_header(&raw).expect("valid CoreStorage header");
    assert_eq!(hdr.version, 1);
    assert_eq!(hdr.block_size, 4096);
    assert_eq!(hdr.physical_size, 1024 * 1024 * 1024);
    assert_eq!(hdr.pv_uuid, pv_uuid);
    assert_eq!(
        probe_apple_volume_header(&raw),
        ProbedVolumeFormat::CoreStorage(hdr)
    );

    raw[0x40] ^= 0x01;
    assert!(matches!(
        probe_corestorage_header(&raw),
        Err(VolumeProbeError::Crc32cMismatch { .. })
    ));
}

#[test]
fn test_appleraid_probe_stripe_and_mirror() {
    let stripe_raw = build_appleraid_fixture(1, 32768, 0, 2);
    let stripe = probe_appleraid_header(&stripe_raw).expect("valid AppleRAID stripe");
    assert_eq!(stripe.level, AppleRaidLevel::Stripe);
    assert_eq!(stripe.chunk_size, 32768);
    assert_eq!(stripe.member_index, 0);
    assert_eq!(stripe.member_count, 2);
    assert_eq!(stripe.sequence_number, 42);
    assert_eq!(
        probe_apple_volume_header(&stripe_raw),
        ProbedVolumeFormat::AppleRaid(stripe)
    );

    let mirror_raw = build_appleraid_fixture(2, 0, 1, 2);
    let mirror = probe_appleraid_header(&mirror_raw).expect("valid AppleRAID mirror");
    assert_eq!(mirror.level, AppleRaidLevel::Mirror);
    assert_eq!(mirror.chunk_size, 0);
}

#[test]
fn test_probe_rejects_truncated_and_unknown_buffers() {
    assert_eq!(
        probe_corestorage_header(&[0u8; 64]),
        Err(VolumeProbeError::TruncatedBuffer)
    );
    assert_eq!(
        probe_appleraid_header(&[0u8; 16]),
        Err(VolumeProbeError::TruncatedBuffer)
    );
    assert_eq!(
        probe_apple_volume_header(&[0u8; 512]),
        ProbedVolumeFormat::Unknown
    );
}
