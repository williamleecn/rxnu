//! Stage M114 (`v21.4.0`) — External Host Integration Tests for BSD `/dev/mmcblk0`
//! (`SdhciMmcSubsystem`), PCIe `sdhci-pci` (`1b36:0007`, Intel VT-d Domain `23`,
//! `IOVA = 0x4000_0000`) Presence Attach, `SdhciCardInfoWire` (24B) & `SdhciSectorIoWire` (520B)
//! Codecs, `512B` Sector `write_sector_raw` / `read_sector_raw` & Out-of-Range LBA Rejection,
//! Unaligned Sub-Sector Read-Modify-Write (`write_at` / `read_at` across `500..530`), Lock-Free
//! `SeqLock` Even-Parity Telemetry, and `sysctl [1, 195]` (`kern.sdhci_summary`) Formatting.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sdhci_mmc::{
    SdhciCardInfoWire, SdhciMmcSubsystem, SdhciSectorIoWire, DEV_MMCBLK0_PATH,
    KERN_SDHCI_SUMMARY_OID, SDHCI_CARD_INFO_WIRE_LEN, SDHCI_DMA_IOVA_BASE, SDHCI_FALLBACK_BYTES,
    SDHCI_FALLBACK_SECTORS, SDHCI_IOC_GET_CARD_INFO, SDHCI_IOC_READ_SECTOR,
    SDHCI_IOC_WRITE_SECTOR, SDHCI_SECTOR_BYTES, SDHCI_SECTOR_IO_WIRE_LEN, SDHCI_VTD_DOMAIN_ID,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m114_01_sdhci_mmc_constants() {
    assert_eq!(DEV_MMCBLK0_PATH, "/dev/mmcblk0");
    assert_eq!(KERN_SDHCI_SUMMARY_OID, 195);
    assert_eq!(SDHCI_VTD_DOMAIN_ID, 23);
    assert_eq!(SDHCI_DMA_IOVA_BASE, 0x4000_0000);
    assert_eq!(SDHCI_SECTOR_BYTES, 512);
    assert_eq!(SDHCI_FALLBACK_SECTORS, 128);
    assert_eq!(SDHCI_FALLBACK_BYTES, 65_536);
    assert_eq!(SDHCI_IOC_GET_CARD_INFO, 0x4018_4D01);
    assert_eq!(SDHCI_IOC_READ_SECTOR, 0xC208_4D02);
    assert_eq!(SDHCI_IOC_WRITE_SECTOR, 0x8208_4D03);
}

#[test]
fn test_m114_02_sdhci_card_info_wire_24b_and_sector_io_wire_520b_roundtrips() {
    assert_eq!((SdhciCardInfoWire::SIZE, SDHCI_CARD_INFO_WIRE_LEN), (24, 24));
    assert_eq!((SdhciSectorIoWire::SIZE, SDHCI_SECTOR_IO_WIRE_LEN), (520, 520));

    let info = SdhciCardInfoWire::new(2, SDHCI_VTD_DOMAIN_ID, 1, 512, 128, 0x0578_34B4);
    let info_bytes = info.encode();
    assert_eq!(info_bytes.len(), 24);
    assert_eq!(SdhciCardInfoWire::decode(&info_bytes), Some(info));
    assert_eq!(SdhciCardInfoWire::decode(&info_bytes[..23]), None);
    assert_eq!(SdhciCardInfoWire::decode(&[]), None);

    let mut pattern = [0u8; SDHCI_SECTOR_BYTES];
    for (idx, b) in pattern.iter_mut().enumerate() {
        *b = (idx as u8).wrapping_mul(11).wrapping_add(0x3D);
    }
    let write_wire = SdhciSectorIoWire::new_write(42, 0x5, pattern);
    let sec_bytes = write_wire.encode();
    assert_eq!(sec_bytes.len(), 520);
    assert_eq!(SdhciSectorIoWire::decode(&sec_bytes), Some(write_wire));
    assert_eq!(SdhciSectorIoWire::decode(&sec_bytes[..519]), None);

    let read_wire = SdhciSectorIoWire::new_read(19, 0);
    assert_eq!(SdhciSectorIoWire::decode(&read_wire.encode()), Some(read_wire));
}

#[test]
fn test_m114_03_attach_pci_presence_card_info_and_fallback_defaults() {
    let sub = SdhciMmcSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.total_sectors(), 128);
    assert_eq!(sub.total_size_bytes(), 65_536);
    assert_eq!(sub.telemetry_snapshot().vtd_domain, SDHCI_VTD_DOMAIN_ID);

    sub.attach_pci_presence(true, 2, 0x0578_34B4, 128, 23);
    assert!(sub.hw_attached());
    assert_eq!(sub.total_sectors(), 128);
    assert_eq!(sub.total_size_bytes(), 65_536);
    assert_eq!(sub.poll_readiness(), (65_536, true));
    assert_eq!(
        sub.card_info_wire(),
        SdhciCardInfoWire::new(2, 23, 1, 512, 128, 0x0578_34B4)
    );

    // Zero `total_sectors` or `vtd_domain` falls back cleanly to `(128, 23)`.
    sub.attach_pci_presence(false, 3, 0x0102_0304, 0, 0);
    let snap = sub.telemetry_snapshot();
    assert!(!snap.hw_pci);
    assert_eq!((snap.spec_ver, snap.total_sectors, snap.vtd_domain), (3, 128, 23));
}

#[test]
fn test_m114_04_write_sector_raw_read_sector_raw_512b_roundtrip_and_oob_lba() {
    let sub = SdhciMmcSubsystem::new();
    sub.attach_pci_presence(true, 2, 0x0578_34B4, 128, 23);

    // Unwritten sector reads deterministic zeroes.
    let mut probe = [0xFFu8; SDHCI_SECTOR_BYTES];
    assert_eq!(sub.read_sector_raw(0, &mut probe), Ok(()));
    assert_eq!(probe, [0u8; SDHCI_SECTOR_BYTES]);

    let mut sec_a = [0u8; SDHCI_SECTOR_BYTES];
    let mut sec_b = [0u8; SDHCI_SECTOR_BYTES];
    for i in 0..SDHCI_SECTOR_BYTES {
        sec_a[i] = ((i * 7 + 0x21) & 0xFF) as u8;
        sec_b[i] = ((i * 13 + 0x9E) & 0xFF) as u8;
    }

    assert_eq!(sub.write_sector_raw(0, &sec_a), Ok(()));
    assert_eq!(sub.write_sector_raw(127, &sec_b), Ok(()));

    let mut out_a = [0u8; SDHCI_SECTOR_BYTES];
    let mut out_b = [0u8; SDHCI_SECTOR_BYTES];
    assert_eq!(sub.read_sector_raw(0, &mut out_a), Ok(()));
    assert_eq!(sub.read_sector_raw(127, &mut out_b), Ok(()));
    assert_eq!(out_a, sec_a);
    assert_eq!(out_b, sec_b);

    // Out-of-range LBAs (`>= 128`) are rejected with `Errno::Einval`.
    for bad_lba in [128u32, 129, 4096, u32::MAX] {
        assert_eq!(sub.write_sector_raw(bad_lba, &sec_a), Err(Errno::Einval));
        assert_eq!(sub.read_sector_raw(bad_lba, &mut out_a), Err(Errno::Einval));
    }
}

#[test]
fn test_m114_05_unaligned_write_at_read_at_sub_sector_rmw_across_boundary() {
    let sub = SdhciMmcSubsystem::new();
    sub.attach_pci_presence(true, 2, 0x0578_34B4, 128, 23);

    // Pre-fill LBA 0 (`0..512`) with `0x11` and LBA 1 (`512..1024`) with `0x22`.
    assert_eq!(sub.write_sector_raw(0, &[0x11u8; SDHCI_SECTOR_BYTES]), Ok(()));
    assert_eq!(sub.write_sector_raw(1, &[0x22u8; SDHCI_SECTOR_BYTES]), Ok(()));

    // Unaligned 30-byte write across sector boundary `500..530` (12B in LBA 0 + 18B in LBA 1).
    let cross_payload = b"RXNU_M114_SDHCI_CROSS_BOUNDARY";
    assert_eq!(cross_payload.len(), 30);
    assert_eq!(sub.write_at(500, cross_payload), Ok(30));

    let mut cross_read = [0u8; 30];
    assert_eq!(sub.read_at(500, &mut cross_read), Ok(30));
    assert_eq!(&cross_read, cross_payload);

    // Verify surrounding bytes in LBA 0 (`0..500`) and LBA 1 (`530..1024`) remained untouched.
    let mut lba0 = [0u8; SDHCI_SECTOR_BYTES];
    let mut lba1 = [0u8; SDHCI_SECTOR_BYTES];
    sub.read_sector_raw(0, &mut lba0).unwrap();
    sub.read_sector_raw(1, &mut lba1).unwrap();
    assert!(lba0[..500].iter().all(|&b| b == 0x11));
    assert_eq!(&lba0[500..512], &cross_payload[..12]);
    assert_eq!(&lba1[..18], &cross_payload[12..30]);
    assert!(lba1[18..].iter().all(|&b| b == 0x22));

    // EOF read returns `Ok(0)`; out-of-bounds and overflowing writes return `Err(Errno::Einval)`.
    let mut eof_buf = [0u8; 8];
    assert_eq!(sub.read_at(SDHCI_FALLBACK_BYTES, &mut eof_buf), Ok(0));
    assert_eq!(sub.write_at(SDHCI_FALLBACK_BYTES - 4, b"12345"), Err(Errno::Einval));
    assert_eq!(sub.write_at(usize::MAX, b"AB"), Err(Errno::Einval));
}

#[test]
fn test_m114_06_seqlock_even_telemetry_sequence_and_format_summary() {
    let sub = SdhciMmcSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);

    sub.attach_pci_presence(true, 2, 0x0578_34B4, 128, 23);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    assert_eq!(sub.write_sector_raw(4, &[0x5Au8; SDHCI_SECTOR_BYTES]), Ok(()));
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    let mut rx = [0u8; SDHCI_SECTOR_BYTES];
    assert_eq!(sub.read_sector_raw(4, &mut rx), Ok(()));
    assert_eq!(rx, [0x5Au8; SDHCI_SECTOR_BYTES]);
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let snap = sub.telemetry_snapshot();
    assert!(snap.hw_pci);
    assert_eq!(
        (
            snap.vtd_domain,
            snap.spec_ver,
            snap.caps,
            snap.total_sectors,
            snap.read_blks,
            snap.write_blks,
            snap.bytes_xfer,
        ),
        (23, 2, 0x0578_34B4, 128, 1, 1, 1024)
    );

    let expected = "hw_pci=1 vtd_domain=23 spec_ver=2 caps=0x57834b4 read_blks=1 write_blks=1 bytes_xfer=1024 seqlock_seq=6";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m114_07_dev_mmcblk0_ioctl_card_info_and_sector_rw() {
    let sub = SdhciMmcSubsystem::new();
    sub.attach_pci_presence(true, 2, 0x0578_34B4, 128, 23);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(11410, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.handle_ioctl(&proc, SDHCI_IOC_GET_CARD_INFO, 0), Err(Errno::Efault));
    assert_eq!(sub.handle_ioctl(&proc, 0xDEAD_BEEF, va), Err(Errno::Enotty));

    assert_eq!(sub.ioctl_dev_mmcblk0(SDHCI_IOC_GET_CARD_INFO, va, &proc), Ok(0));
    let info_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(va, SDHCI_CARD_INFO_WIRE_LEN)
        .unwrap();
    assert_eq!(
        SdhciCardInfoWire::decode(&info_raw),
        Some(SdhciCardInfoWire::new(2, 23, 1, 512, 128, 0x0578_34B4))
    );

    let mut tx_data = [0u8; SDHCI_SECTOR_BYTES];
    tx_data[..16].copy_from_slice(b"MMCBLK0_IOCTL_OK");
    let write_req = SdhciSectorIoWire::new_write(9, 0, tx_data);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x100, &write_req.encode())
        .unwrap();
    assert_eq!(sub.ioctl_dev_mmcblk0(SDHCI_IOC_WRITE_SECTOR, va + 0x100, &proc), Ok(0));

    let read_req = SdhciSectorIoWire::new_read(9, 0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x400, &read_req.encode())
        .unwrap();
    assert_eq!(sub.ioctl_dev_mmcblk0(SDHCI_IOC_READ_SECTOR, va + 0x400, &proc), Ok(0));
    let read_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(va + 0x400, SDHCI_SECTOR_IO_WIRE_LEN)
        .unwrap();
    let decoded = SdhciSectorIoWire::decode(&read_raw).unwrap();
    assert_eq!(decoded.lba, 9);
    assert_eq!(&decoded.data[..16], b"MMCBLK0_IOCTL_OK");
    assert_eq!(sub.telemetry_sequence() % 2, 0);
}
