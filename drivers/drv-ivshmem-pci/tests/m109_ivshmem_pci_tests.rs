//! Stage M109 (`v20.4.0`) — `drv-ivshmem-pci` PCI/VT-d/BAR0/BAR2 Constants (`1af4:1110`,
//! Intel VT-d Domain `22`, `IOVA = 0x3F00_0000`), Doorbell `((peer_id << 16) | vector)` Codec,
//! `from_mmio_for_test` / BAR0 `IVPosition` + `Doorbell` MMIO Write, BAR2 Shared Memory
//! Aligned/Unaligned Read/Write Roundtrip + Out-of-Bounds Rejection, `IvshmemDmaScratchRecord`
//! 64-Byte Wire Codec, and Lock-Free `SeqLock<IvshmemTelemetry>` Sequence Parity Suite.

#![forbid(unsafe_code)]

use drv_ivshmem_pci::{
    decode_doorbell_reg, encode_doorbell_reg, IvshmemDmaScratchRecord, IvshmemPciController,
    IvshmemTelemetry, IOREG_IVSHMEM_BUNDLE_ID, IOREG_IVSHMEM_CLASS, IOREG_IVSHMEM_DRIVER_NAME,
    IOREG_IVSHMEM_TRANSPORT, IVSHMEM_BAR0_INDEX, IVSHMEM_BAR0_MIN_BYTES, IVSHMEM_BAR0_QEMU_BYTES,
    IVSHMEM_BAR2_INDEX, IVSHMEM_DMA_IOVA_BASE, IVSHMEM_DMA_SCRATCH_BYTES,
    IVSHMEM_DMA_SCRATCH_MAGIC, IVSHMEM_PCI_DEVICE_ID, IVSHMEM_PCI_MATCH_RULES,
    IVSHMEM_PCI_VENDOR_ID, IVSHMEM_REG_DOORBELL, IVSHMEM_REG_INTRMASK, IVSHMEM_REG_INTRSTATUS,
    IVSHMEM_REG_IVPOSITION, IVSHMEM_SHM_MAX_MAP_BYTES, IVSHMEM_SHM_MIN_BYTES,
    VTD_IVSHMEM_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m109_ivshmem_pci_match_rule_and_vtd_domain22_constants() {
    assert_eq!(IVSHMEM_PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(IVSHMEM_PCI_DEVICE_ID, 0x1110);
    assert_eq!(IVSHMEM_PCI_MATCH_RULES.len(), 1);
    assert_eq!(IVSHMEM_PCI_MATCH_RULES[0].vendor_id, Some(0x1AF4));
    assert_eq!(IVSHMEM_PCI_MATCH_RULES[0].device_id, Some(0x1110));
    assert_eq!(IVSHMEM_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(IVSHMEM_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(IVSHMEM_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_IVSHMEM_DOMAIN_ID, 22);
    assert_eq!(IVSHMEM_DMA_IOVA_BASE, 0x0000_0000_3F00_0000);
    assert_eq!(IVSHMEM_DMA_SCRATCH_BYTES, 4096);

    assert_eq!(IVSHMEM_BAR0_INDEX, 0);
    assert_eq!(IVSHMEM_BAR0_MIN_BYTES, 16);
    assert_eq!(IVSHMEM_BAR0_QEMU_BYTES, 256);
    assert_eq!(IVSHMEM_BAR2_INDEX, 2);
    assert_eq!(IVSHMEM_SHM_MIN_BYTES, 4096);
    assert_eq!(IVSHMEM_SHM_MAX_MAP_BYTES, 1024 * 1024);

    assert_eq!(IVSHMEM_REG_INTRMASK, 0x00);
    assert_eq!(IVSHMEM_REG_INTRSTATUS, 0x04);
    assert_eq!(IVSHMEM_REG_IVPOSITION, 0x08);
    assert_eq!(IVSHMEM_REG_DOORBELL, 0x0C);

    assert_eq!(IOREG_IVSHMEM_CLASS, "AppleQemuIvshmem");
    assert_eq!(IOREG_IVSHMEM_DRIVER_NAME, "drv-ivshmem-pci");
    assert_eq!(IOREG_IVSHMEM_BUNDLE_ID, "com.rxnu.driver.AppleQemuIvshmem");
    assert_eq!(IOREG_IVSHMEM_TRANSPORT, "PCIe-MMIO-Ivshmem");
}

#[test]
fn test_m109_ivshmem_doorbell_codec_roundtrip() {
    let cases: &[(u16, u16, u32)] = &[
        (0, 0, 0x0000_0000),
        (0, 1, 0x0000_0001),
        (1, 0, 0x0001_0000),
        (2, 7, 0x0002_0007),
        (0x1234, 0x5678, 0x1234_5678),
        (0xFFFF, 0x0000, 0xFFFF_0000),
        (0x0000, 0xFFFF, 0x0000_FFFF),
        (0xFFFF, 0xFFFF, 0xFFFF_FFFF),
    ];

    for &(peer_id, vector, expected_reg) in cases {
        let encoded = encode_doorbell_reg(peer_id, vector);
        assert_eq!(encoded, expected_reg);
        assert_eq!(decode_doorbell_reg(encoded), (peer_id, vector));
    }
}

#[test]
fn test_m109_ivshmem_from_mmio_for_test_and_bar0_doorbell() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(0).err(),
        Some(HalError::InvalidArgument)
    );
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(IVSHMEM_DMA_SCRATCH_BYTES + 1).err(),
        Some(HalError::InvalidArgument)
    );

    match (
        IoMem::alloc_ram_backed_test_window(IVSHMEM_BAR0_QEMU_BYTES),
        IoMem::alloc_ram_backed_test_window(IVSHMEM_SHM_MIN_BYTES),
    ) {
        (Ok(bar0), Ok(bar2)) => {
            bar0.write_u32(IVSHMEM_REG_IVPOSITION, 0).unwrap();
            let ctrl = IvshmemPciController::from_mmio_for_test(bar0, bar2).unwrap();
            assert_eq!(ctrl.ivposition(), 0);
            assert_eq!(ctrl.shm_size_bytes(), IVSHMEM_SHM_MIN_BYTES as u64);
            assert_eq!(ctrl.last_vtd_fsts(), 0);

            let db = ctrl.ring_doorbell(3, 5).unwrap();
            assert_eq!(db, 0x0003_0005);
            assert_eq!(ctrl.read_doorbell_latch().unwrap(), 0x0003_0005);
            assert_eq!(ctrl.telemetry_snapshot().doorbells_rung, 1);

            let payload = b"RXNU-M109-IVSHMEM-MMIO";
            assert_eq!(ctrl.write_shm_at(64, payload).unwrap(), payload.len());
            let mut readback = [0u8; 22];
            assert_eq!(ctrl.read_shm_at(64, &mut readback).unwrap(), payload.len());
            assert_eq!(&readback, payload);
        }
        (Err(err), _) | (_, Err(err)) => {
            // Host test binary executes without bare-metal `init_mm` physical direct-map frames.
            assert_eq!(err, HalError::OutOfMemory);
        }
    }

    // Exercise BAR0 `IVPosition` (`0` on `ivshmem-plain`) and `Doorbell` writes deterministically on host.
    let ctrl_plain = IvshmemPciController::from_simulated_for_test(0, IVSHMEM_SHM_MIN_BYTES).unwrap();
    assert_eq!(ctrl_plain.ivposition(), 0);
    assert_eq!(ctrl_plain.shm_size_bytes(), 4096);
    assert_eq!(ctrl_plain.last_vtd_fsts(), 0);

    ctrl_plain.write_intr_mask(0xDEAD_BEEF).unwrap();
    assert_eq!(ctrl_plain.read_intr_mask().unwrap(), 0xDEAD_BEEF);
    assert_eq!(ctrl_plain.read_intr_status().unwrap(), 0);

    let written_db = ctrl_plain.ring_doorbell(0x002A, 0x0007).unwrap();
    assert_eq!(written_db, 0x002A_0007);
    assert_eq!(decode_doorbell_reg(written_db), (42, 7));
    assert_eq!(ctrl_plain.read_doorbell_latch().unwrap(), 0x002A_0007);
    assert_eq!(ctrl_plain.telemetry_snapshot().doorbells_rung, 1);
}

#[test]
fn test_m109_ivshmem_bar2_shm_read_write_aligned_and_unaligned_roundtrip() {
    let ctrl = IvshmemPciController::from_simulated_for_test(0, IVSHMEM_SHM_MIN_BYTES).unwrap();

    // 8-byte aligned multi-word transfer (`offset = 128`, `len = 32`).
    let aligned_msg = *b"RXNU_STAGE_M109_IVSHMEM_PLAIN_OK";
    assert_eq!(ctrl.write_shm_at(128, &aligned_msg).unwrap(), 32);
    let mut aligned_out = [0u8; 32];
    assert_eq!(ctrl.read_shm_at(128, &mut aligned_out).unwrap(), 32);
    assert_eq!(aligned_out, aligned_msg);

    // Unaligned transfer (`offset = 259`, `len = 29`) exercising `u8` head + `u64` body + `u8` tail.
    let unaligned_msg = *b"Unaligned-InterVM-Payload-22!";
    assert_eq!(ctrl.write_shm_at(259, &unaligned_msg).unwrap(), 29);
    let mut unaligned_out = [0u8; 29];
    assert_eq!(ctrl.read_shm_at(259, &mut unaligned_out).unwrap(), 29);
    assert_eq!(unaligned_out, unaligned_msg);

    // Verify surrounding bytes before `259` and after `259 + 29 = 288` remained untouched (`0`).
    let mut guard_prefix = [0xFFu8; 3];
    let mut guard_suffix = [0xFFu8; 4];
    assert_eq!(ctrl.read_shm_at(256, &mut guard_prefix).unwrap(), 3);
    assert_eq!(ctrl.read_shm_at(288, &mut guard_suffix).unwrap(), 4);
    assert_eq!(guard_prefix, [0, 0, 0]);
    assert_eq!(guard_suffix, [0, 0, 0, 0]);

    let snap = ctrl.telemetry_snapshot();
    assert_eq!(snap.shm_writes, 2);
    assert_eq!(snap.shm_reads, 4);
    assert_eq!(snap.bytes_transferred, (32 + 32 + 29 + 29 + 3 + 4) as u64);
}

#[test]
fn test_m109_ivshmem_bar2_out_of_bounds_rejection() {
    assert_eq!(
        IvshmemPciController::from_simulated_for_test(0, 0).err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        IvshmemPciController::from_simulated_for_test(0, IVSHMEM_SHM_MAX_MAP_BYTES + 1).err(),
        Some(KernReturn::InvalidArgument)
    );

    let ctrl = IvshmemPciController::from_simulated_for_test(0, 4096).unwrap();
    // Exact end-of-aperture write/read (`4092..4096`) must succeed.
    assert_eq!(ctrl.write_shm_at(4092, &[0xAA, 0xBB, 0xCC, 0xDD]).unwrap(), 4);
    let mut tail = [0u8; 4];
    assert_eq!(ctrl.read_shm_at(4092, &mut tail).unwrap(), 4);
    assert_eq!(tail, [0xAA, 0xBB, 0xCC, 0xDD]);

    let seq_before = ctrl.telemetry_sequence();
    let snap_before = ctrl.telemetry_snapshot();

    // Crossing `4096` by 1 byte, starting at `4096`, or overflowing `usize::MAX` must fail cleanly.
    assert_eq!(
        ctrl.write_shm_at(4093, &[1, 2, 3, 4]),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.write_shm_at(4096, &[1]),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.write_shm_at(usize::MAX, &[1]),
        Err(KernReturn::InvalidArgument)
    );

    let mut scratch = [0u8; 4];
    assert_eq!(
        ctrl.read_shm_at(4093, &mut scratch),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_shm_at(4096, &mut scratch[..1]),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_shm_at(usize::MAX, &mut scratch[..1]),
        Err(KernReturn::InvalidArgument)
    );

    // Rejected calls must not mutate `SeqLock` sequence or counters.
    assert_eq!(ctrl.telemetry_sequence(), seq_before);
    assert_eq!(ctrl.telemetry_snapshot(), snap_before);
}

#[test]
fn test_m109_ivshmem_dma_scratch_record_64b_wire_roundtrip() {
    assert_eq!(IvshmemDmaScratchRecord::SIZE, 64);
    assert_eq!(IVSHMEM_DMA_SCRATCH_MAGIC, 0x4956_5348_4D45_4D31);
    assert_eq!(&IVSHMEM_DMA_SCRATCH_MAGIC.to_be_bytes(), b"IVSHMEM1");

    let snap = IvshmemTelemetry {
        online: true,
        vtd_domain_id: VTD_IVSHMEM_DOMAIN_ID,
        iova_base: IVSHMEM_DMA_IOVA_BASE,
        ivposition: 0,
        shm_size_bytes: 1024 * 1024,
        doorbells_rung: 5,
        shm_reads: 11,
        shm_writes: 7,
        bytes_transferred: 4096,
    };
    let rec = IvshmemDmaScratchRecord::from_telemetry(snap);
    let wire = rec.encode();
    assert_eq!(wire.len(), 64);
    assert_eq!(IvshmemDmaScratchRecord::decode(&wire), Some(rec));
    assert_eq!(IvshmemDmaScratchRecord::decode(&wire[..63]), None);

    let mut corrupted = wire;
    corrupted[0] ^= 0xFF;
    assert_eq!(IvshmemDmaScratchRecord::decode(&corrupted), None);
}

#[test]
fn test_m109_ivshmem_seqlock_telemetry_sequence_parity_and_service_props() {
    let sl = SeqLock::new(IvshmemTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw_snap = sl.read();
    assert_eq!(raw_snap, IvshmemTelemetry::default());
    assert!(!raw_snap.online);
    assert_eq!(raw_snap.vtd_domain_id, 22);
    assert_eq!(raw_snap.iova_base, 0x3F00_0000);

    raw_snap.online = true;
    raw_snap.shm_size_bytes = 4096;
    sl.write(raw_snap);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw_snap);

    // End-to-end controller `SeqLock` parity (`0 -> 2 -> 4 -> 6`, strictly even quiescent sequence).
    let ctrl = IvshmemPciController::from_simulated_for_test(0, 4096).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    ctrl.ring_doorbell(1, 2).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    ctrl.write_shm_at(0, b"M109-SHM").unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let mut out = [0u8; 8];
    ctrl.read_shm_at(0, &mut out).unwrap();
    assert_eq!(&out, b"M109-SHM");
    assert_eq!(ctrl.telemetry_sequence(), 6);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=22"));
    assert!(summary.contains("iova_base=0x3f000000"));
    assert!(summary.contains("doorbells=1"));
    assert!(summary.contains("reads=1"));
    assert!(summary.contains("writes=1"));
    assert!(summary.contains("bytes=16"));
    assert!(summary.contains("seqlock_seq=6"));

    assert_eq!(ctrl.class_name(), IOREG_IVSHMEM_CLASS);
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_IVSHMEM_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string(IOREG_IVSHMEM_CLASS))
    );
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(22)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x3F00_0000)));
    assert_eq!(props.get("ShmSizeBytes"), Some(&OsValue::u64(4096)));
    assert_eq!(props.get("DoorbellsRung"), Some(&OsValue::u64(1)));
}
