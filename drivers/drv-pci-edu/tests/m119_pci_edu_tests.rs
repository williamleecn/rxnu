//! Stage M119 (`v22.4.0`) — `drv-pci-edu` PCI/VT-d/BAR0 Constants (`1234:11e8`, Intel VT-d
//! Domain `24`, `IOVA = 0x4100_0000`, BAR0 `1 MiB` MMIO, `0x40000..0x40FFF` 4 KiB SRAM Window),
//! Bitwise-NOT Liveness Probe, Hardware Factorial Accelerator (`0!..=12!`), `from_mmio_for_test`
//! & Unresponsive BAR0 Non-Hanging Bounded Poll Guarantees, 64-Bit Bus-Master DMA SRAM Read/Write
//! Roundtrips, and Lock-Free `SeqLock<EduTelemetry>` Sequence Parity Suite.

#![forbid(unsafe_code)]

use drv_pci_edu::{
    decode_edu_ident, encode_edu_sram_addr, reference_factorial_u32, EduTelemetry,
    PciEduController, EDU_BAR0_INDEX, EDU_BAR0_MIN_BYTES, EDU_DEFAULT_HW_IDENT, EDU_DMA_CMD_IRQ,
    EDU_DMA_CMD_DIR_TO_RAM, EDU_DMA_CMD_START, EDU_DMA_IOVA_BASE, EDU_DMA_PAGE_BYTES,
    EDU_DMA_POLL_LIMIT, EDU_FACTORIAL_MAX_N, EDU_FACTORIAL_POLL_LIMIT, EDU_IDENT_MAGIC_ED,
    EDU_INTR_DMA, EDU_INTR_FACTORIAL, EDU_LIVENESS_PROBE_DEFAULT, EDU_MMIO_REG_MIN_BYTES,
    EDU_PCI_CLASS, EDU_PCI_DEVICE_ID, EDU_PCI_MATCH_RULES, EDU_PCI_SUBCLASS, EDU_PCI_VENDOR_ID,
    EDU_REG_DMA_CMD, EDU_REG_DMA_CNT, EDU_REG_DMA_DST, EDU_REG_DMA_SRC, EDU_REG_FACTORIAL,
    EDU_REG_IDENT, EDU_REG_INTR_ACK, EDU_REG_INTR_RAISE, EDU_REG_INTR_STATUS, EDU_REG_LIVENESS,
    EDU_REG_STATUS, EDU_SRAM_BASE_OFFSET, EDU_SRAM_WINDOW_BYTES, EDU_STATUS_COMPUTING,
    EDU_STATUS_IRQFACT, IOREG_EDU_BUNDLE_ID, IOREG_EDU_CLASS, IOREG_EDU_DRIVER_NAME,
    IOREG_EDU_TRANSPORT, VTD_EDU_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m119_edu_pci_match_rule_and_vtd_domain24_constants() {
    assert_eq!(EDU_PCI_VENDOR_ID, 0x1234);
    assert_eq!(EDU_PCI_DEVICE_ID, 0x11E8);
    assert_eq!(EDU_PCI_CLASS, 0x00);
    assert_eq!(EDU_PCI_SUBCLASS, 0xFF);

    assert_eq!(EDU_PCI_MATCH_RULES.len(), 1);
    assert_eq!(EDU_PCI_MATCH_RULES[0].vendor_id, Some(0x1234));
    assert_eq!(EDU_PCI_MATCH_RULES[0].device_id, Some(0x11E8));
    assert_eq!(EDU_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(EDU_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(EDU_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_EDU_DOMAIN_ID, 24);
    assert_eq!(EDU_DMA_IOVA_BASE, 0x0000_0000_4100_0000);
    assert_eq!(EDU_DMA_PAGE_BYTES, 4096);
    assert_eq!(EDU_BAR0_INDEX, 0);
    assert_eq!(EDU_BAR0_MIN_BYTES, 0x10_0000);
    assert_eq!(EDU_MMIO_REG_MIN_BYTES, 0x0100);
    assert_eq!(EDU_SRAM_BASE_OFFSET, 0x4_0000);
    assert_eq!(EDU_SRAM_WINDOW_BYTES, 4096);

    assert_eq!(IOREG_EDU_CLASS, "AppleQemuEduAccelerator");
    assert_eq!(IOREG_EDU_DRIVER_NAME, "drv-pci-edu");
    assert_eq!(IOREG_EDU_BUNDLE_ID, "com.rxnu.driver.AppleQemuEduAccelerator");
    assert_eq!(IOREG_EDU_TRANSPORT, "PCIe-MMIO-DMA-EDU");
}

#[test]
fn test_m119_edu_bar0_register_layout_and_pure_helpers() {
    assert_eq!(EDU_REG_IDENT, 0x00);
    assert_eq!(EDU_REG_LIVENESS, 0x04);
    assert_eq!(EDU_REG_FACTORIAL, 0x08);
    assert_eq!(EDU_REG_STATUS, 0x20);
    assert_eq!(EDU_REG_INTR_STATUS, 0x24);
    assert_eq!(EDU_REG_INTR_RAISE, 0x60);
    assert_eq!(EDU_REG_INTR_ACK, 0x64);
    assert_eq!(EDU_REG_DMA_SRC, 0x80);
    assert_eq!(EDU_REG_DMA_DST, 0x88);
    assert_eq!(EDU_REG_DMA_CNT, 0x90);
    assert_eq!(EDU_REG_DMA_CMD, 0x98);

    // QEMU `hw/misc/edu.c` enforces 8-byte alignment for `>= 0x80` 64-bit DMA registers.
    assert_eq!(EDU_REG_DMA_SRC & 7, 0);
    assert_eq!(EDU_REG_DMA_DST & 7, 0);
    assert_eq!(EDU_REG_DMA_CNT & 7, 0);
    assert_eq!(EDU_REG_DMA_CMD & 7, 0);

    assert_eq!(EDU_STATUS_COMPUTING, 0x01);
    assert_eq!(EDU_STATUS_IRQFACT, 0x80);
    assert_eq!(EDU_INTR_FACTORIAL, 0x01);
    assert_eq!(EDU_INTR_DMA, 0x0100);
    assert_eq!(EDU_DMA_CMD_START, 0x01);
    assert_eq!(EDU_DMA_CMD_DIR_TO_RAM, 0x02);
    assert_eq!(EDU_DMA_CMD_IRQ, 0x04);
    assert_eq!(EDU_FACTORIAL_MAX_N, 12);
    assert_eq!(EDU_FACTORIAL_POLL_LIMIT, 4096);
    assert_eq!(EDU_DMA_POLL_LIMIT, 8192);

    assert_eq!(
        decode_edu_ident(EDU_DEFAULT_HW_IDENT),
        (1, 0, EDU_IDENT_MAGIC_ED)
    );
    assert_eq!(EDU_LIVENESS_PROBE_DEFAULT, 0xA55A_0FF0);

    assert_eq!(encode_edu_sram_addr(0, 4096), Some(0x4_0000));
    assert_eq!(encode_edu_sram_addr(256, 512), Some(0x4_0100));
    assert_eq!(encode_edu_sram_addr(4096, 0), Some(0x4_1000));
    assert_eq!(encode_edu_sram_addr(4096, 1), None);
    assert_eq!(encode_edu_sram_addr(4000, 97), None);
    assert_eq!(encode_edu_sram_addr(usize::MAX, 1), None);

    assert_eq!(reference_factorial_u32(0), Some(1));
    assert_eq!(reference_factorial_u32(1), Some(1));
    assert_eq!(reference_factorial_u32(5), Some(120));
    assert_eq!(reference_factorial_u32(10), Some(3_628_800));
    assert_eq!(reference_factorial_u32(12), Some(479_001_600));
    assert_eq!(reference_factorial_u32(13), None);
}

#[test]
fn test_m119_edu_liveness_and_hardware_factorial_accelerator() {
    let ctrl = PciEduController::from_simulated_for_test(EDU_DEFAULT_HW_IDENT, true).unwrap();
    assert_eq!(ctrl.hw_ident(), EDU_DEFAULT_HW_IDENT);
    assert!(ctrl.is_liveness_ok());
    assert_eq!(ctrl.last_vtd_fsts(), 0);

    for &probe in &[0x0000_0000u32, 0xFFFF_FFFF, 0xDEAD_BEEF, 0x1234_5678, 0xA55A_0FF0] {
        assert_eq!(ctrl.check_liveness(probe), Ok(!probe));
    }

    assert_eq!(ctrl.compute_factorial(0), Ok(1));
    assert_eq!(ctrl.compute_factorial(1), Ok(1));
    assert_eq!(ctrl.compute_factorial(5), Ok(120));
    assert_eq!(ctrl.compute_factorial(10), Ok(3_628_800));
    assert_eq!(ctrl.compute_factorial(12), Ok(479_001_600));

    // Overflowing 32-bit `n > 12` must reject with `InvalidArgument` without bumping SeqLock.
    let seq_before = ctrl.telemetry_sequence();
    assert_eq!(ctrl.compute_factorial(13), Err(KernReturn::InvalidArgument));
    assert_eq!(
        ctrl.compute_factorial(u32::MAX),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(ctrl.telemetry_sequence(), seq_before);

    // Interrupt raise/status/ack latch roundtrip (`0x60` -> `0x24` -> `0x64`).
    assert_eq!(ctrl.read_intr_status(), Ok(0));
    ctrl.raise_intr(0x0000_0105).unwrap();
    assert_eq!(ctrl.read_intr_status(), Ok(0x0000_0105));
    ctrl.ack_intr(0x0000_0100).unwrap();
    assert_eq!(ctrl.read_intr_status(), Ok(0x0000_0005));
    ctrl.ack_intr(0xFFFF_FFFF).unwrap();
    assert_eq!(ctrl.read_intr_status(), Ok(0));
}

#[test]
fn test_m119_edu_from_mmio_for_test_and_passive_no_hang_bounds() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(0).err(),
        Some(HalError::InvalidArgument)
    );

    match IoMem::alloc_ram_backed_test_window(EDU_MMIO_REG_MIN_BYTES) {
        Ok(bar0) => {
            bar0.write_u32(EDU_REG_IDENT, EDU_DEFAULT_HW_IDENT).unwrap();
            let ctrl = PciEduController::from_mmio_for_test(bar0).unwrap();
            assert_eq!(ctrl.hw_ident(), EDU_DEFAULT_HW_IDENT);
            assert!(!ctrl.is_liveness_ok());
        }
        Err(err) => {
            // Host test binary executes without bare-metal `init_mm` physical direct-map frames.
            assert_eq!(err, HalError::OutOfMemory);
        }
    }

    // Passive/unresponsive BAR0 (`responsive = false`, `STATUS = COMPUTING`, `DMA_CMD` stays busy)
    // verifying bounded `4096` factorial and `8192` DMA poll loops terminate cleanly without hanging.
    let passive = PciEduController::from_simulated_for_test(EDU_DEFAULT_HW_IDENT, false).unwrap();
    assert_eq!(passive.hw_ident(), EDU_DEFAULT_HW_IDENT);
    assert!(!passive.is_liveness_ok());
    assert_eq!(
        passive.compute_factorial(6),
        Err(KernReturn::OperationTimedOut)
    );
    assert_eq!(
        passive.dma_write_sram(0, b"rxnu-edu-timeout-check"),
        Err(KernReturn::OperationTimedOut)
    );
    let mut dst = [0u8; 16];
    assert_eq!(
        passive.dma_read_sram(0, &mut dst),
        Err(KernReturn::OperationTimedOut)
    );
    assert_eq!(passive.telemetry_sequence(), 0);
}

#[test]
fn test_m119_edu_dma_sram_4k_window_roundtrip_and_bounds() {
    let ctrl = PciEduController::from_simulated_for_test(EDU_DEFAULT_HW_IDENT, true).unwrap();

    // 1. Offset 0 aligned payload roundtrip.
    let payload_a = *b"RXNU-M119-QEMU-EDU-VTD-DOMAIN24!";
    assert_eq!(ctrl.dma_write_sram(0, &payload_a), Ok(payload_a.len()));
    let mut read_a = [0u8; 32];
    assert_eq!(ctrl.dma_read_sram(0, &mut read_a), Ok(read_a.len()));
    assert_eq!(read_a, payload_a);

    // 2. Unaligned SRAM offset (`37`) + odd length (`91`) roundtrip without disturbing `0..32`.
    let mut payload_b = [0u8; 91];
    for (i, b) in payload_b.iter_mut().enumerate() {
        *b = ((i * 7 + 0x3D) & 0xFF) as u8;
    }
    assert_eq!(ctrl.dma_write_sram(37, &payload_b), Ok(payload_b.len()));
    let mut read_b = [0u8; 91];
    assert_eq!(ctrl.dma_read_sram(37, &mut read_b), Ok(read_b.len()));
    assert_eq!(read_b, payload_b);

    let mut verify_prefix = [0u8; 32];
    assert_eq!(ctrl.dma_read_sram(0, &mut verify_prefix), Ok(32));
    assert_eq!(verify_prefix, payload_a);

    // 3. Exact end-of-window (`4032..4096`) boundary roundtrip + out-of-bounds rejection.
    let tail = [0xCCu8; 64];
    assert_eq!(ctrl.dma_write_sram(4032, &tail), Ok(64));
    let mut read_tail = [0u8; 64];
    assert_eq!(ctrl.dma_read_sram(4032, &mut read_tail), Ok(64));
    assert_eq!(read_tail, tail);

    let seq_before = ctrl.telemetry_sequence();
    assert_eq!(
        ctrl.dma_write_sram(4096, &[0x01]),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.dma_write_sram(4033, &tail),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.dma_read_sram(4033, &mut read_tail),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.dma_write_sram(usize::MAX, &[0x01]),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(ctrl.telemetry_sequence(), seq_before);
}

#[test]
fn test_m119_edu_seqlock_telemetry_sequence_parity_and_service_props() {
    let sl = SeqLock::new(EduTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    assert_eq!(raw, EduTelemetry::default());
    assert!(!raw.online);
    assert!(!raw.liveness_ok);
    assert_eq!(raw.vtd_domain_id, 24);
    assert_eq!(raw.iova_base, 0x4100_0000);

    raw.online = true;
    raw.liveness_ok = true;
    raw.hw_ident = EDU_DEFAULT_HW_IDENT;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl = PciEduController::from_simulated_for_test(EDU_DEFAULT_HW_IDENT, true).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(ctrl.compute_factorial(7), Ok(5_040));
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let block = [0x5Au8; 128];
    assert_eq!(ctrl.dma_write_sram(128, &block), Ok(128));
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let mut readback = [0u8; 128];
    assert_eq!(ctrl.dma_read_sram(128, &mut readback), Ok(128));
    assert_eq!(readback, block);
    assert_eq!(ctrl.telemetry_sequence(), 6);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert!(snap.liveness_ok);
    assert_eq!(snap.vtd_domain_id, 24);
    assert_eq!(snap.iova_base, 0x4100_0000);
    assert_eq!(snap.hw_ident, EDU_DEFAULT_HW_IDENT);
    assert_eq!(snap.factorial_ops, 1);
    assert_eq!(snap.dma_transfers, 2);
    assert_eq!(snap.dma_bytes, 256);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("liveness_ok=1"));
    assert!(summary.contains("vtd_domain=24"));
    assert!(summary.contains("iova_base=0x41000000"));
    assert!(summary.contains("hw_ident=0x010000ed"));
    assert!(summary.contains("factorial_ops=1"));
    assert!(summary.contains("dma_transfers=2"));
    assert!(summary.contains("dma_bytes=256"));
    assert!(summary.contains("seqlock_seq=6"));

    assert_eq!(ctrl.class_name(), IOREG_EDU_CLASS);
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_EDU_BUNDLE_ID))
    );
    assert_eq!(props.get("IOClass"), Some(&OsValue::string(IOREG_EDU_CLASS)));
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_EDU_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("LivenessOk"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(24)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4100_0000)));
    assert_eq!(
        props.get("HwIdent"),
        Some(&OsValue::u64(EDU_DEFAULT_HW_IDENT as u64))
    );
    assert_eq!(props.get("FactorialOps"), Some(&OsValue::u64(1)));
    assert_eq!(props.get("DmaTransfers"), Some(&OsValue::u64(2)));
    assert_eq!(props.get("DmaBytes"), Some(&OsValue::u64(256)));
}
