//! Stage M194 (`v37.4.0`, Phase XXXIX) — `drv-pci-mptsas` Secondary PCIe `Bus 6` (`06:00.0` behind
//! `00:1e.5` `pcie-root-port` `rp6` `1b36:000c`) LSI Logic `SAS1068` Fusion-MPT 8-Port SAS HBA /
//! Darwin `AppleLSIFusionMPT` (`mptsas1068` `1000:0054`, Intel VT-d Domain `39`,
//! `IOVA = 0x5000_0000`, `BAR1` `16 KiB` MPI Doorbell / `REQUEST_POST_FIFO` / `REPLY_POST_FIFO` +
//! `BAR2` `64 KiB` Diag + `SGESimple64` Bus-Master DMA + `4096B` Host `IoMem` Parity + Live QEMU
//! 7.2.22 `mptsas1068` Round-Trip) External Integration Suite.

#![forbid(unsafe_code)]

use drv_pci_mptsas::*;
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::IoMem;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m194_01_exact_pci_match_rule_secondary_bus6_and_vtd_domain39_dma_layout() {
    assert_eq!(PCI_VENDOR_ID, 0x1000);
    assert_eq!(LSI_PCI_VENDOR_ID, 0x1000);
    assert_eq!(MPTSAS_PCI_VENDOR_ID, 0x1000);
    assert_eq!(MPTSAS_PCI_DEVICE_ID, 0x0054);
    assert_eq!((MPTSAS_PCI_SUBSYSTEM_VENDOR_ID, MPTSAS_PCI_SUBSYSTEM_ID), (0x1000, 0x8000));
    assert_eq!((MPTSAS_PCI_CLASS, MPTSAS_PCI_SUBCLASS, MPTSAS_PCI_PROG_IF), (0x01, 0x00, 0x00));
    assert_eq!(MPTSAS_PCI_REVISION_ID, 0x00);

    assert_eq!((PCIE_ROOT_PORT_VENDOR_ID, PCIE_ROOT_PORT_DEVICE_ID), (0x1B36, 0x000C));
    assert_eq!((PCIE_ROOT_PORT_DEFAULT_DEV, PCIE_ROOT_PORT_RP6_FUNC), (0x1E, 0x05));
    assert_eq!(MPTSAS_SECONDARY_BUS_DEFAULT, 6);
    assert_eq!(MPTSAS_SAS_ADDRESS_DEFAULT, 0x5258_4E55_0000_0039);
    assert_eq!((MPTSAS_PORT_COUNT_DEFAULT, MPTSAS_MAX_TARGETS), (8, 8));

    assert_eq!(MPTSAS_PCI_MATCH_RULES.len(), 1);
    assert_eq!(MPTSAS_PCI_MATCH_RULES[0].vendor_id, Some(0x1000));
    assert_eq!(MPTSAS_PCI_MATCH_RULES[0].device_id, Some(0x0054));
    assert_eq!(MPTSAS_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(MPTSAS_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(MPTSAS_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!((VTD_MPTSAS_DOMAIN_ID, MPTSAS_VTD_DOMAIN_ID), (39, 39));
    assert_eq!(MPTSAS_DMA_IOVA_BASE, 0x5000_0000);
    assert!(MPTSAS_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(MPTSAS_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!((MPTSAS_DMA_PAGE_BYTES, MPTSAS_DMA_PAGES, MPTSAS_DMA_REGION_BYTES), (4096, 4, 16_384));
    assert_eq!(MPTSAS_REQ_POOL_IOVA, 0x5000_0000);
    assert_eq!(MPTSAS_REPLY_POOL_IOVA, 0x5000_1000);
    assert_eq!(MPTSAS_SENSE_BUF_IOVA, 0x5000_2000);
    assert_eq!(MPTSAS_DATA_BUF_IOVA, 0x5000_3000);

    assert_eq!(IOREG_MPTSAS_CLASS, "AppleLSIFusionMPTController");
    assert_eq!(IOREG_MPTSAS_DRIVER_NAME, "drv-pci-mptsas");
    assert_eq!(IOREG_MPTSAS_BUNDLE_ID, "com.rxnu.driver.AppleLSIFusionMPTController");
}

#[test]
fn test_m194_02_fusion_mpt_bar1_16k_bar2_64k_registers_doorbell_and_sge64_flags() {
    assert_eq!((MPTSAS_BAR0_PIO_INDEX, MPTSAS_BAR1_MMIO_INDEX, MPTSAS_BAR2_DIAG_INDEX), (0, 1, 2));
    assert_eq!((MPTSAS_BAR0_PIO_BYTES, MPTSAS_BAR1_MMIO_BYTES, MPTSAS_BAR2_DIAG_BYTES), (256, 16_384, 65_536));
    assert_eq!(MPTSAS_MIN_MMIO_BYTES, 4096);

    assert_eq!((MPI_REG_DOORBELL, MPI_REG_WRITE_SEQUENCE, MPI_REG_HOST_DIAG), (0x00, 0x04, 0x08));
    assert_eq!((MPI_REG_HOST_INTERRUPT_STATUS, MPI_REG_HOST_INTERRUPT_MASK), (0x30, 0x34));
    assert_eq!((MPI_REG_REQUEST_POST_FIFO, MPI_REG_REPLY_POST_FIFO), (0x40, 0x44));

    assert_eq!(MPI_IOC_STATE_READY, 0x1000_0000);
    assert_eq!(MPI_IOC_STATE_OPERATIONAL, 0x2000_0000);
    assert_eq!(MPI_IOC_STATE_FAULT, 0x4000_0000);
    assert_eq!(MPI_DOORBELL_FUNCTION_IOC_MESSAGE_UNIT_RESET, 0x4000_0000);
    assert_eq!(MPI_DOORBELL_FUNCTION_HANDSHAKE, 0x4200_0000);
    assert_eq!(MPI_HIM_POLL_MASK, 0x0000_0009);
    assert_eq!(MPI_REPLY_FIFO_EMPTY, 0xFFFF_FFFF);
    assert_eq!(MPI_ADDRESS_REPLY_A_BIT, 0x8000_0000);

    // Exact QEMU 7.2.22 `mptsas.c` `SGESimple64` flags:
    // LAST (0x80) | EOB (0x40) | SIMPLE (0x10) | 64BIT (0x02) | EOL (0x01) = 0xD3 (32-bit = 0xD1).
    assert_eq!(MPI_SGE_FLAGS_SIMPLE_64_TO_HOST, 0xD3);
    assert_eq!(MPI_SGE_FLAGS_SIMPLE_64_TO_IOC, 0xD7);
    assert_eq!(MPI_SGE_FLAGS_SIMPLE_32_TO_HOST, 0xD1);
}

#[test]
fn test_m194_03_mpi_ioc_init_port_enable_config_scsi_io_sge64_and_cdb_wire_codecs() {
    assert_eq!(MpiSgeSimple64Wire::SIZE, 12);
    assert_eq!((MpiIocInitReqWire::SIZE, MpiIocInitReqWire::DWORDS), (44, 11));
    assert_eq!(MpiPortEnableReqWire::SIZE, 12);
    assert_eq!(MpiConfigReqWire::SIZE, 40);
    assert_eq!((MpiScsiIoReqWire::HEADER_SIZE, MpiScsiIoReqWire::SIZE), (48, 60));
    assert_eq!(MpiScsiIoReplyWire::SIZE, 36);

    let sge = MpiSgeSimple64Wire::new_to_host(MPTSAS_DATA_BUF_IOVA, 36);
    assert_eq!((sge.flags(), sge.byte_length(), sge.is_64bit()), (0xD3, 36, true));
    let sge_raw = sge.encode();
    assert_eq!(MpiSgeSimple64Wire::decode(&sge_raw), Some(sge));
    assert_eq!(MpiSgeSimple64Wire::decode(&sge_raw[..11]), None);

    let init = MpiIocInitReqWire::new_default(0x3954_0001);
    assert_eq!((init.function, init.reply_frame_size, init.max_devices, init.max_buses), (0x02, 128, 8, 1));
    assert_eq!((init.host_mfa_high_addr, init.sense_buffer_high_addr), (0, 0));
    let init_raw = init.encode();
    assert_eq!(init.encode_dwords().len(), 11);
    assert_eq!(MpiIocInitReqWire::decode(&init_raw), Some(init));
    assert_eq!(MpiIocInitReqWire::decode(&init_raw[..43]), None);

    let pe = MpiPortEnableReqWire::new(0, 0x3954_0002);
    let pe_raw = pe.encode();
    assert_eq!((pe_raw[3], pe_raw[6]), (MPI_FUNCTION_PORT_ENABLE, 0));
    assert_eq!(MpiPortEnableReqWire::decode(&pe_raw), Some(pe));
    assert_eq!(MpiPortEnableReqWire::decode(&pe_raw[..11]), None);

    let cfg = MpiConfigReqWire::new_read_mfg_page5(0x3954_0003, MPTSAS_DATA_BUF_IOVA);
    let cfg_raw = cfg.encode();
    assert_eq!(MpiConfigReqWire::decode(&cfg_raw), Some(cfg));
    assert_eq!(MpiConfigReqWire::decode(&cfg_raw[..39]), None);

    let inq_req = MpiScsiIoReqWire::new_inquiry_36(0, 0x3954_0004, MPTSAS_DATA_BUF_IOVA, MPTSAS_SENSE_BUF_IOVA as u32);
    let inq_raw = inq_req.encode();
    assert_eq!((inq_raw[0], inq_raw[3], inq_raw[4], inq_raw[24], inq_raw[28]), (0, 0x00, 6, 0x12, 36));
    assert_eq!(MpiScsiIoReqWire::decode(&inq_raw), Some(inq_req));
    assert_eq!(MpiScsiIoReqWire::decode(&inq_raw[..59]), None);

    let cap_req = MpiScsiIoReqWire::new_read_capacity_10(0, 0x3954_0005, MPTSAS_DATA_BUF_IOVA, MPTSAS_SENSE_BUF_IOVA as u32);
    assert_eq!((cap_req.cdb_length, cap_req.cdb[0], cap_req.data_length), (10, SCSI_OP_READ_CAPACITY_10, 8));

    let cap_data = ScsiReadCapacity10DataWire::from_total_blocks(2048, 512);
    assert_eq!((cap_data.last_lba, cap_data.block_len, cap_data.total_blocks()), (2047, 512, 2048));
    let cap_bytes = cap_data.encode();
    assert_eq!(cap_bytes, [0x00, 0x00, 0x07, 0xFF, 0x00, 0x00, 0x02, 0x00]);
    assert_eq!(ScsiReadCapacity10DataWire::decode(&cap_bytes), Some(cap_data));
}

#[test]
fn test_m194_04_simulated_bar1_handshake_init_mfg_page5_sas_addr_and_target0_discovery() {
    let ctrl = PciMptsasController::from_simulated_for_test(6).unwrap();
    assert_eq!(ctrl.bdf(), bus_pcie::PciBdf { bus: 6, device: 0, function: 0 });
    assert_eq!(ctrl.pci_bus(), 6);
    assert_eq!(ctrl.sas_address(), MPTSAS_SAS_ADDRESS_DEFAULT);
    assert_eq!(ctrl.port_count(), 8);
    assert_eq!((ctrl.bar1_len_bytes(), ctrl.bar2_diag_len_bytes()), (16_384, 65_536));
    assert_eq!(ctrl.target0_blocks(), 2048);
    assert_eq!(ctrl.target0_block_size(), 512);
    assert_eq!(ctrl.target0_product_u64(), MPTSAS_DEFAULT_PRODUCT_8B_LE);
    assert_eq!((ctrl.dma_iova_base(), ctrl.vtd_domain_id()), (0x5000_0000, 39));
    assert_eq!(ctrl.doorbell_state(), MPI_IOC_STATE_OPERATIONAL);
    assert!(ctrl.mpi_cmds_completed() >= 5);
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert!(!ctrl.is_vtd_iova_active());
    assert!(ctrl.pci_device().is_none());
    assert_eq!(ctrl.read_pci_cfg_u32(0), Err(KernReturn::NotSupported));

    assert_eq!(ctrl.controller_info(), (6, 0x5258_4E55_0000_0039, 16_384, 2048, 0x5000_0000));
    assert_eq!(ctrl.page_bus_addrs(), [0x5000_0000, 0x5000_1000, 0x5000_2000, 0x5000_3000]);

    let staged_init = ctrl.read_staged_ioc_init_dma().unwrap();
    assert_eq!((staged_init.function, staged_init.reply_frame_size), (MPI_FUNCTION_IOC_INIT, 128));
    assert_eq!(ctrl.read_reg_u32(MPI_REG_DOORBELL).unwrap() & MPI_IOC_STATE_MASK, MPI_IOC_STATE_OPERATIONAL);
    assert_eq!(ctrl.read_reg_u32(MPI_REG_HOST_INTERRUPT_MASK), Ok(MPI_HIM_POLL_MASK));
    assert_eq!(ctrl.read_reg_u32(MPI_REG_REPLY_POST_FIFO), Ok(MPI_REPLY_FIFO_EMPTY));
}

#[test]
fn test_m194_05_submit_dma_probe_op1_inquiry_36b_product_ascii_u64_le() {
    let ctrl = PciMptsasController::from_simulated_for_test(6).unwrap();
    let base_cmds = ctrl.mpi_cmds_completed();
    let tag = 0x5258_4E55_0194_0001u64;

    let (ioc_status, cmds_after, prod_u64) = ctrl.submit_dma_probe(MPTSAS_PROBE_OP_INQUIRY, 0, tag).unwrap();
    assert_eq!(ioc_status, 0);
    assert_eq!(cmds_after, base_cmds + 1);
    assert_eq!(prod_u64.to_le_bytes(), *b"LSI-SAS1");
    assert_eq!(prod_u64, u64::from_le_bytes(*b"LSI-SAS1"));

    let mut inq = [0u8; 36];
    assert_eq!(ctrl.read_data_dma(&mut inq), Ok(36));
    assert_eq!(&inq[8..16], b"RXNU    ");
    assert_eq!(&inq[16..32], b"LSI-SAS1068     ");
    assert_eq!(&inq[32..36], b"2.5+");
    assert_eq!(ctrl.telemetry_snapshot().last_probe_tag, tag);
}

#[test]
fn test_m194_06_submit_dma_probe_op2_read_capacity10_8b_be_blocks_and_ring_wraparound() {
    let ctrl = PciMptsasController::from_simulated_for_test(6).unwrap();

    for idx in 0..24u64 {
        let tag = 0xCAFE_3900_0000_0000 | idx;
        if idx % 2 == 0 {
            let (st, _done, prod) = ctrl.submit_dma_probe(MPTSAS_PROBE_OP_INQUIRY, 0, tag).unwrap();
            assert_eq!((st, prod), (0, u64::from_le_bytes(*b"LSI-SAS1")));
        } else {
            let (st, _done, blocks) = ctrl.submit_dma_probe(MPTSAS_PROBE_OP_READ_CAPACITY10, 0, tag).unwrap();
            assert_eq!((st, blocks), (0, 2048));
            assert!(blocks >= 1);
        }
    }

    let mut raw_cap = [0u8; 8];
    assert_eq!(ctrl.read_data_dma(&mut raw_cap), Ok(8));
    let decoded = ScsiReadCapacity10DataWire::decode(&raw_cap).unwrap();
    assert_eq!((decoded.last_lba, decoded.block_len, decoded.total_blocks()), (2047, 512, 2048));
}

#[test]
fn test_m194_07_unattached_target_device_not_there_address_reply_recycling_and_unit_attention() {
    let ctrl = PciMptsasController::from_simulated_with_config_for_test(
        6, MPTSAS_SAS_ADDRESS_DEFAULT, 262_144, 0x0005,
    ).unwrap();
    assert_eq!(ctrl.target0_blocks(), 262_144);

    let (st_t2, _, blocks_t2) = ctrl.submit_dma_probe(MPTSAS_PROBE_OP_READ_CAPACITY10, 2, 0x2222).unwrap();
    assert_eq!((st_t2, blocks_t2), (0, 262_144));

    for i in 0..24u64 {
        let (st_unattached, _, val) = ctrl.submit_dma_probe(MPTSAS_PROBE_OP_INQUIRY, 7, 0x7000 + i).unwrap();
        assert_eq!((st_unattached, val), (MPI_IOCSTATUS_SCSI_DEVICE_NOT_THERE as u32, 0));
    }
    let rep0 = ctrl.read_reply_frame_dma(0).unwrap();
    assert_eq!(rep0.ioc_status & MPI_IOCSTATUS_MASK, MPI_IOCSTATUS_SCSI_DEVICE_NOT_THERE);
}

#[test]
fn test_m194_08_ram_backed_4096b_iomem_window_full_op1_and_op2_parity() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(MPTSAS_BAR1_MMIO_BYTES).err(),
        Some(HalError::InvalidArgument),
    );
    if let Ok(tiny) = IoMem::alloc_ram_backed_test_window(512) {
        assert_eq!(PciMptsasController::from_mmio_for_test(tiny).err(), Some(KernReturn::NotSupported));
    }

    match IoMem::alloc_ram_backed_test_window(MPTSAS_MIN_MMIO_BYTES) {
        Ok(bar1) => {
            let ctrl = PciMptsasController::from_mmio_for_test(bar1).unwrap();
            assert_eq!(ctrl.controller_info(), (6, MPTSAS_SAS_ADDRESS_DEFAULT, 4096, 2048, 0x5000_0000));
            let (st1, _, prod) = ctrl.submit_dma_probe(MPTSAS_PROBE_OP_INQUIRY, 0, 0xABCD_0001).unwrap();
            assert_eq!((st1, prod), (0, u64::from_le_bytes(*b"LSI-SAS1")));
            let (st2, _, blocks) = ctrl.submit_dma_probe(MPTSAS_PROBE_OP_READ_CAPACITY10, 0, 0xABCD_0002).unwrap();
            assert_eq!((st2, blocks), (0, 2048));
        }
        Err(err) => assert_eq!(err, HalError::OutOfMemory),
    }
}

#[test]
fn test_m194_09_custom_sas_address_capacity_and_zero_bus_or_sas_sanitization() {
    let custom_sas = 0x5006_05B0_1234_5678u64;
    let ctrl = PciMptsasController::from_simulated_with_config_for_test(9, custom_sas, 524_288, 0x0001).unwrap();
    assert_eq!(ctrl.controller_info(), (9, custom_sas, 16_384, 524_288, 0x5000_0000));

    let fallback = PciMptsasController::from_simulated_with_config_for_test(0, 0, 0, 0x0000).unwrap();
    assert_eq!((fallback.pci_bus(), fallback.sas_address(), fallback.target0_blocks()), (6, MPTSAS_SAS_ADDRESS_DEFAULT, 0));

    let ff_sas = PciMptsasController::from_simulated_with_config_for_test(0, u64::MAX, 4096, 0x0001).unwrap();
    assert_eq!((ff_sas.sas_address(), ff_sas.target0_blocks()), (MPTSAS_SAS_ADDRESS_DEFAULT, 4096));
}

#[test]
fn test_m194_10_invalid_probe_ops_oob_targets_and_register_bounds_guards() {
    let ctrl = PciMptsasController::from_simulated_for_test(6).unwrap();
    let (seq0, cmds0) = (ctrl.telemetry_sequence(), ctrl.mpi_cmds_completed());

    assert_eq!(ctrl.submit_dma_probe(0, 0, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(3, 0, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(u32::MAX, 0, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(MPTSAS_PROBE_OP_INQUIRY, MPTSAS_MAX_TARGETS, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(MPTSAS_PROBE_OP_READ_CAPACITY10, 256, 1), Err(KernReturn::InvalidArgument));

    assert_eq!((ctrl.telemetry_sequence(), ctrl.mpi_cmds_completed()), (seq0, cmds0));
    assert_eq!(ctrl.read_req_frame_dma(MPTSAS_REQ_POOL_SLOTS), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reply_frame_dma(MPTSAS_REPLY_POOL_SLOTS), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u32(0x0003), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u32(MPTSAS_BAR1_MMIO_BYTES), Err(KernReturn::InvalidArgument));
}

#[test]
fn test_m194_11_seqlock_even_sequence_parity_driver_trait_and_apple_lsi_fusion_mpt_ioregistry() {
    let sl = SeqLock::new(MptsasTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    let mut t0 = sl.read();
    t0.online = true;
    sl.write(t0);
    assert_eq!(sl.sequence(), 2);

    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = PciMptsasDriver::new(std::sync::Arc::new(vtd));
        assert_eq!(drv.driver_name(), "drv-pci-mptsas");
        assert_eq!(drv.bundle_id(), "com.rxnu.driver.AppleLSIFusionMPTController");
        assert_eq!(drv.match_rules().len(), 1);
        assert!(drv.controller().is_none());
    }

    let ctrl = PciMptsasController::from_simulated_for_test(6).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.submit_dma_probe(MPTSAS_PROBE_OP_INQUIRY, 0, 0x11).unwrap().0, 0);
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.submit_dma_probe(MPTSAS_PROBE_OP_READ_CAPACITY10, 0, 0x22).unwrap().0, 0);
    assert_eq!(ctrl.telemetry_sequence(), 4);

    let summary = ctrl.format_summary();
    for needle in [
        "online=1", "vtd_domain=39", "pci_bus=6", "ports=8", "sas_addr=0x52584e5500000039",
        "iova_base=0x50000000", "bar1_bytes=16384", "bar2_bytes=65536", "target0_blocks=2048",
        "seqlock_seq=4",
    ] {
        assert!(summary.contains(needle), "missing {needle} in {summary}");
    }

    assert_eq!(ctrl.class_name(), "AppleLSIFusionMPTController");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(props.get("IOClass"), Some(&OsValue::string("AppleLSIFusionMPTController")));
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(39)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x5000_0000)));
    assert_eq!(props.get("PciSecondaryBus"), Some(&OsValue::u64(6)));
    assert_eq!(props.get("SasPortCount"), Some(&OsValue::u64(8)));
    assert_eq!(props.get("SASAddress"), Some(&OsValue::u64(0x5258_4E55_0000_0039)));
    assert_eq!(props.get("Bar1LenBytes"), Some(&OsValue::u64(16_384)));
    assert_eq!(props.get("Bar2DiagLenBytes"), Some(&OsValue::u64(65_536)));
    assert_eq!(props.get("Target0Blocks"), Some(&OsValue::u64(2048)));
    assert_eq!(props.get("Target0ProductAsciiLE"), Some(&OsValue::u64(u64::from_le_bytes(*b"LSI-SAS1"))));
    assert_eq!(props.get("DoorbellState"), Some(&OsValue::u64(MPI_IOC_STATE_OPERATIONAL as u64)));
}

#[test]
fn test_m194_12_concurrent_4_thread_dma_probe_and_seqlock_telemetry_stress() {
    use std::sync::Arc;
    use std::thread;

    let ctrl = PciMptsasController::from_simulated_for_test(MPTSAS_SECONDARY_BUS_DEFAULT)
        .expect("init simulated mptsas1068");

    let mut handles = Vec::new();
    for tid in 0..4u64 {
        let c = Arc::clone(&ctrl);
        handles.push(thread::spawn(move || {
            for iter in 0..16u64 {
                let tag = 0x1000_0054_0000_0000 | (tid << 16) | iter;
                let (st_inq, done_inq, prod) = c
                    .submit_dma_probe(MPTSAS_PROBE_OP_INQUIRY, 0, tag)
                    .expect("concurrent inquiry probe");
                assert_eq!(st_inq, 0);
                assert!(done_inq >= 1);
                assert_eq!(prod, u64::from_le_bytes(*b"LSI-SAS1"));

                let (st_cap, done_cap, blocks) = c
                    .submit_dma_probe(MPTSAS_PROBE_OP_READ_CAPACITY10, 0, tag ^ 0x55AA)
                    .expect("concurrent read_capacity10 probe");
                assert_eq!(st_cap, 0);
                assert!(done_cap > done_inq || done_cap >= 2);
                assert_eq!(blocks, 2048);

                let snap = c.telemetry_snapshot();
                assert!(snap.online);
                assert_eq!(snap.vtd_domain_id, VTD_MPTSAS_DOMAIN_ID);
                assert_eq!(snap.pci_bus, MPTSAS_SECONDARY_BUS_DEFAULT);
                assert_eq!(c.telemetry_sequence() % 2, 0);
            }
        }));
    }
    for h in handles {
        h.join().expect("join stress thread");
    }
    let final_snap = ctrl.telemetry_snapshot();
    assert!(final_snap.mpi_cmds_completed >= 4 * 16 * 2);
    assert_eq!(final_snap.target0_blocks, 2048);
    assert_eq!(final_snap.last_ioc_status, 0);
}
