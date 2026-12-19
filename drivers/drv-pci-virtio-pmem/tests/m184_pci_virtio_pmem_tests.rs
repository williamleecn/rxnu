//! Stage M184 (`v35.4.0`, Phase XXXVII) — `drv-pci-virtio-pmem` Secondary PCIe `Bus 4` (`04:00.0`)
//! OASIS VirtIO 1.2 Byte-Addressable Physical Persistent Memory Window & Async Flush Virtqueue
//! Controller Integration Suite (Part 1: PCI Match, BAR4 Map, Wire Codecs, Init, Persistence & OOB Guards).

#![forbid(unsafe_code)]

use drv_pci_virtio_pmem::*;
use rxnu_mach::KernReturn;

#[test]
fn test_m184_01_exact_pci_match_rule_secondary_bus4_and_vtd_domain37_dma_layout() {
    assert_eq!(PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_PMEM_PCI_DEVICE_ID, 0x105B);
    assert_eq!(VIRTIO_PMEM_PCI_DEVICE_ID, 0x1040 + 27);
    assert_eq!(VIRTIO_PMEM_PCI_CLASS, 0x05);
    assert_eq!(VIRTIO_PMEM_PCI_SUBCLASS, 0x80);
    assert_eq!(VIRTIO_PMEM_PCI_PROG_IF, 0x00);
    assert_eq!(VIRTIO_PMEM_PCI_REVISION_ID, 0x01);

    assert_eq!(PCIE_ROOT_PORT_VENDOR_ID, 0x1B36);
    assert_eq!(PCIE_ROOT_PORT_DEVICE_ID, 0x000C);
    assert_eq!(PCIE_ROOT_PORT_DEFAULT_DEV, 0x1E);
    assert_eq!(PCIE_ROOT_PORT_RP4_FUNC, 0x03);
    assert_eq!(VIRTIO_PMEM_SECONDARY_BUS_DEFAULT, 4);

    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES.len(), 1);
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES[0].vendor_id, Some(0x1AF4));
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES[0].device_id, Some(0x105B));
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_VIRTIO_PMEM_DOMAIN_ID, 37);
    assert_eq!(VIRTIO_PMEM_VTD_DOMAIN_ID, 37);
    assert_eq!(VIRTIO_PMEM_DMA_IOVA_BASE, 0x4E00_0000);
    assert!(VIRTIO_PMEM_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(VIRTIO_PMEM_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(VIRTIO_PMEM_DMA_PAGE_BYTES, 4096);
    assert_eq!(VIRTIO_PMEM_WINDOW_PAGE_BYTES, 4096);
    assert_eq!(VIRTIO_PMEM_DMA_PAGES, 4);
    assert_eq!(VIRTIO_PMEM_DMA_REGION_BYTES, 16_384);

    assert_eq!(VIRTIO_PMEM_DESC_DMA_IOVA, 0x4E00_0000);
    assert_eq!(VIRTIO_PMEM_AVAIL_DMA_IOVA, 0x4E00_1000);
    assert_eq!(VIRTIO_PMEM_USED_DMA_IOVA, 0x4E00_2000);
    assert_eq!(VIRTIO_PMEM_PAYLOAD_DMA_IOVA, 0x4E00_3000);
    assert_eq!(VIRTIO_PMEM_REQ_DMA_IOVA, 0x4E00_3000);
    assert_eq!(VIRTIO_PMEM_RESP_DMA_IOVA, 0x4E00_3040);
    assert_eq!(VIRTIO_PMEM_CFG_MIRROR_DMA_IOVA, 0x4E00_3100);
    assert_eq!(VIRTIO_PMEM_STAGING_DMA_IOVA, 0x4E00_3200);

    assert_eq!(PCI_EXT_CAP_ID_AER, 0x0001);
    assert_eq!(PCI_EXT_CAP_ID_ATS, 0x000F);
    assert_eq!(VIRTIO_PMEM_QEMU_AER_CAP_OFFSET_DEFAULT, 0x0100);
    assert_eq!(VIRTIO_PMEM_QEMU_ATS_CAP_OFFSET_DEFAULT, 0x0148);

    assert_eq!(IOREG_VIRTIO_PMEM_CLASS, "AppleVirtIOPmemController");
    assert_eq!(IOREG_VIRTIO_PMEM_DRIVER_NAME, "drv-pci-virtio-pmem");
    assert_eq!(
        IOREG_VIRTIO_PMEM_BUNDLE_ID,
        "com.rxnu.driver.AppleVirtIOPmemController"
    );
}

#[test]
fn test_m184_02_modern_bar4_16k_and_compact_4k_register_map_and_feature_bits() {
    assert_eq!(VIRTIO_PMEM_BAR4_MMIO_INDEX, 4);
    assert_eq!(VIRTIO_PMEM_BAR4_MMIO_BYTES, 0x4000);
    assert_eq!(VIRTIO_PMEM_MIN_MMIO_BYTES, 0x1000);

    let full = VirtioPmemBarLayout::full_16k();
    assert_eq!(full.common_off, 0x0000);
    assert_eq!(full.isr_off, 0x1000);
    assert_eq!(full.device_off, 0x2000);
    assert_eq!(full.notify_off, 0x3000);
    assert_eq!(full.notify_mult, 4);
    assert_eq!(full.bar_bytes, 16_384);
    assert!(!full.compact_4k);

    let compact = VirtioPmemBarLayout::compact_4k();
    assert_eq!(compact.common_off, 0x0000);
    assert_eq!(compact.isr_off, 0x0100);
    assert_eq!(compact.device_off, 0x0200);
    assert_eq!(compact.notify_off, 0x0300);
    assert_eq!(compact.bar_bytes, 4096);
    assert!(compact.compact_4k);

    assert_eq!(VIRTIO_PMEM_QEMU_DF0_DEFAULT, 0x3000_0000);
    assert_eq!(VIRTIO_PMEM_QEMU_DF1_DEFAULT, 0x0000_0103);
    assert_eq!(VIRTIO_F_VERSION_1, 1u64 << 32);
    assert_eq!(VIRTIO_F_ACCESS_PLATFORM, 1u64 << 33);
    assert_eq!(VIRTIO_PMEM_VQ_REQ, 0);
    assert_eq!(VIRTIO_PMEM_QUEUE_SIZE_DEFAULT, 128);
}

#[test]
fn test_m184_03_oasis_virtio_pmem_config_16b_req_4b_and_resp_4b_wire_codecs() {
    assert_eq!(VirtioPmemConfigWire::SIZE, 16);
    let cfg = VirtioPmemConfigWire::qemu_default();
    assert!(cfg.is_valid_geometry());
    assert_eq!(cfg.start, 0x1_0400_0000);
    assert_eq!(cfg.size, 0x0400_0000);
    assert_eq!(cfg.region_mb(), 64);
    assert_eq!(cfg.window_pages_4k(), 16_384);
    assert_eq!(cfg.window_page_pa(0), Some(0x1_0400_0000));
    assert_eq!(cfg.window_page_pa(1), Some(0x1_0400_1000));
    assert_eq!(cfg.window_page_pa(16_383), Some(0x1_07FF_F000));
    assert_eq!(cfg.window_page_pa(16_384), None);
    assert_eq!(cfg.window_page_pa(u32::MAX), None);

    let raw_cfg = cfg.encode();
    assert_eq!(raw_cfg.len(), 16);
    assert_eq!(
        u64::from_le_bytes(
            raw_cfg[VIRTIO_PMEM_CFG_START_OFFSET..0x08]
                .try_into()
                .unwrap()
        ),
        0x1_0400_0000
    );
    assert_eq!(
        u64::from_le_bytes(
            raw_cfg[VIRTIO_PMEM_CFG_SIZE_OFFSET..0x10]
                .try_into()
                .unwrap()
        ),
        0x0400_0000
    );
    assert_eq!(VirtioPmemConfigWire::decode(&raw_cfg), Some(cfg));
    assert_eq!(VirtioPmemConfigWire::decode(&raw_cfg[..15]), None);

    assert_eq!(VirtioPmemReqWire::SIZE, 4);
    assert_eq!(
        VirtioPmemReqWire::from_checked_type(VIRTIO_PMEM_REQ_TYPE_FLUSH),
        Some(VirtioPmemReqWire::flush())
    );
    assert_eq!(VirtioPmemReqWire::from_checked_type(1), None);
    assert_eq!(VirtioPmemReqWire::from_checked_type(u32::MAX), None);

    let req = VirtioPmemReqWire::flush();
    let raw_req = req.encode();
    assert_eq!(raw_req, [0, 0, 0, 0]);
    assert_eq!(VirtioPmemReqWire::decode(&raw_req), Some(req));
    assert_eq!(VirtioPmemReqWire::decode(&raw_req[..3]), None);
    assert_eq!(eval_qemu_virtio_pmem_req(&req), VirtioPmemRespWire::ok());
    assert_eq!(
        eval_qemu_virtio_pmem_req(&VirtioPmemReqWire::new(1)),
        VirtioPmemRespWire::err_io()
    );

    assert_eq!(VirtioPmemRespWire::SIZE, 4);
    let resp = VirtioPmemRespWire::ok();
    let raw_resp = resp.encode();
    assert_eq!(raw_resp, [0, 0, 0, 0]);
    assert_eq!(VirtioPmemRespWire::decode(&raw_resp), Some(resp));
    assert_eq!(VirtioPmemRespWire::decode(&raw_resp[..3]), None);
}

#[test]
fn test_m184_04_simulated_bar4_16k_init_virtio12_handshake_and_dma_config_mirror() {
    let ctrl = PciVirtioPmemController::from_simulated_for_test(4).unwrap();
    assert_eq!(
        ctrl.bdf(),
        bus_pcie::PciBdf {
            bus: 4,
            device: 0,
            function: 0
        }
    );
    assert_eq!(ctrl.pci_bus(), 4);
    assert_eq!(ctrl.region_base_pa(), 0x1_0400_0000);
    assert_eq!(ctrl.region_size_bytes(), 67_108_864);
    assert_eq!(ctrl.region_mb(), 64);
    assert_eq!(ctrl.window_pages_4k(), 16_384);
    assert_eq!(ctrl.dma_iova_base(), 0x4E00_0000);
    assert_eq!(ctrl.vtd_domain_id(), 37);
    assert_eq!(ctrl.flushes_completed(), 0);
    assert_eq!(ctrl.mapped_bar_index(), 4);
    assert_eq!(ctrl.bar4_len_bytes(), 16_384);
    assert!(!ctrl.is_compact_4k_mmio());
    assert!(!ctrl.is_vtd_iova_active());
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert_eq!(
        ctrl.controller_info(),
        (4, 0x1_0400_0000, 67_108_864, 0x4E00_0000)
    );
    assert_eq!(
        ctrl.page_bus_addrs(),
        [0x4E00_0000, 0x4E00_1000, 0x4E00_2000, 0x4E00_3000]
    );

    assert_eq!(ctrl.read_reg_u64(COMMON_CFG_Q_DESCLO), Ok(0x4E00_0000));
    assert_eq!(ctrl.read_reg_u64(COMMON_CFG_Q_AVAILLO), Ok(0x4E00_1000));
    assert_eq!(ctrl.read_reg_u64(COMMON_CFG_Q_USEDLO), Ok(0x4E00_2000));
    assert_eq!(
        ctrl.read_reg_u64(VIRTIO_PMEM_DEVICE_CFG_OFFSET + VIRTIO_PMEM_CFG_START_OFFSET),
        Ok(0x1_0400_0000)
    );
    assert_eq!(
        ctrl.read_reg_u64(VIRTIO_PMEM_DEVICE_CFG_OFFSET + VIRTIO_PMEM_CFG_SIZE_OFFSET),
        Ok(0x0400_0000)
    );

    let cfg_dma = ctrl.read_config_dma_mirror().unwrap();
    assert_eq!(cfg_dma, VirtioPmemConfigWire::qemu_default());
}

#[test]
fn test_m184_05_byte_addressable_window_write_flush_and_multi_page_persistence() {
    let ctrl = PciVirtioPmemController::from_simulated_for_test(4).unwrap();

    let pat0 = 0x5258_4E55_504D_454Du64;
    let pat_mid = 0xCAFE_BABE_1840_3540u64;
    let pat_last = 0xDEAD_BEEF_F00D_7777u64;

    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 0, pat0),
        Ok((0, 1, pat0))
    );
    assert_eq!(ctrl.flushes_completed(), 1);
    assert_eq!(ctrl.read_last_req_dma_mirror(), Ok(VirtioPmemReqWire::flush()));
    assert_eq!(ctrl.read_last_resp_dma_mirror(), Ok(VirtioPmemRespWire::ok()));
    assert_eq!(ctrl.read_staging_dma_mirror(), Ok(pat0));

    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 8192, pat_mid),
        Ok((0, 2, pat_mid))
    );
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 16_383, pat_last),
        Ok((0, 3, pat_last))
    );

    assert_eq!(ctrl.read_persisted_window_u64(0), Ok(pat0));
    assert_eq!(ctrl.read_persisted_window_u64(8192), Ok(pat_mid));
    assert_eq!(ctrl.read_persisted_window_u64(16_383), Ok(pat_last));
    assert_eq!(ctrl.read_persisted_window_u64(1), Ok(0));

    let pat0_v2 = !pat0;
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 0, pat0_v2),
        Ok((0, 4, pat0_v2))
    );
    assert_eq!(ctrl.read_persisted_window_u64(0), Ok(pat0_v2));
    assert_eq!(ctrl.read_persisted_window_u64(16_383), Ok(pat_last));
}

#[test]
fn test_m184_06_oob_window_offset_16384_and_invalid_req_type_guards() {
    let ctrl = PciVirtioPmemController::from_simulated_for_test(4).unwrap();
    let seq0 = ctrl.telemetry_sequence();

    assert_eq!(
        ctrl.submit_flush_probe(1, 0, 0x1122_3344_5566_7788),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.submit_flush_probe(u32::MAX, 0, 0x1122_3344_5566_7788),
        Err(KernReturn::InvalidArgument)
    );

    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 16_384, 0xAAAA_5555_AAAA_5555),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 32_768, 0xAAAA_5555_AAAA_5555),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.submit_flush_probe(
            VIRTIO_PMEM_REQ_TYPE_FLUSH,
            u32::MAX,
            0xAAAA_5555_AAAA_5555
        ),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_persisted_window_u64(16_384),
        Err(KernReturn::InvalidArgument)
    );

    assert_eq!(ctrl.read_reg_u32(0x0001), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u64(0x2004), Err(KernReturn::InvalidArgument));
    assert_eq!(
        ctrl.read_reg_u32(VIRTIO_PMEM_BAR4_MMIO_BYTES),
        Err(KernReturn::InvalidArgument)
    );

    assert_eq!(ctrl.flushes_completed(), 0);
    assert_eq!(ctrl.telemetry_sequence(), seq0);
    assert_eq!(ctrl.telemetry_snapshot().flush_requests_total, 0);
}
