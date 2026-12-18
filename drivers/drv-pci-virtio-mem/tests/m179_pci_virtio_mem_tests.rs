//! Stage M179 (`v34.4.0`, Phase XXXVI) — `drv-pci-virtio-mem` Secondary PCIe `Bus 3` (`03:00.0`
//! behind `00:1e.2` `pcie-root-port` `rp3` `1b36:000c`) OASIS VirtIO 1.2 Dynamic Sub-Block NUMA
//! Memory Hotplug Controller (`virtio-mem-pci` `1af4:1058`) Integration Suite (Part 1: Tests 01..05).

#![forbid(unsafe_code)]

use drv_pci_virtio_mem::*;

#[test]
fn test_m179_01_exact_pci_match_rule_secondary_bus3_and_vtd_domain36_dma_layout() {
    assert_eq!(PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_MEM_PCI_DEVICE_ID, 0x1058);
    assert_eq!(VIRTIO_MEM_PCI_CLASS, 0x00);
    assert_eq!(VIRTIO_MEM_PCI_SUBCLASS, 0xFF);
    assert_eq!(VIRTIO_MEM_PCI_PROG_IF, 0x00);
    assert_eq!(VIRTIO_MEM_PCI_REVISION_ID, 0x01);

    assert_eq!(PCIE_ROOT_PORT_VENDOR_ID, 0x1B36);
    assert_eq!(PCIE_ROOT_PORT_DEVICE_ID, 0x000C);
    assert_eq!(PCIE_ROOT_PORT_DEFAULT_DEV, 0x1E);
    assert_eq!(PCIE_ROOT_PORT_RP3_FUNC, 0x02);
    assert_eq!(VIRTIO_MEM_SECONDARY_BUS_DEFAULT, 3);

    // Must bind ONLY exact vendor/device `1af4:1058` (`virtio-mem-pci`), with no wildcard class fallback.
    assert_eq!(VIRTIO_MEM_PCI_MATCH_RULES.len(), 1);
    assert_eq!(VIRTIO_MEM_PCI_MATCH_RULES[0].vendor_id, Some(0x1AF4));
    assert_eq!(VIRTIO_MEM_PCI_MATCH_RULES[0].device_id, Some(0x1058));
    assert_eq!(VIRTIO_MEM_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(VIRTIO_MEM_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(VIRTIO_MEM_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_VIRTIO_MEM_DOMAIN_ID, 36);
    assert_eq!(VIRTIO_MEM_VTD_DOMAIN_ID, 36);
    assert_eq!(VIRTIO_MEM_DMA_IOVA_BASE, 0x4D00_0000);
    assert!(VIRTIO_MEM_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(VIRTIO_MEM_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(VIRTIO_MEM_DMA_PAGE_BYTES, 4096);
    assert_eq!(VIRTIO_MEM_DMA_PAGES, 4);
    assert_eq!(VIRTIO_MEM_DMA_REGION_BYTES, 16_384);

    assert_eq!(VIRTIO_MEM_DESC_DMA_IOVA, 0x4D00_0000);
    assert_eq!(VIRTIO_MEM_AVAIL_DMA_IOVA, 0x4D00_1000);
    assert_eq!(VIRTIO_MEM_USED_DMA_IOVA, 0x4D00_2000);
    assert_eq!(VIRTIO_MEM_PAYLOAD_DMA_IOVA, 0x4D00_3000);
    assert_eq!(VIRTIO_MEM_REQ_DMA_IOVA, 0x4D00_3000);
    assert_eq!(VIRTIO_MEM_RESP_DMA_IOVA, 0x4D00_3040);
    assert_eq!(VIRTIO_MEM_CFG_MIRROR_DMA_IOVA, 0x4D00_3100);

    assert_eq!(PCI_EXT_CAP_ID_AER, 0x0001);
    assert_eq!(PCI_EXT_CAP_ID_ATS, 0x000F);
    assert_eq!(VIRTIO_MEM_QEMU_AER_CAP_OFFSET_DEFAULT, 0x0100);
    assert_eq!(VIRTIO_MEM_QEMU_ATS_CAP_OFFSET_DEFAULT, 0x0148);

    assert_eq!(IOREG_VIRTIO_MEM_CLASS, "AppleVirtIOMemController");
    assert_eq!(IOREG_VIRTIO_MEM_DRIVER_NAME, "drv-pci-virtio-mem");
    assert_eq!(
        IOREG_VIRTIO_MEM_BUNDLE_ID,
        "com.rxnu.driver.AppleVirtIOMemController"
    );
}

#[test]
fn test_m179_02_modern_bar4_16k_and_compact_4k_register_map_and_feature_bits() {
    assert_eq!(VIRTIO_MEM_BAR4_MMIO_INDEX, 4);
    assert_eq!(VIRTIO_MEM_BAR4_MMIO_BYTES, 0x4000);
    assert_eq!(VIRTIO_MEM_MIN_MMIO_BYTES, 0x1000);

    let full = VirtioMemBarLayout::full_16k();
    assert_eq!(full.common_off, 0x0000);
    assert_eq!(full.isr_off, 0x1000);
    assert_eq!(full.device_off, 0x2000);
    assert_eq!(full.notify_off, 0x3000);
    assert_eq!(full.notify_mult, 4);
    assert_eq!(full.bar_bytes, 16_384);
    assert!(!full.compact_4k);

    let compact = VirtioMemBarLayout::compact_4k();
    assert_eq!(compact.common_off, 0x0000);
    assert_eq!(compact.isr_off, 0x0100);
    assert_eq!(compact.device_off, 0x0200);
    assert_eq!(compact.notify_off, 0x0300);
    assert_eq!(compact.bar_bytes, 4096);
    assert!(compact.compact_4k);

    assert_eq!(VIRTIO_MEM_QEMU_DF0_DEFAULT, 0x3000_0001);
    assert_eq!(VIRTIO_MEM_QEMU_DF1_DEFAULT, 0x0000_0103);
    assert_eq!(VIRTIO_F_VERSION_1, 1u64 << 32);
    assert_eq!(VIRTIO_F_ACCESS_PLATFORM, 1u64 << 33);
    assert_eq!(VIRTIO_MEM_VQ_GUEST_REQUEST, 0);
    assert_eq!(VIRTIO_MEM_QUEUE_SIZE_DEFAULT, 128);
}

#[test]
fn test_m179_03_oasis_virtio_mem_config_56b_req_24b_and_resp_10b_wire_codecs() {
    assert_eq!(VirtioMemConfigWire::SIZE, 56);
    let cfg = VirtioMemConfigWire::qemu_default();
    assert!(cfg.is_valid_geometry());
    assert_eq!(cfg.block_size, 0x0020_0000);
    assert_eq!(cfg.block_size_u32(), 2_097_152);
    assert_eq!(cfg.node_id, 0);
    assert_eq!(cfg.addr, 0x1_0000_0000);
    assert_eq!(cfg.region_size, 0x0400_0000);
    assert_eq!(cfg.usable_region_size, 0x0400_0000);
    assert_eq!(cfg.plugged_size, 0);
    assert_eq!(cfg.requested_size, 0x0100_0000);
    assert_eq!(cfg.region_mb(), 64);
    assert_eq!(cfg.plugged_mb(), 0);
    assert_eq!(cfg.requested_mb(), 16);
    assert_eq!(cfg.usable_blocks(), 32);

    let raw_cfg = cfg.encode();
    assert_eq!(raw_cfg.len(), 56);
    assert_eq!(
        u64::from_le_bytes(raw_cfg[VIRTIO_MEM_CFG_BLOCK_SIZE_OFFSET..0x08].try_into().unwrap()),
        0x0020_0000
    );
    assert_eq!(
        u16::from_le_bytes(raw_cfg[VIRTIO_MEM_CFG_NODE_ID_OFFSET..0x0A].try_into().unwrap()),
        0
    );
    assert_eq!(&raw_cfg[VIRTIO_MEM_CFG_PAD_OFFSET..0x10], &[0u8; 6]);
    assert_eq!(
        u64::from_le_bytes(raw_cfg[VIRTIO_MEM_CFG_ADDR_OFFSET..0x18].try_into().unwrap()),
        0x1_0000_0000
    );
    assert_eq!(
        u64::from_le_bytes(raw_cfg[VIRTIO_MEM_CFG_REGION_SIZE_OFFSET..0x20].try_into().unwrap()),
        0x0400_0000
    );
    assert_eq!(
        u64::from_le_bytes(
            raw_cfg[VIRTIO_MEM_CFG_USABLE_REGION_SIZE_OFFSET..0x28].try_into().unwrap()
        ),
        0x0400_0000
    );
    assert_eq!(
        u64::from_le_bytes(raw_cfg[VIRTIO_MEM_CFG_PLUGGED_SIZE_OFFSET..0x30].try_into().unwrap()),
        0
    );
    assert_eq!(
        u64::from_le_bytes(raw_cfg[VIRTIO_MEM_CFG_REQUESTED_SIZE_OFFSET..0x38].try_into().unwrap()),
        0x0100_0000
    );
    assert_eq!(VirtioMemConfigWire::decode(&raw_cfg), Some(cfg));
    assert_eq!(VirtioMemConfigWire::decode(&raw_cfg[..55]), None);

    assert_eq!(VirtioMemReqWire::SIZE, 24);
    let req = VirtioMemReqWire::from_block_offset(
        VIRTIO_MEM_REQ_PLUG,
        0x1_0000_0000,
        0x0020_0000,
        3,
        4,
    )
    .unwrap();
    assert_eq!(req.addr, 0x1_0060_0000);
    assert_eq!(req.nb_blocks, 4);
    let raw_req = req.encode();
    assert_eq!(u16::from_le_bytes([raw_req[0], raw_req[1]]), VIRTIO_MEM_REQ_PLUG);
    assert_eq!(&raw_req[2..8], &[0u8; 6]);
    assert_eq!(u64::from_le_bytes(raw_req[8..16].try_into().unwrap()), 0x1_0060_0000);
    assert_eq!(u16::from_le_bytes([raw_req[16], raw_req[17]]), 4);
    assert_eq!(&raw_req[18..24], &[0u8; 6]);
    assert_eq!(VirtioMemReqWire::decode(&raw_req), Some(req));
    assert_eq!(VirtioMemReqWire::decode(&raw_req[..23]), None);

    assert_eq!(
        VirtioMemReqWire::from_block_offset(VIRTIO_MEM_REQ_UNPLUG_ALL, 0x1_0000_0000, 0x20_0000, 5, 3),
        Some(VirtioMemReqWire::unplug_all())
    );

    assert_eq!(VirtioMemRespWire::SIZE, 10);
    let resp = VirtioMemRespWire::ack(VIRTIO_MEM_STATE_MIXED);
    let raw_resp = resp.encode();
    assert_eq!(u16::from_le_bytes([raw_resp[0], raw_resp[1]]), VIRTIO_MEM_RESP_ACK);
    assert_eq!(&raw_resp[2..8], &[0u8; 6]);
    assert_eq!(u16::from_le_bytes([raw_resp[8], raw_resp[9]]), VIRTIO_MEM_STATE_MIXED);
    assert_eq!(VirtioMemRespWire::decode(&raw_resp), Some(resp));
    assert_eq!(VirtioMemRespWire::decode(&raw_resp[..9]), None);
}

#[test]
fn test_m179_04_simulated_bar4_16k_init_virtio12_handshake_and_dma_config_mirror() {
    let ctrl = PciVirtioMemController::from_simulated_for_test(3).unwrap();
    assert_eq!(ctrl.bdf(), bus_pcie::PciBdf { bus: 3, device: 0, function: 0 });
    assert_eq!(ctrl.pci_bus(), 3);
    assert_eq!(ctrl.region_base_pa(), 0x1_0000_0000);
    assert_eq!(ctrl.region_size_bytes(), 67_108_864);
    assert_eq!(ctrl.usable_region_size_bytes(), 67_108_864);
    assert_eq!(ctrl.block_size_bytes(), 2_097_152);
    assert_eq!(ctrl.plugged_mb(), 0);
    assert_eq!(ctrl.plugged_bytes(), 0);
    assert_eq!(ctrl.requested_mb(), 16);
    assert_eq!(ctrl.requested_bytes(), 16_777_216);
    assert_eq!(ctrl.node_id(), 0);
    assert_eq!(ctrl.dma_iova_base(), 0x4D00_0000);
    assert_eq!(ctrl.vtd_domain_id(), 36);
    assert_eq!(ctrl.mapped_bar_index(), 4);
    assert_eq!(ctrl.bar4_len_bytes(), 16_384);
    assert!(!ctrl.is_compact_4k_mmio());
    assert!(!ctrl.is_vtd_iova_active());
    assert!(ctrl.acpi_pxm_negotiated());
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert_eq!(
        ctrl.controller_info(),
        (3, 0x1_0000_0000, 67_108_864, 2_097_152, 0, 0x4D00_0000)
    );
    assert_eq!(
        ctrl.page_bus_addrs(),
        [0x4D00_0000, 0x4D00_1000, 0x4D00_2000, 0x4D00_3000]
    );

    assert_eq!(ctrl.read_reg_u64(COMMON_CFG_Q_DESCLO), Ok(0x4D00_0000));
    assert_eq!(ctrl.read_reg_u64(COMMON_CFG_Q_AVAILLO), Ok(0x4D00_1000));
    assert_eq!(ctrl.read_reg_u64(COMMON_CFG_Q_USEDLO), Ok(0x4D00_2000));
    assert_eq!(
        ctrl.read_reg_u64(VIRTIO_MEM_DEVICE_CFG_OFFSET + VIRTIO_MEM_CFG_ADDR_OFFSET),
        Ok(0x1_0000_0000)
    );

    let cfg_dma = ctrl.read_config_dma_mirror().unwrap();
    assert_eq!(cfg_dma, VirtioMemConfigWire::qemu_default());
}

#[test]
fn test_m179_05_plug_state_unplug_and_unplug_all_full_lifecycle() {
    let ctrl = PciVirtioMemController::from_simulated_for_test(3).unwrap();

    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 4, 0),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 8_388_608, 16_777_216))
    );
    assert_eq!(ctrl.plugged_mb(), 8);
    assert_eq!(
        ctrl.controller_info(),
        (3, 0x1_0000_0000, 67_108_864, 2_097_152, 8, 0x4D00_0000)
    );

    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 4, 4),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 16_777_216, 16_777_216))
    );
    assert_eq!(ctrl.plugged_mb(), 16);

    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 8, 0),
        Ok((
            VIRTIO_MEM_RESP_ACK as u32,
            VIRTIO_MEM_STATE_PLUGGED as u32,
            16_777_216,
            16_777_216
        ))
    );
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 8, 8),
        Ok((
            VIRTIO_MEM_RESP_ACK as u32,
            VIRTIO_MEM_STATE_UNPLUGGED as u32,
            16_777_216,
            16_777_216
        ))
    );
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 8, 4),
        Ok((
            VIRTIO_MEM_RESP_ACK as u32,
            VIRTIO_MEM_STATE_MIXED as u32,
            16_777_216,
            16_777_216
        ))
    );
    assert_eq!(
        ctrl.read_last_resp_dma_mirror(),
        Ok(VirtioMemRespWire::ack(VIRTIO_MEM_STATE_MIXED))
    );

    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_UNPLUG, 3, 2),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 10_485_760, 16_777_216))
    );
    assert_eq!(ctrl.plugged_mb(), 10);
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 8, 0),
        Ok((
            VIRTIO_MEM_RESP_ACK as u32,
            VIRTIO_MEM_STATE_MIXED as u32,
            10_485_760,
            16_777_216
        ))
    );

    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_UNPLUG_ALL, 0, 0),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 0, 16_777_216))
    );
    assert_eq!(ctrl.plugged_mb(), 0);
    assert_eq!(ctrl.read_last_req_dma_mirror(), Ok(VirtioMemReqWire::unplug_all()));
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 32, 0),
        Ok((
            VIRTIO_MEM_RESP_ACK as u32,
            VIRTIO_MEM_STATE_UNPLUGGED as u32,
            0,
            16_777_216
        ))
    );
}
