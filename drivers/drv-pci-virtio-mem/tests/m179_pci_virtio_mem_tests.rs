//! Stage M179 (`v34.4.0`, Phase XXXVI) — `drv-pci-virtio-mem` Secondary PCIe `Bus 3` (`03:00.0`
//! behind `00:1e.2` `pcie-root-port` `rp3` `1b36:000c`) OASIS VirtIO 1.2 Dynamic Sub-Block NUMA
//! Memory Hotplug Controller (`virtio-mem-pci` `1af4:1058`, Class `0x00/0xFF/0x00`, Intel VT-d
//! Domain `36`, `IOVA = 0x4D00_0000`, `BAR4` `16 KiB` 64-Bit MMIO + Native `4096`-Byte Host `IoMem`
//! Fallback), `56B` `virtio_mem_config`, `24B` `VirtioMemReqWire` & `10B` `VirtioMemRespWire` Wire
//! Codecs, `PLUG`/`UNPLUG`/`UNPLUG_ALL`/`STATE` Virtqueue `0` Ring Lifecycle, and
//! `SeqLock<VirtioMemTelemetry>` / `AppleVirtIOMemController` `IoRegistry` Integration Suite.

#![forbid(unsafe_code)]

use drv_pci_virtio_mem::*;
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::IoMem;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use std::sync::Arc;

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

    // 24-byte `VirtioMemReqWire`: `[0..2] type`, `[2..8] pad`, `[8..16] addr`, `[16..18] nb_blocks`, `[18..24] pad`.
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

    // `UNPLUG_ALL` ignores `(block_offset_idx, nb_blocks)` and zeroes `u` per OASIS VirtIO 1.2 §5.15.6.1.
    assert_eq!(
        VirtioMemReqWire::from_block_offset(VIRTIO_MEM_REQ_UNPLUG_ALL, 0x1_0000_0000, 0x20_0000, 5, 3),
        Some(VirtioMemReqWire::unplug_all())
    );

    // 10-byte `VirtioMemRespWire`: `[0..2] type`, `[2..8] padding[3]`, `[8..10] state`.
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

    // Verify Virtqueue 0 IOVAs programmed into `BAR4 + COMMON_CFG` (`+0x20/+0x28/+0x30`).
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

    // 1. Plug 4 sub-blocks (8 MiB) at block offset 0 (`0x1_0000_0000..0x1_0080_0000`).
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 4, 0),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 8_388_608, 16_777_216))
    );
    assert_eq!(ctrl.plugged_mb(), 8);
    assert_eq!(
        ctrl.controller_info(),
        (3, 0x1_0000_0000, 67_108_864, 2_097_152, 8, 0x4D00_0000)
    );

    // 2. Plug another 4 sub-blocks (8 MiB) at block offset 4 (`0x1_0080_0000..0x1_0100_0000`), reaching 16 MiB requested_size.
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 4, 4),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 16_777_216, 16_777_216))
    );
    assert_eq!(ctrl.plugged_mb(), 16);

    // 3. Query STATE across plugged `[0..8]`, unplugged `[8..16]`, and mixed `[4..12]`.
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

    // 4. Unplug 3 interior sub-blocks `[2..5]` (6 MiB) -> plugged drops from 16 MiB to 10 MiB.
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

    // 5. `UNPLUG_ALL` (`req_type = 2`) reclaims all blocks -> 0 MiB plugged.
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

#[test]
fn test_m179_06_quota_nack_duplicate_plug_unplug_error_and_dynamic_requested_resize() {
    let ctrl = PciVirtioMemController::from_simulated_for_test(3).unwrap();

    // Plugging 10 blocks (20 MiB) exceeds `requested_size` (16 MiB) -> `VIRTIO_MEM_RESP_NACK` (`1`).
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 10, 0),
        Ok((VIRTIO_MEM_RESP_NACK as u32, 0, 0, 16_777_216))
    );
    assert_eq!(ctrl.plugged_bytes(), 0);

    // Plug 4 blocks (8 MiB) at offset 0 -> `ACK`.
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 4, 0),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 8_388_608, 16_777_216))
    );

    // Duplicate `PLUG` overlapping block 3 -> `VIRTIO_MEM_RESP_ERROR` (`3`).
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 2, 3),
        Ok((VIRTIO_MEM_RESP_ERROR as u32, 0, 8_388_608, 16_777_216))
    );

    // `UNPLUG` overlapping unplugged block 4 -> `VIRTIO_MEM_RESP_ERROR` (`3`).
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_UNPLUG, 2, 3),
        Ok((VIRTIO_MEM_RESP_ERROR as u32, 0, 8_388_608, 16_777_216))
    );

    // Out-of-bounds `PLUG` past `64 MiB` (`block_offset_idx = 32`) -> `VIRTIO_MEM_RESP_ERROR` (`3`).
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 1, 32),
        Ok((VIRTIO_MEM_RESP_ERROR as u32, 0, 8_388_608, 16_777_216))
    );

    // Non-zero raw `UNPLUG_ALL` payload yields device-level `VIRTIO_MEM_RESP_ERROR` (`3`).
    assert_eq!(
        ctrl.submit_raw_request(&VirtioMemReqWire::new(VIRTIO_MEM_REQ_UNPLUG_ALL, 0, 1)),
        Ok((VirtioMemRespWire::error(), 8_388_608, 16_777_216))
    );

    // Dynamically raise `requested_size` to `32 MiB` and plug `12` more blocks (`24 MiB`) -> `32 MiB` total!
    assert_eq!(ctrl.set_simulated_requested_size_bytes(32 * 1024 * 1024), Ok(()));
    assert_eq!(ctrl.requested_mb(), 32);
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 12, 4),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 33_554_432, 33_554_432))
    );
    assert_eq!(ctrl.plugged_mb(), 32);
}

#[test]
fn test_m179_07_virtqueue0_descriptor_ring_wraparound_stress_160_requests() {
    let ctrl = PciVirtioMemController::from_simulated_for_test(3).unwrap();

    // `Queue 0` has `128` descriptors (`64` 2-descriptor chains); 160 requests wrap the ring > 2.5x.
    for i in 0..80u32 {
        let blk = i % 8;
        assert_eq!(
            ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 1, blk),
            Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 2_097_152, 16_777_216))
        );
        assert_eq!(
            ctrl.submit_plug_request(VIRTIO_MEM_REQ_UNPLUG, 1, blk),
            Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 0, 16_777_216))
        );
    }

    let snap = ctrl.telemetry_snapshot();
    assert_eq!(snap.guest_requests, 160);
    assert_eq!(snap.plug_ops, 80);
    assert_eq!(snap.unplug_ops, 80);
    assert_eq!(ctrl.plugged_bytes(), 0);
}

#[test]
fn test_m179_08_custom_numa_node_multi_gib_geometry_and_argument_guards() {
    assert_eq!(
        PciVirtioMemController::from_simulated_with_config_for_test(
            3, 0x1_0000_0000, 64 * 1024 * 1024, 0, 16 * 1024 * 1024, 0
        )
        .err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioMemController::from_simulated_with_config_for_test(
            3, 0x1_0000_0000, 64 * 1024 * 1024, 3 * 1024 * 1024, 15 * 1024 * 1024, 0
        )
        .err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioMemController::from_simulated_with_config_for_test(
            3, 0x1_0010_0000, 64 * 1024 * 1024, 2 * 1024 * 1024, 16 * 1024 * 1024, 0
        )
        .err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioMemController::from_simulated_with_config_for_test(
            3, 0x1_0000_0000, 64 * 1024 * 1024, 2 * 1024 * 1024, 128 * 1024 * 1024, 0
        )
        .err(),
        Some(KernReturn::InvalidArgument)
    );

    // `pci_bus == 0` defaults to Secondary Bus `3`, NUMA `node_id = 1`, `1 GiB` region @ `0x2_0000_0000`, `4 MiB` sub-blocks.
    let ctrl = PciVirtioMemController::from_simulated_with_config_for_test(
        0,
        0x2_0000_0000,
        1024 * 1024 * 1024,
        4 * 1024 * 1024,
        256 * 1024 * 1024,
        1,
    )
    .unwrap();
    assert_eq!(ctrl.pci_bus(), 3);
    assert_eq!(ctrl.node_id(), 1);
    assert_eq!(
        ctrl.controller_info(),
        (3, 0x2_0000_0000, 1_073_741_824, 4_194_304, 0, 0x4D00_0000)
    );

    let seq0 = ctrl.telemetry_sequence();
    assert_eq!(ctrl.submit_plug_request(4, 1, 0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_plug_request(0xFFFF, 1, 0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 0, 0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_plug_request(VIRTIO_MEM_REQ_UNPLUG, 0, 0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 0, 0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u32(0x0001), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u64(0x2004), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u32(VIRTIO_MEM_BAR4_MMIO_BYTES), Err(KernReturn::InvalidArgument));

    // Rejected calls must never mutate `SeqLock` sequence or telemetry counters!
    assert_eq!(ctrl.telemetry_sequence(), seq0);
    assert_eq!(ctrl.telemetry_snapshot().guest_requests, 0);
}

#[test]
fn test_m179_09_native_4kib_host_iomem_window_compatibility() {
    if let Ok(tiny) = IoMem::alloc_ram_backed_test_window(0x0800) {
        assert_eq!(
            PciVirtioMemController::from_mmio_for_test(tiny).err(),
            Some(KernReturn::NotSupported)
        );
    }

    match IoMem::alloc_ram_backed_test_window(VIRTIO_MEM_MIN_MMIO_BYTES) {
        Ok(bar4_4k) => {
            let ctrl = PciVirtioMemController::from_mmio_for_test(bar4_4k).unwrap();
            assert_eq!(ctrl.bar4_len_bytes(), 4096);
            assert!(ctrl.is_compact_4k_mmio());
            assert_eq!(
                ctrl.controller_info(),
                (3, 0x1_0000_0000, 67_108_864, 2_097_152, 0, 0x4D00_0000)
            );
            assert_eq!(
                ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 3, 0),
                Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 6_291_456, 16_777_216))
            );
            assert_eq!(ctrl.plugged_mb(), 6);
            assert_eq!(
                ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 4, 0),
                Ok((
                    VIRTIO_MEM_RESP_ACK as u32,
                    VIRTIO_MEM_STATE_MIXED as u32,
                    6_291_456,
                    16_777_216
                ))
            );
            assert_eq!(
                ctrl.submit_plug_request(VIRTIO_MEM_REQ_UNPLUG_ALL, 0, 0),
                Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 0, 16_777_216))
            );
            assert_eq!(ctrl.telemetry_snapshot().guest_requests, 3);
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }
}

#[test]
fn test_m179_10_seqlock_even_sequence_parity_and_apple_virtio_mem_ioreg_service() {
    let sl = SeqLock::new(VirtioMemTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    raw.online = true;
    raw.plugged_mb = 8;
    raw.guest_requests = 1;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.read(), raw);

    let ctrl = PciVirtioMemController::from_simulated_for_test(3).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);

    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 6, 0),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 12_582_912, 16_777_216))
    );
    assert_eq!(ctrl.telemetry_sequence(), 2);

    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 6, 0),
        Ok((
            VIRTIO_MEM_RESP_ACK as u32,
            VIRTIO_MEM_STATE_PLUGGED as u32,
            12_582_912,
            16_777_216
        ))
    );
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 36);
    assert_eq!(snap.pci_bus, 3);
    assert_eq!(snap.node_id, 0);
    assert_eq!(snap.aer_cap_offset, 0x0100);
    assert_eq!(snap.ats_cap_offset, 0x0148);
    assert!(snap.acpi_pxm);
    assert_eq!(snap.block_size_bytes, 2_097_152);
    assert_eq!(snap.plugged_mb, 12);
    assert_eq!(snap.requested_mb, 16);
    assert_eq!(snap.region_base_pa, 0x1_0000_0000);
    assert_eq!(snap.region_size_bytes, 67_108_864);
    assert_eq!(snap.plugged_bytes, 12_582_912);
    assert_eq!(snap.requested_bytes, 16_777_216);
    assert_eq!(snap.iova_base, 0x4D00_0000);
    assert_eq!(snap.guest_requests, 2);
    assert_eq!(snap.plug_ops, 1);
    assert_eq!(snap.state_queries, 1);
    assert_eq!(snap.last_req_type, VIRTIO_MEM_REQ_STATE);
    assert_eq!(snap.last_resp_type, VIRTIO_MEM_RESP_ACK as u32);
    assert_eq!(snap.last_state, VIRTIO_MEM_STATE_PLUGGED as u32);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=36"));
    assert!(summary.contains("pci_bus=3"));
    assert!(summary.contains("iova_base=0x4d000000"));
    assert!(summary.contains("region_pa=0x100000000"));
    assert!(summary.contains("plugged_mb=12"));
    assert!(summary.contains("requested_mb=16"));
    assert!(summary.contains("reqs=2"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleVirtIOMemController");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_VIRTIO_MEM_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleVirtIOMemController"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_VIRTIO_MEM_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(36)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4D00_0000)));
    assert_eq!(props.get("PciSecondaryBus"), Some(&OsValue::u64(3)));
    assert_eq!(props.get("NumaNodeId"), Some(&OsValue::u64(0)));
    assert_eq!(props.get("RegionBasePA"), Some(&OsValue::u64(0x1_0000_0000)));
    assert_eq!(props.get("RegionSizeBytes"), Some(&OsValue::u64(67_108_864)));
    assert_eq!(props.get("BlockSizeBytes"), Some(&OsValue::u64(2_097_152)));
    assert_eq!(props.get("PluggedBytes"), Some(&OsValue::u64(12_582_912)));
    assert_eq!(props.get("PluggedMB"), Some(&OsValue::u64(12)));
    assert_eq!(props.get("RequestedMB"), Some(&OsValue::u64(16)));
    assert_eq!(props.get("GuestRequests"), Some(&OsValue::u64(2)));

    match IntelVtdEngine::init_passthrough() {
        Ok(engine) => {
            let drv = PciVirtioMemDriver::new(Arc::new(engine));
            assert_eq!(drv.driver_name(), "drv-pci-virtio-mem");
            assert_eq!(drv.bundle_id(), "com.rxnu.driver.AppleVirtIOMemController");
            assert_eq!(drv.match_rules().len(), 1);
            assert!(drv.controller().is_none());
        }
        Err(err) => assert_eq!(err, HalError::OutOfMemory),
    }
}
