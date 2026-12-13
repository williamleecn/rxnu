//! Stage M199 (`v38.4.0`, Phase XL) — `drv-pci-e1000-82545em` Secondary PCIe `Bus 7` (`07:00.0`
//! behind `00:1e.6` `pcie-root-port` `rp7` `1b36:000c`, completing the 8-bus `Bus 0..=7` ECAM
//! window) Intel `82545EM` Copper Gigabit Ethernet Controller / Darwin `AppleIntel8254XEthernet`
//! (`e1000-82545em` `8086:100f` `en6`, Intel VT-d Domain `40`, `SID = 0x0700`,
//! `IOVA = 0x5100_0000`, `128 KiB` `BAR0` 32-bit MMIO CSR + `EERD` `93C46` EEPROM + `MDIC`
//! Marvell `88E1011` MII PHY + 64-bit Tx/Rx Descriptor Rings + `4096B` Host `IoMem` Parity)
//! Pure-Rust Deterministic External Integration Suite.

#![forbid(unsafe_code)]

use drv_pci_e1000_82545em::*;
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::IoMem;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

fn build_42b_arp_request(src_mac: [u8; 6]) -> [u8; 42] {
    let mut frame = [0u8; 42];
    frame[0..6].copy_from_slice(&[0xFF; 6]);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame[22..28].copy_from_slice(&src_mac);
    frame[28..32].copy_from_slice(&[10, 0, 9, 15]);
    frame[38..42].copy_from_slice(&[10, 0, 9, 2]);
    frame
}

#[test]
fn test_m199_01_exact_pci_match_rule_secondary_bus7_ecam_completion_and_vtd_domain40_dma_layout() {
    assert_eq!(PCI_VENDOR_ID_INTEL, 0x8086);
    assert_eq!(PCI_VENDOR_ID, 0x8086);
    assert_eq!(E1000_82545EM_DEVICE_ID, 0x100F);
    assert_eq!(EM82545_PCI_DEVICE_ID, 0x100F);
    assert_eq!((EM82545_PCI_SUBSYSTEM_VENDOR_ID, EM82545_PCI_SUBSYSTEM_ID), (0x1AF4, 0x1100));
    assert_eq!(
        (EM82545_PCI_CLASS, EM82545_PCI_SUBCLASS, EM82545_PCI_PROG_IF, EM82545_PCI_REVISION_ID),
        (0x02, 0x00, 0x00, 0x03)
    );

    assert_eq!((PCIE_ROOT_PORT_VENDOR_ID, PCIE_ROOT_PORT_DEVICE_ID), (0x1B36, 0x000C));
    assert_eq!((PCIE_ROOT_PORT_DEFAULT_DEV, PCIE_ROOT_PORT_RP7_FUNC), (0x1E, 0x06));
    assert_eq!(EM82545_SECONDARY_BUS_DEFAULT, 7);
    assert_eq!(EM82545_DEFAULT_PCI_SID, 0x0700);
    assert_eq!((ECAM_WINDOW_BUS_MIN, ECAM_WINDOW_BUS_MAX, ECAM_WINDOW_TOTAL_BUSES), (0, 7, 8));

    assert_eq!(E1000_82545EM_PCI_MATCH_RULES.len(), 1);
    assert_eq!(E1000_82545EM_PCI_MATCH_RULES[0].vendor_id, Some(0x8086));
    assert_eq!(E1000_82545EM_PCI_MATCH_RULES[0].device_id, Some(0x100F));
    assert_eq!(E1000_82545EM_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(E1000_82545EM_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(E1000_82545EM_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_E1000_82545EM_DOMAIN_ID, 40);
    assert_eq!(EM82545_DMA_IOVA_BASE, 0x5100_0000);
    assert!(EM82545_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(EM82545_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!((EM82545_DMA_PAGE_BYTES, EM82545_DMA_PAGES, EM82545_DMA_REGION_BYTES), (4096, 4, 16_384));
    assert_eq!(EM82545_TX_RING_IOVA, 0x5100_0000);
    assert_eq!(EM82545_RX_RING_IOVA, 0x5100_1000);
    assert_eq!(EM82545_TX_BUF_IOVA, 0x5100_2000);
    assert_eq!(EM82545_RX_BUF_IOVA, 0x5100_3000);
    assert_eq!(EM82545_IFNAME, "en6");
    assert_eq!(EM82545_DEFAULT_MAC, [0x52, 0x54, 0x00, 0x80, 0x86, 0x0F]);
    assert_eq!(EM82545_LINK_SPEED_MBPS, 1000);
    assert_eq!(IOREG_EM82545_CLASS, "AppleIntel8254XEthernet");
    assert_eq!(IOREG_EM82545_DRIVER_NAME, "drv-pci-e1000-82545em");
    assert_eq!(IOREG_EM82545_BUNDLE_ID, "com.rxnu.driver.AppleIntel8254XEthernet");
}

#[test]
fn test_m199_02_bar0_128k_csr_offsets_eerd_bit4_done_and_marvell_88e1011_mdic_masks() {
    assert_eq!((EM82545_BAR0_MMIO_INDEX, EM82545_BAR1_PIO_INDEX), (0, 1));
    assert_eq!((EM82545_BAR0_MMIO_BYTES, EM82545_BAR1_PIO_BYTES), (131_072, 64));
    assert_eq!((EM82545_MIN_MMIO_BYTES, EM82545_RAL0_MIN_BAR_BYTES), (4096, 0x5408));

    assert_eq!((REG_CTRL, REG_STATUS, REG_EECD, REG_EERD, REG_CTRL_EXT, REG_MDIC), (0x0000, 0x0008, 0x0010, 0x0014, 0x0018, 0x0020));
    assert_eq!((REG_ICR, REG_ITR, REG_ICS, REG_IMS, REG_IMC), (0x00C0, 0x00C4, 0x00C8, 0x00D0, 0x00D8));
    assert_eq!((REG_RCTL, REG_TCTL, REG_TIPG), (0x0100, 0x0400, 0x0410));
    assert_eq!((REG_RDBAL, REG_RDBAH, REG_RDLEN, REG_RDH, REG_RDT), (0x2800, 0x2804, 0x2808, 0x2810, 0x2818));
    assert_eq!((REG_TDBAL, REG_TDBAH, REG_TDLEN, REG_TDH, REG_TDT), (0x3800, 0x3804, 0x3808, 0x3810, 0x3818));
    assert_eq!((REG_GPTC, REG_GOTCL, REG_GOTCH, REG_TPR, REG_TPT), (0x4080, 0x4090, 0x4094, 0x40D0, 0x40D4));
    assert_eq!((REG_MTA_BASE, REG_MTA_END, REG_RAL0, REG_RAH0), (0x5200, 0x5400, 0x5400, 0x5404));

    assert_eq!((EERD_START, EERD_DONE, EERD_ADDR_SHIFT, EERD_DATA_SHIFT), (1 << 0, 1 << 4, 8, 16));
    assert_eq!(STATUS_QEMU_DEFAULT, 0x8008_0783);
    assert_eq!(decode_status_speed_mbps(STATUS_QEMU_DEFAULT), 1000);
    assert_eq!(decode_status_speed_mbps(STATUS_SPEED_100 | STATUS_LU), 100);
    assert_eq!(decode_status_speed_mbps(STATUS_SPEED_10 | STATUS_LU), 10);

    assert_eq!((MDIC_OP_WRITE, MDIC_OP_READ, MDIC_READY, MDIC_ERROR), (1 << 26, 2 << 26, 1 << 28, 1 << 30));
    assert_eq!(
        (MDIC_PHY_ADDR_MARVELL, MARVELL_88E1011_PHY_ID1, MARVELL_88E1011_PHY_ID2, MARVELL_88E1011_BMSR_DEFAULT),
        (1, 0x0141, 0x0C20, 0x794D)
    );
    assert_eq!((EM82545_RING_SLOTS, EM82545_DESC_BYTES, EM82545_RING_BYTES, EM82545_FRAME_SLOT_BYTES), (16, 16, 256, 2048));
}

#[test]
fn test_m199_03_e1000_tx_rx_desc_16b_wire_codecs_fnv1a64_and_probe_frame_builder() {
    let mut txd = E1000TxDescWire::new_legacy_eop(EM82545_TX_BUF_IOVA, 64);
    assert_eq!((E1000TxDescWire::SIZE, txd.cmd, txd.status, txd.length), (16, 0x0B, 0, 64));
    assert!(!txd.is_done());
    txd.status = TX_STA_DD;
    assert!(txd.is_done());
    let tx_raw = txd.encode();
    assert_eq!(E1000TxDescWire::decode(&tx_raw), Some(txd));
    assert_eq!(E1000TxDescWire::decode(&tx_raw[..15]), None);

    let mut rxd = E1000RxDescWire::new_armed(EM82545_RX_BUF_IOVA + 2048);
    assert_eq!((E1000RxDescWire::SIZE, rxd.status, rxd.length), (16, 0, 0));
    assert!(!rxd.is_done());
    assert!(!rxd.is_eop());
    rxd.length = 128;
    rxd.status = RX_STA_DD | RX_STA_EOP;
    assert!(rxd.is_done() && rxd.is_eop());
    let rx_raw = rxd.encode();
    assert_eq!(E1000RxDescWire::decode(&rx_raw), Some(rxd));
    assert_eq!(E1000RxDescWire::decode(&rx_raw[..15]), None);

    assert_eq!(fnv1a64_digest(b""), FNV1A64_OFFSET_BASIS);
    assert_eq!(fnv1a64_digest(b"foobar"), 0x8594_4171_F739_67E8);
    let sig = pack_phy_mac_sig(MARVELL_88E1011_PHY_ID1, MARVELL_88E1011_PHY_ID2, EM82545_DEFAULT_MAC);
    assert_eq!(sig, 0x0D61_5254_0080_860F);

    let mut frame = [0u8; EM82545_ETH_MAX_FRAME_BYTES];
    let tag = 0x5258_4E55_8254_5E40u64;
    assert_eq!(build_em82545_probe_frame(EM82545_DEFAULT_MAC, 0, tag, &mut frame), Some(64));
    assert_eq!(extract_em82545_probe_tag(&frame[..64]), Some(tag));
    assert_eq!(build_em82545_probe_frame(EM82545_DEFAULT_MAC, 1514, tag, &mut frame), Some(1514));
    assert_eq!(build_em82545_probe_frame(EM82545_DEFAULT_MAC, 63, tag, &mut frame), None);
    assert_eq!(build_em82545_probe_frame(EM82545_DEFAULT_MAC, 1515, tag, &mut frame), None);
    assert_eq!(extract_em82545_probe_tag(&frame[..20]), None);
}

#[test]
fn test_m199_04_simulated_128k_bar0_init_eerd_93c46_marvell_phy_and_tx_rx_ring_arming() {
    let ctrl = PciE100082545emController::from_simulated_for_test(7).unwrap();
    assert_eq!(ctrl.bdf(), bus_pcie::PciBdf { bus: 7, device: 0, function: 0 });
    assert_eq!(ctrl.pci_bus(), 7);
    assert_eq!(ctrl.pci_source_id(), 0x0700);
    assert_eq!(ctrl.mac_address(), EM82545_DEFAULT_MAC);
    assert_eq!(ctrl.link_speed_mbps(), 1000);
    assert!(ctrl.is_link_up());
    assert_eq!(ctrl.bar0_len_bytes(), 131_072);
    assert_eq!(ctrl.dma_iova_base(), 0x5100_0000);
    assert_eq!(ctrl.vtd_domain_id(), 40);
    assert_eq!((ctrl.phy_id1(), ctrl.phy_id2(), ctrl.mdi_bmsr()), (0x0141, 0x0C20, 0x794D));
    assert_eq!(ctrl.status_reg(), STATUS_QEMU_DEFAULT);
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert!(ctrl.pci_device().is_none());
    assert_eq!(ctrl.read_pci_cfg_u32(0), Err(KernReturn::NotSupported));
    assert_eq!(ctrl.controller_info(), (7, EM82545_DEFAULT_MAC, 1000, 131_072, 0x5100_0000));
    assert_eq!(ctrl.page_bus_addrs(), [0x5100_0000, 0x5100_1000, 0x5100_2000, 0x5100_3000]);

    assert_eq!(ctrl.read_csr_u32(REG_TDBAL), Ok(0x5100_0000));
    assert_eq!(ctrl.read_csr_u32(REG_TDBAH), Ok(0));
    assert_eq!(ctrl.read_csr_u32(REG_TDLEN), Ok(256));
    assert_eq!(ctrl.read_csr_u32(REG_TDH), Ok(0));
    assert_eq!(ctrl.read_csr_u32(REG_TDT), Ok(0));
    assert_eq!(ctrl.read_csr_u32(REG_RDBAL), Ok(0x5100_1000));
    assert_eq!(ctrl.read_csr_u32(REG_RDBAH), Ok(0));
    assert_eq!(ctrl.read_csr_u32(REG_RDLEN), Ok(256));
    assert_eq!(ctrl.read_csr_u32(REG_RDH), Ok(0));
    assert_eq!(ctrl.read_csr_u32(REG_RDT), Ok(15));
    assert_eq!(ctrl.read_csr_u32(REG_RAL0), Ok(0x8000_5452));
    assert_eq!(ctrl.read_csr_u32(REG_RAH0), Ok(RAH_AV | 0x0F86));

    for slot in 0..EM82545_RING_SLOTS {
        let rxd = ctrl.read_rx_desc_dma(slot).unwrap();
        let expected_buf = 0x5100_3000 + ((slot % 2) * 2048) as u64;
        assert_eq!((rxd.buffer_addr, rxd.status), (expected_buf, 0));
    }
}

#[test]
fn test_m199_05_submit_dma_probe_op1_live_eerd_mdic_and_status_readback() {
    let ctrl = PciE100082545emController::from_simulated_for_test(7).unwrap();
    let expected_sig = pack_phy_mac_sig(MARVELL_88E1011_PHY_ID1, MARVELL_88E1011_PHY_ID2, EM82545_DEFAULT_MAC);
    assert_ne!(expected_sig, 0);

    assert_eq!(ctrl.submit_dma_probe(EM82545_PROBE_OP_IDENTIFY_PHY_EEPROM, 0, 0x1990_0001), Ok((0, 2, expected_sig)));
    assert_eq!(ctrl.submit_dma_probe(EM82545_PROBE_OP_IDENTIFY_PHY_EEPROM, 64, 0x1990_0002), Ok((0, 3, expected_sig)));
    assert_eq!(ctrl.dma_ops_completed(), 3);
    assert_ne!(ctrl.eeprom_checksum(), 0);
}

#[test]
fn test_m199_06_submit_dma_probe_op2_bus_master_tx_desc_sta_dd_writeback_and_fnv1a64_digest() {
    let ctrl = PciE100082545emController::from_simulated_for_test(7).unwrap();
    let cases: [(u32, usize, u64); 5] = [
        (0, 64, 0x1111_2222_3333_4444),
        (64, 64, 0x5555_6666_7777_8888),
        (128, 128, 0x9999_AAAA_BBBB_CCCC),
        (512, 512, 0xDDDD_EEEE_FFFF_0199),
        (1514, 1514, 0x8086_100F_5100_0040),
    ];

    let mut expected_ops = 1u32;
    let mut expected_bytes = 0u64;
    let mut ref_frame = [0u8; EM82545_ETH_MAX_FRAME_BYTES];

    for (idx, (req_len, actual_len, tag)) in cases.into_iter().enumerate() {
        expected_ops += 1;
        expected_bytes += actual_len as u64;
        let built = build_em82545_probe_frame(EM82545_DEFAULT_MAC, req_len as usize, tag, &mut ref_frame).unwrap();
        assert_eq!(built, actual_len);
        let expected_digest = fnv1a64_digest(&ref_frame[..actual_len]);
        assert_ne!(expected_digest, 0);

        assert_eq!(ctrl.submit_dma_probe(EM82545_PROBE_OP_TX_DMA_FRAME, req_len, tag), Ok((0, expected_ops, expected_digest)));

        let txd = ctrl.read_tx_desc_dma(idx).unwrap();
        assert_eq!((txd.cmd, txd.status, txd.length as usize), (TX_CMD_LEGACY_EOP_IFCS_RS, TX_STA_DD, actual_len));
        assert_eq!(ctrl.read_csr_u32(REG_TDH), Ok((idx + 1) as u32));
        assert_eq!(ctrl.read_csr_u32(REG_TPT), Ok((idx + 1) as u32));
        assert_eq!(ctrl.read_csr_u32(REG_GPTC), Ok((idx + 1) as u32));

        let mut staged = [0u8; 64];
        assert_eq!(ctrl.read_last_tx_frame_dma(&mut staged), Ok(64));
        assert_eq!(extract_em82545_probe_tag(&staged), Some(tag));
    }
    assert_eq!((ctrl.tx_packets(), ctrl.tx_bytes()), (5, expected_bytes));
}

#[test]
fn test_m199_07_tx_ring_16_slot_wraparound_64_packet_stress_and_42b_arp_padding() {
    let ctrl = PciE100082545emController::from_simulated_for_test(7).unwrap();
    let arp_42 = build_42b_arp_request(EM82545_DEFAULT_MAC);
    assert_eq!(ctrl.transmit_ethernet_frame(&arp_42), Ok(42));

    let txd0 = ctrl.read_tx_desc_dma(0).unwrap();
    assert_eq!((txd0.length, txd0.status), (60, TX_STA_DD));
    let mut staged = [0xEEu8; 60];
    assert_eq!(ctrl.read_last_tx_frame_dma(&mut staged), Ok(60));
    assert_eq!(&staged[..42], &arp_42[..]);
    assert_eq!(&staged[42..60], &[0u8; 18]);

    for idx in 0..64u64 {
        let tag = 0xCAFE_0199_0000_0000 | idx;
        let (st, _ops, digest) = ctrl.submit_dma_probe(EM82545_PROBE_OP_TX_DMA_FRAME, 64, tag).unwrap();
        assert_eq!(st, 0);
        assert_ne!(digest, 0);
    }
    assert_eq!(ctrl.tx_packets(), 65);
    assert_eq!(ctrl.tx_bytes(), 42 + 64 * 64);
    assert_eq!(ctrl.read_csr_u32(REG_TPT), Ok(65));
    assert_eq!(ctrl.read_csr_u32(REG_TDH), Ok((65 % EM82545_RING_SLOTS) as u32));
}

#[test]
fn test_m199_08_rx_ring_16_slot_frame_injection_poll_receive_and_rdt_rearm() {
    let ctrl = PciE100082545emController::from_simulated_for_test(7).unwrap();
    assert_eq!(ctrl.poll_receive_frame(), None);

    let mut frame_buf = [0u8; EM82545_ETH_MAX_FRAME_BYTES];
    for seq in 0..18u64 {
        let tag = 0xBEEF_8254_0000_0000 | seq;
        let flen = build_em82545_probe_frame(EM82545_DEFAULT_MAC, 96, tag, &mut frame_buf).unwrap();
        ctrl.inject_simulated_rx_frame(&frame_buf[..flen]).unwrap();
        let rx_pkt = ctrl.poll_receive_frame().expect("expected injected Rx frame");
        assert_eq!(rx_pkt.len(), 96);
        assert_eq!(extract_em82545_probe_tag(&rx_pkt), Some(tag));
    }
    assert_eq!(ctrl.rx_packets(), 18);
    assert_eq!(ctrl.poll_receive_frame(), None);
}

#[test]
fn test_m199_09_ram_backed_4096b_iomem_window_full_op1_op2_and_rx_parity() {
    if let Ok(small_io) = IoMem::alloc_ram_backed_test_window(128) {
        assert_eq!(PciE100082545emController::from_mmio_for_test(small_io).err(), Some(KernReturn::NotSupported));
    }
    match IoMem::alloc_ram_backed_test_window(EM82545_MIN_MMIO_BYTES) {
        Ok(bar0) => {
            let ctrl = PciE100082545emController::from_mmio_for_test(bar0).unwrap();
            assert_eq!(ctrl.controller_info(), (7, EM82545_DEFAULT_MAC, 1000, 4096, 0x5100_0000));
            let expected_sig = pack_phy_mac_sig(MARVELL_88E1011_PHY_ID1, MARVELL_88E1011_PHY_ID2, EM82545_DEFAULT_MAC);
            assert_eq!(ctrl.submit_dma_probe(EM82545_PROBE_OP_IDENTIFY_PHY_EEPROM, 64, 0x11), Ok((0, 2, expected_sig)));

            let tag = 0xABCD_EF01_8086_100Fu64;
            let (st, ops, digest) = ctrl.submit_dma_probe(EM82545_PROBE_OP_TX_DMA_FRAME, 128, tag).unwrap();
            assert_eq!((st, ops), (0, 3));
            assert_ne!(digest, 0);
            assert_eq!(ctrl.read_tx_desc_dma(0).unwrap().status, TX_STA_DD);

            let arp = build_42b_arp_request(EM82545_DEFAULT_MAC);
            ctrl.inject_simulated_rx_frame(&arp).unwrap();
            assert_eq!(ctrl.poll_receive_frame().as_deref(), Some(&arp[..]));
        }
        Err(err) => assert_eq!(err, HalError::OutOfMemory),
    }
}

#[test]
fn test_m199_10_custom_mac_100m_10m_link_down_and_zero_ff_mac_sanitization() {
    let custom_mac = [0x02, 0x82, 0x54, 0x5E, 0x40, 0x07];
    let ctrl_100m = PciE100082545emController::from_simulated_with_config_for_test(7, custom_mac, 100, true).unwrap();
    assert_eq!((ctrl_100m.pci_bus(), ctrl_100m.mac_address(), ctrl_100m.link_speed_mbps()), (7, custom_mac, 100));
    assert!(ctrl_100m.is_link_up());

    let ctrl_10m_down = PciE100082545emController::from_simulated_with_config_for_test(0, [0u8; 6], 10, false).unwrap();
    assert_eq!((ctrl_10m_down.pci_bus(), ctrl_10m_down.mac_address(), ctrl_10m_down.link_speed_mbps()), (7, EM82545_DEFAULT_MAC, 10));
    assert!(!ctrl_10m_down.is_link_up());

    let ctrl_ff = PciE100082545emController::from_simulated_with_config_for_test(0, [0xFFu8; 6], 1000, true).unwrap();
    assert_eq!(ctrl_ff.mac_address(), EM82545_DEFAULT_MAC);
}

#[test]
fn test_m199_11_invalid_probe_ops_oob_frame_lengths_and_mdic_phy_error_guards() {
    let ctrl = PciE100082545emController::from_simulated_for_test(7).unwrap();
    assert_eq!(ctrl.submit_dma_probe(0, 64, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(3, 64, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(u32::MAX, 64, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(EM82545_PROBE_OP_IDENTIFY_PHY_EEPROM, 4097, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(EM82545_PROBE_OP_TX_DMA_FRAME, 1, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(EM82545_PROBE_OP_TX_DMA_FRAME, 63, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(EM82545_PROBE_OP_TX_DMA_FRAME, 1515, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.transmit_ethernet_frame(&[0u8; 13]), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.transmit_ethernet_frame(&[0u8; 1519]), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_tx_desc_dma(16), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_rx_desc_dma(16), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_csr_u32(3), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_csr_u32(EM82545_BAR0_MMIO_BYTES), Err(KernReturn::InvalidArgument));

    let mut sim = SimulatedEm82545Bar0::new(EM82545_DEFAULT_MAC, 1000, true);
    sim.write_u32(REG_MDIC, MDIC_OP_READ | (2 << MDIC_PHY_SHIFT) | ((MII_REG_PHYID1 as u32) << MDIC_REG_SHIFT)).unwrap();
    let mdic_err = sim.read_u32(REG_MDIC).unwrap();
    assert_eq!(mdic_err & (MDIC_READY | MDIC_ERROR), MDIC_READY | MDIC_ERROR);
}

#[test]
fn test_m199_12_seqlock_even_sequence_driver_trait_and_apple_intel_8254x_ioregistry() {
    let sl = SeqLock::new(Em82545Telemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    let mut t0 = sl.read();
    t0.online = true;
    sl.write(t0);
    assert_eq!(sl.sequence(), 2);

    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = PciE100082545emDriver::new(std::sync::Arc::new(vtd));
        assert_eq!(drv.driver_name(), "drv-pci-e1000-82545em");
        assert_eq!(drv.bundle_id(), "com.rxnu.driver.AppleIntel8254XEthernet");
        assert_eq!(drv.match_rules().len(), 1);
        assert!(drv.controller().is_none());
    }

    let ctrl = PciE100082545emController::from_simulated_for_test(7).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    let _ = ctrl.submit_dma_probe(EM82545_PROBE_OP_IDENTIFY_PHY_EEPROM, 0, 0x77).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 2);
    let _ = ctrl.submit_dma_probe(EM82545_PROBE_OP_TX_DMA_FRAME, 64, 0x88).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 4);

    let summary = ctrl.format_summary();
    for needle in [
        "online=1", "ifname=en6", "vtd_domain=40", "sid=0x0700", "pci_bus=7",
        "iova_base=0x51000000", "bar0_bytes=131072", "speed_mbps=1000",
        "mac=52:54:00:80:86:0f", "phy=0x0141:0x0c20", "dma_ops=3", "seqlock_seq=4",
    ] {
        assert!(summary.contains(needle), "missing {needle} in {summary}");
    }

    assert_eq!(ctrl.class_name(), "AppleIntel8254XEthernet");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(props.get("IOClass"), Some(&OsValue::string("AppleIntel8254XEthernet")));
    assert_eq!(props.get("BSD Name"), Some(&OsValue::string("en6")));
    assert_eq!(props.get("IONetworkBSDName"), Some(&OsValue::string("en6")));
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(40)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x5100_0000)));
    assert_eq!(props.get("PciSecondaryBus"), Some(&OsValue::u64(7)));
    assert_eq!(props.get("PciSourceId"), Some(&OsValue::u64(0x0700)));
    assert_eq!(props.get("Bar0LenBytes"), Some(&OsValue::u64(131_072)));
    assert_eq!(props.get("LinkSpeedMbps"), Some(&OsValue::u64(1000)));
    assert_eq!(props.get("IOMACAddress"), Some(&OsValue::Data(EM82545_DEFAULT_MAC.to_vec())));
    assert_eq!(props.get("PhyId1"), Some(&OsValue::u64(0x0141)));
    assert_eq!(props.get("PhyId2"), Some(&OsValue::u64(0x0C20)));
    assert_eq!(props.get("DmaOpsCompleted"), Some(&OsValue::u64(3)));
}
