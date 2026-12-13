//! Stage M134 (`v25.4.0`) — `drv-pci-vmxnet3` VMware `vmxnet3` `10GbE` Paravirtual PCIe Ethernet
//! Controller (`15ad:07b0`, Class `0x0200`, Intel VT-d Domain `27`, `IOVA = 0x4400_0000`, BAR0
//! `4 KiB` PT Passthrough Doorbell MMIO + BAR1 `4 KiB` VD Virtual Driver Command MMIO),
//! `Vmxnet3TxDescWire` (`16B`) & `Vmxnet3RxDescWire` (`16B`) Bus-Master DMA Ring Wire Codecs,
//! `from_mmio_for_test` & `from_simulated_for_test` MAC / `10GbE` Handshake + 64B ARP/ICMP TX
//! Doorbell Probe, and `SeqLock<Vmxnet3Telemetry>` Even-Sequence Parity Suite.

#![forbid(unsafe_code)]

use drv_pci_vmxnet3::{
    PciVmxnet3Controller, Vmxnet3RxDescWire, Vmxnet3Telemetry, Vmxnet3TxDescWire,
    IOREG_VMXNET3_BUNDLE_ID, IOREG_VMXNET3_CLASS, IOREG_VMXNET3_DRIVER_NAME,
    IOREG_VMXNET3_TRANSPORT, VMXNET3_BAR0_MIN_BYTES, VMXNET3_BAR0_PT_INDEX,
    VMXNET3_BAR0_QEMU_BYTES, VMXNET3_BAR1_MIN_BYTES, VMXNET3_BAR1_QEMU_BYTES,
    VMXNET3_BAR1_VD_INDEX, VMXNET3_CMD_ACTIVATE_DEV, VMXNET3_CMD_GET_LINK,
    VMXNET3_CMD_GET_PERM_MAC_HI, VMXNET3_CMD_GET_PERM_MAC_LO, VMXNET3_CMD_GET_STATS,
    VMXNET3_CMD_GET_STATUS, VMXNET3_CMD_QUIESCE_DEV, VMXNET3_CMD_RESET_DEV,
    VMXNET3_CMD_UPDATE_MAC_FILTERS, VMXNET3_CMD_UPDATE_RX_MODE, VMXNET3_DEFAULT_MAC,
    VMXNET3_DEFAULT_SPEED_MBPS, VMXNET3_DMA_COMP_SUBRING_OFFSET, VMXNET3_DMA_IOVA_BASE,
    VMXNET3_DMA_NUM_PAGES, VMXNET3_DMA_PAGE_BYTES, VMXNET3_DMA_PKT_BUF_PAGE_IDX,
    VMXNET3_DMA_REGION_BYTES, VMXNET3_DMA_RX_RING_PAGE_IDX, VMXNET3_DMA_SHARED_PAGE_IDX,
    VMXNET3_DMA_TX_RING_PAGE_IDX, VMXNET3_DRIVER_SHARED_MAGIC, VMXNET3_ETH_MAX_FRAME_BYTES,
    VMXNET3_ETH_MIN_FRAME_BYTES, VMXNET3_PCI_CLASS, VMXNET3_PCI_DEVICE_ID,
    VMXNET3_PCI_MATCH_RULES, VMXNET3_PCI_PROG_IF, VMXNET3_PCI_SUBCLASS, VMXNET3_PCI_VENDOR_ID,
    VMXNET3_REG_CMD, VMXNET3_REG_DSH, VMXNET3_REG_DSL, VMXNET3_REG_ECR, VMXNET3_REG_ICR,
    VMXNET3_REG_IMR, VMXNET3_REG_MACH, VMXNET3_REG_MACL, VMXNET3_REG_RXPROD,
    VMXNET3_REG_RXPROD2, VMXNET3_REG_TXPROD, VMXNET3_REG_UVRS, VMXNET3_REG_VRRS,
    VMXNET3_RXD_BTYPE_BODY, VMXNET3_RXD_GEN, VMXNET3_RXD_LEN_MASK, VMXNET3_RX_RING_LEN,
    VMXNET3_TXD_CQ, VMXNET3_TXD_EOP, VMXNET3_TXD_GEN, VMXNET3_TXD_LEN_MASK, VMXNET3_TX_RING_LEN,
    VTD_VMXNET3_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

fn build_64b_arp_probe_frame(src_mac: [u8; 6]) -> [u8; 64] {
    let mut frame = [0u8; 64];
    // Ethernet II broadcast destination (`ff:ff:ff:ff:ff:ff`), `src_mac`, EtherType `0x0806` (ARP)
    frame[0..6].copy_from_slice(&[0xFF; 6]);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    // ARP over IPv4/Ethernet: HTYPE=1, PTYPE=0x0800, HLEN=6, PLEN=4, OPER=1 (Request)
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame[22..28].copy_from_slice(&src_mac);
    frame[28..32].copy_from_slice(&[10, 0, 5, 15]);
    frame[38..42].copy_from_slice(&[10, 0, 5, 2]);
    frame
}

#[test]
fn test_m134_vmxnet3_pci_match_rule_and_vtd_domain27_constants() {
    assert_eq!(VMXNET3_PCI_VENDOR_ID, 0x15AD);
    assert_eq!(VMXNET3_PCI_DEVICE_ID, 0x07B0);
    assert_eq!(VMXNET3_PCI_CLASS, 0x02);
    assert_eq!(VMXNET3_PCI_SUBCLASS, 0x00);
    assert_eq!(VMXNET3_PCI_PROG_IF, 0x00);

    assert_eq!(VMXNET3_PCI_MATCH_RULES.len(), 1);
    assert_eq!(VMXNET3_PCI_MATCH_RULES[0].vendor_id, Some(0x15AD));
    assert_eq!(VMXNET3_PCI_MATCH_RULES[0].device_id, Some(0x07B0));
    assert_eq!(VMXNET3_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(VMXNET3_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(VMXNET3_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_VMXNET3_DOMAIN_ID, 27);
    assert_eq!(VMXNET3_DMA_IOVA_BASE, 0x0000_0000_4400_0000);
    assert!(VMXNET3_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(VMXNET3_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(VMXNET3_DMA_PAGE_BYTES, 4096);
    assert_eq!(VMXNET3_DMA_NUM_PAGES, 4);
    assert_eq!(VMXNET3_DMA_REGION_BYTES, 16_384);
    assert_eq!(VMXNET3_DMA_SHARED_PAGE_IDX, 0);
    assert_eq!(VMXNET3_DMA_TX_RING_PAGE_IDX, 1);
    assert_eq!(VMXNET3_DMA_RX_RING_PAGE_IDX, 2);
    assert_eq!(VMXNET3_DMA_PKT_BUF_PAGE_IDX, 3);
    assert_eq!(VMXNET3_DMA_COMP_SUBRING_OFFSET, 0x800);
    assert_eq!(VMXNET3_TX_RING_LEN, 32);
    assert_eq!(VMXNET3_RX_RING_LEN, 32);

    assert_eq!(VMXNET3_DEFAULT_MAC, [0x52, 0x54, 0x00, 0x15, 0xAD, 0x07]);
    assert_eq!(VMXNET3_DEFAULT_SPEED_MBPS, 10_000);
    assert_eq!(IOREG_VMXNET3_CLASS, "AppleVMXNET3Ethernet");
    assert_eq!(IOREG_VMXNET3_DRIVER_NAME, "drv-pci-vmxnet3");
    assert_eq!(IOREG_VMXNET3_BUNDLE_ID, "com.rxnu.driver.AppleVMXNET3Ethernet");
    assert_eq!(IOREG_VMXNET3_TRANSPORT, "PCIe-MMIO-DMA-VMXNET3");
}

#[test]
fn test_m134_vmxnet3_bar0_pt_bar1_vd_registers_and_cmd_opcodes() {
    assert_eq!(VMXNET3_BAR0_PT_INDEX, 0);
    assert_eq!(VMXNET3_BAR0_MIN_BYTES, 0x40);
    assert_eq!(VMXNET3_BAR0_QEMU_BYTES, 0x1000);
    assert_eq!(VMXNET3_REG_IMR, 0x000);
    assert_eq!(VMXNET3_REG_TXPROD, 0x600);
    assert_eq!(VMXNET3_REG_RXPROD, 0x800);
    assert_eq!(VMXNET3_REG_RXPROD2, 0xA00);

    assert_eq!(VMXNET3_BAR1_VD_INDEX, 1);
    assert_eq!(VMXNET3_BAR1_MIN_BYTES, 0x40);
    assert_eq!(VMXNET3_BAR1_QEMU_BYTES, 0x1000);
    assert_eq!(VMXNET3_REG_VRRS, 0x000);
    assert_eq!(VMXNET3_REG_UVRS, 0x008);
    assert_eq!(VMXNET3_REG_DSL, 0x010);
    assert_eq!(VMXNET3_REG_DSH, 0x018);
    assert_eq!(VMXNET3_REG_CMD, 0x020);
    assert_eq!(VMXNET3_REG_MACL, 0x028);
    assert_eq!(VMXNET3_REG_MACH, 0x030);
    assert_eq!(VMXNET3_REG_ICR, 0x038);
    assert_eq!(VMXNET3_REG_ECR, 0x040);

    assert_eq!(VMXNET3_CMD_ACTIVATE_DEV, 0xCAFE_0000);
    assert_eq!(VMXNET3_CMD_QUIESCE_DEV, 0xCAFE_0001);
    assert_eq!(VMXNET3_CMD_RESET_DEV, 0xCAFE_0002);
    assert_eq!(VMXNET3_CMD_UPDATE_RX_MODE, 0xCAFE_0003);
    assert_eq!(VMXNET3_CMD_UPDATE_MAC_FILTERS, 0xCAFE_0004);
    assert_eq!(VMXNET3_CMD_GET_STATUS, 0xF00D_0000);
    assert_eq!(VMXNET3_CMD_GET_STATS, 0xF00D_0001);
    assert_eq!(VMXNET3_CMD_GET_LINK, 0xF00D_0002);
    assert_eq!(VMXNET3_CMD_GET_PERM_MAC_LO, 0xF00D_0003);
    assert_eq!(VMXNET3_CMD_GET_PERM_MAC_HI, 0xF00D_0004);
    assert_eq!(VMXNET3_DRIVER_SHARED_MAGIC, 0xBABE_EEEF);
    assert_eq!(VMXNET3_ETH_MIN_FRAME_BYTES, 14);
    assert_eq!(VMXNET3_ETH_MAX_FRAME_BYTES, 1518);
}

#[test]
fn test_m134_vmxnet3_tx_desc_16b_wire_codec_roundtrip() {
    assert_eq!(Vmxnet3TxDescWire::SIZE, 16);
    assert_eq!(VMXNET3_TXD_LEN_MASK, 0x3FFF);
    assert_eq!(VMXNET3_TXD_GEN, 1 << 14);
    assert_eq!(VMXNET3_TXD_EOP, 1 << 12);
    assert_eq!(VMXNET3_TXD_CQ, 1 << 13);

    let txd = Vmxnet3TxDescWire::new_frame(0x4400_3000, 64, true, true, true);
    assert_eq!(txd.addr, 0x4400_3000);
    assert_eq!(txd.len(), 64);
    assert!(!txd.is_empty());
    assert!(txd.gen());
    assert!(txd.eop());
    assert!(txd.cq());

    let raw = txd.encode();
    assert_eq!(raw.len(), 16);
    assert_eq!(Vmxnet3TxDescWire::decode(&raw), Some(txd));
    assert_eq!(Vmxnet3TxDescWire::decode(&raw[..15]), None);

    let zero_txd = Vmxnet3TxDescWire::default();
    assert!(zero_txd.is_empty());
    assert!(!zero_txd.gen());
    assert!(!zero_txd.eop());
    assert!(!zero_txd.cq());
}

#[test]
fn test_m134_vmxnet3_rx_desc_16b_wire_codec_roundtrip() {
    assert_eq!(Vmxnet3RxDescWire::SIZE, 16);
    assert_eq!(VMXNET3_RXD_LEN_MASK, 0x3FFF);
    assert_eq!(VMXNET3_RXD_BTYPE_BODY, 1 << 14);
    assert_eq!(VMXNET3_RXD_GEN, 1 << 31);

    let rxd_head = Vmxnet3RxDescWire::new_buffer(0x4400_3800, 2048, false, true);
    assert_eq!(rxd_head.addr, 0x4400_3800);
    assert_eq!(rxd_head.len(), 2048);
    assert!(!rxd_head.is_empty());
    assert!(!rxd_head.btype_body());
    assert!(rxd_head.gen());

    let raw = rxd_head.encode();
    assert_eq!(raw.len(), 16);
    assert_eq!(Vmxnet3RxDescWire::decode(&raw), Some(rxd_head));
    assert_eq!(Vmxnet3RxDescWire::decode(&raw[..15]), None);

    let rxd_body = Vmxnet3RxDescWire::new_buffer(0x4400_3C00, 1024, true, false);
    assert!(rxd_body.btype_body());
    assert!(!rxd_body.gen());
    assert_eq!(rxd_body.len(), 1024);
    assert_eq!(Vmxnet3RxDescWire::decode(&rxd_body.encode()), Some(rxd_body));
}

#[test]
fn test_m134_vmxnet3_simulated_10gbe_handshake_and_64b_arp_tx_doorbell() {
    let mac = [0x52, 0x54, 0x00, 0x15, 0xAD, 0x07];
    let ctrl = PciVmxnet3Controller::from_simulated_for_test(mac, 10_000).unwrap();
    assert_eq!(ctrl.mac_address(), mac);
    assert_eq!(ctrl.link_speed_mbps(), 10_000);
    assert!(ctrl.is_link_up());
    assert_eq!(ctrl.ver_mask(), 1);
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert_eq!(ctrl.read_txprod_doorbell(), Ok(0));

    // Bounds validation on Ethernet frame size (`14..=1518`).
    assert_eq!(
        ctrl.transmit_probe_frame(&[0u8; 13]),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.transmit_probe_frame(&[0u8; 1519]),
        Err(KernReturn::InvalidArgument)
    );

    // Transmit a 64-byte ARP Request probe frame over VT-d 0x4400_0000 DMA ring & BAR0 TXPROD.
    let arp_64 = build_64b_arp_probe_frame(mac);
    assert_eq!(ctrl.transmit_probe_frame(&arp_64), Ok(64));
    assert_eq!(ctrl.read_txprod_doorbell(), Ok(1));

    let desc0 = ctrl.read_tx_ring_desc(0).unwrap();
    assert_eq!(desc0.addr, 0x4400_3000);
    assert_eq!(desc0.len(), 64);
    assert!(desc0.gen());
    assert!(desc0.eop());
    assert!(desc0.cq());

    // Transmit a 98-byte ICMP Echo Request probe frame into slot 1.
    let mut icmp_98 = [0xAAu8; 98];
    icmp_98[0..6].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x05, 0x02]);
    icmp_98[6..12].copy_from_slice(&mac);
    icmp_98[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    assert_eq!(ctrl.transmit_probe_frame(&icmp_98), Ok(98));
    assert_eq!(ctrl.read_txprod_doorbell(), Ok(2));
    assert_eq!(
        ctrl.read_tx_ring_desc(VMXNET3_TX_RING_LEN),
        Err(KernReturn::InvalidArgument)
    );
}

#[test]
fn test_m134_vmxnet3_from_mmio_for_test_and_zero_mac_speed_fallback() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(0).err(),
        Some(HalError::InvalidArgument)
    );

    match (
        IoMem::alloc_ram_backed_test_window(VMXNET3_BAR0_QEMU_BYTES),
        IoMem::alloc_ram_backed_test_window(VMXNET3_BAR1_QEMU_BYTES),
    ) {
        (Ok(bar0), Ok(bar1)) => {
            bar1.write_u32(VMXNET3_REG_VRRS, 0x03).unwrap();
            let ctrl = PciVmxnet3Controller::from_mmio_for_test(bar0, bar1).unwrap();
            assert_eq!(ctrl.ver_mask(), 0x03);
            assert_eq!(ctrl.mac_address(), VMXNET3_DEFAULT_MAC);
            assert_eq!(ctrl.link_speed_mbps(), 10_000);
            assert!(ctrl.is_link_up());
            let arp_64 = build_64b_arp_probe_frame(VMXNET3_DEFAULT_MAC);
            assert_eq!(ctrl.transmit_probe_frame(&arp_64), Ok(64));
            assert_eq!(ctrl.read_txprod_doorbell(), Ok(1));
        }
        (Err(err), _) | (_, Err(err)) => {
            // Host test binary executes without bare-metal `init_mm` physical direct-map frames.
            assert_eq!(err, HalError::OutOfMemory);
        }
    }

    // Zeroed MAC & zeroed speed on simulated BARs must deterministically fall back to
    // `52:54:00:15:ad:07` and `10000` Mbps (`10GbE`) without hanging.
    let fallback_ctrl = PciVmxnet3Controller::from_simulated_for_test([0u8; 6], 0).unwrap();
    assert_eq!(fallback_ctrl.mac_address(), VMXNET3_DEFAULT_MAC);
    assert_eq!(fallback_ctrl.link_speed_mbps(), VMXNET3_DEFAULT_SPEED_MBPS);
    assert!(fallback_ctrl.is_link_up());
}

#[test]
fn test_m134_vmxnet3_seqlock_telemetry_even_sequence_parity_and_ioreg_props() {
    let sl = SeqLock::new(Vmxnet3Telemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    assert_eq!(raw, Vmxnet3Telemetry::default());
    assert!(!raw.online);
    assert_eq!(raw.vtd_domain_id, 27);
    assert_eq!(raw.iova_base, 0x4400_0000);

    raw.online = true;
    raw.ver_mask = 1;
    raw.link_up = true;
    raw.speed_mbps = 10_000;
    raw.mac_addr = VMXNET3_DEFAULT_MAC;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl =
        PciVmxnet3Controller::from_simulated_for_test(VMXNET3_DEFAULT_MAC, 10_000).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let arp_64 = build_64b_arp_probe_frame(VMXNET3_DEFAULT_MAC);
    assert_eq!(ctrl.transmit_probe_frame(&arp_64), Ok(64));
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(ctrl.transmit_probe_frame(&arp_64), Ok(64));
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 27);
    assert_eq!(snap.iova_base, 0x4400_0000);
    assert_eq!(snap.ver_mask, 1);
    assert!(snap.link_up);
    assert_eq!(snap.speed_mbps, 10_000);
    assert_eq!(snap.mac_addr, VMXNET3_DEFAULT_MAC);
    assert_eq!(snap.tx_packets, 2);
    assert_eq!(snap.tx_bytes, 128);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=27"));
    assert!(summary.contains("iova_base=0x44000000"));
    assert!(summary.contains("link_up=1"));
    assert!(summary.contains("speed_mbps=10000"));
    assert!(summary.contains("mac=52:54:00:15:ad:07"));
    assert!(summary.contains("tx_packets=2"));
    assert!(summary.contains("tx_bytes=128"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleVMXNET3Ethernet");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_VMXNET3_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleVMXNET3Ethernet"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_VMXNET3_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(27)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4400_0000)));
    assert_eq!(props.get("Vmxnet3VersionMask"), Some(&OsValue::u64(1)));
    assert_eq!(props.get("LinkUp"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("LinkSpeedMbps"), Some(&OsValue::u64(10_000)));
    assert_eq!(
        props.get("IOMACAddress"),
        Some(&OsValue::Data(VMXNET3_DEFAULT_MAC.to_vec()))
    );
    assert_eq!(props.get("TxPackets"), Some(&OsValue::u64(2)));
    assert_eq!(props.get("TxBytes"), Some(&OsValue::u64(128)));
}
