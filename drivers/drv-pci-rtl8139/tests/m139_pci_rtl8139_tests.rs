//! Stage M139 (`v26.4.0`) — `drv-pci-rtl8139` Realtek `RTL8139C+` (`rtl8139`) PCIe Fast Ethernet
//! Controller (`10ec:8139`, Class `0x0200`, Intel VT-d Domain `28`, `IOVA = 0x4500_0000`, BAR1
//! `256B` 32-bit MMIO + `C+` 64-bit / Classic 4-Slot Bus-Master DMA Rings),
//! `Rtl8139CpTxDescWire` (`16B`) Wire Codec, Bounded Software Reset + MAC Read + 4-Slot Rotating
//! TX DMA Doorbell Wraparound, and `SeqLock<Rtl8139Telemetry>` Even-Sequence Parity Suite.

#![forbid(unsafe_code)]

use drv_pci_rtl8139::{
    PciRtl8139Controller, Rtl8139CpTxDescWire, Rtl8139Telemetry, IOREG_RTL8139_BUNDLE_ID,
    IOREG_RTL8139_CLASS, IOREG_RTL8139_DRIVER_NAME, IOREG_RTL8139_TRANSPORT,
    RTL8139_BAR0_FALLBACK_INDEX, RTL8139_BAR1_MMIO_BYTES, RTL8139_BAR1_MMIO_INDEX,
    RTL8139_DEFAULT_MAC, RTL8139_DMA_IOVA_BASE, RTL8139_DMA_NUM_PAGES, RTL8139_DMA_PAGE_BYTES,
    RTL8139_DMA_REGION_BYTES, RTL8139_DMA_RX_BUF_PAGE0_IDX, RTL8139_DMA_RX_BUF_PAGE1_IDX,
    RTL8139_DMA_TX_BUF_PAGE0_IDX, RTL8139_DMA_TX_BUF_PAGE1_IDX, RTL8139_ETH_MAX_FRAME_BYTES,
    RTL8139_ETH_MIN_FRAME_BYTES, RTL8139_ETH_MIN_WIRE_BYTES, RTL8139_PCI_CLASS,
    RTL8139_PCI_DEVICE_ID, RTL8139_PCI_MATCH_RULES, RTL8139_PCI_PROG_IF, RTL8139_PCI_SUBCLASS,
    RTL8139_PCI_VENDOR_ID, RTL8139_QEMU_CPLUS_HW_REV, RTL8139_RST_POLL_LIMIT,
    RTL8139_SPEED_100M_MBPS, RTL8139_TX_DMA_IOVA_BASE, RTL8139_TX_DMA_OFFSET,
    RTL8139_TX_SLOT_COUNT, RTL8139_TX_SLOT_STRIDE_BYTES, RTL_BMSR_LINK_STATUS, RTL_CMD_RE,
    RTL_CMD_RST, RTL_CMD_TE, RTL_CPCR_RX_CSUM, RTL_CPCR_RX_VLAN, RTL_CP_TX_EOR, RTL_CP_TX_FS,
    RTL_CP_TX_LEN_MASK, RTL_CP_TX_LS, RTL_CP_TX_OWN, RTL_RCR_AB_AM_APM_WRAP, RTL_REG_BMCR,
    RTL_REG_BMSR, RTL_REG_CMD, RTL_REG_CONFIG1, RTL_REG_CPCR, RTL_REG_IDR0, RTL_REG_IDR4,
    RTL_REG_IMR, RTL_REG_ISR, RTL_REG_RBSTART, RTL_REG_RCR, RTL_REG_TCR, RTL_REG_TSAD0,
    RTL_REG_TSD0, RTL_TSD_OWN, RTL_TSD_SIZE_MASK, RTL_TSD_TOK, VTD_RTL8139_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

fn build_42b_arp_request(src_mac: [u8; 6]) -> [u8; 42] {
    let mut frame = [0u8; 42];
    // Ethernet II broadcast destination (`ff:ff:ff:ff:ff:ff`), `src_mac`, EtherType `0x0806` (ARP)
    frame[0..6].copy_from_slice(&[0xFF; 6]);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    // ARP over IPv4/Ethernet (`10.0.6.15` -> `10.0.6.2`)
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame[22..28].copy_from_slice(&src_mac);
    frame[28..32].copy_from_slice(&[10, 0, 6, 15]);
    frame[38..42].copy_from_slice(&[10, 0, 6, 2]);
    frame
}

fn build_64b_arp_probe_frame(src_mac: [u8; 6]) -> [u8; 64] {
    let mut frame = [0u8; 64];
    let arp42 = build_42b_arp_request(src_mac);
    frame[..42].copy_from_slice(&arp42);
    frame
}

#[test]
fn test_m139_rtl8139_pci_match_rule_and_vtd_domain28_constants() {
    assert_eq!(RTL8139_PCI_VENDOR_ID, 0x10EC);
    assert_eq!(RTL8139_PCI_DEVICE_ID, 0x8139);
    assert_eq!(RTL8139_PCI_CLASS, 0x02);
    assert_eq!(RTL8139_PCI_SUBCLASS, 0x00);
    assert_eq!(RTL8139_PCI_PROG_IF, 0x00);

    assert_eq!(RTL8139_PCI_MATCH_RULES.len(), 1);
    assert_eq!(RTL8139_PCI_MATCH_RULES[0].vendor_id, Some(0x10EC));
    assert_eq!(RTL8139_PCI_MATCH_RULES[0].device_id, Some(0x8139));
    assert_eq!(RTL8139_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(RTL8139_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(RTL8139_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_RTL8139_DOMAIN_ID, 28);
    assert_eq!(RTL8139_DMA_IOVA_BASE, 0x0000_0000_4500_0000);
    assert!(RTL8139_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(RTL8139_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(RTL8139_DMA_PAGE_BYTES, 4096);
    assert_eq!(RTL8139_DMA_NUM_PAGES, 4);
    assert_eq!(RTL8139_DMA_REGION_BYTES, 16_384);
    assert_eq!(RTL8139_DMA_RX_BUF_PAGE0_IDX, 0);
    assert_eq!(RTL8139_DMA_RX_BUF_PAGE1_IDX, 1);
    assert_eq!(RTL8139_DMA_TX_BUF_PAGE0_IDX, 2);
    assert_eq!(RTL8139_DMA_TX_BUF_PAGE1_IDX, 3);
    assert_eq!(RTL8139_TX_DMA_OFFSET, 0x2000);
    assert_eq!(RTL8139_TX_DMA_IOVA_BASE, 0x0000_0000_4500_2000);
    assert_eq!(RTL8139_TX_SLOT_COUNT, 4);
    assert_eq!(RTL8139_TX_SLOT_STRIDE_BYTES, 0x800);
    assert_eq!(RTL8139_RST_POLL_LIMIT, 64);

    assert_eq!(RTL8139_DEFAULT_MAC, [0x52, 0x54, 0x00, 0x10, 0xEC, 0x39]);
    assert_eq!(RTL8139_SPEED_100M_MBPS, 100);
    assert_eq!(IOREG_RTL8139_CLASS, "AppleRTL8139Ethernet");
    assert_eq!(IOREG_RTL8139_DRIVER_NAME, "drv-pci-rtl8139");
    assert_eq!(IOREG_RTL8139_BUNDLE_ID, "com.rxnu.driver.AppleRTL8139Ethernet");
    assert_eq!(IOREG_RTL8139_TRANSPORT, "PCIe-MMIO-DMA-RTL8139C+");
}

#[test]
fn test_m139_rtl8139_bar1_mmio_register_layout_and_bitmasks() {
    assert_eq!(RTL8139_BAR1_MMIO_INDEX, 1);
    assert_eq!(RTL8139_BAR0_FALLBACK_INDEX, 0);
    assert_eq!(RTL8139_BAR1_MMIO_BYTES, 0x100);

    assert_eq!(RTL_REG_IDR0, 0x00);
    assert_eq!(RTL_REG_IDR4, 0x04);
    assert_eq!(RTL_REG_TSD0, 0x10);
    assert_eq!(RTL_REG_TSAD0, 0x20);
    assert_eq!(RTL_REG_RBSTART, 0x30);
    assert_eq!(RTL_REG_CMD, 0x37);
    assert_eq!(RTL_REG_IMR, 0x3C);
    assert_eq!(RTL_REG_ISR, 0x3E);
    assert_eq!(RTL_REG_TCR, 0x40);
    assert_eq!(RTL_REG_RCR, 0x44);
    assert_eq!(RTL_REG_CONFIG1, 0x52);
    assert_eq!(RTL_REG_BMCR, 0x62);
    assert_eq!(RTL_REG_BMSR, 0x64);
    assert_eq!(RTL_REG_CPCR, 0xE0);

    assert_eq!(RTL_CMD_RST, 0x10);
    assert_eq!(RTL_CMD_RE, 0x08);
    assert_eq!(RTL_CMD_TE, 0x04);
    assert_eq!(RTL_CMD_RE | RTL_CMD_TE, 0x0C);
    assert_eq!(RTL_RCR_AB_AM_APM_WRAP, 0x0000_008E);
    assert_eq!(RTL_BMSR_LINK_STATUS, 0x0004);
    assert_eq!(RTL_CPCR_RX_VLAN, 0x0040);
    assert_eq!(RTL_CPCR_RX_CSUM, 0x0020);
    assert_eq!(RTL_TSD_SIZE_MASK, 0x1FFF);
    assert_eq!(RTL_TSD_OWN, 1 << 13);
    assert_eq!(RTL_TSD_TOK, 1 << 15);
    assert_eq!(RTL8139_QEMU_CPLUS_HW_REV, 0x74);
    assert_eq!(RTL8139_ETH_MIN_FRAME_BYTES, 14);
    assert_eq!(RTL8139_ETH_MIN_WIRE_BYTES, 60);
    assert_eq!(RTL8139_ETH_MAX_FRAME_BYTES, 1518);
}

#[test]
fn test_m139_rtl8139_cp_tx_desc_16b_wire_codec_roundtrip() {
    assert_eq!(Rtl8139CpTxDescWire::SIZE, 16);
    assert_eq!(RTL_CP_TX_OWN, 1 << 31);
    assert_eq!(RTL_CP_TX_EOR, 1 << 30);
    assert_eq!(RTL_CP_TX_FS, 1 << 29);
    assert_eq!(RTL_CP_TX_LS, 1 << 28);
    assert_eq!(RTL_CP_TX_LEN_MASK, 0xFFFF);
    assert_eq!(Rtl8139CpTxDescWire::OWN, RTL_CP_TX_OWN);
    assert_eq!(Rtl8139CpTxDescWire::EOR, RTL_CP_TX_EOR);
    assert_eq!(Rtl8139CpTxDescWire::FS, RTL_CP_TX_FS);
    assert_eq!(Rtl8139CpTxDescWire::LS, RTL_CP_TX_LS);

    let desc = Rtl8139CpTxDescWire::new_frame(0x0000_0001_4500_2000, 64, true, true, true, true);
    assert_eq!(desc.addr_lo, 0x4500_2000);
    assert_eq!(desc.addr_hi, 0x0000_0001);
    assert_eq!(desc.addr(), 0x0000_0001_4500_2000);
    assert_eq!(desc.len(), 64);
    assert!(!desc.is_empty());
    assert!(desc.own());
    assert!(desc.eor());
    assert!(desc.fs());
    assert!(desc.ls());
    assert_eq!(desc.opts2, 0);

    let raw = desc.encode();
    assert_eq!(raw.len(), 16);
    assert_eq!(Rtl8139CpTxDescWire::decode(&raw), Some(desc));
    assert_eq!(Rtl8139CpTxDescWire::decode(&raw[..15]), None);

    let zero_desc = Rtl8139CpTxDescWire::default();
    assert!(zero_desc.is_empty());
    assert_eq!(zero_desc.addr(), 0);
    assert!(!zero_desc.own());
    assert!(!zero_desc.eor());
    assert!(!zero_desc.fs());
    assert!(!zero_desc.ls());
}

#[test]
fn test_m139_rtl8139_bounded_reset_mac_read_and_60b_padding() {
    let mac = RTL8139_DEFAULT_MAC;
    let ctrl = PciRtl8139Controller::from_simulated_for_test(mac, 100).unwrap();
    assert_eq!(ctrl.mac_address(), mac);
    assert_eq!(ctrl.link_speed_mbps(), 100);
    assert!(ctrl.is_link_up());
    assert_eq!(ctrl.hw_revision(), RTL8139_QEMU_CPLUS_HW_REV);
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert!(ctrl.reset_poll_iterations() >= 1 && ctrl.reset_poll_iterations() <= 64);
    assert_eq!(ctrl.read_bar1_reg_u8(RTL_REG_CONFIG1), Ok(0x00));
    assert_eq!(ctrl.read_bar1_reg_u8(RTL_REG_CMD), Ok(RTL_CMD_RE | RTL_CMD_TE));
    assert_eq!(ctrl.read_bar1_reg_u32(RTL_REG_RBSTART), Ok(0x4500_0000));
    assert_eq!(ctrl.read_bar1_reg_u32(RTL_REG_RCR), Ok(RTL_RCR_AB_AM_APM_WRAP));
    assert_eq!(ctrl.active_tx_slot(), 0);

    // Reject undersized (< 14B) and oversized (> 1518B) Ethernet frames.
    assert_eq!(
        ctrl.transmit_probe_frame(&[0u8; 13]),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.transmit_probe_frame(&[0u8; 1519]),
        Err(KernReturn::InvalidArgument)
    );

    // Transmit a 42-byte untagged ARP Request: must zero-pad to 60 bytes in DMA slot 0
    // (`0x4500_2000`) while reporting `Ok(42)` and `tx_bytes == 42`.
    let arp_42 = build_42b_arp_request(mac);
    assert_eq!(ctrl.transmit_probe_frame(&arp_42), Ok(42));
    assert_eq!(ctrl.active_tx_slot(), 1);
    assert_eq!(ctrl.read_tsad_slot(0), Ok(0x4500_2000));
    let tsd0 = ctrl.read_tsd_slot(0).unwrap();
    assert_eq!(tsd0 & RTL_TSD_SIZE_MASK, 60);
    assert_ne!(tsd0 & RTL_TSD_OWN, 0);
    assert_ne!(tsd0 & RTL_TSD_TOK, 0);

    let mut staged = [0xEEu8; 60];
    ctrl.read_tx_slot_bytes(0, &mut staged).unwrap();
    assert_eq!(&staged[..42], &arp_42[..]);
    assert_eq!(&staged[42..60], &[0u8; 18]);

    let snap = ctrl.telemetry_snapshot();
    assert_eq!(snap.tx_packets, 1);
    assert_eq!(snap.tx_bytes, 42);
}

#[test]
fn test_m139_rtl8139_4slot_rotating_tx_dma_doorbell_wraparound() {
    let mac = RTL8139_DEFAULT_MAC;
    let ctrl = PciRtl8139Controller::from_simulated_for_test(mac, 100).unwrap();

    let expected_slot_iovas: [u32; 4] = [
        0x4500_2000,
        0x4500_2800,
        0x4500_3000,
        0x4500_3800,
    ];

    // Transmit 6 frames across all 4 classic TX slots (0 -> 1 -> 2 -> 3 -> 0 -> 1).
    let lengths: [usize; 6] = [64, 78, 98, 128, 60, 110];
    let mut total_bytes = 0u64;
    for (pkt_idx, &plen) in lengths.iter().enumerate() {
        let slot = pkt_idx % RTL8139_TX_SLOT_COUNT;
        assert_eq!(ctrl.active_tx_slot(), slot);

        let mut frame = [0u8; 128];
        frame[0..6].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x06, 0x02]);
        frame[6..12].copy_from_slice(&mac);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = pkt_idx as u8;

        assert_eq!(ctrl.transmit_probe_frame(&frame[..plen]), Ok(plen));
        total_bytes += plen as u64;

        assert_eq!(ctrl.read_tsad_slot(slot), Ok(expected_slot_iovas[slot]));
        assert_eq!(
            ctrl.read_tsd_slot(slot).unwrap() & RTL_TSD_SIZE_MASK,
            plen as u32
        );

        let cp_desc = ctrl.read_cp_tx_desc(slot).unwrap();
        assert_eq!(cp_desc.addr(), expected_slot_iovas[slot] as u64);
        assert_eq!(cp_desc.len(), plen as u16);
        assert!(cp_desc.own());
        assert!(cp_desc.fs());
        assert!(cp_desc.ls());
        assert_eq!(cp_desc.eor(), slot == 3);
    }

    assert_eq!(ctrl.active_tx_slot(), 2);
    assert_eq!(
        ctrl.read_tsad_slot(RTL8139_TX_SLOT_COUNT),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_tsd_slot(RTL8139_TX_SLOT_COUNT),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_cp_tx_desc(RTL8139_TX_SLOT_COUNT),
        Err(KernReturn::InvalidArgument)
    );

    let snap = ctrl.telemetry_snapshot();
    assert_eq!(snap.tx_packets, 6);
    assert_eq!(snap.tx_bytes, total_bytes);
}

#[test]
fn test_m139_rtl8139_from_mmio_for_test_and_zero_mac_fallback() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(0).err(),
        Some(HalError::InvalidArgument)
    );

    match IoMem::alloc_ram_backed_test_window(RTL8139_BAR1_MMIO_BYTES) {
        Ok(bar1) => {
            bar1.write_u32(RTL_REG_TCR, 0x7480_0000).unwrap();
            let ctrl = PciRtl8139Controller::from_mmio_for_test(bar1).unwrap();
            assert_eq!(ctrl.hw_revision(), RTL8139_QEMU_CPLUS_HW_REV);
            assert_eq!(ctrl.mac_address(), RTL8139_DEFAULT_MAC);
            assert_eq!(ctrl.link_speed_mbps(), RTL8139_SPEED_100M_MBPS);
            assert!(ctrl.is_link_up());
            assert_eq!(ctrl.reset_poll_iterations(), RTL8139_RST_POLL_LIMIT as u32);

            let arp_64 = build_64b_arp_probe_frame(RTL8139_DEFAULT_MAC);
            assert_eq!(ctrl.transmit_probe_frame(&arp_64), Ok(64));
            assert_eq!(ctrl.read_tsad_slot(0), Ok(0x4500_2000));
            assert_eq!(ctrl.read_tsd_slot(0), Ok(64));
        }
        Err(err) => {
            // Host test binary executes without bare-metal `init_mm` physical direct-map frames.
            assert_eq!(err, HalError::OutOfMemory);
        }
    }

    // All-zero MAC & zero speed on simulated BAR1 must deterministically fall back to
    // `52:54:00:10:ec:39` and `100` Mbps (`100BASE-TX`) without hanging.
    let fallback_ctrl = PciRtl8139Controller::from_simulated_for_test([0u8; 6], 0).unwrap();
    assert_eq!(fallback_ctrl.mac_address(), RTL8139_DEFAULT_MAC);
    assert_eq!(fallback_ctrl.link_speed_mbps(), RTL8139_SPEED_100M_MBPS);
    assert!(fallback_ctrl.is_link_up());
}

#[test]
fn test_m139_rtl8139_seqlock_telemetry_even_sequence_parity_and_ioreg_props() {
    let mut def = Rtl8139Telemetry::default();
    assert!(!def.online);
    assert_eq!(def.tx_packets, 0);
    def.vtd_domain_id = VTD_RTL8139_DOMAIN_ID;
    def.iova_base = RTL8139_DMA_IOVA_BASE;
    assert_eq!(def, Rtl8139Telemetry::zeroed());

    let sl = SeqLock::new(Rtl8139Telemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    assert!(!raw.online);
    assert_eq!(raw.vtd_domain_id, 28);
    assert_eq!(raw.iova_base, 0x4500_0000);

    raw.online = true;
    raw.hw_rev = RTL8139_QEMU_CPLUS_HW_REV;
    raw.link_up = true;
    raw.speed_mbps = 100;
    raw.mac_addr = RTL8139_DEFAULT_MAC;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl =
        PciRtl8139Controller::from_simulated_for_test(RTL8139_DEFAULT_MAC, 100).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let arp_64 = build_64b_arp_probe_frame(RTL8139_DEFAULT_MAC);
    assert_eq!(ctrl.transmit_probe_frame(&arp_64), Ok(64));
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(ctrl.transmit_probe_frame(&arp_64), Ok(64));
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 28);
    assert_eq!(snap.iova_base, 0x4500_0000);
    assert_eq!(snap.hw_rev, 0x74);
    assert!(snap.link_up);
    assert_eq!(snap.speed_mbps, 100);
    assert_eq!(snap.mac_addr, RTL8139_DEFAULT_MAC);
    assert_eq!(snap.tx_packets, 2);
    assert_eq!(snap.tx_bytes, 128);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=28"));
    assert!(summary.contains("iova_base=0x45000000"));
    assert!(summary.contains("hw_rev=0x74"));
    assert!(summary.contains("link_up=1"));
    assert!(summary.contains("speed_mbps=100"));
    assert!(summary.contains("mac=52:54:00:10:ec:39"));
    assert!(summary.contains("tx_packets=2"));
    assert!(summary.contains("tx_bytes=128"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleRTL8139Ethernet");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_RTL8139_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleRTL8139Ethernet"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_RTL8139_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(28)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4500_0000)));
    assert_eq!(props.get("Rtl8139HwRevision"), Some(&OsValue::u64(0x74)));
    assert_eq!(props.get("LinkUp"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("LinkSpeedMbps"), Some(&OsValue::u64(100)));
    assert_eq!(
        props.get("IOMACAddress"),
        Some(&OsValue::Data(RTL8139_DEFAULT_MAC.to_vec()))
    );
    assert_eq!(props.get("TxPackets"), Some(&OsValue::u64(2)));
    assert_eq!(props.get("TxBytes"), Some(&OsValue::u64(128)));
}
