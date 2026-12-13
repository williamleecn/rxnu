//! Stage M144 (`v27.4.0`) — `drv-pci-tulip` DECchip `21143` (`tulip`) PCIe Fast Ethernet
//! Controller (`1011:0019`, Class `0x0200`, Intel VT-d Domain `29`, `IOVA = 0x4600_0000`, BAR1
//! `128B` `CSR0..CSR15` 32-bit MMIO + `192B` Perfect-Filter Setup Frame & 16-Byte Dual-Ring
//! Bus-Master DMA), `TulipTxDescWire` / `TulipRxDescWire` (`16B`) Wire Codecs, `CSR1` TX Poll
//! Demand Doorbell & 4-Slot Ring Wraparound, and `SeqLock<TulipTelemetry>` Even-Sequence Suite.

#![forbid(unsafe_code)]

use drv_pci_tulip::{
    build_tulip_perfect_setup_frame, decode_tulip_setup_frame_entry, PciTulipController,
    TulipRxDescWire, TulipTelemetry, TulipTxDescWire, CSR0_SWR, CSR12_LKF_100, CSR5_NIS,
    CSR5_RS_WAITING, CSR5_TI, CSR5_TS_SUSPENDED, CSR6_FD, CSR6_SR, CSR6_ST, IOREG_TULIP_BUNDLE_ID,
    IOREG_TULIP_CLASS, IOREG_TULIP_DRIVER_NAME, IOREG_TULIP_TRANSPORT, RDES0_ES, RDES0_FL_MASK,
    RDES0_FL_SHIFT, RDES0_FS, RDES0_LS, RDES0_OWN, RDES1_RBS1_MASK, RDES1_RCH, RDES1_RER,
    TDES0_ES, TDES0_OWN, TDES1_FS, TDES1_IC, TDES1_LS, TDES1_SET, TDES1_TBS1_MASK, TDES1_TCH,
    TDES1_TER, TULIP_BAR0_FALLBACK_INDEX, TULIP_BAR1_MMIO_BYTES, TULIP_BAR1_MMIO_INDEX,
    TULIP_CSR0_BUS_MODE, TULIP_CSR10_BOOT_ROM, TULIP_CSR11_GP_TIMER, TULIP_CSR12_SIA_STATUS,
    TULIP_CSR13_SIA_CONN, TULIP_CSR14_SIA_TX_RX, TULIP_CSR15_SIA_GEN, TULIP_CSR1_TX_POLL,
    TULIP_CSR2_RX_POLL, TULIP_CSR3_RX_LIST_BASE, TULIP_CSR4_TX_LIST_BASE, TULIP_CSR5_STATUS,
    TULIP_CSR6_OP_MODE, TULIP_CSR7_INT_ENABLE, TULIP_CSR8_MISSED_FRAMES, TULIP_CSR9_SROM_MII,
    TULIP_DEFAULT_MAC, TULIP_DMA_IOVA_BASE, TULIP_DMA_NUM_PAGES, TULIP_DMA_PAGE_BYTES,
    TULIP_DMA_REGION_BYTES, TULIP_DMA_RING_PAGE_IDX, TULIP_DMA_RX_BUF_PAGE_IDX,
    TULIP_DMA_TX_BUF_PAGE0_IDX, TULIP_DMA_TX_BUF_PAGE1_IDX, TULIP_ETH_MAX_FRAME_BYTES,
    TULIP_ETH_MIN_FRAME_BYTES, TULIP_ETH_MIN_WIRE_BYTES, TULIP_PCI_CLASS, TULIP_PCI_DEVICE_ID,
    TULIP_PCI_MATCH_RULES, TULIP_PCI_PROG_IF, TULIP_PCI_SUBCLASS, TULIP_PCI_VENDOR_ID,
    TULIP_RX_BUF_IOVA_BASE, TULIP_RX_RING_IOVA_BASE, TULIP_RX_SLOT_COUNT,
    TULIP_RX_SLOT_STRIDE_BYTES, TULIP_SETUP_FRAME_BYTES, TULIP_SETUP_FRAME_ENTRIES,
    TULIP_SETUP_FRAME_IOVA_BASE, TULIP_SPEED_100M_MBPS, TULIP_TX_DMA_IOVA_BASE,
    TULIP_TX_DMA_OFFSET, TULIP_TX_POLL_DEMAND, TULIP_TX_RING_IOVA_BASE, TULIP_TX_SLOT_COUNT,
    TULIP_TX_SLOT_STRIDE_BYTES, VTD_TULIP_DOMAIN_ID,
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
    // ARP over IPv4/Ethernet (`10.0.7.15` -> `10.0.7.2`)
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame[22..28].copy_from_slice(&src_mac);
    frame[28..32].copy_from_slice(&[10, 0, 7, 15]);
    frame[38..42].copy_from_slice(&[10, 0, 7, 2]);
    frame
}

fn build_64b_arp_probe_frame(src_mac: [u8; 6]) -> [u8; 64] {
    let mut frame = [0u8; 64];
    let arp42 = build_42b_arp_request(src_mac);
    frame[..42].copy_from_slice(&arp42);
    frame
}

#[test]
fn test_m144_tulip_pci_match_rule_and_vtd_domain29_constants() {
    assert_eq!(TULIP_PCI_VENDOR_ID, 0x1011);
    assert_eq!(TULIP_PCI_DEVICE_ID, 0x0019);
    assert_eq!(TULIP_PCI_CLASS, 0x02);
    assert_eq!(TULIP_PCI_SUBCLASS, 0x00);
    assert_eq!(TULIP_PCI_PROG_IF, 0x00);

    assert_eq!(TULIP_PCI_MATCH_RULES.len(), 1);
    assert_eq!(TULIP_PCI_MATCH_RULES[0].vendor_id, Some(0x1011));
    assert_eq!(TULIP_PCI_MATCH_RULES[0].device_id, Some(0x0019));
    assert_eq!(TULIP_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(TULIP_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(TULIP_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_TULIP_DOMAIN_ID, 29);
    assert_eq!(TULIP_DMA_IOVA_BASE, 0x0000_0000_4600_0000);
    assert!(TULIP_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(TULIP_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(TULIP_DMA_PAGE_BYTES, 4096);
    assert_eq!(TULIP_DMA_NUM_PAGES, 4);
    assert_eq!(TULIP_DMA_REGION_BYTES, 16_384);

    assert_eq!(TULIP_DMA_RING_PAGE_IDX, 0);
    assert_eq!(TULIP_DMA_RX_BUF_PAGE_IDX, 1);
    assert_eq!(TULIP_DMA_TX_BUF_PAGE0_IDX, 2);
    assert_eq!(TULIP_DMA_TX_BUF_PAGE1_IDX, 3);
    assert_eq!(TULIP_RX_RING_IOVA_BASE, 0x0000_0000_4600_0000);
    assert_eq!(TULIP_TX_RING_IOVA_BASE, 0x0000_0000_4600_0100);
    assert_eq!(TULIP_SETUP_FRAME_IOVA_BASE, 0x0000_0000_4600_0200);
    assert_eq!(TULIP_RX_BUF_IOVA_BASE, 0x0000_0000_4600_1000);
    assert_eq!(TULIP_TX_DMA_OFFSET, 0x2000);
    assert_eq!(TULIP_TX_DMA_IOVA_BASE, 0x0000_0000_4600_2000);
    assert_eq!(TULIP_RX_SLOT_COUNT, 4);
    assert_eq!(TULIP_RX_SLOT_STRIDE_BYTES, 0x400);
    assert_eq!(TULIP_TX_SLOT_COUNT, 4);
    assert_eq!(TULIP_TX_SLOT_STRIDE_BYTES, 0x800);

    assert_eq!(TULIP_DEFAULT_MAC, [0x52, 0x54, 0x00, 0x10, 0x11, 0x19]);
    assert_eq!(TULIP_SPEED_100M_MBPS, 100);
    assert_eq!(IOREG_TULIP_CLASS, "AppleTulipEthernet");
    assert_eq!(IOREG_TULIP_DRIVER_NAME, "drv-pci-tulip");
    assert_eq!(IOREG_TULIP_BUNDLE_ID, "com.rxnu.driver.AppleTulipEthernet");
    assert_eq!(IOREG_TULIP_TRANSPORT, "PCIe-MMIO-DMA-DEC21143");
}

#[test]
fn test_m144_tulip_csr0_csr15_bar1_mmio_layout_and_bitmasks() {
    assert_eq!(TULIP_BAR1_MMIO_INDEX, 1);
    assert_eq!(TULIP_BAR0_FALLBACK_INDEX, 0);
    assert_eq!(TULIP_BAR1_MMIO_BYTES, 0x80);

    // Authentic DECchip 21143 8-byte stride CSR0..CSR15 offsets (`0x00..0x78`).
    assert_eq!(TULIP_CSR0_BUS_MODE, 0x00);
    assert_eq!(TULIP_CSR1_TX_POLL, 0x08);
    assert_eq!(TULIP_CSR2_RX_POLL, 0x10);
    assert_eq!(TULIP_CSR3_RX_LIST_BASE, 0x18);
    assert_eq!(TULIP_CSR4_TX_LIST_BASE, 0x20);
    assert_eq!(TULIP_CSR5_STATUS, 0x28);
    assert_eq!(TULIP_CSR6_OP_MODE, 0x30);
    assert_eq!(TULIP_CSR7_INT_ENABLE, 0x38);
    assert_eq!(TULIP_CSR8_MISSED_FRAMES, 0x40);
    assert_eq!(TULIP_CSR9_SROM_MII, 0x48);
    assert_eq!(TULIP_CSR10_BOOT_ROM, 0x50);
    assert_eq!(TULIP_CSR11_GP_TIMER, 0x58);
    assert_eq!(TULIP_CSR12_SIA_STATUS, 0x60);
    assert_eq!(TULIP_CSR13_SIA_CONN, 0x68);
    assert_eq!(TULIP_CSR14_SIA_TX_RX, 0x70);
    assert_eq!(TULIP_CSR15_SIA_GEN, 0x78);

    assert_eq!(CSR0_SWR, 1 << 0);
    assert_eq!(TULIP_TX_POLL_DEMAND, 1);
    assert_eq!(CSR6_ST, 1 << 13);
    assert_eq!(CSR6_SR, 1 << 1);
    assert_eq!(CSR6_FD, 1 << 9);
    assert_eq!(CSR5_TI, 1 << 0);
    assert_eq!(CSR5_NIS, 1 << 16);
    assert_eq!(CSR5_RS_WAITING, 0x1 << 17);
    assert_eq!(CSR5_TS_SUSPENDED, 0x6 << 20);
    assert_eq!(CSR12_LKF_100, 1 << 1);
    assert_eq!(TULIP_SETUP_FRAME_BYTES, 192);
    assert_eq!(TULIP_SETUP_FRAME_ENTRIES, 16);
    assert_eq!(TULIP_ETH_MIN_FRAME_BYTES, 14);
    assert_eq!(TULIP_ETH_MIN_WIRE_BYTES, 60);
    assert_eq!(TULIP_ETH_MAX_FRAME_BYTES, 1518);
}

#[test]
fn test_m144_tulip_tx_rx_desc_16b_wire_codecs_and_192b_setup_frame() {
    assert_eq!(TulipTxDescWire::SIZE, 16);
    assert_eq!(TulipRxDescWire::SIZE, 16);
    assert_eq!(TDES0_OWN, 1 << 31);
    assert_eq!(TDES0_ES, 1 << 15);
    assert_eq!(TDES1_IC, 1 << 31);
    assert_eq!(TDES1_LS, 1 << 30);
    assert_eq!(TDES1_FS, 1 << 29);
    assert_eq!(TDES1_SET, 1 << 27);
    assert_eq!(TDES1_TER, 1 << 25);
    assert_eq!(TDES1_TCH, 1 << 24);
    assert_eq!(TDES1_TBS1_MASK, 0x07FF);

    assert_eq!(RDES0_OWN, 1 << 31);
    assert_eq!(RDES0_ES, 1 << 15);
    assert_eq!(RDES0_FS, 1 << 9);
    assert_eq!(RDES0_LS, 1 << 8);
    assert_eq!(RDES0_FL_SHIFT, 16);
    assert_eq!(RDES0_FL_MASK, 0x3FFF_0000);
    assert_eq!(RDES1_RER, 1 << 25);
    assert_eq!(RDES1_RCH, 1 << 24);
    assert_eq!(RDES1_RBS1_MASK, 0x07FF);

    let mut tx_desc = TulipTxDescWire::new_frame(0x4600_2000, 64, true, true, true, true);
    tx_desc.control |= TDES1_IC;
    assert_eq!(tx_desc.buf1_iova, 0x4600_2000);
    assert_eq!(tx_desc.buf2_iova, 0);
    assert_eq!(tx_desc.len(), 64);
    assert!(!tx_desc.is_empty());
    assert!(tx_desc.own());
    assert!(tx_desc.ic());
    assert!(tx_desc.fs());
    assert!(tx_desc.ls());
    assert!(tx_desc.ter());
    assert!(!tx_desc.is_setup());

    let tx_raw = tx_desc.encode();
    assert_eq!(tx_raw.len(), 16);
    assert_eq!(TulipTxDescWire::decode(&tx_raw), Some(tx_desc));
    assert_eq!(TulipTxDescWire::decode(&tx_raw[..15]), None);

    let setup_desc = TulipTxDescWire::new_setup_frame(0x4600_0200, true, false);
    assert_eq!(setup_desc.len(), 192);
    assert!(setup_desc.own());
    assert!(setup_desc.is_setup());
    assert!(!setup_desc.ter());

    let mut rx_desc = TulipRxDescWire::new_buffer(0x4600_1000, 1024, true, true);
    rx_desc.status |= 64u32 << RDES0_FL_SHIFT;
    assert_eq!(rx_desc.buf1_iova, 0x4600_1000);
    assert_eq!(rx_desc.buf1_len(), 1024);
    assert_eq!(rx_desc.frame_len(), 64);
    assert!(!rx_desc.is_empty());
    assert!(rx_desc.own());
    assert!(rx_desc.rer());

    let rx_raw = rx_desc.encode();
    assert_eq!(rx_raw.len(), 16);
    assert_eq!(TulipRxDescWire::decode(&rx_raw), Some(rx_desc));
    assert_eq!(TulipRxDescWire::decode(&rx_raw[..15]), None);

    // Verify 192B DEC 21143 Perfect-Filter Setup Frame layout (`15` station MAC entries + `1` broadcast).
    let sf = build_tulip_perfect_setup_frame(TULIP_DEFAULT_MAC);
    assert_eq!(sf.len(), 192);
    for slot in 0..15 {
        assert_eq!(
            decode_tulip_setup_frame_entry(&sf, slot),
            Some(TULIP_DEFAULT_MAC)
        );
    }
    assert_eq!(decode_tulip_setup_frame_entry(&sf, 15), Some([0xFF; 6]));
    assert_eq!(decode_tulip_setup_frame_entry(&sf, 16), None);
}

#[test]
fn test_m144_tulip_bounded_init_setup_frame_staging_and_60b_padding() {
    let mac = TULIP_DEFAULT_MAC;
    let ctrl = PciTulipController::from_simulated_for_test(mac, 100).unwrap();
    assert_eq!(ctrl.mac_address(), mac);
    assert_eq!(ctrl.link_speed_mbps(), 100);
    assert!(ctrl.is_link_up());
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert_eq!(
        ctrl.csr5_status(),
        CSR5_TS_SUSPENDED | CSR5_RS_WAITING
    );

    // Verify CSR0 SWR self-cleared, CSR7 masked, CSR3/CSR4 programmed to VT-d 0x4600_0000 range, CSR6 = ST | SR.
    assert_eq!(ctrl.read_csr_u32(TULIP_CSR0_BUS_MODE), Ok(0x0000_0000));
    assert_eq!(ctrl.read_csr_u32(TULIP_CSR7_INT_ENABLE), Ok(0x0000_0000));
    assert_eq!(ctrl.read_csr_u32(TULIP_CSR3_RX_LIST_BASE), Ok(0x4600_0000));
    assert_eq!(ctrl.read_csr_u32(TULIP_CSR4_TX_LIST_BASE), Ok(0x4600_0100));
    assert_eq!(
        ctrl.read_csr_u32(TULIP_CSR6_OP_MODE),
        Ok(CSR6_ST | CSR6_SR)
    );

    // Verify RX ring & 192B Setup Frame staged in DMA Page 0.
    let staged_sf = ctrl.read_setup_frame_bytes().unwrap();
    assert_eq!(staged_sf, build_tulip_perfect_setup_frame(mac));
    for rslot in 0..TULIP_RX_SLOT_COUNT {
        let rdesc = ctrl.read_rx_desc(rslot).unwrap();
        assert_eq!(
            rdesc.buf1_iova,
            0x4600_1000 + (rslot * TULIP_RX_SLOT_STRIDE_BYTES) as u32
        );
        assert_eq!(rdesc.buf1_len(), TULIP_RX_SLOT_STRIDE_BYTES as u16);
        assert_eq!(rdesc.rer(), rslot == 3);
    }

    // Reject undersized (< 14B) and oversized (> 1518B) Ethernet frames.
    assert_eq!(
        ctrl.transmit_probe_frame(&[0u8; 13]),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.transmit_probe_frame(&[0u8; 1519]),
        Err(KernReturn::InvalidArgument)
    );

    // Transmit 42-byte ARP Request: zero-padded to 60 bytes on wire while returning `Ok(42)` and `tx_bytes == 42`.
    let arp_42 = build_42b_arp_request(mac);
    assert_eq!(ctrl.transmit_probe_frame(&arp_42), Ok(42));
    assert_eq!(ctrl.active_tx_slot(), 1);
    assert_eq!(ctrl.tx_poll_doorbells(), 1);
    assert_eq!(
        ctrl.read_csr_u32(TULIP_CSR1_TX_POLL),
        Ok(TULIP_TX_POLL_DEMAND)
    );
    assert_ne!(ctrl.csr5_status() & (CSR5_TI | CSR5_NIS), 0);

    let tdesc0 = ctrl.read_tx_desc(0).unwrap();
    assert_eq!(tdesc0.buf1_iova, 0x4600_2000);
    assert_eq!(tdesc0.len(), 60);
    assert!(tdesc0.own());
    assert!(tdesc0.fs());
    assert!(tdesc0.ls());
    assert!(!tdesc0.ter());

    let mut staged = [0xEEu8; 60];
    ctrl.read_tx_slot_bytes(0, &mut staged).unwrap();
    assert_eq!(&staged[..42], &arp_42[..]);
    assert_eq!(&staged[42..60], &[0u8; 18]);

    let snap = ctrl.telemetry_snapshot();
    assert_eq!(snap.tx_packets, 1);
    assert_eq!(snap.tx_bytes, 42);
}

#[test]
fn test_m144_tulip_csr1_tx_poll_doorbell_and_4slot_ring_wraparound() {
    let mac = TULIP_DEFAULT_MAC;
    let ctrl = PciTulipController::from_simulated_for_test(mac, 100).unwrap();

    let expected_slot_iovas: [u32; 4] = [0x4600_2000, 0x4600_2800, 0x4600_3000, 0x4600_3800];
    let lengths: [usize; 6] = [64, 78, 98, 128, 60, 110];
    let mut total_bytes = 0u64;

    for (pkt_idx, &plen) in lengths.iter().enumerate() {
        let slot = pkt_idx % TULIP_TX_SLOT_COUNT;
        assert_eq!(ctrl.active_tx_slot(), slot);

        let mut frame = [0u8; 128];
        frame[0..6].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x07, 0x02]);
        frame[6..12].copy_from_slice(&mac);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = pkt_idx as u8;

        assert_eq!(ctrl.transmit_probe_frame(&frame[..plen]), Ok(plen));
        total_bytes += plen as u64;
        assert_eq!(ctrl.tx_poll_doorbells(), (pkt_idx + 1) as u64);

        let tdesc = ctrl.read_tx_desc(slot).unwrap();
        assert_eq!(tdesc.buf1_iova, expected_slot_iovas[slot]);
        assert_eq!(tdesc.len(), plen as u16);
        assert!(tdesc.own());
        assert!(tdesc.fs());
        assert!(tdesc.ls());
        assert_eq!(tdesc.ter(), slot == 3);
    }

    assert_eq!(ctrl.active_tx_slot(), 2);
    assert_eq!(
        ctrl.read_tx_desc(TULIP_TX_SLOT_COUNT),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_rx_desc(TULIP_RX_SLOT_COUNT),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_tx_slot_bytes(TULIP_TX_SLOT_COUNT, &mut [0u8; 16]),
        Err(KernReturn::InvalidArgument)
    );

    let snap = ctrl.telemetry_snapshot();
    assert_eq!(snap.tx_packets, 6);
    assert_eq!(snap.tx_bytes, total_bytes);
}

#[test]
fn test_m144_tulip_from_mmio_for_test_and_zero_mac_fallback() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(0).err(),
        Some(HalError::InvalidArgument)
    );

    match IoMem::alloc_ram_backed_test_window(TULIP_BAR1_MMIO_BYTES) {
        Ok(bar1) => {
            bar1.write_u32(TULIP_CSR5_STATUS, CSR5_TS_SUSPENDED)
                .unwrap();
            let ctrl = PciTulipController::from_mmio_for_test(bar1).unwrap();
            assert_eq!(ctrl.mac_address(), TULIP_DEFAULT_MAC);
            assert_eq!(ctrl.link_speed_mbps(), TULIP_SPEED_100M_MBPS);
            assert!(ctrl.is_link_up());
            assert_eq!(ctrl.csr5_status(), CSR5_TS_SUSPENDED);
            assert_eq!(ctrl.read_csr_u32(TULIP_CSR3_RX_LIST_BASE), Ok(0x4600_0000));
            assert_eq!(ctrl.read_csr_u32(TULIP_CSR4_TX_LIST_BASE), Ok(0x4600_0100));

            let arp_64 = build_64b_arp_probe_frame(TULIP_DEFAULT_MAC);
            assert_eq!(ctrl.transmit_probe_frame(&arp_64), Ok(64));
            assert_eq!(
                ctrl.read_csr_u32(TULIP_CSR1_TX_POLL),
                Ok(TULIP_TX_POLL_DEMAND)
            );
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }

    // All-zero and all-FF MACs + zero speed must deterministically fall back to `52:54:00:10:11:19` and `100` Mbps.
    let zero_ctrl = PciTulipController::from_simulated_for_test([0u8; 6], 0).unwrap();
    assert_eq!(zero_ctrl.mac_address(), TULIP_DEFAULT_MAC);
    assert_eq!(zero_ctrl.link_speed_mbps(), TULIP_SPEED_100M_MBPS);
    assert!(zero_ctrl.is_link_up());

    let ff_ctrl = PciTulipController::from_simulated_for_test([0xFFu8; 6], 0).unwrap();
    assert_eq!(ff_ctrl.mac_address(), TULIP_DEFAULT_MAC);
}

#[test]
fn test_m144_tulip_seqlock_telemetry_even_sequence_parity_and_ioreg_props() {
    let mut def = TulipTelemetry::default();
    assert!(!def.online);
    assert_eq!(def.tx_packets, 0);
    def.vtd_domain_id = VTD_TULIP_DOMAIN_ID;
    def.iova_base = TULIP_DMA_IOVA_BASE;
    assert_eq!(def, TulipTelemetry::zeroed());

    let sl = SeqLock::new(TulipTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    assert!(!raw.online);
    assert_eq!(raw.vtd_domain_id, 29);
    assert_eq!(raw.iova_base, 0x4600_0000);

    raw.online = true;
    raw.csr5_status = CSR5_TS_SUSPENDED | CSR5_RS_WAITING;
    raw.link_up = true;
    raw.speed_mbps = 100;
    raw.mac_addr = TULIP_DEFAULT_MAC;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl = PciTulipController::from_simulated_for_test(TULIP_DEFAULT_MAC, 100).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let arp_64 = build_64b_arp_probe_frame(TULIP_DEFAULT_MAC);
    assert_eq!(ctrl.transmit_probe_frame(&arp_64), Ok(64));
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(ctrl.transmit_probe_frame(&arp_64), Ok(64));
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 29);
    assert_eq!(snap.iova_base, 0x4600_0000);
    assert_ne!(snap.csr5_status & CSR5_TI, 0);
    assert!(snap.link_up);
    assert_eq!(snap.speed_mbps, 100);
    assert_eq!(snap.mac_addr, TULIP_DEFAULT_MAC);
    assert_eq!(snap.tx_packets, 2);
    assert_eq!(snap.tx_bytes, 128);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=29"));
    assert!(summary.contains("iova_base=0x46000000"));
    assert!(summary.contains("link_up=1"));
    assert!(summary.contains("speed_mbps=100"));
    assert!(summary.contains("mac=52:54:00:10:11:19"));
    assert!(summary.contains("tx_packets=2"));
    assert!(summary.contains("tx_bytes=128"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleTulipEthernet");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_TULIP_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleTulipEthernet"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_TULIP_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(29)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4600_0000)));
    assert_eq!(
        props.get("TulipCsr5Status"),
        Some(&OsValue::u64(snap.csr5_status as u64))
    );
    assert_eq!(props.get("LinkUp"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("LinkSpeedMbps"), Some(&OsValue::u64(100)));
    assert_eq!(
        props.get("IOMACAddress"),
        Some(&OsValue::Data(TULIP_DEFAULT_MAC.to_vec()))
    );
    assert_eq!(props.get("TxPackets"), Some(&OsValue::u64(2)));
    assert_eq!(props.get("TxBytes"), Some(&OsValue::u64(128)));
}
