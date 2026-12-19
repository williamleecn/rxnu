//! Stage M144 (`v27.4.0`) — `drv-pci-tulip` DECchip `21143` (`tulip`) Integration Tests (Part 2:
//! `CSR1` TX Poll Demand Doorbell & 4-Slot Ring Wraparound, `IoMem` Window & Zero-MAC Fallback,
//! and `SeqLock<TulipTelemetry>` / `AppleTulipEthernet` `IoRegistry` Suite).

#![forbid(unsafe_code)]

use drv_pci_tulip::*;
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

fn build_64b_arp_probe_frame(src_mac: [u8; 6]) -> [u8; 64] {
    let mut frame = [0u8; 64];
    frame[0..6].copy_from_slice(&[0xFF; 6]);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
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
