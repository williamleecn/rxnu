//! Stage M149 (`v28.4.0`) — `drv-pci-ehci2` Intel ICH9 Secondary High-Speed USB 2.0 Host
//! Controller `ich9-usb-ehci2` (`8086:293c`, Class `0x0C03`, ProgIF `0x20`, BAR0 `4 KiB` MMIO,
//! Intel VT-d Domain `30`, `IOVA = 0x4700_0000`, `1024`-Slot `PERIODICLISTBASE`, `32B`
//! `Ehci2QtdWire`, `48B` `Ehci2QhWire`, `64B` `Ehci2ItdWire`, and `SeqLock<Ehci2Telemetry>`)
//! Standalone Driver Verification Suite.

#![forbid(unsafe_code)]

use drv_pci_ehci2::{
    Ehci2ItdWire, Ehci2QhWire, Ehci2QtdWire, Ehci2Telemetry, PciEhci2Controller,
    EHCI1_PRIMARY_PCI_DEVICE_ID, EHCI2_BAR0_INDEX, EHCI2_BAR0_MIN_BYTES, EHCI2_BAR0_QEMU_BYTES,
    EHCI2_CAP_CAPLENGTH_HCIVER, EHCI2_CAP_HCCPARAMS, EHCI2_CAP_HCSPARAMS, EHCI2_CF_ROUTE_EHCI,
    EHCI2_CMD_ASE, EHCI2_CMD_HCRESET, EHCI2_CMD_ITC_1MF, EHCI2_CMD_PSE, EHCI2_CMD_RS,
    EHCI2_DEFAULT_CAPLENGTH, EHCI2_DEFAULT_NUM_PORTS, EHCI2_DESC_ASYNC_HEAD_QH_OFF,
    EHCI2_DESC_INTR_KBD_QH_OFF, EHCI2_DESC_INTR_MOUSE_QH_OFF, EHCI2_DESC_ISOCH_ITD_OFF,
    EHCI2_DMA_IOVA_BASE, EHCI2_DMA_PAGE_BYTES, EHCI2_DMA_PAGE_COUNT, EHCI2_DMA_TOTAL_BYTES,
    EHCI2_HCI_VERSION_1_0, EHCI2_ITD_ACTIVE, EHCI2_ITD_DIR_IN, EHCI2_ITD_IOC,
    EHCI2_OP_ASYNCLISTADDR, EHCI2_OP_CONFIGFLAG, EHCI2_OP_CTRLDSSEGMENT, EHCI2_OP_FRINDEX,
    EHCI2_OP_PERIODICLISTBASE, EHCI2_OP_PORTSC0, EHCI2_OP_USBCMD, EHCI2_OP_USBINTR,
    EHCI2_OP_USBSTS, EHCI2_PCI_CLASS, EHCI2_PCI_DEVICE_ID, EHCI2_PCI_MATCH_RULES,
    EHCI2_PCI_PROG_IF, EHCI2_PCI_SUBCLASS, EHCI2_PCI_VENDOR_ID, EHCI2_PERIODIC_FRAME_COUNT,
    EHCI2_PORTSC_CCS, EHCI2_PORTSC_OWNER, EHCI2_PORTSC_PE, EHCI2_PORTSC_PP, EHCI2_QH_H_HEAD,
    EHCI2_QTD_PID_IN, EHCI2_QTD_STATUS_ACTIVE, EHCI2_QTD_TERMINATE, EHCI2_STS_ASS,
    EHCI2_STS_HCHALTED, EHCI2_STS_PSS, FL_ADDR_MASK, FL_TYPE_ITD, FL_TYPE_QH, FL_T_BIT,
    IOREG_EHCI2_BUNDLE_ID, IOREG_EHCI2_CLASS, IOREG_EHCI2_DRIVER_NAME, IOREG_EHCI2_TRANSPORT,
    VTD_EHCI2_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[inline]
fn rule_matches_id(vendor: u16, device: u16, class: u8, subclass: u8, prog_if: u8) -> bool {
    EHCI2_PCI_MATCH_RULES.iter().any(|rule| {
        rule.vendor_id.map_or(true, |v| v == vendor)
            && rule.device_id.map_or(true, |d| d == device)
            && rule.class_code.map_or(true, |c| c == class)
            && rule.subclass.map_or(true, |s| s == subclass)
            && rule.prog_if.map_or(true, |p| p == prog_if)
    })
}

#[test]
fn test_m149_ehci2_exact_8086_293c_pci_match_and_8086_293a_non_match() {
    assert_eq!(EHCI2_PCI_VENDOR_ID, 0x8086);
    assert_eq!(EHCI2_PCI_DEVICE_ID, 0x293C);
    assert_eq!(EHCI1_PRIMARY_PCI_DEVICE_ID, 0x293A);
    assert_eq!(EHCI2_PCI_CLASS, 0x0C);
    assert_eq!(EHCI2_PCI_SUBCLASS, 0x03);
    assert_eq!(EHCI2_PCI_PROG_IF, 0x20);

    assert_eq!(EHCI2_PCI_MATCH_RULES.len(), 1);
    let rule = &EHCI2_PCI_MATCH_RULES[0];
    assert_eq!(rule.vendor_id, Some(0x8086));
    assert_eq!(rule.device_id, Some(0x293C));
    assert_eq!(rule.class_code, None);
    assert_eq!(rule.subclass, None);
    assert_eq!(rule.prog_if, None);

    // Must match secondary Intel ICH9 `8086:293c` and reject primary `8086:293a` & xHCI `1b36:000d`.
    assert!(rule_matches_id(0x8086, 0x293C, 0x0C, 0x03, 0x20));
    assert!(!rule_matches_id(0x8086, 0x293A, 0x0C, 0x03, 0x20));
    assert!(!rule_matches_id(0x1B36, 0x000D, 0x0C, 0x03, 0x30));
    assert!(!rule_matches_id(0x8086, 0x2937, 0x0C, 0x03, 0x00));
}

#[test]
fn test_m149_ehci2_vtd_domain30_iova_0x47000000_and_mmio_register_offsets() {
    assert_eq!(VTD_EHCI2_DOMAIN_ID, 30);
    assert_eq!(EHCI2_DMA_IOVA_BASE, 0x0000_0000_4700_0000);
    assert!(EHCI2_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(EHCI2_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(EHCI2_DMA_PAGE_BYTES, 4096);
    assert_eq!(EHCI2_DMA_PAGE_COUNT, 4);
    assert_eq!(EHCI2_DMA_TOTAL_BYTES, 16_384);
    assert_eq!(EHCI2_PERIODIC_FRAME_COUNT, 1024);

    assert_eq!(EHCI2_BAR0_INDEX, 0);
    assert_eq!(EHCI2_BAR0_MIN_BYTES, 0x100);
    assert_eq!(EHCI2_BAR0_QEMU_BYTES, 0x1000);

    assert_eq!(EHCI2_CAP_CAPLENGTH_HCIVER, 0x00);
    assert_eq!(EHCI2_DEFAULT_CAPLENGTH, 0x20);
    assert_eq!(EHCI2_HCI_VERSION_1_0, 0x0100);
    assert_eq!(EHCI2_CAP_HCSPARAMS, 0x04);
    assert_eq!(EHCI2_DEFAULT_NUM_PORTS, 6);
    assert_eq!(EHCI2_CAP_HCCPARAMS, 0x08);

    assert_eq!(EHCI2_OP_USBCMD, 0x00);
    assert_eq!(EHCI2_CMD_RS, 0x01);
    assert_eq!(EHCI2_CMD_HCRESET, 0x02);
    assert_eq!(EHCI2_CMD_PSE, 0x10);
    assert_eq!(EHCI2_CMD_ASE, 0x20);
    assert_eq!(EHCI2_CMD_ITC_1MF, 0x0001_0000);
    assert_eq!(EHCI2_OP_USBSTS, 0x04);
    assert_eq!(EHCI2_OP_USBINTR, 0x08);
    assert_eq!(EHCI2_OP_FRINDEX, 0x0C);
    assert_eq!(EHCI2_OP_CTRLDSSEGMENT, 0x10);
    assert_eq!(EHCI2_OP_PERIODICLISTBASE, 0x14);
    assert_eq!(EHCI2_OP_ASYNCLISTADDR, 0x18);
    assert_eq!(EHCI2_OP_CONFIGFLAG, 0x40);
    assert_eq!(EHCI2_CF_ROUTE_EHCI, 0x01);
    assert_eq!(EHCI2_OP_PORTSC0, 0x44);

    assert_eq!(FL_T_BIT, 1);
    assert_eq!(FL_TYPE_ITD, 0b00 << 1);
    assert_eq!(FL_TYPE_QH, 0b01 << 1);

    assert_eq!(IOREG_EHCI2_CLASS, "AppleUSBEHCIPCI2");
    assert_eq!(IOREG_EHCI2_DRIVER_NAME, "drv-pci-ehci2");
    assert_eq!(IOREG_EHCI2_BUNDLE_ID, "com.rxnu.driver.AppleUSBEHCIPCI2");
    assert_eq!(IOREG_EHCI2_TRANSPORT, "PCIe-MMIO-DMA-EHCI2");
}

#[test]
fn test_m149_ehci2_qtd_32b_and_qh_48b_wire_codecs_roundtrip() {
    assert_eq!(Ehci2QtdWire::SIZE, 32);
    assert_eq!(Ehci2QhWire::SIZE, 48);

    let intr_qtd = Ehci2QtdWire::new_interrupt_in(0x4700_2000, 8, true, true);
    assert!(intr_qtd.is_active());
    assert!(!intr_qtd.has_error());
    assert_eq!(intr_qtd.pid(), EHCI2_QTD_PID_IN);
    assert_eq!(intr_qtd.total_bytes(), 8);
    assert_eq!(intr_qtd.next_qtd, EHCI2_QTD_TERMINATE);
    assert_eq!(intr_qtd.alt_next_qtd, EHCI2_QTD_TERMINATE);
    assert_eq!(intr_qtd.buf_ptr, [0x4700_2000, 0, 0, 0, 0]);
    assert_ne!(intr_qtd.token & EHCI2_QTD_STATUS_ACTIVE, 0);

    let qtd_raw = intr_qtd.encode();
    assert_eq!(qtd_raw.len(), 32);
    assert_eq!(Ehci2QtdWire::decode(&qtd_raw), Some(intr_qtd));
    assert_eq!(Ehci2QtdWire::decode(&qtd_raw[..31]), None);

    let head_qh = Ehci2QhWire::reclamation_head(0x4700_1000);
    assert_eq!(head_qh.horiz_link, 0x4700_1000 | FL_TYPE_QH);
    assert_ne!(head_qh.ep_chars & EHCI2_QH_H_HEAD, 0);
    assert_eq!(Ehci2QhWire::decode(&head_qh.encode()), Some(head_qh));

    let mouse_qh = Ehci2QhWire::interrupt_ep(
        0x4700_1080 | FL_TYPE_QH,
        1,
        1,
        8,
        0x01,
        0x4700_1100,
    );
    assert_eq!(mouse_qh.horiz_link, 0x4700_1080 | FL_TYPE_QH);
    assert_eq!(mouse_qh.ep_chars & 0x7F, 1);
    assert_eq!((mouse_qh.ep_chars >> 8) & 0x0F, 1);
    assert_eq!((mouse_qh.ep_chars >> 16) & 0x07FF, 8);
    assert_eq!(mouse_qh.ep_caps & 0xFF, 0x01);
    assert_eq!(mouse_qh.overlay.next_qtd, 0x4700_1100);

    let qh_raw = mouse_qh.encode();
    assert_eq!(qh_raw.len(), 48);
    assert_eq!(Ehci2QhWire::decode(&qh_raw), Some(mouse_qh));
    assert_eq!(Ehci2QhWire::decode(&qh_raw[..47]), None);
}

#[test]
fn test_m149_ehci2_itd_64b_high_speed_isochronous_codec_roundtrip() {
    assert_eq!(Ehci2ItdWire::SIZE, 64);

    let itd = Ehci2ItdWire::new_high_speed_isoch(
        0x4700_1040 | FL_TYPE_QH,
        3,
        2,
        true,
        192,
        1,
        0x4700_3000,
        192,
        true,
    );
    assert_eq!(itd.next_link, 0x4700_1040 | FL_TYPE_QH);
    for uf in 0..8 {
        assert!(itd.is_uframe_active(uf));
        assert_eq!(itd.uframe_length(uf), 192);
        assert_ne!(itd.transactions[uf] & EHCI2_ITD_ACTIVE, 0);
        assert_eq!(itd.transactions[uf] & 0x0FFF, (uf as u32) * 192);
    }
    assert_eq!(itd.transactions[6] & EHCI2_ITD_IOC, 0);
    assert_ne!(itd.transactions[7] & EHCI2_ITD_IOC, 0);
    assert_eq!(itd.buf_ptr[0] & 0xFFFF_F000, 0x4700_3000);
    assert_eq!(itd.buf_ptr[0] & 0x7F, 3);
    assert_eq!((itd.buf_ptr[0] >> 8) & 0x0F, 2);
    assert_ne!(itd.buf_ptr[1] & EHCI2_ITD_DIR_IN, 0);
    assert_eq!(itd.buf_ptr[1] & 0x07FF, 192);
    assert_eq!(itd.buf_ptr[2] & 0x03, 1);

    let raw = itd.encode();
    assert_eq!(raw.len(), 64);
    assert_eq!(Ehci2ItdWire::decode(&raw), Some(itd));
    assert_eq!(Ehci2ItdWire::decode(&raw[..63]), None);
}

#[test]
fn test_m149_ehci2_periodiclistbase_1024_slots_and_high_speed_portsc_scan() {
    // Ports 1 & 2 connected (`usb-mouse` on port=1, `usb-kbd` on port=2) -> mask `0x3`.
    let ctrl = PciEhci2Controller::from_simulated_for_test(6, 0x03).unwrap();
    assert_eq!(ctrl.cap_length(), 0x20);
    assert_eq!(ctrl.hci_version(), 0x0100);
    assert_eq!(ctrl.num_ports(), 6);
    assert_eq!(ctrl.connected_port_mask(), 0x03);
    assert_eq!(ctrl.last_vtd_fsts(), 0);

    // Verify Operational register programming: PERIODICLISTBASE, ASYNCLISTADDR, CONFIGFLAG, USBCMD.
    assert_eq!(
        ctrl.read_operational_u32(EHCI2_OP_PERIODICLISTBASE),
        Ok(0x4700_0000)
    );
    assert_eq!(
        ctrl.read_operational_u32(EHCI2_OP_ASYNCLISTADDR),
        Ok(0x4700_1000 + (EHCI2_DESC_ASYNC_HEAD_QH_OFF as u32))
    );
    assert_eq!(
        ctrl.read_operational_u32(EHCI2_OP_CONFIGFLAG),
        Ok(EHCI2_CF_ROUTE_EHCI)
    );
    let usbcmd = ctrl.read_operational_u32(EHCI2_OP_USBCMD).unwrap();
    assert_eq!(
        usbcmd & (EHCI2_CMD_RS | EHCI2_CMD_PSE | EHCI2_CMD_ASE),
        EHCI2_CMD_RS | EHCI2_CMD_PSE | EHCI2_CMD_ASE
    );
    let usbsts = ctrl.read_operational_u32(EHCI2_OP_USBSTS).unwrap();
    assert_eq!(usbsts & EHCI2_STS_HCHALTED, 0);
    assert_eq!(
        usbsts & (EHCI2_STS_PSS | EHCI2_STS_ASS),
        EHCI2_STS_PSS | EHCI2_STS_ASS
    );

    // Verify all 6 PORTSC registers are routed to High-Speed 480 Mb/s EHCI2 (`OWNER == 0`, `PP == 1`)
    // and Ports 0 & 1 (`port=1`, `port=2`) report `CCS == 1`.
    for port in 0..6u8 {
        let portsc = ctrl.read_port_status(port).unwrap();
        assert_eq!(portsc & EHCI2_PORTSC_OWNER, 0);
        assert_ne!(portsc & EHCI2_PORTSC_PP, 0);
        assert_eq!(portsc & EHCI2_PORTSC_PE, 0);
        if port < 2 {
            assert_ne!(portsc & EHCI2_PORTSC_CCS, 0);
        } else {
            assert_eq!(portsc & EHCI2_PORTSC_CCS, 0);
        }
    }
    assert_eq!(ctrl.read_port_status(6), Err(KernReturn::InvalidArgument));

    // Verify all 1024 entries of PERIODICLISTBASE (`4 KiB` Page 0) link to iTD (even) & Interrupt QH (odd).
    let expected_even =
        ((0x4700_1000 + EHCI2_DESC_ISOCH_ITD_OFF as u32) & FL_ADDR_MASK) | FL_TYPE_ITD;
    let expected_odd =
        ((0x4700_1000 + EHCI2_DESC_INTR_MOUSE_QH_OFF as u32) & FL_ADDR_MASK) | FL_TYPE_QH;
    assert_ne!(EHCI2_DESC_INTR_KBD_QH_OFF, EHCI2_DESC_INTR_MOUSE_QH_OFF);
    for slot in 0..EHCI2_PERIODIC_FRAME_COUNT {
        let entry = ctrl.read_periodic_frame_entry(slot).unwrap();
        assert_eq!(entry & FL_T_BIT, 0);
        if (slot & 1) == 0 {
            assert_eq!(entry, expected_even);
        } else {
            assert_eq!(entry, expected_odd);
        }
    }
    assert_eq!(
        ctrl.read_periodic_frame_entry(EHCI2_PERIODIC_FRAME_COUNT),
        Err(KernReturn::InvalidArgument)
    );
}

#[test]
fn test_m149_ehci2_from_mmio_for_test_and_seqlock_telemetry_even_sequence_parity() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(0).err(),
        Some(HalError::InvalidArgument)
    );
    match IoMem::alloc_ram_backed_test_window(EHCI2_BAR0_MIN_BYTES) {
        Ok(bar0) => {
            let cap_ver =
                (EHCI2_DEFAULT_CAPLENGTH as u32) | ((EHCI2_HCI_VERSION_1_0 as u32) << 16);
            bar0.write_u32(EHCI2_CAP_CAPLENGTH_HCIVER, cap_ver).unwrap();
            bar0.write_u32(EHCI2_CAP_HCSPARAMS, 6).unwrap();
            let mmio_ctrl = PciEhci2Controller::from_mmio_for_test(bar0).unwrap();
            assert_eq!(mmio_ctrl.hci_version(), 0x0100);
            assert_eq!(mmio_ctrl.num_ports(), 6);
            assert_eq!(mmio_ctrl.poll_periodic_schedule(), Ok(0));
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }

    let sl = SeqLock::new(Ehci2Telemetry::default());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    assert!(!raw.online);
    raw.online = true;
    raw.vtd_domain_id = VTD_EHCI2_DOMAIN_ID;
    raw.iova_base = EHCI2_DMA_IOVA_BASE;
    raw.hci_version = 0x0100;
    raw.num_ports = 6;
    raw.connected_mask = 0x03;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl = PciEhci2Controller::from_simulated_for_test(6, 0x03).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(ctrl.poll_periodic_schedule(), Ok(0x03));
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(ctrl.poll_periodic_schedule(), Ok(0x03));
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 30);
    assert_eq!(snap.iova_base, 0x4700_0000);
    assert_eq!(snap.hci_version, 0x0100);
    assert_eq!(snap.num_ports, 6);
    assert_eq!(snap.connected_mask, 0x03);
    assert_eq!(snap.periodic_polls, 2);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=30"));
    assert!(summary.contains("iova_base=0x47000000"));
    assert!(summary.contains("hci_ver=0x0100"));
    assert!(summary.contains("ports=6"));
    assert!(summary.contains("connected_mask=0x3"));
    assert!(summary.contains("periodic_polls=2"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleUSBEHCIPCI2");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_EHCI2_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleUSBEHCIPCI2"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_EHCI2_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(30)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4700_0000)));
    assert_eq!(props.get("EhciHciVersion"), Some(&OsValue::u64(0x0100)));
    assert_eq!(props.get("NumPorts"), Some(&OsValue::u64(6)));
    assert_eq!(props.get("ConnectedPortMask"), Some(&OsValue::u64(0x03)));
    assert_eq!(props.get("PeriodicPolls"), Some(&OsValue::u64(2)));
}
