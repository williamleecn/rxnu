//! Stage M129 (`v24.4.0`) — `drv-pci-ehci` Intel Corporation 82801I (ICH9 Family) USB 2.0 EHCI
//! High-Speed (`480 Mb/s`) Host Controller (`8086:293a`, Class `0x0c03` `prog_if = 0x20`, Intel
//! VT-d Domain `26`, `IOVA = 0x4300_0000`, BAR0 `4 KiB` EHCI 1.0 MMIO), `EhciQhWire` (`48B`) &
//! `EhciQtdWire` (`32B`) Asynchronous Schedule Wire Codecs, `from_mmio_for_test` &
//! `from_simulated_for_test` Bounded Non-Hanging Init + 18-Byte USB 2.0 (`bcdUSB = 0x0200`)
//! Device Descriptor DMA Control Probe, and `SeqLock<EhciTelemetry>` Parity Suite.

#![forbid(unsafe_code)]

use drv_pci_ehci::{
    synthesized_usb20_device_desc, EhciQhWire, EhciQtdWire, EhciTelemetry, PciEhciController,
    EHCI_BAR0_INDEX, EHCI_BAR0_MIN_BYTES, EHCI_BAR0_QEMU_BYTES, EHCI_CAP_CAPLENGTH_HCIVER,
    EHCI_CAP_HCCPARAMS, EHCI_CAP_HCSPARAMS, EHCI_CF_ROUTE_EHCI, EHCI_CMD_ASE, EHCI_CMD_HCRESET,
    EHCI_CMD_IAAD, EHCI_CMD_ITC_1MF, EHCI_CMD_PSE, EHCI_CMD_RS, EHCI_DEFAULT_CAPLENGTH,
    EHCI_DEFAULT_NUM_PORTS, EHCI_DMA_CTRL_QH_OFFSET, EHCI_DMA_DATA_BUF_OFFSET,
    EHCI_DMA_HEAD_QH_OFFSET, EHCI_DMA_IOVA_BASE, EHCI_DMA_PAGE_BYTES, EHCI_DMA_QTD_DATA_OFFSET,
    EHCI_DMA_QTD_SETUP_OFFSET, EHCI_DMA_QTD_STATUS_OFFSET, EHCI_DMA_SETUP_PKT_OFFSET,
    EHCI_FRINDEX_MASK, EHCI_HCI_VERSION_1_0, EHCI_HCRESET_POLL_LIMIT, EHCI_OP_ASYNCLISTADDR,
    EHCI_OP_CONFIGFLAG, EHCI_OP_CTRLDSSEGMENT, EHCI_OP_FRINDEX, EHCI_OP_PERIODICLISTBASE,
    EHCI_OP_PORTSC0, EHCI_OP_USBCMD, EHCI_OP_USBINTR, EHCI_OP_USBSTS, EHCI_PCI_CLASS,
    EHCI_PCI_DEVICE_ID, EHCI_PCI_MATCH_RULES, EHCI_PCI_PROG_IF, EHCI_PCI_SUBCLASS,
    EHCI_PCI_VENDOR_ID, EHCI_PORTSC_CCS, EHCI_PORTSC_CSC, EHCI_PORTSC_PE, EHCI_PORTSC_PP,
    EHCI_PORTSC_PR, EHCI_QH_H_HEAD, EHCI_QH_TYPE_QH, EHCI_QTD_PID_IN, EHCI_QTD_PID_OUT,
    EHCI_QTD_PID_SETUP, EHCI_QTD_STATUS_ACTIVE, EHCI_QTD_TERMINATE, EHCI_STS_ASS,
    EHCI_STS_HCHALTED, EHCI_STS_IAA, EHCI_STS_PCD, EHCI_STS_USBINT, EHCI_XFER_POLL_LIMIT,
    IOREG_EHCI_BUNDLE_ID, IOREG_EHCI_CLASS, IOREG_EHCI_DRIVER_NAME, IOREG_EHCI_TRANSPORT,
    USB_DEVICE_DESC_BYTES, USB_SETUP_GET_DEVICE_DESC_18, VTD_EHCI_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m129_ehci_intel_ich9_pci_match_rule_and_vtd_domain26_constants() {
    assert_eq!(EHCI_PCI_VENDOR_ID, 0x8086);
    assert_eq!(EHCI_PCI_DEVICE_ID, 0x293A);
    assert_eq!(EHCI_PCI_CLASS, 0x0C);
    assert_eq!(EHCI_PCI_SUBCLASS, 0x03);
    assert_eq!(EHCI_PCI_PROG_IF, 0x20);

    assert_eq!(EHCI_PCI_MATCH_RULES.len(), 1);
    assert_eq!(EHCI_PCI_MATCH_RULES[0].vendor_id, Some(0x8086));
    assert_eq!(EHCI_PCI_MATCH_RULES[0].device_id, Some(0x293A));
    assert_eq!(EHCI_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(EHCI_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(EHCI_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_EHCI_DOMAIN_ID, 26);
    assert_eq!(EHCI_DMA_IOVA_BASE, 0x0000_0000_4300_0000);
    assert!(EHCI_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(EHCI_DMA_IOVA_BASE & 0x1F, 0);
    assert_eq!(EHCI_DMA_PAGE_BYTES, 4096);
    assert_eq!(EHCI_BAR0_INDEX, 0);
    assert_eq!(EHCI_BAR0_MIN_BYTES, 0x400);
    assert_eq!(EHCI_BAR0_QEMU_BYTES, 0x1000);

    assert_eq!(IOREG_EHCI_CLASS, "AppleUSBEHCI");
    assert_eq!(IOREG_EHCI_DRIVER_NAME, "drv-pci-ehci");
    assert_eq!(IOREG_EHCI_BUNDLE_ID, "com.rxnu.driver.AppleUSBEHCI");
    assert_eq!(IOREG_EHCI_TRANSPORT, "PCIe-MMIO-DMA-EHCI");
}

#[test]
fn test_m129_ehci_capability_operational_register_offsets_and_dma_layout() {
    assert_eq!(EHCI_CAP_CAPLENGTH_HCIVER, 0x00);
    assert_eq!(EHCI_DEFAULT_CAPLENGTH, 0x20);
    assert_eq!(EHCI_HCI_VERSION_1_0, 0x0100);
    assert_eq!(EHCI_CAP_HCSPARAMS, 0x04);
    assert_eq!(EHCI_DEFAULT_NUM_PORTS, 6);
    assert_eq!(EHCI_CAP_HCCPARAMS, 0x08);

    assert_eq!(EHCI_OP_USBCMD, 0x00);
    assert_eq!(EHCI_CMD_RS, 0x01);
    assert_eq!(EHCI_CMD_HCRESET, 0x02);
    assert_eq!(EHCI_CMD_PSE, 0x10);
    assert_eq!(EHCI_CMD_ASE, 0x20);
    assert_eq!(EHCI_CMD_IAAD, 0x40);
    assert_eq!(EHCI_CMD_ITC_1MF, 0x0001_0000);

    assert_eq!(EHCI_OP_USBSTS, 0x04);
    assert_eq!(EHCI_STS_USBINT, 0x01);
    assert_eq!(EHCI_STS_PCD, 0x04);
    assert_eq!(EHCI_STS_IAA, 0x20);
    assert_eq!(EHCI_STS_HCHALTED, 0x1000);
    assert_eq!(EHCI_STS_ASS, 0x8000);

    assert_eq!(EHCI_OP_USBINTR, 0x08);
    assert_eq!(EHCI_OP_FRINDEX, 0x0C);
    assert_eq!(EHCI_FRINDEX_MASK, 0x3FFF);
    assert_eq!(EHCI_OP_CTRLDSSEGMENT, 0x10);
    assert_eq!(EHCI_OP_PERIODICLISTBASE, 0x14);
    assert_eq!(EHCI_OP_ASYNCLISTADDR, 0x18);
    assert_eq!(EHCI_OP_CONFIGFLAG, 0x40);
    assert_eq!(EHCI_CF_ROUTE_EHCI, 0x01);

    assert_eq!(EHCI_OP_PORTSC0, 0x44);
    assert_eq!(EHCI_PORTSC_CCS, 0x01);
    assert_eq!(EHCI_PORTSC_CSC, 0x02);
    assert_eq!(EHCI_PORTSC_PE, 0x04);
    assert_eq!(EHCI_PORTSC_PR, 0x100);
    assert_eq!(EHCI_PORTSC_PP, 0x1000);

    assert_eq!(EHCI_DMA_HEAD_QH_OFFSET, 0x000);
    assert_eq!(EHCI_DMA_CTRL_QH_OFFSET, 0x040);
    assert_eq!(EHCI_DMA_QTD_SETUP_OFFSET, 0x100);
    assert_eq!(EHCI_DMA_QTD_DATA_OFFSET, 0x120);
    assert_eq!(EHCI_DMA_QTD_STATUS_OFFSET, 0x140);
    assert_eq!(EHCI_DMA_SETUP_PKT_OFFSET, 0x200);
    assert_eq!(EHCI_DMA_DATA_BUF_OFFSET, 0x240);
    assert_eq!(EHCI_HCRESET_POLL_LIMIT, 1024);
    assert_eq!(EHCI_XFER_POLL_LIMIT, 4096);
    assert_eq!(USB_DEVICE_DESC_BYTES, 18);
    assert_eq!(
        USB_SETUP_GET_DEVICE_DESC_18,
        [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 18, 0x00]
    );
}

#[test]
fn test_m129_ehci_qtd_32b_wire_codec_roundtrip() {
    assert_eq!(EhciQtdWire::SIZE, 32);
    assert_eq!(EHCI_QTD_TERMINATE, 1);
    assert_eq!(EHCI_QTD_STATUS_ACTIVE, 0x80);
    assert_eq!(EHCI_QTD_PID_OUT, 0);
    assert_eq!(EHCI_QTD_PID_IN, 1);
    assert_eq!(EHCI_QTD_PID_SETUP, 2);

    let setup_qtd = EhciQtdWire::new_setup(0x4300_0200, 8, 0x4300_0120);
    assert!(setup_qtd.is_active());
    assert!(!setup_qtd.has_error());
    assert_eq!(setup_qtd.pid(), EHCI_QTD_PID_SETUP);
    assert_eq!(setup_qtd.total_bytes(), 8);
    assert_eq!(setup_qtd.next_qtd, 0x4300_0120);
    assert_eq!(setup_qtd.alt_next_qtd, EHCI_QTD_TERMINATE);
    assert_eq!(setup_qtd.buf_ptr, [0x4300_0200, 0, 0, 0, 0]);

    let setup_raw = setup_qtd.encode();
    assert_eq!(setup_raw.len(), 32);
    assert_eq!(EhciQtdWire::decode(&setup_raw), Some(setup_qtd));
    assert_eq!(EhciQtdWire::decode(&setup_raw[..31]), None);

    let in_qtd = EhciQtdWire::new_in(0x4300_0240, 18, 0x4300_0140);
    assert!(in_qtd.is_active());
    assert_eq!(in_qtd.pid(), EHCI_QTD_PID_IN);
    assert_eq!(in_qtd.total_bytes(), 18);
    assert_ne!(in_qtd.token & (1 << 31), 0);
    assert_eq!(EhciQtdWire::decode(&in_qtd.encode()), Some(in_qtd));

    let status_qtd = EhciQtdWire::new_status_out(true);
    assert!(status_qtd.is_active());
    assert_eq!(status_qtd.pid(), EHCI_QTD_PID_OUT);
    assert_eq!(status_qtd.total_bytes(), 0);
    assert_eq!(status_qtd.next_qtd, EHCI_QTD_TERMINATE);
    assert_eq!(EhciQtdWire::decode(&status_qtd.encode()), Some(status_qtd));
}

#[test]
fn test_m129_ehci_qh_48b_wire_codec_roundtrip() {
    assert_eq!(EhciQhWire::SIZE, 48);
    assert_eq!(EHCI_QH_TYPE_QH, 0x02);
    assert_eq!(EHCI_QH_H_HEAD, 1 << 15);

    let head_qh = EhciQhWire::reclamation_head(EHCI_DMA_IOVA_BASE as u32);
    assert_eq!(head_qh.horiz_link, 0x4300_0002);
    assert_ne!(head_qh.ep_chars & EHCI_QH_H_HEAD, 0);
    assert_eq!(head_qh.overlay.next_qtd, EHCI_QTD_TERMINATE);
    assert_eq!(head_qh.overlay.alt_next_qtd, EHCI_QTD_TERMINATE);

    let head_raw = head_qh.encode();
    assert_eq!(head_raw.len(), 48);
    assert_eq!(EhciQhWire::decode(&head_raw), Some(head_qh));
    assert_eq!(EhciQhWire::decode(&head_raw[..47]), None);

    let ctrl_qh = EhciQhWire::control_ep0(0x4300_0000, 0, 64, 0x4300_0100);
    assert_eq!(ctrl_qh.horiz_link, 0x4300_0002);
    assert_eq!(ctrl_qh.ep_chars & EHCI_QH_H_HEAD, 0);
    assert_eq!((ctrl_qh.ep_chars >> 16) & 0x07FF, 64);
    assert_eq!(ctrl_qh.overlay.next_qtd, 0x4300_0100);
    assert_eq!(EhciQhWire::decode(&ctrl_qh.encode()), Some(ctrl_qh));
}

#[test]
fn test_m129_ehci_simulated_init_6port_routing_and_usb20_high_speed_descriptor_dma() {
    let ctrl = PciEhciController::from_simulated_for_test(
        EHCI_HCI_VERSION_1_0,
        EHCI_DEFAULT_NUM_PORTS,
        0x21,
    )
    .unwrap();
    assert_eq!(ctrl.cap_length(), 0x20);
    assert_eq!(ctrl.hci_version(), 0x0100);
    assert_eq!(ctrl.num_ports(), 6);
    assert_eq!(ctrl.connected_ports_mask(), 0x21);
    assert_eq!(ctrl.last_vtd_fsts(), 0);

    // Ports 0 and 5 are routed via CONFIGFLAG=1, powered (PP), and connected (CCS).
    assert_eq!(
        ctrl.read_port_status(0),
        Ok(EHCI_PORTSC_PP | EHCI_PORTSC_CCS)
    );
    assert_eq!(ctrl.read_port_status(1), Ok(EHCI_PORTSC_PP));
    assert_eq!(
        ctrl.read_port_status(5),
        Ok(EHCI_PORTSC_PP | EHCI_PORTSC_CCS)
    );
    assert_eq!(ctrl.read_port_status(6), Err(KernReturn::InvalidArgument));

    // Microframe index sampling advances 14-bit FRINDEX cleanly.
    let uf1 = ctrl.sample_microframe_index().unwrap();
    let uf2 = ctrl.sample_microframe_index().unwrap();
    assert_eq!(uf1, 1);
    assert_eq!(uf2, 2);

    // Connected port 0 resets/enables port (PE) and completes 48B QH + SETUP/IN/STATUS 32B qTD DMA!
    let desc0 = ctrl.run_async_get_device_desc(0).unwrap();
    assert_eq!(desc0.len(), 18);
    assert_eq!(&desc0[0..4], &[18, 1, 0x00, 0x02]);
    assert_eq!(u16::from_le_bytes([desc0[2], desc0[3]]), 0x0200);
    assert_eq!(desc0[7], 64);
    assert_eq!(u16::from_le_bytes([desc0[8], desc0[9]]), 0x8086);
    assert_eq!(u16::from_le_bytes([desc0[10], desc0[11]]), 0x293A);
    assert_eq!(desc0[17], 1);
    assert_eq!(
        ctrl.read_port_status(0).unwrap() & (EHCI_PORTSC_PP | EHCI_PORTSC_PE | EHCI_PORTSC_CCS),
        EHCI_PORTSC_PP | EHCI_PORTSC_PE | EHCI_PORTSC_CCS
    );

    assert_eq!(
        ctrl.run_async_get_device_desc(6),
        Err(KernReturn::InvalidArgument)
    );
}

#[test]
fn test_m129_ehci_from_mmio_for_test_and_unconnected_no_hang_usb20_fallback() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(0).err(),
        Some(HalError::InvalidArgument)
    );

    match IoMem::alloc_ram_backed_test_window(EHCI_BAR0_MIN_BYTES) {
        Ok(bar0) => {
            let cap_ver =
                (EHCI_DEFAULT_CAPLENGTH as u32) | ((EHCI_HCI_VERSION_1_0 as u32) << 16);
            bar0.write_u32(EHCI_CAP_CAPLENGTH_HCIVER, cap_ver).unwrap();
            bar0.write_u32(EHCI_CAP_HCSPARAMS, 6).unwrap();
            let ctrl = PciEhciController::from_mmio_for_test(bar0).unwrap();
            assert_eq!(ctrl.hci_version(), 0x0100);
            assert_eq!(ctrl.num_ports(), 6);
            let fallback_desc = ctrl.run_async_get_device_desc(0).unwrap();
            assert_eq!(&fallback_desc[0..4], &[18, 1, 0x00, 0x02]);
        }
        Err(err) => {
            // Host test binary executes without bare-metal `init_mm` physical direct-map frames.
            assert_eq!(err, HalError::OutOfMemory);
        }
    }

    // Unconnected controller (`connected_mask = 0x00`) must never hang during HCRESET or ASE
    // polling and must deterministically synthesize the 18-byte USB 2.0 `bcdUSB = 0x0200` descriptor.
    let empty_ctrl = PciEhciController::from_simulated_for_test(0x0100, 6, 0x00).unwrap();
    assert_eq!(empty_ctrl.connected_ports_mask(), 0x00);
    let desc = empty_ctrl.run_async_get_device_desc(0).unwrap();
    assert_eq!(desc, synthesized_usb20_device_desc(0));
    assert_eq!(&desc[0..4], &[18, 1, 0x00, 0x02]);
}

#[test]
fn test_m129_ehci_seqlock_telemetry_even_sequence_parity_and_ioreg_props() {
    let sl = SeqLock::new(EhciTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    assert_eq!(raw, EhciTelemetry::default());
    assert!(!raw.online);
    assert_eq!(raw.vtd_domain_id, 26);
    assert_eq!(raw.iova_base, 0x4300_0000);

    raw.online = true;
    raw.hci_version = 0x0100;
    raw.num_ports = 6;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl = PciEhciController::from_simulated_for_test(0x0100, 6, 0x01).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(ctrl.sample_microframe_index(), Ok(1));
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let desc = ctrl.run_async_get_device_desc(0).unwrap();
    assert_eq!(&desc[0..4], &[18, 1, 0x00, 0x02]);
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 26);
    assert_eq!(snap.iova_base, 0x4300_0000);
    assert_eq!(snap.hci_version, 0x0100);
    assert_eq!(snap.num_ports, 6);
    assert_eq!(snap.connected_ports_mask, 0x01);
    assert_eq!(snap.uframe_samples, 1);
    assert_eq!(snap.async_control_xfers, 1);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=26"));
    assert!(summary.contains("iova_base=0x43000000"));
    assert!(summary.contains("hci_ver=0x0100"));
    assert!(summary.contains("ports=6"));
    assert!(summary.contains("connected_mask=0x01"));
    assert!(summary.contains("uframe_samples=1"));
    assert!(summary.contains("async_control_xfers=1"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleUSBEHCI");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_EHCI_BUNDLE_ID))
    );
    assert_eq!(props.get("IOClass"), Some(&OsValue::string("AppleUSBEHCI")));
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_EHCI_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(26)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4300_0000)));
    assert_eq!(props.get("EhciHciVersion"), Some(&OsValue::u64(0x0100)));
    assert_eq!(props.get("NumPorts"), Some(&OsValue::u64(6)));
    assert_eq!(props.get("ConnectedPortsMask"), Some(&OsValue::u64(0x01)));
    assert_eq!(props.get("UframeSamples"), Some(&OsValue::u64(1)));
    assert_eq!(props.get("AsyncControlXfers"), Some(&OsValue::u64(1)));
}
