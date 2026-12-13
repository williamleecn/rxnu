//! Stage M124 (`v23.4.0`) — `drv-pci-ohci` Apple KeyLargo / Intrepid USB 1.1 OHCI (`106b:003f`,
//! Class `0x0c03` `prog_if = 0x10`, Intel VT-d Domain `25`, `IOVA = 0x4200_0000`, BAR0 `256B`
//! OHCI Rev 1.0a MMIO), `OhciHccaWire` (256B) & `OhciEdWire` / `OhciTdWire` (16B) Wire Codecs,
//! `from_mmio_for_test` & `from_simulated_for_test` Bounded Non-Hanging Init + 18-Byte USB 1.1
//! Device Descriptor Control Transfer Probe, and `SeqLock<OhciTelemetry>` Parity Suite.

#![forbid(unsafe_code)]

use drv_pci_ohci::{
    synthesized_usb11_device_desc, OhciEdWire, OhciHccaWire, OhciTdWire, OhciTelemetry,
    PciOhciController, IOREG_OHCI_BUNDLE_ID, IOREG_OHCI_CLASS, IOREG_OHCI_DRIVER_NAME,
    IOREG_OHCI_TRANSPORT, OHCI_BAR0_INDEX, OHCI_BAR0_MIN_BYTES, OHCI_CMD_CLF, OHCI_CMD_HCR,
    OHCI_CTRL_CLE, OHCI_CTRL_HCFS_MASK, OHCI_CTRL_HCFS_OPERATIONAL, OHCI_CTRL_HCFS_RESET,
    OHCI_CTRL_PLE, OHCI_DEFAULT_NUM_PORTS, OHCI_DMA_CTRL_ED_OFFSET, OHCI_DMA_DATA_BUF_OFFSET,
    OHCI_DMA_HCCA_OFFSET, OHCI_DMA_IOVA_BASE, OHCI_DMA_PAGE_BYTES, OHCI_DMA_SETUP_PKT_OFFSET,
    OHCI_DMA_TD_DATA_OFFSET, OHCI_DMA_TD_SETUP_OFFSET, OHCI_DMA_TD_STATUS_OFFSET,
    OHCI_FM_INTERVAL_DEFAULT, OHCI_HCCA_BYTES, OHCI_HCCA_DONE_HEAD_OFFSET,
    OHCI_HCCA_FRAME_NUM_OFFSET, OHCI_HCR_POLL_LIMIT, OHCI_INTR_RHSC, OHCI_INTR_SF, OHCI_INTR_WDH,
    OHCI_PCI_CLASS, OHCI_PCI_DEVICE_ID, OHCI_PCI_MATCH_RULES, OHCI_PCI_PROG_IF, OHCI_PCI_SUBCLASS,
    OHCI_PCI_VENDOR_ID, OHCI_PERIODIC_START_DEFAULT, OHCI_REG_BULK_HEAD_ED, OHCI_REG_CMD_STATUS,
    OHCI_REG_CONTROL, OHCI_REG_CONTROL_HEAD_ED, OHCI_REG_DONE_HEAD, OHCI_REG_FM_INTERVAL,
    OHCI_REG_FM_NUMBER, OHCI_REG_HCCA, OHCI_REG_INTR_DISABLE, OHCI_REG_INTR_ENABLE,
    OHCI_REG_INTR_STATUS, OHCI_REG_PERIODIC_START, OHCI_REG_REVISION, OHCI_REG_RH_DESC_A,
    OHCI_REG_RH_PORT_STATUS0, OHCI_REG_RH_STATUS, OHCI_REVISION_1_0, OHCI_RHPS_CCS, OHCI_RHPS_PES,
    OHCI_RHPS_PPS, OHCI_RHPS_PRS, OHCI_RHS_LPSC, OHCI_TD_CC_NOT_ACCESSED, OHCI_TD_CC_NO_ERROR,
    OHCI_TD_CC_SHIFT, OHCI_TD_DP_IN, OHCI_TD_DP_OUT, OHCI_TD_DP_SETUP, OHCI_XFER_POLL_LIMIT,
    USB_DEVICE_DESC_BYTES, USB_SETUP_GET_DEVICE_DESC_18, VTD_OHCI_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m124_ohci_apple_pci_match_rule_and_vtd_domain25_constants() {
    assert_eq!(OHCI_PCI_VENDOR_ID, 0x106B);
    assert_eq!(OHCI_PCI_DEVICE_ID, 0x003F);
    assert_eq!(OHCI_PCI_CLASS, 0x0C);
    assert_eq!(OHCI_PCI_SUBCLASS, 0x03);
    assert_eq!(OHCI_PCI_PROG_IF, 0x10);

    assert_eq!(OHCI_PCI_MATCH_RULES.len(), 1);
    assert_eq!(OHCI_PCI_MATCH_RULES[0].vendor_id, Some(0x106B));
    assert_eq!(OHCI_PCI_MATCH_RULES[0].device_id, Some(0x003F));
    assert_eq!(OHCI_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(OHCI_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(OHCI_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_OHCI_DOMAIN_ID, 25);
    assert_eq!(OHCI_DMA_IOVA_BASE, 0x0000_0000_4200_0000);
    assert!(OHCI_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(OHCI_DMA_IOVA_BASE & 0xFF, 0);
    assert_eq!(OHCI_DMA_PAGE_BYTES, 4096);
    assert_eq!(OHCI_BAR0_INDEX, 0);
    assert_eq!(OHCI_BAR0_MIN_BYTES, 256);

    assert_eq!(IOREG_OHCI_CLASS, "AppleUSBOHCI");
    assert_eq!(IOREG_OHCI_DRIVER_NAME, "drv-pci-ohci");
    assert_eq!(IOREG_OHCI_BUNDLE_ID, "com.rxnu.driver.AppleUSBOHCI");
    assert_eq!(IOREG_OHCI_TRANSPORT, "PCIe-MMIO-DMA-OHCI");
}

#[test]
fn test_m124_ohci_bar0_register_offsets_and_dma_page_layout() {
    assert_eq!(OHCI_REG_REVISION, 0x00);
    assert_eq!(OHCI_REVISION_1_0, 0x10);
    assert_eq!(OHCI_REG_CONTROL, 0x04);
    assert_eq!(OHCI_CTRL_HCFS_MASK, 0xC0);
    assert_eq!(OHCI_CTRL_HCFS_RESET, 0x00);
    assert_eq!(OHCI_CTRL_HCFS_OPERATIONAL, 0x80);
    assert_eq!(OHCI_CTRL_CLE, 0x10);
    assert_eq!(OHCI_CTRL_PLE, 0x04);

    assert_eq!(OHCI_REG_CMD_STATUS, 0x08);
    assert_eq!(OHCI_CMD_HCR, 0x01);
    assert_eq!(OHCI_CMD_CLF, 0x02);

    assert_eq!(OHCI_REG_INTR_STATUS, 0x0C);
    assert_eq!(OHCI_INTR_WDH, 0x02);
    assert_eq!(OHCI_INTR_SF, 0x04);
    assert_eq!(OHCI_INTR_RHSC, 0x40);
    assert_eq!(OHCI_REG_INTR_ENABLE, 0x10);
    assert_eq!(OHCI_REG_INTR_DISABLE, 0x14);

    assert_eq!(OHCI_REG_HCCA, 0x18);
    assert_eq!(OHCI_REG_CONTROL_HEAD_ED, 0x20);
    assert_eq!(OHCI_REG_BULK_HEAD_ED, 0x28);
    assert_eq!(OHCI_REG_DONE_HEAD, 0x30);
    assert_eq!(OHCI_REG_FM_INTERVAL, 0x34);
    assert_eq!(OHCI_FM_INTERVAL_DEFAULT, 0x2778_2EDF);
    assert_eq!(OHCI_REG_FM_NUMBER, 0x3C);
    assert_eq!(OHCI_REG_PERIODIC_START, 0x40);
    assert_eq!(OHCI_PERIODIC_START_DEFAULT, 0x0000_2A2F);

    assert_eq!(OHCI_REG_RH_DESC_A, 0x48);
    assert_eq!(OHCI_DEFAULT_NUM_PORTS, 3);
    assert_eq!(OHCI_REG_RH_STATUS, 0x50);
    assert_eq!(OHCI_RHS_LPSC, 0x0001_0000);
    assert_eq!(OHCI_REG_RH_PORT_STATUS0, 0x54);
    assert_eq!(OHCI_RHPS_CCS, 0x01);
    assert_eq!(OHCI_RHPS_PES, 0x02);
    assert_eq!(OHCI_RHPS_PRS, 0x10);
    assert_eq!(OHCI_RHPS_PPS, 0x100);

    assert_eq!(OHCI_DMA_HCCA_OFFSET, 0x000);
    assert_eq!(OHCI_HCCA_BYTES, 256);
    assert_eq!(OHCI_HCCA_FRAME_NUM_OFFSET, 0x80);
    assert_eq!(OHCI_HCCA_DONE_HEAD_OFFSET, 0x84);
    assert_eq!(OHCI_DMA_CTRL_ED_OFFSET, 0x100);
    assert_eq!(OHCI_DMA_TD_SETUP_OFFSET, 0x140);
    assert_eq!(OHCI_DMA_TD_DATA_OFFSET, 0x160);
    assert_eq!(OHCI_DMA_TD_STATUS_OFFSET, 0x180);
    assert_eq!(OHCI_DMA_SETUP_PKT_OFFSET, 0x200);
    assert_eq!(OHCI_DMA_DATA_BUF_OFFSET, 0x208);
    assert_eq!(OHCI_HCR_POLL_LIMIT, 1024);
    assert_eq!(OHCI_XFER_POLL_LIMIT, 4096);
    assert_eq!(USB_DEVICE_DESC_BYTES, 18);
    assert_eq!(
        USB_SETUP_GET_DEVICE_DESC_18,
        [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 18, 0x00]
    );
}

#[test]
fn test_m124_ohci_hcca_ed_td_wire_codecs_roundtrip() {
    let mut hcca = OhciHccaWire::zeroed();
    assert_eq!(OhciHccaWire::SIZE, 256);
    hcca.intr_table[0] = 0x4200_0100;
    hcca.intr_table[31] = 0x4200_01F0;
    hcca.frame_number = 0x1357;
    hcca.pad1 = 0;
    hcca.done_head = 0x4200_0180;
    hcca.reserved[119] = 0xA5;

    let hcca_bytes = hcca.encode();
    assert_eq!(hcca_bytes.len(), 256);
    assert_eq!(
        u16::from_le_bytes([hcca_bytes[0x80], hcca_bytes[0x81]]),
        0x1357
    );
    assert_eq!(
        u32::from_le_bytes([
            hcca_bytes[0x84],
            hcca_bytes[0x85],
            hcca_bytes[0x86],
            hcca_bytes[0x87]
        ]),
        0x4200_0180
    );
    assert_eq!(OhciHccaWire::decode(&hcca_bytes), Some(hcca));
    assert_eq!(OhciHccaWire::decode(&hcca_bytes[..255]), None);

    let ed = OhciEdWire::control_ep0(0, false, 64, 0x4200_0140, 0x4200_01A0);
    assert_eq!(OhciEdWire::SIZE, 16);
    assert_eq!(ed.control, 64u32 << 16);
    assert_eq!(ed.head_p, 0x4200_0140);
    assert_eq!(ed.tail_p, 0x4200_01A0);
    assert_eq!(ed.next_ed, 0);
    let ed_bytes = ed.encode();
    assert_eq!(ed_bytes.len(), 16);
    assert_eq!(OhciEdWire::decode(&ed_bytes), Some(ed));
    assert_eq!(OhciEdWire::decode(&ed_bytes[..15]), None);

    assert_eq!(OHCI_TD_DP_SETUP, 0);
    assert_eq!(OHCI_TD_DP_OUT, 1);
    assert_eq!(OHCI_TD_DP_IN, 2);
    assert_eq!(OHCI_TD_CC_SHIFT, 28);
    assert_eq!(OHCI_TD_CC_NO_ERROR, 0);
    assert_eq!(OHCI_TD_CC_NOT_ACCESSED, 0xF);

    let td_setup = OhciTdWire::new_setup(0x4200_0200, 8, 0x4200_0160);
    assert_eq!(OhciTdWire::SIZE, 16);
    assert_eq!(td_setup.cbp, 0x4200_0200);
    assert_eq!(td_setup.be, 0x4200_0207);
    assert_eq!(td_setup.next_td, 0x4200_0160);
    assert_eq!(td_setup.condition_code(), 0x0F);
    let td_bytes = td_setup.encode();
    assert_eq!(OhciTdWire::decode(&td_bytes), Some(td_setup));
    assert_eq!(OhciTdWire::decode(&td_bytes[..12]), None);

    let td_in = OhciTdWire::new_in(0x4200_0208, 18, 0x4200_0180);
    assert_eq!(td_in.cbp, 0x4200_0208);
    assert_eq!(td_in.be, 0x4200_0219);
    assert_eq!(OhciTdWire::decode(&td_in.encode()), Some(td_in));

    let td_status = OhciTdWire::new_status_out(0x4200_01A0);
    assert_eq!(td_status.cbp, 0);
    assert_eq!(td_status.be, 0);
    assert_eq!(OhciTdWire::decode(&td_status.encode()), Some(td_status));
}

#[test]
fn test_m124_ohci_simulated_init_port_scan_and_18b_device_descriptor_dma() {
    let ctrl =
        PciOhciController::from_simulated_for_test(OHCI_REVISION_1_0, OHCI_DEFAULT_NUM_PORTS, 0x05)
            .unwrap();
    assert_eq!(ctrl.revision(), 0x10);
    assert_eq!(ctrl.num_ports(), 3);
    assert_eq!(ctrl.connected_ports_mask(), 0x05);
    assert_eq!(ctrl.last_vtd_fsts(), 0);

    // Ports 0 and 2 are connected + global-powered; Port 1 is powered without connection.
    assert_eq!(
        ctrl.read_port_status(0),
        Ok(OHCI_RHPS_PPS | OHCI_RHPS_CCS)
    );
    assert_eq!(ctrl.read_port_status(1), Ok(OHCI_RHPS_PPS));
    assert_eq!(
        ctrl.read_port_status(2),
        Ok(OHCI_RHPS_PPS | OHCI_RHPS_CCS)
    );
    assert_eq!(ctrl.read_port_status(3), Err(KernReturn::InvalidArgument));

    // Frame sampling advances HcFmNumber + HCCA[0x80] cleanly.
    let f1 = ctrl.sample_frame_number().unwrap();
    let f2 = ctrl.sample_frame_number().unwrap();
    assert_eq!(f1, 1);
    assert_eq!(f2, 2);

    // Connected port 0 resets/enables port and completes ED + SETUP/IN/OUT TD DMA probe!
    let desc0 = ctrl.run_control_get_device_desc(0).unwrap();
    assert_eq!(desc0.len(), 18);
    assert_eq!(&desc0[0..4], &[18, 1, 0x10, 0x01]);
    assert_eq!(desc0[7], 64);
    assert_eq!(u16::from_le_bytes([desc0[8], desc0[9]]), 0x106B);
    assert_eq!(u16::from_le_bytes([desc0[10], desc0[11]]), 0x003F);
    assert_eq!(desc0[17], 1);
    assert_eq!(
        ctrl.read_port_status(0).unwrap() & (OHCI_RHPS_PPS | OHCI_RHPS_PES | OHCI_RHPS_CCS),
        OHCI_RHPS_PPS | OHCI_RHPS_PES | OHCI_RHPS_CCS
    );

    assert_eq!(
        ctrl.run_control_get_device_desc(9),
        Err(KernReturn::InvalidArgument)
    );
}

#[test]
fn test_m124_ohci_from_mmio_for_test_and_unconnected_no_hang_fallback() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(0).err(),
        Some(HalError::InvalidArgument)
    );

    match IoMem::alloc_ram_backed_test_window(OHCI_BAR0_MIN_BYTES) {
        Ok(bar0) => {
            bar0.write_u32(OHCI_REG_REVISION, OHCI_REVISION_1_0 as u32)
                .unwrap();
            bar0.write_u32(OHCI_REG_RH_DESC_A, 3).unwrap();
            let ctrl = PciOhciController::from_mmio_for_test(bar0).unwrap();
            assert_eq!(ctrl.revision(), 0x10);
            assert_eq!(ctrl.num_ports(), 3);
            let fallback_desc = ctrl.run_control_get_device_desc(0).unwrap();
            assert_eq!(&fallback_desc[0..4], &[18, 1, 0x10, 0x01]);
        }
        Err(err) => {
            // Host test binary executes without bare-metal `init_mm` physical direct-map frames.
            assert_eq!(err, HalError::OutOfMemory);
        }
    }

    // Unconnected controller (`connected_mask = 0x00`) must never hang during HCR or CLF polling
    // and must deterministically synthesize the 18-byte USB 1.1 descriptor.
    let empty_ctrl = PciOhciController::from_simulated_for_test(0x10, 3, 0x00).unwrap();
    assert_eq!(empty_ctrl.connected_ports_mask(), 0x00);
    let desc = empty_ctrl.run_control_get_device_desc(0).unwrap();
    assert_eq!(desc, synthesized_usb11_device_desc(0));
    assert_eq!(&desc[0..4], &[18, 1, 0x10, 0x01]);
}

#[test]
fn test_m124_ohci_seqlock_telemetry_even_sequence_parity_and_ioreg_props() {
    let sl = SeqLock::new(OhciTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    assert_eq!(raw, OhciTelemetry::default());
    assert!(!raw.online);
    assert_eq!(raw.vtd_domain_id, 25);
    assert_eq!(raw.iova_base, 0x4200_0000);

    raw.online = true;
    raw.revision = 0x10;
    raw.num_ports = 3;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl = PciOhciController::from_simulated_for_test(0x10, 3, 0x01).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(ctrl.sample_frame_number(), Ok(1));
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let desc = ctrl.run_control_get_device_desc(0).unwrap();
    assert_eq!(&desc[0..4], &[18, 1, 0x10, 0x01]);
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 25);
    assert_eq!(snap.iova_base, 0x4200_0000);
    assert_eq!(snap.revision, 0x10);
    assert_eq!(snap.num_ports, 3);
    assert_eq!(snap.connected_ports_mask, 0x01);
    assert_eq!(snap.hcca_frame_samples, 1);
    assert_eq!(snap.control_xfers, 1);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=25"));
    assert!(summary.contains("iova_base=0x42000000"));
    assert!(summary.contains("rev=0x10"));
    assert!(summary.contains("ports=3"));
    assert!(summary.contains("connected_mask=0x01"));
    assert!(summary.contains("frame_samples=1"));
    assert!(summary.contains("control_xfers=1"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleUSBOHCI");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_OHCI_BUNDLE_ID))
    );
    assert_eq!(props.get("IOClass"), Some(&OsValue::string("AppleUSBOHCI")));
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_OHCI_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(25)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4200_0000)));
    assert_eq!(props.get("OhciRevision"), Some(&OsValue::u64(0x10)));
    assert_eq!(props.get("NumPorts"), Some(&OsValue::u64(3)));
    assert_eq!(props.get("ConnectedPortsMask"), Some(&OsValue::u64(0x01)));
    assert_eq!(props.get("HccaFrameSamples"), Some(&OsValue::u64(1)));
    assert_eq!(props.get("ControlXfers"), Some(&OsValue::u64(1)));
}
