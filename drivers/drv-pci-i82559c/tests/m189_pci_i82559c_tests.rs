//! Stage M189 (`v36.4.0`, Phase XXXVIII) — `drv-pci-i82559c` Secondary PCIe `Bus 5` (`05:00.0`
//! behind `00:1e.4` `pcie-root-port` `rp5` `1b36:000c`) Intel `82559C` PRO/100+ Fast Ethernet
//! Controller / Darwin `AppleIntel8255x` (`i82559c` `8086:1229` `en5`, Intel VT-d Domain `38`,
//! `IOVA = 0x4F00_0000`, `BAR0` `4 KiB` SCB CSR MMIO + `BAR2` `128 KiB` Flash + `4096B` Host
//! `IoMem` Parity + Live QEMU 7.2.22 `eepro100` Round-Trip) External Integration Suite.

#![forbid(unsafe_code)]

use drv_pci_i82559c::*;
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
    frame[28..32].copy_from_slice(&[10, 0, 8, 15]);
    frame[38..42].copy_from_slice(&[10, 0, 8, 2]);
    frame
}

#[test]
fn test_m189_01_exact_pci_match_rule_secondary_bus5_and_vtd_domain38_dma_layout() {
    assert_eq!(PCI_VENDOR_ID, 0x8086);
    assert_eq!(INTEL_PCI_VENDOR_ID, 0x8086);
    assert_eq!(I82559C_PCI_VENDOR_ID, 0x8086);
    assert_eq!(I82559C_PCI_DEVICE_ID, 0x1229);
    assert_eq!(I82559C_PCI_SUBSYSTEM_VENDOR_ID, 0x8086);
    assert_eq!(I82559C_PCI_SUBSYSTEM_ID, 0x0040);
    assert_eq!((I82559C_PCI_CLASS, I82559C_PCI_SUBCLASS, I82559C_PCI_PROG_IF), (0x02, 0x00, 0x00));
    assert_eq!(I82559C_PCI_REVISION_ID, 0x0C);

    assert_eq!((PCIE_ROOT_PORT_VENDOR_ID, PCIE_ROOT_PORT_DEVICE_ID), (0x1B36, 0x000C));
    assert_eq!((PCIE_ROOT_PORT_DEFAULT_DEV, PCIE_ROOT_PORT_RP5_FUNC), (0x1E, 0x04));
    assert_eq!(I82559C_SECONDARY_BUS_DEFAULT, 5);

    assert_eq!(I82559C_PCI_MATCH_RULES.len(), 1);
    assert_eq!(I82559C_PCI_MATCH_RULES[0].vendor_id, Some(0x8086));
    assert_eq!(I82559C_PCI_MATCH_RULES[0].device_id, Some(0x1229));
    assert_eq!(I82559C_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(I82559C_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(I82559C_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_I82559C_DOMAIN_ID, 38);
    assert_eq!(I82559C_DMA_IOVA_BASE, 0x4F00_0000);
    assert!(I82559C_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(I82559C_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!((I82559C_DMA_PAGE_BYTES, I82559C_DMA_PAGES, I82559C_DMA_REGION_BYTES), (4096, 4, 16_384));
    assert_eq!(I82559C_SELFTEST_DMA_IOVA, 0x4F00_0000);
    assert_eq!(I82559C_CBL_DMA_IOVA, 0x4F00_1000);
    assert_eq!(I82559C_DUMP_DMA_IOVA, 0x4F00_2000);
    assert_eq!(I82559C_RFA_TX_DMA_IOVA, 0x4F00_3000);
    assert_eq!(I82559C_IFNAME, "en5");
    assert_eq!(I82559C_DEFAULT_MAC, [0x52, 0x54, 0x00, 0x80, 0x86, 0x29]);
    assert_eq!(IOREG_I82559C_CLASS, "AppleIntel8255xEthernet");
    assert_eq!(IOREG_I82559C_DRIVER_NAME, "drv-pci-i82559c");
    assert_eq!(IOREG_I82559C_BUNDLE_ID, "com.rxnu.driver.AppleIntel8255xEthernet");
}

#[test]
fn test_m189_02_scb_csr_bar0_4k_bar2_128k_flash_and_cu_ru_port_mdi_opcodes() {
    assert_eq!((I82559C_BAR0_MMIO_INDEX, I82559C_BAR1_PIO_INDEX, I82559C_BAR2_FLASH_INDEX), (0, 1, 2));
    assert_eq!((I82559C_BAR0_MMIO_BYTES, I82559C_BAR1_PIO_BYTES, I82559C_BAR2_FLASH_BYTES), (4096, 64, 131_072));
    assert_eq!((SCB_STATUS, SCB_ACK, SCB_CMD, SCB_INT_MASK), (0x00, 0x01, 0x02, 0x03));
    assert_eq!((SCB_POINTER, SCB_PORT, SCB_FLASH_CTRL, SCB_EEPROM_CTRL, SCB_MDI_CTRL), (0x04, 0x08, 0x0C, 0x0E, 0x10));
    assert_eq!((SCB_RX_DMA_BYTE_COUNT, SCB_GEN_CTRL, SCB_GEN_STATUS), (0x14, 0x1C, 0x1D));

    assert_eq!((PORT_SOFTWARE_RESET, PORT_SELFTEST, PORT_SELECTIVE_RESET, PORT_DUMP), (0, 1, 2, 3));
    assert_eq!((CU_START, CU_RESUME, CU_LOAD_DUMP_ADDR, CU_DUMP_STATS, CU_LOAD_BASE), (0x10, 0x20, 0x40, 0x50, 0x60));
    assert_eq!((RU_START, RU_RESUME, RU_ABORT, RU_LOAD_BASE, SCB_INT_MASK_M), (0x01, 0x02, 0x04, 0x06, 0x01));
    assert_eq!((MDI_OP_WRITE, MDI_OP_READ, MDI_READY), (1 << 26, 2 << 26, 1 << 28));
    assert_eq!((MDI_PHY_ADDR_DEFAULT, MII_REG_BMCR, MII_REG_BMSR, MII_BMSR_QEMU_DEFAULT), (1, 0, 1, 0x782D));

    assert_eq!((CMD_IA_SETUP_SUSPEND, CMD_IA_SETUP_EL), (0x4001, 0xC001));
    assert_eq!((CMD_CONFIGURE_EL, CMD_TRANSMIT_EL, CMD_DUMP_EL), (0x8002, 0x8004, 0x8006));
    assert_eq!((I82559C_DUMP_BUFFER_BYTES, I82559C_DUMP_REG_BYTES), (608, 596));
    assert_eq!(I82559C_DUMP_COMPLETE_MARKER, 0x0000_A005);
}

#[test]
fn test_m189_03_selftest_cbl_ia_setup_configure_dump_txcb_and_rxfd_wire_codecs() {
    let pending = SelfTestWire::pending();
    assert_eq!((pending.signature, pending.results), (0, 0xFFFF_FFFF));
    assert!(!pending.is_passed());
    let passed = SelfTestWire::passed(0xFFFF_FFFF);
    assert!(passed.is_passed());
    let st_raw = passed.encode();
    assert_eq!(SelfTestWire::decode(&st_raw), Some(passed));
    assert_eq!(SelfTestWire::decode(&st_raw[..15]), None);

    let ia = CmdIASetupWire::new_el(I82559C_DEFAULT_MAC);
    assert_eq!((ia.command, ia.link, ia.mac_addr), (0xC001, 0xFFFF_FFFF, I82559C_DEFAULT_MAC));
    let ia_raw = ia.encode();
    assert_eq!(CmdIASetupWire::decode(&ia_raw), Some(ia));
    assert_eq!(CmdIASetupWire::decode(&ia_raw[..15]), None);

    let cfg = CmdConfigureWire::new_default_el();
    assert_eq!((cfg.command, cfg.params[0]), (0x8002, 0x16));
    let cfg_raw = cfg.encode();
    assert_eq!(CmdConfigureWire::decode(&cfg_raw), Some(cfg));
    assert_eq!(CmdConfigureWire::decode(&cfg_raw[..31]), None);

    let dump = CmdDumpWire::new_el(0x4F00_2000);
    assert_eq!((dump.command, dump.buffer_addr), (0x8006, 0x4F00_2000));
    let dump_raw = dump.encode();
    assert_eq!(CmdDumpWire::decode(&dump_raw), Some(dump));
    assert_eq!(CmdDumpWire::decode(&dump_raw[..15]), None);

    let txcb = TxCbWire::new_simplified_el(64);
    assert_eq!((txcb.command, txcb.tbd_array_addr, txcb.inline_byte_len(), txcb.tbd_count), (0x8004, 0xFFFF_FFFF, 64, 0));
    assert!(txcb.is_eof());
    let tx_raw = txcb.encode();
    assert_eq!(TxCbWire::decode(&tx_raw), Some(txcb));
    assert_eq!(TxCbWire::decode(&tx_raw[..15]), None);

    let rxfd = RxFdWire::new_simplified_el(1536);
    assert_eq!((rxfd.command, rxfd.rx_buf_addr, rxfd.size, rxfd.received_len()), (CB_CMD_EL, 0xFFFF_FFFF, 1536, 0));
    let rx_raw = rxfd.encode();
    assert_eq!(RxFdWire::decode(&rx_raw), Some(rxfd));
    assert_eq!(RxFdWire::decode(&rx_raw[..15]), None);

    let mut frame = [0u8; I82559C_ETH_MAX_FRAME_BYTES];
    let cookie = 0x5258_4E55_8255_9C38u64;
    let flen = build_i82559c_probe_frame(I82559C_DEFAULT_MAC, 64, cookie, &mut frame).unwrap();
    assert_eq!(flen, 64);
    assert_eq!(extract_i82559c_probe_cookie(&frame[..flen]), Some(cookie));
    assert_eq!(extract_i82559c_probe_cookie(&frame[..20]), None);
}

#[test]
fn test_m189_04_simulated_bar0_init_93c46_eeprom_mii_bmsr_selftest_and_cbl_rfa_staging() {
    let ctrl = PciI82559cController::from_simulated_for_test(5).unwrap();
    assert_eq!(ctrl.bdf(), bus_pcie::PciBdf { bus: 5, device: 0, function: 0 });
    assert_eq!(ctrl.pci_bus(), 5);
    assert_eq!(ctrl.mac_addr(), I82559C_DEFAULT_MAC);
    assert_eq!(ctrl.link_speed_mbps(), 100);
    assert!(ctrl.is_link_up());
    assert_eq!((ctrl.bar0_len_bytes(), ctrl.bar2_flash_len_bytes()), (4096, 131_072));
    assert_eq!((ctrl.dma_iova_base(), ctrl.vtd_domain_id(), ctrl.cu_cmds_completed()), (0x4F00_0000, 38, 3));
    assert_eq!((ctrl.selftest_status(), ctrl.mdi_bmsr(), ctrl.last_vtd_fsts()), (0, MII_BMSR_QEMU_DEFAULT, 0));
    assert_ne!(ctrl.selftest_signature(), 0);
    assert!(ctrl.pci_device().is_none());
    assert_eq!(ctrl.read_pci_cfg_u32(0), Err(KernReturn::NotSupported));
    assert_eq!(ctrl.controller_info(), (5, I82559C_DEFAULT_MAC, 100, 4096, 0x4F00_0000));
    assert_eq!(ctrl.page_bus_addrs(), [0x4F00_0000, 0x4F00_1000, 0x4F00_2000, 0x4F00_3000]);

    let st_dma = ctrl.read_selftest_dma().unwrap();
    assert!(st_dma.is_passed());
    let ia_dma = ctrl.read_ia_setup_cb_dma().unwrap();
    assert_eq!((ia_dma.status, ia_dma.command, ia_dma.mac_addr), (CB_STATUS_DONE_OK, CMD_IA_SETUP_EL, I82559C_DEFAULT_MAC));
    let cfg_dma = ctrl.read_configure_cb_dma().unwrap();
    assert_eq!((cfg_dma.status, cfg_dma.command), (CB_STATUS_DONE_OK, CMD_CONFIGURE_EL));
    let dump_dma = ctrl.read_dump_cb_dma().unwrap();
    assert_eq!((dump_dma.command, dump_dma.buffer_addr), (CMD_DUMP_EL, 0x4F00_2000));
    assert_eq!(ctrl.read_dump_stats_u32(I82559C_STATS_DUMP_MARKER_OFFSET), Ok(I82559C_DUMP_COMPLETE_MARKER));
    assert_eq!(ctrl.read_dump_stats_u32(I82559C_CMD_DUMP_MARKER_OFFSET), Ok(I82559C_DUMP_COMPLETE_MARKER));
    assert_eq!(ctrl.read_rxfd_dma().unwrap().size, 1536);
    assert_eq!(ctrl.scb_status() & SCB_RUS_MASK, SCB_RUS_READY);
    assert_eq!(ctrl.read_csr_u8(SCB_INT_MASK), Ok(SCB_INT_MASK_M));
}

#[test]
fn test_m189_05_submit_dma_probe_op1_selftest_and_cu_dump_round_trip() {
    let ctrl = PciI82559cController::from_simulated_for_test(5).unwrap();
    let cookie1 = 0xCAFE_BABE_1890_0001u64;
    assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_SELFTEST_CU, 608, cookie1), Ok((0, 6, cookie1)));
    let cookie2 = 0xDEAD_BEEF_8086_1229u64;
    assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_SELFTEST_CU, 0, cookie2), Ok((0, 9, cookie2)));
    assert_eq!(ctrl.cu_cmds_completed(), 9);
    assert_eq!(ctrl.read_dump_stats_u32(I82559C_STATS_DUMP_MARKER_OFFSET), Ok(I82559C_DUMP_COMPLETE_MARKER));
}

#[test]
fn test_m189_06_submit_dma_probe_op2_cmd_transmit_cookie_echo_and_frame_sizes() {
    let ctrl = PciI82559cController::from_simulated_for_test(5).unwrap();
    let cases: [(u32, u16, u64); 5] = [
        (0, 64, 0x1111_2222_3333_4444),
        (32, 60, 0x5555_6666_7777_8888),
        (64, 64, 0x9999_AAAA_BBBB_CCCC),
        (256, 256, 0xDDDD_EEEE_FFFF_0189),
        (1518, 1518, 0x8086_1229_4F00_0038),
    ];

    let (mut expected_cu, mut expected_bytes) = (3u32, 0u64);
    for (req_len, expected_wire_len, cookie) in cases {
        expected_cu += 1;
        expected_bytes += expected_wire_len as u64;
        assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_TX_FRAME, req_len, cookie), Ok((0, expected_cu, cookie)));
        let txcb = ctrl.read_tx_cb_dma().unwrap();
        assert_eq!((txcb.status, txcb.command, txcb.inline_byte_len()), (CB_STATUS_DONE_OK, CMD_TRANSMIT_EL, expected_wire_len));
        let mut payload = [0u8; 64];
        assert_eq!(ctrl.read_tx_payload_dma(&mut payload), Ok(64));
        assert_eq!(extract_i82559c_probe_cookie(&payload), Some(cookie));
    }
    assert_eq!((ctrl.tx_packets(), ctrl.tx_bytes()), (5, expected_bytes));
    assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_SELFTEST_CU, 608, 0x42), Ok((0, expected_cu + 3, 0x42)));
    assert_eq!(ctrl.read_dump_stats_u32(0x00), Ok(5));
}

#[test]
fn test_m189_07_raw_ethernet_frame_tx_60b_wire_padding_and_64_packet_stress() {
    let ctrl = PciI82559cController::from_simulated_for_test(5).unwrap();
    let arp_42 = build_42b_arp_request(I82559C_DEFAULT_MAC);
    assert_eq!(ctrl.transmit_ethernet_frame(&arp_42), Ok(42));
    assert_eq!(ctrl.read_tx_cb_dma().unwrap().inline_byte_len(), 60);

    let mut staged = [0xAAu8; 60];
    assert_eq!(ctrl.read_tx_payload_dma(&mut staged), Ok(60));
    assert_eq!(&staged[..42], &arp_42[..]);
    assert_eq!(&staged[42..60], &[0u8; 18]);

    for idx in 0..64u64 {
        let cookie = 0xF00D_0000_0000_0000 | idx;
        assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_TX_FRAME, 64, cookie).unwrap().2, cookie);
    }
    assert_eq!((ctrl.tx_packets(), ctrl.tx_bytes()), (65, 42 + 64 * 64));
}

#[test]
fn test_m189_08_ram_backed_4096b_iomem_window_full_op1_and_op2_parity() {
    if let Ok(small_io) = IoMem::alloc_ram_backed_test_window(128) {
        assert_eq!(PciI82559cController::from_mmio_for_test(small_io).err(), Some(KernReturn::NotSupported));
    }
    match IoMem::alloc_ram_backed_test_window(I82559C_BAR0_MMIO_BYTES) {
        Ok(bar0) => {
            let ctrl = PciI82559cController::from_mmio_for_test(bar0).unwrap();
            assert_eq!(ctrl.controller_info(), (5, I82559C_DEFAULT_MAC, 100, 4096, 0x4F00_0000));
            let (c1, c2) = (0xABCD_EF01_2345_6789u64, 0x9876_5432_10FE_DCBAu64);
            assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_SELFTEST_CU, 64, c1), Ok((0, 6, c1)));
            assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_TX_FRAME, 96, c2), Ok((0, 7, c2)));
            assert_eq!(ctrl.read_dump_stats_u32(I82559C_STATS_DUMP_MARKER_OFFSET), Ok(I82559C_DUMP_COMPLETE_MARKER));
        }
        Err(err) => assert_eq!(err, HalError::OutOfMemory),
    }
}

#[test]
fn test_m189_09_custom_mac_10mbps_phy_and_zero_ff_mac_sanitization() {
    let custom_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let ctrl_10m = PciI82559cController::from_simulated_with_config_for_test(7, custom_mac, 10).unwrap();
    assert_eq!((ctrl_10m.pci_bus(), ctrl_10m.mac_addr(), ctrl_10m.link_speed_mbps()), (7, custom_mac, 10));
    assert!(ctrl_10m.is_link_up());

    let zero_ctrl = PciI82559cController::from_simulated_with_config_for_test(0, [0u8; 6], 0).unwrap();
    assert_eq!((zero_ctrl.pci_bus(), zero_ctrl.mac_addr(), zero_ctrl.link_speed_mbps()), (5, I82559C_DEFAULT_MAC, 100));
    let ff_ctrl = PciI82559cController::from_simulated_with_config_for_test(0, [0xFFu8; 6], 100).unwrap();
    assert_eq!(ff_ctrl.mac_addr(), I82559C_DEFAULT_MAC);
}

#[test]
fn test_m189_10_invalid_probe_ops_and_oob_payload_bounds_guards() {
    let ctrl = PciI82559cController::from_simulated_for_test(5).unwrap();
    assert_eq!(ctrl.submit_dma_probe(0, 64, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(3, 64, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(u32::MAX, 64, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_SELFTEST_CU, 4097, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_TX_FRAME, 1519, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.transmit_ethernet_frame(&[0u8; 13]), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.transmit_ethernet_frame(&[0u8; 1519]), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_dump_stats_u32(3), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_dump_stats_u32(I82559C_DUMP_BUFFER_BYTES), Err(KernReturn::InvalidArgument));
}

#[test]
fn test_m189_11_seqlock_even_sequence_parity_driver_trait_and_apple_intel_8255x_ioregistry() {
    let sl = SeqLock::new(I82559cTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    let mut t0 = sl.read();
    t0.online = true;
    sl.write(t0);
    assert_eq!(sl.sequence(), 2);

    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = PciI82559cDriver::new(std::sync::Arc::new(vtd));
        assert_eq!(drv.driver_name(), "drv-pci-i82559c");
        assert_eq!(drv.bundle_id(), "com.rxnu.driver.AppleIntel8255xEthernet");
        assert_eq!(drv.match_rules().len(), 1);
        assert!(drv.controller().is_none());
    }

    let ctrl = PciI82559cController::from_simulated_for_test(5).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_SELFTEST_CU, 64, 0x77), Ok((0, 6, 0x77)));
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.submit_dma_probe(I82559C_PROBE_OP_TX_FRAME, 64, 0x88), Ok((0, 7, 0x88)));
    assert_eq!(ctrl.telemetry_sequence(), 4);

    let summary = ctrl.format_summary();
    for needle in ["online=1", "ifname=en5", "vtd_domain=38", "pci_bus=5", "iova_base=0x4f000000", "bar0_bytes=4096", "speed_mbps=100", "mac=52:54:00:80:86:29", "cu_cmds=7", "seqlock_seq=4"] {
        assert!(summary.contains(needle), "missing {needle} in {summary}");
    }

    assert_eq!(ctrl.class_name(), "AppleIntel8255xEthernet");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(props.get("IOClass"), Some(&OsValue::string("AppleIntel8255xEthernet")));
    assert_eq!(props.get("BSD Name"), Some(&OsValue::string("en5")));
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(38)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4F00_0000)));
    assert_eq!(props.get("PciSecondaryBus"), Some(&OsValue::u64(5)));
    assert_eq!(props.get("Bar0LenBytes"), Some(&OsValue::u64(4096)));
    assert_eq!(props.get("Bar2FlashLenBytes"), Some(&OsValue::u64(131_072)));
    assert_eq!(props.get("LinkSpeedMbps"), Some(&OsValue::u64(100)));
    assert_eq!(props.get("IOMACAddress"), Some(&OsValue::Data(I82559C_DEFAULT_MAC.to_vec())));
    assert_eq!(props.get("SelfTestStatus"), Some(&OsValue::u64(0)));
    assert_eq!(props.get("CuCmdsCompleted"), Some(&OsValue::u64(7)));
}

#[test]
fn test_m189_12_live_qemu_7_2_22_i82559c_vtd_domain38_selftest_and_cu_round_trip() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    let Ok(mut child) = Command::new("qemu-system-x86_64")
        .args([
            "-M", "q35,kernel-irqchip=split",
            "-device", "intel-iommu,intremap=off",
            "-device", "pcie-root-port,id=rp5,port=5,chassis=5,slot=5,bus=pcie.0,addr=0x1e.4",
            "-netdev", "user,id=fxp_net0,net=10.0.8.0/24",
            "-device", "i82559c,id=fxp0,netdev=fxp_net0,mac=52:54:00:80:86:29,bus=rp5,romfile=",
            "-display", "none", "-qtest", "stdio", "-monitor", "none",
        ])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn()
    else { return };

    let cfg_addr = |b: u32, d: u32, f: u32, o: u32| 0x8000_0000 | (b << 16) | (d << 11) | (f << 8) | (o & 0xFC);
    let mut cmds: Vec<String> = Vec::new();
    let mut pci_writel = |b: u32, d: u32, f: u32, o: u32, v: u32| {
        cmds.push(format!("outl 0xcf8 0x{:x}", cfg_addr(b, d, f, o)));
        cmds.push(format!("outl 0xcfc 0x{:x}", v));
    };
    let write_bytes = |cmds: &mut Vec<String>, base_pa: u32, bytes: &[u8]| {
        for (i, &b) in bytes.iter().enumerate() { cmds.push(format!("writeb 0x{:x} 0x{:02x}", base_pa + (i as u32), b)); }
    };
    let write_qword = |cmds: &mut Vec<String>, pa: u32, val: u64| {
        cmds.push(format!("writel 0x{:x} 0x{:x}", pa, val as u32));
        cmds.push(format!("writel 0x{:x} 0x{:x}", pa + 4, (val >> 32) as u32));
    };

    pci_writel(0, 0x1E, 4, 0x18, 0x0005_0500);
    pci_writel(0, 0x1E, 4, 0x20, 0xFAFF_FA80);
    pci_writel(0, 0x1E, 4, 0x24, 0xFA7F_FA00);
    pci_writel(0, 0x1E, 4, 0x28, 0);
    pci_writel(0, 0x1E, 4, 0x2C, 0);
    pci_writel(0, 0x1E, 4, 0x04, 0x0000_0007);
    pci_writel(5, 0, 0, 0x10, 0xFA00_0000);
    pci_writel(5, 0, 0, 0x18, 0xFA80_0000);
    pci_writel(5, 0, 0, 0x04, 0x0000_0006);

    write_qword(&mut cmds, 0x20_2000 + 8, 0x20_3000 | 0x3);
    write_qword(&mut cmds, 0x20_3000 + 0x78 * 8, 0x20_4000 | 0x3);
    for pg in 0..4u32 { write_qword(&mut cmds, 0x20_4000 + pg * 8, ((0x30_0000 + pg * 0x1000) as u64) | 0x3); }
    write_qword(&mut cmds, 0x20_1000, 0x20_2000 | 0x1);
    write_qword(&mut cmds, 0x20_1008, ((VTD_I82559C_DOMAIN_ID as u64) << 8) | 0x1);
    write_qword(&mut cmds, 0x20_0000 + 5 * 16, 0x20_1000 | 0x1);
    write_qword(&mut cmds, 0x20_0000 + 5 * 16 + 8, 0);
    write_qword(&mut cmds, 0xFED9_0020, 0x20_0000);
    cmds.extend(["writel 0xfed90018 0x40000000".into(), "writel 0xfed90018 0x80000000".into(), "writel 0xfa000008 0x0".into()]);

    write_bytes(&mut cmds, 0x30_0000, &SelfTestWire::pending().encode());
    cmds.push(format!("writel 0xfa000008 0x{:x}", (I82559C_SELFTEST_DMA_IOVA as u32) | PORT_SELFTEST));
    let (idx_st_sig, idx_st_res) = (cmds.len(), cmds.len() + 1);
    cmds.extend(["readl 0x300000".into(), "readl 0x300004".into()]);

    cmds.extend([
        format!("writel 0xfa000008 0x{:x}", PORT_SELECTIVE_RESET),
        format!("writeb 0xfa000003 0x{:02x}", SCB_INT_MASK_M),
        "writel 0xfa000004 0x0".into(), format!("writeb 0xfa000002 0x{:02x}", CU_LOAD_BASE),
        "writel 0xfa000004 0x0".into(), format!("writeb 0xfa000002 0x{:02x}", RU_LOAD_BASE),
    ]);
    write_bytes(&mut cmds, 0x30_1000, &CmdIASetupWire::new_el(I82559C_DEFAULT_MAC).encode());
    cmds.extend([format!("writel 0xfa000004 0x{:x}", I82559C_CBL_DMA_IOVA), format!("writeb 0xfa000002 0x{:02x}", CU_START)]);
    let idx_ia = cmds.len();
    cmds.push("readw 0x301000".into());

    write_bytes(&mut cmds, 0x30_1040, &CmdConfigureWire::new_default_el().encode());
    cmds.extend([format!("writel 0xfa000004 0x{:x}", I82559C_CBL_DMA_IOVA + 0x40), format!("writeb 0xfa000002 0x{:02x}", CU_START)]);
    let idx_cfg = cmds.len();
    cmds.push("readw 0x301040".into());

    let mut frame = [0u8; I82559C_ETH_MAX_FRAME_BYTES];
    let flen = build_i82559c_probe_frame(I82559C_DEFAULT_MAC, 64, 0x8086_1229_3604_0189, &mut frame).unwrap();
    write_bytes(&mut cmds, 0x30_1100, &TxCbWire::new_simplified_el(flen as u16).encode());
    write_bytes(&mut cmds, 0x30_1110, &frame[..flen]);
    cmds.extend([format!("writel 0xfa000004 0x{:x}", I82559C_CBL_DMA_IOVA + 0x100), format!("writeb 0xfa000002 0x{:02x}", CU_START)]);
    let idx_tx = cmds.len();
    cmds.push("readw 0x301100".into());

    cmds.extend([
        "writel 0x302000 0x0".into(), "writel 0x302040 0x0".into(),
        format!("writel 0xfa000004 0x{:x}", I82559C_DUMP_DMA_IOVA),
        format!("writeb 0xfa000002 0x{:02x}", CU_LOAD_DUMP_ADDR),
        format!("writeb 0xfa000002 0x{:02x}", CU_DUMP_STATS),
    ]);
    let (idx_dump_cnt, idx_dump_mkr) = (cmds.len(), cmds.len() + 1);
    cmds.extend(["readl 0x302000".into(), "readl 0x302040".into()]);

    write_bytes(&mut cmds, 0x30_3000, &RxFdWire::new_simplified_el(1536).encode());
    cmds.extend([format!("writel 0xfa000004 0x{:x}", I82559C_RFA_TX_DMA_IOVA), format!("writeb 0xfa000002 0x{:02x}", RU_START)]);
    let (idx_scb, idx_fsts) = (cmds.len(), cmds.len() + 1);
    cmds.extend(["readw 0xfa000000".into(), "readl 0xfed90034".into()]);

    let expected = cmds.len();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for line in &cmds { writeln!(stdin, "{line}").unwrap(); }
        stdin.flush().unwrap();
    }
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut rdr = BufReader::new(stdout);
        let mut out = Vec::with_capacity(expected);
        for _ in 0..expected {
            let mut s = String::new();
            if rdr.read_line(&mut s).unwrap_or(0) == 0 { break; }
            out.push(s.trim().to_string());
        }
        let _ = tx.send(out);
    });
    let resps = rx.recv_timeout(Duration::from_secs(4)).unwrap_or_default();
    let _ = child.kill();
    let _ = child.wait();

    assert_eq!(resps.len(), expected);
    let phex = |s: &str| u64::from_str_radix(s.split_whitespace().nth(1).unwrap().trim_start_matches("0x"), 16).unwrap();
    assert_ne!(phex(&resps[idx_st_sig]), 0);
    assert_eq!(phex(&resps[idx_st_res]), 0);
    assert_eq!(phex(&resps[idx_ia]) as u16, CB_STATUS_DONE_OK);
    assert_eq!(phex(&resps[idx_cfg]) as u16, CB_STATUS_DONE_OK);
    assert_eq!(phex(&resps[idx_tx]) as u16, CB_STATUS_DONE_OK);
    assert_eq!(phex(&resps[idx_dump_cnt]), 1);
    assert_eq!(phex(&resps[idx_dump_mkr]) as u32, I82559C_DUMP_COMPLETE_MARKER);
    assert_eq!((phex(&resps[idx_scb]) as u16) & SCB_RUS_MASK, SCB_RUS_READY);
    assert_eq!(phex(&resps[idx_fsts]), 0);
}
