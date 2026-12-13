//! Stage M164 (`v31.4.0`) — `drv-pci-rocker` Red Hat / QEMU `Rocker` Hardware OF-DPA Multi-Port
//! 10GbE OpenFlow Switch Controller (`1b36:0006`, Class `0x0280`, Intel VT-d Domain `33`,
//! `IOVA = 0x4A00_0000`, `BAR0` `8 KiB` `0x2000` 32-Bit MMIO Registers), `0xDEAD_BABE` `BOGUS0` &
//! 64-Bit `SWITCH_ID` Safe Non-Hanging Init, `32B` `RockerDescWire` & `8B` `RockerTlvHdrWire`
//! Bus-Master DMA Codecs, `stage_ofdpa_flow_probe` Ring Wraparound, and `SeqLock<RockerTelemetry>`
//! Even-Sequence Parity Suite.

#![forbid(unsafe_code)]

use drv_pci_rocker::{
    PciRockerController, RockerDescWire, RockerTelemetry, RockerTlvHdrWire,
    IOREG_ROCKER_BUNDLE_ID, IOREG_ROCKER_CLASS, IOREG_ROCKER_DRIVER_NAME, IOREG_ROCKER_TRANSPORT,
    ROCKER_BAR0_MMIO_BYTES, ROCKER_BAR0_MMIO_INDEX, ROCKER_BOGUS_MAGIC,
    ROCKER_CMD_RING_IOVA_BASE, ROCKER_CMD_RING_SLOTS, ROCKER_COMP_ERR_OK, ROCKER_CONTROL_RESET,
    ROCKER_DEFAULT_PHYS_PORTS, ROCKER_DEFAULT_SWITCH_ID, ROCKER_DESC_COMP_ERR_GEN,
    ROCKER_DMA_CMD_PAGE_IDX, ROCKER_DMA_DESC_ADDR_HI_OFF, ROCKER_DMA_DESC_ADDR_LO_OFF,
    ROCKER_DMA_DESC_CREDITS_OFF, ROCKER_DMA_DESC_CTRL_OFF, ROCKER_DMA_DESC_HEAD_OFF,
    ROCKER_DMA_DESC_SIZE_OFF, ROCKER_DMA_DESC_STRIDE, ROCKER_DMA_DESC_TAIL_OFF,
    ROCKER_DMA_EVENT_PAGE_IDX, ROCKER_DMA_IOVA_BASE, ROCKER_DMA_NUM_PAGES, ROCKER_DMA_PAGE_BYTES,
    ROCKER_DMA_REGION_BYTES, ROCKER_DMA_TLV_PAGE_IDX, ROCKER_DMA_TXRX_PAGE_IDX,
    ROCKER_EVENT_RING_IOVA_BASE, ROCKER_MIN_MMIO_BYTES, ROCKER_PCI_CLASS, ROCKER_PCI_DEVICE_ID,
    ROCKER_PCI_MATCH_RULES, ROCKER_PCI_PROG_IF, ROCKER_PCI_SUBCLASS, ROCKER_PCI_VENDOR_ID,
    ROCKER_REG_BOGUS0, ROCKER_REG_BOGUS1, ROCKER_REG_BOGUS2, ROCKER_REG_BOGUS3,
    ROCKER_REG_CONTROL, ROCKER_REG_DMA_DESC_BASE, ROCKER_REG_PORT_PHYS_COUNT,
    ROCKER_REG_PORT_PHYS_ENABLE, ROCKER_REG_PORT_PHYS_LINK_STATUS, ROCKER_REG_SWITCH_ID_HI,
    ROCKER_REG_SWITCH_ID_LO, ROCKER_REG_TEST_DMA_ADDR_HI, ROCKER_REG_TEST_DMA_ADDR_LO,
    ROCKER_REG_TEST_DMA_CTRL, ROCKER_REG_TEST_DMA_SIZE, ROCKER_REG_TEST_IRQ, ROCKER_REG_TEST_REG,
    ROCKER_REG_TEST_REG64_HI, ROCKER_REG_TEST_REG64_LO, ROCKER_RING_INDEX_CMD,
    ROCKER_RING_INDEX_EVENT, ROCKER_TLV_BUF_IOVA_BASE, ROCKER_TLV_CMD_TYPE_GET_PORT_SETTINGS,
    ROCKER_TLV_CMD_TYPE_NONE, ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD,
    ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_DEL, ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_GET_STATS,
    ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_MOD, ROCKER_TLV_CMD_TYPE_OF_DPA_GROUP_ADD,
    ROCKER_TLV_CMD_TYPE_SET_PORT_SETTINGS, ROCKER_TLV_SLOT_BYTES, ROCKER_TXRX_RING_IOVA_BASE,
    VTD_ROCKER_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m164_rocker_exact_pci_match_rule_and_vtd_domain33_constants() {
    assert_eq!(ROCKER_PCI_VENDOR_ID, 0x1b36);
    assert_eq!(ROCKER_PCI_DEVICE_ID, 0x0006);
    assert_eq!(ROCKER_PCI_CLASS, 0x02);
    assert_eq!(ROCKER_PCI_SUBCLASS, 0x80);
    assert_eq!(ROCKER_PCI_PROG_IF, 0x00);

    // Must match ONLY exact vendor/device `1b36:0006` (`rocker`), no wildcard class rule.
    assert_eq!(ROCKER_PCI_MATCH_RULES.len(), 1);
    assert_eq!(ROCKER_PCI_MATCH_RULES[0].vendor_id, Some(0x1b36));
    assert_eq!(ROCKER_PCI_MATCH_RULES[0].device_id, Some(0x0006));
    assert_eq!(ROCKER_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(ROCKER_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(ROCKER_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_ROCKER_DOMAIN_ID, 33);
    assert_eq!(ROCKER_DMA_IOVA_BASE, 0x0000_0000_4A00_0000);
    assert!(ROCKER_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(ROCKER_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(ROCKER_DMA_PAGE_BYTES, 4096);
    assert_eq!(ROCKER_DMA_NUM_PAGES, 4);
    assert_eq!(ROCKER_DMA_REGION_BYTES, 16384);

    assert_eq!(ROCKER_DMA_CMD_PAGE_IDX, 0);
    assert_eq!(ROCKER_DMA_EVENT_PAGE_IDX, 1);
    assert_eq!(ROCKER_DMA_TLV_PAGE_IDX, 2);
    assert_eq!(ROCKER_DMA_TXRX_PAGE_IDX, 3);
    assert_eq!(ROCKER_CMD_RING_SLOTS, 16);
    assert_eq!(ROCKER_TLV_SLOT_BYTES, 256);
    assert_eq!(ROCKER_CMD_RING_IOVA_BASE, 0x0000_0000_4A00_0000);
    assert_eq!(ROCKER_EVENT_RING_IOVA_BASE, 0x0000_0000_4A00_1000);
    assert_eq!(ROCKER_TLV_BUF_IOVA_BASE, 0x0000_0000_4A00_2000);
    assert_eq!(ROCKER_TXRX_RING_IOVA_BASE, 0x0000_0000_4A00_3000);

    assert_eq!(IOREG_ROCKER_CLASS, "AppleRockerOfDpaSwitch");
    assert_eq!(IOREG_ROCKER_DRIVER_NAME, "drv-pci-rocker");
    assert_eq!(
        IOREG_ROCKER_BUNDLE_ID,
        "com.rxnu.driver.AppleRockerOfDpaSwitch"
    );
    assert_eq!(IOREG_ROCKER_TRANSPORT, "PCIe-MMIO-DMA-TLV-OFDPA-10GbE");
}

#[test]
fn test_m164_rocker_qemu_bar0_mmio_register_map_and_ofdpa_cmd_constants() {
    assert_eq!(ROCKER_BAR0_MMIO_INDEX, 0);
    assert_eq!(ROCKER_BAR0_MMIO_BYTES, 0x2000);
    assert_eq!(ROCKER_MIN_MMIO_BYTES, 0x0400);

    assert_eq!(ROCKER_REG_BOGUS0, 0x0000);
    assert_eq!(ROCKER_REG_BOGUS1, 0x0004);
    assert_eq!(ROCKER_REG_BOGUS2, 0x0008);
    assert_eq!(ROCKER_REG_BOGUS3, 0x000C);
    assert_eq!(ROCKER_REG_TEST_REG, 0x0010);
    assert_eq!(ROCKER_REG_TEST_REG64_LO, 0x0018);
    assert_eq!(ROCKER_REG_TEST_REG64_HI, 0x001C);
    assert_eq!(ROCKER_REG_TEST_IRQ, 0x0020);
    assert_eq!(ROCKER_REG_TEST_DMA_ADDR_LO, 0x0028);
    assert_eq!(ROCKER_REG_TEST_DMA_ADDR_HI, 0x002C);
    assert_eq!(ROCKER_REG_TEST_DMA_SIZE, 0x0030);
    assert_eq!(ROCKER_REG_TEST_DMA_CTRL, 0x0034);

    assert_eq!(ROCKER_REG_DMA_DESC_BASE, 0x0100);
    assert_eq!(ROCKER_DMA_DESC_STRIDE, 0x0020);
    assert_eq!(ROCKER_RING_INDEX_CMD, 0);
    assert_eq!(ROCKER_RING_INDEX_EVENT, 1);
    assert_eq!(ROCKER_DMA_DESC_ADDR_LO_OFF, 0x00);
    assert_eq!(ROCKER_DMA_DESC_ADDR_HI_OFF, 0x04);
    assert_eq!(ROCKER_DMA_DESC_SIZE_OFF, 0x08);
    assert_eq!(ROCKER_DMA_DESC_HEAD_OFF, 0x0C);
    assert_eq!(ROCKER_DMA_DESC_TAIL_OFF, 0x10);
    assert_eq!(ROCKER_DMA_DESC_CTRL_OFF, 0x14);
    assert_eq!(ROCKER_DMA_DESC_CREDITS_OFF, 0x18);

    assert_eq!(ROCKER_REG_CONTROL, 0x0300);
    assert_eq!(ROCKER_CONTROL_RESET, 1);
    assert_eq!(ROCKER_REG_PORT_PHYS_COUNT, 0x0304);
    assert_eq!(ROCKER_REG_PORT_PHYS_LINK_STATUS, 0x0310);
    assert_eq!(ROCKER_REG_PORT_PHYS_ENABLE, 0x0318);
    assert_eq!(ROCKER_REG_SWITCH_ID_LO, 0x0320);
    assert_eq!(ROCKER_REG_SWITCH_ID_HI, 0x0324);

    assert_eq!(ROCKER_BOGUS_MAGIC, 0xDEAD_BABE);
    assert_eq!(ROCKER_DEFAULT_SWITCH_ID, 0x5258_4E55_0000_0033);
    assert_eq!(ROCKER_DEFAULT_PHYS_PORTS, 2);

    assert_eq!(ROCKER_TLV_CMD_TYPE_NONE, 0);
    assert_eq!(ROCKER_TLV_CMD_TYPE_GET_PORT_SETTINGS, 1);
    assert_eq!(ROCKER_TLV_CMD_TYPE_SET_PORT_SETTINGS, 2);
    assert_eq!(ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD, 7);
    assert_eq!(ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_MOD, 8);
    assert_eq!(ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_DEL, 9);
    assert_eq!(ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_GET_STATS, 10);
    assert_eq!(ROCKER_TLV_CMD_TYPE_OF_DPA_GROUP_ADD, 11);
    assert_eq!(ROCKER_COMP_ERR_OK, 0);
    assert_eq!(ROCKER_DESC_COMP_ERR_GEN, 0x8000);
}

#[test]
fn test_m164_rocker_32b_desc_wire_and_8b_tlv_hdr_wire_codecs() {
    assert_eq!(RockerDescWire::SIZE, 32);
    assert_eq!(RockerTlvHdrWire::SIZE, 8);

    let mut desc = RockerDescWire::new(0x0000_0000_4A00_2000, 0x1122_3344_5566_7788, 256, 8);
    desc.rsvd = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    desc.comp_err = ROCKER_DESC_COMP_ERR_GEN;

    let raw_desc = desc.encode();
    assert_eq!(raw_desc.len(), 32);
    assert_eq!(&raw_desc[0..8], &0x0000_0000_4A00_2000u64.to_le_bytes());
    assert_eq!(&raw_desc[8..16], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(&raw_desc[16..18], &256u16.to_le_bytes());
    assert_eq!(&raw_desc[18..20], &8u16.to_le_bytes());
    assert_eq!(&raw_desc[20..30], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    assert_eq!(&raw_desc[30..32], &0x8000u16.to_le_bytes());

    assert_eq!(RockerDescWire::decode(&raw_desc), Some(desc));
    assert_eq!(RockerDescWire::decode(&raw_desc[..31]), None);

    let hdr = RockerTlvHdrWire::new(ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD as u32, 8);
    let raw_hdr = hdr.encode();
    assert_eq!(raw_hdr, [0x07, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00]);
    assert_eq!(RockerTlvHdrWire::decode(&raw_hdr), Some(hdr));
    assert_eq!(RockerTlvHdrWire::decode(&raw_hdr[..7]), None);
}

#[test]
fn test_m164_rocker_simulated_init_bogus_magic_and_64bit_switch_id() {
    let ctrl = PciRockerController::from_simulated_for_test(
        ROCKER_BOGUS_MAGIC,
        ROCKER_DEFAULT_SWITCH_ID,
        ROCKER_DEFAULT_PHYS_PORTS,
    )
    .unwrap();

    assert_eq!(ctrl.mapped_bar_index(), ROCKER_BAR0_MMIO_INDEX);
    assert!(!ctrl.is_vtd_iova_active());
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert_eq!(ctrl.active_cmd_slot(), 0);
    assert_eq!(ctrl.bogus_magic(), 0xDEAD_BABE);
    assert_eq!(ctrl.switch_id(), 0x5258_4E55_0000_0033);
    assert_eq!(ctrl.phys_port_count(), 2);

    // Verify `DESC_HEAD` (`0x010C`) and `TEST_DMA_CTRL` (`0x0034`) remain untouched (`0`)!
    assert_eq!(
        ctrl.read_reg_u32(ROCKER_REG_DMA_DESC_BASE + ROCKER_DMA_DESC_HEAD_OFF),
        Ok(0)
    );
    assert_eq!(ctrl.read_reg_u32(ROCKER_REG_TEST_DMA_CTRL), Ok(0));
    assert_eq!(ctrl.read_reg_u32(ROCKER_REG_BOGUS0), Ok(0xDEAD_BABE));
    assert_eq!(ctrl.read_reg_u32(ROCKER_REG_SWITCH_ID_LO), Ok(0x0000_0033));
    assert_eq!(ctrl.read_reg_u32(ROCKER_REG_SWITCH_ID_HI), Ok(0x5258_4E55));
    assert_eq!(ctrl.write_test_reg(0x1234), Ok(0x2468));

    // Initial `32B` `RockerDescWire` + `8B` `RockerTlvHdrWire` staged at slot 0.
    let d0 = ctrl.read_staged_cmd_desc(0).unwrap();
    assert_eq!(d0.buf_addr, ROCKER_TLV_BUF_IOVA_BASE);
    assert_eq!(d0.cookie, 0);
    assert_eq!(d0.buf_size, ROCKER_TLV_SLOT_BYTES as u16);
    assert_eq!(d0.tlv_size, RockerTlvHdrWire::SIZE as u16);
    assert_eq!(d0.comp_err, ROCKER_COMP_ERR_OK);

    let h0 = ctrl.read_staged_tlv_hdr(0).unwrap();
    assert_eq!(h0.tlv_type, ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD as u32);
    assert_eq!(h0.tlv_len, 8);

    // Zero arguments fallback cleanly to `0xDEAD_BABE`, `0x52584E5500000033`, and `2` ports.
    let fallback = PciRockerController::from_simulated_for_test(0, 0, 0).unwrap();
    assert_eq!(fallback.bogus_magic(), ROCKER_BOGUS_MAGIC);
    assert_eq!(fallback.switch_id(), ROCKER_DEFAULT_SWITCH_ID);
    assert_eq!(fallback.phys_port_count(), ROCKER_DEFAULT_PHYS_PORTS);
}

#[test]
fn test_m164_rocker_bar0_mmio_for_test_and_stage_ofdpa_flow_probe_wraparound() {
    let ctrl = PciRockerController::from_simulated_for_test(
        ROCKER_BOGUS_MAGIC,
        ROCKER_DEFAULT_SWITCH_ID,
        4,
    )
    .unwrap();

    // `cmd_type == 0` MUST return `Err(KernReturn::InvalidArgument)` without bumping probes.
    assert_eq!(
        ctrl.stage_ofdpa_flow_probe(ROCKER_TLV_CMD_TYPE_NONE),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(ctrl.telemetry_snapshot().ofdpa_cmd_probes, 0);

    let cmds: [u16; 18] = [
        ROCKER_TLV_CMD_TYPE_GET_PORT_SETTINGS,
        ROCKER_TLV_CMD_TYPE_SET_PORT_SETTINGS,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_MOD,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_DEL,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_GET_STATS,
        ROCKER_TLV_CMD_TYPE_OF_DPA_GROUP_ADD,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_MOD,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_DEL,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_GET_STATS,
        ROCKER_TLV_CMD_TYPE_OF_DPA_GROUP_ADD,
        ROCKER_TLV_CMD_TYPE_GET_PORT_SETTINGS,
        ROCKER_TLV_CMD_TYPE_SET_PORT_SETTINGS,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_MOD,
        ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_DEL,
        ROCKER_TLV_CMD_TYPE_OF_DPA_GROUP_ADD,
    ];

    for (idx, &cmd_type) in cmds.iter().enumerate() {
        let slot = idx % ROCKER_CMD_RING_SLOTS;
        assert_eq!(ctrl.active_cmd_slot(), slot);
        assert_eq!(ctrl.stage_ofdpa_flow_probe(cmd_type), Ok(0xDEAD_BABE));

        let expected_iova = ROCKER_TLV_BUF_IOVA_BASE + (slot as u64) * (ROCKER_TLV_SLOT_BYTES as u64);
        let desc = ctrl.read_staged_cmd_desc(slot).unwrap();
        assert_eq!(desc.buf_addr, expected_iova);
        assert_eq!(desc.cookie, (idx + 1) as u64);
        assert_eq!(desc.buf_size, ROCKER_TLV_SLOT_BYTES as u16);
        assert_eq!(desc.tlv_size, 8);

        let hdr = ctrl.read_staged_tlv_hdr(slot).unwrap();
        assert_eq!(hdr.tlv_type, cmd_type as u32);
        assert_eq!(hdr.tlv_len, 8);
    }

    assert_eq!(ctrl.active_cmd_slot(), 2);
    assert_eq!(ctrl.telemetry_snapshot().ofdpa_cmd_probes, 18);
    assert_eq!(
        ctrl.read_staged_cmd_desc(ROCKER_CMD_RING_SLOTS),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_staged_tlv_hdr(ROCKER_CMD_RING_SLOTS),
        Err(KernReturn::InvalidArgument)
    );

    if let Ok(tiny) = IoMem::alloc_ram_backed_test_window(0x100) {
        assert_eq!(
            PciRockerController::from_mmio_for_test(tiny).err(),
            Some(KernReturn::NotSupported)
        );
    }

    match IoMem::alloc_ram_backed_test_window(4096) {
        Ok(bar0) => {
            bar0.write_u32(ROCKER_REG_BOGUS0, ROCKER_BOGUS_MAGIC).unwrap();
            bar0.write_u32(ROCKER_REG_PORT_PHYS_COUNT, 6).unwrap();
            bar0.write_u32(ROCKER_REG_SWITCH_ID_LO, 0xCAFE_0033).unwrap();
            bar0.write_u32(ROCKER_REG_SWITCH_ID_HI, 0x5258_4E55).unwrap();

            let mmio_ctrl = PciRockerController::from_mmio_for_test(bar0).unwrap();
            assert_eq!(mmio_ctrl.bogus_magic(), 0xDEAD_BABE);
            assert_eq!(mmio_ctrl.phys_port_count(), 6);
            assert_eq!(mmio_ctrl.switch_id(), 0x5258_4E55_CAFE_0033);
            assert_eq!(
                mmio_ctrl.stage_ofdpa_flow_probe(ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD),
                Ok(0xDEAD_BABE)
            );
            assert_eq!(mmio_ctrl.telemetry_snapshot().ofdpa_cmd_probes, 1);
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }
}

#[test]
fn test_m164_rocker_seqlock_even_sequence_parity_and_ioreg_properties() {
    let mut def = RockerTelemetry::default();
    assert!(!def.online);
    assert_eq!(def.ofdpa_cmd_probes, 0);
    def.vtd_domain_id = VTD_ROCKER_DOMAIN_ID;
    def.iova_base = ROCKER_DMA_IOVA_BASE;
    assert_eq!(def, RockerTelemetry::zeroed());

    let sl = SeqLock::new(RockerTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    raw.online = true;
    raw.bogus_magic = ROCKER_BOGUS_MAGIC;
    raw.switch_id = ROCKER_DEFAULT_SWITCH_ID;
    raw.phys_ports = 2;
    raw.ofdpa_cmd_probes = 1;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl = PciRockerController::from_simulated_for_test(
        ROCKER_BOGUS_MAGIC,
        ROCKER_DEFAULT_SWITCH_ID,
        ROCKER_DEFAULT_PHYS_PORTS,
    )
    .unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(
        ctrl.stage_ofdpa_flow_probe(ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD),
        Ok(ROCKER_BOGUS_MAGIC)
    );
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(
        ctrl.stage_ofdpa_flow_probe(ROCKER_TLV_CMD_TYPE_OF_DPA_GROUP_ADD),
        Ok(ROCKER_BOGUS_MAGIC)
    );
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 33);
    assert_eq!(snap.iova_base, 0x4A00_0000);
    assert_eq!(snap.bogus_magic, 0xDEAD_BABE);
    assert_eq!(snap.switch_id, 0x5258_4E55_0000_0033);
    assert_eq!(snap.phys_ports, 2);
    assert_eq!(snap.ofdpa_cmd_probes, 2);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=33"));
    assert!(summary.contains("iova_base=0x4a000000"));
    assert!(summary.contains("bogus_magic=0xdeadbabe"));
    assert!(summary.contains("switch_id=0x52584e5500000033"));
    assert!(summary.contains("phys_ports=2"));
    assert!(summary.contains("ofdpa_cmd_probes=2"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleRockerOfDpaSwitch");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_ROCKER_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleRockerOfDpaSwitch"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_ROCKER_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(33)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4A00_0000)));
    assert_eq!(props.get("BogusMagic"), Some(&OsValue::u64(0xDEAD_BABE)));
    assert_eq!(
        props.get("SwitchId"),
        Some(&OsValue::u64(0x5258_4E55_0000_0033))
    );
    assert_eq!(props.get("PhysPorts"), Some(&OsValue::u64(2)));
    assert_eq!(props.get("OfdpaCmdProbes"), Some(&OsValue::u64(2)));
}
