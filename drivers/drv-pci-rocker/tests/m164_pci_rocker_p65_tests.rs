//! Stage M164 (`v31.4.0`) — `drv-pci-rocker` Red Hat / QEMU `Rocker` Hardware OF-DPA Multi-Port
//! 10GbE OpenFlow Switch Controller (`1b36:0006`, Class `0x0280`, Intel VT-d Domain `33`,
//! `IOVA = 0x4A00_0000`, `BAR0` `8 KiB` `0x2000` 32-Bit MMIO Registers), `0xDEAD_BABE` `BOGUS0` &
//! 64-Bit `SWITCH_ID` Safe Non-Hanging Init, `32B` `RockerDescWire` & `8B` `RockerTlvHdrWire`
//! Bus-Master DMA Codecs, `stage_ofdpa_flow_probe` Ring Wraparound, and `SeqLock<RockerTelemetry>`
//! Even-Sequence Parity Suite.

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 2).
use rio_kit::ServiceInstance;

use drv_pci_rocker::{
    PciRockerController,
    RockerTelemetry,
    IOREG_ROCKER_BUNDLE_ID,
    IOREG_ROCKER_TRANSPORT,
    ROCKER_BOGUS_MAGIC,
    ROCKER_CMD_RING_SLOTS,
    ROCKER_DEFAULT_PHYS_PORTS,
    ROCKER_DEFAULT_SWITCH_ID,
    ROCKER_DMA_IOVA_BASE,
    ROCKER_REG_BOGUS0,
    ROCKER_REG_PORT_PHYS_COUNT,
    ROCKER_REG_SWITCH_ID_HI,
    ROCKER_REG_SWITCH_ID_LO,
    ROCKER_TLV_BUF_IOVA_BASE,
    ROCKER_TLV_CMD_TYPE_GET_PORT_SETTINGS,
    ROCKER_TLV_CMD_TYPE_NONE,
    ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_ADD,
    ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_DEL,
    ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_GET_STATS,
    ROCKER_TLV_CMD_TYPE_OF_DPA_FLOW_MOD,
    ROCKER_TLV_CMD_TYPE_OF_DPA_GROUP_ADD,
    ROCKER_TLV_CMD_TYPE_SET_PORT_SETTINGS,
    ROCKER_TLV_SLOT_BYTES,
    VTD_ROCKER_DOMAIN_ID,
};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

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
