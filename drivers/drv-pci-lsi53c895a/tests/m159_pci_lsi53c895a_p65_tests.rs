//! Stage M159 (`v30.4.0`) — `drv-pci-lsi53c895a` LSI / Symbios Logic `53C895A` Ultra2 Wide SCSI
//! I/O Processor (`1000:0012`, Class `0x0100`, Intel VT-d Domain `32`, `IOVA = 0x4900_0000`,
//! `BAR1` `1 KiB` `0x400` 32-Bit MMIO Operating Registers + `BAR2` `8 KiB` `0x2000` 32-Bit MMIO
//! RISC SCRIPTS SRAM), `ISTAT_SRST` & `SCRATCHA` (`0x5343_5349`) Self-Test without `DSP` Trigger,
//! `8B` `LsiScriptsInsnWire` & `16B` `LsiScsiCdbWire` Bus-Master DMA Codecs, `stage_scripts_probe`
//! Ring Wraparound, and `SeqLock<Lsi53cTelemetry>` Even-Sequence Parity Suite.

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 2).
use rio_kit::ServiceInstance;

use drv_pci_lsi53c895a::{
    Lsi53cTelemetry,
    PciLsi53c895aController,
    IOREG_LSI53C_BUNDLE_ID,
    IOREG_LSI53C_TRANSPORT,
    LSI53C_BAR1_MMIO_BYTES,
    LSI53C_CDB_RING_IOVA_BASE,
    LSI53C_DMA_IOVA_BASE,
    LSI53C_SCRIPTS_RING_SLOTS,
    LSI_INITIATOR_ID_DEFAULT,
    LSI_REG_DSP,
    LSI_REG_ISTAT,
    LSI_REG_SCID,
    LSI_REG_SCRATCHA,
    LSI_SCRATCHA_MAGIC,
    LSI_SCRIPTS_DCMD_BLOCK_MOVE_CMD,
    LSI_SCRIPTS_SRAM_BYTES,
    SCID_RRE,
    SCSI_INQUIRY_DEFAULT_ALLOC_LEN,
    SCSI_OP_INQUIRY,
    SCSI_OP_INVALID,
    SCSI_OP_MODE_SENSE_6,
    SCSI_OP_READ_10,
    SCSI_OP_READ_CAPACITY_10,
    SCSI_OP_REPORT_LUNS,
    SCSI_OP_REQUEST_SENSE,
    SCSI_OP_TEST_UNIT_READY,
    SCSI_OP_WRITE_10,
    VTD_LSI53C_DOMAIN_ID,
};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m159_lsi53c895a_stage_scripts_probe_ring_wraparound_and_mmio_window() {
    let ctrl = PciLsi53c895aController::from_simulated_for_test(
        LSI_INITIATOR_ID_DEFAULT,
        LSI_SCRATCHA_MAGIC,
        LSI_SCRIPTS_SRAM_BYTES,
    )
    .unwrap();

    // `scsi_opcode == 0xFF` MUST return `Err(KernReturn::InvalidArgument)` without bumping probes.
    assert_eq!(
        ctrl.stage_scripts_probe(SCSI_OP_INVALID),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(ctrl.telemetry_snapshot().scripts_probes, 0);

    let opcodes: [u8; 10] = [
        SCSI_OP_TEST_UNIT_READY,
        SCSI_OP_INQUIRY,
        SCSI_OP_REQUEST_SENSE,
        SCSI_OP_MODE_SENSE_6,
        SCSI_OP_READ_CAPACITY_10,
        SCSI_OP_READ_10,
        SCSI_OP_WRITE_10,
        SCSI_OP_REPORT_LUNS,
        SCSI_OP_TEST_UNIT_READY,
        SCSI_OP_INQUIRY,
    ];

    for (idx, &op) in opcodes.iter().enumerate() {
        let slot = idx % LSI53C_SCRIPTS_RING_SLOTS;
        assert_eq!(ctrl.active_cmd_slot(), slot);
        assert_eq!(ctrl.stage_scripts_probe(op), Ok(LSI_SCRATCHA_MAGIC));

        let expected_cdb_iova = (LSI53C_CDB_RING_IOVA_BASE as u32) + (slot as u32) * 16;
        let insn = ctrl.read_staged_scripts_insn(slot).unwrap();
        assert_eq!(insn.dcmd(), LSI_SCRIPTS_DCMD_BLOCK_MOVE_CMD);
        assert_eq!(insn.dbc(), 16);
        assert_eq!(insn.dsps_addr, expected_cdb_iova);
        assert_eq!(ctrl.read_sram_scripts_insn(slot).unwrap(), insn);

        let cdb = ctrl.read_staged_scsi_cdb(slot).unwrap();
        assert_eq!(cdb.opcode(), op);
        if op == SCSI_OP_INQUIRY {
            assert_eq!(cdb.cdb[4], SCSI_INQUIRY_DEFAULT_ALLOC_LEN);
        }
        assert_eq!(ctrl.read_sram_scsi_cdb(slot).unwrap(), cdb);
    }

    assert_eq!(ctrl.active_cmd_slot(), 2);
    assert_eq!(ctrl.telemetry_snapshot().scripts_probes, 10);
    assert_eq!(ctrl.read_reg_u32(LSI_REG_DSP), Ok(0x0000_0000));
    assert_eq!(
        ctrl.read_staged_scripts_insn(LSI53C_SCRIPTS_RING_SLOTS),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_staged_scsi_cdb(LSI53C_SCRIPTS_RING_SLOTS),
        Err(KernReturn::InvalidArgument)
    );

    // Verify `from_mmio_for_test` rejects `< 0x80` BAR1 and runs live `ISTAT`/`SCID`/`SCRATCHA` init.
    if let Ok(tiny) = IoMem::alloc_ram_backed_test_window(0x40) {
        assert_eq!(
            PciLsi53c895aController::from_mmio_for_test(tiny).err(),
            Some(KernReturn::NotSupported)
        );
    }

    match IoMem::alloc_ram_backed_test_window(LSI53C_BAR1_MMIO_BYTES) {
        Ok(bar1) => {
            let mmio_ctrl = PciLsi53c895aController::from_mmio_for_test(bar1).unwrap();
            assert_eq!(mmio_ctrl.initiator_id(), 7);
            assert_eq!(mmio_ctrl.scratcha_signature(), LSI_SCRATCHA_MAGIC);
            assert_eq!(mmio_ctrl.scripts_ram_bytes(), LSI_SCRIPTS_SRAM_BYTES);
            assert_eq!(mmio_ctrl.read_reg_u8(LSI_REG_ISTAT), Ok(0x00));
            assert_eq!(mmio_ctrl.read_reg_u8(LSI_REG_SCID), Ok(SCID_RRE | 7));
            assert_eq!(
                mmio_ctrl.read_reg_u32(LSI_REG_SCRATCHA),
                Ok(LSI_SCRATCHA_MAGIC)
            );
            assert_eq!(mmio_ctrl.read_reg_u32(LSI_REG_DSP), Ok(0x0000_0000));
            assert_eq!(
                mmio_ctrl.stage_scripts_probe(SCSI_OP_INQUIRY),
                Ok(LSI_SCRATCHA_MAGIC)
            );
            assert_eq!(mmio_ctrl.telemetry_snapshot().scripts_probes, 1);
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }
}

#[test]
fn test_m159_lsi53c895a_seqlock_even_sequence_parity_and_ioreg_properties() {
    let mut def = Lsi53cTelemetry::default();
    assert!(!def.online);
    assert_eq!(def.scripts_probes, 0);
    def.vtd_domain_id = VTD_LSI53C_DOMAIN_ID;
    def.iova_base = LSI53C_DMA_IOVA_BASE;
    assert_eq!(def, Lsi53cTelemetry::zeroed());

    let sl = SeqLock::new(Lsi53cTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    raw.online = true;
    raw.initiator_id = 7;
    raw.scratcha_sig = LSI_SCRATCHA_MAGIC;
    raw.sram_bytes = LSI_SCRIPTS_SRAM_BYTES;
    raw.scripts_probes = 1;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl = PciLsi53c895aController::from_simulated_for_test(
        LSI_INITIATOR_ID_DEFAULT,
        LSI_SCRATCHA_MAGIC,
        LSI_SCRIPTS_SRAM_BYTES,
    )
    .unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(
        ctrl.stage_scripts_probe(SCSI_OP_TEST_UNIT_READY),
        Ok(LSI_SCRATCHA_MAGIC)
    );
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(
        ctrl.stage_scripts_probe(SCSI_OP_INQUIRY),
        Ok(LSI_SCRATCHA_MAGIC)
    );
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 32);
    assert_eq!(snap.iova_base, 0x4900_0000);
    assert_eq!(snap.initiator_id, 7);
    assert_eq!(snap.scratcha_sig, LSI_SCRATCHA_MAGIC);
    assert_eq!(snap.sram_bytes, 8192);
    assert_eq!(snap.scripts_probes, 2);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=32"));
    assert!(summary.contains("iova_base=0x49000000"));
    assert!(summary.contains("initiator_id=7"));
    assert!(summary.contains("scratcha_sig=0x53435349"));
    assert!(summary.contains("sram_bytes=8192"));
    assert!(summary.contains("scripts_probes=2"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleLsi53c895aSCSI");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_LSI53C_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleLsi53c895aSCSI"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_LSI53C_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(32)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4900_0000)));
    assert_eq!(props.get("InitiatorId"), Some(&OsValue::u64(7)));
    assert_eq!(
        props.get("ScratchaSignature"),
        Some(&OsValue::u64(LSI_SCRATCHA_MAGIC as u64))
    );
    assert_eq!(props.get("ScriptsSramBytes"), Some(&OsValue::u64(8192)));
    assert_eq!(props.get("ScriptsProbes"), Some(&OsValue::u64(2)));
}
