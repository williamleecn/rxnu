//! Stage M159 (`v30.4.0`) — `drv-pci-lsi53c895a` LSI / Symbios Logic `53C895A` Ultra2 Wide SCSI
//! I/O Processor (`1000:0012`, Class `0x0100`, Intel VT-d Domain `32`, `IOVA = 0x4900_0000`,
//! `BAR1` `1 KiB` `0x400` 32-Bit MMIO Operating Registers + `BAR2` `8 KiB` `0x2000` 32-Bit MMIO
//! RISC SCRIPTS SRAM), `ISTAT_SRST` & `SCRATCHA` (`0x5343_5349`) Self-Test without `DSP` Trigger,
//! `8B` `LsiScriptsInsnWire` & `16B` `LsiScsiCdbWire` Bus-Master DMA Codecs, `stage_scripts_probe`
//! Ring Wraparound, and `SeqLock<Lsi53cTelemetry>` Even-Sequence Parity Suite.

#![forbid(unsafe_code)]

use drv_pci_lsi53c895a::{
    Lsi53cTelemetry, LsiScriptsInsnWire, LsiScsiCdbWire, PciLsi53c895aController,
    IOREG_LSI53C_BUNDLE_ID, IOREG_LSI53C_CLASS, IOREG_LSI53C_DRIVER_NAME, IOREG_LSI53C_TRANSPORT,
    LSI53C_BAR1_MMIO_BYTES, LSI53C_BAR1_MMIO_INDEX, LSI53C_BAR2_SRAM_INDEX,
    LSI53C_CDB_RING_IOVA_BASE, LSI53C_CDB_RING_OFFSET, LSI53C_DATA_BUF_BYTES, LSI53C_DATA_BUF_IOVA,
    LSI53C_DATA_BUF_OFFSET, LSI53C_DMA_DATA_PAGE_IDX, LSI53C_DMA_IOVA_BASE, LSI53C_DMA_NUM_PAGES,
    LSI53C_DMA_PAGE_BYTES, LSI53C_DMA_REGION_BYTES, LSI53C_DMA_SCRIPTS_PAGE_IDX,
    LSI53C_MIN_MMIO_BYTES, LSI53C_PCI_CLASS, LSI53C_PCI_DEVICE_ID, LSI53C_PCI_MATCH_RULES,
    LSI53C_PCI_PROG_IF, LSI53C_PCI_SUBCLASS, LSI53C_PCI_VENDOR_ID, LSI53C_SCRIPTS_RING_IOVA_BASE,
    LSI53C_SCRIPTS_RING_OFFSET, LSI53C_SCRIPTS_RING_SLOTS, LSI_INITIATOR_ID_DEFAULT,
    LSI_INITIATOR_ID_MASK, LSI_ISTAT_ABRT, LSI_ISTAT_DIP, LSI_ISTAT_SIP, LSI_ISTAT_SRST,
    LSI_REG_DBC, LSI_REG_DCMD, LSI_REG_DCNTL, LSI_REG_DIEN, LSI_REG_DMODE, LSI_REG_DNAD,
    LSI_REG_DSA, LSI_REG_DSP, LSI_REG_DSPS, LSI_REG_DSTAT, LSI_REG_ISTAT, LSI_REG_SCID,
    LSI_REG_SCNTL0, LSI_REG_SCNTL1, LSI_REG_SCNTL2, LSI_REG_SCNTL3, LSI_REG_SCRATCHA,
    LSI_REG_SCRATCHB, LSI_REG_SIEN0, LSI_REG_SIEN1, LSI_REG_SIST0, LSI_REG_SIST1, LSI_REG_TEMP,
    LSI_SCRATCHA_MAGIC, LSI_SCRIPTS_DBC_MASK, LSI_SCRIPTS_DCMD_BLOCK_MOVE_CMD,
    LSI_SCRIPTS_DCMD_BLOCK_MOVE_DATA_IN, LSI_SCRIPTS_DCMD_JUMP_NOP, LSI_SCRIPTS_SRAM_BYTES,
    SCID_RRE, SCID_SRE, SCSI_INQUIRY_DEFAULT_ALLOC_LEN, SCSI_OP_INQUIRY, SCSI_OP_INVALID,
    SCSI_OP_MODE_SENSE_6, SCSI_OP_READ_10, SCSI_OP_READ_CAPACITY_10, SCSI_OP_REPORT_LUNS,
    SCSI_OP_REQUEST_SENSE, SCSI_OP_TEST_UNIT_READY, SCSI_OP_WRITE_10, VTD_LSI53C_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m159_lsi53c895a_exact_pci_match_rule_and_vtd_domain32_constants() {
    assert_eq!(LSI53C_PCI_VENDOR_ID, 0x1000);
    assert_eq!(LSI53C_PCI_DEVICE_ID, 0x0012);
    assert_eq!(LSI53C_PCI_CLASS, 0x01);
    assert_eq!(LSI53C_PCI_SUBCLASS, 0x00);
    assert_eq!(LSI53C_PCI_PROG_IF, 0x00);

    // Must match ONLY exact vendor/device `1000:0012` (`lsi53c895a`), no wildcard class rule.
    assert_eq!(LSI53C_PCI_MATCH_RULES.len(), 1);
    assert_eq!(LSI53C_PCI_MATCH_RULES[0].vendor_id, Some(0x1000));
    assert_eq!(LSI53C_PCI_MATCH_RULES[0].device_id, Some(0x0012));
    assert_eq!(LSI53C_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(LSI53C_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(LSI53C_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_LSI53C_DOMAIN_ID, 32);
    assert_eq!(LSI53C_DMA_IOVA_BASE, 0x0000_0000_4900_0000);
    assert!(LSI53C_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(LSI53C_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(LSI53C_DMA_PAGE_BYTES, 4096);
    assert_eq!(LSI53C_DMA_NUM_PAGES, 2);
    assert_eq!(LSI53C_DMA_REGION_BYTES, 8192);

    assert_eq!(LSI53C_DMA_SCRIPTS_PAGE_IDX, 0);
    assert_eq!(LSI53C_DMA_DATA_PAGE_IDX, 1);
    assert_eq!(LSI53C_SCRIPTS_RING_SLOTS, 8);
    assert_eq!(LSI53C_SCRIPTS_RING_OFFSET, 0x0000);
    assert_eq!(LSI53C_CDB_RING_OFFSET, 0x0100);
    assert_eq!(LSI53C_SCRIPTS_RING_IOVA_BASE, 0x0000_0000_4900_0000);
    assert_eq!(LSI53C_CDB_RING_IOVA_BASE, 0x0000_0000_4900_0100);
    assert_eq!(LSI53C_DATA_BUF_OFFSET, 0x1000);
    assert_eq!(LSI53C_DATA_BUF_IOVA, 0x0000_0000_4900_1000);
    assert_eq!(LSI53C_DATA_BUF_BYTES, 4096);

    assert_eq!(IOREG_LSI53C_CLASS, "AppleLsi53c895aSCSI");
    assert_eq!(IOREG_LSI53C_DRIVER_NAME, "drv-pci-lsi53c895a");
    assert_eq!(IOREG_LSI53C_BUNDLE_ID, "com.rxnu.driver.AppleLsi53c895aSCSI");
    assert_eq!(
        IOREG_LSI53C_TRANSPORT,
        "PCIe-MMIO-DMA-SCRIPTS-Ultra2WideSCSI"
    );
}

#[test]
fn test_m159_lsi53c895a_qemu_bar1_bar2_mmio_register_map_and_scsi_opcodes() {
    assert_eq!(LSI53C_BAR1_MMIO_INDEX, 1);
    assert_eq!(LSI53C_BAR1_MMIO_BYTES, 0x0400);
    assert_eq!(LSI53C_MIN_MMIO_BYTES, 0x0080);
    assert_eq!(LSI53C_BAR2_SRAM_INDEX, 2);
    assert_eq!(LSI_SCRIPTS_SRAM_BYTES, 8192);

    assert_eq!(LSI_REG_SCNTL0, 0x00);
    assert_eq!(LSI_REG_SCNTL1, 0x01);
    assert_eq!(LSI_REG_SCNTL2, 0x02);
    assert_eq!(LSI_REG_SCNTL3, 0x03);
    assert_eq!(LSI_REG_SCID, 0x04);
    assert_eq!(LSI_REG_DSTAT, 0x0C);
    assert_eq!(LSI_REG_DSA, 0x10);
    assert_eq!(LSI_REG_ISTAT, 0x14);
    assert_eq!(LSI_REG_TEMP, 0x1C);
    assert_eq!(LSI_REG_DBC, 0x24);
    assert_eq!(LSI_REG_DCMD, 0x27);
    assert_eq!(LSI_REG_DNAD, 0x28);
    assert_eq!(LSI_REG_DSP, 0x2C);
    assert_eq!(LSI_REG_DSPS, 0x30);
    assert_eq!(LSI_REG_SCRATCHA, 0x34);
    assert_eq!(LSI_REG_DMODE, 0x38);
    assert_eq!(LSI_REG_DIEN, 0x39);
    assert_eq!(LSI_REG_DCNTL, 0x3B);
    assert_eq!(LSI_REG_SIEN0, 0x40);
    assert_eq!(LSI_REG_SIEN1, 0x41);
    assert_eq!(LSI_REG_SIST0, 0x42);
    assert_eq!(LSI_REG_SIST1, 0x43);
    assert_eq!(LSI_REG_SCRATCHB, 0x5C);

    assert_eq!(LSI_INITIATOR_ID_DEFAULT, 7);
    assert_eq!(LSI_INITIATOR_ID_MASK, 0x0F);
    assert_eq!(SCID_RRE, 0x40);
    assert_eq!(SCID_SRE, 0x20);
    assert_eq!(LSI_ISTAT_ABRT, 0x80);
    assert_eq!(LSI_ISTAT_SRST, 0x40);
    assert_eq!(LSI_ISTAT_SIP, 0x02);
    assert_eq!(LSI_ISTAT_DIP, 0x01);
    assert_eq!(LSI_SCRATCHA_MAGIC, 0x5343_5349);

    assert_eq!(SCSI_OP_TEST_UNIT_READY, 0x00);
    assert_eq!(SCSI_OP_REQUEST_SENSE, 0x03);
    assert_eq!(SCSI_OP_INQUIRY, 0x12);
    assert_eq!(SCSI_OP_MODE_SENSE_6, 0x1A);
    assert_eq!(SCSI_OP_READ_CAPACITY_10, 0x25);
    assert_eq!(SCSI_OP_READ_10, 0x28);
    assert_eq!(SCSI_OP_WRITE_10, 0x2A);
    assert_eq!(SCSI_OP_REPORT_LUNS, 0xA0);
    assert_eq!(SCSI_OP_INVALID, 0xFF);
    assert_eq!(SCSI_INQUIRY_DEFAULT_ALLOC_LEN, 36);
}

#[test]
fn test_m159_lsi53c895a_8b_scripts_insn_and_16b_scsi_cdb_wire_codecs() {
    assert_eq!(LsiScriptsInsnWire::SIZE, 8);
    assert_eq!(LsiScsiCdbWire::SIZE, 16);
    assert_eq!(LSI_SCRIPTS_DCMD_BLOCK_MOVE_DATA_IN, 0x01);
    assert_eq!(LSI_SCRIPTS_DCMD_BLOCK_MOVE_CMD, 0x02);
    assert_eq!(LSI_SCRIPTS_DCMD_JUMP_NOP, 0x80);
    assert_eq!(LSI_SCRIPTS_DBC_MASK, 0x00FF_FFFF);

    let insn = LsiScriptsInsnWire::new_cmd_move(0x4900_0100, 16);
    assert_eq!(insn.dcmd(), LSI_SCRIPTS_DCMD_BLOCK_MOVE_CMD);
    assert_eq!(insn.dbc(), 16);
    assert_eq!(insn.dcmd_dbc, 0x0200_0010);
    assert_eq!(insn.dsps_addr, 0x4900_0100);

    let insn_raw = insn.encode();
    assert_eq!(insn_raw, [0x10, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x49]);
    assert_eq!(LsiScriptsInsnWire::decode(&insn_raw), Some(insn));
    assert_eq!(LsiScriptsInsnWire::decode(&insn_raw[..7]), None);

    let raw_insn = LsiScriptsInsnWire::new(0x8000_0000, 0x4900_0008);
    assert_eq!(raw_insn.dcmd(), LSI_SCRIPTS_DCMD_JUMP_NOP);
    assert_eq!(raw_insn.dbc(), 0);
    assert_eq!(
        LsiScriptsInsnWire::decode(&raw_insn.encode()),
        Some(raw_insn)
    );

    let inq = LsiScsiCdbWire::new_inquiry(36);
    assert_eq!(inq.opcode(), SCSI_OP_INQUIRY);
    assert_eq!(inq.cdb[0], 0x12);
    assert_eq!(inq.cdb[4], 36);
    assert_eq!(inq.cdb[1], 0);
    assert_eq!(inq.cdb[15], 0);

    let inq_raw = inq.encode();
    assert_eq!(inq_raw.len(), 16);
    assert_eq!(LsiScsiCdbWire::decode(&inq_raw), Some(inq));
    assert_eq!(LsiScsiCdbWire::decode(&inq_raw[..15]), None);

    let tur = LsiScsiCdbWire::for_opcode(SCSI_OP_TEST_UNIT_READY);
    assert_eq!(tur.opcode(), SCSI_OP_TEST_UNIT_READY);
    assert_eq!(tur.cdb, [0u8; 16]);
}

#[test]
fn test_m159_lsi53c895a_istat_srst_scratcha_init_without_dsp_trigger() {
    let ctrl = PciLsi53c895aController::from_simulated_for_test(
        LSI_INITIATOR_ID_DEFAULT,
        LSI_SCRATCHA_MAGIC,
        LSI_SCRIPTS_SRAM_BYTES,
    )
    .unwrap();

    assert_eq!(ctrl.mapped_bar_index(), LSI53C_BAR1_MMIO_INDEX);
    assert!(ctrl.has_bar2_sram_mmio());
    assert_eq!(ctrl.simulated_srst_pulses(), 1);
    assert_eq!(ctrl.initiator_id(), 7);
    assert_eq!(ctrl.scratcha_signature(), LSI_SCRATCHA_MAGIC);
    assert_eq!(ctrl.scripts_ram_bytes(), 8192);
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert_eq!(ctrl.active_cmd_slot(), 0);

    // `ISTAT` returned to `0x00` after `SRST` pulse, `SCID = 0x47`, `SCRATCHA = 0x5343_5349`,
    // and `DSP` (`0x2C`) left untouched (`0x0000_0000`) so SCRIPTS loop never triggers!
    assert_eq!(ctrl.read_reg_u8(LSI_REG_ISTAT), Ok(0x00));
    assert_eq!(ctrl.read_reg_u8(LSI_REG_SCID), Ok(SCID_RRE | 7));
    assert_eq!(ctrl.read_reg_u8(LSI_REG_DIEN), Ok(0x00));
    assert_eq!(ctrl.read_reg_u8(LSI_REG_SIEN0), Ok(0x00));
    assert_eq!(ctrl.read_reg_u8(LSI_REG_SIEN1), Ok(0x00));
    assert_eq!(ctrl.read_reg_u32(LSI_REG_SCRATCHA), Ok(LSI_SCRATCHA_MAGIC));
    assert_eq!(ctrl.read_reg_u32(LSI_REG_DSP), Ok(0x0000_0000));

    // Initial `8B` `LsiScriptsInsnWire` + `16B` `LsiScsiCdbWire` staged in both DMA & BAR2 SRAM.
    let dma_insn = ctrl.read_staged_scripts_insn(0).unwrap();
    assert_eq!(dma_insn.dcmd(), LSI_SCRIPTS_DCMD_BLOCK_MOVE_CMD);
    assert_eq!(dma_insn.dbc(), 16);
    assert_eq!(dma_insn.dsps_addr, 0x4900_0100);
    assert_eq!(ctrl.read_sram_scripts_insn(0).unwrap(), dma_insn);

    let dma_cdb = ctrl.read_staged_scsi_cdb(0).unwrap();
    assert_eq!(dma_cdb.opcode(), SCSI_OP_INQUIRY);
    assert_eq!(dma_cdb.cdb[4], SCSI_INQUIRY_DEFAULT_ALLOC_LEN);
    assert_eq!(ctrl.read_sram_scsi_cdb(0).unwrap(), dma_cdb);

    // Zero `scratcha_sig` fallback defaults cleanly to `LSI_SCRATCHA_MAGIC`.
    let fallback = PciLsi53c895aController::from_simulated_for_test(7, 0, 8192).unwrap();
    assert_eq!(fallback.scratcha_signature(), LSI_SCRATCHA_MAGIC);
}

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
