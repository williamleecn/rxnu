//! Stage M154 (`v29.4.0`) — `drv-pci-megasas` LSI Logic / Broadcom `MegaRAID SAS 2108`
//! (`megasas-gen2`) PCIe RAID Controller (`1000:0079`, Class `0x0104`, Intel VT-d Domain `31`,
//! `IOVA = 0x4800_0000`, `BAR1` `16 KiB` `0x4000` 64-Bit MMIO MFI Gen2 Doorbell/Queue Port),
//! `MFI_REG_OSP0` Decoding (`max_cmds = 1008`, `max_sge = 80`), `64B` `MfiDcmdFrameWire` & `16B`
//! `MfiSge64Wire` Bus-Master DMA Wire Codecs, `submit_dcmd_probe` Ring Wraparound, and
//! `SeqLock<MegasasTelemetry>` Even-Sequence Parity Suite.

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 2).
use rio_kit::ServiceInstance;

use drv_pci_megasas::{
    encode_mfi_osp0,
    MegasasTelemetry,
    PciMegasasController,
    IOREG_MEGASAS_BUNDLE_ID,
    IOREG_MEGASAS_TRANSPORT,
    MEGASAS_BAR1_MMIO_INDEX,
    MEGASAS_DCMD_DATA_IOVA,
    MEGASAS_DCMD_RING_SLOTS,
    MEGASAS_DMA_IOVA_BASE,
    MEGASAS_MIN_MMIO_BYTES,
    MFI_CMD_DCMD,
    MFI_DCMD_CTRL_GET_INFO,
    MFI_DCMD_LD_GET_INFO,
    MFI_DCMD_LD_GET_LIST,
    MFI_DCMD_PD_GET_LIST,
    MFI_OMSK_MASK_ALL,
    MFI_REG_IQPH,
    MFI_REG_IQPL,
    MFI_REG_OMSK,
    MFI_REG_OSP0,
    MFI_STATE_OPERATIONAL,
    MFI_STATE_READY,
    VTD_MEGASAS_DOMAIN_ID,
};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m154_megasas_bounded_init_and_dcmd_probe_staging() {
    let ctrl =
        PciMegasasController::from_simulated_for_test(MFI_STATE_OPERATIONAL, 1008, 80).unwrap();

    assert_eq!(ctrl.mapped_bar_index(), MEGASAS_BAR1_MMIO_INDEX);
    assert_eq!(ctrl.fw_state_raw(), MFI_STATE_OPERATIONAL);
    assert_eq!(ctrl.max_fw_cmds(), 1008);
    assert_eq!(ctrl.max_sge(), 80);
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert_eq!(ctrl.active_cmd_slot(), 0);

    // Outbound interrupts masked (`MFI_REG_OMSK = 0xFFFF_FFFF`), `IQPL`/`IQPH` untouched (`0`).
    assert_eq!(ctrl.read_reg_u32(MFI_REG_OMSK), Ok(MFI_OMSK_MASK_ALL));
    assert_eq!(ctrl.read_reg_u32(MFI_REG_OSP0), Ok(0xC050_03F0));
    assert_eq!(ctrl.read_reg_u32(MFI_REG_IQPL), Ok(0x0000_0000));
    assert_eq!(ctrl.read_reg_u32(MFI_REG_IQPH), Ok(0x0000_0000));

    // Initial 64B `MfiDcmdFrameWire` staged cleanly at slot 0 in DMA memory (`0x4800_0000`).
    let init_frame = ctrl.read_staged_dcmd_frame(0).unwrap();
    assert_eq!(init_frame.cmd, MFI_CMD_DCMD);
    assert_eq!(init_frame.opcode, MFI_DCMD_CTRL_GET_INFO);
    assert_eq!(init_frame.sge_count, 1);
    assert_eq!(init_frame.data_len, 4096);
    assert_eq!(init_frame.sge.phys_addr, MEGASAS_DCMD_DATA_IOVA);

    let init_sge = ctrl.read_staged_sge(0).unwrap();
    assert_eq!(init_sge.phys_addr, 0x4800_2000);
    assert_eq!(init_sge.length, 4096);

    // `opcode == 0` must return `Err(KernReturn::InvalidArgument)`.
    assert_eq!(ctrl.submit_dcmd_probe(0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.telemetry_snapshot().dcmd_submissions, 0);

    // Valid `submit_dcmd_probe` stages frame + SGE pointing to `0x4800_2000` and returns `Ok(fw_state)`.
    assert_eq!(
        ctrl.submit_dcmd_probe(MFI_DCMD_CTRL_GET_INFO),
        Ok(MFI_STATE_OPERATIONAL)
    );
    assert_eq!(ctrl.active_cmd_slot(), 1);
    assert_eq!(ctrl.telemetry_snapshot().dcmd_submissions, 1);

    let staged0 = ctrl.read_staged_dcmd_frame(0).unwrap();
    assert_eq!(staged0.opcode, MFI_DCMD_CTRL_GET_INFO);
    assert_eq!(staged0.context, 1);
    assert_eq!(staged0.sge.phys_addr, 0x4800_2000);
    assert_eq!(staged0.sge.length, 4096);
}

#[test]
fn test_m154_megasas_dcmd_ring_wraparound_and_from_mmio_for_test() {
    let ctrl = PciMegasasController::from_simulated_for_test(MFI_STATE_READY, 1008, 80).unwrap();
    let opcodes: [u32; 10] = [
        MFI_DCMD_CTRL_GET_INFO,
        MFI_DCMD_PD_GET_LIST,
        MFI_DCMD_LD_GET_LIST,
        MFI_DCMD_LD_GET_INFO,
        MFI_DCMD_CTRL_GET_INFO,
        MFI_DCMD_PD_GET_LIST,
        MFI_DCMD_LD_GET_LIST,
        MFI_DCMD_LD_GET_INFO,
        MFI_DCMD_CTRL_GET_INFO,
        MFI_DCMD_LD_GET_LIST,
    ];

    for (idx, &op) in opcodes.iter().enumerate() {
        let slot = idx % MEGASAS_DCMD_RING_SLOTS;
        assert_eq!(ctrl.active_cmd_slot(), slot);
        assert_eq!(ctrl.submit_dcmd_probe(op), Ok(MFI_STATE_READY));

        let f = ctrl.read_staged_dcmd_frame(slot).unwrap();
        assert_eq!(f.opcode, op);
        assert_eq!(f.context, (idx + 1) as u32);
        assert_eq!(f.sge.phys_addr, 0x4800_2000);

        let s = ctrl.read_staged_sge(slot).unwrap();
        assert_eq!(s.phys_addr, 0x4800_2000);
        assert_eq!(s.length, 4096);
    }

    assert_eq!(ctrl.active_cmd_slot(), 2);
    assert_eq!(ctrl.telemetry_snapshot().dcmd_submissions, 10);
    assert_eq!(
        ctrl.read_staged_dcmd_frame(MEGASAS_DCMD_RING_SLOTS),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_staged_sge(MEGASAS_DCMD_RING_SLOTS),
        Err(KernReturn::InvalidArgument)
    );

    // Verify `from_mmio_for_test` rejects undersized BAR1 (< 0x100) and decodes `OSP0` on valid BAR1.
    if let Ok(tiny) = IoMem::alloc_ram_backed_test_window(0x80) {
        assert_eq!(
            PciMegasasController::from_mmio_for_test(tiny).err(),
            Some(KernReturn::NotSupported)
        );
    }

    match IoMem::alloc_ram_backed_test_window(MEGASAS_MIN_MMIO_BYTES) {
        Ok(bar1) => {
            let osp0 = encode_mfi_osp0(MFI_STATE_READY, 1008, 80);
            bar1.write_u32(MFI_REG_OSP0, osp0).unwrap();
            let mmio_ctrl = PciMegasasController::from_mmio_for_test(bar1).unwrap();
            assert_eq!(mmio_ctrl.fw_state_raw(), MFI_STATE_READY);
            assert_eq!(mmio_ctrl.max_fw_cmds(), 1008);
            assert_eq!(mmio_ctrl.max_sge(), 80);
            assert_eq!(mmio_ctrl.read_reg_u32(MFI_REG_OMSK), Ok(MFI_OMSK_MASK_ALL));
            assert_eq!(
                mmio_ctrl.submit_dcmd_probe(MFI_DCMD_CTRL_GET_INFO),
                Ok(MFI_STATE_READY)
            );
            assert_eq!(mmio_ctrl.telemetry_snapshot().dcmd_submissions, 1);
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }
}

#[test]
fn test_m154_megasas_seqlock_even_sequence_parity_and_ioreg_properties() {
    let mut def = MegasasTelemetry::default();
    assert!(!def.online);
    assert_eq!(def.dcmd_submissions, 0);
    def.vtd_domain_id = VTD_MEGASAS_DOMAIN_ID;
    def.iova_base = MEGASAS_DMA_IOVA_BASE;
    assert_eq!(def, MegasasTelemetry::zeroed());

    let sl = SeqLock::new(MegasasTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    raw.online = true;
    raw.fw_state = MFI_STATE_OPERATIONAL;
    raw.max_cmds = 1008;
    raw.max_sge = 80;
    raw.dcmd_submissions = 1;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.sequence() & 1, 0);
    assert_eq!(sl.read(), raw);

    let ctrl =
        PciMegasasController::from_simulated_for_test(MFI_STATE_OPERATIONAL, 1008, 80).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(
        ctrl.submit_dcmd_probe(MFI_DCMD_CTRL_GET_INFO),
        Ok(MFI_STATE_OPERATIONAL)
    );
    assert_eq!(ctrl.telemetry_sequence(), 2);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    assert_eq!(
        ctrl.submit_dcmd_probe(MFI_DCMD_LD_GET_LIST),
        Ok(MFI_STATE_OPERATIONAL)
    );
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 31);
    assert_eq!(snap.iova_base, 0x4800_0000);
    assert_eq!(snap.fw_state, MFI_STATE_OPERATIONAL);
    assert_eq!(snap.max_cmds, 1008);
    assert_eq!(snap.max_sge, 80);
    assert_eq!(snap.dcmd_submissions, 2);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=31"));
    assert!(summary.contains("iova_base=0x48000000"));
    assert!(summary.contains("fw_state=0xc0000000"));
    assert!(summary.contains("max_cmds=1008"));
    assert!(summary.contains("max_sge=80"));
    assert!(summary.contains("dcmd_submissions=2"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleLsiMegaSAS");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_MEGASAS_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleLsiMegaSAS"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_MEGASAS_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(31)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4800_0000)));
    assert_eq!(
        props.get("MfiFwState"),
        Some(&OsValue::u64(MFI_STATE_OPERATIONAL as u64))
    );
    assert_eq!(props.get("MfiMaxCmds"), Some(&OsValue::u64(1008)));
    assert_eq!(props.get("MfiMaxSge"), Some(&OsValue::u64(80)));
    assert_eq!(props.get("DcmdSubmissions"), Some(&OsValue::u64(2)));
}
