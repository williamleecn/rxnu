#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use bus_pcie::{PciBar, PciBdf, PciDevice};
use drv_intel_gpu::*;
use drv_iographics::*;

fn make_intel_pci(device_id: u16, mggc: u16, bgsm: u32, bdsm_64: u64) -> PciDevice {
    let mut cfg = vec![0u8; 256];
    cfg[0..2].copy_from_slice(&INTEL_VENDOR_ID.to_le_bytes());
    cfg[2..4].copy_from_slice(&device_id.to_le_bytes());
    cfg[PCI_CFG_MGGC..PCI_CFG_MGGC + 2].copy_from_slice(&mggc.to_le_bytes());
    cfg[PCI_CFG_BGSM..PCI_CFG_BGSM + 4].copy_from_slice(&bgsm.to_le_bytes());
    cfg[PCI_CFG_BDSM_LO..PCI_CFG_BDSM_LO + 4].copy_from_slice(&(bdsm_64 as u32).to_le_bytes());
    cfg[PCI_CFG_BDSM_HI..PCI_CFG_BDSM_HI + 4]
        .copy_from_slice(&((bdsm_64 >> 32) as u32).to_le_bytes());

    let mut bars = [None; 6];
    bars[0] = Some(PciBar {
        index: 0,
        phys_addr: 0xDF00_0000,
        size_bytes: BAR0_TOTAL_LEN as u64,
        is_64bit: true,
        prefetchable: false,
    });
    bars[2] = Some(PciBar {
        index: 2,
        phys_addr: 0xC000_0000,
        size_bytes: 256 * 1024 * 1024,
        is_64bit: true,
        prefetchable: true,
    });

    PciDevice::with_simulated_config_space(
        PciBdf {
            bus: 0,
            device: 2,
            function: 0,
        },
        INTEL_VENDOR_ID,
        device_id,
        0x106B,
        device_id,
        0x01,
        0x00,
        0x00,
        PCI_CLASS_DISPLAY,
        11,
        1,
        bars,
        cfg,
    )
}

#[test]
fn test_display_engine_register_ordering_transcoders_and_adlp_workarounds() {
    let sim_kbl = SimulatedMmioBus::new();
    let kbl_plat = classify_intel_device_id(0x3E9B).unwrap();
    let disp_kbl =
        IntelDisplayEngine::new(kbl_plat, Arc::clone(&sim_kbl) as Arc<dyn IntelMmioBus>).unwrap();
    assert_eq!(
        sim_kbl.read_raw_reg(CHICKEN_MISC_2) & CHICKEN_MISC_2_ADLP_BYPASS_DPT,
        0
    );
    assert_eq!(transcoder_offset(IntelGpuGen::Gen9_5KblCfl, 0, true), 0xF000);
    assert_eq!(transcoder_offset(IntelGpuGen::Gen12Tgl, 0, true), 0xF000);
    assert_eq!(transcoder_offset(IntelGpuGen::Gen12_2AdlP, 0, true), 0x0000);

    let mode = DisplayModeDesc::simple_32bpp(1, 1920, 1080, 60);
    disp_kbl.program_pipe_timing(0, &mode, true).unwrap();
    assert_ne!(sim_kbl.read_raw_reg(0xF000 + TRANS_HTOTAL_BASE), 0);
    assert_eq!(
        sim_kbl.read_raw_reg(PIPE_SRCSZ_BASE),
        ((1920 - 1) << 16) | (1080 - 1)
    );
    assert_eq!(
        sim_kbl.read_raw_reg(0xF000 + PIPECONF_BASE),
        PIPECONF_ENABLE | PIPECONF_STATE_ACTIVE
    );

    let sim_adlp = SimulatedMmioBus::new();
    let adlp_plat = classify_intel_device_id(0x46A6).unwrap();
    let disp_adlp =
        IntelDisplayEngine::new(adlp_plat, Arc::clone(&sim_adlp) as Arc<dyn IntelMmioBus>).unwrap();

    assert_ne!(
        sim_adlp.read_raw_reg(CHICKEN_MISC_2) & CHICKEN_MISC_2_ADLP_BYPASS_DPT,
        0
    );
    for pipe in 0..4u32 {
        let arb = sim_adlp.read_raw_reg(pipe_offset(pipe) + PIPE_ARB_CTL_BASE);
        assert_ne!(
            arb & PIPE_ARB_CTL_WA_22012358565,
            0,
            "pipe {pipe} missing Wa_22012358565"
        );
    }

    sim_adlp.clear_logs();
    disp_adlp.program_pipe_timing(0, &mode, true).unwrap();
    assert_ne!(sim_adlp.read_raw_reg(TRANS_HTOTAL_BASE), 0);
    assert_eq!(sim_adlp.read_raw_reg(0xF000 + TRANS_HTOTAL_BASE), 0);
    assert_eq!(
        sim_adlp.read_raw_reg(PIPECONF_BASE),
        PIPECONF_ENABLE | PIPECONF_STATE_ACTIVE
    );

    sim_adlp.clear_logs();
    disp_adlp
        .program_primary_plane(0, 1920, 1080, 1920 * 4, 0x0024_0000)
        .unwrap();
    let plane_writes: Vec<usize> = sim_adlp.write_log().into_iter().map(|(r, _)| r).collect();
    assert_eq!(
        plane_writes,
        vec![
            PLANE_CTL_BASE,
            PLANE_STRIDE_BASE,
            PLANE_POS_BASE,
            PLANE_SIZE_BASE,
            PLANE_OFFSET_BASE,
            PLANE_SURF_BASE,
        ]
    );
    let adlp_plane_ctl = sim_adlp.read_raw_reg(PLANE_CTL_BASE);
    assert_ne!(adlp_plane_ctl & PLANE_CTL_ENABLE, 0);
    assert_ne!(adlp_plane_ctl & PLANE_CTL_FORMAT_BGRA8888, 0);
    assert_ne!(adlp_plane_ctl & PLANE_CTL_ADLP_ARB_SLOTS_MASK, 0);
    assert_eq!(sim_adlp.read_raw_reg(PLANE_STRIDE_BASE), (1920 * 4) >> 6);
    assert_eq!(
        sim_adlp.read_raw_reg(PLANE_SIZE_BASE),
        ((1080 - 1) << 16) | (1920 - 1)
    );
    assert_eq!(sim_adlp.read_raw_reg(PLANE_SURF_BASE), 0x0024_0000);

    sim_adlp.clear_logs();
    disp_adlp
        .program_cursor(0, -12, -34, 64, true, 0x0028_0000)
        .unwrap();
    let cur_writes: Vec<usize> = sim_adlp.write_log().into_iter().map(|(r, _)| r).collect();
    assert_eq!(cur_writes, vec![CUR_POS_BASE, CUR_CTL_BASE, CUR_BASE_BASE]);
    assert_eq!(
        sim_adlp.read_raw_reg(CUR_POS_BASE),
        CUR_POS_Y_SIGN | (34 << 16) | CUR_POS_X_SIGN | 12
    );
    assert_eq!(
        sim_adlp.read_raw_reg(CUR_CTL_BASE),
        CUR_CTL_MODE_64X64_ARGB | CUR_CTL_ADLP_ENABLE_BIT28
    );
    assert_eq!(sim_adlp.read_raw_reg(CUR_BASE_BASE), 0x0028_0000);

    disp_kbl
        .program_cursor(1, 100, 200, 128, true, 0x0030_0000)
        .unwrap();
    assert_eq!(
        sim_kbl.read_raw_reg(pipe_offset(1) + CUR_CTL_BASE),
        CUR_CTL_MODE_128X128_ARGB
    );
    disp_kbl
        .program_cursor(1, 100, 200, 256, true, 0x0030_0000)
        .unwrap();
    assert_eq!(
        sim_kbl.read_raw_reg(pipe_offset(1) + CUR_CTL_BASE),
        CUR_CTL_MODE_256X256_ARGB
    );
    disp_kbl
        .program_cursor(1, 0, 0, 64, false, 0x0030_0000)
        .unwrap();
    assert_eq!(sim_kbl.read_raw_reg(pipe_offset(1) + CUR_CTL_BASE), 0);
}

#[test]
fn test_display_vblank_and_flip_irq_demux_gen9_and_gen12() {
    let sim9 = SimulatedMmioBus::new();
    let disp9 = IntelDisplayEngine::new(
        classify_intel_device_id(0x5912).unwrap(),
        Arc::clone(&sim9) as Arc<dyn IntelMmioBus>,
    )
    .unwrap();
    disp9.set_pipe_irq_enable(0, true).unwrap();
    sim9.set_raw_reg(
        GEN8_MASTER_IRQ,
        GEN8_MASTER_IRQ_ENABLE | (1 << 16) | (1 << 18),
    );
    sim9.set_raw_reg(DE_PIPE_IIR_BASE, DE_PIPE_VBLANK);
    sim9.set_raw_reg(
        DE_PIPE_IIR_BASE + 2 * DE_PIPE_IRQ_STRIDE,
        DE_PIPE_FLIP_DONE,
    );

    sim9.clear_logs();
    let ev9 = disp9.handle_display_irq();
    assert_eq!(ev9, vec![(0, true, false), (2, false, true)]);
    assert_eq!(sim9.read_raw_reg(DE_PIPE_IIR_BASE), 0);
    assert_eq!(
        sim9.read_raw_reg(DE_PIPE_IIR_BASE + 2 * DE_PIPE_IRQ_STRIDE),
        0
    );
    assert!(sim9
        .write_log()
        .contains(&(DE_PIPE_IIR_BASE, DE_PIPE_VBLANK)));
    assert!(disp9.handle_display_irq().is_empty());
    assert_eq!(disp9.pipe_counters(0), (1, 0));
    assert_eq!(disp9.pipe_counters(2), (0, 1));

    let sim12 = SimulatedMmioBus::new();
    let disp12 = IntelDisplayEngine::new(
        classify_intel_device_id(0x46A6).unwrap(),
        Arc::clone(&sim12) as Arc<dyn IntelMmioBus>,
    )
    .unwrap();
    sim12.set_raw_reg(GEN11_GFX_MSTR_IRQ, GEN11_MASTER_IRQ_ENABLE);
    sim12.set_raw_reg(GEN8_MASTER_IRQ, GEN8_MASTER_IRQ_ENABLE | (1 << 19));
    sim12.set_raw_reg(
        DE_PIPE_IIR_BASE + 3 * DE_PIPE_IRQ_STRIDE,
        DE_PIPE_VBLANK | DE_PIPE_FLIP_DONE,
    );
    assert!(disp12.handle_display_irq().is_empty());
    assert_ne!(
        sim12.read_raw_reg(DE_PIPE_IIR_BASE + 3 * DE_PIPE_IRQ_STRIDE),
        0
    );

    sim12.set_raw_reg(
        GEN11_GFX_MSTR_IRQ,
        GEN11_MASTER_IRQ_ENABLE | GEN11_DISPLAY_IRQ,
    );
    let ev12 = disp12.handle_display_irq();
    assert_eq!(ev12, vec![(3, true, true)]);
    assert_eq!(
        sim12.read_raw_reg(DE_PIPE_IIR_BASE + 3 * DE_PIPE_IRQ_STRIDE),
        0
    );
    assert_eq!(disp12.pipe_counters(3), (1, 1));
}

#[test]
fn test_rcs0_bcs0_execlist_submission_and_pipe_control_opcodes() {
    let mut rb = RingCommandBuilder::new();
    rb.emit_noop();
    rb.emit_mi_load_register_imm(0x2030, 0x0000_0040);
    rb.emit_mi_store_data_imm(0x0025_0000, 0x1122_3344_5566_7788);
    rb.emit_mi_flush_dw(0x0025_0008, 0xDEAD_BEEF_CAFE_BABE);
    rb.emit_mi_batch_buffer_start(0x0026_0000);
    rb.emit_batch_buffer_end();
    assert_eq!(rb.dwords()[0], MI_NOOP);
    assert_eq!(&rb.dwords()[1..4], &[0x1100_0001, 0x2030, 0x0000_0040]);
    assert_eq!(
        &rb.dwords()[4..9],
        &[0x1040_0003, 0x0025_0000, 0, 0x5566_7788, 0x1122_3344]
    );
    assert_eq!(
        &rb.dwords()[9..14],
        &[0x1300_4003, 0x0025_0008, 0, 0xCAFE_BABE, 0xDEAD_BEEF]
    );
    assert_eq!(&rb.dwords()[14..17], &[0x1880_0001, 0x0026_0000, 0]);
    assert_eq!(rb.dwords()[17], MI_BATCH_BUFFER_END);

    let lrc = build_lrc_register_context_page(RCS0_MMIO_BASE, 0x0020_0000, 64, 16 * 1024);
    assert_eq!(lrc.len(), LRC_PAGE_DWORDS);
    assert_eq!(lrc[0], MI_NOOP);
    assert_eq!(lrc[1], MI_LOAD_REGISTER_IMM_BASE | 13);
    assert_eq!(lrc[16], MI_BATCH_BUFFER_END);

    let sim9 = SimulatedMmioBus::new();
    let pci9 = make_intel_pci(0x3E9B, (2 << 8) | (3 << 6), 0x7C00_0000, 0);
    let ctrl9 =
        IntelGpuController::from_mmio_and_pci(&pci9, Arc::clone(&sim9) as Arc<dyn IntelMmioBus>)
            .unwrap();
    sim9.clear_logs();

    let fence9 = ctrl9
        .command_engine()
        .submit_command_buffer(&AccelCommandSubmission {
            queue_id: 1,
            shmem_id: 1,
            cmd_offset: 0,
            cmd_size: 16,
            fence_value: 42,
            payload: vec![0xAA; 16],
        })
        .unwrap();
    assert_eq!(fence9, 42);
    assert_eq!(ctrl9.command_engine().completed_fence(), 42);

    let ring9 = ctrl9.command_engine().last_ring_dwords();
    assert_eq!(ring9[0], MI_BATCH_BUFFER_START_GGTT);
    assert_eq!(ring9[3], GFX_OP_PIPE_CONTROL_6DW);
    let pc_flags9 = ring9[4];
    assert_ne!(pc_flags9 & PIPE_CONTROL_CS_STALL, 0);
    assert_ne!(pc_flags9 & PIPE_CONTROL_RENDER_TARGET_CACHE_FLUSH, 0);
    assert_ne!(pc_flags9 & PIPE_CONTROL_DC_FLUSH_ENABLE, 0);
    assert_ne!(pc_flags9 & PIPE_CONTROL_POST_SYNC_WRITE_IMM, 0);
    assert_eq!(pc_flags9 & PIPE_CONTROL_HDC_PIPELINE_FLUSH, 0);
    assert_eq!(pc_flags9 & PIPE_CONTROL_DEPTH_STALL, 0);

    let log9 = sim9.write_log();
    let expected_desc9 = encode_execlist_descriptor(
        IntelGpuGen::Gen9_5KblCfl,
        ctrl9.command_engine().rcs0_lrca_ggtt(),
        1,
    );
    assert_eq!(
        log9,
        vec![
            (FORCEWAKE_RENDER_REQ, 0x0001_0001),
            (RCS0_MMIO_BASE + RING_ELSP_OFF, (expected_desc9 >> 32) as u32),
            (RCS0_MMIO_BASE + RING_ELSP_OFF, expected_desc9 as u32),
            (FORCEWAKE_RENDER_REQ, 0x0001_0000),
        ]
    );

    let sim12 = SimulatedMmioBus::new();
    let pci12 = make_intel_pci(0x46A6, (4 << 8) | (3 << 6), 0x7B00_0000, 0x0000_0004_7000_0000);
    let ctrl12 =
        IntelGpuController::from_mmio_and_pci(&pci12, Arc::clone(&sim12) as Arc<dyn IntelMmioBus>)
            .unwrap();
    sim12.clear_logs();

    let fence12 = ctrl12
        .command_engine()
        .submit_command_buffer(&AccelCommandSubmission {
            queue_id: 1,
            shmem_id: 2,
            cmd_offset: 0,
            cmd_size: 8,
            fence_value: 99,
            payload: vec![0x55; 8],
        })
        .unwrap();
    assert_eq!(fence12, 99);

    let ring12 = ctrl12.command_engine().last_ring_dwords();
    assert_eq!(ring12[3], GFX_OP_PIPE_CONTROL_6DW);
    let pc_flags12 = ring12[4];
    assert_ne!(pc_flags12 & PIPE_CONTROL_HDC_PIPELINE_FLUSH, 0);
    assert_ne!(pc_flags12 & PIPE_CONTROL_DEPTH_STALL, 0);

    let expected_desc12 = encode_execlist_descriptor(
        IntelGpuGen::Gen12_2AdlP,
        ctrl12.command_engine().rcs0_lrca_ggtt(),
        1,
    );
    assert_eq!(
        sim12.write_log(),
        vec![
            (FORCEWAKE_RENDER_REQ, 0x0001_0001),
            (RCS0_MMIO_BASE + RING_ELSQ_LO_OFF, expected_desc12 as u32),
            (
                RCS0_MMIO_BASE + RING_ELSQ_HI_OFF,
                (expected_desc12 >> 32) as u32
            ),
            (RCS0_MMIO_BASE + RING_ELSQ_CTL_OFF, ELSQ_CTL_LOAD),
            (FORCEWAKE_RENDER_REQ, 0x0001_0000),
        ]
    );

    sim12.clear_logs();
    let bcs_desc = ctrl12
        .command_engine()
        .submit_execlist(
            IntelEngineId::Bcs0,
            ctrl12.command_engine().bcs0_lrca_ggtt(),
            7,
        )
        .unwrap();
    assert_eq!(
        sim12.write_log(),
        vec![
            (FORCEWAKE_BLITTER_REQ, 0x0001_0001),
            (BCS0_MMIO_BASE + RING_ELSQ_LO_OFF, bcs_desc as u32),
            (BCS0_MMIO_BASE + RING_ELSQ_HI_OFF, (bcs_desc >> 32) as u32),
            (BCS0_MMIO_BASE + RING_ELSQ_CTL_OFF, ELSQ_CTL_LOAD),
            (FORCEWAKE_BLITTER_REQ, 0x0001_0000),
        ]
    );
}
