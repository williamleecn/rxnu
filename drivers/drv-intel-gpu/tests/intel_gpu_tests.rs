#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use bus_pcie::{PciBar, PciBdf, PciBus, PciDevice};
use drv_intel_gpu::*;
use drv_iographics::*;
use rio_kit::*;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::client_wire::*;
use rxnu_mig_iokit::*;
use rxnu_osserialize::{OsValue, PropMap};

fn make_intel_pci(
    device_id: u16,
    mggc: u16,
    bgsm: u32,
    bdsm_64: u64,
) -> PciDevice {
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

fn read_u32_le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn read_i32_le(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn read_u64_le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}

#[test]
fn test_pci_id_classification_and_bus_driver_filtering() {
    // Gen9.5 KBL & CFL
    let kbl = classify_intel_device_id(0x5912).expect("KBL HD 630");
    assert_eq!(kbl.gen, IntelGpuGen::Gen9_5KblCfl);
    assert_eq!(kbl.ig_platform_id, 0x5912_0000);
    assert_eq!(kbl.metal_plugin_name, "AppleIntelKBLGraphicsMTLDriver");
    assert_eq!(kbl.iogl_bundle_name, "AppleIntelKBLGraphicsGLDriver");
    assert_eq!(kbl.renderer_id, 0x0102_0400);
    assert_eq!(kbl.gen.pipe_count(), 3);

    let cfl = classify_intel_device_id(0x3E9B).expect("CFL UHD 630 Mobile");
    assert_eq!(cfl.gen, IntelGpuGen::Gen9_5KblCfl);
    assert_eq!(cfl.ig_platform_id, 0x3E9B_0000);

    let iris655 = classify_intel_device_id(0x3EA5).expect("CFL Iris Plus 655");
    assert_eq!(iris655.ig_platform_id, 0x3EA5_0009);

    // Gen12 TGL
    let tgl = classify_intel_device_id(0x9A49).expect("TGL Iris Xe");
    assert_eq!(tgl.gen, IntelGpuGen::Gen12Tgl);
    assert_eq!(tgl.ig_platform_id, 0x9A49_0000);
    assert_eq!(tgl.metal_plugin_name, "AppleIntelTGLGraphicsMTLDriver");
    assert_eq!(tgl.iogl_bundle_name, "AppleIntelTGLGraphicsGLDriver");
    assert_eq!(tgl.renderer_id, 0x0102_0406);
    assert_eq!(tgl.gen.pipe_count(), 4);

    // Gen12.2 ADL-P & RPL-P
    let adlp = classify_intel_device_id(0x46A6).expect("ADL-P Iris Xe");
    assert_eq!(adlp.gen, IntelGpuGen::Gen12_2AdlP);
    assert_eq!(adlp.ig_platform_id, 0x46A6_0000);
    assert_eq!(adlp.metal_plugin_name, "AppleIntelTGLGraphicsMTLDriver");
    assert_eq!(adlp.renderer_id, 0x0102_0406);

    for dev_id in [
        0x5916, 0x591B, 0x591C, 0x591E, 0x5923, 0x5926, 0x5927, 0x87C0, 0x3E91, 0x3E92, 0x3E98,
        0x3EA6, 0x9B41, 0x9BC4, 0x9BC5, 0x9BC8, 0x9BCA, 0x9BCC, 0xFF20, 0x9A40, 0x9A48, 0x46A0,
        0x46A1, 0x46A2, 0x46A3, 0x46A8, 0x46AA, 0x46B0, 0x46B3, 0x46C0, 0x46C3, 0x4626, 0x4628,
        0x462A, 0xA7A0,
    ] {
        assert!(
            classify_intel_device_id(dev_id).is_some(),
            "expected device 0x{dev_id:04x} to be supported"
        );
    }

    // Unsupported Intel graphics ID returns None & IoUnsupported from probe()
    assert!(classify_intel_device_id(0x1234).is_none());
    let sim = SimulatedMmioBus::new();
    let drv = IntelGpuDriver::with_mmio(sim);
    let unsupported = Arc::new(make_intel_pci(0x1234, 0x02C0, 0x7C00_0000, 0));
    assert_eq!(drv.probe(&unsupported).err(), Some(KernReturn::IoUnsupported));

    // BusManager<PciBus> binds supported Intel display devices and rejects unsupported ones
    let reg = IoRegistry::new();
    let pci_mgr = BusManager::new(PciBus, &reg);
    let sim_bus = SimulatedMmioBus::new();
    let bus_drv = IntelGpuDriver::with_mmio(sim_bus);
    pci_mgr.add_device(make_intel_pci(0x1234, 0x02C0, 0x7C00_0000, 0));
    pci_mgr.add_device(make_intel_pci(0x3E9B, 0x02C0, 0x7C00_0000, 0));
    assert_eq!(pci_mgr.register_driver(Arc::clone(&bus_drv) as Arc<dyn Driver<PciBus>>), 1);
    assert_eq!(bus_drv.controllers().len(), 1);
    assert_eq!(bus_drv.controllers()[0].platform().device_id, 0x3E9B);
}

#[test]
fn test_stolen_memory_discovery_kbl_tgl_and_adlp_64bit_bdsm() {
    // KBL: GMS = 2 (64 MiB), GGMS = 3 (8 MiB), BGSM = 0x7C00_0001 (low flags masked)
    let kbl_mggc: u16 = (2 << 8) | (3 << 6);
    let kbl_pci = make_intel_pci(0x5912, kbl_mggc, 0x7C00_0001, 0x0000_0004_8000_0001);
    let kbl_st = discover_stolen_memory(&kbl_pci, IntelGpuGen::Gen9_5KblCfl).unwrap();
    assert_eq!(kbl_st.gms, 2);
    assert_eq!(kbl_st.ggms, 3);
    assert_eq!(kbl_st.stolen_size_bytes, 64 * 1024 * 1024);
    assert_eq!(kbl_st.ggtt_size_bytes, 8 * 1024 * 1024);
    assert_eq!(kbl_st.stolen_base, 0x7C00_0000);
    assert!(!kbl_st.used_bdsm_64bit);

    // TGL: GMS = 0xF4 ((0xF4 - 0xEF) * 4 MiB = 20 MiB), GGMS = 2 (4 MiB), uses BGSM
    let tgl_mggc: u16 = (0xF4 << 8) | (2 << 6);
    let tgl_pci = make_intel_pci(0x9A49, tgl_mggc, 0x8400_000F, 0);
    let tgl_st = discover_stolen_memory(&tgl_pci, IntelGpuGen::Gen12Tgl).unwrap();
    assert_eq!(tgl_st.stolen_size_bytes, 20 * 1024 * 1024);
    assert_eq!(tgl_st.ggtt_size_bytes, 4 * 1024 * 1024);
    assert_eq!(tgl_st.stolen_base, 0x8400_0000);
    assert!(!tgl_st.used_bdsm_64bit);

    // ADL-P: 64-bit BDSM above 4 GiB (`0x0000_0004_7000_0001` -> `0x0000_0004_7000_0000`)
    let adlp_mggc: u16 = (4 << 8) | (3 << 6); // 128 MiB stolen, 8 MiB GGTT
    let adlp_pci = make_intel_pci(0x46A6, adlp_mggc, 0x7B00_0000, 0x0000_0004_7000_0001);
    let adlp_st = discover_stolen_memory(&adlp_pci, IntelGpuGen::Gen12_2AdlP).unwrap();
    assert_eq!(adlp_st.stolen_size_bytes, 128 * 1024 * 1024);
    assert_eq!(adlp_st.ggtt_size_bytes, 8 * 1024 * 1024);
    assert_eq!(adlp_st.stolen_base, 0x0000_0004_7000_0000);
    assert!(adlp_st.used_bdsm_64bit);

    // ADL-P fallback to BGSM when BDSM == 0, plus GGMS = 1 (2 MiB) & GMS = 0 (0 bytes)
    let fallback_pci = make_intel_pci(0x46A6, 1 << 6, 0x7A00_0001, 0);
    let fb_st = discover_stolen_memory(&fallback_pci, IntelGpuGen::Gen12_2AdlP).unwrap();
    assert_eq!(fb_st.stolen_size_bytes, 0);
    assert_eq!(fb_st.ggtt_size_bytes, 2 * 1024 * 1024);
    assert_eq!(fb_st.stolen_base, 0x7A00_0000);
    assert!(!fb_st.used_bdsm_64bit);
}

#[test]
fn test_forcewake_domains_and_pat_initialization() {
    // Gen9.5 Forcewake domains & PAT (0x40E0 / 0x40E4)
    let sim9 = SimulatedMmioBus::new();
    init_pat_registers(sim9.as_ref(), IntelGpuGen::Gen9_5KblCfl).unwrap();
    assert_eq!(sim9.read_raw_reg(GEN9_PAT_LOW_REG), 0x0007_0406);
    assert_eq!(sim9.read_raw_reg(GEN9_PAT_HIGH_REG), 0x0000_0003);

    for (dom, req, ack) in [
        (ForcewakeDomain::Render, 0xA278, 0x0D84),
        (ForcewakeDomain::Media, 0xA270, 0x0D88),
        (ForcewakeDomain::Blitter, 0xA188, 0x13_0044),
    ] {
        forcewake_acquire(sim9.as_ref(), IntelGpuGen::Gen9_5KblCfl, dom).unwrap();
        assert_eq!(sim9.read_raw_reg(req), 0x0001_0001);
        assert_eq!(sim9.read_raw_reg(ack) & 1, 1);
        forcewake_release(sim9.as_ref(), IntelGpuGen::Gen9_5KblCfl, dom).unwrap();
        assert_eq!(sim9.read_raw_reg(req), 0x0001_0000);
        assert_eq!(sim9.read_raw_reg(ack) & 1, 0);
    }
    assert_eq!(
        forcewake_acquire(sim9.as_ref(), IntelGpuGen::Gen9_5KblCfl, ForcewakeDomain::Vcs0),
        Err(KernReturn::IoUnsupported)
    );

    // Gen12 / ADL-P Forcewake domains & PAT (0x4800..0x481C)
    let sim12 = SimulatedMmioBus::new();
    init_pat_registers(sim12.as_ref(), IntelGpuGen::Gen12_2AdlP).unwrap();
    let expected_pat = [3u32, 0, 3, 3, 3, 3, 3, 3];
    for (i, &exp) in expected_pat.iter().enumerate() {
        assert_eq!(sim12.read_raw_reg(0x4800 + i * 4), exp);
    }

    for (dom, req, ack) in [
        (ForcewakeDomain::Render, 0xA278, 0x0D84),
        (ForcewakeDomain::GlobalBlitter, 0xA188, 0x13_0044),
        (ForcewakeDomain::Vcs0, 0xA540, 0x0D50),
        (ForcewakeDomain::Vcs2, 0xA548, 0x0D58),
        (ForcewakeDomain::Vecs0, 0xA560, 0x0D70),
    ] {
        with_forcewake(sim12.as_ref(), IntelGpuGen::Gen12_2AdlP, dom, |mmio| {
            assert_eq!(mmio.read32(ack)? & 1, 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(sim12.read_raw_reg(req), 0x0001_0000);
        assert_eq!(sim12.read_raw_reg(ack) & 1, 0);
    }
    assert_eq!(
        forcewake_acquire(sim12.as_ref(), IntelGpuGen::Gen12Tgl, ForcewakeDomain::Media),
        Err(KernReturn::IoUnsupported)
    );
}

#[test]
fn test_ggtt_pte_encoding_lm_zero_and_posting_readback() {
    // Gen9.5 PTE includes PAT bits [4:3] + Valid bit 0
    let sim9 = SimulatedMmioBus::new();
    let ggtt9 = GgttManager::new(IntelGpuGen::Gen9_5KblCfl, Arc::clone(&sim9) as Arc<dyn IntelMmioBus>, GGTT_SIZE_8MB);
    let m9 = ggtt9.map_pages(&[0x0000_0001_2345_6000, 0x0000_0001_2345_7000], 2).unwrap();
    assert_eq!(m9.ggtt_addr, GGTT_ALLOC_BASE);
    let pte9_0 = ggtt9.read_pte(m9.ggtt_addr).unwrap();
    let pte9_1 = ggtt9.read_pte(m9.ggtt_addr + 4096).unwrap();
    assert_eq!(pte9_0, 0x0000_0001_2345_6000 | (2 << 3) | 1);
    assert_eq!(pte9_1, 0x0000_0001_2345_7000 | (2 << 3) | 1);
    // Verify posting readback occurred on the last PTE and GFX_FLSH_CNTL_GEN6 was written
    assert!(sim9.ggtt_read_log().contains(&(m9.pte_bar0_offset + 8)));
    assert!(sim9.write_log().contains(&(GFX_FLSH_CNTL_GEN6, 1)));

    // Gen12 / ADL-P PTE MUST NEVER set bit 1 (LM = Local/Discrete VRAM)!
    let sim12 = SimulatedMmioBus::new();
    let ggtt12 = GgttManager::new(IntelGpuGen::Gen12_2AdlP, Arc::clone(&sim12) as Arc<dyn IntelMmioBus>, GGTT_SIZE_8MB);
    let m12 = ggtt12.map_pages(&[0x0000_0004_7000_1000, 0x0000_0004_7000_2002], 3).unwrap();
    let pte12_0 = sim12.read_raw_ggtt(m12.pte_bar0_offset);
    let pte12_1 = sim12.read_raw_ggtt(m12.pte_bar0_offset + 8);
    assert_eq!(pte12_0, 0x0000_0004_7000_1001);
    assert_eq!(pte12_1, 0x0000_0004_7000_2001);
    assert_eq!(pte12_0 & GGTT_PTE_GEN12_LM, 0, "Gen12/ADL-P GGTT PTE bit 1 (LM) MUST be 0");
    assert_eq!(pte12_1 & GGTT_PTE_GEN12_LM, 0, "Gen12/ADL-P GGTT PTE bit 1 (LM) MUST be 0");
    assert!(sim12.ggtt_read_log().contains(&(m12.pte_bar0_offset + 8)));

    // Unmap clears PTEs
    ggtt12.unmap(m12.ggtt_addr).unwrap();
    assert_eq!(sim12.read_raw_ggtt(m12.pte_bar0_offset), 0);
    assert_eq!(ggtt12.active_mapping_count(), 0);
}

#[test]
fn test_display_engine_register_ordering_transcoders_and_adlp_workarounds() {
    // 1) KBL eDP uses Transcoder eDP (0xF000) and does NOT apply ADL-P DPT workaround
    let sim_kbl = SimulatedMmioBus::new();
    let kbl_plat = classify_intel_device_id(0x3E9B).unwrap();
    let disp_kbl = IntelDisplayEngine::new(kbl_plat, Arc::clone(&sim_kbl) as Arc<dyn IntelMmioBus>).unwrap();
    assert_eq!(sim_kbl.read_raw_reg(CHICKEN_MISC_2) & CHICKEN_MISC_2_ADLP_BYPASS_DPT, 0);
    assert_eq!(transcoder_offset(IntelGpuGen::Gen9_5KblCfl, 0, true), 0xF000);
    assert_eq!(transcoder_offset(IntelGpuGen::Gen12Tgl, 0, true), 0xF000);
    assert_eq!(transcoder_offset(IntelGpuGen::Gen12_2AdlP, 0, true), 0x0000);

    let mode = DisplayModeDesc::simple_32bpp(1, 1920, 1080, 60);
    disp_kbl.program_pipe_timing(0, &mode, true).unwrap();
    assert_ne!(sim_kbl.read_raw_reg(0xF000 + TRANS_HTOTAL_BASE), 0);
    assert_eq!(sim_kbl.read_raw_reg(PIPE_SRCSZ_BASE), ((1920 - 1) << 16) | (1080 - 1));
    assert_eq!(
        sim_kbl.read_raw_reg(0xF000 + PIPECONF_BASE),
        PIPECONF_ENABLE | PIPECONF_STATE_ACTIVE
    );

    // 2) ADL-P applies CHICKEN_MISC_2 bit 30 & PIPE_ARB_CTL bit 13 on all 4 pipes,
    //    uses Transcoder A (0x0000) for eDP, and strictly orders PLANE_SURF & CUR_BASE LAST!
    let sim_adlp = SimulatedMmioBus::new();
    let adlp_plat = classify_intel_device_id(0x46A6).unwrap();
    let disp_adlp = IntelDisplayEngine::new(adlp_plat, Arc::clone(&sim_adlp) as Arc<dyn IntelMmioBus>).unwrap();

    assert_ne!(sim_adlp.read_raw_reg(CHICKEN_MISC_2) & CHICKEN_MISC_2_ADLP_BYPASS_DPT, 0);
    for pipe in 0..4u32 {
        let arb = sim_adlp.read_raw_reg(pipe_offset(pipe) + PIPE_ARB_CTL_BASE);
        assert_ne!(arb & PIPE_ARB_CTL_WA_22012358565, 0, "pipe {pipe} missing Wa_22012358565");
    }

    sim_adlp.clear_logs();
    disp_adlp.program_pipe_timing(0, &mode, true).unwrap();
    assert_ne!(sim_adlp.read_raw_reg(TRANS_HTOTAL_BASE), 0);
    assert_eq!(sim_adlp.read_raw_reg(0xF000 + TRANS_HTOTAL_BASE), 0);
    assert_eq!(
        sim_adlp.read_raw_reg(PIPECONF_BASE),
        PIPECONF_ENABLE | PIPECONF_STATE_ACTIVE
    );

    // Verify PLANE_SURF is written STRICTLY LAST after PLANE_CTL/STRIDE/POS/SIZE/OFFSET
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
    assert_eq!(sim_adlp.read_raw_reg(PLANE_SIZE_BASE), ((1080 - 1) << 16) | (1920 - 1));
    assert_eq!(sim_adlp.read_raw_reg(PLANE_SURF_BASE), 0x0024_0000);

    // Verify CUR_BASE is written STRICTLY LAST after CUR_POS & CUR_CTL, with negative coords & ADL-P bit 28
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

    // Verify 128/256 & hidden cursor modes on KBL (no ADL-P bit 28)
    disp_kbl.program_cursor(1, 100, 200, 128, true, 0x0030_0000).unwrap();
    assert_eq!(sim_kbl.read_raw_reg(pipe_offset(1) + CUR_CTL_BASE), CUR_CTL_MODE_128X128_ARGB);
    disp_kbl.program_cursor(1, 100, 200, 256, true, 0x0030_0000).unwrap();
    assert_eq!(sim_kbl.read_raw_reg(pipe_offset(1) + CUR_CTL_BASE), CUR_CTL_MODE_256X256_ARGB);
    disp_kbl.program_cursor(1, 0, 0, 64, false, 0x0030_0000).unwrap();
    assert_eq!(sim_kbl.read_raw_reg(pipe_offset(1) + CUR_CTL_BASE), 0);
}

#[test]
fn test_display_vblank_and_flip_irq_demux_gen9_and_gen12() {
    // Gen9.5 KBL: Master IRQ 0x44200 -> DE_PIPE_IIR (pipe 0 VBLANK, pipe 2 FLIP_DONE)
    let sim9 = SimulatedMmioBus::new();
    let disp9 = IntelDisplayEngine::new(
        classify_intel_device_id(0x5912).unwrap(),
        Arc::clone(&sim9) as Arc<dyn IntelMmioBus>,
    )
    .unwrap();
    disp9.set_pipe_irq_enable(0, true).unwrap();
    sim9.set_raw_reg(GEN8_MASTER_IRQ, GEN8_MASTER_IRQ_ENABLE | (1 << 16) | (1 << 18));
    sim9.set_raw_reg(DE_PIPE_IIR_BASE, DE_PIPE_VBLANK);
    sim9.set_raw_reg(DE_PIPE_IIR_BASE + 2 * DE_PIPE_IRQ_STRIDE, DE_PIPE_FLIP_DONE);

    sim9.clear_logs();
    let ev9 = disp9.handle_display_irq();
    assert_eq!(ev9, vec![(0, true, false), (2, false, true)]);
    // Confirm W1C ack writes cleared DE_PIPE_IIR
    assert_eq!(sim9.read_raw_reg(DE_PIPE_IIR_BASE), 0);
    assert_eq!(sim9.read_raw_reg(DE_PIPE_IIR_BASE + 2 * DE_PIPE_IRQ_STRIDE), 0);
    assert!(sim9.write_log().contains(&(DE_PIPE_IIR_BASE, DE_PIPE_VBLANK)));
    assert!(disp9.handle_display_irq().is_empty());
    assert_eq!(disp9.pipe_counters(0), (1, 0));
    assert_eq!(disp9.pipe_counters(2), (0, 1));

    // Gen12 / ADL-P: requires GEN11_GFX_MSTR_IRQ (0x190010) bit 16 set before reading 0x44200
    let sim12 = SimulatedMmioBus::new();
    let disp12 = IntelDisplayEngine::new(
        classify_intel_device_id(0x46A6).unwrap(),
        Arc::clone(&sim12) as Arc<dyn IntelMmioBus>,
    )
    .unwrap();
    sim12.set_raw_reg(GEN11_GFX_MSTR_IRQ, GEN11_MASTER_IRQ_ENABLE); // bit 16 = 0
    sim12.set_raw_reg(GEN8_MASTER_IRQ, GEN8_MASTER_IRQ_ENABLE | (1 << 19)); // pipe 3 (D)
    sim12.set_raw_reg(
        DE_PIPE_IIR_BASE + 3 * DE_PIPE_IRQ_STRIDE,
        DE_PIPE_VBLANK | DE_PIPE_FLIP_DONE,
    );
    assert!(disp12.handle_display_irq().is_empty());
    assert_ne!(sim12.read_raw_reg(DE_PIPE_IIR_BASE + 3 * DE_PIPE_IRQ_STRIDE), 0);

    // Now assert GEN11_DISPLAY_IRQ (bit 16) -> demuxes Pipe D (pipe 3) and acks IIR
    sim12.set_raw_reg(GEN11_GFX_MSTR_IRQ, GEN11_MASTER_IRQ_ENABLE | GEN11_DISPLAY_IRQ);
    let ev12 = disp12.handle_display_irq();
    assert_eq!(ev12, vec![(3, true, true)]);
    assert_eq!(sim12.read_raw_reg(DE_PIPE_IIR_BASE + 3 * DE_PIPE_IRQ_STRIDE), 0);
    assert_eq!(disp12.pipe_counters(3), (1, 1));
}

#[test]
fn test_rcs0_bcs0_execlist_submission_and_pipe_control_opcodes() {
    // Verify RingCommandBuilder & LRC Page 1 builder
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

    // 1) Gen9.5 KBL: submits ELSP (+0x230) high dword then low dword under Render Forcewake,
    //    and PIPE_CONTROL omits Gen12-only HDC_PIPELINE_FLUSH & DEPTH_STALL
    let sim9 = SimulatedMmioBus::new();
    let pci9 = make_intel_pci(0x3E9B, (2 << 8) | (3 << 6), 0x7C00_0000, 0);
    let ctrl9 = IntelGpuController::from_mmio_and_pci(&pci9, Arc::clone(&sim9) as Arc<dyn IntelMmioBus>).unwrap();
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

    // 2) Gen12.2 ADL-P: submits ELSQ (+0x510/+0x514) + ELSQ_CTL (+0x550 = 1) under Render Forcewake,
    //    and PIPE_CONTROL sets HDC_PIPELINE_FLUSH (0x200) & DEPTH_STALL (0x2000)!
    let sim12 = SimulatedMmioBus::new();
    let pci12 = make_intel_pci(0x46A6, (4 << 8) | (3 << 6), 0x7B00_0000, 0x0000_0004_7000_0000);
    let ctrl12 = IntelGpuController::from_mmio_and_pci(&pci12, Arc::clone(&sim12) as Arc<dyn IntelMmioBus>).unwrap();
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
            (RCS0_MMIO_BASE + RING_ELSQ_HI_OFF, (expected_desc12 >> 32) as u32),
            (RCS0_MMIO_BASE + RING_ELSQ_CTL_OFF, ELSQ_CTL_LOAD),
            (FORCEWAKE_RENDER_REQ, 0x0001_0000),
        ]
    );

    // Also verify BCS0 submission uses GlobalBlitter Forcewake (0xA188) & BCS0 base (0x22000)
    sim12.clear_logs();
    let bcs_desc = ctrl12
        .command_engine()
        .submit_execlist(IntelEngineId::Bcs0, ctrl12.command_engine().bcs0_lrca_ggtt(), 7)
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

#[test]
fn test_full_ioregistry_and_mig_roundtrip_adlp_and_kbl() {
    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));
    let wrangler = IoDisplayWranglerService::new();

    // Publish ADL-P (`0x46A6`) under a PCI parent node
    let sim = SimulatedMmioBus::new();
    let pci = make_intel_pci(0x46A6, (4 << 8) | (3 << 6), 0x7B00_0000, 0x0000_0004_7000_0000);
    let ctrl = IntelGpuController::from_mmio_and_pci(&pci, Arc::clone(&sim) as Arc<dyn IntelMmioBus>).unwrap();
    let gfx_parent = RegistryEntry::new("IGPU@2", "IOPCIDevice", PropMap::new());
    RegistryEntry::attach_child(registry.root(), Arc::clone(&gfx_parent));
    let published = ctrl.publish_to_registry(&registry, &gfx_parent, Some(&wrangler));

    // Verify full IORegistry hierarchy and experimental properties
    assert_eq!(published.controller_entry.class_name(), "AppleIntelFramebufferController");
    assert_eq!(published.framebuffer_tree.fb_entry.name(), "AppleIntelFramebuffer@0");
    assert_eq!(published.framebuffer_tree.connect_entry.name(), "display0");
    assert_eq!(published.framebuffer_tree.display_entry.name(), "AppleDisplay");
    assert_eq!(published.accel_entry.class_name(), "IntelAccelerator");
    assert!(published.accel_entry.conforms_to("IOGraphicsAccelerator2"));
    assert!(published.framebuffer_tree.fb_entry.conforms_to("IOFramebuffer"));
    assert_eq!(wrangler.attached_framebuffers(), vec![published.framebuffer_tree.fb_entry.entry_id()]);

    let ctrl_props = published.controller_entry.snapshot_properties();
    assert_eq!(
        ctrl_props.get("AAPL,ig-platform-id"),
        Some(&OsValue::Data(0x46A6_0000u32.to_le_bytes().to_vec()))
    );
    assert_eq!(ctrl_props.get("RXNU_Intel_Experimental"), Some(&OsValue::Bool(true)));

    let fb_props = published.framebuffer_tree.fb_entry.snapshot_properties();
    assert_eq!(fb_props.get("AAPL,slot-name"), Some(&OsValue::string("Internal@0,2,0")));
    assert_eq!(fb_props.get("RXNU_Intel_Gen"), Some(&OsValue::string("Gen12.2-ADL-P")));
    assert_eq!(fb_props.get("RXNU_Intel_Experimental"), Some(&OsValue::Bool(true)));

    let acc_props = published.accel_entry.snapshot_properties();
    assert_eq!(
        acc_props.get("MetalPluginName"),
        Some(&OsValue::string("AppleIntelTGLGraphicsMTLDriver"))
    );
    assert_eq!(
        acc_props.get("IOGLBundleName"),
        Some(&OsValue::string("AppleIntelTGLGraphicsGLDriver"))
    );
    assert_eq!(acc_props.get("IOVARendererID"), Some(&OsValue::u32(0x0102_0406)));
    assert_eq!(acc_props.get("RXNU_Experimental"), Some(&OsValue::Bool(true)));

    // IokitMigServer round-trip: open IOFramebufferUserClient + IGAccelSharedUserClient +
    // IGAccelCommandQueue + IOAccelDisplayPipeUserClient2
    let task = MachTaskContext::new(77, 0, false);
    let fb_port = task
        .ipc
        .lock()
        .insert_send_right(published.framebuffer_tree.fb_entry.into_service_port())
        .unwrap();
    let acc_port = task
        .ipc
        .lock()
        .insert_send_right(published.accel_entry.into_service_port())
        .unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();
    let vbl_port = task.ipc.lock().allocate_receive_port();
    let fence_port = task.ipc.lock().allocate_receive_port();

    // 1) IOFramebufferUserClient: mode set, cursor, shmem map, VBL notification
    let fb_uc = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &task,
            &build_req_2862_service_open(fb_port, PortName::NULL, reply_port, K_IOFB_SERVER_CONNECT_TYPE),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();

    let (va, sz) = parse_2863_map_memory_reply(&mig.handle_request_packet(
        &task,
        &build_req_2863_map_memory(fb_uc, PortName::NULL, reply_port, K_IOFB_CURSOR_MEMORY, 0),
    ))
    .unwrap();
    assert!(va != 0 && sz >= 4096 && registry.has_resource("WindowServer"));

    // Mode switch to mode 3 (2560x1440@60) -> programs ADL-P Transcoder A + Primary Plane
    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(fb_uc, reply_port, K_IOFB_EXT_SET_DISPLAY_MODE, &[3, 0], &[], 0, 0, 0, 0, 0, 0),
    ))
    .unwrap();
    assert_eq!(sim.read_raw_reg(PLANE_SIZE_BASE), ((1440 - 1) << 16) | (2560 - 1));

    // Hardware cursor programming via IOFramebufferUserClient
    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(fb_uc, reply_port, K_IOFB_EXT_CREATE_SHARED_CURSOR, &[2, 64, 64], &[], 0, 0, 0, 0, 0, 0),
    ))
    .unwrap();
    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(fb_uc, reply_port, K_IOFB_EXT_SET_CURSOR_VISIBLE, &[1], &[], 0, 0, 0, 0, 0, 0),
    ))
    .unwrap();
    parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(fb_uc, reply_port, K_IOFB_EXT_SET_CURSOR_POSITION, &[320, 240, 0], &[], 0, 0, 0, 0, 0, 0),
    ))
    .unwrap();
    assert_eq!(sim.read_raw_reg(CUR_POS_BASE), (240 << 16) | 320);
    assert_eq!(sim.read_raw_reg(CUR_CTL_BASE), CUR_CTL_MODE_64X64_ARGB | CUR_CTL_ADLP_ENABLE_BIT28);

    // Register VBL port (MIG 2867) -> rendezvous + VBL delivery
    let n_rep = mig.handle_request_packet(
        &task,
        &build_req_2867_set_notification_port(fb_uc, vbl_port, reply_port, 0, 0xBEEF_0001),
    );
    assert_eq!(read_i32_le(&n_rep, 32), KernReturn::Success.code());
    let _ = task.ipc.lock().try_recv_message(vbl_port).unwrap().expect("rendezvous");
    let _ = task.ipc.lock().try_recv_message(vbl_port).unwrap().expect("rev");
    published.framebuffer_tree.fb_service.notify_vblank();
    let vbl_msg = task.ipc.lock().try_recv_message(vbl_port).unwrap().expect("VBL msg");
    assert_eq!(vbl_msg.msgh_id, K_IOFB_VBL_NOTIFY_ID);
    assert_eq!(read_u64_le(&vbl_msg.payload, 0), 0xBEEF_0001);

    // 2) IGAccelSharedUserClient: new_resource allocates real GGTT VA with LM == 0!
    let shared_uc = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &task,
            &build_req_2862_service_open(acc_port, PortName::NULL, reply_port, K_IOACCEL_CONNECT_SHARED),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();

    // Allocate an IOSurface-backed resource (type = 0x82, surface_id = 55, 64x64 BGRA)
    let mut new_res_in = Vec::new();
    for w in [K_IOACCEL_RES_TYPE_IOSURFACE, 55, 64, 64, 256, 0x4247_5241] {
        new_res_in.extend_from_slice(&w.to_le_bytes());
    }
    let (res_struct, res_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            shared_uc,
            reply_port,
            K_IOACCEL_SHARED_NEW_RESOURCE,
            &[],
            &new_res_in,
            0,
            0,
            64,
            4,
            0,
            0,
        ),
    ))
    .unwrap();
    let res_id = res_sc[0] as u32;
    let res_ggtt_va = res_sc[1];
    assert!(res_id >= 1 && res_ggtt_va >= GGTT_ALLOC_BASE);
    assert_eq!(read_u32_le(&res_struct, 0), res_id);
    assert_eq!(read_u64_le(&res_struct, 8), res_ggtt_va);
    let pte = ctrl.ggtt().read_pte(res_ggtt_va).unwrap();
    assert_eq!(pte & GGTT_PTE_VALID, 1);
    assert_eq!(pte & GGTT_PTE_GEN12_LM, 0);

    // 3) IGAccelCommandQueue: link shared client, set fence port, submit_command_buffers
    let cmdq_uc = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &task,
            &build_req_2862_service_open(acc_port, PortName::NULL, reply_port, K_IOACCEL_CONNECT_COMMAND_QUEUE),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();
    let link_rep = mig.handle_request_packet(
        &task,
        &build_req_2820_connect_add_client(cmdq_uc, shared_uc, reply_port),
    );
    assert_eq!(read_i32_le(&link_rep, 32), KernReturn::Success.code());

    let fn_rep = mig.handle_request_packet(
        &task,
        &build_req_2867_set_notification_port(cmdq_uc, fence_port, reply_port, 0, 0xCAFE_1234),
    );
    assert_eq!(read_i32_le(&fn_rep, 32), KernReturn::Success.code());

    let (_, sub_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            cmdq_uc,
            reply_port,
            K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS,
            &[1, 0, 32],
            &[0x11; 16],
            0,
            0,
            0,
            4,
            0,
            0,
        ),
    ))
    .unwrap();
    assert_eq!(sub_sc, vec![1]);
    let fence_msg = task.ipc.lock().try_recv_message(fence_port).unwrap().expect("fence msg");
    assert_eq!(fence_msg.msgh_id, K_IOACCEL_FENCE_NOTIFY_ID);
    assert_eq!(read_u64_le(&fence_msg.payload, 0), 0xCAFE_1234);
    assert_eq!(read_u64_le(&fence_msg.payload, 8), 1);

    // 4) IOAccelDisplayPipeUserClient2: atomic flip arms PLANE_SURF with surface 55's GGTT VA
    let pipe_uc = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &task,
            &build_req_2862_service_open(acc_port, PortName::NULL, reply_port, K_IOACCEL_CONNECT_DISPLAY_PIPE),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();
    let (_, flip_sc, _) = parse_2865_connect_method_reply(&mig.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            pipe_uc,
            reply_port,
            K_IOACCEL_PIPE_SET_TRANSACTION,
            &[0, 55, 1, 0],
            &[],
            0,
            0,
            0,
            4,
            0,
            0,
        ),
    ))
    .unwrap();
    assert_eq!(flip_sc, vec![1]);
    assert_eq!(sim.read_raw_reg(PLANE_SURF_BASE), (res_ggtt_va as u32) & PLANE_SURF_ADDR_MASK);

    // Verify matching KBL (`0x3E9B`) registry publication works identically with KBL metadata
    let kbl_sim = SimulatedMmioBus::new();
    let kbl_pci = make_intel_pci(0x3E9B, (2 << 8) | (3 << 6), 0x7C00_0000, 0);
    let kbl_ctrl = IntelGpuController::from_mmio_and_pci(&kbl_pci, Arc::clone(&kbl_sim) as Arc<dyn IntelMmioBus>).unwrap();
    let kbl_parent = RegistryEntry::new("IGPU@2,1", "IOPCIDevice", PropMap::new());
    RegistryEntry::attach_child(registry.root(), Arc::clone(&kbl_parent));
    let kbl_pub = kbl_ctrl.publish_to_registry(&registry, &kbl_parent, None);
    let kbl_acc_props = kbl_pub.accel_entry.snapshot_properties();
    assert_eq!(
        kbl_acc_props.get("MetalPluginName"),
        Some(&OsValue::string("AppleIntelKBLGraphicsMTLDriver"))
    );
    assert_eq!(
        kbl_acc_props.get("AAPL,ig-platform-id"),
        Some(&OsValue::Data(0x3E9B_0000u32.to_le_bytes().to_vec()))
    );
    let match_accel = OsValue::Dict(vec![(
        "IOProviderClass".to_string(),
        OsValue::string("IOGraphicsAccelerator2"),
    )]);
    assert_eq!(registry.find_matching_services(&match_accel).len(), 2);
}

#[test]
fn test_tgl_end_to_end_edp_f000_elsq_and_resource_unmap() {
    let sim = SimulatedMmioBus::new();
    let pci = make_intel_pci(0x9A49, (2 << 8) | (3 << 6), 0x8000_0000, 0);
    let ctrl = IntelGpuController::from_mmio_and_pci(&pci, Arc::clone(&sim) as Arc<dyn IntelMmioBus>).unwrap();

    // TGL uses Gen12 PAT & 4 pipes, does NOT apply ADL-P CHICKEN_MISC_2 bit 30 or Wa_22012358565
    assert_eq!(ctrl.platform().gen, IntelGpuGen::Gen12Tgl);
    assert_eq!(ctrl.display().pipe_count(), 4);
    assert_eq!(sim.read_raw_reg(GEN12_PAT_BASE_REG), 3);
    assert_eq!(sim.read_raw_reg(GEN12_PAT_BASE_REG + 4), 0);
    assert_eq!(sim.read_raw_reg(CHICKEN_MISC_2) & CHICKEN_MISC_2_ADLP_BYPASS_DPT, 0);
    assert_eq!(sim.read_raw_reg(PIPE_ARB_CTL_BASE) & PIPE_ARB_CTL_WA_22012358565, 0);

    // TGL Pipe 0 eDP uses Transcoder eDP (0xF000), NOT Transcoder A (0x0000)
    let mode = DisplayModeDesc::simple_32bpp(1, 1920, 1080, 60);
    ctrl.display().program_pipe_timing(0, &mode, true).unwrap();
    assert_ne!(sim.read_raw_reg(0xF000 + TRANS_HTOTAL_BASE), 0);
    assert_eq!(sim.read_raw_reg(TRANS_HTOTAL_BASE), 0);

    // TGL alloc_resource maps GGTT with LM == 0, and free_resource zeroes the PTE
    let before = ctrl.ggtt().active_mapping_count();
    let desc = ctrl
        .command_engine()
        .alloc_resource(77, AccelResourceKind::Buffer, 8192, 0, 0, 0, 0)
        .unwrap();
    assert_eq!(ctrl.ggtt().active_mapping_count(), before + 1);
    let pte0 = ctrl.ggtt().read_pte(desc.gpu_va).unwrap();
    assert_eq!(pte0 & GGTT_PTE_VALID, 1);
    assert_eq!(pte0 & GGTT_PTE_GEN12_LM, 0);

    ctrl.command_engine().free_resource(77).unwrap();
    assert_eq!(ctrl.ggtt().active_mapping_count(), before);
    assert_eq!(ctrl.ggtt().read_pte(desc.gpu_va).unwrap(), 0);

    // TGL uses Gen12 ELSQ + ELSQ_CTL and PIPE_CONTROL HDC_PIPELINE_FLUSH | DEPTH_STALL
    sim.clear_logs();
    ctrl.command_engine()
        .submit_command_buffer(&AccelCommandSubmission {
            queue_id: 1,
            shmem_id: 1,
            cmd_offset: 0,
            cmd_size: 0,
            fence_value: 7,
            payload: Vec::new(),
        })
        .unwrap();
    assert!(sim.write_log().contains(&(RCS0_MMIO_BASE + RING_ELSQ_CTL_OFF, ELSQ_CTL_LOAD)));
    let ring = ctrl.command_engine().last_ring_dwords();
    assert_eq!(ring[0], GFX_OP_PIPE_CONTROL_6DW);
    assert_ne!(ring[1] & PIPE_CONTROL_HDC_PIPELINE_FLUSH, 0);
    assert_ne!(ring[1] & PIPE_CONTROL_DEPTH_STALL, 0);
}

#[test]
fn test_mmio_bounds_alignment_and_pipe_validation() {
    let sim = SimulatedMmioBus::new();
    assert_eq!(sim.len(), BAR0_TOTAL_LEN);
    assert!(!sim.is_empty());
    assert_eq!(sim.read32(3), Err(KernReturn::InvalidAddress));
    assert_eq!(sim.write32(1, 0), Err(KernReturn::InvalidAddress));
    assert_eq!(sim.read64(BAR0_GGTT_OFFSET + 4), Err(KernReturn::InvalidAddress));
    assert_eq!(sim.write64(BAR0_TOTAL_LEN, 1), Err(KernReturn::InvalidAddress));

    // HardwareMmioBus rejects PCI device without BAR0
    let no_bar_pci = PciDevice::with_simulated_config_space(
        PciBdf { bus: 0, device: 2, function: 0 },
        INTEL_VENDOR_ID,
        0x5912,
        0,
        0,
        0,
        0,
        0,
        PCI_CLASS_DISPLAY,
        0,
        0,
        [None; 6],
        vec![0u8; 256],
    );
    assert_eq!(HardwareMmioBus::from_bar0(&no_bar_pci).err(), Some(KernReturn::IoNoDevice));

    // Pipe index bounds checking: KBL has 3 pipes (0..=2), ADL-P has 4 pipes (0..=3)
    let kbl_disp = IntelDisplayEngine::new(
        classify_intel_device_id(0x5912).unwrap(),
        Arc::clone(&sim) as Arc<dyn IntelMmioBus>,
    )
    .unwrap();
    let mode = DisplayModeDesc::simple_32bpp(1, 1280, 800, 60);
    assert_eq!(kbl_disp.program_pipe_timing(3, &mode, false), Err(KernReturn::IoBadArgument));
    assert_eq!(kbl_disp.program_primary_plane(3, 1280, 800, 5120, 0x0020_0000), Err(KernReturn::IoBadArgument));
    assert_eq!(kbl_disp.program_cursor(3, 0, 0, 64, true, 0x0020_0000), Err(KernReturn::IoBadArgument));

    let adlp_disp = IntelDisplayEngine::new(
        classify_intel_device_id(0x46A6).unwrap(),
        Arc::clone(&sim) as Arc<dyn IntelMmioBus>,
    )
    .unwrap();
    assert!(adlp_disp.program_pipe_timing(3, &mode, false).is_ok());
    assert_eq!(adlp_disp.program_pipe_timing(4, &mode, false), Err(KernReturn::IoBadArgument));
}
