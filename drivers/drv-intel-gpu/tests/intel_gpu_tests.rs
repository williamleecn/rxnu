#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;

use bus_pcie::{PciBar, PciBdf, PciBus, PciDevice};
use drv_intel_gpu::*;
use rio_kit::*;
use rxnu_mach::KernReturn;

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
fn test_pci_id_classification_and_bus_driver_filtering() {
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

    let tgl = classify_intel_device_id(0x9A49).expect("TGL Iris Xe");
    assert_eq!(tgl.gen, IntelGpuGen::Gen12Tgl);
    assert_eq!(tgl.ig_platform_id, 0x9A49_0000);
    assert_eq!(tgl.metal_plugin_name, "AppleIntelTGLGraphicsMTLDriver");
    assert_eq!(tgl.iogl_bundle_name, "AppleIntelTGLGraphicsGLDriver");
    assert_eq!(tgl.renderer_id, 0x0102_0406);
    assert_eq!(tgl.gen.pipe_count(), 4);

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

    assert!(classify_intel_device_id(0x1234).is_none());
    let sim = SimulatedMmioBus::new();
    let drv = IntelGpuDriver::with_mmio(sim);
    let unsupported = Arc::new(make_intel_pci(0x1234, 0x02C0, 0x7C00_0000, 0));
    assert_eq!(
        drv.probe(&unsupported).err(),
        Some(KernReturn::IoUnsupported)
    );

    let reg = IoRegistry::new();
    let pci_mgr = BusManager::new(PciBus, &reg);
    let sim_bus = SimulatedMmioBus::new();
    let bus_drv = IntelGpuDriver::with_mmio(sim_bus);
    pci_mgr.add_device(make_intel_pci(0x1234, 0x02C0, 0x7C00_0000, 0));
    pci_mgr.add_device(make_intel_pci(0x3E9B, 0x02C0, 0x7C00_0000, 0));
    assert_eq!(
        pci_mgr.register_driver(Arc::clone(&bus_drv) as Arc<dyn Driver<PciBus>>),
        1
    );
    assert_eq!(bus_drv.controllers().len(), 1);
    assert_eq!(bus_drv.controllers()[0].platform().device_id, 0x3E9B);
}

#[test]
fn test_stolen_memory_discovery_kbl_tgl_and_adlp_64bit_bdsm() {
    let kbl_mggc: u16 = (2 << 8) | (3 << 6);
    let kbl_pci = make_intel_pci(0x5912, kbl_mggc, 0x7C00_0001, 0x0000_0004_8000_0001);
    let kbl_st = discover_stolen_memory(&kbl_pci, IntelGpuGen::Gen9_5KblCfl).unwrap();
    assert_eq!(kbl_st.gms, 2);
    assert_eq!(kbl_st.ggms, 3);
    assert_eq!(kbl_st.stolen_size_bytes, 64 * 1024 * 1024);
    assert_eq!(kbl_st.ggtt_size_bytes, 8 * 1024 * 1024);
    assert_eq!(kbl_st.stolen_base, 0x7C00_0000);
    assert!(!kbl_st.used_bdsm_64bit);

    let tgl_mggc: u16 = (0xF4 << 8) | (2 << 6);
    let tgl_pci = make_intel_pci(0x9A49, tgl_mggc, 0x8400_000F, 0);
    let tgl_st = discover_stolen_memory(&tgl_pci, IntelGpuGen::Gen12Tgl).unwrap();
    assert_eq!(tgl_st.stolen_size_bytes, 20 * 1024 * 1024);
    assert_eq!(tgl_st.ggtt_size_bytes, 4 * 1024 * 1024);
    assert_eq!(tgl_st.stolen_base, 0x8400_0000);
    assert!(!tgl_st.used_bdsm_64bit);

    let adlp_mggc: u16 = (4 << 8) | (3 << 6);
    let adlp_pci = make_intel_pci(0x46A6, adlp_mggc, 0x7B00_0000, 0x0000_0004_7000_0001);
    let adlp_st = discover_stolen_memory(&adlp_pci, IntelGpuGen::Gen12_2AdlP).unwrap();
    assert_eq!(adlp_st.stolen_size_bytes, 128 * 1024 * 1024);
    assert_eq!(adlp_st.ggtt_size_bytes, 8 * 1024 * 1024);
    assert_eq!(adlp_st.stolen_base, 0x0000_0004_7000_0000);
    assert!(adlp_st.used_bdsm_64bit);

    let fallback_pci = make_intel_pci(0x46A6, 1 << 6, 0x7A00_0001, 0);
    let fb_st = discover_stolen_memory(&fallback_pci, IntelGpuGen::Gen12_2AdlP).unwrap();
    assert_eq!(fb_st.stolen_size_bytes, 0);
    assert_eq!(fb_st.ggtt_size_bytes, 2 * 1024 * 1024);
    assert_eq!(fb_st.stolen_base, 0x7A00_0000);
    assert!(!fb_st.used_bdsm_64bit);
}

#[test]
fn test_forcewake_domains_and_pat_initialization() {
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
    let sim9 = SimulatedMmioBus::new();
    let ggtt9 = GgttManager::new(
        IntelGpuGen::Gen9_5KblCfl,
        Arc::clone(&sim9) as Arc<dyn IntelMmioBus>,
        GGTT_SIZE_8MB,
    );
    let m9 = ggtt9
        .map_pages(&[0x0000_0001_2345_6000, 0x0000_0001_2345_7000], 2)
        .unwrap();
    assert_eq!(m9.ggtt_addr, GGTT_ALLOC_BASE);
    let pte9_0 = ggtt9.read_pte(m9.ggtt_addr).unwrap();
    let pte9_1 = ggtt9.read_pte(m9.ggtt_addr + 4096).unwrap();
    assert_eq!(pte9_0, 0x0000_0001_2345_6000 | (2 << 3) | 1);
    assert_eq!(pte9_1, 0x0000_0001_2345_7000 | (2 << 3) | 1);
    assert!(sim9.ggtt_read_log().contains(&(m9.pte_bar0_offset + 8)));
    assert!(sim9.write_log().contains(&(GFX_FLSH_CNTL_GEN6, 1)));

    let sim12 = SimulatedMmioBus::new();
    let ggtt12 = GgttManager::new(
        IntelGpuGen::Gen12_2AdlP,
        Arc::clone(&sim12) as Arc<dyn IntelMmioBus>,
        GGTT_SIZE_8MB,
    );
    let m12 = ggtt12
        .map_pages(&[0x0000_0004_7000_1000, 0x0000_0004_7000_2002], 3)
        .unwrap();
    let pte12_0 = sim12.read_raw_ggtt(m12.pte_bar0_offset);
    let pte12_1 = sim12.read_raw_ggtt(m12.pte_bar0_offset + 8);
    assert_eq!(pte12_0, 0x0000_0004_7000_1001);
    assert_eq!(pte12_1, 0x0000_0004_7000_2001);
    assert_eq!(pte12_0 & GGTT_PTE_GEN12_LM, 0);
    assert_eq!(pte12_1 & GGTT_PTE_GEN12_LM, 0);
    assert!(sim12.ggtt_read_log().contains(&(m12.pte_bar0_offset + 8)));

    ggtt12.unmap(m12.ggtt_addr).unwrap();
    assert_eq!(sim12.read_raw_ggtt(m12.pte_bar0_offset), 0);
    assert_eq!(ggtt12.active_mapping_count(), 0);
}
