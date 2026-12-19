#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use bus_pcie::{PciBar, PciBdf, PciDevice};
use drv_intel_gpu::*;
use drv_iographics::*;
use rxnu_mach::KernReturn;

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
