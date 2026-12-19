#![forbid(unsafe_code)]

use drv_pci_i82559c::*;
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::IoMem;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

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
