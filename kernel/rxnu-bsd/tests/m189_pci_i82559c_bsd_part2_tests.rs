#![forbid(unsafe_code)]

//! Stage M189 (`v36.4.0`, Phase XXXVIII) — External Host Integration Tests (Part 2: `07..10`) for
//! BSD `/dev/fxp0` Status Snapshot Reads, Monotonic Even-Parity `SeqLock` Telemetry,
//! `sysctl [1, 270]` (`kern.pci_i82559c_summary`), User VM `ioctl_dev_fxp0`, and Concurrency.

use std::sync::{Arc, Mutex};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_i82559c::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m189_07_format_status_chunked_reads_and_poll_readiness() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_i82559c_hw_hooks(None, None);

    let sub = PciI82559cSubsystem::new();
    sub.attach_pci_presence(
        true,
        FXP_SECONDARY_BUS_DEFAULT,
        FXP_DEFAULT_MAC,
        FXP_LINK_SPEED_MBPS_DEFAULT,
        FXP_BAR0_LEN_BYTES_DEFAULT,
        FXP_DMA_IOVA_BASE_DEFAULT,
        FXP_VTD_DOMAIN_ID,
    );

    let expected = sub.format_status();
    assert_eq!(expected, sub.format_status_snapshot());
    assert_eq!(
        expected,
        "FXP0 8086:1229 hw_pci=1 vtd_domain=38 pci_bus=5 iova=0x4f000000 bar0_len=4096 speed_mbps=100 mac=52:54:00:80:86:29 info_queries=0 dma_probes=0\n"
    );
    assert_eq!(sub.poll_readiness(), (expected.len(), false));
    assert_eq!(sub.read_status_bytes(0, &mut []), Ok(0));

    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 13];
    loop {
        let n = sub.read_status_bytes(offset, &mut chunk).unwrap();
        if n == 0 {
            break;
        }
        collected.extend_from_slice(&chunk[..n]);
        offset += n;
    }
    assert_eq!(String::from_utf8(collected).unwrap(), expected);

    let mut head = [0u8; 4];
    assert_eq!(sub.read_at(0, &mut head), Ok(4));
    assert_eq!(&head, b"FXP0");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 32, &mut head), Ok(0));
}

#[test]
fn test_m189_08_seqlock_monotonic_sequence_and_format_sysctl_summary() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_i82559c_hw_hooks(None, None);

    let sub = PciI82559cSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=38 pci_bus=5 speed_mbps=100 info_queries=0 dma_probes=0 seqlock_seq=0"
    );

    sub.attach_pci_presence(
        true,
        FXP_SECONDARY_BUS_DEFAULT,
        FXP_DEFAULT_MAC,
        FXP_LINK_SPEED_MBPS_DEFAULT,
        FXP_BAR0_LEN_BYTES_DEFAULT,
        FXP_DMA_IOVA_BASE_DEFAULT,
        FXP_VTD_DOMAIN_ID,
    );
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let mut info_buf = [0u8; FXP_INFO_WIRE_LEN];
    assert_eq!(
        sub.ioctl(1, 0, FXP_IOC_GET_INFO, &mut info_buf),
        Ok(FXP_INFO_WIRE_LEN)
    );
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    let mut probe_buf =
        I82559cDmaProbeWire::new_req(FXP_PROBE_OP_LOOPBACK_TX, 64, 0x1357_9BDF_2468_ACE0).encode();
    assert_eq!(
        sub.ioctl(1, 0, FXP_IOC_DMA_PROBE, &mut probe_buf),
        Ok(FXP_DMA_PROBE_WIRE_LEN)
    );
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=38 pci_bus=5 speed_mbps=100 info_queries=1 dma_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_sysctl_summary(), expected);
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    sub.reset_for_test();
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=38 pci_bus=5 speed_mbps=100 info_queries=0 dma_probes=0 seqlock_seq=8"
    );
}

#[test]
fn test_m189_09_bsd_process_va_ioctl_dev_fxp0_and_efault_eperm() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_i82559c_hw_hooks(None, None);

    let sub = PciI82559cSubsystem::default();
    sub.attach_pci_presence(
        true,
        FXP_SECONDARY_BUS_DEFAULT,
        FXP_DEFAULT_MAC,
        FXP_LINK_SPEED_MBPS_DEFAULT,
        FXP_BAR0_LEN_BYTES_DEFAULT,
        FXP_DMA_IOVA_BASE_DEFAULT,
        FXP_VTD_DOMAIN_ID,
    );

    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(18901, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(18902, 501, Arc::clone(&vfs), false);

    let mut probe_buf =
        I82559cDmaProbeWire::new_req(FXP_PROBE_OP_SELFTEST_CU_DUMP, 32, 0x0102_0304_0506_0708)
            .encode();
    assert_eq!(
        sub.ioctl_for_proc(Some(&user_proc), FXP_IOC_DMA_PROBE, &mut probe_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ioctl_for_proc(Some(&root_proc), FXP_IOC_DMA_PROBE, &mut probe_buf),
        Ok(FXP_DMA_PROBE_WIRE_LEN)
    );
    assert_eq!(
        I82559cDmaProbeWire::decode(&probe_buf)
            .unwrap()
            .out_echo_cookie,
        0x0102_0304_0506_0708
    );

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F20_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F20_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [FXP_IOC_GET_INFO, FXP_IOC_DMA_PROBE] {
        assert_eq!(sub.ioctl_dev_fxp0(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(
        sub.ioctl_dev_fxp0(0xCAFE_BABE, root_va, &root_proc),
        Err(Errno::Enotty)
    );
    assert_eq!(
        sub.ioctl_dev_fxp0(FXP_IOC_GET_INFO, root_va, &root_proc),
        Ok(0)
    );

    let raw_info = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va, FXP_INFO_WIRE_LEN)
        .unwrap();
    assert_eq!(
        I82559cInfoWire::decode(&raw_info).unwrap(),
        I82559cInfoWire::new(
            0x8086,
            0x1229,
            38,
            5,
            1,
            FXP_DEFAULT_MAC,
            100,
            4096,
            0x4F00_0000,
        )
    );

    let req = I82559cDmaProbeWire::new_req(FXP_PROBE_OP_LOOPBACK_TX, 128, 0xCAFE_F00D_BAAD_BEEF)
        .encode();
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x40, &req)
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_fxp0(FXP_IOC_DMA_PROBE, user_va + 0x40, &user_proc),
        Err(Errno::Eperm)
    );

    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(root_va + 0x40, &req)
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_fxp(FXP_IOC_DMA_PROBE, root_va + 0x40, &root_proc),
        Ok(0)
    );
    let raw_probe = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va + 0x40, FXP_DMA_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        I82559cDmaProbeWire::decode(&raw_probe),
        Some(I82559cDmaProbeWire::new(
            FXP_PROBE_OP_LOOPBACK_TX,
            128,
            0xCAFE_F00D_BAAD_BEEF,
            0,
            2,
            0xCAFE_F00D_BAAD_BEEF,
        ))
    );

    let req2 =
        I82559cDmaProbeWire::new_req(FXP_PROBE_OP_SELFTEST_CU_DUMP, 64, 0x8877_6655_4433_2211)
            .encode();
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(root_va + 0x80, &req2)
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_i82559c(FXP_IOC_DMA_PROBE, root_va + 0x80, &root_proc),
        Ok(0)
    );
}

#[test]
fn test_m189_10_concurrent_multithreaded_seqlock_telemetry_stress() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_i82559c_hw_hooks(None, None);

    let sub = Arc::new(PciI82559cSubsystem::new());
    sub.attach_pci_presence(
        true,
        FXP_SECONDARY_BUS_DEFAULT,
        FXP_DEFAULT_MAC,
        FXP_LINK_SPEED_MBPS_DEFAULT,
        FXP_BAR0_LEN_BYTES_DEFAULT,
        FXP_DMA_IOVA_BASE_DEFAULT,
        FXP_VTD_DOMAIN_ID,
    );

    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let sub_cloned = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            for step in 0..16u32 {
                let _ = sub_cloned.query_nic_info_raw();
                let op = if step % 2 == 0 {
                    FXP_PROBE_OP_SELFTEST_CU_DUMP
                } else {
                    FXP_PROBE_OP_LOOPBACK_TX
                };
                let len = 64 + step;
                let cookie = (u64::from(tid) << 32) | u64::from(step);
                sub_cloned
                    .submit_dma_probe_raw(18900 + tid, 0, op, len, cookie)
                    .unwrap();
                let snap = sub_cloned.telemetry_snapshot();
                assert_eq!(
                    (snap.vtd_domain, snap.pci_bus, snap.speed_mbps()),
                    (38, 5, 100)
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sub.telemetry_sequence() % 2, 0);
    let final_snap = sub.telemetry_snapshot();
    assert_eq!((final_snap.info_queries, final_snap.dma_probes), (64, 64));
    assert_eq!(sub.cu_cmds_completed(), 64);
}
