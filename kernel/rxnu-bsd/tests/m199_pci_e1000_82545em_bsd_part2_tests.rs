#![forbid(unsafe_code)]

//! Stage M199 (`v38.4.0`, Bicentennial Phase XL) — External Host Integration Tests (Part 2: `07..10`)
//! for BSD `/dev/em0` Status Snapshot Chunked Reads, Monotonic `SeqLock` Telemetry, `sysctl [1, 280]`,
//! User-VM `ioctl_dev_em0`, and 4-Thread Concurrent `SeqLock` Stress.

use std::sync::{Arc, Mutex};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_e1000_82545em::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m199_07_format_status_chunked_reads_and_poll_readiness() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = PciE100082545emSubsystem::new();
    sub.attach_pci_presence(
        true,
        EM82545_SECONDARY_BUS_DEFAULT,
        EM82545_DEFAULT_MAC,
        EM82545_SPEED_MBPS_DEFAULT,
        EM82545_BAR0_LEN_BYTES_DEFAULT,
        EM82545_DMA_IOVA_BASE_DEFAULT,
        EM82545_VTD_DOMAIN_ID,
    );

    let expected = sub.format_status();
    assert_eq!(expected, sub.format_status_snapshot());
    assert_eq!(
        expected,
        "EM0 8086:100f hw_pci=1 vtd_domain=40 pci_bus=7 iova=0x51000000 bar0_len=131072 speed_mbps=1000 mac=52:54:00:80:86:0f info_queries=0 dma_probes=0\n"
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

    let mut head = [0u8; 3];
    assert_eq!(sub.read_at(0, &mut head), Ok(3));
    assert_eq!(&head, b"EM0");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 32, &mut head), Ok(0));
}

#[test]
fn test_m199_08_seqlock_monotonic_sequence_and_format_sysctl_summary() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = PciE100082545emSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=40 pci_bus=7 speed_mbps=1000 info_queries=0 dma_probes=0 seqlock_seq=0"
    );

    sub.attach_pci_presence(
        true,
        EM82545_SECONDARY_BUS_DEFAULT,
        EM82545_DEFAULT_MAC,
        EM82545_SPEED_MBPS_DEFAULT,
        EM82545_BAR0_LEN_BYTES_DEFAULT,
        EM82545_DMA_IOVA_BASE_DEFAULT,
        EM82545_VTD_DOMAIN_ID,
    );
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let mut info_buf = [0u8; EM82545_INFO_WIRE_LEN];
    assert_eq!(sub.ioctl(1, 0, EM82545_IOC_GET_INFO, &mut info_buf), Ok(EM82545_INFO_WIRE_LEN));
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    let mut probe_buf =
        Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_TX_DMA_RING, 64, 0x1357_9BDF_2468_ACE0)
            .encode();
    assert_eq!(sub.ioctl(1, 0, EM82545_IOC_DMA_PROBE, &mut probe_buf), Ok(EM82545_DMA_PROBE_WIRE_LEN));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=40 pci_bus=7 speed_mbps=1000 info_queries=1 dma_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_sysctl_summary(), expected);
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    sub.reset_for_test();
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=40 pci_bus=7 speed_mbps=1000 info_queries=0 dma_probes=0 seqlock_seq=8"
    );
}

#[test]
fn test_m199_09_bsd_process_va_ioctl_dev_em0_and_efault_eperm() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = PciE100082545emSubsystem::default();
    sub.attach_pci_presence(
        true,
        EM82545_SECONDARY_BUS_DEFAULT,
        EM82545_DEFAULT_MAC,
        EM82545_SPEED_MBPS_DEFAULT,
        EM82545_BAR0_LEN_BYTES_DEFAULT,
        EM82545_DMA_IOVA_BASE_DEFAULT,
        EM82545_VTD_DOMAIN_ID,
    );

    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(19901, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(19902, 501, Arc::clone(&vfs), false);

    let tag0 = 0x0102_0304_0506_0708u64;
    let mut probe_buf = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_EEPROM_PHY, 0, tag0).encode();
    assert_eq!(
        sub.ioctl_for_proc(Some(&user_proc), EM82545_IOC_DMA_PROBE, &mut probe_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ioctl_for_proc(Some(&root_proc), EM82545_IOC_DMA_PROBE, &mut probe_buf),
        Ok(EM82545_DMA_PROBE_WIRE_LEN)
    );
    assert_eq!(
        Em82545DmaProbeWire::decode(&probe_buf).unwrap().out_digest_or_phy,
        0x8086_100F_0141_0C20 ^ tag0
    );

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F40_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F40_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [EM82545_IOC_GET_INFO, EM82545_IOC_DMA_PROBE] {
        assert_eq!(sub.ioctl_dev_em0(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_em0(0xCAFE_BABE, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_em0(EM82545_IOC_GET_INFO, root_va, &root_proc), Ok(0));

    let raw_info = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va, EM82545_INFO_WIRE_LEN)
        .unwrap();
    assert_eq!(
        Em82545InfoWire::decode(&raw_info).unwrap(),
        Em82545InfoWire::new(0x8086, 0x100F, 40, 7, 1, EM82545_DEFAULT_MAC, 1000, 131_072, 0x5100_0000)
    );

    let tag1 = 0xCAFE_F00D_BAAD_BEEFu64;
    let req = Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_TX_DMA_RING, 128, tag1).encode();
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x40, &req).unwrap();
    assert_eq!(
        sub.ioctl_dev_em0(EM82545_IOC_DMA_PROBE, user_va + 0x40, &user_proc),
        Err(Errno::Eperm)
    );

    root_proc.task.vm.lock().write_user_bytes(root_va + 0x40, &req).unwrap();
    assert_eq!(sub.ioctl_dev_em(EM82545_IOC_DMA_PROBE, root_va + 0x40, &root_proc), Ok(0));
    let raw_probe = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va + 0x40, EM82545_DMA_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        Em82545DmaProbeWire::decode(&raw_probe),
        Some(Em82545DmaProbeWire::new(2, 128, tag1, 0, 2, 0x8086_100F_0141_0C20 ^ tag1))
    );

    let req2 =
        Em82545DmaProbeWire::new_req(EM82545_PROBE_OP_EEPROM_PHY, 64, 0x8877_6655_4433_2211)
            .encode();
    root_proc.task.vm.lock().write_user_bytes(root_va + 0x80, &req2).unwrap();
    assert_eq!(
        sub.ioctl_dev_e1000_82545em(EM82545_IOC_DMA_PROBE, root_va + 0x80, &root_proc),
        Ok(0)
    );
}

#[test]
fn test_m199_10_concurrent_multithreaded_seqlock_telemetry_stress() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_e1000_82545em_hw_hooks(None, None);

    let sub = Arc::new(PciE100082545emSubsystem::new());
    sub.attach_pci_presence(
        true,
        EM82545_SECONDARY_BUS_DEFAULT,
        EM82545_DEFAULT_MAC,
        EM82545_SPEED_MBPS_DEFAULT,
        EM82545_BAR0_LEN_BYTES_DEFAULT,
        EM82545_DMA_IOVA_BASE_DEFAULT,
        EM82545_VTD_DOMAIN_ID,
    );

    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let sub_cloned = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            for step in 0..16u32 {
                let _ = sub_cloned.query_nic_info_raw();
                let op = if step % 2 == 0 {
                    EM82545_PROBE_OP_EEPROM_PHY
                } else {
                    EM82545_PROBE_OP_TX_DMA_RING
                };
                let frame_len = 64 + step;
                let tag = (u64::from(tid) << 32) | u64::from(step);
                sub_cloned
                    .submit_dma_probe_raw(19900 + tid, 0, op, frame_len, tag)
                    .unwrap();
                let snap = sub_cloned.telemetry_snapshot();
                assert_eq!((snap.vtd_domain, snap.pci_bus, snap.speed_mbps), (40, 7, 1000));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sub.telemetry_sequence() % 2, 0);
    let final_snap = sub.telemetry_snapshot();
    assert_eq!((final_snap.info_queries, final_snap.dma_probes), (64, 64));
    assert_eq!(sub.dma_ops_completed(), 64);
}
