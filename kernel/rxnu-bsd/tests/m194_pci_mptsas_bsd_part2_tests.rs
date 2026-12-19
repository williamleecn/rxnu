#![forbid(unsafe_code)]

//! Stage M194 (`v37.4.0`, Phase XXXIX) — External Host Integration Tests for BSD `/dev/mptsas0`
//! (`PciMptsasSubsystem`) Hardware Hooks, Status Snapshot, `SeqLock` Telemetry, User-VA `ioctl`s,
//! and Multithreaded Stress (Part 2: `06..10`).

use std::sync::{Arc, Mutex};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_mptsas::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m194_06_custom_hardware_hook_bridge_and_global_reset() {
    fn mock_mptsas_hw_info() -> Option<(u8, u64, u64, u64, u64)> {
        Some((8, 0x5258_4E55_ABCD_0039, 16384, 16384, 0x5000_8000))
    }

    fn mock_mptsas_hw_probe(op: u32, target_id: u32, probe_tag: u64) -> Option<(u32, u32, u64)> {
        match op {
            MPTSAS_PROBE_OP_INQUIRY => {
                Some((0, 31, u64::from_le_bytes(*b"LSI-SAS1") ^ u64::from(target_id)))
            }
            MPTSAS_PROBE_OP_READ_CAPACITY10 => {
                Some((0, 32, 16384 + (probe_tag & 0xFF) + u64::from(target_id)))
            }
            _ => None,
        }
    }

    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(Some(mock_mptsas_hw_info), Some(mock_mptsas_hw_probe));
    assert!(has_hw_pci_mptsas());

    GLOBAL_PCI_MPTSAS.reset_for_test();
    assert!(GLOBAL_PCI_MPTSAS.hw_attached());

    let mut info_buf = [0u8; MPTSAS_INFO_WIRE_LEN];
    assert_eq!(
        GLOBAL_PCI_MPTSAS.ioctl(1, 0, MPTSAS_IOC_GET_INFO, &mut info_buf),
        Ok(MPTSAS_INFO_WIRE_LEN)
    );
    assert_eq!(
        MptsasInfoWire::decode(&info_buf).unwrap(),
        MptsasInfoWire::new(0x1000, 0x0054, 39, 8, 1, 0x5258_4E55_ABCD_0039, 16384, 16384, 0x5000_8000)
    );

    let mut probe_buf =
        MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_READ_CAPACITY10, 2, 0xAAAA_5555_0000_0040)
            .encode();
    assert_eq!(
        GLOBAL_PCI_MPTSAS.ioctl(94, 0, MPTSAS_IOC_DMA_PROBE, &mut probe_buf),
        Ok(MPTSAS_DMA_PROBE_WIRE_LEN)
    );
    let probe_res = MptsasDmaProbeWire::decode(&probe_buf).unwrap();
    assert_eq!(
        (
            probe_res.out_ioc_status,
            probe_res.out_mpi_cmds_completed,
            probe_res.out_product_or_blocks,
        ),
        (0, 32, 16384 + 0x40 + 2)
    );
    assert_eq!(GLOBAL_PCI_MPTSAS.mpi_cmds_completed(), 32);
    assert_eq!(
        GLOBAL_PCI_MPTSAS.last_probe_record(),
        (94, 2, 2, 0xAAAA_5555_0000_0040, 0, 32, 16384 + 0x40 + 2)
    );

    register_pci_mptsas_hw_hooks(None, None);
    assert!(!has_hw_pci_mptsas());
    GLOBAL_PCI_MPTSAS.reset_for_test();
    assert!(!GLOBAL_PCI_MPTSAS.hw_attached());
    assert_eq!(GLOBAL_PCI_MPTSAS.telemetry_snapshot().info_queries, 0);
    assert_eq!(GLOBAL_PCI_MPTSAS.telemetry_snapshot().mpi_probes, 0);
    assert_eq!(GLOBAL_PCI_MPTSAS.mpi_cmds_completed(), 0);
}

#[test]
fn test_m194_07_format_status_chunked_reads_and_poll_readiness() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = PciMptsasSubsystem::new();
    sub.attach_pci_presence(
        true,
        MPTSAS_SECONDARY_BUS_DEFAULT,
        MPTSAS_SAS_ADDRESS_DEFAULT,
        MPTSAS_BAR1_LEN_BYTES_DEFAULT,
        MPTSAS_TARGET0_BLOCKS_DEFAULT,
        MPTSAS_DMA_IOVA_BASE_DEFAULT,
        MPTSAS_VTD_DOMAIN_ID,
    );

    let expected = sub.format_status();
    assert_eq!(expected, sub.format_status_snapshot());
    assert_eq!(
        expected,
        "MPTSAS0 1000:0054 hw_pci=1 vtd_domain=39 pci_bus=6 ports=8 iova=0x50000000 bar1_len=16384 sas_addr=0x52584e5500000039 target0_blocks=2048 info_queries=0 mpi_probes=0\n"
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

    let mut head = [0u8; 7];
    assert_eq!(sub.read_at(0, &mut head), Ok(7));
    assert_eq!(&head, b"MPTSAS0");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 32, &mut head), Ok(0));
}

#[test]
fn test_m194_08_seqlock_monotonic_sequence_and_format_sysctl_summary() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = PciMptsasSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=39 pci_bus=6 ports=8 info_queries=0 mpi_probes=0 seqlock_seq=0"
    );

    sub.attach_pci_presence(
        true,
        MPTSAS_SECONDARY_BUS_DEFAULT,
        MPTSAS_SAS_ADDRESS_DEFAULT,
        MPTSAS_BAR1_LEN_BYTES_DEFAULT,
        MPTSAS_TARGET0_BLOCKS_DEFAULT,
        MPTSAS_DMA_IOVA_BASE_DEFAULT,
        MPTSAS_VTD_DOMAIN_ID,
    );
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let mut info_buf = [0u8; MPTSAS_INFO_WIRE_LEN];
    assert_eq!(sub.ioctl(1, 0, MPTSAS_IOC_GET_INFO, &mut info_buf), Ok(MPTSAS_INFO_WIRE_LEN));
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    let mut probe_buf =
        MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_INQUIRY, 0, 0x1357_9BDF_2468_ACE0).encode();
    assert_eq!(sub.ioctl(1, 0, MPTSAS_IOC_DMA_PROBE, &mut probe_buf), Ok(MPTSAS_DMA_PROBE_WIRE_LEN));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=39 pci_bus=6 ports=8 info_queries=1 mpi_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_sysctl_summary(), expected);
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    sub.reset_for_test();
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=39 pci_bus=6 ports=8 info_queries=0 mpi_probes=0 seqlock_seq=8"
    );
}

#[test]
fn test_m194_09_bsd_process_va_ioctl_dev_mptsas0_and_efault_eperm() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = PciMptsasSubsystem::default();
    sub.attach_pci_presence(
        true,
        MPTSAS_SECONDARY_BUS_DEFAULT,
        MPTSAS_SAS_ADDRESS_DEFAULT,
        MPTSAS_BAR1_LEN_BYTES_DEFAULT,
        MPTSAS_TARGET0_BLOCKS_DEFAULT,
        MPTSAS_DMA_IOVA_BASE_DEFAULT,
        MPTSAS_VTD_DOMAIN_ID,
    );

    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(19401, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(19402, 501, Arc::clone(&vfs), false);

    let mut probe_buf =
        MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_INQUIRY, 0, 0x0102_0304_0506_0708).encode();
    assert_eq!(
        sub.ioctl_for_proc(Some(&user_proc), MPTSAS_IOC_DMA_PROBE, &mut probe_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ioctl_for_proc(Some(&root_proc), MPTSAS_IOC_DMA_PROBE, &mut probe_buf),
        Ok(MPTSAS_DMA_PROBE_WIRE_LEN)
    );
    assert_eq!(
        MptsasDmaProbeWire::decode(&probe_buf).unwrap().out_product_or_blocks,
        u64::from_le_bytes(*b"LSI-SAS1")
    );

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F30_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F30_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [MPTSAS_IOC_GET_INFO, MPTSAS_IOC_DMA_PROBE] {
        assert_eq!(sub.ioctl_dev_mptsas0(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_mptsas0(0xCAFE_BABE, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_mptsas0(MPTSAS_IOC_GET_INFO, root_va, &root_proc), Ok(0));

    let raw_info = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va, MPTSAS_INFO_WIRE_LEN)
        .unwrap();
    assert_eq!(
        MptsasInfoWire::decode(&raw_info).unwrap(),
        MptsasInfoWire::new(0x1000, 0x0054, 39, 6, 1, 0x5258_4E55_0000_0039, 16384, 2048, 0x5000_0000)
    );

    let req =
        MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_READ_CAPACITY10, 0, 0xCAFE_F00D_BAAD_BEEF)
            .encode();
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x40, &req).unwrap();
    assert_eq!(
        sub.ioctl_dev_mptsas0(MPTSAS_IOC_DMA_PROBE, user_va + 0x40, &user_proc),
        Err(Errno::Eperm)
    );

    root_proc.task.vm.lock().write_user_bytes(root_va + 0x40, &req).unwrap();
    assert_eq!(sub.ioctl_dev_mptsas0(MPTSAS_IOC_DMA_PROBE, root_va + 0x40, &root_proc), Ok(0));
    let raw_probe = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va + 0x40, MPTSAS_DMA_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        MptsasDmaProbeWire::decode(&raw_probe),
        Some(MptsasDmaProbeWire::new(
            MPTSAS_PROBE_OP_READ_CAPACITY10,
            0,
            0xCAFE_F00D_BAAD_BEEF,
            0,
            2,
            2048,
        ))
    );

    let req2 =
        MptsasDmaProbeWire::new_req(MPTSAS_PROBE_OP_INQUIRY, 1, 0x8877_6655_4433_2211).encode();
    root_proc.task.vm.lock().write_user_bytes(root_va + 0x80, &req2).unwrap();
    assert_eq!(sub.ioctl_dev_mptsas(MPTSAS_IOC_DMA_PROBE, root_va + 0x80, &root_proc), Ok(0));
}

#[test]
fn test_m194_10_concurrent_multithreaded_seqlock_telemetry_stress() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_mptsas_hw_hooks(None, None);

    let sub = Arc::new(PciMptsasSubsystem::new());
    sub.attach_pci_presence(
        true,
        MPTSAS_SECONDARY_BUS_DEFAULT,
        MPTSAS_SAS_ADDRESS_DEFAULT,
        MPTSAS_BAR1_LEN_BYTES_DEFAULT,
        MPTSAS_TARGET0_BLOCKS_DEFAULT,
        MPTSAS_DMA_IOVA_BASE_DEFAULT,
        MPTSAS_VTD_DOMAIN_ID,
    );

    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let sub_cloned = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            for step in 0..16u32 {
                let _ = sub_cloned.query_hba_info_raw();
                let op = if step % 2 == 0 {
                    MPTSAS_PROBE_OP_INQUIRY
                } else {
                    MPTSAS_PROBE_OP_READ_CAPACITY10
                };
                let target_id = step % MPTSAS_MAX_TARGETS;
                let tag = (u64::from(tid) << 32) | u64::from(step);
                sub_cloned
                    .submit_dma_probe_raw(19400 + tid, 0, op, target_id, tag)
                    .unwrap();
                let snap = sub_cloned.telemetry_snapshot();
                assert_eq!((snap.vtd_domain, snap.pci_bus, snap.ports), (39, 6, 8));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sub.telemetry_sequence() % 2, 0);
    let final_snap = sub.telemetry_snapshot();
    assert_eq!((final_snap.info_queries, final_snap.mpi_probes), (64, 64));
    assert_eq!(sub.mpi_cmds_completed(), 64);
}
