#![forbid(unsafe_code)]

//! Stage M184 (`v35.4.0`, Phase XXXVII) — External Host Integration Tests (Part 2: `07..10`) for
//! BSD `/dev/vpmem0` Hardware Hook Bridge, Status Snapshot Reads, Monotonic `SeqLock` Telemetry,
//! User VM `ioctl_dev_vpmem0`, and `sysctl [1, 265]` (`kern.pci_virtio_pmem_summary`).

use std::sync::{Arc, Mutex};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_virtio_pmem::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m184_07_custom_hardware_hook_bridge_and_global_reset() {
    fn mock_vpmem_hw_info() -> Option<(u8, u64, u64, u64)> {
        Some((6, 0x0000_0001_8400_0000, 0x0800_0000, 0x4E00_8000))
    }

    fn mock_vpmem_hw_probe(op: u32, off_4k: u32, pattern: u64) -> Option<(u32, u32, u64)> {
        if op == VIRTIO_PMEM_REQ_TYPE_FLUSH {
            Some((VIRTIO_PMEM_FLUSH_RET_OK, 19, pattern ^ u64::from(off_4k)))
        } else {
            None
        }
    }

    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_pmem_hw_hooks(Some(mock_vpmem_hw_info), Some(mock_vpmem_hw_probe));
    assert!(has_hw_pci_virtio_pmem());

    GLOBAL_PCI_VIRTIO_PMEM.reset_for_test();
    assert!(GLOBAL_PCI_VIRTIO_PMEM.hw_attached());

    let mut info_buf = [0u8; VPMEM_INFO_WIRE_LEN];
    assert_eq!(
        GLOBAL_PCI_VIRTIO_PMEM.ioctl(1, 0, VPMEM_IOC_GET_INFO, &mut info_buf),
        Ok(VPMEM_INFO_WIRE_LEN)
    );
    assert_eq!(
        VirtioPmemInfoWire::decode(&info_buf).unwrap(),
        VirtioPmemInfoWire::new(
            0x1AF4,
            0x105B,
            37,
            6,
            1,
            0x0000_0001_8400_0000,
            0x0800_0000,
            0x4E00_8000,
        )
    );

    let mut probe_buf =
        VirtioPmemFlushProbeWire::new_req(VIRTIO_PMEM_REQ_TYPE_FLUSH, 0x55, 0xAAAA_5555_0000_FF00)
            .encode();
    assert_eq!(
        GLOBAL_PCI_VIRTIO_PMEM.ioctl(88, 0, VPMEM_IOC_FLUSH_PROBE, &mut probe_buf),
        Ok(VPMEM_FLUSH_PROBE_WIRE_LEN)
    );
    let probe_res = VirtioPmemFlushProbeWire::decode(&probe_buf).unwrap();
    assert_eq!(
        (
            probe_res.out_flush_ret,
            probe_res.out_flushes_completed,
            probe_res.out_readback_pattern,
        ),
        (0, 19, 0xAAAA_5555_0000_FF55)
    );
    assert_eq!(GLOBAL_PCI_VIRTIO_PMEM.flushes_completed(), 19);
    assert_eq!(
        GLOBAL_PCI_VIRTIO_PMEM.last_probe_record(),
        (
            88,
            0,
            0x55,
            0xAAAA_5555_0000_FF00,
            0,
            19,
            0xAAAA_5555_0000_FF55
        )
    );

    register_pci_virtio_pmem_hw_hooks(None, None);
    assert!(!has_hw_pci_virtio_pmem());
    GLOBAL_PCI_VIRTIO_PMEM.reset_for_test();
    assert!(!GLOBAL_PCI_VIRTIO_PMEM.hw_attached());
    assert_eq!(GLOBAL_PCI_VIRTIO_PMEM.telemetry_snapshot().info_queries, 0);
    assert_eq!(GLOBAL_PCI_VIRTIO_PMEM.telemetry_snapshot().flush_probes, 0);
    assert_eq!(GLOBAL_PCI_VIRTIO_PMEM.flushes_completed(), 0);
}

#[test]
fn test_m184_08_format_status_chunked_reads_and_poll_readiness() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_pmem_hw_hooks(None, None);

    let sub = PciVirtioPmemSubsystem::new();
    sub.attach_pci_presence(
        true,
        VPMEM_SECONDARY_BUS_DEFAULT,
        VPMEM_REGION_BASE_PA_DEFAULT,
        VPMEM_REGION_SIZE_BYTES_DEFAULT,
        VPMEM_DMA_IOVA_BASE_DEFAULT,
        VPMEM_VTD_DOMAIN_ID,
    );

    let expected = sub.format_status();
    assert_eq!(expected, sub.format_status_snapshot());
    assert_eq!(
        expected,
        "VPMEM 1af4:105b hw_pci=1 vtd_domain=37 pci_bus=4 iova=0x4e000000 base_pa=0x104000000 region_mb=64 info_queries=0 flush_probes=0\n"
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

    let mut head = [0u8; 5];
    assert_eq!(sub.read_at(0, &mut head), Ok(5));
    assert_eq!(&head, b"VPMEM");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 32, &mut head), Ok(0));
}

#[test]
fn test_m184_09_seqlock_monotonic_sequence_and_format_sysctl_summary() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_pmem_hw_hooks(None, None);

    let sub = PciVirtioPmemSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=37 pci_bus=4 region_mb=64 info_queries=0 flush_probes=0 seqlock_seq=0"
    );

    sub.attach_pci_presence(
        true,
        VPMEM_SECONDARY_BUS_DEFAULT,
        VPMEM_REGION_BASE_PA_DEFAULT,
        VPMEM_REGION_SIZE_BYTES_DEFAULT,
        VPMEM_DMA_IOVA_BASE_DEFAULT,
        VPMEM_VTD_DOMAIN_ID,
    );
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let mut info_buf = [0u8; VPMEM_INFO_WIRE_LEN];
    assert_eq!(
        sub.ioctl(1, 0, VPMEM_IOC_GET_INFO, &mut info_buf),
        Ok(VPMEM_INFO_WIRE_LEN)
    );
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    let mut probe_buf =
        VirtioPmemFlushProbeWire::new_req(VIRTIO_PMEM_REQ_TYPE_FLUSH, 7, 0x1357_9BDF_2468_ACE0)
            .encode();
    assert_eq!(
        sub.ioctl(1, 0, VPMEM_IOC_FLUSH_PROBE, &mut probe_buf),
        Ok(VPMEM_FLUSH_PROBE_WIRE_LEN)
    );
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=37 pci_bus=4 region_mb=64 info_queries=1 flush_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_sysctl_summary(), expected);
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    sub.reset_for_test();
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));
    assert_eq!(
        sub.format_sysctl_summary(),
        "hw_pci=0 vtd_domain=37 pci_bus=4 region_mb=64 info_queries=0 flush_probes=0 seqlock_seq=8"
    );
}

#[test]
fn test_m184_10_bsd_process_va_ioctl_dev_vpmem0_and_concurrent_seqlock() {
    let _guard = GLOBAL_HOOK_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_pmem_hw_hooks(None, None);

    let sub = Arc::new(PciVirtioPmemSubsystem::default());
    sub.attach_pci_presence(
        true,
        VPMEM_SECONDARY_BUS_DEFAULT,
        VPMEM_REGION_BASE_PA_DEFAULT,
        VPMEM_REGION_SIZE_BYTES_DEFAULT,
        VPMEM_DMA_IOVA_BASE_DEFAULT,
        VPMEM_VTD_DOMAIN_ID,
    );

    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(18401, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(18402, 501, Arc::clone(&vfs), false);

    let mut probe_buf =
        VirtioPmemFlushProbeWire::new_req(VIRTIO_PMEM_REQ_TYPE_FLUSH, 3, 0x0102_0304_0506_0708)
            .encode();
    assert_eq!(
        sub.ioctl_for_proc(Some(&user_proc), VPMEM_IOC_FLUSH_PROBE, &mut probe_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.ioctl_for_proc(Some(&root_proc), VPMEM_IOC_FLUSH_PROBE, &mut probe_buf),
        Ok(VPMEM_FLUSH_PROBE_WIRE_LEN)
    );
    assert_eq!(
        VirtioPmemFlushProbeWire::decode(&probe_buf)
            .unwrap()
            .out_readback_pattern,
        0x0102_0304_0506_0708
    );

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F10_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F10_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [VPMEM_IOC_GET_INFO, VPMEM_IOC_FLUSH_PROBE] {
        assert_eq!(sub.ioctl_dev_vpmem0(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(
        sub.ioctl_dev_vpmem0(0xCAFE_BABE, root_va, &root_proc),
        Err(Errno::Enotty)
    );
    assert_eq!(
        sub.ioctl_dev_vpmem0(VPMEM_IOC_GET_INFO, root_va, &root_proc),
        Ok(0)
    );

    let raw_info = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va, VPMEM_INFO_WIRE_LEN)
        .unwrap();
    assert_eq!(
        VirtioPmemInfoWire::decode(&raw_info).unwrap(),
        VirtioPmemInfoWire::new(
            0x1AF4,
            0x105B,
            37,
            4,
            1,
            0x0000_0001_0400_0000,
            0x0400_0000,
            0x4E00_0000,
        )
    );

    let req =
        VirtioPmemFlushProbeWire::new_req(VIRTIO_PMEM_REQ_TYPE_FLUSH, 99, 0xCAFE_F00D_BAAD_BEEF)
            .encode();
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x40, &req)
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_vpmem0(VPMEM_IOC_FLUSH_PROBE, user_va + 0x40, &user_proc),
        Err(Errno::Eperm)
    );

    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(root_va + 0x40, &req)
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_vpmem(VPMEM_IOC_FLUSH_PROBE, root_va + 0x40, &root_proc),
        Ok(0)
    );
    let raw_probe = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va + 0x40, VPMEM_FLUSH_PROBE_WIRE_LEN)
        .unwrap();
    assert_eq!(
        VirtioPmemFlushProbeWire::decode(&raw_probe),
        Some(VirtioPmemFlushProbeWire::new(
            VIRTIO_PMEM_REQ_TYPE_FLUSH,
            99,
            0xCAFE_F00D_BAAD_BEEF,
            VIRTIO_PMEM_FLUSH_RET_OK,
            2,
            0xCAFE_F00D_BAAD_BEEF,
        ))
    );

    let req2 =
        VirtioPmemFlushProbeWire::new_req(VIRTIO_PMEM_REQ_TYPE_FLUSH, 100, 0x8877_6655_4433_2211)
            .encode();
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(root_va + 0x80, &req2)
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_virtio_pmem(VPMEM_IOC_FLUSH_PROBE, root_va + 0x80, &root_proc),
        Ok(0)
    );

    // Concurrent lock-free SeqLock telemetry stress across 4 writer/reader threads.
    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let sub_cloned = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            for step in 0..16u32 {
                let page = (tid * 16 + step) % VPMEM_MAX_WINDOW_4K_PAGES;
                let pat = (u64::from(tid) << 32) | u64::from(step);
                sub_cloned
                    .submit_flush_probe_raw(18400 + tid, 0, VIRTIO_PMEM_REQ_TYPE_FLUSH, page, pat)
                    .unwrap();
                let snap = sub_cloned.telemetry_snapshot();
                assert_eq!((snap.vtd_domain, snap.pci_bus, snap.region_mb()), (37, 4, 64));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sub.telemetry_sequence() % 2, 0);
    assert_eq!(sub.telemetry_snapshot().flush_probes, 3 + 64);
}
