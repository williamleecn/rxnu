//! Stage M119 (`v22.4.0`) — External Host Integration Tests for BSD `/dev/edu0`
//! (`PciEduSubsystem`), QEMU PCIe `edu` (`1234:11e8`, Intel VT-d Domain `24`,
//! `IOVA = 0x4100_0000`) Presence Attach, `EduInfoWire` (16B), `EduLivenessWire` (8B), &
//! `EduFactorialWire` (8B) Codecs, BAR0 Liveness Inversion & `0..=12` Factorial Engine,
//! `4096B` DMA SRAM `write_at` / `read_at` & Boundary Semantics, `/dev/edu0` `ioctl`s,
//! Lock-Free `SeqLock` Even-Parity Telemetry, and `sysctl [1, 200]` Summary Formatting.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_edu::{
    EduFactorialWire, EduInfoWire, EduLivenessWire, PciEduSubsystem, DEV_EDU0_PATH,
    EDU_DEFAULT_HW_IDENT, EDU_DMA_IOVA_BASE, EDU_FACTORIAL_WIRE_LEN, EDU_INFO_WIRE_LEN,
    EDU_IOC_FACTORIAL, EDU_IOC_GET_INFO, EDU_IOC_LIVENESS, EDU_LIVENESS_WIRE_LEN,
    EDU_MAX_FACTORIAL_N, EDU_PCI_DEVICE_ID, EDU_PCI_VENDOR_ID, EDU_SRAM_BYTES, EDU_VTD_DOMAIN_ID,
    KERN_PCI_EDU_DMA_SUMMARY_OID,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m119_01_pci_edu_constants() {
    assert_eq!(DEV_EDU0_PATH, "/dev/edu0");
    assert_eq!(KERN_PCI_EDU_DMA_SUMMARY_OID, 200);
    assert_eq!((EDU_PCI_VENDOR_ID, EDU_PCI_DEVICE_ID), (0x1234, 0x11e8));
    assert_eq!(EDU_DEFAULT_HW_IDENT, 0x0100_00ED);
    assert_eq!(EDU_VTD_DOMAIN_ID, 24);
    assert_eq!(EDU_DMA_IOVA_BASE, 0x4100_0000);
    assert_eq!(EDU_SRAM_BYTES, 4096);
    assert_eq!(EDU_MAX_FACTORIAL_N, 12);
    assert_eq!(EDU_IOC_GET_INFO, 0x4010_4501);
    assert_eq!(EDU_IOC_LIVENESS, 0xC008_4502);
    assert_eq!(EDU_IOC_FACTORIAL, 0xC008_4503);
}

#[test]
fn test_m119_02_edu_info_16b_liveness_8b_and_factorial_8b_wire_codecs() {
    assert_eq!((EduInfoWire::SIZE, EDU_INFO_WIRE_LEN), (16, 16));
    assert_eq!((EduLivenessWire::SIZE, EDU_LIVENESS_WIRE_LEN), (8, 8));
    assert_eq!((EduFactorialWire::SIZE, EDU_FACTORIAL_WIRE_LEN), (8, 8));

    let info = EduInfoWire::new(0x0100_00ED, EDU_VTD_DOMAIN_ID, 1, 4096, 0x5);
    let info_bytes = info.encode();
    assert_eq!(info_bytes.len(), 16);
    assert_eq!(EduInfoWire::decode(&info_bytes), Some(info));
    assert_eq!(EduInfoWire::decode(&EduInfoWire::zeroed().encode()), Some(EduInfoWire::zeroed()));
    assert_eq!(EduInfoWire::decode(&info_bytes[..15]), None);
    assert_eq!(EduInfoWire::decode(&[]), None);

    let live = EduLivenessWire::new(0x1234_5678, !0x1234_5678);
    let live_bytes = live.encode();
    assert_eq!(live_bytes.len(), 8);
    assert_eq!(EduLivenessWire::decode(&live_bytes), Some(live));
    let live_req = EduLivenessWire::new_req(0xCAFE_BABE);
    assert_eq!((live_req.input, live_req.inverted), (0xCAFE_BABE, 0));
    assert_eq!(EduLivenessWire::decode(&live_req.encode()), Some(live_req));
    assert_eq!(EduLivenessWire::decode(&live_bytes[..7]), None);
    assert_eq!(EduLivenessWire::decode(&[]), None);

    let fact = EduFactorialWire::new(10, 3_628_800);
    let fact_bytes = fact.encode();
    assert_eq!(fact_bytes.len(), 8);
    assert_eq!(EduFactorialWire::decode(&fact_bytes), Some(fact));
    let fact_req = EduFactorialWire::new_req(12);
    assert_eq!((fact_req.n, fact_req.result), (12, 0));
    assert_eq!(EduFactorialWire::decode(&fact_req.encode()), Some(fact_req));
    assert_eq!(EduFactorialWire::decode(&fact_bytes[..7]), None);
    assert_eq!(EduFactorialWire::decode(&[]), None);
}

#[test]
fn test_m119_03_attach_pci_presence_info_wire_and_poll_readiness() {
    let sub = PciEduSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.sram_size_bytes(), EDU_SRAM_BYTES);
    assert_eq!(sub.poll_readiness(), (4096, true));
    assert_eq!(sub.telemetry_snapshot().vtd_domain, EDU_VTD_DOMAIN_ID);

    sub.attach_pci_presence(true, 0x0100_00ED, 24);
    assert!(sub.hw_attached());
    assert_eq!(sub.info_wire(), EduInfoWire::new(0x0100_00ED, 24, 1, 4096, 0));

    // Zero `vtd_domain` falls back cleanly to `EDU_VTD_DOMAIN_ID` (`24`).
    sub.attach_pci_presence(false, 0x0100_00ED, 0);
    let snap = sub.telemetry_snapshot();
    assert!(!snap.hw_pci);
    assert_eq!((snap.hw_ident, snap.vtd_domain), (0x0100_00ED, 24));
}

#[test]
fn test_m119_04_check_liveness_raw_and_compute_factorial_raw_bounds() {
    let sub = PciEduSubsystem::new();
    sub.attach_pci_presence(true, 0x0100_00ED, 24);

    assert_eq!(sub.check_liveness_raw(0x1234_5678), !0x1234_5678);
    assert_eq!(sub.check_liveness_raw(0x0000_0000), 0xFFFF_FFFF);
    assert_eq!(sub.check_liveness_raw(0xDEAD_BEEF), !0xDEAD_BEEF);

    assert_eq!(sub.compute_factorial_raw(0), Ok(1));
    assert_eq!(sub.compute_factorial_raw(1), Ok(1));
    assert_eq!(sub.compute_factorial_raw(5), Ok(120));
    assert_eq!(sub.compute_factorial_raw(10), Ok(3_628_800));
    assert_eq!(sub.compute_factorial_raw(12), Ok(479_001_600));

    let ops_before = sub.telemetry_snapshot().factorial_ops;
    assert_eq!(ops_before, 5);
    for overflow_n in [13u32, 14, 20, u32::MAX] {
        assert_eq!(sub.compute_factorial_raw(overflow_n), Err(Errno::Einval));
    }
    assert_eq!(sub.telemetry_snapshot().factorial_ops, ops_before);
}

#[test]
fn test_m119_05_sram_write_at_read_at_roundtrip_and_4096b_boundary() {
    let sub = PciEduSubsystem::new();
    sub.attach_pci_presence(true, 0x0100_00ED, 24);

    // Unwritten SRAM reads deterministic zeroes; empty I/O returns `Ok(0)`.
    let mut zero_probe = [0xFFu8; 16];
    assert_eq!(sub.read_at(0, &mut zero_probe), Ok(16));
    assert_eq!(zero_probe, [0u8; 16]);
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.write_at(0, &[]), Ok(0));

    assert_eq!(sub.write_at(0, b"RXNU_EDU0_DMA_SRAM"), Ok(18));
    assert_eq!(sub.write_at(2048, &[0xA5; 32]), Ok(32));

    let mut hdr = [0u8; 18];
    assert_eq!(sub.read_at(0, &mut hdr), Ok(18));
    assert_eq!(&hdr, b"RXNU_EDU0_DMA_SRAM");

    let mut mid = [0u8; 32];
    assert_eq!(sub.read_at(2048, &mut mid), Ok(32));
    assert_eq!(mid, [0xA5u8; 32]);

    // Writes straddling `4096B` clamp to remaining tail capacity; writes at/past `4096B` yield `Enospc`.
    assert_eq!(sub.write_at(EDU_SRAM_BYTES - 4, b"TAIL_OVER"), Ok(4));
    let mut tail = [0u8; 8];
    assert_eq!(sub.read_at(EDU_SRAM_BYTES - 4, &mut tail), Ok(4));
    assert_eq!(&tail[..4], b"TAIL");
    assert_eq!(sub.read_at(EDU_SRAM_BYTES, &mut tail), Ok(0));
    assert_eq!(sub.read_at(EDU_SRAM_BYTES + 64, &mut tail), Ok(0));

    assert_eq!(sub.write_at(EDU_SRAM_BYTES, b"X"), Err(Errno::Enospc));
    assert_eq!(sub.write_at(EDU_SRAM_BYTES + 128, b"XY"), Err(Errno::Enospc));
}

#[test]
fn test_m119_06_seqlock_even_parity_telemetry_and_format_summary() {
    let sub = PciEduSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);

    sub.attach_pci_presence(true, 0x0100_00ED, 24);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    assert_eq!(sub.check_liveness_raw(0x1234_5678), !0x1234_5678);
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    assert_eq!(sub.compute_factorial_raw(10), Ok(3_628_800));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2), (0, 2));

    assert_eq!(sub.write_at(64, b"EDU0_VTD_DOM24!!"), Ok(16));
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3), (0, 2));

    let mut rx = [0u8; 16];
    assert_eq!(sub.read_at(64, &mut rx), Ok(16));
    assert_eq!(&rx, b"EDU0_VTD_DOM24!!");
    let seq5 = sub.telemetry_sequence();
    assert_eq!((seq5 % 2, seq5 - seq4, seq5), (0, 2, 10));

    let snap = sub.telemetry_snapshot();
    assert!(snap.hw_pci);
    assert_eq!(
        (
            snap.vtd_domain,
            snap.hw_ident,
            snap.liveness_checks,
            snap.factorial_ops,
            snap.dma_reads,
            snap.dma_writes,
            snap.dma_bytes,
        ),
        (24, 0x0100_00ED, 1, 1, 1, 1, 32)
    );

    let expected = "hw_pci=1 vtd_domain=24 hw_ident=0x10000ed liveness_checks=1 factorial_ops=1 dma_reads=1 dma_writes=1 dma_bytes=32 seqlock_seq=10";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m119_07_ioctl_dev_edu0_info_liveness_and_factorial() {
    let sub = PciEduSubsystem::new();
    sub.attach_pci_presence(true, 0x0100_00ED, 24);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(11910, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [EDU_IOC_GET_INFO, EDU_IOC_LIVENESS, EDU_IOC_FACTORIAL] {
        assert_eq!(sub.ioctl_dev_edu0(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_edu0(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    assert_eq!(sub.ioctl_dev_edu0(EDU_IOC_GET_INFO, va, &proc), Ok(0));
    let info_raw = proc.task.vm.lock().read_user_bytes(va, EDU_INFO_WIRE_LEN).unwrap();
    assert_eq!(
        EduInfoWire::decode(&info_raw),
        Some(EduInfoWire::new(0x0100_00ED, 24, 1, 4096, 0))
    );

    let live_req = EduLivenessWire::new_req(0x1234_5678);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &live_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_edu0(EDU_IOC_LIVENESS, va + 0x40, &proc), Ok(0));
    let live_out = EduLivenessWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x40, EDU_LIVENESS_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((live_out.input, live_out.inverted), (0x1234_5678, !0x1234_5678));

    let fact_req = EduFactorialWire::new_req(10);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &fact_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_edu0(EDU_IOC_FACTORIAL, va + 0x80, &proc), Ok(0));
    let fact_out = EduFactorialWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x80, EDU_FACTORIAL_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((fact_out.n, fact_out.result), (10, 3_628_800));

    let bad_fact = EduFactorialWire::new_req(13);
    proc.task.vm.lock().write_user_bytes(va + 0xC0, &bad_fact.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_edu0(EDU_IOC_FACTORIAL, va + 0xC0, &proc), Err(Errno::Einval));
    assert_eq!(sub.telemetry_sequence() % 2, 0);
}
