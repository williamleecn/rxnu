//! Stage M109 (`v20.4.0`) — Host Integration Tests for BSD `/dev/ivshmem0` (`IvshmemSubsystem`),
//! QEMU `ivshmem` (`1af4:1110`, Intel VT-d Domain `22`, `IOVA = 0x3F00_0000`) Presence Attach,
//! `IvshmemInfoWire` (16B) & `IvshmemSlotIoWire` (72B) Codecs, Fallback `64 KiB` Shared-Memory
//! `write_at` / `read_at` & Out-of-Bounds Rejection, BAR0 `ring_doorbell_raw`, Character `ioctl`s,
//! Lock-Free `SeqLock` Even-Parity Telemetry, and `sysctl [1, 190]` Summary Formatting.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::ivshmem::{
    pack_ivshmem_doorbell, unpack_ivshmem_doorbell, IvshmemInfoWire, IvshmemSlotIoWire,
    IvshmemSubsystem, DEV_IVSHMEM0_PATH, IVSHMEM_DEFAULT_HW_SHM_BYTES, IVSHMEM_DMA_IOVA_BASE,
    IVSHMEM_FALLBACK_SHM_BYTES, IVSHMEM_INFO_WIRE_LEN, IVSHMEM_IOC_GET_INFO, IVSHMEM_IOC_READ_SLOT,
    IVSHMEM_IOC_RING_DOORBELL, IVSHMEM_IOC_WRITE_SLOT, IVSHMEM_PCI_DEVICE_ID,
    IVSHMEM_PCI_VENDOR_ID, IVSHMEM_SLOT_DATA_MAX, IVSHMEM_SLOT_IO_WIRE_LEN, IVSHMEM_VTD_DOMAIN_ID,
    KERN_IVSHMEM_SUMMARY_OID,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m109_01_ivshmem_constants_and_doorbell_pack_unpack() {
    assert_eq!(DEV_IVSHMEM0_PATH, "/dev/ivshmem0");
    assert_eq!(KERN_IVSHMEM_SUMMARY_OID, 190);
    assert_eq!(IVSHMEM_VTD_DOMAIN_ID, 22);
    assert_eq!(IVSHMEM_DMA_IOVA_BASE, 0x3F00_0000);
    assert_eq!((IVSHMEM_PCI_VENDOR_ID, IVSHMEM_PCI_DEVICE_ID), (0x1af4, 0x1110));
    assert_eq!(IVSHMEM_DEFAULT_HW_SHM_BYTES, 1_048_576);
    assert_eq!(IVSHMEM_FALLBACK_SHM_BYTES, 65_536);
    assert_eq!(
        (
            IVSHMEM_IOC_GET_INFO,
            IVSHMEM_IOC_RING_DOORBELL,
            IVSHMEM_IOC_READ_SLOT,
            IVSHMEM_IOC_WRITE_SLOT,
        ),
        (0x4010_5601, 0x8004_5602, 0xC048_5603, 0x8048_5604)
    );

    for (peer_id, vector) in [(0u16, 1u16), (1, 0), (7, 15), (0xCAFE, 0xBEEF)] {
        let word = pack_ivshmem_doorbell(peer_id, vector);
        assert_eq!(unpack_ivshmem_doorbell(word), (peer_id, vector));
    }
}

#[test]
fn test_m109_02_ivshmem_info_wire_16b_and_slot_io_wire_72b_roundtrips() {
    assert_eq!((IvshmemInfoWire::SIZE, IVSHMEM_INFO_WIRE_LEN), (16, 16));
    assert_eq!((IvshmemSlotIoWire::SIZE, IVSHMEM_SLOT_IO_WIRE_LEN, IVSHMEM_SLOT_DATA_MAX), (72, 72, 64));

    let info = IvshmemInfoWire::new(3, IVSHMEM_VTD_DOMAIN_ID, 1, 1_048_576);
    let info_bytes = info.encode();
    assert_eq!(info_bytes.len(), 16);
    assert_eq!(IvshmemInfoWire::decode(&info_bytes), Some(info));
    assert_eq!(IvshmemInfoWire::decode(&info_bytes[..15]), None);
    assert_eq!(IvshmemInfoWire::decode(&[]), None);

    let payload = b"rxnu-m109-ivshmem-slot-frame";
    let slot_w = IvshmemSlotIoWire::new_write(256, payload).expect("payload <= 64 bytes");
    assert_eq!((slot_w.offset, slot_w.len as usize), (256, payload.len()));
    assert_eq!(slot_w.payload_slice(), payload);

    let slot_bytes = slot_w.encode();
    assert_eq!(slot_bytes.len(), 72);
    let decoded_slot = IvshmemSlotIoWire::decode(&slot_bytes).expect("valid 72B slot wire");
    assert_eq!(decoded_slot, slot_w);
    assert_eq!(decoded_slot.payload_slice(), payload);

    let slot_r = IvshmemSlotIoWire::new_read(512, 32);
    assert_eq!(IvshmemSlotIoWire::decode(&slot_r.encode()), Some(slot_r));

    assert_eq!(IvshmemSlotIoWire::new_write(0, &[0xAA; 65]), None);
    assert_eq!(IvshmemSlotIoWire::decode(&slot_bytes[..71]), None);
    let mut bad_len_bytes = slot_bytes;
    bad_len_bytes[4..8].copy_from_slice(&65u32.to_le_bytes());
    assert_eq!(IvshmemSlotIoWire::decode(&bad_len_bytes), None);
}

#[test]
fn test_m109_03_attach_pci_presence_info_wire_and_poll_readiness() {
    let sub = IvshmemSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.shm_size_bytes(), IVSHMEM_FALLBACK_SHM_BYTES as u64);
    assert_eq!(sub.telemetry_snapshot().vtd_domain, IVSHMEM_VTD_DOMAIN_ID);

    sub.attach_pci_presence(true, 0, 1_048_576, 22);
    assert!(sub.hw_attached());
    assert_eq!(sub.shm_size_bytes(), 1_048_576);
    assert_eq!(sub.poll_readiness(), (1_048_576, true));
    assert_eq!(sub.info_wire(), IvshmemInfoWire::new(0, 22, 1, 1_048_576));

    // Zero `shm_bytes` or `vtd_domain` falls back cleanly to `(65536, 22)`.
    sub.attach_pci_presence(false, 4, 0, 0);
    let snap = sub.telemetry_snapshot();
    assert!(!snap.hw_pci);
    assert_eq!((snap.ivpos, snap.shm_bytes, snap.vtd_domain), (4, 65_536, 22));
}

#[test]
fn test_m109_04_fallback_ram_write_at_read_at_roundtrip_and_oob_rejection() {
    let sub = IvshmemSubsystem::new();

    // Before any write, fallback buffer reads back deterministic zeroes.
    let mut zero_probe = [0xFFu8; 16];
    assert_eq!(sub.read_at(0, &mut zero_probe), Ok(16));
    assert_eq!(zero_probe, [0u8; 16]);

    // Write across start, middle, and exact end of the 64 KiB fallback RAM store.
    assert_eq!(sub.write_at(0, b"IVSHMEM_MAGIC"), Ok(13));
    assert_eq!(sub.write_at(4096, &[0x5C; 48]), Ok(48));
    assert_eq!(sub.write_at(IVSHMEM_FALLBACK_SHM_BYTES - 4, b"END!"), Ok(4));

    let mut hdr = [0u8; 13];
    assert_eq!(sub.read_at(0, &mut hdr), Ok(13));
    assert_eq!(&hdr, b"IVSHMEM_MAGIC");

    let mut mid = [0u8; 48];
    assert_eq!(sub.read_at(4096, &mut mid), Ok(48));
    assert_eq!(mid, [0x5Cu8; 48]);

    let mut tail = [0u8; 8];
    assert_eq!(sub.read_at(IVSHMEM_FALLBACK_SHM_BYTES - 4, &mut tail), Ok(4));
    assert_eq!(&tail[..4], b"END!");
    assert_eq!(sub.read_at(IVSHMEM_FALLBACK_SHM_BYTES, &mut tail), Ok(0));

    // Reject writes straddling or exceeding 64 KiB capacity and `usize` addition overflow.
    assert_eq!(sub.write_at(IVSHMEM_FALLBACK_SHM_BYTES - 2, b"ABCD"), Err(Errno::Enospc));
    assert_eq!(sub.write_at(IVSHMEM_FALLBACK_SHM_BYTES, b"X"), Err(Errno::Enospc));
    assert_eq!(sub.write_at(IVSHMEM_FALLBACK_SHM_BYTES + 128, b"X"), Err(Errno::Enospc));
    assert_eq!(sub.write_at(usize::MAX, b"AB"), Err(Errno::Einval));
}

#[test]
fn test_m109_05_ring_doorbell_raw_and_seqlock_even_parity_telemetry() {
    let sub = IvshmemSubsystem::new();
    assert_eq!(sub.telemetry_sequence() % 2, 0);
    let seq0 = sub.telemetry_sequence();

    sub.attach_pci_presence(true, 0, 1_048_576, 22);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    assert_eq!(sub.ring_doorbell_raw(0, 1), Ok(0x0000_0001));
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    assert_eq!(sub.ring_doorbell_raw(3, 9), Ok(pack_ivshmem_doorbell(3, 9)));
    assert_eq!(sub.write_at(64, b"doorbell-msg"), Ok(12));
    let mut rx = [0u8; 12];
    assert_eq!(sub.read_at(64, &mut rx), Ok(12));
    assert_eq!(&rx, b"doorbell-msg");

    let seq_final = sub.telemetry_sequence();
    assert_eq!(seq_final % 2, 0);
    assert_eq!(seq_final, 10);

    let snap = sub.telemetry_snapshot();
    assert!(snap.hw_pci);
    assert_eq!(
        (snap.vtd_domain, snap.ivpos, snap.shm_bytes, snap.doorbells, snap.shm_writes, snap.shm_reads),
        (22, 0, 1_048_576, 2, 1, 1)
    );
}

#[test]
fn test_m109_06_dev_ivshmem0_ioctls_and_format_summary_sysctl_output() {
    let sub = IvshmemSubsystem::new();
    sub.attach_pci_presence(true, 0, 1_048_576, 22);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(10910, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4A00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.handle_ioctl(&proc, IVSHMEM_IOC_GET_INFO, 0), Err(Errno::Efault));
    assert_eq!(sub.handle_ioctl(&proc, 0xDEAD_BEEF, va), Err(Errno::Enotty));

    assert_eq!(sub.ioctl_dev_ivshmem0(IVSHMEM_IOC_GET_INFO, va, &proc), Ok(0));
    let info_raw = proc.task.vm.lock().read_user_bytes(va, IVSHMEM_INFO_WIRE_LEN).unwrap();
    assert_eq!(
        IvshmemInfoWire::decode(&info_raw),
        Some(IvshmemInfoWire::new(0, 22, 1, 1_048_576))
    );

    let write_slot = IvshmemSlotIoWire::new_write(320, b"xnu-ivshmem-v20.4").unwrap();
    proc.task.vm.lock().write_user_bytes(va + 0x40, &write_slot.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ivshmem0(IVSHMEM_IOC_WRITE_SLOT, va + 0x40, &proc), Ok(0));

    let read_req = IvshmemSlotIoWire::new_read(320, 17);
    proc.task.vm.lock().write_user_bytes(va + 0x100, &read_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ivshmem0(IVSHMEM_IOC_READ_SLOT, va + 0x100, &proc), Ok(0));
    let read_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(va + 0x100, IVSHMEM_SLOT_IO_WIRE_LEN)
        .unwrap();
    let read_out = IvshmemSlotIoWire::decode(&read_raw).unwrap();
    assert_eq!(read_out.payload_slice(), b"xnu-ivshmem-v20.4");

    let db_word = pack_ivshmem_doorbell(0, 1);
    proc.task.vm.lock().write_user_bytes(va + 0x180, &db_word.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_ivshmem0(IVSHMEM_IOC_RING_DOORBELL, va + 0x180, &proc), Ok(0));

    let summary = sub.format_summary();
    assert_eq!(summary, sub.telemetry_summary());
    assert_eq!(sub.telemetry_sequence() % 2, 0);
    for needle in [
        "hw_pci=1",
        "vtd_domain=22",
        "ivpos=0",
        "shm_bytes=1048576",
        "doorbells=1",
        "shm_reads=1",
        "shm_writes=1",
        "seqlock_seq=8",
    ] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }
}
