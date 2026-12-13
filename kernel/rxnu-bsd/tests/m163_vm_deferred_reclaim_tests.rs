//! Stage M163 (`v31.3.0`, Phase XXXIII) — External Host Integration Tests for Darwin Mach
//! `#551 mach_vm_deferred_reclamation` Syscall-Free Shared Ring Batch Virtual Memory Reclamation
//! Engine (`/dev/vmreclaim`, `VmDeferredReclaimSubsystem`), `VmReclaimRingInitWire` (`24B`) &
//! `VmReclaimEntryFlushWire` (`32B`) Codecs, Power-of-Two Ring Initialization, Canonical User-VA
//! (`< 0x0000_8000_0000_0000`) & 4 KiB Alignment Sanitizer, `Enospc` Ring-Full Guard, Batch Drain
//! Page Accounting, Crash-Safe `on_process_exit`, `/dev/vmreclaim` `ioctl`s, and `sysctl [1, 244]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_deferred_reclaim::*;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m163_01_vm_deferred_reclaim_constants() {
    assert_eq!(DEV_VMRECLAIM_PATH, "/dev/vmreclaim");
    assert_eq!(KERN_VM_DEFERRED_RECLAIM_SUMMARY_OID, 244);
    assert_eq!(CTL_KERN_VM_DEFERRED_RECLAIM_SUMMARY, 244);
    assert_eq!(SYS_MACH_VM_DEFERRED_RECLAMATION_NR, 551);
    assert_eq!(VM_RECLAIM_MAX_USER_VA, 0x0000_8000_0000_0000);
    assert_eq!((VM_RECLAIM_PAGE_SIZE, VM_RECLAIM_PAGE_OFFSET_MASK), (4096, 0xFFF));
    assert_eq!(
        (
            VM_RECLAIM_RING_MIN_ENTRIES,
            VM_RECLAIM_RING_MAX_ENTRIES,
            VM_RECLAIM_RING_MIN_CAP,
            VM_RECLAIM_RING_MAX_CAP,
        ),
        (8, 512, 8, 512)
    );
    assert_eq!(
        (VM_RECLAIM_BEHAVIOR_DEALLOCATE, VM_RECLAIM_BEHAVIOR_REUSABLE),
        (0, 1)
    );
    assert_eq!(
        (VM_RECLAIM_OP_ENQUEUE_ENTRY, VM_RECLAIM_OP_FLUSH_DRAIN),
        (1, 2)
    );
    assert_eq!(
        (VM_RECLAIM_RING_INIT_WIRE_LEN, VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN),
        (24, 32)
    );
    assert_eq!(
        (VMRECLAIM_IOC_INIT_RING, VMRECLAIM_IOC_ENQUEUE_FLUSH),
        (0xC018_5601, 0xC020_5602)
    );
    assert!(is_valid_user_reclaim_range(0x1000_0000, 0x4000));
    assert!(!is_valid_user_reclaim_range(VM_RECLAIM_MAX_USER_VA, 0x1000));
}

#[test]
fn test_m163_02_vm_reclaim_ring_init_24b_and_entry_flush_32b_wire_codecs() {
    assert_eq!(
        (VmReclaimRingInitWire::SIZE, VM_RECLAIM_RING_INIT_WIRE_LEN),
        (24, 24)
    );
    assert_eq!(
        (VmReclaimEntryFlushWire::SIZE, VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN),
        (32, 32)
    );

    let mut init_w = VmReclaimRingInitWire::new(0x4000_0000, 64, 256);
    init_w.out_ring_id = 7;
    init_w.out_head_idx = 3;
    let init_b = init_w.encode();
    assert_eq!(
        (init_b.len(), VmReclaimRingInitWire::decode(&init_b)),
        (24, Some(init_w))
    );
    assert_eq!(
        VmReclaimRingInitWire::decode(&VmReclaimRingInitWire::zeroed().encode()),
        Some(VmReclaimRingInitWire::default())
    );
    assert_eq!(
        (
            VmReclaimRingInitWire::decode(&init_b[..23]),
            VmReclaimRingInitWire::decode(&[]),
        ),
        (None, None)
    );

    let enq_w = VmReclaimEntryFlushWire::new_enqueue(
        7,
        0x5000_0000,
        0x8000,
        u32::from(VM_RECLAIM_BEHAVIOR_REUSABLE),
    );
    let enq_b = enq_w.encode();
    assert_eq!(
        (enq_b.len(), VmReclaimEntryFlushWire::decode(&enq_b)),
        (32, Some(enq_w))
    );

    let mut fl_w = VmReclaimEntryFlushWire::new_flush(7, 4);
    fl_w.out_reclaimed_pages = 16;
    assert_eq!(VmReclaimEntryFlushWire::decode(&fl_w.encode()), Some(fl_w));
    assert_eq!(
        VmReclaimEntryFlushWire::decode(&VmReclaimEntryFlushWire::zeroed().encode()),
        Some(VmReclaimEntryFlushWire::default())
    );
    assert_eq!(
        (
            VmReclaimEntryFlushWire::decode(&enq_b[..31]),
            VmReclaimEntryFlushWire::decode(&[]),
        ),
        (None, None)
    );
}

#[test]
fn test_m163_03_init_reclaim_ring_raw_power_of_two_canonical_va_and_eexist() {
    let sub = VmDeferredReclaimSubsystem::new();
    let pid = 16301u32;

    for (p, ring_va, cap) in [
        (0, 0x2000_0000, 16),
        (pid, 0, 16),
        (pid, 0x2000_0001, 16),
        (pid, VM_RECLAIM_MAX_USER_VA, 16),
        (pid, 0xFFFF_8000_0000_0000, 16),
        (pid, 0x2000_0000, 0),
        (pid, 0x2000_0000, 4),
        (pid, 0x2000_0000, 12),
        (pid, 0x2000_0000, 1024),
    ] {
        assert_eq!(sub.init_reclaim_ring_raw(p, ring_va, cap), Err(Errno::Einval));
    }
    assert_eq!((sub.active_rings_count(), sub.rings_initialized_count()), (0, 0));

    let r1 = sub.init_reclaim_ring_raw(pid, 0x2000_0000, 8).unwrap();
    let r2 = sub.init_reclaim_ring_raw(pid + 1, 0x2100_0000, 512).unwrap();
    assert_eq!((r1, r2), (1, 2));
    assert_eq!(sub.init_reclaim_ring_raw(pid, 0x2200_0000, 16), Err(Errno::Eexist));
    assert_eq!((sub.active_rings_count(), sub.rings_initialized_count()), (2, 2));

    let snap = sub.ring_snapshot(pid).unwrap();
    assert_eq!(
        (snap.pid, snap.ring_id, snap.ring_va, snap.capacity, snap.head_idx, snap.queued_entries),
        (pid, 1, 0x2000_0000, 8, 0, 0)
    );
}

#[test]
fn test_m163_04_stage_reclaim_entry_raw_va_sanitizer_and_invalid_va_rejects() {
    let sub = VmDeferredReclaimSubsystem::new();
    let pid = 16304u32;
    let ring_id = sub.init_reclaim_ring_raw(pid, 0x3000_0000, 16).unwrap();

    assert_eq!(
        sub.stage_reclaim_entry_raw(0, ring_id, 0x3100_0000, 0x1000, VM_RECLAIM_BEHAVIOR_DEALLOCATE),
        Err(Errno::Enoent)
    );
    assert_eq!(
        sub.stage_reclaim_entry_raw(pid, 0, 0x3100_0000, 0x1000, VM_RECLAIM_BEHAVIOR_DEALLOCATE),
        Err(Errno::Enoent)
    );
    assert_eq!(
        sub.stage_reclaim_entry_raw(pid, 99, 0x3100_0000, 0x1000, VM_RECLAIM_BEHAVIOR_DEALLOCATE),
        Err(Errno::Enoent)
    );

    // High-half kernel VA, boundary crossing, overflow, zero, and unaligned lengths increment `invalid_va_rejects`.
    let invalid_ranges = [
        (0xFFFF_8000_0000_0000, 0x1000),
        (VM_RECLAIM_MAX_USER_VA, 0x1000),
        (VM_RECLAIM_MAX_USER_VA - 0x1000, 0x2000),
        (u64::MAX - 0xFFF, 0x2000),
        (0, 0x1000),
        (0x3100_0100, 0x1000),
        (0x3100_0000, 0),
        (0x3100_0000, 0x1800),
    ];
    for (va, len) in invalid_ranges {
        assert_eq!(
            sub.stage_reclaim_entry_raw(pid, ring_id, va, len, VM_RECLAIM_BEHAVIOR_DEALLOCATE),
            Err(Errno::Einval)
        );
    }
    assert_eq!(sub.invalid_va_rejects_count(), invalid_ranges.len() as u64);

    // Invalid behavior fails with `Einval` without touching `invalid_va_rejects`.
    assert_eq!(
        sub.stage_reclaim_entry_raw(pid, ring_id, 0x3100_0000, 0x2000, 9),
        Err(Errno::Einval)
    );
    assert_eq!(sub.invalid_va_rejects_count(), invalid_ranges.len() as u64);

    assert_eq!(
        sub.stage_reclaim_entry_raw(pid, ring_id, 0x3100_0000, 0x2000, VM_RECLAIM_BEHAVIOR_DEALLOCATE),
        Ok(1)
    );
    assert_eq!(
        sub.stage_reclaim_entry_raw(pid, ring_id, 0x3200_0000, 0x3000, VM_RECLAIM_BEHAVIOR_REUSABLE),
        Ok(2)
    );
    let entries = sub.snapshot_ring_entries(pid, ring_id).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        (entries[0].region_va, entries[0].region_bytes, entries[0].behavior),
        (0x3100_0000, 0x2000, VM_RECLAIM_BEHAVIOR_DEALLOCATE)
    );
    assert_eq!(
        (entries[1].region_va, entries[1].region_bytes, entries[1].behavior),
        (0x3200_0000, 0x3000, VM_RECLAIM_BEHAVIOR_REUSABLE)
    );
}

#[test]
fn test_m163_05_stage_reclaim_entry_raw_enospc_ring_full_and_partial_drain() {
    let sub = VmDeferredReclaimSubsystem::new();
    let pid = 16305u32;
    let ring_id = sub.init_reclaim_ring_raw(pid, 0x3400_0000, 8).unwrap();

    for i in 0..8u64 {
        let va = 0x3500_0000 + i * 0x2000;
        assert_eq!(
            sub.stage_reclaim_entry_raw(pid, ring_id, va, 0x1000, VM_RECLAIM_BEHAVIOR_DEALLOCATE),
            Ok((i as usize) + 1)
        );
    }
    assert_eq!(
        sub.stage_reclaim_entry_raw(pid, ring_id, 0x3600_0000, 0x1000, VM_RECLAIM_BEHAVIOR_DEALLOCATE),
        Err(Errno::Enospc)
    );

    // Partial drain of 3 entries frees 3 slots and advances `head_idx` to 3.
    assert_eq!(sub.flush_reclaim_ring_raw(pid, ring_id, 3), Ok(3));
    let snap = sub.ring_snapshot(pid).unwrap();
    assert_eq!((snap.head_idx, snap.queued_entries), (3, 5));

    for i in 0..3u64 {
        let va = 0x3700_0000 + i * 0x1000;
        assert_eq!(
            sub.stage_reclaim_entry_raw(pid, ring_id, va, 0x1000, VM_RECLAIM_BEHAVIOR_REUSABLE),
            Ok(6 + (i as usize))
        );
    }
    assert_eq!(
        sub.stage_reclaim_entry_raw(pid, ring_id, 0x3800_0000, 0x1000, VM_RECLAIM_BEHAVIOR_REUSABLE),
        Err(Errno::Enospc)
    );
}

#[test]
fn test_m163_06_flush_reclaim_ring_raw_batch_page_accounting_and_head_wrap() {
    let sub = VmDeferredReclaimSubsystem::new();
    let pid = 16306u32;
    let ring_id = sub.init_reclaim_ring_raw(pid, 0x4000_0000, 8).unwrap();

    assert_eq!(sub.flush_reclaim_ring_raw(0, ring_id, 0), Err(Errno::Enoent));
    assert_eq!(sub.flush_reclaim_ring_raw(pid, 0, 0), Err(Errno::Enoent));
    assert_eq!(sub.flush_reclaim_ring_raw(pid, ring_id + 1, 0), Err(Errno::Enoent));

    sub.stage_reclaim_entry_raw(pid, ring_id, 0x4100_0000, 4 * 4096, VM_RECLAIM_BEHAVIOR_DEALLOCATE)
        .unwrap();
    sub.stage_reclaim_entry_raw(pid, ring_id, 0x4200_0000, 12 * 4096, VM_RECLAIM_BEHAVIOR_REUSABLE)
        .unwrap();
    sub.stage_reclaim_entry_raw(pid, ring_id, 0x4300_0000, 4096, VM_RECLAIM_BEHAVIOR_DEALLOCATE)
        .unwrap();

    assert_eq!(sub.flush_reclaim_ring_raw(pid, ring_id, 0), Ok(17));
    assert_eq!(
        (
            sub.pages_reclaimed_count(),
            sub.flushes_executed_count(),
            sub.entries_staged_count(),
        ),
        (17, 1, 3)
    );
    assert_eq!(sub.ring_snapshot(pid).unwrap().head_idx, 3);

    // Draining an empty ring reclaims 0 pages while incrementing `flushes_executed`.
    assert_eq!(sub.flush_reclaim_ring_raw(pid, ring_id, 0), Ok(0));
    assert_eq!((sub.pages_reclaimed_count(), sub.flushes_executed_count()), (17, 2));

    // Stage and drain 6 more entries to verify `head_idx` wraps modulo capacity (`(3 + 6) & 7 == 1`).
    for i in 0..6u64 {
        sub.stage_reclaim_entry_raw(
            pid,
            ring_id,
            0x4400_0000 + i * 0x1000,
            0x1000,
            VM_RECLAIM_BEHAVIOR_DEALLOCATE,
        )
        .unwrap();
    }
    assert_eq!(sub.flush_reclaim_ring_raw(pid, ring_id, 0), Ok(6));
    assert_eq!((sub.ring_snapshot(pid).unwrap().head_idx, sub.pages_reclaimed_count()), (1, 23));
}

#[test]
fn test_m163_07_on_process_exit_reaps_owned_ring_and_preserves_peers() {
    let sub = VmDeferredReclaimSubsystem::new();
    let (pid_exit, pid_keep) = (16340u32, 16341u32);

    let r_exit = sub.init_reclaim_ring_raw(pid_exit, 0x4800_0000, 16).unwrap();
    let r_keep = sub.init_reclaim_ring_raw(pid_keep, 0x4900_0000, 16).unwrap();
    sub.stage_reclaim_entry_raw(pid_exit, r_exit, 0x4810_0000, 0x4000, VM_RECLAIM_BEHAVIOR_DEALLOCATE)
        .unwrap();
    sub.stage_reclaim_entry_raw(pid_keep, r_keep, 0x4910_0000, 0x5000, VM_RECLAIM_BEHAVIOR_REUSABLE)
        .unwrap();

    sub.on_process_exit(0);
    assert_eq!(sub.active_rings_count(), 2);

    sub.on_process_exit(pid_exit);
    assert_eq!(sub.active_rings_count(), 1);
    assert_eq!(sub.ring_snapshot(pid_exit), None);
    assert_eq!(sub.flush_reclaim_ring_raw(pid_exit, r_exit, 0), Err(Errno::Enoent));

    assert_eq!(sub.flush_reclaim_ring_raw(pid_keep, r_keep, 0), Ok(5));
    assert_eq!(sub.pages_reclaimed_count(), 5);
}

#[test]
fn test_m163_08_ioctl_dev_vmreclaim_init_enqueue_and_flush_user_vm() {
    let sub = VmDeferredReclaimSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(16350, 501, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5A00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [VMRECLAIM_IOC_INIT_RING, VMRECLAIM_IOC_ENQUEUE_FLUSH] {
        assert_eq!(sub.ioctl_dev_vmreclaim(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_vmreclaim(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    let bad_max = VmReclaimRingInitWire::new(0x5B00_0000, 32, 16);
    proc.task.vm.lock().write_user_bytes(va, &bad_max.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmreclaim(VMRECLAIM_IOC_INIT_RING, va, &proc), Err(Errno::Einval));

    let init_req = VmReclaimRingInitWire::new(0x5B00_0000, 16, 64);
    proc.task.vm.lock().write_user_bytes(va, &init_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmreclaim(VMRECLAIM_IOC_INIT_RING, va, &proc), Ok(0));
    let init_out = VmReclaimRingInitWire::decode(
        &proc.task.vm.lock().read_user_bytes(va, VM_RECLAIM_RING_INIT_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((init_out.out_ring_id, init_out.out_head_idx), (1, 0));

    let bad_op = VmReclaimEntryFlushWire::new(99, 1, 0x5C00_0000, 0x1000, 0);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &bad_op.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_vmreclaim(VMRECLAIM_IOC_ENQUEUE_FLUSH, va + 0x40, &proc),
        Err(Errno::Einval)
    );

    let kern_enq = VmReclaimEntryFlushWire::new_enqueue(1, 0xFFFF_8000_0000_0000, 0x1000, 0);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &kern_enq.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_vmreclaim(VMRECLAIM_IOC_ENQUEUE_FLUSH, va + 0x40, &proc),
        Err(Errno::Einval)
    );
    assert_eq!(sub.invalid_va_rejects_count(), 1);

    for (r_va, r_len, beh) in [
        (0x5C00_0000u64, 0x3000u64, u32::from(VM_RECLAIM_BEHAVIOR_DEALLOCATE)),
        (0x5C01_0000u64, 0x5000u64, u32::from(VM_RECLAIM_BEHAVIOR_REUSABLE)),
    ] {
        let enq = VmReclaimEntryFlushWire::new_enqueue(init_out.out_ring_id, r_va, r_len, beh);
        proc.task.vm.lock().write_user_bytes(va + 0x40, &enq.encode()).unwrap();
        assert_eq!(sub.ioctl_dev_vmreclaim(VMRECLAIM_IOC_ENQUEUE_FLUSH, va + 0x40, &proc), Ok(0));
    }

    let flush_req = VmReclaimEntryFlushWire::new_flush(init_out.out_ring_id, 0);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &flush_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmreclaim(VMRECLAIM_IOC_ENQUEUE_FLUSH, va + 0x80, &proc), Ok(0));
    let flush_out = VmReclaimEntryFlushWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x80, VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(flush_out.out_reclaimed_pages, 8);
    assert_eq!(sub.pages_reclaimed_count(), 8);
}

#[test]
fn test_m163_09_read_at_poll_readiness_and_format_summary_exact_output() {
    let sub = VmDeferredReclaimSubsystem::default();
    assert_eq!(
        sub.format_summary(),
        "active_rings=0 rings_init=0 staged=0 pages_reclaimed=0 va_rejects=0"
    );

    let ring_id = sub.init_reclaim_ring_raw(16390, 0x6000_0000, 8).unwrap();
    assert_eq!(
        sub.stage_reclaim_entry_raw(16390, ring_id, VM_RECLAIM_MAX_USER_VA, 0x1000, 0),
        Err(Errno::Einval)
    );
    sub.stage_reclaim_entry_raw(16390, ring_id, 0x6100_0000, 6 * 4096, VM_RECLAIM_BEHAVIOR_DEALLOCATE)
        .unwrap();
    sub.flush_reclaim_ring_raw(16390, ring_id, 0).unwrap();

    let expected = "active_rings=1 rings_init=1 staged=1 pages_reclaimed=6 va_rejects=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let mut snap_buf = [0u8; 256];
    let n = sub.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(&snap_buf[..n], format!("{expected}\n").as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut snap_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (expected.len() + 1, true));
}
