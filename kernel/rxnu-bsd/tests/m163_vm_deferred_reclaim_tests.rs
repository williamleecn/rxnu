//! Stage M163 (`v31.3.0`, Phase XXXIII) — External Host Integration Tests for Darwin Mach
//! `#551 mach_vm_deferred_reclamation` Syscall-Free Shared Ring Batch Virtual Memory Reclamation
//! Engine (`/dev/vmreclaim`, `VmDeferredReclaimSubsystem`), `VmReclaimRingInitWire` (`24B`) &
//! `VmReclaimEntryFlushWire` (`32B`) Codecs, Power-of-Two Ring Initialization, Canonical User-VA
//! (`< 0x0000_8000_0000_0000`) & 4 KiB Alignment Sanitizer, `Enospc` Ring-Full Guard, Batch Drain
//! Page Accounting, Crash-Safe `on_process_exit`, `/dev/vmreclaim` `ioctl`s, and `sysctl [1, 244]`.

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::vm_deferred_reclaim::*;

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
