#![forbid(unsafe_code)]

use rxnu_mach::vm_fault_pageout_upl_darwin25::{
    PageoutQueue, PageoutWatermarks, UplPageInfo, UplPageList, UplState, VmFaultCounters,
    VmFaultKind, VmMapEntrySpec, VmPageoutQueues, VmSharedRegion, UPL_CLEAN_IN_PLACE,
    UPL_COMMIT_CLEAR_DIRTY, UPL_COMMIT_FREE_ON_EMPTY, UPL_COMMIT_INACTIVATE, UPL_COMMIT_SET_DIRTY,
    UPL_COPYOUT_FROM, UPL_IOSYNC, UPL_NO_SYNC, UPL_PRECIOUS, VM_FAULT_INTERRUPTED,
    VM_FAULT_MEMORY_ERROR, VM_FAULT_MEMORY_SHORTAGE, VM_FAULT_RETRY, VM_FAULT_SUCCESS,
    VM_FAULT_SUCCESS_NO_VM_PAGE,
};

#[test]
fn vm_fault_resolution_and_counters() {
    assert_eq!(VM_FAULT_SUCCESS, 0);
    assert_eq!(VM_FAULT_RETRY, 1);
    assert_eq!(VM_FAULT_INTERRUPTED, 2);
    assert_eq!(VM_FAULT_MEMORY_SHORTAGE, 3);
    assert_eq!(VM_FAULT_MEMORY_ERROR, 5);
    assert_eq!(VM_FAULT_SUCCESS_NO_VM_PAGE, 6);

    let mut c = VmFaultCounters::default();
    assert_eq!(c.resolve(VmFaultKind::ZeroFill, true, false), VM_FAULT_SUCCESS);
    assert_eq!(c.resolve(VmFaultKind::CopyOnWrite, true, false), VM_FAULT_SUCCESS);
    assert_eq!(c.resolve(VmFaultKind::PagerFetch, true, false), VM_FAULT_SUCCESS);
    assert_eq!(c.resolve(VmFaultKind::PagerFetch, false, false), VM_FAULT_MEMORY_SHORTAGE);
    assert_eq!(c.resolve(VmFaultKind::ZeroFill, true, true), VM_FAULT_INTERRUPTED);
    assert_eq!(c.resolve(VmFaultKind::ProtectionViolation, true, false), VM_FAULT_MEMORY_ERROR);
    assert_eq!(c.resolve(VmFaultKind::NoBackingPage, true, false), VM_FAULT_SUCCESS_NO_VM_PAGE);

    assert_eq!(c.faults, 7);
    assert_eq!(c.zero_fills, 1);
    assert_eq!(c.cow_faults, 1);
    assert_eq!(c.pageins, 1);
    assert_eq!(c.shortages, 1);
    assert_eq!(c.retries, 1);
}

#[test]
fn pageout_queue_aging_laundry_and_reclaim() {
    let mut pq = VmPageoutQueues::new();
    let wm = PageoutWatermarks { free_min: 10, free_target: 20, inactive_target: 2 };

    pq.push(PageoutQueue::Active, 0x100);
    pq.push(PageoutQueue::Active, 0x101); // bit 0 marks dirty in test mask
    pq.push(PageoutQueue::Speculative, 0x200);
    assert!(pq.needs_pageout(5, &wm));

    assert_eq!(pq.sweep_active_to_inactive(2, 0x1), 2);
    assert_eq!(pq.len(PageoutQueue::Laundry), 1);
    assert_eq!(pq.len(PageoutQueue::Inactive), 1);
    assert_eq!(pq.sweeps, 1);

    let reclaimed = pq.reclaim_clean(2);
    assert_eq!(reclaimed, vec![0x200, 0x100]);
    assert_eq!(pq.reclaimed_pages, 2);
}

#[test]
fn vm_map_entry_clipping_and_coalescing() {
    let entry = VmMapEntrySpec {
        start: 0x1000,
        end: 0x5000,
        protection: 3,
        max_protection: 7,
        inheritance: 1,
        wired_count: 0,
        vme_permanent: false,
        is_sub_map: false,
        needs_copy: false,
        object_id: 42,
        offset: 0x200,
    };

    assert!(entry.clip_at(0x1000).is_none());
    assert!(entry.clip_at(0x5000).is_none());
    let (left, right) = entry.clip_at(0x3000).expect("valid clip");
    assert_eq!((left.start, left.end, left.offset), (0x1000, 0x3000, 0x200));
    assert_eq!((right.start, right.end, right.offset), (0x3000, 0x5000, 0x2200));

    let merged = left.try_coalesce(&right).expect("coalesces back");
    assert_eq!(merged, entry);
}

#[test]
fn vm_map_entry_rejects_mismatched_coalesce() {
    let a = VmMapEntrySpec {
        start: 0x1000,
        end: 0x2000,
        protection: 3,
        max_protection: 7,
        inheritance: 1,
        wired_count: 0,
        vme_permanent: false,
        is_sub_map: false,
        needs_copy: false,
        object_id: 1,
        offset: 0,
    };
    let b_prot = VmMapEntrySpec { start: 0x2000, end: 0x3000, protection: 1, offset: 0x1000, ..a };
    let b_perm = VmMapEntrySpec { start: 0x2000, end: 0x3000, vme_permanent: true, offset: 0x1000, ..a };
    let b_gap = VmMapEntrySpec { start: 0x3000, end: 0x4000, offset: 0x2000, ..a };
    assert!(a.try_coalesce(&b_prot).is_none());
    assert!(a.try_coalesce(&b_perm).is_none());
    assert!(a.try_coalesce(&b_gap).is_none());
}

#[test]
fn shared_region_slide_and_submap_attach() {
    let mut sr = VmSharedRegion::new(0x1_8000_0000, 0x4000_0000);
    assert!(!sr.begin_slide(0x123, 0xfff)); // unaligned slide
    assert!(sr.begin_slide(0x2000, 0xfff));
    assert!(!sr.attach_submap()); // slide still in progress
    assert!(sr.finish_slide());
    assert!(sr.attach_submap());
    assert!(!sr.attach_submap());
}

#[test]
fn upl_commit_clear_dirty_and_free() {
    assert_eq!(UPL_COPYOUT_FROM, 0x1);
    assert_eq!(UPL_PRECIOUS, 0x2);
    assert_eq!(UPL_NO_SYNC, 0x4);
    assert_eq!(UPL_CLEAN_IN_PLACE, 0x8);
    assert_eq!(UPL_IOSYNC, 0x1);
    assert_eq!(UPL_COMMIT_FREE_ON_EMPTY, 0x1);
    assert_eq!(UPL_COMMIT_CLEAR_DIRTY, 0x2);
    assert_eq!(UPL_COMMIT_SET_DIRTY, 0x4);
    assert_eq!(UPL_COMMIT_INACTIVATE, 0x8);

    let pages = vec![
        UplPageInfo { pfn: 1, dirty: true, free: false, precious: false, device: false },
        UplPageInfo { pfn: 2, dirty: false, free: false, precious: false, device: true },
    ];
    let mut upl = UplPageList::new(UPL_COPYOUT_FROM | UPL_PRECIOUS, pages);
    assert!(upl.commit(UPL_COMMIT_CLEAR_DIRTY | UPL_COMMIT_FREE_ON_EMPTY));
    assert_eq!(upl.state, UplState::Committed);
    assert!(!upl.pages[0].dirty);
    assert!(upl.pages[0].free);
    assert!(!upl.pages[1].free); // device page never freed
    assert!(!upl.commit(UPL_COMMIT_SET_DIRTY));
}

#[test]
fn upl_abort_preserves_precious_dirty_bit() {
    let pages = vec![
        UplPageInfo { pfn: 10, dirty: false, free: false, precious: true, device: false },
        UplPageInfo { pfn: 11, dirty: false, free: false, precious: false, device: false },
    ];
    let mut upl = UplPageList::new(UPL_PRECIOUS, pages);
    assert!(upl.abort());
    assert_eq!(upl.state, UplState::Aborted);
    assert!(upl.pages[0].dirty);
    assert!(!upl.pages[1].dirty);
    assert!(!upl.abort());
}
