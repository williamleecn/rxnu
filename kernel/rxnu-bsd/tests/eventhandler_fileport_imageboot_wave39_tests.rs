#![forbid(unsafe_code)]

use rxnu_bsd::eventhandler_fileport_imageboot_darwin25::*;

#[test]
fn eventhandler_priority_ordering_and_fifo_ties() {
    assert_eq!(EVENTHANDLER_PRI_FIRST, 0);
    assert_eq!(EVENTHANDLER_PRI_ANY, 10_000);
    assert_eq!(EVENTHANDLER_PRI_LAST, 20_000);
    assert_eq!(EHE_DEAD_PRIORITY, -1);

    let mut list = EventHandlerList::new("vfs_mount");
    list.register(EVENTHANDLER_PRI_LAST, 30).unwrap();
    list.register(EVENTHANDLER_PRI_FIRST, 10).unwrap();
    list.register(EVENTHANDLER_PRI_ANY, 20).unwrap();
    list.register(EVENTHANDLER_PRI_ANY, 21).unwrap();
    assert_eq!(list.register(-5, 99), Err(EINVAL));

    let order = list.invoke(|_, _| None);
    assert_eq!(order, vec![10, 20, 21, 30]);
}

#[test]
fn eventhandler_reentrant_deregister_defers_prune() {
    let mut list = EventHandlerList::new("shutdown");
    let t1 = list.register(10, 1).unwrap();
    let _t2 = list.register(20, 2).unwrap();
    let _t3 = list.register(30, 3).unwrap();

    // During invocation, cb 1 deregisters itself; pruning runs after invoke exits.
    let order = list.invoke(|tag, cb| if cb == 1 { Some(tag) } else { None });
    assert_eq!(order, vec![1, 2, 3]);
    assert_eq!(list.len(), 2);
    assert_eq!(list.live_len(), 2);
    assert!(!list.deregister(t1));
}

#[test]
fn fileport_eligibility_rejects_kqueue_dir_and_guarded() {
    assert_eq!(FILEPORT_NULL, 0);
    let ok_reg = FileportDescriptor {
        fd: 3, kind: FileportFdKind::RegularFile, guarded_dup_denied: false, fileglob_id: 100,
    };
    assert_eq!(fileport_is_eligible(&ok_reg), Ok(()));

    let bad_dir = FileportDescriptor { kind: FileportFdKind::Directory, ..ok_reg };
    assert_eq!(fileport_is_eligible(&bad_dir), Err(ENOTSUP));

    let bad_kq = FileportDescriptor { kind: FileportFdKind::Kqueue, ..ok_reg };
    assert_eq!(fileport_is_eligible(&bad_kq), Err(ENOTSUP));

    let guarded = FileportDescriptor { guarded_dup_denied: true, ..ok_reg };
    assert_eq!(fileport_is_eligible(&guarded), Err(EPERM));

    let bad_fd = FileportDescriptor { fd: -1, ..ok_reg };
    assert_eq!(fileport_is_eligible(&bad_fd), Err(EBADF));
}

#[test]
fn fileport_table_makeport_makefd_round_trip() {
    let mut table = FileportTable::new();
    let sock = FileportDescriptor {
        fd: 7, kind: FileportFdKind::Socket, guarded_dup_denied: false, fileglob_id: 777,
    };
    let port = table.makeport(&sock).unwrap();
    assert_ne!(port, FILEPORT_NULL);

    let restored = table.makefd(port, 12).unwrap();
    assert_eq!(restored.fd, 12);
    assert_eq!(restored.kind, FileportFdKind::Socket);
    assert_eq!(restored.fileglob_id, 777);

    assert_eq!(table.makefd(FILEPORT_NULL, 13), Err(EINVAL));
    assert!(table.release(port));
    assert_eq!(table.makefd(port, 14), Err(ENOENT));
}

#[test]
fn imageboot_nested_dmg_pivot_enforces_max_depth_2() {
    assert_eq!(IMAGEBOOT_NONE, 0);
    assert_eq!(IMAGEBOOT_DMG, 1);
    assert_eq!(IMAGEBOOT_LOCKER, 2);
    assert_eq!(MNT_IMGSRC_BY_INDEX, 0x2000_0000);
    assert_eq!(FSOPT_NOFIRMLINKPATH, 0x0000_0080);
    assert_eq!(FSOPT_ISREALFSID, FSOPT_RETURN_REALDEV);

    let mut ib = ImagebootState::new();
    assert_eq!(ib.depth(), 0);
    // Out-of-order height rejected.
    assert_eq!(ib.pivot_image(IMAGEBOOT_DMG, 1024, 1, 1), Err(EPERM));
    // Oversize rejected.
    assert_eq!(ib.pivot_image(IMAGEBOOT_DMG, IMAGEBOOT_MAX_FILESIZE + 1, 1, 0), Err(EINVAL));
    // Level 0 & Level 1 succeed.
    assert_eq!(ib.pivot_image(IMAGEBOOT_DMG, 4096, 10, 0).unwrap().ii_height, 0);
    assert_eq!(ib.pivot_image(IMAGEBOOT_LOCKER, 8192, 11, 1).unwrap().ii_height, 1);
    assert_eq!(ib.depth(), 2);
    // Level 2 rejected (MAX_IMAGEBOOT_NESTING = 2).
    assert_eq!(ib.pivot_image(IMAGEBOOT_DMG, 4096, 12, 2), Err(EPERM));
    assert_eq!(ib.current().unwrap().ii_dev, 11);
}

#[test]
fn imageboot_rejects_invalid_image_type() {
    let mut ib = ImagebootState::new();
    assert_eq!(ib.pivot_image(IMAGEBOOT_NONE, 4096, 1, 0), Err(EINVAL));
    assert_eq!(ib.pivot_image(99, 4096, 1, 0), Err(EINVAL));
    assert_eq!(ib.pivot_image(IMAGEBOOT_DMG, 0, 1, 0), Err(EINVAL));
}

#[test]
fn kdebug_eventid_encode_decode_round_trip() {
    assert_eq!(APPSDBG_CLASS, 33);
    assert_eq!(DBG_APPS_SIGNPOST, 0x0a);
    assert_eq!(DBG_FUNC_NONE, 0);
    assert_eq!(DBG_FUNC_START, 1);
    assert_eq!(DBG_FUNC_END, 2);

    let ev_start = appsdbg_signpost_eventid(0x42, DBG_FUNC_START);
    assert_eq!(kdbg_decode_eventid(ev_start), (33, 0x0a, 0x42, DBG_FUNC_START));

    let ev_end = appsdbg_signpost_eventid(0x42, DBG_FUNC_END);
    assert_eq!(kdbg_decode_eventid(ev_end), (33, 0x0a, 0x42, DBG_FUNC_END));
    assert_eq!(ev_start & KDBG_EVENTID_MASK, ev_end & KDBG_EVENTID_MASK);
}

#[test]
fn kdebug_signpost_interval_pairing() {
    let mut tracker = SignpostIntervalTracker::new();
    tracker.begin(0x42, 1, 1_000_000);
    tracker.begin(0x42, 2, 1_500_000);
    assert_eq!(tracker.active_count(), 2);

    assert_eq!(tracker.end(0x42, 1, 1_750_000), Ok(750_000));
    assert_eq!(tracker.end(0x42, 2, 2_000_000), Ok(500_000));
    assert_eq!(tracker.active_count(), 0);
    assert_eq!(tracker.end(0x42, 99, 3_000_000), Err(ENOENT));
}
