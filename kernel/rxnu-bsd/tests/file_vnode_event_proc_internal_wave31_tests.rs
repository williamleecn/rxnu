#![forbid(unsafe_code)]

use rxnu_bsd::file_vnode_event_proc_internal_darwin25::*;

#[test]
fn test_file_internal_dtypes_and_flags() {
    assert_eq!(FPV_NONE, 0);
    assert_eq!(FPV_DRAIN, 0x01);

    assert_eq!(FP_NONE, 0);
    assert_eq!(FP_CLOEXEC, 0x01);
    assert_eq!(FP_CLOFORK, 0x02);
    assert_eq!(FP_INSELECT, 0x04);
    assert_eq!(FP_AIOISSUED, 0x08);
    assert_eq!(FP_SELCONFLICT, 0x10);

    assert_eq!(DTYPE_VNODE, 1);
    assert_eq!(DTYPE_SOCKET, 2);
    assert_eq!(DTYPE_PSXSHM, 3);
    assert_eq!(DTYPE_PSXSEM, 4);
    assert_eq!(DTYPE_KQUEUE, 5);
    assert_eq!(DTYPE_PIPE, 6);
    assert_eq!(DTYPE_FSEVENTS, 7);
    assert_eq!(DTYPE_ATALK, 8);
    assert_eq!(DTYPE_NETPOLICY, 9);
    assert_eq!(DTYPE_CHANNEL, 10);
    assert_eq!(DTYPE_NEXUS, 11);

    assert_eq!(FG_INSMSGQ, 0x02);
    assert_eq!(FG_WINSMSGQ, 0x04);
    assert_eq!(FG_RMMSGQ, 0x08);
    assert_eq!(FG_WRMMSGQ, 0x10);
    assert_eq!(FG_PORTMADE, 0x20);
    assert_eq!(FG_NOSIGPIPE, 0x40);
    assert_eq!(FG_OFF_LOCKED, 0x80);
    assert_eq!(FG_OFF_LOCKWANT, 0x100);
    assert_eq!(FG_CONFINED, 0x200);
    assert_eq!(FG_HAS_OFDLOCK, 0x400);
    assert_eq!(FOF_OFFSET, 1);
}

#[test]
fn test_dtype_name_mapping() {
    assert_eq!(dtype_name(0), None);
    assert_eq!(dtype_name(DTYPE_VNODE), Some("vnode"));
    assert_eq!(dtype_name(DTYPE_SOCKET), Some("socket"));
    assert_eq!(dtype_name(DTYPE_PSXSHM), Some("psxshm"));
    assert_eq!(dtype_name(DTYPE_PSXSEM), Some("psxsem"));
    assert_eq!(dtype_name(DTYPE_KQUEUE), Some("kqueue"));
    assert_eq!(dtype_name(DTYPE_PIPE), Some("pipe"));
    assert_eq!(dtype_name(DTYPE_FSEVENTS), Some("fsevents"));
    assert_eq!(dtype_name(DTYPE_ATALK), Some("atalk"));
    assert_eq!(dtype_name(DTYPE_NETPOLICY), Some("netpolicy"));
    assert_eq!(dtype_name(DTYPE_CHANNEL), Some("channel"));
    assert_eq!(dtype_name(DTYPE_NEXUS), Some("nexus"));
    assert_eq!(dtype_name(12), None);
}

#[test]
fn test_vnode_internal_lflags_and_iterblkflags() {
    assert_eq!(VBI_ITER, 0x01);
    assert_eq!(VBI_ITERWANT, 0x02);
    assert_eq!(VBI_CLEAN, 0x04);
    assert_eq!(VBI_DIRTY, 0x08);
    assert_eq!(VBI_NEWBUF, 0x10);

    assert_eq!(VLIST_RAGE, 0x01);
    assert_eq!(VLIST_DEAD, 0x02);
    assert_eq!(VLIST_ASYNC_WORK, 0x04);
    assert_eq!(VLIST_NO_REUSE, 0x08);

    assert_eq!(VL_SUSPENDED, 0x0001);
    assert_eq!(VL_DRAIN, 0x0002);
    assert_eq!(VL_TERMINATE, 0x0004);
    assert_eq!(VL_TERMWANT, 0x0008);
    assert_eq!(VL_DEAD, 0x0010);
    assert_eq!(VL_MARKTERM, 0x0020);
    assert_eq!(VL_OPSCHANGE, 0x0040);
    assert_eq!(VL_NEEDINACTIVE, 0x0080);
    assert_eq!(VL_LABEL, 0x0100);
    assert_eq!(VL_LABELWAIT, 0x0200);
    assert_eq!(VL_LABELED, 0x0400);
    assert_eq!(VL_LWARNED, 0x0800);
    assert_eq!(VL_HASSTREAMS, 0x1000);
    assert_eq!(VNAMED_UBC, 0x2000);
    assert_eq!(VNAMED_MOUNT, 0x4000);
    assert_eq!(VNAMED_FSHASH, 0x8000);

    assert_eq!(VISSHADOW, 0x0000_8000);
    assert_eq!(VISNAMEDSTREAM, 0x0040_0000);
    assert_eq!(VE_APPENDONLY, 0x08);
}

#[test]
fn test_vnode_is_terminating_or_dead() {
    assert!(!vnode_is_terminating_or_dead(0));
    assert!(!vnode_is_terminating_or_dead(VL_SUSPENDED | VL_DRAIN));
    assert!(!vnode_is_terminating_or_dead(VL_MARKTERM));
    assert!(vnode_is_terminating_or_dead(VL_TERMINATE));
    assert!(vnode_is_terminating_or_dead(VL_DEAD));
    assert!(vnode_is_terminating_or_dead(VL_TERMINATE | VL_DEAD | VL_TERMWANT));
}

#[test]
fn test_eventvar_kq_and_kn_status_bits() {
    assert_eq!(KQEXTENT, 256);
    assert_eq!(KQ_SLEEP, 0x0002);
    assert_eq!(KQ_PROCWAIT, 0x0004);
    assert_eq!(KQ_KEV32, 0x0008);
    assert_eq!(KQ_KEV64, 0x0010);
    assert_eq!(KQ_KEV_QOS, 0x0020);
    assert_eq!(KQ_WORKQ, 0x0040);
    assert_eq!(KQ_WORKLOOP, 0x0080);
    assert_eq!(KQ_PROCESSING, 0x0100);
    assert_eq!(KQ_DRAIN, 0x0200);
    assert_eq!(KQ_DYNAMIC, 0x0800);
    assert_eq!(KQ_R2K_ARMED, 0x1000);
    assert_eq!(KQ_HAS_TURNSTILE, 0x2000);

    assert_eq!(KN_ACTIVE, 0x0001);
    assert_eq!(KN_QUEUED, 0x0002);
    assert_eq!(KN_DISABLED, 0x0004);
    assert_eq!(KN_DROPPING, 0x0008);
    assert_eq!(KN_LOCKED, 0x0010);
    assert_eq!(KN_POSTING, 0x0020);
    assert_eq!(KN_DEFERDELETE, 0x0080);
    assert_eq!(KN_MERGE_QOS, 0x0100);
    assert_eq!(KN_REQVANISH, 0x0200);
    assert_eq!(KN_VANISHED, 0x0400);
    assert_eq!(KN_SUPPRESSED, 0x0800);
}

#[test]
fn test_knote_should_defer_delete_rules() {
    // Non-EV_DISPATCH2 knotes never defer delete.
    assert!(!knote_should_defer_delete(EV_DISPATCH, KN_DISABLED, EV_DELETE));
    assert!(!knote_should_defer_delete(EV_UDATA_SPECIFIC, KN_DISABLED, EV_ONESHOT));

    // Delete path (kern_event.c:4207-4210): EV_DISPATCH2 + KN_DISABLED + !EV_ENABLE.
    assert!(knote_should_defer_delete(EV_DISPATCH2, KN_DISABLED, EV_DELETE));
    assert!(!knote_should_defer_delete(EV_DISPATCH2, KN_DISABLED, EV_ENABLE));
    assert!(!knote_should_defer_delete(EV_DISPATCH2, KN_ACTIVE, EV_DELETE));

    // Delivery path (kern_event.c:4430-4433): EV_DISPATCH2 + EV_ONESHOT + !KN_DEFERDELETE.
    assert!(knote_should_defer_delete(EV_DISPATCH2, KN_ACTIVE, EV_ONESHOT | EV_ENABLE));
    assert!(!knote_should_defer_delete(
        EV_DISPATCH2,
        KN_DEFERDELETE,
        EV_ONESHOT | EV_ENABLE
    ));
}

#[test]
fn test_proc_internal_flags_and_list_bits() {
    assert_eq!(PGRPID_DEAD, 0xdead_dead);

    assert_eq!(P_LIST_WAITING, 0x0000_0010);
    assert_eq!(P_LIST_CHILDDRSTART, 0x0000_0080);
    assert_eq!(P_LIST_CHILDDRAINED, 0x0000_0100);
    assert_eq!(P_LIST_CHILDDRWAIT, 0x0000_0200);
    assert_eq!(P_LIST_CHILDLKWAIT, 0x0000_0400);
    assert_eq!(P_LIST_DEADPARENT, 0x0000_0800);
    assert_eq!(P_LIST_PARENTREFWAIT, 0x0000_1000);
    assert_eq!(P_LIST_EXITCOUNT, 0x0010_0000);

    assert_eq!(P_LDELAYTERM, 0x0000_0001);
    assert_eq!(P_LHASTASK, 0x0000_0002);
    assert_eq!(P_LTERM, 0x0000_0004);
    assert_eq!(P_LEXIT, 0x0000_0008);
    assert_eq!(P_LPEXIT, 0x0000_0010);
    assert_eq!(P_LTRACED, 0x0000_0400);
    assert_eq!(P_LPPWAIT, 0x0000_2000);
    assert_eq!(P_LPTHREADJITALLOWLIST, 0x0000_4000);
    assert_eq!(P_LPTHREADJITFREEZELATE, 0x0000_8000);
    assert_eq!(P_LRAGE_VNODES, 0x0040_0000);
    assert_eq!(P_LREGISTER, 0x0080_0000);
    assert_eq!(P_LTERM_JETSAM, 0x0800_0000);
    assert_eq!(P_LNSPACE_RESOLVER, 0x8000_0000);

    assert_eq!(P_LADVLOCK, 0x01);
    assert_eq!(P_LXBKIDLEINPROG, 0x02);
    assert_eq!(P_RSR, 0x04);
}

#[test]
fn test_proc_stat_validity() {
    assert_eq!(SIDL, 1);
    assert_eq!(SRUN, 2);
    assert_eq!(SSLEEP, 3);
    assert_eq!(SSTOP, 4);
    assert_eq!(SZOMB, 5);

    assert!(!proc_stat_is_valid(0));
    assert!(proc_stat_is_valid(SIDL));
    assert!(proc_stat_is_valid(SRUN));
    assert!(proc_stat_is_valid(SSLEEP));
    assert!(proc_stat_is_valid(SSTOP));
    assert!(proc_stat_is_valid(SZOMB));
    assert!(!proc_stat_is_valid(6));
}
