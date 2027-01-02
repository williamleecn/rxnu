#![forbid(unsafe_code)]

use rxnu_bsd::sockfilter_mcache_sbuf_lockf_darwin25::*;

#[test]
fn sflt_pipeline_pass_swallow_ejustreturn_and_reject() {
    let mut chain = SocketFilterChain::new();
    let mut f1 = SfltEntry::new(10, SFLT_GLOBAL, 1);
    f1.data_in_verdict = SfltVerdict::Pass;
    let mut f2 = SfltEntry::new(20, SFLT_PROG, 2);
    f2.data_in_verdict = SfltVerdict::Swallow;
    let mut f3 = SfltEntry::new(30, SFLT_INTERNAL, 3);
    f3.data_out_verdict = SfltVerdict::Reject(EACCES);

    chain.register(f3).unwrap();
    chain.register(f1).unwrap();
    chain.register(f2).unwrap();
    assert_eq!(chain.len(), 3);

    let (v_in, visited_in) = chain.dispatch(SfltHook::DataIn(SOCK_DATA_FILT_FLAG_RECORD));
    assert_eq!(v_in, SfltVerdict::Swallow);
    assert_eq!(v_in.to_errno(), EJUSTRETURN);
    assert_eq!(visited_in, vec![10, 20]);

    let (v_out, visited_out) = chain.dispatch(SfltHook::DataOut(SOCK_DATA_FILT_FLAG_OOB));
    assert_eq!(v_out, SfltVerdict::Reject(EACCES));
    assert_eq!(visited_out, vec![10, 20, 30]);

    let (v_evt, visited_evt) = chain.dispatch(SfltHook::Notify(SOCK_EVT_CONNECTED));
    assert_eq!(v_evt, SfltVerdict::Pass);
    assert_eq!(visited_evt, vec![10, 20, 30]);

    assert_eq!(chain.unregister(20).unwrap().handle, 20);
    assert_eq!(chain.unregister(999), Err(ENOENT));
}

#[test]
fn mcache_depot_magazine_swap_and_poison_audit() {
    let mut mc = McacheDepot::new(256, 2, 2, MCF_DEBUG);
    mc.seed_full_buckets(2);
    assert_eq!(mc.mc_full.len(), 2);

    let a = mc.alloc(0, MCR_NOSLEEP).expect("swap from mc_full");
    let b = mc.alloc(0, MCR_NOSLEEP).expect("second slot from loaded");
    assert_eq!(mc.depot_swaps, 1);
    assert_ne!(a, b);

    mc.free(0, a).unwrap();
    assert_eq!(mc.free(0, a), Err(EINVAL));
    assert_eq!(mc.redzone_errors, 1);

    mc.corrupt_slot(a, 0x1234_5678);
    assert_eq!(mc.alloc(0, MCR_NOSLEEP).unwrap(), a);
    assert_eq!(mc.redzone_errors, 2);
}

#[test]
fn sbuf_fixedlen_sticky_overflow_and_trim() {
    let mut sb = Sbuf::new(8, SBUF_FIXEDLEN);
    assert_eq!(sb.cat("hello"), 0);
    assert!(!sb.overflowed());
    assert_eq!(sb.cat("world"), -1);
    assert!(sb.overflowed());
    assert_eq!(sb.data(), b"hellowor");
    assert_eq!(sb.cat("!"), -1);
    assert_eq!(sb.finish(), -1);
    assert!(sb.done());

    sb.clear();
    assert!(!sb.overflowed());
    assert!(!sb.done());
    assert_eq!(sb.cat("ok \t\n"), 0);
    sb.trim();
    assert_eq!(sb.data(), b"ok");
}

#[test]
fn sbuf_autoextend_with_includenul() {
    let mut sb = Sbuf::new(4, SBUF_AUTOEXTEND | SBUF_INCLUDENUL);
    assert_eq!(sb.cat("darwin25-sbuf"), 0);
    assert_eq!(sb.finish(), 0);
    assert_eq!(sb.data(), b"darwin25-sbuf\0");
    assert_eq!(sb.flags() & SBUF_DYNAMIC, SBUF_DYNAMIC);
    assert_eq!(sb.flags() & SBUF_FINISHED, SBUF_FINISHED);
}

#[test]
fn lockf_posix_coalesce_and_split() {
    let mut tbl = LockfTable::new();
    tbl.advlock(LockRange { owner: 1, lock_type: F_WRLCK, flags: LF_POSIX, start: 0, end: 9 }).unwrap();
    tbl.advlock(LockRange { owner: 1, lock_type: F_WRLCK, flags: LF_POSIX, start: 10, end: 19 }).unwrap();
    assert_eq!(tbl.locks().len(), 1);
    assert_eq!((tbl.locks()[0].start, tbl.locks()[0].end), (0, 19));

    tbl.advlock(LockRange { owner: 1, lock_type: F_UNLCK, flags: LF_POSIX, start: 5, end: 14 }).unwrap();
    assert_eq!(tbl.locks().len(), 2);
    assert_eq!((tbl.locks()[0].start, tbl.locks()[0].end), (0, 4));
    assert_eq!((tbl.locks()[1].start, tbl.locks()[1].end), (15, 19));
}

#[test]
fn lockf_three_owner_deadlock_cycle_edeadlk() {
    let mut tbl = LockfTable::new();
    tbl.advlock(LockRange { owner: 1, lock_type: F_WRLCK, flags: LF_POSIX, start: 0, end: 9 }).unwrap();
    tbl.advlock(LockRange { owner: 2, lock_type: F_WRLCK, flags: LF_POSIX, start: 10, end: 19 }).unwrap();
    tbl.advlock(LockRange { owner: 3, lock_type: F_WRLCK, flags: LF_POSIX, start: 20, end: 29 }).unwrap();

    assert_eq!(
        tbl.advlock(LockRange { owner: 1, lock_type: F_WRLCK, flags: LF_POSIX, start: 10, end: 19 }),
        Err(EACCES)
    );
    tbl.advlock(LockRange { owner: 1, lock_type: F_WRLCK, flags: LF_POSIX | LF_WAIT, start: 10, end: 19 }).unwrap();
    tbl.advlock(LockRange { owner: 2, lock_type: F_WRLCK, flags: LF_POSIX | LF_WAIT, start: 20, end: 29 }).unwrap();
    assert_eq!(
        tbl.advlock(LockRange { owner: 3, lock_type: F_WRLCK, flags: LF_POSIX | LF_WAIT, start: 0, end: 9 }),
        Err(EDEADLK)
    );
}

#[test]
fn utsname_wire_codec_and_vadvise_classifier() {
    let u = Utsname::darwin25("mac-mini.local", "arm64");
    let wire = u.encode();
    assert_eq!(wire.len(), UTSNAME_WIRE_LEN);
    assert_eq!(wire.len(), 1280);
    let decoded = Utsname::decode(&wire);
    assert_eq!(decoded, u);
    assert_eq!(&decoded.sysname[..6], b"Darwin");
    assert_eq!(&decoded.release[..6], b"25.0.0");

    assert_eq!(classify_vadvise(VA_NORM), Ok(VadviseHint::Normal));
    assert_eq!(classify_vadvise(VA_ANOM), Ok(VadviseHint::Anomalous));
    assert_eq!(classify_vadvise(VA_SEQL), Ok(VadviseHint::Sequential));
    assert_eq!(classify_vadvise(VA_FLUSH), Ok(VadviseHint::Flush));
    assert_eq!(classify_vadvise(99), Err(EINVAL));
}
