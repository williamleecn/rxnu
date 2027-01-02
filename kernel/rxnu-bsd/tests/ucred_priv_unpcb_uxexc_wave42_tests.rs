#![forbid(unsafe_code)]

use rxnu_bsd::ucred_priv_unpcb_uxexc_darwin25::*;

#[test]
fn xucred_wire_roundtrip_and_validation() {
    let cred = PosixCred::new(501, 20, &[20, 80, 100]).unwrap();
    let x = cred.to_xucred();
    let wire = x.encode();
    assert_eq!(wire.len(), XUCRED_WIRE_LEN);
    let decoded = Xucred::decode(&wire).expect("decode xucred");
    assert_eq!(decoded, x);

    let mut bad = wire;
    bad[0] = 9;
    assert_eq!(Xucred::decode(&bad), Err(CredError::InvalidVersion));
    assert_eq!(Xucred::decode(&wire[..10]), Err(CredError::BufferTooShort));
}

#[test]
fn posix_cred_cow_setuid_seteuid_setreuid_transitions() {
    let root = PosixCred::new(0, 0, &[0]).unwrap();
    let dropped = root.setuid(501).unwrap();
    assert_eq!((dropped.cr_uid, dropped.cr_ruid, dropped.cr_svuid), (501, 501, 501));
    assert!(dropped.p_sugid);
    // Original immutable root credential untouched.
    assert_eq!(root.cr_uid, 0);
    assert_eq!(dropped.setuid(0), Err(CredError::PermissionDenied));

    let setuid_bin = PosixCred { cr_uid: 0, cr_ruid: 501, cr_svuid: 0, ..PosixCred::new(501, 20, &[20]).unwrap() };
    let temp = setuid_bin.seteuid(501).unwrap();
    assert_eq!(temp.cr_uid, 501);
    assert!(temp.p_sugid);
    // Can restore saved set-user-ID 0 via seteuid.
    let restored = temp.seteuid(0).unwrap();
    assert_eq!(restored.cr_uid, 0);

    let re = restored.setreuid(501, u32::MAX).unwrap();
    assert_eq!(re.cr_ruid, 501);
    assert_eq!(re.cr_uid, 0);
    assert_eq!(re.cr_svuid, 0);
}

#[test]
fn priv_check_cred_root_and_entitled() {
    let root = PosixCred::new(0, 0, &[0]).unwrap();
    let user = PosixCred::new(501, 20, &[20]).unwrap();
    assert_eq!(priv_check_cred(&root, PRIV_SELECTIVE_FORCED_IDLE, &[]), Ok(()));
    assert_eq!(priv_check_cred(&user, PRIV_SELECTIVE_FORCED_IDLE, &[]), Err(CredError::PermissionDenied));
    assert_eq!(priv_check_cred(&user, PRIV_SELECTIVE_FORCED_IDLE, &[PRIV_SELECTIVE_FORCED_IDLE]), Ok(()));
    assert_eq!(PRIV_ADJTIME, 1000);
    assert_eq!(PRIV_VM_PRESSURE, 6000);
    assert_eq!(PRIV_NET_PRIVILEGED_TRAFFIC_CLASS, 10000);
    assert_eq!(PRIV_VFS_OPEN_BY_ID, 14000);
}

#[test]
fn unpcb_connect_pair_snapshots_peer_creds() {
    let mut table = UnpcbTable::new();
    let ca = PosixCred::new(501, 20, &[20]).unwrap().to_xucred();
    let cb = PosixCred::new(0, 0, &[0]).unwrap().to_xucred();
    let info_a = UnpPeerInfo { peercred: ca.clone(), peer_pid: 100, peer_epid: 100, peer_uuid: [0xAA; 16], peer_euuid: [0xAA; 16] };
    let info_b = UnpPeerInfo { peercred: cb.clone(), peer_pid: 200, peer_epid: 201, peer_uuid: [0xBB; 16], peer_euuid: [0xCC; 16] };

    assert!(table.register_socket(1, PR_CONNREQUIRED | PR_RIGHTS, info_a));
    assert!(table.register_socket(2, PR_CONNREQUIRED | PR_RIGHTS, info_b));
    assert!(table.peer_info(1).is_none());

    assert!(table.connect_pair(1, 2));
    assert_eq!(table.peer_info(1).unwrap().peer_pid, 200);
    assert_eq!(table.peer_info(1).unwrap().peer_epid, 201);
    assert_eq!(table.peer_info(1).unwrap().peercred, cb);
    assert_eq!(table.peer_info(2).unwrap().peercred, ca);
    assert_eq!(table.peer_info(2).unwrap().peer_uuid, [0xAA; 16]);
}

#[test]
fn ux_exception_translates_mach_to_unix_signals() {
    assert_eq!(ux_exception(EXC_BAD_ACCESS, KERN_INVALID_ADDRESS, 0), Some((SIGSEGV, SEGV_MAPERR)));
    assert_eq!(ux_exception(EXC_BAD_ACCESS, KERN_PROTECTION_FAILURE, 0), Some((SIGSEGV, SEGV_ACCERR)));
    assert_eq!(ux_exception(EXC_BAD_ACCESS, KERN_MEMORY_ERROR, 0), Some((SIGBUS, BUS_ADRERR)));
    assert_eq!(ux_exception(EXC_BAD_INSTRUCTION, 0, 0), Some((SIGILL, ILL_ILLOPC)));
    assert_eq!(ux_exception(EXC_ARITHMETIC, 0, 0), Some((SIGFPE, FPE_INTDIV)));
    assert_eq!(ux_exception(EXC_SOFTWARE, EXC_UNIX_BAD_SYSCALL, 0), Some((SIGSYS, 0)));
    assert_eq!(ux_exception(EXC_SOFTWARE, EXC_UNIX_BAD_PIPE, 0), Some((SIGPIPE, 0)));
    assert_eq!(ux_exception(EXC_SOFTWARE, EXC_UNIX_ABORT, 0), Some((SIGABRT, 0)));
    assert_eq!(ux_exception(EXC_BREAKPOINT, 0, 0), Some((SIGTRAP, TRAP_BRKPT)));
    assert_eq!(ux_exception(99, 0, 0), None);
}

#[test]
fn syslimits_match_darwin25_xnu() {
    assert_eq!(ARG_MAX, 1024 * 1024);
    assert_eq!(CHILD_MAX, 266);
    assert_eq!(LINK_MAX, 32767);
    assert_eq!(MAX_CANON, 1024);
    assert_eq!(MAX_INPUT, 1024);
    assert_eq!(NAME_MAX, 255);
    assert_eq!(NGROUPS_MAX, 16);
    assert_eq!(OPEN_MAX, 10240);
    assert_eq!(PATH_MAX, 1024);
    assert_eq!(PIPE_BUF, 512);
    assert_eq!(MAXLONGPATHLEN, 8192);
}

#[test]
fn vfs_context_spec_flags() {
    let ctx = VfsContextSpec {
        thread_id: 42,
        cred: PosixCred::new(0, 0, &[0]).unwrap(),
        cwd_vnode_id: 10,
        root_vnode_id: 5,
        flags: VFS_CTX_IS_KERNEL | VFS_CTX_NO_FOLLOW,
    };
    assert!(ctx.is_kernel());
    assert!(ctx.is_chrooted());
    assert!(ctx.is_root_cred());
}
