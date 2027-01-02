//! Wave 21 Track 7 (Phase 125) — Integration tests verifying Darwin 25 (`xnu-12377.121.6`)
//! `bsd/sys/signal.h` (`SIG*` `1..=31`, `SA_*`, `SIG_*`, `SS_*`, `SV_*`, `SIGEV_*`,
//! `SI_*`/`ILL_*`/`FPE_*`/`SEGV_*`/`BUS_*`/`TRAP_*`/`CLD_*`/`POLL_*`, `darwin_signal_name`)
//! and `bsd/sys/kauth.h` (`KAUTH_VNODE_*`, `KAUTH_ACE_*`, `KAUTH_ACL_*`, `KAUTH_FILEOP_*`,
//! `KAUTH_EXTLOOKUP_*`) parity, plus live `sigaction`/`sigaltstack`/`sigprocmask` and `accessx_np`
//! validation.

#![forbid(unsafe_code)]

use rxnu_bsd::kauth_acl_ext::KauthAclExtSubsystem;
use rxnu_bsd::kauth_acl_ext_consts::*;
use rxnu_bsd::macos_cli_go_py_consts::*;
use rxnu_bsd::signal::{
    self, sig_bit, SigActionEntry, SignalTable, SIG_DFL, SIG_IGN,
};

#[test]
fn test_wave21_t7_darwin_signal_numbers_and_names() {
    assert_eq!(SIGHUP_DARWIN, 1);
    assert_eq!(SIGINT_DARWIN, 2);
    assert_eq!(SIGQUIT_DARWIN, 3);
    assert_eq!(SIGILL_DARWIN, 4);
    assert_eq!(SIGTRAP_DARWIN, 5);
    assert_eq!(SIGABRT_DARWIN, 6);
    assert_eq!(SIGIOT_DARWIN, SIGABRT_DARWIN);
    assert_eq!(SIGEMT_DARWIN, 7);
    assert_eq!(SIGPOLL_DARWIN, 7);
    assert_eq!(SIGFPE_DARWIN, 8);
    assert_eq!(SIGKILL_DARWIN, 9);
    assert_eq!(SIGBUS_DARWIN, 10);
    assert_eq!(SIGSEGV_DARWIN, 11);
    assert_eq!(SIGSYS_DARWIN, 12);
    assert_eq!(SIGPIPE_DARWIN, 13);
    assert_eq!(SIGALRM_DARWIN, 14);
    assert_eq!(SIGTERM_DARWIN, 15);
    assert_eq!(SIGURG_DARWIN, 16);
    assert_eq!(SIGSTOP_DARWIN, 17);
    assert_eq!(SIGTSTP_DARWIN, 18);
    assert_eq!(SIGCONT_DARWIN, 19);
    assert_eq!(SIGCHLD_DARWIN, 20);
    assert_eq!(SIGTTIN_DARWIN, 21);
    assert_eq!(SIGTTOU_DARWIN, 22);
    assert_eq!(SIGIO_DARWIN, 23);
    assert_eq!(SIGXCPU_DARWIN, 24);
    assert_eq!(SIGXFSZ_DARWIN, 25);
    assert_eq!(SIGVTALRM_DARWIN, 26);
    assert_eq!(SIGPROF_DARWIN, 27);
    assert_eq!(SIGWINCH_DARWIN, 28);
    assert_eq!(SIGINFO_DARWIN, 29);
    assert_eq!(SIGUSR1_DARWIN, 30);
    assert_eq!(SIGUSR2_DARWIN, 31);
    assert_eq!(NSIG_DARWIN, 32);

    // Cross-check parity with rxnu_bsd::signal module.
    assert_eq!(SIGHUP_DARWIN as u32, signal::SIGHUP);
    assert_eq!(SIGURG_DARWIN as u32, signal::SIGURG);
    assert_eq!(SIGUSR2_DARWIN as u32, signal::SIGUSR2);
    assert_eq!(NSIG_DARWIN as u32, signal::NSIG_MAX);

    let expected_names = [
        (1, "SIGHUP"),
        (2, "SIGINT"),
        (3, "SIGQUIT"),
        (4, "SIGILL"),
        (5, "SIGTRAP"),
        (6, "SIGABRT"),
        (7, "SIGEMT"),
        (8, "SIGFPE"),
        (9, "SIGKILL"),
        (10, "SIGBUS"),
        (11, "SIGSEGV"),
        (12, "SIGSYS"),
        (13, "SIGPIPE"),
        (14, "SIGALRM"),
        (15, "SIGTERM"),
        (16, "SIGURG"),
        (17, "SIGSTOP"),
        (18, "SIGTSTP"),
        (19, "SIGCONT"),
        (20, "SIGCHLD"),
        (21, "SIGTTIN"),
        (22, "SIGTTOU"),
        (23, "SIGIO"),
        (24, "SIGXCPU"),
        (25, "SIGXFSZ"),
        (26, "SIGVTALRM"),
        (27, "SIGPROF"),
        (28, "SIGWINCH"),
        (29, "SIGINFO"),
        (30, "SIGUSR1"),
        (31, "SIGUSR2"),
    ];
    for (sig, name) in expected_names {
        assert_eq!(darwin_signal_name(sig), name);
    }
    assert_eq!(darwin_signal_name(0), "UNKNOWN");
    assert_eq!(darwin_signal_name(32), "UNKNOWN");
    assert_eq!(darwin_signal_name(-1), "UNKNOWN");
}

#[test]
fn test_wave21_t7_signal_flags_mask_ops_altstack_and_sigvec() {
    assert_eq!(SA_ONSTACK, 0x0001);
    assert_eq!(SA_RESTART, 0x0002);
    assert_eq!(SA_RESETHAND, 0x0004);
    assert_eq!(SA_DISABLE, 0x0004);
    assert_eq!(SA_NOCLDSTOP, 0x0008);
    assert_eq!(SA_NODEFER, 0x0010);
    assert_eq!(SA_NOCLDWAIT, 0x0020);
    assert_eq!(SA_SIGINFO, 0x0040);
    assert_eq!(SA_USERTRAMP, 0x0100);
    assert_eq!(SA_64REGSET, 0x0200);
    assert_eq!(SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP, 0x0400);
    assert_eq!(SA_USERSPACE_MASK, 0x007F);

    assert_eq!(SIG_BLOCK_DARWIN, 1);
    assert_eq!(SIG_UNBLOCK_DARWIN, 2);
    assert_eq!(SIG_SETMASK_DARWIN, 3);

    assert_eq!(SS_ONSTACK, 0x0001);
    assert_eq!(SS_DISABLE, 0x0004);
    assert_eq!(MINSIGSTKSZ_DARWIN, 32_768);
    assert_eq!(SIGSTKSZ_DARWIN, 131_072);
    assert_eq!(MINSIGSTKSZ_DARWIN, DARWIN_MINSIGSTKSZ);
    assert_eq!(SIGSTKSZ_DARWIN, DARWIN_SIGSTKSZ);

    assert_eq!(SV_ONSTACK, SA_ONSTACK);
    assert_eq!(SV_INTERRUPT, SA_RESTART);
    assert_eq!(SV_RESETHAND, SA_RESETHAND);
    assert_eq!(SV_NOCLDSTOP, SA_NOCLDSTOP);
    assert_eq!(SV_NODEFER, SA_NODEFER);
    assert_eq!(SV_SIGINFO, SA_SIGINFO);

    assert_eq!(SIGEV_NONE, 0);
    assert_eq!(SIGEV_SIGNAL, 1);
    assert_eq!(SIGEV_THREAD, 3);
    assert_eq!(SIGEV_KEVENT, 4);
}

#[test]
fn test_wave21_t7_siginfo_si_code_complete_parity() {
    assert_eq!(SI_USER, 0x10001);
    assert_eq!(SI_QUEUE, 0x10002);
    assert_eq!(SI_TIMER, 0x10003);
    assert_eq!(SI_ASYNCIO, 0x10004);
    assert_eq!(SI_MESGQ, 0x10005);

    assert_eq!(ILL_NOOP, 0);
    assert_eq!(ILL_ILLOPC, 1);
    assert_eq!(ILL_ILLTRP, 2);
    assert_eq!(ILL_PRVOPC, 3);
    assert_eq!(ILL_ILLOPN, 4);
    assert_eq!(ILL_ILLADR, 5);
    assert_eq!(ILL_PRVREG, 6);
    assert_eq!(ILL_COPROC, 7);
    assert_eq!(ILL_BADSTK, 8);

    assert_eq!(FPE_NOOP, 0);
    assert_eq!(FPE_FLTDIV, 1);
    assert_eq!(FPE_FLTOVF, 2);
    assert_eq!(FPE_FLTUND, 3);
    assert_eq!(FPE_FLTRES, 4);
    assert_eq!(FPE_FLTINV, 5);
    assert_eq!(FPE_FLTSUB, 6);
    assert_eq!(FPE_INTDIV, 7);
    assert_eq!(FPE_INTOVF, 8);

    assert_eq!(SEGV_NOOP, 0);
    assert_eq!(SEGV_MAPERR, 1);
    assert_eq!(SEGV_ACCERR, 2);

    assert_eq!(BUS_NOOP, 0);
    assert_eq!(BUS_ADRALN, 1);
    assert_eq!(BUS_ADRERR, 2);
    assert_eq!(BUS_OBJERR, 3);

    assert_eq!(TRAP_BRKPT, 1);
    assert_eq!(TRAP_TRACE, 2);

    assert_eq!(CLD_NOOP, 0);
    assert_eq!(CLD_EXITED, 1);
    assert_eq!(CLD_KILLED, 2);
    assert_eq!(CLD_DUMPED, 3);
    assert_eq!(CLD_TRAPPED, 4);
    assert_eq!(CLD_STOPPED, 5);
    assert_eq!(CLD_CONTINUED, 6);

    assert_eq!(POLL_IN, 1);
    assert_eq!(POLL_OUT, 2);
    assert_eq!(POLL_MSG, 3);
    assert_eq!(POLL_ERR, 4);
    assert_eq!(POLL_PRI, 5);
    assert_eq!(POLL_HUP, 6);
}

#[test]
fn test_wave21_t7_kauth_vnode_ace_acl_constants() {
    assert_eq!(KAUTH_VNODE_READ_DATA, 1 << 1);
    assert_eq!(KAUTH_VNODE_LIST_DIRECTORY, KAUTH_VNODE_READ_DATA);
    assert_eq!(KAUTH_VNODE_WRITE_DATA, 1 << 2);
    assert_eq!(KAUTH_VNODE_ADD_FILE, KAUTH_VNODE_WRITE_DATA);
    assert_eq!(KAUTH_VNODE_EXECUTE, 1 << 3);
    assert_eq!(KAUTH_VNODE_SEARCH, KAUTH_VNODE_EXECUTE);
    assert_eq!(KAUTH_VNODE_DELETE, 1 << 4);
    assert_eq!(KAUTH_VNODE_APPEND_DATA, 1 << 5);
    assert_eq!(KAUTH_VNODE_ADD_SUBDIRECTORY, KAUTH_VNODE_APPEND_DATA);
    assert_eq!(KAUTH_VNODE_DELETE_CHILD, 1 << 6);
    assert_eq!(KAUTH_VNODE_READ_ATTRIBUTES, 1 << 7);
    assert_eq!(KAUTH_VNODE_WRITE_ATTRIBUTES, 1 << 8);
    assert_eq!(KAUTH_VNODE_READ_EXTATTRIBUTES, 1 << 9);
    assert_eq!(KAUTH_VNODE_WRITE_EXTATTRIBUTES, 1 << 10);
    assert_eq!(KAUTH_VNODE_READ_SECURITY, 1 << 11);
    assert_eq!(KAUTH_VNODE_WRITE_SECURITY, 1 << 12);
    assert_eq!(KAUTH_VNODE_TAKE_OWNERSHIP, 1 << 13);
    assert_eq!(KAUTH_VNODE_CHANGE_OWNER, KAUTH_VNODE_TAKE_OWNERSHIP);
    assert_eq!(KAUTH_VNODE_SYNCHRONIZE, 1 << 20);
    assert_eq!(KAUTH_VNODE_LINKTARGET, 1 << 25);
    assert_eq!(KAUTH_VNODE_CHECKIMMUTABLE, 1 << 26);
    assert_eq!(KAUTH_VNODE_SEARCHBYANYONE, 1 << 29);
    assert_eq!(KAUTH_VNODE_NOIMMUTABLE, 1 << 30);
    assert_eq!(KAUTH_VNODE_ACCESS, 1 << 31);
    assert_eq!(KAUTH_INVALIDATE_CACHED_RIGHTS, -1);

    assert_eq!(
        KAUTH_VNODE_GENERIC_ALL_BITS,
        KAUTH_VNODE_GENERIC_READ_BITS
            | KAUTH_VNODE_GENERIC_WRITE_BITS
            | KAUTH_VNODE_GENERIC_EXECUTE_BITS
    );
    assert_ne!(KAUTH_VNODE_WRITE_RIGHTS & KAUTH_VNODE_LINKTARGET, 0);
    assert_ne!(KAUTH_VNODE_WRITE_RIGHTS & KAUTH_VNODE_CHECKIMMUTABLE, 0);
    assert_ne!(KAUTH_VNODE_WRITE_RIGHTS & KAUTH_VNODE_TAKE_OWNERSHIP, 0);
    assert_eq!(KAUTH_VNODE_WRITE_RIGHTS & KAUTH_VNODE_READ_DATA, 0);

    assert_eq!(KAUTH_ACE_KINDMASK, 0xf);
    assert_eq!(KAUTH_ACE_PERMIT, 1);
    assert_eq!(KAUTH_ACE_DENY, 2);
    assert_eq!(KAUTH_ACE_AUDIT, 3);
    assert_eq!(KAUTH_ACE_ALARM, 4);
    assert_eq!(KAUTH_ACE_INHERITED, 1 << 4);
    assert_eq!(KAUTH_ACE_FILE_INHERIT, 1 << 5);
    assert_eq!(KAUTH_ACE_DIRECTORY_INHERIT, 1 << 6);
    assert_eq!(KAUTH_ACE_LIMIT_INHERIT, 1 << 7);
    assert_eq!(KAUTH_ACE_ONLY_INHERIT, 1 << 8);
    assert_eq!(KAUTH_ACE_SUCCESS, 1 << 9);
    assert_eq!(KAUTH_ACE_FAILURE, 1 << 10);
    assert_eq!(KAUTH_ACE_INHERIT_CONTROL_FLAGS, 0x01e0);
    assert_eq!(KAUTH_ACE_GENERIC_ALL, 1 << 21);
    assert_eq!(KAUTH_ACE_GENERIC_EXECUTE, 1 << 22);
    assert_eq!(KAUTH_ACE_GENERIC_WRITE, 1 << 23);
    assert_eq!(KAUTH_ACE_GENERIC_READ, 1 << 24);

    assert_eq!(KAUTH_ACL_MAX_ENTRIES, 128);
    assert_eq!(KAUTH_ACL_FLAGS_PRIVATE, 0xffff);
    assert_eq!(KAUTH_ACL_DEFER_INHERIT, 1 << 16);
    assert_eq!(KAUTH_ACL_NO_INHERIT, 1 << 17);
    assert_eq!(KAUTH_FILESEC_FLAGS_PRIVATE, KAUTH_ACL_FLAGS_PRIVATE);
    assert_eq!(KAUTH_FILESEC_DEFER_INHERIT, KAUTH_ACL_DEFER_INHERIT);
    assert_eq!(KAUTH_FILESEC_NO_INHERIT, KAUTH_ACL_NO_INHERIT);
    assert_eq!(KAUTH_ENDIAN_HOST, 1);
    assert_eq!(KAUTH_ENDIAN_DISK, 2);
}

#[test]
fn test_wave21_t7_kauth_fileop_and_extlookup_constants() {
    assert_eq!(KAUTH_FILEOP_OPEN, 1);
    assert_eq!(KAUTH_FILEOP_CLOSE, 2);
    assert_eq!(KAUTH_FILEOP_RENAME, 3);
    assert_eq!(KAUTH_FILEOP_EXCHANGE, 4);
    assert_eq!(KAUTH_FILEOP_LINK, 5);
    assert_eq!(KAUTH_FILEOP_EXEC, 6);
    assert_eq!(KAUTH_FILEOP_DELETE, 7);
    assert_eq!(KAUTH_FILEOP_WILL_RENAME, 8);
    assert_eq!(KAUTH_FILEOP_CLOSE_MODIFIED, 1 << 1);

    assert_eq!(KAUTH_EXTLOOKUP_SUCCESS, 0);
    assert_eq!(KAUTH_EXTLOOKUP_BADRQ, 1);
    assert_eq!(KAUTH_EXTLOOKUP_FAILURE, 2);
    assert_eq!(KAUTH_EXTLOOKUP_FATAL, 3);
    assert_eq!(KAUTH_EXTLOOKUP_INPROG, 100);

    assert_eq!(KAUTH_EXTLOOKUP_VALID_UID, 1 << 0);
    assert_eq!(KAUTH_EXTLOOKUP_VALID_UGUID, 1 << 1);
    assert_eq!(KAUTH_EXTLOOKUP_VALID_USID, 1 << 2);
    assert_eq!(KAUTH_EXTLOOKUP_VALID_GID, 1 << 3);
    assert_eq!(KAUTH_EXTLOOKUP_VALID_GGUID, 1 << 4);
    assert_eq!(KAUTH_EXTLOOKUP_VALID_GSID, 1 << 5);
    assert_eq!(KAUTH_EXTLOOKUP_WANT_UID, 1 << 6);
    assert_eq!(KAUTH_EXTLOOKUP_WANT_UGUID, 1 << 7);
    assert_eq!(KAUTH_EXTLOOKUP_WANT_USID, 1 << 8);
    assert_eq!(KAUTH_EXTLOOKUP_WANT_GID, 1 << 9);
    assert_eq!(KAUTH_EXTLOOKUP_WANT_GGUID, 1 << 10);
    assert_eq!(KAUTH_EXTLOOKUP_WANT_GSID, 1 << 11);
    assert_eq!(KAUTH_EXTLOOKUP_WANT_MEMBERSHIP, 1 << 12);
    assert_eq!(KAUTH_EXTLOOKUP_VALID_MEMBERSHIP, 1 << 13);
    assert_eq!(KAUTH_EXTLOOKUP_ISMEMBER, 1 << 14);
    assert_eq!(KAUTH_EXTLOOKUP_VALID_PWNAM, 1 << 15);
    assert_eq!(KAUTH_EXTLOOKUP_WANT_PWNAM, 1 << 16);
    assert_eq!(KAUTH_EXTLOOKUP_VALID_GRNAM, 1 << 17);
    assert_eq!(KAUTH_EXTLOOKUP_WANT_GRNAM, 1 << 18);
    assert_eq!(KAUTH_EXTLOOKUP_VALID_SUPGRPS, 1 << 19);
    assert_eq!(KAUTH_EXTLOOKUP_WANT_SUPGRPS, 1 << 20);

    assert_eq!(KAUTH_EXTLOOKUP_REGISTER, 0);
    assert_eq!(KAUTH_EXTLOOKUP_RESULT, 1 << 0);
    assert_eq!(KAUTH_EXTLOOKUP_WORKER, 1 << 1);
    assert_eq!(KAUTH_EXTLOOKUP_DEREGISTER, 1 << 2);
    assert_eq!(KAUTH_GET_CACHE_SIZES, 1 << 3);
    assert_eq!(KAUTH_SET_CACHE_SIZES, 1 << 4);
    assert_eq!(KAUTH_CLEAR_CACHES, 1 << 5);
}

#[test]
fn test_wave21_t7_live_sigaction_sigprocmask_sigaltstack_and_accessx() {
    let mut table = SignalTable::new();
    let entry = SigActionEntry {
        handler_rip: 0x1000_2000,
        tramp_rip: 0,
        sa_mask: sig_bit(SIGUSR2_DARWIN as u32),
        sa_flags: SA_ONSTACK | SA_SIGINFO,
    };
    let old = table
        .set_action(SIGUSR1_DARWIN as u32, entry)
        .expect("set_action SIGUSR1");
    assert_eq!(old.handler_rip, SIG_DFL);
    assert_eq!(
        table.get_action(SIGUSR1_DARWIN as u32).unwrap().sa_flags,
        SA_ONSTACK | SA_SIGINFO
    );

    // Block SIGURG and verify mask update via SIG_BLOCK / SIG_UNBLOCK / SIG_SETMASK semantics.
    let tid = 42u64;
    let cur = table.blocked_mask_for_thread(tid);
    table.set_blocked_mask_for_thread(tid, true, cur | sig_bit(SIGURG_DARWIN as u32));
    assert_ne!(table.blocked_mask_for_thread(tid) & sig_bit(SIGURG_DARWIN as u32), 0);

    let cur = table.blocked_mask_for_thread(tid);
    table.set_blocked_mask_for_thread(tid, true, cur & !sig_bit(SIGURG_DARWIN as u32));
    assert_eq!(table.blocked_mask_for_thread(tid) & sig_bit(SIGURG_DARWIN as u32), 0);

    // SIGKILL cannot be blocked.
    table.set_blocked_mask_for_thread(tid, true, sig_bit(SIGKILL_DARWIN as u32));
    assert_eq!(table.blocked_mask_for_thread(tid) & sig_bit(SIGKILL_DARWIN as u32), 0);

    // Verify set_action rejects SIGKILL/SIGSTOP modification.
    let ign = SigActionEntry {
        handler_rip: SIG_IGN,
        tramp_rip: 0,
        sa_mask: 0,
        sa_flags: 0,
    };
    assert!(table.set_action(SIGKILL_DARWIN as u32, ign).is_err());
    assert!(table.set_action(SIGSTOP_DARWIN as u32, ign).is_err());

    // Verify DarwinStackT altstack encoding and contains_rsp.
    let stack = DarwinStackT::new(0x0000_7000_1000_0000, MINSIGSTKSZ_DARWIN, 0);
    assert!(stack.contains_rsp(0x0000_7000_1000_4000));
    assert!(!stack.contains_rsp(0x0000_7000_1000_8000));
    assert_eq!(DarwinStackT::decode(&stack.encode()), Some(stack));
    assert!(!DarwinStackT::disabled().contains_rsp(0x0000_7000_1000_0000));

    // Verify live KauthAclExtSubsystem access evaluation for generic bits & POSIX fallback.
    let acl = KauthAclExtSubsystem::new();
    assert!(acl
        .evaluate_access(
            "/tmp/w21_t7_ro",
            501,
            20,
            KAUTH_VNODE_READ_DATA,
            Some((501, 20, 0o400)),
        )
        .is_ok());
    assert!(acl
        .evaluate_access(
            "/tmp/w21_t7_ro",
            501,
            20,
            KAUTH_VNODE_WRITE_DATA,
            Some((501, 20, 0o400)),
        )
        .is_err());
    assert!(acl
        .evaluate_access(
            "/tmp/w21_t7_rw",
            501,
            20,
            KAUTH_VNODE_WRITE_DATA | KAUTH_VNODE_READ_DATA,
            Some((501, 20, 0o600)),
        )
        .is_ok());
    assert_eq!(ACCESSX_VALID_MASK & AD_R_OK, AD_R_OK);
    assert_eq!(ACCESSX_VALID_MASK & ACCESSX_CHOWN_OK, ACCESSX_CHOWN_OK);
}
