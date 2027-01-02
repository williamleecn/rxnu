#![forbid(unsafe_code)]

//! Wave 25 Track 7 (Phase 153) — Darwin 25 (`xnu-12377.121.6`) parity tests for
//! `sys_domain.h`, `kern_control.h`, `kern_event.h`, `bsm/audit.h`, and `bsm/audit_kevents.h`.

use rxnu_bsd::bsm_audit::*;
use rxnu_bsd::kctl_utun_consts::*;

#[test]
fn sys_domain_and_kern_control_darwin25_constants() {
    assert_eq!(PF_SYSTEM, 32);
    assert_eq!(AF_SYSTEM_DARWIN, PF_SYSTEM);
    assert_eq!(SYSPROTO_EVENT, 1);
    assert_eq!(SYSPROTO_CONTROL, 2);
    assert_eq!(AF_SYS_CONTROL, 2);

    assert_eq!(MAX_KCTL_NAME, 96);
    assert_eq!(CTL_INFO_WIRE_LEN, 100);
    assert_eq!(SOCKADDR_CTL_LEN, 32);
    assert_eq!(CTLIOCGCOUNT, 0x4004_4E02);
    assert_eq!(CTLIOCGINFO, 0xC064_4E03);
    assert_eq!(core::mem::size_of::<CtlInfoWire>(), 100);
    assert_eq!(core::mem::size_of::<SockaddrCtlWire>(), 32);
    assert_eq!(core::mem::size_of::<CtlEventDataWire>(), 8);

    assert_eq!(CTL_FLAG_PRIVILEGED, 0x1);
    assert_eq!(CTL_FLAG_REG_ID_UNIT, 0x2);
    assert_eq!(CTL_FLAG_REG_SOCK_STREAM, 0x4);
    assert_eq!(CTL_DATA_NOWAKEUP, 0x1);
    assert_eq!(CTL_DATA_EOR, 0x2);
    assert_eq!(KEV_CTL_SUBCLASS, 2);
    assert_eq!(KEV_CTL_REGISTERED, 1);
    assert_eq!(KEV_CTL_DEREGISTERED, 2);
}

#[test]
fn kern_event_classes_subclasses_and_ioctls() {
    assert_eq!(KEV_SNDSPACE, 4 * 1024);
    assert_eq!(KEV_RECVSPACE, 32 * 1024);
    assert_eq!(KEV_ANY_VENDOR, 0);
    assert_eq!(KEV_ANY_CLASS, 0);
    assert_eq!(KEV_ANY_SUBCLASS, 0);
    assert_eq!(KEV_VENDOR_APPLE, 1);

    assert_eq!(KEV_NETWORK_CLASS, 1);
    assert_eq!(KEV_IOKIT_CLASS, 2);
    assert_eq!(KEV_SYSTEM_CLASS, 3);
    assert_eq!(KEV_APPLESHARE_CLASS, 4);
    assert_eq!(KEV_FIREWALL_CLASS, 5);
    assert_eq!(KEV_IEEE80211_CLASS, 6);
    assert_eq!(KEV_NKE_CLASS, 7);
    assert_eq!(KEV_NKE_ALF_SUBCLASS, 1);
    assert_eq!(KEV_NKE_ALF_STATE_CHANGED, 1);

    assert_eq!(KEV_INET_SUBCLASS, 1);
    assert_eq!(KEV_DL_SUBCLASS, 2);
    assert_eq!(KEV_NETPOLICY_SUBCLASS, 3);
    assert_eq!(KEV_SOCKET_SUBCLASS, 4);
    assert_eq!(KEV_INET6_SUBCLASS, 6);
    assert_eq!(KEV_ND6_SUBCLASS, 7);
    assert_eq!(KEV_NECP_SUBCLASS, 8);
    assert_eq!(KEV_NETAGENT_SUBCLASS, 9);
    assert_eq!(KEV_LOG_SUBCLASS, 10);
    assert_eq!(KEV_NETEVENT_SUBCLASS, 11);
    assert_eq!(KEV_MPTCP_SUBCLASS, 12);
    assert_eq!(KEV_IPSEC_SUBCLASS, 13);
    assert_eq!(KEV_POWER_SUBCLASS, 14);
    assert_eq!(KEV_MEMORYSTATUS_SUBCLASS, 3);

    assert_eq!(KEV_MSG_HEADER_SIZE, 24);
    assert_eq!(KEV_VENDOR_CODE_MAX_STR_LEN, 200);
    assert_eq!(KEV_REQUEST_WIRE_LEN, 12);
    assert_eq!(KEV_VENDOR_CODE_WIRE_LEN, 204);
    assert_eq!(N_KEV_VECTORS, 5);
    assert_eq!(core::mem::size_of::<KevRequestWire>(), 12);

    // _IOR('e', 1, u32), _IOW('e', 2, kev_request), _IOR('e', 3, kev_request), _IOWR('e', 4, kev_vendor_code)
    assert_eq!(SIOCGKEVID, 0x4004_6501);
    assert_eq!(SIOCSKEVFILT, 0x800C_6502);
    assert_eq!(SIOCGKEVFILT, 0x400C_6503);
    assert_eq!(SIOCGKEVVENDOR, 0xC0CC_6504);
}

#[test]
fn kev_filter_wildcard_matching() {
    assert!(kev_match_filter(
        KEV_ANY_VENDOR,
        KEV_ANY_CLASS,
        KEV_ANY_SUBCLASS,
        KEV_VENDOR_APPLE,
        KEV_NETWORK_CLASS,
        KEV_DL_SUBCLASS
    ));
    assert!(kev_match_filter(
        KEV_VENDOR_APPLE,
        KEV_NETWORK_CLASS,
        KEV_ANY_SUBCLASS,
        KEV_VENDOR_APPLE,
        KEV_NETWORK_CLASS,
        KEV_NECP_SUBCLASS
    ));
    assert!(!kev_match_filter(
        KEV_VENDOR_APPLE,
        KEV_SYSTEM_CLASS,
        KEV_CTL_SUBCLASS,
        KEV_VENDOR_APPLE,
        KEV_NETWORK_CLASS,
        KEV_DL_SUBCLASS
    ));
    assert!(!kev_match_filter(
        KEV_VENDOR_APPLE,
        KEV_NETWORK_CLASS,
        KEV_DL_SUBCLASS,
        KEV_VENDOR_APPLE,
        KEV_NETWORK_CLASS,
        KEV_SOCKET_SUBCLASS
    ));
}

#[test]
fn bsm_audit_auditon_commands_and_conditions() {
    assert_eq!(A_OLDGETPOLICY, 2);
    assert_eq!(A_OLDSETPOLICY, 3);
    assert_eq!(A_GETKMASK, 4);
    assert_eq!(A_SETKMASK, 5);
    assert_eq!(A_OLDGETQCTRL, 6);
    assert_eq!(A_OLDSETQCTRL, 7);
    assert_eq!(A_GETCWD, 8);
    assert_eq!(A_GETCAR, 9);
    assert_eq!(A_GETSTAT, 12);
    assert_eq!(A_SETSTAT, 13);
    assert_eq!(A_SETUMASK, 14);
    assert_eq!(A_SETSMASK, 15);
    assert_eq!(A_OLDGETCOND, 20);
    assert_eq!(A_OLDSETCOND, 21);
    assert_eq!(A_GETCLASS, 22);
    assert_eq!(A_SETCLASS, 23);
    assert_eq!(A_GETPINFO, 24);
    assert_eq!(A_SETPMASK, 25);
    assert_eq!(A_SETFSIZE, 26);
    assert_eq!(A_GETFSIZE, 27);
    assert_eq!(A_GETPINFO_ADDR, 28);
    assert_eq!(A_GETKAUDIT, 29);
    assert_eq!(A_SETKAUDIT, 30);
    assert_eq!(A_SENDTRIGGER, 31);
    assert_eq!(A_GETSINFO_ADDR, 32);
    assert_eq!(A_GETPOLICY, 33);
    assert_eq!(A_SETPOLICY, 34);
    assert_eq!(A_GETQCTRL, 35);
    assert_eq!(A_SETQCTRL, 36);
    assert_eq!(A_GETCOND, 37);
    assert_eq!(A_SETCOND, 38);
    assert_eq!(A_GETSFLAGS, 39);
    assert_eq!(A_SETSFLAGS, 40);
    assert_eq!(A_GETCTLMODE, 41);
    assert_eq!(A_SETCTLMODE, 42);
    assert_eq!(A_GETEXPAFTER, 43);
    assert_eq!(A_SETEXPAFTER, 44);

    assert_eq!(AUC_UNSET, 0);
    assert_eq!(AUC_AUDITING, 1);
    assert_eq!(AUC_NOAUDIT, 2);
    assert_eq!(AUC_DISABLED, -1);
    assert_eq!(AU_DEFAUDITID, 0xFFFF_FFFF);
}

#[test]
fn bsm_audit_policy_flags_triggers_and_limits() {
    assert_eq!(AUDIT_CNT, 0x0001);
    assert_eq!(AUDIT_AHLT, 0x0002);
    assert_eq!(AUDIT_ARGV, 0x0004);
    assert_eq!(AUDIT_ARGE, 0x0008);
    assert_eq!(AUDIT_SEQ, 0x0010);
    assert_eq!(AUDIT_WINDATA, 0x0020);
    assert_eq!(AUDIT_USER, 0x0040);
    assert_eq!(AUDIT_GROUP, 0x0080);
    assert_eq!(AUDIT_TRAIL, 0x0100);
    assert_eq!(AUDIT_PATH, 0x0200);
    assert_eq!(AUDIT_SCNT, 0x0400);
    assert_eq!(AUDIT_PUBLIC, 0x0800);
    assert_eq!(AUDIT_ZONENAME, 0x1000);
    assert_eq!(AUDIT_PERZONE, 0x2000);
    assert_eq!(AU_CLASS_MASK_RESERVED, 0x1000_0000);

    assert_eq!(MAX_AUDIT_RECORDS, 20);
    assert_eq!(MAX_AUDIT_RECORD_SIZE, MAXAUDITDATA);
    assert_eq!(MIN_AUDIT_FILE_SIZE, 512 * 1024);
    assert_eq!(AUDIT_HARD_LIMIT_FREE_BLOCKS, 4);
    assert_eq!(AUDIT_TRIGGER_LOW_SPACE, AUDIT_TRIGGER_MIN);
    assert_eq!(AUDIT_TRIGGER_EXPIRE_TRAILS, AUDIT_TRIGGER_MAX);
    assert_eq!(AT_IPC_MSG, 1);
    assert_eq!(AT_IPC_SEM, 2);
    assert_eq!(AT_IPC_SHM, 3);
    assert_eq!(AUDIT_EXPIRE_OP_AND, 0);
    assert_eq!(AUDIT_EXPIRE_OP_OR, 1);
    assert_eq!(AUDIT_EXPIRE_AFTER_BYTES, 24);
}

#[test]
fn bsm_audit_kevents_verbatim_xnu12377() {
    assert_eq!(AUE_NULL, 0);
    assert_eq!(AUE_EXIT, 1);
    assert_eq!(AUE_FORK, 2);
    assert_eq!(AUE_OPEN, 3);
    assert_eq!(AUE_CREAT, 4);
    assert_eq!(AUE_LINK, 5);
    assert_eq!(AUE_UNLINK, 6);
    assert_eq!(AUE_DELETE, AUE_UNLINK);
    assert_eq!(AUE_EXEC, 7);
    assert_eq!(AUE_CHDIR, 8);
    assert_eq!(AUE_MKNOD, 9);
    assert_eq!(AUE_CHMOD, 10);
    assert_eq!(AUE_CHOWN, 11);
    assert_eq!(AUE_UMOUNT, 12);
    assert_eq!(AUE_KILL, 15);
    assert_eq!(AUE_EXECVE, 23);
    assert_eq!(AUE_CONNECT, 32);
    assert_eq!(AUE_ACCEPT, 33);
    assert_eq!(AUE_BIND, 34);
    assert_eq!(AUE_RENAME, 42);
    assert_eq!(AUE_UNMOUNT, 56);
    assert_eq!(AUE_MOUNT, 62);
    assert_eq!(AUE_AUDITON, 138);
    assert_eq!(AUE_SOCKET, 183);
    assert_eq!(AUE_SETUID, 200);
    assert_eq!(AUE_MMAP, 210);
    assert_eq!(AUE_SETEUID, 215);
    assert_eq!(AUE_DARWIN_PTRACE, 302);
    assert_eq!(AUE_PTRACE, 43002);
    assert_eq!(AUE_SYSCTL, 43021);
    assert_eq!(AUE_KQUEUE, 43067);
    assert_eq!(AUE_KEVENT, 43068);
    assert_eq!(AUE_LISTEN, 43140);
    assert_eq!(AUE_POSIX_SPAWN, 43190);
    assert_eq!(AUE_SESSION_START, 44901);
    assert_eq!(AUE_SESSION_CLOSE, 44904);
}

#[test]
fn bsm_audit_kevent_range_predicate() {
    assert!(!aue_is_a_kevent(AUE_NULL as u32));
    assert!(aue_is_a_kevent(AUE_EXIT as u32));
    assert!(aue_is_a_kevent(2047));
    assert!(!aue_is_a_kevent(2048));
    assert!(!aue_is_a_kevent(43000));
    assert!(aue_is_a_kevent(AUE_GETFSSTAT as u32));
    assert!(aue_is_a_kevent(AUE_POSIX_SPAWN as u32));
    assert!(aue_is_a_kevent(44900));
    assert!(!aue_is_a_kevent(AUE_SESSION_START as u32));
}
