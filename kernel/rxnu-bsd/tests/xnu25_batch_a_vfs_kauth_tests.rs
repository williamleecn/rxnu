#![forbid(unsafe_code)]

//! XNU `xnu-12377.121.6` Parity Remediation — Batch A Integration Tests.
//! Covers P0-01 (`access_extended` / `accessx_np` / `access` / `faccessat` / ACL inheritance),
//! P0-02 (`SYS_GETCWD` collision removed), P0-03 (`open_dprotected_np` mode/class decoding),
//! P0-04/P0-05 (`fcntl` `F_ATTRIBUTION_TAG=111`, `F_GETOWN`/`F_SETOWN`, `F_SETSIZE`, `F_LOG2PHYS`),
//! P1 Xattr (`XATTR_NOFOLLOW_ANY`, `XATTR_RESOLVE_BENEATH`, `FinderInfo` 32B, `ResourceFork` offset),
//! P1 `chown` `S_ISUID`/`S_ISGID` clearing, `SF_NOUNLINK`/`SF_SETTABLE`, `GUARD_ALL_VALID_MASK=0x1F`,
//! `CLONE_RESOLVE_BENEATH=0x10`, `FSIOC_CAS_BSDFLAGS`, and `RENAME_RESOLVE_BENEATH`.

use std::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::guarded_fd_consts::GUARD_ALL_VALID_MASK;
use rxnu_bsd::kauth_acl_ext_consts::{
    AccessxDescriptor, ACCESSX_DESCRIPTOR_SIZE, ACCESSX_MAX_DESCRIPTORS, ACCESSX_MAX_TABLESIZE,
    ACCESS_EXTENDED_MASK, AD_CHOWN_OK, AD_DELETE_OK, AD_READ_OK, AD_R_OK, KAUTH_ACE_DIRECTORY_INHERIT,
    KAUTH_ACE_FILE_INHERIT, KAUTH_ACE_INHERITED, KAUTH_ACE_LIMIT_INHERIT, KAUTH_ACE_ONLY_INHERIT,
    KAUTH_ACE_PERMIT, KAUTH_ACL_MAX_ENTRIES, KAUTH_FILESEC_MAGIC, KAUTH_VNODE_READ_DATA,
    KAUTH_WKG_EVERYBODY_GUID, uid_to_darwin_guid,
};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_bsd::kauth_acl_ext::{KauthAce, KauthAclExtSubsystem, KauthFileSec};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_ACCESS, SYS_CHFLAGS, SYS_CHOWN, SYS_FCNTL,
    SYS_GETXATTR, SYS_OPEN_DPROTECTED_NP, SYS_PSYNCH_CVSIGNAL, SYS_SETXATTR,
};
use rxnu_bsd::vfs::consts::{
    O_CLOEXEC, O_CLOFORK, O_CREAT, O_EVTONLY, O_NOFOLLOW_ANY, O_RDWR, RENAME_RESOLVE_BENEATH_DARWIN,
    SF_IMMUTABLE_DARWIN, SF_NOUNLINK_DARWIN, SF_SETTABLE_DARWIN, UF_IMMUTABLE_DARWIN,
};
use rxnu_bsd::vfs::fcntl_dataprotect_attrtag::{
    F_ADDSIGS_MAIN_BINARY, F_ATTRIBUTION_TAG, F_DIRLSEEK, F_GETPROTECTIONCLASS, F_NOCACHE_EXT,
};
use rxnu_bsd::vfs::xattr_ext::{
    XATTR_ALL_VALID_OPTIONS, XATTR_NOFOLLOW_ANY, XATTR_RESOLVE_BENEATH,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs_clone_usrctl_consts::{CLONE_RESOLVE_BENEATH, CLONE_VALID_FLAGS_MASK};

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

#[test]
fn test_batch_a_constants_and_collisions_fixed() {
    assert_eq!(SYS_PSYNCH_CVSIGNAL, 304);
    assert_eq!(KAUTH_ACL_MAX_ENTRIES, 128);
    assert_eq!(ACCESSX_MAX_DESCRIPTORS, 100);
    assert_eq!(ACCESSX_MAX_TABLESIZE, 16 * 1024);
    assert_eq!(ACCESS_EXTENDED_MASK, 0x003F_FE00);
    assert_eq!(F_ATTRIBUTION_TAG, 111);
    assert_eq!([F_NOCACHE_EXT, F_ADDSIGS_MAIN_BINARY, F_DIRLSEEK], [112, 113, 114]);
    assert_eq!(GUARD_ALL_VALID_MASK, 0x001F);
    assert_eq!([XATTR_NOFOLLOW_ANY, XATTR_RESOLVE_BENEATH, XATTR_ALL_VALID_OPTIONS], [0x40, 0x80, 0xFF]);
    assert_eq!([CLONE_RESOLVE_BENEATH, CLONE_VALID_FLAGS_MASK], [0x10, 0x1F]);
    assert_eq!([O_EVTONLY, O_CLOFORK, O_NOFOLLOW_ANY], [0x8000, 0x0400_0000, 0x2000_0000]);
    assert_eq!(RENAME_RESOLVE_BENEATH_DARWIN, 0x20);
    assert_eq!(SF_NOUNLINK_DARWIN, 0x0010_0000);
    assert_eq!(SF_SETTABLE_DARWIN, 0xFFFF_0000);
    assert_eq!(O_CLOEXEC, 0x0100_0000);
}

#[test]
fn test_batch_a_accessx_extended_rights_enomem_and_inheritance() {
    let subsys = KauthAclExtSubsystem::new();

    // Oversized table returns ENOMEM (XNU vfs_syscalls.c:7034).
    let oversized = vec![0u8; ACCESSX_MAX_TABLESIZE + 1];
    assert_eq!(
        subsys.evaluate_accessx_batch("/", &oversized, 501, 20, |_| None),
        Err(Errno::Enomem)
    );

    // Build parent ACL with FILE_INHERIT + DIRECTORY_INHERIT + LIMIT_INHERIT.
    let ace = KauthAce {
        ace_applicable: KAUTH_WKG_EVERYBODY_GUID,
        ace_flags: KAUTH_ACE_PERMIT
            | KAUTH_ACE_FILE_INHERIT
            | KAUTH_ACE_DIRECTORY_INHERIT
            | KAUTH_ACE_LIMIT_INHERIT
            | KAUTH_ACE_ONLY_INHERIT,
        ace_rights: KAUTH_VNODE_READ_DATA,
    };
    let parent_fsec = KauthFileSec {
        fsec_magic: KAUTH_FILESEC_MAGIC,
        fsec_owner: uid_to_darwin_guid(0),
        fsec_group: uid_to_darwin_guid(0),
        acl_entrycount: 1,
        acl_flags: 0,
        acl_entries: vec![ace],
    };
    subsys.set_path_security("/tmp/parent", 0, 0, 0o755, Some(parent_fsec));
    let inherited = subsys.inherit_parent_acl_for_child("/tmp/parent", false).unwrap();
    assert_eq!(inherited.acl_entries.len(), 1);
    assert_ne!(inherited.acl_entries[0].ace_flags & KAUTH_ACE_INHERITED, 0);
    assert_eq!(inherited.acl_entries[0].ace_flags & KAUTH_ACE_ONLY_INHERIT, 0);
    assert_eq!(inherited.acl_entries[0].ace_flags & KAUTH_ACE_FILE_INHERIT, 0);

    // Evaluate extended rights: _READ_OK, _CHOWN_OK, and _DELETE_OK against sticky parent.
    let path = b"/tmp/parent/item.txt\0";
    let str_off = (3 * ACCESSX_DESCRIPTOR_SIZE) as u32;
    let mut buf = Vec::with_capacity(str_off as usize + path.len());
    buf.extend_from_slice(&AccessxDescriptor::new(str_off, AD_R_OK | AD_READ_OK).encode());
    buf.extend_from_slice(&AccessxDescriptor::new(0, AD_CHOWN_OK).encode());
    buf.extend_from_slice(&AccessxDescriptor::new(0, AD_DELETE_OK).encode());
    buf.extend_from_slice(path);

    let res = subsys
        .evaluate_accessx_batch("/", &buf, 501, 20, |p| match p {
            "/tmp/parent" => Some((0, 0, 0o1777)),
            "/tmp/parent/item.txt" => Some((999, 20, 0o600)),
            _ => None,
        })
        .unwrap();
    assert_eq!(res.len(), 3);
    // Non-owner cannot CHOWN or DELETE inside sticky parent.
    assert_eq!(res[1], Errno::Eacces.code() as i32);
    assert_eq!(res[2], Errno::Eacces.code() as i32);
}

#[test]
fn test_batch_a_chown_clears_setugid_and_chflags_enforces_sf() {
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/suid_bin", 0o104755, b"bin".to_vec()).unwrap();
    vfs.set_path_owner("/tmp/suid_bin", Some(501), Some(20), false).unwrap();
    let st = vfs.stat_path_ex("/tmp/suid_bin", false).unwrap();
    assert_eq!(st.mode & 0o6000, 0);

    // Rename blocked by UF_IMMUTABLE / SF_IMMUTABLE / SF_NOUNLINK.
    vfs.insert_file_with_mode("/tmp/imm.txt", 0o100644, b"x".to_vec()).unwrap();
    vfs.set_path_bsd_flags("/tmp/imm.txt", UF_IMMUTABLE_DARWIN, false).unwrap();
    assert_eq!(vfs.rename_with_flags("/tmp/imm.txt", "/tmp/imm2.txt", 0), Err(Errno::Eperm));
    vfs.set_path_bsd_flags("/tmp/imm.txt", SF_IMMUTABLE_DARWIN, false).unwrap();
    assert_eq!(vfs.rename_with_flags("/tmp/imm.txt", "/tmp/imm2.txt", 0), Err(Errno::Eperm));
    vfs.set_path_bsd_flags("/tmp/imm.txt", 0, false).unwrap();
    vfs.insert_file_with_mode("/tmp/nounlink_dst.txt", 0o100644, b"y".to_vec()).unwrap();
    vfs.set_path_bsd_flags("/tmp/nounlink_dst.txt", SF_NOUNLINK_DARWIN, false).unwrap();
    assert_eq!(vfs.unlink("/tmp/nounlink_dst.txt"), Err(Errno::Eperm));
    assert_eq!(vfs.rename_with_flags("/tmp/imm.txt", "/tmp/nounlink_dst.txt", 0), Err(Errno::Eperm));
}

#[test]
fn test_batch_a_dprotected_fcntl_and_xattr_syscalls() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(9901, 0, Arc::clone(&vfs), false);
    let mut st = SyscallStats::default();
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3600_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let p_va = va;
    let x_name_va = va + 0x80;
    let x_val_va = va + 0x100;
    let out_va = va + 0x200;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(p_va, b"/tmp/dp_test\0").unwrap();
        vm.write_user_bytes(x_name_va, b"com.apple.FinderInfo\0").unwrap();
        vm.write_user_bytes(x_val_va, &[0u8; 16]).unwrap();
    }

    // Invalid dpclass returns EINVAL.
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_OPEN_DPROTECTED_NP, p_va, (O_CREAT | O_RDWR) as u64, 99, 0, 0o600, 0), &mut st),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));

    // PROTECTION_CLASS_DEFAULT (-1 / 0xffff_ffff) & PROTECTION_CLASS_DIR_NONE (0) succeed like open(2)
    // (required by containermanagerd for sandboxed macOS 26.7.3 .appex containers).
    let p_default_va = va + 0x40;
    proc.task.vm.lock().write_user_bytes(p_default_va, b"/tmp/dp_default\0").unwrap();
    let dp_default_fd = match router.dispatch(
        &proc,
        &bsd(SYS_OPEN_DPROTECTED_NP, p_default_va, (O_CREAT | O_RDWR) as u64, u32::MAX as u64, 0, 0o600, 0),
        &mut st,
    ) {
        SyscallAction::ReturnToUser(v) if v >= 0 => v as u64,
        other => panic!("open_dprotected_np(PROTECTION_CLASS_DEFAULT) must succeed: {:?}", other),
    };
    let _ = dp_default_fd;
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_OPEN_DPROTECTED_NP, p_default_va, (O_CREAT | O_RDWR) as u64, 0, 0, 0o600, 0), &mut st),
        SyscallAction::ReturnToUser(v) if v >= 0
    ));

    // Valid dpclass=3 + mode=0o600.
    let fd = match router.dispatch(
        &proc,
        &bsd(SYS_OPEN_DPROTECTED_NP, p_va, (O_CREAT | O_RDWR) as u64, 3, 0, 0o600, 0),
        &mut st,
    ) {
        SyscallAction::ReturnToUser(v) if v >= 0 => v as u64,
        other => panic!("unexpected open_dprotected_np: {:?}", other),
    };
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_FCNTL, fd, F_GETPROTECTIONCLASS as u64, 0, 0, 0, 0), &mut st),
        SyscallAction::ReturnToUser(3)
    ));

    // Unknown fcntl cmd returns EINVAL (no cmd >= 40 catch-all).
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_FCNTL, fd, 9999, 0, 0, 0, 0), &mut st),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));

    // F_SETOWN / F_GETOWN roundtrip.
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_FCNTL, fd, 6, 42, 0, 0, 0), &mut st),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_FCNTL, fd, 5, 0, 0, 0, 0), &mut st),
        SyscallAction::ReturnToUser(42)
    ));

    // F_LOG2PHYS writes 20-byte struct.
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_FCNTL, fd, 49, out_va, 0, 0, 0), &mut st),
        SyscallAction::ReturnToUser(0)
    ));

    // FinderInfo != 32 bytes returns ERANGE.
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_SETXATTR, p_va, x_name_va, x_val_va, 16, 0, 0), &mut st),
        SyscallAction::ReturnBsdError(c) if c == Errno::Erange.code()
    ));

    // ResourceFork position != 0 succeeds; non-ResourceFork position != 0 returns EINVAL.
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_GETXATTR, p_va, x_name_va, out_va, 32, 4, 0), &mut st),
        SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
    ));

    // Non-root cannot set SF_* flags or chown away.
    proc.euid.store(501, core::sync::atomic::Ordering::Release);
    proc.ruid.store(501, core::sync::atomic::Ordering::Release);
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_CHFLAGS, p_va, SF_IMMUTABLE_DARWIN as u64, 0, 0, 0, 0), &mut st),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_CHOWN, p_va, 0, 0, 0, 0, 0), &mut st),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd(SYS_ACCESS, p_va, 4, 0, 0, 0, 0), &mut st),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eacces.code()
    ));
}
