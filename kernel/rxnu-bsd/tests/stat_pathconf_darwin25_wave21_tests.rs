#![forbid(unsafe_code)]

//! Wave 21 Track 6 (Phase 124) — Darwin 25 `bsd/sys/{stat.h, fcntl.h, unistd.h}`
//! Complete `UF_*`/`SF_*` file flags, `S_*` mode bits, `AT_*` flags, `SEEK_*` & `*_OK`
//! constants, and `_PC_*` (`1..=27`) `pathconf`/`fpathconf` parity tests (`xnu-12377.121.6`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_FPATHCONF, SYS_OPEN, SYS_PATHCONF};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{
    ACCESSPERMS_DARWIN, ALLPERMS_DARWIN, AT_EACCESS_DARWIN, AT_FDCWD_DARWIN, AT_FDONLY_DARWIN,
    AT_NODELETEBUSY_DARWIN, AT_REALDEV_DARWIN, AT_REMOVEDIR_DARWIN, AT_RESOLVE_BENEATH_DARWIN,
    AT_SYMLINK_FOLLOW_DARWIN, AT_SYMLINK_NOFOLLOW_ANY_DARWIN, AT_SYMLINK_NOFOLLOW_DARWIN,
    AT_UNIQUE_DARWIN, DEFFILEMODE_DARWIN, F_OK_DARWIN, O_RDONLY, R_OK_DARWIN, SEEK_CUR,
    SEEK_CUR_DARWIN, SEEK_DATA, SEEK_DATA_DARWIN, SEEK_END, SEEK_END_DARWIN, SEEK_HOLE,
    SEEK_HOLE_DARWIN, SEEK_SET, SEEK_SET_DARWIN, SF_APPEND_DARWIN, SF_ARCHIVED_DARWIN,
    SF_DATALESS_DARWIN, SF_FIRMLINK_DARWIN, SF_IMMUTABLE_DARWIN, SF_NOUNLINK_DARWIN,
    SF_RESTRICTED_DARWIN, SF_SETTABLE_DARWIN, SF_SETTABLE_XNU_DARWIN, SF_SUPPORTED_DARWIN,
    SF_SYNTHETIC_DARWIN, S_BLKSIZE_DARWIN, S_IEXEC_DARWIN, S_IFBLK_DARWIN, S_IFCHR_DARWIN,
    S_IFDIR_DARWIN, S_IFIFO_DARWIN, S_IFLNK_DARWIN, S_IFMT_DARWIN, S_IFREG_DARWIN,
    S_IFSOCK_DARWIN, S_IFWHT_DARWIN, S_IREAD_DARWIN, S_IRGRP_DARWIN, S_IROTH_DARWIN,
    S_IRUSR_DARWIN, S_IRWXG_DARWIN, S_IRWXO_DARWIN, S_IRWXU_DARWIN, S_ISGID_DARWIN,
    S_ISTXT_DARWIN, S_ISUID_DARWIN, S_ISVTX_DARWIN, S_IWGRP_DARWIN, S_IWOTH_DARWIN,
    S_IWRITE_DARWIN, S_IWUSR_DARWIN, S_IXGRP_DARWIN, S_IXOTH_DARWIN, S_IXUSR_DARWIN,
    UF_APPEND_DARWIN, UF_COMPRESSED_DARWIN, UF_DATAVAULT_DARWIN, UF_HIDDEN_DARWIN,
    UF_IMMUTABLE_DARWIN, UF_NODUMP_DARWIN, UF_NOUNLINK_DARWIN, UF_OPAQUE_DARWIN,
    UF_SETTABLE_DARWIN, UF_SF_PROTECTED_DARWIN, UF_TRACKED_DARWIN, W_OK_DARWIN, X_OK_DARWIN,
    _ACCESS_EXTENDED_MASK_DARWIN, _APPEND_OK_DARWIN, _CHOWN_OK_DARWIN, _DELETE_OK_DARWIN,
    _EXECUTE_OK_DARWIN, _RATTR_OK_DARWIN, _READ_OK_DARWIN, _REXT_OK_DARWIN, _RMFILE_OK_DARWIN,
    _RPERM_OK_DARWIN, _WATTR_OK_DARWIN, _WEXT_OK_DARWIN, _WPERM_OK_DARWIN, _WRITE_OK_DARWIN,
};
use rxnu_bsd::vfs::pathconf_vfsnspace_p65::{
    eval_pathconf_for_mount, APFS_LINK_MAX, DARWIN_MAX_NAME_LEN, DARWIN_MAX_PATH_LEN,
    DARWIN_PIPE_BUF_BYTES, DARWIN_POSIX_VERSION_200112, DARWIN_SYMLINK_MAX_LEN,
    DARWIN_VDISABLE_BYTE, FAT32_LINK_MAX, HFSPLUS_LINK_MAX, _PC_2_SYMLINKS, _PC_ALLOC_SIZE_MIN,
    _PC_ASYNC_IO, _PC_AUTH_OPAQUE_NP, _PC_CASE_PRESERVING, _PC_CASE_SENSITIVE,
    _PC_CHOWN_RESTRICTED, _PC_EXTENDED_SECURITY_NP, _PC_FILESIZEBITS, _PC_LINK_MAX,
    _PC_MAX_CANON, _PC_MAX_INPUT, _PC_MAX_SELECTOR_DARWIN, _PC_MIN_HOLE_SIZE, _PC_NAME_CHARS_MAX,
    _PC_NAME_MAX, _PC_NO_TRUNC, _PC_PATH_MAX, _PC_PIPE_BUF, _PC_PRIO_IO, _PC_REC_INCR_XFER_SIZE,
    _PC_REC_MAX_XFER_SIZE, _PC_REC_MIN_ALIGN, _PC_REC_MIN_XFER_SIZE, _PC_REC_XFER_ALIGN,
    _PC_SYMLINK_MAX, _PC_SYNC_IO, _PC_VDISABLE, _PC_XATTR_SIZE_BITS,
};
use rxnu_bsd::vfs::xattr_firmlink::VfsMountStatEntry;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn frame2(num: u32, a0: u64, a1: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: 0,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn new_env(pid: u32) -> (Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    let base = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3D00_0000, false, true, 0x4000, 0, VmProt::RW)
        .unwrap();
    (vfs, router, proc, base)
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
}

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn expect_err(act: SyscallAction, want: Errno) {
    match act {
        SyscallAction::ReturnBsdError(e) => assert_eq!(e, want.code()),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", want, other),
    }
}

fn sample_mount(fstype_name: &'static [u8], fssubtype: u32) -> VfsMountStatEntry {
    VfsMountStatEntry {
        fstype_id: 1,
        fssubtype,
        fstype_name,
        mnton: String::from("/"),
        mntfrom: String::from("/dev/disk1s1"),
        bsize: 4096,
        iosize: 1_048_576,
        blocks: 2048,
        bfree: 1024,
        bavail: 1024,
        files: 2048,
        ffree: 1024,
        fsid0: 1,
        owner: 0,
        flags: 0,
        vol_name: None,
        vol_uuid: None,
    }
}

#[test]
fn w21_stat_uf_sf_flags_match_xnu_12377() {
    assert_eq!(UF_SETTABLE_DARWIN, 0x0000_FFFF);
    assert_eq!(UF_NODUMP_DARWIN, 0x0000_0001);
    assert_eq!(UF_IMMUTABLE_DARWIN, 0x0000_0002);
    assert_eq!(UF_APPEND_DARWIN, 0x0000_0004);
    assert_eq!(UF_OPAQUE_DARWIN, 0x0000_0008);
    assert_eq!(UF_COMPRESSED_DARWIN, 0x0000_0020);
    assert_eq!(UF_TRACKED_DARWIN, 0x0000_0040);
    assert_eq!(UF_DATAVAULT_DARWIN, 0x0000_0080);
    assert_eq!(UF_HIDDEN_DARWIN, 0x0000_8000);
    assert_eq!(UF_SF_PROTECTED_DARWIN, UF_COMPRESSED_DARWIN);

    // Preserved RXNU alias (`UF_NOUNLINK` is commented out in `stat.h:480`).
    assert_eq!(UF_NOUNLINK_DARWIN, SF_NOUNLINK_DARWIN);

    assert_eq!(SF_SUPPORTED_DARWIN, 0x009F_0000);
    assert_eq!(SF_SETTABLE_DARWIN, 0xFFFF_0000);
    assert_eq!(SF_SETTABLE_XNU_DARWIN, 0x3FFF_0000);
    assert_eq!(SF_SYNTHETIC_DARWIN, 0xC000_0000);
    assert_eq!(SF_ARCHIVED_DARWIN, 0x0001_0000);
    assert_eq!(SF_IMMUTABLE_DARWIN, 0x0002_0000);
    assert_eq!(SF_APPEND_DARWIN, 0x0004_0000);
    assert_eq!(SF_RESTRICTED_DARWIN, 0x0008_0000);
    assert_eq!(SF_NOUNLINK_DARWIN, 0x0010_0000);
    assert_eq!(SF_FIRMLINK_DARWIN, 0x0080_0000);
    assert_eq!(SF_DATALESS_DARWIN, 0x4000_0000);

    // Disjoint user vs superuser flag namespaces and synthetic mask checks.
    assert_eq!(UF_SETTABLE_DARWIN & SF_SETTABLE_XNU_DARWIN, 0);
    assert_eq!(SF_SETTABLE_XNU_DARWIN & SF_SYNTHETIC_DARWIN, 0);
    assert_ne!(SF_SYNTHETIC_DARWIN & SF_DATALESS_DARWIN, 0);
    assert_eq!(
        SF_SUPPORTED_DARWIN
            & (SF_ARCHIVED_DARWIN
                | SF_IMMUTABLE_DARWIN
                | SF_APPEND_DARWIN
                | SF_RESTRICTED_DARWIN
                | SF_NOUNLINK_DARWIN
                | SF_FIRMLINK_DARWIN),
        SF_ARCHIVED_DARWIN
            | SF_IMMUTABLE_DARWIN
            | SF_APPEND_DARWIN
            | SF_RESTRICTED_DARWIN
            | SF_NOUNLINK_DARWIN
            | SF_FIRMLINK_DARWIN
    );
}

#[test]
fn w21_stat_s_mode_bits_match_xnu_12377() {
    assert_eq!(S_IFMT_DARWIN, 0o170000);
    assert_eq!(S_IFIFO_DARWIN, 0o010000);
    assert_eq!(S_IFCHR_DARWIN, 0o020000);
    assert_eq!(S_IFDIR_DARWIN, 0o040000);
    assert_eq!(S_IFBLK_DARWIN, 0o060000);
    assert_eq!(S_IFREG_DARWIN, 0o100000);
    assert_eq!(S_IFLNK_DARWIN, 0o120000);
    assert_eq!(S_IFSOCK_DARWIN, 0o140000);
    assert_eq!(S_IFWHT_DARWIN, 0o160000);

    assert_eq!(S_ISUID_DARWIN, 0o004000);
    assert_eq!(S_ISGID_DARWIN, 0o002000);
    assert_eq!(S_ISVTX_DARWIN, 0o001000);
    assert_eq!(S_ISTXT_DARWIN, S_ISVTX_DARWIN);

    assert_eq!(S_IRWXU_DARWIN, S_IRUSR_DARWIN | S_IWUSR_DARWIN | S_IXUSR_DARWIN);
    assert_eq!(S_IRWXG_DARWIN, S_IRGRP_DARWIN | S_IWGRP_DARWIN | S_IXGRP_DARWIN);
    assert_eq!(S_IRWXO_DARWIN, S_IROTH_DARWIN | S_IWOTH_DARWIN | S_IXOTH_DARWIN);
    assert_eq!(S_IREAD_DARWIN, S_IRUSR_DARWIN);
    assert_eq!(S_IWRITE_DARWIN, S_IWUSR_DARWIN);
    assert_eq!(S_IEXEC_DARWIN, S_IXUSR_DARWIN);

    assert_eq!(ACCESSPERMS_DARWIN, 0o0777);
    assert_eq!(ALLPERMS_DARWIN, 0o7777);
    assert_eq!(DEFFILEMODE_DARWIN, 0o0666);
    assert_eq!(S_BLKSIZE_DARWIN, 512);
    assert_eq!(S_IFMT_DARWIN & ALLPERMS_DARWIN, 0);
}

#[test]
fn w21_fcntl_at_flags_and_unistd_seek_access_bits() {
    assert_eq!(AT_FDCWD_DARWIN, -2);
    assert_eq!(AT_EACCESS_DARWIN, 0x0010);
    assert_eq!(AT_SYMLINK_NOFOLLOW_DARWIN, 0x0020);
    assert_eq!(AT_SYMLINK_FOLLOW_DARWIN, 0x0040);
    assert_eq!(AT_REMOVEDIR_DARWIN, 0x0080);
    assert_eq!(AT_REALDEV_DARWIN, 0x0200);
    assert_eq!(AT_FDONLY_DARWIN, 0x0400);
    assert_eq!(AT_SYMLINK_NOFOLLOW_ANY_DARWIN, 0x0800);
    assert_eq!(AT_RESOLVE_BENEATH_DARWIN, 0x2000);
    assert_eq!(AT_NODELETEBUSY_DARWIN, 0x4000);
    assert_eq!(AT_UNIQUE_DARWIN, 0x8000);

    assert_eq!((SEEK_SET, SEEK_CUR, SEEK_END, SEEK_HOLE, SEEK_DATA), (0, 1, 2, 3, 4));
    assert_eq!(SEEK_SET_DARWIN, 0);
    assert_eq!(SEEK_CUR_DARWIN, 1);
    assert_eq!(SEEK_END_DARWIN, 2);
    assert_eq!(SEEK_HOLE_DARWIN, 3);
    assert_eq!(SEEK_DATA_DARWIN, 4);

    assert_eq!((F_OK_DARWIN, X_OK_DARWIN, W_OK_DARWIN, R_OK_DARWIN), (0, 1, 2, 4));
    assert_eq!(_READ_OK_DARWIN, 1 << 9);
    assert_eq!(_WRITE_OK_DARWIN, 1 << 10);
    assert_eq!(_EXECUTE_OK_DARWIN, 1 << 11);
    assert_eq!(_DELETE_OK_DARWIN, 1 << 12);
    assert_eq!(_APPEND_OK_DARWIN, 1 << 13);
    assert_eq!(_RMFILE_OK_DARWIN, 1 << 14);
    assert_eq!(_RATTR_OK_DARWIN, 1 << 15);
    assert_eq!(_WATTR_OK_DARWIN, 1 << 16);
    assert_eq!(_REXT_OK_DARWIN, 1 << 17);
    assert_eq!(_WEXT_OK_DARWIN, 1 << 18);
    assert_eq!(_RPERM_OK_DARWIN, 1 << 19);
    assert_eq!(_WPERM_OK_DARWIN, 1 << 20);
    assert_eq!(_CHOWN_OK_DARWIN, 1 << 21);
    assert_eq!(_ACCESS_EXTENDED_MASK_DARWIN, 0x003F_FE00);
}

#[test]
fn w21_pc_selectors_1_through_27_match_xnu_12377() {
    let expected: &[(i32, i32)] = &[
        (_PC_LINK_MAX, 1),
        (_PC_MAX_CANON, 2),
        (_PC_MAX_INPUT, 3),
        (_PC_NAME_MAX, 4),
        (_PC_PATH_MAX, 5),
        (_PC_PIPE_BUF, 6),
        (_PC_CHOWN_RESTRICTED, 7),
        (_PC_NO_TRUNC, 8),
        (_PC_VDISABLE, 9),
        (_PC_NAME_CHARS_MAX, 10),
        (_PC_CASE_SENSITIVE, 11),
        (_PC_CASE_PRESERVING, 12),
        (_PC_EXTENDED_SECURITY_NP, 13),
        (_PC_AUTH_OPAQUE_NP, 14),
        (_PC_2_SYMLINKS, 15),
        (_PC_ALLOC_SIZE_MIN, 16),
        (_PC_ASYNC_IO, 17),
        (_PC_FILESIZEBITS, 18),
        (_PC_PRIO_IO, 19),
        (_PC_REC_INCR_XFER_SIZE, 20),
        (_PC_REC_MAX_XFER_SIZE, 21),
        (_PC_REC_MIN_ALIGN, 22),
        (_PC_REC_MIN_XFER_SIZE, 22),
        (_PC_REC_XFER_ALIGN, 23),
        (_PC_SYMLINK_MAX, 24),
        (_PC_SYNC_IO, 25),
        (_PC_XATTR_SIZE_BITS, 26),
        (_PC_MIN_HOLE_SIZE, 27),
    ];
    for &(actual, want) in expected {
        assert_eq!(actual, want);
    }
    assert_eq!(_PC_MAX_SELECTOR_DARWIN, 27);
}

#[test]
fn w21_eval_pathconf_all_mounts_and_invalid_selectors() {
    let apfs = sample_mount(b"apfs", 0);
    let apfs_cs = sample_mount(b"apfs", 2);
    let hfs = sample_mount(b"hfs", 0);
    let msdos = sample_mount(b"msdos", 0);
    let devfs = sample_mount(b"devfs", 0);

    for sel in 1..=_PC_MAX_SELECTOR_DARWIN {
        assert!(eval_pathconf_for_mount(&apfs, sel).is_ok(), "apfs sel {sel}");
        assert!(eval_pathconf_for_mount(&hfs, sel).is_ok(), "hfs sel {sel}");
        assert!(eval_pathconf_for_mount(&msdos, sel).is_ok(), "msdos sel {sel}");
        assert!(eval_pathconf_for_mount(&devfs, sel).is_ok(), "devfs sel {sel}");
    }

    assert_eq!(eval_pathconf_for_mount(&apfs, _PC_CASE_SENSITIVE).unwrap(), 0);
    assert_eq!(eval_pathconf_for_mount(&apfs_cs, _PC_CASE_SENSITIVE).unwrap(), 1);
    assert_eq!(eval_pathconf_for_mount(&devfs, _PC_CASE_SENSITIVE).unwrap(), 1);
    assert_eq!(eval_pathconf_for_mount(&apfs, _PC_LINK_MAX).unwrap(), APFS_LINK_MAX);
    assert_eq!(eval_pathconf_for_mount(&hfs, _PC_LINK_MAX).unwrap(), HFSPLUS_LINK_MAX);
    assert_eq!(eval_pathconf_for_mount(&msdos, _PC_LINK_MAX).unwrap(), FAT32_LINK_MAX);
    assert_eq!(eval_pathconf_for_mount(&apfs, _PC_REC_MIN_XFER_SIZE).unwrap(), 4096);
    assert_eq!(eval_pathconf_for_mount(&apfs, _PC_REC_INCR_XFER_SIZE).unwrap(), 1_048_576);
    assert_eq!(eval_pathconf_for_mount(&apfs, _PC_REC_MAX_XFER_SIZE).unwrap(), 1_048_576);
    assert_eq!(eval_pathconf_for_mount(&apfs, _PC_REC_XFER_ALIGN).unwrap(), 4096);
    assert_eq!(eval_pathconf_for_mount(&apfs, _PC_XATTR_SIZE_BITS).unwrap(), 64);
    assert_eq!(eval_pathconf_for_mount(&hfs, _PC_XATTR_SIZE_BITS).unwrap(), 32);
    assert_eq!(eval_pathconf_for_mount(&msdos, _PC_XATTR_SIZE_BITS).unwrap(), 0);
    assert_eq!(eval_pathconf_for_mount(&apfs, _PC_MIN_HOLE_SIZE).unwrap(), 4096);
    assert_eq!(eval_pathconf_for_mount(&hfs, _PC_MIN_HOLE_SIZE).unwrap(), 0);
    assert_eq!(eval_pathconf_for_mount(&msdos, _PC_SYMLINK_MAX).unwrap(), 0);

    for bad in [-1, 0, 28, 999] {
        assert_eq!(eval_pathconf_for_mount(&apfs, bad), Err(Errno::Einval));
    }
}

#[test]
fn w21_live_pathconf_and_fpathconf_syscalls_all_selectors() {
    let (vfs, router, proc, base) = new_env(21601);
    let mut stats = SyscallStats::default();
    let path = "/tmp/w21_pc_live.bin";
    vfs.insert_file(path, b"darwin25".to_vec()).unwrap();
    write_cstr(&proc, base, path);

    let fd = expect_ok(router.dispatch(
        &proc,
        &frame2(SYS_OPEN, base, O_RDONLY as u64),
        &mut stats,
    )) as i32;

    let expected: &[(i32, i64)] = &[
        (_PC_LINK_MAX, APFS_LINK_MAX),
        (_PC_MAX_CANON, DARWIN_MAX_PATH_LEN),
        (_PC_MAX_INPUT, DARWIN_MAX_PATH_LEN),
        (_PC_NAME_MAX, DARWIN_MAX_NAME_LEN),
        (_PC_PATH_MAX, DARWIN_MAX_PATH_LEN),
        (_PC_PIPE_BUF, DARWIN_PIPE_BUF_BYTES),
        (_PC_CHOWN_RESTRICTED, DARWIN_POSIX_VERSION_200112),
        (_PC_NO_TRUNC, DARWIN_POSIX_VERSION_200112),
        (_PC_VDISABLE, DARWIN_VDISABLE_BYTE),
        (_PC_NAME_CHARS_MAX, DARWIN_MAX_NAME_LEN),
        (_PC_CASE_SENSITIVE, 0),
        (_PC_CASE_PRESERVING, 1),
        (_PC_EXTENDED_SECURITY_NP, 1),
        (_PC_AUTH_OPAQUE_NP, 0),
        (_PC_2_SYMLINKS, 1),
        (_PC_ALLOC_SIZE_MIN, 4096),
        (_PC_ASYNC_IO, 0),
        (_PC_FILESIZEBITS, 64),
        (_PC_PRIO_IO, 0),
        (_PC_REC_INCR_XFER_SIZE, 1_048_576),
        (_PC_REC_MAX_XFER_SIZE, 1_048_576),
        (_PC_REC_MIN_XFER_SIZE, 4096),
        (_PC_REC_XFER_ALIGN, 4096),
        (_PC_SYMLINK_MAX, DARWIN_SYMLINK_MAX_LEN),
        (_PC_SYNC_IO, 0),
        (_PC_XATTR_SIZE_BITS, 64),
        (_PC_MIN_HOLE_SIZE, 4096),
    ];

    for &(sel, want) in expected {
        let p_val = expect_ok(router.dispatch(
            &proc,
            &frame2(SYS_PATHCONF, base, sel as u64),
            &mut stats,
        ));
        let f_val = expect_ok(router.dispatch(
            &proc,
            &frame2(SYS_FPATHCONF, fd as u64, sel as u64),
            &mut stats,
        ));
        assert_eq!(p_val, want, "pathconf sel {sel}");
        assert_eq!(f_val, want, "fpathconf sel {sel}");
    }

    for bad in [0i32, 28, -5] {
        expect_err(
            router.dispatch(&proc, &frame2(SYS_PATHCONF, base, bad as u64), &mut stats),
            Errno::Einval,
        );
        expect_err(
            router.dispatch(&proc, &frame2(SYS_FPATHCONF, fd as u64, bad as u64), &mut stats),
            Errno::Einval,
        );
    }
}
