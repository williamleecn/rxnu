#![forbid(unsafe_code)]

//! Phase LXII (`M306`, Part 2) — Strict `<sys/xattr.h>` Option Engine & Verified Code Page Source Tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::codesign::{
    build_macho_cs_superblob, MachOCodeSignature, CS_ADHOC, LC_CODE_SIGNATURE,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_GETXATTR, SYS_LISTXATTR, SYS_OPEN, SYS_REMOVEXATTR, SYS_SETXATTR,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{O_RDWR, O_SYMLINK};
use rxnu_bsd::vfs::xattr_ext::{
    XATTR_ALL_VALID_OPTIONS, XATTR_CREATE, XATTR_NODEFAULT, XATTR_NOFOLLOW, XATTR_NOSECURITY,
    XATTR_REPLACE, XATTR_SHOWCOMPRESSION,
};
use rxnu_bsd::vfs::{RamFs, VfsEntry};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

#[allow(clippy::too_many_arguments)]
fn frame6(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn new_env(pid: u32) -> (Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    let base = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x3A00_0000, false, true, 0x10000, 0, VmProt::RW).unwrap();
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
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, want.code()),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", want, other),
    }
}

#[test]
fn test_p62_09_xattr_option_constants_and_create_plus_replace_einval() {
    assert_eq!(
        [XATTR_NOFOLLOW, XATTR_CREATE, XATTR_REPLACE, XATTR_NOSECURITY, XATTR_NODEFAULT, XATTR_SHOWCOMPRESSION, XATTR_ALL_VALID_OPTIONS],
        [0x0001, 0x0002, 0x0004, 0x0008, 0x0010, 0x0020, 0x00FF]
    );
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/p62_einval.txt", 0o100644, b"tahoe".to_vec()).unwrap();
    assert_eq!(vfs.set_xattr_checked("/tmp/p62_einval.txt", "user.tag", b"v1".to_vec(), XATTR_CREATE | XATTR_REPLACE), Err(Errno::Einval));
    vfs.set_xattr_checked("/tmp/p62_einval.txt", "user.tag", b"v1".to_vec(), XATTR_CREATE).unwrap();
    assert_eq!(
        vfs.set_xattr_checked("/tmp/p62_einval.txt", "user.tag", b"v2".to_vec(), XATTR_NOFOLLOW | XATTR_CREATE | XATTR_REPLACE),
        Err(Errno::Einval)
    );
    assert_eq!(vfs.set_xattr_checked("/tmp/p62_einval.txt", "user.tag", b"v2".to_vec(), 0x4000), Err(Errno::Einval));
}

#[test]
fn test_p62_10_xattr_create_eexist_and_replace_enoattr_semantics() {
    let (vfs, router, proc, base) = new_env(6210);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p62_cr.txt", 0o100644, b"payload".to_vec()).unwrap();
    assert_eq!(vfs.set_xattr_checked("/tmp/p62_missing.txt", "user.k", b"x".to_vec(), XATTR_REPLACE), Err(Errno::Enoent));
    assert_eq!(vfs.set_xattr_checked("/tmp/p62_cr.txt", "user.k", b"x".to_vec(), XATTR_REPLACE), Err(Errno::Enoattr));

    let (p_va, n_va, v_va) = (base + 0x700, base + 0x780, base + 0x800);
    write_cstr(&proc, p_va, "/tmp/p62_cr.txt");
    write_cstr(&proc, n_va, "com.apple.FinderInfo");
    let fi_first = b"FIRST_FINDER_INFO_32B_PAYLOAD_01";
    let fi_second = b"SECOND_FINDER_INFO_32B_PAYLOAD02";
    proc.task.vm.lock().write_user_bytes(v_va, fi_first).unwrap();

    expect_err(router.dispatch(&proc, &frame6(SYS_SETXATTR, p_va, n_va, v_va, 32, 0, XATTR_REPLACE as u64), &mut st), Errno::Enoattr);
    expect_ok(router.dispatch(&proc, &frame6(SYS_SETXATTR, p_va, n_va, v_va, 32, 0, XATTR_CREATE as u64), &mut st));
    expect_err(router.dispatch(&proc, &frame6(SYS_SETXATTR, p_va, n_va, v_va, 32, 0, XATTR_CREATE as u64), &mut st), Errno::Eexist);

    proc.task.vm.lock().write_user_bytes(v_va, fi_second).unwrap();
    expect_ok(router.dispatch(&proc, &frame6(SYS_SETXATTR, p_va, n_va, v_va, 32, 0, XATTR_REPLACE as u64), &mut st));
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_cr.txt", "com.apple.FinderInfo", 0).unwrap(), fi_second);
}

#[test]
fn test_p62_11_xattr_nofollow_symlink_node_vs_target_isolation() {
    let (vfs, router, proc, base) = new_env(6211);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p62_tgt.txt", 0o100644, b"target".to_vec()).unwrap();
    vfs.insert_symlink("/tmp/p62_sym.txt", "/tmp/p62_tgt.txt").unwrap();

    let (sym_va, attr_va, val_va, out_va) = (base + 0x900, base + 0x960, base + 0x9A0, base + 0xA00);
    write_cstr(&proc, sym_va, "/tmp/p62_sym.txt");
    write_cstr(&proc, attr_va, "org.rxnu.scope");
    proc.task.vm.lock().write_user_bytes(val_va, b"SYMLINK_SELF").unwrap();

    expect_ok(router.dispatch(&proc, &frame6(SYS_SETXATTR, sym_va, attr_va, val_va, 12, 0, (XATTR_NOFOLLOW | XATTR_CREATE) as u64), &mut st));
    expect_err(router.dispatch(&proc, &frame6(SYS_GETXATTR, sym_va, attr_va, out_va, 32, 0, 0), &mut st), Errno::Enoattr);

    proc.task.vm.lock().write_user_bytes(val_va, b"TARGET_NODE").unwrap();
    expect_ok(router.dispatch(&proc, &frame6(SYS_SETXATTR, sym_va, attr_va, val_va, 11, 0, XATTR_CREATE as u64), &mut st));
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_sym.txt", "org.rxnu.scope", XATTR_NOFOLLOW).unwrap(), b"SYMLINK_SELF");
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_sym.txt", "org.rxnu.scope", 0).unwrap(), b"TARGET_NODE");

    assert_eq!(expect_ok(router.dispatch(&proc, &frame6(SYS_LISTXATTR, sym_va, out_va, 64, XATTR_NOFOLLOW as u64, 0, 0), &mut st)), 15);
    expect_ok(router.dispatch(&proc, &frame6(SYS_REMOVEXATTR, sym_va, attr_va, XATTR_NOFOLLOW as u64, 0, 0, 0), &mut st));
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_sym.txt", "org.rxnu.scope", XATTR_NOFOLLOW), Err(Errno::Enoattr));
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_sym.txt", "org.rxnu.scope", 0).unwrap(), b"TARGET_NODE");
}

#[test]
fn test_p62_12_xattr_dangling_symlink_nofollow_and_fd_o_symlink_checked() {
    let (vfs, router, proc, base) = new_env(6212);
    let mut st = SyscallStats::default();
    vfs.insert_symlink("/tmp/p62_dangle", "/tmp/p62_does_not_exist").unwrap();
    assert_eq!(vfs.set_xattr_checked("/tmp/p62_dangle", "user.meta", b"d".to_vec(), 0), Err(Errno::Enoent));
    vfs.set_xattr_checked("/tmp/p62_dangle", "user.meta", b"dangling-ok".to_vec(), XATTR_NOFOLLOW).unwrap();

    write_cstr(&proc, base + 0xB00, "/tmp/p62_dangle");
    let sym_fd = expect_ok(router.dispatch(&proc, &frame6(SYS_OPEN, base + 0xB00, O_SYMLINK as u64, 0, 0, 0, 0), &mut st)) as i32;
    let fds = proc.fds.lock();
    assert_eq!(vfs.fget_xattr_checked(&fds, sym_fd, "user.meta", XATTR_NOFOLLOW), Err(Errno::Einval));
    assert_eq!(vfs.fget_xattr_checked(&fds, sym_fd, "user.meta", 0).unwrap(), b"dangling-ok");
    vfs.fset_xattr_checked(&fds, sym_fd, "user.meta", b"updated".to_vec(), XATTR_REPLACE).unwrap();
    assert_eq!(vfs.flist_xattrs_checked(&fds, sym_fd, 0).unwrap(), b"user.meta\0");
    vfs.fremove_xattr_checked(&fds, sym_fd, "user.meta", 0).unwrap();
    assert_eq!(vfs.fget_xattr_checked(&fds, sym_fd, "user.meta", 0), Err(Errno::Enoattr));
}

#[test]
fn test_p62_13_xattr_query_rejects_create_or_replace_and_accepts_nosecurity_nodefault() {
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/p62_q.txt", 0o100644, b"q".to_vec()).unwrap();
    vfs.set_xattr_checked("/tmp/p62_q.txt", "user.sec", b"ok".to_vec(), XATTR_CREATE | XATTR_NOSECURITY | XATTR_NODEFAULT).unwrap();
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_q.txt", "user.sec", XATTR_NOSECURITY | XATTR_NODEFAULT).unwrap(), b"ok");
    assert_eq!(vfs.get_xattr_checked("/tmp/p62_q.txt", "user.sec", XATTR_CREATE), Err(Errno::Einval));
    assert_eq!(vfs.list_xattrs_checked("/tmp/p62_q.txt", XATTR_REPLACE), Err(Errno::Einval));
    assert_eq!(vfs.remove_xattr_checked("/tmp/p62_q.txt", "user.sec", XATTR_CREATE), Err(Errno::Einval));
}

#[test]
fn test_p62_14_verified_code_page_source_and_fdtable_split_regression() {
    let (vfs, router, proc, base) = new_env(6214);
    let mut st = SyscallStats::default();
    let mut img = vec![0x90u8; 4096];
    img[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    img[16..20].copy_from_slice(&1u32.to_le_bytes());
    img[20..24].copy_from_slice(&16u32.to_le_bytes());
    let probe = build_macho_cs_superblob(&img, "com.apple.p62_split", 12, CS_ADHOC, None, None);
    let (sig_off, sig_len) = (img.len() as u32, probe.len() as u32);
    img[32..36].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    img[36..40].copy_from_slice(&16u32.to_le_bytes());
    img[40..44].copy_from_slice(&sig_off.to_le_bytes());
    img[44..48].copy_from_slice(&sig_len.to_le_bytes());
    let sb = build_macho_cs_superblob(&img, "com.apple.p62_split", 12, CS_ADHOC, None, None);
    img.extend_from_slice(&sb);
    vfs.insert_file_with_mode("/bin/p62_signed", 0o100755, img).unwrap();

    let src = vfs.open_file_page_source("/bin/p62_signed").unwrap();
    let sig = MachOCodeSignature::extract_from_source(&src, true).unwrap();
    assert_eq!(sig.verify_all_source_pages(&src).unwrap(), 1);
    let wrapped = MachOCodeSignature::wrap_verified_source(src, &sig);
    let mut page0 = [0u8; 64];
    assert_eq!(wrapped.read_at(0, &mut page0).unwrap(), 64);

    assert!(matches!(vfs.allocate_ptmx_master().unwrap(), VfsEntry::PtyMaster(_)));
    vfs.insert_file_with_mode("/tmp/p62_trunc.bin", 0o100644, vec![1u8; 128]).unwrap();
    write_cstr(&proc, base + 0xC00, "/tmp/p62_trunc.bin");
    let fd = expect_ok(router.dispatch(&proc, &frame6(SYS_OPEN, base + 0xC00, O_RDWR as u64, 0, 0, 0, 0), &mut st)) as i32;
    assert_eq!(proc.fds.lock().get_fd_path(fd).unwrap(), "/tmp/p62_trunc.bin");
    proc.fds.lock().ftruncate(fd, 32).unwrap();
    assert_eq!(vfs.read_file_bytes("/tmp/p62_trunc.bin").unwrap().len(), 32);
}
