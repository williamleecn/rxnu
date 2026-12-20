#![forbid(unsafe_code)]

//! Phase LXIII (`M311`, `v62.0.0` GA) — Darwin 25 `fcntl` Data Protection
//! (`F_GETPROTECTIONCLASS = 63`, `F_SETPROTECTIONCLASS = 64`, `F_GETPROTECTIONLEVEL = 77`)
//! & `F_ATTRIBUTION_TAG` (`107`, 272-byte `struct fattributiontag`) Integration Tests
//! for macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::amfi::{evaluate_mac_syscall, AMFI_SYSCALL_GET_DEVELOPMENT_MODE};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_CLOSE, SYS_FCNTL, SYS_FCNTL_NOCANCEL, SYS_OPEN, SYS_PIPE, SYS_SYSCTLBYNAME,
};
use rxnu_bsd::syscall::net_tcp_conn_info::{build_tcp_connection_info, TCPS_CLOSED};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::attrlist::AttrListReq;
use rxnu_bsd::vfs::attrlist_consts::{ATTR_BIT_MAP_COUNT, ATTR_CMN_NAME, ATTR_VOL_FSTYPE, ATTR_VOL_INFO};
use rxnu_bsd::vfs::consts::{O_DIRECTORY, O_RDONLY, O_RDWR, O_SYMLINK};
use rxnu_bsd::vfs::fcntl_dataprotect_attrtag::{
    compute_attribution_tag_fnv1a64, FAttributionTagWire, ATTRIBUTION_NAME_MAX,
    ATTRIBUTION_TAG_CREATE, ATTRIBUTION_TAG_DELETE, ATTRIBUTION_TAG_NO_INHERIT,
    ATTRIBUTION_TAG_QUERY, FATTRIBUTIONTAG_WIRE_SIZE, F_ATTRIBUTION_TAG, F_GETPROTECTIONCLASS,
    F_GETPROTECTIONLEVEL, F_SETPROTECTIONCLASS, PROTECTION_CLASS_A, PROTECTION_CLASS_B,
    PROTECTION_CLASS_C, PROTECTION_CLASS_CX, PROTECTION_CLASS_D, PROTECTION_CLASS_DEFAULT,
    PROTECTION_CLASS_E, PROTECTION_CLASS_F, PROTECTION_LEVEL_TIER2,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::{AF_INET, SOCK_STREAM};

#[allow(clippy::too_many_arguments)]
fn frame6(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn fcntl_frame(sys: u32, fd: i32, cmd: i32, arg: u64) -> SyscallFrame {
    frame6(sys, fd as u64, cmd as u64, arg, 0, 0, 0)
}

fn new_env(pid: u32) -> (Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    let base = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x3B00_0000, false, true, 0x10000, 0, VmProt::RW).unwrap();
    (vfs, router, proc, base)
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
}

fn open_path(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, va: u64, path: &str, flags: i32) -> i32 {
    let mut st = SyscallStats::default();
    write_cstr(proc, va, path);
    expect_ok(router.dispatch(proc, &frame6(SYS_OPEN, va, flags as u64, 0, 0, 0, 0), &mut st)) as i32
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
fn test_p63_01_dataprotect_and_attrtag_constants_and_wire_size_272() {
    assert_eq!([F_GETPROTECTIONCLASS, F_SETPROTECTIONCLASS, F_GETPROTECTIONLEVEL, F_ATTRIBUTION_TAG], [63, 64, 77, 111]);
    assert_eq!(
        [
            PROTECTION_CLASS_DEFAULT, PROTECTION_CLASS_A, PROTECTION_CLASS_B, PROTECTION_CLASS_C,
            PROTECTION_CLASS_D, PROTECTION_CLASS_E, PROTECTION_CLASS_F, PROTECTION_CLASS_CX,
        ],
        [0, 1, 2, 3, 4, 5, 6, 7]
    );
    assert_eq!(PROTECTION_LEVEL_TIER2, 2);
    assert_eq!([ATTRIBUTION_TAG_CREATE, ATTRIBUTION_TAG_DELETE, ATTRIBUTION_TAG_QUERY, ATTRIBUTION_TAG_NO_INHERIT], [1, 2, 4, 8]);
    assert_eq!(ATTRIBUTION_NAME_MAX, 255);
    assert_eq!(FATTRIBUTIONTAG_WIRE_SIZE, 272);
    assert_eq!(FAttributionTagWire::SIZE, 272);

    let mut w = FAttributionTagWire::with_name(ATTRIBUTION_TAG_CREATE, "com.apple.Safari").unwrap();
    w.ft_hash = 0x1122_3344_5566_7788;
    let raw = w.encode_le();
    assert_eq!(raw.len(), 272);
    assert_eq!(u32::from_le_bytes(raw[0..4].try_into().unwrap()), ATTRIBUTION_TAG_CREATE);
    assert_eq!(&raw[4..8], &[0, 0, 0, 0]);
    assert_eq!(u64::from_le_bytes(raw[8..16].try_into().unwrap()), 0x1122_3344_5566_7788);
    assert_eq!(&raw[16..33], b"com.apple.Safari\0");
    assert_eq!(raw[271], 0);
}

#[test]
fn test_p63_02_fcntl_getprotectionclass_default_d_and_set_classes_a_through_cx() {
    let (vfs, router, proc, base) = new_env(6302);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p63_vault.db", 0o100600, b"sqlite".to_vec()).unwrap();
    vfs.mkdir("/tmp/p63_dir").unwrap();

    let fd1 = open_path(&router, &proc, base, "/tmp/p63_vault.db", O_RDWR);
    let dir_fd = open_path(&router, &proc, base, "/tmp/p63_dir", O_RDONLY | O_DIRECTORY);
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd1, F_GETPROTECTIONCLASS, 0), &mut st)), PROTECTION_CLASS_D as i64);
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL_NOCANCEL, dir_fd, F_GETPROTECTIONCLASS, 0), &mut st)), PROTECTION_CLASS_D as i64);

    for cls in [
        PROTECTION_CLASS_A, PROTECTION_CLASS_B, PROTECTION_CLASS_C, PROTECTION_CLASS_D,
        PROTECTION_CLASS_E, PROTECTION_CLASS_F, PROTECTION_CLASS_CX,
    ] {
        assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd1, F_SETPROTECTIONCLASS, cls as u64), &mut st)), 0);
        let fd2 = open_path(&router, &proc, base + 0x80, "/tmp/p63_vault.db", O_RDONLY);
        assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL_NOCANCEL, fd2, F_GETPROTECTIONCLASS, 0), &mut st)), cls as i64);
        expect_ok(router.dispatch(&proc, &frame6(SYS_CLOSE, fd2 as u64, 0, 0, 0, 0, 0), &mut st));
    }
}

#[test]
fn test_p63_03_fcntl_setprotectionclass_default_0_resolves_to_class_d_4() {
    let (vfs, router, proc, base) = new_env(6303);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p63_def.bin", 0o100644, b"x".to_vec()).unwrap();
    let fd = open_path(&router, &proc, base, "/tmp/p63_def.bin", O_RDWR);

    expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_SETPROTECTIONCLASS, PROTECTION_CLASS_A as u64), &mut st));
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_GETPROTECTIONCLASS, 0), &mut st)), PROTECTION_CLASS_A as i64);

    expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_SETPROTECTIONCLASS, PROTECTION_CLASS_DEFAULT as u64), &mut st));
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_GETPROTECTIONCLASS, 0), &mut st)), PROTECTION_CLASS_D as i64);
}

#[test]
fn test_p63_04_fcntl_setprotectionclass_out_of_range_einval_and_bad_fd_ebadf() {
    let (vfs, router, proc, base) = new_env(6304);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p63_err.bin", 0o100644, b"x".to_vec()).unwrap();
    let fd = open_path(&router, &proc, base, "/tmp/p63_err.bin", O_RDWR);

    for bad_cls in [-1i32, -99, 8, 64] {
        expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_SETPROTECTIONCLASS, (bad_cls as i64) as u64), &mut st), Errno::Einval);
    }
    for cmd in [F_GETPROTECTIONCLASS, F_SETPROTECTIONCLASS, F_GETPROTECTIONLEVEL, F_ATTRIBUTION_TAG] {
        expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, 999, cmd, base + 0x200), &mut st), Errno::Ebadf);
        expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, -1, cmd, base + 0x200), &mut st), Errno::Ebadf);
    }

    let (rfd, _wfd) = match router.dispatch(&proc, &frame6(SYS_PIPE, 0, 0, 0, 0, 0, 0), &mut st) {
        SyscallAction::ReturnDualToUser(r, w) => (r as i32, w as i32),
        other => panic!("expected pipe ReturnDualToUser, got {:?}", other),
    };
    expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, rfd, F_GETPROTECTIONCLASS, 0), &mut st), Errno::Einval);
    expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, rfd, F_SETPROTECTIONCLASS, 1), &mut st), Errno::Einval);
}

#[test]
fn test_p63_05_fcntl_getprotectionlevel_returns_tier2_and_validates_fd() {
    let (vfs, router, proc, base) = new_env(6305);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p63_lvl.txt", 0o100644, b"tier2".to_vec()).unwrap();
    let fd = open_path(&router, &proc, base, "/tmp/p63_lvl.txt", O_RDONLY);
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_GETPROTECTIONLEVEL, 0), &mut st)), PROTECTION_LEVEL_TIER2 as i64);
    expect_ok(router.dispatch(&proc, &frame6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0), &mut st));
    expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_GETPROTECTIONLEVEL, 0), &mut st), Errno::Ebadf);
}

#[test]
fn test_p63_06_fcntl_protectionclass_canonical_symlink_and_o_symlink_isolation() {
    let (vfs, router, proc, base) = new_env(6306);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p63_real.txt", 0o100644, b"real".to_vec()).unwrap();
    vfs.insert_symlink("/tmp/p63_link.txt", "/tmp/p63_real.txt").unwrap();

    let via_link_fd = open_path(&router, &proc, base, "/tmp/p63_link.txt", O_RDWR);
    let real_fd = open_path(&router, &proc, base + 0x80, "/tmp/p63_real.txt", O_RDONLY);
    let sym_only_fd = open_path(&router, &proc, base + 0x100, "/tmp/p63_link.txt", O_SYMLINK);

    expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, via_link_fd, F_SETPROTECTIONCLASS, PROTECTION_CLASS_B as u64), &mut st));
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, real_fd, F_GETPROTECTIONCLASS, 0), &mut st)), PROTECTION_CLASS_B as i64);
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, sym_only_fd, F_GETPROTECTIONCLASS, 0), &mut st)), PROTECTION_CLASS_D as i64);

    expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, sym_only_fd, F_SETPROTECTIONCLASS, PROTECTION_CLASS_F as u64), &mut st));
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, sym_only_fd, F_GETPROTECTIONCLASS, 0), &mut st)), PROTECTION_CLASS_F as i64);
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, real_fd, F_GETPROTECTIONCLASS, 0), &mut st)), PROTECTION_CLASS_B as i64);
}

#[test]
fn test_p63_07_fcntl_attribution_tag_create_deterministic_fnv1a_and_query() {
    let (vfs, router, proc, base) = new_env(6307);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p63_dl.pdf", 0o100644, b"%PDF-1.7".to_vec()).unwrap();
    let fd1 = open_path(&router, &proc, base, "/tmp/p63_dl.pdf", O_RDWR);
    let tag_va = base + 0x300;

    let req = FAttributionTagWire::with_name(ATTRIBUTION_TAG_CREATE, "com.apple.Safari").unwrap();
    proc.task.vm.lock().write_user_bytes(tag_va, &req.encode_le()).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd1, F_ATTRIBUTION_TAG, tag_va), &mut st)), 0);

    let after_create = FAttributionTagWire::decode_le(&proc.task.vm.lock().read_user_bytes(tag_va, 272).unwrap()).unwrap();
    let expected_hash = compute_attribution_tag_fnv1a64("com.apple.Safari");
    assert_ne!(expected_hash, 0);
    assert_eq!(after_create.ft_hash, expected_hash);

    let fd2 = open_path(&router, &proc, base + 0x80, "/tmp/p63_dl.pdf", O_RDONLY);
    let qreq = FAttributionTagWire { ft_flags: ATTRIBUTION_TAG_QUERY, ft_hash: 0, ft_attribution_name: [0xAA; 255] };
    let q_va = base + 0x600;
    proc.task.vm.lock().write_user_bytes(q_va, &qreq.encode_le()).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL_NOCANCEL, fd2, F_ATTRIBUTION_TAG, q_va), &mut st)), 0);

    let queried = FAttributionTagWire::decode_le(&proc.task.vm.lock().read_user_bytes(q_va, 272).unwrap()).unwrap();
    assert_eq!(queried.ft_hash, expected_hash);
    assert_eq!(queried.decode_cstr_name().unwrap(), "com.apple.Safari");
}

#[test]
fn test_p63_08_fcntl_attribution_tag_query_untagged_returns_zero_hash_and_empty_name() {
    let (vfs, router, proc, base) = new_env(6308);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p63_untagged.txt", 0o100644, b"plain".to_vec()).unwrap();
    let fd = open_path(&router, &proc, base, "/tmp/p63_untagged.txt", O_RDONLY);

    let dirty = FAttributionTagWire { ft_flags: ATTRIBUTION_TAG_QUERY, ft_hash: 0xCAFE_BABE_1234_5678, ft_attribution_name: [b'Z'; 255] };
    let q_va = base + 0x300;
    proc.task.vm.lock().write_user_bytes(q_va, &dirty.encode_le()).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, q_va), &mut st)), 0);

    let out = FAttributionTagWire::decode_le(&proc.task.vm.lock().read_user_bytes(q_va, 272).unwrap()).unwrap();
    assert_eq!(out.ft_hash, 0);
    assert_eq!(out.ft_attribution_name[0], 0);
    assert_eq!(out.decode_cstr_name().unwrap(), "");
}

#[test]
fn test_p63_09_fcntl_attribution_tag_delete_matched_mismatched_and_empty_name() {
    let (vfs, router, proc, base) = new_env(6309);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p63_mail.eml", 0o100644, b"From: tahoe".to_vec()).unwrap();
    let fd = open_path(&router, &proc, base, "/tmp/p63_mail.eml", O_RDWR);
    let va = base + 0x300;

    let cr = FAttributionTagWire::with_name(ATTRIBUTION_TAG_CREATE, "com.apple.Mail").unwrap();
    proc.task.vm.lock().write_user_bytes(va, &cr.encode_le()).unwrap();
    expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, va), &mut st));

    let wrong_del = FAttributionTagWire::with_name(ATTRIBUTION_TAG_DELETE, "com.apple.Notes").unwrap();
    proc.task.vm.lock().write_user_bytes(va, &wrong_del.encode_le()).unwrap();
    expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, va), &mut st), Errno::Enoattr);

    let ok_del = FAttributionTagWire::with_name(ATTRIBUTION_TAG_DELETE, "com.apple.Mail").unwrap();
    proc.task.vm.lock().write_user_bytes(va, &ok_del.encode_le()).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, va), &mut st)), 0);
    let post_del = FAttributionTagWire::decode_le(&proc.task.vm.lock().read_user_bytes(va, 272).unwrap()).unwrap();
    assert_eq!(post_del.ft_hash, 0);

    proc.task.vm.lock().write_user_bytes(va, &ok_del.encode_le()).unwrap();
    expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, va), &mut st), Errno::Enoattr);
    let empty_del = FAttributionTagWire::with_name(ATTRIBUTION_TAG_DELETE, "").unwrap();
    proc.task.vm.lock().write_user_bytes(va, &empty_del.encode_le()).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, va), &mut st)), 0);
}

#[test]
fn test_p63_10_fcntl_attribution_tag_no_inherit_flag_and_overwrite() {
    let (vfs, router, proc, base) = new_env(6310);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p63_noinh.dat", 0o100644, b"1".to_vec()).unwrap();
    let fd = open_path(&router, &proc, base, "/tmp/p63_noinh.dat", O_RDWR);
    let va = base + 0x300;

    let cr1 = FAttributionTagWire::with_name(ATTRIBUTION_TAG_CREATE | ATTRIBUTION_TAG_NO_INHERIT, "com.apple.Messages").unwrap();
    proc.task.vm.lock().write_user_bytes(va, &cr1.encode_le()).unwrap();
    expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, va), &mut st));
    let meta = vfs.dataprotect_attrtag.query_attribution_tag_for_canon("/tmp/p63_noinh.dat").unwrap();
    assert!(meta.no_inherit);
    assert_eq!(meta.name, "com.apple.Messages");

    let cr2 = FAttributionTagWire::with_name(ATTRIBUTION_TAG_CREATE, "com.apple.Preview").unwrap();
    proc.task.vm.lock().write_user_bytes(va, &cr2.encode_le()).unwrap();
    expect_ok(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, va), &mut st));
    let meta2 = vfs.dataprotect_attrtag.query_attribution_tag_for_canon("/tmp/p63_noinh.dat").unwrap();
    assert!(!meta2.no_inherit);
    assert_eq!(meta2.hash, compute_attribution_tag_fnv1a64("com.apple.Preview"));
}

#[test]
fn test_p63_11_fcntl_attribution_tag_validation_efault_and_einval_cases() {
    let (vfs, router, proc, base) = new_env(6311);
    let mut st = SyscallStats::default();
    vfs.insert_file_with_mode("/tmp/p63_inval.dat", 0o100644, b"1".to_vec()).unwrap();
    let fd = open_path(&router, &proc, base, "/tmp/p63_inval.dat", O_RDWR);
    let va = base + 0x300;

    expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, 0), &mut st), Errno::Efault);

    for bad_flags in [0u32, ATTRIBUTION_TAG_CREATE | ATTRIBUTION_TAG_QUERY, ATTRIBUTION_TAG_CREATE | ATTRIBUTION_TAG_DELETE, 0x0100 | ATTRIBUTION_TAG_QUERY] {
        let w = FAttributionTagWire::with_name(bad_flags, "com.apple.Test").unwrap();
        proc.task.vm.lock().write_user_bytes(va, &w.encode_le()).unwrap();
        expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, va), &mut st), Errno::Einval);
    }

    let empty_cr = FAttributionTagWire::with_name(ATTRIBUTION_TAG_CREATE, "").unwrap();
    proc.task.vm.lock().write_user_bytes(va, &empty_cr.encode_le()).unwrap();
    expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, va), &mut st), Errno::Einval);

    let unterminated = FAttributionTagWire { ft_flags: ATTRIBUTION_TAG_CREATE, ft_hash: 0, ft_attribution_name: [b'A'; 255] };
    proc.task.vm.lock().write_user_bytes(va, &unterminated.encode_le()).unwrap();
    expect_err(router.dispatch(&proc, &fcntl_frame(SYS_FCNTL, fd, F_ATTRIBUTION_TAG, va), &mut st), Errno::Einval);
}

#[test]
fn test_p63_12_p63_split_modules_regression_smoke() {
    let (vfs, router, proc, base) = new_env(6312);
    let mut st = SyscallStats::default();

    let sid = vfs.net_stack.socket(AF_INET, SOCK_STREAM).unwrap();
    let tcpi = build_tcp_connection_info(&vfs.net_stack, sid).unwrap();
    assert_eq!(tcpi.tcpi_state, TCPS_CLOSED);

    let alp = AttrListReq {
        bitmapcount: ATTR_BIT_MAP_COUNT, reserved: 0, commonattr: ATTR_CMN_NAME,
        volattr: ATTR_VOL_INFO | ATTR_VOL_FSTYPE, dirattr: 0, fileattr: 0, forkattr: 0,
    };
    let vol_packed = vfs.pack_getattrlist_for_path("/", &alp, 256, 0).unwrap();
    assert!(vol_packed.len() >= 16);

    write_cstr(&proc, base + 0x100, "kern.ostype");
    proc.task.vm.lock().write_user_bytes(base + 0x180, &32u64.to_le_bytes()).unwrap();
    expect_ok(router.dispatch(&proc, &frame6(SYS_SYSCTLBYNAME, base + 0x100, 11, base + 0x200, base + 0x180, 0, 0), &mut st));
    assert_eq!(&proc.task.vm.lock().read_user_bytes(base + 0x200, 7).unwrap(), b"Darwin\0");

    write_cstr(&proc, base + 0x280, "AMFI");
    assert_eq!(evaluate_mac_syscall(&proc, base + 0x280, AMFI_SYSCALL_GET_DEVELOPMENT_MODE, 0).unwrap(), 0);
}
