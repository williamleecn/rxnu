#![forbid(unsafe_code)]

//! Wave 3 Track 7 — Darwin 25 extended `fcntl` (`F_PUNCHHOLE`, `F_TRIM_ACTIVE_FILE`,
//! `F_BARRIERFSYNC`, `F_SPECULATIVE_READ`, `F_CHECK_LV`, protection class,
//! `F_ATTRIBUTION_TAG`) and `pathconf`/`fpathconf` integration tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    F_BARRIERFSYNC, F_CHECK_LV, F_SPECULATIVE_READ, SYS_FCNTL, SYS_FPATHCONF, SYS_OPEN,
    SYS_PATHCONF, SYS_PREAD, SYS_PWRITE,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{O_RDONLY, O_RDWR};
use rxnu_bsd::vfs::fcntl_dataprotect_attrtag::{
    ATTRIBUTION_TAG_CREATE, ATTRIBUTION_TAG_DELETE, ATTRIBUTION_TAG_QUERY,
    FATTRIBUTIONTAG_WIRE_SIZE, FAttributionTagWire, F_ATTRIBUTION_TAG, F_GETPROTECTIONCLASS,
    F_GETPROTECTIONLEVEL, F_SETPROTECTIONCLASS, PROTECTION_CLASS_B, PROTECTION_CLASS_D,
    PROTECTION_LEVEL_TIER2,
};
use rxnu_bsd::vfs::pathconf_vfsnspace_p65::{
    eval_pathconf_for_mount, _PC_2_SYMLINKS, _PC_CASE_SENSITIVE, _PC_FILESIZEBITS,
    _PC_MIN_HOLE_SIZE, _PC_XATTR_SIZE_BITS,
};
use rxnu_bsd::vfs::xattr_firmlink::VfsMountStatEntry;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs_volfs_punchhole::{
    DarwinFPunchHole, DarwinFTrimActiveFile, F_PUNCHHOLE_DARWIN, F_TRIM_ACTIVE_FILE_DARWIN,
};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn frame4(num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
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
        .map_mach_vm_anonymous_lazy(0x3B00_0000, false, true, 0x10000, 0, VmProt::RW)
        .unwrap();
    (vfs, router, proc, base)
}

fn write_bytes(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_bytes(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    proc.task.vm.lock().read_user_into(va, &mut out).unwrap();
    out
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    write_bytes(proc, va, &b);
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
        other => panic!("expected ReturnError({:?}), got {:?}", want, other),
    }
}

fn encode_fspecread(flags: u32, offset: i64, length: i64) -> [u8; 24] {
    let mut raw = [0u8; 24];
    raw[0..4].copy_from_slice(&flags.to_le_bytes());
    raw[8..16].copy_from_slice(&offset.to_le_bytes());
    raw[16..24].copy_from_slice(&length.to_le_bytes());
    raw
}

#[test]
fn w3_fpunchhole_alignment_zeroing_and_readonly_validation() {
    let (vfs, router, proc, base) = new_env(7001);
    let mut stats = SyscallStats::default();
    let path = "/tmp/w3_punch.bin";
    vfs.insert_file(path, (vec![0x5Au8; 12288]).to_vec()).unwrap();
    write_cstr(&proc, base, path);

    let ro_fd = expect_ok(router.dispatch(&proc, &frame4(SYS_OPEN, base, O_RDONLY as u64, 0, 0), &mut stats)) as i32;
    let rw_fd = expect_ok(router.dispatch(&proc, &frame4(SYS_OPEN, base, O_RDWR as u64, 0, 0), &mut stats)) as i32;

    let arg_va = base + 0x200;
    let valid = DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 4096, fp_length: 4096 };
    write_bytes(&proc, arg_va, &valid.encode_le());

    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_PUNCHHOLE_DARWIN as u64, 0, 0), &mut stats), Errno::Efault);
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, ro_fd as u64, F_PUNCHHOLE_DARWIN as u64, arg_va, 0), &mut stats), Errno::Ebadf);

    let bad_flags = DarwinFPunchHole { fp_flags: 1, reserved: 0, fp_offset: 4096, fp_length: 4096 };
    write_bytes(&proc, arg_va, &bad_flags.encode_le());
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_PUNCHHOLE_DARWIN as u64, arg_va, 0), &mut stats), Errno::Einval);

    let unaligned = DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 512, fp_length: 4096 };
    write_bytes(&proc, arg_va, &unaligned.encode_le());
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_PUNCHHOLE_DARWIN as u64, arg_va, 0), &mut stats), Errno::Einval);

    let zero_len = DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 4096, fp_length: 0 };
    write_bytes(&proc, arg_va, &zero_len.encode_le());
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_PUNCHHOLE_DARWIN as u64, arg_va, 0), &mut stats), Errno::Einval);

    write_bytes(&proc, arg_va, &valid.encode_le());
    assert_eq!(expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_PUNCHHOLE_DARWIN as u64, arg_va, 0), &mut stats)), 0);

    let rbuf = base + 0x1000;
    assert_eq!(expect_ok(router.dispatch(&proc, &frame4(SYS_PREAD, rw_fd as u64, rbuf, 12288, 0), &mut stats)), 12288);
    let data = read_bytes(&proc, rbuf, 12288);
    assert!(data[..4096].iter().all(|&b| b == 0x5A));
    assert!(data[4096..8192].iter().all(|&b| b == 0));
    assert!(data[8192..].iter().all(|&b| b == 0x5A));
    assert!(vfs.punched_hole_ranges_for_path(path).contains(&(4096, 4096)));
}

#[test]
fn w3_ftrim_active_file_validation_and_stats() {
    let (vfs, router, proc, base) = new_env(7002);
    let mut stats = SyscallStats::default();
    let path = "/tmp/w3_trim.bin";
    vfs.insert_file(path, (vec![1u8; 4096]).to_vec()).unwrap();
    write_cstr(&proc, base, path);

    let ro_fd = expect_ok(router.dispatch(&proc, &frame4(SYS_OPEN, base, O_RDONLY as u64, 0, 0), &mut stats)) as i32;
    let rw_fd = expect_ok(router.dispatch(&proc, &frame4(SYS_OPEN, base, O_RDWR as u64, 0, 0), &mut stats)) as i32;
    let arg_va = base + 0x200;

    let trim_ok = DarwinFTrimActiveFile { fta_offset: 0, fta_length: 4096 };
    write_bytes(&proc, arg_va, &trim_ok.encode_le());
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, ro_fd as u64, F_TRIM_ACTIVE_FILE_DARWIN as u64, arg_va, 0), &mut stats), Errno::Ebadf);

    let trim_neg = DarwinFTrimActiveFile { fta_offset: -1, fta_length: 4096 };
    write_bytes(&proc, arg_va, &trim_neg.encode_le());
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_TRIM_ACTIVE_FILE_DARWIN as u64, arg_va, 0), &mut stats), Errno::Einval);

    let trim_ovf = DarwinFTrimActiveFile { fta_offset: i64::MAX, fta_length: 1 };
    write_bytes(&proc, arg_va, &trim_ovf.encode_le());
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_TRIM_ACTIVE_FILE_DARWIN as u64, arg_va, 0), &mut stats), Errno::Einval);

    let before = vfs.volfs_punchhole_stats().trim_active_calls;
    write_bytes(&proc, arg_va, &trim_ok.encode_le());
    assert_eq!(expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_TRIM_ACTIVE_FILE_DARWIN as u64, arg_va, 0), &mut stats)), 0);
    assert_eq!(vfs.volfs_punchhole_stats().trim_active_calls, before + 1);
}

#[test]
fn w3_fbarrierfsync_and_fspeculative_read_validation() {
    let (vfs, router, proc, base) = new_env(7003);
    let mut stats = SyscallStats::default();
    let path = "/tmp/w3_sync.bin";
    vfs.insert_file(path, (b"hello").to_vec()).unwrap();
    write_cstr(&proc, base, path);

    let rw_fd = expect_ok(router.dispatch(&proc, &frame4(SYS_OPEN, base, O_RDWR as u64, 0, 0), &mut stats)) as i32;
    let wbuf = base + 0x100;
    write_bytes(&proc, wbuf, b"world");
    assert_eq!(expect_ok(router.dispatch(&proc, &frame4(SYS_PWRITE, rw_fd as u64, wbuf, 5, 0), &mut stats)), 5);

    assert_eq!(expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_BARRIERFSYNC as u64, 0, 0), &mut stats)), 0);
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, 999, F_BARRIERFSYNC as u64, 0, 0), &mut stats), Errno::Ebadf);

    let spec_va = base + 0x300;
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_SPECULATIVE_READ as u64, 0, 0), &mut stats), Errno::Efault);

    write_bytes(&proc, spec_va, &encode_fspecread(0, -1, 16));
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_SPECULATIVE_READ as u64, spec_va, 0), &mut stats), Errno::Einval);

    write_bytes(&proc, spec_va, &encode_fspecread(0, 100, i64::MAX));
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_SPECULATIVE_READ as u64, spec_va, 0), &mut stats), Errno::Eoverflow);

    write_bytes(&proc, spec_va, &encode_fspecread(0, 5000, 1024));
    assert_eq!(expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_SPECULATIVE_READ as u64, spec_va, 0), &mut stats)), 0);

    assert_eq!(expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_CHECK_LV as u64, 0, 0), &mut stats)), 0);
    expect_err(router.dispatch(&proc, &frame4(SYS_FCNTL, 999, F_CHECK_LV as u64, 0, 0), &mut stats), Errno::Ebadf);
}

#[test]
fn w3_protection_class_and_attribution_tag_roundtrip() {
    let (vfs, router, proc, base) = new_env(7004);
    let mut stats = SyscallStats::default();
    let path = "/tmp/w3_prot.bin";
    vfs.insert_file(path, (b"payload").to_vec()).unwrap();
    write_cstr(&proc, base, path);

    let rw_fd = expect_ok(router.dispatch(&proc, &frame4(SYS_OPEN, base, O_RDWR as u64, 0, 0), &mut stats)) as i32;
    assert_eq!(
        expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_GETPROTECTIONLEVEL as u64, 0, 0), &mut stats)),
        PROTECTION_LEVEL_TIER2 as i64
    );
    assert_eq!(
        expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_GETPROTECTIONCLASS as u64, 0, 0), &mut stats)),
        PROTECTION_CLASS_D as i64
    );
    assert_eq!(
        expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_SETPROTECTIONCLASS as u64, PROTECTION_CLASS_B as u64, 0), &mut stats)),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_GETPROTECTIONCLASS as u64, 0, 0), &mut stats)),
        PROTECTION_CLASS_B as i64
    );
    expect_err(
        router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_SETPROTECTIONCLASS as u64, 99, 0), &mut stats),
        Errno::Einval,
    );

    assert_eq!(FATTRIBUTIONTAG_WIRE_SIZE, 272);
    let tag_va = base + 0x400;
    let create_req = FAttributionTagWire::with_name(ATTRIBUTION_TAG_CREATE, "com.rxnu.wave3").unwrap();
    write_bytes(&proc, tag_va, &create_req.encode_le());
    assert_eq!(
        expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_ATTRIBUTION_TAG as u64, tag_va, 0), &mut stats)),
        0
    );

    let query_req = FAttributionTagWire { ft_flags: ATTRIBUTION_TAG_QUERY, ..Default::default() };
    write_bytes(&proc, tag_va, &query_req.encode_le());
    assert_eq!(
        expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_ATTRIBUTION_TAG as u64, tag_va, 0), &mut stats)),
        0
    );
    let queried = FAttributionTagWire::decode_le(&read_bytes(&proc, tag_va, FATTRIBUTIONTAG_WIRE_SIZE)).unwrap();
    assert_ne!(queried.ft_hash, 0);
    assert_eq!(queried.decode_cstr_name().unwrap(), "com.rxnu.wave3");

    let del_req = FAttributionTagWire::with_name(ATTRIBUTION_TAG_DELETE, "com.rxnu.wave3").unwrap();
    write_bytes(&proc, tag_va, &del_req.encode_le());
    assert_eq!(
        expect_ok(router.dispatch(&proc, &frame4(SYS_FCNTL, rw_fd as u64, F_ATTRIBUTION_TAG as u64, tag_va, 0), &mut stats)),
        0
    );
}

#[test]
fn w3_pathconf_apfs_hfs_msdos_darwin25_selectors() {
    let (vfs, router, proc, base) = new_env(7005);
    let mut stats = SyscallStats::default();
    let path = "/tmp/w3_pc.bin";
    vfs.insert_file(path, (b"pc").to_vec()).unwrap();
    write_cstr(&proc, base, path);

    let mnt_apfs = VfsMountStatEntry {
        fstype_id: 1,
        fssubtype: 0,
        fstype_name: b"apfs",
        mnton: String::from("/"),
        mntfrom: String::from("/dev/disk1s1"),
        bsize: 4096,
        iosize: 1_048_576,
        blocks: 1024,
        bfree: 512,
        bavail: 512,
        files: 1024,
        ffree: 512,
        fsid0: 1,
        owner: 0,
        flags: 0,
        vol_name: None,
        vol_uuid: None,
    };
    assert_eq!(eval_pathconf_for_mount(&mnt_apfs, _PC_CASE_SENSITIVE).unwrap(), 0);
    assert_eq!(eval_pathconf_for_mount(&mnt_apfs, _PC_MIN_HOLE_SIZE).unwrap(), 4096);
    assert_eq!(eval_pathconf_for_mount(&mnt_apfs, _PC_FILESIZEBITS).unwrap(), 64);
    assert_eq!(eval_pathconf_for_mount(&mnt_apfs, _PC_2_SYMLINKS).unwrap(), 1);
    assert_eq!(eval_pathconf_for_mount(&mnt_apfs, _PC_XATTR_SIZE_BITS).unwrap(), 64);

    let mut mnt_hfs = mnt_apfs.clone();
    mnt_hfs.fstype_name = b"hfs";
    assert_eq!(eval_pathconf_for_mount(&mnt_hfs, _PC_XATTR_SIZE_BITS).unwrap(), 32);
    assert_eq!(eval_pathconf_for_mount(&mnt_hfs, _PC_MIN_HOLE_SIZE).unwrap(), 0);

    let mut mnt_msdos = mnt_apfs.clone();
    mnt_msdos.fstype_name = b"msdos";
    assert_eq!(eval_pathconf_for_mount(&mnt_msdos, _PC_2_SYMLINKS).unwrap(), 0);
    assert_eq!(eval_pathconf_for_mount(&mnt_msdos, _PC_FILESIZEBITS).unwrap(), 32);
    assert_eq!(eval_pathconf_for_mount(&mnt_msdos, _PC_XATTR_SIZE_BITS).unwrap(), 0);

    assert_eq!(expect_ok(router.dispatch(&proc, &frame4(SYS_PATHCONF, base, _PC_XATTR_SIZE_BITS as u64, 0, 0), &mut stats)), 64);
    let fd = expect_ok(router.dispatch(&proc, &frame4(SYS_OPEN, base, O_RDONLY as u64, 0, 0), &mut stats)) as i32;
    assert_eq!(expect_ok(router.dispatch(&proc, &frame4(SYS_FPATHCONF, fd as u64, _PC_MIN_HOLE_SIZE as u64, 0, 0), &mut stats)), 4096);
}
