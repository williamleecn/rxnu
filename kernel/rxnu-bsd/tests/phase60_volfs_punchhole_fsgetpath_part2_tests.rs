#![forbid(unsafe_code)]

//! Phase LX (`M296`, Part 2) — `fcntl` `F_PREALLOCATE(42)` / `F_PUNCHHOLE(99)` /
//! `F_TRIM_ACTIVE_FILE(100)` Sparse Block Engine Integration Tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SYS_FCNTL, SYS_FCNTL_NOCANCEL, SYS_OPEN, SYS_PREAD, SYS_PWRITE, SyscallStats, XnuSyscallRouter,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs::consts::{O_RDONLY, O_RDWR, O_WRONLY};
use rxnu_bsd::vfs_volfs_punchhole::{
    DarwinFPunchHole, DarwinFStore, DarwinFTrimActiveFile, FSTORE_WIRE_SIZE, F_ALLOCATEALL,
    F_ALLOCATECONTIG, F_PEOFPOSMODE, F_PREALLOCATE_DARWIN, F_PUNCHHOLE_DARWIN,
    F_TRIM_ACTIVE_FILE_DARWIN, F_VOLPOSMODE,
};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn frame5(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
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

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    frame5(num, a0, a1, a2, 0, 0)
}

fn new_test_env(pid: u32) -> (Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    let base = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3800_0000, false, true, 0x10000, 0, VmProt::RW)
        .unwrap();
    (vfs, router, proc, base)
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    proc.task.vm.lock().write_user_bytes(va, &bytes).unwrap();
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
fn test_p60_08_fcntl_preallocate_writeback_bytesalloc_and_preserves_logical_size() {
    let (vfs, router, proc, base) = new_test_env(6008);
    vfs.insert_file_with_mode("/tmp/p60_pre.bin", 0o100644, vec![0x11; 512]).unwrap();
    let fd = proc.fds.lock().open("/tmp/p60_pre.bin", O_RDWR).unwrap() as u64;
    let mut stats = SyscallStats::default();

    let req = DarwinFStore {
        fst_flags: F_ALLOCATECONTIG | F_ALLOCATEALL,
        fst_posmode: F_PEOFPOSMODE,
        fst_offset: 0,
        fst_length: 10_000,
        fst_bytesalloc: -1,
    };
    proc.task.vm.lock().write_user_bytes(base, &req.encode_le()).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_PREALLOCATE_DARWIN as u64, base), &mut stats)), 0);
    let mut out = [0u8; FSTORE_WIRE_SIZE];
    proc.task.vm.lock().read_user_into(base, &mut out).unwrap();
    assert_eq!(DarwinFStore::decode_le(&out).fst_bytesalloc, 12_288);
    assert_eq!(vfs.stat_path_ex("/tmp/p60_pre.bin", true).unwrap().size, 512);
    assert_eq!(vfs.preallocated_bytes_for_path("/tmp/p60_pre.bin"), 12_288);
}

#[test]
fn test_p60_09_fcntl_preallocate_posmodes_zero_len_and_fcntl_nocancel() {
    let (vfs, router, proc, base) = new_test_env(6009);
    vfs.insert_file_with_mode("/tmp/p60_pm.bin", 0o100644, Vec::new()).unwrap();
    let fd = proc.fds.lock().open("/tmp/p60_pm.bin", O_WRONLY).unwrap() as u64;
    let mut stats = SyscallStats::default();

    for (sysno, mode, len, want) in [
        (SYS_FCNTL, 0, 0i64, 0i64),
        (SYS_FCNTL, F_PEOFPOSMODE, 1, 4096),
        (SYS_FCNTL_NOCANCEL, F_VOLPOSMODE, 4097, 8192),
    ] {
        let req = DarwinFStore { fst_flags: F_ALLOCATEALL, fst_posmode: mode, fst_offset: 0, fst_length: len, fst_bytesalloc: 999 };
        proc.task.vm.lock().write_user_bytes(base, &req.encode_le()).unwrap();
        assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(sysno, fd, F_PREALLOCATE_DARWIN as u64, base), &mut stats)), 0);
        let mut raw = [0u8; FSTORE_WIRE_SIZE];
        proc.task.vm.lock().read_user_into(base, &mut raw).unwrap();
        assert_eq!(DarwinFStore::decode_le(&raw).fst_bytesalloc, want);
    }
}

#[test]
fn test_p60_10_fcntl_preallocate_rdonly_efault_and_einval_rejections() {
    let (vfs, router, proc, base) = new_test_env(6010);
    vfs.insert_file_with_mode("/tmp/p60_pre_err.bin", 0o100644, vec![0; 64]).unwrap();
    let ro_fd = proc.fds.lock().open("/tmp/p60_pre_err.bin", O_RDONLY).unwrap() as u64;
    let rw_fd = proc.fds.lock().open("/tmp/p60_pre_err.bin", O_RDWR).unwrap() as u64;
    let mut stats = SyscallStats::default();

    let valid = DarwinFStore { fst_flags: 0, fst_posmode: F_PEOFPOSMODE, fst_offset: 0, fst_length: 4096, fst_bytesalloc: 0 };
    proc.task.vm.lock().write_user_bytes(base, &valid.encode_le()).unwrap();

    expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, 999, F_PREALLOCATE_DARWIN as u64, base), &mut stats), Errno::Ebadf);
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, rw_fd, F_PREALLOCATE_DARWIN as u64, 0), &mut stats), Errno::Efault);
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, ro_fd, F_PREALLOCATE_DARWIN as u64, base), &mut stats), Errno::Ebadf);

    for bad in [
        DarwinFStore { fst_offset: -1, ..valid },
        DarwinFStore { fst_length: -4096, ..valid },
        DarwinFStore { fst_posmode: 1, ..valid },
        DarwinFStore { fst_posmode: 99, ..valid },
    ] {
        proc.task.vm.lock().write_user_bytes(base, &bad.encode_le()).unwrap();
        expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, rw_fd, F_PREALLOCATE_DARWIN as u64, base), &mut stats), Errno::Einval);
    }
}

#[test]
fn test_p60_11_fcntl_punchhole_4k_aligned_zero_fill_preserves_len_and_bumps_mtime() {
    let (vfs, router, proc, base) = new_test_env(6011);
    let mut init = Vec::with_capacity(12_288);
    init.extend_from_slice(&[0xA5; 4096]);
    init.extend_from_slice(&[0x5A; 4096]);
    init.extend_from_slice(&[0xC3; 4096]);
    vfs.insert_file_with_mode("/tmp/p60_punch.bin", 0o100644, init).unwrap();

    let fd = proc.fds.lock().open("/tmp/p60_punch.bin", O_RDWR).unwrap() as u64;
    let mut stats = SyscallStats::default();
    assert_eq!(expect_ok(router.dispatch(&proc, &frame5(SYS_PREAD, fd, base + 0x1000, 12_288, 0, 0), &mut stats)), 12_288);
    let src_before = proc.fds.lock().get_file_page_source(fd as i32).unwrap().cache_id();
    let st_before = vfs.stat_path_ex("/tmp/p60_punch.bin", true).unwrap();

    let fp = DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 4096, fp_length: 4096 };
    proc.task.vm.lock().write_user_bytes(base, &fp.encode_le()).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_PUNCHHOLE_DARWIN as u64, base), &mut stats)), 0);

    let st_after = vfs.stat_path_ex("/tmp/p60_punch.bin", true).unwrap();
    assert_eq!(st_after.size, 12_288);
    assert!((st_after.mtime_sec, st_after.mtime_nsec) > (st_before.mtime_sec, st_before.mtime_nsec));
    assert_ne!(proc.fds.lock().get_file_page_source(fd as i32).unwrap().cache_id(), src_before);

    assert_eq!(expect_ok(router.dispatch(&proc, &frame5(SYS_PREAD, fd, base + 0x1000, 12_288, 0, 0), &mut stats)), 12_288);
    let post = proc.task.vm.lock().read_user_bytes(base + 0x1000, 12_288).unwrap();
    assert!(post[0..4096].iter().all(|&b| b == 0xA5));
    assert!(post[4096..8192].iter().all(|&b| b == 0x00));
    assert!(post[8192..12288].iter().all(|&b| b == 0xC3));
    assert_eq!(vfs.punched_hole_ranges_for_path("/tmp/p60_punch.bin"), vec![(4096, 4096)]);
}

#[test]
fn test_p60_12_fcntl_punchhole_partial_tail_and_past_eof_clamping() {
    let (vfs, router, proc, base) = new_test_env(6012);
    vfs.insert_file_with_mode("/tmp/p60_tail.bin", 0o100644, vec![0xEE; 10_000]).unwrap();
    let fd = proc.fds.lock().open("/tmp/p60_tail.bin", O_RDWR).unwrap() as u64;
    let mut stats = SyscallStats::default();

    for (off, len) in [(8192i64, 4096i64), (16384, 4096)] {
        let fp = DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: off, fp_length: len };
        proc.task.vm.lock().write_user_bytes(base, &fp.encode_le()).unwrap();
        assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_PUNCHHOLE_DARWIN as u64, base), &mut stats)), 0);
    }
    let data = vfs.read_file_bytes("/tmp/p60_tail.bin").unwrap();
    assert_eq!(data.len(), 10_000);
    assert!(data[0..8192].iter().all(|&b| b == 0xEE));
    assert!(data[8192..10_000].iter().all(|&b| b == 0x00));
}

#[test]
fn test_p60_13_fcntl_punchhole_unaligned_offset_or_length_and_nonzero_flags_einval() {
    let (vfs, router, proc, base) = new_test_env(6013);
    vfs.insert_file_with_mode("/tmp/p60_align.bin", 0o100644, vec![0x42; 8192]).unwrap();
    let fd = proc.fds.lock().open("/tmp/p60_align.bin", O_RDWR).unwrap() as u64;
    let mut stats = SyscallStats::default();

    for bad in [
        DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 512, fp_length: 4096 },
        DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 4096, fp_length: 2048 },
        DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 0, fp_length: 0 },
        DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: -4096, fp_length: 4096 },
        DarwinFPunchHole { fp_flags: 1, reserved: 0, fp_offset: 0, fp_length: 4096 },
    ] {
        proc.task.vm.lock().write_user_bytes(base, &bad.encode_le()).unwrap();
        expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_PUNCHHOLE_DARWIN as u64, base), &mut stats), Errno::Einval);
    }
    assert!(vfs.read_file_bytes("/tmp/p60_align.bin").unwrap().iter().all(|&b| b == 0x42));
}

#[test]
fn test_p60_14_fcntl_punchhole_rdonly_ebadf_and_null_arg_efault() {
    let (vfs, router, proc, base) = new_test_env(6014);
    vfs.insert_file_with_mode("/tmp/p60_ro.bin", 0o100644, vec![0x99; 4096]).unwrap();
    let ro_fd = proc.fds.lock().open("/tmp/p60_ro.bin", O_RDONLY).unwrap() as u64;
    let rw_fd = proc.fds.lock().open("/tmp/p60_ro.bin", O_RDWR).unwrap() as u64;
    let mut stats = SyscallStats::default();

    let fp = DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 0, fp_length: 4096 };
    proc.task.vm.lock().write_user_bytes(base, &fp.encode_le()).unwrap();
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, 777, F_PUNCHHOLE_DARWIN as u64, base), &mut stats), Errno::Ebadf);
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, rw_fd, F_PUNCHHOLE_DARWIN as u64, 0), &mut stats), Errno::Efault);
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, ro_fd, F_PUNCHHOLE_DARWIN as u64, base), &mut stats), Errno::Ebadf);
}

#[test]
fn test_p60_15_fcntl_trim_active_file_validation_and_telemetry() {
    let (vfs, router, proc, base) = new_test_env(6015);
    vfs.insert_file_with_mode("/tmp/p60_trim.bin", 0o100644, vec![0x33; 8192]).unwrap();
    let ro_fd = proc.fds.lock().open("/tmp/p60_trim.bin", O_RDONLY).unwrap() as u64;
    let rw_fd = proc.fds.lock().open("/tmp/p60_trim.bin", O_RDWR).unwrap() as u64;
    let mut stats = SyscallStats::default();

    let ok_req = DarwinFTrimActiveFile { fta_offset: 4096, fta_length: 4096 };
    proc.task.vm.lock().write_user_bytes(base, &ok_req.encode_le()).unwrap();
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, rw_fd, F_TRIM_ACTIVE_FILE_DARWIN as u64, 0), &mut stats), Errno::Efault);
    expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, ro_fd, F_TRIM_ACTIVE_FILE_DARWIN as u64, base), &mut stats), Errno::Ebadf);
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, rw_fd, F_TRIM_ACTIVE_FILE_DARWIN as u64, base), &mut stats)), 0);

    for bad in [
        DarwinFTrimActiveFile { fta_offset: -1, fta_length: 4096 },
        DarwinFTrimActiveFile { fta_offset: 0, fta_length: -1 },
    ] {
        proc.task.vm.lock().write_user_bytes(base, &bad.encode_le()).unwrap();
        expect_err(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, rw_fd, F_TRIM_ACTIVE_FILE_DARWIN as u64, base), &mut stats), Errno::Einval);
    }
    assert_eq!(vfs.volfs_punchhole_stats().trim_active_calls, 1);
    assert_eq!(vfs.volfs_punchhole_stats().trim_active_bytes_total, 4096);
}

#[test]
fn test_p60_16_end_to_end_diskimagemounter_volfs_prealloc_punchhole_trim_pipeline() {
    let (vfs, router, proc, base) = new_test_env(6016);
    vfs.mkdir("/tmp/p60_dmg").unwrap();
    vfs.insert_file_with_mode("/tmp/p60_dmg/sparse.img", 0o100644, Vec::new()).unwrap();
    let st = vfs.stat_path_ex("/tmp/p60_dmg/sparse.img", true).unwrap();
    let dev = vfs.fast_fsid0_for_path("/tmp/p60_dmg/sparse.img") as u32;
    let mut stats = SyscallStats::default();

    write_cstr(&proc, base, &format!("/.vol/{dev:#x}/{}", st.ino));
    let fd = expect_ok(router.dispatch(&proc, &bsd_frame(SYS_OPEN, base, O_RDWR as u64, 0), &mut stats)) as u64;

    let fst = DarwinFStore { fst_flags: F_ALLOCATEALL, fst_posmode: F_PEOFPOSMODE, fst_offset: 0, fst_length: 16_384, fst_bytesalloc: 0 };
    proc.task.vm.lock().write_user_bytes(base + 0x100, &fst.encode_le()).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_PREALLOCATE_DARWIN as u64, base + 0x100), &mut stats)), 0);

    proc.task.vm.lock().write_user_bytes(base + 0x1000, &[0xAB; 16_384]).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &frame5(SYS_PWRITE, fd, base + 0x1000, 16_384, 0, 0), &mut stats)), 16_384);

    let fp = DarwinFPunchHole { fp_flags: 0, reserved: 0, fp_offset: 4096, fp_length: 8192 };
    proc.task.vm.lock().write_user_bytes(base + 0x200, &fp.encode_le()).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_PUNCHHOLE_DARWIN as u64, base + 0x200), &mut stats)), 0);

    let fta = DarwinFTrimActiveFile { fta_offset: 4096, fta_length: 8192 };
    proc.task.vm.lock().write_user_bytes(base + 0x300, &fta.encode_le()).unwrap();
    assert_eq!(expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_TRIM_ACTIVE_FILE_DARWIN as u64, base + 0x300), &mut stats)), 0);

    let img = vfs.read_file_bytes("/tmp/p60_dmg/sparse.img").unwrap();
    assert_eq!(img.len(), 16_384);
    assert!(img[0..4096].iter().all(|&b| b == 0xAB));
    assert!(img[4096..12288].iter().all(|&b| b == 0x00));
    assert!(img[12288..16384].iter().all(|&b| b == 0xAB));

    let snap = vfs.volfs_punchhole_stats();
    assert!(snap.volfs_resolutions >= 1);
    assert_eq!(snap.preallocate_calls, 1);
    assert_eq!(snap.preallocated_bytes_total, 16_384);
    assert_eq!(snap.punchhole_calls, 1);
    assert_eq!(snap.punchhole_bytes_zeroed, 8192);
    assert_eq!(snap.trim_active_calls, 1);
}
