#![forbid(unsafe_code)]

//! Dynamic nanosecond-precision `RamFs` `mtime` tests (`CMake + Ninja` freshness invariant,
//! `write`/`pwrite`/`ftruncate`/`O_TRUNC`, `SYS_STAT64` `tv_nsec`, `SYS_UTIMES`, `rename`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SYS_STAT64, SYS_UTIMES, SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{O_CREAT, O_RDWR, O_TRUNC};
use rxnu_bsd::vfs::{FdTable, RamFs};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, a0: u64, a1: u64) -> SyscallFrame {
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

#[test]
fn test_ramfs_dynamic_mtime_cmake_ninja_monotonic_and_stat64_nsec() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/cm").expect("mkdir /tmp/cm");

    vfs.insert_file_with_mode(
        "/tmp/cm/CMakeLists.txt",
        0o100644,
        b"project(t C)\n".to_vec(),
    )
    .expect("create CMakeLists.txt");
    let st_src = vfs.stat_path_ex("/tmp/cm/CMakeLists.txt", true).unwrap();

    vfs.mkdir("/tmp/cm/build").expect("mkdir build");
    vfs.insert_file_with_mode("/tmp/cm/build/build.ninja", 0o100644, b"rule cc\n".to_vec())
        .expect("create build.ninja");
    let st_ninja = vfs.stat_path_ex("/tmp/cm/build/build.ninja", true).unwrap();

    assert!(st_src.mtime_sec >= 1_767_225_600);
    assert!(
        (st_ninja.mtime_sec, st_ninja.mtime_nsec) > (st_src.mtime_sec, st_src.mtime_nsec),
        "build.ninja mtime {:?} must strictly exceed CMakeLists.txt mtime {:?}",
        (st_ninja.mtime_sec, st_ninja.mtime_nsec),
        (st_src.mtime_sec, st_src.mtime_nsec)
    );

    // Writing, pwriting, truncating, and O_TRUNC must advance mtime monotonically
    let mut fds = FdTable::new_with_stdio(vfs.clone());
    let fd = fds
        .open_with_mode("/tmp/cm/build/build.ninja", O_RDWR, 0o644, 0)
        .expect("open build.ninja");
    fds.write(fd, b"rule cc2\n").expect("write");
    let st_w = fds.stat_fd_ex(fd).unwrap();
    assert!((st_w.mtime_sec, st_w.mtime_nsec) > (st_ninja.mtime_sec, st_ninja.mtime_nsec));

    fds.pwrite(fd, b"X", 0).expect("pwrite");
    let st_pw = fds.stat_fd_ex(fd).unwrap();
    assert!((st_pw.mtime_sec, st_pw.mtime_nsec) > (st_w.mtime_sec, st_w.mtime_nsec));

    fds.ftruncate(fd, 4).expect("ftruncate");
    let st_tr = fds.stat_fd_ex(fd).unwrap();
    assert!((st_tr.mtime_sec, st_tr.mtime_nsec) > (st_pw.mtime_sec, st_pw.mtime_nsec));
    fds.close(fd).unwrap();

    let fd2 = fds
        .open_with_mode("/tmp/cm/build/build.ninja", O_RDWR | O_CREAT | O_TRUNC, 0o644, 0)
        .expect("O_TRUNC reopen");
    let st_ot = fds.stat_fd_ex(fd2).unwrap();
    assert!((st_ot.mtime_sec, st_ot.mtime_nsec) > (st_tr.mtime_sec, st_tr.mtime_nsec));
    fds.close(fd2).unwrap();

    // Verify rename preserves file mtime while advancing parent directory mtime
    let par_before = vfs.stat_path_ex("/tmp/cm/build", true).unwrap();
    vfs.rename("/tmp/cm/build/build.ninja", "/tmp/cm/build/build2.ninja")
        .expect("rename");
    let st_moved = vfs.stat_path_ex("/tmp/cm/build/build2.ninja", true).unwrap();
    let par_after = vfs.stat_path_ex("/tmp/cm/build", true).unwrap();
    assert_eq!(
        (st_moved.mtime_sec, st_moved.mtime_nsec),
        (st_ot.mtime_sec, st_ot.mtime_nsec)
    );
    assert!(
        (par_after.mtime_sec, par_after.mtime_nsec) > (par_before.mtime_sec, par_before.mtime_nsec)
    );

    // Verify SYS_UTIMES microsecond precision & SYS_STAT64 tv_sec/tv_nsec encoding
    let proc = BsdProcess::spawn_new(11, 0, Arc::clone(&vfs), false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let base = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3100_0000, false, true, 0x2000, 0, VmProt::RW)
        .expect("map scratch");
    let path_va = base;
    let tv_va = base + 0x400;
    let stat_va = base + 0x800;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(path_va, b"/tmp/cm/build/build2.ninja\0")
            .unwrap();
        let mut tv_bytes = [0u8; 32];
        tv_bytes[16..24].copy_from_slice(&1_812_345_678i64.to_le_bytes());
        tv_bytes[24..28].copy_from_slice(&654_321i32.to_le_bytes());
        vm.write_user_bytes(tv_va, &tv_bytes).unwrap();
    }

    let ut_frame = bsd_frame(SYS_UTIMES, path_va, tv_va);
    let ut_act = router.dispatch(&proc, &ut_frame, &mut stats);
    assert!(matches!(ut_act, SyscallAction::ReturnToUser(0)), "utimes={:?}", ut_act);

    let st_frame = bsd_frame(SYS_STAT64, path_va, stat_va);
    let st_act = router.dispatch(&proc, &st_frame, &mut stats);
    assert!(matches!(st_act, SyscallAction::ReturnToUser(0)), "stat64={:?}", st_act);

    let mut raw_stat = [0u8; 144];
    proc.task.vm.lock().read_user_into(stat_va, &mut raw_stat).unwrap();
    let got_sec = i64::from_le_bytes(raw_stat[48..56].try_into().unwrap());
    let got_nsec = i64::from_le_bytes(raw_stat[56..64].try_into().unwrap());
    assert_eq!(got_sec, 1_812_345_678);
    assert_eq!(got_nsec, 654_321_000);
}
