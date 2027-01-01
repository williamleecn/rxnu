#![forbid(unsafe_code)]

//! Wave 14 Track 2 integration tests:
//! - 16-shard `FdMetaShard` `IrqRwLock` upgrade + `AtomicUsize` 0-lock empty fast path
//!   (`F_GETOWN`, `F_SETOWN`, `F_GETLEASE`, `F_SETLEASE`)
//! - Darwin 25 `fcntl` missing commands: `F_RDAHEAD` (45), `F_PATHPKG_CHECK` (52),
//!   `F_FREEZE_FS` (53), `F_THAW_FS` (54), `F_NODIRECT` (62), `F_GETCODEDIR` (72),
//!   `F_TRANSCODEKEY` (75), `F_ADDFILESUPPL` (104)
//! - 8-thread `Barrier` concurrent stress test across 16 shards.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SYS_FCNTL, SYS_FCNTL_NOCANCEL, SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs::consts::O_RDWR;
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const F_GETOWN: u64 = 5;
const F_SETOWN: u64 = 6;
const F_RDAHEAD: u64 = 45;
const F_PATHPKG_CHECK: u64 = 52;
const F_FREEZE_FS: u64 = 53;
const F_THAW_FS: u64 = 54;
const F_NODIRECT: u64 = 62;
const F_GETCODEDIR: u64 = 72;
const F_TRANSCODEKEY: u64 = 75;
const F_ADDFILESUPPL: u64 = 104;
const F_SETLEASE: u64 = 106;
const F_GETLEASE: u64 = 107;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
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

fn new_router() -> Arc<XnuSyscallRouter> {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}

fn fcntl(
    router: &Arc<XnuSyscallRouter>,
    proc: &Arc<BsdProcess>,
    fd: u64,
    cmd: u64,
    arg: u64,
) -> SyscallAction {
    let mut stats = SyscallStats::default();
    router.dispatch(proc, &bsd_frame(SYS_FCNTL, fd, cmd, arg), &mut stats)
}

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn expect_err(act: SyscallAction, want: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(
            code,
            want.code(),
            "expected {:?} ({}), got {}",
            want,
            want.code(),
            code
        ),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", want, other),
    }
}

fn encode_fsupplement(
    fs_file_start: i64,
    fs_blob_start: i64,
    fs_blob_size: u64,
    fs_orig_fd: i32,
) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..8].copy_from_slice(&fs_file_start.to_le_bytes());
    b[8..16].copy_from_slice(&fs_blob_start.to_le_bytes());
    b[16..24].copy_from_slice(&fs_blob_size.to_le_bytes());
    b[24..28].copy_from_slice(&fs_orig_fd.to_le_bytes());
    b
}

fn setup_proc_with_file_and_pipe(pid: u32, euid: u32) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64, u64, u64) {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/w14t2").unwrap();
    vfs.insert_file_with_mode("/tmp/w14t2/data.bin", 0o100644, vec![0x42; 128])
        .unwrap();
    let router = new_router();
    let proc = BsdProcess::spawn_new(pid, euid, Arc::clone(&vfs), false);
    proc.euid.store(euid, Ordering::Release);
    let scratch_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3200_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let file_fd = proc.fds.lock().open("/tmp/w14t2/data.bin", O_RDWR).unwrap() as u64;
    let (pipe_r, _pipe_w) = proc.fds.lock().alloc_pipe_pair().unwrap();
    (router, proc, file_fd, pipe_r as u64, scratch_va)
}

#[test]
fn test_w14t2_empty_fast_path_and_meta_roundtrip() {
    let (router, proc, file_fd, _, _) = setup_proc_with_file_and_pipe(14201, 501);

    // 0-lock fast path before any writes (defaults: 0 / F_UNLCK).
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_GETOWN, 0)), 0);
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_GETLEASE, 0)), 0);

    // Set, read via shared RwLock, and reset back to 0 (removes entry and decrements active count).
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_SETOWN, 4242)), 0);
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_GETOWN, 0)), 4242);
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_SETOWN, 0)), 0);
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_GETOWN, 0)), 0);

    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_SETLEASE, 2)), 0);
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_GETLEASE, 0)), 2);
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_SETLEASE, 0)), 0);
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_GETLEASE, 0)), 0);
}

#[test]
fn test_w14t2_rdahead_and_nodirect() {
    let (router, proc, file_fd, pipe_fd, _) = setup_proc_with_file_and_pipe(14202, 501);

    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_RDAHEAD, 1)), 0);
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_RDAHEAD, 0)), 0);
    expect_err(fcntl(&router, &proc, pipe_fd, F_RDAHEAD, 1), Errno::Ebadf);

    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_NODIRECT, 1)), 0);
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_NODIRECT, 0)), 0);
    expect_err(fcntl(&router, &proc, pipe_fd, F_NODIRECT, 1), Errno::Ebadf);
}

#[test]
fn test_w14t2_pathpkg_check_xnu_semantics() {
    let (router, proc, file_fd, pipe_fd, va) = setup_proc_with_file_and_pipe(14203, 501);

    expect_err(fcntl(&router, &proc, pipe_fd, F_PATHPKG_CHECK, va), Errno::Ebadf);
    expect_err(fcntl(&router, &proc, file_fd, F_PATHPKG_CHECK, 0), Errno::Efault);

    let cases: &[(&[u8], Result<i64, Errno>)] = &[
        (b"relative/Foo.app\0", Err(Errno::Einval)),
        (b"/Applications/Safari.app/Contents/MacOS/Safari\0", Ok(1)),
        (
            b"/System/Library/Frameworks/CoreFoundation.FRAMEWORK/Versions/A/CoreFoundation\0",
            Ok(3),
        ),
        (b"/usr/local/bin/hello\0", Ok(-1)),
        (b"/.hidden.app/x\0", Ok(-1)),
    ];
    for (bytes, expected) in cases {
        proc.task.vm.lock().write_user_bytes(va, bytes).unwrap();
        let act = fcntl(&router, &proc, file_fd, F_PATHPKG_CHECK, va);
        match expected {
            Ok(idx) => assert_eq!(expect_ok(act), *idx),
            Err(err) => expect_err(act, *err),
        }
    }
}

#[test]
fn test_w14t2_freeze_and_thaw_fs() {
    let (router, user_proc, user_fd, _, _) = setup_proc_with_file_and_pipe(14204, 501);
    expect_err(fcntl(&router, &user_proc, user_fd, F_FREEZE_FS, 0), Errno::Eperm);
    expect_err(fcntl(&router, &user_proc, user_fd, F_THAW_FS, 0), Errno::Eperm);

    let (router, root_proc, root_fd, pipe_fd, _) = setup_proc_with_file_and_pipe(14205, 0);
    expect_err(fcntl(&router, &root_proc, pipe_fd, F_FREEZE_FS, 0), Errno::Ebadf);
    expect_err(fcntl(&router, &root_proc, pipe_fd, F_THAW_FS, 0), Errno::Ebadf);

    // Ensure unfrozen before starting the transition checks.
    let _ = fcntl(&router, &root_proc, root_fd, F_THAW_FS, 0);
    expect_err(fcntl(&router, &root_proc, root_fd, F_THAW_FS, 0), Errno::Einval);
    assert_eq!(expect_ok(fcntl(&router, &root_proc, root_fd, F_FREEZE_FS, 0)), 0);
    expect_err(fcntl(&router, &root_proc, root_fd, F_FREEZE_FS, 0), Errno::Ealready);
    assert_eq!(expect_ok(fcntl(&router, &root_proc, root_fd, F_THAW_FS, 0)), 0);
}

#[test]
fn test_w14t2_getcodedir_transcodekey_and_addfilesuppl() {
    let (router, proc, file_fd, pipe_fd, va) = setup_proc_with_file_and_pipe(14206, 501);
    let orig_fd = proc.fds.lock().open("/tmp/w14t2/data.bin", O_RDWR).unwrap();

    // F_GETCODEDIR (72)
    expect_err(fcntl(&router, &proc, pipe_fd, F_GETCODEDIR, va), Errno::Ebadf);
    expect_err(fcntl(&router, &proc, file_fd, F_GETCODEDIR, 0), Errno::Efault);
    expect_err(fcntl(&router, &proc, file_fd, F_GETCODEDIR, va), Errno::Enotsup);

    // F_TRANSCODEKEY (75)
    expect_err(fcntl(&router, &proc, pipe_fd, F_TRANSCODEKEY, va), Errno::Ebadf);
    expect_err(fcntl(&router, &proc, file_fd, F_TRANSCODEKEY, 0), Errno::Enotsup);
    expect_err(fcntl(&router, &proc, file_fd, F_TRANSCODEKEY, va), Errno::Enotsup);

    // F_ADDFILESUPPL (104)
    expect_err(fcntl(&router, &proc, pipe_fd, F_ADDFILESUPPL, va), Errno::Ebadf);
    expect_err(fcntl(&router, &proc, file_fd, F_ADDFILESUPPL, 0), Errno::Efault);

    // Valid user_fsupplement
    let ok_sup = encode_fsupplement(0, 64, 1024, orig_fd);
    proc.task.vm.lock().write_user_bytes(va, &ok_sup).unwrap();
    assert_eq!(expect_ok(fcntl(&router, &proc, file_fd, F_ADDFILESUPPL, va)), 0);

    // Invalid orig_fd -> EBADF
    let bad_fd_sup = encode_fsupplement(0, 64, 1024, 999);
    proc.task.vm.lock().write_user_bytes(va, &bad_fd_sup).unwrap();
    expect_err(fcntl(&router, &proc, file_fd, F_ADDFILESUPPL, va), Errno::Ebadf);

    // Pipe orig_fd -> EBADF
    let pipe_orig_sup = encode_fsupplement(0, 64, 1024, pipe_fd as i32);
    proc.task.vm.lock().write_user_bytes(va, &pipe_orig_sup).unwrap();
    expect_err(fcntl(&router, &proc, file_fd, F_ADDFILESUPPL, va), Errno::Ebadf);

    // Negative offset -> EINVAL
    let neg_sup = encode_fsupplement(-1, 0, 1024, orig_fd);
    proc.task.vm.lock().write_user_bytes(va, &neg_sup).unwrap();
    expect_err(fcntl(&router, &proc, file_fd, F_ADDFILESUPPL, va), Errno::Einval);

    // Overflowing offset -> EINVAL
    let ovf_sup = encode_fsupplement(i64::MAX, 16, 1024, orig_fd);
    proc.task.vm.lock().write_user_bytes(va, &ovf_sup).unwrap();
    expect_err(fcntl(&router, &proc, file_fd, F_ADDFILESUPPL, va), Errno::Einval);

    // Oversized blob > CS_MAX_BLOB_SIZE (256 MiB) -> E2BIG
    let big_sup = encode_fsupplement(0, 0, 256 * 1024 * 1024 + 1, orig_fd);
    proc.task.vm.lock().write_user_bytes(va, &big_sup).unwrap();
    expect_err(fcntl(&router, &proc, file_fd, F_ADDFILESUPPL, va), Errno::E2big);
}

#[test]
fn test_w14t2_8thread_barrier_rwlock_stress() {
    let barrier = Arc::new(Barrier::new(8));
    let router = new_router();
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/w14t2_stress").unwrap();
    vfs.insert_file_with_mode("/tmp/w14t2_stress/f.bin", 0o100644, vec![0; 64])
        .unwrap();

    let mut handles = Vec::with_capacity(8);
    for t in 0u32..8 {
        let bar = Arc::clone(&barrier);
        let rtr = Arc::clone(&router);
        let fs = Arc::clone(&vfs);
        handles.push(thread::spawn(move || {
            let proc = BsdProcess::spawn_new(14300 + t, 501, fs, false);
            let fd = proc.fds.lock().open("/tmp/w14t2_stress/f.bin", O_RDWR).unwrap() as u64;
            let mut stats = SyscallStats::default();
            bar.wait();
            for iter in 0u64..100 {
                let owner = ((t as u64 + 1) * 1000 + iter) as i64;
                assert_eq!(
                    expect_ok(rtr.dispatch(&proc, &bsd_frame(SYS_FCNTL_NOCANCEL, fd, F_SETOWN, owner as u64), &mut stats)),
                    0
                );
                assert_eq!(
                    expect_ok(rtr.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_GETOWN, 0), &mut stats)),
                    owner
                );
                let lease = ((iter % 3) + 1) as i64;
                assert_eq!(
                    expect_ok(rtr.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_SETLEASE, lease as u64), &mut stats)),
                    0
                );
                assert_eq!(
                    expect_ok(rtr.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_GETLEASE, 0), &mut stats)),
                    lease
                );
                assert_eq!(
                    expect_ok(rtr.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_RDAHEAD, iter & 1), &mut stats)),
                    0
                );
                assert_eq!(
                    expect_ok(rtr.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_NODIRECT, iter & 1), &mut stats)),
                    0
                );
            }
            // Reset to 0 so active counters return cleanly.
            let _ = rtr.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_SETOWN, 0), &mut stats);
            let _ = rtr.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_SETLEASE, 0), &mut stats);
            let _ = rtr.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_RDAHEAD, 0), &mut stats);
            let _ = rtr.dispatch(&proc, &bsd_frame(SYS_FCNTL, fd, F_NODIRECT, 0), &mut stats);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}
