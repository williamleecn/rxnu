#![forbid(unsafe_code)]

//! Darwin OFD (`F_OFD_SETLK` / `F_OFD_GETLK` / `F_OFD_SETLKWTIMEOUT` / `F_OFD_GETLKPID`)
//! and `F_GETLKPID` advisory byte-range record locking tests for macOS 26.7.3 `libsqlite3` WAL DMS.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SYS_FCNTL, SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{O_RDWR, SEEK_SET};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const F_RDLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const F_WRLCK: i16 = 3;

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

fn encode_flock(l_start: i64, l_len: i64, l_pid: i32, l_type: i16, l_whence: i16) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..8].copy_from_slice(&l_start.to_le_bytes());
    b[8..16].copy_from_slice(&l_len.to_le_bytes());
    b[16..20].copy_from_slice(&l_pid.to_le_bytes());
    b[20..22].copy_from_slice(&l_type.to_le_bytes());
    b[22..24].copy_from_slice(&l_whence.to_le_bytes());
    b
}

fn decode_flock(b: &[u8]) -> (i64, i64, i32, i16, i16) {
    assert_eq!(b.len(), 24);
    (
        i64::from_le_bytes(b[0..8].try_into().unwrap()),
        i64::from_le_bytes(b[8..16].try_into().unwrap()),
        i32::from_le_bytes(b[16..20].try_into().unwrap()),
        i16::from_le_bytes(b[20..22].try_into().unwrap()),
        i16::from_le_bytes(b[22..24].try_into().unwrap()),
    )
}

fn new_router() -> Arc<XnuSyscallRouter> {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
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
fn test_p57_07_fcntl_ofd_and_getlkpid_sqlite3_wal_dms_protocol() {
    const F_GETLKPID: u64 = 66;
    const F_OFD_SETLK: u64 = 90;
    const F_OFD_GETLK: u64 = 92;
    const F_OFD_SETLKWTIMEOUT: u64 = 93;
    const F_OFD_GETLKPID: u64 = 94;

    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/p57_ofd").unwrap();
    vfs.insert_file_with_mode("/tmp/p57_ofd/keychain-2.db-shm", 0o100644, vec![0u8; 32768])
        .unwrap();

    let router = new_router();
    let mut stats = SyscallStats::default();
    let proc_a = BsdProcess::spawn_new(5771, 0, Arc::clone(&vfs), false);
    let proc_b = BsdProcess::spawn_new(5772, 0, Arc::clone(&vfs), false);

    let va = 0x3700_0000u64;
    for p in [&proc_a, &proc_b] {
        p.task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(va, false, true, 4096, 0, VmProt::RW)
            .unwrap();
    }

    let fd1 = proc_a.fds.lock().open("/tmp/p57_ofd/keychain-2.db-shm", O_RDWR).unwrap() as u64;
    let fd1_dup = proc_a.fds.lock().dup_from(fd1 as i32, 0).unwrap() as u64;
    let fd2 = proc_a.fds.lock().open("/tmp/p57_ofd/keychain-2.db-shm", O_RDWR).unwrap() as u64;
    let fd_b = proc_b.fds.lock().open("/tmp/p57_ofd/keychain-2.db-shm", O_RDWR).unwrap() as u64;

    // 1. Exact macOS 26.7.3 `libsqlite3` `unixLockSharedMemory` sequence:
    //    `F_OFD_GETLK(92)` on byte 128 (`UNIX_SHM_DMS`) writes `F_UNLCK (2)` when unlocked.
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(va, &encode_flock(128, 1, 0x1234_5678, F_WRLCK, SEEK_SET as i16))
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd1, F_OFD_GETLK, va), &mut stats)),
        0
    );
    let (_, _, _, l_type, _) = decode_flock(&proc_a.task.vm.lock().read_user_bytes(va, 24).unwrap());
    assert_eq!(l_type, F_UNLCK);

    // 2. Exclusive DMS lock on `fd1`: `dup(fd1)` shares ownership, independent `fd2` conflicts.
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(va, &encode_flock(128, 1, 0, F_WRLCK, SEEK_SET as i16))
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd1, F_OFD_SETLK, va), &mut stats)),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd1_dup, F_OFD_SETLK, va), &mut stats)),
        0
    );
    expect_err(
        router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd2, F_OFD_SETLK, va), &mut stats),
        Errno::Eagain,
    );
    expect_err(
        router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd2, F_OFD_SETLKWTIMEOUT, va), &mut stats),
        Errno::Etimedout,
    );

    // 3. `F_OFD_GETLK` reports `l_pid = -1`; `F_OFD_GETLKPID`/`F_GETLKPID` filter by PID.
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd2, F_OFD_GETLK, va), &mut stats)),
        0
    );
    assert_eq!(
        decode_flock(&proc_a.task.vm.lock().read_user_bytes(va, 24).unwrap()),
        (128, 1, -1, F_WRLCK, SEEK_SET as i16)
    );

    for cmd in [F_OFD_GETLKPID, F_GETLKPID] {
        proc_b
            .task
            .vm
            .lock()
            .write_user_bytes(va, &encode_flock(128, 1, proc_a.pid as i32, F_RDLCK, SEEK_SET as i16))
            .unwrap();
        assert_eq!(
            expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, fd_b, cmd, va), &mut stats)),
            0
        );
        assert_eq!(
            decode_flock(&proc_b.task.vm.lock().read_user_bytes(va, 24).unwrap()),
            (128, 1, proc_a.pid as i32, F_WRLCK, SEEK_SET as i16)
        );

        proc_b
            .task
            .vm
            .lock()
            .write_user_bytes(va, &encode_flock(128, 1, proc_b.pid as i32, F_RDLCK, SEEK_SET as i16))
            .unwrap();
        assert_eq!(
            expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, fd_b, cmd, va), &mut stats)),
            0
        );
        assert_eq!(
            decode_flock(&proc_b.task.vm.lock().read_user_bytes(va, 24).unwrap()).3,
            F_UNLCK
        );
    }

    // 4. Closing both `fd1` and `fd1_dup` drops last `OpenFile` ref -> `fd2` acquires immediately.
    proc_a.fds.lock().close(fd1 as i32).unwrap();
    expect_err(
        router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd2, F_OFD_SETLK, va), &mut stats),
        Errno::Eagain,
    );
    proc_a.fds.lock().close(fd1_dup as i32).unwrap();
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(va, &encode_flock(128, 1, 0, F_WRLCK, SEEK_SET as i16))
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, fd2, F_OFD_SETLK, va), &mut stats)),
        0
    );
}
