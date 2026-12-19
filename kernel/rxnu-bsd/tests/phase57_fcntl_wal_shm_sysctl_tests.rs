#![forbid(unsafe_code)]

//! Phase LVII (`M281b` + `M284`, `v56.0.0` GA — 100% macOS 26.7.3 Tahoe) Part 1 (`01..02`):
//! Darwin 24-byte `struct flock` POSIX Advisory Byte-Range Record Locking
//! (`F_GETLK = 7`, `F_SETLK = 8`, `F_SETLKW = 9`, `F_SETLKWTIMEOUT = 10`) & SQLite3 WAL (`120..128`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SYS_FCNTL, SYS_FCNTL_NOCANCEL, SYS_LSEEK, SyscallStats, XnuSyscallRouter,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs::consts::{O_RDONLY, O_RDWR, O_WRONLY, SEEK_CUR, SEEK_END, SEEK_SET};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const F_GETLK: u64 = 7;
const F_SETLK: u64 = 8;
const F_SETLKW: u64 = 9;

const F_RDLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const F_WRLCK: i16 = 3;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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
fn test_p57_01_fcntl_flock_validation_efault_einval_ebadf_and_whence_ranges() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/p57_val").unwrap();
    vfs.insert_file_with_mode("/tmp/p57_val/wal.db", 0o100644, vec![0xAA; 256])
        .unwrap();

    let router = new_router();
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(5701, 501, Arc::clone(&vfs), false);

    let scratch_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3100_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let rw_fd = proc.fds.lock().open("/tmp/p57_val/wal.db", O_RDWR).unwrap() as u64;
    let ro_fd = proc
        .fds
        .lock()
        .open("/tmp/p57_val/wal.db", O_RDONLY)
        .unwrap() as u64;
    let wo_fd = proc
        .fds
        .lock()
        .open("/tmp/p57_val/wal.db", O_WRONLY)
        .unwrap() as u64;

    // 1. Bad FD -> EBADF; null or unmapped `flock` pointer -> EFAULT.
    expect_err(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, 999, F_SETLK, scratch_va, 0, 0, 0),
            &mut stats,
        ),
        Errno::Ebadf,
    );
    expect_err(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, rw_fd, F_SETLK, 0, 0, 0, 0),
            &mut stats,
        ),
        Errno::Efault,
    );
    expect_err(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, rw_fd, F_GETLK, 0x7000_0000, 0, 0, 0),
            &mut stats,
        ),
        Errno::Efault,
    );

    // 2. F_WRLCK on read-only FD -> EBADF; F_RDLCK on write-only FD -> EBADF;
    //    F_GETLK with F_WRLCK on read-only FD succeeds (`unixCheckReservedLock` in SQLite3).
    proc.task
        .vm
        .lock()
        .write_user_bytes(
            scratch_va,
            &encode_flock(120, 8, 0, F_WRLCK, SEEK_SET as i16),
        )
        .unwrap();
    expect_err(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, ro_fd, F_SETLK, scratch_va, 0, 0, 0),
            &mut stats,
        ),
        Errno::Ebadf,
    );
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, ro_fd, F_GETLK, scratch_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let (_, _, _, out_type, _) =
        decode_flock(&proc.task.vm.lock().read_user_bytes(scratch_va, 24).unwrap());
    assert_eq!(out_type, F_UNLCK);

    proc.task
        .vm
        .lock()
        .write_user_bytes(
            scratch_va,
            &encode_flock(120, 8, 0, F_RDLCK, SEEK_SET as i16),
        )
        .unwrap();
    expect_err(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, wo_fd, F_SETLK, scratch_va, 0, 0, 0),
            &mut stats,
        ),
        Errno::Ebadf,
    );

    // 3. Invalid `l_type` (0, 99, or F_UNLCK on F_GETLK), invalid `l_whence`, or negative start -> EINVAL.
    for bad in [
        encode_flock(0, 8, 0, 0, SEEK_SET as i16),
        encode_flock(0, 8, 0, 99, SEEK_SET as i16),
        encode_flock(-4, 8, 0, F_WRLCK, SEEK_SET as i16),
        encode_flock(-300, 8, 0, F_WRLCK, SEEK_END as i16),
        encode_flock(0, 8, 0, F_WRLCK, 7),
    ] {
        proc.task
            .vm
            .lock()
            .write_user_bytes(scratch_va, &bad)
            .unwrap();
        expect_err(
            router.dispatch(
                &proc,
                &bsd_frame(SYS_FCNTL, rw_fd, F_SETLK, scratch_va, 0, 0, 0),
                &mut stats,
            ),
            Errno::Einval,
        );
    }

    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch_va, &encode_flock(0, 8, 0, F_UNLCK, SEEK_SET as i16))
        .unwrap();
    expect_err(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, rw_fd, F_GETLK, scratch_va, 0, 0, 0),
            &mut stats,
        ),
        Errno::Einval,
    );

    // 4. `SEEK_CUR` & `SEEK_END` relative locks and `l_len == 0` (to EOF) work cleanly.
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_LSEEK, rw_fd, 120, SEEK_SET as u64, 0, 0, 0),
            &mut stats,
        )),
        120
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch_va, &encode_flock(0, 8, 0, F_WRLCK, SEEK_CUR as i16))
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL_NOCANCEL, rw_fd, F_SETLKW, scratch_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(
            scratch_va,
            &encode_flock(-8, 0, 0, F_WRLCK, SEEK_END as i16),
        )
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_FCNTL, rw_fd, F_SETLK, scratch_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
}
