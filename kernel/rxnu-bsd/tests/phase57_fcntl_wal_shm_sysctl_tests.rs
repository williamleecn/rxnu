//! Phase LVII (`M281b` + `M284`, `v56.0.0` GA — 100% macOS 26.7.3 Tahoe):
//! Host Integration & Verification Suite for:
//! 1. Darwin 24-byte `struct flock` POSIX Advisory Byte-Range Record Locking
//!    (`F_GETLK = 7`, `F_SETLK = 8`, `F_SETLKW = 9`, `F_SETLKWTIMEOUT = 10`) & SQLite3 WAL (`120..128`).
//! 2. `64 MiB` (`0x0400_0000`) Lock-Free/Lazy POSIX `shm_open` (`instlogd` `ftruncate` + `mmap`).
//! 3. `sysctl([CTL_USER = 8, USER_CS_PATH = 1])` (`confstr(_CS_PATH, ...)`).
//! 4. Shared `fileport` (`#430 fileport_makeport` / `#431 fileport_makefd`) `OpenFile` (`fileglob`) cursor.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::fileport_mknod::TrackedFileportKObject;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    MAP_SHARED, SYS_CLOSE, SYS_FCNTL, SYS_FCNTL_NOCANCEL, SYS_FILEPORT_MAKEFD,
    SYS_FILEPORT_MAKEPORT, SYS_FSTAT64, SYS_FTRUNCATE, SYS_LSEEK, SYS_MMAP, SYS_READ,
    SYS_SHM_OPEN, SYS_SHM_UNLINK, SYS_SYSCTL, SYS_WRITE, SyscallStats, XnuSyscallRouter,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs::consts::{O_CREAT, O_RDONLY, O_RDWR, O_WRONLY, SEEK_CUR, SEEK_END, SEEK_SET};
use rxnu_bsd::vfs::posix_shm::MAX_POSIX_SHM_BYTES;
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::{KernelObject, PortName};
use rxnu_mig_iokit::IokitMigServer;

const F_GETLK: u64 = 7;
const F_SETLK: u64 = 8;
const F_SETLKW: u64 = 9;
const F_SETLKWTIMEOUT: u64 = 10;

const F_RDLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const F_WRLCK: i16 = 3;

const CTL_USER: i32 = 8;
const USER_CS_PATH: i32 = 1;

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
    let ro_fd = proc.fds.lock().open("/tmp/p57_val/wal.db", O_RDONLY).unwrap() as u64;
    let wo_fd = proc.fds.lock().open("/tmp/p57_val/wal.db", O_WRONLY).unwrap() as u64;

    // 1. Bad FD -> EBADF; null or unmapped `flock` pointer -> EFAULT.
    expect_err(
        router.dispatch(&proc, &bsd_frame(SYS_FCNTL, 999, F_SETLK, scratch_va, 0, 0, 0), &mut stats),
        Errno::Ebadf,
    );
    expect_err(
        router.dispatch(&proc, &bsd_frame(SYS_FCNTL, rw_fd, F_SETLK, 0, 0, 0, 0), &mut stats),
        Errno::Efault,
    );
    expect_err(
        router.dispatch(&proc, &bsd_frame(SYS_FCNTL, rw_fd, F_GETLK, 0x7000_0000, 0, 0, 0), &mut stats),
        Errno::Efault,
    );

    // 2. F_WRLCK on read-only FD -> EBADF; F_RDLCK on write-only FD -> EBADF;
    //    F_GETLK with F_WRLCK on read-only FD succeeds (`unixCheckReservedLock` in SQLite3).
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch_va, &encode_flock(120, 8, 0, F_WRLCK, SEEK_SET as i16))
        .unwrap();
    expect_err(
        router.dispatch(&proc, &bsd_frame(SYS_FCNTL, ro_fd, F_SETLK, scratch_va, 0, 0, 0), &mut stats),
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
        .write_user_bytes(scratch_va, &encode_flock(120, 8, 0, F_RDLCK, SEEK_SET as i16))
        .unwrap();
    expect_err(
        router.dispatch(&proc, &bsd_frame(SYS_FCNTL, wo_fd, F_SETLK, scratch_va, 0, 0, 0), &mut stats),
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
        proc.task.vm.lock().write_user_bytes(scratch_va, &bad).unwrap();
        expect_err(
            router.dispatch(&proc, &bsd_frame(SYS_FCNTL, rw_fd, F_SETLK, scratch_va, 0, 0, 0), &mut stats),
            Errno::Einval,
        );
    }

    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch_va, &encode_flock(0, 8, 0, F_UNLCK, SEEK_SET as i16))
        .unwrap();
    expect_err(
        router.dispatch(&proc, &bsd_frame(SYS_FCNTL, rw_fd, F_GETLK, scratch_va, 0, 0, 0), &mut stats),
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
        .write_user_bytes(scratch_va, &encode_flock(-8, 0, 0, F_WRLCK, SEEK_END as i16))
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

#[test]
fn test_p57_02_sqlite3_wal_lock_sequences_split_coalesce_and_exited_pid_cleanup() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/p57_sqlite").unwrap();
    vfs.insert_file_with_mode("/tmp/p57_sqlite/app.db", 0o100644, vec![0u8; 4096])
        .unwrap();
    vfs.insert_file_with_mode("/tmp/p57_sqlite/app.db-shm", 0o100644, vec![0u8; 32768])
        .unwrap();

    let router = new_router();
    let mut stats = SyscallStats::default();
    let proc_a = BsdProcess::spawn_new(5711, 501, Arc::clone(&vfs), false);
    let proc_b = BsdProcess::spawn_new(5712, 501, Arc::clone(&vfs), false);

    let va = 0x3200_0000u64;
    for p in [&proc_a, &proc_b] {
        p.task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(va, false, true, 4096, 0, VmProt::RW)
            .unwrap();
    }

    let shm_a = proc_a.fds.lock().open("/tmp/p57_sqlite/app.db-shm", O_RDWR).unwrap() as u64;
    let shm_b = proc_b.fds.lock().open("/tmp/p57_sqlite/app.db-shm", O_RDWR).unwrap() as u64;

    // 1. SQLite WAL DMS byte (128, len 1): shared `F_RDLCK` held concurrently by `proc_a` & `proc_b`.
    let dms_rd = encode_flock(128, 1, 0, F_RDLCK, SEEK_SET as i16);
    proc_a.task.vm.lock().write_user_bytes(va, &dms_rd).unwrap();
    proc_b.task.vm.lock().write_user_bytes(va, &dms_rd).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, shm_a, F_SETLK, va, 0, 0, 0), &mut stats)),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, shm_b, F_SETLK, va, 0, 0, 0), &mut stats)),
        0
    );

    // 2. `proc_a` acquires exclusive WAL locks on `120..123` (`WAL_WRITE_LOCK`, `WAL_CKPT_LOCK`, `WAL_RECOVER_LOCK`)
    //    in two adjacent pieces (`120, len 1` + `121, len 2`) -> coalesced into `[120, 123)`!
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(va, &encode_flock(120, 1, 0, F_WRLCK, SEEK_SET as i16))
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, shm_a, F_SETLK, va, 0, 0, 0), &mut stats)),
        0
    );
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(va, &encode_flock(121, 2, 0, F_WRLCK, SEEK_SET as i16))
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, shm_a, F_SETLK, va, 0, 0, 0), &mut stats)),
        0
    );

    // 3. `proc_b` attempts `F_SETLK` (`EAGAIN`) and `F_SETLKWTIMEOUT` (`ETIMEDOUT`) on `120..128`,
    //    and inspects conflict via `F_GETLK` (sees coalesced `l_start=120, l_len=3, l_pid=5711, F_WRLCK`).
    proc_b
        .task
        .vm
        .lock()
        .write_user_bytes(va, &encode_flock(120, 8, 0, F_WRLCK, SEEK_SET as i16))
        .unwrap();
    expect_err(
        router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, shm_b, F_SETLK, va, 0, 0, 0), &mut stats),
        Errno::Eagain,
    );
    expect_err(
        router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, shm_b, F_SETLKWTIMEOUT, va, 0, 0, 0), &mut stats),
        Errno::Etimedout,
    );
    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, shm_b, F_GETLK, va, 0, 0, 0), &mut stats)),
        0
    );
    let (c_start, c_len, c_pid, c_type, c_whence) =
        decode_flock(&proc_b.task.vm.lock().read_user_bytes(va, 24).unwrap());
    assert_eq!(
        (c_start, c_len, c_pid, c_type, c_whence),
        (120, 3, proc_a.pid as i32, F_WRLCK, SEEK_SET as i16)
    );

    // 4. `proc_a` punches a 1-byte hole in the middle (`121, len 1` -> `F_UNLCK`), allowing `proc_b`
    //    to lock byte `121` exclusively while bytes `120` and `122` remain owned by `proc_a`!
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(va, &encode_flock(121, 1, 0, F_UNLCK, SEEK_SET as i16))
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_FCNTL, shm_a, F_SETLK, va, 0, 0, 0), &mut stats)),
        0
    );

    proc_b
        .task
        .vm
        .lock()
        .write_user_bytes(va, &encode_flock(121, 1, 0, F_WRLCK, SEEK_SET as i16))
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, shm_b, F_SETLK, va, 0, 0, 0), &mut stats)),
        0
    );
    proc_b
        .task
        .vm
        .lock()
        .write_user_bytes(va, &encode_flock(122, 1, 0, F_WRLCK, SEEK_SET as i16))
        .unwrap();
    expect_err(
        router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, shm_b, F_SETLK, va, 0, 0, 0), &mut stats),
        Errno::Eagain,
    );

    // 5. Stale exited PID reclamation: `proc_a` exits without calling `F_UNLCK` (while `proc_a` Arc is
    //    still alive in host memory!). `proc_b` immediately acquires `F_WRLCK` on `120..128`!
    vfs.record_child_exit_for_proc(proc_a.pid, proc_a.ppid, proc_a.pid, proc_a.uid, 0);
    proc_b
        .task
        .vm
        .lock()
        .write_user_bytes(va, &encode_flock(120, 8, 0, F_WRLCK, SEEK_SET as i16))
        .unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_FCNTL, shm_b, F_SETLK, va, 0, 0, 0), &mut stats)),
        0
    );
}

#[test]
fn test_p57_03_posix_shm_64mib_instlogd_lazy_ftruncate_and_lock_free_mmap() {
    assert_eq!(MAX_POSIX_SHM_BYTES, 64 * 1024 * 1024);
    let len_64m: usize = 0x0400_0000; // 64 MiB (`instlogd`)

    let vfs = RamFs::new(false);
    let router = new_router();
    let mut stats = SyscallStats::default();
    let proc_a = BsdProcess::spawn_new(5721, 0, Arc::clone(&vfs), false);
    let proc_b = BsdProcess::spawn_new(5722, 0, Arc::clone(&vfs), false);

    let va = 0x3300_0000u64;
    for p in [&proc_a, &proc_b] {
        p.task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(va, false, true, 4096, 0, VmProt::RW)
            .unwrap();
        p.task
            .vm
            .lock()
            .write_user_bytes(va, b"/apple.instlogd.p57\0")
            .unwrap();
    }

    let shm_fd_a = expect_ok(router.dispatch(
        &proc_a,
        &bsd_frame(SYS_SHM_OPEN, va, (O_CREAT | O_RDWR) as u64, 0o600, 0, 0, 0),
        &mut stats,
    )) as u64;
    let shm_fd_b = expect_ok(router.dispatch(
        &proc_b,
        &bsd_frame(SYS_SHM_OPEN, va, O_RDWR as u64, 0, 0, 0, 0),
        &mut stats,
    )) as u64;

    // > 64 MiB must return EFBIG, while 64 MiB (`0x0400_0000`) succeeds lazily via `ftruncate`.
    let (shm_obj, _) = proc_a.fds.lock().get_posix_shm(shm_fd_a as i32).unwrap();
    assert_eq!(shm_obj.resize(MAX_POSIX_SHM_BYTES + 4096, false), Err(Errno::Efbig));

    assert_eq!(
        expect_ok(router.dispatch(
            &proc_a,
            &bsd_frame(SYS_FTRUNCATE, shm_fd_a, len_64m as u64, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(
            &proc_a,
            &bsd_frame(SYS_FSTAT64, shm_fd_a, va + 256, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let st_bytes = proc_a.task.vm.lock().read_user_bytes(va + 256, 144).unwrap();
    let st_size = i64::from_le_bytes(st_bytes[96..104].try_into().unwrap());
    assert_eq!(st_size, len_64m as i64);

    // Map full `64 MiB` (`0x0400_0000`) with `PROT_READ | PROT_WRITE` (0x3) & `MAP_SHARED` across both processes!
    let map_va_a = expect_ok(router.dispatch(
        &proc_a,
        &bsd_frame(SYS_MMAP, 0, len_64m as u64, 0x3, MAP_SHARED as u64, shm_fd_a, 0),
        &mut stats,
    )) as u64;
    let map_va_b = expect_ok(router.dispatch(
        &proc_b,
        &bsd_frame(SYS_MMAP, 0, len_64m as u64, 0x3, MAP_SHARED as u64, shm_fd_b, 0),
        &mut stats,
    )) as u64;

    let head_tag = b"INSTLOGD_64M_HDR";
    let tail_off = (len_64m - 16) as u64;
    let tail_tag = b"INSTLOGD_64M_END";
    proc_a.task.vm.lock().write_user_bytes(map_va_a, head_tag).unwrap();
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(map_va_a + tail_off, tail_tag)
        .unwrap();

    assert_eq!(proc_b.task.vm.lock().read_user_bytes(map_va_b, 16).unwrap(), head_tag);
    assert_eq!(
        proc_b.task.vm.lock().read_user_bytes(map_va_b + tail_off, 16).unwrap(),
        tail_tag
    );

    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_CLOSE, shm_fd_a, 0, 0, 0, 0, 0), &mut stats)),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_CLOSE, shm_fd_b, 0, 0, 0, 0, 0), &mut stats)),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_SHM_UNLINK, va, 0, 0, 0, 0, 0), &mut stats)),
        0
    );
}

#[test]
fn test_p57_04_sysctl_ctl_user_cs_path_size_probe_and_copyout() {
    let vfs = RamFs::new(false);
    let router = new_router();
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(5731, 501, Arc::clone(&vfs), false);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3400_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let (mib_va, len_va, buf_va) = (va, va + 32, va + 64);

    let expected = b"/usr/bin:/bin:/usr/sbin:/sbin\0";
    assert_eq!(expected.len(), 30);

    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[CTL_USER.to_le_bytes(), USER_CS_PATH.to_le_bytes()].concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &0u64.to_le_bytes()).unwrap();
    }

    // 1. Size probe (`oldp == 0`) writes `30` to `*oldlenp` and returns `0`.
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, 0, len_va, 0, 0), &mut stats)),
        0
    );
    let probed_len = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    );
    assert_eq!(probed_len, 30);

    // 2. Undersized buffer (`cap = 8`) returns `ENOMEM` and still reports `30` in `*oldlenp`.
    proc.task.vm.lock().write_user_bytes(len_va, &8u64.to_le_bytes()).unwrap();
    expect_err(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, buf_va, len_va, 0, 0), &mut stats),
        Errno::Enomem,
    );

    // 3. Full copyout (`cap = 64`) writes `b"/usr/bin:/bin:/usr/sbin:/sbin\0"` and `*oldlenp = 30`.
    proc.task.vm.lock().write_user_bytes(len_va, &64u64.to_le_bytes()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, buf_va, len_va, 0, 0), &mut stats)),
        0
    );
    let copied = proc.task.vm.lock().read_user_bytes(buf_va, 30).unwrap();
    assert_eq!(copied.as_slice(), expected);
    let out_len = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    );
    assert_eq!(out_len, 30);
}

#[test]
fn test_p57_05_shared_fileport_cursor_across_processes() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/p57_fp").unwrap();
    vfs.insert_file_with_mode("/tmp/p57_fp/stream.log", 0o100644, b"0123456789ABCDEF".to_vec())
        .unwrap();

    let router = new_router();
    let mut stats = SyscallStats::default();
    let proc_a = BsdProcess::spawn_new(5741, 501, Arc::clone(&vfs), false);
    let proc_b = BsdProcess::spawn_new(5742, 501, Arc::clone(&vfs), false);

    let va = 0x3500_0000u64;
    for p in [&proc_a, &proc_b] {
        p.task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(va, false, true, 4096, 0, VmProt::RW)
            .unwrap();
    }

    let fd_a = proc_a.fds.lock().open("/tmp/p57_fp/stream.log", O_RDWR).unwrap() as u64;

    // Export `fd_a` as a Mach `fileport`, transfer the send right to `proc_b`, and reconstitute `fd_b`.
    assert_eq!(
        expect_ok(router.dispatch(
            &proc_a,
            &bsd_frame(SYS_FILEPORT_MAKEPORT, fd_a, va, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let port_a = u32::from_le_bytes(
        proc_a.task.vm.lock().read_user_bytes(va, 4).unwrap().try_into().unwrap(),
    );
    let ipc_port = proc_a.task.ipc.lock().lookup_receive_or_send(PortName(port_a)).unwrap();
    let port_b = proc_b
        .task
        .ipc
        .lock()
        .insert_send_right(Arc::clone(&ipc_port))
        .unwrap()
        .raw();

    let fd_b = expect_ok(router.dispatch(
        &proc_b,
        &bsd_frame(SYS_FILEPORT_MAKEFD, port_b as u64, 0, 0, 0, 0, 0),
        &mut stats,
    )) as u64;

    // Verify `TrackedFileportKObject` shares the exact `Arc<OpenFile>` (`fileglob`) with both FDs.
    let KernelObject::IoService(ref kobj) = *ipc_port.kobject() else {
        panic!("expected fileport kobject");
    };
    let fp_kobj = kobj.as_any().downcast_ref::<TrackedFileportKObject>().unwrap();
    let ent_a = proc_a.fds.lock().clone_fd_entry(fd_a as i32).unwrap();
    let ent_b = proc_b.fds.lock().clone_fd_entry(fd_b as i32).unwrap();
    assert!(fp_kobj.shares_open_file(&ent_a));
    assert!(fp_kobj.shares_open_file(&ent_b));

    // Read 6 bytes in `proc_a` -> advances shared cursor to 6; next 6-byte read in `proc_b` reads `"6789AB"`!
    assert_eq!(
        expect_ok(router.dispatch(&proc_a, &bsd_frame(SYS_READ, fd_a, va + 64, 6, 0, 0, 0), &mut stats)),
        6
    );
    assert_eq!(fp_kobj.shared_offset(), 6);
    assert_eq!(proc_a.task.vm.lock().read_user_bytes(va + 64, 6).unwrap(), b"012345");

    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_READ, fd_b, va + 64, 6, 0, 0, 0), &mut stats)),
        6
    );
    assert_eq!(fp_kobj.shared_offset(), 12);
    assert_eq!(proc_b.task.vm.lock().read_user_bytes(va + 64, 6).unwrap(), b"6789AB");

    // `write` in `proc_b` advances shared cursor to 16; `lseek(SEEK_CUR, 0)` in `proc_a` observes 16!
    proc_b.task.vm.lock().write_user_bytes(va + 128, b"wxyz").unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc_b, &bsd_frame(SYS_WRITE, fd_b, va + 128, 4, 0, 0, 0), &mut stats)),
        4
    );
    assert_eq!(
        expect_ok(router.dispatch(
            &proc_a,
            &bsd_frame(SYS_LSEEK, fd_a, 0, SEEK_CUR as u64, 0, 0, 0),
            &mut stats,
        )),
        16
    );
}
