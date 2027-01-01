#![forbid(unsafe_code)]

//! Wave 18 Track 3 Integration Tests:
//! - `ptrace.h` (`PT_FIRSTMACH`), `shm.h` (`SHM_R`, `SHM_W`), and `persona.h` (`PERSONA_TYPE_MAX`,
//!   `PERSONA_ID_NONE`, `PERSONA_MGMT_ENTITLEMENT`) final zero-gap Darwin 25 parity constants.
//! - 32-shard 64B-aligned `IrqRwLock` `AdvisoryLockShard` with zero-lock empty `F_GETLK` /
//!   `F_OFD_GETLK` / `F_UNLCK` fast-path and concurrent shared `.read()` conflict detection.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::coalition_persona_consts::{
    KPERSONA_INFO_V1_SIZE, KPERSONA_INFO_V2_SIZE, PERSONA_DEFAULT, PERSONA_ENTERPRISE,
    PERSONA_GUEST, PERSONA_ID_NONE, PERSONA_INFO_V1, PERSONA_INFO_V2, PERSONA_INVALID,
    PERSONA_MANAGED, PERSONA_MGMT_ENTITLEMENT, PERSONA_OP_ALLOC, PERSONA_OP_DEALLOC,
    PERSONA_OP_FIND, PERSONA_OP_FIND_BY_TYPE, PERSONA_OP_GET, PERSONA_OP_GETPATH, PERSONA_OP_INFO,
    PERSONA_OP_PALLOC, PERSONA_OP_PIDINFO, PERSONA_PRIV, PERSONA_SYSTEM, PERSONA_SYSTEM_PROXY,
    PERSONA_SYS_EXT, PERSONA_TYPE_MAX,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_exc_consts::{
    PT_ATTACH, PT_ATTACHEXC, PT_CONTINUE, PT_DENY_ATTACH, PT_DETACH, PT_FIRSTMACH, PT_FORCEQUOTA,
    PT_KILL, PT_READ_D, PT_READ_I, PT_READ_U, PT_SIGEXC, PT_STEP, PT_THUPDATE, PT_TRACE_ME,
    PT_WRITE_D, PT_WRITE_I, PT_WRITE_U,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_FCNTL};
use rxnu_bsd::sysv_shm_consts::{IPC_R, IPC_W, SHMLBA, SHM_R, SHM_RDONLY, SHM_RND, SHM_W};
use rxnu_bsd::vfs::consts::{O_CREAT, O_RDWR};
use rxnu_bsd::vfs::RamFs;
use rio_kit::IoRegistry;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mig_iokit::IokitMigServer;

const F_GETLK_DARWIN: i32 = 7;
const F_SETLK_DARWIN: i32 = 8;
const F_OFD_SETLK_DARWIN: i32 = 90;
const F_OFD_GETLK_DARWIN: i32 = 92;

const F_RDLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const F_WRLCK: i16 = 3;
const SEEK_SET: i16 = 0;

const DARWIN_FLOCK_WIRE_LEN: usize = 24;

static TEST_SERIAL: Mutex<()> = Mutex::new(());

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

fn new_router_and_vfs() -> (Arc<XnuSyscallRouter>, Arc<RamFs>) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    vfs.enable_data_volume_firmlinks();
    (router, vfs)
}

fn spawn_proc_with_scratch(pid: u32, vfs: Arc<RamFs>) -> (Arc<BsdProcess>, u64) {
    let proc = BsdProcess::spawn_new(pid, 0, vfs, false);
    let scratch = proc
        .task
        .vm
        .lock()
        .alloc_user_rw_buffer(0x4000)
        .expect("alloc scratch");
    (proc, scratch)
}

fn encode_flock(l_start: i64, l_len: i64, l_pid: i32, l_type: i16, l_whence: i16) -> [u8; DARWIN_FLOCK_WIRE_LEN] {
    let mut buf = [0u8; DARWIN_FLOCK_WIRE_LEN];
    buf[0..8].copy_from_slice(&l_start.to_le_bytes());
    buf[8..16].copy_from_slice(&l_len.to_le_bytes());
    buf[16..20].copy_from_slice(&l_pid.to_le_bytes());
    buf[20..22].copy_from_slice(&l_type.to_le_bytes());
    buf[22..24].copy_from_slice(&l_whence.to_le_bytes());
    buf
}

fn decode_flock(buf: &[u8]) -> (i64, i64, i32, i16, i16) {
    let l_start = i64::from_le_bytes(buf[0..8].try_into().unwrap());
    let l_len = i64::from_le_bytes(buf[8..16].try_into().unwrap());
    let l_pid = i32::from_le_bytes(buf[16..20].try_into().unwrap());
    let l_type = i16::from_le_bytes(buf[20..22].try_into().unwrap());
    let l_whence = i16::from_le_bytes(buf[22..24].try_into().unwrap());
    (l_start, l_len, l_pid, l_type, l_whence)
}

fn fcntl_flock(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    scratch: u64,
    fd: i32,
    cmd: i32,
    flock: (i64, i64, i32, i16, i16),
) -> Result<(i64, i64, i32, i16, i16), i64> {
    let wire = encode_flock(flock.0, flock.1, flock.2, flock.3, flock.4);
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch, &wire)
        .expect("write flock");
    let mut stats = SyscallStats::default();
    let frame = bsd_frame(SYS_FCNTL, fd as u64, cmd as u64, scratch);
    match router.dispatch(proc, &frame, &mut stats) {
        SyscallAction::ReturnToUser(0) => {
            let out = proc
                .task
                .vm
                .lock()
                .read_user_bytes(scratch, DARWIN_FLOCK_WIRE_LEN)
                .expect("read flock");
            Ok(decode_flock(&out))
        }
        SyscallAction::ReturnBsdError(code) => Err(code as i64),
        SyscallAction::ReturnToUser(err) => Err(err),
        other => panic!("unexpected syscall action: {:?}", other),
    }
}

fn rw_deltas(before: &LockStatSnapshot, after: &LockStatSnapshot) -> (u64, u64) {
    let rw_read = after.rw_read_fast.saturating_sub(before.rw_read_fast)
        + after.rw_read_contended.saturating_sub(before.rw_read_contended);
    let rw_write = after.rw_write_fast.saturating_sub(before.rw_write_fast)
        + after.rw_write_contended.saturating_sub(before.rw_write_contended);
    (rw_read, rw_write)
}

#[test]
fn test_w18_01_ptrace_shm_persona_constants_zero_gap() {
    assert_eq!(PT_TRACE_ME, 0);
    assert_eq!(PT_READ_I, 1);
    assert_eq!(PT_READ_D, 2);
    assert_eq!(PT_READ_U, 3);
    assert_eq!(PT_WRITE_I, 4);
    assert_eq!(PT_WRITE_D, 5);
    assert_eq!(PT_WRITE_U, 6);
    assert_eq!(PT_CONTINUE, 7);
    assert_eq!(PT_KILL, 8);
    assert_eq!(PT_STEP, 9);
    assert_eq!(PT_ATTACH, 10);
    assert_eq!(PT_DETACH, 11);
    assert_eq!(PT_SIGEXC, 12);
    assert_eq!(PT_THUPDATE, 13);
    assert_eq!(PT_ATTACHEXC, 14);
    assert_eq!(PT_FORCEQUOTA, 30);
    assert_eq!(PT_DENY_ATTACH, 31);
    assert_eq!(PT_FIRSTMACH, 32);

    assert_eq!(SHM_R, IPC_R);
    assert_eq!(SHM_W, IPC_W);
    assert_eq!(SHM_R, 0o00400);
    assert_eq!(SHM_W, 0o00200);
    assert_eq!(SHM_RDONLY, 0o10000);
    assert_eq!(SHM_RND, 0o20000);
    assert_eq!(SHMLBA, 4096);

    assert_eq!(PERSONA_INVALID, 0);
    assert_eq!(PERSONA_GUEST, 1);
    assert_eq!(PERSONA_MANAGED, 2);
    assert_eq!(PERSONA_PRIV, 3);
    assert_eq!(PERSONA_SYSTEM, 4);
    assert_eq!(PERSONA_DEFAULT, 5);
    assert_eq!(PERSONA_SYSTEM_PROXY, 6);
    assert_eq!(PERSONA_SYS_EXT, 7);
    assert_eq!(PERSONA_ENTERPRISE, 8);
    assert_eq!(PERSONA_TYPE_MAX, PERSONA_ENTERPRISE);
    assert_eq!(PERSONA_ID_NONE, u32::MAX);
    assert_eq!(PERSONA_INFO_V1, 1);
    assert_eq!(PERSONA_INFO_V2, 2);
    assert_eq!(KPERSONA_INFO_V1_SIZE, 344);
    assert_eq!(KPERSONA_INFO_V2_SIZE, 348);
    assert_eq!(PERSONA_OP_ALLOC, 1);
    assert_eq!(PERSONA_OP_PALLOC, 2);
    assert_eq!(PERSONA_OP_DEALLOC, 3);
    assert_eq!(PERSONA_OP_GET, 4);
    assert_eq!(PERSONA_OP_INFO, 5);
    assert_eq!(PERSONA_OP_PIDINFO, 6);
    assert_eq!(PERSONA_OP_FIND, 7);
    assert_eq!(PERSONA_OP_GETPATH, 8);
    assert_eq!(PERSONA_OP_FIND_BY_TYPE, 9);
    assert_eq!(PERSONA_MGMT_ENTITLEMENT, "com.apple.private.persona-mgmt");
}

#[test]
fn test_w18_02_empty_getlk_ofd_getlk_and_unlock_zero_shard_lock() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (router, vfs) = new_router_and_vfs();
    vfs.insert_file("/tmp/w18_empty.lock", b"0123456789abcdef".to_vec())
        .expect("seed file");
    let (proc, scratch) = spawn_proc_with_scratch(1801, vfs);
    let fd = proc
        .fds
        .lock()
        .open("/tmp/w18_empty.lock", O_RDWR | O_CREAT)
        .expect("open file");

    // Warm up VM/fd lookup path once before measuring lock stats delta
    let _ = fcntl_flock(&router, &proc, scratch, fd, F_GETLK_DARWIN, (0, 8, 0, F_WRLCK, SEEK_SET))
        .expect("warmup F_GETLK");

    let before = snapshot_lock_stats();
    let out_posix =
        fcntl_flock(&router, &proc, scratch, fd, F_GETLK_DARWIN, (0, 8, 0, F_WRLCK, SEEK_SET))
            .expect("empty F_GETLK");
    let out_ofd = fcntl_flock(
        &router,
        &proc,
        scratch,
        fd,
        F_OFD_GETLK_DARWIN,
        (0, 8, 0, F_RDLCK, SEEK_SET),
    )
    .expect("empty F_OFD_GETLK");
    let out_unlck =
        fcntl_flock(&router, &proc, scratch, fd, F_SETLK_DARWIN, (0, 8, 0, F_UNLCK, SEEK_SET))
            .expect("empty F_UNLCK");
    let after = snapshot_lock_stats();

    assert_eq!(out_posix.3, F_UNLCK);
    assert_eq!(out_ofd.3, F_UNLCK);
    assert_eq!(out_unlck.3, F_UNLCK);

    // Zero-lock empty fast-path must acquire 0 AdvisoryLockShard rw_write locks.
    let (_rw_read, rw_write) = rw_deltas(&before, &after);
    assert_eq!(rw_write, 0, "empty F_GETLK/F_OFD_GETLK/F_UNLCK must not take rw_write");
}

#[test]
fn test_w18_03_posix_setlk_getlk_conflict_and_release_restores_empty_fastpath() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (router, vfs) = new_router_and_vfs();
    vfs.insert_file("/tmp/w18_posix.lock", b"0123456789abcdef".to_vec())
        .expect("seed file");
    let (proc_a, scratch_a) = spawn_proc_with_scratch(1810, Arc::clone(&vfs));
    let (proc_b, scratch_b) = spawn_proc_with_scratch(1811, Arc::clone(&vfs));

    let fd_a = proc_a
        .fds
        .lock()
        .open("/tmp/w18_posix.lock", O_RDWR)
        .expect("open fd_a");
    let fd_b = proc_b
        .fds
        .lock()
        .open("/tmp/w18_posix.lock", O_RDWR)
        .expect("open fd_b");

    // Process A locks [4, 12) exclusively
    fcntl_flock(
        &router,
        &proc_a,
        scratch_a,
        fd_a,
        F_SETLK_DARWIN,
        (4, 8, 0, F_WRLCK, SEEK_SET),
    )
    .expect("A F_SETLK WRLCK");

    // Process B checks [6, 16) via F_GETLK and must see A's conflict
    let before_get = snapshot_lock_stats();
    let conflict = fcntl_flock(
        &router,
        &proc_b,
        scratch_b,
        fd_b,
        F_GETLK_DARWIN,
        (6, 10, 0, F_WRLCK, SEEK_SET),
    )
    .expect("B F_GETLK");
    let after_get = snapshot_lock_stats();
    assert_eq!(conflict, (4, 8, 1810, F_WRLCK, SEEK_SET));
    let (rw_read, rw_write) = rw_deltas(&before_get, &after_get);
    assert!(rw_read >= 1, "active F_GETLK must acquire shared rw_read");
    assert_eq!(rw_write, 0, "active F_GETLK must not acquire rw_write");

    // Process B conflicting F_SETLK fails with EAGAIN
    let err = fcntl_flock(
        &router,
        &proc_b,
        scratch_b,
        fd_b,
        F_SETLK_DARWIN,
        (6, 4, 0, F_WRLCK, SEEK_SET),
    )
    .expect_err("B conflicting F_SETLK should fail");
    assert_eq!(err, Errno::Eagain.code() as i64);

    // Process A unlocks [4, 12), returning ACTIVE_ADVISORY_LOCK_COUNT to 0
    fcntl_flock(
        &router,
        &proc_a,
        scratch_a,
        fd_a,
        F_SETLK_DARWIN,
        (4, 8, 0, F_UNLCK, SEEK_SET),
    )
    .expect("A F_UNLCK");

    let cleared = fcntl_flock(
        &router,
        &proc_b,
        scratch_b,
        fd_b,
        F_GETLK_DARWIN,
        (4, 8, 0, F_WRLCK, SEEK_SET),
    )
    .expect("B F_GETLK after unlock");
    assert_eq!(cleared.3, F_UNLCK);
}

#[test]
fn test_w18_04_ofd_setlk_getlk_conflict_and_unlock_per_open_file() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (router, vfs) = new_router_and_vfs();
    vfs.insert_file("/tmp/w18_ofd.lock", b"0123456789abcdef".to_vec())
        .expect("seed file");
    let (proc, scratch) = spawn_proc_with_scratch(1820, vfs);
    let fd1 = proc
        .fds
        .lock()
        .open("/tmp/w18_ofd.lock", O_RDWR)
        .expect("open fd1");
    let fd2 = proc
        .fds
        .lock()
        .open("/tmp/w18_ofd.lock", O_RDWR)
        .expect("open fd2");

    fcntl_flock(
        &router,
        &proc,
        scratch,
        fd1,
        F_OFD_SETLK_DARWIN,
        (0, 16, 0, F_WRLCK, SEEK_SET),
    )
    .expect("fd1 F_OFD_SETLK");

    let conflict = fcntl_flock(
        &router,
        &proc,
        scratch,
        fd2,
        F_OFD_GETLK_DARWIN,
        (0, 4, 0, F_RDLCK, SEEK_SET),
    )
    .expect("fd2 F_OFD_GETLK");
    assert_eq!(conflict, (0, 16, -1, F_WRLCK, SEEK_SET));

    let err = fcntl_flock(
        &router,
        &proc,
        scratch,
        fd2,
        F_OFD_SETLK_DARWIN,
        (0, 4, 0, F_WRLCK, SEEK_SET),
    )
    .expect_err("fd2 conflicting F_OFD_SETLK should fail");
    assert_eq!(err, Errno::Eagain.code() as i64);

    fcntl_flock(
        &router,
        &proc,
        scratch,
        fd1,
        F_OFD_SETLK_DARWIN,
        (0, 16, 0, F_UNLCK, SEEK_SET),
    )
    .expect("fd1 F_OFD_SETLK UNLCK");

    let cleared = fcntl_flock(
        &router,
        &proc,
        scratch,
        fd2,
        F_OFD_GETLK_DARWIN,
        (0, 4, 0, F_RDLCK, SEEK_SET),
    )
    .expect("fd2 F_OFD_GETLK after unlock");
    assert_eq!(cleared.3, F_UNLCK);
}

#[test]
fn test_w18_05_eight_thread_concurrent_getlk_shared_rwlock_read() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (router, vfs) = new_router_and_vfs();
    vfs.insert_file("/tmp/w18_smp.lock", b"0123456789abcdef".to_vec())
        .expect("seed file");
    let (owner, owner_scratch) = spawn_proc_with_scratch(1830, Arc::clone(&vfs));
    let owner_fd = owner
        .fds
        .lock()
        .open("/tmp/w18_smp.lock", O_RDWR)
        .expect("open owner_fd");

    fcntl_flock(
        &router,
        &owner,
        owner_scratch,
        owner_fd,
        F_SETLK_DARWIN,
        (0, 12, 0, F_WRLCK, SEEK_SET),
    )
    .expect("owner F_WRLCK");

    let readers: Vec<(Arc<BsdProcess>, u64, i32)> = (0..8)
        .map(|i| {
            let (p, sc) = spawn_proc_with_scratch(1840 + i, Arc::clone(&vfs));
            let fd = p
                .fds
                .lock()
                .open("/tmp/w18_smp.lock", O_RDWR)
                .expect("open reader fd");
            (p, sc, fd)
        })
        .collect();

    let barrier = Arc::new(Barrier::new(8));
    let before = Arc::new(Mutex::new(LockStatSnapshot::default()));
    let done_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let handles: Vec<_> = readers
        .into_iter()
        .map(|(p, sc, fd)| {
            let r = Arc::clone(&router);
            let b = Arc::clone(&barrier);
            let bf = Arc::clone(&before);
            let dc = Arc::clone(&done_count);
            thread::spawn(move || {
                // Warm up per-thread/per-process router state before measuring steady-state reads.
                let warm = fcntl_flock(
                    &r,
                    &p,
                    sc,
                    fd,
                    F_GETLK_DARWIN,
                    (2, 6, 0, F_WRLCK, SEEK_SET),
                )
                .expect("warmup F_GETLK");
                assert_eq!(warm, (0, 12, 1830, F_WRLCK, SEEK_SET));

                if b.wait().is_leader() {
                    *bf.lock().unwrap() = snapshot_lock_stats();
                }
                b.wait();
                for _ in 0..16 {
                    let out = fcntl_flock(
                        &r,
                        &p,
                        sc,
                        fd,
                        F_GETLK_DARWIN,
                        (2, 6, 0, F_WRLCK, SEEK_SET),
                    )
                    .expect("reader F_GETLK");
                    assert_eq!(out, (0, 12, 1830, F_WRLCK, SEEK_SET));
                }
                dc.fetch_add(1, std::sync::atomic::Ordering::Release);
            })
        })
        .collect();

    for h in handles {
        h.join().expect("reader thread join");
    }
    assert_eq!(done_count.load(std::sync::atomic::Ordering::Acquire), 8);
    let after = snapshot_lock_stats();
    let before_snap = *before.lock().unwrap();
    let (rw_read, rw_write) = rw_deltas(&before_snap, &after);
    assert!(rw_read >= 128, "expected >= 128 shared rw_read acquisitions, got {}", rw_read);
    assert!(
        rw_read > rw_write,
        "shared rw_read ({}) must dominate unrelated global rw_write ({}) during 8-thread F_GETLK",
        rw_read,
        rw_write
    );

    fcntl_flock(
        &router,
        &owner,
        owner_scratch,
        owner_fd,
        F_SETLK_DARWIN,
        (0, 12, 0, F_UNLCK, SEEK_SET),
    )
    .expect("owner unlock");
}

#[test]
fn test_w18_06_setlk_read_lock_sharing_and_write_upgrade_conflict() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (router, vfs) = new_router_and_vfs();
    vfs.insert_file("/tmp/w18_rdlck.lock", b"0123456789abcdef".to_vec())
        .expect("seed file");
    let (proc_a, scratch_a) = spawn_proc_with_scratch(1860, Arc::clone(&vfs));
    let (proc_b, scratch_b) = spawn_proc_with_scratch(1861, Arc::clone(&vfs));

    let fd_a = proc_a
        .fds
        .lock()
        .open("/tmp/w18_rdlck.lock", O_RDWR)
        .expect("open fd_a");
    let fd_b = proc_b
        .fds
        .lock()
        .open("/tmp/w18_rdlck.lock", O_RDWR)
        .expect("open fd_b");

    // Both A and B acquire overlapping F_RDLCK
    fcntl_flock(&router, &proc_a, scratch_a, fd_a, F_SETLK_DARWIN, (0, 8, 0, F_RDLCK, SEEK_SET))
        .expect("A F_RDLCK");
    fcntl_flock(&router, &proc_b, scratch_b, fd_b, F_SETLK_DARWIN, (0, 8, 0, F_RDLCK, SEEK_SET))
        .expect("B F_RDLCK");

    // Neither can upgrade to F_WRLCK while the other holds F_RDLCK
    let err_a = fcntl_flock(&router, &proc_a, scratch_a, fd_a, F_SETLK_DARWIN, (0, 8, 0, F_WRLCK, SEEK_SET))
        .expect_err("A upgrade to F_WRLCK should fail");
    assert_eq!(err_a, Errno::Eagain.code() as i64);

    // A unlocks; now B can upgrade to F_WRLCK
    fcntl_flock(&router, &proc_a, scratch_a, fd_a, F_SETLK_DARWIN, (0, 8, 0, F_UNLCK, SEEK_SET))
        .expect("A F_UNLCK");
    fcntl_flock(&router, &proc_b, scratch_b, fd_b, F_SETLK_DARWIN, (0, 8, 0, F_WRLCK, SEEK_SET))
        .expect("B upgrade F_WRLCK");

    // Release B's lock cleanly
    fcntl_flock(&router, &proc_b, scratch_b, fd_b, F_SETLK_DARWIN, (0, 8, 0, F_UNLCK, SEEK_SET))
        .expect("B F_UNLCK");

    let cleared = fcntl_flock(&router, &proc_a, scratch_a, fd_a, F_GETLK_DARWIN, (0, 8, 0, F_WRLCK, SEEK_SET))
        .expect("A F_GETLK after both unlock");
    assert_eq!(cleared.3, F_UNLCK);
}
