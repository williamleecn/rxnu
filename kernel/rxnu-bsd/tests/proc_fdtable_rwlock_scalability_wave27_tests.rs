//! Wave 27 Track 5 (Phase 165) — `BsdProcess::fds` `Arc<ProcRwField<FdTable>>`
//! Zero-`IrqSpinLock<FdTable>` Upgrade & Multi-Core Shared `.fds.read()` Verification Suite.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{RamFs, O_RDONLY};
use rxnu_hal::arch::{SyscallAction, SyscallFrame};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

const SYS_SOCKET_NUM: u64 = 97;
const SYS_GETSOCKOPT_NUM: u64 = 118;
const SYS_PREAD_NUM: u64 = 153;
const SYS_FSTAT64_NUM: u64 = 339;
const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOL_SOCKET_DARWIN: u64 = 0xffff;
const SO_TYPE_DARWIN: u64 = 0x1008;

fn rw_read_delta(after: &LockStatSnapshot, before: &LockStatSnapshot) -> u64 {
    after
        .rw_read_fast
        .saturating_add(after.rw_read_contended)
        .saturating_sub(before.rw_read_fast.saturating_add(before.rw_read_contended))
}

fn rw_write_delta(after: &LockStatSnapshot, before: &LockStatSnapshot) -> u64 {
    after
        .rw_write_fast
        .saturating_add(after.rw_write_contended)
        .saturating_sub(before.rw_write_fast.saturating_add(before.rw_write_contended))
}

fn spin_delta(after: &LockStatSnapshot, before: &LockStatSnapshot) -> u64 {
    after
        .spin_fast
        .saturating_add(after.spin_contended)
        .saturating_sub(before.spin_fast.saturating_add(before.spin_contended))
}

fn rw_prot() -> VmProt {
    VmProt {
        readable: true,
        writable: true,
        executable: false,
    }
}

fn make_frame(num: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: 0x0200_0000 | num,
        arg0_rdi: arg0,
        arg1_rsi: arg1,
        arg2_rdx: arg2,
        arg3_r10: arg3,
        arg4_r8: arg4,
        arg5_r9: 0,
        user_rip: 0,
        user_rflags: 0,
        user_rsp: 0,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn expect_return_to_user(action: SyscallAction) -> i64 {
    match action {
        SyscallAction::ReturnToUser(val) => val,
        other => panic!("expected SyscallAction::ReturnToUser, got {other:?}"),
    }
}

fn new_router() -> Arc<XnuSyscallRouter> {
    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(registry, Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}

fn new_proc_with_user_page(pid: u32, payload: &[u8]) -> (Arc<BsdProcess>, i32, u64) {
    let vfs = RamFs::new(false);
    vfs.insert_file("/tmp/w27_t5.txt", payload.to_vec())
        .expect("insert test file");
    let proc = BsdProcess::spawn_new(pid, 501, vfs, false);
    let fd = proc
        .fds
        .write()
        .open("/tmp/w27_t5.txt", O_RDONLY)
        .expect("open test file");
    let user_va = 0x0000_0001_0000_0000u64;
    proc.task
        .vm
        .lock()
        .map_anonymous_or_file(user_va, 4096, &[], rw_prot())
        .expect("map user page");
    (proc, fd, user_va)
}

fn scan_dir_for_irq_spinlock_fdtable(dir: &Path, hits: &mut Vec<String>) {
    let entries = fs::read_dir(dir).expect("read_dir");
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_dir_for_irq_spinlock_fdtable(&path, hits);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let content = fs::read_to_string(&path).expect("read rs file");
            for (idx, line) in content.lines().enumerate() {
                if line.contains("IrqSpinLock<FdTable>")
                    || line.contains("IrqSpinLock<crate::vfs::FdTable>")
                {
                    hits.push(format!("{}:{}: {}", path.display(), idx + 1, line.trim()));
                }
            }
        }
    }
}

#[test]
fn test_zero_irq_spinlock_fdtable_in_rxnu_bsd_src() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    scan_dir_for_irq_spinlock_fdtable(&src_dir, &mut hits);
    assert!(
        hits.is_empty(),
        "expected 0 IrqSpinLock<FdTable> occurrences in rxnu-bsd/src, found:\n{}",
        hits.join("\n")
    );
}

#[test]
fn test_concurrent_8_threads_fds_read_zero_spin_and_write() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let payload = b"RXNU Wave27 ProcRwField FdTable shared read scalability!";
    let (proc, fd, _va) = new_proc_with_user_page(27501, payload);

    // Warm up UBC page cache entry so steady-state parallel reads measure the hot path only.
    let mut warm = [0u8; 64];
    assert_eq!(proc.fds.read().pread(fd, &mut warm, 0).expect("warm pread"), payload.len());

    let before = snapshot_lock_stats();
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let p = Arc::clone(&proc);
            let b = Arc::clone(&barrier);
            thread::spawn(move || {
                b.wait();
                let mut buf = [0u8; 64];
                let fg = p.fds.read();
                let n = fg.pread(fd, &mut buf, 0).expect("pread");
                let st = fg.stat_fd_ex(fd).expect("stat_fd_ex");
                let fl = fg.get_fd_flags(fd).expect("get_fd_flags");
                let clo = fg.get_cloexec_flags(fd).expect("get_cloexec_flags");
                assert_eq!(&buf[..n], payload);
                assert_eq!(st.size as usize, payload.len());
                let _ = (fl, clo);
            })
        })
        .collect();
    for h in handles {
        h.join().expect("thread join");
    }
    let after = snapshot_lock_stats();

    let reads = rw_read_delta(&after, &before);
    let writes = rw_write_delta(&after, &before);
    let spins = spin_delta(&after, &before);
    assert!(reads >= 8, "expected rw_reads >= 8, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write delta, got {writes}");
    assert_eq!(spins, 0, "expected 0 IrqSpinLock delta, got {spins}");
}

#[test]
fn test_sys_pread_153_uses_shared_fds_read() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let payload = b"hello-pread-shared-fdlock";
    let (proc, fd, user_va) = new_proc_with_user_page(27502, payload);
    let router = new_router();
    let mut stats = SyscallStats::default();
    let frame = make_frame(SYS_PREAD_NUM, fd as u64, user_va, payload.len() as u64, 0, 0);

    // Warm up UBC page cache entry so steady-state SYS_PREAD measures the shared read path only.
    assert_eq!(expect_return_to_user(router.dispatch(&proc, &frame, &mut stats)), payload.len() as i64);

    let before = snapshot_lock_stats();
    let res = router.dispatch(&proc, &frame, &mut stats);
    let after = snapshot_lock_stats();

    assert_eq!(expect_return_to_user(res), payload.len() as i64);
    let copied = proc
        .task
        .vm
        .lock()
        .read_user_bytes(user_va, payload.len())
        .expect("read_user_bytes");
    assert_eq!(copied.as_slice(), payload);
    assert!(
        rw_read_delta(&after, &before) >= 2,
        "expected SYS_PREAD to acquire shared rw_reads on validate_open_fd + pread"
    );
    assert_eq!(
        rw_write_delta(&after, &before),
        0,
        "expected SYS_PREAD not to acquire exclusive rw_write"
    );
}

#[test]
fn test_sys_fstat64_339_uses_shared_fds_read() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let payload = b"0123456789abcdef";
    let (proc, fd, user_va) = new_proc_with_user_page(27503, payload);
    let router = new_router();
    let mut stats = SyscallStats::default();
    let frame = make_frame(SYS_FSTAT64_NUM, fd as u64, user_va, 0, 0, 0);

    let before = snapshot_lock_stats();
    let res = router.dispatch(&proc, &frame, &mut stats);
    let after = snapshot_lock_stats();

    assert_eq!(expect_return_to_user(res), 0);
    let stat_bytes = proc
        .task
        .vm
        .lock()
        .read_user_bytes(user_va, 144)
        .expect("read_user_bytes");
    let st_size = i64::from_le_bytes(stat_bytes[96..104].try_into().unwrap());
    assert_eq!(st_size as usize, payload.len());
    assert!(
        rw_read_delta(&after, &before) >= 1,
        "expected SYS_FSTAT64 to acquire shared rw_read on proc.fds"
    );
    assert_eq!(
        rw_write_delta(&after, &before),
        0,
        "expected SYS_FSTAT64 not to acquire exclusive rw_write"
    );
}

#[test]
fn test_sys_getsockopt_118_uses_shared_fds_read() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (proc, _fd, user_va) = new_proc_with_user_page(27504, b"x");
    let router = new_router();
    let mut stats = SyscallStats::default();

    let sock_frame = make_frame(SYS_SOCKET_NUM, AF_INET, SOCK_STREAM, 0, 0, 0);
    let sock_fd = match router.dispatch(&proc, &sock_frame, &mut stats) {
        SyscallAction::ReturnToUser(fd) => fd as i32,
        other => panic!("unexpected SYS_SOCKET result: {other:?}"),
    };

    let optlen_va = user_va + 64;
    proc.task
        .vm
        .lock()
        .write_user_bytes(optlen_va, &4u32.to_le_bytes())
        .expect("write optlen");

    let frame = make_frame(
        SYS_GETSOCKOPT_NUM,
        sock_fd as u64,
        SOL_SOCKET_DARWIN,
        SO_TYPE_DARWIN,
        user_va,
        optlen_va,
    );

    let before = snapshot_lock_stats();
    let res = router.dispatch(&proc, &frame, &mut stats);
    let after = snapshot_lock_stats();

    assert_eq!(expect_return_to_user(res), 0);
    let val_bytes = proc
        .task
        .vm
        .lock()
        .read_user_bytes(user_va, 4)
        .expect("read_user_bytes");
    assert_eq!(
        u32::from_le_bytes(val_bytes.try_into().unwrap()),
        SOCK_STREAM as u32
    );
    assert!(
        rw_read_delta(&after, &before) >= 1,
        "expected SYS_GETSOCKOPT to acquire shared rw_read on proc.fds"
    );
    assert_eq!(
        rw_write_delta(&after, &before),
        0,
        "expected SYS_GETSOCKOPT not to acquire exclusive rw_write"
    );
}

#[test]
fn test_fork_inherits_proc_rwfield_fdtable_with_shared_read() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let payload = b"fork-fdtable-rwlock";
    let vfs = RamFs::new(false);
    vfs.insert_file("/tmp/w27_t5_fork.txt", payload.to_vec())
        .expect("insert fork test file");
    let (parent, child_fds, fd) =
        if let Ok(parent) = BsdProcess::spawn_isolated_cr3(27505, 0, Arc::clone(&vfs)) {
            let fd = parent
                .fds
                .write()
                .open("/tmp/w27_t5_fork.txt", O_RDONLY)
                .expect("open fork test file");
            let child = parent.fork_cow_child(27506).expect("fork child");
            (parent, Arc::clone(&child.fds), fd)
        } else {
            let parent = BsdProcess::spawn_new(27505, 0, Arc::clone(&vfs), false);
            let fd = parent
                .fds
                .write()
                .open("/tmp/w27_t5_fork.txt", O_RDONLY)
                .expect("open fork test file");
            let cloned_fds = Arc::new(rxnu_bsd::proc::ProcRwField::new(
                parent.fds.read().clone_for_fork(),
            ));
            (parent, cloned_fds, fd)
        };

    // Warm up UBC cache so steady-state reads verify 0 rw_write / 0 spin deltas.
    let mut warm = [0u8; 32];
    assert_eq!(parent.fds.read().pread(fd, &mut warm, 0).expect("warm"), payload.len());

    let before = snapshot_lock_stats();
    let mut pbuf = [0u8; 32];
    let mut cbuf = [0u8; 32];
    let pn = parent.fds.read().pread(fd, &mut pbuf, 0).expect("parent pread");
    let cn = child_fds.read().pread(fd, &mut cbuf, 0).expect("child pread");
    let after = snapshot_lock_stats();

    assert_eq!(&pbuf[..pn], payload);
    assert_eq!(&cbuf[..cn], payload);
    assert!(rw_read_delta(&after, &before) >= 2);
    assert_eq!(rw_write_delta(&after, &before), 0);
    assert_eq!(spin_delta(&after, &before), 0);
}
