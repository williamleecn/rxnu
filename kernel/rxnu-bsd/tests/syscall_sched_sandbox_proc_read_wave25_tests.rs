//! Wave 25 Track 5 (Phase 151) — Read-Only `ProcRwField<T>` `.lock()` -> Shared `.read()`
//! Verification Suite for Syscall, Scheduler/Workqueue, AMFI, and Sandbox hotpaths.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::amfi::compute_amfi_dyld_policy_self_mask;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sandbox::resolve_container_path_for_pid;
use rxnu_bsd::sandbox_consts::DARWIN_AF_INET;
use rxnu_bsd::sandbox_mac::enforce_bsd_syscall_mac_policy;
use rxnu_bsd::syscall::consts::{SYS_ACCESS, SYS_PATHCONF, SYS_SOCKET, SYS_STATFS};
use rxnu_bsd::syscall::XnuSyscallRouter;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rio_kit::IoRegistry;
use rxnu_mig_iokit::IokitMigServer;

static LOCK_STATS_GUARD: Mutex<()> = Mutex::new(());

fn spin_total(s: &LockStatSnapshot) -> u64 {
    s.spin_fast.saturating_add(s.spin_contended)
}

fn rw_read_total(s: &LockStatSnapshot) -> u64 {
    s.rw_read_fast.saturating_add(s.rw_read_contended)
}

fn rw_write_total(s: &LockStatSnapshot) -> u64 {
    s.rw_write_fast.saturating_add(s.rw_write_contended)
}

fn new_test_proc(pid: u32, uid: u32) -> Arc<BsdProcess> {
    let vfs = RamFs::new(false);
    BsdProcess::spawn_new(pid, uid, vfs, false)
}

fn new_router() -> Arc<XnuSyscallRouter> {
    let registry = IoRegistry::new();
    let mig = IokitMigServer::new(registry, Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}

fn make_frame(raw_rax: u64, arg0: u64, arg1: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax,
        arg0_rdi: arg0,
        arg1_rsi: arg1,
        arg2_rdx: 0,
        arg3_r10: 0,
        arg4_r8: 0,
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

fn rw_prot() -> VmProt {
    VmProt {
        readable: true,
        writable: true,
        executable: false,
    }
}

#[test]
fn test_w25_t5_sandbox_mac_policy_concurrent_reads_zero_spin_zero_write() {
    let _guard = LOCK_STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(5101, 501);
    *proc.cwd.write() = String::from("/Users/dev");
    proc.code_sig.write().identity = String::from("com.example.sandboxed");
    {
        let mut sb = proc.sandbox.write();
        sb.active = true;
        sb.container_path = Some(String::from("/Users/dev/Library/Containers/com.example.app"));
    }
    proc.sandbox_active.store(true, std::sync::atomic::Ordering::Release);

    let frame = make_frame(0, DARWIN_AF_INET as u64, 0);
    // Warm up one-time lazy global initialization before measuring steady-state reads.
    let _ = enforce_bsd_syscall_mac_policy(&proc, SYS_SOCKET, &frame);

    let threads_n = 8usize;
    let iters = 150usize;
    let barrier = Arc::new(Barrier::new(threads_n));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(threads_n);
    for _ in 0..threads_n {
        let p = Arc::clone(&proc);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut ok_or_perm = 0usize;
            for _ in 0..iters {
                let _ = enforce_bsd_syscall_mac_policy(&p, SYS_SOCKET, &frame);
                ok_or_perm += 1;
            }
            ok_or_perm
        }));
    }
    let total: usize = handles.into_iter().map(|h| h.join().expect("thread panicked")).sum();
    let after = snapshot_lock_stats();

    assert_eq!(total, threads_n * iters);
    assert_eq!(spin_total(&after).saturating_sub(spin_total(&before)), 0);
    assert_eq!(rw_write_total(&after).saturating_sub(rw_write_total(&before)), 0);
    assert!(
        rw_read_total(&after).saturating_sub(rw_read_total(&before)) >= (threads_n * iters) as u64,
        "expected >= {} rw reads, got {}",
        threads_n * iters,
        rw_read_total(&after).saturating_sub(rw_read_total(&before))
    );
}

#[test]
fn test_w25_t5_sandbox_container_path_concurrent_reads_zero_spin_zero_write() {
    let _guard = LOCK_STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(5102, 501);
    proc.code_sig.write().identity = String::from("com.example.container");
    proc.sandbox.write().container_path = Some(String::from("/tmp/container_w25"));

    let threads_n = 8usize;
    let iters = 150usize;
    let barrier = Arc::new(Barrier::new(threads_n));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(threads_n);
    for _ in 0..threads_n {
        let p = Arc::clone(&proc);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut hits = 0usize;
            for _ in 0..iters {
                if resolve_container_path_for_pid(&p, 5102).as_deref() == Some("/tmp/container_w25")
                {
                    hits += 1;
                }
            }
            hits
        }));
    }
    let total: usize = handles.into_iter().map(|h| h.join().expect("thread panicked")).sum();
    let after = snapshot_lock_stats();

    assert_eq!(total, threads_n * iters);
    assert_eq!(spin_total(&after).saturating_sub(spin_total(&before)), 0);
    assert_eq!(rw_write_total(&after).saturating_sub(rw_write_total(&before)), 0);
    assert!(
        rw_read_total(&after).saturating_sub(rw_read_total(&before)) >= (threads_n * iters) as u64
    );
}

#[test]
fn test_w25_t5_syscall_pathconf_access_relative_cwd_zero_rw_write() {
    let _guard = LOCK_STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(5103, 0);
    let router = new_router();
    *proc.cwd.write() = String::from("/tmp");

    // Map a user page containing a relative path C string "hello.txt\0".
    let path_va: u64 = 0x0000_0001_0001_0000;
    {
        let mut vm = proc.task.vm.lock();
        let _ = vm.map_anonymous_or_file(path_va, 4096, &[], rw_prot());
        let _ = vm.write_user_bytes(path_va, b"hello.txt\0");
    }

    let threads_n = 8usize;
    let iters = 80usize;
    let barrier = Arc::new(Barrier::new(threads_n));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(threads_n);
    for _ in 0..threads_n {
        let p = Arc::clone(&proc);
        let r = Arc::clone(&router);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut stats = Default::default();
            let f_pathconf = make_frame(0x0200_0000 | (SYS_PATHCONF as u64), path_va, 1);
            let f_access = make_frame(0x0200_0000 | (SYS_ACCESS as u64), path_va, 0);
            for _ in 0..iters {
                let _ = r.dispatch(&p, &f_pathconf, &mut stats);
                let _ = r.dispatch(&p, &f_access, &mut stats);
            }
            iters * 2
        }));
    }
    let total: usize = handles.into_iter().map(|h| h.join().expect("thread panicked")).sum();
    let after = snapshot_lock_stats();

    assert_eq!(total, threads_n * iters * 2);
    assert_eq!(
        rw_write_total(&after).saturating_sub(rw_write_total(&before)),
        0,
        "expected 0 IrqRwLock write locks on proc.cwd during pathconf/access"
    );
    assert!(
        rw_read_total(&after).saturating_sub(rw_read_total(&before)) >= (threads_n * iters * 2) as u64
    );
}

#[test]
fn test_w25_t5_workq_kqueue_concurrent_read_zero_spin_zero_write() {
    let _guard = LOCK_STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(5104, 0);

    let threads_n = 8usize;
    let iters = 200usize;
    let barrier = Arc::new(Barrier::new(threads_n));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(threads_n);
    for _ in 0..threads_n {
        let p = Arc::clone(&proc);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut acc = 0usize;
            for i in 0..iters {
                let wq = Arc::clone(&p.workq_kqueue.read());
                let _ = wq.may_have_ready_events_lockfree(1_000_000 + i as u64);
                let _ = wq.has_triggered();
                let _ = wq.has_fd_rw();
                acc += 1;
            }
            acc
        }));
    }
    let total: usize = handles.into_iter().map(|h| h.join().expect("thread panicked")).sum();
    let after = snapshot_lock_stats();

    assert_eq!(total, threads_n * iters);
    assert_eq!(spin_total(&after).saturating_sub(spin_total(&before)), 0);
    assert_eq!(rw_write_total(&after).saturating_sub(rw_write_total(&before)), 0);
    assert!(
        rw_read_total(&after).saturating_sub(rw_read_total(&before)) >= (threads_n * iters) as u64
    );
}

#[test]
fn test_w25_t5_amfi_dyld_policy_self_mask_concurrent_reads_zero_spin_zero_write() {
    let _guard = LOCK_STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(5105, 501);
    proc.code_sig.write().status_flags = 0x2000_0001;
    // Warm up one-time lazy NVRAM initialization before measuring steady-state reads.
    let _ = compute_amfi_dyld_policy_self_mask(&proc);

    let threads_n = 8usize;
    let iters = 200usize;
    let barrier = Arc::new(Barrier::new(threads_n));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(threads_n);
    for _ in 0..threads_n {
        let p = Arc::clone(&proc);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut acc = 0u64;
            for _ in 0..iters {
                acc ^= compute_amfi_dyld_policy_self_mask(&p);
            }
            acc
        }));
    }
    let _results: Vec<u64> = handles.into_iter().map(|h| h.join().expect("thread panicked")).collect();
    let after = snapshot_lock_stats();

    assert_eq!(spin_total(&after).saturating_sub(spin_total(&before)), 0);
    assert_eq!(rw_write_total(&after).saturating_sub(rw_write_total(&before)), 0);
    assert!(
        rw_read_total(&after).saturating_sub(rw_read_total(&before)) >= (threads_n * iters) as u64
    );
}

#[test]
fn test_w25_t5_syscall_statfs_relative_cwd_and_rwfield_sweep_zero_rw_write() {
    let _guard = LOCK_STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(5106, 0);
    let router = new_router();
    *proc.cwd.write() = String::from("/tmp");
    *proc.comm.write() = String::from("w25_sweep");
    *proc.exec_path.write() = String::from("/usr/bin/w25_sweep");
    proc.code_sig.write().identity = String::from("com.apple.w25_sweep");

    let path_va: u64 = 0x0000_0001_0002_0000;
    let buf_va: u64 = 0x0000_0001_0002_1000;
    {
        let mut vm = proc.task.vm.lock();
        let _ = vm.map_anonymous_or_file(path_va, 8192, &[], rw_prot());
        let _ = vm.write_user_bytes(path_va, b".\0");
    }

    let threads_n = 8usize;
    let iters = 60usize;
    let barrier = Arc::new(Barrier::new(threads_n));
    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(threads_n);
    for _ in 0..threads_n {
        let p = Arc::clone(&proc);
        let r = Arc::clone(&router);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut stats = Default::default();
            let f_statfs = make_frame(0x0200_0000 | (SYS_STATFS as u64), path_va, buf_va);
            let mut acc = 0usize;
            for _ in 0..iters {
                let _ = r.dispatch(&p, &f_statfs, &mut stats);
                acc += p.comm.read().len();
                acc += p.exec_path.read().len();
                acc += p.code_sig.read().identity.len();
            }
            acc
        }));
    }
    let total: usize = handles.into_iter().map(|h| h.join().expect("thread panicked")).sum();
    let after = snapshot_lock_stats();

    assert!(total > 0);
    assert_eq!(rw_write_total(&after).saturating_sub(rw_write_total(&before)), 0);
    assert!(
        rw_read_total(&after).saturating_sub(rw_read_total(&before)) >= (threads_n * iters * 4) as u64
    );
}
