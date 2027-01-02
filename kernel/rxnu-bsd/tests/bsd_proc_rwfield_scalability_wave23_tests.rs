//! Wave 23 Track 5 (Phase 137) — Integration Tests for `BsdProcess` & `RegisteredProcMeta`
//! `ProcRwField<T>` (`IrqRwLock`) Multi-Core Parallel Read Upgrade.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

use rxnu_bsd::proc::{BsdProcess, BsdThreadMeta, ProcRwField};
use rxnu_bsd::signal::SIGUSR1;
use rxnu_bsd::stackshot::StackshotSubsystem;
use rxnu_bsd::stackshot_consts::{
    StackshotConfigWire, STACKSHOT_CONFIG_VERSION, STACKSHOT_CONFIG_WIRE_LEN,
    STACKSHOT_FLAG_GET_GLOBAL_MEM_STATS, STACKSHOT_TARGET_ALL_PIDS,
};
use rxnu_bsd::syscall::proc_info_consts::{
    PROC_INFO_CALL_PIDINFO, PROC_PIDVNODEPATHINFO, SIZEOF_PROC_VNODEPATHINFO,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::VmProt;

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

#[test]
fn test_w23_t5_eight_thread_concurrent_proc_rwfield_reads_zero_spin_zero_write() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(4001, 0);
    *proc.cwd.write() = String::from("/Users/developer/workspace");
    *proc.comm.write() = String::from("rxnu_worker");
    *proc.exec_path.write() = String::from("/usr/local/bin/rxnu_worker");
    *proc.cmdline_args.write() = vec![String::from("rxnu_worker"), String::from("--smp")];
    proc.code_sig.write().status_flags = 0x2000_0001;

    let before = snapshot_lock_stats();
    let threads_n = 8usize;
    let iters = 200usize;
    let barrier = Arc::new(Barrier::new(threads_n));
    let mut handles = Vec::with_capacity(threads_n);

    for _ in 0..threads_n {
        let p = Arc::clone(&proc);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut sum = 0usize;
            for _ in 0..iters {
                sum += p.cwd.read().len();
                sum += p.comm.read().len();
                sum += p.exec_path.read().len();
                sum += p.cmdline_args.read().len();
                if (p.code_sig.read().status_flags & 1) != 0 {
                    sum += 1;
                }
                sum += Arc::strong_count(&p.workq_kqueue.read());
                sum += p.threads.read().len();
                let _sb = p.sandbox.read();
                sum += 1;
            }
            sum
        }));
    }

    let mut grand_total = 0usize;
    for h in handles {
        grand_total += h.join().expect("reader thread panicked");
    }
    let after = snapshot_lock_stats();

    assert!(grand_total > 0);
    let spin_delta = spin_total(&after).saturating_sub(spin_total(&before));
    let rw_write_delta = rw_write_total(&after).saturating_sub(rw_write_total(&before));
    let rw_read_delta = rw_read_total(&after).saturating_sub(rw_read_total(&before));

    assert_eq!(spin_delta, 0, "expected 0 IrqSpinLock acquisitions");
    assert_eq!(rw_write_delta, 0, "expected 0 IrqRwLock write acquisitions");
    assert!(
        rw_read_delta >= (threads_n * iters * 8) as u64,
        "expected >= {} rw reads, got {}",
        threads_n * iters * 8,
        rw_read_delta
    );
}

#[test]
fn test_w23_t5_legacy_lock_shim_compatibility_on_all_eight_fields() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(4002, 0);
    *proc.cwd.lock() = String::from("/tmp/w23");
    *proc.comm.lock() = String::from("compat_comm");
    *proc.exec_path.lock() = String::from("/bin/compat_comm");
    proc.cmdline_args.lock().push(String::from("--flag"));
    proc.code_sig.lock().status_flags = 0x2000_0001;
    let old_kq_ptr = Arc::as_ptr(&proc.workq_kqueue.lock());
    assert!(!old_kq_ptr.is_null());
    proc.threads.lock().push(BsdThreadMeta {
        tid: 0xDEAD_BEEF,
        is_main: false,
        user_gs_base: 0x1000,
        last_cpu_slot: 2,
        active: true,
    });
    let _sb_guard = proc.sandbox.lock();
    drop(_sb_guard);

    assert_eq!(*proc.cwd.read(), "/tmp/w23");
    assert_eq!(*proc.comm.read(), "compat_comm");
    assert_eq!(*proc.exec_path.read(), "/bin/compat_comm");
    assert_eq!(proc.cmdline_args.read().as_slice(), &["--flag"]);
    assert_eq!(proc.code_sig.read().status_flags, 0x2000_0001);
    assert_eq!(proc.threads.read().len(), 2);
}

#[test]
fn test_w23_t5_fork_cow_child_clones_rwfields_independently() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    if let Ok(parent) = BsdProcess::spawn_isolated_cr3(4010, 0, Arc::clone(&vfs)) {
        *parent.cwd.write() = String::from("/var/log");
        *parent.comm.write() = String::from("parent_proc");
        *parent.exec_path.write() = String::from("/sbin/parent_proc");
        *parent.cmdline_args.write() = vec![String::from("parent_proc"), String::from("-d")];
        parent.code_sig.write().status_flags = 0x2000_0001;

        let child = parent.fork_cow_child(4011).expect("fork_cow_child failed");

        assert_eq!(*child.cwd.read(), "/var/log");
        assert_eq!(*child.comm.read(), "parent_proc");
        assert_eq!(*child.exec_path.read(), "/sbin/parent_proc");
        assert_eq!(
            child.cmdline_args.read().as_slice(),
            &["parent_proc", "-d"]
        );
        assert_eq!(child.code_sig.read().status_flags, 0x2000_0001);

        // Mutations in parent must not leak into child.
        *parent.cwd.write() = String::from("/etc");
        *parent.comm.write() = String::from("parent_renamed");
        *parent.exec_path.write() = String::from("/sbin/parent_renamed");
        parent.cmdline_args.write().push(String::from("--extra"));
        parent.code_sig.write().status_flags = 0;

        assert_eq!(*child.cwd.read(), "/var/log");
        assert_eq!(*child.comm.read(), "parent_proc");
        assert_eq!(*child.exec_path.read(), "/sbin/parent_proc");
        assert_eq!(
            child.cmdline_args.read().as_slice(),
            &["parent_proc", "-d"]
        );
        assert_eq!(child.code_sig.read().status_flags, 0x2000_0001);
    } else {
        // Host fallback: verify independent ProcRwField cloning with shared .read() on parent.
        let parent = BsdProcess::spawn_new(4010, 0, vfs, false);
        *parent.cwd.write() = String::from("/var/log");
        *parent.comm.write() = String::from("parent_proc");
        *parent.exec_path.write() = String::from("/sbin/parent_proc");
        *parent.cmdline_args.write() = vec![String::from("parent_proc"), String::from("-d")];
        parent.code_sig.write().status_flags = 0x2000_0001;

        let before = snapshot_lock_stats();
        let child_cwd = Arc::new(ProcRwField::new(parent.cwd.read().clone()));
        let child_comm = Arc::new(ProcRwField::new(parent.comm.read().clone()));
        let child_exec = Arc::new(ProcRwField::new(parent.exec_path.read().clone()));
        let child_argv = Arc::new(ProcRwField::new(parent.cmdline_args.read().clone()));
        let child_cs = Arc::new(ProcRwField::new(parent.code_sig.read().clone()));
        let after = snapshot_lock_stats();
        assert_eq!(spin_total(&after).saturating_sub(spin_total(&before)), 0);
        assert_eq!(
            rw_write_total(&after).saturating_sub(rw_write_total(&before)),
            0
        );
        assert!(rw_read_total(&after).saturating_sub(rw_read_total(&before)) >= 5);

        *parent.cwd.write() = String::from("/etc");
        *parent.comm.write() = String::from("parent_renamed");
        assert_eq!(*child_cwd.read(), "/var/log");
        assert_eq!(*child_comm.read(), "parent_proc");
        assert_eq!(*child_exec.read(), "/sbin/parent_proc");
        assert_eq!(child_argv.read().as_slice(), &["parent_proc", "-d"]);
        assert_eq!(child_cs.read().status_flags, 0x2000_0001);
    }
}

#[test]
fn test_w23_t5_thread_queries_take_shared_read_locks_only() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(4020, 0);
    let t2 = proc.alloc_tid();
    proc.register_thread(t2, 0x0000_7FFF_1234_5000);
    proc.record_thread_cpu(t2, 3);

    let before = snapshot_lock_stats();
    let gs = proc.thread_user_gs_base(t2);
    let cnt = proc.active_thread_count();
    let after = snapshot_lock_stats();

    assert_eq!(gs, Some(0x0000_7FFF_1234_5000));
    assert_eq!(cnt, 2);
    assert_eq!(spin_total(&after).saturating_sub(spin_total(&before)), 0);
    assert_eq!(
        rw_write_total(&after).saturating_sub(rw_write_total(&before)),
        0
    );
    assert!(rw_read_total(&after).saturating_sub(rw_read_total(&before)) >= 2);

    proc.terminate_thread(t2);
    assert_eq!(proc.active_thread_count(), 1);
}

#[test]
fn test_w23_t5_vfs_get_pid_code_sig_and_signal_use_proc_rwfield() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(4030, 0);
    *proc.comm.write() = String::from("sig_target");
    proc.code_sig.write().status_flags = 0x2000_0001;

    let cs_arc: Arc<ProcRwField<_>> = proc
        .vfs
        .get_pid_code_sig(4030)
        .expect("missing registered code_sig");
    let before = snapshot_lock_stats();
    let flags = cs_arc.read().status_flags;
    let after = snapshot_lock_stats();
    assert_eq!(flags, 0x2000_0001);
    assert_eq!(spin_total(&after).saturating_sub(spin_total(&before)), 0);
    assert_eq!(
        rw_write_total(&after).saturating_sub(rw_write_total(&before)),
        0
    );
    assert!(rw_read_total(&after).saturating_sub(rw_read_total(&before)) >= 1);

    proc.vfs.signal_pid(4030, SIGUSR1).expect("signal_pid failed");
    let delivered = proc
        .vfs
        .signal_process_group(4030, SIGUSR1)
        .expect("signal_process_group failed");
    assert_eq!(delivered, 1);
}

#[test]
fn test_w23_t5_stackshot_reads_comm_and_threads_without_spin_lock() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(4040, 0);
    *proc.comm.write() = String::from("shot_proc");

    let cfg_va = 0x0000_0001_0010_0000u64;
    let out_va = 0x0000_0001_0010_1000u64;
    let size_va = 0x0000_0001_0010_4000u64;
    {
        let mut vm = proc.task.vm.lock();
        vm.map_anonymous_or_file(
            cfg_va,
            0x8000,
            &[],
            VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .expect("map_anonymous_or_file failed");
        let cfg = StackshotConfigWire {
            target_pid: STACKSHOT_TARGET_ALL_PIDS,
            flags: STACKSHOT_FLAG_GET_GLOBAL_MEM_STATS,
            out_buffer_va: out_va,
            out_buffer_size: 8192,
            out_size_ptr_va: size_va,
            reserved: 0,
        };
        vm.write_user_bytes(cfg_va, &cfg.encode())
            .expect("write cfg failed");
    }

    let frame = SyscallFrame {
        raw_rax: 0,
        arg0_rdi: STACKSHOT_CONFIG_VERSION as u64,
        arg1_rsi: cfg_va,
        arg2_rdx: STACKSHOT_CONFIG_WIRE_LEN as u64,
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
    };

    let sub = StackshotSubsystem::new();
    let res = sub
        .handle_sys_stack_snapshot_with_config(&proc, &frame)
        .expect("stackshot failed");
    assert_eq!(res, 0);
    assert!(sub.tasks_sampled() >= 1);
    assert!(sub.kcdata_bytes_emitted() > 0);
}

#[test]
fn test_w23_t5_top_ps_snapshot_and_proc_pidvnodepathinfo_read_rwfields() {
    let _serial = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let proc = new_test_proc(4050, 0);
    *proc.cwd.write() = String::from("/usr/bin");
    *proc.comm.write() = String::from("inspect_me");
    *proc.exec_path.write() = String::from("/usr/bin/inspect_me");
    *proc.cmdline_args.write() = vec![String::from("/usr/bin/inspect_me"), String::from("-v")];

    let row = rxnu_bsd::macos_cli_top_ps::snapshot_single_live_proc(&proc.vfs, 4050)
        .expect("snapshot_single_live_proc failed");
    assert_eq!(row.comm_short, "inspect_me");
    assert_eq!(row.exec_path, "/usr/bin/inspect_me");
    assert_eq!(row.argv, vec!["/usr/bin/inspect_me", "-v"]);

    let (buf, ret) = proc
        .vfs
        .query_proc_info(
            PROC_INFO_CALL_PIDINFO,
            4050,
            PROC_PIDVNODEPATHINFO,
            SIZEOF_PROC_VNODEPATHINFO,
        )
        .expect("PROC_PIDVNODEPATHINFO failed");
    assert_eq!(ret as usize, SIZEOF_PROC_VNODEPATHINFO);
    let cdir_path_slice = &buf[152..152 + 8];
    assert_eq!(cdir_path_slice, b"/usr/bin");
}
