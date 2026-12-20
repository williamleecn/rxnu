#![forbid(unsafe_code)]

//! Phase LXII (`M307`, `v61.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`) Integration Tests:
//! Multi-Thread `#336 proc_info` Telemetry, `pthread_setname_np` (`PROC_SELFSET_THREADNAME` &
//! `BSDTHREAD_CTL_SET_SELF_THREADNAME`), `PROC_PIDTHREADCOUNTS`, & Exit-Reason Introspection (`24`/`25`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::fdinfo_ext_consts::PIF_COMPARE_UNIQUEID;
use rxnu_bsd::macos_cli_top_ps_consts::{
    POLICY_TIMESHARE_DARWIN, SIZEOF_PROC_PIDTHREADINFO, TH_STATE_RUNNING, TH_STATE_WAITING,
};
use rxnu_bsd::os_reason_consts::{
    OS_REASON_DYLD, OS_REASON_FLAG_FROM_USERSPACE, OS_REASON_FLAG_GENERATE_CRASH_REPORT, OS_REASON_JETSAM,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::ulock_consts::{
    BASEPRI_USER_INTERACTIVE, BSDTHREAD_CTL_SET_QOS, BSDTHREAD_CTL_SET_SELF_THREADNAME,
    THREAD_QOS_USER_INTERACTIVE,
};
use rxnu_bsd::sched::ulock_turnstile::{
    pop_turnstile_waiters_priority_ordered, register_turnstile_waiter, set_thread_qos_and_base_priority,
};
use rxnu_bsd::syscall::consts::{
    SYS_BSDTHREAD_CREATE, SYS_BSDTHREAD_CTL, SYS_CHDIR, SYS_OS_FAULT_WITH_PAYLOAD, SYS_PROC_INFO,
    SYS_PROC_INFO_EXTENDED_ID, SYS_PTHREAD_CHDIR, SYS_TERMINATE_WITH_PAYLOAD,
};
use rxnu_bsd::syscall::proc_info_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const USER_STACK_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

struct TestEnv {
    vfs: Arc<RamFs>,
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl TestEnv {
    fn new(pid: u32, ppid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new_with_ppid(pid, ppid, 0, Arc::clone(&vfs), false);
        let va = proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 0x1_0000, 0, VmProt::RW).unwrap();
        let _ = proc.task.vm.lock().map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW).unwrap();
        Self { vfs, router, proc, va, stats: SyscallStats::default() }
    }

    fn dispatch_for(&mut self, p: &Arc<BsdProcess>, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallAction {
        let f = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
            user_rip: 0x1000_0100, user_rsp: USER_RSP_VA, user_rflags: 0x202,
            rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        };
        self.router.dispatch(p, &f, &mut self.stats)
    }

    fn ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let p = Arc::clone(&self.proc);
        match self.dispatch_for(&p, num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} failed: {other:?}"),
        }
    }

    fn err(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        let p = Arc::clone(&self.proc);
        match self.dispatch_for(&p, num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("syscall #{num} expected error, got {other:?}"),
        }
    }

    fn write_vm(&self, addr: u64, data: &[u8]) { self.proc.task.vm.lock().write_user_bytes(addr, data).unwrap(); }
    fn read_vm(&self, addr: u64, len: usize) -> Vec<u8> { self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap() }
}

fn rd_u16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
fn rd_i32(b: &[u8], o: usize) -> i32 { i32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
fn cstr_from(b: &[u8]) -> &str {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    core::str::from_utf8(&b[..end]).unwrap()
}

#[test]
fn test_p62_01_m307_darwin25_proc_thread_and_exitreason_constants_and_wire_sizes() {
    assert_eq!((PROC_INFO_CALL_SETCONTROL, PROC_SELFSET_THREADNAME), (5, 2));
    assert_eq!((MAXTHREADNAMESIZE_DARWIN, PROC_SELFSET_THREADNAME_SIZE), (64, 63));
    assert_eq!((PROC_PIDTHREADINFO, PROC_PIDLISTTHREADS, PROC_PIDTHREADPATHINFO), (5, 6, 10));
    assert_eq!((PROC_PIDTHREADID64INFO, PROC_PIDLISTTHREADIDS), (15, 28));
    assert_eq!((PROC_PIDTHREADCOUNTS, PROC_PIDTHREADCOUNTS_DARWIN), (34, 34));
    assert_eq!((PROC_PIDEXITREASONINFO, PROC_PIDEXITREASONBASICINFO), (24, 25));
    assert_eq!((SIZEOF_PROC_PIDTHREADINFO, SIZEOF_PROC_THREADINFO_DARWIN, SIZEOF_PROC_THREADINFO_C_ABI), (128, 128, 112));
    assert_eq!((SIZEOF_PROC_THREADWITHPATHINFO, SIZEOF_PROC_THREADWITHPATHINFO_C_ABI), (1304, 1288));
    assert_eq!((SIZEOF_PROC_THREADCOUNTS, SIZEOF_PROC_EXITREASONINFO, SIZEOF_PROC_EXITREASONBASICINFO), (48, 24, 32));
    assert_eq!(BSDTHREAD_CTL_SET_SELF_THREADNAME, 0x1000);
}

#[test]
fn test_p62_02_proc_pidlistthreads_6_and_listthreadids_28_single_and_headroom_probe() {
    let mut e = TestEnv::new(6202, 1);
    let main_tid = e.proc.main_tid();
    for flv in [PROC_PIDLISTTHREADS, PROC_PIDLISTTHREADIDS] {
        assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 0, flv as u64, 0, 0, 0), 40);
        assert_eq!(e.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 0, flv as u64, 0, e.va, 64), 8);
        assert_eq!(rd_u64(&e.read_vm(e.va, 8), 0), main_tid);
    }
}

#[test]
fn test_p62_03_multi_thread_registration_bsdthread_create_and_termination_lifecycle() {
    let mut e = TestEnv::new(6203, 1);
    let main_tid = e.proc.main_tid();
    let w1_tid = ((6203u64) << 16) | 0x10;
    e.proc.register_thread(w1_tid, 0x7000_1000);
    assert!(e.ok(SYS_BSDTHREAD_CREATE, 0x1000_0200, 0, 0x20000, 0, 0, 0) > 0);

    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6203, PROC_PIDLISTTHREADIDS as u64, 0, 0, 0), 56);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6203, PROC_PIDLISTTHREADIDS as u64, 0, e.va, 64), 24);
    let raw = e.read_vm(e.va, 24);
    let tids = [rd_u64(&raw, 0), rd_u64(&raw, 8), rd_u64(&raw, 16)];
    assert_eq!(tids[0], main_tid);
    assert!(tids.contains(&w1_tid) && tids.contains(&(((6203u64) << 16) | 2)));

    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6203, PROC_PIDLISTTHREADS as u64, 0, e.va + 128, 20), 16);

    e.proc.terminate_thread(w1_tid);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6203, PROC_PIDLISTTHREADIDS as u64, 0, e.va + 256, 64), 16);
    let raw2 = e.read_vm(e.va + 256, 16);
    assert!(!([rd_u64(&raw2, 0), rd_u64(&raw2, 8)].contains(&w1_tid)));
}

#[test]
fn test_p62_04_pthread_setname_np_proc_selfset_threadname_main_and_worker_threads() {
    let mut e = TestEnv::new(6204, 1);
    let (main_tid, w_tid) = (e.proc.main_tid(), ((6204u64) << 16) | 2);
    e.proc.register_thread(w_tid, 0x7000_2000);

    e.write_vm(e.va, b"com.apple.main-thread\0");
    assert_eq!(e.ok(SYS_PROC_INFO, 5, 6204, PROC_SELFSET_THREADNAME as u64, 0, e.va, 21), 0);

    e.write_vm(e.va + 128, b"com.apple.CFNetwork.Loader\0");
    e.vfs.set_proc_active_tid_hint(&e.proc, Some(w_tid));
    assert_eq!(e.ok(SYS_PROC_INFO, 5, 0, PROC_SELFSET_THREADNAME as u64, 0, e.va + 128, 64), 0);
    e.vfs.set_proc_active_tid_hint(&e.proc, None);

    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6204, PROC_PIDTHREADINFO as u64, main_tid, e.va + 256, 128), 128);
    let mb = e.read_vm(e.va + 256, 128);
    assert_eq!(cstr_from(&mb[48..112]), "com.apple.main-thread");
    assert!(rd_u64(&mb, 0) > 0 && rd_u64(&mb, 8) > 0);
    assert_eq!((rd_i32(&mb, 20), rd_i32(&mb, 24)), (POLICY_TIMESHARE_DARWIN, TH_STATE_RUNNING as i32));
    assert_eq!((rd_i32(&mb, 36), rd_i32(&mb, 40), rd_i32(&mb, 44)), (31, 31, 63));

    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDTHREADID64INFO as u64, w_tid, e.va + 512, 128), 128);
    assert_eq!(cstr_from(&e.read_vm(e.va + 512, 128)[48..112]), "com.apple.CFNetwork.Loader");
}

#[test]
fn test_p62_05_pthread_setname_np_63byte_truncation_empty_clear_and_comm_fallback() {
    let mut e = TestEnv::new(6205, 1);
    *e.proc.comm.lock() = String::from("/System/Library/CoreServices/TahoeAgent");

    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6205, PROC_PIDTHREADINFO as u64, 0, e.va + 256, 128), 128);
    assert_eq!(cstr_from(&e.read_vm(e.va + 256, 128)[48..112]), "TahoeAgent");

    e.write_vm(e.va, &[b'X'; 80]);
    assert_eq!(e.ok(SYS_PROC_INFO, 5, 6205, PROC_SELFSET_THREADNAME as u64, 0, e.va, 80), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6205, PROC_PIDTHREADID64INFO as u64, 0, e.va + 256, 128), 128);
    let b = e.read_vm(e.va + 256, 128);
    assert_eq!((cstr_from(&b[48..112]).len(), b[48 + 63]), (63, 0));
    assert!(b[112..128].iter().all(|&x| x == 0));

    e.write_vm(e.va, b"\0");
    assert_eq!(e.ok(SYS_PROC_INFO, 5, 6205, PROC_SELFSET_THREADNAME as u64, 0, e.va, 0), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6205, PROC_PIDTHREADINFO as u64, 0, e.va + 256, 128), 128);
    assert_eq!(cstr_from(&e.read_vm(e.va + 256, 128)[48..112]), "");
}

#[test]
fn test_p62_06_proc_setcontrol_security_guards_eperm_einval_and_efault() {
    let mut e = TestEnv::new(6206, 1);
    e.write_vm(e.va, b"ok\0");
    assert_eq!(e.err(SYS_PROC_INFO, 5, (-1i32) as u32 as u64, 2, 0, e.va, 3), Errno::Einval.code());
    assert_eq!(e.err(SYS_PROC_INFO, 5, 9999, 2, 0, e.va, 3), Errno::Eperm.code());
    assert_eq!(e.err(SYS_PROC_INFO, 5, 6206, 2, 0, 0, 3), Errno::Efault.code());
    assert_eq!(e.err(SYS_PROC_INFO, 5, 6206, 2, 0, 0xDEAD_0000, 8), Errno::Efault.code());
    assert_eq!(e.err(SYS_PROC_INFO, 5, 6206, 99, 0, e.va, 3), Errno::Einval.code());
    for flv in [PROC_SELFSET_PCONTROL, PROC_SELFSET_VMRSRCOWNER, PROC_SELFSET_DELAYIDLESLEEP] {
        assert_eq!(e.ok(SYS_PROC_INFO, 5, 6206, flv as u64, 1, 0, 0), 0);
    }
}

#[test]
fn test_p62_07_bsdthread_ctl_set_self_threadname_and_qos_priority_reflection() {
    let mut e = TestEnv::new(6207, 1);
    let w_tid = ((6207u64) << 16) | 5;
    e.proc.register_thread(w_tid, 0x7000_5000);
    e.write_vm(e.va, b"RenderCompositor\0");

    e.router.push_active_thread_on_cpu(0, Arc::clone(&e.proc), w_tid);
    assert_eq!(e.ok(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_SET_SELF_THREADNAME, e.va, 64, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_SET_QOS, 0, THREAD_QOS_USER_INTERACTIVE as u64, 0, 0, 0), 0);
    let _ = e.router.pop_active_thread_on_cpu(0);

    for flv in [PROC_PIDTHREADID64INFO as u64, 14u64] {
        assert_eq!(e.ok(SYS_PROC_INFO, 2, 6207, flv, w_tid, e.va + 256, 128), 128);
        let b = e.read_vm(e.va + 256, 128);
        assert_eq!(cstr_from(&b[48..112]), "RenderCompositor");
        assert_eq!((rd_i32(&b, 36), rd_i32(&b, 40), rd_i32(&b, 44)), (BASEPRI_USER_INTERACTIVE as i32, BASEPRI_USER_INTERACTIVE as i32, 63));
    }
}

#[test]
fn test_p62_08_proc_pidthreadinfo_128b_and_112b_c_abi_clamping_and_unknown_tid_esrch() {
    let mut e = TestEnv::new(6208, 1);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDTHREADINFO as u64, 0, 0, 0), 128);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDTHREADID64INFO as u64, 0, e.va, 112), 112);
    assert_eq!(e.err(SYS_PROC_INFO, 2, 6208, PROC_PIDTHREADINFO as u64, 0x9999_9999, e.va, 128), Errno::Esrch.code());
}

#[test]
fn test_p62_09_proc_pidthreadpathinfo_10_cwd_and_per_thread_pthread_chdir_vnode() {
    let mut e = TestEnv::new(6209, 1);
    for d in ["/var", "/var/tmp", "/usr", "/usr/libexec"] { e.vfs.mkdir(d).ok(); }
    e.write_vm(e.va, b"/var/tmp\0");
    assert_eq!(e.ok(SYS_CHDIR, e.va, 0, 0, 0, 0, 0), 0);

    let main_tid = e.proc.main_tid();
    e.vfs.set_proc_thread_name(6209, main_tid, "MainDirThread").unwrap();
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6209, PROC_PIDTHREADPATHINFO as u64, 0, 0, 0), 1304);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6209, PROC_PIDTHREADPATHINFO as u64, main_tid, e.va + 0x400, 1304), 1304);
    let out = e.read_vm(e.va + 0x400, 1304);
    assert_eq!(cstr_from(&out[48..112]), "MainDirThread");
    assert_eq!((rd_i32(&out, 128 + 136), cstr_from(&out[128 + 152..128 + 200])), (VDIR_DARWIN, "/var/tmp"));

    e.write_vm(e.va + 64, b"/usr/libexec\0");
    assert_eq!(e.ok(SYS_PTHREAD_CHDIR, e.va + 64, 0, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDTHREADPATHINFO as u64, main_tid, e.va + 0x1000, 1288), 1288);
    let out_c = e.read_vm(e.va + 0x1000, 1288);
    assert_eq!(cstr_from(&out_c[112 + 152..112 + 200]), "/usr/libexec");
}

#[test]
fn test_p62_10_proc_pidthreadcounts_33_and_34_perf_level_telemetry_and_monotonic_ticks() {
    let mut e = TestEnv::new(6210, 1);
    let main_tid = e.proc.main_tid();
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6210, PROC_PIDTHREADCOUNTS as u64, 0, 0, 0), 48);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDTHREADCOUNTS as u64, main_tid, e.va, 48), 48);
    let c1 = e.read_vm(e.va, 48);
    assert_eq!((rd_u16(&c1, 0), rd_u16(&c1, 2), rd_u32(&c1, 4)), (1, 0, 0));
    let (ins1, cyc1, usr1, sys1, eng1) = (rd_u64(&c1, 8), rd_u64(&c1, 16), rd_u64(&c1, 24), rd_u64(&c1, 32), rd_u64(&c1, 40));
    assert!(ins1 > 0 && cyc1 > 0 && usr1 > 0 && sys1 > 0 && eng1 > 0);

    e.vfs.record_proc_thread_cpu_ns(6210, main_tid, 5_000_000, 2_000_000).unwrap();
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6210, PROC_PIDTHREADCOUNTS_DARWIN as u64, main_tid, e.va + 64, 48), 48);
    let c2 = e.read_vm(e.va + 64, 48);
    assert!(rd_u64(&c2, 8) > ins1 && rd_u64(&c2, 16) > cyc1 && rd_u64(&c2, 40) > eng1);
    assert_eq!((rd_u64(&c2, 24), rd_u64(&c2, 32)), (usr1 + 5_000_000, sys1 + 2_000_000));
    assert_eq!(e.err(SYS_PROC_INFO, 2, 6210, PROC_PIDTHREADCOUNTS as u64, 0xDEAD_BEEF, e.va, 48), Errno::Esrch.code());
}

#[test]
fn test_p62_11_proc_pidexitreason_enoent_when_unset_and_esrch_for_unknown_pid() {
    let mut e = TestEnv::new(6211, 1);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6211, PROC_PIDEXITREASONBASICINFO as u64, 0, 0, 0), 32);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6211, PROC_PIDEXITREASONINFO as u64, 0, 0, 0), 24);
    assert_eq!(e.err(SYS_PROC_INFO, 2, 6211, PROC_PIDEXITREASONBASICINFO as u64, 0, e.va, 32), Errno::Enoent.code());
    assert_eq!(e.err(SYS_PROC_INFO, 2, 999_999, PROC_PIDEXITREASONBASICINFO as u64, 0, e.va, 32), Errno::Esrch.code());

    let _z = BsdProcess::spawn_new_with_ppid(6299, 6211, 0, Arc::clone(&e.vfs), false);
    e.vfs.record_child_exit_for_proc(6299, 6211, 6299, 0, 0);
    assert_eq!(e.err(SYS_PROC_INFO, 2, 6299, PROC_PIDEXITREASONBASICINFO as u64, 0, e.va, 32), Errno::Enoent.code());
    assert!(e.vfs.reap_child_for_parent(6211, 6211, 6299, false).is_some());
    assert_eq!(e.err(SYS_PROC_INFO, 2, 6299, PROC_PIDEXITREASONBASICINFO as u64, 0, e.va, 32), Errno::Esrch.code());
}

#[test]
fn test_p62_12_terminate_with_payload_520_zombie_exitreasonbasicinfo_32b_and_packed_24b() {
    let mut e = TestEnv::new(6212, 1);
    let victim = BsdProcess::spawn_new_with_ppid(6250, 6212, 0, Arc::clone(&e.vfs), false);
    e.write_vm(e.va, &[0xAA; 20]);
    e.write_vm(e.va + 64, b"jetsam per-process highwater\0");
    e.write_vm(USER_RSP_VA + 8, &OS_REASON_FLAG_GENERATE_CRASH_REPORT.to_le_bytes());

    assert_eq!(e.ok(SYS_TERMINATE_WITH_PAYLOAD, 6250, OS_REASON_JETSAM as u64, 0xBADC_0FFE, e.va, 20, e.va + 64), 0);
    drop(victim);
    e.vfs.record_child_exit_for_proc(6250, 6212, 6250, 0, 9);

    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6250, PROC_PIDEXITREASONBASICINFO as u64, 0, e.va + 256, 32), 32);
    let b32 = e.read_vm(e.va + 256, 32);
    assert_eq!((rd_u32(&b32, 0), rd_u64(&b32, 8), rd_u32(&b32, 24)), (OS_REASON_JETSAM, 0xBADC_0FFE, 20));
    assert_eq!(rd_u64(&b32, 16), OS_REASON_FLAG_FROM_USERSPACE | OS_REASON_FLAG_GENERATE_CRASH_REPORT);

    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6250, PROC_PIDEXITREASONBASICINFO as u64, 0, e.va + 320, 24), 24);
    let b24 = e.read_vm(e.va + 320, 24);
    assert_eq!((rd_u32(&b24, 0), rd_u64(&b24, 4), rd_u32(&b24, 20)), (OS_REASON_JETSAM, 0xBADC_0FFE, 20));
}

#[test]
fn test_p62_13_os_fault_with_payload_529_self_pid_zero_exitreasoninfo_24_and_kcd_buf() {
    let mut e = TestEnv::new(6213, 1);
    e.write_vm(e.va, b"missing symbol _OBJC_CLASS_$_TahoeWidget\0");
    assert_eq!(e.ok(SYS_OS_FAULT_WITH_PAYLOAD, OS_REASON_DYLD as u64, 4, 0, 0, e.va, 0), 0);

    let (eri_va, kcd_out_va) = (e.va + 256, e.va + 512);
    e.write_vm(eri_va + 24, &kcd_out_va.to_le_bytes());
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 0, PROC_PIDEXITREASONINFO as u64, 0, eri_va, 32), 24);
    let hdr = e.read_vm(eri_va, 24);
    assert_eq!((rd_u32(&hdr, 0), rd_u64(&hdr, 4), rd_u32(&hdr, 20)), (OS_REASON_DYLD, 4, 41));
    assert_eq!(cstr_from(&e.read_vm(kcd_out_va, 48)), "missing symbol _OBJC_CLASS_$_TahoeWidget");
}

#[test]
fn test_p62_14_turnstile_blocked_thread_reports_th_state_waiting_and_boosted_curpri() {
    let mut e = TestEnv::new(6214, 1);
    let (owner_tid, waiter_tid) = (e.proc.main_tid(), ((6214u64) << 16) | 9);
    e.proc.register_thread(waiter_tid, 0x7000_9000);

    set_thread_qos_and_base_priority(waiter_tid, THREAD_QOS_USER_INTERACTIVE, BASEPRI_USER_INTERACTIVE, 0);
    let lock_key = ((6214u64) << 48) | 0x4000;
    register_turnstile_waiter(lock_key, waiter_tid, Some(owner_tid));

    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6214, PROC_PIDTHREADINFO as u64, waiter_tid, e.va, 128), 128);
    assert_eq!(rd_i32(&e.read_vm(e.va, 128), 24), TH_STATE_WAITING as i32);

    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6214, PROC_PIDTHREADINFO as u64, owner_tid, e.va + 128, 128), 128);
    assert_eq!(rd_i32(&e.read_vm(e.va + 128, 128), 36), BASEPRI_USER_INTERACTIVE as i32);

    let _ = pop_turnstile_waiters_priority_ordered(lock_key, true, None);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6214, PROC_PIDTHREADINFO as u64, waiter_tid, e.va, 128), 128);
    assert_eq!(rd_i32(&e.read_vm(e.va, 128), 24), TH_STATE_RUNNING as i32);
}

#[test]
fn test_p62_15_proc_info_extended_id_545_multi_thread_list_and_named_threadinfo_parity() {
    let mut e = TestEnv::new(6215, 1);
    let w_tid = ((6215u64) << 16) | 3;
    e.proc.register_thread(w_tid, 0x7000_3000);
    e.vfs.set_proc_thread_name(6215, w_tid, "ExtIdWorker").unwrap();

    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6215, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, e.va, 56), 56);
    let uniq = rd_u64(&e.read_vm(e.va, 56), 16);

    let out_va = e.va + 0x1000;
    e.write_vm(USER_RSP_VA + 8, &out_va.to_le_bytes());
    e.write_vm(USER_RSP_VA + 16, &64u64.to_le_bytes());
    assert_eq!(e.ok(SYS_PROC_INFO_EXTENDED_ID, 2, 6215, PROC_PIDLISTTHREADS as u64, PIF_COMPARE_UNIQUEID as u64, uniq, 0), 16);
    e.write_vm(USER_RSP_VA + 16, &128u64.to_le_bytes());
    assert_eq!(e.ok(SYS_PROC_INFO_EXTENDED_ID, 2, 6215, PROC_PIDTHREADINFO as u64, PIF_COMPARE_UNIQUEID as u64, uniq, w_tid), 128);
    assert_eq!(cstr_from(&e.read_vm(out_va, 128)[48..112]), "ExtIdWorker");
}

#[test]
fn test_p62_16_page_boundary_pthread_setname_np_does_not_fault_into_unmapped_next_page() {
    let mut e = TestEnv::new(6216, 1);
    let single_page = e.proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x3000_0000, false, true, 4096, 0, VmProt::RW).unwrap();
    let edge_va = single_page + 4096 - 9;
    e.write_vm(edge_va, b"edge-thr\0");
    assert_eq!(e.ok(SYS_PROC_INFO, 5, 6216, PROC_SELFSET_THREADNAME as u64, 0, edge_va, 64), 0);
    assert_eq!(e.ok(SYS_PROC_INFO, 2, 6216, PROC_PIDTHREADINFO as u64, 0, e.va, 128), 128);
    assert_eq!(cstr_from(&e.read_vm(e.va, 128)[48..112]), "edge-thr");
}
