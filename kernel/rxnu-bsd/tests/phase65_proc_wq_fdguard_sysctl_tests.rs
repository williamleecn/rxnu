#![forbid(unsafe_code)]

//! Phase LXV (`M322`, `v64.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`) Integration Tests:
//! `#336 proc_info` `PROC_PIDWORKQUEUEINFO(12)` (16B/32B live telemetry), `PROC_PIDFDGUARDINFO(12)` (24B),
//! `PROC_PIDFDCHANNELINFO(10)` (24B), and `kern.*` `[1, 300..=306]` sysctl introspection.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::syscall::consts::SYS_GUARDED_OPEN_NP;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::KqueueInstance;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_OPEN, SYS_PROC_INFO, SYS_SYSCTL, SYS_SYSCTLBYNAME};
use rxnu_bsd::syscall::proc_info_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{GUARD_CLOSE, O_CREAT, O_RDWR, RamFs};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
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
        let mut vm = proc.task.vm.lock();
        let va = vm.map_mach_vm_anonymous_lazy(0, true, false, 0x2_0000, 0, VmProt::RW).unwrap();
        let _ = vm.map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW).unwrap();
        drop(vm);
        Self { vfs, router, proc, va, stats: SyscallStats::default() }
    }

    fn dispatch(&mut self, p: &Arc<BsdProcess>, num: u32, a: [u64; 6]) -> SyscallAction {
        let f = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a[0], arg1_rsi: a[1], arg2_rdx: a[2],
            arg3_r10: a[3], arg4_r8: a[4], arg5_r9: a[5],
            user_rip: 0x1000_0100, user_rsp: USER_RSP_VA, user_rflags: 0x202,
            rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        };
        self.router.dispatch(p, &f, &mut self.stats)
    }

    fn ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let p = Arc::clone(&self.proc);
        match self.dispatch(&p, num, [a0, a1, a2, a3, a4, a5]) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} failed: {other:?}"),
        }
    }
    fn err(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        let p = Arc::clone(&self.proc);
        match self.dispatch(&p, num, [a0, a1, a2, a3, a4, a5]) {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("syscall #{num} expected error, got {other:?}"),
        }
    }
    fn wr(&self, off: u64, bytes: &[u8]) { self.proc.task.vm.lock().write_user_bytes(self.va + off, bytes).unwrap(); }
    fn rd(&self, off: u64, len: usize) -> Vec<u8> { self.proc.task.vm.lock().read_user_bytes(self.va + off, len).unwrap() }
    fn sysctlbyname_i32(&mut self, name: &str) -> i32 {
        let mut cstr = name.as_bytes().to_vec();
        cstr.push(0);
        self.wr(0x000, &cstr);
        self.wr(0x200, &4usize.to_le_bytes());
        self.wr(0x300, &[0u8; 4]);
        let _ = self.ok(SYS_SYSCTLBYNAME, self.va, cstr.len() as u64 - 1, self.va + 0x300, self.va + 0x200, 0, 0);
        rd_i32(&self.rd(0x300, 4), 0)
    }
    fn sysctl_mib(&mut self, mib: &[i32], cap: usize) -> Vec<u8> {
        let mib_bytes: Vec<u8> = mib.iter().flat_map(|v| v.to_le_bytes()).collect();
        self.wr(0x400, &mib_bytes);
        self.wr(0x500, &cap.to_le_bytes());
        self.wr(0x600, &vec![0u8; cap]);
        let _ = self.ok(SYS_SYSCTL, self.va + 0x400, mib.len() as u64, self.va + 0x600, self.va + 0x500, 0, 0);
        let out_len = usize::from_le_bytes(self.rd(0x500, 8).try_into().unwrap());
        self.rd(0x600, out_len)
    }
    fn open_reg_file(&mut self, path: &str) -> i32 {
        let mut cstr = path.as_bytes().to_vec();
        cstr.push(0);
        self.wr(0x1000, &cstr);
        self.ok(SYS_OPEN, self.va + 0x1000, (O_CREAT | O_RDWR) as u64, 0o644, 0, 0, 0) as i32
    }
    fn open_guarded_file(&mut self, path: &str, guard_id: u64, guard_flags: u32) -> i32 {
        let mut cstr = path.as_bytes().to_vec();
        cstr.push(0);
        self.wr(0x1100, &cstr);
        self.wr(0x1200, &guard_id.to_le_bytes());
        self.ok(SYS_GUARDED_OPEN_NP, self.va + 0x1100, self.va + 0x1200, guard_flags as u64, (O_CREAT | O_RDWR | rxnu_bsd::vfs::consts::O_CLOEXEC) as u64, 0o644, 0) as i32
    }
}

fn rd_i32(b: &[u8], o: usize) -> i32 { i32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

#[test]
fn p65_abi_const_sizes_and_flags() {
    assert_eq!(SIZEOF_PROC_WORKQUEUEINFO, 16);
    assert_eq!(SIZEOF_PROC_WORKQUEUEINFO_EXT_DARWIN25, 32);
    assert_eq!(SIZEOF_PROC_FDGUARDINFO, 24);
    assert_eq!(SIZEOF_PROC_FDCHANNELINFO, 24);
    assert_eq!(PROC_PIDWORKQUEUEINFO, 12);
    assert_eq!(PROC_PIDFDCHANNELINFO, 10);
    assert_eq!(PROC_PIDFDGUARDINFO, 12);
    assert_eq!(WQ_EXCEEDED_CONSTRAINED_THREAD_LIMIT, 0x1);
    assert_eq!(WQ_EXCEEDED_TOTAL_THREAD_LIMIT, 0x2);
    assert_eq!(WQ_FLAGS_AVAILABLE, 0x4);
}

#[test]
fn p65_workqueueinfo_probe_zero_returns_32() {
    let mut env = TestEnv::new(501, 1);
    let ret = env.ok(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 501, PROC_PIDWORKQUEUEINFO as u64, 0, 0, 0);
    assert_eq!(ret, SIZEOF_PROC_WORKQUEUEINFO_EXT_DARWIN25 as i64);
}

#[test]
fn p65_workqueueinfo_classic_16b_truncation_matches_header() {
    let mut env = TestEnv::new(502, 1);
    let ret = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 502, PROC_PIDWORKQUEUEINFO as u64,
        0, env.va + 0x2000, SIZEOF_PROC_WORKQUEUEINFO as u64,
    );
    assert_eq!(ret, 16);
    let b = env.rd(0x2000, 16);
    let nthreads = rd_u32(&b, 0x00);
    let runthreads = rd_u32(&b, 0x04);
    let blockedthreads = rd_u32(&b, 0x08);
    let state = rd_u32(&b, 0x0C);
    assert!(nthreads >= 1);
    assert!(runthreads >= 1 && runthreads <= nthreads);
    assert_eq!(runthreads + blockedthreads, nthreads);
    assert_ne!(state & WQ_FLAGS_AVAILABLE, 0);
}

#[test]
fn p65_workqueueinfo_ext_32b_tracks_live_thread_count() {
    let mut env = TestEnv::new(503, 1);
    let _ = env.vfs.register_proc_thread(503, (503u64 << 16) | 2);
    let _ = env.vfs.register_proc_thread(503, (503u64 << 16) | 3);
    let ret = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 503, PROC_PIDWORKQUEUEINFO as u64,
        0, env.va + 0x2000, 32,
    );
    assert_eq!(ret, 32);
    let b = env.rd(0x2000, 32);
    let nthreads = rd_u32(&b, 0x00);
    let runthreads = rd_u32(&b, 0x04);
    let blockedthreads = rd_u32(&b, 0x08);
    assert!(nthreads >= 3);
    assert_eq!(runthreads + blockedthreads, nthreads);
    assert!(rd_u32(&b, 0x18) >= 1);
    assert_eq!(rd_u32(&b, 0x1C), 0);
}

#[test]
fn p65_workqueueinfo_self_zero_pid_resolution() {
    let mut env = TestEnv::new(504, 1);
    let r_self = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 0, PROC_PIDWORKQUEUEINFO as u64,
        0, env.va + 0x2000, 32,
    );
    let b_self = env.rd(0x2000, 32);
    let r_pid = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 504, PROC_PIDWORKQUEUEINFO as u64,
        0, env.va + 0x2100, 32,
    );
    let b_pid = env.rd(0x2100, 32);
    assert_eq!(r_self, 32);
    assert_eq!(r_pid, 32);
    assert_eq!(b_self, b_pid);
}

#[test]
fn p65_workqueueinfo_nonexistent_pid_returns_esrch() {
    let mut env = TestEnv::new(505, 1);
    let err = env.err(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 999_999, PROC_PIDWORKQUEUEINFO as u64,
        0, env.va + 0x2000, 32,
    );
    assert_eq!(err, Errno::Esrch as u32);
}

#[test]
fn p65_workqueueinfo_tracks_live_workloop_count() {
    let mut env = TestEnv::new(506, 1);
    let _ = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 506, PROC_PIDWORKQUEUEINFO as u64,
        0, env.va + 0x2000, 32,
    );
    let before = rd_u32(&env.rd(0x2000, 32), 0x10);
    let wl_kq = KqueueInstance::new();
    env.vfs.bind_proc_workloop_kqueue(506, 0x7001, &wl_kq);
    let _ = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 506, PROC_PIDWORKQUEUEINFO as u64,
        0, env.va + 0x2100, 32,
    );
    let after = rd_u32(&env.rd(0x2100, 32), 0x10);
    assert_eq!(after, before + 1);
}

#[test]
fn p65_pidfdinfo_guardinfo_probe_and_unguarded_fd() {
    let mut env = TestEnv::new(507, 1);
    let fd = env.open_reg_file("/tmp/p65_plain.txt");
    let probe = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDFDINFO as u64, 507, PROC_PIDFDGUARDINFO as u64, fd as u64, 0, 0,
    );
    assert_eq!(probe, 24);
    let ret = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDFDINFO as u64, 507, PROC_PIDFDGUARDINFO as u64,
        fd as u64, env.va + 0x2000, 24,
    );
    assert_eq!(ret, 24);
    let b = env.rd(0x2000, 24);
    assert_eq!(rd_u32(&b, 8), 0);
    assert_eq!(rd_u32(&b, 12), 0);
    assert_eq!(rd_u64(&b, 16), 0);
}

#[test]
fn p65_pidfdinfo_guardinfo_guarded_fd_nonzero_hash() {
    let mut env = TestEnv::new(508, 1);
    let secret_guard: u64 = 0xDEAD_BEEF_CAFE_BABE;
    let gflags = GUARD_CLOSE | rxnu_bsd::vfs::consts::GUARD_DUP;
    let fd = env.open_guarded_file("/tmp/p65_guarded.txt", secret_guard, gflags);
    let ret = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDFDINFO as u64, 508, PROC_PIDFDGUARDINFO as u64,
        fd as u64, env.va + 0x2000, 24,
    );
    assert_eq!(ret, 24);
    let b = env.rd(0x2000, 24);
    assert_eq!(rd_u32(&b, 8), gflags);
    assert_eq!(rd_u32(&b, 12), 1);
    let hash = rd_u64(&b, 16);
    assert_ne!(hash, 0);
    assert_ne!(hash, secret_guard);
}

#[test]
fn p65_pidfdinfo_guardinfo_bad_fd_returns_ebadf() {
    let mut env = TestEnv::new(509, 1);
    let err = env.err(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDFDINFO as u64, 509, PROC_PIDFDGUARDINFO as u64,
        999, env.va + 0x2000, 24,
    );
    assert_eq!(err, Errno::Ebadf as u32);
}

#[test]
fn p65_pidfdinfo_channelinfo_non_channel_fd_returns_einval() {
    let mut env = TestEnv::new(510, 1);
    let fd = env.open_reg_file("/tmp/p65_not_chan.txt");
    let err = env.err(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDFDINFO as u64, 510, PROC_PIDFDCHANNELINFO as u64,
        fd as u64, env.va + 0x2000, 24,
    );
    assert_eq!(err, Errno::Einval as u32);
}

#[test]
fn p65_sysctl_wq_and_maxthreadgroups_values() {
    let mut env = TestEnv::new(511, 1);
    assert_eq!(env.sysctlbyname_i32("kern.wq_nthreads_max"), 512);
    assert!(env.sysctlbyname_i32("kern.wq_constrained_threads") >= 4);
    assert_eq!(env.sysctlbyname_i32("kern.maxthreadgroups"), 1024);
    assert_eq!(env.sysctlbyname_i32("kern.ipc.maxsockbuf"), 8_388_608);
}

#[test]
fn p65_sysctl_live_num_tasks_and_num_threads() {
    let mut env = TestEnv::new(512, 1);
    let t0 = env.sysctlbyname_i32("kern.num_tasks");
    let th0 = env.sysctlbyname_i32("kern.num_threads");
    assert!(t0 >= 1 && th0 >= t0);
    let _p2 = BsdProcess::spawn_new_with_ppid(513, 512, 0, Arc::clone(&env.vfs), false);
    let t1 = env.sysctlbyname_i32("kern.num_tasks");
    let th1 = env.sysctlbyname_i32("kern.num_threads");
    assert_eq!(t1, t0 + 1);
    assert!(th1 >= th0 + 1);
}

#[test]
fn p65_sysctl_proc_uniqidentifier_feature_flag() {
    let mut env = TestEnv::new(514, 1);
    assert_eq!(env.sysctlbyname_i32("kern.proc_uniqidentifier_info"), 1);
    let sz = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 514, PROC_PIDUNIQIDENTIFIERINFO as u64, 0, 0, 0,
    );
    assert_eq!(sz, SIZEOF_PROC_UNIQIDENTIFIERINFO as i64);
}

#[test]
fn p65_sysctl_tree_next_and_oidfmt_walk_300_to_306() {
    let mut env = TestEnv::new(515, 1);
    let mut cur = vec![1, 299];
    for expected in 300..=306 {
        let next_raw = env.sysctl_mib(&[0, 2, cur[0], cur[1]], 16);
        assert_eq!(next_raw.len(), 8);
        let next_mib = [rd_i32(&next_raw, 0), rd_i32(&next_raw, 4)];
        assert_eq!(next_mib, [1, expected]);
        let name_raw = env.sysctl_mib(&[0, 1, 1, expected], 64);
        assert!(name_raw.starts_with(b"kern."));
        let fmt_raw = env.sysctl_mib(&[0, 4, 1, expected], 16);
        assert!(fmt_raw.len() >= 6 && fmt_raw[4] == b'I');
        cur = next_mib.to_vec();
    }
}

#[test]
fn p65_regression_uniqid_coalition_uptrs_unchanged() {
    let mut env = TestEnv::new(516, 1);
    let uniq_sz = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 516, PROC_PIDUNIQIDENTIFIERINFO as u64,
        0, env.va + 0x2000, SIZEOF_PROC_UNIQIDENTIFIERINFO as u64,
    );
    assert_eq!(uniq_sz, 56);
    let coal_sz = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 516, PROC_PIDCOALITIONINFO as u64,
        0, env.va + 0x2100, SIZEOF_PROC_PIDCOALITIONINFO as u64,
    );
    assert_eq!(coal_sz, 24);
    let uptr_sz = env.ok(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64, 516, PROC_PIDLISTUPTRS as u64, 0, 0, 0,
    );
    assert!(uptr_sz >= 0);
}
