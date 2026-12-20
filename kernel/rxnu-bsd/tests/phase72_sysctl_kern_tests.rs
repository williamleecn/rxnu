#![forbid(unsafe_code)]

//! Phase LXXII (`M357`, `v71.0.0` GA — 52-Stage Tahoe Aqua Desktop & `126/126` Darwin 25 CLIs)
//! Integration Tests: `CTL_KERN` `[1, 343..=348]` SysV Semaphore/Shared-Memory introspection via
//! `sysctl`, `sysctlbyname`, and `CTL_SYSCTL` meta-queries, plus regressions on `[1, 331..=342]`.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_SYSCTL, SYS_SYSCTLBYNAME};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const USER_STACK_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

struct TestEnv {
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl TestEnv {
    fn new(pid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new_with_ppid(pid, 1, 0, vfs, false);
        let mut vm = proc.task.vm.lock();
        let va = vm.map_mach_vm_anonymous_lazy(0, true, false, 0x2_0000, 0, VmProt::RW).unwrap();
        let _ = vm.map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW).unwrap();
        drop(vm);
        Self { router, proc, va, stats: SyscallStats::default() }
    }

    fn dispatch(&mut self, num: u32, a: [u64; 6]) -> SyscallAction {
        let p = Arc::clone(&self.proc);
        let f = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a[0], arg1_rsi: a[1], arg2_rdx: a[2],
            arg3_r10: a[3], arg4_r8: a[4], arg5_r9: a[5],
            user_rip: 0x1000_0100, user_rsp: USER_RSP_VA, user_rflags: 0x202,
            rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        };
        self.router.dispatch(&p, &f, &mut self.stats)
    }

    fn ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        match self.dispatch(num, [a0, a1, a2, a3, a4, a5]) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} failed: {other:?}"),
        }
    }

    fn err(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        match self.dispatch(num, [a0, a1, a2, a3, a4, a5]) {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("syscall #{num} expected error, got {other:?}"),
        }
    }

    fn wr(&self, off: u64, bytes: &[u8]) {
        self.proc.task.vm.lock().write_user_bytes(self.va + off, bytes).unwrap();
    }

    fn rd(&self, off: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(self.va + off, len).unwrap()
    }

    fn sysctlbyname_bytes(&mut self, name: &str, cap: usize) -> Vec<u8> {
        let mut cstr = name.as_bytes().to_vec();
        cstr.push(0);
        self.wr(0x000, &cstr);
        self.wr(0x200, &cap.to_le_bytes());
        self.wr(0x300, &vec![0u8; cap]);
        let _ = self.ok(SYS_SYSCTLBYNAME, self.va, name.len() as u64, self.va + 0x300, self.va + 0x200, 0, 0);
        let out_len = usize::from_le_bytes(self.rd(0x200, 8).try_into().unwrap());
        self.rd(0x300, out_len)
    }

    fn sysctlbyname_i32(&mut self, name: &str) -> i32 {
        rd_i32(&self.sysctlbyname_bytes(name, 4), 0)
    }

    fn sysctlbyname_probe_len(&mut self, name: &str) -> usize {
        let mut cstr = name.as_bytes().to_vec();
        cstr.push(0);
        self.wr(0x000, &cstr);
        self.wr(0x200, &0usize.to_le_bytes());
        let _ = self.ok(SYS_SYSCTLBYNAME, self.va, name.len() as u64, 0, self.va + 0x200, 0, 0);
        usize::from_le_bytes(self.rd(0x200, 8).try_into().unwrap())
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

    fn name2oid(&mut self, name: &str) -> Vec<i32> {
        let mut cstr = name.as_bytes().to_vec();
        cstr.push(0);
        let ctl = [0i32, 3i32];
        let ctl_bytes: Vec<u8> = ctl.iter().flat_map(|v| v.to_le_bytes()).collect();
        self.wr(0x800, &ctl_bytes);
        self.wr(0x840, &64usize.to_le_bytes());
        self.wr(0x880, &cstr);
        let _ = self.ok(SYS_SYSCTL, self.va + 0x800, 2, self.va + 0x900, self.va + 0x840, self.va + 0x880, name.len() as u64);
        let len = usize::from_le_bytes(self.rd(0x840, 8).try_into().unwrap());
        self.rd(0x900, len).chunks_exact(4).map(|c| rd_i32(c, 0)).collect()
    }
}

fn rd_i32(b: &[u8], o: usize) -> i32 { i32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

const P72_KERN_LEAVES: &[(i32, &str, i32)] = &[
    (343, "kern.sysv.shmmax", 4_194_304),
    (344, "kern.sysv.shmall", 1_024),
    (345, "kern.sysv.semmsl", 87_381),
    (346, "kern.sysv.semopm", 5),
    (347, "kern.sysv.semume", 10),
    (348, "kern.sysv.semvmx", 32_767),
];

#[test]
fn p72_kern_sysv_shmmax_via_mib_and_name() {
    let mut env = TestEnv::new(1201);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 343], 4), 0), 4_194_304);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.shmmax"), 4_194_304);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.shmmax"), 4);
}

#[test]
fn p72_kern_sysv_shmall_via_mib_and_name() {
    let mut env = TestEnv::new(1202);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 344], 4), 0), 1_024);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.shmall"), 1_024);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.shmall"), 4);
}

#[test]
fn p72_kern_sysv_semmsl_via_mib_and_name() {
    let mut env = TestEnv::new(1203);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 345], 4), 0), 87_381);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semmsl"), 87_381);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.semmsl"), 4);
}

#[test]
fn p72_kern_sysv_semopm_via_mib_and_name() {
    let mut env = TestEnv::new(1204);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 346], 4), 0), 5);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semopm"), 5);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.semopm"), 4);
}

#[test]
fn p72_kern_sysv_semume_via_mib_and_name() {
    let mut env = TestEnv::new(1205);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 347], 4), 0), 10);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semume"), 10);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.semume"), 4);
}

#[test]
fn p72_kern_sysv_semvmx_via_mib_and_name() {
    let mut env = TestEnv::new(1206);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 348], 4), 0), 32_767);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semvmx"), 32_767);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.semvmx"), 4);
}

#[test]
fn p72_kern_343_to_348_name2oid_roundtrip() {
    let mut env = TestEnv::new(1207);
    for &(leaf, name, expected) in P72_KERN_LEAVES {
        let oid = env.name2oid(name);
        assert_eq!(oid, vec![1, leaf], "name2oid mismatch for {name}");
        assert_eq!(rd_i32(&env.sysctl_mib(&oid, 4), 0), expected);
    }
}

#[test]
fn p72_sysctl_tree_next_oidname_oidfmt_walk_342_to_348() {
    let mut env = TestEnv::new(1208);
    let mut cur = [1, 342];
    for &(expected_leaf, expected_name, _) in P72_KERN_LEAVES {
        let next_raw = env.sysctl_mib(&[0, 2, cur[0], cur[1]], 16);
        assert_eq!(next_raw.len(), 8);
        let next_mib = [rd_i32(&next_raw, 0), rd_i32(&next_raw, 4)];
        assert_eq!(next_mib, [1, expected_leaf]);
        let name_raw = env.sysctl_mib(&[0, 1, 1, expected_leaf], 64);
        assert_eq!(name_raw, format!("{expected_name}\0").into_bytes());
        let fmt_raw = env.sysctl_mib(&[0, 4, 1, expected_leaf], 16);
        assert!(fmt_raw.len() >= 6 && &fmt_raw[4..] == b"I\0");
        cur = next_mib;
    }
}

#[test]
fn p72_sysctl_tree_oidfmt_kind_is_rd_int() {
    let mut env = TestEnv::new(1209);
    const CTLFLAG_RD_INT: u32 = 0x8000_0000 | 2;
    for &(leaf, name, _) in P72_KERN_LEAVES {
        let fmt_raw = env.sysctl_mib(&[0, 4, 1, leaf], 16);
        assert_eq!(rd_u32(&fmt_raw, 0), CTLFLAG_RD_INT, "kind mismatch for {name}");
        assert_eq!(&fmt_raw[4..], b"I\0", "fmt mismatch for {name}");
    }
}

#[test]
fn p72_sysctl_tree_transition_from_348_to_vm_2_2() {
    let mut env = TestEnv::new(1210);
    let next_raw = env.sysctl_mib(&[0, 2, 1, 348], 16);
    assert_eq!(next_raw.len(), 8);
    assert_eq!([rd_i32(&next_raw, 0), rd_i32(&next_raw, 4)], [1, 349]);
}

#[test]
fn p72_sysctl_unknown_kern_349_returns_enoent() {
    let mut env = TestEnv::new(1211);
    let mib_bytes: Vec<u8> = [1i32, 9999].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &4usize.to_le_bytes());
    let err = env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0);
    assert_eq!(err, Errno::Enoent as u32);
}

#[test]
fn p72_sysctl_short_buffer_returns_enomem() {
    let mut env = TestEnv::new(1212);
    let mib_bytes: Vec<u8> = [1i32, 343].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &2usize.to_le_bytes());
    let err = env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0);
    assert_eq!(err, Errno::Enomem as u32);
    assert_eq!(usize::from_le_bytes(env.rd(0x500, 8).try_into().unwrap()), 4);
}

#[test]
fn p72_sysctl_numeric_cap_8_widens_kern_int() {
    let mut env = TestEnv::new(1213);
    assert_eq!(rd_u64(&env.sysctl_mib(&[1, 343], 8), 0), 4_194_304);
    assert_eq!(rd_u64(&env.sysctl_mib(&[1, 344], 8), 0), 1_024);
    assert_eq!(rd_u64(&env.sysctl_mib(&[1, 348], 8), 0), 32_767);
}

#[test]
fn p72_sysctl_runtime_sysv_shm_sem_invariants() {
    let mut env = TestEnv::new(1214);
    let shmmax = env.sysctlbyname_i32("kern.sysv.shmmax");
    let shmall = env.sysctlbyname_i32("kern.sysv.shmall");
    assert_eq!(shmmax, shmall * 4_096);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semmsl"), env.sysctlbyname_i32("kern.sysv.semmni"));
    assert!(env.sysctlbyname_i32("kern.sysv.semopm") >= 1);
    assert!(env.sysctlbyname_i32("kern.sysv.semume") >= env.sysctlbyname_i32("kern.sysv.semopm"));
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semvmx"), i16::MAX as i32);
}

#[test]
fn p72_regression_phase71_kern_337_to_342_unchanged() {
    let mut env = TestEnv::new(1215);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semmni"), 87_381);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semmns"), 87_381);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semmnu"), 87_381);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.shmmin"), 1);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.shmmni"), 32);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.shmseg"), 8);
}

#[test]
fn p72_regression_phase70_kern_331_to_336_unchanged() {
    let mut env = TestEnv::new(1216);
    assert_eq!(env.sysctlbyname_i32("kern.fsevents.max_listeners"), 64);
    assert_eq!(env.sysctlbyname_i32("kern.ulock_adaptive_spin"), 128);
    assert_eq!(env.sysctlbyname_i32("kern.workqueue_quantum_us"), 10_000);
    assert_eq!(env.sysctlbyname_i32("kern.skywalk.ring_depth"), 256);
    assert_eq!(env.sysctlbyname_i32("kern.apfs.clone_fastpath"), 1);
    assert_eq!(env.sysctlbyname_i32("kern.mach.voucher_buckets"), 128);
}
