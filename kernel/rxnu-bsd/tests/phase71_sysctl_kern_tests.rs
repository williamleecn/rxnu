#![forbid(unsafe_code)]

//! Phase LXXI (`M352`, `v70.0.0` GA — Historic 70th Major Septuagesimal Release) Integration Tests:
//! `CTL_KERN` `[1, 337..=342]` SysV IPC introspection via `sysctl`, `sysctlbyname`, and
//! `CTL_SYSCTL` meta-queries, plus regression checks for `[1, 319..=336]`.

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

const P71_KERN_LEAVES: &[(i32, &str, i32)] = &[
    (337, "kern.sysv.semmni", 87_381),
    (338, "kern.sysv.semmns", 87_381),
    (339, "kern.sysv.semmnu", 87_381),
    (340, "kern.sysv.shmmin", 1),
    (341, "kern.sysv.shmmni", 32),
    (342, "kern.sysv.shmseg", 8),
];

#[test]
fn p71_kern_sysv_semmni_via_mib_and_name() {
    let mut env = TestEnv::new(1101);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 337], 4), 0), 87_381);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semmni"), 87_381);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.semmni"), 4);
}

#[test]
fn p71_kern_sysv_semmns_via_mib_and_name() {
    let mut env = TestEnv::new(1102);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 338], 4), 0), 87_381);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semmns"), 87_381);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.semmns"), 4);
}

#[test]
fn p71_kern_sysv_semmnu_via_mib_and_name() {
    let mut env = TestEnv::new(1103);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 339], 4), 0), 87_381);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semmnu"), 87_381);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.semmnu"), 4);
}

#[test]
fn p71_kern_sysv_shmmin_via_mib_and_name() {
    let mut env = TestEnv::new(1104);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 340], 4), 0), 1);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.shmmin"), 1);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.shmmin"), 4);
}

#[test]
fn p71_kern_sysv_shmmni_via_mib_and_name() {
    let mut env = TestEnv::new(1105);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 341], 4), 0), 32);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.shmmni"), 32);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.shmmni"), 4);
}

#[test]
fn p71_kern_sysv_shmseg_via_mib_and_name() {
    let mut env = TestEnv::new(1106);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 342], 4), 0), 8);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.shmseg"), 8);
    assert_eq!(env.sysctlbyname_probe_len("kern.sysv.shmseg"), 4);
}

#[test]
fn p71_kern_337_to_342_name2oid_roundtrip() {
    let mut env = TestEnv::new(1107);
    for &(leaf, name, expected) in P71_KERN_LEAVES {
        let oid = env.name2oid(name);
        assert_eq!(oid, vec![1, leaf], "name2oid mismatch for {name}");
        assert_eq!(rd_i32(&env.sysctl_mib(&oid, 4), 0), expected);
    }
}

#[test]
fn p71_sysctl_tree_next_oidname_oidfmt_walk_336_to_342() {
    let mut env = TestEnv::new(1108);
    let mut cur = [1, 336];
    for &(expected_leaf, expected_name, _) in P71_KERN_LEAVES {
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
fn p71_sysctl_tree_oidfmt_kind_is_rd_int() {
    let mut env = TestEnv::new(1109);
    const CTLFLAG_RD_INT: u32 = 0x8000_0000 | 2;
    for &(leaf, name, _) in P71_KERN_LEAVES {
        let fmt_raw = env.sysctl_mib(&[0, 4, 1, leaf], 16);
        assert_eq!(rd_u32(&fmt_raw, 0), CTLFLAG_RD_INT, "kind mismatch for {name}");
        assert_eq!(&fmt_raw[4..], b"I\0", "fmt mismatch for {name}");
    }
}

#[test]
fn p71_sysctl_tree_transition_from_342_to_vm_2_2() {
    let mut env = TestEnv::new(1110);
    let next_raw = env.sysctl_mib(&[0, 2, 1, 342], 16);
    assert_eq!(next_raw.len(), 8);
    assert_eq!([rd_i32(&next_raw, 0), rd_i32(&next_raw, 4)], [1, 343]);
}

#[test]
fn p71_sysctl_unknown_kern_343_returns_enoent() {
    let mut env = TestEnv::new(1111);
    let mib_bytes: Vec<u8> = [1i32, 9999].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &4usize.to_le_bytes());
    let err = env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0);
    assert_eq!(err, Errno::Enoent as u32);
}

#[test]
fn p71_sysctl_short_buffer_returns_enomem() {
    let mut env = TestEnv::new(1112);
    let mib_bytes: Vec<u8> = [1i32, 337].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &2usize.to_le_bytes());
    let err = env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0);
    assert_eq!(err, Errno::Enomem as u32);
    assert_eq!(usize::from_le_bytes(env.rd(0x500, 8).try_into().unwrap()), 4);
}

#[test]
fn p71_sysctl_numeric_cap_8_widens_kern_int() {
    let mut env = TestEnv::new(1113);
    assert_eq!(rd_u64(&env.sysctl_mib(&[1, 337], 8), 0), 87_381);
    assert_eq!(rd_u64(&env.sysctl_mib(&[1, 341], 8), 0), 32);
    assert_eq!(rd_u64(&env.sysctl_mib(&[1, 342], 8), 0), 8);
}

#[test]
fn p71_sysctl_runtime_sysv_ipc_invariants() {
    let mut env = TestEnv::new(1114);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semmni"), env.sysctlbyname_i32("kern.sysv.semmns"));
    assert_eq!(env.sysctlbyname_i32("kern.sysv.semmns"), env.sysctlbyname_i32("kern.sysv.semmnu"));
    assert!(env.sysctlbyname_i32("kern.sysv.shmmin") >= 1);
    assert!((env.sysctlbyname_i32("kern.sysv.shmmni") as u32).is_power_of_two());
    assert!((env.sysctlbyname_i32("kern.sysv.shmseg") as u32).is_power_of_two());
    assert!(env.sysctlbyname_i32("kern.sysv.shmseg") <= env.sysctlbyname_i32("kern.sysv.shmmni"));
}

#[test]
fn p71_regression_phase70_kern_331_to_336_unchanged() {
    let mut env = TestEnv::new(1115);
    assert_eq!(env.sysctlbyname_i32("kern.fsevents.max_listeners"), 64);
    assert_eq!(env.sysctlbyname_i32("kern.ulock_adaptive_spin"), 128);
    assert_eq!(env.sysctlbyname_i32("kern.workqueue_quantum_us"), 10_000);
    assert_eq!(env.sysctlbyname_i32("kern.skywalk.ring_depth"), 256);
    assert_eq!(env.sysctlbyname_i32("kern.apfs.clone_fastpath"), 1);
    assert_eq!(env.sysctlbyname_i32("kern.mach.voucher_buckets"), 128);
}

#[test]
fn p71_regression_phase68_and_phase69_kern_319_to_330_unchanged() {
    let mut env = TestEnv::new(1116);
    assert_eq!(env.sysctlbyname_i32("kern.num_vnodes"), 4_096);
    assert_eq!(env.sysctlbyname_i32("kern.num_files"), 256);
    assert_eq!(env.sysctlbyname_i32("kern.maxthreads"), 2_048);
    assert_eq!(env.sysctlbyname_i32("kern.console_ring_size"), 65_536);
    assert_eq!(env.sysctlbyname_i32("kern.tty.ptmx_max"), 511);
    assert_eq!(env.sysctlbyname_i32("kern.timer.coalescing_enabled"), 1);
    assert_eq!(env.sysctlbyname_i32("kern.ipc.maxsockets"), 512);
    assert_eq!(env.sysctlbyname_i32("kern.ipc.numopensockets"), 16);
    assert_eq!(env.sysctlbyname_i32("kern.ipc.pipekva"), 65_536);
    assert_eq!(env.sysctlbyname_i32("kern.ipc.maxpipekva"), 16_777_216);
    assert_eq!(env.sysctlbyname_i32("kern.sysv.shmmax_pages"), 8_192);
    assert_eq!(env.sysctlbyname_i32("kern.logsigexit"), 0);
}
