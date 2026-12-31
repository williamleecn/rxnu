#![forbid(unsafe_code)]

//! Phase LXXIV (`M367`, `v73.0.0` GA — 56-Stage Tahoe Aqua Desktop & `138/138` Darwin 25 CLIs)
//! Integration Tests: `CTL_KERN [1, 355..=360]` string introspection via `sysctl`,
//! `sysctlbyname`, `CTL_SYSCTL` meta-queries, sizing, and `ENOENT`/`ENOMEM` boundaries.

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

    fn sysctlbyname_str(&mut self, name: &str, cap: usize) -> String {
        let mut cstr = name.as_bytes().to_vec();
        cstr.push(0);
        self.wr(0x000, &cstr);
        self.wr(0x200, &cap.to_le_bytes());
        self.wr(0x300, &vec![0u8; cap]);
        let _ = self.ok(SYS_SYSCTLBYNAME, self.va, name.len() as u64, self.va + 0x300, self.va + 0x200, 0, 0);
        let out_len = usize::from_le_bytes(self.rd(0x200, 8).try_into().unwrap());
        let raw = self.rd(0x300, out_len);
        assert_eq!(raw.last().copied(), Some(0), "missing NUL terminator for {name}");
        String::from_utf8(raw[..raw.len() - 1].to_vec()).unwrap()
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
        let ctl_bytes: Vec<u8> = [0i32, 3i32].iter().flat_map(|v| v.to_le_bytes()).collect();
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

const P74_KERN_NAMES: &[(i32, &str)] = &[
    (355, "kern.rxnu_p74_fd_dup_cloexec_summary"),
    (356, "kern.rxnu_p74_dtablesize_nofile_summary"),
    (357, "kern.rxnu_p74_kim_ext_appex_summary"),
    (358, "kern.rxnu_p74_vim_ext_appex_summary"),
    (359, "kern.rxnu_p74_tahoe_138cli_summary"),
    (360, "kern.rxnu_p74_v73_release_readiness"),
];

#[test]
fn p74_leaf_355_fd_dup_cloexec_summary_format() {
    let mut env = TestEnv::new(1401);
    let s = env.sysctlbyname_str("kern.rxnu_p74_fd_dup_cloexec_summary", 128);
    assert!(s.starts_with("dup_ops=") && s.contains(" cloexec_ops=") && s.ends_with(" status=ready"));
}

#[test]
fn p74_leaf_356_dtablesize_nofile_summary_format() {
    let mut env = TestEnv::new(1402);
    let s = env.sysctlbyname_str("kern.rxnu_p74_dtablesize_nofile_summary", 128);
    assert!(s.starts_with("dtablesize=1024 queries=") && s.ends_with(" status=ready"));
}

#[test]
fn p74_leaf_357_kim_ext_appex_summary_exact() {
    let mut env = TestEnv::new(1403);
    assert_eq!(env.sysctlbyname_str("kern.rxnu_p74_kim_ext_appex_summary", 128), "stage=54 app=KIM_Extension.appex status=ready");
}

#[test]
fn p74_leaf_358_vim_ext_appex_summary_exact() {
    let mut env = TestEnv::new(1404);
    assert_eq!(env.sysctlbyname_str("kern.rxnu_p74_vim_ext_appex_summary", 128), "stage=55 app=VIM_Extension.appex status=ready");
}

#[test]
fn p74_leaf_359_tahoe_138cli_summary_exact() {
    let mut env = TestEnv::new(1405);
    assert_eq!(env.sysctlbyname_str("kern.rxnu_p74_tahoe_138cli_summary", 128), "phase=74 clis=138 darwin=25.6.0 build=25G342");
}

#[test]
fn p74_leaf_360_v73_release_readiness_exact() {
    let mut env = TestEnv::new(1406);
    assert_eq!(env.sysctlbyname_str("kern.rxnu_p74_v73_release_readiness", 128), "version=73.0.0 stages=56 clis=138 lt400=1 ready=1");
}

#[test]
fn p74_name2oid_roundtrip_355_to_360() {
    let mut env = TestEnv::new(1407);
    for &(leaf, name) in P74_KERN_NAMES {
        assert_eq!(env.name2oid(name), vec![1, leaf], "name2oid mismatch for {name}");
    }
}

#[test]
fn p74_mib_matches_sysctlbyname_bytes() {
    let mut env = TestEnv::new(1408);
    for &(leaf, name) in P74_KERN_NAMES {
        let by_name = format!("{}\0", env.sysctlbyname_str(name, 128)).into_bytes();
        assert_eq!(env.sysctl_mib(&[1, leaf], 128), by_name, "MIB mismatch for {name}");
    }
}

#[test]
fn p74_probe_len_matches_nul_terminated_size() {
    let mut env = TestEnv::new(1409);
    for &(_, name) in P74_KERN_NAMES {
        let probed = env.sysctlbyname_probe_len(name);
        let actual = env.sysctlbyname_str(name, 128).len() + 1;
        assert_eq!(probed, actual, "probe len mismatch for {name}");
    }
}

#[test]
fn p74_sysctl_tree_next_oidname_walk_354_to_360() {
    let mut env = TestEnv::new(1410);
    let mut cur = [1, 354];
    for &(leaf, name) in P74_KERN_NAMES {
        let next_raw = env.sysctl_mib(&[0, 2, cur[0], cur[1]], 16);
        let next_mib = [rd_i32(&next_raw, 0), rd_i32(&next_raw, 4)];
        assert_eq!(next_mib, [1, leaf]);
        assert_eq!(env.sysctl_mib(&[0, 1, 1, leaf], 64), format!("{name}\0").into_bytes());
        cur = next_mib;
    }
}

#[test]
fn p74_sysctl_tree_oidfmt_kind_is_rd_string() {
    let mut env = TestEnv::new(1411);
    const CTLFLAG_RD_STRING: u32 = 0x8000_0000 | 3;
    for &(leaf, name) in P74_KERN_NAMES {
        let fmt_raw = env.sysctl_mib(&[0, 4, 1, leaf], 16);
        assert_eq!(rd_u32(&fmt_raw, 0), CTLFLAG_RD_STRING, "kind mismatch for {name}");
        assert_eq!(&fmt_raw[4..], b"A\0", "fmt mismatch for {name}");
    }
}

#[test]
fn p74_sysctl_tree_transition_from_360_to_vm_2_2() {
    let mut env = TestEnv::new(1412);
    // Leaves 361..=366 are kern.rxnu_boot_audit*; 366 transitions to vm.loadavg [2, 2].
    let next_from_360 = env.sysctl_mib(&[0, 2, 1, 360], 16);
    assert_eq!(next_from_360.len(), 8);
    assert_eq!([rd_i32(&next_from_360, 0), rd_i32(&next_from_360, 4)], [1, 361]);
    let next_from_366 = env.sysctl_mib(&[0, 2, 1, 366], 16);
    assert_eq!(next_from_366.len(), 8);
    assert_eq!([rd_i32(&next_from_366, 0), rd_i32(&next_from_366, 4)], [2, 2]);
}

#[test]
fn p74_sysctl_unknown_kern_361_returns_enoent() {
    let mut env = TestEnv::new(1413);
    // Leaf 367 is immediately past the kern.rxnu_boot_audit* leaves (361..=366).
    let mib_bytes: Vec<u8> = [1i32, 367].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &64usize.to_le_bytes());
    assert_eq!(env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0), Errno::Enoent as u32);
}

#[test]
fn p74_sysctlbyname_unknown_p74_leaf_returns_enoent() {
    let mut env = TestEnv::new(1414);
    let name = b"kern.rxnu_p74_nonexistent\0";
    env.wr(0x000, name);
    env.wr(0x200, &64usize.to_le_bytes());
    assert_eq!(env.err(SYS_SYSCTLBYNAME, env.va, (name.len() - 1) as u64, env.va + 0x300, env.va + 0x200, 0, 0), Errno::Enoent as u32);
}

#[test]
fn p74_sysctl_short_buffer_returns_enomem_and_required_len() {
    let mut env = TestEnv::new(1415);
    let expected = b"version=73.0.0 stages=56 clis=138 lt400=1 ready=1\0".len();
    let mib_bytes: Vec<u8> = [1i32, 360].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &8usize.to_le_bytes());
    assert_eq!(env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0), Errno::Enomem as u32);
    assert_eq!(usize::from_le_bytes(env.rd(0x500, 8).try_into().unwrap()), expected);
}

#[test]
fn p74_regression_phase73_kern_349_to_354_unchanged() {
    let mut env = TestEnv::new(1416);
    for (leaf, expected) in [(349, 16_384), (350, 100), (351, 1), (352, 16_384), (353, 4_096), (354, 1)] {
        assert_eq!(rd_i32(&env.sysctl_mib(&[1, leaf], 4), 0), expected);
    }
}
