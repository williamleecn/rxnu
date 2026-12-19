#![forbid(unsafe_code)]

//! Phase LXVIII (`M337`, `v67.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`) Integration Tests:
//! `CTL_KERN` `[1, 319..=324]` vnode/file/thread/console/PTY/timer introspection via `sysctl`,
//! `sysctlbyname`, and `CTL_SYSCTL` meta-queries.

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

const P68_KERN_LEAVES: &[(i32, &str, i32)] = &[
    (319, "kern.num_vnodes", 4_096),
    (320, "kern.num_files", 256),
    (321, "kern.maxthreads", 2_048),
    (322, "kern.console_ring_size", 65_536),
    (323, "kern.tty.ptmx_max", 511),
    (324, "kern.timer.coalescing_enabled", 1),
];

#[test]
fn p68_kern_num_vnodes_via_mib_and_name() {
    let mut env = TestEnv::new(801);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 319], 4), 0), 4_096);
    assert_eq!(env.sysctlbyname_i32("kern.num_vnodes"), 4_096);
    assert_eq!(env.sysctlbyname_probe_len("kern.num_vnodes"), 4);
}

#[test]
fn p68_kern_num_files_via_mib_and_name() {
    let mut env = TestEnv::new(802);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 320], 4), 0), 256);
    assert_eq!(env.sysctlbyname_i32("kern.num_files"), 256);
    assert_eq!(env.sysctlbyname_probe_len("kern.num_files"), 4);
}

#[test]
fn p68_kern_maxthreads_via_mib_and_name() {
    let mut env = TestEnv::new(803);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 321], 4), 0), 2_048);
    assert_eq!(env.sysctlbyname_i32("kern.maxthreads"), 2_048);
    assert_eq!(env.sysctlbyname_probe_len("kern.maxthreads"), 4);
}

#[test]
fn p68_kern_console_ring_size_via_mib_and_name() {
    let mut env = TestEnv::new(804);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 322], 4), 0), 65_536);
    assert_eq!(env.sysctlbyname_i32("kern.console_ring_size"), 65_536);
    assert_eq!(env.sysctlbyname_probe_len("kern.console_ring_size"), 4);
}

#[test]
fn p68_kern_tty_ptmx_max_via_mib_and_name() {
    let mut env = TestEnv::new(805);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 323], 4), 0), 511);
    assert_eq!(env.sysctlbyname_i32("kern.tty.ptmx_max"), 511);
    assert_eq!(env.sysctlbyname_probe_len("kern.tty.ptmx_max"), 4);
}

#[test]
fn p68_kern_timer_coalescing_enabled_via_mib_and_name() {
    let mut env = TestEnv::new(806);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 324], 4), 0), 1);
    assert_eq!(env.sysctlbyname_i32("kern.timer.coalescing_enabled"), 1);
    assert_eq!(env.sysctlbyname_probe_len("kern.timer.coalescing_enabled"), 4);
}

#[test]
fn p68_kern_319_to_324_name2oid_roundtrip() {
    let mut env = TestEnv::new(807);
    for &(leaf, name, expected) in P68_KERN_LEAVES {
        let oid = env.name2oid(name);
        assert_eq!(oid, vec![1, leaf], "name2oid mismatch for {name}");
        assert_eq!(rd_i32(&env.sysctl_mib(&oid, 4), 0), expected);
    }
}

#[test]
fn p68_sysctl_tree_next_oidname_oidfmt_walk_319_to_324() {
    let mut env = TestEnv::new(808);
    let mut cur = [1, 318];
    for &(expected_leaf, expected_name, _) in P68_KERN_LEAVES {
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
fn p68_sysctl_tree_oidfmt_kind_is_rd_int() {
    let mut env = TestEnv::new(809);
    const CTLFLAG_RD_INT: u32 = 0x8000_0000 | 2;
    for &(leaf, name, _) in P68_KERN_LEAVES {
        let fmt_raw = env.sysctl_mib(&[0, 4, 1, leaf], 16);
        assert_eq!(rd_u32(&fmt_raw, 0), CTLFLAG_RD_INT, "kind mismatch for {name}");
        assert_eq!(&fmt_raw[4..], b"I\0", "fmt mismatch for {name}");
    }
}

#[test]
fn p68_sysctl_tree_transition_from_324_to_vm_2_2() {
    let mut env = TestEnv::new(810);
    let next_raw = env.sysctl_mib(&[0, 2, 1, 324], 16);
    assert_eq!(next_raw.len(), 8);
    assert_eq!([rd_i32(&next_raw, 0), rd_i32(&next_raw, 4)], [1, 325]);
}

#[test]
fn p68_sysctl_unknown_kern_325_returns_enoent() {
    let mut env = TestEnv::new(811);
    let mib_bytes: Vec<u8> = [1i32, 9999].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &4usize.to_le_bytes());
    let err = env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0);
    assert_eq!(err, Errno::Enoent as u32);
}

#[test]
fn p68_sysctl_short_buffer_returns_enomem() {
    let mut env = TestEnv::new(812);
    let mib_bytes: Vec<u8> = [1i32, 319].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &2usize.to_le_bytes());
    let err = env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0);
    assert_eq!(err, Errno::Enomem as u32);
    assert_eq!(usize::from_le_bytes(env.rd(0x500, 8).try_into().unwrap()), 4);
}

#[test]
fn p68_sysctl_numeric_cap_8_widens_kern_int() {
    let mut env = TestEnv::new(813);
    assert_eq!(rd_u64(&env.sysctl_mib(&[1, 319], 8), 0), 4_096);
    assert_eq!(rd_u64(&env.sysctl_mib(&[1, 321], 8), 0), 2_048);
    assert_eq!(rd_u64(&env.sysctl_mib(&[1, 322], 8), 0), 65_536);
}

#[test]
fn p68_sysctl_runtime_console_pty_timer_invariants() {
    let mut env = TestEnv::new(814);
    assert!(env.sysctlbyname_i32("kern.num_vnodes") >= 64);
    assert!(env.sysctlbyname_i32("kern.num_vnodes") <= env.sysctlbyname_i32("kern.maxvnodes"));
    assert!(env.sysctlbyname_i32("kern.num_files") >= 16);
    assert!(env.sysctlbyname_i32("kern.num_files") <= env.sysctlbyname_i32("kern.maxfiles"));
    assert!(env.sysctlbyname_i32("kern.maxthreads") >= env.sysctlbyname_i32("kern.maxproc"));
    assert!((env.sysctlbyname_i32("kern.console_ring_size") as u32).is_power_of_two());
    assert!(env.sysctlbyname_i32("kern.tty.ptmx_max") >= 127);
    assert_eq!(env.sysctlbyname_i32("kern.timer.coalescing_enabled"), 1);
}

#[test]
fn p68_regression_phase67_kern_313_to_318_unchanged() {
    let mut env = TestEnv::new(815);
    assert_eq!(env.sysctlbyname_i32("kern.posix1version"), 200_112);
    assert_eq!(env.sysctlbyname_i32("kern.job_control"), 1);
    assert_eq!(env.sysctlbyname_i32("kern.coredump"), 1);
    assert_eq!(env.sysctlbyname_i32("kern.sugid_coredump"), 0);
    assert_eq!(env.sysctlbyname_i32("kern.ipc.somaxconn"), 128);
    assert_eq!(env.sysctlbyname_i32("kern.ipc.nmbclusters"), 32_768);
}

#[test]
fn p68_regression_phase65_and_phase66_kern_unchanged() {
    let mut env = TestEnv::new(816);
    assert_eq!(env.sysctlbyname_i32("kern.wq_nthreads_max"), 512);
    assert_eq!(env.sysctlbyname_i32("kern.maxthreadgroups"), 1024);
    assert_eq!(env.sysctlbyname_i32("kern.ipc.maxsockbuf"), 8_388_608);
    assert_eq!(env.sysctlbyname_i32("kern.aiomax"), 512);
    assert_eq!(env.sysctlbyname_i32("kern.maxnbuf"), 16_384);
    assert_eq!(env.sysctlbyname_i32("kern.maxlocksperuid"), 256);
    assert_eq!(env.sysctlbyname_bytes("vm.loadavg", 24).len(), 24);
    assert_eq!(env.sysctlbyname_bytes("vm.swapusage", 32).len(), 32);
}
