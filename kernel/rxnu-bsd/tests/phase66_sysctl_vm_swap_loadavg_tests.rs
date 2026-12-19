#![forbid(unsafe_code)]

//! Phase LXVI (`M327`, `v65.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`) Integration Tests:
//! `vm.loadavg` (`[2, 2]`, 24 B `loadavg`), `vm.swapusage` (`[2, 5]`, 32 B `xsw_usage`),
//! and `CTL_KERN` `[1, 307..=312]` introspection via `sysctl`, `sysctlbyname`, and `CTL_SYSCTL` meta-queries.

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

const P66_KERN_LEAVES: &[(i32, &str, i32)] = &[
    (307, "kern.aiomax", 512),
    (308, "kern.aioprocmax", 128),
    (309, "kern.aiothreads", 4),
    (310, "kern.maxnbuf", 16_384),
    (311, "kern.nbuf", 4_096),
    (312, "kern.maxlocksperuid", 256),
];

#[test]
fn p66_vm_loadavg_size_and_fscale_via_mib() {
    let mut env = TestEnv::new(601);
    let raw = env.sysctl_mib(&[2, 2], 64);
    assert_eq!(raw.len(), 24);
    assert_eq!(rd_u32(&raw, 0x00), 450);
    assert_eq!(rd_u32(&raw, 0x04), 368);
    assert_eq!(rd_u32(&raw, 0x08), 307);
    assert_eq!(rd_u32(&raw, 0x0C), 0);
    assert_eq!(rd_u64(&raw, 0x10), 2048);
}

#[test]
fn p66_vm_loadavg_sysctlbyname_matches_mib() {
    let mut env = TestEnv::new(602);
    assert_eq!(env.sysctlbyname_probe_len("vm.loadavg"), 24);
    let by_name = env.sysctlbyname_bytes("vm.loadavg", 24);
    let by_mib = env.sysctl_mib(&[2, 2], 24);
    assert_eq!(by_name, by_mib);
}

#[test]
fn p66_vm_loadavg_short_buffer_returns_enomem() {
    let mut env = TestEnv::new(603);
    let mib_bytes: Vec<u8> = [2i32, 2].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &16usize.to_le_bytes());
    let err = env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0);
    assert_eq!(err, Errno::Enomem as u32);
    assert_eq!(usize::from_le_bytes(env.rd(0x500, 8).try_into().unwrap()), 24);
}

#[test]
fn p66_vm_swapusage_size_and_fields_via_mib() {
    let mut env = TestEnv::new(604);
    let raw = env.sysctl_mib(&[2, 5], 64);
    assert_eq!(raw.len(), 32);
    assert_eq!(rd_u64(&raw, 0x00), 0);
    assert_eq!(rd_u64(&raw, 0x08), 0);
    assert_eq!(rd_u64(&raw, 0x10), 0);
    assert_eq!(rd_u32(&raw, 0x18), 4096);
    assert_eq!(rd_u32(&raw, 0x1C), 1);
}

#[test]
fn p66_vm_swapusage_sysctlbyname_matches_mib() {
    let mut env = TestEnv::new(605);
    assert_eq!(env.sysctlbyname_probe_len("vm.swapusage"), 32);
    let by_name = env.sysctlbyname_bytes("vm.swapusage", 32);
    let by_mib = env.sysctl_mib(&[2, 5], 32);
    assert_eq!(by_name, by_mib);
}

#[test]
fn p66_vm_swapusage_short_buffer_returns_enomem() {
    let mut env = TestEnv::new(606);
    let mib_bytes: Vec<u8> = [2i32, 5].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &24usize.to_le_bytes());
    let err = env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0);
    assert_eq!(err, Errno::Enomem as u32);
    assert_eq!(usize::from_le_bytes(env.rd(0x500, 8).try_into().unwrap()), 32);
}

#[test]
fn p66_vm_name2oid_and_oidfmt_metadata() {
    let mut env = TestEnv::new(607);
    assert_eq!(env.name2oid("vm.loadavg"), vec![2, 2]);
    assert_eq!(env.name2oid("vm.swapusage"), vec![2, 5]);
    let fmt_la = env.sysctl_mib(&[0, 4, 2, 2], 32);
    assert!(fmt_la.ends_with(b"S,loadavg\0"));
    let fmt_sw = env.sysctl_mib(&[0, 4, 2, 5], 32);
    assert!(fmt_sw.ends_with(b"S,xsw_usage\0"));
}

#[test]
fn p66_kern_307_309_aio_limits_via_mib_and_name() {
    let mut env = TestEnv::new(608);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 307], 4), 0), 512);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 308], 4), 0), 128);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 309], 4), 0), 4);
    assert_eq!(env.sysctlbyname_i32("kern.aiomax"), 512);
    assert_eq!(env.sysctlbyname_i32("kern.aioprocmax"), 128);
    assert_eq!(env.sysctlbyname_i32("kern.aiothreads"), 4);
    assert!(env.sysctlbyname_i32("kern.aioprocmax") <= env.sysctlbyname_i32("kern.aiomax"));
}

#[test]
fn p66_kern_310_312_nbuf_and_locks_via_mib_and_name() {
    let mut env = TestEnv::new(609);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 310], 4), 0), 16_384);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 311], 4), 0), 4_096);
    assert_eq!(rd_i32(&env.sysctl_mib(&[1, 312], 4), 0), 256);
    assert_eq!(env.sysctlbyname_i32("kern.maxnbuf"), 16_384);
    assert_eq!(env.sysctlbyname_i32("kern.nbuf"), 4_096);
    assert_eq!(env.sysctlbyname_i32("kern.maxlocksperuid"), 256);
    assert!(env.sysctlbyname_i32("kern.nbuf") <= env.sysctlbyname_i32("kern.maxnbuf"));
}

#[test]
fn p66_kern_307_to_312_name2oid_roundtrip() {
    let mut env = TestEnv::new(610);
    for &(leaf, name, expected) in P66_KERN_LEAVES {
        let oid = env.name2oid(name);
        assert_eq!(oid, vec![1, leaf], "name2oid mismatch for {name}");
        assert_eq!(rd_i32(&env.sysctl_mib(&oid, 4), 0), expected);
    }
}

#[test]
fn p66_sysctl_tree_next_oidname_oidfmt_walk_307_to_312() {
    let mut env = TestEnv::new(611);
    let mut cur = [1, 306];
    for &(expected_leaf, expected_name, _) in P66_KERN_LEAVES {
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
fn p66_sysctl_tree_transition_from_312_to_vm_2_2() {
    let mut env = TestEnv::new(612);
    let next_raw = env.sysctl_mib(&[0, 2, 1, 312], 16);
    assert_eq!(next_raw.len(), 8);
    assert_eq!([rd_i32(&next_raw, 0), rd_i32(&next_raw, 4)], [1, 313]);
}

#[test]
fn p66_sysctl_unknown_kern_313_returns_enoent() {
    let mut env = TestEnv::new(613);
    let mib_bytes: Vec<u8> = [1i32, 9999].iter().flat_map(|v| v.to_le_bytes()).collect();
    env.wr(0x400, &mib_bytes);
    env.wr(0x500, &4usize.to_le_bytes());
    let err = env.err(SYS_SYSCTL, env.va + 0x400, 2, env.va + 0x600, env.va + 0x500, 0, 0);
    assert_eq!(err, Errno::Enoent as u32);
}

#[test]
fn p66_sysctl_numeric_cap_8_widens_kern_int() {
    let mut env = TestEnv::new(614);
    let wide = env.sysctl_mib(&[1, 307], 8);
    assert_eq!(wide.len(), 8);
    assert_eq!(rd_u64(&wide, 0), 512);
}

#[test]
fn p66_regression_kern_limits_maxfilesperproc_ngroups_saved_ids() {
    let mut env = TestEnv::new(615);
    assert_eq!(env.sysctlbyname_i32("kern.ngroups"), 16);
    assert_eq!(env.sysctlbyname_i32("kern.saved_ids"), 1);
    assert_eq!(env.sysctlbyname_i32("kern.maxfilesperproc"), 10_240);
    assert_eq!(env.sysctlbyname_i32("kern.maxprocperuid"), 512);
}

#[test]
fn p66_regression_phase65_kern_300_to_306_unchanged() {
    let mut env = TestEnv::new(616);
    assert_eq!(env.sysctlbyname_i32("kern.wq_nthreads_max"), 512);
    assert!(env.sysctlbyname_i32("kern.wq_constrained_threads") >= 4);
    assert_eq!(env.sysctlbyname_i32("kern.maxthreadgroups"), 1024);
    assert!(env.sysctlbyname_i32("kern.num_tasks") >= 1);
    assert!(env.sysctlbyname_i32("kern.num_threads") >= 1);
    assert_eq!(env.sysctlbyname_i32("kern.proc_uniqidentifier_info"), 1);
    assert_eq!(env.sysctlbyname_i32("kern.ipc.maxsockbuf"), 8_388_608);
}
