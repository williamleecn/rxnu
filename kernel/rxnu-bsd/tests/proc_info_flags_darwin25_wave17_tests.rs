#![forbid(unsafe_code)]

//! Wave 17 Track 1 (`xnu-12377.121.6` / macOS 26.7.3 Tahoe parity) Integration Tests:
//! - `bsd/sys/proc_info.h` & `proc_info_private.h`: `PROC_FLAG_*`, `PROC_REGION_SUBMAP`,
//!   `PROC_FP_CLFORK`, `PROC_FI_GUARD_*`, and `PROC_KQUEUE_*` constants + pure helpers.
//! - `bsd/sys/resource.h`: `PRIO_MIN`, `PRIO_MAX`, `RLIMIT_RSS`, `RUSAGE_INFO_CURRENT`,
//!   `RU_PROC_RUNS_RESLIDE`, `FOOTPRINT_INTERVAL_RESET`.
//! - Live `change_fdguard_np` -> `proc_info(PROC_PIDFDVNODEINFO / PROC_PIDFDKQUEUEINFO)`
//!   `fi_guardflags` (`PROC_FI_GUARD_*`) & `fi_status` (`PROC_FP_GUARDED`).
//! - Live `record_spawn_policy_for_pid` / `lookup_spawn_pcontrol` -> `pcontrol_to_proc_flag_pc`
//!   + `PROC_PIDT_SHORTBSDINFO` LP64 wire layout.
//! - Live `PROC_INFO_CALL_PIDRUSAGE` with `RUSAGE_INFO_CURRENT == RUSAGE_INFO_V6`.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::fdinfo_ext::ProcFdInfoExtSubsystem;
use rxnu_bsd::fdinfo_ext_consts;
use rxnu_bsd::guarded_fd_consts::{GUARD_CLOSE, GUARD_DUP, GUARD_FILEPORT, GUARD_SOCKET_IPC};
use rxnu_bsd::posix_spawn_abi::{
    POSIX_SPAWN_PCONTROL_KILL, POSIX_SPAWN_PCONTROL_NONE, POSIX_SPAWN_PCONTROL_SUSPEND,
    POSIX_SPAWN_PCONTROL_THROTTLE, SpawnPolicyRecord, clear_spawn_policy_for_pid,
    record_spawn_policy_for_pid,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rlimit_ledger_consts::*;
use rxnu_bsd::syscall::consts::{SYS_CHANGE_FDGUARD_NP, SYS_OPEN, SYS_PROC_INFO};
use rxnu_bsd::syscall::proc_info_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{O_CREAT, O_RDWR, RamFs};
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
        let va = vm
            .map_mach_vm_anonymous_lazy(0, true, false, 0x2_0000, 0, VmProt::RW)
            .unwrap();
        let _ = vm
            .map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW)
            .unwrap();
        drop(vm);
        Self {
            vfs,
            router,
            proc,
            va,
            stats: SyscallStats::default(),
        }
    }

    fn ok(&mut self, num: u32, a: [u64; 6]) -> i64 {
        let p = Arc::clone(&self.proc);
        let f = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a[0],
            arg1_rsi: a[1],
            arg2_rdx: a[2],
            arg3_r10: a[3],
            arg4_r8: a[4],
            arg5_r9: a[5],
            user_rip: 0x1000_0100,
            user_rsp: USER_RSP_VA,
            user_rflags: 0x202,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        };
        match self.router.dispatch(&p, &f, &mut self.stats) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} failed: {other:?}"),
        }
    }

    fn wr(&self, off: u64, bytes: &[u8]) {
        self.proc
            .task
            .vm
            .lock()
            .write_user_bytes(self.va + off, bytes)
            .unwrap();
    }

    fn rd(&self, off: u64, len: usize) -> Vec<u8> {
        self.proc
            .task
            .vm
            .lock()
            .read_user_bytes(self.va + off, len)
            .unwrap()
    }

    fn open_reg_file(&mut self, path: &str) -> i32 {
        let mut cstr = path.as_bytes().to_vec();
        cstr.push(0);
        self.wr(0x1000, &cstr);
        self.ok(
            SYS_OPEN,
            [
                self.va + 0x1000,
                (O_CREAT | O_RDWR) as u64,
                0o644,
                0,
                0,
                0,
            ],
        ) as i32
    }
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[test]
fn darwin25_proc_info_constants_match_xnu_12377() {
    assert_eq!(PROC_FLAG_SYSTEM, 0x0001);
    assert_eq!(PROC_FLAG_TRACED, 0x0002);
    assert_eq!(PROC_FLAG_INEXIT, 0x0004);
    assert_eq!(PROC_FLAG_PPWAIT, 0x0008);
    assert_eq!(PROC_FLAG_LP64, 0x0010);
    assert_eq!(PROC_FLAG_SLEADER, 0x0020);
    assert_eq!(PROC_FLAG_CTTY, 0x0040);
    assert_eq!(PROC_FLAG_CONTROLT, 0x0080);
    assert_eq!(PROC_FLAG_THCWD, 0x0100);
    assert_eq!(PROC_FLAG_PC_THROTTLE, 0x0200);
    assert_eq!(PROC_FLAG_PC_SUSP, 0x0400);
    assert_eq!(PROC_FLAG_PC_KILL, 0x0600);
    assert_eq!(PROC_FLAG_PC_MASK, 0x0600);
    assert_eq!(PROC_FLAG_PA_THROTTLE, 0x0800);
    assert_eq!(PROC_FLAG_PA_SUSP, 0x1000);
    assert_eq!(PROC_FLAG_PSUGID, 0x2000);
    assert_eq!(PROC_FLAG_EXEC, 0x4000);

    assert_eq!(PROC_REGION_SUBMAP, 1);

    assert_eq!(PROC_FP_SHARED, 1);
    assert_eq!(PROC_FP_CLEXEC, 2);
    assert_eq!(PROC_FP_GUARDED, 4);
    assert_eq!(PROC_FP_CLFORK, 8);

    assert_eq!(PROC_FI_GUARD_CLOSE, 1 << 0);
    assert_eq!(PROC_FI_GUARD_DUP, 1 << 1);
    assert_eq!(PROC_FI_GUARD_SOCKET_IPC, 1 << 2);
    assert_eq!(PROC_FI_GUARD_FILEPORT, 1 << 3);

    // Verified against xnu-12377.121.6/bsd/sys/proc_info.h & proc_info_private.h
    assert_eq!(PROC_KQUEUE_SELECT, 0x0001);
    assert_eq!(PROC_KQUEUE_SLEEP, 0x0002);
    assert_eq!(PROC_KQUEUE_32, 0x0008);
    assert_eq!(PROC_KQUEUE_64, 0x0010);
    assert_eq!(PROC_KQUEUE_QOS, 0x0020);
    assert_eq!(PROC_KQUEUE_WORKQ, 0x0040);
    assert_eq!(PROC_KQUEUE_WORKLOOP, 0x0080);

    // Re-exports in fdinfo_ext_consts stay identical
    assert_eq!(fdinfo_ext_consts::PROC_FP_CLFORK, PROC_FP_CLFORK);
    assert_eq!(fdinfo_ext_consts::PROC_FI_GUARD_CLOSE, PROC_FI_GUARD_CLOSE);
    assert_eq!(
        fdinfo_ext_consts::PROC_FI_GUARD_FILEPORT,
        PROC_FI_GUARD_FILEPORT
    );
    assert_eq!(fdinfo_ext_consts::PROC_REGION_SUBMAP, PROC_REGION_SUBMAP);
    assert_eq!(fdinfo_ext_consts::PROC_KQUEUE_WORKLOOP, PROC_KQUEUE_WORKLOOP);
}

#[test]
fn darwin25_resource_h_constants_match_xnu_12377() {
    assert_eq!(PRIO_MIN, -20);
    assert_eq!(PRIO_MAX, 20);
    assert_eq!(RLIMIT_RSS, RLIMIT_AS as i32);
    assert_eq!(RUSAGE_INFO_CURRENT, RUSAGE_INFO_V6);
    assert_eq!(RU_PROC_RUNS_RESLIDE, 0x0000_0001);
    assert_eq!(FOOTPRINT_INTERVAL_RESET, 0x1);
}

#[test]
fn guard_flags_helper_maps_all_four_guard_attrs() {
    let all = GUARD_CLOSE | GUARD_DUP | GUARD_SOCKET_IPC | GUARD_FILEPORT;
    let expected =
        PROC_FI_GUARD_CLOSE | PROC_FI_GUARD_DUP | PROC_FI_GUARD_SOCKET_IPC | PROC_FI_GUARD_FILEPORT;
    assert_eq!(guard_attrs_to_proc_fi_guardflags(0), 0);
    assert_eq!(guard_attrs_to_proc_fi_guardflags(all), expected);
    assert_eq!(
        ProcFdInfoExtSubsystem::guard_flags_to_proc_fileinfo(0),
        (0, 0)
    );
    assert_eq!(
        ProcFdInfoExtSubsystem::guard_flags_to_proc_fileinfo(all),
        (PROC_FP_GUARDED, expected)
    );
    assert_eq!(pcontrol_to_proc_flag_pc(POSIX_SPAWN_PCONTROL_NONE), 0);
    assert_eq!(
        pcontrol_to_proc_flag_pc(POSIX_SPAWN_PCONTROL_THROTTLE),
        PROC_FLAG_PC_THROTTLE
    );
    assert_eq!(
        pcontrol_to_proc_flag_pc(POSIX_SPAWN_PCONTROL_SUSPEND),
        PROC_FLAG_PC_SUSP
    );
    assert_eq!(
        pcontrol_to_proc_flag_pc(POSIX_SPAWN_PCONTROL_KILL),
        PROC_FLAG_PC_KILL
    );
}

#[test]
fn live_change_fdguard_np_updates_proc_pidfdvnodeinfo_and_kqueueinfo() {
    let mut env = TestEnv::new(1710, 1);
    let fd = env.open_reg_file("/tmp/w17_guard_vnode.txt");
    assert!(fd >= 3);

    let all_guards = GUARD_CLOSE | GUARD_DUP | GUARD_SOCKET_IPC | GUARD_FILEPORT;
    let expected_fi_guard =
        PROC_FI_GUARD_CLOSE | PROC_FI_GUARD_DUP | PROC_FI_GUARD_SOCKET_IPC | PROC_FI_GUARD_FILEPORT;
    let guard_id: u64 = 0xCAFE_BABE_1701_2027;
    env.wr(0x2000, &guard_id.to_le_bytes());

    let ret = env.ok(
        SYS_CHANGE_FDGUARD_NP,
        [
            fd as u64,
            0,
            0,
            env.va + 0x2000,
            all_guards as u64,
            env.va + 0x2100,
        ],
    );
    assert_eq!(ret, 0);

    // Query PROC_PIDFDVNODEINFO
    env.wr(0x3000, &vec![0u8; SIZEOF_VNODE_FDINFO]);
    let n = env.ok(
        SYS_PROC_INFO,
        [
            PROC_INFO_CALL_PIDFDINFO as u64,
            1710,
            PROC_PIDFDVNODEINFO as u64,
            fd as u64,
            env.va + 0x3000,
            SIZEOF_VNODE_FDINFO as u64,
        ],
    );
    assert_eq!(n, SIZEOF_VNODE_FDINFO as i64);
    let vinfo = env.rd(0x3000, SIZEOF_VNODE_FDINFO);
    let fi_status = rd_u32(&vinfo, 4);
    let fi_guardflags = rd_u32(&vinfo, 20);
    assert_ne!(fi_status & PROC_FP_GUARDED, 0);
    assert_eq!(fi_guardflags, expected_fi_guard);

    // Create a kqueue FD, guard it, and verify PROC_PIDFDKQUEUEINFO + PROC_KQUEUE_* bits
    let kq_fd = env.proc.fds.lock().alloc_kqueue().unwrap();
    let kq_guard_id: u64 = 0xDEAD_BEEF_1702_2027;
    env.wr(0x2200, &kq_guard_id.to_le_bytes());
    let ret_kq = env.ok(
        SYS_CHANGE_FDGUARD_NP,
        [
            kq_fd as u64,
            0,
            0,
            env.va + 0x2200,
            all_guards as u64,
            env.va + 0x2300,
        ],
    );
    assert_eq!(ret_kq, 0);

    env.wr(0x4000, &vec![0u8; SIZEOF_KQUEUE_FDINFO]);
    let nkq = env.ok(
        SYS_PROC_INFO,
        [
            PROC_INFO_CALL_PIDFDINFO as u64,
            1710,
            PROC_PIDFDKQUEUEINFO as u64,
            kq_fd as u64,
            env.va + 0x4000,
            SIZEOF_KQUEUE_FDINFO as u64,
        ],
    );
    assert_eq!(nkq, SIZEOF_KQUEUE_FDINFO as i64);
    let kqinfo = env.rd(0x4000, SIZEOF_KQUEUE_FDINFO);
    assert_ne!(rd_u32(&kqinfo, 4) & PROC_FP_GUARDED, 0);
    assert_eq!(rd_u32(&kqinfo, 20), expected_fi_guard);
    let kq_state = rd_u32(&kqinfo, 160);
    assert_eq!(kq_state, PROC_KQUEUE_64 | PROC_KQUEUE_QOS);
}

#[test]
fn live_spawn_pcontrol_reflected_in_proc_bsdshortinfo_flags() {
    let cases = [
        (POSIX_SPAWN_PCONTROL_THROTTLE, PROC_FLAG_PC_THROTTLE),
        (POSIX_SPAWN_PCONTROL_SUSPEND, PROC_FLAG_PC_SUSP),
        (POSIX_SPAWN_PCONTROL_KILL, PROC_FLAG_PC_KILL),
    ];
    for (idx, &(pctl, expected_flag)) in cases.iter().enumerate() {
        let pid = 1720 + idx as u32;
        let env = TestEnv::new(pid, 1);
        record_spawn_policy_for_pid(
            pid,
            SpawnPolicyRecord {
                pcontrol: pctl,
                ..SpawnPolicyRecord::default()
            },
        )
        .unwrap();

        let (sb, n) = env
            .vfs
            .query_proc_info_with_arg(
                PROC_INFO_CALL_PIDINFO,
                pid as i32,
                PROC_PIDT_SHORTBSDINFO,
                0,
                SIZEOF_PROC_BSDSHORTINFO,
            )
            .unwrap();
        let resolved_pc =
            pcontrol_to_proc_flag_pc(rxnu_bsd::posix_spawn_abi::lookup_spawn_pcontrol(pid));
        clear_spawn_policy_for_pid(pid);
        assert_eq!(n, SIZEOF_PROC_BSDSHORTINFO as i64);
        assert_eq!(resolved_pc, expected_flag);
        let pbsi_flags = rd_u32(&sb, 0x20);
        assert_ne!(pbsi_flags & PROC_FLAG_LP64, 0);
        assert_eq!(pbsi_flags & PROC_FLAG_PC_MASK, expected_flag);
    }
}

#[test]
fn live_rusage_info_current_matches_v6_wire_size() {
    let mut env = TestEnv::new(1730, 1);
    env.wr(0x6000, &vec![0u8; SIZEOF_RUSAGE_INFO_V6]);
    let n = env.ok(
        SYS_PROC_INFO,
        [
            PROC_INFO_CALL_PIDRUSAGE as u64,
            1730,
            RUSAGE_INFO_CURRENT as u64,
            0,
            env.va + 0x6000,
            SIZEOF_RUSAGE_INFO_V6 as u64,
        ],
    );
    assert_eq!(n, 0);
    let _buf = env.rd(0x6000, SIZEOF_RUSAGE_INFO_V6);
}
