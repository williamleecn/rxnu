//! Centennial Stage M100 (`v19.0.0` GA) — Host Integration Tests for Darwin `#360 bsdthread_create`
//! & `#361 bsdthread_terminate` User Pthread Allocation/Lifecycle (`"THRDRXNU"` `0x5448_5244_5258_4E55`),
//! `#537 pivot_root` Atomic Root Filesystem Switch & Rollback, and `sysctl` `[1, 181]` telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_MKDIR, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_BSDTHREAD_CREATE: u32 = 360;
const SYS_BSDTHREAD_TERMINATE: u32 = 361;
const SYS_PIVOT_ROOT: u32 = 537;

const THREAD_START_FUNC_VA: u64 = 0x1000_4000;
const THREAD_FUNC_ARG: u64 = 0x99;
const THREAD_STACK_SIZE: u64 = 0x1_0000;
const PTHREAD_REGION_MIN_VA: u64 = 0x7000_0000_0000;
const PTHREAD_HEADER_MAGIC_64: u64 = 0x5448_5244_5258_4E55;

const NON_ROOT_UID: u32 = 501;
const DIR_MODE_0755: u64 = 0o755;

const ROOT_A_CSTR: &[u8] = b"/tmp/m100_root_a\0";
const ROOT_B_CSTR: &[u8] = b"/tmp/m100_root_b\0";
const SLASH_ROOT_CSTR: &[u8] = b"/\0";

const CTL_KERN: i32 = 1;
const KERN_CENTENNIAL_SUMMARY_OID: i32 = 181;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

#[test]
fn test_m100_centennial_bsdthread_create_terminate_pivot_root_rollback_and_sysctl() {
    assert_eq!(SYS_MKDIR, 136);
    assert_eq!(SYS_BSDTHREAD_CREATE, 360);
    assert_eq!(SYS_BSDTHREAD_TERMINATE, 361);
    assert_eq!(SYS_PIVOT_ROOT, 537);
    assert_eq!(Errno::Eperm.code(), 1);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let root_proc = BsdProcess::spawn_new(10001, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(10002, NON_ROOT_UID, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4800_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4800_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let root_a_va = va;
    let root_b_va = va + 0x40;
    let slash_va = va + 0x80;

    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(root_a_va, ROOT_A_CSTR).unwrap();
        vm.write_user_bytes(root_b_va, ROOT_B_CSTR).unwrap();
        vm.write_user_bytes(slash_va, SLASH_ROOT_CSTR).unwrap();
    }
    {
        let mut uvm = user_proc.task.vm.lock();
        uvm.write_user_bytes(user_va, ROOT_A_CSTR).unwrap();
        uvm.write_user_bytes(user_va + 0x40, ROOT_B_CSTR).unwrap();
    }

    // 1. Dispatch `#360` (`bsdthread_create`, `0x1000_4000, 0x99, 0x10000, 0, 0`),
    //    assert `pthread_va >= 0x7000_0000_0000` and first 8 bytes equal `0x5448_5244_5258_4E55`
    //    (`"THRDRXNU"`), then dispatch `#361` (`bsdthread_terminate`, `pthread_va, 0, 0, 0`) -> `0`.
    let pthread_va = match router.dispatch(
        &root_proc,
        &bsd_frame(
            SYS_BSDTHREAD_CREATE,
            THREAD_START_FUNC_VA,
            THREAD_FUNC_ARG,
            THREAD_STACK_SIZE,
            0,
            0,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(ret) if ret > 0 => ret as u64,
        other => panic!("bsdthread_create failed: {:?}", other),
    };
    assert!(
        pthread_va >= PTHREAD_REGION_MIN_VA,
        "expected pthread_va >= 0x{:x}, got 0x{:x}",
        PTHREAD_REGION_MIN_VA,
        pthread_va
    );

    let hdr_bytes = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(pthread_va, 8)
        .unwrap();
    let hdr_le = u64::from_le_bytes(hdr_bytes.as_slice().try_into().unwrap());
    let hdr_be = u64::from_be_bytes(hdr_bytes.as_slice().try_into().unwrap());
    assert!(
        hdr_le == PTHREAD_HEADER_MAGIC_64 || hdr_be == PTHREAD_HEADER_MAGIC_64,
        "unexpected pthread magic bytes {:02x?}",
        hdr_bytes
    );

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_BSDTHREAD_TERMINATE, pthread_va, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 2. Create `"/tmp/m100_root_a"` & `"/tmp/m100_root_b"` (`SYS_MKDIR = 136`), verify non-root
    //    `#537` (`pivot_root`) returns `EPERM (1)`, root `#537("/tmp/m100_root_a", "/tmp/m100_root_b")`
    //    returns `0`, and rollback `#537("/", "/tmp/m100_root_a")` returns `0`.
    for dir_va in [root_a_va, root_b_va] {
        assert!(matches!(
            router.dispatch(
                &root_proc,
                &bsd_frame(SYS_MKDIR, dir_va, DIR_MODE_0755, 0, 0, 0, 0),
                &mut stats,
            ),
            SyscallAction::ReturnToUser(0)
        ));
    }

    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(SYS_PIVOT_ROOT, user_va, user_va + 0x40, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_PIVOT_ROOT, root_a_va, root_b_va, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_PIVOT_ROOT, slash_va, root_a_va, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 3. Query `sysctl [1, 181]` asserting Centennial M100 telemetry counters.
    let (mib_va, len_va, sum_va) = (va + 0x400, va + 0x410, va + 0x440);
    {
        let mut vm = root_proc.task.vm.lock();
        let mib = [CTL_KERN.to_le_bytes(), KERN_CENTENNIAL_SUMMARY_OID.to_le_bytes()].concat();
        vm.write_user_bytes(mib_va, &mib).unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        root_proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = root_proc.task.vm.lock().read_user_bytes(sum_va, slen).unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "milestones=100",
        "active_threads=0",
        "threads_created=1",
        "threads_terminated=1",
        "active_pivots=0",
        "pivot_ops=1",
        "rollbacks=1",
    ] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }
}
