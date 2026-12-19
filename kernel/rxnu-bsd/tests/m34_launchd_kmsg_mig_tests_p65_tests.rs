#![forbid(unsafe_code)]
//! Stage M34 (`v5.4.0`) Integration Tests (`tests/` only):
//! 1. Cross-Task `ipc_kmsg` Port Right (`MAKE_SEND_ONCE`, `MAKE_SEND`, `MOVE_RECEIVE`) & OOL Memory
//!    (`MACH_MSG_OOL_DESCRIPTOR`, `MACH_MSG_OOL_PORTS_DESCRIPTOR`) Translation + Sender `AuditToken` Trailer.
//! 2. `IpcSpace::teardown_all_rights` firing immediate `MACH_NOTIFY_DEAD_NAME` (`72`) & `MACH_NOTIFY_NO_SENDERS` (`70`).
//! 3. `PID 1 /sbin/launchd` `TASK_BOOTSTRAP_PORT` `MIG 3409/3410` lifecycle & `posix_spawn` `PSPA_SPECIAL` inheritance.
//! 4. `/sbin/launchd` BSD syscall surface (`coalition`, `persona`, `pid_rusage`, `fileport`, `csrctl`, `kern.osvariant_status`).

extern crate alloc;
use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{O_CREAT, O_RDWR, RamFs};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn make_bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: 0,
        user_rip: 0x1_0000_2000,
        user_rflags: 0x202,
        user_rsp: 0x7FFF_5FBF_F000,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

#[test]
fn test_m34_launchd_bsd_syscalls_coalition_persona_fileport_rusage_and_osvariant() {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new_with_ppid(1, 0, 0, Arc::clone(&vfs), false);
    proc.task.set_single_user_null_bootstrap(true);

    let scratch = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 8192, 0xFFF, VmProt::RW)
        .unwrap();
    let mut stats = SyscallStats::default();

    // 1. `coalition(COALITION_OP_CREATE=1, &cid, 0)` (`#458`)
    let act = router.dispatch(&proc, &make_bsd_frame(458, 1, scratch, 0, 0, 0), &mut stats);
    assert!(matches!(act, SyscallAction::ReturnToUser(0)));
    let cid = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(scratch, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert!(cid >= 1);

    // 2. `persona(PERSONA_OP_GET=4, 0, NULL, &uid_out, NULL)` (`#494`)
    let act = router.dispatch(
        &proc,
        &make_bsd_frame(494, 4, 0, 0, scratch + 16, 0),
        &mut stats,
    );
    assert!(matches!(act, SyscallAction::ReturnToUser(0)));
    let pid_persona = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(scratch + 16, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(pid_persona, 1000);

    // 3. `proc_pid_rusage` via `proc_info(PROC_INFO_CALL_PIDRUSAGE=9, pid=1, RUSAGE_INFO_V4=4, 0, buf, 0)` (`#336`)
    let act = router.dispatch(
        &proc,
        &make_bsd_frame(336, 9, 1, 4, 0, scratch + 64),
        &mut stats,
    );
    assert!(matches!(act, SyscallAction::ReturnToUser(0)));

    // 4. `fileport_makeport` (`#430`) -> `fileport_makefd` (`#431`) roundtrip!
    let fd_orig = proc
        .fds
        .lock()
        .open("/tmp/fp_test.txt", O_RDWR | O_CREAT)
        .unwrap();
    proc.fds.lock().write(fd_orig, b"FILEPORT_OK").unwrap();
    proc.fds.lock().lseek(fd_orig, 0, 0).unwrap();
    let act = router.dispatch(
        &proc,
        &make_bsd_frame(430, fd_orig as u64, scratch + 512, 0, 0, 0),
        &mut stats,
    );
    assert!(matches!(act, SyscallAction::ReturnToUser(0)));
    let fp_raw = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(scratch + 512, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_ne!(fp_raw, 0);
    let SyscallAction::ReturnToUser(rehydrated_fd) = router.dispatch(
        &proc,
        &make_bsd_frame(431, fp_raw as u64, 0, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("expected fileport_makefd success");
    };
    let mut out = [0u8; 11];
    assert_eq!(
        proc.fds.lock().read(rehydrated_fd as i32, &mut out).unwrap(),
        11
    );
    assert_eq!(&out, b"FILEPORT_OK");

    // 5. `PID 1` writes and reads back `sysctlbyname("kern.osvariant_status", ...)` (`#274`, `xnu/bsd/kern/kern_sysctl.c`)
    let name = b"kern.osvariant_status\0";
    let expected_osv: u64 = 0x7001_0000_8000_8028;
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch + 1024, name)
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch + 1088, &8u64.to_le_bytes())
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch + 1120, &expected_osv.to_le_bytes())
        .unwrap();
    let mut write_frame = make_bsd_frame(
        274,
        scratch + 1024,
        name.len() as u64,
        scratch + 1104,
        scratch + 1088,
        scratch + 1120,
    );
    write_frame.arg5_r9 = 8;
    let act = router.dispatch(&proc, &write_frame, &mut stats);
    assert!(matches!(act, SyscallAction::ReturnToUser(0)));
    let osv = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(scratch + 1104, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_ne!(osv & 0x7000_0000_0000_0000, 0);
}
