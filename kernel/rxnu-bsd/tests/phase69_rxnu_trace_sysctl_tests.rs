#![forbid(unsafe_code)]

//! Phase LXIX — Lightweight Per-PID Syscall Tracer (`kern.rxnu_trace_pid` / `kern.rxnu_trace_dump`)
//! & `S_ISUID`/`S_ISGID` Credential Elevation Unit Tests.

use std::sync::Arc;
use core::sync::atomic::Ordering;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::rxnu_trace;
use rxnu_bsd::vfs::RamFs;

#[test]
fn test_phase69_rxnu_trace_ring_filter_and_format() {
    rxnu_trace::set_trace_pid(0);
    assert!(!rxnu_trace::is_tracing_any());
    assert!(!rxnu_trace::is_tracing_pid(42));

    rxnu_trace::set_trace_pid(42);
    assert!(rxnu_trace::is_tracing_any());
    assert!(rxnu_trace::is_tracing_pid(42));
    assert!(!rxnu_trace::is_tracing_pid(43));

    rxnu_trace::record_syscall_event(42, (42u64 << 16) | 1, 0, 5, 0x1000, 0, 0, 3, false);
    rxnu_trace::record_syscall_event(42, (42u64 << 16) | 1, 1, 47, 0x2000, 1, 2, 0, false);
    rxnu_trace::record_syscall_event(42, (42u64 << 16) | 2, 0, 397, 1, 2, 3, 2, true);

    let dump = rxnu_trace::format_trace_dump();
    assert!(dump.starts_with("trace_pid=42 comm= flags=0 count=3 dropped=0\n"));
    assert!(dump.contains("bsd#5(0x1000,0x0,0x0) -> 0x3"));
    assert!(dump.contains("mach#47(0x2000,0x1,0x2) -> 0x0"));
    assert!(dump.contains("bsd#397(0x1,0x2,0x3) -> ERR=2"));

    rxnu_trace::set_trace_pid(0);
    assert!(!rxnu_trace::is_tracing_any());
    assert!(rxnu_trace::format_trace_dump().starts_with("trace_pid=0 comm= flags=0 count=0 dropped=0\n"));

    // Comm mode: armed before the process exists, matched by substring, PID filter ignored.
    rxnu_trace::set_trace_comm("System Settings");
    assert!(rxnu_trace::is_tracing_any());
    assert!(rxnu_trace::is_comm_mode());
    assert!(!rxnu_trace::is_tracing_pid(42));
    assert!(rxnu_trace::comm_matches("/System/Applications/System Settings.app/Contents/MacOS/System Settings"));
    assert!(!rxnu_trace::comm_matches("/usr/libexec/lsd"));

    // Errors-only flag drops successful syscalls.
    rxnu_trace::set_trace_flags(rxnu_trace::TRACE_FLAG_ERRORS_ONLY);
    rxnu_trace::record_syscall_event(77, 1, 0, 5, 0, 0, 0, 3, false);
    rxnu_trace::record_syscall_event(77, 1, 0, 33, 0, 0, 0, 13, true);
    let dump = rxnu_trace::format_trace_dump();
    assert!(dump.starts_with("trace_pid=-2 comm=System Settings flags=1 count=1 dropped=0\n"));
    assert!(dump.contains("bsd#33(0x0,0x0,0x0) -> ERR=13"));
    rxnu_trace::set_trace_flags(0);
    rxnu_trace::set_trace_comm("");
    assert!(!rxnu_trace::is_tracing_any());
}

#[test]
fn test_phase69_kauth_cred_exec_setugid() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(777, 501, Arc::clone(&vfs), false);
    assert_eq!(proc.euid.load(Ordering::Acquire), 501);
    assert_eq!(proc.egid.load(Ordering::Acquire), 20);

    vfs.bsm_audit.kauth.apply_exec_setugid(&proc, Some(0), Some(0));
    assert_eq!(proc.ruid.load(Ordering::Acquire), 501);
    assert_eq!(proc.euid.load(Ordering::Acquire), 0);
    assert_eq!(proc.suid.load(Ordering::Acquire), 0);
    assert_eq!(proc.egid.load(Ordering::Acquire), 0);
    assert_eq!(proc.sgid.load(Ordering::Acquire), 0);
}

#[test]
fn test_phase69_munmap_rejects_unaligned_addr_with_einval() {
    use rio_kit::IoRegistry;
    use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_MUNMAP};
    use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
    use rxnu_hal::executor::KernelExecutor;
    use rxnu_mach::vm::VmProt;
    use rxnu_mig_iokit::IokitMigServer;

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(778, 501, Arc::clone(&vfs), false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let va = proc
        .task
        .vm
        .lock()
        .map_anonymous_or_file(0x2000_0000, 0x2000, &[], VmProt::RW)
        .unwrap();
    proc.task.vm.lock().write_user_bytes(va + 0x1000, b"KEEP").unwrap();

    let frame = SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, SYS_MUNMAP),
        arg0_rdi: va + 0x1870,
        arg1_rsi: 0x790,
        arg2_rdx: 0,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    let act = router.dispatch(&proc, &frame, &mut stats);
    assert!(matches!(act, SyscallAction::ReturnBsdError(22)));
    assert_eq!(
        proc.task.vm.lock().read_user_bytes(va + 0x1000, 4).unwrap(),
        b"KEEP"
    );
}

#[test]
fn test_phase69_kernelrpc_trap_returns_invalid_dest_for_remote_task() {
    use rio_kit::IoRegistry;
    use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
    use rxnu_hal::arch::{
        encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_KERNELRPC_PORT_ALLOCATE,
        SYSCALL_CLASS_MACH,
    };
    use rxnu_hal::executor::KernelExecutor;
    use rxnu_mach::{IpcPort, KernelObject};
    use rxnu_mig_iokit::IokitMigServer;

    let vfs = RamFs::new(false);
    let caller = BsdProcess::spawn_new(779, 0, Arc::clone(&vfs), false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let remote_port = caller
        .task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 880, uid: 501 }))
        .unwrap();

    let frame = SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, MACH_TRAP_KERNELRPC_PORT_ALLOCATE),
        arg0_rdi: remote_port.raw() as u64,
        arg1_rsi: 1,
        arg2_rdx: 0x2000_0000,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    let act = router.dispatch(&caller, &frame, &mut stats);
    assert!(matches!(act, SyscallAction::ReturnToUser(0x1000_0003)));
}
