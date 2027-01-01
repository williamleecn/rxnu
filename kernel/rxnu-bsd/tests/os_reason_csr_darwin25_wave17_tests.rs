//! Wave 17 Track 5 — External Host Integration Tests for Darwin 25 (`xnu-12377.121.6`)
//! `bsd/sys/reason.h` Complete `OS_REASON_*` Namespaces (`0..=49`), Flags & Sub-Reasons,
//! and `bsd/sys/csr.h` `CSR_ALLOW_*` / `CSR_CAPABILITY_*` / `CSR_VALID_FLAGS` / `#483 csrctl`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::csr_maplink::{
    CsrMaplinkSubsystem, CSR_ALLOW_ANY_RECOVERY_OS, CSR_ALLOW_APPLE_INTERNAL,
    CSR_ALLOW_DESTRUCTIVE_DTRACE, CSR_ALLOW_DEVICE_CONFIGURATION,
    CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE, CSR_ALLOW_KERNEL_DEBUGGER, CSR_ALLOW_RESEARCH_GUESTS,
    CSR_ALLOW_TASK_FOR_PID, CSR_ALLOW_UNAPPROVED_KEXTS, CSR_ALLOW_UNAUTHENTICATED_ROOT,
    CSR_ALLOW_UNRESTRICTED_DTRACE, CSR_ALLOW_UNRESTRICTED_FS, CSR_ALLOW_UNRESTRICTED_NVRAM,
    CSR_ALLOW_UNTRUSTED_KEXTS, CSR_ALWAYS_ENFORCED_FLAGS, CSR_CAPABILITY_APPLE_INTERNAL,
    CSR_CAPABILITY_CONFIG, CSR_CAPABILITY_UNLIMITED, CSR_DEFAULT_BASESYSTEM_CONFIG,
    CSR_DEFAULT_CAPABILITIES, CSR_DISABLE_FLAGS, CSR_SYSCALL_CHECK,
    CSR_SYSCALL_GET_ACTIVE_CONFIG, CSR_SYSCALL_GET_CAPABILITIES_RXNU,
    CSR_SYSCALL_GET_PENDING_CONFIG, CSR_SYSCALL_SET_ACTIVE_CONFIG_RXNU, CSR_VALID_CAPABILITIES,
    CSR_VALID_FLAGS, CSR_VALID_FLAGS_MASK,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::os_reason::{OsReasonKind, OsReasonSubsystem};
use rxnu_bsd::os_reason_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};
use rxnu_mach::vm::VmProt;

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

fn make_proc_with_page(pid: u32, euid: u32, vfs: &Arc<RamFs>, va: u64) -> (Arc<BsdProcess>, u64) {
    let proc = BsdProcess::spawn_new(pid, euid, Arc::clone(vfs), false);
    let mapped = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(va, false, true, 4096, 0, VmProt::RW)
        .expect("map test page");
    (proc, mapped)
}

fn total_all_acqs(s: &LockStatSnapshot) -> u64 {
    s.spin_fast
        .saturating_add(s.spin_contended)
        .saturating_add(s.rw_read_fast)
        .saturating_add(s.rw_read_contended)
        .saturating_add(s.rw_write_fast)
        .saturating_add(s.rw_write_contended)
        .saturating_add(s.seqlock_reads)
}

#[test]
fn test_w17_t5_os_reason_all_darwin25_namespaces_and_names() {
    let expected: &[(u32, &str)] = &[
        (OS_REASON_INVALID, "INVALID"),
        (OS_REASON_JETSAM, "JETSAM"),
        (OS_REASON_SIGNAL, "SIGNAL"),
        (OS_REASON_CODESIGNING, "CODESIGNING"),
        (OS_REASON_HANGTRACER, "HANGTRACER"),
        (OS_REASON_TEST, "TEST"),
        (OS_REASON_DYLD, "DYLD"),
        (OS_REASON_LIBXPC, "LIBXPC"),
        (OS_REASON_OBJC, "OBJC"),
        (OS_REASON_EXEC, "EXEC"),
        (OS_REASON_SPRINGBOARD, "SPRINGBOARD"),
        (OS_REASON_TCC, "TCC"),
        (OS_REASON_REPORTCRASH, "REPORTCRASH"),
        (OS_REASON_COREANIMATION, "COREANIMATION"),
        (OS_REASON_AGGREGATED, "AGGREGATED"),
        (OS_REASON_RUNNINGBOARD, "RUNNINGBOARD"),
        (OS_REASON_SKYWALK, "SKYWALK"),
        (OS_REASON_SETTINGS, "SETTINGS"),
        (OS_REASON_LIBSYSTEM, "LIBSYSTEM"),
        (OS_REASON_FOUNDATION, "FOUNDATION"),
        (OS_REASON_WATCHDOG, "WATCHDOG"),
        (OS_REASON_METAL, "METAL"),
        (OS_REASON_WATCHKIT, "WATCHKIT"),
        (OS_REASON_GUARD, "GUARD"),
        (OS_REASON_ANALYTICS, "ANALYTICS"),
        (OS_REASON_SANDBOX, "SANDBOX"),
        (OS_REASON_SECURITY, "SECURITY"),
        (OS_REASON_ENDPOINTSECURITY, "ENDPOINTSECURITY"),
        (OS_REASON_PAC_EXCEPTION, "PAC_EXCEPTION"),
        (OS_REASON_BLUETOOTH_CHIP, "BLUETOOTH_CHIP"),
        (OS_REASON_PORT_SPACE, "PORT_SPACE"),
        (OS_REASON_WEBKIT, "WEBKIT"),
        (OS_REASON_BACKLIGHTSERVICES, "BACKLIGHTSERVICES"),
        (OS_REASON_MEDIA, "MEDIA"),
        (OS_REASON_ROSETTA, "ROSETTA"),
        (OS_REASON_LIBIGNITION, "LIBIGNITION"),
        (OS_REASON_BOOTMOUNT, "BOOTMOUNT"),
        (OS_REASON_MTE_FAIL, "MTE_FAIL"),
        (OS_REASON_REALITYKIT, "REALITYKIT"),
        (OS_REASON_AUDIO, "AUDIO"),
        (OS_REASON_WAKEBOARD, "WAKEBOARD"),
        (OS_REASON_CORERC, "CORERC"),
        (OS_REASON_SELF_RESTRICT, "SELF_RESTRICT"),
        (OS_REASON_ARKIT, "ARKIT"),
        (OS_REASON_CAMERA, "CAMERA"),
        (OS_REASON_BACKBOARD, "BACKBOARD"),
        (OS_REASON_POWEREXCEPTIONS, "POWEREXCEPTIONS"),
        (OS_REASON_SECINIT, "SECINIT"),
        (OS_REASON_SECURITY_SOFT_TRAPS, "SECURITY_SOFT_TRAPS"),
        (OS_REASON_RESOURCES, "RESOURCES"),
    ];
    assert_eq!(expected.len(), 50);
    assert_eq!(OS_REASON_ASSERTIOND, OS_REASON_RUNNINGBOARD);
    assert_eq!(OS_REASON_RUNNINGBOARD, 15);
    assert_eq!(OS_REASON_MAX_VALID_NAMESPACE, 49);
    for (idx, &(ns, name)) in expected.iter().enumerate() {
        assert_eq!(ns, idx as u32);
        assert_eq!(os_reason_namespace_name(ns), name);
    }
    assert_eq!(os_reason_namespace_name(50), "CUSTOM");
    assert_eq!(os_reason_namespace_name(u32::MAX), "CUSTOM");
}

#[test]
fn test_w17_t5_os_reason_flags_and_subreasons() {
    let allowed = OS_REASON_FLAG_CONSISTENT_FAILURE
        | OS_REASON_FLAG_ONE_TIME_FAILURE
        | OS_REASON_FLAG_NO_CRASH_REPORT
        | OS_REASON_FLAG_ABORT
        | OS_REASON_FLAG_CAPTURE_LOGS
        | OS_REASON_FLAG_SECURITY_SENSITIVE;
    assert_eq!(OS_REASON_FLAG_MASK_ALLOWED_FROM_USER, allowed);
    assert_eq!(OS_REASON_FLAG_SECURITY_SENSITIVE, 0x1000);
    assert_eq!(CODESIGNING_EXIT_REASON_TASKGATED_INVALID_SIG, 1);
    assert_eq!(CODESIGNING_EXIT_REASON_LAUNCH_CONSTRAINT_VIOLATION, 4);
    assert_eq!(EXEC_EXIT_REASON_BAD_MACHO, 1);
    assert_eq!(EXEC_EXIT_REASON_COPYOUT_ROSETTA, 16);
    assert_eq!(EXEC_EXIT_REASON_MAP_EXEC_FAILURE, 21);
    assert_eq!(RESOURCES_LIMIT_MACH_PORTS_EXHAUSTION, 1);
    assert_eq!(RESOURCES_LIMIT_KQWORKLOOPS_EXHAUSTION, 3);
    assert_eq!(GUARD_REASON_VNODE, 1);
    assert_eq!(GUARD_REASON_EXCLAVES, 4);
    assert_eq!(GUARD_REASON_JIT, 5);
}

#[test]
fn test_w17_t5_os_reason_validation_and_fault_abort_roundtrip() {
    assert!(!is_valid_os_reason_namespace(OS_REASON_INVALID));
    for ns in 1..=OS_REASON_MAX_VALID_NAMESPACE {
        assert!(is_valid_os_reason_namespace(ns));
    }
    assert!(!is_valid_os_reason_namespace(OS_REASON_MAX_VALID_NAMESPACE + 1));
    assert!(!is_valid_os_reason_namespace(u32::MAX));

    let vfs = RamFs::new(true);
    let subsys = OsReasonSubsystem::new();
    let (proc, va) = make_proc_with_page(17401, 0, &vfs, 0x3800_0000);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va, b"darwin25-mte\0")
        .unwrap();

    for &ns in &[
        OS_REASON_SPRINGBOARD,
        OS_REASON_RUNNINGBOARD,
        OS_REASON_PAC_EXCEPTION,
        OS_REASON_ROSETTA,
        OS_REASON_LIBIGNITION,
        OS_REASON_BOOTMOUNT,
        OS_REASON_MTE_FAIL,
        OS_REASON_RESOURCES,
    ] {
        let f = bsd_frame(
            SYS_OS_FAULT_WITH_PAYLOAD_NUM,
            ns as u64,
            0xDEAD_0000 + ns as u64,
            0,
            0,
            va,
            OS_REASON_FLAG_CAPTURE_LOGS,
        );
        assert_eq!(subsys.handle_sys_os_fault_with_payload(&proc, &f), Ok(0));
        let rec = subsys.last_record().expect("record pushed");
        assert_eq!(rec.kind, OsReasonKind::Fault);
        assert_eq!(rec.namespace, ns);
        assert_eq!(rec.reason_string, "darwin25-mte");
    }

    let bad_zero = bsd_frame(SYS_OS_FAULT_WITH_PAYLOAD_NUM, 0, 1, 0, 0, 0, 0);
    let bad_high = bsd_frame(
        SYS_OS_FAULT_WITH_PAYLOAD_NUM,
        (OS_REASON_MAX_VALID_NAMESPACE + 1) as u64,
        1,
        0,
        0,
        0,
        0,
    );
    assert_eq!(
        subsys.handle_sys_os_fault_with_payload(&proc, &bad_zero),
        Err(Errno::Einval)
    );
    assert_eq!(
        subsys.handle_sys_os_fault_with_payload(&proc, &bad_high),
        Err(Errno::Einval)
    );

    let abort_frame = bsd_frame(
        SYS_ABORT_WITH_PAYLOAD_NUM,
        OS_REASON_MTE_FAIL as u64,
        0xCAFE_BABE,
        0,
        0,
        va,
        OS_REASON_FLAG_SECURITY_SENSITIVE,
    );
    let arec = subsys.record_abort_with_payload(&proc, &abort_frame);
    assert_eq!(arec.kind, OsReasonKind::Abort);
    assert_eq!(arec.namespace, OS_REASON_MTE_FAIL);
    assert_eq!(
        decode_osr_mach_exception_code(arec.mach_exc_code),
        (OS_REASON_MTE_FAIL, 0xCAFE_BABE)
    );
}

#[test]
fn test_w17_t5_os_reason_terminate_with_payload_darwin25() {
    let vfs = RamFs::new(true);
    let subsys = OsReasonSubsystem::new();
    let (caller, va) = make_proc_with_page(17500, 0, &vfs, 0x3810_0000);
    let (target, _) = make_proc_with_page(17501, 501, &vfs, 0x3820_0000);
    let _keep_target = &target;

    let bad_ns = bsd_frame(
        SYS_TERMINATE_WITH_PAYLOAD_NUM,
        target.pid as u64,
        50,
        1,
        0,
        0,
        0,
    );
    assert_eq!(
        subsys.handle_sys_terminate_with_payload(&caller, &bad_ns),
        Err(Errno::Einval)
    );

    caller
        .task
        .vm
        .lock()
        .write_user_bytes(va, b"rosetta-exit\0")
        .unwrap();
    let ok_term = bsd_frame(
        SYS_TERMINATE_WITH_PAYLOAD_NUM,
        target.pid as u64,
        OS_REASON_ROSETTA as u64,
        EXEC_EXIT_REASON_COPYOUT_ROSETTA,
        0,
        0,
        va,
    );
    assert_eq!(
        subsys.handle_sys_terminate_with_payload(&caller, &ok_term),
        Ok(0)
    );
    let rec = subsys.last_record().expect("terminate record");
    assert_eq!(rec.kind, OsReasonKind::Terminate);
    assert_eq!(rec.target_pid, target.pid);
    assert_eq!(rec.namespace, OS_REASON_ROSETTA);
    assert_eq!(rec.code, EXEC_EXIT_REASON_COPYOUT_ROSETTA);
    assert_eq!(rec.reason_string, "rosetta-exit");
}

#[test]
fn test_w17_t5_csr_darwin25_constants_and_masks() {
    assert_eq!(CSR_ALLOW_UNTRUSTED_KEXTS, 1 << 0);
    assert_eq!(CSR_ALLOW_UNRESTRICTED_FS, 1 << 1);
    assert_eq!(CSR_ALLOW_TASK_FOR_PID, 1 << 2);
    assert_eq!(CSR_ALLOW_KERNEL_DEBUGGER, 1 << 3);
    assert_eq!(CSR_ALLOW_APPLE_INTERNAL, 1 << 4);
    assert_eq!(CSR_ALLOW_DESTRUCTIVE_DTRACE, 1 << 5);
    assert_eq!(CSR_ALLOW_UNRESTRICTED_DTRACE, 1 << 5);
    assert_eq!(CSR_ALLOW_UNRESTRICTED_NVRAM, 1 << 6);
    assert_eq!(CSR_ALLOW_DEVICE_CONFIGURATION, 1 << 7);
    assert_eq!(CSR_ALLOW_ANY_RECOVERY_OS, 1 << 8);
    assert_eq!(CSR_ALLOW_UNAPPROVED_KEXTS, 1 << 9);
    assert_eq!(CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE, 1 << 10);
    assert_eq!(CSR_ALLOW_UNAUTHENTICATED_ROOT, 1 << 11);
    assert_eq!(CSR_ALLOW_RESEARCH_GUESTS, 1 << 12);

    assert_eq!(CSR_VALID_FLAGS, 0x0000_1FFF);
    assert_eq!(CSR_VALID_FLAGS_MASK, 0x0000_3FFF);
    assert_eq!(CSR_ALWAYS_ENFORCED_FLAGS, 0x0000_0180);
    assert_eq!(CSR_DISABLE_FLAGS, 0x0000_007F);
    assert_eq!(CSR_CAPABILITY_UNLIMITED, 1 << 0);
    assert_eq!(CSR_CAPABILITY_CONFIG, 1 << 1);
    assert_eq!(CSR_CAPABILITY_APPLE_INTERNAL, 1 << 2);
    assert_eq!(CSR_VALID_CAPABILITIES, 0x0000_0007);
    assert_eq!(
        CSR_DEFAULT_CAPABILITIES,
        CSR_CAPABILITY_UNLIMITED | CSR_CAPABILITY_CONFIG
    );
    assert_eq!(CSR_SYSCALL_CHECK, 0);
    assert_eq!(CSR_SYSCALL_GET_ACTIVE_CONFIG, 1);
    assert_eq!(CSR_SYSCALL_GET_PENDING_CONFIG, 2);
    assert_eq!(CSR_SYSCALL_GET_CAPABILITIES_RXNU, 3);
}

#[test]
fn test_w17_t5_csr_lockfree_capabilities_and_csrctl_syscalls() {
    let csr = CsrMaplinkSubsystem::new();
    let before = snapshot_lock_stats();
    assert_eq!(csr.active_csr_config(), CSR_DEFAULT_BASESYSTEM_CONFIG);
    assert_eq!(csr.active_csr_capabilities(), CSR_DEFAULT_CAPABILITIES);
    assert_eq!(csr.csr_check_capability(CSR_CAPABILITY_UNLIMITED), Ok(()));
    assert_eq!(
        csr.csr_check_capability(CSR_CAPABILITY_APPLE_INTERNAL),
        Err(Errno::Eperm)
    );
    assert_eq!(csr.csr_check_capability(1 << 8), Err(Errno::Einval));
    assert_eq!(csr.csr_check_mask(CSR_ALLOW_DESTRUCTIVE_DTRACE), Ok(()));
    let after = snapshot_lock_stats();
    assert_eq!(
        total_all_acqs(&after).saturating_sub(total_all_acqs(&before)),
        0
    );

    let vfs = RamFs::new(true);
    let (root, va) = make_proc_with_page(17600, 0, &vfs, 0x3830_0000);
    let (user, uva) = make_proc_with_page(17601, 501, &vfs, 0x3840_0000);

    // Get capabilities via `#483 csrctl`
    let f_caps = bsd_frame(
        483,
        CSR_SYSCALL_GET_CAPABILITIES_RXNU as u64,
        va,
        4,
        0,
        0,
        0,
    );
    assert_eq!(csr.handle_sys_csrctl(&root, &f_caps), Ok(0));
    let caps = u32::from_le_bytes(
        root.task
            .vm
            .lock()
            .read_user_bytes(va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(caps, CSR_DEFAULT_CAPABILITIES);

    // Set active config to only CSR_ALLOW_UNTRUSTED_KEXTS -> CSR_ALLOW_KERNEL_DEBUGGER implied!
    let new_cfg = CSR_ALLOW_UNTRUSTED_KEXTS;
    root.task
        .vm
        .lock()
        .write_user_bytes(va, &new_cfg.to_le_bytes())
        .unwrap();
    let f_set = bsd_frame(
        483,
        CSR_SYSCALL_SET_ACTIVE_CONFIG_RXNU as u64,
        va,
        4,
        0,
        0,
        0,
    );
    assert_eq!(csr.handle_sys_csrctl(&root, &f_set), Ok(0));
    let f_set_user = bsd_frame(
        483,
        CSR_SYSCALL_SET_ACTIVE_CONFIG_RXNU as u64,
        uva,
        4,
        0,
        0,
        0,
    );
    assert_eq!(csr.handle_sys_csrctl(&user, &f_set_user), Err(Errno::Eperm));
    assert_eq!(csr.active_csr_config(), CSR_ALLOW_UNTRUSTED_KEXTS);
    assert_eq!(
        csr.effective_csr_config(),
        CSR_ALLOW_UNTRUSTED_KEXTS | CSR_ALLOW_KERNEL_DEBUGGER
    );

    // CHECK CSR_ALLOW_KERNEL_DEBUGGER succeeds via kern_csr.c implication
    root.task
        .vm
        .lock()
        .write_user_bytes(va, &CSR_ALLOW_KERNEL_DEBUGGER.to_le_bytes())
        .unwrap();
    let f_chk = bsd_frame(483, CSR_SYSCALL_CHECK as u64, va, 4, 0, 0, 0);
    assert_eq!(csr.handle_sys_csrctl(&root, &f_chk), Ok(0));

    // CHECK CSR_ALLOW_DESTRUCTIVE_DTRACE denied now
    root.task
        .vm
        .lock()
        .write_user_bytes(va, &CSR_ALLOW_DESTRUCTIVE_DTRACE.to_le_bytes())
        .unwrap();
    assert_eq!(csr.handle_sys_csrctl(&root, &f_chk), Err(Errno::Eperm));

    // Update capabilities and check telemetry summary contains csr_caps=
    assert_eq!(
        csr.set_csr_capabilities(CSR_VALID_CAPABILITIES | 0xF0),
        CSR_VALID_CAPABILITIES
    );
    assert!(csr.telemetry_summary().contains("csr_caps=0x7"));
}
