//! Stage M50 (`v9.0.0` GA) — Comprehensive Integration Tests for Darwin Seatbelt `Sandbox` MAC
//! (`#381 __mac_syscall("Sandbox", ...)`), Builtin Profiles (`no-network`, `no-internet`, `no-write`,
//! `no-write-except-temporary`, `pure-computation`), SBPL `(version 1)` Compiler, Firmlink Escape
//! Prevention, HMAC-Authenticated Sandbox Extensions, Fork/Spawn Inheritance, `HOST_SYSPOLICYD_PORT` (`29`)
//! / `HOST_SEATBELT_PORT` (`14`), and `AppleSystemPolicy` (`#381 __mac_syscall("ASP", ...)`).

#![forbid(unsafe_code)]

use rio_kit::{dispatch_sync_checked, IoRegistry, MethodArgs, TaskCredentials, UserClientKObject};
use rxnu_bsd::amfi::build_adhoc_signed_static_exit0_macho;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sandbox::{
    check_and_inherit_on_fork, check_posix_spawn_allowed, inherit_sandbox_to_child,
    register_syspolicy_service, APP_SANDBOX_MACH, APP_SANDBOX_READ_WRITE,
    ASP_SYSCALL_ASSESS_EXEC_PATH, ASP_SYSCALL_GET_STATUS, DARWIN_AF_INET, HOST_SEATBELT_PORT,
    HOST_SYSPOLICYD_PORT, K_ASP_CHECK_OPERATION, K_ASP_GET_POLICY_STATE, SANDBOX_FILTER_GLOBAL_NAME,
    SANDBOX_FILTER_PATH, SANDBOX_SYSCALL_APPLY, SANDBOX_SYSCALL_CHECK,
    SANDBOX_SYSCALL_CONTAINER_PATH, SANDBOX_SYSCALL_EXTENSION_CONSUME,
    SANDBOX_SYSCALL_EXTENSION_ISSUE, SANDBOX_SYSCALL_EXTENSION_RELEASE, SANDBOX_SYSCALL_INSPECT_PID,
};
use rxnu_bsd::syscall::consts::{
    SYS_CONNECT, SYS_FORK, SYS_MAC_SYSCALL, SYS_MKDIR, SYS_OPEN, SYS_SOCKET, SYS_SYSCTLBYNAME,
    SYS_UNLINK,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::KernelObject;
use rxnu_mig_iokit::client_wire::parse_single_port_complex_reply;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::OsValue;
use std::sync::Arc;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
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

fn assert_return_ok(act: SyscallAction, expected: i64) {
    match act {
        SyscallAction::ReturnToUser(v) => assert_eq!(v, expected),
        other => panic!("expected ReturnToUser({}), got {:?}", expected, other),
    }
}

fn assert_return_errno(act: SyscallAction, expected: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, expected.code()),
        other => panic!(
            "expected ReturnBsdError({:?} = {}), got {:?}",
            expected,
            expected.code(),
            other
        ),
    }
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
}

fn apply_named_profile_via_syscall(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    scratch: u64,
    profile_name: &str,
) -> SyscallAction {
    let pol_va = scratch;
    let name_va = scratch + 0x040;
    let wire_va = scratch + 0x0C0;
    write_cstr(proc, pol_va, "Sandbox");
    write_cstr(proc, name_va, profile_name);
    let mut wire = [0u8; 24];
    wire[0..8].copy_from_slice(&name_va.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(wire_va, &wire)
        .unwrap();
    let mut stats = SyscallStats::default();
    router.dispatch(
        proc,
        &bsd_frame(
            SYS_MAC_SYSCALL,
            pol_va,
            SANDBOX_SYSCALL_APPLY as u64,
            wire_va,
            0,
            0,
            0,
        ),
        &mut stats,
    )
}

fn apply_sbpl_via_syscall(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    scratch: u64,
    sbpl: &str,
) -> SyscallAction {
    let pol_va = scratch;
    let sbpl_va = scratch + 0x100;
    let wire_va = scratch + 0x0C0;
    write_cstr(proc, pol_va, "Sandbox");
    write_cstr(proc, sbpl_va, sbpl);
    let mut wire = [0u8; 24];
    wire[8..16].copy_from_slice(&sbpl_va.to_le_bytes());
    wire[16..24].copy_from_slice(&(sbpl.len() as u64).to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(wire_va, &wire)
        .unwrap();
    let mut stats = SyscallStats::default();
    router.dispatch(
        proc,
        &bsd_frame(
            SYS_MAC_SYSCALL,
            pol_va,
            SANDBOX_SYSCALL_APPLY as u64,
            wire_va,
            0,
            0,
            0,
        ),
        &mut stats,
    )
}

#[test]
fn test_m50_builtin_profiles_network_loopback_vs_internet_and_temp_writes() {
    let vfs = RamFs::new(true);
    let _ = vfs.mkdir("/private");
    let _ = vfs.mkdir("/private/tmp");
    let _ = vfs.mkdir("/Users");
    let _ = vfs.insert_file("/Users/readme.txt", b"hello-m50".to_vec());

    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let mut stats = SyscallStats::default();

    // 1. Unknown profile name returns EINVAL
    let p_bad = BsdProcess::spawn_new(5001, 0, Arc::clone(&vfs), false);
    let sc_bad = p_bad
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    assert_return_errno(
        apply_named_profile_via_syscall(&router, &p_bad, sc_bad, "invalid-nonexistent-profile"),
        Errno::Einval,
    );

    // 2. `no-network` blocks `socket(AF_INET, SOCK_STREAM, 0)` with EPERM
    let p_nonet = BsdProcess::spawn_new(5002, 0, Arc::clone(&vfs), false);
    let sc_nonet = p_nonet
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    assert_return_ok(
        apply_named_profile_via_syscall(&router, &p_nonet, sc_nonet, "no-network"),
        0,
    );
    assert_return_errno(
        router.dispatch(
            &p_nonet,
            &bsd_frame(SYS_SOCKET, DARWIN_AF_INET as u64, 1, 0, 0, 0, 0),
            &mut stats,
        ),
        Errno::Eperm,
    );

    // 3. `no-internet` permits socket creation + loopback `127.0.0.1` connect, but denies `10.0.3.2`!
    let p_noinet = BsdProcess::spawn_new(5003, 0, Arc::clone(&vfs), false);
    let sc_noinet = p_noinet
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    assert_return_ok(
        apply_named_profile_via_syscall(&router, &p_noinet, sc_noinet, "no-internet"),
        0,
    );
    let SyscallAction::ReturnToUser(sfd) = router.dispatch(
        &p_noinet,
        &bsd_frame(SYS_SOCKET, DARWIN_AF_INET as u64, 2, 0, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("expected UDP socket allowed under no-internet");
    };
    let sa_lo_va = sc_noinet + 0x500;
    let mut sa_lo = [0u8; 16];
    sa_lo[0] = 16;
    sa_lo[1] = DARWIN_AF_INET as u8;
    sa_lo[2..4].copy_from_slice(&8080u16.to_be_bytes());
    sa_lo[4..8].copy_from_slice(&[127, 0, 0, 1]);
    p_noinet
        .task
        .vm
        .lock()
        .write_user_bytes(sa_lo_va, &sa_lo)
        .unwrap();
    assert_return_ok(
        router.dispatch(
            &p_noinet,
            &bsd_frame(SYS_CONNECT, sfd as u64, sa_lo_va, 16, 0, 0, 0),
            &mut stats,
        ),
        0,
    );

    let sa_ext_va = sc_noinet + 0x540;
    let mut sa_ext = sa_lo;
    sa_ext[4..8].copy_from_slice(&[10, 0, 3, 2]);
    p_noinet
        .task
        .vm
        .lock()
        .write_user_bytes(sa_ext_va, &sa_ext)
        .unwrap();
    assert_return_errno(
        router.dispatch(
            &p_noinet,
            &bsd_frame(SYS_CONNECT, sfd as u64, sa_ext_va, 16, 0, 0, 0),
            &mut stats,
        ),
        Errno::Eperm,
    );

    // 4. `no-write-except-temporary` permits `/tmp/ok.txt`, reading `/Users/readme.txt`, and denies `/Users/blocked.txt`!
    let p_tmp = BsdProcess::spawn_new(5004, 0, Arc::clone(&vfs), false);
    let sc_tmp = p_tmp
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    assert_return_ok(
        apply_named_profile_via_syscall(&router, &p_tmp, sc_tmp, "no-write-except-temporary"),
        0,
    );
    let p_ok_va = sc_tmp + 0x600;
    let p_ro_va = sc_tmp + 0x680;
    let p_deny_va = sc_tmp + 0x700;
    write_cstr(&p_tmp, p_ok_va, "/tmp/m50_allowed.txt");
    write_cstr(&p_tmp, p_ro_va, "/Users/readme.txt");
    write_cstr(&p_tmp, p_deny_va, "/Users/m50_blocked.txt");
    let wr_flags = (O_WRONLY | O_CREAT | O_TRUNC) as u64;
    assert!(matches!(
        router.dispatch(
            &p_tmp,
            &bsd_frame(SYS_OPEN, p_ok_va, wr_flags, 0o644, 0, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(fd) if fd >= 3
    ));
    assert!(matches!(
        router.dispatch(
            &p_tmp,
            &bsd_frame(SYS_OPEN, p_ro_va, O_RDONLY as u64, 0, 0, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(fd) if fd >= 3
    ));
    assert_return_errno(
        router.dispatch(
            &p_tmp,
            &bsd_frame(SYS_OPEN, p_deny_va, wr_flags, 0o644, 0, 0, 0),
            &mut stats,
        ),
        Errno::Eperm,
    );

    // 5. `pure-computation` blocks `fork()` & `posix_spawn()` (`EPERM`)
    let p_pure = BsdProcess::spawn_new(5005, 0, Arc::clone(&vfs), false);
    let sc_pure = p_pure
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    assert_return_ok(
        apply_named_profile_via_syscall(&router, &p_pure, sc_pure, "pure-computation"),
        0,
    );
    assert_return_errno(
        router.dispatch(&p_pure, &bsd_frame(SYS_FORK, 0, 0, 0, 0, 0, 0), &mut stats),
        Errno::Eperm,
    );
    assert_eq!(
        check_posix_spawn_allowed(&p_pure, "/bin/sh"),
        Err(Errno::Eperm)
    );
}

#[test]
fn test_m50_sbpl_compiler_firmlink_escape_sandbox_extensions_and_fork_inheritance() {
    let vfs = RamFs::new(true);
    vfs.enable_data_volume_firmlinks();
    let _ = vfs.mkdir("/Users");
    let _ = vfs.mkdir("/Users/vault");
    let _ = vfs.mkdir("/private");
    let _ = vfs.mkdir("/private/var");

    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let mut stats = SyscallStats::default();

    let proc = BsdProcess::spawn_new(5010, 0, Arc::clone(&vfs), false);
    let sc = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x8000, 0xFFF, VmProt::RW)
        .unwrap();

    let sbpl = r#"
        ; RXNU Stage M50 Custom Seatbelt Policy
        (version 1)
        (container "/private/var/containers/Bundle/App50")
        (allow default)
        (deny file-write* (subpath "/Users"))
        (deny mach-lookup (global-name "com.apple.SystemConfiguration.configd"))
    "#;
    assert_return_ok(apply_sbpl_via_syscall(&router, &proc, sc, sbpl), 0);

    // Query container path & active profile name via `SANDBOX_SYSCALL_CONTAINER_PATH` & `INSPECT_PID`
    let pol_va = sc;
    write_cstr(&proc, pol_va, "Sandbox");
    let q_wire_va = sc + 0x900;
    let out_buf_va = sc + 0xA00;
    let mut q_wire = [0u8; 24];
    q_wire[0..4].copy_from_slice(&(proc.pid as i32).to_le_bytes());
    q_wire[8..16].copy_from_slice(&out_buf_va.to_le_bytes());
    q_wire[16..24].copy_from_slice(&256u64.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(q_wire_va, &q_wire)
        .unwrap();
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                SANDBOX_SYSCALL_CONTAINER_PATH as u64,
                q_wire_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let cpath = proc
        .task
        .vm
        .lock()
        .read_user_cstring(out_buf_va, 256)
        .unwrap();
    assert_eq!(cpath, "/private/var/containers/Bundle/App50");

    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                SANDBOX_SYSCALL_INSPECT_PID as u64,
                q_wire_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let pname = proc
        .task
        .vm
        .lock()
        .read_user_cstring(out_buf_va, 128)
        .unwrap();
    assert_eq!(pname, "sbpl-custom");

    // Attempt firmlink escape `/System/Volumes/Data/Users/escape.txt` -> MUST be blocked (`EPERM`)!
    let escape_va = sc + 0xB00;
    write_cstr(&proc, escape_va, "/System/Volumes/Data/Users/escape.txt");
    let wr_flags = (O_WRONLY | O_CREAT | O_TRUNC) as u64;
    assert_return_errno(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_OPEN, escape_va, wr_flags, 0o644, 0, 0, 0),
            &mut stats,
        ),
        Errno::Eperm,
    );

    // Fork/spawn child inherits Seatbelt policy and ALSO cannot write to `/Users` or `/System/Volumes/Data/Users`!
    assert!(check_and_inherit_on_fork(&proc).unwrap().is_some());
    let child = BsdProcess::spawn_new_with_ppid(5011, proc.pid, 0, Arc::clone(&vfs), false);
    inherit_sandbox_to_child(&proc, &child);
    assert!(child.is_sandboxed());
    let sc_child = child
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x2000, 0xFFF, VmProt::RW)
        .unwrap();
    write_cstr(&child, sc_child, "/System/Volumes/Data/Users/child_dir");
    assert_return_errno(
        router.dispatch(
            &child,
            &bsd_frame(SYS_MKDIR, sc_child, 0o755, 0, 0, 0, 0),
            &mut stats,
        ),
        Errno::Eperm,
    );

    // `sandbox_check` (`SANDBOX_SYSCALL_CHECK`) on `mach-lookup` returns `1` (denied)!
    let op_va = sc + 0xC00;
    let svc_va = sc + 0xC40;
    let chk_va = sc + 0xC80;
    write_cstr(&proc, op_va, "mach-lookup");
    write_cstr(&proc, svc_va, "com.apple.SystemConfiguration.configd");
    let mut chk = [0u8; 24];
    chk[0..4].copy_from_slice(&(proc.pid as i32).to_le_bytes());
    chk[4..8].copy_from_slice(&SANDBOX_FILTER_GLOBAL_NAME.to_le_bytes());
    chk[8..16].copy_from_slice(&op_va.to_le_bytes());
    chk[16..24].copy_from_slice(&svc_va.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(chk_va, &chk).unwrap();
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                SANDBOX_SYSCALL_CHECK as u64,
                chk_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        1,
    );

    // Issue HMAC-authenticated Sandbox Extension for `/Users/vault` (`com.apple.app-sandbox.read-write`)!
    let cls_va = sc + 0xD00;
    let tgt_va = sc + 0xD80;
    let tok_va = sc + 0xE00;
    let iss_va = sc + 0xF80;
    write_cstr(&proc, cls_va, APP_SANDBOX_READ_WRITE);
    write_cstr(&proc, tgt_va, "/Users/vault");
    let mut iss = [0u8; 40];
    iss[0..8].copy_from_slice(&cls_va.to_le_bytes());
    iss[8..16].copy_from_slice(&tgt_va.to_le_bytes());
    iss[24..32].copy_from_slice(&tok_va.to_le_bytes());
    iss[32..40].copy_from_slice(&256u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(iss_va, &iss).unwrap();
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                SANDBOX_SYSCALL_EXTENSION_ISSUE as u64,
                iss_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );

    // Forged extension token MUST be rejected with `EPERM`!
    let forged_va = sc + 0x1000;
    let con_va = sc + 0x1100;
    let h_out_va = sc + 0x1140;
    write_cstr(
        &proc,
        forged_va,
        "rxnu-sbx-v1:com.apple.app-sandbox.read-write:/Users/vault:deadbeefcafebabe",
    );
    let mut con = [0u8; 16];
    con[0..8].copy_from_slice(&forged_va.to_le_bytes());
    con[8..16].copy_from_slice(&h_out_va.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(con_va, &con).unwrap();
    assert_return_errno(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                SANDBOX_SYSCALL_EXTENSION_CONSUME as u64,
                con_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        Errno::Eperm,
    );

    // Consume genuine HMAC token -> writing `/Users/vault/secret.txt` now SUCCEEDS!
    con[0..8].copy_from_slice(&tok_va.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(con_va, &con).unwrap();
    let SyscallAction::ReturnToUser(ext_handle) = router.dispatch(
        &proc,
        &bsd_frame(
            SYS_MAC_SYSCALL,
            pol_va,
            SANDBOX_SYSCALL_EXTENSION_CONSUME as u64,
            con_va,
            0,
            0,
            0,
        ),
        &mut stats,
    ) else {
        panic!("expected genuine sandbox extension consume to return positive handle");
    };
    assert!(ext_handle >= 1);

    let vault_file_va = sc + 0x1200;
    write_cstr(&proc, vault_file_va, "/Users/vault/secret.txt");
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_OPEN, vault_file_va, wr_flags, 0o600, 0, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(fd) if fd >= 3
    ));

    // Also verify `APP_SANDBOX_MACH` extension dynamically permits `mach-lookup`!
    write_cstr(&proc, cls_va, APP_SANDBOX_MACH);
    write_cstr(&proc, tgt_va, "com.apple.SystemConfiguration.configd");
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                SANDBOX_SYSCALL_EXTENSION_ISSUE as u64,
                iss_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let SyscallAction::ReturnToUser(mach_ext_h) = router.dispatch(
        &proc,
        &bsd_frame(
            SYS_MAC_SYSCALL,
            pol_va,
            SANDBOX_SYSCALL_EXTENSION_CONSUME as u64,
            con_va,
            0,
            0,
            0,
        ),
        &mut stats,
    ) else {
        panic!("consume mach extension");
    };
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                SANDBOX_SYSCALL_CHECK as u64,
                chk_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );

    // Release file extension -> `/Users/vault/secret.txt` unlink is immediately DENIED again (`EPERM`)!
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                SANDBOX_SYSCALL_EXTENSION_RELEASE as u64,
                ext_handle as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let _ = router.dispatch(
        &proc,
        &bsd_frame(
            SYS_MAC_SYSCALL,
            pol_va,
            SANDBOX_SYSCALL_EXTENSION_RELEASE as u64,
            mach_ext_h as u64,
            0,
            0,
            0,
        ),
        &mut stats,
    );
    assert_return_errno(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_UNLINK, vault_file_va, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        Errno::Eperm,
    );

    // `sandbox_check` on `/Users/vault/secret.txt` (`SANDBOX_FILTER_PATH`) now returns `1` (denied)
    write_cstr(&proc, op_va, "file-write*");
    chk[4..8].copy_from_slice(&SANDBOX_FILTER_PATH.to_le_bytes());
    chk[16..24].copy_from_slice(&vault_file_va.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(chk_va, &chk).unwrap();
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                SANDBOX_SYSCALL_CHECK as u64,
                chk_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        1,
    );
}

#[test]
fn test_m50_host_syspolicyd_seatbelt_special_ports_asp_service_and_sysctl() {
    let vfs = RamFs::new(true);
    let _ = vfs.mkdir("/usr");
    let _ = vfs.mkdir("/usr/bin");
    let signed_bin = build_adhoc_signed_static_exit0_macho("com.apple.rxnu.m50.test").unwrap();
    vfs.insert_file_with_mode("/usr/bin/m50_signed", 0o100755, signed_bin)
        .unwrap();

    let reg = IoRegistry::new();
    let asp_node = register_syspolicy_service(&reg);
    let props = asp_node.snapshot_properties();
    assert_eq!(
        props.get("HostSpecialPort"),
        Some(&OsValue::u64(HOST_SYSPOLICYD_PORT as u64))
    );
    assert_eq!(
        props.get("SeatbeltSpecialPort"),
        Some(&OsValue::u64(HOST_SEATBELT_PORT as u64))
    );
    assert_eq!(props.get("GatekeeperEnabled"), Some(&OsValue::Bool(true)));

    // Open `AppleSystemPolicyUserClient` and invoke `K_ASP_GET_POLICY_STATE` & `K_ASP_CHECK_OPERATION`
    let uc_port = asp_node
        .open_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();
    let KernelObject::IoUserClient(ref k_uc) = *uc_port.kobject() else {
        panic!("expected IoUserClient kobject");
    };
    let uc = Arc::clone(
        k_uc.as_any()
            .downcast_ref::<UserClientKObject>()
            .unwrap()
            .client(),
    );
    let mut sc_out = Vec::new();
    let mut st_out = Vec::new();
    dispatch_sync_checked(
        uc.as_ref(),
        K_ASP_GET_POLICY_STATE,
        &mut MethodArgs {
            scalars_in: &[],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();
    assert_eq!(sc_out[0], HOST_SYSPOLICYD_PORT as u64);
    assert_eq!(sc_out[1], HOST_SEATBELT_PORT as u64);

    sc_out.clear();
    dispatch_sync_checked(
        uc.as_ref(),
        K_ASP_CHECK_OPERATION,
        &mut MethodArgs {
            scalars_in: &[1],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();
    assert_eq!(sc_out, vec![1]);

    // Register & query `HOST_SYSPOLICYD_PORT` (`29`) and `HOST_SEATBELT_PORT` (`14`) via `MIG 413` & `MIG 412`!
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(5020, 0, Arc::clone(&vfs), false);
    mig.register_task(&proc.task);

    for special_id in [HOST_SEATBELT_PORT, HOST_SYSPOLICYD_PORT] {
        let (daemon_port, reply_port) = {
            let mut ipc = proc.task.ipc.lock();
            let dp = ipc.allocate_receive_port();
            let _ = ipc.make_send_from_receive(dp);
            let rp = ipc.allocate_receive_port();
            (dp, rp)
        };

        // Build `MIG 413` (`host_set_special_port`) complex request
        let mut set_req = Vec::with_capacity(64);
        let hdr = MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE)
                | MACH_MSGH_BITS_COMPLEX,
            msgh_size: 0,
            msgh_remote_port: proc.host_self_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 413,
        };
        hdr.encode(&mut set_req);
        set_req.extend_from_slice(&1u32.to_le_bytes());
        MachPortDescriptorWire {
            name: daemon_port,
            disposition: MACH_MSG_TYPE_COPY_SEND,
        }
        .encode(&mut set_req);
        set_req.extend_from_slice(&NDR_RECORD_X86_64);
        set_req.extend_from_slice(&(special_id as u32).to_le_bytes());
        finalize_mach_msg_size(&mut set_req);
        let set_rep = mig.handle_request_packet(&proc.task, &set_req);
        assert_eq!(
            i32::from_le_bytes(set_rep[32..36].try_into().unwrap()),
            0,
            "MIG 413 host_set_special_port({}) failed",
            special_id
        );

        // Query via `MIG 412` (`host_get_special_port`)
        let mut get_req = Vec::with_capacity(48);
        let ghdr = MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: proc.host_self_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 412,
        };
        ghdr.encode(&mut get_req);
        get_req.extend_from_slice(&NDR_RECORD_X86_64);
        get_req.extend_from_slice(&0u32.to_le_bytes());
        get_req.extend_from_slice(&(special_id as u32).to_le_bytes());
        finalize_mach_msg_size(&mut get_req);
        let get_rep = mig.handle_request_packet(&proc.task, &get_req);
        let got_port = parse_single_port_complex_reply(&get_rep, 512).unwrap();
        assert_ne!(got_port.raw(), 0);
    }

    // Exercise `#381 __mac_syscall("ASP", ...)` & `sysctlbyname("kern.sandbox_summary", ...)`
    let sc = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    let mut stats = SyscallStats::default();
    let asp_va = sc;
    let status_va = sc + 0x40;
    let bin_path_va = sc + 0x80;
    write_cstr(&proc, asp_va, "ASP");
    write_cstr(&proc, bin_path_va, "/usr/bin/m50_signed");
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                asp_va,
                ASP_SYSCALL_GET_STATUS as u64,
                status_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let st_val = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(status_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(st_val, 1);
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                asp_va,
                ASP_SYSCALL_ASSESS_EXEC_PATH as u64,
                bin_path_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );

    let sname_va = sc + 0x200;
    let sbuf_va = sc + 0x300;
    let slen_va = sc + 0x280;
    write_cstr(&proc, sname_va, "kern.sandbox_summary");
    proc.task
        .vm
        .lock()
        .write_user_bytes(slen_va, &256u64.to_le_bytes())
        .unwrap();
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_SYSCTLBYNAME,
                sname_va,
                "kern.sandbox_summary".len() as u64,
                sbuf_va,
                slen_va,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let summary = proc
        .task
        .vm
        .lock()
        .read_user_cstring(sbuf_va, 256)
        .unwrap();
    assert!(
        summary.contains("syspolicyd_port=29") && summary.contains("profiles="),
        "unexpected kern.sandbox_summary: {}",
        summary
    );
}
