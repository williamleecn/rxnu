#![forbid(unsafe_code)]

//! Stage M50 (`v9.0.0` GA) — Darwin Seatbelt SBPL `(version 1)` Compiler, Firmlink Escape
//! Prevention, HMAC-Authenticated Sandbox Extensions, and Fork/Spawn Inheritance Integration Tests.

use std::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sandbox::{
    APP_SANDBOX_MACH, APP_SANDBOX_READ_WRITE, SANDBOX_FILTER_GLOBAL_NAME, SANDBOX_FILTER_PATH,
    SANDBOX_SYSCALL_APPLY, SANDBOX_SYSCALL_CHECK, SANDBOX_SYSCALL_EXTENSION_CONSUME,
    SANDBOX_SYSCALL_EXTENSION_ISSUE, SANDBOX_SYSCALL_EXTENSION_RELEASE,
};
use rxnu_bsd::syscall::consts::{SYS_MAC_SYSCALL, SYS_OPEN, SYS_UNLINK};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_TRUNC, O_WRONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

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
fn test_m50_sbpl_hmac_sandbox_extensions_consume_mach_and_release() {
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
    let pol_va = sc;
    write_cstr(&proc, pol_va, "Sandbox");
    let wr_flags = (O_WRONLY | O_CREAT | O_TRUNC) as u64;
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
