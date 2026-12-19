#![forbid(unsafe_code)]

//! Wave 2 Integration Track 1 (`M208`–`M209`) — Native macOS `x86_64` `clang`/`lld`, `git`,
//! and GUI/`dyld` `posix_spawn`, `MAP_JIT`, Exports Trie, `mach_msg2`, and Seatbelt Parity Tests.

use std::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::csr_maplink_consts::{CSR_ALLOW_APPLE_INTERNAL, CSR_DEFAULT_BASESYSTEM_CONFIG};
use rxnu_bsd::dylib_cache::is_cacheable_immutable_hfs_path;
use rxnu_bsd::dylib_cache_consts::MAX_CACHED_DYLIB_PREAD_PAGES;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SYS_CSOPS_AUDITTOKEN, SYS_PROC_INFO, SYS_SYSCTLBYNAME, SyscallStats, XnuSyscallRouter,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn make_router() -> Arc<XnuSyscallRouter> {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}


fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x0000_0001_0000_1200,
        user_rsp: 0x0000_7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn alloc_scratch(proc: &Arc<BsdProcess>, bytes: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, bytes, 0xFFF, VmProt::RW)
        .unwrap()
}

fn write_cstr(proc: &Arc<BsdProcess>, va: u64, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
}

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn expect_errno(act: SyscallAction, err: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, err.code()),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", err, other),
    }
}

#[test]
fn test_w2_06_gui_dyld_mach_msg2_isolated_cr3_regioninfo_dylib_cache_csops_audittoken_csr_and_sbpl() {
    // 1. `dylib_cache` capacity & paths + `CSR_DEFAULT_BASESYSTEM_CONFIG` (`0x066F`).
    assert_eq!(MAX_CACHED_DYLIB_PREAD_PAGES, 16_384);
    assert!(is_cacheable_immutable_hfs_path("/System/Installation/CDIS/inst.dylib"));
    assert!(is_cacheable_immutable_hfs_path("/usr/local/lib/libgit2.dylib"));
    assert_eq!(CSR_DEFAULT_BASESYSTEM_CONFIG, 0x0000_066F);
    assert_eq!(CSR_DEFAULT_BASESYSTEM_CONFIG & CSR_ALLOW_APPLE_INTERNAL, 0);

    let vfs = RamFs::new(true);
    let router = make_router();
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(20607, 0, Arc::clone(&vfs), false);
    *proc.exec_path.lock() = String::from("/usr/bin/clang");
    let sc = alloc_scratch(&proc, 0x8000);

    // 2. `#47 mach_msg2_trap` gated on `is_single_user_null_bootstrap() || is_isolated_cr3()`.
    if let Ok(iso_proc) = BsdProcess::spawn_isolated_cr3_with_ppid(20608, 1, 0, Arc::clone(&vfs)) {
        assert!(!iso_proc.task.is_single_user_null_bootstrap());
        assert!(iso_proc.task.vm.lock().is_isolated_cr3());
        let mach2_frame = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, 47),
            arg0_rdi: 0,
            arg1_rsi: 0x1,
            arg2_rdx: 24,
            arg3_r10: 0,
            arg4_r8: 0,
            arg5_r9: 0,
            user_rip: 0x1_0000_1000,
            user_rsp: 0x7FFF_5FBF_F000,
            user_rflags: 0x202,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        };
        assert_eq!(expect_ok(router.dispatch(&iso_proc, &mach2_frame, &mut stats)), 0x0100_002F);
    }

    // 3. `PROC_PIDREGIONINFO` (`7`) & `PROC_PIDREGIONPATHINFO` (`8`) high user VA cutoff (`0x0000_7FFF_FFFF_F000`).
    let reg_sz = expect_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_PROC_INFO, 2, 20607, 7, 0x0000_7FF8_0000_0000, sc, 256),
        &mut stats,
    ));
    assert!(reg_sz > 0);
    expect_errno(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_PROC_INFO, 2, 20607, 7, 0x0000_7FFF_FFFF_F001, sc, 256),
            &mut stats,
        ),
        Errno::Einval,
    );

    // 4. `#170 csops_audittoken`: `pid == 0` extracts peer PID from `audit_token_t.val[5]` (`arg4_r8 + 20`).
    let peer = BsdProcess::spawn_new(20609, 501, Arc::clone(&vfs), false);
    proc.code_sig.lock().status_flags = 0x0000_0001;
    peer.code_sig.lock().status_flags = 0x2400_55AA;
    let atok_va = sc + 0x1000;
    let cs_out_va = sc + 0x1040;
    let mut audit_tok = [0u8; 32];
    audit_tok[20..24].copy_from_slice(&20609i32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(atok_va, &audit_tok).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_CSOPS_AUDITTOKEN, 0, 0, cs_out_va, 4, atok_va, 0),
            &mut stats,
        )),
        0
    );
    let got_cs = u32::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(cs_out_va, 4).unwrap().try_into().unwrap(),
    );
    assert_eq!(got_cs, 0x2400_55AA);

    // 5. `sysctlbyname("security.mac.asp.recovery_boot_mode")` -> `"normal\0"`.
    let sname_va = sc + 0x1200;
    let sbuf_va = sc + 0x1300;
    let slen_va = sc + 0x1280;
    let key = "security.mac.asp.recovery_boot_mode";
    write_cstr(&proc, sname_va, key);
    proc.task.vm.lock().write_user_bytes(slen_va, &64u64.to_le_bytes()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTLBYNAME, sname_va, key.len() as u64, sbuf_va, slen_va, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(proc.task.vm.lock().read_user_cstring(sbuf_va, 64).unwrap(), "normal");

    // 6. Seatbelt SBPL `(define ...)` / `(with-filter ...)` degrades gracefully to `permissive_daemon = true`.
    let raw_apple_sbpl = r#"
        (version 1)
        (define (home-subpath rel) (subpath (string-append "/Users/dev" rel)))
        (with-filter (system-attribute apple-internal)
            (allow file-read* (home-subpath "/Caches")))
        (deny default)
    "#;
    let compiled = rxnu_bsd::sandbox::compile_sbpl_profile(raw_apple_sbpl).unwrap();
    assert!(compiled.active);
    assert!(compiled.permissive_daemon);
    assert!(compiled.default_allow);
}
