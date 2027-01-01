#![forbid(unsafe_code)]

//! Wave 18 Track 1 — Darwin 25 (`xnu-12377.121.6`) `codesign.h` & `cs_blobs.h`
//! Complete `CS_*` / `CS_EXECSEG_*` / `CS_SIGNER_TYPE_*` & `#169/#170 csops` Parity Tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::codesign::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_CSOPS, SYS_CSOPS_AUDITTOKEN};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn frame6(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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

fn new_env(pid: u32, uid: u32) -> (Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, uid, Arc::clone(&vfs), false);
    let base = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3B00_0000, false, true, 0x10000, 0, VmProt::RW)
        .unwrap();
    (vfs, router, proc, base)
}

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn expect_err(act: SyscallAction, want: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, want.code()),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", want, other),
    }
}

fn read_u32(proc: &BsdProcess, va: u64) -> u32 {
    let raw = proc.task.vm.lock().read_user_bytes(va, 4).unwrap();
    u32::from_le_bytes(raw.try_into().unwrap())
}

#[test]
fn darwin25_codesign_and_cs_blobs_constants_match_xnu_headers() {
    assert_eq!(CS_MAX_TEAMID_LEN, 64);

    assert_eq!(CS_VALID, 0x0000_0001);
    assert_eq!(CS_ADHOC, 0x0000_0002);
    assert_eq!(CS_GET_TASK_ALLOW, 0x0000_0004);
    assert_eq!(CS_INSTALLER, 0x0000_0008);
    assert_eq!(CS_FORCED_LV, 0x0000_0010);
    assert_eq!(CS_INVALID_ALLOWED, 0x0000_0020);
    assert_eq!(CS_HARD, 0x0000_0100);
    assert_eq!(CS_KILL, 0x0000_0200);
    assert_eq!(CS_CHECK_EXPIRATION, 0x0000_0400);
    assert_eq!(CS_RESTRICT, 0x0000_0800);
    assert_eq!(CS_ENFORCEMENT, 0x0000_1000);
    assert_eq!(CS_REQUIRE_LV, 0x0000_2000);
    assert_eq!(CS_ENTITLEMENTS_VALIDATED, 0x0000_4000);
    assert_eq!(CS_NVRAM_UNRESTRICTED, 0x0000_8000);
    assert_eq!(CS_RUNTIME, 0x0001_0000);
    assert_eq!(CS_LINKER_SIGNED, 0x0002_0000);
    assert_eq!(
        CS_ALLOWED_MACHO,
        CS_ADHOC
            | CS_HARD
            | CS_KILL
            | CS_CHECK_EXPIRATION
            | CS_RESTRICT
            | CS_ENFORCEMENT
            | CS_REQUIRE_LV
            | CS_RUNTIME
            | CS_LINKER_SIGNED
    );
    assert_eq!(CS_EXEC_SET_HARD, 0x0010_0000);
    assert_eq!(CS_EXEC_SET_KILL, 0x0020_0000);
    assert_eq!(CS_EXEC_SET_ENFORCEMENT, 0x0040_0000);
    assert_eq!(CS_EXEC_INHERIT_SIP, 0x0080_0000);
    assert_eq!(CS_KILLED, 0x0100_0000);
    assert_eq!(CS_NO_UNTRUSTED_HELPERS, 0x0200_0000);
    assert_eq!(CS_DYLD_PLATFORM, CS_NO_UNTRUSTED_HELPERS);
    assert_eq!(CS_PLATFORM_BINARY, 0x0400_0000);
    assert_eq!(CS_PLATFORM_PATH, 0x0800_0000);
    assert_eq!(CS_DEBUGGED, 0x1000_0000);
    assert_eq!(CS_SIGNED, 0x2000_0000);
    assert_eq!(CS_DEV_CODE, 0x4000_0000);
    assert_eq!(CS_DATAVAULT_CONTROLLER, 0x8000_0000);
    assert_eq!(
        CS_ENTITLEMENT_FLAGS,
        CS_GET_TASK_ALLOW | CS_INSTALLER | CS_DATAVAULT_CONTROLLER | CS_NVRAM_UNRESTRICTED
    );

    assert_eq!(CS_EXECSEG_MAIN_BINARY, 0x1);
    assert_eq!(CS_EXECSEG_ALLOW_UNSIGNED, 0x10);
    assert_eq!(CS_EXECSEG_DEBUGGER, 0x20);
    assert_eq!(CS_EXECSEG_JIT, 0x40);
    assert_eq!(CS_EXECSEG_SKIP_LV, 0x80);
    assert_eq!(CS_EXECSEG_CAN_LOAD_CDHASH, 0x100);
    assert_eq!(CS_EXECSEG_CAN_EXEC_CDHASH, 0x200);

    assert_eq!(CS_SIGNER_TYPE_UNKNOWN, 0);
    assert_eq!(CS_SIGNER_TYPE_LEGACYVPN, 5);
    assert_eq!(CS_SIGNER_TYPE_MAC_APP_STORE, 6);
    assert_eq!(CS_SUPPL_SIGNER_TYPE_UNKNOWN, 0);
    assert_eq!(CS_SUPPL_SIGNER_TYPE_TRUSTCACHE, 7);
    assert_eq!(CS_SUPPL_SIGNER_TYPE_LOCAL, 8);
    assert_eq!(CS_SIGNER_TYPE_OOPJIT, 9);
}

#[test]
fn csops_clearinstaller_clears_installer_datavault_and_inherit_sip() {
    let (_vfs, router, proc, base) = new_env(4201, 501);
    let mut st = SyscallStats::default();
    let keep = CS_VALID | CS_SIGNED | CS_RUNTIME;
    proc.code_sig.lock().status_flags =
        keep | CS_INSTALLER | CS_DATAVAULT_CONTROLLER | CS_EXEC_INHERIT_SIP;

    let clear = frame6(SYS_CSOPS, proc.pid as u64, CS_OPS_CLEARINSTALLER as u64, 0, 0, 0, 0);
    assert_eq!(expect_ok(router.dispatch(&proc, &clear, &mut st)), 0);

    let out_va = base + 0x100;
    let status = frame6(SYS_CSOPS, 0, CS_OPS_STATUS as u64, out_va, 4, 0, 0);
    assert_eq!(expect_ok(router.dispatch(&proc, &status, &mut st)), 0);
    assert_eq!(read_u32(&proc, out_va), keep);
}

#[test]
fn csops_set_status_permits_exec_set_flags_and_masks_disallowed_bits() {
    let (_vfs, router, proc, base) = new_env(4202, 501);
    let mut st = SyscallStats::default();
    proc.code_sig.lock().status_flags = CS_VALID | CS_SIGNED;

    let in_va = base + 0x100;
    let out_va = base + 0x140;
    let req = CS_HARD
        | CS_KILL
        | CS_RESTRICT
        | CS_ENFORCEMENT
        | CS_REQUIRE_LV
        | CS_EXEC_SET_HARD
        | CS_EXEC_SET_KILL
        | CS_EXEC_SET_ENFORCEMENT
        | CS_PLATFORM_BINARY
        | CS_DEV_CODE
        | CS_INSTALLER;
    proc.task.vm.lock().write_user_bytes(in_va, &req.to_le_bytes()).unwrap();

    let set = frame6(SYS_CSOPS, 0, CS_OPS_SET_STATUS as u64, in_va, 4, 0, 0);
    assert_eq!(expect_ok(router.dispatch(&proc, &set, &mut st)), 0);

    let status = frame6(SYS_CSOPS_AUDITTOKEN, proc.pid as u64, CS_OPS_STATUS as u64, out_va, 4, 0, 0);
    assert_eq!(expect_ok(router.dispatch(&proc, &status, &mut st)), 0);
    let expected = CS_VALID
        | CS_SIGNED
        | CS_HARD
        | CS_KILL
        | CS_RESTRICT
        | CS_ENFORCEMENT
        | CS_REQUIRE_LV
        | CS_EXEC_SET_HARD
        | CS_EXEC_SET_KILL
        | CS_EXEC_SET_ENFORCEMENT;
    assert_eq!(read_u32(&proc, out_va), expected);
}

#[test]
fn csops_validation_category_maps_platform_development_developer_id_and_none() {
    let (_vfs, router, proc, base) = new_env(4203, 501);
    let mut st = SyscallStats::default();
    let out_va = base + 0x200;

    let cases = [
        (CS_VALID | CS_PLATFORM_BINARY | CS_DEV_CODE, CS_VALIDATION_CATEGORY_PLATFORM),
        (CS_VALID | CS_SIGNED | CS_DEV_CODE, CS_VALIDATION_CATEGORY_DEVELOPMENT),
        (CS_VALID | CS_SIGNED | CS_DEV_CODE | CS_ADHOC, CS_VALIDATION_CATEGORY_DEVELOPMENT),
        (CS_VALID | CS_SIGNED, CS_VALIDATION_CATEGORY_DEVELOPER_ID),
        (CS_VALID | CS_ADHOC, CS_VALIDATION_CATEGORY_NONE),
    ];

    for (flags, expected_cat) in cases {
        proc.code_sig.lock().status_flags = flags;
        let q = frame6(SYS_CSOPS, 0, CS_OPS_VALIDATION_CATEGORY as u64, out_va, 4, 0, 0);
        assert_eq!(expect_ok(router.dispatch(&proc, &q, &mut st)), 0);
        assert_eq!(read_u32(&proc, out_va), expected_cat, "flags={flags:#x}");
    }
}

#[test]
fn csops_cdhash_with_info_returns_24_byte_digest_and_hashtype() {
    let (_vfs, router, proc, base) = new_env(4204, 501);
    let mut st = SyscallStats::default();
    let cdhash: [u8; CS_CDHASH_LEN] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
        0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F, 0x12, 0x34, 0x56, 0x78,
    ];
    proc.code_sig.lock().cdhash = cdhash;

    let out_va = base + 0x300;
    let q = frame6(
        SYS_CSOPS_AUDITTOKEN,
        proc.pid as u64,
        CS_OPS_CDHASH_WITH_INFO as u64,
        out_va,
        CS_CDHASH_LEN as u64 + 4,
        0,
        0,
    );
    assert_eq!(expect_ok(router.dispatch(&proc, &q, &mut st)), 0);
    let raw = proc.task.vm.lock().read_user_bytes(out_va, CS_CDHASH_LEN + 4).unwrap();
    assert_eq!(&raw[..CS_CDHASH_LEN], &cdhash);
    let ht = u32::from_le_bytes(raw[CS_CDHASH_LEN..].try_into().unwrap());
    assert_eq!(ht, CS_HASHTYPE_SHA256 as u32);
}

#[test]
fn csops_enforces_eperm_erange_and_efault() {
    let (vfs, router, caller, base) = new_env(4205, 501);
    let mut st = SyscallStats::default();
    let other = BsdProcess::spawn_new(4206, 0, Arc::clone(&vfs), false);
    other.code_sig.lock().status_flags = CS_VALID | CS_INSTALLER | CS_EXEC_INHERIT_SIP;

    // EPERM: non-root caller cannot clear installer or set status on another pid
    let clear_other = frame6(SYS_CSOPS, 4206, CS_OPS_CLEARINSTALLER as u64, 0, 0, 0, 0);
    expect_err(router.dispatch(&caller, &clear_other, &mut st), Errno::Eperm);
    let set_other = frame6(SYS_CSOPS, 4206, CS_OPS_SET_STATUS as u64, base, 4, 0, 0);
    expect_err(router.dispatch(&caller, &set_other, &mut st), Errno::Eperm);

    // ERANGE: undersized buffers
    expect_err(
        router.dispatch(&caller, &frame6(SYS_CSOPS, 0, CS_OPS_STATUS as u64, base, 3, 0, 0), &mut st),
        Errno::Erange,
    );
    expect_err(
        router.dispatch(
            &caller,
            &frame6(SYS_CSOPS, 0, CS_OPS_CDHASH_WITH_INFO as u64, base, 23, 0, 0),
            &mut st,
        ),
        Errno::Erange,
    );
    expect_err(
        router.dispatch(
            &caller,
            &frame6(SYS_CSOPS, 0, CS_OPS_VALIDATION_CATEGORY as u64, base, 2, 0, 0),
            &mut st,
        ),
        Errno::Erange,
    );

    // EFAULT: null user pointer with adequate buffer size
    expect_err(
        router.dispatch(&caller, &frame6(SYS_CSOPS, 0, CS_OPS_STATUS as u64, 0, 4, 0, 0), &mut st),
        Errno::Efault,
    );
    expect_err(
        router.dispatch(
            &caller,
            &frame6(SYS_CSOPS, 0, CS_OPS_CDHASH_WITH_INFO as u64, 0, 24, 0, 0),
            &mut st,
        ),
        Errno::Efault,
    );
}
