#![forbid(unsafe_code)]

//! Stage M50 (`v9.0.0` GA) — Darwin Seatbelt Builtin Profiles (`no-network`, `no-internet`,
//! `no-write-except-temporary`, `pure-computation`) Integration Tests (Part 1).

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sandbox::{check_posix_spawn_allowed, DARWIN_AF_INET, SANDBOX_SYSCALL_APPLY};
use rxnu_bsd::syscall::consts::{SYS_CONNECT, SYS_FORK, SYS_MAC_SYSCALL, SYS_OPEN, SYS_SOCKET};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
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
