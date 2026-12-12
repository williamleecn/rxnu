//! Stage M70 (`v13.0.0` GA) — Host Integration Tests for Darwin OpenBSM Security Audit
//! (`#350..#359`, `#428/#429/#432`) & `IrqRwLock`-Accelerated Kauth CoW Credential Cache.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::bsm_audit::AuditInfoAddr;
use rxnu_bsd::bsm_audit_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_GETGROUPS, SYS_GETLOGIN, SYS_SETGROUPS, SYS_SETLOGIN,
    SYS_SYSCTL,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::PortName;
use rxnu_mig_iokit::IokitMigServer;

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
fn test_m70_bsm_audit_48b_aia_qctrl_records_session_ports_and_kauth_rwlock_cache() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc1 = BsdProcess::spawn_new(7001, 0, Arc::clone(&vfs), false);
    let proc2 = BsdProcess::spawn_new(7002, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va1 = proc1
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3400_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let va2 = proc2
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3400_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. `#358 setaudit_addr` with `AU_ASSIGN_ASID (-1)` allocates new session ID & sets `HAS_AUTHENTICATED`
    let req_aia = AuditInfoAddr {
        ai_auid: 501,
        am_success: 0x0000_1003,
        am_failure: 0x0000_FFFF,
        at_port: 0x0401,
        at_type: AU_IPV4,
        at_addr: [0x0A00_030F, 0, 0, 0],
        ai_asid: AU_ASSIGN_ASID,
        ai_flags: AU_SESSION_FLAG_HAS_TTY | AU_SESSION_FLAG_HAS_CONSOLE_ACCESS,
    };
    proc1
        .task
        .vm
        .lock()
        .write_user_bytes(va1, &req_aia.encode_48b())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &proc1,
            &bsd_frame(SYS_SETAUDIT_ADDR, va1, AUDITINFO_ADDR_BYTES as u64, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // `#357 getaudit_addr` verifies assigned `asid > INITIAL_PID1_ASID` and `HAS_AUTHENTICATED`
    let out_aia_va = va1 + 0x100;
    assert!(matches!(
        router.dispatch(
            &proc1,
            &bsd_frame(
                SYS_GETAUDIT_ADDR_CMD,
                out_aia_va,
                AUDITINFO_ADDR_BYTES as u64,
                0,
                0,
                0,
                0
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_aia = AuditInfoAddr::decode_48b(
        &proc1
            .task
            .vm
            .lock()
            .read_user_bytes(out_aia_va, AUDITINFO_ADDR_BYTES)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(got_aia.ai_auid, 501);
    assert!(got_aia.ai_asid > INITIAL_PID1_ASID);
    assert_ne!(got_aia.ai_flags & AU_SESSION_FLAG_HAS_AUTHENTICATED, 0);

    // 2. `#359 auditctl`, `#351 auditon` (`A_SETPOLICY`, `A_SETQCTRL`, `A_GETPINFO_ADDR`), and `#350 audit`
    let trail = b"/private/var/audit/20261213.bsm\0";
    let trail_va = va1 + 0x200;
    proc1.task.vm.lock().write_user_bytes(trail_va, trail).unwrap();
    assert!(matches!(
        router.dispatch(&proc1, &bsd_frame(SYS_AUDITCTL, trail_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let pol_va = va1 + 0x280;
    let new_pol: i32 = AUDIT_CNT | AUDIT_ARGV | AUDIT_ARGE | AUDIT_SEQ;
    proc1
        .task
        .vm
        .lock()
        .write_user_bytes(pol_va, &new_pol.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &proc1,
            &bsd_frame(SYS_AUDITON_CMD, A_SETPOLICY as u64, pol_va, 4, 0, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let qc_va = va1 + 0x2A0;
    let mut qc_bytes = [0u8; AU_QCTRL_BYTES];
    qc_bytes[0..4].copy_from_slice(&250i32.to_le_bytes());
    qc_bytes[4..8].copy_from_slice(&25i32.to_le_bytes());
    qc_bytes[8..12].copy_from_slice(&65536i32.to_le_bytes());
    qc_bytes[12..16].copy_from_slice(&20i32.to_le_bytes());
    qc_bytes[16..20].copy_from_slice(&15i32.to_le_bytes());
    proc1.task.vm.lock().write_user_bytes(qc_va, &qc_bytes).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc1,
            &bsd_frame(SYS_AUDITON_CMD, A_SETQCTRL as u64, qc_va, 20, 0, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let rec_va = va1 + 0x300;
    let mut bsm_rec = [0u8; 32];
    bsm_rec[0] = 0x14; // AUT_HEADER32
    bsm_rec[1..5].copy_from_slice(&32u32.to_be_bytes());
    bsm_rec[5] = 11;
    proc1.task.vm.lock().write_user_bytes(rec_va, &bsm_rec).unwrap();
    assert!(matches!(
        router.dispatch(&proc1, &bsd_frame(SYS_AUDIT, rec_va, 32, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let stat_va = va1 + 0x380;
    assert!(matches!(
        router.dispatch(
            &proc1,
            &bsd_frame(SYS_AUDITON_CMD, A_GETSTAT as u64, stat_va, 56, 0, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let st_raw = proc1.task.vm.lock().read_user_bytes(stat_va, 56).unwrap();
    assert_eq!(i32::from_le_bytes(st_raw[20..24].try_into().unwrap()), 1); // as_audit == 1
    assert_eq!(i32::from_le_bytes(st_raw[48..52].try_into().unwrap()), 32); // as_totalsize == 32

    // 3. `#428 audit_session_self` -> transfer Mach port right to `proc2` -> `#429 audit_session_join`
    let p1_port_raw = match router.dispatch(
        &proc1,
        &bsd_frame(SYS_AUDIT_SESSION_SELF_CMD, 0, 0, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(v) => v as u32,
        other => panic!("unexpected: {:?}", other),
    };
    let session_ipc_port = proc1
        .task
        .ipc
        .lock()
        .lookup_receive_or_send(PortName(p1_port_raw))
        .unwrap();
    let p2_port = proc2
        .task
        .ipc
        .lock()
        .insert_send_right(session_ipc_port)
        .unwrap();
    let joined_asid = match router.dispatch(
        &proc2,
        &bsd_frame(SYS_AUDIT_SESSION_JOIN, p2_port.raw() as u64, 0, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(v) => v as i32,
        other => panic!("unexpected: {:?}", other),
    };
    assert_eq!(joined_asid, got_aia.ai_asid);

    // Verify `proc2` inherited `ai_auid == 501` from the joined session!
    assert!(matches!(
        router.dispatch(&proc2, &bsd_frame(SYS_GETAUID_CMD, va2, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let p2_auid = u32::from_le_bytes(proc2.task.vm.lock().read_user_bytes(va2, 4).unwrap().try_into().unwrap());
    assert_eq!(p2_auid, 501);

    // 4. Kauth `IrqRwLock` CoW Credential & Supplementary Groups (`#80 setgroups`, `#79 getgroups`, `#50 setlogin`, `#49 getlogin`)
    let grps_in_va = va1 + 0x500;
    let grps: [u32; 4] = [0, 20, 80, 701];
    let mut gbytes = Vec::new();
    for g in grps {
        gbytes.extend_from_slice(&g.to_le_bytes());
    }
    proc1.task.vm.lock().write_user_bytes(grps_in_va, &gbytes).unwrap();
    assert!(matches!(
        router.dispatch(&proc1, &bsd_frame(SYS_SETGROUPS, 4, grps_in_va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let grps_out_va = va1 + 0x540;
    assert!(matches!(
        router.dispatch(&proc1, &bsd_frame(SYS_GETGROUPS, 16, grps_out_va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(4)
    ));
    let gout = proc1.task.vm.lock().read_user_bytes(grps_out_va, 16).unwrap();
    assert_eq!(u32::from_le_bytes(gout[12..16].try_into().unwrap()), 701);

    let login_in_va = va1 + 0x600;
    proc1
        .task
        .vm
        .lock()
        .write_user_bytes(login_in_va, b"rxnu_admin\0")
        .unwrap();
    assert!(matches!(
        router.dispatch(&proc1, &bsd_frame(SYS_SETLOGIN, login_in_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let login_out_va = va1 + 0x640;
    assert!(matches!(
        router.dispatch(&proc1, &bsd_frame(SYS_GETLOGIN, login_out_va, 32, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let lbytes = proc1.task.vm.lock().read_user_bytes(login_out_va, 11).unwrap();
    assert_eq!(&lbytes, b"rxnu_admin\0");

    // 5. `sysctl kern.bsm_audit_summary` (`[1, 151]`)
    let mib_va = va1 + 0x700;
    let len_va = va1 + 0x720;
    let sum_va = va1 + 0x800;
    {
        let mut vm = proc1.task.vm.lock();
        vm.write_user_bytes(mib_va, &[1i32.to_le_bytes(), 151i32.to_le_bytes()].concat())
            .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &proc1,
            &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc1.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = proc1
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let summary = core::str::from_utf8(&sraw).unwrap();
    assert!(summary.contains("cond=1"));
    assert!(summary.contains("records=1"));
    assert!(summary.contains("session_joins=1"));
    assert!(summary.contains("20261213.bsm"));
}
