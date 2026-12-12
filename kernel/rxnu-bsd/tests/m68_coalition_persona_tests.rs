//! Stage M68 (`v12.3.0`) — Host Unit & Integration Tests for Darwin `coalition` (`#458`/`#459`/`#532`)
//! Multi-Process Resource Accounting (`368`B `coalition_resource_usage`, `tasks_started`/`exited`,
//! `phys_footprint`) & `persona` (`#494` `348`B `kpersona_info` v2 `ALLOC`/`INFO`/`FIND`/`DEALLOC`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::coalition_persona_consts::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_COALITION, SYS_COALITION_INFO, SYS_PERSONA, SYS_SYSCTL,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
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
fn test_m68_coalition_lifecycle_resource_usage_footprint_and_persona_348b_v2_roundtrip() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(6801, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3200_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. `#458 coalition(COALITION_OP_CREATE = 1)` -> allocates `cid >= 2`
    let flags = COALITION_CREATE_FLAGS_PRIVILEGED
        | (COALITION_TYPE_JETSAM << COALITION_CREATE_FLAGS_TYPE_SHIFT)
        | (4u32 << COALITION_CREATE_FLAGS_ROLE_SHIFT);
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_COALITION, COALITION_OP_CREATE as u64, va, flags as u64, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let cid = u64::from_le_bytes(proc.task.vm.lock().read_user_bytes(va, 8).unwrap().try_into().unwrap());
    assert!(cid >= 2);

    // Simulate child fork joining coalition & exiting -> `tasks_started == 2`, `tasks_exited == 1`!
    vfs.coalition_persona.inherit_on_fork(proc.pid, 6802);
    vfs.coalition_persona.record_process_exit(6802);

    // 2. `#459 coalition_info(COALITION_INFO_SET_NAME = 2)` & `COALITION_INFO_RESOURCE_USAGE = 1` (`368`B)!
    proc.task.vm.lock().write_user_bytes(va + 32, b"com.rxnu.m68.app\0").unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_COALITION_INFO,
                COALITION_INFO_SET_NAME as u64,
                va,
                va + 32,
                17,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 64, &(COALITION_RESOURCE_USAGE_SIZE as u64).to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_COALITION_INFO,
                COALITION_INFO_RESOURCE_USAGE as u64,
                va,
                va + 128,
                va + 64,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let cru = proc
        .task
        .vm
        .lock()
        .read_user_bytes(va + 128, COALITION_RESOURCE_USAGE_SIZE)
        .unwrap();
    let tasks_started = u64::from_le_bytes(cru[0..8].try_into().unwrap());
    let tasks_exited = u64::from_le_bytes(cru[8..16].try_into().unwrap());
    let eqos_len = u64::from_le_bytes(cru[184..192].try_into().unwrap());
    let phys_footprint = u64::from_le_bytes(cru[312..320].try_into().unwrap());
    assert_eq!(tasks_started, 2);
    assert_eq!(tasks_exited, 1);
    assert_eq!(eqos_len, 7);
    assert!(phys_footprint >= 4096);

    // Reaping before terminate MUST fail with `EINVAL`; terminate -> reap succeeds!
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_COALITION, COALITION_OP_REAP as u64, va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(code) if code == Errno::Einval.code()
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_COALITION, COALITION_OP_TERMINATE as u64, va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_COALITION, COALITION_OP_REAP as u64, va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    // 3. `#494 persona`: allocate `348`-byte `PERSONA_INFO_V2` enterprise persona, verify no stack overflow past 348B!
    let kp_in = va + 1024;
    let id_ptr = va + 1500;
    let idlen_ptr = va + 1512;
    let kp_out = va + 2048;
    let canary_off = kp_out + (KPERSONA_INFO_V2_SIZE as u64);
    let mut in_buf = [0u8; KPERSONA_INFO_V2_SIZE];
    in_buf[0..4].copy_from_slice(&PERSONA_INFO_V2.to_le_bytes());
    in_buf[8..12].copy_from_slice(&PERSONA_ENTERPRISE.to_le_bytes());
    in_buf[12..16].copy_from_slice(&80u32.to_le_bytes());
    in_buf[88..88 + 15].copy_from_slice(b"com.rxnu.ent.68");
    in_buf[344..348].copy_from_slice(&505u32.to_le_bytes());
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(kp_in, &in_buf).unwrap();
        vm.write_user_bytes(kp_out, &[0u8; 4]).unwrap();
        vm.write_user_bytes(kp_out, &PERSONA_INFO_V2.to_le_bytes()).unwrap();
        vm.write_user_bytes(canary_off, &0xCAFE_BABEu32.to_le_bytes()).unwrap();
    }

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_PERSONA, PERSONA_OP_ALLOC as u64, 0, kp_in, id_ptr, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let new_pid = u32::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(id_ptr, 4).unwrap().try_into().unwrap(),
    );
    assert!(new_pid >= 1001);

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_PERSONA, PERSONA_OP_INFO as u64, 0, kp_out, id_ptr, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let out_bytes = proc
        .task
        .vm
        .lock()
        .read_user_bytes(kp_out, KPERSONA_INFO_V2_SIZE + 4)
        .unwrap();
    assert_eq!(i32::from_le_bytes(out_bytes[8..12].try_into().unwrap()), PERSONA_ENTERPRISE);
    assert_eq!(u32::from_le_bytes(out_bytes[344..348].try_into().unwrap()), 505);
    assert_eq!(
        u32::from_le_bytes(out_bytes[348..352].try_into().unwrap()),
        0xCAFE_BABE,
        "kpersona_info v2 write must be strictly 348 bytes without touching byte 348..352"
    );

    // `PERSONA_OP_FIND` (`op = 7`) + `PERSONA_OP_DEALLOC` (`op = 3`)
    proc.task.vm.lock().write_user_bytes(idlen_ptr, &4u64.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_PERSONA, PERSONA_OP_FIND as u64, 0, kp_in, va + 1600, idlen_ptr, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(1)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_PERSONA, PERSONA_OP_DEALLOC as u64, 0, 0, id_ptr, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 4. Query `sysctl kern.coalition_persona_summary` (`[1, 149]`)!
    let mib_va = va + 3000;
    let out_va = va + 3032;
    let len_va = va + 3400;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(mib_va, &[1i32.to_le_bytes(), 149i32.to_le_bytes()].concat())
            .unwrap();
        vm.write_user_bytes(len_va, &256u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, out_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let summary = proc.task.vm.lock().read_user_cstring(out_va, 256).unwrap();
    assert!(
        summary.contains("created=1 terminated=1 reaped=1")
            && summary.contains("personas_alloc=1 personas_dealloc=1"),
        "summary={}",
        summary
    );
}
