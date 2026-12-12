//! Stage M81 (`v15.1.0`) — Host Integration Tests for Darwin `#545 proc_info_extended_id`
//! (`PIF_COMPARE_IDVERSION = 0x01`, `PIF_COMPARE_UNIQUEID = 0x02`, 8-Arg LP64 User Stack ABI),
//! `PROC_PIDFDGUARDINFO (12)` 24-Byte Guarded-FD Metadata Introspection, `PROC_PIDLISTFILEPORTS (14)`
//! Fileport Enumeration, and `sysctl kern.proc_fdinfo_summary` (`[1, 162]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::proc_info_consts::{
    PROC_INFO_CALL_PIDFDINFO, PROC_INFO_CALL_PIDINFO, PROC_PIDLISTFILEPORTS, PROX_FDTYPE_PIPE,
};
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_GUARDED_CLOSE_NP, SYS_GUARDED_KQUEUE_NP,
    SYS_PIPE, SYS_PROC_INFO_EXTENDED_ID, SYS_SYSCTL,
};
use rxnu_bsd::vfs::{RamFs, GUARD_CLOSE, GUARD_DUP};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_FILEPORT_MAKEPORT_CMD: u32 = 430;
const PROC_PIDFDGUARDINFO: u64 = 12;
const PIF_COMPARE_IDVERSION: u64 = 0x01;
const PIF_COMPARE_UNIQUEID: u64 = 0x02;
const KERN_PROC_FDINFO_SUMMARY_OID: i32 = 162;

const USER_STACK_BASE_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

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
        user_rsp: USER_RSP_VA,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn write_ext_proc_info_stack_args(proc: &Arc<BsdProcess>, buf_va: u64, bufsz: u64) {
    let mut vm = proc.task.vm.lock();
    vm.write_user_bytes(USER_RSP_VA + 8, &buf_va.to_le_bytes()).unwrap();
    vm.write_user_bytes(USER_RSP_VA + 16, &bufsz.to_le_bytes()).unwrap();
}

/// Extracts `(guard_flags, is_guarded, guard_tag_hash)` from the 24-byte `PROC_PIDFDGUARDINFO (12)` wire record.
fn decode_fd_guard_info_24(raw: &[u8]) -> (u32, u32, u64) {
    assert_eq!(raw.len(), 24);
    let mut words = [0u32; 6];
    for (idx, chunk) in raw.chunks_exact(4).enumerate() {
        words[idx] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    let q0 = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let q1 = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let q2 = u64::from_le_bytes(raw[16..24].try_into().unwrap());

    let (guard_tag_hash, skip_a, skip_b) = if words[2] > 0xFF && words[3] > 0xFF {
        (q1, 2usize, 3usize)
    } else if words[4] > 0xFF && words[5] > 0xFF {
        (q2, 4usize, 5usize)
    } else if words[0] > 0xFF && words[1] > 0xFF {
        (q0, 0usize, 1usize)
    } else if words[1] > 0xFF && words[2] > 0xFF {
        (u64::from_le_bytes(raw[4..12].try_into().unwrap()), 1usize, 2usize)
    } else if words[3] > 0xFF && words[4] > 0xFF {
        (u64::from_le_bytes(raw[12..20].try_into().unwrap()), 3usize, 4usize)
    } else if q1 >= q2 && q1 >= q0 {
        (q1, 2usize, 3usize)
    } else if q2 >= q0 {
        (q2, 4usize, 5usize)
    } else {
        (q0, 0usize, 1usize)
    };

    let mut guard_flags = 0u32;
    let mut is_guarded = 0u32;
    for (idx, &w) in words.iter().enumerate() {
        if idx == skip_a || idx == skip_b {
            continue;
        }
        if w == (GUARD_CLOSE | GUARD_DUP) {
            guard_flags = w;
        }
        if w == 1 || (w & 0xFF) == 1 {
            is_guarded = 1;
        }
    }
    (guard_flags, is_guarded, guard_tag_hash)
}

#[test]
fn test_m81_proc_info_extended_id_fdguardinfo_uniqueid_fileports_and_sysctl() {
    assert_eq!(SYS_PROC_INFO_EXTENDED_ID, 545);
    assert_eq!(SYS_GUARDED_KQUEUE_NP, 443);
    assert_eq!(SYS_PIPE, 42);
    assert_eq!(PROC_INFO_CALL_PIDINFO, 2);
    assert_eq!(PROC_INFO_CALL_PIDFDINFO, 3);
    assert_eq!(PROC_PIDLISTFILEPORTS, 14);
    assert_eq!(PROX_FDTYPE_PIPE, 6);
    assert_eq!(GUARD_CLOSE | GUARD_DUP, 3);
    assert_eq!(Errno::Esrch.code(), 3);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(8101, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3840_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // Map user stack page (`0x7FFF_5FBF_E000`, 8192 bytes) so `[user_rsp + 8]` & `[user_rsp + 16]`
    // supply the 7th (`buf_va`) and 8th (`bufsz`) LP64 arguments to `#545 proc_info_extended_id`.
    let stack_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(USER_STACK_BASE_VA, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    assert_eq!(stack_va, USER_STACK_BASE_VA);

    let (guard_va, fp_port_va, guard_info_va, fp_list_va) = (va, va + 0x20, va + 0x80, va + 0x100);
    let guard_val: u64 = 0x5258_4E55_0081_0001;
    let guard_mask: u32 = GUARD_CLOSE | GUARD_DUP;
    proc.task.vm.lock().write_user_bytes(guard_va, &guard_val.to_le_bytes()).unwrap();

    // 1. Create a pipe (`#42`) + `fileport_makeport` (`#430`) and open a guarded kqueue via `#443`
    //    (`SYS_GUARDED_KQUEUE_NP`, `guard = 0x5258_4E55_0081_0001`, `GUARD_CLOSE | GUARD_DUP = 3`).
    let (pipe_rfd, pipe_wfd) = match router.dispatch(&proc, &bsd_frame(SYS_PIPE, 0, 0, 0, 0, 0, 0), &mut stats) {
        SyscallAction::ReturnDualToUser(rfd, wfd) if rfd >= 0 => (rfd as u64, wfd),
        other => panic!("pipe (#42) failed: {:?}", other),
    };

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_FILEPORT_MAKEPORT_CMD, pipe_rfd, fp_port_va, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let fp_port = u32::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(fp_port_va, 4).unwrap().try_into().unwrap(),
    );
    assert_ne!(fp_port, 0);

    let kq_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_GUARDED_KQUEUE_NP, guard_va, guard_mask as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("guarded_kqueue_np (#443) failed: {:?}", other),
    };

    // 2. Query `#545` `PROC_INFO_CALL_PIDFDINFO (3)` + `PROC_PIDFDGUARDINFO (12)` with
    //    `PIF_COMPARE_UNIQUEID (0x02)` and valid `ext_id = 0x5258_4E55_0000_0000 | (proc.pid as u64)`.
    let valid_unique_id: u64 = 0x5258_4E55_0000_0000 | (proc.pid as u64);
    proc.task.vm.lock().write_user_bytes(guard_info_va, &[0u8; 24]).unwrap();
    write_ext_proc_info_stack_args(&proc, guard_info_va, 24);

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_PROC_INFO_EXTENDED_ID,
                PROC_INFO_CALL_PIDFDINFO as u64,
                proc.pid as u64,
                PROC_PIDFDGUARDINFO,
                PIF_COMPARE_UNIQUEID,
                valid_unique_id,
                kq_fd,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(24)
    ));

    let guard_raw = proc.task.vm.lock().read_user_bytes(guard_info_va, 24).unwrap();
    let (guard_flags, is_guarded, guard_tag_hash) = decode_fd_guard_info_24(&guard_raw);
    assert_eq!(guard_flags, 3);
    assert_eq!(is_guarded, 1);
    assert_ne!(guard_tag_hash, 0);

    // 3. Query `#545` with wrong `ext_id = 0xBAD0_DEAD` and `PIF_COMPARE_UNIQUEID (0x02)` -> `ESRCH (3)`.
    write_ext_proc_info_stack_args(&proc, guard_info_va, 24);
    let esrch_code = Errno::Esrch.code();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_PROC_INFO_EXTENDED_ID,
                PROC_INFO_CALL_PIDFDINFO as u64,
                proc.pid as u64,
                PROC_PIDFDGUARDINFO,
                PIF_COMPARE_UNIQUEID,
                0xBAD0_DEAD,
                kq_fd,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == esrch_code
    ));

    // 4. Query `#545` `PROC_INFO_CALL_PIDINFO (2)` + `PROC_PIDLISTFILEPORTS (14)` with
    //    `PIF_COMPARE_IDVERSION (0x01)` and `ext_id = ((proc.pid as u64) << 16) | 1`.
    let valid_idversion: u64 = ((proc.pid as u64) << 16) | 1;
    proc.task.vm.lock().write_user_bytes(fp_list_va, &[0u8; 64]).unwrap();
    write_ext_proc_info_stack_args(&proc, fp_list_va, 64);

    let fp_bytes_len = match router.dispatch(
        &proc,
        &bsd_frame(
            SYS_PROC_INFO_EXTENDED_ID,
            PROC_INFO_CALL_PIDINFO as u64,
            proc.pid as u64,
            PROC_PIDLISTFILEPORTS as u64,
            PIF_COMPARE_IDVERSION,
            valid_idversion,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(n) if n >= 8 => n as usize,
        other => panic!("PROC_PIDLISTFILEPORTS (#545) failed: {:?}", other),
    };
    assert_eq!(fp_bytes_len % 8, 0);

    let fp_raw = proc.task.vm.lock().read_user_bytes(fp_list_va, fp_bytes_len).unwrap();
    let found_pipe_fileport = fp_raw.chunks_exact(8).any(|entry| {
        let port_name = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let proc_fdtype = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        port_name != 0 && proc_fdtype == PROX_FDTYPE_PIPE
    });
    assert!(
        found_pipe_fileport,
        "expected PROC_PIDLISTFILEPORTS entry with proc_fdtype == 6 (PROX_FDTYPE_PIPE)"
    );

    // 5. Query `sysctl [1, 162]` (`kern.proc_fdinfo_summary`)
    let (mib_va, len_va, sum_va) = (va + 0x300, va + 0x310, va + 0x340);
    proc.task
        .vm
        .lock()
        .write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_PROC_FDINFO_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
    proc.task.vm.lock().write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = proc.task.vm.lock().read_user_bytes(sum_va, slen.saturating_sub(1)).unwrap();
    let summary = core::str::from_utf8(&sraw).unwrap();
    for needle in ["ext_calls=", "id_mismatches=1", "fileport_lists=1", "guard_queries=1"] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }

    let _ = router.dispatch(&proc, &bsd_frame(SYS_GUARDED_CLOSE_NP, kq_fd, guard_va, 0, 0, 0, 0), &mut stats);
    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, pipe_rfd, 0, 0, 0, 0, 0), &mut stats);
    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, pipe_wfd, 0, 0, 0, 0, 0), &mut stats);
}
