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

    // 4b. Regression test for Darwin `proc_pidpath_audittoken` (`tccd` / `WindowServer` / `Dock`):
    //     `#545 proc_info_extended_id` with `PIF_COMPARE_IDVERSION (0x01)` and live
    //     `audit_token.vals[7]` (`pidversion`, both zero-extended and sign-extended `int32_t`)
    //     must succeed, while a mismatched `pidversion` still fails with `ESRCH`.
    let live_pv = proc.task.current_audit_token().vals[7];
    assert_ne!(live_pv, 0);
    let path_va = va + 0x500;
    proc.task.vm.lock().write_user_bytes(path_va, &[0u8; 256]).unwrap();
    write_ext_proc_info_stack_args(&proc, path_va, 256);
    let path_len = match router.dispatch(
        &proc,
        &bsd_frame(
            SYS_PROC_INFO_EXTENDED_ID,
            PROC_INFO_CALL_PIDINFO as u64,
            proc.pid as u64,
            11, // PROC_PIDPATHINFO
            PIF_COMPARE_IDVERSION,
            (live_pv as i32 as i64) as u64,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(n) if n > 0 => n as usize,
        other => panic!("PROC_PIDPATHINFO (#545) with live audit_token pidversion failed: {:?}", other),
    };
    let path_raw = proc.task.vm.lock().read_user_bytes(path_va, path_len).unwrap();
    assert!(!path_raw.is_empty());

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_PROC_INFO_EXTENDED_ID,
                PROC_INFO_CALL_PIDINFO as u64,
                proc.pid as u64,
                11,
                PIF_COMPARE_IDVERSION,
                0xBAD0_DEAD,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == esrch_code
    ));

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
    for needle in ["ext_calls=5", "id_mismatches=2", "fileport_lists=1", "guard_queries=1"] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }

    let _ = router.dispatch(&proc, &bsd_frame(SYS_GUARDED_CLOSE_NP, kq_fd, guard_va, 0, 0, 0, 0), &mut stats);
    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, pipe_rfd, 0, 0, 0, 0, 0), &mut stats);
    let _ = router.dispatch(&proc, &bsd_frame(SYS_CLOSE, pipe_wfd, 0, 0, 0, 0, 0), &mut stats);
}

#[test]
fn test_quarantine_responsibility_attribution_0xb4_0xb5_0xb6() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(510, 501, Arc::clone(&vfs), false);
    let parent = BsdProcess::spawn_new(509, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    *proc.exec_path.lock() = String::from("/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock");
    *parent.exec_path.lock() = String::from("/sbin/launchd");
    {
        let mut cs = proc.code_sig.lock();
        cs.identity = String::from("com.apple.dock");
        cs.team_id = String::new();
        cs.status_flags = rxnu_bsd::codesign::CS_VALID | rxnu_bsd::codesign::CS_PLATFORM_BINARY;
        cs.cdhash = [0xA5u8; 20];
        let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>com.apple.private.tcc.allow</key><array><string>kTCCServiceScreenCapture</string></array></dict></plist>";
        let mut blob = Vec::with_capacity(8 + xml.len());
        blob.extend_from_slice(&[0xFA, 0xDE, 0x71, 0x71]);
        blob.extend_from_slice(&((8 + xml.len()) as u32).to_be_bytes());
        blob.extend_from_slice(xml);
        cs.xml_entitlements_blob = Some(blob);
    }

    let base_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x2000_0000, false, true, 0x4000, 0, VmProt::RW)
        .unwrap();
    let pol_va = base_va;
    let arg_va = base_va + 0x100;
    let tok_va = base_va + 0x300;
    let path_len_va = base_va + 0x340;
    let path_buf_va = base_va + 0x380;
    let sign_len_va = base_va + 0x500;
    let sign_buf_va = base_va + 0x520;
    let is_plat_va = base_va + 0x600;
    let ent_len_va = base_va + 0x620;
    let ent_buf_va = base_va + 0x700;
    let cdhash_va = base_va + 0x1000;
    let plat_va = base_va + 0x1040;
    let sdk_va = base_va + 0x1050;
    let csflags_va = base_va + 0x1060;
    let has_fileid_va = base_va + 0x1070;

    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(pol_va, b"Quarantine\0").unwrap();
        vm.write_user_bytes(path_len_va, &256u64.to_le_bytes()).unwrap();
        vm.write_user_bytes(sign_len_va, &128u64.to_le_bytes()).unwrap();
        vm.write_user_bytes(ent_len_va, &1024u64.to_le_bytes()).unwrap();
        vm.write_user_bytes(has_fileid_va, &[1u8]).unwrap();
    }

    let live_pv = proc.task.current_audit_token().vals[7] as u64;
    let mut q = [0u64; 25];
    q[0] = proc.pid as u64;
    q[1] = live_pv;
    q[2] = tok_va;
    q[3] = path_len_va;
    q[4] = path_buf_va;
    q[8] = sign_len_va;
    q[9] = sign_buf_va;
    q[11] = is_plat_va;
    q[12] = ent_len_va;
    q[13] = ent_buf_va;
    q[16] = cdhash_va;
    q[17] = plat_va;
    q[18] = sdk_va;
    q[19] = csflags_va;
    q[24] = has_fileid_va;

    let mut q_bytes = [0u8; 25 * 8];
    for (i, &w) in q.iter().enumerate() {
        q_bytes[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    proc.task.vm.lock().write_user_bytes(arg_va, &q_bytes).unwrap();

    // 1. Selector 0xb6 (`responsibility_get_attribution_for_audittoken`)
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(rxnu_bsd::syscall::SYS_MAC_SYSCALL, pol_va, 0xb6, arg_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let (tok_raw, path_len, sign_len, is_plat, ent_len, cdhash, plat, sdk, csflags, has_fid) = {
        let mut vm = proc.task.vm.lock();
        let tok_raw = vm.read_user_bytes(tok_va, 32).unwrap();
        let path_len = u64::from_le_bytes(vm.read_user_bytes(path_len_va, 8).unwrap().try_into().unwrap()) as usize;
        let sign_len = u64::from_le_bytes(vm.read_user_bytes(sign_len_va, 8).unwrap().try_into().unwrap()) as usize;
        let is_plat = u64::from_le_bytes(vm.read_user_bytes(is_plat_va, 8).unwrap().try_into().unwrap());
        let ent_len = u64::from_le_bytes(vm.read_user_bytes(ent_len_va, 8).unwrap().try_into().unwrap()) as usize;
        let cdhash = vm.read_user_bytes(cdhash_va, 32).unwrap();
        let plat = u32::from_le_bytes(vm.read_user_bytes(plat_va, 4).unwrap().try_into().unwrap());
        let sdk = u32::from_le_bytes(vm.read_user_bytes(sdk_va, 4).unwrap().try_into().unwrap());
        let csflags = u64::from_le_bytes(vm.read_user_bytes(csflags_va, 8).unwrap().try_into().unwrap());
        let has_fid = vm.read_user_bytes(has_fileid_va, 1).unwrap()[0];
        (tok_raw, path_len, sign_len, is_plat, ent_len, cdhash, plat, sdk, csflags, has_fid)
    };
    let tok_pid = u32::from_le_bytes(tok_raw[20..24].try_into().unwrap());
    let tok_pv = u32::from_le_bytes(tok_raw[28..32].try_into().unwrap());
    assert_eq!(tok_pid, proc.pid);
    assert_eq!(tok_pv as u64, live_pv);
    assert_eq!(is_plat, 1);
    assert_eq!(plat, 1);
    assert_eq!(sdk, 0x001A_0700);
    assert_ne!(csflags & (rxnu_bsd::codesign::CS_PLATFORM_BINARY as u64), 0);
    assert_eq!(has_fid, 0);
    assert_eq!(&cdhash[..20], &[0xA5u8; 20]);

    let path_str = proc.task.vm.lock().read_user_bytes(path_buf_va, path_len).unwrap();
    assert_eq!(path_str, b"/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock\0");
    let sign_str = proc.task.vm.lock().read_user_bytes(sign_buf_va, sign_len).unwrap();
    assert_eq!(sign_str, b"com.apple.dock\0");

    // Verify OSSerializeBinary-encoded entitlements contain the binary header + TCC screen capture key
    assert!(ent_len > 16);
    let ent_raw = proc.task.vm.lock().read_user_bytes(ent_buf_va, ent_len).unwrap();
    assert_eq!(&ent_raw[..4], &[0xD3, 0x00, 0x00, 0x00]);
    assert!(
        ent_raw.windows(b"kTCCServiceScreenCapture".len()).any(|w| w == b"kTCCServiceScreenCapture"),
        "expected kTCCServiceScreenCapture inside OSSerializeBinary entitlement_data"
    );

    // 2. Mismatched pidversion -> ESRCH
    q[1] = 0xBAD0_DEAD;
    q_bytes[8..16].copy_from_slice(&q[1].to_le_bytes());
    proc.task.vm.lock().write_user_bytes(arg_va, &q_bytes).unwrap();
    let esrch = Errno::Esrch.code();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(rxnu_bsd::syscall::SYS_MAC_SYSCALL, pol_va, 0xb6, arg_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == esrch
    ));

    // 3. Selector 0xb5 (set override to parent PID 509) + 0xb4 (get responsible PID & path)
    let set_va = base_va + 0x1200;
    let get_va = base_va + 0x1240;
    let out_rpid_va = base_va + 0x1280;
    let out_up_va = base_va + 0x1288;
    let out_plen_va = base_va + 0x1290;
    let out_pbuf_va = base_va + 0x12A0;
    {
        let mut vm = proc.task.vm.lock();
        let mut set_buf = [0u8; 16];
        set_buf[0..8].copy_from_slice(&(proc.pid as u64).to_le_bytes());
        set_buf[8..16].copy_from_slice(&(parent.pid as u64).to_le_bytes());
        vm.write_user_bytes(set_va, &set_buf).unwrap();
        vm.write_user_bytes(out_plen_va, &128u64.to_le_bytes()).unwrap();
        let mut get_buf = [0u8; 40];
        get_buf[0..8].copy_from_slice(&(proc.pid as u64).to_le_bytes());
        get_buf[8..16].copy_from_slice(&out_rpid_va.to_le_bytes());
        get_buf[16..24].copy_from_slice(&out_up_va.to_le_bytes());
        get_buf[24..32].copy_from_slice(&out_plen_va.to_le_bytes());
        get_buf[32..40].copy_from_slice(&out_pbuf_va.to_le_bytes());
        vm.write_user_bytes(get_va, &get_buf).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(rxnu_bsd::syscall::SYS_MAC_SYSCALL, pol_va, 0xb5, set_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(rxnu_bsd::syscall::SYS_MAC_SYSCALL, pol_va, 0xb4, get_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let (rpid, plen) = {
        let mut vm = proc.task.vm.lock();
        let rpid = u64::from_le_bytes(vm.read_user_bytes(out_rpid_va, 8).unwrap().try_into().unwrap());
        let plen = u64::from_le_bytes(vm.read_user_bytes(out_plen_va, 8).unwrap().try_into().unwrap()) as usize;
        (rpid, plen)
    };
    assert_eq!(rpid, parent.pid as u64);
    let rpath = proc.task.vm.lock().read_user_bytes(out_pbuf_va, plen).unwrap();
    assert_eq!(rpath, b"/sbin/launchd\0");

    // Clean up static override
    let mut clr_buf = [0u8; 16];
    clr_buf[0..8].copy_from_slice(&(proc.pid as u64).to_le_bytes());
    proc.task.vm.lock().write_user_bytes(set_va, &clr_buf).unwrap();
    let _ = router.dispatch(
        &proc,
        &bsd_frame(rxnu_bsd::syscall::SYS_MAC_SYSCALL, pol_va, 0xb5, set_va, 0, 0, 0),
        &mut stats,
    );
}
