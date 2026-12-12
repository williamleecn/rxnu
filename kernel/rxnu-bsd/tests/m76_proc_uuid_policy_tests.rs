//! Stage M76 (`v14.1.0`) — Host Integration Tests for Darwin `proc_uuid_policy` (`#452`),
//! In-Kernel UUID Policy Table (`NO_CELLULAR`, `NECP_APP_POLICY`, Generation Counter),
//! 64-bit Mach-O `LC_UUID` (`0x1B`) Extraction, and `sysctl kern.proc_uuid_policy_summary` (`[1, 157]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_PROC_UUID_POLICY, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const KERN_PROC_UUID_POLICY_SUMMARY_OID: i32 = 157;

const PROC_UUID_POLICY_OPERATION_CLEAR: u64 = 0;
const PROC_UUID_POLICY_OPERATION_ADD: u64 = 1;
const PROC_UUID_POLICY_OPERATION_REMOVE: u64 = 2;

const PROC_UUID_POLICY_FLAGS_NONE: u64 = 0;
const PROC_UUID_NO_CELLULAR: u64 = 0x1;
const PROC_UUID_NECP_APP_POLICY: u64 = 0x2;
const PROC_UUID_ALT_DYLD_POLICY: u64 = 0x4;

const MH_MAGIC_64_LE: u32 = 0xFEED_FACF;
const CPU_TYPE_X86_64_LE: u32 = 0x0100_0007;
const MH_EXECUTE_FILETYPE: u32 = 0x2;
const MH_PIE_FLAG: u32 = 0x0020_0000;
const LC_UUID_CMD: u32 = 0x0000_001B;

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

fn call_ok(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    frame: SyscallFrame,
    stats: &mut SyscallStats,
) -> i64 {
    match router.dispatch(proc, &frame, stats) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("unexpected syscall result: {:?}", other),
    }
}

fn build_minimal_macho64_with_lc_uuid(uuid: &[u8; 16]) -> [u8; 56] {
    let mut buf = [0u8; 56];
    // 32-byte `mach_header_64`
    buf[0..4].copy_from_slice(&MH_MAGIC_64_LE.to_le_bytes());
    buf[4..8].copy_from_slice(&CPU_TYPE_X86_64_LE.to_le_bytes());
    buf[8..12].copy_from_slice(&3u32.to_le_bytes());
    buf[12..16].copy_from_slice(&MH_EXECUTE_FILETYPE.to_le_bytes());
    buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
    buf[20..24].copy_from_slice(&24u32.to_le_bytes()); // sizeofcmds = 24
    buf[24..28].copy_from_slice(&MH_PIE_FLAG.to_le_bytes());
    buf[28..32].copy_from_slice(&0u32.to_le_bytes()); // reserved
    // 24-byte `uuid_command` (`LC_UUID = 0x1B`)
    buf[32..36].copy_from_slice(&LC_UUID_CMD.to_le_bytes());
    buf[36..40].copy_from_slice(&24u32.to_le_bytes());
    buf[40..56].copy_from_slice(uuid);
    buf
}

#[test]
fn test_m76_proc_uuid_policy_crud_gencount_macho_lc_uuid_and_sysctl_summary() {
    assert_eq!(SYS_PROC_UUID_POLICY, 452);
    assert_eq!(Errno::Eperm.code(), 1);
    assert_eq!(Errno::Enoent.code(), 2);
    assert_eq!(Errno::Einval.code(), 22);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let root_proc = BsdProcess::spawn_new(7601, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(7602, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3610_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3620_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let uuid1: [u8; 16] = [
        0x52, 0x58, 0x4E, 0x55, 0x00, 0x76, 0x14, 0x10, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07,
        0x18,
    ];
    let uuid2: [u8; 16] = [
        0x52, 0x58, 0x4E, 0x55, 0x00, 0x76, 0x14, 0x10, 0x21, 0x43, 0x65, 0x87, 0xA9, 0xCB, 0xED,
        0x0F,
    ];
    let zero_uuid = [0u8; 16];

    let (zero_uuid_va, uuid1_va, uuid2_va) = (root_va, root_va + 0x20, root_va + 0x40);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(zero_uuid_va, &zero_uuid).unwrap();
        vm.write_user_bytes(uuid1_va, &uuid1).unwrap();
        vm.write_user_bytes(uuid2_va, &uuid2).unwrap();
    }
    user_proc.task.vm.lock().write_user_bytes(user_va, &uuid1).unwrap();

    // 1. Non-root (`euid = 501`) calling `#452 proc_uuid_policy` must fail with `EPERM (1)`.
    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(
                SYS_PROC_UUID_POLICY,
                PROC_UUID_POLICY_OPERATION_ADD,
                user_va,
                16,
                PROC_UUID_NO_CELLULAR,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));

    // 2. Root `OPERATION_ADD (1)` with all-zero 16B UUID or invalid `uuidlen = 8` returns `EINVAL (22)`.
    for bad_frame in [
        bsd_frame(
            SYS_PROC_UUID_POLICY,
            PROC_UUID_POLICY_OPERATION_ADD,
            zero_uuid_va,
            16,
            PROC_UUID_NO_CELLULAR,
            0,
            0,
        ),
        bsd_frame(
            SYS_PROC_UUID_POLICY,
            PROC_UUID_POLICY_OPERATION_ADD,
            uuid1_va,
            8,
            PROC_UUID_NO_CELLULAR,
            0,
            0,
        ),
    ] {
        assert!(matches!(
            router.dispatch(&root_proc, &bad_frame, &mut stats),
            SyscallAction::ReturnBsdError(c) if c == Errno::Einval.code()
        ));
    }

    // 3. Add `uuid1` with `0x1` (`NO_CELLULAR`), then `OPERATION_ADD (1)` again with `0x2`
    //    (`NECP_APP_POLICY`), verifying bitwise OR (`0x3`) and bumped generation counter.
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_PROC_UUID_POLICY,
                PROC_UUID_POLICY_OPERATION_ADD,
                uuid1_va,
                16,
                PROC_UUID_NO_CELLULAR,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    let Some((flags_after_first, gen1)) = vfs.uuid_policy.lookup_uuid_flags(&uuid1) else {
        panic!("expected uuid1 in uuid_policy table after first ADD");
    };
    assert_eq!(flags_after_first, 0x1);
    assert!(gen1 >= 1);

    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_PROC_UUID_POLICY,
                PROC_UUID_POLICY_OPERATION_ADD,
                uuid1_va,
                16,
                PROC_UUID_NECP_APP_POLICY,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    let Some((flags_after_or, gen2)) = vfs.uuid_policy.lookup_uuid_flags(&uuid1) else {
        panic!("expected uuid1 in uuid_policy table after bitwise-OR ADD");
    };
    assert_eq!(flags_after_or, 0x3);
    assert!(gen2 > gen1, "expected bumped gencount: gen2={} <= gen1={}", gen2, gen1);

    // 4. Partial `OPERATION_REMOVE (2)` of `0x1` leaves `0x2`; full `OPERATION_REMOVE (2)` (`flags = 0`)
    //    removes `uuid1`, and repeating `OPERATION_REMOVE` returns `ENOENT (2)`.
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_PROC_UUID_POLICY,
                PROC_UUID_POLICY_OPERATION_REMOVE,
                uuid1_va,
                16,
                PROC_UUID_NO_CELLULAR,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    let Some((flags_after_partial, gen3)) = vfs.uuid_policy.lookup_uuid_flags(&uuid1) else {
        panic!("expected uuid1 to remain with 0x2 after partial REMOVE");
    };
    assert_eq!(flags_after_partial, 0x2);
    assert!(gen3 > gen2);

    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_PROC_UUID_POLICY,
                PROC_UUID_POLICY_OPERATION_REMOVE,
                uuid1_va,
                16,
                PROC_UUID_POLICY_FLAGS_NONE,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    assert_eq!(vfs.uuid_policy.lookup_uuid_flags(&uuid1), None);

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_PROC_UUID_POLICY,
                PROC_UUID_POLICY_OPERATION_REMOVE,
                uuid1_va,
                16,
                PROC_UUID_POLICY_FLAGS_NONE,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Enoent.code()
    ));

    // 5. Add `uuid2` (`0x4`), then `OPERATION_CLEAR (0)` (`uuid = 0, len = 0, flags = 0`) clears table.
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_PROC_UUID_POLICY,
                PROC_UUID_POLICY_OPERATION_ADD,
                uuid2_va,
                16,
                PROC_UUID_ALT_DYLD_POLICY,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    assert_eq!(vfs.uuid_policy.lookup_uuid_flags(&uuid2).map(|(f, _)| f), Some(0x4));

    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(
                SYS_PROC_UUID_POLICY,
                PROC_UUID_POLICY_OPERATION_CLEAR,
                0,
                0,
                PROC_UUID_POLICY_FLAGS_NONE,
                0,
                0,
            ),
            &mut stats,
        ),
        0
    );
    assert_eq!(vfs.uuid_policy.lookup_uuid_flags(&uuid2), None);

    // 6. `extract_macho_lc_uuid` on minimal 64-bit Mach-O header (`0xFEED_FACF` + 24-byte `LC_UUID = 0x1B`).
    let macho_uuid: [u8; 16] = [
        0x76, 0x14, 0x10, 0x00, 0xCA, 0xFE, 0xBA, 0xBE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];
    let macho_header_with_lc_uuid = build_minimal_macho64_with_lc_uuid(&macho_uuid);
    assert_eq!(
        vfs.uuid_policy.extract_macho_lc_uuid(&macho_header_with_lc_uuid),
        Some(macho_uuid)
    );

    // 7. Verify `sysctl` `[1, 157]` (`kern.proc_uuid_policy_summary`) fields.
    let (mib_va, len_va, sum_va) = (root_va + 0x400, root_va + 0x410, root_va + 0x440);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_PROC_UUID_POLICY_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert_eq!(
        call_ok(
            &router,
            &root_proc,
            bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats,
        ),
        0
    );
    let slen = u64::from_le_bytes(
        root_proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = root_proc.task.vm.lock().read_user_bytes(sum_va, slen).unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in ["entries=0", "adds=", "removes=", "clears=", "lc_uuids=1"] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }
}
