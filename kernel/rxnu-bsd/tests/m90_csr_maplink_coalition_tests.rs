//! Stage M90 (`v17.0.0` GA) — Host Integration Tests for Darwin `#483 csrctl` SIP Policy Bitmask,
//! `#550 map_with_linking_np` Batch Chained-Fixup Region Mapper, `#556 coalition_policy_set` /
//! `#557 coalition_policy_get` Coalition QoS Clamp Engine, and `sysctl` `[1, 171]` summary.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_CSRCTL: u32 = 483;
const SYS_MAP_WITH_LINKING_NP: u32 = 550;
const SYS_COALITION_POLICY_SET: u32 = 556;
const SYS_COALITION_POLICY_GET: u32 = 557;

const CSR_OP_CHECK: u64 = 0;
const CSR_OP_GET_ACTIVE_CONFIG: u64 = 1;
const CSR_DEFAULT_ACTIVE_CONFIG: u32 = 0x066F;
const CSR_ALLOW_TASK_FOR_PID: u32 = 0x4;
const CSR_ALLOW_RESEARCH_GUESTS: u32 = 0x1000;

const MAPLINK_REGION_WIRE_LEN: usize = 32;
const MAPLINK_FIXUP_WIRE_LEN: usize = 16;
const KERN_CSR_MAPLINK_SUMMARY_OID: i32 = 171;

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

fn encode_maplink_region(
    addr: u64,
    size: u64,
    prot: u32,
    flags: u32,
    file_offset: u64,
) -> [u8; MAPLINK_REGION_WIRE_LEN] {
    let mut out = [0u8; MAPLINK_REGION_WIRE_LEN];
    out[0..8].copy_from_slice(&addr.to_le_bytes());
    out[8..16].copy_from_slice(&size.to_le_bytes());
    out[16..20].copy_from_slice(&prot.to_le_bytes());
    out[20..24].copy_from_slice(&flags.to_le_bytes());
    out[24..32].copy_from_slice(&file_offset.to_le_bytes());
    out
}

fn encode_maplink_fixup(target_va: u64, resolved_value: u64) -> [u8; MAPLINK_FIXUP_WIRE_LEN] {
    let mut out = [0u8; MAPLINK_FIXUP_WIRE_LEN];
    out[0..8].copy_from_slice(&target_va.to_le_bytes());
    out[8..16].copy_from_slice(&resolved_value.to_le_bytes());
    out
}

fn read_u32_le(proc: &Arc<BsdProcess>, va: u64) -> u32 {
    let b = proc.task.vm.lock().read_user_bytes(va, 4).unwrap();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn read_u64_le(proc: &Arc<BsdProcess>, va: u64) -> u64 {
    let b = proc.task.vm.lock().read_user_bytes(va, 8).unwrap();
    u64::from_le_bytes(b.try_into().unwrap())
}

#[test]
fn test_m90_csrctl_map_with_linking_np_coalition_policy_and_sysctl_summary() {
    assert_eq!(SYS_CSRCTL, 483);
    assert_eq!(SYS_MAP_WITH_LINKING_NP, 550);
    assert_eq!(SYS_COALITION_POLICY_SET, 556);
    assert_eq!(SYS_COALITION_POLICY_GET, 557);
    assert_eq!(Errno::Eperm.code(), 1);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);

    let root_proc = BsdProcess::spawn_new(9001, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(9002, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4000_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. `#483` (`SYS_CSRCTL`):
    //    - `op = 1` (`GET_ACTIVE_CONFIG`) writes `0x066F` and returns `0`.
    //    - `op = 0` (`CHECK`) with `mask = 0x4` (`CSR_ALLOW_TASK_FOR_PID`) returns `0`.
    //    - `op = 0` (`CHECK`) with `mask = 0x1000` (`CSR_ALLOW_RESEARCH_GUESTS`) returns `EPERM (1)`.
    let csr_va = va;
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_CSRCTL, CSR_OP_GET_ACTIVE_CONFIG, csr_va, 4, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(read_u32_le(&root_proc, csr_va), CSR_DEFAULT_ACTIVE_CONFIG);

    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(csr_va, &CSR_ALLOW_TASK_FOR_PID.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_CSRCTL, CSR_OP_CHECK, csr_va, 4, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(csr_va, &CSR_ALLOW_RESEARCH_GUESTS.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_CSRCTL, CSR_OP_CHECK, csr_va, 4, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));

    // 2. `#550` (`SYS_MAP_WITH_LINKING_NP`) with 1 32-byte region (`0x1_4200_0000`, `4096`,
    //    `prot = 3`, `flags = 0`, `file_offset = 0`) and 2 16-byte fixups.
    let target_base: u64 = 0x1_4200_0000;
    let slot0_val: u64 = 0x1122_3344_5566_7788;
    let slot1_val: u64 = 0x99AA_BBCC_DDEE_FF00;

    let region_va = va + 0x40;
    let fixups_va = va + 0x80;
    {
        let mut vm = root_proc.task.vm.lock();
        let region_bytes = encode_maplink_region(target_base, 4096, 3, 0, 0);
        vm.write_user_bytes(region_va, &region_bytes).unwrap();

        let fix0 = encode_maplink_fixup(target_base, slot0_val);
        let fix1 = encode_maplink_fixup(target_base + 0x10, slot1_val);
        vm.write_user_bytes(fixups_va, &fix0).unwrap();
        vm.write_user_bytes(fixups_va + MAPLINK_FIXUP_WIRE_LEN as u64, &fix1)
            .unwrap();
    }

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(
                SYS_MAP_WITH_LINKING_NP,
                region_va,
                1,
                fixups_va,
                (2 * MAPLINK_FIXUP_WIRE_LEN) as u64,
                0,
                0,
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(read_u64_le(&root_proc, target_base), slot0_val);
    assert_eq!(read_u64_le(&root_proc, target_base + 0x10), slot1_val);

    // 3. `#556` (`SYS_COALITION_POLICY_SET`) & `#557` (`SYS_COALITION_POLICY_GET`):
    //    non-root returns `EPERM (1)`, root `#556(7, 2, 5)` returns `0`, `#557(7, 2)` returns `5`.
    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(SYS_COALITION_POLICY_SET, 7, 2, 5, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_COALITION_POLICY_SET, 7, 2, 5, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_COALITION_POLICY_GET, 7, 2, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(5)
    ));

    // 4. Query `sysctl [1, 171]` asserting `csr_cfg=0x66f`, `csr_denials=1`,
    //    `maplink_calls=1`, `fixups_applied=2`, `coal_pol_sets=1`, `coal_pol_gets=1`.
    let (mib_va, len_va, sum_va) = (va + 0x400, va + 0x410, va + 0x440);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[
                1i32.to_le_bytes(),
                KERN_CSR_MAPLINK_SUMMARY_OID.to_le_bytes(),
            ]
            .concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let sraw = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "csr_cfg=0x66f",
        "csr_denials=1",
        "maplink_calls=1",
        "fixups_applied=2",
        "coal_pol_sets=1",
        "coal_pol_gets=1",
    ] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }
}
