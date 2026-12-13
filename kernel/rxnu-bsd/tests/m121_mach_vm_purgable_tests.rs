//! Stage M121 (`v23.1.0`, Phase XXV) — External Host Integration Tests for Darwin XNU Mach VM
//! `4800` Extended Subsystem (`MIG 4807 mach_vm_copy`, `MIG 4808 mach_vm_read_overwrite`,
//! `MIG 4814 mach_vm_page_query`, `MIG 4818 mach_vm_purgable_control`,
//! `MIG 4820 mach_vm_page_range_query`), Stateful 4-State `Trap #11`
//! (`_kernelrpc_mach_vm_purgable_control_trap`), 8-Group FIFO/LIFO Volatile Page Ledger, and
//! `sysctl kern.mach_vm_mig_summary` (`[1, 202]`) Telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::mach_vm_purgable::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::vm::VmProt;
use rxnu_mach::KernReturn;

const NON_ROOT_EUID: u32 = 501;

fn mach_purgable_frame(target_port: u32, address: u64, control: i32, state_va: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: MACH_TRAP_VM_PURGABLE_CONTROL_RAW,
        arg0_rdi: target_port as u64,
        arg1_rsi: address,
        arg2_rdx: (control as i64) as u64,
        arg3_r10: state_va,
        arg4_r8: 0,
        arg5_r9: 0,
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

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn read_i32_le(proc: &BsdProcess, va: u64) -> i32 {
    let mut vm = proc.task.vm.lock();
    let bytes = vm.read_user_bytes(va, MACH_VM_STATE_WORD_BYTES).unwrap();
    i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn read_u32_le(proc: &BsdProcess, va: u64) -> u32 {
    let mut vm = proc.task.vm.lock();
    let bytes = vm.read_user_bytes(va, MACH_VM_DISP_WORD_BYTES).unwrap();
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[test]
fn test_m121_01_constants_volatile_groups_and_mig_routine_bounds() {
    assert_eq!(MACH_TRAP_VM_PURGABLE_CONTROL_RAW, 0x0100_000B);
    assert_eq!(MACH_TRAP_NUM_VM_PURGABLE_CONTROL, 11);
    assert_eq!(KERN_MACH_VM_MIG_SUMMARY_OID, 202);
    assert_eq!(VM_PURGABLE_SET_STATE, 0);
    assert_eq!(VM_PURGABLE_GET_STATE, 1);
    assert_eq!(VM_PURGABLE_PURGE_ALL, 2);
    assert_eq!(VM_PURGABLE_SET_STATE_FROM_KERNEL, 3);
    assert_eq!(VM_PURGABLE_NONVOLATILE, 0);
    assert_eq!(VM_PURGABLE_VOLATILE, 1);
    assert_eq!(VM_PURGABLE_EMPTY, 2);
    assert_eq!(VM_PURGABLE_DENY, 3);

    let groups = [
        VM_VOLATILE_GROUP_0,
        VM_VOLATILE_GROUP_1,
        VM_VOLATILE_GROUP_2,
        VM_VOLATILE_GROUP_3,
        VM_VOLATILE_GROUP_4,
        VM_VOLATILE_GROUP_5,
        VM_VOLATILE_GROUP_6,
        VM_VOLATILE_GROUP_7,
    ];
    for (idx, &grp_const) in groups.iter().enumerate() {
        assert_eq!(grp_const, (idx as i32) << VM_VOLATILE_GROUP_SHIFT);
    }

    assert_eq!((MIG_MACH_VM_COPY, MIG_MACH_VM_PURGABLE_CONTROL, MIG_MACH_VM_PAGE_RANGE_QUERY), (4807, 4818, 4820));
    assert_eq!(VM_PAGE_QUERY_PAGE_PRESENT, 0x01);
    assert!(MachVmPurgableSubsystem::is_mach_vm_mig_routine(MIG_MACH_VM_ALLOCATE));
    assert!(MachVmPurgableSubsystem::is_mach_vm_mig_routine(MIG_MACH_VM_PURGABLE_CONTROL));
    assert!(MachVmPurgableSubsystem::is_mach_vm_mig_routine(MIG_MACH_VM_PAGE_RANGE_QUERY));
    assert!(!MachVmPurgableSubsystem::is_mach_vm_mig_routine(4799));
    assert!(!MachVmPurgableSubsystem::is_mach_vm_mig_routine(4821));
}

#[test]
fn test_m121_02_purgable_4_state_lifecycle_fifo_lifo_groups_and_purge_all() {
    let subsys = MachVmPurgableSubsystem::new();
    let pid = 12102u32;
    let groups = [
        VM_VOLATILE_GROUP_0,
        VM_VOLATILE_GROUP_1,
        VM_VOLATILE_GROUP_2,
        VM_VOLATILE_GROUP_3,
        VM_VOLATILE_GROUP_4,
        VM_VOLATILE_GROUP_5,
        VM_VOLATILE_GROUP_6,
        VM_VOLATILE_GROUP_7,
    ];

    // Queue 8 FIFO regions (`VM_PURGABLE_ORDERING_OBSOLETE`) and 8 LIFO regions across groups `0..=7`.
    for (idx, &grp) in groups.iter().enumerate() {
        let fifo_va = 0x4000_0000 + (idx as u64) * 0x10_000;
        let lifo_va = 0x4100_0000 + (idx as u64) * 0x10_000;
        let pages = (idx as u64) + 1;

        assert_eq!(
            subsys.purgable_control_raw(NON_ROOT_EUID, pid, fifo_va, VM_PURGABLE_GET_STATE, 0, 0),
            Ok(VM_PURGABLE_NONVOLATILE)
        );
        let fifo_req = VM_PURGABLE_VOLATILE | grp | VM_PURGABLE_ORDERING_OBSOLETE;
        assert_eq!(
            subsys.purgable_control_raw(NON_ROOT_EUID, pid, fifo_va, VM_PURGABLE_SET_STATE, fifo_req, pages),
            Ok(VM_PURGABLE_NONVOLATILE)
        );
        let lifo_req = VM_PURGABLE_VOLATILE | grp | VM_PURGABLE_ORDERING_NORMAL;
        assert_eq!(
            subsys.purgable_control_raw(NON_ROOT_EUID, pid, lifo_va, VM_PURGABLE_SET_STATE, lifo_req, pages),
            Ok(VM_PURGABLE_NONVOLATILE)
        );
    }

    let ledger = subsys.group_ledger_for_pid(pid);
    assert_eq!(ledger.fifo_pages, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(ledger.lifo_pages, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(ledger.total_volatile_pages(), 72);
    assert_eq!(subsys.global_group_ledger(), ledger);
    assert_eq!(subsys.volatile_pages_count(), 72);

    // Privileged `VM_PURGABLE_PURGE_ALL` transitions all 16 volatile regions to `VM_PURGABLE_EMPTY`.
    assert_eq!(subsys.purgable_control_raw(0, pid, 0, VM_PURGABLE_PURGE_ALL, 0, 0), Ok(0));
    assert_eq!((subsys.volatile_pages_count(), subsys.empty_regions_count(), subsys.purged_pages_total()), (0, 16, 72));
    assert_eq!(subsys.group_ledger_for_pid(pid).total_volatile_pages(), 0);

    // `EMPTY -> VOLATILE` stays `EMPTY`; `EMPTY -> NONVOLATILE` restores `NONVOLATILE` returning `EMPTY`!
    let target_va = 0x4000_0000;
    assert_eq!(
        subsys.purgable_control_raw(NON_ROOT_EUID, pid, target_va, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE, 0),
        Ok(VM_PURGABLE_EMPTY)
    );
    assert_eq!(subsys.lookup_region_state(pid, target_va), VM_PURGABLE_EMPTY);

    assert_eq!(
        subsys.purgable_control_raw(NON_ROOT_EUID, pid, target_va, VM_PURGABLE_SET_STATE, VM_PURGABLE_NONVOLATILE, 0),
        Ok(VM_PURGABLE_EMPTY)
    );
    assert_eq!(subsys.lookup_region_state(pid, target_va), VM_PURGABLE_NONVOLATILE);
    assert_eq!(subsys.empty_regions_count(), 15);
}

#[test]
fn test_m121_03_purgable_deny_one_way_lock_and_non_root_purge_all_gate() {
    let subsys = MachVmPurgableSubsystem::new();
    let (pid, region_va) = (12103u32, 0x4200_0000u64);

    assert_eq!(
        subsys.purgable_control_raw(NON_ROOT_EUID, pid, 0, VM_PURGABLE_GET_STATE, 0, 0),
        Err(KernReturn::InvalidAddress)
    );
    assert_eq!(
        subsys.purgable_control_raw(NON_ROOT_EUID, pid, 0, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE, 1),
        Err(KernReturn::InvalidAddress)
    );
    assert_eq!(
        subsys.purgable_control_raw(NON_ROOT_EUID, pid, region_va, 99, 0, 1),
        Err(KernReturn::InvalidArgument)
    );

    // Non-root `VM_PURGABLE_PURGE_ALL` is gated with `KernReturn::NoAccess`.
    assert_eq!(
        subsys.purgable_control_raw(NON_ROOT_EUID, pid, region_va, VM_PURGABLE_PURGE_ALL, 0, 0),
        Err(KernReturn::NoAccess)
    );
    assert_eq!(subsys.purge_all_ops_count(), 0);

    // `VM_PURGABLE_DENY` is a permanent one-way lock: transitions away fail with `InvalidArgument`.
    assert_eq!(
        subsys.purgable_control_raw(NON_ROOT_EUID, pid, region_va, VM_PURGABLE_SET_STATE, VM_PURGABLE_DENY, 2),
        Ok(VM_PURGABLE_NONVOLATILE)
    );
    assert_eq!(subsys.lookup_region_state(pid, region_va), VM_PURGABLE_DENY);

    for forbidden in [VM_PURGABLE_NONVOLATILE, VM_PURGABLE_VOLATILE, VM_PURGABLE_EMPTY] {
        assert_eq!(
            subsys.purgable_control_raw(0, pid, region_va, VM_PURGABLE_SET_STATE, forbidden, 2),
            Err(KernReturn::InvalidArgument)
        );
    }
    assert_eq!(
        subsys.purgable_control_raw(NON_ROOT_EUID, pid, region_va, VM_PURGABLE_SET_STATE, VM_PURGABLE_DENY, 2),
        Ok(VM_PURGABLE_DENY)
    );
}

#[test]
fn test_m121_04_mach_vm_copy_and_read_overwrite_for_proc() {
    let vfs = RamFs::new(false);
    let subsys = MachVmPurgableSubsystem::new();
    let proc = BsdProcess::spawn_new(12104, NON_ROOT_EUID, Arc::clone(&vfs), false);

    let base_va = map_user_rw(&proc, 0x4300_0000, 8192);
    let (src_va, dst_va, ovw_va) = (base_va, base_va + 0x400, base_va + 0x1000);
    let payload = b"rxnu-m121-mach-vm-copy-4807-payload";
    proc.task.vm.lock().write_user_bytes(src_va, payload).unwrap();

    assert_eq!(subsys.mach_vm_copy_for_proc(&proc, 0, payload.len(), dst_va), Err(KernReturn::InvalidAddress));
    assert_eq!(subsys.mach_vm_copy_for_proc(&proc, src_va, payload.len(), 0), Err(KernReturn::InvalidAddress));
    assert_eq!(
        subsys.mach_vm_copy_for_proc(&proc, src_va, MACH_VM_COPY_MAX_BYTES + 1, dst_va),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(subsys.mach_vm_copy_for_proc(&proc, 0xDEAD_0000, payload.len(), dst_va), Err(KernReturn::InvalidAddress));

    subsys.mach_vm_copy_for_proc(&proc, src_va, payload.len(), dst_va).unwrap();
    let copied = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(dst_va, payload.len()).unwrap()
    };
    assert_eq!(copied.as_slice(), payload);

    let mut out_size = 0u64;
    subsys.mach_vm_read_overwrite_for_proc(&proc, dst_va, payload.len(), ovw_va, &mut out_size).unwrap();
    assert_eq!(out_size, payload.len() as u64);
    let overwritten = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(ovw_va, payload.len()).unwrap()
    };
    assert_eq!(overwritten.as_slice(), payload);
    assert_eq!(subsys.vm_mig_ops_count(), 2);
}

#[test]
fn test_m121_05_mach_vm_page_query_and_page_range_query_for_proc() {
    let vfs = RamFs::new(false);
    let subsys = MachVmPurgableSubsystem::new();
    let proc = BsdProcess::spawn_new(12105, NON_ROOT_EUID, Arc::clone(&vfs), false);

    // Map 2 contiguous RW pages at `0x4400_0000` (leaving `0x4400_2000` unmapped) + 1 output page.
    let region_va = map_user_rw(&proc, 0x4400_0000, 2 * 4096);
    let disp_va = map_user_rw(&proc, 0x4410_0000, 4096);

    assert_eq!(subsys.mach_vm_page_query_for_proc(&proc, region_va), VM_PAGE_QUERY_PAGE_PRESENT);
    assert_eq!(subsys.mach_vm_page_query_for_proc(&proc, region_va + 2 * 4096), 0);

    let mut bad_cnt = 3u64;
    assert_eq!(
        subsys.mach_vm_page_range_query_for_proc(&proc, region_va, 3 * 4096, 0, &mut bad_cnt),
        Err(KernReturn::InvalidArgument)
    );

    let mut count = 8u64;
    subsys.mach_vm_page_range_query_for_proc(&proc, region_va, 3 * 4096, disp_va, &mut count).unwrap();
    assert_eq!(count, 3);
    assert_eq!(read_u32_le(&proc, disp_va), VM_PAGE_QUERY_PAGE_PRESENT);
    assert_eq!(read_u32_le(&proc, disp_va + 4), VM_PAGE_QUERY_PAGE_PRESENT);
    assert_eq!(read_u32_le(&proc, disp_va + 8), 0);

    let mut zero_cnt = 4u64;
    subsys.mach_vm_page_range_query_for_proc(&proc, region_va, 0, 0, &mut zero_cnt).unwrap();
    assert_eq!(zero_cnt, 0);
}

#[test]
fn test_m121_06_trap_vm_purgable_control_user_vm_copyin_copyout_and_privileges() {
    let vfs = RamFs::new(false);
    let subsys = MachVmPurgableSubsystem::new();
    let user_proc = BsdProcess::spawn_new(12106, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(12107, 0, Arc::clone(&vfs), false);

    let buf_va = map_user_rw(&user_proc, 0x4500_0000, 3 * 4096);
    let state_va = map_user_rw(&user_proc, 0x4510_0000, 4096);
    let root_state_va = map_user_rw(&root_proc, 0x4510_0000, 4096);
    let (uport, rport) = (user_proc.task_self_port.raw(), root_proc.task_self_port.raw());

    assert_eq!(
        subsys.handle_trap_vm_purgable_control(&user_proc, &mach_purgable_frame(0, buf_va, VM_PURGABLE_GET_STATE, state_va)),
        KernReturn::InvalidArgument.code() as i64
    );
    assert_eq!(
        subsys.handle_trap_vm_purgable_control(&user_proc, &mach_purgable_frame(uport, buf_va, VM_PURGABLE_GET_STATE, 0)),
        KernReturn::InvalidArgument.code() as i64
    );
    assert_eq!(
        subsys.handle_trap_vm_purgable_control(&user_proc, &mach_purgable_frame(uport, buf_va, VM_PURGABLE_GET_STATE, 0xDEAD_0000)),
        KernReturn::InvalidAddress.code() as i64
    );

    // Transition `buf_va` (3 pages) to `VOLATILE | GROUP_3 | FIFO` via Mach Trap `-11`.
    let req_vol = VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_3 | VM_PURGABLE_ORDERING_OBSOLETE;
    user_proc.task.vm.lock().write_user_bytes(state_va, &req_vol.to_le_bytes()).unwrap();
    assert_eq!(
        subsys.handle_trap_vm_purgable_control(&user_proc, &mach_purgable_frame(uport, buf_va, VM_PURGABLE_SET_STATE, state_va)),
        KernReturn::Success.code() as i64
    );
    assert_eq!(read_i32_le(&user_proc, state_va), VM_PURGABLE_NONVOLATILE);
    assert_eq!(subsys.group_ledger_for_pid(user_proc.pid).fifo_pages[3], 3);

    // Non-root `PURGE_ALL` trap returns `KERN_NO_ACCESS`, whereas root `PURGE_ALL` succeeds.
    assert_eq!(
        subsys.handle_trap_vm_purgable_control(&user_proc, &mach_purgable_frame(uport, 0, VM_PURGABLE_PURGE_ALL, state_va)),
        KernReturn::NoAccess.code() as i64
    );
    root_proc.task.vm.lock().write_user_bytes(root_state_va, &0i32.to_le_bytes()).unwrap();
    assert_eq!(
        subsys.handle_trap_vm_purgable_control(&root_proc, &mach_purgable_frame(rport, 0, VM_PURGABLE_PURGE_ALL, root_state_va)),
        KernReturn::Success.code() as i64
    );

    // Re-marking `buf_va` `NONVOLATILE` writes back previous state `VM_PURGABLE_EMPTY` (`2`)!
    user_proc.task.vm.lock().write_user_bytes(state_va, &VM_PURGABLE_NONVOLATILE.to_le_bytes()).unwrap();
    assert_eq!(
        subsys.handle_trap_vm_purgable_control(&user_proc, &mach_purgable_frame(uport, buf_va, VM_PURGABLE_SET_STATE, state_va)),
        KernReturn::Success.code() as i64
    );
    assert_eq!(read_i32_le(&user_proc, state_va), VM_PURGABLE_EMPTY);
}

#[test]
fn test_m121_07_multi_process_isolation_and_on_process_exit_reclamation() {
    let subsys = MachVmPurgableSubsystem::new();
    let (pid_a, pid_b) = (12170u32, 12171u32);

    let g1_fifo = VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_1 | VM_PURGABLE_ORDERING_OBSOLETE;
    subsys.purgable_control_raw(NON_ROOT_EUID, pid_a, 0x4600_0000, VM_PURGABLE_SET_STATE, g1_fifo, 4).unwrap();
    subsys
        .purgable_control_raw(NON_ROOT_EUID, pid_a, 0x4601_0000, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_5, 2)
        .unwrap();
    subsys
        .purgable_control_raw(NON_ROOT_EUID, pid_b, 0x4600_0000, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_2, 5)
        .unwrap();

    assert_eq!((subsys.tracked_regions_count(), subsys.volatile_pages_count()), (3, 11));
    assert_eq!(subsys.group_ledger_for_pid(pid_a).total_volatile_pages(), 6);
    assert_eq!(subsys.group_ledger_for_pid(pid_b).total_volatile_pages(), 5);

    subsys.on_process_exit(pid_a);

    assert_eq!((subsys.tracked_regions_count(), subsys.volatile_pages_count()), (1, 5));
    assert_eq!(subsys.group_ledger_for_pid(pid_a).total_volatile_pages(), 0);
    assert_eq!(subsys.lookup_region_state(pid_a, 0x4600_0000), VM_PURGABLE_NONVOLATILE);
    assert_eq!(subsys.group_ledger_for_pid(pid_b).lifo_pages[2], 5);
}

#[test]
fn test_m121_08_format_summary_and_telemetry_summary_exact_contract() {
    let subsys = MachVmPurgableSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "tracked_regions=0 volatile_pages=0 empty_regions=0 purgable_calls=0 purge_ops=0 purged_pages=0 vm_mig_ops=0"
    );

    let (pid_purge, pid_live) = (12180u32, 12181u32);
    subsys
        .purgable_control_raw(0, pid_purge, 0x4700_0000, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_0, 3)
        .unwrap();
    subsys.purgable_control_raw(0, pid_purge, 0, VM_PURGABLE_PURGE_ALL, 0, 0).unwrap();

    let g7_fifo = VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_7 | VM_PURGABLE_ORDERING_OBSOLETE;
    subsys.purgable_control_raw(NON_ROOT_EUID, pid_live, 0x4710_0000, VM_PURGABLE_SET_STATE, g7_fifo, 6).unwrap();
    subsys.record_vm_mig_op();
    subsys.record_vm_mig_op();

    let expected = "tracked_regions=2 volatile_pages=6 empty_regions=1 purgable_calls=3 purge_ops=1 purged_pages=3 vm_mig_ops=2";
    assert_eq!(subsys.format_summary(), expected);
    assert_eq!(subsys.telemetry_summary(), expected);
}
