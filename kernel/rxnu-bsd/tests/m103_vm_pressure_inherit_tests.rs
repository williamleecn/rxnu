//! Stage M103 (`v19.3.0`) — Host Integration Tests for Darwin Virtual Memory Pressure Monitor
//! (`#296 vm_pressure_monitor`), Fork Address-Space Inheritance Governance (`#250 minherit`:
//! `VM_INHERIT_SHARE`, `VM_INHERIT_COPY`, `VM_INHERIT_NONE`, `VM_INHERIT_DONATE_COPY`),
//! Process Residency Wiring (`#324 mlockall` / `#325 munlockall`), and `sysctl [1, 184]` Telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_pressure_inherit::{
    MlockProcEntry, VmInheritPolicy, VmPressureInheritSubsystem, DEFAULT_RLIMIT_MEMLOCK_PAGES,
    KERN_VM_PRESSURE_INHERIT_SUMMARY_OID, MCL_CURRENT, MCL_FUTURE, MCL_VALID_MASK,
    PRESSURE_RING_CAPACITY, SYS_MINHERIT, SYS_MLOCKALL, SYS_MUNLOCKALL, SYS_VM_PRESSURE_MONITOR,
    USER_VA_LIMIT, VM_INHERIT_COPY, VM_INHERIT_DONATE_COPY, VM_INHERIT_NONE, VM_INHERIT_SHARE,
    VM_PAGE_SIZE, VM_PRESSURE_LEVEL_CRITICAL, VM_PRESSURE_LEVEL_NORMAL, VM_PRESSURE_LEVEL_WARN,
};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: 0,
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

#[test]
fn test_m103_minherit_raw_alignment_canonical_va_and_mode_validation() {
    assert_eq!(
        (SYS_MINHERIT, SYS_VM_PRESSURE_MONITOR, SYS_MLOCKALL, SYS_MUNLOCKALL),
        (250, 296, 324, 325)
    );
    assert_eq!(KERN_VM_PRESSURE_INHERIT_SUMMARY_OID, 184);
    for sysno in [SYS_MINHERIT, SYS_VM_PRESSURE_MONITOR, SYS_MLOCKALL, SYS_MUNLOCKALL] {
        assert!(VmPressureInheritSubsystem::is_vm_pressure_inherit_syscall(sysno));
    }
    assert!(!VmPressureInheritSubsystem::is_vm_pressure_inherit_syscall(1));

    let sub = VmPressureInheritSubsystem::new();
    let (pid, base) = (10301, 0x1_0000_0000u64);

    // Reject unaligned address, zero length, kernel/non-canonical VA, overflow, and invalid mode.
    for (addr, len, mode) in [
        (base + 1, VM_PAGE_SIZE, VM_INHERIT_SHARE),
        (base + 0x800, VM_PAGE_SIZE, VM_INHERIT_COPY),
        (base, 0, VM_INHERIT_COPY),
        (USER_VA_LIMIT, VM_PAGE_SIZE, VM_INHERIT_COPY),
        (0xFFFF_8000_0000_0000, VM_PAGE_SIZE, VM_INHERIT_SHARE),
        (USER_VA_LIMIT - VM_PAGE_SIZE, 2 * VM_PAGE_SIZE, VM_INHERIT_COPY),
        (base, u64::MAX, VM_INHERIT_COPY),
        (base, VM_PAGE_SIZE, -1),
        (base, VM_PAGE_SIZE, 4),
    ] {
        assert_eq!(sub.minherit_raw(pid, addr, len, mode), Err(Errno::Einval));
    }
    assert_eq!(sub.minherit_calls_count(), 0);

    // Non-multiple length rounds up to 4 KiB page boundary cleanly.
    assert_eq!(sub.minherit_raw(pid, base, 4097, VM_INHERIT_NONE), Ok(()));
    let regs = sub.regions_for_pid(pid);
    assert_eq!(regs.len(), 1);
    assert_eq!((regs[0].start_va, regs[0].len, regs[0].end_va()), (base, 8192, base + 8192));
    assert_eq!(sub.minherit_calls_count(), 1);
}

#[test]
fn test_m103_query_region_policy_all_modes_and_overlap_splitting() {
    let sub = VmPressureInheritSubsystem::new();
    let (pid, base) = (10302, 0x1_2000_0000u64);

    assert_eq!(
        (
            VmInheritPolicy::Share.as_raw(),
            VmInheritPolicy::Copy.as_raw(),
            VmInheritPolicy::None.as_raw(),
            VmInheritPolicy::DonateCopy.as_raw()
        ),
        (VM_INHERIT_SHARE, VM_INHERIT_COPY, VM_INHERIT_NONE, VM_INHERIT_DONATE_COPY)
    );
    assert_eq!(sub.query_region_policy(pid, base), VmInheritPolicy::Copy);

    sub.minherit_raw(pid, base, 3 * VM_PAGE_SIZE, VM_INHERIT_SHARE).unwrap();
    sub.minherit_raw(pid, base + 0x1_0000, VM_PAGE_SIZE, VM_INHERIT_COPY).unwrap();
    sub.minherit_raw(pid, base + 0x2_0000, VM_PAGE_SIZE, VM_INHERIT_NONE).unwrap();
    sub.minherit_raw(pid, base + 0x3_0000, VM_PAGE_SIZE, VM_INHERIT_DONATE_COPY).unwrap();

    assert_eq!(sub.query_region_policy(pid, base), VmInheritPolicy::Share);
    assert_eq!(sub.query_region_policy(pid, base + 0x1_0000 + 128), VmInheritPolicy::Copy);
    assert_eq!(sub.query_region_policy(pid, base + 0x2_0000 + 4095), VmInheritPolicy::None);
    assert_eq!(sub.query_region_policy(pid, base + 0x3_0000), VmInheritPolicy::DonateCopy);
    assert_eq!(sub.inherit_none_regions_count(), 1);

    // Split middle page of 3-page `Share` span into `None`.
    sub.minherit_raw(pid, base + VM_PAGE_SIZE, VM_PAGE_SIZE, VM_INHERIT_NONE).unwrap();
    assert_eq!(sub.query_region_policy(pid, base), VmInheritPolicy::Share);
    assert_eq!(sub.query_region_policy(pid, base + VM_PAGE_SIZE), VmInheritPolicy::None);
    assert_eq!(sub.query_region_policy(pid, base + 2 * VM_PAGE_SIZE), VmInheritPolicy::Share);
    assert_eq!(sub.inherit_none_regions_count(), 2);
}

#[test]
fn test_m103_apply_fork_inheritance_strips_none_preserves_share_and_donates_copy() {
    let sub = VmPressureInheritSubsystem::new();
    let (parent_pid, child_pid) = (10310, 10311);
    let (share_va, copy_va, none_va, donate_va) = (
        0x1_3000_0000u64,
        0x1_3001_0000u64,
        0x1_3002_0000u64,
        0x1_3003_0000u64,
    );

    sub.minherit_raw(parent_pid, share_va, 2 * VM_PAGE_SIZE, VM_INHERIT_SHARE).unwrap();
    sub.minherit_raw(parent_pid, copy_va, VM_PAGE_SIZE, VM_INHERIT_COPY).unwrap();
    sub.minherit_raw(parent_pid, none_va, 2 * VM_PAGE_SIZE, VM_INHERIT_NONE).unwrap();
    sub.minherit_raw(parent_pid, donate_va, VM_PAGE_SIZE, VM_INHERIT_DONATE_COPY).unwrap();

    let plan = sub.apply_fork_inheritance(parent_pid, child_pid);
    assert_eq!(plan.shared_regions, vec![(share_va, 2 * VM_PAGE_SIZE)]);
    assert_eq!(plan.stripped_none_regions, vec![(none_va, 2 * VM_PAGE_SIZE)]);
    assert_eq!(plan.copy_regions, vec![(copy_va, VM_PAGE_SIZE), (donate_va, VM_PAGE_SIZE)]);

    assert_eq!(sub.query_region_policy(child_pid, share_va), VmInheritPolicy::Share);
    assert_eq!(sub.query_region_policy(child_pid, copy_va), VmInheritPolicy::Copy);
    assert_eq!(sub.query_region_policy(child_pid, donate_va), VmInheritPolicy::Copy);
    assert!(sub.regions_for_pid(child_pid).iter().all(|r| r.policy != VmInheritPolicy::None));
    assert_eq!(sub.fork_inherit_applies_count(), 1);
}

#[test]
fn test_m103_apply_fork_inheritance_to_child_vm_unmaps_none_pages() {
    let sub = VmPressureInheritSubsystem::new();
    let vfs = RamFs::new(false);
    let parent_pid = 10320;
    let child = BsdProcess::spawn_new(10321, 0, Arc::clone(&vfs), false);
    let (share_va, secret_va) = (0x4500_0000u64, 0x4501_0000u64);
    {
        let mut vm = child.task.vm.lock();
        vm.map_mach_vm_anonymous_lazy(share_va, false, true, 4096, 0, VmProt::RW).unwrap();
        vm.map_mach_vm_anonymous_lazy(secret_va, false, true, 4096, 0, VmProt::RW).unwrap();
        vm.write_user_bytes(share_va, b"SHAR").unwrap();
        vm.write_user_bytes(secret_va, b"SEED").unwrap();
    }

    sub.minherit_raw(parent_pid, share_va, VM_PAGE_SIZE, VM_INHERIT_SHARE).unwrap();
    sub.minherit_raw(parent_pid, secret_va, VM_PAGE_SIZE, VM_INHERIT_NONE).unwrap();

    let plan = sub.apply_fork_inheritance_to_child_vm(parent_pid, &child);
    assert_eq!(plan.stripped_none_regions, vec![(secret_va, VM_PAGE_SIZE)]);
    assert_eq!(child.task.vm.lock().read_user_bytes(share_va, 4).unwrap(), b"SHAR");
    assert!(child.task.vm.lock().read_user_bytes(secret_va, 4).is_err());
}

#[test]
fn test_m103_mlockall_raw_wiring_flags_and_quota_enforcement() {
    assert_eq!((MCL_CURRENT, MCL_FUTURE, MCL_VALID_MASK), (1, 2, 3));
    assert_eq!(DEFAULT_RLIMIT_MEMLOCK_PAGES, 16384);

    let sub = VmPressureInheritSubsystem::new();
    let pid = 10330;

    assert_eq!(sub.mlockall_raw(pid, 0, 16, 64), Err(Errno::Einval));
    assert_eq!(sub.mlockall_raw(pid, 0x0004, 16, 64), Err(Errno::Einval));
    assert_eq!(sub.mlockall_raw(pid, -1, 16, 64), Err(Errno::Einval));
    assert_eq!(sub.mlockall_raw(pid, MCL_CURRENT | MCL_FUTURE, 65, 64), Err(Errno::Eagain));
    assert_eq!((sub.wired_pages_count(), sub.mlockall_procs_count()), (0, 0));

    assert_eq!(sub.mlockall_raw(pid, MCL_CURRENT, 48, 64), Ok(48));
    assert_eq!(
        sub.lookup_mlockall_entry(pid),
        Some(MlockProcEntry { flags: MCL_CURRENT, wired_pages: 48 })
    );
    assert_eq!(sub.mlockall_raw(pid, MCL_FUTURE, 64, 64), Ok(64));
    assert_eq!(
        sub.lookup_mlockall_entry(pid),
        Some(MlockProcEntry { flags: MCL_CURRENT | MCL_FUTURE, wired_pages: 64 })
    );
    assert_eq!(sub.wired_pages_count(), 64);
    assert_eq!(sub.mlockall_raw(pid, MCL_CURRENT | MCL_FUTURE, 20, 64), Ok(20));
    assert_eq!(sub.wired_pages_count(), 20);
}

#[test]
fn test_m103_munlockall_raw_and_on_process_exit_release_wired_pages_to_zero() {
    let sub = VmPressureInheritSubsystem::new();
    let (pid_a, pid_b) = (10340, 10341);

    sub.mlockall_raw(pid_a, MCL_CURRENT, 32, 128).unwrap();
    sub.mlockall_raw(pid_b, MCL_CURRENT | MCL_FUTURE, 48, 128).unwrap();
    sub.minherit_raw(pid_b, 0x1_5000_0000, VM_PAGE_SIZE, VM_INHERIT_NONE).unwrap();
    assert_eq!((sub.wired_pages_count(), sub.mlockall_procs_count()), (80, 2));
    assert_eq!(sub.inherit_none_regions_count(), 1);

    assert_eq!(sub.munlockall_raw(pid_a), Ok(32));
    assert_eq!(sub.munlockall_raw(pid_a), Ok(0));
    assert_eq!((sub.wired_pages_count(), sub.mlockall_procs_count()), (48, 1));

    sub.on_process_exit(pid_b);
    assert_eq!((sub.wired_pages_count(), sub.mlockall_procs_count()), (0, 0));
    assert_eq!(sub.inherit_none_regions_count(), 0);
    assert!(sub.regions_for_pid(pid_b).is_empty());
}

#[test]
fn test_m103_record_reclaim_event_sliding_window_and_ring_wraparound() {
    assert_eq!(
        (VM_PRESSURE_LEVEL_NORMAL, VM_PRESSURE_LEVEL_WARN, VM_PRESSURE_LEVEL_CRITICAL),
        (0, 1, 2)
    );
    assert_eq!(PRESSURE_RING_CAPACITY, 64);

    let sub = VmPressureInheritSubsystem::new();
    assert_eq!(sub.active_pressure_level(), VM_PRESSURE_LEVEL_NORMAL);

    sub.record_reclaim_event(10, 12, VM_PRESSURE_LEVEL_NORMAL);
    sub.record_reclaim_event(25, 30, VM_PRESSURE_LEVEL_WARN);
    sub.record_reclaim_event(40, 50, VM_PRESSURE_LEVEL_CRITICAL);

    assert_eq!(sub.vm_pressure_monitor_raw(false, 10, 45), Ok((VM_PRESSURE_LEVEL_CRITICAL, 50)));
    assert_eq!(sub.vm_pressure_monitor_raw(true, 20, 45), Ok((VM_PRESSURE_LEVEL_CRITICAL, 80)));
    assert_eq!(sub.vm_pressure_monitor_raw(false, 40, 45), Ok((VM_PRESSURE_LEVEL_CRITICAL, 92)));
    assert_eq!((sub.monitor_calls_count(), sub.wait_monitor_calls_count()), (3, 1));

    for sec in 100..170u64 {
        sub.record_reclaim_event(sec, 4, VM_PRESSURE_LEVEL_WARN);
    }
    assert_eq!(sub.vm_pressure_monitor_raw(false, 200, 169), Ok((VM_PRESSURE_LEVEL_WARN, 64 * 4)));
    assert_eq!(sub.total_reclaimed_pages_count(), 92 + 70 * 4);
}

#[test]
fn test_m103_trapframe_handlers_and_format_summary_telemetry() {
    let sub = VmPressureInheritSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(10350, 0, Arc::clone(&vfs), false);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4600_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    proc.task.vm.lock().write_user_bytes(va, &[0u8; 64]).unwrap();

    assert_eq!(
        sub.handle_sys_minherit(&proc, &bsd_frame(SYS_MINHERIT, va, VM_PAGE_SIZE, VM_INHERIT_NONE as u64)),
        Ok(0)
    );
    assert_eq!(
        sub.handle_sys_mlockall(&proc, &bsd_frame(SYS_MLOCKALL, (MCL_CURRENT | MCL_FUTURE) as u64, 0, 0)),
        Ok(0)
    );

    sub.record_reclaim_event(0, 77, VM_PRESSURE_LEVEL_CRITICAL);
    assert_eq!(
        sub.handle_sys_vm_pressure_monitor(&proc, &bsd_frame(SYS_VM_PRESSURE_MONITOR, 0, (-1i32) as u64, va)),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.handle_sys_vm_pressure_monitor(&proc, &bsd_frame(SYS_VM_PRESSURE_MONITOR, 0, 10, USER_VA_LIMIT)),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.handle_sys_vm_pressure_monitor(&proc, &bsd_frame(SYS_VM_PRESSURE_MONITOR, 1, 30, va + 0x20)),
        Ok(VM_PRESSURE_LEVEL_CRITICAL as i64)
    );
    let reclaimed_out = u32::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(va + 0x20, 4).unwrap().try_into().unwrap(),
    );
    assert_eq!(reclaimed_out, 77);

    let summary = sub.format_summary();
    assert_eq!(summary, sub.telemetry_summary());
    for needle in [
        "pressure_level=2",
        "reclaimed_pages=77",
        "monitor_calls=1",
        "minherit_calls=1",
        "inherit_none_regions=1",
        "mlockall_procs=1",
    ] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }
    assert!(sub.wired_pages_count() >= 1);

    assert_eq!(sub.handle_sys_munlockall(&proc, &bsd_frame(SYS_MUNLOCKALL, 0, 0, 0)), Ok(0));
    assert_eq!(sub.wired_pages_count(), 0);
}
