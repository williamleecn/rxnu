#![forbid(unsafe_code)]

use rxnu_mach::vm::consts::*;
use rxnu_mach::vm::MachTaskContext;

#[test]
fn task_vm_lock_mirrors_sync_on_alloc_and_unmap() {
    let task = MachTaskContext::new(42, 501, false);
    assert_eq!(task.vma_count_lockfree(), 0);
    assert_eq!(task.resident_page_count_lockfree(), 0);
    assert!(!task.uses_hardware_pmap_lockfree());
    assert_eq!(task.cr3_phys_lockfree(), 0);

    let va = task.vm.lock().alloc_user_rw_buffer(4 * 4096).unwrap();
    assert_eq!(task.vma_count_lockfree(), 1);
    assert_eq!(task.resident_page_count_lockfree(), 4);

    task.vm.lock().unmap_range(va, 4 * 4096).unwrap();
    assert_eq!(task.vma_count_lockfree(), 0);
    assert_eq!(task.resident_page_count_lockfree(), 0);
}

#[test]
fn task_vm_lock_mirrors_sync_fault_counters_on_drop() {
    let task = MachTaskContext::new(43, 501, false);
    assert_eq!(task.fault_counters_lockfree(), (0, 0, 0));

    {
        let mut vm = task.vm.lock();
        vm.demand_faults_resolved = 7;
        vm.cow_faults_resolved = 3;
        vm.file_faults_resolved = 5;
        // Mirrors only publish on Drop.
        assert_eq!(task.fault_counters_lockfree(), (0, 0, 0));
    }
    assert_eq!(task.fault_counters_lockfree(), (7, 3, 5));
}

#[test]
fn task_vm_lock_try_lock_syncs_mirrors_and_preserves_spin_stats() {
    let task = MachTaskContext::new(44, 501, false);
    let va = {
        let mut g = task.vm.try_lock().expect("uncontended try_lock");
        g.alloc_user_rw_buffer(2 * 4096).expect("alloc 2 pages")
    };
    assert!(va != 0);
    assert_eq!(task.vma_count_lockfree(), 1);
    assert_eq!(task.resident_page_count_lockfree(), 2);

    let held = task.vm.lock();
    assert!(task.vm.try_lock().is_none());
    drop(held);
}

#[test]
fn task_vm_lock_uses_hardware_pmap_and_cr3_mirrors_match_locked() {
    let task = MachTaskContext::new(45, 0, false);
    let (hw, cr3) = {
        let vm = task.vm.lock();
        (vm.uses_hardware_pmap(), vm.cr3_phys())
    };
    assert_eq!(task.uses_hardware_pmap_lockfree(), hw);
    assert_eq!(task.cr3_phys_lockfree(), cr3);
    assert_eq!(task.vm.uses_hardware_pmap_lockfree(), hw);
    assert_eq!(task.vm.cr3_phys_lockfree(), cr3);
}

#[test]
fn darwin25_mach_traps_constants_match_syscall_sw() {
    assert_eq!(MACH_TRAP_KERN_INVALID, -10);
    assert_eq!(_KERNELRPC_MACH_VM_ALLOCATE_TRAP, -10);
    assert_eq!(_KERNELRPC_MACH_VM_PURGABLE_CONTROL_TRAP, -11);
    assert_eq!(_KERNELRPC_MACH_VM_DEALLOCATE_TRAP, -12);
    assert_eq!(TASK_DYLD_PROCESS_INFO_NOTIFY_GET_TRAP, -13);
    assert_eq!(_KERNELRPC_MACH_VM_PROTECT_TRAP, -14);
    assert_eq!(_KERNELRPC_MACH_VM_MAP_TRAP, -15);
    assert_eq!(_KERNELRPC_MACH_PORT_ALLOCATE_TRAP, -16);
    assert_eq!(_KERNELRPC_MACH_PORT_DEALLOCATE_TRAP, -18);
    assert_eq!(_KERNELRPC_MACH_PORT_MOD_REFS_TRAP, -19);
    assert_eq!(_KERNELRPC_MACH_PORT_MOVE_MEMBER_TRAP, -20);
    assert_eq!(_KERNELRPC_MACH_PORT_INSERT_RIGHT_TRAP, -21);
    assert_eq!(_KERNELRPC_MACH_PORT_INSERT_MEMBER_TRAP, -22);
    assert_eq!(_KERNELRPC_MACH_PORT_EXTRACT_MEMBER_TRAP, -23);
    assert_eq!(_KERNELRPC_MACH_PORT_CONSTRUCT_TRAP, -24);
    assert_eq!(_KERNELRPC_MACH_PORT_DESTRUCT_TRAP, -25);
    assert_eq!(MACH_REPLY_PORT_TRAP, -26);
    assert_eq!(THREAD_SELF_TRAP, -27);
    assert_eq!(TASK_SELF_TRAP, -28);
    assert_eq!(HOST_SELF_TRAP, -29);
    assert_eq!(MACH_MSG_TRAP, -31);
    assert_eq!(MACH_MSG_OVERWRITE_TRAP, -32);
    assert_eq!(SEMAPHORE_SIGNAL_TRAP, -33);
    assert_eq!(SEMAPHORE_WAIT_TRAP, -36);
    assert_eq!(MACH_MSG2_TRAP, -47);
    assert_eq!(MACX_SWAPON_TRAP, -48);
    assert_eq!(MACX_SWAPOFF_TRAP, -49);
    assert_eq!(THREAD_GET_SPECIAL_REPLY_PORT_TRAP, -50);
    assert_eq!(SWTCH_PRI_TRAP, -59);
    assert_eq!(SWTCH_TRAP, -60);
    assert_eq!(THREAD_SWITCH_TRAP, -61);
    assert_eq!(CLOCK_SLEEP_TRAP, -62);
    assert_eq!(MACH_TIMEBASE_INFO_TRAP, -89);
    assert_eq!(MACH_WAIT_UNTIL_TRAP, -90);
    assert_eq!(MK_TIMER_CREATE_TRAP, -91);
    assert_eq!(MK_TIMER_DESTROY_TRAP, -92);
    assert_eq!(MK_TIMER_ARM_TRAP, -93);
    assert_eq!(MK_TIMER_CANCEL_TRAP, -94);
    assert_eq!(DEBUG_CONTROL_PORT_FOR_PID_TRAP, -96);
    assert_eq!(mach_trap_name_darwin25(-31), Some("mach_msg_trap"));
    assert_eq!(mach_trap_name_darwin25(-47), Some("mach_msg2_trap"));
    assert_eq!(mach_trap_name_darwin25(-999), None);
}

#[test]
fn darwin25_vm_region_and_vm_param_parity() {
    assert_eq!(VM_REGION_SUBMAP_INFO, 1);
    assert_eq!(VM_REGION_SUBMAP_SHORT_INFO_64, 2);
    assert_eq!(VM_REGION_BASIC_INFO_64, 9);
    assert_eq!(VM_REGION_BASIC_INFO, 10);
    assert_eq!(VM_REGION_EXTENDED_INFO_LEGACY, 11);
    assert_eq!(VM_REGION_TOP_INFO, 12);
    assert_eq!(VM_REGION_EXTENDED_INFO, 13);
    assert_eq!(SM_COW, 1);
    assert_eq!(SM_PRIVATE, 2);
    assert_eq!(SM_EMPTY, 3);
    assert_eq!(SM_SHARED, 4);
    assert_eq!(SM_TRUESHARED, 5);
    assert_eq!(SM_PRIVATE_ALIASED, 6);
    assert_eq!(SM_SHARED_ALIASED, 7);
    assert_eq!(SM_LARGE_PAGE, 8);
    assert_eq!(VM_REGION_BASIC_INFO_COUNT_64, 9);
    assert_eq!(VM_REGION_TOP_INFO_COUNT, 5);
    assert_eq!(VM_REGION_SUBMAP_INFO_COUNT_64, 19);
    assert_eq!(VM_REGION_SUBMAP_SHORT_INFO_COUNT_64, 12);
    assert_eq!(VM_MIN_ADDRESS, 0);
    assert_eq!(MACH_VM_MAX_ADDRESS, 0x0000_7FFF_FFE0_0000);
    assert_eq!(vm_region_share_mode_name(SM_TRUESHARED), Some("SM_TRUESHARED"));
    assert_eq!(vm_region_share_mode_name(99), None);
}
