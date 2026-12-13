#![forbid(unsafe_code)]

//! Stage M193 (`v37.3.0`, Phase XXXIX) — External Host Integration Tests for Darwin 24.2 IOKit
//! `IOWorkLoop` & `IOCommandGate` Single-Owner Serialized Action Executor,
//! `IOInterruptEventSource` Two-Stage Filter/Action Coalescing & Reentrancy Deadlock Guard
//! (`/dev/iocommandgate`, `IoKitWorkLoopGateSubsystem`, `GLOBAL_IOKIT_WORKLOOP_GATE`,
//! `IoWorkLoopGateConfigWire` `48B`, `IoCommandActionRunWire` `40B`, and `sysctl [1, 274]`
//! `kern.iokit_workloop_gate_summary`).

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_workloop_gate::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m193_01_constants_oids_flags_states_limits_and_ioctls() {
    assert_eq!(DEV_IOCOMMANDGATE_PATH, "/dev/iocommandgate");
    assert_eq!(KERN_IOKIT_WORKLOOP_GATE_SUMMARY_OID, 274);
    assert_eq!(CTL_KERN_IOKIT_WORKLOOP_GATE_SUMMARY, 274);
    assert_eq!(SYSCTL_IOKIT_WORKLOOP_GATE_SUMMARY_NAME, "kern.iokit_workloop_gate_summary");
    assert_eq!(SYSCTL_KERN_IOKIT_WORKLOOP_GATE_SUMMARY_NAME, "kern.iokit_workloop_gate_summary");
    assert_eq!(IOCGATE_MAX_GATES, 32);
    assert_eq!(
        (IOCGATE_FLAG_ALLOW_RECURSIVE, IOCGATE_FLAG_KERNEL_RT_PRIORITY, IOCGATE_VALID_FLAGS_MASK),
        (1 << 0, 1 << 1, 0x03)
    );
    assert_eq!((IOCGATE_STATE_ENABLED, IOCGATE_STATE_DISABLED_DRAINING), (1, 2));
    assert_eq!((IOCGATE_MIN_IRQ_BURST, IOCGATE_MAX_IRQ_BURST), (1, 4096));
    assert_eq!((IOCGATE_IOC_CONFIG_GATE, IOWORKLOOP_CONFIG_WIRE_LEN), (0xC030_4701, 48));
    assert_eq!((IOCGATE_IOC_RUN_ACTION, IOCOMMAND_ACTION_WIRE_LEN), (0xC028_4702, 40));
    assert_eq!(
        (IOCGATE_OP_CREATE, IOCGATE_OP_SET_STATE, IOCGATE_OP_POST_IRQ_FILTER, IOCGATE_OP_DESTROY),
        (1, 2, 3, 4)
    );
    assert_eq!(
        [0, 1, 2, 3].map(iocgate_state_name),
        ["InvalidState", "Enabled", "DisabledDraining", "InvalidState"]
    );
    assert_eq!(Errno::Edeadlk as u32, 11);
}

#[test]
fn test_m193_02_wire_codecs_exact_48b_and_40b_little_endian_offsets() {
    assert_eq!(
        (IoWorkLoopGateConfigWire::SIZE, core::mem::size_of::<IoWorkLoopGateConfigWire>()),
        (48, 48)
    );
    assert_eq!(
        (IoCommandActionRunWire::SIZE, core::mem::size_of::<IoCommandActionRunWire>()),
        (40, 40)
    );

    let cfg = IoWorkLoopGateConfigWire {
        op: IOCGATE_OP_POST_IRQ_FILTER,
        gate_id_in: 17,
        flags: IOCGATE_FLAG_ALLOW_RECURSIVE | IOCGATE_FLAG_KERNEL_RT_PRIORITY,
        enable_state: IOCGATE_STATE_DISABLED_DRAINING,
        irq_burst_count: 512,
        reserved: 0x1122_3344,
        out_gate_id: 17,
        out_active_gates: 4,
        out_pending_irqs: 1024,
        out_coalesced_irqs: 2048,
        reserved_out: 0x0102_0304_0506_0708,
    };
    let raw48 = cfg.encode();
    assert_eq!(u32::from_le_bytes(raw48[0..4].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(raw48[4..8].try_into().unwrap()), 17);
    assert_eq!(u32::from_le_bytes(raw48[8..12].try_into().unwrap()), 0x03);
    assert_eq!(u32::from_le_bytes(raw48[12..16].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw48[16..20].try_into().unwrap()), 512);
    assert_eq!(u32::from_le_bytes(raw48[20..24].try_into().unwrap()), 0x1122_3344);
    assert_eq!(u32::from_le_bytes(raw48[24..28].try_into().unwrap()), 17);
    assert_eq!(u32::from_le_bytes(raw48[28..32].try_into().unwrap()), 4);
    assert_eq!(u32::from_le_bytes(raw48[32..36].try_into().unwrap()), 1024);
    assert_eq!(u32::from_le_bytes(raw48[36..40].try_into().unwrap()), 2048);
    assert_eq!(u64::from_le_bytes(raw48[40..48].try_into().unwrap()), 0x0102_0304_0506_0708);
    assert_eq!(IoWorkLoopGateConfigWire::decode(&raw48), Some(cfg));
    assert_eq!(IoWorkLoopGateConfigWire::decode(&raw48[..47]), None);

    let act = IoCommandActionRunWire {
        gate_id: 9,
        caller_tid: 4201,
        simulated_held_tid: 4200,
        drain_irqs: 1,
        action_tag: 0xCAFE_BABE_DEAD_BEEF,
        out_actions_executed: 33,
        out_drained_irqs: 128,
        out_deadlocks_blocked: 2,
        out_gate_state: IOCGATE_STATE_ENABLED,
    };
    let raw40 = act.encode();
    assert_eq!(u32::from_le_bytes(raw40[0..4].try_into().unwrap()), 9);
    assert_eq!(u32::from_le_bytes(raw40[4..8].try_into().unwrap()), 4201);
    assert_eq!(u32::from_le_bytes(raw40[8..12].try_into().unwrap()), 4200);
    assert_eq!(u32::from_le_bytes(raw40[12..16].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(raw40[16..24].try_into().unwrap()), 0xCAFE_BABE_DEAD_BEEF);
    assert_eq!(u32::from_le_bytes(raw40[24..28].try_into().unwrap()), 33);
    assert_eq!(u32::from_le_bytes(raw40[28..32].try_into().unwrap()), 128);
    assert_eq!(u32::from_le_bytes(raw40[32..36].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw40[36..40].try_into().unwrap()), 1);
    assert_eq!(IoCommandActionRunWire::decode(&raw40), Some(act));
    assert_eq!(IoCommandActionRunWire::decode(&raw40[..39]), None);
}

#[test]
fn test_m193_03_create_gate_flag_validation_and_kernel_rt_priority_privilege_guard() {
    let sub = IoKitWorkLoopGateSubsystem::new();

    let mut pid0 = IoWorkLoopGateConfigWire::new_create(0).encode();
    assert_eq!(sub.ioctl(0, 0, IOCGATE_IOC_CONFIG_GATE, &mut pid0), Err(Errno::Einval));
    for bad_flags in [0x04u32, 0x08, 0xFFFF_FFFC] {
        let mut bad = IoWorkLoopGateConfigWire::new_create(bad_flags).encode();
        assert_eq!(sub.ioctl(1001, 0, IOCGATE_IOC_CONFIG_GATE, &mut bad), Err(Errno::Einval));
    }
    assert_eq!(sub.perm_denials_count(), 0);

    // Unprivileged caller (euid = 501) requesting KERNEL_RT_PRIORITY -> Eperm + perm_denials++.
    let mut unpriv_rt =
        IoWorkLoopGateConfigWire::new_create(IOCGATE_FLAG_KERNEL_RT_PRIORITY).encode();
    assert_eq!(sub.ioctl(1001, 501, IOCGATE_IOC_CONFIG_GATE, &mut unpriv_rt), Err(Errno::Eperm));
    assert_eq!((sub.perm_denials_count(), sub.active_gates_count()), (1, 0));

    // Unprivileged caller creating standard gate succeeds in IOCGATE_STATE_ENABLED (1).
    let mut std_w = IoWorkLoopGateConfigWire::new_create(0).encode();
    assert_eq!(sub.ioctl(1001, 501, IOCGATE_IOC_CONFIG_GATE, &mut std_w), Ok(48));
    let out1 = IoWorkLoopGateConfigWire::decode(&std_w).unwrap();
    assert_eq!(
        (out1.out_gate_id, out1.out_active_gates, out1.out_pending_irqs, out1.out_coalesced_irqs),
        (1, 1, 0, 0)
    );
    assert_eq!(sub.gate_snapshot(1).unwrap().enable_state, IOCGATE_STATE_ENABLED);

    // Root (euid = 0) creating KERNEL_RT_PRIORITY | ALLOW_RECURSIVE gate succeeds.
    let mut root_rt = IoWorkLoopGateConfigWire::new_create(
        IOCGATE_FLAG_ALLOW_RECURSIVE | IOCGATE_FLAG_KERNEL_RT_PRIORITY,
    )
    .encode();
    assert_eq!(sub.ioctl(1, 0, IOCGATE_IOC_CONFIG_GATE, &mut root_rt), Ok(48));
    let out2 = IoWorkLoopGateConfigWire::decode(&root_rt).unwrap();
    assert_eq!((out2.out_gate_id, out2.out_active_gates), (2, 2));
}

#[test]
fn test_m193_04_set_state_ownership_validation_and_disabled_draining_ebusy_guard() {
    let sub = IoKitWorkLoopGateSubsystem::new();

    let mut create_w = IoWorkLoopGateConfigWire::new_create(0).encode();
    sub.ioctl(2001, 501, IOCGATE_IOC_CONFIG_GATE, &mut create_w).unwrap();
    let gate_id = IoWorkLoopGateConfigWire::decode(&create_w).unwrap().out_gate_id;

    for missing in [0u32, 999] {
        let mut s = IoWorkLoopGateConfigWire::new_set_state(missing, IOCGATE_STATE_ENABLED).encode();
        assert_eq!(sub.ioctl(2001, 501, IOCGATE_IOC_CONFIG_GATE, &mut s), Err(Errno::Enoent));
    }

    let mut wrong_pid =
        IoWorkLoopGateConfigWire::new_set_state(gate_id, IOCGATE_STATE_DISABLED_DRAINING).encode();
    assert_eq!(sub.ioctl(2002, 501, IOCGATE_IOC_CONFIG_GATE, &mut wrong_pid), Err(Errno::Eperm));
    assert_eq!(sub.perm_denials_count(), 1);

    for bad_state in [0u32, 3, 99] {
        let mut bad = IoWorkLoopGateConfigWire::new_set_state(gate_id, bad_state).encode();
        assert_eq!(sub.ioctl(2001, 501, IOCGATE_IOC_CONFIG_GATE, &mut bad), Err(Errno::Einval));
    }

    // Owner transitions gate to DISABLED_DRAINING (2) -> RUN_ACTION returns Ebusy before deadlock check!
    let mut drain_state =
        IoWorkLoopGateConfigWire::new_set_state(gate_id, IOCGATE_STATE_DISABLED_DRAINING).encode();
    assert_eq!(sub.ioctl(2001, 501, IOCGATE_IOC_CONFIG_GATE, &mut drain_state), Ok(48));

    let mut run_w = IoCommandActionRunWire::new_run_action(gate_id, 77, 77, 0, 0xAA).encode();
    assert_eq!(sub.ioctl(2001, 501, IOCGATE_IOC_RUN_ACTION, &mut run_w), Err(Errno::Ebusy));
    assert_eq!((sub.reentrancy_deadlocks_blocked_count(), sub.actions_serialized_count()), (0, 0));

    // Root override (PID 1, euid 0) re-enables gate -> RUN_ACTION succeeds!
    let mut reenable =
        IoWorkLoopGateConfigWire::new_set_state(gate_id, IOCGATE_STATE_ENABLED).encode();
    assert_eq!(sub.ioctl(1, 0, IOCGATE_IOC_CONFIG_GATE, &mut reenable), Ok(48));
    let mut ok_run = IoCommandActionRunWire::new_run_action(gate_id, 77, 0, 0, 0xBB).encode();
    assert_eq!(sub.ioctl(2001, 501, IOCGATE_IOC_RUN_ACTION, &mut ok_run), Ok(40));
    let run_out = IoCommandActionRunWire::decode(&ok_run).unwrap();
    assert_eq!((run_out.out_actions_executed, run_out.out_gate_state), (1, IOCGATE_STATE_ENABLED));
}

#[test]
fn test_m193_05_two_stage_interrupt_filter_accumulation_and_action_coalescing_drain() {
    let sub = IoKitWorkLoopGateSubsystem::new();

    let mut cw = IoWorkLoopGateConfigWire::new_create(0).encode();
    sub.ioctl(3001, 501, IOCGATE_IOC_CONFIG_GATE, &mut cw).unwrap();
    let gate_id = IoWorkLoopGateConfigWire::decode(&cw).unwrap().out_gate_id;

    let mut miss = IoWorkLoopGateConfigWire::new_post_irq_filter(888, 4).encode();
    assert_eq!(sub.ioctl(3001, 501, IOCGATE_IOC_CONFIG_GATE, &mut miss), Err(Errno::Enoent));
    for bad_burst in [0u32, 4097, u32::MAX] {
        let mut bad = IoWorkLoopGateConfigWire::new_post_irq_filter(gate_id, bad_burst).encode();
        assert_eq!(sub.ioctl(3001, 501, IOCGATE_IOC_CONFIG_GATE, &mut bad), Err(Errno::Einval));
    }

    // Post three primary filter bursts: 15 + 25 + 4096 = 4136 pending IRQs.
    for (burst, expected_pending) in [(15u32, 15u32), (25, 40), (4096, 4136)] {
        let mut pw = IoWorkLoopGateConfigWire::new_post_irq_filter(gate_id, burst).encode();
        assert_eq!(sub.ioctl(3002, 501, IOCGATE_IOC_CONFIG_GATE, &mut pw), Ok(48));
        let out = IoWorkLoopGateConfigWire::decode(&pw).unwrap();
        assert_eq!((out.out_pending_irqs, out.out_coalesced_irqs), (expected_pending, 0));
    }

    // drain_irqs == 0 leaves 4136 pending IRQs untouched; drain_irqs == 1 coalesces all 4136!
    let mut nodrain = IoCommandActionRunWire::new_run_action(gate_id, 501, 0, 0, 0x10).encode();
    assert_eq!(sub.ioctl(3001, 501, IOCGATE_IOC_RUN_ACTION, &mut nodrain), Ok(40));
    let nd_out = IoCommandActionRunWire::decode(&nodrain).unwrap();
    assert_eq!((nd_out.out_actions_executed, nd_out.out_drained_irqs), (1, 0));
    assert_eq!(sub.gate_snapshot(gate_id).unwrap().pending_irqs, 4136);

    let mut drain = IoCommandActionRunWire::new_run_action(gate_id, 501, 0, 1, 0x20).encode();
    assert_eq!(sub.ioctl(3001, 501, IOCGATE_IOC_RUN_ACTION, &mut drain), Ok(40));
    let d_out = IoCommandActionRunWire::decode(&drain).unwrap();
    assert_eq!((d_out.out_actions_executed, d_out.out_drained_irqs), (2, 4136));
    assert_eq!((sub.gate_snapshot(gate_id).unwrap().pending_irqs, sub.coalesced_irqs_count()), (0, 4136));

    let mut drain_empty = IoCommandActionRunWire::new_run_action(gate_id, 501, 0, 1, 0x30).encode();
    assert_eq!(sub.ioctl(3001, 501, IOCGATE_IOC_RUN_ACTION, &mut drain_empty), Ok(40));
    let de_out = IoCommandActionRunWire::decode(&drain_empty).unwrap();
    assert_eq!((de_out.out_actions_executed, de_out.out_drained_irqs), (3, 0));
}

#[test]
fn test_m193_06_reentrancy_deadlock_guard_edeadlk_vs_allow_recursive_and_cross_tid_handoff() {
    let sub = IoKitWorkLoopGateSubsystem::new();

    let mut g1_w = IoWorkLoopGateConfigWire::new_create(0).encode();
    sub.ioctl(4001, 501, IOCGATE_IOC_CONFIG_GATE, &mut g1_w).unwrap();
    let g1 = IoWorkLoopGateConfigWire::decode(&g1_w).unwrap().out_gate_id;

    let mut g2_w = IoWorkLoopGateConfigWire::new_create(IOCGATE_FLAG_ALLOW_RECURSIVE).encode();
    sub.ioctl(4001, 501, IOCGATE_IOC_CONFIG_GATE, &mut g2_w).unwrap();
    let g2 = IoWorkLoopGateConfigWire::decode(&g2_w).unwrap().out_gate_id;

    let mut post_g1 = IoWorkLoopGateConfigWire::new_post_irq_filter(g1, 12).encode();
    sub.ioctl(4001, 501, IOCGATE_IOC_CONFIG_GATE, &mut post_g1).unwrap();

    // Non-recursive self-reentrancy (caller_tid == simulated_held_tid == 900) -> Errno::Edeadlk!
    let mut self_lock = IoCommandActionRunWire::new_run_action(g1, 900, 900, 1, 0xDEAD).encode();
    assert_eq!(sub.ioctl(4001, 501, IOCGATE_IOC_RUN_ACTION, &mut self_lock), Err(Errno::Edeadlk));
    assert_eq!((sub.reentrancy_deadlocks_blocked_count(), sub.actions_serialized_count()), (1, 0));
    assert_eq!(sub.gate_snapshot(g1).unwrap().pending_irqs, 12);

    // Cross-thread acquisition on g1 (caller_tid = 901 != simulated_held_tid = 900) -> succeeds & drains 12!
    let mut cross_tid = IoCommandActionRunWire::new_run_action(g1, 901, 900, 1, 0xBEEF).encode();
    assert_eq!(sub.ioctl(4001, 501, IOCGATE_IOC_RUN_ACTION, &mut cross_tid), Ok(40));
    let ct_out = IoCommandActionRunWire::decode(&cross_tid).unwrap();
    assert_eq!(
        (ct_out.out_actions_executed, ct_out.out_drained_irqs, ct_out.out_deadlocks_blocked),
        (1, 12, 1)
    );

    // Recursive self-reentrancy on g2 (ALLOW_RECURSIVE) -> succeeds!
    let mut rec_ok = IoCommandActionRunWire::new_run_action(g2, 900, 900, 0, 0xCAFE).encode();
    assert_eq!(sub.ioctl(4001, 501, IOCGATE_IOC_RUN_ACTION, &mut rec_ok), Ok(40));
    let rec_out = IoCommandActionRunWire::decode(&rec_ok).unwrap();
    assert_eq!((rec_out.out_actions_executed, rec_out.out_deadlocks_blocked), (2, 1));
}

#[test]
fn test_m193_07_max_32_gates_enomem_cap_destroy_ownership_and_slot_reuse() {
    let sub = IoKitWorkLoopGateSubsystem::new();

    for i in 0..IOCGATE_MAX_GATES {
        let mut w = IoWorkLoopGateConfigWire::new_create(0).encode();
        assert_eq!(sub.ioctl(5001, 501, IOCGATE_IOC_CONFIG_GATE, &mut w), Ok(48));
        assert_eq!(IoWorkLoopGateConfigWire::decode(&w).unwrap().out_active_gates, (i as u32) + 1);
    }
    assert_eq!(sub.active_gates_count(), 32);

    let mut extra = IoWorkLoopGateConfigWire::new_create(0).encode();
    assert_eq!(sub.ioctl(5001, 501, IOCGATE_IOC_CONFIG_GATE, &mut extra), Err(Errno::Enomem));

    let mut d_miss = IoWorkLoopGateConfigWire::new_destroy(999).encode();
    assert_eq!(sub.ioctl(5001, 501, IOCGATE_IOC_CONFIG_GATE, &mut d_miss), Err(Errno::Enoent));
    let mut d_unpriv = IoWorkLoopGateConfigWire::new_destroy(1).encode();
    assert_eq!(sub.ioctl(5999, 501, IOCGATE_IOC_CONFIG_GATE, &mut d_unpriv), Err(Errno::Eperm));
    assert_eq!(sub.perm_denials_count(), 1);

    let mut d_own = IoWorkLoopGateConfigWire::new_destroy(5).encode();
    assert_eq!(sub.ioctl(5001, 501, IOCGATE_IOC_CONFIG_GATE, &mut d_own), Ok(48));
    assert_eq!(IoWorkLoopGateConfigWire::decode(&d_own).unwrap().out_active_gates, 31);

    let mut d_root = IoWorkLoopGateConfigWire::new_destroy(6).encode();
    assert_eq!(sub.ioctl(1, 0, IOCGATE_IOC_CONFIG_GATE, &mut d_root), Ok(48));
    assert_eq!(sub.active_gates_count(), 30);

    let mut reuse = IoWorkLoopGateConfigWire::new_create(0).encode();
    assert_eq!(sub.ioctl(5002, 501, IOCGATE_IOC_CONFIG_GATE, &mut reuse), Ok(48));
    assert_eq!(sub.active_gates_count(), 31);
}

#[test]
fn test_m193_08_on_process_exit_reaps_only_exiting_pid_gates() {
    let sub = IoKitWorkLoopGateSubsystem::new();

    for pid in [6001u32, 6002, 6002, 6003] {
        let mut w = IoWorkLoopGateConfigWire::new_create(0).encode();
        sub.ioctl(pid, 501, IOCGATE_IOC_CONFIG_GATE, &mut w).unwrap();
    }
    assert_eq!(sub.active_gates_count(), 4);

    sub.on_process_exit(0);
    assert_eq!(sub.active_gates_count(), 4);

    sub.on_process_exit(6002);
    assert_eq!(sub.active_gates_count(), 2);
    let owners: Vec<u32> = sub.snapshot_all_gates().into_iter().map(|g| g.owner_pid).collect();
    assert_eq!(owners, vec![6001, 6003]);
}

#[test]
fn test_m193_09_malformed_ioctls_short_buffers_unknown_cmds_and_invalid_run_args() {
    let sub = IoKitWorkLoopGateSubsystem::new();

    assert_eq!(sub.ioctl(700, 0, 0xDEAD_BEEF, &mut [0u8; 64]), Err(Errno::Enotty));
    assert_eq!(sub.ioctl(700, 0, IOCGATE_IOC_CONFIG_GATE, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(700, 0, IOCGATE_IOC_RUN_ACTION, &mut [0u8; 39]), Err(Errno::Einval));

    for bad_op in [0u32, 5, 99] {
        let mut w = IoWorkLoopGateConfigWire { op: bad_op, ..IoWorkLoopGateConfigWire::zeroed() }
            .encode();
        assert_eq!(sub.ioctl(700, 0, IOCGATE_IOC_CONFIG_GATE, &mut w), Err(Errno::Einval));
    }

    let mut cw = IoWorkLoopGateConfigWire::new_create(0).encode();
    sub.ioctl(700, 501, IOCGATE_IOC_CONFIG_GATE, &mut cw).unwrap();
    let gid = IoWorkLoopGateConfigWire::decode(&cw).unwrap().out_gate_id;

    let mut tid0 = IoCommandActionRunWire::new_run_action(gid, 0, 0, 0, 1).encode();
    assert_eq!(sub.ioctl(700, 501, IOCGATE_IOC_RUN_ACTION, &mut tid0), Err(Errno::Einval));
    let mut drain2 = IoCommandActionRunWire::new_run_action(gid, 10, 0, 2, 1).encode();
    assert_eq!(sub.ioctl(700, 501, IOCGATE_IOC_RUN_ACTION, &mut drain2), Err(Errno::Einval));
    for missing_gid in [0u32, 404] {
        let mut miss = IoCommandActionRunWire::new_run_action(missing_gid, 10, 0, 0, 1).encode();
        assert_eq!(sub.ioctl(700, 501, IOCGATE_IOC_RUN_ACTION, &mut miss), Err(Errno::Enoent));
    }
}

#[test]
fn test_m193_10_dev_iocommandgate_user_va_ioctl_read_at_poll_readiness_and_exact_sysctl_summary() {
    let sub = IoKitWorkLoopGateSubsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(19301, 0, Arc::clone(&vfs), false);
    let app_proc = BsdProcess::spawn_new(19302, 501, Arc::clone(&vfs), false);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6500_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let app_va = app_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6500_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_iocommandgate(IOCGATE_IOC_CONFIG_GATE, 0, &root_proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_iocommandgate(0xCAFE_0000, root_va, &root_proc), Err(Errno::Enotty));

    // App fails unprivileged KERNEL_RT_PRIORITY gate creation -> Eperm (perm_denials = 1).
    let deny_rt = IoWorkLoopGateConfigWire::new_create(IOCGATE_FLAG_KERNEL_RT_PRIORITY);
    app_proc.task.vm.lock().write_user_bytes(app_va, &deny_rt.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iocommandgate(IOCGATE_IOC_CONFIG_GATE, app_va, &app_proc), Err(Errno::Eperm));

    // Root creates KERNEL_RT_PRIORITY gate (active_gates = 1).
    root_proc.task.vm.lock().write_user_bytes(root_va, &deny_rt.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iocommandgate(IOCGATE_IOC_CONFIG_GATE, root_va, &root_proc), Ok(0));
    let created = IoWorkLoopGateConfigWire::decode(
        &root_proc.task.vm.lock().read_user_bytes(root_va, IOWORKLOOP_CONFIG_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(created.out_gate_id, 1);

    // Post 64 primary filter IRQs, trigger 1 reentrancy Edeadlk, then execute serialized drain of 64.
    let post_req = IoWorkLoopGateConfigWire::new_post_irq_filter(1, 64);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x80, &post_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iocommandgate(IOCGATE_IOC_CONFIG_GATE, app_va + 0x80, &app_proc), Ok(0));

    let deadlk_req = IoCommandActionRunWire::new_run_action(1, 333, 333, 1, 0x1111);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x100, &deadlk_req.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_iocommandgate(IOCGATE_IOC_RUN_ACTION, app_va + 0x100, &app_proc),
        Err(Errno::Edeadlk)
    );

    let run_req = IoCommandActionRunWire::new_run_action(1, 334, 0, 1, 0x2222);
    app_proc.task.vm.lock().write_user_bytes(app_va + 0x180, &run_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_iocommandgate(IOCGATE_IOC_RUN_ACTION, app_va + 0x180, &app_proc), Ok(0));
    let run_resp = IoCommandActionRunWire::decode(
        &app_proc.task.vm.lock().read_user_bytes(app_va + 0x180, IOCOMMAND_ACTION_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (
            run_resp.out_actions_executed,
            run_resp.out_drained_irqs,
            run_resp.out_deadlocks_blocked,
            run_resp.out_gate_state,
        ),
        (1, 64, 1, IOCGATE_STATE_ENABLED)
    );

    let expected_summary =
        "active_gates=1 actions_serialized=1 coalesced_irqs=64 reentrancy_deadlocks_blocked=1 perm_denials=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(DEV_IOCOMMANDGATE_PATH));
    assert!(sub.format_status().contains(expected_summary));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], sub.format_status().as_bytes());
    let mut slice_buf = [0u8; 24];
    let n_slice = sub.read_at(5, &mut slice_buf).unwrap();
    assert_eq!(&slice_buf[..n_slice], &sub.format_status().as_bytes()[5..5 + n_slice]);
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n + 16, &mut rbuf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));
}

#[test]
fn test_m193_11_global_static_and_multithreaded_irq_coalescing_serialization() {
    GLOBAL_IOKIT_WORKLOOP_GATE.reset_for_test();
    assert_eq!(
        GLOBAL_IOKIT_WORKLOOP_GATE.format_sysctl_summary(),
        "active_gates=0 actions_serialized=0 coalesced_irqs=0 reentrancy_deadlocks_blocked=0 perm_denials=0"
    );

    let mut cw = IoWorkLoopGateConfigWire::new_create(IOCGATE_FLAG_ALLOW_RECURSIVE).encode();
    GLOBAL_IOKIT_WORKLOOP_GATE.ioctl(9300, 501, IOCGATE_IOC_CONFIG_GATE, &mut cw).unwrap();
    let gid = IoWorkLoopGateConfigWire::decode(&cw).unwrap().out_gate_id;
    assert_eq!(GLOBAL_IOKIT_WORKLOOP_GATE.gate_snapshot(0), None);
    assert_eq!(GLOBAL_IOKIT_WORKLOOP_GATE.gate_snapshot(gid).unwrap().owner_pid, 9300);
    GLOBAL_IOKIT_WORKLOOP_GATE.reset_for_test();

    let shared = Arc::new(IoKitWorkLoopGateSubsystem::new());
    let mut base_w = IoWorkLoopGateConfigWire::new_create(0).encode();
    shared.ioctl(8800, 0, IOCGATE_IOC_CONFIG_GATE, &mut base_w).unwrap();
    let shared_gid = IoWorkLoopGateConfigWire::decode(&base_w).unwrap().out_gate_id;

    let mut handles = Vec::new();
    for t in 0..4u32 {
        let s = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for step in 0..25u32 {
                let mut post = IoWorkLoopGateConfigWire::new_post_irq_filter(shared_gid, 4).encode();
                s.ioctl(8800, 0, IOCGATE_IOC_CONFIG_GATE, &mut post).unwrap();
                let mut run = IoCommandActionRunWire::new_run_action(
                    shared_gid,
                    100 + t,
                    0,
                    1,
                    (t as u64) * 100 + (step as u64),
                )
                .encode();
                s.ioctl(8800, 0, IOCGATE_IOC_RUN_ACTION, &mut run).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let snap = shared.state_snapshot();
    assert_eq!(
        (snap.active_gates, snap.actions_serialized, snap.coalesced_irqs, snap.pending_irqs_total),
        (1, 100, 400, 0)
    );
}
