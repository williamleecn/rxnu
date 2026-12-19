#![forbid(unsafe_code)]

//! Stage M193 (`v37.3.0`, Phase XXXIX) — External Host Integration Tests for Darwin 24.2 IOKit
//! `IOWorkLoop` & `IOCommandGate` Single-Owner Serialized Action Executor,
//! `IOInterruptEventSource` Two-Stage Filter/Action Coalescing & Reentrancy Deadlock Guard
//! (`/dev/iocommandgate`, `IoKitWorkLoopGateSubsystem`, `GLOBAL_IOKIT_WORKLOOP_GATE`,
//! `IoWorkLoopGateConfigWire` `48B`, `IoCommandActionRunWire` `40B`, and `sysctl [1, 274]`
//! `kern.iokit_workloop_gate_summary`).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_workloop_gate::*;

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
