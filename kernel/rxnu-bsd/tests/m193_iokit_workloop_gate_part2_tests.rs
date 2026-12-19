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
