#![forbid(unsafe_code)]

//! Stage M125 (`v24.0.0` Major Architecture GA) — External Host Integration Tests for
//! `Darwin24ParitySubsystem` Mach Port Guard, `EXC_GUARD` Ring, 4x4 `TASK_FLAVOR_*` Matrix, and
//! Continuous Time Calibration (Part 1: `01..06`).

use rxnu_bsd::darwin24_parity::{
    max_allowed_op_for_task_flavor, Darwin24ParitySubsystem, MachPortGuardEntry,
    MachPortGuardExcRecord, GUARD_TYPE_MACH_PORT, KERN_DARWIN24_PARITY_SUMMARY_OID,
    KERN_PORT_GUARD_MISMATCH, KERN_PORT_GUARD_VIOLATION, KERN_TASK_CAP_DENIED, KGUARD_EXC_DESTROY,
    KGUARD_EXC_IMMOVABLE, KGUARD_EXC_INVALID_VALUE, KGUARD_EXC_MOD_REFS, MACH_TRAP_PORT_GUARD_RAW,
    MACH_TRAP_PORT_UNGUARD_RAW, MPG_IMMOVABLE_RECEIVE, MPG_NONE, MPG_STRICT, MPG_VALID_FLAGS_MASK,
    RXNU_V24_BSD_SYSCALL_PARITY, RXNU_V24_MILESTONE_COUNT, RXNU_V24_RELEASE_TAG,
    RXNU_V24_VTD_DOMAINS, TASK_CAP_OP_CONTROL_MUTATE, TASK_CAP_OP_INSPECT, TASK_CAP_OP_NAME_ONLY,
    TASK_CAP_OP_VM_READ, TASK_FLAVOR_CONTROL, TASK_FLAVOR_INSPECT, TASK_FLAVOR_NAME,
    TASK_FLAVOR_READ,
};
use rxnu_mach::{KernReturn, MACH_PORT_DEAD, MACH_PORT_NULL};

#[test]
fn test_m125_01_v24_ga_constants_and_mach_port_guard_flags() {
    assert_eq!(MACH_TRAP_PORT_GUARD_RAW, 0x0100_0029);
    assert_eq!(MACH_TRAP_PORT_UNGUARD_RAW, 0x0100_002A);
    assert_eq!(KERN_DARWIN24_PARITY_SUMMARY_OID, 206);
    assert_eq!(RXNU_V24_RELEASE_TAG, "v24.0.0");
    assert_eq!(RXNU_V24_MILESTONE_COUNT, 125);
    assert_eq!(RXNU_V24_VTD_DOMAINS, 25);
    assert_eq!(RXNU_V24_BSD_SYSCALL_PARITY, 455);
    assert_eq!((MPG_NONE, MPG_STRICT, MPG_IMMOVABLE_RECEIVE, MPG_VALID_FLAGS_MASK), (0, 1, 2, 3));
    assert_eq!(GUARD_TYPE_MACH_PORT, 1);
    assert_eq!(
        (KGUARD_EXC_DESTROY, KGUARD_EXC_MOD_REFS, KGUARD_EXC_INVALID_VALUE, KGUARD_EXC_IMMOVABLE),
        (1, 2, 4, 64)
    );
    assert_eq!(
        (TASK_FLAVOR_CONTROL, TASK_FLAVOR_READ, TASK_FLAVOR_INSPECT, TASK_FLAVOR_NAME),
        (0, 1, 2, 3)
    );
    assert_eq!(
        (
            TASK_CAP_OP_NAME_ONLY,
            TASK_CAP_OP_INSPECT,
            TASK_CAP_OP_VM_READ,
            TASK_CAP_OP_CONTROL_MUTATE,
        ),
        (0, 1, 2, 3)
    );
}

#[test]
fn test_m125_02_guard_and_unguard_port_raw_lifecycle_and_validation() {
    let sub = Darwin24ParitySubsystem::new();
    let (pid, port, ctx) = (12502u32, 0x1103u32, 0xCAFE_BABE_1234_5678u64);

    assert_eq!(sub.guard_port_raw(pid, MACH_PORT_NULL, ctx, true, false), Err(KernReturn::InvalidArgument));
    assert_eq!(sub.guard_port_raw(pid, MACH_PORT_DEAD, ctx, true, false), Err(KernReturn::InvalidArgument));
    assert_eq!(sub.guard_port_raw(pid, port, 0, true, false), Err(KernReturn::InvalidArgument));
    assert_eq!(sub.unguard_port_raw(pid, port, ctx), Err(KernReturn::InvalidRight));

    assert_eq!(sub.guard_port_raw(pid, port, ctx, true, true), Ok(()));
    assert_eq!(sub.guarded_ports_count(), 1);
    assert_eq!(sub.guard_ops_count(), 1);
    assert_eq!(
        sub.guard_entry_for_port(pid, port),
        Some(MachPortGuardEntry {
            context: ctx,
            flags: MPG_STRICT | MPG_IMMOVABLE_RECEIVE,
        })
    );

    // Re-guarding an already guarded `(pid, port)` is rejected with `InvalidArgument`.
    assert_eq!(sub.guard_port_raw(pid, port, ctx ^ 1, true, false), Err(KernReturn::InvalidArgument));

    assert_eq!(sub.unguard_port_raw(pid, port, ctx), Ok(()));
    assert_eq!(sub.guard_entry_for_port(pid, port), None);
    assert_eq!(sub.guarded_ports_count(), 0);
    assert_eq!(sub.unguard_ops_count(), 1);
}

#[test]
fn test_m125_03_mismatched_context_exc_guard_invalid_value_and_forensic_ring() {
    let sub = Darwin24ParitySubsystem::new();
    let (pid, port) = (12503u32, 0x2207u32);
    let (good_ctx, wrong_ctx) = (0xABCD_EF01_2345_6789u64, 0xDEAD_0000_BEEF_1111u64);

    assert_eq!(sub.latest_guard_exception(pid), None);
    sub.guard_port_raw(pid, port, good_ctx, true, true).unwrap();

    assert_eq!(sub.unguard_port_raw(pid, port, wrong_ctx), Err(KERN_PORT_GUARD_MISMATCH));
    assert_eq!(sub.guard_violations_count(), 1);
    assert_eq!(
        sub.latest_guard_exception(pid),
        Some(MachPortGuardExcRecord {
            pid,
            port_name: port,
            exc_flavor: KGUARD_EXC_INVALID_VALUE,
            attempted_ctx: wrong_ctx,
        })
    );
    // Guard entry stays armed after a failed unguard attempt.
    assert!(sub.guard_entry_for_port(pid, port).is_some());

    assert_eq!(sub.unguard_port_raw(pid, port, good_ctx), Ok(()));
    assert_eq!(sub.guard_entry_for_port(pid, port), None);
}

#[test]
fn test_m125_04_check_port_destroy_or_move_raw_strict_and_immovable_exc_guard() {
    let sub = Darwin24ParitySubsystem::new();
    let (pid, p_free, p_strict, p_immov, p_both) = (12504u32, 0x10u32, 0x20u32, 0x30u32, 0x40u32);

    assert_eq!(sub.check_port_destroy_or_move_raw(pid, p_free, false), Ok(()));
    assert_eq!(sub.check_port_destroy_or_move_raw(pid, p_free, true), Ok(()));

    sub.guard_port_raw(pid, p_strict, 0x1111, true, false).unwrap();
    assert_eq!(sub.check_port_destroy_or_move_raw(pid, p_strict, true), Ok(()));
    assert_eq!(sub.check_port_destroy_or_move_raw(pid, p_strict, false), Err(KERN_PORT_GUARD_VIOLATION));
    assert_eq!(
        sub.latest_guard_exception(pid),
        Some(MachPortGuardExcRecord {
            pid,
            port_name: p_strict,
            exc_flavor: KGUARD_EXC_DESTROY,
            attempted_ctx: 0,
        })
    );

    sub.guard_port_raw(pid, p_immov, 0x2222, false, true).unwrap();
    assert_eq!(sub.check_port_destroy_or_move_raw(pid, p_immov, false), Ok(()));
    assert_eq!(sub.check_port_destroy_or_move_raw(pid, p_immov, true), Err(KERN_PORT_GUARD_VIOLATION));
    assert_eq!(
        sub.latest_guard_exception(pid),
        Some(MachPortGuardExcRecord {
            pid,
            port_name: p_immov,
            exc_flavor: KGUARD_EXC_IMMOVABLE,
            attempted_ctx: 0,
        })
    );

    sub.guard_port_raw(pid, p_both, 0x3333, true, true).unwrap();
    assert_eq!(sub.check_port_destroy_or_move_raw(pid, p_both, false), Err(KERN_PORT_GUARD_VIOLATION));
    assert_eq!(sub.latest_guard_exception(pid).unwrap().exc_flavor, KGUARD_EXC_DESTROY);
    assert_eq!(sub.check_port_destroy_or_move_raw(pid, p_both, true), Err(KERN_PORT_GUARD_VIOLATION));
    assert_eq!(sub.latest_guard_exception(pid).unwrap().exc_flavor, KGUARD_EXC_IMMOVABLE);
    assert_eq!(sub.guard_violations_count(), 4);
}

#[test]
fn test_m125_05_check_task_flavor_capability_raw_full_4x4_matrix() {
    let sub = Darwin24ParitySubsystem::new();

    let matrix = [
        (TASK_FLAVOR_CONTROL, TASK_CAP_OP_CONTROL_MUTATE),
        (TASK_FLAVOR_READ, TASK_CAP_OP_VM_READ),
        (TASK_FLAVOR_INSPECT, TASK_CAP_OP_INSPECT),
        (TASK_FLAVOR_NAME, TASK_CAP_OP_NAME_ONLY),
    ];

    for (flavor, expected_max) in matrix {
        assert_eq!(max_allowed_op_for_task_flavor(flavor), Some(expected_max));
        for op in [
            TASK_CAP_OP_NAME_ONLY,
            TASK_CAP_OP_INSPECT,
            TASK_CAP_OP_VM_READ,
            TASK_CAP_OP_CONTROL_MUTATE,
        ] {
            let res = sub.check_task_flavor_capability_raw(flavor, op);
            if op <= expected_max {
                assert_eq!(res, Ok(()), "flavor={flavor} should permit op={op}");
            } else {
                assert_eq!(res, Err(KERN_TASK_CAP_DENIED), "flavor={flavor} must deny op={op}");
            }
        }
    }
    assert_eq!(max_allowed_op_for_task_flavor(4), None);
    assert_eq!((sub.cap_checks_count(), sub.cap_denials_count()), (10, 6));

    // Out-of-range flavors or capability tiers fail with `InvalidArgument` without altering counters.
    assert_eq!(sub.check_task_flavor_capability_raw(4, TASK_CAP_OP_NAME_ONLY), Err(KernReturn::InvalidArgument));
    assert_eq!(sub.check_task_flavor_capability_raw(TASK_FLAVOR_CONTROL, 4), Err(KernReturn::InvalidArgument));
    assert_eq!((sub.cap_checks_count(), sub.cap_denials_count()), (10, 6));
}

#[test]
fn test_m125_06_calibrate_continuous_time_raw_accumulation() {
    let sub = Darwin24ParitySubsystem::new();
    assert_eq!((sub.total_sleep_delta_ns(), sub.commpage_syncs_count()), (0, 0));

    let t1 = sub.calibrate_continuous_time_raw(50_000_000, 1_000_000_000);
    assert_eq!(t1, 1_050_000_000);
    assert_eq!((sub.total_sleep_delta_ns(), sub.commpage_syncs_count()), (50_000_000, 1));

    let t2 = sub.calibrate_continuous_time_raw(25_000_000, 2_000_000_000);
    assert_eq!(t2, 2_075_000_000);
    assert_eq!((sub.total_sleep_delta_ns(), sub.commpage_syncs_count()), (75_000_000, 2));
}
