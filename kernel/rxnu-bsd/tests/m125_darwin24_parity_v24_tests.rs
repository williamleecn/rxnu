//! Stage M125 (`v24.0.0` Major Architecture GA — 125th Milestone & 25 Intel VT-d IOMMU Domains) —
//! External Host Integration Tests for `Darwin24ParitySubsystem` (`Trap -41` / `Trap -42` Mach
//! Port Guard `MPG_STRICT` & `MPG_IMMOVABLE_RECEIVE`, `EXC_GUARD` Forensic Ring, Full 4x4
//! `TASK_FLAVOR_*` Capability Matrix, `Commpage v14` Continuous Time Calibration, `sysctl [1, 206]`
//! `release=v24.0.0 milestones=125 vtd_domains=25 xnu_bsd_syscalls=455/455`), and End-to-End
//! `Phase25Hub` (`M121..M125`) Integration & Atomic `on_process_exit` Teardown.

#![forbid(unsafe_code)]

use std::sync::Arc;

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
use rxnu_bsd::kctl_utun::{
    CtlInfoWire, KCTL_ID_UTUN_CONTROL, KCTL_NAME_UTUN_CONTROL, UTUN_AF_INET_HDR,
};
use rxnu_bsd::mach_policy_pset::{TASK_CATEGORY_POLICY, TASK_FOREGROUND_APPLICATION, TASK_POLICY_STATE};
use rxnu_bsd::mach_vm_purgable::{
    VM_PURGABLE_EMPTY, VM_PURGABLE_NONVOLATILE, VM_PURGABLE_PURGE_ALL, VM_PURGABLE_SET_STATE,
    VM_PURGABLE_VOLATILE,
};
use rxnu_bsd::pci_ohci::OHCI_RH_PORT_POWERED_CONNECTED;
use rxnu_bsd::phase25_hub::Phase25Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::vm::VmProt;
use rxnu_mach::{KernReturn, MACH_PORT_DEAD, MACH_PORT_NULL};

fn mach_trap_frame(raw_rax: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax,
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0200,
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

#[test]
fn test_m125_07_handle_trap_port_guard_and_unguard_trapframes() {
    let sub = Darwin24ParitySubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(12570, 0, Arc::clone(&vfs), false);
    let task_self = proc.task_self_port.raw() as u64;
    let recv_port = proc.task.ipc.lock().allocate_receive_port();
    let port_raw = recv_port.raw() as u64;
    let guard_ctx = 0x7788_99AA_BBCC_DDEEu64;

    assert_eq!(
        sub.handle_trap_port_guard(
            &proc,
            &mach_trap_frame(MACH_TRAP_PORT_GUARD_RAW, MACH_PORT_DEAD as u64, port_raw, guard_ctx, 1)
        ),
        KernReturn::InvalidTask.code() as i64
    );
    assert_eq!(
        sub.handle_trap_port_guard(
            &proc,
            &mach_trap_frame(MACH_TRAP_PORT_GUARD_RAW, task_self, port_raw, 0, 1)
        ),
        KernReturn::InvalidArgument.code() as i64
    );

    assert_eq!(
        sub.handle_trap_port_guard(
            &proc,
            &mach_trap_frame(MACH_TRAP_PORT_GUARD_RAW, task_self, port_raw, guard_ctx, 1)
        ),
        KernReturn::Success.code() as i64
    );
    let port_obj = proc.task.ipc.lock().lookup_receive_or_send(recv_port).unwrap();
    assert_eq!(port_obj.context(), guard_ctx);

    // Wrong guard triggers `KGUARD_EXC_INVALID_VALUE` and returns `KERN_INVALID_VALUE`.
    assert_eq!(
        sub.handle_trap_port_unguard(
            &proc,
            &mach_trap_frame(MACH_TRAP_PORT_UNGUARD_RAW, task_self, port_raw, guard_ctx ^ 0xFF, 0)
        ),
        KernReturn::InvalidValue.code() as i64
    );
    assert_eq!(sub.guard_violations_count(), 1);

    assert_eq!(
        sub.handle_trap_port_unguard(
            &proc,
            &mach_trap_frame(MACH_TRAP_PORT_UNGUARD_RAW, task_self, port_raw, guard_ctx, 0)
        ),
        KernReturn::Success.code() as i64
    );
    assert_eq!(port_obj.context(), 0);
    assert_eq!(sub.guarded_ports_count(), 0);
}

#[test]
fn test_m125_08_darwin24_on_process_exit_and_format_summary_v24_telemetry() {
    let sub = Darwin24ParitySubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "release=v24.0.0 milestones=125 vtd_domains=25 xnu_bsd_syscalls=455/455 guarded_ports=0 guard_ops=0 unguard_ops=0 guard_violations=0 cap_denials=0 commpage_syncs=0"
    );

    let (pid_exit, pid_keep) = (12580u32, 12581u32);
    sub.guard_port_raw(pid_exit, 0x101, 0xAAAA, true, true).unwrap();
    sub.guard_port_raw(pid_keep, 0x202, 0xBBBB, true, false).unwrap();
    assert_eq!(sub.unguard_port_raw(pid_keep, 0x202, 0x9999), Err(KERN_PORT_GUARD_MISMATCH));
    assert_eq!(sub.unguard_port_raw(pid_keep, 0x202, 0xBBBB), Ok(()));
    assert_eq!(
        sub.check_task_flavor_capability_raw(TASK_FLAVOR_INSPECT, TASK_CAP_OP_VM_READ),
        Err(KERN_TASK_CAP_DENIED)
    );
    assert_eq!(sub.calibrate_continuous_time_raw(10_000, 90_000), 100_000);

    let expected =
        "release=v24.0.0 milestones=125 vtd_domains=25 xnu_bsd_syscalls=455/455 guarded_ports=1 guard_ops=2 unguard_ops=1 guard_violations=1 cap_denials=1 commpage_syncs=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    sub.on_process_exit(pid_exit);
    assert_eq!(sub.guard_entry_for_port(pid_exit, 0x101), None);
    assert_eq!(sub.guarded_ports_count(), 0);
}

#[test]
fn test_m125_09_phase25_hub_end_to_end_m121_through_m125_integration() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(12590, 0, Arc::clone(&vfs), false);
    let pid = proc.pid;
    let hub = Phase25Hub::new();

    // 1. Stage M121 `mach_vm_purgable`: 4-state purgeable lifecycle + `mach_vm_copy_for_proc`.
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5000_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    proc.task.vm.lock().write_user_bytes(va, b"PHASE25_MACH_VM!").unwrap();
    hub.mach_vm_purgable.mach_vm_copy_for_proc(&proc, va, 16, va + 4096).unwrap();
    let copied = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 4096, 16).unwrap()
    };
    assert_eq!(copied.as_slice(), b"PHASE25_MACH_VM!");
    assert_eq!(
        hub.mach_vm_purgable
            .purgable_control_raw(0, pid, va, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE, 2),
        Ok(VM_PURGABLE_NONVOLATILE)
    );
    assert_eq!(
        hub.mach_vm_purgable.purgable_control_raw(0, pid, 0, VM_PURGABLE_PURGE_ALL, 0, 0),
        Ok(0)
    );
    assert_eq!(
        hub.mach_vm_purgable
            .purgable_control_raw(0, pid, va, VM_PURGABLE_SET_STATE, VM_PURGABLE_NONVOLATILE, 2),
        Ok(VM_PURGABLE_EMPTY)
    );

    // 2. Stage M122 `mach_policy_pset`: task QoS/category policy & processor-set flavor check.
    hub.mach_policy_pset
        .set_task_policy_raw(pid, TASK_CATEGORY_POLICY, &[TASK_FOREGROUND_APPLICATION])
        .unwrap();
    assert_eq!(
        hub.mach_policy_pset.get_task_policy_raw(pid, TASK_POLICY_STATE, false),
        Ok(vec![TASK_FOREGROUND_APPLICATION, 0, 0, 0])
    );
    assert_eq!(
        hub.mach_policy_pset.validate_pset_flavor_raw(true, TASK_FLAVOR_INSPECT),
        Ok(TASK_FLAVOR_INSPECT)
    );

    // 3. Stage M123 `kctl_utun`: `CTLIOCGINFO` resolution + `utun0` IPv4 packet roundtrip.
    let ctl = hub
        .kctl_utun
        .resolve_ctl_info_raw(CtlInfoWire::from_name(KCTL_NAME_UTUN_CONTROL))
        .unwrap();
    assert_eq!(ctl.ctl_id, KCTL_ID_UTUN_CONTROL);
    assert_eq!(hub.kctl_utun.connect_utun_session_raw(0, pid, 1, 0), Ok((1, String::from("utun0"))));
    let mut pkt = UTUN_AF_INET_HDR.to_be_bytes().to_vec();
    pkt.extend_from_slice(b"PHASE25_UTUN0_L3");
    assert_eq!(hub.kctl_utun.inject_utun_packet_raw(pid, 1, &pkt), Ok(20));
    let mut rx = [0u8; 32];
    assert_eq!(hub.kctl_utun.dequeue_utun_packet_raw(pid, 1, &mut rx), Ok(20));
    assert_eq!(&rx[..20], pkt.as_slice());

    // 4. Stage M124 `pci_ohci`: VT-d Domain `25` Apple OHCI `106b:003f` & 18B USB 1.1 descriptor.
    hub.pci_ohci.attach_pci_presence(true, 0x10, 3, 0x01, 25);
    let hc = hub.pci_ohci.query_hc_info_raw();
    assert_eq!((hc.vendor_id, hc.device_id, hc.vtd_domain), (0x106B, 0x003F, 25));
    assert_eq!(hub.pci_ohci.query_port_status_raw(0), Ok(OHCI_RH_PORT_POWERED_CONNECTED));
    let desc = hub.pci_ohci.get_device_descriptor_raw(0).unwrap();
    assert_eq!((desc[0], desc[1]), (18, 1));
    assert_eq!(hub.pci_ohci.telemetry_sequence() % 2, 0);

    // 5. Stage M125 `darwin24_parity`: Mach Port Guard, 4-tier capability check, & `v24.0.0` GA summary.
    hub.darwin24_parity.guard_port_raw(pid, 0x333, 0x2400_0125, true, true).unwrap();
    assert_eq!(
        hub.darwin24_parity
            .check_task_flavor_capability_raw(TASK_FLAVOR_CONTROL, TASK_CAP_OP_CONTROL_MUTATE),
        Ok(())
    );
    assert_eq!(hub.darwin24_parity.calibrate_continuous_time_raw(5_000, 10_000), 15_000);
    assert!(hub
        .darwin24_parity
        .format_summary()
        .contains("release=v24.0.0 milestones=125 vtd_domains=25 xnu_bsd_syscalls=455/455"));
}

#[test]
fn test_m125_10_phase25_hub_atomic_on_process_exit_purges_all_per_pid_state() {
    let hub = Phase25Hub::new();
    let (pid_e, pid_k) = (12595u32, 12596u32);

    hub.mach_vm_purgable
        .purgable_control_raw(0, pid_e, 0x6000_0000, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE, 4)
        .unwrap();
    hub.mach_vm_purgable
        .purgable_control_raw(0, pid_k, 0x6100_0000, VM_PURGABLE_SET_STATE, VM_PURGABLE_VOLATILE, 2)
        .unwrap();

    hub.mach_policy_pset
        .set_task_policy_raw(pid_e, TASK_CATEGORY_POLICY, &[TASK_FOREGROUND_APPLICATION])
        .unwrap();
    hub.mach_policy_pset
        .set_task_policy_raw(pid_k, TASK_CATEGORY_POLICY, &[TASK_FOREGROUND_APPLICATION])
        .unwrap();

    hub.kctl_utun.connect_utun_session_raw(0, pid_e, 10, 0).unwrap();
    hub.kctl_utun.connect_utun_session_raw(0, pid_k, 20, 0).unwrap();

    hub.darwin24_parity.guard_port_raw(pid_e, 0x501, 0xEEEE, true, true).unwrap();
    hub.darwin24_parity.guard_port_raw(pid_k, 0x502, 0xFFFF, true, false).unwrap();

    hub.on_process_exit(pid_e);

    assert_eq!(hub.mach_vm_purgable.tracked_regions_count(), 1);
    assert_eq!(hub.mach_vm_purgable.lookup_region_state(pid_e, 0x6000_0000), VM_PURGABLE_NONVOLATILE);
    assert_eq!(hub.mach_policy_pset.active_policies_count(), 1);
    assert_eq!(hub.mach_policy_pset.policy_record_for_pid(pid_e).category_role, 0);
    assert_eq!(hub.mach_policy_pset.policy_record_for_pid(pid_k).category_role, TASK_FOREGROUND_APPLICATION);

    assert!(!hub.kctl_utun.has_utun_session(pid_e, 10));
    assert!(hub.kctl_utun.has_utun_session(pid_k, 20));
    assert_eq!(hub.kctl_utun.active_utuns_count(), 1);

    assert_eq!(hub.darwin24_parity.guard_entry_for_port(pid_e, 0x501), None);
    assert!(hub.darwin24_parity.guard_entry_for_port(pid_k, 0x502).is_some());
    assert_eq!(hub.darwin24_parity.guarded_ports_count(), 1);
}

#[test]
fn test_m125_11_port_destruct_and_generation_wraparound_never_leaks_or_zeroes_xpc_context() {
    let sub = Darwin24ParitySubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(12599, 0, Arc::clone(&vfs), false);
    let task_self = proc.task_self_port.raw() as u64;

    // Simulate >63 sequential `libxpc` async reply cycles (`allocate -> guard(strict=0) -> destruct(guard)`),
    // forcing 6-bit `PortName` generation wraparound on the LIFO-recycled slot!
    let mut first_name = None;
    let mut saw_wrapped_reuse = false;
    for cycle in 1u64..=80 {
        let recv_port = proc.task.ipc.lock().allocate_receive_port();
        if first_name.is_none() {
            first_name = Some(recv_port);
        } else if first_name == Some(recv_port) {
            saw_wrapped_reuse = true;
        }
        let ctx = 0x6000_0100_0000u64 + cycle * 0x100;
        let rc_guard = sub.handle_trap_port_guard(
            &proc,
            &mach_trap_frame(MACH_TRAP_PORT_GUARD_RAW, task_self, recv_port.raw() as u64, ctx, 0),
        );
        assert_eq!(
            rc_guard,
            KernReturn::Success.code() as i64,
            "cycle {cycle}: guard on recycled port 0x{:x} must succeed",
            recv_port.raw()
        );
        let actual_ctx = proc
            .task
            .ipc
            .lock()
            .lookup_receive_or_send(recv_port)
            .unwrap()
            .context();
        assert_eq!(actual_ctx, ctx, "cycle {cycle}: port context must never remain 0");

        let rc_dest = sub.handle_trap_port_destruct(
            &proc,
            &mach_trap_frame(0x0100_0019, task_self, recv_port.raw() as u64, 0, ctx),
        );
        assert_eq!(rc_dest, KernReturn::Success.code() as i64);
        assert_eq!(sub.guarded_ports_count(), 0, "cycle {cycle}: destruct must clear guard");
    }
    assert!(saw_wrapped_reuse, "test must exercise 6-bit PortName generation wraparound");

    // Strict guard must reject wrong guard on `mach_port_destruct`, then succeed on exact guard!
    let strict_p = proc.task.ipc.lock().allocate_receive_port();
    let strict_ctx = 0x6000_DEAD_BEEF_1234u64;
    assert_eq!(
        sub.handle_trap_port_guard(
            &proc,
            &mach_trap_frame(MACH_TRAP_PORT_GUARD_RAW, task_self, strict_p.raw() as u64, strict_ctx, 1),
        ),
        KernReturn::Success.code() as i64
    );
    assert_eq!(
        sub.handle_trap_port_destruct(
            &proc,
            &mach_trap_frame(0x0100_0019, task_self, strict_p.raw() as u64, 0, strict_ctx ^ 1),
        ),
        KERN_PORT_GUARD_VIOLATION.code() as i64
    );
    assert_eq!(sub.guarded_ports_count(), 1);
    assert_eq!(
        sub.handle_trap_port_destruct(
            &proc,
            &mach_trap_frame(0x0100_0019, task_self, strict_p.raw() as u64, 0, strict_ctx),
        ),
        KernReturn::Success.code() as i64
    );
    assert_eq!(sub.guarded_ports_count(), 0);

    // Even if a guarded port is destroyed out-of-band (e.g. via MIG 3232 bypassing trap -25)
    // and the exact same `PortName` wraps around 63 generations later, `handle_trap_port_guard`
    // detects the changed `IpcPort::kuid()` and purges the stale guard entry cleanly!
    let oob_p = proc.task.ipc.lock().allocate_receive_port();
    assert_eq!(
        sub.handle_trap_port_guard(
            &proc,
            &mach_trap_frame(MACH_TRAP_PORT_GUARD_RAW, task_self, oob_p.raw() as u64, 0x1111_2222, 0),
        ),
        KernReturn::Success.code() as i64
    );
    proc.task.ipc.lock().destruct_port(oob_p, 0).unwrap();
    let mut wrapped_p = 0u32;
    for _ in 0..64 {
        let p = proc.task.ipc.lock().allocate_receive_port();
        if p == oob_p {
            wrapped_p = p.raw();
            break;
        }
        proc.task.ipc.lock().destruct_port(p, 0).unwrap();
    }
    assert_eq!(wrapped_p, oob_p.raw());
    let fresh_ctx = 0x6000_CAFE_BABE_0001u64;
    assert_eq!(
        sub.handle_trap_port_guard(
            &proc,
            &mach_trap_frame(MACH_TRAP_PORT_GUARD_RAW, task_self, wrapped_p as u64, fresh_ctx, 0),
        ),
        KernReturn::Success.code() as i64
    );
    assert_eq!(
        proc.task
            .ipc
            .lock()
            .lookup_receive_or_send(oob_p)
            .unwrap()
            .context(),
        fresh_ctx
    );
}
