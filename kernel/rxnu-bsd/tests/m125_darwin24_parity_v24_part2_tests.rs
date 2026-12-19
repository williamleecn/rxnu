#![forbid(unsafe_code)]

//! Stage M125 (`v24.0.0` Major Architecture GA) — External Host Integration Tests for
//! `Darwin24ParitySubsystem` Trapframes, `v24.0.0` Telemetry, `Phase25Hub` (`M121..M125`), and
//! 6-Bit `PortName` Generation Wraparound Safety (Part 2: `07..11`).

use std::sync::Arc;

use rxnu_bsd::darwin24_parity::{
    Darwin24ParitySubsystem, KERN_PORT_GUARD_MISMATCH, KERN_PORT_GUARD_VIOLATION,
    KERN_TASK_CAP_DENIED, MACH_TRAP_PORT_GUARD_RAW, MACH_TRAP_PORT_UNGUARD_RAW,
    TASK_CAP_OP_CONTROL_MUTATE, TASK_CAP_OP_VM_READ, TASK_FLAVOR_CONTROL, TASK_FLAVOR_INSPECT,
};
use rxnu_bsd::kctl_utun::{
    CtlInfoWire, KCTL_ID_UTUN_CONTROL, KCTL_NAME_UTUN_CONTROL, UTUN_AF_INET_HDR,
};
use rxnu_bsd::mach_policy_pset::{
    TASK_CATEGORY_POLICY, TASK_FOREGROUND_APPLICATION, TASK_POLICY_STATE,
};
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
use rxnu_mach::{KernReturn, MACH_PORT_DEAD};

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
