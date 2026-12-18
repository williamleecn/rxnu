//! Stage M185 (`v36.0.0` GA) — Extended Integration Tests for `ZallocTypeGuardV36Subsystem`
//! Parameter Validation, 64-Element Quarantine Ring Rotation, `on_process_exit` Reaping,
//! `/dev/zoneguard` User-VM `ioctl`, and `Phase37Hub` Aggregation.

#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::phase37_hub::Phase37Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::zalloc_type_guard_v36::*;
use rxnu_mach::vm::VmProt;

const SIG_IPC_PORT: u64 = 0x4950_435F_504F_5254;
const SIG_KAUTH_CRED: u64 = 0x4B41_5554_485F_4352;
const SIG_IO_USERCLIENT: u64 = 0x494F_5553_4552_434C;
const SIG_SOCKET_INPCB: u64 = 0x534F_434B_5F50_4342;

#[test]
fn test_m185_07_parameter_validation_and_invalid_ioctl_rejection() {
    let sub = ZallocTypeGuardV36Subsystem::new();

    // caller_pid == 0 rejected on ALLOC_TYPED.
    assert_eq!(
        sub.alloc_typed_raw(0, KZONE_IPC_PORT, SIG_IPC_PORT),
        Err(Errno::Einval)
    );

    let mut bad_op0 = ZallocTypedElemWire::new_alloc(KZONE_IPC_PORT, SIG_IPC_PORT);
    bad_op0.op = 0;
    let mut bad_op9 = ZallocTypedElemWire::new_alloc(KZONE_IPC_PORT, SIG_IPC_PORT);
    bad_op9.op = 9;

    for bad_alloc in [
        ZallocTypedElemWire::new_alloc(0, SIG_IPC_PORT),
        ZallocTypedElemWire::new_alloc(5, SIG_IPC_PORT),
        ZallocTypedElemWire::new_alloc(KZONE_IPC_PORT, 0),
        ZallocTypedElemWire::new_free_quarantine(0, 0xFFFF_8036_0100_0001),
        ZallocTypedElemWire::new_free_quarantine(99, 0xFFFF_8036_0100_0001),
        bad_op0,
        bad_op9,
    ] {
        let mut buf = bad_alloc.encode();
        assert_eq!(
            sub.ioctl(18507, 501, ZGUARD_IOC_ALLOC_FREE, &mut buf),
            Err(Errno::Einval)
        );
    }

    for bad_req in [
        ZoneRequireVerifyWire::new_verify(0, SIG_IPC_PORT, 0xFFFF_8036_0100_0001),
        ZoneRequireVerifyWire::new_verify(5, SIG_IPC_PORT, 0xFFFF_8036_0100_0001),
        ZoneRequireVerifyWire::new_verify(KZONE_IPC_PORT, 0, 0xFFFF_8036_0100_0001),
    ] {
        let mut buf = bad_req.encode();
        assert_eq!(
            sub.ioctl(18507, 501, ZGUARD_IOC_ZONE_REQUIRE, &mut buf),
            Err(Errno::Einval)
        );
    }

    assert_eq!(
        sub.ioctl(18507, 501, ZGUARD_IOC_ALLOC_FREE, &mut [0u8; 39]),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(18507, 501, ZGUARD_IOC_ZONE_REQUIRE, &mut [0u8; 31]),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(18507, 501, 0xDEAD_BEEF, &mut [0u8; 40]),
        Err(Errno::Enotty)
    );
    assert_eq!(sub.type_confusion_traps_count(), 0);
}

#[test]
fn test_m185_08_max_64_live_elems_enomem_and_bounded_64_entry_quarantine_ring_rotation() {
    let sub = ZallocTypeGuardV36Subsystem::new();
    let pid = 18508u32;
    let mut handles = Vec::new();

    for _ in 0..ZGUARD_MAX_ELEMS {
        let (h, _) = sub
            .alloc_typed_raw(pid, KZONE_IOKIT_USERCLIENT, SIG_IO_USERCLIENT)
            .unwrap();
        handles.push(h);
    }
    assert_eq!(sub.active_elems_count(), ZGUARD_MAX_ELEMS);

    // 65th concurrent live element must fail with Enomem.
    assert_eq!(
        sub.alloc_typed_raw(pid, KZONE_IOKIT_USERCLIENT, SIG_IO_USERCLIENT),
        Err(Errno::Enomem)
    );

    // Free all 64 into quarantine tombstone ring; ring holds 64 tombstones and live_elems == 0.
    for &h in &handles {
        sub.free_quarantine_raw(pid, 501, KZONE_IOKIT_USERCLIENT, h)
            .unwrap();
    }
    assert_eq!(
        (sub.active_elems_count(), sub.quarantined_elems_count()),
        (0, ZGUARD_QUARANTINE_RING_CAP)
    );

    // Allocate and quarantine 1 more element (65th tombstone); ring stays bounded at 64.
    let (h65, _) = sub
        .alloc_typed_raw(pid, KZONE_SOCKET_PCB, SIG_SOCKET_INPCB)
        .unwrap();
    sub.free_quarantine_raw(pid, 501, KZONE_SOCKET_PCB, h65)
        .unwrap();
    assert_eq!(sub.quarantined_elems_count(), ZGUARD_QUARANTINE_RING_CAP);
    let q_snaps = sub.snapshot_quarantined_elems();
    assert_eq!(q_snaps.first().unwrap().elem_handle, handles[1]);
    assert_eq!(q_snaps.last().unwrap().elem_handle, h65);

    // UAF on h65 is still trapped in quarantine!
    assert_eq!(
        sub.zone_require_raw(KZONE_SOCKET_PCB, SIG_SOCKET_INPCB, h65),
        Err(Errno::Eperm)
    );
}

#[test]
fn test_m185_09_on_process_exit_reaps_exiting_pid_live_elems_and_tombstones_only() {
    let sub = ZallocTypeGuardV36Subsystem::new();
    let (pid_a, pid_b) = (18509u32, 18510u32);

    let (ha_live, _) = sub
        .alloc_typed_raw(pid_a, KZONE_IPC_PORT, SIG_IPC_PORT)
        .unwrap();
    let (ha_freed, _) = sub
        .alloc_typed_raw(pid_a, KZONE_TASK_CRED, SIG_KAUTH_CRED)
        .unwrap();
    sub.free_quarantine_raw(pid_a, 501, KZONE_TASK_CRED, ha_freed)
        .unwrap();

    let (hb_live, _) = sub
        .alloc_typed_raw(pid_b, KZONE_SOCKET_PCB, SIG_SOCKET_INPCB)
        .unwrap();
    assert_eq!((sub.active_elems_count(), sub.quarantined_elems_count()), (2, 1));

    sub.on_process_exit(0);
    assert_eq!((sub.active_elems_count(), sub.quarantined_elems_count()), (2, 1));

    sub.on_process_exit(pid_a);
    assert_eq!((sub.active_elems_count(), sub.quarantined_elems_count()), (1, 0));
    assert_eq!(sub.snapshot_live_elems()[0].elem_handle, hb_live);

    // pid_b element remains verifiable; reaped pid_a live handle now traps as unknown.
    assert_eq!(
        sub.zone_require_raw(KZONE_SOCKET_PCB, SIG_SOCKET_INPCB, hb_live),
        Ok(0)
    );
    assert_eq!(
        sub.zone_require_raw(KZONE_IPC_PORT, SIG_IPC_PORT, ha_live),
        Err(Errno::Eperm)
    );
}

#[test]
fn test_m185_10_global_subsystem_dev_zoneguard_user_vm_ioctl_read_at_and_v36_summary() {
    GLOBAL_ZALLOC_TYPE_GUARD_V36.reset_for_test();
    assert_eq!(
        GLOBAL_ZALLOC_TYPE_GUARD_V36.format_sysctl_summary(),
        "release=v36.0.0 milestones=185 vtd_domains=37 xnu_bsd_syscalls=455/455 active_elems=0 typed_allocs=0 zone_verifications=0 type_confusion_traps=0"
    );

    let sub = ZallocTypeGuardV36Subsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(18511, 501, Arc::clone(&vfs), false);
    assert_eq!(proc.euid.load(Ordering::Relaxed), 501);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6300_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(
        sub.ioctl_dev_zoneguard(ZGUARD_IOC_ALLOC_FREE, 0, &proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.ioctl_dev_zoneguard(0xDEAD_BEEF, va, &proc),
        Err(Errno::Enotty)
    );

    // Allocate 1 typed element via user VM.
    let alloc_req = ZallocTypedElemWire::new_alloc(KZONE_IPC_PORT, SIG_IPC_PORT);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va, &alloc_req.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_zoneguard(ZGUARD_IOC_ALLOC_FREE, va, &proc),
        Ok(0)
    );
    let alloc_resp = ZallocTypedElemWire::decode(
        &proc
            .task
            .vm
            .lock()
            .read_user_bytes(va, ZALLOC_TYPED_ELEM_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(alloc_resp.out_elem_handle, 0xFFFF_8036_0100_0001);
    assert_ne!(alloc_resp.out_auth_tag, 0);

    // Verify `zone_require` success via user VM.
    let ver_ok = ZoneRequireVerifyWire::new_verify(
        KZONE_IPC_PORT,
        SIG_IPC_PORT,
        alloc_resp.out_elem_handle,
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x80, &ver_ok.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_zoneguard(ZGUARD_IOC_ZONE_REQUIRE, va + 0x80, &proc),
        Ok(0)
    );
    let ver_ok_resp = ZoneRequireVerifyWire::decode(
        &proc
            .task
            .vm
            .lock()
            .read_user_bytes(va + 0x80, ZONE_REQUIRE_VERIFY_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (ver_ok_resp.out_verified_ok, ver_ok_resp.out_confusion_traps),
        (1, 0)
    );

    // Trigger cross-zone confusion trap via user VM and confirm wire output writeback on Eperm.
    let ver_trap = ZoneRequireVerifyWire::new_verify(
        KZONE_SOCKET_PCB,
        SIG_IPC_PORT,
        alloc_resp.out_elem_handle,
    );
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0xC0, &ver_trap.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_zoneguard(ZGUARD_IOC_ZONE_REQUIRE, va + 0xC0, &proc),
        Err(Errno::Eperm)
    );
    let ver_trap_resp = ZoneRequireVerifyWire::decode(
        &proc
            .task
            .vm
            .lock()
            .read_user_bytes(va + 0xC0, ZONE_REQUIRE_VERIFY_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (
            ver_trap_resp.out_verified_ok,
            ver_trap_resp.out_confusion_traps
        ),
        (0, 1)
    );

    let expected_summary = "release=v36.0.0 milestones=185 vtd_domains=37 xnu_bsd_syscalls=455/455 active_elems=1 typed_allocs=1 zone_verifications=1 type_confusion_traps=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(expected_summary));

    let mut read_buf = [0u8; 256];
    let n = sub.read_at(0, &mut read_buf).unwrap();
    assert_eq!(&read_buf[..n], sub.format_status().as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut read_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "release=v36.0.0 milestones=185 vtd_domains=37 xnu_bsd_syscalls=455/455 active_elems=0 typed_allocs=0 zone_verifications=0 type_confusion_traps=0"
    );
}

#[test]
fn test_m185_11_phase37_hub_aggregation_and_on_process_exit_forwarding() {
    let hub = Phase37Hub::default();
    let _ = (
        &hub.mach_voucher_recipe,
        &hub.net_mptcp_blest,
        &hub.iokit_clpc_perf,
        &hub.pci_virtio_pmem,
        &hub.zalloc_type_guard_v36,
    );

    let (pid_exit, pid_keep) = (18520u32, 18521u32);
    hub.zalloc_type_guard_v36
        .alloc_typed_raw(pid_exit, KZONE_IPC_PORT, SIG_IPC_PORT)
        .unwrap();
    hub.zalloc_type_guard_v36
        .alloc_typed_raw(pid_keep, KZONE_TASK_CRED, SIG_KAUTH_CRED)
        .unwrap();
    assert_eq!(hub.zalloc_type_guard_v36.active_elems_count(), 2);

    hub.on_process_exit(pid_exit);
    assert_eq!(hub.zalloc_type_guard_v36.active_elems_count(), 1);
    assert!(
        hub.zalloc_type_guard_v36
            .format_sysctl_summary()
            .contains("release=v36.0.0 milestones=185 vtd_domains=37 xnu_bsd_syscalls=455/455")
    );
}
