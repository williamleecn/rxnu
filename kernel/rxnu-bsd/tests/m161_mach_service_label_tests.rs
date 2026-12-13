//! Stage M161 (`v31.1.0`, Phase XXXIII) — External Host Integration Tests for Darwin Mach
//! Service Port Anti-Spoofing Sandbox Label (`IKOT_LABELH = 22`, `ipc_service_port_label`),
//! `MIG 3237` (`mach_port_is_connection_for_service`) XPC Peer Connection Authorization
//! (`/dev/machlabel`), `MachServiceLabelWire` (`40B`) & `MachConnVerifyWire` (`16B`) Codecs,
//! Owner/Client Process-Exit Reaping, and `sysctl [1, 242]` (`kern.mach_service_label_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_service_label::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn write_user_slice(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m161_01_mach_service_label_constants_and_ioctl_codes() {
    assert_eq!(DEV_MACHLABEL_PATH, "/dev/machlabel");
    assert_eq!(KERN_MACH_SERVICE_LABEL_SUMMARY_OID, 242);
    assert_eq!(CTL_KERN_MACH_SERVICE_LABEL_SUMMARY, 242);
    assert_eq!(IKOT_LABELH, 22);
    assert_eq!(MIG_IS_CONNECTION_FOR_SERVICE_ID, 3237);
    assert_eq!((SPL_FLAG_PLATFORM_DAEMON, SPL_FLAG_XPC_STRICT_CONN), (1, 2));
    assert_eq!((SERVICE_LABEL_NAME_MAX, SERVICE_LABEL_MAX_SLOTS), (24, 64));
    assert_eq!((SERVICE_LABEL_PORT_BASE, SERVICE_CONN_PORT_BASE), (0x8101, 0x9101));
    assert_eq!((MLABEL_OP_CREATE_SERVICE, MLABEL_OP_SPAWN_CONNECTION), (1, 2));
    assert_eq!((MACH_SERVICE_LABEL_WIRE_LEN, MACH_CONN_VERIFY_WIRE_LEN), (40, 16));
    assert_eq!(
        (MLABEL_IOC_ATTACH_SERVICE, MLABEL_IOC_VERIFY_CONN),
        (0xC028_4A01, 0xC010_4A02)
    );
}

#[test]
fn test_m161_02_mach_service_label_40b_and_conn_verify_16b_wire_codecs() {
    assert_eq!(
        (MachServiceLabelWire::SIZE, core::mem::size_of::<MachServiceLabelWire>()),
        (40, 40)
    );
    assert_eq!(
        (MachConnVerifyWire::SIZE, core::mem::size_of::<MachConnVerifyWire>()),
        (16, 16)
    );

    let flags = SPL_FLAG_PLATFORM_DAEMON | SPL_FLAG_XPC_STRICT_CONN;
    let mut create_wire = MachServiceLabelWire::new_create(1, flags, "com.apple.xpc.sec");
    create_wire.service_port = SERVICE_LABEL_PORT_BASE;
    let create_raw = create_wire.encode();
    assert_eq!(create_raw.len(), 40);
    assert_eq!(&create_raw[0..4], &MLABEL_OP_CREATE_SERVICE.to_le_bytes());
    assert_eq!(&create_raw[4..8], &1u32.to_le_bytes());
    assert_eq!(&create_raw[8..12], &flags.to_le_bytes());
    assert_eq!(&create_raw[12..16], &SERVICE_LABEL_PORT_BASE.to_le_bytes());
    assert_eq!(&create_raw[16..33], b"com.apple.xpc.sec");
    assert_eq!(&create_raw[33..40], &[0u8; 7]);
    assert_eq!(MachServiceLabelWire::decode(&create_raw), Some(create_wire));
    assert_eq!(
        MachServiceLabelWire::decode(&MachServiceLabelWire::zeroed().encode()),
        Some(MachServiceLabelWire::default())
    );
    assert_eq!(
        (MachServiceLabelWire::decode(&create_raw[..39]), MachServiceLabelWire::decode(&[])),
        (None, None)
    );

    let trunc_wire =
        MachServiceLabelWire::new_create(2, 0, "com.apple.very.long.service.bootstrap.identifier");
    assert_eq!(&trunc_wire.name, b"com.apple.very.long.serv");

    let mut spawn_wire = MachServiceLabelWire::new_spawn(0x8109, 3237);
    spawn_wire.set_out_conn_port(0x910A);
    assert_eq!(spawn_wire.out_conn_port(), 0x910A);
    let spawn_dec = MachServiceLabelWire::decode(&spawn_wire.encode()).unwrap();
    assert_eq!((spawn_dec.op, spawn_dec.service_port, spawn_dec.flags), (2, 0x8109, 3237));
    assert_eq!(spawn_dec.out_conn_port(), 0x910A);

    let mut verify_wire = MachConnVerifyWire::new(0x8102, 0x9105);
    verify_wire.out_filter_policy_id = 0x77;
    verify_wire.out_verified = 1;
    let verify_raw = verify_wire.encode();
    assert_eq!(verify_raw.len(), 16);
    assert_eq!(&verify_raw[0..4], &0x8102u32.to_le_bytes());
    assert_eq!(&verify_raw[4..8], &0x9105u32.to_le_bytes());
    assert_eq!(&verify_raw[8..12], &0x77u32.to_le_bytes());
    assert_eq!(&verify_raw[12..16], &1u32.to_le_bytes());
    assert_eq!(MachConnVerifyWire::decode(&verify_raw), Some(verify_wire));
    assert_eq!(
        MachConnVerifyWire::decode(&MachConnVerifyWire::zeroed().encode()),
        Some(MachConnVerifyWire::default())
    );
    assert_eq!(
        (MachConnVerifyWire::decode(&verify_raw[..15]), MachConnVerifyWire::decode(&[])),
        (None, None)
    );
}

#[test]
fn test_m161_03_create_labeled_service_port_raw_privilege_validation_and_duplicate_eexist() {
    let sub = MachServiceLabelSubsystem::new();

    // Invalid owner_pid, domain, or empty service_name fail with `Einval`.
    assert_eq!(sub.create_labeled_service_port_raw(0, 0, 1, 0, "com.rxnu.svc"), Err(Errno::Einval));
    assert_eq!(sub.create_labeled_service_port_raw(0, 16130, 0, 0, "com.rxnu.svc"), Err(Errno::Einval));
    assert_eq!(sub.create_labeled_service_port_raw(0, 16130, 1, 0, ""), Err(Errno::Einval));

    // Non-root caller setting `SPL_FLAG_PLATFORM_DAEMON` fails with `Eperm`.
    assert_eq!(
        sub.create_labeled_service_port_raw(
            NON_ROOT_EUID,
            16130,
            1,
            SPL_FLAG_PLATFORM_DAEMON,
            "com.apple.sysd"
        ),
        Err(Errno::Eperm)
    );
    assert_eq!((sub.active_service_labels_count(), sub.service_labels_created_count()), (0, 0));

    // Root platform daemon registration succeeds (`>= 0x8101`).
    let p_sys = sub
        .create_labeled_service_port_raw(
            0,
            1,
            1,
            SPL_FLAG_PLATFORM_DAEMON | SPL_FLAG_XPC_STRICT_CONN,
            "com.apple.sysd",
        )
        .unwrap();
    assert!(p_sys >= SERVICE_LABEL_PORT_BASE);

    // Duplicate `(domain, service_name)` rejects with `Eexist`, while a distinct domain succeeds.
    assert_eq!(
        sub.create_labeled_service_port_raw(0, 1, 1, 0, "com.apple.sysd"),
        Err(Errno::Eexist)
    );
    let p_usr = sub
        .create_labeled_service_port_raw(
            NON_ROOT_EUID,
            16131,
            2,
            SPL_FLAG_XPC_STRICT_CONN,
            "com.apple.sysd",
        )
        .unwrap();
    assert!(p_usr > p_sys);
    assert_eq!((sub.active_service_labels_count(), sub.service_labels_created_count()), (2, 2));
}

#[test]
fn test_m161_04_derive_connection_port_raw_and_verify_connection_for_service_raw() {
    let sub = MachServiceLabelSubsystem::new();

    assert_eq!(sub.derive_connection_port_raw(0, 0x8101, 10), Err(Errno::Einval));
    assert_eq!(sub.derive_connection_port_raw(16140, 0, 10), Err(Errno::Einval));
    assert_eq!(sub.derive_connection_port_raw(16140, 0x8999, 10), Err(Errno::Enoent));
    assert_eq!(sub.verify_connection_for_service_raw(0, 0x9101), Err(Errno::Einval));
    assert_eq!(sub.verify_connection_for_service_raw(0x8101, 0), Err(Errno::Einval));
    assert_eq!(sub.spoof_rejections_count(), 0);

    let svc_a = sub
        .create_labeled_service_port_raw(0, 16141, 1, SPL_FLAG_PLATFORM_DAEMON, "com.apple.tccd")
        .unwrap();
    let svc_b = sub
        .create_labeled_service_port_raw(NON_ROOT_EUID, 16142, 2, SPL_FLAG_XPC_STRICT_CONN, "com.rxnu.agent")
        .unwrap();

    let conn_a1 = sub.derive_connection_port_raw(16145, svc_a, 41).unwrap();
    let conn_a2 = sub.derive_connection_port_raw(16146, svc_a, 42).unwrap();
    let conn_b1 = sub.derive_connection_port_raw(16145, svc_b, 99).unwrap();
    assert!(conn_a1 >= SERVICE_CONN_PORT_BASE);
    assert_ne!(conn_a1, conn_a2);
    assert_ne!(conn_a2, conn_b1);
    assert_eq!(sub.connections_derived_count(), 3);

    // Matching `(service_port, connection_port)` returns bound `filter_policy_id`.
    assert_eq!(sub.verify_connection_for_service_raw(svc_a, conn_a1), Ok(41));
    assert_eq!(sub.verify_connection_for_service_raw(svc_a, conn_a2), Ok(42));
    assert_eq!(sub.verify_connection_for_service_raw(svc_b, conn_b1), Ok(99));
    assert_eq!((sub.connections_verified_count(), sub.spoof_rejections_count()), (3, 0));
}

#[test]
fn test_m161_05_verify_connection_cross_service_and_unregistered_port_spoof_eperm() {
    let sub = MachServiceLabelSubsystem::new();
    let svc_a = sub
        .create_labeled_service_port_raw(0, 16150, 1, SPL_FLAG_PLATFORM_DAEMON, "com.apple.secinitd")
        .unwrap();
    let svc_b = sub
        .create_labeled_service_port_raw(0, 16151, 1, SPL_FLAG_PLATFORM_DAEMON, "com.apple.lsd")
        .unwrap();
    let conn_a = sub.derive_connection_port_raw(16155, svc_a, 7).unwrap();
    let conn_b = sub.derive_connection_port_raw(16156, svc_b, 8).unwrap();

    // Cross-service peer connection substitution and unregistered port spoofing return `Eperm`.
    assert_eq!(sub.verify_connection_for_service_raw(svc_a, conn_b), Err(Errno::Eperm));
    assert_eq!(sub.verify_connection_for_service_raw(svc_b, conn_a), Err(Errno::Eperm));
    assert_eq!(sub.verify_connection_for_service_raw(svc_a, 0x9999), Err(Errno::Eperm));
    assert_eq!(sub.verify_connection_for_service_raw(0x8888, conn_a), Err(Errno::Eperm));
    assert_eq!((sub.connections_verified_count(), sub.spoof_rejections_count()), (0, 4));
}

#[test]
fn test_m161_06_service_label_64_slot_capacity_enomem_and_exit_reclaim() {
    let sub = MachServiceLabelSubsystem::new();

    for idx in 0..SERVICE_LABEL_MAX_SLOTS {
        let name = format!("com.rxnu.slot.{idx}");
        let port = sub
            .create_labeled_service_port_raw(NON_ROOT_EUID, 16200 + (idx as u32), 2, 0, &name)
            .unwrap();
        assert!(port >= SERVICE_LABEL_PORT_BASE);
    }
    assert_eq!(sub.active_service_labels_count(), SERVICE_LABEL_MAX_SLOTS);
    assert_eq!(
        sub.create_labeled_service_port_raw(NON_ROOT_EUID, 16999, 2, 0, "com.rxnu.overflow"),
        Err(Errno::Enomem)
    );

    sub.on_process_exit(16200);
    assert_eq!(sub.active_service_labels_count(), SERVICE_LABEL_MAX_SLOTS - 1);
    let reclaimed = sub
        .create_labeled_service_port_raw(NON_ROOT_EUID, 16999, 2, 0, "com.rxnu.overflow")
        .unwrap();
    assert!(reclaimed >= SERVICE_LABEL_PORT_BASE);
    assert_eq!(sub.active_service_labels_count(), SERVICE_LABEL_MAX_SLOTS);
}

#[test]
fn test_m161_07_on_process_exit_reaps_owner_services_and_client_or_owner_connections() {
    let sub = MachServiceLabelSubsystem::new();
    let (owner_drop, owner_keep) = (16170u32, 16171u32);
    let (client_drop, client_keep) = (16172u32, 16173u32);

    let svc_drop = sub
        .create_labeled_service_port_raw(0, owner_drop, 1, SPL_FLAG_PLATFORM_DAEMON, "com.rxnu.drop")
        .unwrap();
    let svc_keep = sub
        .create_labeled_service_port_raw(0, owner_keep, 1, SPL_FLAG_PLATFORM_DAEMON, "com.rxnu.keep")
        .unwrap();

    let c_drop_on_keep = sub.derive_connection_port_raw(client_drop, svc_keep, 11).unwrap();
    let c_keep_on_keep = sub.derive_connection_port_raw(client_keep, svc_keep, 12).unwrap();
    let c_keep_on_drop = sub.derive_connection_port_raw(client_keep, svc_drop, 13).unwrap();

    sub.on_process_exit(0);
    assert_eq!(sub.active_service_labels_count(), 2);

    // Exiting client PID reaps only its own derived connection port.
    sub.on_process_exit(client_drop);
    assert_eq!(sub.verify_connection_for_service_raw(svc_keep, c_drop_on_keep), Err(Errno::Eperm));
    assert_eq!(sub.verify_connection_for_service_raw(svc_keep, c_keep_on_keep), Ok(12));

    // Exiting service owner PID reaps its `IKOT_LABELH` slot and all connections bound to it.
    sub.on_process_exit(owner_drop);
    assert_eq!(sub.active_service_labels_count(), 1);
    assert_eq!(sub.verify_connection_for_service_raw(svc_drop, c_keep_on_drop), Err(Errno::Eperm));
    assert_eq!(sub.verify_connection_for_service_raw(svc_keep, c_keep_on_keep), Ok(12));
}

#[test]
fn test_m161_08_ioctl_dev_machlabel_attach_spawn_verify_and_error_paths() {
    let sub = MachServiceLabelSubsystem::default();
    let vfs = RamFs::new(false);
    let daemon_proc = BsdProcess::spawn_new(16180, 0, Arc::clone(&vfs), false);
    let client_proc = BsdProcess::spawn_new(16181, NON_ROOT_EUID, Arc::clone(&vfs), false);

    let daemon_va = map_user_rw(&daemon_proc, 0x4A00_0000, 4096);
    let client_va = map_user_rw(&client_proc, 0x4A00_0000, 4096);

    for cmd in [MLABEL_IOC_ATTACH_SERVICE, MLABEL_IOC_VERIFY_CONN] {
        assert_eq!(sub.ioctl_dev_machlabel(cmd, 0, &client_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_machlabel(0xDEAD_BEEF, client_va, &client_proc), Err(Errno::Enotty));
    assert_eq!(
        sub.ioctl_dev_machlabel(MLABEL_IOC_ATTACH_SERVICE, 0xDEAD_0000, &client_proc),
        Err(Errno::Efault)
    );

    // Non-root `SPL_FLAG_PLATFORM_DAEMON` via `ioctl` fails with `Eperm`.
    let create_req = MachServiceLabelWire::new_create(
        1,
        SPL_FLAG_PLATFORM_DAEMON | SPL_FLAG_XPC_STRICT_CONN,
        "com.apple.launchd.sec",
    );
    write_user_slice(&client_proc, client_va, &create_req.encode());
    assert_eq!(
        sub.ioctl_dev_machlabel(MLABEL_IOC_ATTACH_SERVICE, client_va, &client_proc),
        Err(Errno::Eperm)
    );

    // Root daemon creates the `IKOT_LABELH` service port.
    write_user_slice(&daemon_proc, daemon_va, &create_req.encode());
    assert_eq!(sub.ioctl_dev_machlabel(MLABEL_IOC_ATTACH_SERVICE, daemon_va, &daemon_proc), Ok(0));
    let created = MachServiceLabelWire::decode(&read_user_vec(&daemon_proc, daemon_va, 40)).unwrap();
    assert!(created.service_port >= SERVICE_LABEL_PORT_BASE);

    // Client spawns a peer connection port carrying sandbox `filter_policy_id = 3237`.
    let spawn_req = MachServiceLabelWire::new_spawn(created.service_port, 3237);
    write_user_slice(&client_proc, client_va + 0x40, &spawn_req.encode());
    assert_eq!(
        sub.ioctl_dev_machlabel(MLABEL_IOC_ATTACH_SERVICE, client_va + 0x40, &client_proc),
        Ok(0)
    );
    let spawned =
        MachServiceLabelWire::decode(&read_user_vec(&client_proc, client_va + 0x40, 40)).unwrap();
    let conn_port = spawned.out_conn_port();
    assert!(conn_port >= SERVICE_CONN_PORT_BASE);

    // Daemon verifies peer connection via `MLABEL_IOC_VERIFY_CONN` (`MIG 3237`).
    let verify_req = MachConnVerifyWire::new(created.service_port, conn_port);
    write_user_slice(&daemon_proc, daemon_va + 0x40, &verify_req.encode());
    assert_eq!(
        sub.ioctl_dev_machlabel(MLABEL_IOC_VERIFY_CONN, daemon_va + 0x40, &daemon_proc),
        Ok(0)
    );
    let verified =
        MachConnVerifyWire::decode(&read_user_vec(&daemon_proc, daemon_va + 0x40, 16)).unwrap();
    assert_eq!((verified.out_filter_policy_id, verified.out_verified), (3237, 1));

    // Spoofed connection port fails `MLABEL_IOC_VERIFY_CONN` with `Eperm`.
    let spoof_req = MachConnVerifyWire::new(created.service_port, conn_port + 99);
    write_user_slice(&daemon_proc, daemon_va + 0x80, &spoof_req.encode());
    assert_eq!(
        sub.ioctl_dev_machlabel(MLABEL_IOC_VERIFY_CONN, daemon_va + 0x80, &daemon_proc),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.spoof_rejections_count(), 1);

    // Unknown `op` selector on `MLABEL_IOC_ATTACH_SERVICE` returns `Einval`.
    let mut bad_op = MachServiceLabelWire::zeroed();
    bad_op.op = 99;
    write_user_slice(&client_proc, client_va + 0x80, &bad_op.encode());
    assert_eq!(
        sub.ioctl_dev_machlabel(MLABEL_IOC_ATTACH_SERVICE, client_va + 0x80, &client_proc),
        Err(Errno::Einval)
    );
}

#[test]
fn test_m161_09_read_at_poll_readiness_and_format_summary_exact_output() {
    let sub = MachServiceLabelSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "service_labels=0 created=0 derived=0 verified=0 spoof_rejects=0"
    );

    let s1 = sub
        .create_labeled_service_port_raw(0, 16190, 1, SPL_FLAG_PLATFORM_DAEMON, "com.apple.s1")
        .unwrap();
    let s2 = sub
        .create_labeled_service_port_raw(NON_ROOT_EUID, 16191, 2, SPL_FLAG_XPC_STRICT_CONN, "com.rxnu.s2")
        .unwrap();
    let c1 = sub.derive_connection_port_raw(16192, s1, 500).unwrap();
    let _c2 = sub.derive_connection_port_raw(16193, s2, 600).unwrap();
    assert_eq!(sub.verify_connection_for_service_raw(s1, c1), Ok(500));
    assert_eq!(sub.verify_connection_for_service_raw(s2, c1), Err(Errno::Eperm));
    sub.on_process_exit(16191);

    let expected = "service_labels=1 created=2 derived=2 verified=1 spoof_rejects=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let expected_line = format!("{expected}\n");
    assert_eq!(sub.poll_readiness(), (expected_line.len(), true));
    assert_eq!(sub.read_at(0, &mut []), Ok(0));

    let mut buf = [0u8; 128];
    let n = sub.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf[..n], expected_line.as_bytes());

    let mut slice_buf = [0u8; 16];
    assert_eq!(sub.read_at(15, &mut slice_buf), Ok(16));
    assert_eq!(&slice_buf, &expected_line.as_bytes()[15..31]);
    assert_eq!(sub.read_at(expected_line.len(), &mut buf), Ok(0));
}
