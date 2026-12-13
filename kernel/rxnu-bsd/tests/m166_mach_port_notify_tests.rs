//! Stage M166 (`v32.1.0`, Phase XXXIV) — External Host Integration Tests for Darwin Mach Port
//! Lifecycle Asynchronous Notifications (`MIG 3206 mach_port_request_notification`:
//! `MACH_NOTIFY_PORT_DESTROYED = 69`, `MACH_NOTIFY_NO_SENDERS = 70`, `MACH_NOTIFY_DEAD_NAME = 72`),
//! Receive-Queue `mpl_qlimit` Backpressure Engine (`/dev/machnotify`), `MachNotifyRegWire` (`32B`)
//! & `MachPortQlimitWire` (`24B`) Codecs, Process-Exit Reaping, and `sysctl [1, 247]`
//! (`kern.mach_port_notify_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_port_notify::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn alloc_managed_port(sub: &MachPortNotifySubsystem, owner_pid: u32, initial_srights: u32) -> MachNotifyRegWire {
    let mut buf = MachNotifyRegWire::new_alloc_port(initial_srights).encode();
    let n = sub
        .ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut buf)
        .unwrap();
    assert_eq!(n, MACH_NOTIFY_REG_WIRE_LEN);
    MachNotifyRegWire::decode(&buf).unwrap()
}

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
fn test_m166_01_mach_port_notify_constants_and_ioctl_codes() {
    assert_eq!(DEV_MACHNOTIFY_PATH, "/dev/machnotify");
    assert_eq!(KERN_MACH_PORT_NOTIFY_SUMMARY_OID, 247);
    assert_eq!(CTL_KERN_MACH_PORT_NOTIFY_SUMMARY, 247);
    assert_eq!(KERN_MACH_PORT_NOTIFY_SUMMARY_NAME, "kern.mach_port_notify_summary");
    assert_eq!(MIG_REQUEST_NOTIFICATION_ID, 3206);
    assert_eq!(
        (
            MACH_NOTIFY_FIRST,
            MACH_NOTIFY_PORT_DELETED,
            MACH_NOTIFY_MSG_ACCEPTED,
            MACH_NOTIFY_PORT_DESTROYED,
            MACH_NOTIFY_NO_SENDERS,
            MACH_NOTIFY_SEND_ONCE,
            MACH_NOTIFY_DEAD_NAME,
        ),
        (64, 65, 66, 69, 70, 71, 72)
    );
    assert_eq!(
        (
            MACH_PORT_QLIMIT_MIN,
            MACH_PORT_QLIMIT_DEFAULT,
            MACH_PORT_QLIMIT_LARGE,
            MACH_PORT_QLIMIT_MAX,
        ),
        (0, 5, 1024, 16384)
    );
    assert_eq!((MNOTIFY_MAX_PORTS, MNOTIFY_PORT_BASE), (64, 0xA101));
    assert_eq!(
        (
            MNOTIFY_OP_ALLOC_PORT,
            MNOTIFY_OP_REQ_NOTIFICATION,
            MNOTIFY_OP_DROP_SEND_RIGHT,
            MNOTIFY_OP_DESTROY_RECEIVE,
        ),
        (1, 2, 3, 4)
    );
    assert_eq!(
        (MQUEUE_OP_SET_QLIMIT, MQUEUE_OP_ENQUEUE_USER_MSG, MQUEUE_OP_DEQUEUE_MSG),
        (1, 2, 3)
    );
    assert_eq!((MACH_NOTIFY_REG_WIRE_LEN, MachNotifyRegWire::SIZE), (32, 32));
    assert_eq!((MACH_PORT_QLIMIT_WIRE_LEN, MachPortQlimitWire::SIZE), (24, 24));
    assert_eq!((MNOTIFY_IOC_REQUEST, MNOTIFY_IOC_QUEUE_OP), (0xC020_4D01, 0xC018_4D02));
}

#[test]
fn test_m166_02_mach_notify_reg_32b_and_qlimit_24b_wire_codecs() {
    assert_eq!(core::mem::size_of::<MachNotifyRegWire>(), 32);
    assert_eq!(core::mem::size_of::<MachPortQlimitWire>(), 24);

    let mut reg_w =
        MachNotifyRegWire::new_req_notification(0xA105, 0xB201, MACH_NOTIFY_NO_SENDERS, 3);
    reg_w.out_mscount = 3;
    reg_w.out_delivered_msgid = MACH_NOTIFY_NO_SENDERS;
    reg_w.out_srights_rem = 0;
    let reg_raw = reg_w.encode();
    assert_eq!(reg_raw.len(), 32);
    assert_eq!(&reg_raw[0..4], &MNOTIFY_OP_REQ_NOTIFICATION.to_le_bytes());
    assert_eq!(&reg_raw[4..8], &0xA105u32.to_le_bytes());
    assert_eq!(&reg_raw[8..12], &0xB201u32.to_le_bytes());
    assert_eq!(&reg_raw[12..16], &MACH_NOTIFY_NO_SENDERS.to_le_bytes());
    assert_eq!(&reg_raw[16..20], &3u32.to_le_bytes());
    assert_eq!(&reg_raw[20..24], &3u32.to_le_bytes());
    assert_eq!(&reg_raw[24..28], &MACH_NOTIFY_NO_SENDERS.to_le_bytes());
    assert_eq!(&reg_raw[28..32], &0u32.to_le_bytes());
    assert_eq!(MachNotifyRegWire::decode(&reg_raw), Some(reg_w));
    assert_eq!(
        MachNotifyRegWire::decode(&MachNotifyRegWire::zeroed().encode()),
        Some(MachNotifyRegWire::default())
    );
    assert_eq!(
        (MachNotifyRegWire::decode(&reg_raw[..31]), MachNotifyRegWire::decode(&[])),
        (None, None)
    );

    let mut q_w = MachPortQlimitWire::new_set_qlimit(0xA101, MACH_PORT_QLIMIT_LARGE);
    q_w.out_qlimit = MACH_PORT_QLIMIT_LARGE;
    q_w.out_queued_msgs = 7;
    q_w.out_backpressures = 2;
    let q_raw = q_w.encode();
    assert_eq!(q_raw.len(), 24);
    assert_eq!(&q_raw[0..4], &MQUEUE_OP_SET_QLIMIT.to_le_bytes());
    assert_eq!(&q_raw[4..8], &0xA101u32.to_le_bytes());
    assert_eq!(&q_raw[8..12], &MACH_PORT_QLIMIT_LARGE.to_le_bytes());
    assert_eq!(&q_raw[12..16], &MACH_PORT_QLIMIT_LARGE.to_le_bytes());
    assert_eq!(&q_raw[16..20], &7u32.to_le_bytes());
    assert_eq!(&q_raw[20..24], &2u32.to_le_bytes());
    assert_eq!(MachPortQlimitWire::decode(&q_raw), Some(q_w));
    assert_eq!(
        MachPortQlimitWire::decode(&MachPortQlimitWire::zeroed().encode()),
        Some(MachPortQlimitWire::default())
    );
    assert_eq!(
        (MachPortQlimitWire::decode(&q_raw[..23]), MachPortQlimitWire::decode(&[])),
        (None, None)
    );
}

#[test]
fn test_m166_03_alloc_port_validation_srights_floor_and_64_slot_enomem_capacity() {
    let sub = MachPortNotifySubsystem::new();

    // `caller_pid == 0` fails with `Einval`.
    let mut zero_pid_buf = MachNotifyRegWire::new_alloc_port(1).encode();
    assert_eq!(
        sub.ioctl(0, 0, MNOTIFY_IOC_REQUEST, &mut zero_pid_buf),
        Err(Errno::Einval)
    );

    // `sync_or_srights == 0` clamps initial `srights` and `mscount` to `1`.
    let p0 = alloc_managed_port(&sub, 16601, 0);
    assert_eq!(p0.port_name, MNOTIFY_PORT_BASE);
    assert_eq!((p0.out_mscount, p0.out_delivered_msgid, p0.out_srights_rem), (1, 0, 1));

    // Explicit initial `srights = 4` sets both `srights` and `mscount` to `4`.
    let p1 = alloc_managed_port(&sub, 16601, 4);
    assert_eq!(p1.port_name, MNOTIFY_PORT_BASE + 1);
    assert_eq!((p1.out_mscount, p1.out_delivered_msgid, p1.out_srights_rem), (4, 0, 4));

    // Fill remaining 62 slots up to `MNOTIFY_MAX_PORTS` (`64`).
    for idx in 2..MNOTIFY_MAX_PORTS {
        let p = alloc_managed_port(&sub, 16610 + (idx as u32), 1);
        assert!(p.port_name >= MNOTIFY_PORT_BASE);
    }
    assert_eq!(sub.active_ports_count(), MNOTIFY_MAX_PORTS);

    // 65th port allocation fails with `Enomem`.
    let mut overflow_buf = MachNotifyRegWire::new_alloc_port(1).encode();
    assert_eq!(
        sub.ioctl(16699, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut overflow_buf),
        Err(Errno::Enomem)
    );

    // `reset_for_test` clears all 64 slots and resets allocation base back to `0xA101`.
    sub.reset_for_test();
    assert_eq!(sub.active_ports_count(), 0);
    let fresh = alloc_managed_port(&sub, 16601, 2);
    assert_eq!(fresh.port_name, MNOTIFY_PORT_BASE);
}

#[test]
fn test_m166_04_no_senders_deferred_drop_send_right_one_shot_firing() {
    let sub = MachPortNotifySubsystem::new();
    let owner_pid = 16620;
    let sender_pid = 16621;
    let port = alloc_managed_port(&sub, owner_pid, 2).port_name;

    // Arm `MACH_NOTIFY_NO_SENDERS` (`70`) with `sync = 2` while `srights == 2`: stays armed (`0`).
    let mut reg_buf =
        MachNotifyRegWire::new_req_notification(port, 0xB101, MACH_NOTIFY_NO_SENDERS, 2).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut reg_buf),
        Ok(MACH_NOTIFY_REG_WIRE_LEN)
    );
    let reg_out = MachNotifyRegWire::decode(&reg_buf).unwrap();
    assert_eq!((reg_out.out_mscount, reg_out.out_delivered_msgid, reg_out.out_srights_rem), (2, 0, 2));
    assert_eq!((sub.reg_requests_count(), sub.no_senders_fired_count()), (1, 0));

    // Drop 1st send right (`2 -> 1`): still has 1 extant sender, does not fire yet.
    let mut drop1 = MachNotifyRegWire::new_drop_send_right(port).encode();
    assert_eq!(
        sub.ioctl(sender_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut drop1),
        Ok(MACH_NOTIFY_REG_WIRE_LEN)
    );
    let drop1_out = MachNotifyRegWire::decode(&drop1).unwrap();
    assert_eq!((drop1_out.out_mscount, drop1_out.out_delivered_msgid, drop1_out.out_srights_rem), (2, 0, 1));
    assert_eq!(sub.no_senders_fired_count(), 0);

    // Drop 2nd send right (`1 -> 0`): `mscount (2) <= armed_sync (2)` atomically fires `70`!
    let mut drop2 = MachNotifyRegWire::new_drop_send_right(port).encode();
    assert_eq!(
        sub.ioctl(sender_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut drop2),
        Ok(MACH_NOTIFY_REG_WIRE_LEN)
    );
    let drop2_out = MachNotifyRegWire::decode(&drop2).unwrap();
    assert_eq!(
        (drop2_out.out_mscount, drop2_out.out_delivered_msgid, drop2_out.out_srights_rem),
        (2, MACH_NOTIFY_NO_SENDERS, 0)
    );
    assert_eq!(sub.no_senders_fired_count(), 1);

    // Dropping again when `srights == 0` rejects with `Einval`.
    let mut drop3 = MachNotifyRegWire::new_drop_send_right(port).encode();
    assert_eq!(
        sub.ioctl(sender_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut drop3),
        Err(Errno::Einval)
    );
}

#[test]
fn test_m166_05_no_senders_sync_threshold_immediate_vs_deferred_firing() {
    let sub = MachPortNotifySubsystem::new();
    let owner_pid = 16630;
    let port = alloc_managed_port(&sub, owner_pid, 3).port_name;

    // Arm `NO_SENDERS` with stale `sync = 2` (`< mscount = 3`), then drop all 3 send rights:
    // transition `1 -> 0` must NOT fire because `mscount (3) > armed_sync (2)`!
    let mut stale_arm =
        MachNotifyRegWire::new_req_notification(port, 0xB200, MACH_NOTIFY_NO_SENDERS, 2).encode();
    sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut stale_arm)
        .unwrap();

    for expected_rem in [2u32, 1, 0] {
        let mut drop_buf = MachNotifyRegWire::new_drop_send_right(port).encode();
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut drop_buf)
            .unwrap();
        let out = MachNotifyRegWire::decode(&drop_buf).unwrap();
        assert_eq!((out.out_delivered_msgid, out.out_srights_rem), (0, expected_rem));
    }
    assert_eq!(sub.no_senders_fired_count(), 0);

    // Now `srights == 0` and `mscount == 3`:
    // 1) Requesting `NO_SENDERS` with `sync = 2` (`mscount > sync`) stays armed without firing.
    let mut defer_reg =
        MachNotifyRegWire::new_req_notification(port, 0xB200, MACH_NOTIFY_NO_SENDERS, 2).encode();
    sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut defer_reg)
        .unwrap();
    let defer_out = MachNotifyRegWire::decode(&defer_reg).unwrap();
    assert_eq!((defer_out.out_mscount, defer_out.out_delivered_msgid, defer_out.out_srights_rem), (3, 0, 0));
    assert_eq!(sub.no_senders_fired_count(), 0);

    // 2) Requesting `NO_SENDERS` with `sync = 3` (`srights == 0 && mscount <= sync`) fires
    //    immediately (`out_delivered_msgid == 70`) without staying armed!
    let mut imm_reg =
        MachNotifyRegWire::new_req_notification(port, 0xB200, MACH_NOTIFY_NO_SENDERS, 3).encode();
    sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut imm_reg)
        .unwrap();
    let imm_out = MachNotifyRegWire::decode(&imm_reg).unwrap();
    assert_eq!(
        (imm_out.out_mscount, imm_out.out_delivered_msgid, imm_out.out_srights_rem),
        (3, MACH_NOTIFY_NO_SENDERS, 0)
    );
    assert_eq!((sub.reg_requests_count(), sub.no_senders_fired_count()), (3, 1));
}

#[test]
fn test_m166_06_port_destroyed_circular_self_target_einval_and_backup_firing() {
    let sub = MachPortNotifySubsystem::new();
    let owner_pid = 16640;
    let p1 = alloc_managed_port(&sub, owner_pid, 1).port_name;
    let p2 = alloc_managed_port(&sub, owner_pid, 1).port_name;

    // Direct self-target (`notify_port == port_name`) rejects with `Einval`.
    let mut self_cycle =
        MachNotifyRegWire::new_req_notification(p1, p1, MACH_NOTIFY_PORT_DESTROYED, 0).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut self_cycle),
        Err(Errno::Einval)
    );
    assert_eq!(sub.reg_requests_count(), 0);

    // Valid backup registration `p1 -> p2` succeeds.
    let mut arm_p1 =
        MachNotifyRegWire::new_req_notification(p1, p2, MACH_NOTIFY_PORT_DESTROYED, 0).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut arm_p1),
        Ok(MACH_NOTIFY_REG_WIRE_LEN)
    );

    // Transitive 2-hop backup cycle `p2 -> p1` (`p1 -> p2 -> p1`) also rejects with `Einval`.
    let mut hop_cycle =
        MachNotifyRegWire::new_req_notification(p2, p1, MACH_NOTIFY_PORT_DESTROYED, 0).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut hop_cycle),
        Err(Errno::Einval)
    );

    // Also subscribe a `DEAD_NAME` watcher on `p1`; destroying `p1`'s receive right while
    // `PORT_DESTROYED` (`69`) is armed transfers the receive right (`out_delivered_msgid == 69`)
    // instead of firing `DEAD_NAME`!
    let mut dn_reg =
        MachNotifyRegWire::new_req_notification(p1, 0xC100, MACH_NOTIFY_DEAD_NAME, 0).encode();
    sub.ioctl(16641, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut dn_reg)
        .unwrap();

    let mut destroy_p1 = MachNotifyRegWire::new_destroy_receive(p1).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut destroy_p1),
        Ok(MACH_NOTIFY_REG_WIRE_LEN)
    );
    let destroy_out = MachNotifyRegWire::decode(&destroy_p1).unwrap();
    assert_eq!(destroy_out.out_delivered_msgid, MACH_NOTIFY_PORT_DESTROYED);
    assert_eq!(
        (sub.active_ports_count(), sub.port_destroyed_fired_count(), sub.dead_name_fired_count()),
        (1, 1, 0)
    );
}

#[test]
fn test_m166_07_dead_name_multi_subscriber_broadcast_and_root_destroy_override() {
    let sub = MachPortNotifySubsystem::new();
    let owner_pid = 16650;
    let peer_a = 16651;
    let peer_b = 16652;
    let port = alloc_managed_port(&sub, owner_pid, 2).port_name;

    // Two peer processes subscribe `MACH_NOTIFY_DEAD_NAME` (`72`) on `port` (plus duplicate check).
    for (pid, notify_port) in [(peer_a, 0xD001), (peer_b, 0xD002), (peer_a, 0xD001)] {
        let mut reg =
            MachNotifyRegWire::new_req_notification(port, notify_port, MACH_NOTIFY_DEAD_NAME, 0)
                .encode();
        assert_eq!(
            sub.ioctl(pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut reg),
            Ok(MACH_NOTIFY_REG_WIRE_LEN)
        );
    }
    assert_eq!(sub.reg_requests_count(), 3);

    // Unprivileged non-owner cannot destroy `port`'s receive right (`Eperm`).
    let mut unpriv_destroy = MachNotifyRegWire::new_destroy_receive(port).encode();
    assert_eq!(
        sub.ioctl(peer_a, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut unpriv_destroy),
        Err(Errno::Eperm)
    );

    // Root (`caller_euid == 0`) override destroys receive right and fires `DEAD_NAME` (`72`)
    // across both distinct subscribers (`dead_name_fired == 2`).
    let mut root_destroy = MachNotifyRegWire::new_destroy_receive(port).encode();
    assert_eq!(
        sub.ioctl(peer_a, 0, MNOTIFY_IOC_REQUEST, &mut root_destroy),
        Ok(MACH_NOTIFY_REG_WIRE_LEN)
    );
    let out = MachNotifyRegWire::decode(&root_destroy).unwrap();
    assert_eq!(out.out_delivered_msgid, MACH_NOTIFY_DEAD_NAME);
    assert_eq!((sub.active_ports_count(), sub.dead_name_fired_count()), (0, 2));
}

#[test]
fn test_m166_08_non_owner_eperm_and_invalid_request_error_matrix() {
    let sub = MachPortNotifySubsystem::new();
    let owner_pid = 16660;
    let intruder_pid = 16661;
    let port = alloc_managed_port(&sub, owner_pid, 1).port_name;

    // Non-owner rejected with `Eperm` on `NO_SENDERS`, `PORT_DESTROYED`, `SET_QLIMIT`, `DEQUEUE_MSG`.
    for msgid in [MACH_NOTIFY_NO_SENDERS, MACH_NOTIFY_PORT_DESTROYED] {
        let mut buf = MachNotifyRegWire::new_req_notification(port, 0xE001, msgid, 1).encode();
        assert_eq!(
            sub.ioctl(intruder_pid, 0, MNOTIFY_IOC_REQUEST, &mut buf),
            Err(Errno::Eperm)
        );
    }
    let mut qset = MachPortQlimitWire::new_set_qlimit(port, 8).encode();
    assert_eq!(
        sub.ioctl(intruder_pid, 0, MNOTIFY_IOC_QUEUE_OP, &mut qset),
        Err(Errno::Eperm)
    );
    let mut qdeq = MachPortQlimitWire::new_dequeue_msg(port).encode();
    assert_eq!(
        sub.ioctl(intruder_pid, 0, MNOTIFY_IOC_QUEUE_OP, &mut qdeq),
        Err(Errno::Eperm)
    );

    // Unsupported `notify_msgid`, `notify_port == 0`, `caller_pid == 0`, and `qlimit_in > MAX` -> `Einval`.
    for bad_msgid in [
        0,
        MACH_NOTIFY_FIRST,
        MACH_NOTIFY_PORT_DELETED,
        MACH_NOTIFY_MSG_ACCEPTED,
        MACH_NOTIFY_SEND_ONCE,
        999,
    ] {
        let mut buf = MachNotifyRegWire::new_req_notification(port, 0xE001, bad_msgid, 1).encode();
        assert_eq!(
            sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut buf),
            Err(Errno::Einval)
        );
    }
    let mut zero_target =
        MachNotifyRegWire::new_req_notification(port, 0, MACH_NOTIFY_DEAD_NAME, 0).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut zero_target),
        Err(Errno::Einval)
    );
    let mut zero_sub_pid =
        MachNotifyRegWire::new_req_notification(port, 0xE001, MACH_NOTIFY_DEAD_NAME, 0).encode();
    assert_eq!(
        sub.ioctl(0, 0, MNOTIFY_IOC_REQUEST, &mut zero_sub_pid),
        Err(Errno::Einval)
    );
    let mut over_max_q =
        MachPortQlimitWire::new_set_qlimit(port, MACH_PORT_QLIMIT_MAX + 1).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut over_max_q),
        Err(Errno::Einval)
    );

    // Missing `port_name` -> `Enoent`; truncated buffers & unknown `op` -> `Einval`; bad `cmd` -> `Enotty`.
    let mut missing_reg =
        MachNotifyRegWire::new_req_notification(0xFFFF, 0xE001, MACH_NOTIFY_DEAD_NAME, 0).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut missing_reg),
        Err(Errno::Enoent)
    );
    let mut missing_drop = MachNotifyRegWire::new_drop_send_right(0xFFFF).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut missing_drop),
        Err(Errno::Enoent)
    );
    let mut missing_destroy = MachNotifyRegWire::new_destroy_receive(0xFFFF).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut missing_destroy),
        Err(Errno::Enoent)
    );
    let mut missing_q = MachPortQlimitWire::new_enqueue_msg(0xFFFF).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut missing_q),
        Err(Errno::Enoent)
    );

    let mut short_reg = [0u8; 31];
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut short_reg),
        Err(Errno::Einval)
    );
    let mut short_q = [0u8; 23];
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut short_q),
        Err(Errno::Einval)
    );
    let mut bad_reg_op = MachNotifyRegWire::zeroed();
    bad_reg_op.op = 99;
    let mut bad_reg_buf = bad_reg_op.encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut bad_reg_buf),
        Err(Errno::Einval)
    );
    let mut bad_q_op = MachPortQlimitWire::zeroed();
    bad_q_op.op = 77;
    let mut bad_q_buf = bad_q_op.encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut bad_q_buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, 0xDEAD_BEEF, &mut bad_reg_buf),
        Err(Errno::Enotty)
    );
}

#[test]
fn test_m166_09_mpl_qlimit_eagain_backpressure_wire_writeback_and_dequeue_recovery() {
    let sub = MachPortNotifySubsystem::new();
    let owner_pid = 16670;
    let sender_pid = 16671;
    let port = alloc_managed_port(&sub, owner_pid, 2).port_name;

    // Lower `mpl_qlimit` from default `5` to `2`.
    let mut set_q = MachPortQlimitWire::new_set_qlimit(port, 2).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut set_q),
        Ok(MACH_PORT_QLIMIT_WIRE_LEN)
    );
    let set_out = MachPortQlimitWire::decode(&set_q).unwrap();
    assert_eq!((set_out.out_qlimit, set_out.out_queued_msgs, set_out.out_backpressures), (2, 0, 0));

    // Peer sender enqueues 2 messages up to `mpl_qlimit == 2`.
    for expected_q in [1u32, 2] {
        let mut enq = MachPortQlimitWire::new_enqueue_msg(port).encode();
        assert_eq!(
            sub.ioctl(sender_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut enq),
            Ok(MACH_PORT_QLIMIT_WIRE_LEN)
        );
        let out = MachPortQlimitWire::decode(&enq).unwrap();
        assert_eq!((out.out_qlimit, out.out_queued_msgs, out.out_backpressures), (2, expected_q, 0));
    }

    // 3rd enqueue hits `queued_msgs >= mpl_qlimit`: returns `Err(Errno::Eagain)` AND writes
    // `out_qlimit = 2`, `out_queued_msgs = 2`, `out_backpressures = 1` into `arg_buf[12..24]`!
    let mut bp_buf = MachPortQlimitWire::new_enqueue_msg(port).encode();
    assert_eq!(
        sub.ioctl(sender_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut bp_buf),
        Err(Errno::Eagain)
    );
    let bp_out = MachPortQlimitWire::decode(&bp_buf).unwrap();
    assert_eq!((bp_out.out_qlimit, bp_out.out_queued_msgs, bp_out.out_backpressures), (2, 2, 1));
    assert_eq!((sub.user_msgs_enqueued_count(), sub.qlimit_backpressures_count()), (2, 1));

    // Owner dequeues 1 message (`2 -> 1`), unlocking space for sender retry!
    let mut deq1 = MachPortQlimitWire::new_dequeue_msg(port).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut deq1),
        Ok(MACH_PORT_QLIMIT_WIRE_LEN)
    );
    let deq1_out = MachPortQlimitWire::decode(&deq1).unwrap();
    assert_eq!((deq1_out.out_qlimit, deq1_out.out_queued_msgs, deq1_out.out_backpressures), (2, 1, 1));

    // Sender retry succeeds (`1 -> 2`).
    let mut retry = MachPortQlimitWire::new_enqueue_msg(port).encode();
    assert_eq!(
        sub.ioctl(sender_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut retry),
        Ok(MACH_PORT_QLIMIT_WIRE_LEN)
    );
    let retry_out = MachPortQlimitWire::decode(&retry).unwrap();
    assert_eq!(
        (retry_out.out_qlimit, retry_out.out_queued_msgs, retry_out.out_backpressures),
        (2, 2, 1)
    );
    assert_eq!(sub.user_msgs_enqueued_count(), 3);

    // Drain both messages (`2 -> 1 -> 0`), then verify empty dequeue returns `Eagain`.
    for expected_rem in [1u32, 0] {
        let mut deq = MachPortQlimitWire::new_dequeue_msg(port).encode();
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut deq)
            .unwrap();
        assert_eq!(MachPortQlimitWire::decode(&deq).unwrap().out_queued_msgs, expected_rem);
    }
    let mut empty_deq = MachPortQlimitWire::new_dequeue_msg(port).encode();
    assert_eq!(
        sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut empty_deq),
        Err(Errno::Eagain)
    );

    // Setting `mpl_qlimit = MACH_PORT_QLIMIT_MIN` (`0`) immediately backpressures new enqueues.
    let mut zero_q = MachPortQlimitWire::new_set_qlimit(port, MACH_PORT_QLIMIT_MIN).encode();
    sub.ioctl(owner_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut zero_q)
        .unwrap();
    let mut zero_bp = MachPortQlimitWire::new_enqueue_msg(port).encode();
    assert_eq!(
        sub.ioctl(sender_pid, NON_ROOT_EUID, MNOTIFY_IOC_QUEUE_OP, &mut zero_bp),
        Err(Errno::Eagain)
    );
    let zero_bp_out = MachPortQlimitWire::decode(&zero_bp).unwrap();
    assert_eq!(
        (zero_bp_out.out_qlimit, zero_bp_out.out_queued_msgs, zero_bp_out.out_backpressures),
        (0, 0, 2)
    );
}

#[test]
fn test_m166_10_on_process_exit_port_reaping_and_dead_name_subscription_cleanup() {
    let sub = MachPortNotifySubsystem::new();
    let (pid_exiting, pid_peer_a, pid_peer_b) = (16680u32, 16681u32, 16682u32);

    let port_owned_by_exiting = alloc_managed_port(&sub, pid_exiting, 2).port_name;
    let port_owned_by_peer_a = alloc_managed_port(&sub, pid_peer_a, 2).port_name;

    // `pid_exiting` (self), `pid_peer_a`, and `pid_peer_b` subscribe `DEAD_NAME` on `port_owned_by_exiting`.
    for (sub_pid, notify_port) in [
        (pid_exiting, 0xF001),
        (pid_peer_a, 0xF002),
        (pid_peer_b, 0xF003),
    ] {
        let mut reg = MachNotifyRegWire::new_req_notification(
            port_owned_by_exiting,
            notify_port,
            MACH_NOTIFY_DEAD_NAME,
            0,
        )
        .encode();
        sub.ioctl(sub_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut reg)
            .unwrap();
    }

    // `pid_exiting` and `pid_peer_b` also subscribe `DEAD_NAME` on `port_owned_by_peer_a`.
    for (sub_pid, notify_port) in [(pid_exiting, 0xF010), (pid_peer_b, 0xF011)] {
        let mut reg = MachNotifyRegWire::new_req_notification(
            port_owned_by_peer_a,
            notify_port,
            MACH_NOTIFY_DEAD_NAME,
            0,
        )
        .encode();
        sub.ioctl(sub_pid, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut reg)
            .unwrap();
    }

    sub.on_process_exit(0);
    assert_eq!(sub.active_ports_count(), 2);

    // When `pid_exiting` exits:
    // - `port_owned_by_exiting` is removed and fires `dead_name_fired` ONLY for the 2 other PIDs
    //   (`pid_peer_a` & `pid_peer_b`, ignoring `pid_exiting`'s self-subscription).
    // - `pid_exiting`'s subscription on `port_owned_by_peer_a` is scrubbed.
    sub.on_process_exit(pid_exiting);
    assert_eq!((sub.active_ports_count(), sub.dead_name_fired_count()), (1, 2));

    // Destroying `port_owned_by_peer_a` now fires `DEAD_NAME` only for `pid_peer_b` (`+1 -> 3`).
    let mut destroy_peer_a = MachNotifyRegWire::new_destroy_receive(port_owned_by_peer_a).encode();
    sub.ioctl(pid_peer_a, NON_ROOT_EUID, MNOTIFY_IOC_REQUEST, &mut destroy_peer_a)
        .unwrap();
    assert_eq!(
        MachNotifyRegWire::decode(&destroy_peer_a).unwrap().out_delivered_msgid,
        MACH_NOTIFY_DEAD_NAME
    );
    assert_eq!((sub.active_ports_count(), sub.dead_name_fired_count()), (0, 3));
}

#[test]
fn test_m166_11_global_singleton_sysctl_summary_status_and_proc_va_ioctl() {
    GLOBAL_MACH_PORT_NOTIFY.reset_for_test();
    assert_eq!(
        GLOBAL_MACH_PORT_NOTIFY.format_sysctl_summary(),
        "active_ports=0 reg_requests=0 no_senders_fired=0 dead_name_fired=0 qlimit_backpressures=0"
    );

    let vfs = RamFs::new(false);
    let proc_owner = BsdProcess::spawn_new(16690, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let va = map_user_rw(&proc_owner, 0x4D00_0000, 4096);

    assert_eq!(
        GLOBAL_MACH_PORT_NOTIFY.ioctl_dev_machnotify(MNOTIFY_IOC_REQUEST, 0, &proc_owner),
        Err(Errno::Efault)
    );
    assert_eq!(
        GLOBAL_MACH_PORT_NOTIFY.ioctl_dev_machnotify(0xCAFE_BABE, va, &proc_owner),
        Err(Errno::Enotty)
    );

    // Allocate 1 port (`srights = 1`) via user-VA `ioctl_dev_machnotify`.
    write_user_slice(&proc_owner, va, &MachNotifyRegWire::new_alloc_port(1).encode());
    assert_eq!(
        GLOBAL_MACH_PORT_NOTIFY.ioctl_dev_machnotify(MNOTIFY_IOC_REQUEST, va, &proc_owner),
        Ok(0)
    );
    let created = MachNotifyRegWire::decode(&read_user_vec(&proc_owner, va, 32)).unwrap();
    let port = created.port_name;

    // Arm `NO_SENDERS` (`reg_requests = 1`) and drop send right (`no_senders_fired = 1`).
    write_user_slice(
        &proc_owner,
        va + 0x40,
        &MachNotifyRegWire::new_req_notification(port, 0xB999, MACH_NOTIFY_NO_SENDERS, 1).encode(),
    );
    assert_eq!(
        GLOBAL_MACH_PORT_NOTIFY.ioctl_dev_machnotify(MNOTIFY_IOC_REQUEST, va + 0x40, &proc_owner),
        Ok(0)
    );
    write_user_slice(&proc_owner, va + 0x80, &MachNotifyRegWire::new_drop_send_right(port).encode());
    assert_eq!(
        GLOBAL_MACH_PORT_NOTIFY.ioctl_dev_machnotify(MNOTIFY_IOC_REQUEST, va + 0x80, &proc_owner),
        Ok(0)
    );
    let dropped = MachNotifyRegWire::decode(&read_user_vec(&proc_owner, va + 0x80, 32)).unwrap();
    assert_eq!(dropped.out_delivered_msgid, MACH_NOTIFY_NO_SENDERS);

    // Trigger 1 `mpl_qlimit = 0` backpressure via user-VA `ioctl_dev_machnotify` and verify user-VA writeback.
    write_user_slice(
        &proc_owner,
        va + 0xC0,
        &MachPortQlimitWire::new_set_qlimit(port, 0).encode(),
    );
    assert_eq!(
        GLOBAL_MACH_PORT_NOTIFY.ioctl_dev_machnotify(MNOTIFY_IOC_QUEUE_OP, va + 0xC0, &proc_owner),
        Ok(0)
    );
    write_user_slice(&proc_owner, va + 0x100, &MachPortQlimitWire::new_enqueue_msg(port).encode());
    assert_eq!(
        GLOBAL_MACH_PORT_NOTIFY.ioctl_dev_machnotify(MNOTIFY_IOC_QUEUE_OP, va + 0x100, &proc_owner),
        Err(Errno::Eagain)
    );
    let bp_va_out =
        MachPortQlimitWire::decode(&read_user_vec(&proc_owner, va + 0x100, 24)).unwrap();
    assert_eq!((bp_va_out.out_qlimit, bp_va_out.out_queued_msgs, bp_va_out.out_backpressures), (0, 0, 1));

    let expected_sysctl =
        "active_ports=1 reg_requests=1 no_senders_fired=1 dead_name_fired=0 qlimit_backpressures=1";
    assert_eq!(GLOBAL_MACH_PORT_NOTIFY.format_sysctl_summary(), expected_sysctl);
    assert_eq!(GLOBAL_MACH_PORT_NOTIFY.format_summary(), expected_sysctl);
    assert_eq!(GLOBAL_MACH_PORT_NOTIFY.telemetry_summary(), expected_sysctl);

    let status = GLOBAL_MACH_PORT_NOTIFY.format_status();
    assert!(status.contains("active_ports=1"));
    assert!(status.contains("qlimit_backpressures=1"));
    assert_eq!(GLOBAL_MACH_PORT_NOTIFY.poll_readiness(), (status.len(), true));
    let mut rbuf = [0u8; 256];
    let rn = GLOBAL_MACH_PORT_NOTIFY.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..rn], status.as_bytes());
    assert_eq!(GLOBAL_MACH_PORT_NOTIFY.read_at(status.len(), &mut rbuf), Ok(0));

    GLOBAL_MACH_PORT_NOTIFY.reset_for_test();
}
