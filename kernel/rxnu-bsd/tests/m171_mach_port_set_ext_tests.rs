//! Stage M171 (`v33.1.0`, Phase XXXV) — Extended Integration Tests for Darwin Mach
//! `IKOT_PORT_SET` Cross-PID Isolation, `MACH_RCV_SYNC_WAIT` Turnstile QoS Inheritance,
//! Error Matrix, `on_process_exit` Reaping, and `/dev/machportset` User-VA `ioctl`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_port_set::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn alloc_pset(sub: &MachPortSetSubsystem, owner_pid: u32) -> u32 {
    let mut buf = MachPortSetMemberWire::new_alloc_set().encode();
    let n = sub
        .ioctl(owner_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut buf)
        .unwrap();
    assert_eq!(n, MACH_PSET_MEMBER_WIRE_LEN);
    MachPortSetMemberWire::decode(&buf).unwrap().pset_name
}

fn alloc_port(sub: &MachPortSetSubsystem, owner_pid: u32) -> u32 {
    let mut buf = MachPortSetMemberWire::new_alloc_port().encode();
    let n = sub
        .ioctl(owner_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut buf)
        .unwrap();
    assert_eq!(n, MACH_PSET_MEMBER_WIRE_LEN);
    MachPortSetMemberWire::decode(&buf).unwrap().port_name
}

fn move_member(
    sub: &MachPortSetSubsystem,
    caller_pid: u32,
    pset_name: u32,
    port_name: u32,
) -> Result<MachPortSetMemberWire, Errno> {
    let mut buf = MachPortSetMemberWire::new_move_member(pset_name, port_name).encode();
    let n = sub.ioctl(caller_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut buf)?;
    assert_eq!(n, MACH_PSET_MEMBER_WIRE_LEN);
    Ok(MachPortSetMemberWire::decode(&buf).unwrap())
}

fn enqueue_tag(
    sub: &MachPortSetSubsystem,
    sender_pid: u32,
    port_name: u32,
    msg_tag: u32,
) -> Result<MachPortSetMemberWire, Errno> {
    let mut buf = MachPortSetMemberWire::new_enqueue_msg(port_name, msg_tag).encode();
    let n = sub.ioctl(sender_pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut buf)?;
    assert_eq!(n, MACH_PSET_MEMBER_WIRE_LEN);
    Ok(MachPortSetMemberWire::decode(&buf).unwrap())
}

fn dequeue_rr(
    sub: &MachPortSetSubsystem,
    caller_pid: u32,
    pset_name: u32,
) -> Result<MachPortSetMuxRcvWire, Errno> {
    let mut buf = MachPortSetMuxRcvWire::new_dequeue_rr(pset_name).encode();
    let n = sub.ioctl(caller_pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut buf)?;
    assert_eq!(n, MACH_PSET_MUX_WIRE_LEN);
    Ok(MachPortSetMuxRcvWire::decode(&buf).unwrap())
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
    proc.task.vm.lock().read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m171_07_non_owner_eperm_and_perm_denials_telemetry_enforcement() {
    let sub = MachPortSetSubsystem::new();
    let owner_pid = 17140;
    let intruder_pid = 17141;

    let owner_pset = alloc_pset(&sub, owner_pid);
    let owner_port = alloc_port(&sub, owner_pid);
    let intruder_pset = alloc_pset(&sub, intruder_pid);
    let intruder_port = alloc_port(&sub, intruder_pid);
    move_member(&sub, owner_pid, owner_pset, owner_port).unwrap();

    // 1) Intruder moving owner's port into intruder's pset -> `Eperm` (`perm_denials = 1`).
    let mut m1 = MachPortSetMemberWire::new_move_member(intruder_pset, owner_port).encode();
    assert_eq!(sub.ioctl(intruder_pid, 0, MPSET_IOC_MEMBER_OP, &mut m1), Err(Errno::Eperm));

    // 2) Intruder moving intruder's port into owner's pset -> `Eperm` (`perm_denials = 2`).
    let mut m2 = MachPortSetMemberWire::new_move_member(owner_pset, intruder_port).encode();
    assert_eq!(sub.ioctl(intruder_pid, 0, MPSET_IOC_MEMBER_OP, &mut m2), Err(Errno::Eperm));

    // 3) Intruder detaching owner's port via `MACH_PORT_NULL` (`0`) -> `Eperm` (`perm_denials = 3`).
    let mut m3 = MachPortSetMemberWire::new_move_member(0, owner_port).encode();
    assert_eq!(sub.ioctl(intruder_pid, 0, MPSET_IOC_MEMBER_OP, &mut m3), Err(Errno::Eperm));

    // 4) Intruder extracting owner's port from owner's pset -> `Eperm` (`perm_denials = 4`).
    let mut ex = MachPortSetMemberWire::new_extract_member(owner_pset, owner_port).encode();
    assert_eq!(sub.ioctl(intruder_pid, 0, MPSET_IOC_MEMBER_OP, &mut ex), Err(Errno::Eperm));

    // 5) Intruder dequeuing round-robin from owner's pset -> `Eperm` (`perm_denials = 5`).
    let mut dq = MachPortSetMuxRcvWire::new_dequeue_rr(owner_pset).encode();
    assert_eq!(sub.ioctl(intruder_pid, 0, MPSET_IOC_MUX_SYNC_RCV, &mut dq), Err(Errno::Eperm));

    // 6) Intruder arming `MACH_RCV_SYNC_WAIT` on owner's port -> `Eperm` (`perm_denials = 6`).
    let mut sw = MachPortSetMuxRcvWire::new_arm_sync_wait(owner_port, 31, 21).encode();
    assert_eq!(sub.ioctl(intruder_pid, 0, MPSET_IOC_MUX_SYNC_RCV, &mut sw), Err(Errno::Eperm));

    assert_eq!(sub.perm_denials_count(), 6);
}

#[test]
fn test_m171_08_mach_rcv_sync_wait_turnstile_qos_inheritance_boost_and_restore() {
    let sub = MachPortSetSubsystem::new();
    let receiver_pid = 17150;
    let sender_pid = 17151;
    let port = alloc_port(&sub, receiver_pid);

    // Out-of-range QoS (`0` or `64`, outside `1..=63`) must reject with `Einval`.
    for (rq, sq) in [(0, 21), (21, 0), (64, 21), (21, 64), (0, 99)] {
        let mut bad = MachPortSetMuxRcvWire::new_arm_sync_wait(port, rq, sq).encode();
        assert_eq!(
            sub.ioctl(receiver_pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut bad),
            Err(Errno::Einval)
        );
    }
    assert_eq!(sub.sync_wait_boosts_count(), 0);

    // Case A: High-QoS receiver (`47`) elevates lower-QoS sender (`17`) to `boosted = 47`.
    let mut arm1 = MachPortSetMuxRcvWire::new_arm_sync_wait(port, 47, 17).encode();
    assert_eq!(
        sub.ioctl(receiver_pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut arm1),
        Ok(MACH_PSET_MUX_WIRE_LEN)
    );
    let arm1_out = MachPortSetMuxRcvWire::decode(&arm1).unwrap();
    assert_eq!(
        (arm1_out.out_selected_port, arm1_out.out_boosted_qos, arm1_out.out_restored_qos),
        (port, 47, 17)
    );
    assert_eq!(sub.sync_wait_boosts_count(), 1);

    // Completing Turnstile sync-wait handoff clears boost and restores original `sender_qos = 17`.
    let mut done1 = MachPortSetMuxRcvWire::new_complete_sync_wait(port).encode();
    assert_eq!(
        sub.ioctl(sender_pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut done1),
        Ok(MACH_PSET_MUX_WIRE_LEN)
    );
    let done1_out = MachPortSetMuxRcvWire::decode(&done1).unwrap();
    assert_eq!(
        (done1_out.out_selected_port, done1_out.out_boosted_qos, done1_out.out_restored_qos),
        (port, 47, 17)
    );

    // Second completion when no boost is armed returns `Enoent`.
    let mut done_twice = MachPortSetMuxRcvWire::new_complete_sync_wait(port).encode();
    assert_eq!(
        sub.ioctl(sender_pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut done_twice),
        Err(Errno::Enoent)
    );

    // Case B: Lower-QoS receiver (`1`) vs max-QoS sender (`63`) preserves `max(1, 63) = 63`.
    let mut arm2 = MachPortSetMuxRcvWire::new_arm_sync_wait(port, 1, 63).encode();
    sub.ioctl(receiver_pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut arm2)
        .unwrap();
    let arm2_out = MachPortSetMuxRcvWire::decode(&arm2).unwrap();
    assert_eq!((arm2_out.out_boosted_qos, arm2_out.out_restored_qos), (63, 63));
    assert_eq!(sub.sync_wait_boosts_count(), 2);
}

#[test]
fn test_m171_09_error_matrix_enoent_einval_enotty_and_short_buffers() {
    let sub = MachPortSetSubsystem::new();
    let pid = 17160;
    let pset = alloc_pset(&sub, pid);
    let port = alloc_port(&sub, pid);

    // Missing port or pset -> `Enoent`.
    assert_eq!(move_member(&sub, pid, pset, 0xFFFF), Err(Errno::Enoent));
    assert_eq!(move_member(&sub, pid, 0xFFFF, port), Err(Errno::Enoent));
    assert_eq!(enqueue_tag(&sub, pid, 0xFFFF, 1), Err(Errno::Enoent));
    assert_eq!(dequeue_rr(&sub, pid, 0xFFFF), Err(Errno::Enoent));

    let mut ex_missing = MachPortSetMemberWire::new_extract_member(0xFFFF, port).encode();
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut ex_missing),
        Err(Errno::Enoent)
    );
    let mut arm_missing = MachPortSetMuxRcvWire::new_arm_sync_wait(0xFFFF, 20, 20).encode();
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut arm_missing),
        Err(Errno::Enoent)
    );
    let mut comp_missing = MachPortSetMuxRcvWire::new_complete_sync_wait(0xFFFF).encode();
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut comp_missing),
        Err(Errno::Enoent)
    );

    // Short buffers (`< 32` bytes), unknown `op` selectors, and unknown `ioctl` command.
    let mut short_buf = [0u8; 31];
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut short_buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut short_buf),
        Err(Errno::Einval)
    );

    let mut bad_m = MachPortSetMemberWire::zeroed();
    bad_m.op = 99;
    let mut bad_m_buf = bad_m.encode();
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, MPSET_IOC_MEMBER_OP, &mut bad_m_buf),
        Err(Errno::Einval)
    );
    let mut bad_x = MachPortSetMuxRcvWire::zeroed();
    bad_x.op = 88;
    let mut bad_x_buf = bad_x.encode();
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut bad_x_buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, 0xDEAD_BEEF, &mut bad_m_buf),
        Err(Errno::Enotty)
    );
}

#[test]
fn test_m171_10_on_process_exit_cleanup_and_multi_tenant_survival() {
    let sub = MachPortSetSubsystem::new();
    let (pid_exiting, pid_surviving) = (17170u32, 17171u32);

    let ps_exit = alloc_pset(&sub, pid_exiting);
    let p_exit_1 = alloc_port(&sub, pid_exiting);
    let p_exit_2 = alloc_port(&sub, pid_exiting);
    move_member(&sub, pid_exiting, ps_exit, p_exit_1).unwrap();
    move_member(&sub, pid_exiting, ps_exit, p_exit_2).unwrap();
    enqueue_tag(&sub, pid_exiting, p_exit_1, 0x7777).unwrap();

    let ps_surv = alloc_pset(&sub, pid_surviving);
    let p_surv = alloc_port(&sub, pid_surviving);
    move_member(&sub, pid_surviving, ps_surv, p_surv).unwrap();
    enqueue_tag(&sub, pid_surviving, p_surv, 0x8888).unwrap();

    let mut arm_surv = MachPortSetMuxRcvWire::new_arm_sync_wait(p_surv, 40, 20).encode();
    sub.ioctl(pid_surviving, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut arm_surv)
        .unwrap();

    sub.on_process_exit(0);
    assert_eq!((sub.active_psets_count(), sub.active_ports_count()), (2, 3));

    sub.on_process_exit(pid_exiting);
    assert_eq!((sub.active_psets_count(), sub.active_ports_count()), (1, 1));
    assert_eq!(dequeue_rr(&sub, pid_exiting, ps_exit), Err(Errno::Enoent));
    assert_eq!(enqueue_tag(&sub, pid_surviving, p_exit_1, 0x9999), Err(Errno::Enoent));

    // Surviving tenant's port set and Turnstile sync-wait state remain intact!
    let rcv = dequeue_rr(&sub, pid_surviving, ps_surv).unwrap();
    assert_eq!((rcv.out_selected_port, rcv.out_msg_tag), (p_surv, 0x8888));
    let mut comp = MachPortSetMuxRcvWire::new_complete_sync_wait(p_surv).encode();
    sub.ioctl(pid_surviving, NON_ROOT_EUID, MPSET_IOC_MUX_SYNC_RCV, &mut comp)
        .unwrap();
    assert_eq!(MachPortSetMuxRcvWire::decode(&comp).unwrap().out_boosted_qos, 40);
}

#[test]
fn test_m171_11_global_singleton_sysctl_summary_dev_read_poll_and_user_va_ioctl() {
    GLOBAL_MACH_PORT_SET.reset_for_test();
    assert_eq!(
        GLOBAL_MACH_PORT_SET.format_sysctl_summary(),
        "active_psets=0 member_moves=0 rr_dequeues=0 sync_wait_boosts=0 perm_denials=0"
    );

    let vfs = RamFs::new(false);
    let proc_owner = BsdProcess::spawn_new(17180, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let proc_peer = BsdProcess::spawn_new(17181, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let va = map_user_rw(&proc_owner, 0x5300_0000, 4096);
    let peer_va = map_user_rw(&proc_peer, 0x5300_0000, 4096);

    assert_eq!(
        GLOBAL_MACH_PORT_SET.ioctl_dev_machportset(MPSET_IOC_MEMBER_OP, 0, &proc_owner),
        Err(Errno::Efault)
    );
    assert_eq!(
        GLOBAL_MACH_PORT_SET.ioctl_dev_machportset(0xCAFE_BABE, va, &proc_owner),
        Err(Errno::Enotty)
    );

    // Allocate pset & port via user-VA `ioctl_dev_machportset`.
    write_user_slice(&proc_owner, va, &MachPortSetMemberWire::new_alloc_set().encode());
    assert_eq!(
        GLOBAL_MACH_PORT_SET.ioctl_dev_machportset(MPSET_IOC_MEMBER_OP, va, &proc_owner),
        Ok(0)
    );
    let pset = MachPortSetMemberWire::decode(&read_user_vec(&proc_owner, va, 32))
        .unwrap()
        .pset_name;

    write_user_slice(&proc_owner, va + 0x40, &MachPortSetMemberWire::new_alloc_port().encode());
    assert_eq!(
        GLOBAL_MACH_PORT_SET.ioctl_dev_machportset(MPSET_IOC_MEMBER_OP, va + 0x40, &proc_owner),
        Ok(0)
    );
    let port = MachPortSetMemberWire::decode(&read_user_vec(&proc_owner, va + 0x40, 32))
        .unwrap()
        .port_name;

    // Move member (`member_moves = 1`), enqueue message, and dequeue round-robin (`rr_dequeues = 1`).
    write_user_slice(
        &proc_owner,
        va + 0x80,
        &MachPortSetMemberWire::new_move_member(pset, port).encode(),
    );
    assert_eq!(
        GLOBAL_MACH_PORT_SET.ioctl_dev_machportset(MPSET_IOC_MEMBER_OP, va + 0x80, &proc_owner),
        Ok(0)
    );

    write_user_slice(
        &proc_owner,
        va + 0xC0,
        &MachPortSetMemberWire::new_enqueue_msg(port, 0x4242).encode(),
    );
    assert_eq!(
        GLOBAL_MACH_PORT_SET.ioctl_dev_machportset(MPSET_IOC_MEMBER_OP, va + 0xC0, &proc_owner),
        Ok(0)
    );

    write_user_slice(
        &proc_owner,
        va + 0x100,
        &MachPortSetMuxRcvWire::new_dequeue_rr(pset).encode(),
    );
    assert_eq!(
        GLOBAL_MACH_PORT_SET.ioctl_dev_machportset(MPSET_IOC_MUX_SYNC_RCV, va + 0x100, &proc_owner),
        Ok(0)
    );
    let dq_out = MachPortSetMuxRcvWire::decode(&read_user_vec(&proc_owner, va + 0x100, 32)).unwrap();
    assert_eq!((dq_out.out_selected_port, dq_out.out_msg_tag), (port, 0x4242));

    // Arm & complete `MACH_RCV_SYNC_WAIT` (`sync_wait_boosts = 1`), plus 1 peer `Eperm` (`perm_denials = 1`).
    write_user_slice(
        &proc_owner,
        va + 0x140,
        &MachPortSetMuxRcvWire::new_arm_sync_wait(port, 50, 25).encode(),
    );
    assert_eq!(
        GLOBAL_MACH_PORT_SET.ioctl_dev_machportset(MPSET_IOC_MUX_SYNC_RCV, va + 0x140, &proc_owner),
        Ok(0)
    );
    write_user_slice(
        &proc_peer,
        peer_va,
        &MachPortSetMuxRcvWire::new_dequeue_rr(pset).encode(),
    );
    assert_eq!(
        GLOBAL_MACH_PORT_SET.ioctl_dev_machportset(MPSET_IOC_MUX_SYNC_RCV, peer_va, &proc_peer),
        Err(Errno::Eperm)
    );

    let expected =
        "active_psets=1 member_moves=1 rr_dequeues=1 sync_wait_boosts=1 perm_denials=1";
    assert_eq!(GLOBAL_MACH_PORT_SET.format_sysctl_summary(), expected);
    assert_eq!(GLOBAL_MACH_PORT_SET.format_summary(), expected);
    assert_eq!(GLOBAL_MACH_PORT_SET.telemetry_summary(), expected);

    let status = GLOBAL_MACH_PORT_SET.format_status();
    assert!(status.contains(expected));
    assert_eq!(GLOBAL_MACH_PORT_SET.poll_readiness(), (status.len(), true));
    let mut rbuf = [0u8; 256];
    let rn = GLOBAL_MACH_PORT_SET.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..rn], status.as_bytes());
    assert_eq!(GLOBAL_MACH_PORT_SET.read_at(status.len(), &mut rbuf), Ok(0));

    GLOBAL_MACH_PORT_SET.reset_for_test();
}
