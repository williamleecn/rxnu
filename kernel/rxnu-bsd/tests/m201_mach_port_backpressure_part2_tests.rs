//! Stage M201 (`v39.1.0`, Phase XLI) — External Host Integration Tests (Part 2: `MACH_SEND_ALWAYS`
//! `euid == 0` Bypass, `bin-machqlimctl` Replay, Validation Matrix, 64-Port `Enomem` Capacity &
//! `on_process_exit` Reaping, `/dev/machqlim` User-VM `ioctl` + `sysctl [1, 282]`, and 8-Thread Stress).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_port_backpressure::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

fn config_port(
    sub: &MachPortBackpressureSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    req: MachPortQlimConfigWire,
) -> Result<MachPortQlimConfigWire, Errno> {
    let mut buf = req.encode();
    let n = sub.ioctl(caller_pid, caller_euid, MQLIM_IOC_CONFIG_PORT, &mut buf)?;
    assert_eq!(n, MACH_PORT_QLIM_CONFIG_WIRE_LEN);
    Ok(MachPortQlimConfigWire::decode(&buf).unwrap())
}

#[allow(clippy::too_many_arguments)]
fn send_arbitrate(
    sub: &MachPortBackpressureSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    port_id: u32,
    sender_tid: u32,
    send_flags: u32,
    qos_tier: u8,
    rel_prio: u8,
    msg_bytes: u16,
    msg_tag: u64,
) -> Result<MachPortSendThrottleWire, Errno> {
    let mut buf = MachPortSendThrottleWire::new_send(
        port_id,
        sender_tid,
        send_flags,
        qos_tier,
        rel_prio,
        msg_bytes,
        msg_tag,
    )
    .encode();
    let n = sub.ioctl(caller_pid, caller_euid, MQLIM_IOC_ENQUEUE_ARBITRATE, &mut buf)?;
    assert_eq!(n, MACH_PORT_SEND_THROTTLE_WIRE_LEN);
    Ok(MachPortSendThrottleWire::decode(&buf).unwrap())
}

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

#[test]
fn test_m201_07_mach_send_always_priv_root_bypass_and_non_root_eperm_denial() {
    let sub = MachPortBackpressureSubsystem::new();
    let (user_pid, root_pid) = (20108u32, 1u32);

    config_port(
        &sub,
        user_pid,
        NON_ROOT_EUID,
        MachPortQlimConfigWire::new_create_port(700, 1, 1, 0),
    )
    .unwrap();
    send_arbitrate(&sub, user_pid, NON_ROOT_EUID, 700, 50, MQLIM_SEND_NONBLOCK, 3, 0, 64, 1).unwrap();

    // Non-root `MQLIM_SEND_ALWAYS_PRIV` is rejected with `Errno::Eperm` + `perm_denials += 1`.
    assert_eq!(
        send_arbitrate(&sub, user_pid, NON_ROOT_EUID, 700, 50, MQLIM_SEND_ALWAYS_PRIV, 6, 0, 64, 2),
        Err(Errno::Eperm)
    );
    assert_eq!((sub.perm_denials_count(), sub.port_snapshot(700).unwrap().queued_msgs), (1, 1));

    // Root `MQLIM_SEND_ALWAYS_PRIV` bypasses BOTH `qlimit = 1` and `per_sender_cap = 1`.
    let bypass =
        send_arbitrate(&sub, root_pid, ROOT_EUID, 700, 50, MQLIM_SEND_ALWAYS_PRIV, 6, 0, 64, 3).unwrap();
    assert_eq!(
        (bypass.out_verdict, bypass.out_queued_msgs, bypass.out_sender_inflight),
        (MQLIM_VERDICT_BYPASS_ENQUEUED, 2, 2)
    );
    assert!(sub.port_queued_snapshots(700).unwrap()[1].bypass_quota);
}

#[test]
fn test_m201_08_bin_machqlimctl_exact_end_to_end_protocol_replay() {
    let sub = MachPortBackpressureSubsystem::new();
    let pid = 20109u32;

    config_port(
        &sub,
        pid,
        NON_ROOT_EUID,
        MachPortQlimConfigWire::new_create_port(201, 2, 1, 0xCAFE_0201),
    )
    .unwrap();

    let m1 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 201, 101, MQLIM_SEND_NONBLOCK, 3, 0, 64, 0x20101).unwrap();
    assert_eq!(m1.out_verdict, MQLIM_VERDICT_ENQUEUED);

    assert_eq!(
        send_arbitrate(&sub, pid, NON_ROOT_EUID, 201, 101, MQLIM_SEND_NONBLOCK, 3, 0, 64, 0x20101),
        Err(Errno::Eagain)
    );

    let m2 = send_arbitrate(&sub, pid, NON_ROOT_EUID, 201, 102, MQLIM_SEND_NONBLOCK, 4, 0, 64, 0x20102).unwrap();
    assert_eq!((m2.out_verdict, m2.out_queued_msgs), (MQLIM_VERDICT_ENQUEUED, 2));

    let park =
        send_arbitrate(&sub, pid, NON_ROOT_EUID, 201, 103, MQLIM_SEND_WAIT_TURNSTILE, 6, 10, 64, 0x20103).unwrap();
    assert_eq!(
        (park.out_verdict, park.out_inherited_qos),
        (MQLIM_VERDICT_PARKED_TURNSTILE, 6)
    );

    let deq = config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(201)).unwrap();
    assert_eq!(deq.out_woken_sender_tid, 103);

    config_port(&sub, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_destroy_port(201)).unwrap();
    assert_eq!(
        sub.format_summary(),
        "active_ports=0 messages_enqueued=3 sender_quota_throttles=1 turnstile_wake_promotions=1 perm_denials=0"
    );
}

#[test]
fn test_m201_09_input_validation_einval_enoent_enotty_matrix() {
    let sub = MachPortBackpressureSubsystem::new();
    let pid = 20110u32;

    assert_eq!(config_port(&sub, 0, ROOT_EUID, MachPortQlimConfigWire::new_create_port(1, 5, 2, 0)), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_create_port(0, 5, 2, 0)), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_create_port(1, 0, 0, 0)), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_create_port(1, 65, 1, 0)), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_create_port(1, 5, 0, 0)), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_create_port(1, 5, 6, 0)), Err(Errno::Einval));

    let mut bad_op = MachPortQlimConfigWire::zeroed();
    bad_op.op = 99;
    bad_op.port_id = 1;
    assert_eq!(config_port(&sub, pid, ROOT_EUID, bad_op), Err(Errno::Einval));
    assert_eq!(config_port(&sub, pid, ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(999)), Err(Errno::Enoent));

    assert_eq!(send_arbitrate(&sub, 0, ROOT_EUID, 1, 1, 0, 3, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 0, 1, 0, 3, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 1, 0, 0, 3, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 1, 1, 0x08, 3, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 1, 1, 0, 0, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 1, 1, 0, 7, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(send_arbitrate(&sub, pid, ROOT_EUID, 999, 1, 0, 3, 0, 64, 0), Err(Errno::Enoent));

    let mut short_cfg = [0u8; 47];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, MQLIM_IOC_CONFIG_PORT, &mut short_cfg), Err(Errno::Einval));
    let mut short_snd = [0u8; 39];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, MQLIM_IOC_ENQUEUE_ARBITRATE, &mut short_snd), Err(Errno::Einval));
    let mut full = [0u8; 48];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));

    assert_eq!((sub.perm_denials_count(), sub.sender_quota_throttles_count()), (0, 0));
}

#[test]
fn test_m201_10_64_port_enomem_capacity_and_on_process_exit_port_and_waiter_reaping() {
    let sub = MachPortBackpressureSubsystem::new();
    let (pid_a, pid_b, pid_c) = (20120u32, 20121u32, 20122u32);

    for p in 1..=40u32 {
        config_port(&sub, pid_a, NON_ROOT_EUID, MachPortQlimConfigWire::new_create_port(p, 1, 1, 0)).unwrap();
    }
    for p in 41..=(MQLIM_MAX_PORTS as u32) {
        config_port(&sub, pid_b, NON_ROOT_EUID, MachPortQlimConfigWire::new_create_port(p, 1, 1, 0)).unwrap();
    }
    assert_eq!(sub.active_ports_count(), MQLIM_MAX_PORTS);
    assert_eq!(
        config_port(&sub, pid_a, NON_ROOT_EUID, MachPortQlimConfigWire::new_create_port(999, 1, 1, 0)),
        Err(Errno::Enomem)
    );

    // Fill `pid_b`'s port 41 (`qlimit = 1`) and park both a `pid_a` (`qos = 6`) waiter and `pid_c` (`qos = 3`) waiter.
    send_arbitrate(&sub, pid_b, NON_ROOT_EUID, 41, 1, MQLIM_SEND_NONBLOCK, 2, 0, 32, 1).unwrap();
    send_arbitrate(&sub, pid_a, NON_ROOT_EUID, 41, 801, MQLIM_SEND_WAIT_TURNSTILE, 6, 0, 32, 2).unwrap();
    send_arbitrate(&sub, pid_c, NON_ROOT_EUID, 41, 802, MQLIM_SEND_WAIT_TURNSTILE, 3, 0, 32, 3).unwrap();
    assert_eq!(sub.port_snapshot(41).unwrap().inherited_qos, 6);

    sub.on_process_exit(0);
    assert_eq!(sub.active_ports_count(), 64);

    // `pid_a` exiting reaps its 40 ports AND purges its parked `qos = 6` waiter from port 41, de-boosting port 41 to `3`!
    sub.on_process_exit(pid_a);
    assert_eq!(sub.active_ports_count(), 24);
    let snap41 = sub.port_snapshot(41).unwrap();
    assert_eq!((snap41.parked_waiters, snap41.inherited_qos), (1, 3));

    let d = config_port(&sub, pid_b, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(41)).unwrap();
    assert_eq!(d.out_woken_sender_tid, 802);
}

#[test]
fn test_m201_11_ioctl_dev_machqlim_user_vm_read_at_poll_and_sysctl_282_summary() {
    GLOBAL_MACH_PORT_BACKPRESSURE.reset_for_test();
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.format_summary(),
        "active_ports=0 messages_enqueued=0 sender_quota_throttles=0 turnstile_wake_promotions=0 perm_denials=0"
    );

    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(20130, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(20131, ROOT_EUID, Arc::clone(&vfs), false);
    let u_va = map_user_rw(&user_proc, 0x5100_0000, 4096);
    let r_va = map_user_rw(&root_proc, 0x5100_0000, 4096);

    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_CONFIG_PORT, 0, &user_proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(0xCAFE_BABE, u_va, &user_proc),
        Err(Errno::Enotty)
    );

    // Create port 88 (`qlimit = 2`, `per_sender_cap = 1`) via user VM.
    let c = MachPortQlimConfigWire::new_create_port(88, 2, 1, 0x201);
    user_proc.task.vm.lock().write_user_bytes(u_va, &c.encode()).unwrap();
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_CONFIG_PORT, u_va, &user_proc), Ok(0));

    // Enqueue 1 (`tid = 1`), burst throttle (`Eagain`), unprivileged `SEND_ALWAYS_PRIV` (`Eperm`), enqueue 2 (`tid = 2`).
    let e1 = MachPortSendThrottleWire::new_send(88, 1, MQLIM_SEND_NONBLOCK, 3, 0, 64, 1);
    user_proc.task.vm.lock().write_user_bytes(u_va, &e1.encode()).unwrap();
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, u_va, &user_proc), Ok(0));
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, u_va, &user_proc),
        Err(Errno::Eagain)
    );

    let unpriv_bypass = MachPortSendThrottleWire::new_send(88, 1, MQLIM_SEND_ALWAYS_PRIV, 6, 0, 64, 2);
    user_proc.task.vm.lock().write_user_bytes(u_va, &unpriv_bypass.encode()).unwrap();
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, u_va, &user_proc),
        Err(Errno::Eperm)
    );

    let e2 = MachPortSendThrottleWire::new_send(88, 2, MQLIM_SEND_NONBLOCK, 4, 0, 64, 3);
    user_proc.task.vm.lock().write_user_bytes(u_va, &e2.encode()).unwrap();
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, u_va, &user_proc), Ok(0));

    // Park `tid = 3` (`qos = 5`) on full queue, dequeue + wake `tid = 3`, then root `SEND_ALWAYS_PRIV`.
    let park = MachPortSendThrottleWire::new_send(88, 3, MQLIM_SEND_WAIT_TURNSTILE, 5, 9, 64, 4);
    user_proc.task.vm.lock().write_user_bytes(u_va, &park.encode()).unwrap();
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, u_va, &user_proc), Ok(0));

    let dw = MachPortQlimConfigWire::new_dequeue_wake(88);
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x80, &dw.encode()).unwrap();
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_CONFIG_PORT, u_va + 0x80, &user_proc),
        Ok(0)
    );
    let dw_out = MachPortQlimConfigWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(u_va + 0x80, 48).unwrap(),
    )
    .unwrap();
    assert_eq!(dw_out.out_woken_sender_tid, 3);

    let root_bypass = MachPortSendThrottleWire::new_send(88, 9, MQLIM_SEND_ALWAYS_PRIV, 6, 0, 64, 5);
    root_proc.task.vm.lock().write_user_bytes(r_va, &root_bypass.encode()).unwrap();
    assert_eq!(
        GLOBAL_MACH_PORT_BACKPRESSURE.ioctl_dev_machqlim(MQLIM_IOC_ENQUEUE_ARBITRATE, r_va, &root_proc),
        Ok(0)
    );

    let expected =
        "active_ports=1 messages_enqueued=4 sender_quota_throttles=1 turnstile_wake_promotions=1 perm_denials=1";
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.format_summary(), expected);
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.format_sysctl_summary(), expected);
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.telemetry_summary(), expected);

    let status = GLOBAL_MACH_PORT_BACKPRESSURE.format_status();
    assert!(status.contains(DEV_MACHQLIM_PATH) && status.contains("282") && status.contains(expected));
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.poll_readiness(), (status.len(), true));

    let mut rbuf = [0u8; 256];
    let n1 = GLOBAL_MACH_PORT_BACKPRESSURE.read_at(0, &mut rbuf[..22]).unwrap();
    let n2 = GLOBAL_MACH_PORT_BACKPRESSURE.read_at(22, &mut rbuf[22..]).unwrap();
    assert_eq!(&rbuf[..n1 + n2], status.as_bytes());
    assert_eq!(GLOBAL_MACH_PORT_BACKPRESSURE.read_at(status.len(), &mut rbuf), Ok(0));

    GLOBAL_MACH_PORT_BACKPRESSURE.reset_for_test();
}

#[test]
fn test_m201_12_multithreaded_concurrent_backpressure_and_turnstile_wake_stress() {
    let sub = Arc::new(MachPortBackpressureSubsystem::new());
    let mut workers = Vec::new();

    for tid in 0..8u32 {
        let sub_cl = Arc::clone(&sub);
        workers.push(thread::spawn(move || {
            let pid = 21_000 + tid;
            let port_id = 900 + tid;
            config_port(
                &sub_cl,
                pid,
                NON_ROOT_EUID,
                MachPortQlimConfigWire::new_create_port(port_id, 2, 1, tid as u64),
            )
            .unwrap();

            for iter in 0..20u32 {
                let s1 = 100 + iter * 3;
                let s2 = s1 + 1;
                let s3 = s1 + 2;
                send_arbitrate(&sub_cl, pid, NON_ROOT_EUID, port_id, s1, MQLIM_SEND_NONBLOCK, 3, 0, 64, 1).unwrap();
                assert_eq!(
                    send_arbitrate(&sub_cl, pid, NON_ROOT_EUID, port_id, s1, MQLIM_SEND_NONBLOCK, 3, 0, 64, 2),
                    Err(Errno::Eagain)
                );
                assert_eq!(
                    send_arbitrate(&sub_cl, pid, NON_ROOT_EUID, port_id, s1, MQLIM_SEND_ALWAYS_PRIV, 6, 0, 64, 3),
                    Err(Errno::Eperm)
                );
                send_arbitrate(&sub_cl, pid, NON_ROOT_EUID, port_id, s2, MQLIM_SEND_NONBLOCK, 4, 0, 64, 4).unwrap();
                send_arbitrate(&sub_cl, pid, NON_ROOT_EUID, port_id, s3, MQLIM_SEND_WAIT_TURNSTILE, 6, 8, 64, 5).unwrap();

                let d1 = config_port(&sub_cl, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(port_id)).unwrap();
                assert_eq!(d1.out_woken_sender_tid, s3);
                config_port(&sub_cl, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(port_id)).unwrap();
                config_port(&sub_cl, pid, NON_ROOT_EUID, MachPortQlimConfigWire::new_dequeue_wake(port_id)).unwrap();
            }
        }));
    }

    for w in workers {
        w.join().unwrap();
    }

    assert_eq!(
        sub.format_summary(),
        "active_ports=8 messages_enqueued=480 sender_quota_throttles=160 turnstile_wake_promotions=160 perm_denials=160"
    );
}
