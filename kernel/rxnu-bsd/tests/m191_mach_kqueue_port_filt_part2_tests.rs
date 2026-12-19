#![forbid(unsafe_code)]

//! Stage M191 (`v37.1.0`, Phase XXXIX) — External Host Integration Tests for Darwin 24.2 Mach
//! `EVFILT_MACHPORT` / `filt_machport` Zero-Copy Direct Knote Linker & Single-Consumer Turnstile
//! QoS Wake Chain (`/dev/machknote`, `MachKnoteAttachWire` `48B` & `MachKnoteDirectWakeWire` `40B`
//! Codecs, Per-Port Propagated Waiter QoS, `MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER` Highest-QoS
//! Wake vs Broadcast, `MKNOTE_FFLAG_MACH_RCV_MSG_INLINE` Zero-Copy Receive Bounds, Sender-Over-Waiter
//! Turnstile QoS Boost Propagation, `MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE` `euid == 0` Privilege
//! Guard, 64-Knote `Enomem` Capacity, `on_process_exit` Teardown, and `sysctl [1, 272]`
//! `kern.mach_kqueue_port_filt_summary`).

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_kqueue_port_filt::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

fn attach_knote(
    sub: &MachKqueuePortFiltSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    kq_id: u32,
    port_name: u32,
    fflags: u32,
    waiter_qos: u32,
    rcv_buf_size: u64,
) -> Result<MachKnoteAttachWire, Errno> {
    let mut buf =
        MachKnoteAttachWire::new_attach(kq_id, port_name, fflags, waiter_qos, rcv_buf_size)
            .encode();
    let n = sub.ioctl(caller_pid, caller_euid, MKNOTE_IOC_ATTACH_DETACH, &mut buf)?;
    assert_eq!(n, MACH_KNOTE_ATTACH_WIRE_LEN);
    Ok(MachKnoteAttachWire::decode(&buf).unwrap())
}

fn post_wake(
    sub: &MachKqueuePortFiltSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    port_name: u32,
    sender_qos: u32,
    msg_bytes: u32,
    flags: u32,
    msg_tag: u64,
) -> Result<MachKnoteDirectWakeWire, Errno> {
    let mut buf =
        MachKnoteDirectWakeWire::new_wake(port_name, sender_qos, msg_bytes, flags, msg_tag)
            .encode();
    let n = sub.ioctl(caller_pid, caller_euid, MKNOTE_IOC_POST_WAKE, &mut buf)?;
    assert_eq!(n, MACH_KNOTE_WAKE_WIRE_LEN);
    Ok(MachKnoteDirectWakeWire::decode(&buf).unwrap())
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
fn test_m191_06_zero_copy_inline_receive_bounds_fit_exact_boundary_and_oversized_fallback() {
    let sub = MachKqueuePortFiltSubsystem::new();
    let pid = 19140u32;

    // Attach single-consumer inline knote with `rcv_buf_size = 512` bytes, plus a lower-QoS 64KB knote.
    let both = MKNOTE_FFLAG_MACH_RCV_MSG_INLINE | MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER;
    attach_knote(&sub, pid, NON_ROOT_EUID, 1, 0xA001, both, 45, 512).unwrap();
    attach_knote(&sub, pid, NON_ROOT_EUID, 2, 0xA001, both, 20, 65_536).unwrap();

    // `msg_bytes = 512 == rcv_buf_size` -> zero-copy inline copy succeeds (`out_inline_copied = 1`).
    let fit = post_wake(&sub, pid, NON_ROOT_EUID, 0xA001, 31, 512, 0, 100).unwrap();
    assert_eq!((fit.out_inline_copied, fit.out_direct_rcvs_total), (1, 1));

    // `msg_bytes = 513 > selected knote rcv_buf_size (512)` -> falls back (`out_inline_copied = 0`).
    let big = post_wake(&sub, pid, NON_ROOT_EUID, 0xA001, 31, 513, 0, 101).unwrap();
    assert_eq!((big.out_inline_copied, big.out_direct_rcvs_total), (0, 1));

    // Maximum legal 65536-byte inline message on a 65536-byte buffer succeeds.
    attach_knote(&sub, pid, NON_ROOT_EUID, 3, 0xA002, MKNOTE_FFLAG_MACH_RCV_MSG_INLINE, 30, 65_536).unwrap();
    let max_ok = post_wake(&sub, pid, NON_ROOT_EUID, 0xA002, 30, 65_536, 0, 102).unwrap();
    assert_eq!((max_ok.out_inline_copied, max_ok.out_direct_rcvs_total), (1, 2));
}

#[test]
fn test_m191_07_turnstile_qos_boost_propagation_sender_above_equal_and_below_waiter() {
    let sub = MachKqueuePortFiltSubsystem::new();
    let pid = 19150u32;

    attach_knote(&sub, pid, NON_ROOT_EUID, 1, 0xB001, MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER, 37, 0).unwrap();

    let w_below = post_wake(&sub, pid, NON_ROOT_EUID, 0xB001, 20, 64, 0, 1).unwrap();
    assert_eq!((w_below.out_effective_wake_qos, sub.qos_boost_propagations_count()), (37, 0));

    let w_equal = post_wake(&sub, pid, NON_ROOT_EUID, 0xB001, 37, 64, 0, 2).unwrap();
    assert_eq!((w_equal.out_effective_wake_qos, sub.qos_boost_propagations_count()), (37, 0));

    let w_above = post_wake(&sub, pid, NON_ROOT_EUID, 0xB001, 61, 64, 0, 3).unwrap();
    assert_eq!((w_above.out_effective_wake_qos, sub.qos_boost_propagations_count()), (61, 1));
}

#[test]
fn test_m191_08_broadcast_override_non_root_eperm_and_root_override_all_waiters() {
    let sub = MachKqueuePortFiltSubsystem::new();
    let (user_pid, root_pid) = (19160u32, 1u32);

    attach_knote(&sub, user_pid, NON_ROOT_EUID, 1, 0xC001, MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER, 25, 0).unwrap();
    attach_knote(&sub, user_pid, NON_ROOT_EUID, 2, 0xC001, MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER, 42, 0).unwrap();

    // Unprivileged caller passing `MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE` -> `Eperm` + `perm_denials == 1`.
    assert_eq!(
        post_wake(&sub, user_pid, NON_ROOT_EUID, 0xC001, 50, 128, MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE, 1),
        Err(Errno::Eperm)
    );
    assert_eq!((sub.perm_denials_count(), sub.single_consumer_wakes_count()), (1, 0));

    // Root (`euid == 0`) passing `MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE` wakes ALL 2 knotes.
    let w_root = post_wake(&sub, root_pid, ROOT_EUID, 0xC001, 55, 128, MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE, 2).unwrap();
    assert_eq!(
        (w_root.out_woken_knotes, w_root.out_effective_wake_qos, sub.single_consumer_wakes_count(), sub.qos_boost_propagations_count()),
        (2, 55, 0, 1)
    );
}

#[test]
fn test_m191_09_64_knote_enomem_capacity_input_validation_matrix_and_on_process_exit() {
    let sub = MachKqueuePortFiltSubsystem::new();
    let (pid_a, pid_b) = (19170u32, 19171u32);

    assert_eq!(attach_knote(&sub, 0, NON_ROOT_EUID, 1, 1, 0, 31, 0), Err(Errno::Einval));
    assert_eq!(attach_knote(&sub, pid_a, NON_ROOT_EUID, 0, 1, 0, 31, 0), Err(Errno::Einval));
    assert_eq!(attach_knote(&sub, pid_a, NON_ROOT_EUID, 1, 0, 0, 31, 0), Err(Errno::Einval));
    assert_eq!(attach_knote(&sub, pid_a, NON_ROOT_EUID, 1, 1, 0, 64, 0), Err(Errno::Einval));
    assert_eq!(attach_knote(&sub, pid_a, NON_ROOT_EUID, 1, 1, 0x04, 31, 0), Err(Errno::Einval));
    assert_eq!(attach_knote(&sub, pid_a, NON_ROOT_EUID, 1, 1, MKNOTE_FFLAG_MACH_RCV_MSG_INLINE, 31, 63), Err(Errno::Einval));
    assert_eq!(attach_knote(&sub, pid_a, NON_ROOT_EUID, 1, 1, MKNOTE_FFLAG_MACH_RCV_MSG_INLINE, 31, 65_537), Err(Errno::Einval));

    assert_eq!(post_wake(&sub, pid_a, NON_ROOT_EUID, 0, 31, 64, 0, 0), Err(Errno::Einval));
    assert_eq!(post_wake(&sub, pid_a, NON_ROOT_EUID, 1, 64, 64, 0, 0), Err(Errno::Einval));
    assert_eq!(post_wake(&sub, pid_a, NON_ROOT_EUID, 1, 31, 0, 0, 0), Err(Errno::Einval));
    assert_eq!(post_wake(&sub, pid_a, NON_ROOT_EUID, 1, 31, 65_537, 0, 0), Err(Errno::Einval));
    assert_eq!(post_wake(&sub, pid_a, NON_ROOT_EUID, 1, 31, 64, 0x02, 0), Err(Errno::Einval));

    let mut bad_op = MachKnoteAttachWire::zeroed();
    bad_op.op = 99;
    let mut bad_buf = bad_op.encode();
    assert_eq!(sub.ioctl(pid_a, NON_ROOT_EUID, MKNOTE_IOC_ATTACH_DETACH, &mut bad_buf), Err(Errno::Einval));
    assert_eq!(sub.ioctl(pid_a, NON_ROOT_EUID, 0xDEAD_BEEF, &mut bad_buf), Err(Errno::Enotty));
    let mut short_attach = [0u8; 47];
    assert_eq!(sub.ioctl(pid_a, NON_ROOT_EUID, MKNOTE_IOC_ATTACH_DETACH, &mut short_attach), Err(Errno::Einval));
    let mut short_wake = [0u8; 39];
    assert_eq!(sub.ioctl(pid_a, NON_ROOT_EUID, MKNOTE_IOC_POST_WAKE, &mut short_wake), Err(Errno::Einval));

    // Fill all `MKNOTE_MAX_KNOTES (64)` slots: 40 owned by `pid_a`, 24 owned by `pid_b`.
    for i in 0..40u32 {
        attach_knote(&sub, pid_a, NON_ROOT_EUID, 100 + i, 0xD000 + i, 0, 31, 0).unwrap();
    }
    for i in 40..(MKNOTE_MAX_KNOTES as u32) {
        attach_knote(&sub, pid_b, NON_ROOT_EUID, 100 + i, 0xD000 + i, 0, 31, 0).unwrap();
    }
    assert_eq!(sub.active_knotes_count(), MKNOTE_MAX_KNOTES);
    assert_eq!(attach_knote(&sub, pid_a, NON_ROOT_EUID, 999, 0xD999, 0, 31, 0), Err(Errno::Enomem));

    sub.on_process_exit(0);
    assert_eq!(sub.active_knotes_count(), 64);
    sub.on_process_exit(pid_a);
    assert_eq!(sub.active_knotes_count(), 24);
    attach_knote(&sub, pid_b, NON_ROOT_EUID, 999, 0xD999, 0, 31, 0).unwrap();
    assert_eq!(sub.active_knotes_count(), 25);
}

#[test]
fn test_m191_10_global_singleton_sysctl_272_summary_dev_machknote_read_poll_and_user_va_ioctl() {
    GLOBAL_MACH_KQUEUE_PORT_FILT.reset_for_test();
    assert_eq!(
        GLOBAL_MACH_KQUEUE_PORT_FILT.format_sysctl_summary(),
        "active_knotes=0 direct_inline_rcvs=0 single_consumer_wakes=0 qos_boost_propagations=0 perm_denials=0"
    );

    let vfs = RamFs::new(false);
    let proc_waiter = BsdProcess::spawn_new(19180, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let proc_sender = BsdProcess::spawn_new(19181, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let w_va = map_user_rw(&proc_waiter, 0x4B00_0000, 4096);
    let s_va = map_user_rw(&proc_sender, 0x4B00_0000, 4096);

    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.ioctl_dev_machknote(MKNOTE_IOC_ATTACH_DETACH, 0, &proc_waiter), Err(Errno::Efault));
    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.ioctl_dev_machknote(0xCAFE_BABE, w_va, &proc_waiter), Err(Errno::Enotty));

    let both = MKNOTE_FFLAG_MACH_RCV_MSG_INLINE | MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER;
    let a1 = MachKnoteAttachWire::new_attach(1, 0xE191, both, 22, 2048);
    write_user_slice(&proc_waiter, w_va, &a1.encode());
    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.ioctl_dev_machknote(MKNOTE_IOC_ATTACH_DETACH, w_va, &proc_waiter), Ok(0));

    let a2 = MachKnoteAttachWire::new_attach(2, 0xE191, both, 40, 4096);
    write_user_slice(&proc_waiter, w_va, &a2.encode());
    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.ioctl_dev_machknote(MKNOTE_IOC_ATTACH_DETACH, w_va, &proc_waiter), Ok(0));
    let a2_out = MachKnoteAttachWire::decode(&read_user_vec(&proc_waiter, w_va, 48)).unwrap();
    assert_eq!((a2_out.out_active_knotes, a2_out.out_propagated_qos), (2, 40));

    let bad_wake = MachKnoteDirectWakeWire::new_wake(0xE191, 55, 1024, MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE, 0x1910_0001);
    write_user_slice(&proc_sender, s_va, &bad_wake.encode());
    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.ioctl_dev_machknote(MKNOTE_IOC_POST_WAKE, s_va, &proc_sender), Err(Errno::Eperm));

    let ok_wake = MachKnoteDirectWakeWire::new_wake(0xE191, 58, 1024, 0, 0x1910_0002);
    write_user_slice(&proc_sender, s_va, &ok_wake.encode());
    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.ioctl_dev_machknote(MKNOTE_IOC_POST_WAKE, s_va, &proc_sender), Ok(0));
    let wake_out = MachKnoteDirectWakeWire::decode(&read_user_vec(&proc_sender, s_va, 40)).unwrap();
    assert_eq!(
        (wake_out.out_woken_knotes, wake_out.out_inline_copied, wake_out.out_effective_wake_qos, wake_out.out_direct_rcvs_total),
        (1, 1, 58, 1)
    );

    let expected =
        "active_knotes=2 direct_inline_rcvs=1 single_consumer_wakes=1 qos_boost_propagations=1 perm_denials=1";
    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.format_sysctl_summary(), expected);
    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.format_summary(), expected);
    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.telemetry_summary(), expected);

    let status = GLOBAL_MACH_KQUEUE_PORT_FILT.format_status();
    assert!(status.contains(DEV_MACHKNOTE_PATH) && status.contains(expected));
    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.poll_readiness(), (status.len(), true));
    let mut rbuf = [0u8; 256];
    let rn = GLOBAL_MACH_KQUEUE_PORT_FILT.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..rn], status.as_bytes());
    assert_eq!(GLOBAL_MACH_KQUEUE_PORT_FILT.read_at(status.len(), &mut rbuf), Ok(0));

    GLOBAL_MACH_KQUEUE_PORT_FILT.reset_for_test();
}
