#![forbid(unsafe_code)]

//! Stage M196 (`v38.1.0`, Bicentennial Phase XL) — External Host Integration Tests (Part 3: `10..11`)
//! for `GLOBAL_MACH_KMSG_SIG_GUARD`, `/dev/machkmsgsig` User VM `ioctl` / `read_at` / `poll`,
//! `sysctl [1, 277]` Summary, and 8-Thread Concurrent Enqueue-Sign & Verify-Dequeue Stress.

use std::sync::Arc;
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_kmsg_sig_guard::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROOT_EUID: u32 = 0;
const NON_ROOT_EUID: u32 = 501;

#[allow(clippy::too_many_arguments)]
fn enqueue_sign(
    sub: &MachKmsgSigGuardSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    port_name: u32,
    msg_id: u32,
    body_bytes: u32,
    ool_desc_count: u32,
    sender_base_qos: u32,
    relpri_delta: i32,
    body_digest: u64,
) -> Result<MachKmsgEnqueueSignWire, Errno> {
    let mut buf = MachKmsgEnqueueSignWire::new_enqueue(
        port_name,
        msg_id,
        body_bytes,
        ool_desc_count,
        sender_base_qos,
        relpri_delta,
        body_digest,
    )
    .encode();
    let n = sub.ioctl(caller_pid, caller_euid, MKMSG_IOC_ENQUEUE_SIGN, &mut buf)?;
    assert_eq!(n, MACH_KMSG_SIGN_WIRE_LEN);
    Ok(MachKmsgEnqueueSignWire::decode(&buf).unwrap())
}

fn verify_dequeue(
    sub: &MachKmsgSigGuardSubsystem,
    caller_pid: u32,
    caller_euid: u32,
    kmsg_handle: u64,
    expected_sig: u64,
    verify_body_digest: u64,
    expected_msg_id: u32,
    consume_flag: u32,
) -> Result<MachKmsgVerifyDequeueWire, (Errno, MachKmsgVerifyDequeueWire)> {
    let mut buf = MachKmsgVerifyDequeueWire::new_verify(
        kmsg_handle,
        expected_sig,
        verify_body_digest,
        expected_msg_id,
        consume_flag,
    )
    .encode();
    match sub.ioctl(caller_pid, caller_euid, MKMSG_IOC_VERIFY_DEQUEUE, &mut buf) {
        Ok(n) => {
            assert_eq!(n, MACH_KMSG_VERIFY_WIRE_LEN);
            Ok(MachKmsgVerifyDequeueWire::decode(&buf).unwrap())
        }
        Err(err) => Err((err, MachKmsgVerifyDequeueWire::decode(&buf).unwrap())),
    }
}

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

#[test]
fn test_m196_10_global_singleton_dev_machkmsgsig_user_vm_ioctl_read_at_poll_and_sysctl_277_summary() {
    GLOBAL_MACH_KMSG_SIG_GUARD.reset_for_test();
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.format_sysctl_summary(),
        "queued_kmsgs=0 kmsgs_signed=0 kmsgs_verified_dequeued=0 ikm_sig_traps=0 perm_denials=0"
    );

    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(19630, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(19631, ROOT_EUID, Arc::clone(&vfs), false);
    let u_va = map_user_rw(&user_proc, 0x4D00_0000, 4096);
    let r_va = map_user_rw(&root_proc, 0x4D00_0000, 4096);

    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(MKMSG_IOC_ENQUEUE_SIGN, 0, &user_proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(0xCAFE_BABE, u_va, &user_proc),
        Err(Errno::Enotty)
    );

    let bad_boost = MachKmsgEnqueueSignWire::new_enqueue(0x6100, 501, 256, 2, 31, 4, 0xABCD_0001);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(u_va, &bad_boost.encode())
        .unwrap();
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(MKMSG_IOC_ENQUEUE_SIGN, u_va, &user_proc),
        Err(Errno::Eperm)
    );

    let r_enq = MachKmsgEnqueueSignWire::new_enqueue(0x6101, 502, 512, 4, 47, 8, 0xABCD_0002);
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(r_va, &r_enq.encode())
        .unwrap();
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(MKMSG_IOC_ENQUEUE_SIGN, r_va, &root_proc),
        Ok(0)
    );

    let u_enq = MachKmsgEnqueueSignWire::new_enqueue(0x6102, 503, 1024, 1, 36, -6, 0xABCD_0003);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(u_va, &u_enq.encode())
        .unwrap();
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(MKMSG_IOC_ENQUEUE_SIGN, u_va, &user_proc),
        Ok(0)
    );
    let u_signed = MachKmsgEnqueueSignWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(u_va, 48).unwrap(),
    )
    .unwrap();

    let bad_ver = MachKmsgVerifyDequeueWire::new_verify(
        u_signed.out_kmsg_handle,
        u_signed.out_ikm_signature ^ 0xFF,
        0xABCD_0003,
        503,
        MKMSG_CONSUME_DEQUEUE,
    );
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(u_va + 0x80, &bad_ver.encode())
        .unwrap();
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(
            MKMSG_IOC_VERIFY_DEQUEUE,
            u_va + 0x80,
            &user_proc
        ),
        Err(Errno::Eperm)
    );
    let bad_ver_out = MachKmsgVerifyDequeueWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(u_va + 0x80, 40)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bad_ver_out.out_sig_traps, 1);

    let ok_ver = MachKmsgVerifyDequeueWire::new_verify(
        u_signed.out_kmsg_handle,
        u_signed.out_ikm_signature,
        0xABCD_0003,
        503,
        MKMSG_CONSUME_DEQUEUE,
    );
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(u_va + 0x100, &ok_ver.encode())
        .unwrap();
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(
            MKMSG_IOC_VERIFY_DEQUEUE,
            u_va + 0x100,
            &user_proc
        ),
        Ok(0)
    );
    let ok_ver_out = MachKmsgVerifyDequeueWire::decode(
        &user_proc
            .task
            .vm
            .lock()
            .read_user_bytes(u_va + 0x100, 40)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (ok_ver_out.out_effective_qos, ok_ver_out.out_sig_traps),
        (30, 1)
    );

    let expected =
        "queued_kmsgs=1 kmsgs_signed=2 kmsgs_verified_dequeued=1 ikm_sig_traps=1 perm_denials=1";
    assert_eq!(GLOBAL_MACH_KMSG_SIG_GUARD.format_sysctl_summary(), expected);
    assert_eq!(GLOBAL_MACH_KMSG_SIG_GUARD.format_summary(), expected);
    assert_eq!(GLOBAL_MACH_KMSG_SIG_GUARD.telemetry_summary(), expected);

    let status = GLOBAL_MACH_KMSG_SIG_GUARD.format_status();
    assert!(
        status.contains(DEV_MACHKMSGSIG_PATH)
            && status.contains("277")
            && status.contains(expected)
    );
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.poll_readiness(),
        (status.len(), true)
    );

    let mut empty = [];
    assert_eq!(GLOBAL_MACH_KMSG_SIG_GUARD.read_at(0, &mut empty), Ok(0));
    let mut rbuf = [0u8; 256];
    let n1 = GLOBAL_MACH_KMSG_SIG_GUARD
        .read_at(0, &mut rbuf[..20])
        .unwrap();
    let n2 = GLOBAL_MACH_KMSG_SIG_GUARD
        .read_at(20, &mut rbuf[20..])
        .unwrap();
    assert_eq!(&rbuf[..n1 + n2], status.as_bytes());
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.read_at(status.len(), &mut rbuf),
        Ok(0)
    );

    GLOBAL_MACH_KMSG_SIG_GUARD.reset_for_test();
}

#[test]
fn test_m196_11_multithreaded_concurrent_enqueue_sign_and_verify_dequeue_stress() {
    let sub = Arc::new(MachKmsgSigGuardSubsystem::new());
    let mut workers = Vec::new();

    for tid in 0..8u32 {
        let sub_cl = Arc::clone(&sub);
        workers.push(thread::spawn(move || {
            let pid = 20_000 + tid;
            for iter in 0..25u32 {
                let msg_id = (tid << 16) | iter;
                let digest = ((pid as u64) << 32) | (iter as u64);

                assert_eq!(
                    enqueue_sign(
                        &sub_cl,
                        pid,
                        NON_ROOT_EUID,
                        0x7000 + tid,
                        msg_id,
                        128,
                        2,
                        31,
                        3,
                        digest
                    ),
                    Err(Errno::Eperm)
                );

                let enq = enqueue_sign(
                    &sub_cl,
                    pid,
                    NON_ROOT_EUID,
                    0x7000 + tid,
                    msg_id,
                    128,
                    2,
                    31,
                    -4,
                    digest,
                )
                .unwrap();
                assert!(verify_dequeue(
                    &sub_cl,
                    pid,
                    NON_ROOT_EUID,
                    enq.out_kmsg_handle,
                    enq.out_ikm_signature ^ 1,
                    digest,
                    msg_id,
                    0
                )
                .is_err());
                let deq = verify_dequeue(
                    &sub_cl,
                    pid,
                    NON_ROOT_EUID,
                    enq.out_kmsg_handle,
                    enq.out_ikm_signature,
                    digest,
                    msg_id,
                    1,
                )
                .unwrap();
                assert_eq!(deq.out_effective_qos, 27);
            }
        }));
    }

    for w in workers {
        w.join().unwrap();
    }

    assert_eq!(
        sub.format_sysctl_summary(),
        "queued_kmsgs=0 kmsgs_signed=200 kmsgs_verified_dequeued=200 ikm_sig_traps=200 perm_denials=200"
    );
}
