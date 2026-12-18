#![forbid(unsafe_code)]

//! Stage M196 (`v38.1.0`, Bicentennial Phase XL) — External Host Integration Tests (Part 2: `07..11`)
//! for Cross-PID Ownership & Root Override, Validation Matrix, 64-Kmsg Capacity & `on_process_exit`,
//! `/dev/machkmsgsig` User VM `ioctl`, `sysctl [1, 277]`, and 8-Thread Concurrency Stress.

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
fn test_m196_07_cross_pid_ownership_isolation_trap_and_root_receiver_override() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let (owner_pid, other_pid, root_pid) = (19610u32, 19611u32, 1u32);
    let digest = 0x55AA_55AA_1960_0007_u64;

    let m1 = enqueue_sign(&sub, owner_pid, NON_ROOT_EUID, 0x4100, 77, 128, 0, 33, 0, digest).unwrap();
    let m2 = enqueue_sign(&sub, owner_pid, NON_ROOT_EUID, 0x4100, 78, 128, 0, 39, 0, digest).unwrap();

    // Unrelated unprivileged PID attempting dequeue with valid handle & signature traps!
    let (err, trap_w) = verify_dequeue(
        &sub,
        other_pid,
        502,
        m1.out_kmsg_handle,
        m1.out_ikm_signature,
        digest,
        77,
        1,
    )
    .unwrap_err();
    assert_eq!(
        (err, trap_w.out_sig_traps, sub.queued_kmsgs_count()),
        (Errno::Eperm, 1, 2)
    );

    // Root (`caller_euid == 0`) on another PID is authorized to verify and dequeue `m1`.
    let root_deq = verify_dequeue(
        &sub,
        root_pid,
        ROOT_EUID,
        m1.out_kmsg_handle,
        m1.out_ikm_signature,
        digest,
        77,
        1,
    )
    .unwrap();
    assert_eq!((root_deq.out_effective_qos, root_deq.out_sig_traps), (33, 1));

    // Owner PID can verify and dequeue `m2`.
    let owner_deq = verify_dequeue(
        &sub,
        owner_pid,
        NON_ROOT_EUID,
        m2.out_kmsg_handle,
        m2.out_ikm_signature,
        digest,
        78,
        1,
    )
    .unwrap();
    assert_eq!(
        (
            owner_deq.out_effective_qos,
            sub.queued_kmsgs_count(),
            sub.kmsgs_verified_dequeued_count()
        ),
        (39, 0, 2)
    );
}

#[test]
fn test_m196_08_input_validation_einval_matrix_and_unknown_ioctl_enotty() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let pid = 19608u32;

    assert_eq!(enqueue_sign(&sub, 0, ROOT_EUID, 1, 1, 24, 0, 31, 0, 0), Err(Errno::Einval));
    assert_eq!(enqueue_sign(&sub, pid, ROOT_EUID, 0, 1, 24, 0, 31, 0, 0), Err(Errno::Einval));
    assert_eq!(enqueue_sign(&sub, pid, ROOT_EUID, 1, 1, 0, 0, 31, 0, 0), Err(Errno::Einval));
    assert_eq!(enqueue_sign(&sub, pid, ROOT_EUID, 1, 1, 23, 0, 31, 0, 0), Err(Errno::Einval));
    assert_eq!(enqueue_sign(&sub, pid, ROOT_EUID, 1, 1, 65_537, 0, 31, 0, 0), Err(Errno::Einval));
    assert_eq!(enqueue_sign(&sub, pid, ROOT_EUID, 1, 1, 24, 17, 31, 0, 0), Err(Errno::Einval));
    assert_eq!(enqueue_sign(&sub, pid, ROOT_EUID, 1, 1, 24, 0, 64, 0, 0), Err(Errno::Einval));
    assert_eq!(enqueue_sign(&sub, pid, ROOT_EUID, 1, 1, 24, 0, 31, -17, 0), Err(Errno::Einval));
    assert_eq!(enqueue_sign(&sub, pid, NON_ROOT_EUID, 1, 1, 24, 0, 31, 17, 0), Err(Errno::Einval));

    // Invalid `consume_flag` (`> 1`) returns `Einval` without incrementing `ikm_sig_traps`.
    assert_eq!(
        verify_dequeue(&sub, pid, NON_ROOT_EUID, 1, 1, 1, 1, 2)
            .unwrap_err()
            .0,
        Errno::Einval
    );
    assert_eq!(
        verify_dequeue(&sub, pid, NON_ROOT_EUID, 1, 1, 1, 1, u32::MAX)
            .unwrap_err()
            .0,
        Errno::Einval
    );

    let mut short_sign = [0u8; 47];
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, MKMSG_IOC_ENQUEUE_SIGN, &mut short_sign),
        Err(Errno::Einval)
    );
    let mut short_ver = [0u8; 39];
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, MKMSG_IOC_VERIFY_DEQUEUE, &mut short_ver),
        Err(Errno::Einval)
    );
    let mut full = [0u8; 48];
    assert_eq!(
        sub.ioctl(pid, NON_ROOT_EUID, 0xDEAD_BEEF, &mut full),
        Err(Errno::Enotty)
    );

    assert_eq!(
        (
            sub.perm_denials_count(),
            sub.ikm_sig_traps_count(),
            sub.kmsgs_signed_count()
        ),
        (0, 0, 0)
    );
}

#[test]
fn test_m196_09_64_queued_kmsgs_enomem_capacity_and_on_process_exit_selective_reaping() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let (pid_a, pid_b) = (19620u32, 19621u32);
    let mut handles_a = Vec::new();
    let mut handles_b = Vec::new();

    for i in 0..38u32 {
        let w = enqueue_sign(
            &sub,
            pid_a,
            NON_ROOT_EUID,
            0x5000 + i,
            100 + i,
            64,
            1,
            31,
            0,
            i as u64,
        )
        .unwrap();
        handles_a.push(w);
    }
    for i in 38..(MKMSG_MAX_QUEUED as u32) {
        let w = enqueue_sign(
            &sub,
            pid_b,
            NON_ROOT_EUID,
            0x5000 + i,
            100 + i,
            64,
            1,
            31,
            0,
            i as u64,
        )
        .unwrap();
        handles_b.push(w);
    }
    assert_eq!(sub.queued_kmsgs_count(), MKMSG_MAX_QUEUED);
    assert_eq!(sub.snapshot_queued_kmsgs().len(), MKMSG_MAX_QUEUED);
    assert_eq!(
        enqueue_sign(&sub, pid_a, NON_ROOT_EUID, 0x5999, 999, 64, 0, 31, 0, 999),
        Err(Errno::Enomem)
    );

    sub.on_process_exit(0);
    assert_eq!(sub.queued_kmsgs_count(), 64);

    sub.on_process_exit(pid_a);
    assert_eq!(sub.queued_kmsgs_count(), 26);

    // `pid_b`'s first handle remains intact and verifiable; `pid_a`'s reaped handle traps.
    let hb0 = handles_b[0];
    let ok_b = verify_dequeue(
        &sub,
        pid_b,
        NON_ROOT_EUID,
        hb0.out_kmsg_handle,
        hb0.out_ikm_signature,
        38,
        138,
        1,
    )
    .unwrap();
    assert_eq!(ok_b.out_effective_qos, 31);

    let ha0 = handles_a[0];
    assert_eq!(
        verify_dequeue(
            &sub,
            pid_a,
            NON_ROOT_EUID,
            ha0.out_kmsg_handle,
            ha0.out_ikm_signature,
            0,
            100,
            1
        )
        .unwrap_err()
        .0,
        Errno::Eperm
    );

    // Freed slots accept new enqueues cleanly.
    let reused = enqueue_sign(&sub, pid_b, NON_ROOT_EUID, 0x5999, 999, 64, 0, 45, -5, 999).unwrap();
    assert_eq!(
        sub.kmsg_snapshot(reused.out_kmsg_handle)
            .unwrap()
            .effective_qos,
        40
    );
    assert_eq!(sub.queued_kmsgs_count(), 26);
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

    // 1) Unprivileged positive relpri boost via user VM -> `Eperm` (`perm_denials == 1`).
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

    // 2) Root enqueues boosted kmsg1 (stays queued) and user enqueues kmsg2 (will be dequeued).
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

    // 3) Bad signature probe via user VM writes back `out_sig_traps == 1` and returns `Err(Errno::Eperm)`.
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

    // 4) Valid verify & consume dequeue on kmsg2 via user VM.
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

    // 8 threads * 25 cycles each; at most 8 concurrently queued (`<< 64`), zero `Enomem` races.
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
