#![forbid(unsafe_code)]

//! Stage M196 (`v38.1.0`, Bicentennial Phase XL) — External Host Integration Tests (Part 2: `07..09`)
//! for Cross-PID Ownership & Root Override, Input Validation `Einval` Matrix, and 64-Kmsg Capacity
//! & `on_process_exit` Selective Reaping.

use rxnu_bsd::errno::Errno;
use rxnu_bsd::mach_kmsg_sig_guard::*;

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

#[test]
fn test_m196_07_cross_pid_ownership_isolation_trap_and_root_receiver_override() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let (owner_pid, other_pid, root_pid) = (19610u32, 19611u32, 1u32);
    let digest = 0x55AA_55AA_1960_0007_u64;

    let m1 = enqueue_sign(&sub, owner_pid, NON_ROOT_EUID, 0x4100, 77, 128, 0, 33, 0, digest).unwrap();
    let m2 = enqueue_sign(&sub, owner_pid, NON_ROOT_EUID, 0x4100, 78, 128, 0, 39, 0, digest).unwrap();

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

    let reused = enqueue_sign(&sub, pid_b, NON_ROOT_EUID, 0x5999, 999, 64, 0, 45, -5, 999).unwrap();
    assert_eq!(
        sub.kmsg_snapshot(reused.out_kmsg_handle)
            .unwrap()
            .effective_qos,
        40
    );
    assert_eq!(sub.queued_kmsgs_count(), 26);
}
