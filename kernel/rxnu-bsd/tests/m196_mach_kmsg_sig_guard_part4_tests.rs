#![forbid(unsafe_code)]

//! Stage M196 (`v38.1.0`, Bicentennial Phase XL) — External Host Integration Tests (Part 4: `04..06`)
//! for `MACH_MSG_PRIORITY_RELPRI` Deadline QoS Arbiter, Peek vs. Consume Dequeue Replay Trap, and
//! In-Queue `ipc_kmsg_ikm_signature` / Port / OOL Descriptor Tamper Guard (`/dev/machkmsgsig`).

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
fn test_m196_04_relpri_deadline_qos_arbiter_clamping_and_non_root_positive_delta_suser_eperm() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let (user_pid, root_pid) = (19604u32, 1u32);

    let low_clamped =
        enqueue_sign(&sub, user_pid, NON_ROOT_EUID, 0x101, 10, 64, 0, 8, -16, 0x1111).unwrap();
    let lowered =
        enqueue_sign(&sub, user_pid, NON_ROOT_EUID, 0x101, 11, 128, 2, 31, -7, 0x2222).unwrap();
    let neutral =
        enqueue_sign(&sub, user_pid, NON_ROOT_EUID, 0x101, 12, 256, 1, 42, 0, 0x3333).unwrap();
    assert_eq!(
        sub.kmsg_snapshot(low_clamped.out_kmsg_handle)
            .unwrap()
            .effective_qos,
        0
    );
    assert_eq!(
        sub.kmsg_snapshot(lowered.out_kmsg_handle)
            .unwrap()
            .effective_qos,
        24
    );
    assert_eq!(
        sub.kmsg_snapshot(neutral.out_kmsg_handle)
            .unwrap()
            .effective_qos,
        42
    );

    assert_eq!(
        enqueue_sign(&sub, user_pid, NON_ROOT_EUID, 0x101, 13, 128, 0, 31, 1, 0x4444),
        Err(Errno::Eperm)
    );
    assert_eq!(
        enqueue_sign(&sub, user_pid, NON_ROOT_EUID, 0x101, 14, 128, 0, 31, 16, 0x5555),
        Err(Errno::Eperm)
    );
    assert_eq!(
        (
            sub.perm_denials_count(),
            sub.ikm_sig_traps_count(),
            sub.queued_kmsgs_count(),
            sub.kmsgs_signed_count()
        ),
        (2, 0, 3, 3)
    );

    let boosted =
        enqueue_sign(&sub, root_pid, ROOT_EUID, 0x102, 15, 512, 4, 35, 12, 0x6666).unwrap();
    let top_clamped =
        enqueue_sign(&sub, root_pid, ROOT_EUID, 0x102, 16, 512, 16, 55, 16, 0x7777).unwrap();
    assert_eq!(
        sub.kmsg_snapshot(boosted.out_kmsg_handle)
            .unwrap()
            .effective_qos,
        47
    );
    assert_eq!(
        sub.kmsg_snapshot(top_clamped.out_kmsg_handle)
            .unwrap()
            .effective_qos,
        63
    );
    assert_eq!((sub.queued_kmsgs_count(), sub.kmsgs_signed_count()), (5, 5));
}

#[test]
fn test_m196_05_peek_vs_consume_dequeue_and_post_dequeue_replay_trap() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let pid = 19605u32;
    let digest = 0xFEED_FACE_CAFE_3810_u64;

    let enq = enqueue_sign(&sub, pid, ROOT_EUID, 0x2201, 0x7001, 1024, 3, 46, 10, digest).unwrap();
    assert_eq!(enq.out_kmsg_handle, 0x4B4D_0039_0000_0001);
    let expected_sig = siphash24_ikm_signature(
        MKMSG_DEFAULT_BOOT_K0,
        MKMSG_DEFAULT_BOOT_K1,
        pid,
        enq.out_kmsg_handle,
        0x2201,
        0x7001,
        1024,
        3,
        56,
        digest,
    );
    assert_eq!(enq.out_ikm_signature, expected_sig);

    let peek = verify_dequeue(
        &sub,
        pid,
        NON_ROOT_EUID,
        enq.out_kmsg_handle,
        enq.out_ikm_signature,
        digest,
        0x7001,
        MKMSG_CONSUME_PEEK,
    )
    .unwrap();
    assert_eq!((peek.out_effective_qos, peek.out_sig_traps), (56, 0));
    assert_eq!(
        (
            sub.queued_kmsgs_count(),
            sub.kmsgs_verified_dequeued_count()
        ),
        (1, 0)
    );
    assert_eq!(
        sub.kmsg_snapshot(enq.out_kmsg_handle).unwrap().verify_peeks,
        1
    );

    let deq = verify_dequeue(
        &sub,
        pid,
        NON_ROOT_EUID,
        enq.out_kmsg_handle,
        enq.out_ikm_signature,
        digest,
        0x7001,
        MKMSG_CONSUME_DEQUEUE,
    )
    .unwrap();
    assert_eq!((deq.out_effective_qos, deq.out_sig_traps), (56, 0));
    assert_eq!(
        (
            sub.queued_kmsgs_count(),
            sub.kmsgs_verified_dequeued_count()
        ),
        (0, 1)
    );
    assert!(sub.kmsg_snapshot(enq.out_kmsg_handle).is_none());

    let (err, trap_wire) = verify_dequeue(
        &sub,
        pid,
        NON_ROOT_EUID,
        enq.out_kmsg_handle,
        enq.out_ikm_signature,
        digest,
        0x7001,
        MKMSG_CONSUME_DEQUEUE,
    )
    .unwrap_err();
    assert_eq!(
        (err, trap_wire.out_sig_traps, sub.ikm_sig_traps_count()),
        (Errno::Eperm, 1, 1)
    );
}

#[test]
fn test_m196_06_tamper_guard_traps_on_forged_sig_body_digest_msg_id_missing_handle_and_in_queue_corruption() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let pid = 19606u32;
    let digest = 0x0123_4567_89AB_CDEF_u64;

    let k1 =
        enqueue_sign(&sub, pid, NON_ROOT_EUID, 0x3301, 0x9001, 512, 2, 31, -3, digest).unwrap();

    assert_eq!(
        verify_dequeue(
            &sub,
            pid,
            NON_ROOT_EUID,
            0x4B4D_0039_0000_9999,
            k1.out_ikm_signature,
            digest,
            0x9001,
            1
        )
        .unwrap_err()
        .0,
        Errno::Eperm
    );
    assert_eq!(
        verify_dequeue(
            &sub,
            pid,
            NON_ROOT_EUID,
            k1.out_kmsg_handle,
            k1.out_ikm_signature ^ 1,
            digest,
            0x9001,
            1
        )
        .unwrap_err()
        .0,
        Errno::Eperm
    );
    assert_eq!(
        verify_dequeue(
            &sub,
            pid,
            NON_ROOT_EUID,
            k1.out_kmsg_handle,
            k1.out_ikm_signature,
            digest ^ 0x100,
            0x9001,
            1
        )
        .unwrap_err()
        .0,
        Errno::Eperm
    );
    assert_eq!(
        verify_dequeue(
            &sub,
            pid,
            NON_ROOT_EUID,
            k1.out_kmsg_handle,
            k1.out_ikm_signature,
            digest,
            0x9002,
            1
        )
        .unwrap_err()
        .0,
        Errno::Eperm
    );
    assert_eq!((sub.ikm_sig_traps_count(), sub.queued_kmsgs_count()), (4, 1));

    let ok = verify_dequeue(
        &sub,
        pid,
        NON_ROOT_EUID,
        k1.out_kmsg_handle,
        k1.out_ikm_signature,
        digest,
        0x9001,
        1,
    )
    .unwrap();
    assert_eq!((ok.out_effective_qos, ok.out_sig_traps), (28, 4));

    let k2 =
        enqueue_sign(&sub, pid, NON_ROOT_EUID, 0x3302, 0x9010, 2048, 4, 40, 0, digest).unwrap();
    assert!(sub.corrupt_in_queue_header_for_audit(k2.out_kmsg_handle, 0x3302, 15));
    let (err2, w2) = verify_dequeue(
        &sub,
        pid,
        NON_ROOT_EUID,
        k2.out_kmsg_handle,
        k2.out_ikm_signature,
        digest,
        0x9010,
        1,
    )
    .unwrap_err();
    assert_eq!(
        (err2, w2.out_sig_traps, sub.ikm_sig_traps_count()),
        (Errno::Eperm, 5, 5)
    );

    let k3 =
        enqueue_sign(&sub, pid, NON_ROOT_EUID, 0x3303, 0x9020, 2048, 1, 20, 0, digest).unwrap();
    assert!(sub.corrupt_live_ikm_signature_for_audit(k3.out_kmsg_handle, 0xDEAD_BEEF_DEAD_BEEF));
    let (err3, w3) = verify_dequeue(
        &sub,
        pid,
        NON_ROOT_EUID,
        k3.out_kmsg_handle,
        0xDEAD_BEEF_DEAD_BEEF,
        digest,
        0x9020,
        1,
    )
    .unwrap_err();
    assert_eq!(
        (err3, w3.out_sig_traps, sub.ikm_sig_traps_count()),
        (Errno::Eperm, 6, 6)
    );
}
