//! Stage M196 (`v38.1.0`, Bicentennial Phase XL) — External Host Integration Tests for
//! Darwin 24.2 Mach `ipc_kmsg_ikm_signature` `SipHash-2-4` In-Queue Header/Port/OOL
//! Descriptor Tamper Guard & `MACH_MSG_PRIORITY_RELPRI` Deadline QoS Arbiter
//! (`/dev/machkmsgsig`, `MachKmsgEnqueueSignWire` `48B` & `MachKmsgVerifyDequeueWire`
//! `40B` Codecs, Official `SipHash-2-4` RFC Vectors & `ikm_signature` Avalanche,
//! `MACH_MSG_PRIORITY_RELPRI` `suser` Positive Delta Guard & `0..=63` Clamping,
//! Peek (`0`) vs. Consume Dequeue (`1`) & Post-Dequeue Replay Trap, Wire & In-Queue
//! Header/Port/OOL/Signature Tamper Traps, Cross-PID Ownership & Root Override,
//! 64-Kmsg `Enomem` Capacity, `on_process_exit` Reaping, `ioctl_dev_machkmsgsig` User
//! VM Dispatch, `sysctl [1, 277]` `kern.mach_kmsg_sig_guard_summary`, and 8-Thread
//! Concurrent Enqueue/Verify Stress).

#![forbid(unsafe_code)]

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
fn test_m196_01_constants_oids_ioctl_codes_bounds_and_validation_predicates() {
    assert_eq!(DEV_MACHKMSGSIG_PATH, "/dev/machkmsgsig");
    assert_eq!(KERN_MACH_KMSG_SIG_GUARD_SUMMARY_OID, 277);
    assert_eq!(CTL_KERN_MACH_KMSG_SIG_GUARD_SUMMARY, 277);
    assert_eq!(
        KERN_MACH_KMSG_SIG_GUARD_SUMMARY_NAME,
        "kern.mach_kmsg_sig_guard_summary"
    );
    assert_eq!(
        SYSCTL_KERN_MACH_KMSG_SIG_GUARD_SUMMARY_NAME,
        "kern.mach_kmsg_sig_guard_summary"
    );
    assert_eq!((MKMSG_MAX_QUEUED, MKMSG_MAX_OOL_DESCS), (64, 16));
    assert_eq!((MKMSG_BODY_BYTES_MIN, MKMSG_BODY_BYTES_MAX), (24, 65_536));
    assert_eq!(MKMSG_QOS_MAX, 63);
    assert_eq!((MKMSG_RELPRI_DELTA_MIN, MKMSG_RELPRI_DELTA_MAX), (-16, 16));
    assert_eq!((MKMSG_CONSUME_PEEK, MKMSG_CONSUME_DEQUEUE), (0, 1));
    assert_eq!((MACH_KMSG_SIGN_WIRE_LEN, MachKmsgEnqueueSignWire::SIZE), (48, 48));
    assert_eq!((MACH_KMSG_VERIFY_WIRE_LEN, MachKmsgVerifyDequeueWire::SIZE), (40, 40));
    assert_eq!(
        (MKMSG_IOC_ENQUEUE_SIGN, MKMSG_IOC_VERIFY_DEQUEUE),
        (0xC030_4D01, 0xC028_4D02)
    );
    assert_eq!(MKMSG_HANDLE_MAGIC_BASE, 0x4B4D_0039_0000_0000);
    assert_eq!(synthesize_kmsg_handle(1), 0x4B4D_0039_0000_0001);
    assert_eq!(synthesize_kmsg_handle(64), 0x4B4D_0039_0000_0040);

    assert!(!is_valid_mkmsg_body_bytes(23) && is_valid_mkmsg_body_bytes(24));
    assert!(is_valid_mkmsg_body_bytes(65_536) && !is_valid_mkmsg_body_bytes(65_537));
    assert!(is_valid_mkmsg_ool_descs(0) && is_valid_mkmsg_ool_descs(16) && !is_valid_mkmsg_ool_descs(17));
    assert!(is_valid_mkmsg_qos(0) && is_valid_mkmsg_qos(63) && !is_valid_mkmsg_qos(64));
    assert!(!is_valid_mkmsg_relpri_delta(-17) && is_valid_mkmsg_relpri_delta(-16));
    assert!(is_valid_mkmsg_relpri_delta(16) && !is_valid_mkmsg_relpri_delta(17));
    assert!(is_valid_mkmsg_consume_flag(0) && is_valid_mkmsg_consume_flag(1) && !is_valid_mkmsg_consume_flag(2));

    assert_eq!(compute_effective_qos(5, -16), 0);
    assert_eq!(compute_effective_qos(31, -7), 24);
    assert_eq!(compute_effective_qos(46, 12), 58);
    assert_eq!(compute_effective_qos(55, 16), 63);
}

#[test]
fn test_m196_02_siphash24_rfc_vectors_and_ikm_signature_avalanche_sensitivity() {
    let (k0, k1) = (0x0706_0504_0302_0100_u64, 0x0f0e_0d0c_0b0a_0908_u64);
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let (bk0, bk1) = (MKMSG_DEFAULT_BOOT_K0, MKMSG_DEFAULT_BOOT_K1);
    let h = synthesize_kmsg_handle(1);
    let base = siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678);
    assert_ne!(base, 0);

    for variant in [
        siphash24_ikm_signature(bk0 ^ 1, bk1, 19602, h, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1 ^ 1, 19602, h, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19603, h, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h ^ 1, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2104, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8041, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8040, 260, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8040, 256, 5, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8040, 256, 4, 46, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5679),
    ] {
        assert_ne!(variant, 0);
        assert_ne!(variant, base);
    }

    assert!(constant_time_u64_eq(base, base) && !constant_time_u64_eq(base, base ^ 1));
    assert!(constant_time_u32_eq(0x8040, 0x8040) && !constant_time_u32_eq(0x8040, 0x8041));
    assert!(constant_time_ikm_sig_match(base, base, base));
    assert!(!constant_time_ikm_sig_match(base, base ^ 1, base));
    assert!(!constant_time_ikm_sig_match(base ^ 1, base, base));
}

#[test]
fn test_m196_03_enqueue_sign_48b_and_verify_dequeue_40b_wire_codecs_exact_offsets() {
    assert_eq!(core::mem::size_of::<MachKmsgEnqueueSignWire>(), 48);
    assert_eq!(core::mem::size_of::<MachKmsgVerifyDequeueWire>(), 40);

    let mut sign_w = MachKmsgEnqueueSignWire::new_enqueue(
        0x1307,
        0x4400_0099,
        4096,
        11,
        37,
        -6,
        0x8877_6655_4433_2211,
    );
    sign_w.out_kmsg_handle = 0x4B4D_0039_0000_0005;
    sign_w.out_ikm_signature = 0xA5A5_F0F0_1960_3810;

    let raw_sign = sign_w.encode();
    assert_eq!(raw_sign.len(), 48);
    assert_eq!(u32::from_le_bytes(raw_sign[0..4].try_into().unwrap()), 0x1307);
    assert_eq!(u32::from_le_bytes(raw_sign[4..8].try_into().unwrap()), 0x4400_0099);
    assert_eq!(u32::from_le_bytes(raw_sign[8..12].try_into().unwrap()), 4096);
    assert_eq!(u32::from_le_bytes(raw_sign[12..16].try_into().unwrap()), 11);
    assert_eq!(u32::from_le_bytes(raw_sign[16..20].try_into().unwrap()), 37);
    assert_eq!(i32::from_le_bytes(raw_sign[20..24].try_into().unwrap()), -6);
    assert_eq!(u64::from_le_bytes(raw_sign[24..32].try_into().unwrap()), 0x8877_6655_4433_2211);
    assert_eq!(u64::from_le_bytes(raw_sign[32..40].try_into().unwrap()), 0x4B4D_0039_0000_0005);
    assert_eq!(u64::from_le_bytes(raw_sign[40..48].try_into().unwrap()), 0xA5A5_F0F0_1960_3810);
    assert_eq!(MachKmsgEnqueueSignWire::decode(&raw_sign), Some(sign_w));
    assert_eq!(MachKmsgEnqueueSignWire::decode(&raw_sign[..47]), None);

    let mut ver_w = MachKmsgVerifyDequeueWire::new_verify(
        0x4B4D_0039_0000_0005,
        0xA5A5_F0F0_1960_3810,
        0x8877_6655_4433_2211,
        0x4400_0099,
        MKMSG_CONSUME_DEQUEUE,
    );
    ver_w.out_effective_qos = 31;
    ver_w.out_sig_traps = 2;

    let raw_ver = ver_w.encode();
    assert_eq!(raw_ver.len(), 40);
    assert_eq!(u64::from_le_bytes(raw_ver[0..8].try_into().unwrap()), 0x4B4D_0039_0000_0005);
    assert_eq!(u64::from_le_bytes(raw_ver[8..16].try_into().unwrap()), 0xA5A5_F0F0_1960_3810);
    assert_eq!(u64::from_le_bytes(raw_ver[16..24].try_into().unwrap()), 0x8877_6655_4433_2211);
    assert_eq!(u32::from_le_bytes(raw_ver[24..28].try_into().unwrap()), 0x4400_0099);
    assert_eq!(u32::from_le_bytes(raw_ver[28..32].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw_ver[32..36].try_into().unwrap()), 31);
    assert_eq!(u32::from_le_bytes(raw_ver[36..40].try_into().unwrap()), 2);
    assert_eq!(MachKmsgVerifyDequeueWire::decode(&raw_ver), Some(ver_w));
    assert_eq!(MachKmsgVerifyDequeueWire::decode(&raw_ver[..39]), None);
}

#[test]
fn test_m196_04_relpri_deadline_qos_arbiter_clamping_and_non_root_positive_delta_suser_eperm() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let (user_pid, root_pid) = (19604u32, 1u32);

    // Unprivileged caller may lower (`relpri_delta < 0`) or maintain (`relpri_delta == 0`) QoS, clamping at 0.
    let low_clamped = enqueue_sign(&sub, user_pid, NON_ROOT_EUID, 0x101, 10, 64, 0, 8, -16, 0x1111).unwrap();
    let lowered = enqueue_sign(&sub, user_pid, NON_ROOT_EUID, 0x101, 11, 128, 2, 31, -7, 0x2222).unwrap();
    let neutral = enqueue_sign(&sub, user_pid, NON_ROOT_EUID, 0x101, 12, 256, 1, 42, 0, 0x3333).unwrap();
    assert_eq!(sub.kmsg_snapshot(low_clamped.out_kmsg_handle).unwrap().effective_qos, 0);
    assert_eq!(sub.kmsg_snapshot(lowered.out_kmsg_handle).unwrap().effective_qos, 24);
    assert_eq!(sub.kmsg_snapshot(neutral.out_kmsg_handle).unwrap().effective_qos, 42);

    // Unprivileged positive `relpri_delta > 0` requires `caller_euid == 0` (`suser`) -> `Eperm` + `perm_denials`.
    assert_eq!(
        enqueue_sign(&sub, user_pid, NON_ROOT_EUID, 0x101, 13, 128, 0, 31, 1, 0x4444),
        Err(Errno::Eperm)
    );
    assert_eq!(
        enqueue_sign(&sub, user_pid, NON_ROOT_EUID, 0x101, 14, 128, 0, 31, 16, 0x5555),
        Err(Errno::Eperm)
    );
    assert_eq!(
        (sub.perm_denials_count(), sub.ikm_sig_traps_count(), sub.queued_kmsgs_count(), sub.kmsgs_signed_count()),
        (2, 0, 3, 3)
    );

    // Root (`euid == 0`) positive `relpri_delta > 0` boosts deadline QoS and clamps at `63`.
    let boosted = enqueue_sign(&sub, root_pid, ROOT_EUID, 0x102, 15, 512, 4, 35, 12, 0x6666).unwrap();
    let top_clamped = enqueue_sign(&sub, root_pid, ROOT_EUID, 0x102, 16, 512, 16, 55, 16, 0x7777).unwrap();
    assert_eq!(sub.kmsg_snapshot(boosted.out_kmsg_handle).unwrap().effective_qos, 47);
    assert_eq!(sub.kmsg_snapshot(top_clamped.out_kmsg_handle).unwrap().effective_qos, 63);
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

    // `consume_flag == 0` peeks and verifies without removing record or incrementing `kmsgs_verified_dequeued`.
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
    assert_eq!((sub.queued_kmsgs_count(), sub.kmsgs_verified_dequeued_count()), (1, 0));
    assert_eq!(sub.kmsg_snapshot(enq.out_kmsg_handle).unwrap().verify_peeks, 1);

    // `consume_flag == 1` removes record and increments `kmsgs_verified_dequeued`.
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
    assert_eq!((sub.queued_kmsgs_count(), sub.kmsgs_verified_dequeued_count()), (0, 1));
    assert!(sub.kmsg_snapshot(enq.out_kmsg_handle).is_none());

    // Replay / double-dequeue on already-consumed handle traps (`ikm_sig_traps += 1`, `Err(Errno::Eperm)`).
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
    assert_eq!((err, trap_wire.out_sig_traps, sub.ikm_sig_traps_count()), (Errno::Eperm, 1, 1));
}

#[test]
fn test_m196_06_tamper_guard_traps_on_forged_sig_body_digest_msg_id_missing_handle_and_in_queue_corruption() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let pid = 19606u32;
    let digest = 0x0123_4567_89AB_CDEF_u64;

    let k1 = enqueue_sign(&sub, pid, NON_ROOT_EUID, 0x3301, 0x9001, 512, 2, 31, -3, digest).unwrap();

    // 1) Missing handle -> trap #1
    assert_eq!(
        verify_dequeue(&sub, pid, NON_ROOT_EUID, 0x4B4D_0039_0000_9999, k1.out_ikm_signature, digest, 0x9001, 1)
            .unwrap_err()
            .0,
        Errno::Eperm
    );
    // 2) Forged signature -> trap #2
    assert_eq!(
        verify_dequeue(&sub, pid, NON_ROOT_EUID, k1.out_kmsg_handle, k1.out_ikm_signature ^ 1, digest, 0x9001, 1)
            .unwrap_err()
            .0,
        Errno::Eperm
    );
    // 3) Tampered body digest -> trap #3
    assert_eq!(
        verify_dequeue(&sub, pid, NON_ROOT_EUID, k1.out_kmsg_handle, k1.out_ikm_signature, digest ^ 0x100, 0x9001, 1)
            .unwrap_err()
            .0,
        Errno::Eperm
    );
    // 4) Mismatched msg_id -> trap #4
    assert_eq!(
        verify_dequeue(&sub, pid, NON_ROOT_EUID, k1.out_kmsg_handle, k1.out_ikm_signature, digest, 0x9002, 1)
            .unwrap_err()
            .0,
        Errno::Eperm
    );
    assert_eq!((sub.ikm_sig_traps_count(), sub.queued_kmsgs_count()), (4, 1));

    // Authentic message was NOT discarded by failed tamper attempts and can still be dequeued cleanly.
    let ok = verify_dequeue(&sub, pid, NON_ROOT_EUID, k1.out_kmsg_handle, k1.out_ikm_signature, digest, 0x9001, 1).unwrap();
    assert_eq!((ok.out_effective_qos, ok.out_sig_traps), (28, 4));

    // 5) In-queue port/OOL descriptor corruption traps even when caller passes original `out_ikm_signature`!
    let k2 = enqueue_sign(&sub, pid, NON_ROOT_EUID, 0x3302, 0x9010, 2048, 4, 40, 0, digest).unwrap();
    assert!(sub.corrupt_in_queue_header_for_audit(k2.out_kmsg_handle, 0x3302, 15));
    let (err2, w2) = verify_dequeue(&sub, pid, NON_ROOT_EUID, k2.out_kmsg_handle, k2.out_ikm_signature, digest, 0x9010, 1)
        .unwrap_err();
    assert_eq!((err2, w2.out_sig_traps, sub.ikm_sig_traps_count()), (Errno::Eperm, 5, 5));

    // 6) In-queue live `ikm_signature` corruption also traps!
    let k3 = enqueue_sign(&sub, pid, NON_ROOT_EUID, 0x3303, 0x9020, 2048, 1, 20, 0, digest).unwrap();
    assert!(sub.corrupt_live_ikm_signature_for_audit(k3.out_kmsg_handle, 0xDEAD_BEEF_DEAD_BEEF));
    let (err3, w3) = verify_dequeue(&sub, pid, NON_ROOT_EUID, k3.out_kmsg_handle, 0xDEAD_BEEF_DEAD_BEEF, digest, 0x9020, 1)
        .unwrap_err();
    assert_eq!((err3, w3.out_sig_traps, sub.ikm_sig_traps_count()), (Errno::Eperm, 6, 6));
}

#[test]
fn test_m196_07_cross_pid_ownership_isolation_trap_and_root_receiver_override() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let (owner_pid, other_pid, root_pid) = (19610u32, 19611u32, 1u32);
    let digest = 0x55AA_55AA_1960_0007_u64;

    let m1 = enqueue_sign(&sub, owner_pid, NON_ROOT_EUID, 0x4100, 77, 128, 0, 33, 0, digest).unwrap();
    let m2 = enqueue_sign(&sub, owner_pid, NON_ROOT_EUID, 0x4100, 78, 128, 0, 39, 0, digest).unwrap();

    // Unrelated unprivileged PID attempting dequeue with valid handle & signature traps!
    let (err, trap_w) = verify_dequeue(&sub, other_pid, 502, m1.out_kmsg_handle, m1.out_ikm_signature, digest, 77, 1)
        .unwrap_err();
    assert_eq!((err, trap_w.out_sig_traps, sub.queued_kmsgs_count()), (Errno::Eperm, 1, 2));

    // Root (`caller_euid == 0`) on another PID is authorized to verify and dequeue `m1`.
    let root_deq = verify_dequeue(&sub, root_pid, ROOT_EUID, m1.out_kmsg_handle, m1.out_ikm_signature, digest, 77, 1).unwrap();
    assert_eq!((root_deq.out_effective_qos, root_deq.out_sig_traps), (33, 1));

    // Owner PID can verify and dequeue `m2`.
    let owner_deq = verify_dequeue(&sub, owner_pid, NON_ROOT_EUID, m2.out_kmsg_handle, m2.out_ikm_signature, digest, 78, 1).unwrap();
    assert_eq!((owner_deq.out_effective_qos, sub.queued_kmsgs_count(), sub.kmsgs_verified_dequeued_count()), (39, 0, 2));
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
    assert_eq!(verify_dequeue(&sub, pid, NON_ROOT_EUID, 1, 1, 1, 1, 2).unwrap_err().0, Errno::Einval);
    assert_eq!(verify_dequeue(&sub, pid, NON_ROOT_EUID, 1, 1, 1, 1, u32::MAX).unwrap_err().0, Errno::Einval);

    let mut short_sign = [0u8; 47];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, MKMSG_IOC_ENQUEUE_SIGN, &mut short_sign), Err(Errno::Einval));
    let mut short_ver = [0u8; 39];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, MKMSG_IOC_VERIFY_DEQUEUE, &mut short_ver), Err(Errno::Einval));
    let mut full = [0u8; 48];
    assert_eq!(sub.ioctl(pid, NON_ROOT_EUID, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));

    assert_eq!((sub.perm_denials_count(), sub.ikm_sig_traps_count(), sub.kmsgs_signed_count()), (0, 0, 0));
}

#[test]
fn test_m196_09_64_queued_kmsgs_enomem_capacity_and_on_process_exit_selective_reaping() {
    let sub = MachKmsgSigGuardSubsystem::new();
    let (pid_a, pid_b) = (19620u32, 19621u32);
    let mut handles_a = Vec::new();
    let mut handles_b = Vec::new();

    for i in 0..38u32 {
        let w = enqueue_sign(&sub, pid_a, NON_ROOT_EUID, 0x5000 + i, 100 + i, 64, 1, 31, 0, i as u64).unwrap();
        handles_a.push(w);
    }
    for i in 38..(MKMSG_MAX_QUEUED as u32) {
        let w = enqueue_sign(&sub, pid_b, NON_ROOT_EUID, 0x5000 + i, 100 + i, 64, 1, 31, 0, i as u64).unwrap();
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
    let ok_b = verify_dequeue(&sub, pid_b, NON_ROOT_EUID, hb0.out_kmsg_handle, hb0.out_ikm_signature, 38, 138, 1).unwrap();
    assert_eq!(ok_b.out_effective_qos, 31);

    let ha0 = handles_a[0];
    assert_eq!(
        verify_dequeue(&sub, pid_a, NON_ROOT_EUID, ha0.out_kmsg_handle, ha0.out_ikm_signature, 0, 100, 1)
            .unwrap_err()
            .0,
        Errno::Eperm
    );

    // Freed slots accept new enqueues cleanly.
    let reused = enqueue_sign(&sub, pid_b, NON_ROOT_EUID, 0x5999, 999, 64, 0, 45, -5, 999).unwrap();
    assert_eq!(sub.kmsg_snapshot(reused.out_kmsg_handle).unwrap().effective_qos, 40);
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
    user_proc.task.vm.lock().write_user_bytes(u_va, &bad_boost.encode()).unwrap();
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(MKMSG_IOC_ENQUEUE_SIGN, u_va, &user_proc),
        Err(Errno::Eperm)
    );

    // 2) Root enqueues boosted kmsg1 (stays queued) and user enqueues kmsg2 (will be dequeued).
    let r_enq = MachKmsgEnqueueSignWire::new_enqueue(0x6101, 502, 512, 4, 47, 8, 0xABCD_0002);
    root_proc.task.vm.lock().write_user_bytes(r_va, &r_enq.encode()).unwrap();
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(MKMSG_IOC_ENQUEUE_SIGN, r_va, &root_proc),
        Ok(0)
    );

    let u_enq = MachKmsgEnqueueSignWire::new_enqueue(0x6102, 503, 1024, 1, 36, -6, 0xABCD_0003);
    user_proc.task.vm.lock().write_user_bytes(u_va, &u_enq.encode()).unwrap();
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
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x80, &bad_ver.encode()).unwrap();
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(MKMSG_IOC_VERIFY_DEQUEUE, u_va + 0x80, &user_proc),
        Err(Errno::Eperm)
    );
    let bad_ver_out = MachKmsgVerifyDequeueWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(u_va + 0x80, 40).unwrap(),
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
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x100, &ok_ver.encode()).unwrap();
    assert_eq!(
        GLOBAL_MACH_KMSG_SIG_GUARD.ioctl_dev_machkmsgsig(MKMSG_IOC_VERIFY_DEQUEUE, u_va + 0x100, &user_proc),
        Ok(0)
    );
    let ok_ver_out = MachKmsgVerifyDequeueWire::decode(
        &user_proc.task.vm.lock().read_user_bytes(u_va + 0x100, 40).unwrap(),
    )
    .unwrap();
    assert_eq!((ok_ver_out.out_effective_qos, ok_ver_out.out_sig_traps), (30, 1));

    let expected =
        "queued_kmsgs=1 kmsgs_signed=2 kmsgs_verified_dequeued=1 ikm_sig_traps=1 perm_denials=1";
    assert_eq!(GLOBAL_MACH_KMSG_SIG_GUARD.format_sysctl_summary(), expected);
    assert_eq!(GLOBAL_MACH_KMSG_SIG_GUARD.format_summary(), expected);
    assert_eq!(GLOBAL_MACH_KMSG_SIG_GUARD.telemetry_summary(), expected);

    let status = GLOBAL_MACH_KMSG_SIG_GUARD.format_status();
    assert!(status.contains(DEV_MACHKMSGSIG_PATH) && status.contains("277") && status.contains(expected));
    assert_eq!(GLOBAL_MACH_KMSG_SIG_GUARD.poll_readiness(), (status.len(), true));

    let mut empty = [];
    assert_eq!(GLOBAL_MACH_KMSG_SIG_GUARD.read_at(0, &mut empty), Ok(0));
    let mut rbuf = [0u8; 256];
    let n1 = GLOBAL_MACH_KMSG_SIG_GUARD.read_at(0, &mut rbuf[..20]).unwrap();
    let n2 = GLOBAL_MACH_KMSG_SIG_GUARD.read_at(20, &mut rbuf[20..]).unwrap();
    assert_eq!(&rbuf[..n1 + n2], status.as_bytes());
    assert_eq!(GLOBAL_MACH_KMSG_SIG_GUARD.read_at(status.len(), &mut rbuf), Ok(0));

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
                    enqueue_sign(&sub_cl, pid, NON_ROOT_EUID, 0x7000 + tid, msg_id, 128, 2, 31, 3, digest),
                    Err(Errno::Eperm)
                );

                let enq = enqueue_sign(&sub_cl, pid, NON_ROOT_EUID, 0x7000 + tid, msg_id, 128, 2, 31, -4, digest)
                    .unwrap();
                assert!(
                    verify_dequeue(&sub_cl, pid, NON_ROOT_EUID, enq.out_kmsg_handle, enq.out_ikm_signature ^ 1, digest, msg_id, 0)
                        .is_err()
                );
                let deq = verify_dequeue(&sub_cl, pid, NON_ROOT_EUID, enq.out_kmsg_handle, enq.out_ikm_signature, digest, msg_id, 1)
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
