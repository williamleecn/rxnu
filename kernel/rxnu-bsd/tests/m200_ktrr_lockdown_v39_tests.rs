#![forbid(unsafe_code)]

//! Bicentennial Phase XL Stage M200 (`v39.0.0` Bicentennial 200-Milestone &
//! 40-VT-d-Domain Full 7-Root-Port 8-Bus `Bus 0..=7` Major Architecture GA!) —
//! External Host Integration Tests for `KtrrLockdownV39Subsystem` (`/dev/ktrrseal`,
//! `KtrrAnchorLockWire` `48B` & `KtrrAttestMutationWire` `40B` Codecs, Official
//! `SipHash-2-4` Vectors, High-Half Kernel Page-Aligned `RoZone` Range Validation,
//! All 4 `RoZone` Anchor Classes, Root-Only Irreversible `FREEZE_KTRR_LOCKDOWN` &
//! Post-Freeze Registration/Freeze `Eperm` Traps, Write-Mutation & Digest-Tamper
//! Attestation Traps, Cross-PID Ownership & Root Override & `SipHash-2-4` Seal MAC
//! Tamper Detection, 32-Anchor `Enomem` Capacity, `on_process_exit` Multi-Session
//! Unfreeze Cleanup, `sysctl [1, 281]` `v39.0.0` Bicentennial GA Summary, and
//! `Phase40Hub` Aggregation).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::ktrr_lockdown_v39::*;

const ROZONE_SYSCALL_BASE: u64 = 0xFFFF_8000_0010_0000;
const ROZONE_MACF_BASE: u64 = 0xFFFF_8000_0020_0000;
const ROZONE_VTD_BASE: u64 = 0xFFFF_8000_0030_0000;
const ROZONE_CRED_BASE: u64 = 0xFFFF_8000_0040_0000;
const VALID_ANCHOR_LEN: u64 = 0x0000_0000_0000_4000;
const SAMPLE_DIGEST_A: u64 = 0x9E37_79B9_7F4A_7C15;
const SAMPLE_DIGEST_B: u64 = 0xBF58_476D_1CE4_E5B9;

#[test]
fn test_m200_01_v39_bicentennial_ga_constants_classes_ops_and_ktrrseal_identifiers() {
    assert_eq!(DEV_KTRRSEAL_PATH, "/dev/ktrrseal");
    assert_eq!(KERN_KTRR_LOCKDOWN_V39_SUMMARY_OID, 281);
    assert_eq!(CTL_KERN_KTRR_LOCKDOWN_V39_SUMMARY, 281);
    assert_eq!(SYSCTL_KERN_KTRR_LOCKDOWN_V39_SUMMARY_NAME, "kern.ktrr_lockdown_v39_summary");
    assert_eq!(RXNU_V39_RELEASE_TAG, "v39.0.0");
    assert_eq!(RXNU_V39_MILESTONE_COUNT, 200);
    assert_eq!(RXNU_V39_VTD_DOMAINS, 40);
    assert_eq!((RXNU_V39_BSD_SYSCALLS, RXNU_V39_XNU_BSD_SYSCALLS, RXNU_V39_BSD_SYSCALL_PARITY), (455, 455, 455));

    assert_eq!((KTRR_OP_REGISTER_ROZONE_ANCHOR, KTRR_OP_FREEZE_KTRR_LOCKDOWN), (1, 2));
    assert!(!is_valid_ktrr_op(0) && is_valid_ktrr_op(1) && is_valid_ktrr_op(2) && !is_valid_ktrr_op(3));

    assert_eq!(
        (KTRR_CLASS_SYSCALL_TABLE, KTRR_CLASS_MACF_POLICY_OPS, KTRR_CLASS_VTD_ROOT_PTR, KTRR_CLASS_CRED_ROZONE),
        (1, 2, 3, 4)
    );
    assert!(!is_valid_anchor_class(0) && is_valid_anchor_class(1) && is_valid_anchor_class(4) && !is_valid_anchor_class(5));

    assert_eq!((KTRR_AUDIT_ATTEST_INTACT, KTRR_AUDIT_ATTEMPT_WRITE_MUTATION), (1, 2));
    assert!(!is_valid_audit_op(0) && is_valid_audit_op(1) && is_valid_audit_op(2) && !is_valid_audit_op(3));

    assert_eq!(KTRR_MAX_ANCHORS, 32);
    assert_eq!(KERNEL_HIGH_HALF_MIN, 0xFFFF_8000_0000_0000);
    assert_eq!((KTRR_MIN_ANCHOR_LEN, KTRR_MAX_ANCHOR_LEN), (4096, 67_108_864));
    assert_eq!((KTRR_ANCHOR_WIRE_LEN, KTRR_ATTEST_WIRE_LEN), (48, 40));
    assert_eq!((KTRR_IOC_REGISTER_ANCHOR, KTRR_IOC_ATTEST_INVARIANT), (0xC030_4B01, 0xC028_4B02));
    assert_eq!(synthesize_ktrr_anchor_handle(9), 0x4B54_0039_0000_0009);
}

#[test]
fn test_m200_02_siphash24_reference_vectors_and_ktrr_seal_mac_sensitivity() {
    let (k0, k1) = (0x0706_0504_0302_0100_u64, 0x0f0e_0d0c_0b0a_0908_u64);
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let (bk0, bk1) = (KTRR_DEFAULT_BOOT_K0, KTRR_DEFAULT_BOOT_K1);
    let h = synthesize_ktrr_anchor_handle(1);
    let cls = KTRR_CLASS_SYSCALL_TABLE;
    let base_mac =
        siphash24_ktrr_seal_mac(bk0, bk1, 20002, h, cls, ROZONE_SYSCALL_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A);
    assert_ne!(base_mac, 0);

    for variant in [
        siphash24_ktrr_seal_mac(bk0 ^ 1, bk1, 20002, h, cls, ROZONE_SYSCALL_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A),
        siphash24_ktrr_seal_mac(bk0, bk1 ^ 1, 20002, h, cls, ROZONE_SYSCALL_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A),
        siphash24_ktrr_seal_mac(bk0, bk1, 20003, h, cls, ROZONE_SYSCALL_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A),
        siphash24_ktrr_seal_mac(bk0, bk1, 20002, h ^ 1, cls, ROZONE_SYSCALL_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A),
        siphash24_ktrr_seal_mac(bk0, bk1, 20002, h, KTRR_CLASS_VTD_ROOT_PTR, ROZONE_SYSCALL_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A),
        siphash24_ktrr_seal_mac(bk0, bk1, 20002, h, cls, ROZONE_SYSCALL_BASE + 0x1000, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A),
        siphash24_ktrr_seal_mac(bk0, bk1, 20002, h, cls, ROZONE_SYSCALL_BASE, VALID_ANCHOR_LEN + 0x1000, SAMPLE_DIGEST_A),
        siphash24_ktrr_seal_mac(bk0, bk1, 20002, h, cls, ROZONE_SYSCALL_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_B),
    ] {
        assert_ne!(variant, 0);
        assert_ne!(variant, base_mac);
    }

    let freeze_mac = siphash24_ktrr_freeze_mac(bk0, bk1, 20002, 4, SAMPLE_DIGEST_A);
    assert_ne!(freeze_mac, 0);
    assert_ne!(freeze_mac, siphash24_ktrr_freeze_mac(bk0, bk1, 20002, 3, SAMPLE_DIGEST_A));

    assert!(constant_time_u64_eq(base_mac, base_mac) && !constant_time_u64_eq(base_mac, base_mac ^ 1));
    assert!(constant_time_u32_eq(200, 200) && !constant_time_u32_eq(200, 201));
    assert!(constant_time_seal_mac_match(base_mac, base_mac, base_mac));
    assert!(!constant_time_seal_mac_match(base_mac, base_mac ^ 1, base_mac));
    assert!(!constant_time_seal_mac_match(base_mac ^ 1, base_mac, base_mac));
}

#[test]
fn test_m200_03_anchor_lock_48b_and_attest_mutation_40b_wire_codecs() {
    assert_eq!((KtrrAnchorLockWire::SIZE, core::mem::size_of::<KtrrAnchorLockWire>()), (48, 48));
    assert_eq!((KtrrAttestMutationWire::SIZE, core::mem::size_of::<KtrrAttestMutationWire>()), (40, 40));

    let mut lock_w =
        KtrrAnchorLockWire::new_register(KTRR_CLASS_VTD_ROOT_PTR, ROZONE_VTD_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A);
    lock_w.out_anchor_handle = 0x4B54_0039_0000_0001;
    lock_w.out_ktrr_seal_mac = 0xCAFE_BABE_3900_0200;

    let raw_lock = lock_w.encode();
    assert_eq!(raw_lock.len(), 48);
    assert_eq!(u32::from_le_bytes(raw_lock[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw_lock[4..8].try_into().unwrap()), 3);
    assert_eq!(u64::from_le_bytes(raw_lock[8..16].try_into().unwrap()), ROZONE_VTD_BASE);
    assert_eq!(u64::from_le_bytes(raw_lock[16..24].try_into().unwrap()), VALID_ANCHOR_LEN);
    assert_eq!(u64::from_le_bytes(raw_lock[24..32].try_into().unwrap()), SAMPLE_DIGEST_A);
    assert_eq!(u64::from_le_bytes(raw_lock[32..40].try_into().unwrap()), 0x4B54_0039_0000_0001);
    assert_eq!(u64::from_le_bytes(raw_lock[40..48].try_into().unwrap()), 0xCAFE_BABE_3900_0200);
    assert_eq!(KtrrAnchorLockWire::decode(&raw_lock), Some(lock_w));
    assert_eq!(KtrrAnchorLockWire::decode(&raw_lock[..47]), None);
    assert!(!lock_w.encode_into(&mut [0u8; 47]));

    let mut attest_w = KtrrAttestMutationWire::new_attest(
        KTRR_AUDIT_ATTEST_INTACT, 0x4B54_0039_0000_0001, 0xCAFE_BABE_3900_0200, SAMPLE_DIGEST_A,
    );
    attest_w.out_intact = 1;
    attest_w.out_violation_traps = 2;

    let raw_attest = attest_w.encode();
    assert_eq!(raw_attest.len(), 40);
    assert_eq!(u32::from_le_bytes(raw_attest[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw_attest[4..8].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(raw_attest[8..16].try_into().unwrap()), 0x4B54_0039_0000_0001);
    assert_eq!(u64::from_le_bytes(raw_attest[16..24].try_into().unwrap()), 0xCAFE_BABE_3900_0200);
    assert_eq!(u64::from_le_bytes(raw_attest[24..32].try_into().unwrap()), SAMPLE_DIGEST_A);
    assert_eq!(u32::from_le_bytes(raw_attest[32..36].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw_attest[36..40].try_into().unwrap()), 2);
    assert_eq!(KtrrAttestMutationWire::decode(&raw_attest), Some(attest_w));
    assert_eq!(KtrrAttestMutationWire::decode(&raw_attest[..39]), None);
    assert!(!attest_w.encode_into(&mut [0u8; 39]));
}

#[test]
fn test_m200_04_register_all_four_rozone_anchor_classes_and_attest_intact() {
    let sub = KtrrLockdownV39Subsystem::new();
    let pid = 20004u32;

    let specs = [
        (KTRR_CLASS_SYSCALL_TABLE, ROZONE_SYSCALL_BASE, 0x4000u64, 0x1111_2222_3333_4444u64),
        (KTRR_CLASS_MACF_POLICY_OPS, ROZONE_MACF_BASE, 0x2000u64, 0x2222_3333_4444_5555u64),
        (KTRR_CLASS_VTD_ROOT_PTR, ROZONE_VTD_BASE, 0x1000u64, 0x3333_4444_5555_6666u64),
        (KTRR_CLASS_CRED_ROZONE, ROZONE_CRED_BASE, 0x8000u64, 0x4444_5555_6666_7777u64),
    ];

    let mut handles = Vec::new();
    for (idx, (cls, base, len, digest)) in specs.into_iter().enumerate() {
        let mut buf = KtrrAnchorLockWire::new_register(cls, base, len, digest).encode();
        assert_eq!(sub.ioctl(pid, 0, KTRR_IOC_REGISTER_ANCHOR, &mut buf), Ok(KTRR_ANCHOR_WIRE_LEN));
        let resp = KtrrAnchorLockWire::decode(&buf).unwrap();
        assert_eq!(resp.out_anchor_handle, 0x4B54_0039_0000_0000 | ((idx as u64) + 1));
        assert_ne!(resp.out_ktrr_seal_mac, 0);
        handles.push((resp.out_anchor_handle, resp.out_ktrr_seal_mac, digest));
    }
    assert_eq!(sub.locked_anchors_count(), 4);
    assert!(!sub.is_lockdown_frozen());

    for (h, mac, digest) in &handles {
        let mut att = KtrrAttestMutationWire::new_attest(KTRR_AUDIT_ATTEST_INTACT, *h, *mac, *digest).encode();
        assert_eq!(sub.ioctl(pid, 0, KTRR_IOC_ATTEST_INVARIANT, &mut att), Ok(KTRR_ATTEST_WIRE_LEN));
        let resp = KtrrAttestMutationWire::decode(&att).unwrap();
        assert_eq!((resp.out_intact, resp.out_violation_traps), (1, 0));
    }
    assert_eq!((sub.attestations_passed_count(), sub.ktrr_violation_traps_count()), (4, 0));
    assert!(sub.snapshot_locked_anchors().iter().all(|s| s.attest_count == 1));
}

#[test]
fn test_m200_05_freeze_ktrr_lockdown_root_only_enoent_guard_and_post_freeze_immutability_traps() {
    let sub = KtrrLockdownV39Subsystem::new();
    let pid = 20005u32;

    // 1. Non-root FREEZE_KTRR_LOCKDOWN traps immediately with Eperm + ktrr_violation_traps = 1.
    let mut freeze_nonroot = KtrrAnchorLockWire::new_freeze().encode();
    assert_eq!(sub.ioctl(pid, 501, KTRR_IOC_REGISTER_ANCHOR, &mut freeze_nonroot), Err(Errno::Eperm));
    assert_eq!(sub.ktrr_violation_traps_count(), 1);

    // 2. Root FREEZE_KTRR_LOCKDOWN with 0 registered anchors for caller_pid returns Enoent (no trap).
    let mut freeze_empty = KtrrAnchorLockWire::new_freeze().encode();
    assert_eq!(sub.ioctl(pid, 0, KTRR_IOC_REGISTER_ANCHOR, &mut freeze_empty), Err(Errno::Enoent));
    assert_eq!(sub.ktrr_violation_traps_count(), 1);
    assert!(!sub.is_lockdown_frozen());

    // 3. Register 2 RoZone anchors and freeze as root (euid == 0).
    let (h1, mac1) =
        sub.register_anchor_raw(pid, 0, KTRR_CLASS_SYSCALL_TABLE, ROZONE_SYSCALL_BASE, 0x4000, SAMPLE_DIGEST_A).unwrap();
    let (h2, mac2) =
        sub.register_anchor_raw(pid, 0, KTRR_CLASS_VTD_ROOT_PTR, ROZONE_VTD_BASE, 0x2000, SAMPLE_DIGEST_B).unwrap();

    let mut freeze_ok = KtrrAnchorLockWire::new_freeze().encode();
    assert_eq!(sub.ioctl(pid, 0, KTRR_IOC_REGISTER_ANCHOR, &mut freeze_ok), Ok(KTRR_ANCHOR_WIRE_LEN));
    let freeze_resp = KtrrAnchorLockWire::decode(&freeze_ok).unwrap();
    assert_eq!(freeze_resp.out_anchor_handle, 2);
    assert_ne!(freeze_resp.out_ktrr_seal_mac, 0);
    assert!(sub.is_lockdown_frozen() && sub.is_pid_lockdown_frozen(pid));

    // 4. Post-freeze REGISTER_ROZONE_ANCHOR (1) and repeated FREEZE_KTRR_LOCKDOWN (2) BOTH trap with Eperm!
    assert_eq!(
        sub.register_anchor_raw(pid, 0, KTRR_CLASS_CRED_ROZONE, ROZONE_CRED_BASE, 0x1000, SAMPLE_DIGEST_A),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.freeze_lockdown_raw(pid, 0), Err(Errno::Eperm));
    assert_eq!((sub.ktrr_violation_traps_count(), sub.locked_anchors_count()), (3, 2));

    // 5. Post-freeze attestations on locked anchors continue to succeed!
    assert_eq!(sub.attest_invariant_raw(pid, 0, KTRR_AUDIT_ATTEST_INTACT, h1, mac1, SAMPLE_DIGEST_A), Ok(3));
    assert_eq!(sub.attest_invariant_raw(pid, 0, KTRR_AUDIT_ATTEST_INTACT, h2, mac2, SAMPLE_DIGEST_B), Ok(3));
    assert_eq!(sub.attestations_passed_count(), 2);
}

#[test]
fn test_m200_06_write_mutation_attempt_and_digest_drift_ktrr_violation_traps() {
    let sub = KtrrLockdownV39Subsystem::new();
    let pid = 20006u32;

    let (handle, mac) = sub
        .register_anchor_raw(pid, 0, KTRR_CLASS_MACF_POLICY_OPS, ROZONE_MACF_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A)
        .unwrap();
    sub.freeze_lockdown_raw(pid, 0).unwrap();

    // 1. KTRR_AUDIT_ATTEMPT_WRITE_MUTATION (2) traps even with authentic MAC and matching digest!
    let mut write_mut =
        KtrrAttestMutationWire::new_attest(KTRR_AUDIT_ATTEMPT_WRITE_MUTATION, handle, mac, SAMPLE_DIGEST_A).encode();
    assert_eq!(sub.ioctl(pid, 0, KTRR_IOC_ATTEST_INVARIANT, &mut write_mut), Err(Errno::Eperm));
    let mut_resp = KtrrAttestMutationWire::decode(&write_mut).unwrap();
    assert_eq!((mut_resp.out_intact, mut_resp.out_violation_traps), (0, 1));

    // 2. Digest drift (observed_digest != rec.anchor_digest) traps with Eperm + out_intact = 0!
    let mut drift =
        KtrrAttestMutationWire::new_attest(KTRR_AUDIT_ATTEST_INTACT, handle, mac, SAMPLE_DIGEST_A ^ 0x80).encode();
    assert_eq!(sub.ioctl(pid, 0, KTRR_IOC_ATTEST_INVARIANT, &mut drift), Err(Errno::Eperm));
    let drift_resp = KtrrAttestMutationWire::decode(&drift).unwrap();
    assert_eq!((drift_resp.out_intact, drift_resp.out_violation_traps), (0, 2));
    assert_eq!(sub.attestations_passed_count(), 0);
}
