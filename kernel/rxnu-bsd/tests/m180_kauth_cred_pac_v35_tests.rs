#![forbid(unsafe_code)]

//! Stage M180 (`v35.0.0` 180-Milestone & 36 Intel VT-d IOMMU Domains Major Architecture GA!)
//! — External Host Integration Tests for `KauthCredPacV35Subsystem` (`/dev/credguard`,
//! `CredAnchorSealWire` `40B` & `CredIntegrityVerifyWire` `32B` Codecs, Official `SipHash-2-4`
//! Vectors, Root & Self-Non-Root `ucred` Anchoring, Monotone Privilege Drop & Generation Rotation,
//! Anti-Privilege-Escalation `uid=0` / Downward-`euid` Drop Traps, Constant-Time Direct Kernel
//! Memory `ucred` `uid=0` Overwrite & Forged-PAC Mutation Traps, Root-Only Unanchor, 64-Process
//! Capacity `Enomem`, `sysctl [1, 261]` `v35.0.0` GA Summary, and `Phase36Hub` Aggregation).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kauth_cred_pac_v35::*;

#[test]
fn test_m180_01_v35_major_ga_constants_ops_and_credguard_identifiers() {
    assert_eq!(DEV_CREDGUARD_PATH, "/dev/credguard");
    assert_eq!(KERN_KAUTH_CRED_PAC_V35_SUMMARY_OID, 261);
    assert_eq!(CTL_KERN_KAUTH_CRED_PAC_V35_SUMMARY, 261);
    assert_eq!(
        SYSCTL_KERN_KAUTH_CRED_PAC_V35_SUMMARY_NAME,
        "kern.kauth_cred_pac_v35_summary"
    );
    assert_eq!(RXNU_V35_RELEASE_TAG, "v35.0.0");
    assert_eq!(RXNU_V35_MILESTONE_COUNT, 180);
    assert_eq!(RXNU_V35_VTD_DOMAINS, 36);
    assert_eq!(RXNU_V35_XNU_BSD_SYSCALLS, 455);
    assert_eq!(RXNU_V35_BSD_SYSCALL_PARITY, 455);
    assert_eq!(CRED_MAX_ANCHORED_PROCS, 64);

    assert_eq!(
        (
            CRED_SEAL_OP_ANCHOR_PROC,
            CRED_SEAL_OP_MONOTONE_DROP,
            CRED_SEAL_OP_UNANCHOR,
        ),
        (1, 2, 3)
    );
    assert!(!is_valid_cred_seal_op(0));
    assert!(is_valid_cred_seal_op(1));
    assert!(is_valid_cred_seal_op(3));
    assert!(!is_valid_cred_seal_op(4));

    assert_eq!(
        (CRED_ANCHOR_SEAL_WIRE_LEN, CRED_INTEGRITY_VERIFY_WIRE_LEN),
        (40, 32)
    );
    assert_eq!(
        (CGUARD_IOC_SEAL_ANCHOR, CGUARD_IOC_VERIFY_MUTATION),
        (0xC028_4B01, 0xC020_4B02)
    );
}

#[test]
fn test_m180_02_siphash24_reference_vectors_and_ucred_pac_sensitivity() {
    let k0 = 0x0706_0504_0302_0100_u64;
    let k1 = 0x0f0e_0d0c_0b0a_0908_u64;
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let (dk0, dk1) = (CRED_PAC_DEFAULT_BOOT_K0, CRED_PAC_DEFAULT_BOOT_K1);
    let base = siphash24_ucred_pac(dk0, dk1, 1800, 501, 501, 501, 7, 1);
    assert_ne!(base, 0);

    for variant in [
        siphash24_ucred_pac(dk0 ^ 1, dk1, 1800, 501, 501, 501, 7, 1),
        siphash24_ucred_pac(dk0, dk1 ^ 1, 1800, 501, 501, 501, 7, 1),
        siphash24_ucred_pac(dk0, dk1, 1801, 501, 501, 501, 7, 1),
        siphash24_ucred_pac(dk0, dk1, 1800, 0, 501, 501, 7, 1),
        siphash24_ucred_pac(dk0, dk1, 1800, 501, 0, 501, 7, 1),
        siphash24_ucred_pac(dk0, dk1, 1800, 501, 501, 0, 7, 1),
        siphash24_ucred_pac(dk0, dk1, 1800, 501, 501, 501, 8, 1),
        siphash24_ucred_pac(dk0, dk1, 1800, 501, 501, 501, 7, 2),
    ] {
        assert_ne!(variant, 0);
        assert_ne!(variant, base);
    }

    assert!(constant_time_u64_eq(base, base));
    assert!(!constant_time_u64_eq(base, base ^ 1));
    assert!(constant_time_u32_eq(501, 501));
    assert!(!constant_time_u32_eq(501, 0));
    assert!(constant_time_ucred_match(base, base, 501, 501, 501, 501, 501, 501));
    assert!(!constant_time_ucred_match(base, base, 501, 0, 501, 501, 501, 501));
}

#[test]
fn test_m180_03_cred_anchor_seal_40b_and_integrity_verify_32b_wire_codecs() {
    assert_eq!(
        (CredAnchorSealWire::SIZE, core::mem::size_of::<CredAnchorSealWire>()),
        (40, 40)
    );
    assert_eq!(
        (CredIntegrityVerifyWire::SIZE, core::mem::size_of::<CredIntegrityVerifyWire>()),
        (32, 32)
    );

    let mut seal_w = CredAnchorSealWire::new_anchor(1803, 501, 502, 503, 9);
    seal_w.out_cred_pac_tag = 0x1122_3344_5566_7788;
    seal_w.out_generation = 4;
    seal_w.out_anchored_procs = 12;

    let raw_seal = seal_w.encode();
    assert_eq!(raw_seal.len(), 40);
    assert_eq!(u32::from_le_bytes(raw_seal[0..4].try_into().unwrap()), CRED_SEAL_OP_ANCHOR_PROC);
    assert_eq!(u32::from_le_bytes(raw_seal[4..8].try_into().unwrap()), 1803);
    assert_eq!(u32::from_le_bytes(raw_seal[8..12].try_into().unwrap()), 501);
    assert_eq!(u32::from_le_bytes(raw_seal[12..16].try_into().unwrap()), 502);
    assert_eq!(u32::from_le_bytes(raw_seal[16..20].try_into().unwrap()), 503);
    assert_eq!(u32::from_le_bytes(raw_seal[20..24].try_into().unwrap()), 9);
    assert_eq!(u64::from_le_bytes(raw_seal[24..32].try_into().unwrap()), 0x1122_3344_5566_7788);
    assert_eq!(u32::from_le_bytes(raw_seal[32..36].try_into().unwrap()), 4);
    assert_eq!(u32::from_le_bytes(raw_seal[36..40].try_into().unwrap()), 12);
    assert_eq!(CredAnchorSealWire::decode(&raw_seal), Some(seal_w));
    assert_eq!(CredAnchorSealWire::decode(&raw_seal[..39]), None);
    assert!(!seal_w.encode_into(&mut [0u8; 39]));

    let mut ver_w = CredIntegrityVerifyWire::new_verify(1803, 0, 502, 503, 0xCAFE_BABE_DEAD_BEEF);
    ver_w.out_integrity_ok = 0;
    ver_w.out_escalation_trapped = 1;

    let raw_ver = ver_w.encode();
    assert_eq!(raw_ver.len(), 32);
    assert_eq!(u32::from_le_bytes(raw_ver[0..4].try_into().unwrap()), 1803);
    assert_eq!(u32::from_le_bytes(raw_ver[4..8].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(raw_ver[8..12].try_into().unwrap()), 502);
    assert_eq!(u32::from_le_bytes(raw_ver[12..16].try_into().unwrap()), 503);
    assert_eq!(u64::from_le_bytes(raw_ver[16..24].try_into().unwrap()), 0xCAFE_BABE_DEAD_BEEF);
    assert_eq!(u32::from_le_bytes(raw_ver[24..28].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(raw_ver[28..32].try_into().unwrap()), 1);
    assert_eq!(CredIntegrityVerifyWire::decode(&raw_ver), Some(ver_w));
    assert_eq!(CredIntegrityVerifyWire::decode(&raw_ver[..31]), None);
    assert!(!ver_w.encode_into(&mut [0u8; 31]));
}

#[test]
fn test_m180_04_anchor_proc_root_and_self_nonroot_authorization_rules() {
    let sub = KauthCredPacV35Subsystem::new();

    let mut root_buf = CredAnchorSealWire::new_anchor(100, 0, 0, 0, 1).encode();
    assert_eq!(
        sub.ioctl(1, 0, CGUARD_IOC_SEAL_ANCHOR, &mut root_buf),
        Ok(CRED_ANCHOR_SEAL_WIRE_LEN)
    );
    let root_out = CredAnchorSealWire::decode(&root_buf).unwrap();
    assert_ne!(root_out.out_cred_pac_tag, 0);
    assert_eq!((root_out.out_generation, root_out.out_anchored_procs), (1, 1));

    let mut self_buf = CredAnchorSealWire::new_anchor(200, 501, 501, 501, 3).encode();
    assert_eq!(
        sub.ioctl(200, 501, CGUARD_IOC_SEAL_ANCHOR, &mut self_buf),
        Ok(CRED_ANCHOR_SEAL_WIRE_LEN)
    );
    let self_out = CredAnchorSealWire::decode(&self_buf).unwrap();
    assert_ne!(self_out.out_cred_pac_tag, 0);
    assert_eq!((self_out.out_generation, self_out.out_anchored_procs), (1, 2));

    let mut reanchor_buf = CredAnchorSealWire::new_anchor(200, 501, 501, 501, 4).encode();
    assert_eq!(
        sub.ioctl(200, 501, CGUARD_IOC_SEAL_ANCHOR, &mut reanchor_buf),
        Ok(CRED_ANCHOR_SEAL_WIRE_LEN)
    );
    let reanchor_out = CredAnchorSealWire::decode(&reanchor_buf).unwrap();
    assert_eq!((reanchor_out.out_generation, reanchor_out.out_anchored_procs), (2, 2));
    assert_ne!(reanchor_out.out_cred_pac_tag, self_out.out_cred_pac_tag);

    for bad_req in [
        CredAnchorSealWire::new_anchor(201, 501, 501, 501, 0),
        CredAnchorSealWire::new_anchor(200, 502, 502, 502, 0),
        CredAnchorSealWire::new_anchor(200, 0, 501, 501, 0),
    ] {
        let mut buf = bad_req.encode();
        assert_eq!(sub.ioctl(200, 501, CGUARD_IOC_SEAL_ANCHOR, &mut buf), Err(Errno::Eperm));
    }
    assert_eq!((sub.anchored_procs_count(), sub.seals_issued_count()), (2, 3));
}

#[test]
fn test_m180_05_monotone_privilege_drop_root_to_unprivileged_and_nonroot_monotone_transition() {
    let sub = KauthCredPacV35Subsystem::new();
    let pid = 1805u32;

    let (tag_gen1, gen1, count1) = sub.anchor_proc_raw(pid, 0, pid, 0, 0, 0, 1).unwrap();
    assert_eq!((gen1, count1), (1, 1));

    let mut drop_buf = CredAnchorSealWire::new_monotone_drop(pid, 501, 501, 501, 2).encode();
    assert_eq!(
        sub.ioctl(pid, 0, CGUARD_IOC_SEAL_ANCHOR, &mut drop_buf),
        Ok(CRED_ANCHOR_SEAL_WIRE_LEN)
    );
    let dropped = CredAnchorSealWire::decode(&drop_buf).unwrap();
    assert_eq!((dropped.out_generation, dropped.out_anchored_procs), (2, 1));
    assert_ne!(dropped.out_cred_pac_tag, tag_gen1);

    let mut step_buf = CredAnchorSealWire::new_monotone_drop(pid, 502, 502, 502, 5).encode();
    assert_eq!(
        sub.ioctl(pid, 501, CGUARD_IOC_SEAL_ANCHOR, &mut step_buf),
        Ok(CRED_ANCHOR_SEAL_WIRE_LEN)
    );
    let stepped = CredAnchorSealWire::decode(&step_buf).unwrap();
    assert_eq!(stepped.out_generation, 3);
    assert_ne!(stepped.out_cred_pac_tag, dropped.out_cred_pac_tag);

    let mut missing_buf = CredAnchorSealWire::new_monotone_drop(9999, 502, 502, 502, 0).encode();
    assert_eq!(
        sub.ioctl(9999, 502, CGUARD_IOC_SEAL_ANCHOR, &mut missing_buf),
        Err(Errno::Enoent)
    );
    let mut foreign_buf = CredAnchorSealWire::new_monotone_drop(pid, 503, 503, 503, 0).encode();
    assert_eq!(
        sub.ioctl(7777, 501, CGUARD_IOC_SEAL_ANCHOR, &mut foreign_buf),
        Err(Errno::Eperm)
    );

    assert_eq!((sub.seals_issued_count(), sub.escalation_traps_count()), (3, 0));
    let snap = sub.snapshot_anchor_for_pid(pid).unwrap();
    assert_eq!(
        (snap.euid, snap.ruid, snap.svuid, snap.mac_label_slot, snap.generation),
        (502, 502, 502, 5, 3)
    );
}

#[test]
fn test_m180_06_monotone_drop_traps_uid0_and_euid_decrease_privilege_escalation() {
    let sub = KauthCredPacV35Subsystem::new();
    let pid = 1806u32;

    let (orig_tag, orig_gen, _) = sub.anchor_proc_raw(pid, 501, pid, 501, 501, 501, 1).unwrap();
    assert_eq!(orig_gen, 1);

    for (bad_euid, bad_ruid, bad_svuid, caller_euid) in [
        (0u32, 501u32, 501u32, 501u32),
        (501u32, 0u32, 501u32, 501u32),
        (501u32, 501u32, 0u32, 501u32),
        (500u32, 500u32, 500u32, 501u32),
        (0u32, 0u32, 0u32, 0u32),
    ] {
        let mut esc_buf =
            CredAnchorSealWire::new_monotone_drop(pid, bad_euid, bad_ruid, bad_svuid, 1).encode();
        assert_eq!(
            sub.ioctl(pid, caller_euid, CGUARD_IOC_SEAL_ANCHOR, &mut esc_buf),
            Err(Errno::Eperm)
        );
    }

    assert_eq!((sub.escalation_traps_count(), sub.seals_issued_count()), (5, 1));
    assert_eq!(sub.verify_mutation_raw(pid, 501, 501, 501, orig_tag), Ok(()));
    assert_eq!(sub.integrity_audits_count(), 1);
}
