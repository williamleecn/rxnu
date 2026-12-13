//! Stage M180 (`v35.0.0` 180-Milestone & 36 Intel VT-d IOMMU Domains Major Architecture GA!)
//! — External Host Integration Tests for `KauthCredPacV35Subsystem` (`/dev/credguard`,
//! `CredAnchorSealWire` `40B` & `CredIntegrityVerifyWire` `32B` Codecs, Official `SipHash-2-4`
//! Vectors, Root & Self-Non-Root `ucred` Anchoring, Monotone Privilege Drop & Generation Rotation,
//! Anti-Privilege-Escalation `uid=0` / Downward-`euid` Drop Traps, Constant-Time Direct Kernel
//! Memory `ucred` `uid=0` Overwrite & Forged-PAC Mutation Traps, Root-Only Unanchor, 64-Process
//! Capacity `Enomem`, `sysctl [1, 261]` `v35.0.0` GA Summary, and `Phase36Hub` Aggregation).

#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kauth_cred_pac_v35::*;
use rxnu_bsd::phase36_hub::Phase36Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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

#[test]
fn test_m180_07_verify_mutation_detects_direct_kernel_ucred_uid0_overwrite_and_forged_pac() {
    let sub = KauthCredPacV35Subsystem::new();
    let pid = 1807u32;

    let (pac_tag, _, _) = sub.anchor_proc_raw(pid, 501, pid, 501, 501, 501, 11).unwrap();

    let mut ok_buf = CredIntegrityVerifyWire::new_verify(pid, 501, 501, 501, pac_tag).encode();
    assert_eq!(
        sub.ioctl(pid, 501, CGUARD_IOC_VERIFY_MUTATION, &mut ok_buf),
        Ok(CRED_INTEGRITY_VERIFY_WIRE_LEN)
    );
    let ok_out = CredIntegrityVerifyWire::decode(&ok_buf).unwrap();
    assert_eq!((ok_out.out_integrity_ok, ok_out.out_escalation_trapped), (1, 0));

    for (obs_euid, obs_ruid, obs_svuid, obs_tag) in [
        (0u32, 501u32, 501u32, pac_tag),
        (501u32, 0u32, 501u32, pac_tag),
        (501u32, 501u32, 0u32, pac_tag),
        (501u32, 501u32, 501u32, pac_tag ^ 1),
        (0u32, 0u32, 0u32, 0u64),
    ] {
        let mut trap_buf =
            CredIntegrityVerifyWire::new_verify(pid, obs_euid, obs_ruid, obs_svuid, obs_tag)
                .encode();
        assert_eq!(
            sub.ioctl(pid, 501, CGUARD_IOC_VERIFY_MUTATION, &mut trap_buf),
            Err(Errno::Eperm)
        );
        let trap_out = CredIntegrityVerifyWire::decode(&trap_buf).unwrap();
        assert_eq!((trap_out.out_integrity_ok, trap_out.out_escalation_trapped), (0, 1));
    }

    let mut missing_buf =
        CredIntegrityVerifyWire::new_verify(42424, 501, 501, 501, pac_tag).encode();
    assert_eq!(
        sub.ioctl(pid, 501, CGUARD_IOC_VERIFY_MUTATION, &mut missing_buf),
        Err(Errno::Enoent)
    );
    assert_eq!((sub.integrity_audits_count(), sub.escalation_traps_count()), (6, 5));
}

#[test]
fn test_m180_08_unanchor_root_only_and_enoent_semantics() {
    let sub = KauthCredPacV35Subsystem::new();
    let pid = 1808u32;

    let (pac_tag, _, _) = sub.anchor_proc_raw(pid, 501, pid, 501, 501, 501, 0).unwrap();
    assert_eq!(sub.anchored_procs_count(), 1);

    let mut unauth_buf = CredAnchorSealWire::new_unanchor(pid).encode();
    assert_eq!(
        sub.ioctl(pid, 501, CGUARD_IOC_SEAL_ANCHOR, &mut unauth_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.anchored_procs_count(), 1);

    let mut missing_buf = CredAnchorSealWire::new_unanchor(9999).encode();
    assert_eq!(
        sub.ioctl(1, 0, CGUARD_IOC_SEAL_ANCHOR, &mut missing_buf),
        Err(Errno::Enoent)
    );

    let mut root_unanchor = CredAnchorSealWire::new_unanchor(pid).encode();
    assert_eq!(
        sub.ioctl(1, 0, CGUARD_IOC_SEAL_ANCHOR, &mut root_unanchor),
        Ok(CRED_ANCHOR_SEAL_WIRE_LEN)
    );
    let out = CredAnchorSealWire::decode(&root_unanchor).unwrap();
    assert_eq!(out.out_anchored_procs, 0);
    assert_eq!(sub.verify_mutation_raw(pid, 501, 501, 501, pac_tag), Err(Errno::Enoent));
}

#[test]
fn test_m180_09_parameter_validation_and_max_64_anchored_procs_enomem() {
    let sub = KauthCredPacV35Subsystem::new();

    let mut bad_op0 = CredAnchorSealWire::new_anchor(10, 0, 0, 0, 0);
    bad_op0.op = 0;
    let mut bad_op99 = CredAnchorSealWire::new_anchor(10, 0, 0, 0, 0);
    bad_op99.op = 99;

    for bad_seal in [
        CredAnchorSealWire::new_anchor(0, 0, 0, 0, 0),
        CredAnchorSealWire::new_monotone_drop(0, 501, 501, 501, 0),
        CredAnchorSealWire::new_unanchor(0),
        bad_op0,
        bad_op99,
    ] {
        let mut buf = bad_seal.encode();
        assert_eq!(sub.ioctl(1, 0, CGUARD_IOC_SEAL_ANCHOR, &mut buf), Err(Errno::Einval));
    }

    let mut bad_ver = CredIntegrityVerifyWire::new_verify(0, 501, 501, 501, 1).encode();
    assert_eq!(sub.ioctl(1, 0, CGUARD_IOC_VERIFY_MUTATION, &mut bad_ver), Err(Errno::Einval));
    assert_eq!(sub.ioctl(1, 0, CGUARD_IOC_SEAL_ANCHOR, &mut [0u8; 39]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(1, 0, CGUARD_IOC_VERIFY_MUTATION, &mut [0u8; 31]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(1, 0, 0xDEAD_BEEF, &mut [0u8; 40]), Err(Errno::Enotty));

    for i in 0..CRED_MAX_ANCHORED_PROCS {
        let pid = 3000 + (i as u32);
        let (_, gen, count) = sub.anchor_proc_raw(1, 0, pid, 501, 501, 501, 1).unwrap();
        assert_eq!((gen, count), (1, (i + 1) as u32));
    }
    assert_eq!(sub.anchored_procs_count(), CRED_MAX_ANCHORED_PROCS);
    assert_eq!(
        sub.anchor_proc_raw(1, 0, 3000 + (CRED_MAX_ANCHORED_PROCS as u32), 501, 501, 501, 1),
        Err(Errno::Enomem)
    );

    let (_, gen2, count2) = sub.anchor_proc_raw(1, 0, 3000, 501, 501, 501, 2).unwrap();
    assert_eq!((gen2, count2), (2, CRED_MAX_ANCHORED_PROCS as u32));
}

#[test]
fn test_m180_10_on_process_exit_reaps_exiting_pid_anchor_only() {
    let sub = KauthCredPacV35Subsystem::new();
    let (pid_a, pid_b) = (18100u32, 18101u32);

    let (tag_a, _, _) = sub.anchor_proc_raw(pid_a, 501, pid_a, 501, 501, 501, 1).unwrap();
    let (tag_b, _, _) = sub.anchor_proc_raw(pid_b, 502, pid_b, 502, 502, 502, 2).unwrap();
    assert_eq!(sub.anchored_procs_count(), 2);

    sub.on_process_exit(0);
    assert_eq!(sub.anchored_procs_count(), 2);

    sub.on_process_exit(pid_a);
    assert_eq!(sub.anchored_procs_count(), 1);
    assert_eq!(sub.snapshot_anchors()[0].pid, pid_b);
    assert_eq!(sub.verify_mutation_raw(pid_a, 501, 501, 501, tag_a), Err(Errno::Enoent));
    assert_eq!(sub.verify_mutation_raw(pid_b, 502, 502, 502, tag_b), Ok(()));
}

#[test]
fn test_m180_11_global_subsystem_dev_credguard_user_vm_ioctl_read_at_and_v35_summary() {
    GLOBAL_KAUTH_CRED_PAC_V35.reset_for_test();
    assert_eq!(
        GLOBAL_KAUTH_CRED_PAC_V35.format_sysctl_summary(),
        "release=v35.0.0 milestones=180 vtd_domains=36 xnu_bsd_syscalls=455/455 anchored_procs=0 seals_issued=0 integrity_audits=0 escalation_traps=0"
    );

    let sub = KauthCredPacV35Subsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(18112, 501, Arc::clone(&vfs), false);
    assert_eq!(proc.euid.load(Ordering::Relaxed), 501);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6200_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_credguard(CGUARD_IOC_SEAL_ANCHOR, 0, &proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_credguard(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    let anchor_req = CredAnchorSealWire::new_anchor(proc.pid, 501, 501, 501, 3);
    proc.task.vm.lock().write_user_bytes(va, &anchor_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_credguard(CGUARD_IOC_SEAL_ANCHOR, va, &proc), Ok(0));
    let anchor_resp = CredAnchorSealWire::decode(
        &proc.task.vm.lock().read_user_bytes(va, CRED_ANCHOR_SEAL_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_ne!(anchor_resp.out_cred_pac_tag, 0);
    assert_eq!((anchor_resp.out_generation, anchor_resp.out_anchored_procs), (1, 1));

    let ver_ok =
        CredIntegrityVerifyWire::new_verify(proc.pid, 501, 501, 501, anchor_resp.out_cred_pac_tag);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &ver_ok.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_credguard(CGUARD_IOC_VERIFY_MUTATION, va + 0x80, &proc), Ok(0));
    let ver_ok_resp = CredIntegrityVerifyWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x80, CRED_INTEGRITY_VERIFY_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((ver_ok_resp.out_integrity_ok, ver_ok_resp.out_escalation_trapped), (1, 0));

    let ver_trap =
        CredIntegrityVerifyWire::new_verify(proc.pid, 0, 501, 501, anchor_resp.out_cred_pac_tag);
    proc.task.vm.lock().write_user_bytes(va + 0xC0, &ver_trap.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_credguard(CGUARD_IOC_VERIFY_MUTATION, va + 0xC0, &proc),
        Err(Errno::Eperm)
    );
    let ver_trap_resp = CredIntegrityVerifyWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0xC0, CRED_INTEGRITY_VERIFY_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((ver_trap_resp.out_integrity_ok, ver_trap_resp.out_escalation_trapped), (0, 1));

    let expected_summary = "release=v35.0.0 milestones=180 vtd_domains=36 xnu_bsd_syscalls=455/455 anchored_procs=1 seals_issued=1 integrity_audits=2 escalation_traps=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(expected_summary));

    let mut read_buf = [0u8; 256];
    let n = sub.read_at(0, &mut read_buf).unwrap();
    assert_eq!(&read_buf[..n], sub.format_status().as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut read_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "release=v35.0.0 milestones=180 vtd_domains=36 xnu_bsd_syscalls=455/455 anchored_procs=0 seals_issued=0 integrity_audits=0 escalation_traps=0"
    );
}

#[test]
fn test_m180_12_phase36_hub_aggregation_and_on_process_exit_forwarding() {
    let hub = Phase36Hub::default();
    let _ = (
        &hub.mach_workgroup_interval,
        &hub.net_quic_gso_pacing,
        &hub.iokit_darkwake,
        &hub.pci_virtio_mem,
        &hub.kauth_cred_pac_v35,
    );

    let (pid_exit, pid_keep) = (18120u32, 18121u32);
    hub.kauth_cred_pac_v35
        .anchor_proc_raw(pid_exit, 501, pid_exit, 501, 501, 501, 1)
        .unwrap();
    hub.kauth_cred_pac_v35
        .anchor_proc_raw(pid_keep, 502, pid_keep, 502, 502, 502, 2)
        .unwrap();
    assert_eq!(hub.kauth_cred_pac_v35.anchored_procs_count(), 2);

    hub.on_process_exit(pid_exit);
    assert_eq!(hub.kauth_cred_pac_v35.anchored_procs_count(), 1);
    assert!(
        hub.kauth_cred_pac_v35
            .format_sysctl_summary()
            .contains("release=v35.0.0 milestones=180 vtd_domains=36 xnu_bsd_syscalls=455/455")
    );
}
