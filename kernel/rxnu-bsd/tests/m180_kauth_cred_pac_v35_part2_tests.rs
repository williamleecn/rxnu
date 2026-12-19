#![forbid(unsafe_code)]

//! Stage M180 (`v35.0.0` 180-Milestone & 36 Intel VT-d IOMMU Domains Major Architecture GA!)
//! — External Host Integration Tests for `KauthCredPacV35Subsystem` (`/dev/credguard`,
//! `CredAnchorSealWire` `40B` & `CredIntegrityVerifyWire` `32B` Codecs, Official `SipHash-2-4`
//! Vectors, Root & Self-Non-Root `ucred` Anchoring, Monotone Privilege Drop & Generation Rotation,
//! Anti-Privilege-Escalation `uid=0` / Downward-`euid` Drop Traps, Constant-Time Direct Kernel
//! Memory `ucred` `uid=0` Overwrite & Forged-PAC Mutation Traps, Root-Only Unanchor, 64-Process
//! Capacity `Enomem`, `sysctl [1, 261]` `v35.0.0` GA Summary, and `Phase36Hub` Aggregation).

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kauth_cred_pac_v35::*;
use rxnu_bsd::phase36_hub::Phase36Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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
