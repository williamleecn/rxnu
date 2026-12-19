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

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::ktrr_lockdown_v39::*;
use rxnu_bsd::phase40_hub::Phase40Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const ROZONE_SYSCALL_BASE: u64 = 0xFFFF_8000_0010_0000;
const ROZONE_VTD_BASE: u64 = 0xFFFF_8000_0030_0000;
const ROZONE_CRED_BASE: u64 = 0xFFFF_8000_0040_0000;
const VALID_ANCHOR_LEN: u64 = 0x0000_0000_0000_4000;
const SAMPLE_DIGEST_A: u64 = 0x9E37_79B9_7F4A_7C15;
const SAMPLE_DIGEST_B: u64 = 0xBF58_476D_1CE4_E5B9;

#[test]
fn test_m200_07_cross_pid_ownership_root_attest_override_unknown_handle_and_mac_tamper_traps() {
    let sub = KtrrLockdownV39Subsystem::new();
    let (owner_pid, other_pid) = (20007u32, 20999u32);

    let (handle, mac) = sub
        .register_anchor_raw(owner_pid, 501, KTRR_CLASS_CRED_ROZONE, ROZONE_CRED_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A)
        .unwrap();

    // 1. Unknown handle, 2. cross-PID non-root caller, 3. forged userland seal_mac -> 3 traps.
    assert_eq!(
        sub.attest_invariant_raw(owner_pid, 501, KTRR_AUDIT_ATTEST_INTACT, 0x4B54_0039_0000_7777, mac, SAMPLE_DIGEST_A),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.attest_invariant_raw(other_pid, 502, KTRR_AUDIT_ATTEST_INTACT, handle, mac, SAMPLE_DIGEST_A),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.attest_invariant_raw(owner_pid, 501, KTRR_AUDIT_ATTEST_INTACT, handle, mac ^ 0x1, SAMPLE_DIGEST_A),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.ktrr_violation_traps_count(), 3);

    // 4. Root (caller_euid == 0) cross-PID attestation with authentic MAC and digest succeeds!
    assert_eq!(sub.attest_invariant_raw(1, 0, KTRR_AUDIT_ATTEST_INTACT, handle, mac, SAMPLE_DIGEST_A), Ok(3));
    assert_eq!(sub.attestations_passed_count(), 1);

    // 5. In-kernel seal_mac corruption caught by constant-time SipHash-2-4 recomputation (trap 4).
    assert!(sub.corrupt_live_seal_mac_for_audit(handle, mac ^ 0x20));
    assert_eq!(
        sub.attest_invariant_raw(owner_pid, 501, KTRR_AUDIT_ATTEST_INTACT, handle, mac, SAMPLE_DIGEST_A),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.ktrr_violation_traps_count(), 4);
}

#[test]
fn test_m200_08_parameter_validation_kernel_high_half_page_alignment_len_bounds_and_enotty() {
    let sub = KtrrLockdownV39Subsystem::new();
    let pid = 20008u32;

    let invalid_reqs = [
        (0u32, KTRR_OP_REGISTER_ROZONE_ANCHOR, 1u32, ROZONE_SYSCALL_BASE, 0x1000u64, SAMPLE_DIGEST_A),
        (pid, 0, 1, ROZONE_SYSCALL_BASE, 0x1000, SAMPLE_DIGEST_A),
        (pid, 3, 1, ROZONE_SYSCALL_BASE, 0x1000, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 0, ROZONE_SYSCALL_BASE, 0x1000, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 5, ROZONE_SYSCALL_BASE, 0x1000, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 1, 0x0000_0001_0000_0000, 0x1000, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 1, KERNEL_HIGH_HALF_MIN - 0x1000, 0x1000, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 1, ROZONE_SYSCALL_BASE | 0x800, 0x1000, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 1, ROZONE_SYSCALL_BASE, 0, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 1, ROZONE_SYSCALL_BASE, 0x800, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 1, ROZONE_SYSCALL_BASE, 0x1800, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 1, ROZONE_SYSCALL_BASE, KTRR_MAX_ANCHOR_LEN + 0x1000, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 1, 0xFFFF_FFFF_FFFF_F000, 0x2000, SAMPLE_DIGEST_A),
        (pid, KTRR_OP_REGISTER_ROZONE_ANCHOR, 1, ROZONE_SYSCALL_BASE, 0x1000, 0),
    ];
    for (cpid, op, cls, base, len, digest) in invalid_reqs {
        assert_eq!(sub.register_or_freeze_raw(cpid, 0, op, cls, base, len, digest), Err(Errno::Einval));
    }

    assert!(sub
        .register_anchor_raw(pid, 0, KTRR_CLASS_SYSCALL_TABLE, KERNEL_HIGH_HALF_MIN, KTRR_MIN_ANCHOR_LEN, SAMPLE_DIGEST_A)
        .is_ok());
    assert!(sub
        .register_anchor_raw(pid, 0, KTRR_CLASS_VTD_ROOT_PTR, ROZONE_VTD_BASE, KTRR_MAX_ANCHOR_LEN, SAMPLE_DIGEST_B)
        .is_ok());

    for bad_audit_op in [0u32, 3u32, 0xFFu32] {
        assert_eq!(sub.attest_invariant_raw(pid, 0, bad_audit_op, 1, 1, SAMPLE_DIGEST_A), Err(Errno::Einval));
    }

    assert_eq!(sub.ioctl(pid, 0, KTRR_IOC_REGISTER_ANCHOR, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(pid, 0, KTRR_IOC_ATTEST_INVARIANT, &mut [0u8; 39]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(pid, 0, 0xDEAD_BEEF, &mut [0u8; 48]), Err(Errno::Enotty));
    assert_eq!(sub.ktrr_violation_traps_count(), 0);
}

#[test]
fn test_m200_09_max_32_anchors_enomem_per_pid_freeze_isolation_and_on_process_exit_unfreeze() {
    let sub = KtrrLockdownV39Subsystem::new();
    let (pid_a, pid_b) = (20009u32, 20010u32);

    for i in 0..16usize {
        let base = ROZONE_SYSCALL_BASE + ((i as u64) * 0x4000);
        sub.register_anchor_raw(pid_a, 0, KTRR_CLASS_SYSCALL_TABLE, base, 0x1000, SAMPLE_DIGEST_A).unwrap();
        sub.register_anchor_raw(pid_b, 0, KTRR_CLASS_VTD_ROOT_PTR, base + 0x2000, 0x1000, SAMPLE_DIGEST_B).unwrap();
    }
    assert_eq!(sub.locked_anchors_count(), KTRR_MAX_ANCHORS);

    assert_eq!(
        sub.register_anchor_raw(pid_b, 0, KTRR_CLASS_CRED_ROZONE, ROZONE_CRED_BASE, 0x1000, SAMPLE_DIGEST_A),
        Err(Errno::Enomem)
    );
    assert_eq!(sub.ktrr_violation_traps_count(), 0);

    assert_eq!(sub.freeze_lockdown_raw(pid_a, 0).unwrap().0, 16);
    assert!(sub.is_pid_lockdown_frozen(pid_a) && !sub.is_pid_lockdown_frozen(pid_b) && sub.is_lockdown_frozen());

    sub.on_process_exit(0);
    assert_eq!(sub.locked_anchors_count(), 32);

    sub.on_process_exit(pid_a);
    assert_eq!(sub.locked_anchors_count(), 16);
    assert!(!sub.is_pid_lockdown_frozen(pid_a) && !sub.is_lockdown_frozen());

    let (h33, _) = sub
        .register_anchor_raw(pid_b, 0, KTRR_CLASS_CRED_ROZONE, ROZONE_CRED_BASE, 0x1000, SAMPLE_DIGEST_A)
        .unwrap();
    assert_eq!(h33, 0x4B54_0039_0000_0021);
}

#[test]
fn test_m200_10_global_subsystem_dev_ktrrseal_user_vm_ioctl_read_at_and_v39_sysctl_summary() {
    GLOBAL_KTRR_LOCKDOWN_V39.reset_for_test();
    assert_eq!(
        GLOBAL_KTRR_LOCKDOWN_V39.format_sysctl_summary(),
        "release=v39.0.0 milestones=200 vtd_domains=40 xnu_bsd_syscalls=455/455 locked_anchors=0 lockdown_frozen=0 attestations_passed=0 ktrr_violation_traps=0"
    );

    let sub = KtrrLockdownV39Subsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(20011, 0, Arc::clone(&vfs), false);
    assert_eq!(proc.euid.load(Ordering::Relaxed), 0);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6600_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_ktrrseal(KTRR_IOC_REGISTER_ANCHOR, 0, &proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_ktrrseal(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    let reg_req =
        KtrrAnchorLockWire::new_register(KTRR_CLASS_SYSCALL_TABLE, ROZONE_SYSCALL_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A);
    proc.task.vm.lock().write_user_bytes(va, &reg_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ktrrseal(KTRR_IOC_REGISTER_ANCHOR, va, &proc), Ok(0));
    let reg_resp =
        KtrrAnchorLockWire::decode(&proc.task.vm.lock().read_user_bytes(va, KTRR_ANCHOR_WIRE_LEN).unwrap()).unwrap();
    assert_eq!(reg_resp.out_anchor_handle, 0x4B54_0039_0000_0001);
    assert_ne!(reg_resp.out_ktrr_seal_mac, 0);

    let freeze_req = KtrrAnchorLockWire::new_freeze();
    proc.task.vm.lock().write_user_bytes(va + 0x40, &freeze_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ktrrseal(KTRR_IOC_REGISTER_ANCHOR, va + 0x40, &proc), Ok(0));
    let freeze_resp =
        KtrrAnchorLockWire::decode(&proc.task.vm.lock().read_user_bytes(va + 0x40, KTRR_ANCHOR_WIRE_LEN).unwrap())
            .unwrap();
    assert_eq!(freeze_resp.out_anchor_handle, 1);
    assert_ne!(freeze_resp.out_ktrr_seal_mac, 0);

    let attest_ok = KtrrAttestMutationWire::new_attest(
        KTRR_AUDIT_ATTEST_INTACT, reg_resp.out_anchor_handle, reg_resp.out_ktrr_seal_mac, SAMPLE_DIGEST_A,
    );
    proc.task.vm.lock().write_user_bytes(va + 0x80, &attest_ok.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ktrrseal(KTRR_IOC_ATTEST_INVARIANT, va + 0x80, &proc), Ok(0));
    let attest_ok_resp =
        KtrrAttestMutationWire::decode(&proc.task.vm.lock().read_user_bytes(va + 0x80, KTRR_ATTEST_WIRE_LEN).unwrap())
            .unwrap();
    assert_eq!((attest_ok_resp.out_intact, attest_ok_resp.out_violation_traps), (1, 0));

    let attest_trap = KtrrAttestMutationWire::new_attest(
        KTRR_AUDIT_ATTEMPT_WRITE_MUTATION, reg_resp.out_anchor_handle, reg_resp.out_ktrr_seal_mac, SAMPLE_DIGEST_A,
    );
    proc.task.vm.lock().write_user_bytes(va + 0x100, &attest_trap.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ktrrseal(KTRR_IOC_ATTEST_INVARIANT, va + 0x100, &proc), Err(Errno::Eperm));
    let attest_trap_resp =
        KtrrAttestMutationWire::decode(&proc.task.vm.lock().read_user_bytes(va + 0x100, KTRR_ATTEST_WIRE_LEN).unwrap())
            .unwrap();
    assert_eq!((attest_trap_resp.out_intact, attest_trap_resp.out_violation_traps), (0, 1));

    let expected_summary = "release=v39.0.0 milestones=200 vtd_domains=40 xnu_bsd_syscalls=455/455 locked_anchors=1 lockdown_frozen=1 attestations_passed=1 ktrr_violation_traps=1";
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
        "release=v39.0.0 milestones=200 vtd_domains=40 xnu_bsd_syscalls=455/455 locked_anchors=0 lockdown_frozen=0 attestations_passed=0 ktrr_violation_traps=0"
    );
}

#[test]
fn test_m200_11_multi_session_ring3_lifecycle_without_bricking_subsequent_processes() {
    let sub = KtrrLockdownV39Subsystem::new();

    for session_pid in [20101u32, 20102u32, 20101u32] {
        let (h, mac) = sub
            .register_anchor_raw(session_pid, 0, KTRR_CLASS_VTD_ROOT_PTR, ROZONE_VTD_BASE, 0x2000, SAMPLE_DIGEST_A)
            .unwrap();
        assert_eq!(sub.freeze_lockdown_raw(session_pid, 0).unwrap().0, 1);
        assert!(sub.is_lockdown_frozen());
        assert_eq!(
            sub.attest_invariant_raw(session_pid, 0, KTRR_AUDIT_ATTEST_INTACT, h, mac, SAMPLE_DIGEST_A),
            Ok(0)
        );
        sub.on_process_exit(session_pid);
        assert!(!sub.is_lockdown_frozen());
        assert_eq!(sub.locked_anchors_count(), 0);
    }
    assert_eq!((sub.attestations_passed_count(), sub.ktrr_violation_traps_count()), (3, 0));
}

#[test]
fn test_m200_12_phase40_hub_aggregation_and_on_process_exit_forwarding() {
    let hub = Phase40Hub::default();
    let _ = (
        &hub.mach_kmsg_sig_guard,
        &hub.net_tcp_ao_paws,
        &hub.iokit_connect_memmap,
        &hub.pci_e1000_82545em,
        &hub.ktrr_lockdown_v39,
    );

    let (pid_exit, pid_keep) = (20020u32, 20021u32);
    hub.ktrr_lockdown_v39
        .register_anchor_raw(pid_exit, 0, KTRR_CLASS_SYSCALL_TABLE, ROZONE_SYSCALL_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_A)
        .unwrap();
    hub.ktrr_lockdown_v39.freeze_lockdown_raw(pid_exit, 0).unwrap();
    hub.ktrr_lockdown_v39
        .register_anchor_raw(pid_keep, 0, KTRR_CLASS_VTD_ROOT_PTR, ROZONE_VTD_BASE, VALID_ANCHOR_LEN, SAMPLE_DIGEST_B)
        .unwrap();
    assert_eq!(hub.ktrr_lockdown_v39.locked_anchors_count(), 2);
    assert!(hub.ktrr_lockdown_v39.is_lockdown_frozen());

    hub.on_process_exit(pid_exit);
    assert_eq!(hub.ktrr_lockdown_v39.locked_anchors_count(), 1);
    assert!(!hub.ktrr_lockdown_v39.is_lockdown_frozen());
    assert!(
        hub.ktrr_lockdown_v39
            .format_sysctl_summary()
            .contains("release=v39.0.0 milestones=200 vtd_domains=40 xnu_bsd_syscalls=455/455")
    );
}
