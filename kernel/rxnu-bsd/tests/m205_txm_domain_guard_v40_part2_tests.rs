#![forbid(unsafe_code)]

//! Quadragesimal Phase XLI Stage M205 (`v40.0.0` 40th-Major-Release, 205-Milestone
//! & 41-VT-d-Domain Major Architecture GA!) — External Host Integration Tests for
//! `TxmDomainGuardV40Subsystem` (`/dev/txmguard`, `TxmFrameTypeBindWire` `48B` &
//! `TxmCrossDomainAuditWire` `40B` Codecs, Official `SipHash-2-4` Vectors, All 4
//! SPTM Physical Frame Types & Root-Only `KERNEL_RO_PTABLE` Gate, Strict SPTM
//! Cross-Domain `Typed -> Typed` (`DMA -> Code`) Retype & Pinned-DMA Traps,
//! `TXM_OP_UNPIN_DMA` Token Verification & Clean `FREE_UNTYPED` Scrubbing Lifecycle,
//! Physical Frame & `frame_id` Exclusivity Traps, `TXM_IOC_AUDIT_INVARIANT`
//! Cross-Domain Attestation & In-Kernel Token Tamper Detection, 64-Frame `Enomem`
//! Capacity & `on_process_exit` Reaping, `sysctl [1, 286]` `v40.0.0` Summary, and
//! `Phase41Hub` Aggregation).

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::phase41_hub::Phase41Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::txm_domain_guard_v40::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const BASE_PA_DMA: u64 = 0x0000_0000_5200_0000;
const BASE_PA_CODE: u64 = 0x0000_0000_5201_0000;
const BASE_PA_ENTL: u64 = 0x0000_0000_5203_0000;
const AUDIT_NONCE_V40: u64 = 0x5258_4E55_0040_0205;

#[test]
fn test_m205_07_cross_pid_ownership_root_override_phys_mismatch_and_non_dma_unpin_traps() {
    let sub = TxmDomainGuardV40Subsystem::new();
    let (owner_pid, attacker_pid) = (20508u32, 20999u32);

    let (code_tok, _, _) = sub
        .bind_retype_raw(owner_pid, 501, TXM_OP_BIND_FRAME, 301, SPTM_FRAME_USER_EXEC_CODE, 0, 0, 0, BASE_PA_CODE, 0)
        .unwrap();
    let (dma_tok, _, _) = sub
        .bind_retype_raw(owner_pid, 501, TXM_OP_BIND_FRAME, 302, SPTM_FRAME_IOMMU_DMA_PINNED, 1, 41, 0, BASE_PA_DMA, 0)
        .unwrap();

    // 1. UNPIN_DMA on non-DMA frame (USER_EXEC_CODE), 2. cross-PID non-root UNPIN_DMA,
    // 3. mismatched phys_addr, 4. unknown frame_id -> 4 traps!
    assert_eq!(
        sub.bind_retype_raw(owner_pid, 501, TXM_OP_UNPIN_DMA, 301, 0, 0, 0, 0, BASE_PA_CODE, code_tok),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.bind_retype_raw(attacker_pid, 502, TXM_OP_UNPIN_DMA, 302, 0, 0, 0, 0, BASE_PA_DMA, dma_tok),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.bind_retype_raw(owner_pid, 501, TXM_OP_UNPIN_DMA, 302, 0, 0, 0, 0, BASE_PA_CODE, dma_tok),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.bind_retype_raw(owner_pid, 501, TXM_OP_RETYPE_FRAME, 999, SPTM_FRAME_FREE_UNTYPED, 0, 0, 0, 0, code_tok),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.txm_retype_traps_count(), 4);

    // 5. Root (caller_euid == 0) cross-PID unpin and retype to FREE_UNTYPED with phys_addr == 0 lookup succeeds!
    assert!(sub.bind_retype_raw(1, 0, TXM_OP_UNPIN_DMA, 302, 0, 0, 0, 0, 0, dma_tok).is_ok());
    assert!(sub
        .bind_retype_raw(1, 0, TXM_OP_RETYPE_FRAME, 302, SPTM_FRAME_FREE_UNTYPED, 0, 0, 0, 0, dma_tok)
        .is_ok());
    assert_eq!((sub.active_frames_count(), sub.valid_retypes_count()), (1, 1));
}

#[test]
fn test_m205_08_cross_domain_audit_invariant_attestation_einval_and_live_token_tamper_trap() {
    let sub = TxmDomainGuardV40Subsystem::new();
    let pid = 20509u32;

    // Parameter mismatches on expected_milestones / expected_vtd_domains / expected_bsd_syscalls -> Einval.
    for (m, v, s) in [(204u32, 41u32, 455u32), (205, 40, 455), (205, 41, 454)] {
        assert_eq!(sub.audit_invariant_raw(m, v, s, 0, AUDIT_NONCE_V40), Err(Errno::Einval));
    }

    let (tok, _, _) = sub
        .bind_retype_raw(pid, 501, TXM_OP_BIND_FRAME, 401, SPTM_FRAME_TXM_ENTITLEMENT, 0, 0, 0, BASE_PA_ENTL, 0)
        .unwrap();

    let (d_global, inv_g, traps_g) = sub.audit_invariant_raw(205, 41, 455, 0, AUDIT_NONCE_V40).unwrap();
    let (d_probed, inv_p, traps_p) = sub.audit_invariant_raw(205, 41, 455, 401, AUDIT_NONCE_V40).unwrap();
    assert_eq!((inv_g, traps_g, inv_p, traps_p), (41, 0, 41, 0));
    assert!(d_global != 0 && d_probed != 0 && d_global != d_probed);

    // In-kernel ownership_token64 corruption is caught during TXM_IOC_AUDIT_INVARIANT!
    assert!(sub.corrupt_live_ownership_token_for_audit(401, tok ^ 0x80));
    assert_eq!(sub.audit_invariant_raw(205, 41, 455, 401, AUDIT_NONCE_V40), Err(Errno::Eperm));
    assert_eq!(sub.txm_retype_traps_count(), 1);
}

#[test]
fn test_m205_09_parameter_validation_alignment_vtd_bounds_and_unknown_ioctl_enotty() {
    let sub = TxmDomainGuardV40Subsystem::new();
    let pid = 20510u32;

    let bad_calls = [
        (0u32, TXM_OP_BIND_FRAME, 1u32, 1u8, 0u8, 0u16, BASE_PA_CODE),
        (pid, 0, 1, 1, 0, 0, BASE_PA_CODE),
        (pid, 4, 1, 1, 0, 0, BASE_PA_CODE),
        (pid, TXM_OP_BIND_FRAME, 0, 1, 0, 0, BASE_PA_CODE),
        (pid, TXM_OP_BIND_FRAME, 1, 0, 0, 0, BASE_PA_CODE),
        (pid, TXM_OP_BIND_FRAME, 1, 5, 0, 0, BASE_PA_CODE),
        (pid, TXM_OP_BIND_FRAME, 1, 1, 0, 0, 0),
        (pid, TXM_OP_BIND_FRAME, 1, 1, 0, 0, BASE_PA_CODE | 0x100),
        (pid, TXM_OP_BIND_FRAME, 1, 1, 0, 42, BASE_PA_CODE),
        (pid, TXM_OP_BIND_FRAME, 1, SPTM_FRAME_IOMMU_DMA_PINNED, 0, 41, BASE_PA_DMA),
        (pid, TXM_OP_BIND_FRAME, 1, SPTM_FRAME_IOMMU_DMA_PINNED, 1, 0, BASE_PA_DMA),
        (pid, TXM_OP_RETYPE_FRAME, 1, 5, 0, 0, BASE_PA_CODE),
        (pid, TXM_OP_RETYPE_FRAME, 1, 0, 0, 0, BASE_PA_CODE | 0x1),
        (pid, TXM_OP_UNPIN_DMA, 1, 0, 0, 0, BASE_PA_DMA | 0x8),
    ];
    for (cpid, op, fid, ttype, pins, dom, pa) in bad_calls {
        assert_eq!(sub.bind_retype_raw(cpid, 0, op, fid, ttype, pins, dom, 0, pa, 0), Err(Errno::Einval));
    }

    assert_eq!(sub.ioctl(pid, 0, TXM_IOC_BIND_RETYPE, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(pid, 0, TXM_IOC_AUDIT_INVARIANT, &mut [0u8; 39]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(pid, 0, 0xDEAD_BEEF, &mut [0u8; 48]), Err(Errno::Enotty));
    assert_eq!(sub.txm_retype_traps_count(), 0);
}

#[test]
fn test_m205_10_max_64_active_frames_enomem_and_on_process_exit_reaping() {
    let sub = TxmDomainGuardV40Subsystem::new();
    let (pid_a, pid_b) = (20511u32, 20512u32);

    for i in 0..32u32 {
        let pa_a = BASE_PA_CODE + ((i as u64) * 0x2000);
        let pa_b = pa_a + 0x1000;
        sub.bind_retype_raw(pid_a, 501, TXM_OP_BIND_FRAME, 1000 + i, SPTM_FRAME_USER_EXEC_CODE, 0, 0, 0, pa_a, 0)
            .unwrap();
        sub.bind_retype_raw(pid_b, 502, TXM_OP_BIND_FRAME, 2000 + i, SPTM_FRAME_IOMMU_DMA_PINNED, 1, 41, 0, pa_b, 0)
            .unwrap();
    }
    assert_eq!(sub.active_frames_count(), TXM_MAX_ACTIVE_FRAMES);

    assert_eq!(
        sub.bind_retype_raw(pid_a, 501, TXM_OP_BIND_FRAME, 9999, SPTM_FRAME_TXM_ENTITLEMENT, 0, 0, 0, 0x6000_0000, 0),
        Err(Errno::Enomem)
    );
    assert_eq!(sub.txm_retype_traps_count(), 0);

    sub.on_process_exit(0);
    assert_eq!(sub.active_frames_count(), 64);

    sub.on_process_exit(pid_a);
    assert_eq!(sub.active_frames_count(), 32);
    assert!(sub.snapshot_active_frames().iter().all(|f| f.owner_pid == pid_b));

    assert!(sub
        .bind_retype_raw(pid_a, 501, TXM_OP_BIND_FRAME, 9999, SPTM_FRAME_TXM_ENTITLEMENT, 0, 0, 0, 0x6000_0000, 0)
        .is_ok());
    assert_eq!(sub.active_frames_count(), 33);
}

#[test]
fn test_m205_11_global_subsystem_dev_txmguard_user_vm_ioctl_read_at_and_v40_summary() {
    GLOBAL_TXM_DOMAIN_GUARD_V40.reset_for_test();
    assert_eq!(
        GLOBAL_TXM_DOMAIN_GUARD_V40.format_summary(),
        "release=v40.0.0 milestones=205 vtd_domains=41 xnu_bsd_syscalls=455/455 active_frames=0 frames_bound=0 valid_retypes=0 txm_retype_traps=0"
    );

    let sub = TxmDomainGuardV40Subsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(20513, 501, Arc::clone(&vfs), false);
    assert_eq!(proc.euid.load(Ordering::Relaxed), 501);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6700_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_txmguard(TXM_IOC_BIND_RETYPE, 0, &proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_txmguard(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    // Mirror exact bin-rxnu40ctl user-VM sequence!
    let bind_req = TxmFrameTypeBindWire::new_bind(205, SPTM_FRAME_IOMMU_DMA_PINNED, 1, 41, 0, BASE_PA_DMA);
    proc.task.vm.lock().write_user_bytes(va, &bind_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_txmguard(TXM_IOC_BIND_RETYPE, va, &proc), Ok(0));
    let bind_resp =
        TxmFrameTypeBindWire::decode(&proc.task.vm.lock().read_user_bytes(va, TXM_FRAME_TYPE_BIND_WIRE_LEN).unwrap())
            .unwrap();
    let tok = bind_resp.out_ownership_token64;
    assert_ne!(tok, 0);
    assert_eq!(bind_resp.out_active_frames, 1);

    let bad_retype = TxmFrameTypeBindWire::new_retype(205, SPTM_FRAME_USER_EXEC_CODE, BASE_PA_DMA, tok);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &bad_retype.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_txmguard(TXM_IOC_BIND_RETYPE, va + 0x40, &proc), Err(Errno::Eperm));
    let bad_resp = TxmFrameTypeBindWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x40, TXM_FRAME_TYPE_BIND_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(bad_resp.out_retype_traps, 1);

    let unpin_req = TxmFrameTypeBindWire::new_unpin(205, BASE_PA_DMA, tok);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &unpin_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_txmguard(TXM_IOC_BIND_RETYPE, va + 0x80, &proc), Ok(0));

    let free_req = TxmFrameTypeBindWire::new_retype(205, SPTM_FRAME_FREE_UNTYPED, BASE_PA_DMA, tok);
    proc.task.vm.lock().write_user_bytes(va + 0xC0, &free_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_txmguard(TXM_IOC_BIND_RETYPE, va + 0xC0, &proc), Ok(0));

    let audit_req = TxmCrossDomainAuditWire::new_audit(205, 41, 455, 0, AUDIT_NONCE_V40);
    proc.task.vm.lock().write_user_bytes(va + 0x100, &audit_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_txmguard(TXM_IOC_AUDIT_INVARIANT, va + 0x100, &proc), Ok(0));
    let audit_resp = TxmCrossDomainAuditWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x100, TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_ne!(audit_resp.out_attest_digest64, 0);
    assert_eq!((audit_resp.out_verified_invariants, audit_resp.out_retype_traps), (41, 1));

    let expected_summary = "release=v40.0.0 milestones=205 vtd_domains=41 xnu_bsd_syscalls=455/455 active_frames=0 frames_bound=1 valid_retypes=1 txm_retype_traps=1";
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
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
        sub.format_summary(),
        "release=v40.0.0 milestones=205 vtd_domains=41 xnu_bsd_syscalls=455/455 active_frames=0 frames_bound=0 valid_retypes=0 txm_retype_traps=0"
    );
}

#[test]
fn test_m205_12_phase41_hub_aggregation_and_on_process_exit_forwarding() {
    let hub = Phase41Hub::default();
    let _ = (
        &hub.mach_port_backpressure,
        &hub.net_tcp_tfo_cookie,
        &hub.iokit_dma_sg_mapper,
        &hub.pci_virtio_9p,
        &hub.txm_domain_guard_v40,
    );

    let (pid_exit, pid_keep) = (20520u32, 20521u32);
    hub.txm_domain_guard_v40
        .bind_retype_raw(pid_exit, 501, TXM_OP_BIND_FRAME, 501, SPTM_FRAME_USER_EXEC_CODE, 0, 0, 0, BASE_PA_CODE, 0)
        .unwrap();
    hub.txm_domain_guard_v40
        .bind_retype_raw(pid_keep, 501, TXM_OP_BIND_FRAME, 502, SPTM_FRAME_IOMMU_DMA_PINNED, 1, 41, 0, BASE_PA_DMA, 0)
        .unwrap();
    assert_eq!(hub.txm_domain_guard_v40.active_frames_count(), 2);

    hub.on_process_exit(pid_exit);
    assert_eq!(hub.txm_domain_guard_v40.active_frames_count(), 1);
    assert!(
        hub.txm_domain_guard_v40
            .format_summary()
            .contains("release=v40.0.0 milestones=205 vtd_domains=41 xnu_bsd_syscalls=455/455")
    );
}
