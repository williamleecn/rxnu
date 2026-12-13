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

#![forbid(unsafe_code)]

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
const BASE_PA_PTBL: u64 = 0x0000_0000_5202_0000;
const BASE_PA_ENTL: u64 = 0x0000_0000_5203_0000;
const AUDIT_NONCE_V40: u64 = 0x5258_4E55_0040_0205;

#[test]
fn test_m205_01_v40_quadragesimal_ga_constants_sptm_types_ops_and_txmguard_identifiers() {
    assert_eq!(DEV_TXMGUARD_PATH, "/dev/txmguard");
    assert_eq!(KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_OID, 286);
    assert_eq!(CTL_KERN_TXM_DOMAIN_GUARD_V40_SUMMARY, 286);
    assert_eq!(KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_NAME, "kern.txm_domain_guard_v40_summary");
    assert_eq!(SYSCTL_KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_NAME, "kern.txm_domain_guard_v40_summary");
    assert_eq!((RXNU_V40_RELEASE_VERSION, RXNU_V40_RELEASE_TAG), ("v40.0.0", "v40.0.0"));
    assert_eq!(RXNU_V40_MILESTONE_COUNT, 205);
    assert_eq!((RXNU_V40_VTD_DOMAIN_COUNT, RXNU_V40_VTD_DOMAINS), (41, 41));
    assert_eq!((RXNU_V40_XNU_BSD_SYSCALL_COUNT, RXNU_V40_BSD_SYSCALLS), (455, 455));

    assert_eq!(
        (
            SPTM_FRAME_FREE_UNTYPED,
            SPTM_FRAME_USER_EXEC_CODE,
            SPTM_FRAME_KERNEL_RO_PTABLE,
            SPTM_FRAME_IOMMU_DMA_PINNED,
            SPTM_FRAME_TXM_ENTITLEMENT,
        ),
        (0, 1, 2, 3, 4)
    );
    assert!(is_valid_sptm_frame_type(0) && is_valid_sptm_frame_type(4) && !is_valid_sptm_frame_type(5));
    assert!(!is_valid_typed_sptm_frame(0) && is_valid_typed_sptm_frame(1) && is_valid_typed_sptm_frame(4) && !is_valid_typed_sptm_frame(5));

    assert_eq!((TXM_OP_BIND_FRAME, TXM_OP_RETYPE_FRAME, TXM_OP_UNPIN_DMA), (1, 2, 3));
    assert!(!is_valid_txm_op(0) && is_valid_txm_op(1) && is_valid_txm_op(3) && !is_valid_txm_op(4));

    assert_eq!((TXM_FRAME_TYPE_BIND_WIRE_LEN, TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN), (48, 40));
    assert_eq!((TXM_IOC_BIND_RETYPE, TXM_IOC_AUDIT_INVARIANT), (0xC030_5801, 0xC028_5802));
}

#[test]
fn test_m205_02_siphash24_reference_vectors_and_ownership_token_audit_digest_sensitivity() {
    let (k0, k1) = (0x0706_0504_0302_0100_u64, 0x0f0e_0d0c_0b0a_0908_u64);
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let (bk0, bk1) = (TXM_DEFAULT_BOOT_K0, TXM_DEFAULT_BOOT_K1);
    let base_tok = siphash24_txm_ownership_token(bk0, bk1, 20502, 205, BASE_PA_DMA, SPTM_FRAME_IOMMU_DMA_PINNED, 41, 1);
    assert_ne!(base_tok, 0);

    for variant in [
        siphash24_txm_ownership_token(bk0 ^ 1, bk1, 20502, 205, BASE_PA_DMA, SPTM_FRAME_IOMMU_DMA_PINNED, 41, 1),
        siphash24_txm_ownership_token(bk0, bk1 ^ 1, 20502, 205, BASE_PA_DMA, SPTM_FRAME_IOMMU_DMA_PINNED, 41, 1),
        siphash24_txm_ownership_token(bk0, bk1, 20503, 205, BASE_PA_DMA, SPTM_FRAME_IOMMU_DMA_PINNED, 41, 1),
        siphash24_txm_ownership_token(bk0, bk1, 20502, 206, BASE_PA_DMA, SPTM_FRAME_IOMMU_DMA_PINNED, 41, 1),
        siphash24_txm_ownership_token(bk0, bk1, 20502, 205, BASE_PA_DMA + 0x1000, SPTM_FRAME_IOMMU_DMA_PINNED, 41, 1),
        siphash24_txm_ownership_token(bk0, bk1, 20502, 205, BASE_PA_DMA, SPTM_FRAME_USER_EXEC_CODE, 41, 1),
        siphash24_txm_ownership_token(bk0, bk1, 20502, 205, BASE_PA_DMA, SPTM_FRAME_IOMMU_DMA_PINNED, 40, 1),
        siphash24_txm_ownership_token(bk0, bk1, 20502, 205, BASE_PA_DMA, SPTM_FRAME_IOMMU_DMA_PINNED, 41, 2),
    ] {
        assert_ne!(variant, 0);
        assert_ne!(variant, base_tok);
    }

    let d1 = siphash24_txm_audit_digest(bk0, bk1, 205, 41, 455, 0, AUDIT_NONCE_V40, 1, base_tok, 0x1234);
    let d2 = siphash24_txm_audit_digest(bk0, bk1, 205, 41, 455, 0, AUDIT_NONCE_V40 ^ 1, 1, base_tok, 0x1234);
    assert!(d1 != 0 && d2 != 0 && d1 != d2);

    assert!(constant_time_u64_eq(base_tok, base_tok) && !constant_time_u64_eq(base_tok, base_tok ^ 1));
    assert!(constant_time_u32_eq(205, 205) && !constant_time_u32_eq(205, 206));
    assert!(constant_time_ownership_token_match(base_tok, base_tok, base_tok));
    assert!(!constant_time_ownership_token_match(base_tok, base_tok ^ 1, base_tok));
    assert!(!constant_time_ownership_token_match(base_tok ^ 1, base_tok, base_tok));
}

#[test]
fn test_m205_03_frame_type_bind_48b_and_cross_domain_audit_40b_wire_codecs() {
    assert_eq!((TxmFrameTypeBindWire::SIZE, core::mem::size_of::<TxmFrameTypeBindWire>()), (48, 48));
    assert_eq!((TxmCrossDomainAuditWire::SIZE, core::mem::size_of::<TxmCrossDomainAuditWire>()), (40, 40));

    let mut bind_w = TxmFrameTypeBindWire::new_bind(205, SPTM_FRAME_IOMMU_DMA_PINNED, 2, 41, 0xA5, BASE_PA_DMA);
    bind_w.in_ownership_token64 = 0x1111_2222_3333_4444;
    bind_w.out_ownership_token64 = 0xAAAA_BBBB_CCCC_DDDD;
    bind_w.out_active_frames = 3;
    bind_w.out_retype_traps = 1;

    let raw_bind = bind_w.encode();
    assert_eq!(raw_bind.len(), 48);
    assert_eq!(u32::from_le_bytes(raw_bind[0..4].try_into().unwrap()), TXM_OP_BIND_FRAME);
    assert_eq!(u32::from_le_bytes(raw_bind[4..8].try_into().unwrap()), 205);
    assert_eq!((raw_bind[8], raw_bind[9]), (3, 2));
    assert_eq!(u16::from_le_bytes(raw_bind[10..12].try_into().unwrap()), 41);
    assert_eq!(u32::from_le_bytes(raw_bind[12..16].try_into().unwrap()), 0xA5);
    assert_eq!(u64::from_le_bytes(raw_bind[16..24].try_into().unwrap()), BASE_PA_DMA);
    assert_eq!(u64::from_le_bytes(raw_bind[24..32].try_into().unwrap()), 0x1111_2222_3333_4444);
    assert_eq!(u64::from_le_bytes(raw_bind[32..40].try_into().unwrap()), 0xAAAA_BBBB_CCCC_DDDD);
    assert_eq!(u32::from_le_bytes(raw_bind[40..44].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(raw_bind[44..48].try_into().unwrap()), 1);
    assert_eq!(TxmFrameTypeBindWire::decode(&raw_bind), Some(bind_w));
    assert_eq!(TxmFrameTypeBindWire::decode(&raw_bind[..47]), None);
    assert!(!bind_w.encode_into(&mut [0u8; 47]));

    let mut audit_w = TxmCrossDomainAuditWire::new_audit(205, 41, 455, 205, AUDIT_NONCE_V40);
    audit_w.out_attest_digest64 = 0xCAFE_F00D_4000_0205;
    audit_w.out_verified_invariants = 41;
    audit_w.out_retype_traps = 2;

    let raw_audit = audit_w.encode();
    assert_eq!(raw_audit.len(), 40);
    assert_eq!(u32::from_le_bytes(raw_audit[0..4].try_into().unwrap()), 205);
    assert_eq!(u32::from_le_bytes(raw_audit[4..8].try_into().unwrap()), 41);
    assert_eq!(u32::from_le_bytes(raw_audit[8..12].try_into().unwrap()), 455);
    assert_eq!(u32::from_le_bytes(raw_audit[12..16].try_into().unwrap()), 205);
    assert_eq!(u64::from_le_bytes(raw_audit[16..24].try_into().unwrap()), AUDIT_NONCE_V40);
    assert_eq!(u64::from_le_bytes(raw_audit[24..32].try_into().unwrap()), 0xCAFE_F00D_4000_0205);
    assert_eq!(u32::from_le_bytes(raw_audit[32..36].try_into().unwrap()), 41);
    assert_eq!(u32::from_le_bytes(raw_audit[36..40].try_into().unwrap()), 2);
    assert_eq!(TxmCrossDomainAuditWire::decode(&raw_audit), Some(audit_w));
    assert_eq!(TxmCrossDomainAuditWire::decode(&raw_audit[..39]), None);
    assert!(!audit_w.encode_into(&mut [0u8; 39]));
}

#[test]
fn test_m205_04_bind_all_four_sptm_frame_types_and_kernel_ro_ptable_root_gate() {
    let sub = TxmDomainGuardV40Subsystem::new();
    let pid = 20504u32;

    // Non-root binding of SPTM_FRAME_KERNEL_RO_PTABLE (2) MUST fail with Eperm + txm_retype_traps = 1!
    let mut nonroot_ptbl =
        TxmFrameTypeBindWire::new_bind(10, SPTM_FRAME_KERNEL_RO_PTABLE, 0, 0, 0, BASE_PA_PTBL).encode();
    assert_eq!(sub.ioctl(pid, 501, TXM_IOC_BIND_RETYPE, &mut nonroot_ptbl), Err(Errno::Eperm));
    assert_eq!(TxmFrameTypeBindWire::decode(&nonroot_ptbl).unwrap().out_retype_traps, 1);

    // Unprivileged caller CAN bind USER_EXEC_CODE (1), IOMMU_DMA_PINNED (3), and TXM_ENTITLEMENT (4);
    // root (euid == 0) CAN bind KERNEL_RO_PTABLE (2).
    let cases = [
        (501u32, 1u32, SPTM_FRAME_USER_EXEC_CODE, 0u8, 0u16, BASE_PA_CODE),
        (0u32, 2u32, SPTM_FRAME_KERNEL_RO_PTABLE, 0u8, 0u16, BASE_PA_PTBL),
        (501u32, 3u32, SPTM_FRAME_IOMMU_DMA_PINNED, 2u8, 41u16, BASE_PA_DMA),
        (501u32, 4u32, SPTM_FRAME_TXM_ENTITLEMENT, 0u8, 0u16, BASE_PA_ENTL),
    ];
    for (idx, (euid, fid, ftype, pins, dom, pa)) in cases.into_iter().enumerate() {
        let mut w = TxmFrameTypeBindWire::new_bind(fid, ftype, pins, dom, 0, pa).encode();
        assert_eq!(sub.ioctl(pid, euid, TXM_IOC_BIND_RETYPE, &mut w), Ok(TXM_FRAME_TYPE_BIND_WIRE_LEN));
        let resp = TxmFrameTypeBindWire::decode(&w).unwrap();
        assert_ne!(resp.out_ownership_token64, 0);
        assert_eq!((resp.out_active_frames, resp.out_retype_traps), ((idx as u32) + 1, 1));
    }
    assert_eq!((sub.active_frames_count(), sub.frames_bound_count(), sub.txm_retype_traps_count()), (4, 4, 1));
}

#[test]
fn test_m205_05_strict_sptm_dma_to_code_retype_trap_unpin_and_free_untyped_scrub_lifecycle() {
    let sub = TxmDomainGuardV40Subsystem::new();
    let pid = 20505u32;

    // 1. Bind frame 205 as IOMMU_DMA_PINNED (vtd_domain=41, pin_count=1).
    let (tok, active, _) = sub
        .bind_retype_raw(pid, 501, TXM_OP_BIND_FRAME, 205, SPTM_FRAME_IOMMU_DMA_PINNED, 1, 41, 0, BASE_PA_DMA, 0)
        .unwrap();
    assert_eq!(active, 1);
    assert_ne!(tok, 0);

    // 2. Direct DMA-to-Code cross-domain retype while pinned -> Eperm (trap 1).
    assert_eq!(
        sub.bind_retype_raw(pid, 501, TXM_OP_RETYPE_FRAME, 205, SPTM_FRAME_USER_EXEC_CODE, 0, 0, 0, BASE_PA_DMA, tok),
        Err(Errno::Eperm)
    );

    // 3. Retype to FREE_UNTYPED while STILL pinned (pin_count == 1) -> Eperm (trap 2).
    assert_eq!(
        sub.bind_retype_raw(pid, 501, TXM_OP_RETYPE_FRAME, 205, SPTM_FRAME_FREE_UNTYPED, 0, 0, 0, BASE_PA_DMA, tok),
        Err(Errno::Eperm)
    );

    // 4. Forged-token UNPIN_DMA -> Eperm (trap 3).
    assert_eq!(
        sub.bind_retype_raw(pid, 501, TXM_OP_UNPIN_DMA, 205, 0, 0, 0, 0, BASE_PA_DMA, tok ^ 0xFF),
        Err(Errno::Eperm)
    );

    // 5. Legitimate UNPIN_DMA clears pin_count = 0 while preserving ownership_token64!
    let (tok_after_unpin, _, traps) = sub
        .bind_retype_raw(pid, 501, TXM_OP_UNPIN_DMA, 205, 0, 0, 0, 0, BASE_PA_DMA, tok)
        .unwrap();
    assert_eq!((tok_after_unpin, traps), (tok, 3));
    assert_eq!(sub.snapshot_active_frames()[0].pin_count, 0);

    // 6. Even after unpinning, direct Typed -> Typed (DMA -> USER_EXEC_CODE) STILL traps (trap 4)!
    assert_eq!(
        sub.bind_retype_raw(pid, 501, TXM_OP_RETYPE_FRAME, 205, SPTM_FRAME_USER_EXEC_CODE, 0, 0, 0, BASE_PA_DMA, tok),
        Err(Errno::Eperm)
    );

    // 7. Retype to SPTM_FRAME_FREE_UNTYPED (0) succeeds, releasing active frame slot and incrementing valid_retypes!
    let (out_tok, active_after, traps_after) = sub
        .bind_retype_raw(pid, 501, TXM_OP_RETYPE_FRAME, 205, SPTM_FRAME_FREE_UNTYPED, 0, 0, 0, BASE_PA_DMA, tok)
        .unwrap();
    assert_eq!((out_tok, active_after, traps_after), (0, 0, 4));
    assert_eq!(sub.valid_retypes_count(), 1);

    // 8. Once scrubbed to FREE_UNTYPED, frame 205 / BASE_PA_DMA can be freshly bound to USER_EXEC_CODE!
    let (new_tok, active_rebound, _) = sub
        .bind_retype_raw(pid, 501, TXM_OP_BIND_FRAME, 205, SPTM_FRAME_USER_EXEC_CODE, 0, 0, 0, BASE_PA_DMA, 0)
        .unwrap();
    assert_ne!(new_tok, 0);
    assert_ne!(new_tok, tok);
    assert_eq!((active_rebound, sub.frames_bound_count()), (1, 2));
}

#[test]
fn test_m205_06_physical_frame_and_frame_id_exclusivity_double_bind_traps() {
    let sub = TxmDomainGuardV40Subsystem::new();
    let (pid_a, pid_b) = (20506u32, 20507u32);

    sub.bind_retype_raw(pid_a, 501, TXM_OP_BIND_FRAME, 100, SPTM_FRAME_USER_EXEC_CODE, 0, 0, 0, BASE_PA_CODE, 0)
        .unwrap();

    // Duplicate frame_id with different phys_addr OR different frame_id aliasing same phys_addr -> Eperm traps!
    assert_eq!(
        sub.bind_retype_raw(pid_b, 502, TXM_OP_BIND_FRAME, 100, SPTM_FRAME_TXM_ENTITLEMENT, 0, 0, 0, BASE_PA_ENTL, 0),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.bind_retype_raw(pid_b, 502, TXM_OP_BIND_FRAME, 101, SPTM_FRAME_IOMMU_DMA_PINNED, 1, 12, 0, BASE_PA_CODE, 0),
        Err(Errno::Eperm)
    );
    assert_eq!((sub.active_frames_count(), sub.txm_retype_traps_count()), (1, 2));
}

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
