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

use rxnu_bsd::errno::Errno;
use rxnu_bsd::txm_domain_guard_v40::*;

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
