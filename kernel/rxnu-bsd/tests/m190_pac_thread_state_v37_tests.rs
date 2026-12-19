#![forbid(unsafe_code)]

//! Stage M190 (`v37.0.0` Major Architecture GA) — External Host Integration Tests for
//! `PacThreadStateV37Subsystem` Wire Codecs, `SipHash-2-4`, One-Shot `SIGRETURN_UC` Tombstones,
//! Canonical/RFLAGS Sanitizers, and SROP Pivot Traps (Part 1: `01..06`).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pac_thread_state_v37::*;

const VALID_USER_RIP: u64 = 0x0000_0001_0040_1200;
const VALID_USER_RSP: u64 = 0x0000_7FFF_FFEE_C000;
const VALID_USER_RFLAGS: u64 = 0x0000_0202;

#[test]
fn test_m190_01_v37_major_ga_constants_flavors_masks_and_thstatepac_identifiers() {
    assert_eq!(DEV_THSTATEPAC_PATH, "/dev/thstatepac");
    assert_eq!(KERN_PAC_THREAD_STATE_V37_SUMMARY_OID, 271);
    assert_eq!(CTL_KERN_PAC_THREAD_STATE_V37_SUMMARY, 271);
    assert_eq!(
        SYSCTL_KERN_PAC_THREAD_STATE_V37_SUMMARY_NAME,
        "kern.pac_thread_state_v37_summary"
    );
    assert_eq!(RXNU_V37_RELEASE_TAG, "v37.0.0");
    assert_eq!(RXNU_V37_MILESTONE_COUNT, 190);
    assert_eq!(RXNU_V37_VTD_DOMAINS, 38);
    assert_eq!(RXNU_V37_BSD_SYSCALLS, 455);
    assert_eq!(RXNU_V37_XNU_BSD_SYSCALLS, 455);
    assert_eq!(RXNU_V37_BSD_SYSCALL_PARITY, 455);
    assert_eq!((TSPAC_MAX_FRAMES, TSPAC_TOMBSTONE_RING_CAP), (64, 64));

    assert_eq!((THSTATE_CTX_SIGRETURN_UC, THSTATE_CTX_MACH_SET_STATE), (1, 2));
    assert!(!is_valid_thstate_ctx_flavor(0));
    assert!(is_valid_thstate_ctx_flavor(1));
    assert!(is_valid_thstate_ctx_flavor(2));
    assert!(!is_valid_thstate_ctx_flavor(3));

    assert_eq!(USER_CANONICAL_UPPER_LIMIT, 0x0000_8000_0000_0000);
    assert_eq!(RFLAGS_IOPL_MASK | RFLAGS_NT_MASK | RFLAGS_VM_MASK, 0x0002_7000);
    assert_eq!(RFLAGS_PRIV_FORBIDDEN_MASK, 0x0002_7000);
    assert_eq!((THREAD_STATE_SEAL_WIRE_LEN, THREAD_STATE_AUTH_WIRE_LEN), (48, 40));
    assert_eq!((TSPAC_IOC_SEAL_FRAME, TSPAC_IOC_AUTH_RESTORE), (0xC030_5401, 0xC028_5402));
    assert_eq!(synthesize_thread_state_handle(THSTATE_CTX_SIGRETURN_UC, 5), 0x5453_0037_0100_0005);
    assert_eq!(
        synthesize_thread_state_handle(THSTATE_CTX_MACH_SET_STATE, 9),
        0x5453_0037_0200_0009
    );
}

#[test]
fn test_m190_02_siphash24_reference_vectors_and_thread_state_pac_tag_sensitivity() {
    let (k0, k1) = (0x0706_0504_0302_0100_u64, 0x0f0e_0d0c_0b0a_0908_u64);
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let (bk0, bk1) = (TSPAC_DEFAULT_BOOT_K0, TSPAC_DEFAULT_BOOT_K1);
    let h = synthesize_thread_state_handle(THSTATE_CTX_SIGRETURN_UC, 1);
    let base = siphash24_thread_state_pac_tag(
        bk0, bk1, 19002, 7, THSTATE_CTX_SIGRETURN_UC, h, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS,
    );
    assert_ne!(base, 0);

    for variant in [
        siphash24_thread_state_pac_tag(bk0 ^ 1, bk1, 19002, 7, 1, h, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS),
        siphash24_thread_state_pac_tag(bk0, bk1 ^ 1, 19002, 7, 1, h, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS),
        siphash24_thread_state_pac_tag(bk0, bk1, 19003, 7, 1, h, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS),
        siphash24_thread_state_pac_tag(bk0, bk1, 19002, 8, 1, h, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS),
        siphash24_thread_state_pac_tag(bk0, bk1, 19002, 7, 2, h, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS),
        siphash24_thread_state_pac_tag(bk0, bk1, 19002, 7, 1, h ^ 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS),
        siphash24_thread_state_pac_tag(bk0, bk1, 19002, 7, 1, h, VALID_USER_RIP + 4, VALID_USER_RSP, VALID_USER_RFLAGS),
        siphash24_thread_state_pac_tag(bk0, bk1, 19002, 7, 1, h, VALID_USER_RIP, VALID_USER_RSP - 8, VALID_USER_RFLAGS),
        siphash24_thread_state_pac_tag(bk0, bk1, 19002, 7, 1, h, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS | 0x40),
    ] {
        assert_ne!(variant, 0);
        assert_ne!(variant, base);
    }

    assert!(constant_time_u64_eq(base, base) && !constant_time_u64_eq(base, base ^ 1));
    assert!(constant_time_u32_eq(1, 1) && !constant_time_u32_eq(1, 2));
    assert!(constant_time_thread_state_match(
        VALID_USER_RIP, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RSP, base, base, base
    ));
    assert!(!constant_time_thread_state_match(
        VALID_USER_RIP, VALID_USER_RIP + 1, VALID_USER_RSP, VALID_USER_RSP, base, base, base
    ));
}

#[test]
fn test_m190_03_thread_state_seal_48b_and_auth_40b_wire_codecs() {
    assert_eq!((ThreadStateSealWire::SIZE, core::mem::size_of::<ThreadStateSealWire>()), (48, 48));
    assert_eq!((ThreadStateAuthWire::SIZE, core::mem::size_of::<ThreadStateAuthWire>()), (40, 40));

    let mut seal_w = ThreadStateSealWire::new_seal(
        THSTATE_CTX_SIGRETURN_UC,
        42,
        VALID_USER_RIP,
        VALID_USER_RSP,
        VALID_USER_RFLAGS,
    );
    seal_w.out_frame_handle = 0x5453_0037_0100_0001;
    seal_w.out_pac_tag = 0xCAFE_BABE_1234_5678;

    let raw_seal = seal_w.encode();
    assert_eq!(raw_seal.len(), 48);
    assert_eq!(u32::from_le_bytes(raw_seal[0..4].try_into().unwrap()), THSTATE_CTX_SIGRETURN_UC);
    assert_eq!(u32::from_le_bytes(raw_seal[4..8].try_into().unwrap()), 42);
    assert_eq!(u64::from_le_bytes(raw_seal[8..16].try_into().unwrap()), VALID_USER_RIP);
    assert_eq!(u64::from_le_bytes(raw_seal[16..24].try_into().unwrap()), VALID_USER_RSP);
    assert_eq!(u64::from_le_bytes(raw_seal[24..32].try_into().unwrap()), VALID_USER_RFLAGS);
    assert_eq!(u64::from_le_bytes(raw_seal[32..40].try_into().unwrap()), 0x5453_0037_0100_0001);
    assert_eq!(u64::from_le_bytes(raw_seal[40..48].try_into().unwrap()), 0xCAFE_BABE_1234_5678);
    assert_eq!(ThreadStateSealWire::decode(&raw_seal), Some(seal_w));
    assert_eq!(ThreadStateSealWire::decode(&raw_seal[..47]), None);
    assert!(!seal_w.encode_into(&mut [0u8; 47]));

    let mut auth_w = ThreadStateAuthWire::new_auth(
        0x5453_0037_0100_0001,
        VALID_USER_RIP,
        VALID_USER_RSP,
        0xCAFE_BABE_1234_5678,
    );
    auth_w.out_restored_ok = 1;
    auth_w.out_srop_traps = 5;

    let raw_auth = auth_w.encode();
    assert_eq!(raw_auth.len(), 40);
    assert_eq!(u64::from_le_bytes(raw_auth[0..8].try_into().unwrap()), 0x5453_0037_0100_0001);
    assert_eq!(u64::from_le_bytes(raw_auth[8..16].try_into().unwrap()), VALID_USER_RIP);
    assert_eq!(u64::from_le_bytes(raw_auth[16..24].try_into().unwrap()), VALID_USER_RSP);
    assert_eq!(u64::from_le_bytes(raw_auth[24..32].try_into().unwrap()), 0xCAFE_BABE_1234_5678);
    assert_eq!(u32::from_le_bytes(raw_auth[32..36].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw_auth[36..40].try_into().unwrap()), 5);
    assert_eq!(ThreadStateAuthWire::decode(&raw_auth), Some(auth_w));
    assert_eq!(ThreadStateAuthWire::decode(&raw_auth[..39]), None);
    assert!(!auth_w.encode_into(&mut [0u8; 39]));
}

#[test]
fn test_m190_04_one_shot_sigreturn_uc_tombstone_anti_replay_vs_reusable_mach_set_state() {
    let sub = PacThreadStateV37Subsystem::new();
    let pid = 19004u32;

    let mut seal_sig = ThreadStateSealWire::new_seal(
        THSTATE_CTX_SIGRETURN_UC,
        11,
        VALID_USER_RIP,
        VALID_USER_RSP,
        VALID_USER_RFLAGS,
    )
    .encode();
    assert_eq!(
        sub.ioctl(pid, 501, TSPAC_IOC_SEAL_FRAME, &mut seal_sig),
        Ok(THREAD_STATE_SEAL_WIRE_LEN)
    );
    let sig_out = ThreadStateSealWire::decode(&seal_sig).unwrap();
    assert_eq!(sig_out.out_frame_handle, 0x5453_0037_0100_0001);
    assert_ne!(sig_out.out_pac_tag, 0);

    // First AUTH_RESTORE on SIGRETURN_UC succeeds and retires slot into consumed tombstone ring.
    let mut auth_sig = ThreadStateAuthWire::new_auth(
        sig_out.out_frame_handle,
        VALID_USER_RIP,
        VALID_USER_RSP,
        sig_out.out_pac_tag,
    )
    .encode();
    assert_eq!(
        sub.ioctl(pid, 501, TSPAC_IOC_AUTH_RESTORE, &mut auth_sig),
        Ok(THREAD_STATE_AUTH_WIRE_LEN)
    );
    let auth_sig_resp = ThreadStateAuthWire::decode(&auth_sig).unwrap();
    assert_eq!((auth_sig_resp.out_restored_ok, auth_sig_resp.out_srop_traps), (1, 0));
    assert_eq!((sub.active_frames_count(), sub.consumed_frames_count()), (0, 1));
    assert!(sub.snapshot_consumed_frames()[0].consumed);

    // Replay of consumed SIGRETURN_UC frame -> SROP replay trap (Eperm + srop_guard_traps = 1).
    let mut replay_sig = ThreadStateAuthWire::new_auth(
        sig_out.out_frame_handle,
        VALID_USER_RIP,
        VALID_USER_RSP,
        sig_out.out_pac_tag,
    )
    .encode();
    assert_eq!(
        sub.ioctl(pid, 501, TSPAC_IOC_AUTH_RESTORE, &mut replay_sig),
        Err(Errno::Eperm)
    );
    let replay_resp = ThreadStateAuthWire::decode(&replay_sig).unwrap();
    assert_eq!((replay_resp.out_restored_ok, replay_resp.out_srop_traps), (0, 1));

    // Reusable MACH_SET_STATE frame (seq = 2) restores multiple times without expiring.
    let mut seal_mach = ThreadStateSealWire::new_seal(
        THSTATE_CTX_MACH_SET_STATE,
        12,
        VALID_USER_RIP + 0x100,
        VALID_USER_RSP - 0x80,
        VALID_USER_RFLAGS,
    )
    .encode();
    assert_eq!(
        sub.ioctl(pid, 501, TSPAC_IOC_SEAL_FRAME, &mut seal_mach),
        Ok(THREAD_STATE_SEAL_WIRE_LEN)
    );
    let mach_out = ThreadStateSealWire::decode(&seal_mach).unwrap();
    assert_eq!(mach_out.out_frame_handle, 0x5453_0037_0200_0002);

    for _ in 0..3 {
        let mut auth_mach = ThreadStateAuthWire::new_auth(
            mach_out.out_frame_handle,
            VALID_USER_RIP + 0x100,
            VALID_USER_RSP - 0x80,
            mach_out.out_pac_tag,
        )
        .encode();
        assert_eq!(
            sub.ioctl(pid, 501, TSPAC_IOC_AUTH_RESTORE, &mut auth_mach),
            Ok(THREAD_STATE_AUTH_WIRE_LEN)
        );
        let resp = ThreadStateAuthWire::decode(&auth_mach).unwrap();
        assert_eq!((resp.out_restored_ok, resp.out_srop_traps), (1, 1));
    }

    assert_eq!(
        (
            sub.active_frames_count(),
            sub.frames_sealed_count(),
            sub.frames_restored_count(),
            sub.srop_guard_traps_count(),
        ),
        (1, 2, 4, 1)
    );
    assert_eq!(sub.snapshot_active_frames()[0].restore_count, 3);
}

#[test]
fn test_m190_05_canonical_boundary_rsp_alignment_and_privileged_rflags_sanitizer_traps() {
    let sub = PacThreadStateV37Subsystem::new();
    let pid = 19005u32;

    let forbidden_cases = [
        (0, VALID_USER_RSP, VALID_USER_RFLAGS),
        (USER_CANONICAL_UPPER_LIMIT, VALID_USER_RSP, VALID_USER_RFLAGS),
        (0xFFFF_8000_0010_0000, VALID_USER_RSP, VALID_USER_RFLAGS),
        (VALID_USER_RIP, 0, VALID_USER_RFLAGS),
        (VALID_USER_RIP, USER_CANONICAL_UPPER_LIMIT, VALID_USER_RFLAGS),
        (VALID_USER_RIP, 0xFFFF_8037_0000_1000, VALID_USER_RFLAGS),
        (VALID_USER_RIP, VALID_USER_RSP | 0x4, VALID_USER_RFLAGS),
        (VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS | 0x1000),
        (VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS | RFLAGS_IOPL_MASK),
        (VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS | RFLAGS_NT_MASK),
        (VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS | RFLAGS_VM_MASK),
    ];

    for (idx, (rip, rsp, rflags)) in forbidden_cases.iter().copied().enumerate() {
        let mut wire =
            ThreadStateSealWire::new_seal(THSTATE_CTX_SIGRETURN_UC, 1, rip, rsp, rflags).encode();
        assert_eq!(
            sub.ioctl(pid, 501, TSPAC_IOC_SEAL_FRAME, &mut wire),
            Err(Errno::Eperm)
        );
        assert_eq!(sub.srop_guard_traps_count(), (idx + 1) as u64);
    }

    assert_eq!((sub.active_frames_count(), sub.frames_sealed_count()), (0, 0));
}

#[test]
fn test_m190_06_srop_rip_pivot_stack_pivot_cross_pid_root_override_and_pac_tamper_traps() {
    let sub = PacThreadStateV37Subsystem::new();
    let (owner_pid, attacker_pid) = (19006u32, 19999u32);

    let (handle, tag) = sub
        .seal_frame_raw(
            owner_pid,
            THSTATE_CTX_MACH_SET_STATE,
            3,
            VALID_USER_RIP,
            VALID_USER_RSP,
            VALID_USER_RFLAGS,
        )
        .unwrap();

    // 1. Unknown frame_handle -> Eperm + trap 1.
    assert_eq!(
        sub.auth_restore_raw(owner_pid, 501, 0x5453_0037_0200_7777, VALID_USER_RIP, VALID_USER_RSP, tag),
        Err(Errno::Eperm)
    );
    // 2. Cross-process non-root restore -> Eperm + trap 2.
    assert_eq!(
        sub.auth_restore_raw(attacker_pid, 502, handle, VALID_USER_RIP, VALID_USER_RSP, tag),
        Err(Errno::Eperm)
    );
    // 3. SROP RIP pivot -> Eperm + trap 3.
    assert_eq!(
        sub.auth_restore_raw(owner_pid, 501, handle, VALID_USER_RIP + 0x20, VALID_USER_RSP, tag),
        Err(Errno::Eperm)
    );
    // 4. SROP stack pivot -> Eperm + trap 4.
    assert_eq!(
        sub.auth_restore_raw(owner_pid, 501, handle, VALID_USER_RIP, VALID_USER_RSP - 0x40, tag),
        Err(Errno::Eperm)
    );
    // 5. Forged userland verify_pac_tag -> Eperm + trap 5.
    assert_eq!(
        sub.auth_restore_raw(owner_pid, 501, handle, VALID_USER_RIP, VALID_USER_RSP, tag ^ 0x1),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.srop_guard_traps_count(), 5);

    // 6. Root (euid == 0) cross-PID restore with authentic RIP/RSP/PAC succeeds.
    assert_eq!(
        sub.auth_restore_raw(1, 0, handle, VALID_USER_RIP, VALID_USER_RSP, tag),
        Ok(5)
    );
    assert_eq!(sub.frames_restored_count(), 1);

    // 7. In-kernel pac_tag corruption caught by constant-time SipHash-2-4 recomputation (trap 6).
    assert!(sub.corrupt_live_pac_tag_for_audit(handle, tag ^ 0x80));
    assert_eq!(
        sub.auth_restore_raw(owner_pid, 501, handle, VALID_USER_RIP, VALID_USER_RSP, tag),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.srop_guard_traps_count(), 6);
}
