//! Stage M190 (`v37.0.0` 190-Milestone & 38-VT-d-Domain 5-Root-Port 6-Bus Major
//! Architecture GA!) — External Host Integration Tests for
//! `PacThreadStateV37Subsystem` (`/dev/thstatepac`, `ThreadStateSealWire` `48B` &
//! `ThreadStateAuthWire` `40B` Codecs, Official `SipHash-2-4` Vectors, Ring-3 Canonical
//! `RIP`/`RSP` & 8-Byte Stack Alignment & Privileged `RFLAGS` `IOPL/NT/VM` Sanitizer
//! Traps, One-Shot `THSTATE_CTX_SIGRETURN_UC` Consumed-Tombstone Anti-Replay vs.
//! Reusable `THSTATE_CTX_MACH_SET_STATE`, SROP `RIP`/`RSP` Pivot & Cross-PID Ownership
//! & Root Override & PAC Tamper Traps, 64-Frame `Enomem` Capacity & Bounded 64-Entry
//! Tombstone Ring Rotation, `on_process_exit` Reaping, `sysctl [1, 271]` `v37.0.0` GA
//! Summary, and `Phase38Hub` Aggregation).

#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pac_thread_state_v37::*;
use rxnu_bsd::phase38_hub::Phase38Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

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

#[test]
fn test_m190_07_parameter_validation_einval_and_unknown_ioctl_enotty() {
    let sub = PacThreadStateV37Subsystem::new();

    assert_eq!(
        sub.seal_frame_raw(0, THSTATE_CTX_SIGRETURN_UC, 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS),
        Err(Errno::Einval)
    );
    for (bad_flavor, bad_tid) in [(0u32, 1u32), (3u32, 1u32), (99u32, 1u32), (1u32, 0u32)] {
        let mut buf = ThreadStateSealWire::new_seal(
            bad_flavor,
            bad_tid,
            VALID_USER_RIP,
            VALID_USER_RSP,
            VALID_USER_RFLAGS,
        )
        .encode();
        assert_eq!(
            sub.ioctl(19007, 501, TSPAC_IOC_SEAL_FRAME, &mut buf),
            Err(Errno::Einval)
        );
    }

    assert_eq!(sub.ioctl(19007, 501, TSPAC_IOC_SEAL_FRAME, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(19007, 501, TSPAC_IOC_AUTH_RESTORE, &mut [0u8; 39]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(19007, 501, 0xDEAD_BEEF, &mut [0u8; 48]), Err(Errno::Enotty));
    assert_eq!(sub.srop_guard_traps_count(), 0);
}

#[test]
fn test_m190_08_max_64_active_frames_enomem_and_bounded_64_entry_tombstone_ring_rotation() {
    let sub = PacThreadStateV37Subsystem::new();
    let pid = 19008u32;
    let mut sealed = Vec::new();

    for i in 0..TSPAC_MAX_FRAMES {
        let rip = VALID_USER_RIP + ((i as u64) * 16);
        let (h, tag) = sub
            .seal_frame_raw(pid, THSTATE_CTX_SIGRETURN_UC, (i + 1) as u32, rip, VALID_USER_RSP, VALID_USER_RFLAGS)
            .unwrap();
        sealed.push((h, rip, tag));
    }
    assert_eq!(sub.active_frames_count(), TSPAC_MAX_FRAMES);

    assert_eq!(
        sub.seal_frame_raw(pid, THSTATE_CTX_SIGRETURN_UC, 99, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS),
        Err(Errno::Enomem)
    );
    assert_eq!(sub.srop_guard_traps_count(), 0);

    for &(h, rip, tag) in &sealed {
        assert_eq!(sub.auth_restore_raw(pid, 501, h, rip, VALID_USER_RSP, tag), Ok(0));
    }
    assert_eq!((sub.active_frames_count(), sub.consumed_frames_count()), (0, TSPAC_TOMBSTONE_RING_CAP));

    let (h65, tag65) = sub
        .seal_frame_raw(pid, THSTATE_CTX_SIGRETURN_UC, 65, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    assert_eq!(sub.auth_restore_raw(pid, 501, h65, VALID_USER_RIP, VALID_USER_RSP, tag65), Ok(0));
    assert_eq!(sub.consumed_frames_count(), TSPAC_TOMBSTONE_RING_CAP);
    let tombstones = sub.snapshot_consumed_frames();
    assert_eq!(tombstones.first().unwrap().frame_handle, sealed[1].0);
    assert_eq!(tombstones.last().unwrap().frame_handle, h65);

    assert_eq!(
        sub.auth_restore_raw(pid, 501, h65, VALID_USER_RIP, VALID_USER_RSP, tag65),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.srop_guard_traps_count(), 1);
}

#[test]
fn test_m190_09_on_thread_exit_and_on_process_exit_reap_only_target_records() {
    let sub = PacThreadStateV37Subsystem::new();
    let (pid_a, pid_b) = (19009u32, 19010u32);

    let (ha_tid1, _) = sub
        .seal_frame_raw(pid_a, THSTATE_CTX_MACH_SET_STATE, 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    let (ha_tid2, tag_a2) = sub
        .seal_frame_raw(pid_a, THSTATE_CTX_SIGRETURN_UC, 2, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    sub.auth_restore_raw(pid_a, 501, ha_tid2, VALID_USER_RIP, VALID_USER_RSP, tag_a2)
        .unwrap();

    let (hb_tid1, tag_b1) = sub
        .seal_frame_raw(pid_b, THSTATE_CTX_MACH_SET_STATE, 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    assert_eq!((sub.active_frames_count(), sub.consumed_frames_count()), (2, 1));

    sub.on_process_exit(0);
    sub.on_thread_exit(0, 1);
    assert_eq!((sub.active_frames_count(), sub.consumed_frames_count()), (2, 1));

    sub.on_process_exit(pid_a);
    assert_eq!((sub.active_frames_count(), sub.consumed_frames_count()), (1, 0));
    assert_eq!(sub.snapshot_active_frames()[0].frame_handle, hb_tid1);

    assert_eq!(sub.auth_restore_raw(pid_b, 502, hb_tid1, VALID_USER_RIP, VALID_USER_RSP, tag_b1), Ok(0));
    assert_eq!(
        sub.auth_restore_raw(pid_a, 501, ha_tid1, VALID_USER_RIP, VALID_USER_RSP, tag_b1),
        Err(Errno::Eperm)
    );

    sub.on_thread_exit(pid_b, 1);
    assert_eq!(sub.active_frames_count(), 0);
}

#[test]
fn test_m190_10_global_subsystem_dev_thstatepac_user_vm_ioctl_read_at_and_v37_summary() {
    GLOBAL_PAC_THREAD_STATE_V37.reset_for_test();
    assert_eq!(
        GLOBAL_PAC_THREAD_STATE_V37.format_sysctl_summary(),
        "release=v37.0.0 milestones=190 vtd_domains=38 xnu_bsd_syscalls=455/455 active_frames=0 frames_sealed=0 frames_restored=0 srop_guard_traps=0"
    );

    let sub = PacThreadStateV37Subsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(19011, 501, Arc::clone(&vfs), false);
    assert_eq!(proc.euid.load(Ordering::Relaxed), 501);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6400_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_thstatepac(TSPAC_IOC_SEAL_FRAME, 0, &proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_thstatepac(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    let seal_req = ThreadStateSealWire::new_seal(
        THSTATE_CTX_MACH_SET_STATE,
        5,
        VALID_USER_RIP,
        VALID_USER_RSP,
        VALID_USER_RFLAGS,
    );
    proc.task.vm.lock().write_user_bytes(va, &seal_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_thstatepac(TSPAC_IOC_SEAL_FRAME, va, &proc), Ok(0));
    let seal_resp = ThreadStateSealWire::decode(
        &proc.task.vm.lock().read_user_bytes(va, THREAD_STATE_SEAL_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(seal_resp.out_frame_handle, 0x5453_0037_0200_0001);
    assert_ne!(seal_resp.out_pac_tag, 0);

    let auth_ok = ThreadStateAuthWire::new_auth(
        seal_resp.out_frame_handle,
        VALID_USER_RIP,
        VALID_USER_RSP,
        seal_resp.out_pac_tag,
    );
    proc.task.vm.lock().write_user_bytes(va + 0x80, &auth_ok.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_thstatepac(TSPAC_IOC_AUTH_RESTORE, va + 0x80, &proc), Ok(0));
    let auth_ok_resp = ThreadStateAuthWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x80, THREAD_STATE_AUTH_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((auth_ok_resp.out_restored_ok, auth_ok_resp.out_srop_traps), (1, 0));

    let auth_trap = ThreadStateAuthWire::new_auth(
        seal_resp.out_frame_handle,
        VALID_USER_RIP + 0x40,
        VALID_USER_RSP,
        seal_resp.out_pac_tag,
    );
    proc.task.vm.lock().write_user_bytes(va + 0x100, &auth_trap.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_thstatepac(TSPAC_IOC_AUTH_RESTORE, va + 0x100, &proc),
        Err(Errno::Eperm)
    );
    let auth_trap_resp = ThreadStateAuthWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x100, THREAD_STATE_AUTH_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((auth_trap_resp.out_restored_ok, auth_trap_resp.out_srop_traps), (0, 1));

    let expected_summary = "release=v37.0.0 milestones=190 vtd_domains=38 xnu_bsd_syscalls=455/455 active_frames=1 frames_sealed=1 frames_restored=1 srop_guard_traps=1";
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
        "release=v37.0.0 milestones=190 vtd_domains=38 xnu_bsd_syscalls=455/455 active_frames=0 frames_sealed=0 frames_restored=0 srop_guard_traps=0"
    );
}

#[test]
fn test_m190_11_phase38_hub_aggregation_and_on_process_exit_forwarding() {
    let hub = Phase38Hub::default();
    let _ = (
        &hub.mach_sync_ipc_link,
        &hub.net_tcp_rack_tlp,
        &hub.iokit_iomem_pool,
        &hub.pci_i82559c,
        &hub.pac_thread_state_v37,
    );

    let (pid_exit, pid_keep) = (19020u32, 19021u32);
    hub.pac_thread_state_v37
        .seal_frame_raw(pid_exit, THSTATE_CTX_MACH_SET_STATE, 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    hub.pac_thread_state_v37
        .seal_frame_raw(pid_keep, THSTATE_CTX_MACH_SET_STATE, 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    assert_eq!(hub.pac_thread_state_v37.active_frames_count(), 2);

    hub.on_process_exit(pid_exit);
    assert_eq!(hub.pac_thread_state_v37.active_frames_count(), 1);
    assert!(
        hub.pac_thread_state_v37
            .format_sysctl_summary()
            .contains("release=v37.0.0 milestones=190 vtd_domains=38 xnu_bsd_syscalls=455/455")
    );
}
