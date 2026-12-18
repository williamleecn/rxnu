//! Stage M185 (`v36.0.0` 185-Milestone & 37-VT-d-Domain Full 4-Root-Port 5-Bus
//! Major Architecture GA!) — External Host Integration Tests for
//! `ZallocTypeGuardV36Subsystem` (`/dev/zoneguard`, `ZallocTypedElemWire` `40B` &
//! `ZoneRequireVerifyWire` `32B` Codecs, Official `SipHash-2-4` Vectors, Deterministic
//! High-Half Typed Handle Synthesis across 4 Isolated Kernel Zones, `FREE_QUARANTINE`
//! Ownership & Root Override, Double-Free & Bounded 64-Entry UAF Quarantine Tombstone
//! Traps, Cross-Zone Confusion & `kalloc_type` Signature Mismatch & MAC Tamper Traps,
//! 64-Element `Enomem` Capacity & Slot Reuse, `on_process_exit` Live/Tombstone Reaping,
//! `sysctl [1, 266]` `v36.0.0` GA Summary, and `Phase37Hub` Aggregation).

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::zalloc_type_guard_v36::*;

const SIG_IPC_PORT: u64 = 0x4950_435F_504F_5254;
const SIG_KAUTH_CRED: u64 = 0x4B41_5554_485F_4352;
const SIG_IO_USERCLIENT: u64 = 0x494F_5553_4552_434C;
const SIG_SOCKET_INPCB: u64 = 0x534F_434B_5F50_4342;

#[test]
fn test_m185_01_v36_major_ga_constants_zones_ops_and_zoneguard_identifiers() {
    assert_eq!(DEV_ZONEGUARD_PATH, "/dev/zoneguard");
    assert_eq!(KERN_ZALLOC_TYPE_GUARD_V36_SUMMARY_OID, 266);
    assert_eq!(CTL_KERN_ZALLOC_TYPE_GUARD_V36_SUMMARY, 266);
    assert_eq!(
        SYSCTL_KERN_ZALLOC_TYPE_GUARD_V36_SUMMARY_NAME,
        "kern.zalloc_type_guard_v36_summary"
    );
    assert_eq!(RXNU_V36_RELEASE_TAG, "v36.0.0");
    assert_eq!(RXNU_V36_MILESTONE_COUNT, 185);
    assert_eq!(RXNU_V36_VTD_DOMAINS, 37);
    assert_eq!(RXNU_V36_BSD_SYSCALLS, 455);
    assert_eq!(RXNU_V36_XNU_BSD_SYSCALLS, 455);
    assert_eq!(RXNU_V36_BSD_SYSCALL_PARITY, 455);
    assert_eq!(ZGUARD_MAX_ELEMS, 64);
    assert_eq!(ZGUARD_QUARANTINE_RING_CAP, 64);

    assert_eq!(
        (
            KZONE_IPC_PORT,
            KZONE_TASK_CRED,
            KZONE_IOKIT_USERCLIENT,
            KZONE_SOCKET_PCB,
        ),
        (1, 2, 3, 4)
    );
    assert!(!is_valid_kzone_id(0));
    for z in 1..=4 {
        assert!(is_valid_kzone_id(z));
    }
    assert!(!is_valid_kzone_id(5));

    assert_eq!((ZGUARD_OP_ALLOC_TYPED, ZGUARD_OP_FREE_QUARANTINE), (1, 2));
    assert!(!is_valid_zguard_op(0));
    assert!(is_valid_zguard_op(1));
    assert!(is_valid_zguard_op(2));
    assert!(!is_valid_zguard_op(3));

    assert_eq!(
        (ZALLOC_TYPED_ELEM_WIRE_LEN, ZONE_REQUIRE_VERIFY_WIRE_LEN),
        (40, 32)
    );
    assert_eq!(
        (ZGUARD_IOC_ALLOC_FREE, ZGUARD_IOC_ZONE_REQUIRE),
        (0xC028_5A01, 0xC020_5A02)
    );
    assert_eq!(
        synthesize_typed_elem_handle(KZONE_IOKIT_USERCLIENT, 7),
        0xFFFF_8036_0300_0007
    );
}

#[test]
fn test_m185_02_siphash24_reference_vectors_and_typed_zone_tag_sensitivity() {
    let k0 = 0x0706_0504_0302_0100_u64;
    let k1 = 0x0f0e_0d0c_0b0a_0908_u64;
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let (bk0, bk1) = (ZGUARD_DEFAULT_BOOT_K0, ZGUARD_DEFAULT_BOOT_K1);
    let handle = synthesize_typed_elem_handle(KZONE_IPC_PORT, 1);
    let base = siphash24_zone_elem_tag(bk0, bk1, KZONE_IPC_PORT, SIG_IPC_PORT, handle, 1);
    assert_ne!(base, 0);

    for variant in [
        siphash24_zone_elem_tag(bk0 ^ 1, bk1, KZONE_IPC_PORT, SIG_IPC_PORT, handle, 1),
        siphash24_zone_elem_tag(bk0, bk1 ^ 1, KZONE_IPC_PORT, SIG_IPC_PORT, handle, 1),
        siphash24_zone_elem_tag(bk0, bk1, KZONE_TASK_CRED, SIG_IPC_PORT, handle, 1),
        siphash24_zone_elem_tag(bk0, bk1, KZONE_IPC_PORT, SIG_KAUTH_CRED, handle, 1),
        siphash24_zone_elem_tag(bk0, bk1, KZONE_IPC_PORT, SIG_IPC_PORT, handle ^ 1, 1),
        siphash24_zone_elem_tag(bk0, bk1, KZONE_IPC_PORT, SIG_IPC_PORT, handle, 2),
    ] {
        assert_ne!(variant, 0);
        assert_ne!(variant, base);
    }

    assert!(constant_time_u64_eq(base, base));
    assert!(!constant_time_u64_eq(base, base ^ 1));
    assert!(constant_time_u32_eq(KZONE_IPC_PORT, KZONE_IPC_PORT));
    assert!(!constant_time_u32_eq(KZONE_IPC_PORT, KZONE_SOCKET_PCB));
    assert!(constant_time_zone_elem_match(
        KZONE_IPC_PORT,
        KZONE_IPC_PORT,
        SIG_IPC_PORT,
        SIG_IPC_PORT,
        base,
        base
    ));
    assert!(!constant_time_zone_elem_match(
        KZONE_IPC_PORT,
        KZONE_TASK_CRED,
        SIG_IPC_PORT,
        SIG_IPC_PORT,
        base,
        base
    ));
}

#[test]
fn test_m185_03_zalloc_typed_elem_40b_and_zone_require_32b_wire_codecs() {
    assert_eq!(
        (
            ZallocTypedElemWire::SIZE,
            core::mem::size_of::<ZallocTypedElemWire>()
        ),
        (40, 40)
    );
    assert_eq!(
        (
            ZoneRequireVerifyWire::SIZE,
            core::mem::size_of::<ZoneRequireVerifyWire>()
        ),
        (32, 32)
    );

    let mut alloc_w = ZallocTypedElemWire::new_alloc(KZONE_SOCKET_PCB, SIG_SOCKET_INPCB);
    alloc_w.elem_handle_in = 0xFFFF_8036_0400_0001;
    alloc_w.out_elem_handle = 0xFFFF_8036_0400_0002;
    alloc_w.out_auth_tag = 0xA1B2_C3D4_E5F6_0718;

    let raw_alloc = alloc_w.encode();
    assert_eq!(raw_alloc.len(), 40);
    assert_eq!(
        u32::from_le_bytes(raw_alloc[0..4].try_into().unwrap()),
        ZGUARD_OP_ALLOC_TYPED
    );
    assert_eq!(
        u32::from_le_bytes(raw_alloc[4..8].try_into().unwrap()),
        KZONE_SOCKET_PCB
    );
    assert_eq!(
        u64::from_le_bytes(raw_alloc[8..16].try_into().unwrap()),
        SIG_SOCKET_INPCB
    );
    assert_eq!(
        u64::from_le_bytes(raw_alloc[16..24].try_into().unwrap()),
        0xFFFF_8036_0400_0001
    );
    assert_eq!(
        u64::from_le_bytes(raw_alloc[24..32].try_into().unwrap()),
        0xFFFF_8036_0400_0002
    );
    assert_eq!(
        u64::from_le_bytes(raw_alloc[32..40].try_into().unwrap()),
        0xA1B2_C3D4_E5F6_0718
    );
    assert_eq!(ZallocTypedElemWire::decode(&raw_alloc), Some(alloc_w));
    assert_eq!(ZallocTypedElemWire::decode(&raw_alloc[..39]), None);
    assert!(!alloc_w.encode_into(&mut [0u8; 39]));

    let mut req_w = ZoneRequireVerifyWire::new_verify(
        KZONE_IOKIT_USERCLIENT,
        SIG_IO_USERCLIENT,
        0xFFFF_8036_0300_0009,
    );
    req_w.reserved = 0;
    req_w.out_verified_ok = 1;
    req_w.out_confusion_traps = 3;

    let raw_req = req_w.encode();
    assert_eq!(raw_req.len(), 32);
    assert_eq!(
        u32::from_le_bytes(raw_req[0..4].try_into().unwrap()),
        KZONE_IOKIT_USERCLIENT
    );
    assert_eq!(u32::from_le_bytes(raw_req[4..8].try_into().unwrap()), 0);
    assert_eq!(
        u64::from_le_bytes(raw_req[8..16].try_into().unwrap()),
        SIG_IO_USERCLIENT
    );
    assert_eq!(
        u64::from_le_bytes(raw_req[16..24].try_into().unwrap()),
        0xFFFF_8036_0300_0009
    );
    assert_eq!(u32::from_le_bytes(raw_req[24..28].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw_req[28..32].try_into().unwrap()), 3);
    assert_eq!(ZoneRequireVerifyWire::decode(&raw_req), Some(req_w));
    assert_eq!(ZoneRequireVerifyWire::decode(&raw_req[..31]), None);
    assert!(!req_w.encode_into(&mut [0u8; 31]));
}

#[test]
fn test_m185_04_alloc_typed_across_all_four_isolated_zones_and_zone_require_success() {
    let sub = ZallocTypeGuardV36Subsystem::new();
    let pid = 18504u32;

    let specs = [
        (KZONE_IPC_PORT, SIG_IPC_PORT, 1u64),
        (KZONE_TASK_CRED, SIG_KAUTH_CRED, 2u64),
        (KZONE_IOKIT_USERCLIENT, SIG_IO_USERCLIENT, 3u64),
        (KZONE_SOCKET_PCB, SIG_SOCKET_INPCB, 4u64),
    ];

    for (zone_id, type_sig, expected_seq) in specs {
        let mut alloc_buf = ZallocTypedElemWire::new_alloc(zone_id, type_sig).encode();
        assert_eq!(
            sub.ioctl(pid, 501, ZGUARD_IOC_ALLOC_FREE, &mut alloc_buf),
            Ok(ZALLOC_TYPED_ELEM_WIRE_LEN)
        );
        let alloc_out = ZallocTypedElemWire::decode(&alloc_buf).unwrap();
        let expected_handle =
            0xFFFF_8036_0000_0000 | ((zone_id as u64) << 24) | expected_seq;
        assert_eq!(alloc_out.out_elem_handle, expected_handle);
        assert_ne!(alloc_out.out_auth_tag, 0);

        let mut req_buf =
            ZoneRequireVerifyWire::new_verify(zone_id, type_sig, alloc_out.out_elem_handle)
                .encode();
        assert_eq!(
            sub.ioctl(pid, 501, ZGUARD_IOC_ZONE_REQUIRE, &mut req_buf),
            Ok(ZONE_REQUIRE_VERIFY_WIRE_LEN)
        );
        let req_out = ZoneRequireVerifyWire::decode(&req_buf).unwrap();
        assert_eq!((req_out.out_verified_ok, req_out.out_confusion_traps), (1, 0));
    }

    assert_eq!(
        (
            sub.active_elems_count(),
            sub.typed_allocs_count(),
            sub.zone_verifications_count(),
            sub.type_confusion_traps_count()
        ),
        (4, 4, 4, 0)
    );
}

#[test]
fn test_m185_05_free_quarantine_ownership_root_override_double_free_and_uaf_trap() {
    let sub = ZallocTypeGuardV36Subsystem::new();
    let (owner_pid, other_pid) = (18505u32, 19999u32);

    let (h1, _) = sub
        .alloc_typed_raw(owner_pid, KZONE_IPC_PORT, SIG_IPC_PORT)
        .unwrap();
    let (h2, _) = sub
        .alloc_typed_raw(owner_pid, KZONE_TASK_CRED, SIG_KAUTH_CRED)
        .unwrap();
    assert_eq!(sub.active_elems_count(), 2);

    // Never-allocated handle -> Enoent without incrementing traps.
    let mut missing_free =
        ZallocTypedElemWire::new_free_quarantine(KZONE_IPC_PORT, 0xFFFF_8036_0100_9999).encode();
    assert_eq!(
        sub.ioctl(owner_pid, 501, ZGUARD_IOC_ALLOC_FREE, &mut missing_free),
        Err(Errno::Enoent)
    );
    assert_eq!(sub.type_confusion_traps_count(), 0);

    // Non-owner non-root cannot free owner's element -> Eperm (authorization failure).
    let mut foreign_free = ZallocTypedElemWire::new_free_quarantine(KZONE_IPC_PORT, h1).encode();
    assert_eq!(
        sub.ioctl(other_pid, 502, ZGUARD_IOC_ALLOC_FREE, &mut foreign_free),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.active_elems_count(), 2);

    // Owner frees h1 -> quarantined tombstone created!
    let mut owner_free = ZallocTypedElemWire::new_free_quarantine(KZONE_IPC_PORT, h1).encode();
    assert_eq!(
        sub.ioctl(owner_pid, 501, ZGUARD_IOC_ALLOC_FREE, &mut owner_free),
        Ok(ZALLOC_TYPED_ELEM_WIRE_LEN)
    );
    assert_eq!((sub.active_elems_count(), sub.quarantined_elems_count()), (1, 1));
    assert!(sub.snapshot_quarantined_elems()[0].quarantined);

    // Root (euid == 0) can free h2 even from a different caller_pid.
    let mut root_free = ZallocTypedElemWire::new_free_quarantine(KZONE_TASK_CRED, h2).encode();
    assert_eq!(
        sub.ioctl(1, 0, ZGUARD_IOC_ALLOC_FREE, &mut root_free),
        Ok(ZALLOC_TYPED_ELEM_WIRE_LEN)
    );
    assert_eq!((sub.active_elems_count(), sub.quarantined_elems_count()), (0, 2));

    // Double-free on quarantined h1 -> increments type_confusion_traps and returns Eperm!
    let mut double_free = ZallocTypedElemWire::new_free_quarantine(KZONE_IPC_PORT, h1).encode();
    assert_eq!(
        sub.ioctl(owner_pid, 501, ZGUARD_IOC_ALLOC_FREE, &mut double_free),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.type_confusion_traps_count(), 1);

    // Use-After-Free (UAF) zone_require on quarantined h1 -> traps with Eperm and out_confusion_traps = 2!
    let mut uaf_req =
        ZoneRequireVerifyWire::new_verify(KZONE_IPC_PORT, SIG_IPC_PORT, h1).encode();
    assert_eq!(
        sub.ioctl(owner_pid, 501, ZGUARD_IOC_ZONE_REQUIRE, &mut uaf_req),
        Err(Errno::Eperm)
    );
    let uaf_out = ZoneRequireVerifyWire::decode(&uaf_req).unwrap();
    assert_eq!((uaf_out.out_verified_ok, uaf_out.out_confusion_traps), (0, 2));
}

#[test]
fn test_m185_06_cross_zone_confusion_kalloc_type_mismatch_unknown_and_mac_tamper_traps() {
    let sub = ZallocTypeGuardV36Subsystem::new();
    let pid = 18506u32;

    let (ipc_handle, orig_tag) = sub
        .alloc_typed_raw(pid, KZONE_IPC_PORT, SIG_IPC_PORT)
        .unwrap();

    // 1. Unknown / forged high-half handle -> Eperm + trap 1.
    let mut unk_buf = ZoneRequireVerifyWire::new_verify(
        KZONE_IPC_PORT,
        SIG_IPC_PORT,
        0xFFFF_8036_0100_7777,
    )
    .encode();
    assert_eq!(
        sub.ioctl(pid, 501, ZGUARD_IOC_ZONE_REQUIRE, &mut unk_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        ZoneRequireVerifyWire::decode(&unk_buf).unwrap().out_confusion_traps,
        1
    );

    // 2. Cross-zone confusion (IPC port handle presented as TASK_CRED zone) -> Eperm + trap 2.
    let mut cross_zone_buf =
        ZoneRequireVerifyWire::new_verify(KZONE_TASK_CRED, SIG_IPC_PORT, ipc_handle).encode();
    assert_eq!(
        sub.ioctl(pid, 501, ZGUARD_IOC_ZONE_REQUIRE, &mut cross_zone_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        ZoneRequireVerifyWire::decode(&cross_zone_buf)
            .unwrap()
            .out_confusion_traps,
        2
    );

    // 3. Same-zone `kalloc_type` signature mismatch -> Eperm + trap 3.
    let mut sig_mismatch_buf =
        ZoneRequireVerifyWire::new_verify(KZONE_IPC_PORT, SIG_IO_USERCLIENT, ipc_handle).encode();
    assert_eq!(
        sub.ioctl(pid, 501, ZGUARD_IOC_ZONE_REQUIRE, &mut sig_mismatch_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(
        ZoneRequireVerifyWire::decode(&sig_mismatch_buf)
            .unwrap()
            .out_confusion_traps,
        3
    );

    // Valid zone + type_sig still succeeds prior to MAC tampering, reporting current_traps = 3.
    let mut ok_buf =
        ZoneRequireVerifyWire::new_verify(KZONE_IPC_PORT, SIG_IPC_PORT, ipc_handle).encode();
    assert_eq!(
        sub.ioctl(pid, 501, ZGUARD_IOC_ZONE_REQUIRE, &mut ok_buf),
        Ok(ZONE_REQUIRE_VERIFY_WIRE_LEN)
    );
    let ok_out = ZoneRequireVerifyWire::decode(&ok_buf).unwrap();
    assert_eq!((ok_out.out_verified_ok, ok_out.out_confusion_traps), (1, 3));

    // 4. Corrupt SipHash-2-4 auth_tag in-place -> zone_require traps MAC mismatch (trap 4)!
    assert!(sub.corrupt_live_auth_tag_for_audit(ipc_handle, orig_tag ^ 0x1));
    let mut tamper_buf =
        ZoneRequireVerifyWire::new_verify(KZONE_IPC_PORT, SIG_IPC_PORT, ipc_handle).encode();
    assert_eq!(
        sub.ioctl(pid, 501, ZGUARD_IOC_ZONE_REQUIRE, &mut tamper_buf),
        Err(Errno::Eperm)
    );
    let tamper_out = ZoneRequireVerifyWire::decode(&tamper_buf).unwrap();
    assert_eq!(
        (tamper_out.out_verified_ok, tamper_out.out_confusion_traps),
        (0, 4)
    );
    assert_eq!(
        (sub.zone_verifications_count(), sub.type_confusion_traps_count()),
        (1, 4)
    );
}
