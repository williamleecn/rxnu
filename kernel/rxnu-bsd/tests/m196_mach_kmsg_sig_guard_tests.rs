#![forbid(unsafe_code)]

//! Stage M196 (`v38.1.0`, Bicentennial Phase XL) — External Host Integration Tests (Part 1: `01..03`)
//! for Darwin 24.2 Mach `ipc_kmsg_ikm_signature` Constants, `SipHash-2-4` Vectors & Avalanche
//! Sensitivity, and `48B` / `40B` Wire Codecs (`/dev/machkmsgsig`).

use rxnu_bsd::mach_kmsg_sig_guard::*;

#[test]
fn test_m196_01_constants_oids_ioctl_codes_bounds_and_validation_predicates() {
    assert_eq!(DEV_MACHKMSGSIG_PATH, "/dev/machkmsgsig");
    assert_eq!(KERN_MACH_KMSG_SIG_GUARD_SUMMARY_OID, 277);
    assert_eq!(CTL_KERN_MACH_KMSG_SIG_GUARD_SUMMARY, 277);
    assert_eq!(
        KERN_MACH_KMSG_SIG_GUARD_SUMMARY_NAME,
        "kern.mach_kmsg_sig_guard_summary"
    );
    assert_eq!(
        SYSCTL_KERN_MACH_KMSG_SIG_GUARD_SUMMARY_NAME,
        "kern.mach_kmsg_sig_guard_summary"
    );
    assert_eq!((MKMSG_MAX_QUEUED, MKMSG_MAX_OOL_DESCS), (64, 16));
    assert_eq!((MKMSG_BODY_BYTES_MIN, MKMSG_BODY_BYTES_MAX), (24, 65_536));
    assert_eq!(MKMSG_QOS_MAX, 63);
    assert_eq!((MKMSG_RELPRI_DELTA_MIN, MKMSG_RELPRI_DELTA_MAX), (-16, 16));
    assert_eq!((MKMSG_CONSUME_PEEK, MKMSG_CONSUME_DEQUEUE), (0, 1));
    assert_eq!(
        (MACH_KMSG_SIGN_WIRE_LEN, MachKmsgEnqueueSignWire::SIZE),
        (48, 48)
    );
    assert_eq!(
        (MACH_KMSG_VERIFY_WIRE_LEN, MachKmsgVerifyDequeueWire::SIZE),
        (40, 40)
    );
    assert_eq!(
        (MKMSG_IOC_ENQUEUE_SIGN, MKMSG_IOC_VERIFY_DEQUEUE),
        (0xC030_4D01, 0xC028_4D02)
    );
    assert_eq!(MKMSG_HANDLE_MAGIC_BASE, 0x4B4D_0039_0000_0000);
    assert_eq!(synthesize_kmsg_handle(1), 0x4B4D_0039_0000_0001);
    assert_eq!(synthesize_kmsg_handle(64), 0x4B4D_0039_0000_0040);

    assert!(!is_valid_mkmsg_body_bytes(23) && is_valid_mkmsg_body_bytes(24));
    assert!(is_valid_mkmsg_body_bytes(65_536) && !is_valid_mkmsg_body_bytes(65_537));
    assert!(
        is_valid_mkmsg_ool_descs(0)
            && is_valid_mkmsg_ool_descs(16)
            && !is_valid_mkmsg_ool_descs(17)
    );
    assert!(is_valid_mkmsg_qos(0) && is_valid_mkmsg_qos(63) && !is_valid_mkmsg_qos(64));
    assert!(!is_valid_mkmsg_relpri_delta(-17) && is_valid_mkmsg_relpri_delta(-16));
    assert!(is_valid_mkmsg_relpri_delta(16) && !is_valid_mkmsg_relpri_delta(17));
    assert!(
        is_valid_mkmsg_consume_flag(0)
            && is_valid_mkmsg_consume_flag(1)
            && !is_valid_mkmsg_consume_flag(2)
    );

    assert_eq!(compute_effective_qos(5, -16), 0);
    assert_eq!(compute_effective_qos(31, -7), 24);
    assert_eq!(compute_effective_qos(46, 12), 58);
    assert_eq!(compute_effective_qos(55, 16), 63);
}

#[test]
fn test_m196_02_siphash24_rfc_vectors_and_ikm_signature_avalanche_sensitivity() {
    let (k0, k1) = (0x0706_0504_0302_0100_u64, 0x0f0e_0d0c_0b0a_0908_u64);
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let (bk0, bk1) = (MKMSG_DEFAULT_BOOT_K0, MKMSG_DEFAULT_BOOT_K1);
    let h = synthesize_kmsg_handle(1);
    let base = siphash24_ikm_signature(
        bk0,
        bk1,
        19602,
        h,
        0x2103,
        0x8040,
        256,
        4,
        47,
        0xCAFE_BABE_1234_5678,
    );
    assert_ne!(base, 0);

    for variant in [
        siphash24_ikm_signature(bk0 ^ 1, bk1, 19602, h, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1 ^ 1, 19602, h, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19603, h, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h ^ 1, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2104, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8041, 256, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8040, 260, 4, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8040, 256, 5, 47, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8040, 256, 4, 46, 0xCAFE_BABE_1234_5678),
        siphash24_ikm_signature(bk0, bk1, 19602, h, 0x2103, 0x8040, 256, 4, 47, 0xCAFE_BABE_1234_5679),
    ] {
        assert_ne!(variant, 0);
        assert_ne!(variant, base);
    }

    assert!(constant_time_u64_eq(base, base) && !constant_time_u64_eq(base, base ^ 1));
    assert!(constant_time_u32_eq(0x8040, 0x8040) && !constant_time_u32_eq(0x8040, 0x8041));
    assert!(constant_time_ikm_sig_match(base, base, base));
    assert!(!constant_time_ikm_sig_match(base, base ^ 1, base));
    assert!(!constant_time_ikm_sig_match(base ^ 1, base, base));
}

#[test]
fn test_m196_03_enqueue_sign_48b_and_verify_dequeue_40b_wire_codecs_exact_offsets() {
    assert_eq!(core::mem::size_of::<MachKmsgEnqueueSignWire>(), 48);
    assert_eq!(core::mem::size_of::<MachKmsgVerifyDequeueWire>(), 40);

    let mut sign_w = MachKmsgEnqueueSignWire::new_enqueue(
        0x1307,
        0x4400_0099,
        4096,
        11,
        37,
        -6,
        0x8877_6655_4433_2211,
    );
    sign_w.out_kmsg_handle = 0x4B4D_0039_0000_0005;
    sign_w.out_ikm_signature = 0xA5A5_F0F0_1960_3810;

    let raw_sign = sign_w.encode();
    assert_eq!(raw_sign.len(), 48);
    assert_eq!(u32::from_le_bytes(raw_sign[0..4].try_into().unwrap()), 0x1307);
    assert_eq!(
        u32::from_le_bytes(raw_sign[4..8].try_into().unwrap()),
        0x4400_0099
    );
    assert_eq!(u32::from_le_bytes(raw_sign[8..12].try_into().unwrap()), 4096);
    assert_eq!(u32::from_le_bytes(raw_sign[12..16].try_into().unwrap()), 11);
    assert_eq!(u32::from_le_bytes(raw_sign[16..20].try_into().unwrap()), 37);
    assert_eq!(i32::from_le_bytes(raw_sign[20..24].try_into().unwrap()), -6);
    assert_eq!(
        u64::from_le_bytes(raw_sign[24..32].try_into().unwrap()),
        0x8877_6655_4433_2211
    );
    assert_eq!(
        u64::from_le_bytes(raw_sign[32..40].try_into().unwrap()),
        0x4B4D_0039_0000_0005
    );
    assert_eq!(
        u64::from_le_bytes(raw_sign[40..48].try_into().unwrap()),
        0xA5A5_F0F0_1960_3810
    );
    assert_eq!(MachKmsgEnqueueSignWire::decode(&raw_sign), Some(sign_w));
    assert_eq!(MachKmsgEnqueueSignWire::decode(&raw_sign[..47]), None);

    let mut ver_w = MachKmsgVerifyDequeueWire::new_verify(
        0x4B4D_0039_0000_0005,
        0xA5A5_F0F0_1960_3810,
        0x8877_6655_4433_2211,
        0x4400_0099,
        MKMSG_CONSUME_DEQUEUE,
    );
    ver_w.out_effective_qos = 31;
    ver_w.out_sig_traps = 2;

    let raw_ver = ver_w.encode();
    assert_eq!(raw_ver.len(), 40);
    assert_eq!(
        u64::from_le_bytes(raw_ver[0..8].try_into().unwrap()),
        0x4B4D_0039_0000_0005
    );
    assert_eq!(
        u64::from_le_bytes(raw_ver[8..16].try_into().unwrap()),
        0xA5A5_F0F0_1960_3810
    );
    assert_eq!(
        u64::from_le_bytes(raw_ver[16..24].try_into().unwrap()),
        0x8877_6655_4433_2211
    );
    assert_eq!(
        u32::from_le_bytes(raw_ver[24..28].try_into().unwrap()),
        0x4400_0099
    );
    assert_eq!(u32::from_le_bytes(raw_ver[28..32].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw_ver[32..36].try_into().unwrap()), 31);
    assert_eq!(u32::from_le_bytes(raw_ver[36..40].try_into().unwrap()), 2);
    assert_eq!(MachKmsgVerifyDequeueWire::decode(&raw_ver), Some(ver_w));
    assert_eq!(MachKmsgVerifyDequeueWire::decode(&raw_ver[..39]), None);
}
