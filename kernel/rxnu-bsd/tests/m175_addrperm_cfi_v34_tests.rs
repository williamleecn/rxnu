//! Stage M175 (`v34.0.0` Major Architecture GA) — External Host Integration Tests (Part 1:
//! Constants, Official `SipHash-2-4` Vectors, `KernelAddrpermWire` `32B` & `CfiFrameAuthWire` `40B`
//! Codecs, `VM_KERNEL_ADDRPERM(NULL) == NULL` & 4-Domain Pointer Obfuscation, Anti-Probing User-VA
//! Rejection, Nested CFI LIFO Round-Trips, and ROP / Tampered-PAC Eviction).

#![forbid(unsafe_code)]

use rxnu_bsd::addrperm_cfi_v34::*;
use rxnu_bsd::errno::Errno;

#[test]
fn test_m175_01_v34_major_ga_constants_domains_and_krngguard_identifiers() {
    assert_eq!(DEV_KRNGGUARD_PATH, "/dev/krngguard");
    assert_eq!(KERN_ADDRPERM_CFI_V34_SUMMARY_OID, 256);
    assert_eq!(CTL_KERN_ADDRPERM_CFI_V34_SUMMARY, 256);
    assert_eq!(
        SYSCTL_KERN_ADDRPERM_CFI_V34_SUMMARY_NAME,
        "kern.addrperm_cfi_v34_summary"
    );
    assert_eq!(RXNU_V34_RELEASE_TAG, "v34.0.0");
    assert_eq!(RXNU_V34_MILESTONE_COUNT, 175);
    assert_eq!(RXNU_V34_VTD_DOMAINS, 35);
    assert_eq!(RXNU_V34_XNU_BSD_SYSCALLS, 455);
    assert_eq!(RXNU_V34_BSD_SYSCALL_PARITY, 455);
    assert_eq!(CFI_MAX_ACTIVE_FRAMES, 64);
    assert_eq!(KERNEL_HIGH_HALF_MIN_VA, 0xFFFF_8000_0000_0000);
    assert_eq!(USER_LOW_HALF_MAX_VA_EXCL, 0x0000_8000_0000_0000);

    assert_eq!(
        (
            ADDRPERM_DOMAIN_VNODE_ID,
            ADDRPERM_DOMAIN_IPC_PORT,
            ADDRPERM_DOMAIN_SOCKET_PCB,
            ADDRPERM_DOMAIN_VM_OBJECT,
        ),
        (1, 2, 3, 4)
    );
    assert!(!is_valid_addrperm_domain(0));
    assert!(is_valid_addrperm_domain(1));
    assert!(is_valid_addrperm_domain(4));
    assert!(!is_valid_addrperm_domain(5));

    assert_eq!((CFI_OP_SIGN_FRAME, CFI_OP_AUTH_FRAME), (1, 2));
    assert_eq!(
        (KERNEL_ADDRPERM_WIRE_LEN, CFI_FRAME_AUTH_WIRE_LEN),
        (32, 40)
    );
    assert_eq!(
        (KGUARD_IOC_ADDRPERM, KGUARD_IOC_CFI_AUTH),
        (0xC020_4B01, 0xC028_4B02)
    );
}

#[test]
fn test_m175_02_siphash24_reference_vectors_and_keyed_domain_separation() {
    // Official Aumasson & Bernstein SipHash-2-4 test vectors:
    // Key = 00 01 02 ... 0f => k0 = 0x0706050403020100, k1 = 0x0f0e0d0c0b0a0908.
    let k0 = 0x0706_0504_0302_0100_u64;
    let k1 = 0x0f0e_0d0c_0b0a_0908_u64;
    assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);

    let msg_15: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
    assert_eq!(siphash24(k0, k1, &msg_15), 0xa129_ca61_49be_45e5);

    let kptr = 0xFFFF_FE00_1234_5678_u64;
    let id_vnode = siphash24_addrperm(
        ADDRPERM_DEFAULT_BOOT_K0,
        ADDRPERM_DEFAULT_BOOT_K1,
        ADDRPERM_DOMAIN_VNODE_ID,
        kptr,
    );
    let id_port = siphash24_addrperm(
        ADDRPERM_DEFAULT_BOOT_K0,
        ADDRPERM_DEFAULT_BOOT_K1,
        ADDRPERM_DOMAIN_IPC_PORT,
        kptr,
    );
    assert_ne!(id_vnode, 0);
    assert_ne!(id_vnode, kptr);
    assert_ne!(id_vnode, id_port);

    let mac1 = siphash24_cfi_frame_mac(
        CFI_DEFAULT_BOOT_K0,
        CFI_DEFAULT_BOOT_K1,
        100,
        1,
        0x0000_7FFF_5FBF_F000,
        0x0000_0001_0000_1234,
    );
    let mac2 = siphash24_cfi_frame_mac(
        CFI_DEFAULT_BOOT_K0,
        CFI_DEFAULT_BOOT_K1,
        100,
        1,
        0x0000_7FFF_5FBF_F000,
        0x0000_0001_0000_1238,
    );
    assert_ne!(mac1, 0);
    assert_ne!(mac1, mac2);
    assert!(constant_time_u64_eq(mac1, mac1));
    assert!(!constant_time_u64_eq(mac1, mac2));
}

#[test]
fn test_m175_03_kernel_addrperm_32b_and_cfi_frame_auth_40b_wire_codecs() {
    assert_eq!(
        (
            KernelAddrpermWire::SIZE,
            core::mem::size_of::<KernelAddrpermWire>()
        ),
        (32, 32)
    );
    assert_eq!(
        (
            CfiFrameAuthWire::SIZE,
            core::mem::size_of::<CfiFrameAuthWire>()
        ),
        (40, 40)
    );

    let mut ap_w = KernelAddrpermWire::new_request(
        ADDRPERM_DOMAIN_SOCKET_PCB,
        0xFFFF_8000_CAFE_BAB0,
    );
    ap_w.out_obfuscated_id = 0x1122_3344_5566_7788;
    ap_w.out_zero_preserved = 0;

    let raw_ap = ap_w.encode();
    assert_eq!(raw_ap.len(), 32);
    assert_eq!(
        u32::from_le_bytes(raw_ap[0..4].try_into().unwrap()),
        ADDRPERM_DOMAIN_SOCKET_PCB
    );
    assert_eq!(u32::from_le_bytes(raw_ap[4..8].try_into().unwrap()), 0);
    assert_eq!(
        u64::from_le_bytes(raw_ap[8..16].try_into().unwrap()),
        0xFFFF_8000_CAFE_BAB0
    );
    assert_eq!(
        u64::from_le_bytes(raw_ap[16..24].try_into().unwrap()),
        0x1122_3344_5566_7788
    );
    assert_eq!(u32::from_le_bytes(raw_ap[24..28].try_into().unwrap()), 0);
    assert_eq!(KernelAddrpermWire::decode(&raw_ap), Some(ap_w));
    assert_eq!(KernelAddrpermWire::decode(&raw_ap[..31]), None);
    assert!(!ap_w.encode_into(&mut [0u8; 31]));

    let mut cfi_w = CfiFrameAuthWire::new_auth(
        7,
        0x0000_7FFF_0000_1000,
        0x0000_0001_0000_4000,
        0xDEAD_BEEF_CAFE_F00D,
    );
    cfi_w.out_auth_ok = 1;
    cfi_w.out_active_frames = 2;

    let raw_cfi = cfi_w.encode();
    assert_eq!(raw_cfi.len(), 40);
    assert_eq!(
        u32::from_le_bytes(raw_cfi[0..4].try_into().unwrap()),
        CFI_OP_AUTH_FRAME
    );
    assert_eq!(u32::from_le_bytes(raw_cfi[4..8].try_into().unwrap()), 7);
    assert_eq!(
        u64::from_le_bytes(raw_cfi[8..16].try_into().unwrap()),
        0x0000_7FFF_0000_1000
    );
    assert_eq!(
        u64::from_le_bytes(raw_cfi[16..24].try_into().unwrap()),
        0x0000_0001_0000_4000
    );
    assert_eq!(
        u64::from_le_bytes(raw_cfi[24..32].try_into().unwrap()),
        0xDEAD_BEEF_CAFE_F00D
    );
    assert_eq!(u32::from_le_bytes(raw_cfi[32..36].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw_cfi[36..40].try_into().unwrap()), 2);
    assert_eq!(CfiFrameAuthWire::decode(&raw_cfi), Some(cfi_w));
    assert_eq!(CfiFrameAuthWire::decode(&raw_cfi[..39]), None);
    assert!(!cfi_w.encode_into(&mut [0u8; 39]));
}

#[test]
fn test_m175_04_addrperm_null_pointer_invariant_and_four_domain_obfuscation() {
    let sub = AddrpermCfiV34Subsystem::new();
    let kptr = 0xFFFF_8001_9000_4080_u64;
    let mut seen_ids = Vec::new();

    for domain in [
        ADDRPERM_DOMAIN_VNODE_ID,
        ADDRPERM_DOMAIN_IPC_PORT,
        ADDRPERM_DOMAIN_SOCKET_PCB,
        ADDRPERM_DOMAIN_VM_OBJECT,
    ] {
        // 1. XNU `VM_KERNEL_ADDRPERM(NULL) == NULL` invariant!
        let mut null_buf = KernelAddrpermWire::new_request(domain, 0).encode();
        assert_eq!(
            sub.ioctl(1750, 501, KGUARD_IOC_ADDRPERM, &mut null_buf),
            Ok(KERNEL_ADDRPERM_WIRE_LEN)
        );
        let null_out = KernelAddrpermWire::decode(&null_buf).unwrap();
        assert_eq!((null_out.out_obfuscated_id, null_out.out_zero_preserved), (0, 1));

        // 2. Canonical high-half kernel pointer -> deterministic non-zero domain-separated ID != kptr.
        let mut ptr_buf = KernelAddrpermWire::new_request(domain, kptr).encode();
        assert_eq!(
            sub.ioctl(1750, 501, KGUARD_IOC_ADDRPERM, &mut ptr_buf),
            Ok(KERNEL_ADDRPERM_WIRE_LEN)
        );
        let ptr_out = KernelAddrpermWire::decode(&ptr_buf).unwrap();
        assert_ne!(ptr_out.out_obfuscated_id, 0);
        assert_ne!(ptr_out.out_obfuscated_id, kptr);
        assert_eq!(ptr_out.out_zero_preserved, 0);
        assert!(!seen_ids.contains(&ptr_out.out_obfuscated_id));
        seen_ids.push(ptr_out.out_obfuscated_id);

        // Deterministic repeat lookup yields the exact same obfuscated handle within the boot epoch.
        let (repeat_id, repeat_zero) = sub.addrperm_raw(domain, 0, kptr).unwrap();
        assert_eq!((repeat_id, repeat_zero), (ptr_out.out_obfuscated_id, 0));
    }

    assert_eq!(sub.addrperm_ops_count(), 12);
}

#[test]
fn test_m175_05_addrperm_rejects_userspace_pointer_probing_and_invalid_parameters() {
    let sub = AddrpermCfiV34Subsystem::new();

    // User-space and non-canonical below-threshold pointers MUST fail with `Einval`.
    for non_kernel_va in [
        1u64,
        0x0000_0001_0000_0000,
        0x0000_7FFF_FFFF_FFF8,
        0x0000_8000_0000_0000,
        KERNEL_HIGH_HALF_MIN_VA - 1,
    ] {
        let mut buf =
            KernelAddrpermWire::new_request(ADDRPERM_DOMAIN_VNODE_ID, non_kernel_va).encode();
        assert_eq!(
            sub.ioctl(1751, 501, KGUARD_IOC_ADDRPERM, &mut buf),
            Err(Errno::Einval)
        );
    }

    // Invalid domain (`0`, `5`) and non-zero `flags`.
    for (domain, flags) in [(0u32, 0u32), (5u32, 0u32), (ADDRPERM_DOMAIN_IPC_PORT, 1u32)] {
        let mut w = KernelAddrpermWire::new_request(domain, KERNEL_HIGH_HALF_MIN_VA);
        w.flags = flags;
        let mut buf = w.encode();
        assert_eq!(
            sub.ioctl(1751, 501, KGUARD_IOC_ADDRPERM, &mut buf),
            Err(Errno::Einval)
        );
    }

    // Short buffer -> `Einval`, unknown command -> `Enotty`.
    assert_eq!(
        sub.ioctl(1751, 501, KGUARD_IOC_ADDRPERM, &mut [0u8; 31]),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(1751, 501, 0xDEAD_BEEF, &mut [0u8; 40]),
        Err(Errno::Enotty)
    );
    assert_eq!(sub.addrperm_ops_count(), 0);
}

#[test]
fn test_m175_06_cfi_sign_and_auth_nested_call_stack_lifo_roundtrip() {
    let sub = AddrpermCfiV34Subsystem::new();
    let (pid, tid) = (17506u32, 3u32);

    let frames = [
        (0x0000_7FFF_5000_0F00_u64, 0x0000_0001_0000_1100_u64),
        (0x0000_7FFF_5000_0EC0_u64, 0x0000_0001_0000_2200_u64),
        (0x0000_7FFF_5000_0E80_u64, 0x0000_0001_0000_3300_u64),
        (0x0000_7FFF_5000_0E40_u64, 0x0000_0001_0000_4400_u64),
    ];

    let mut signed = Vec::new();
    for (idx, &(sp, pc)) in frames.iter().enumerate() {
        let mut sbuf = CfiFrameAuthWire::new_sign(tid, sp, pc).encode();
        assert_eq!(
            sub.ioctl(pid, 501, KGUARD_IOC_CFI_AUTH, &mut sbuf),
            Ok(CFI_FRAME_AUTH_WIRE_LEN)
        );
        let out = CfiFrameAuthWire::decode(&sbuf).unwrap();
        assert_ne!(out.pac_signature, 0);
        assert_eq!(out.out_auth_ok, 0);
        assert_eq!(out.out_active_frames, (idx + 1) as u32);
        signed.push((sp, pc, out.pac_signature));
    }

    assert_eq!(sub.snapshot_frames().len(), 4);

    // Pop in LIFO return order.
    for (rem, (sp, pc, sig)) in signed.into_iter().rev().enumerate() {
        let expected_rem = (3 - rem) as u32;
        let mut abuf = CfiFrameAuthWire::new_auth(tid, sp, pc, sig).encode();
        assert_eq!(
            sub.ioctl(pid, 501, KGUARD_IOC_CFI_AUTH, &mut abuf),
            Ok(CFI_FRAME_AUTH_WIRE_LEN)
        );
        let out = CfiFrameAuthWire::decode(&abuf).unwrap();
        assert_eq!(out.out_auth_ok, 1);
        assert_eq!(out.out_active_frames, expected_rem);
    }

    assert_eq!(
        (
            sub.active_frames_count(),
            sub.cfi_signs_count(),
            sub.cfi_auths_count(),
            sub.cfi_violations_count(),
        ),
        (0, 4, 4, 0)
    );
}

#[test]
fn test_m175_07_cfi_rop_return_pc_tamper_and_forged_pac_signature_evict_compromised_slot() {
    let sub = AddrpermCfiV34Subsystem::new();
    let (pid, tid) = (17507u32, 1u32);

    // Case A: ROP gadget overwrites `return_pc` on stack while keeping original `pac_signature`.
    let (sp1, pc1) = (0x0000_7FFF_6000_1000, 0x0000_0001_0040_1000);
    let (sig1, _) = sub.sign_frame_raw(pid, tid, sp1, pc1).unwrap();

    let mut rop_buf = CfiFrameAuthWire::new_auth(tid, sp1, pc1 + 0x20, sig1).encode();
    assert_eq!(
        sub.ioctl(pid, 501, KGUARD_IOC_CFI_AUTH, &mut rop_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.cfi_violations_count(), 1);
    assert_eq!(sub.active_frames_count(), 0);

    // Compromised slot was evicted; recovery attempt with original `(pc1, sig1)` also fails `Eperm`.
    let mut retry_buf = CfiFrameAuthWire::new_auth(tid, sp1, pc1, sig1).encode();
    assert_eq!(
        sub.ioctl(pid, 501, KGUARD_IOC_CFI_AUTH, &mut retry_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.cfi_violations_count(), 2);

    // Case B: Forged 1-bit flipped `pac_signature` (or stripped `0` signature) with intact `return_pc`.
    let (sp2, pc2) = (0x0000_7FFF_6000_2000, 0x0000_0001_0040_2000);
    let (sig2, _) = sub.sign_frame_raw(pid, tid, sp2, pc2).unwrap();

    let mut forged_buf = CfiFrameAuthWire::new_auth(tid, sp2, pc2, sig2 ^ 1).encode();
    assert_eq!(
        sub.ioctl(pid, 501, KGUARD_IOC_CFI_AUTH, &mut forged_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.cfi_violations_count(), 3);
    assert_eq!(sub.active_frames_count(), 0);

    let (sp3, pc3) = (0x0000_7FFF_6000_3000, 0x0000_0001_0040_3000);
    let _ = sub.sign_frame_raw(pid, tid, sp3, pc3).unwrap();
    let mut stripped_buf = CfiFrameAuthWire::new_auth(tid, sp3, pc3, 0).encode();
    assert_eq!(
        sub.ioctl(pid, 501, KGUARD_IOC_CFI_AUTH, &mut stripped_buf),
        Err(Errno::Eperm)
    );
    assert_eq!((sub.cfi_violations_count(), sub.cfi_auths_count()), (4, 0));
}
