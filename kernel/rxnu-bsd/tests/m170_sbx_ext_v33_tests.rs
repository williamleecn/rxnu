//! Stage M170 (`v33.0.0` Major Architecture GA) — External Host Integration Tests (Part 1:
//! Constants, `SbxExtTokenWire` `40B` & `MacfMultiplexEvalWire` `24B` Codecs, Keyed-HMAC Issue &
//! Multi-Consume Across 4 Extension Classes, Privilege/Validation Checks, Tampered-HMAC `Eperm`,
//! `PID_BOUND` Anti-Spoofing, and `ONE_SHOT` Replay `Eperm`).

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::sbx_ext_v33::*;

#[test]
fn test_m170_01_v33_major_ga_constants_and_sbx_ext_identifiers() {
    assert_eq!(DEV_SBXEXT_PATH, "/dev/sbxext");
    assert_eq!(KERN_SBX_EXT_V33_SUMMARY_OID, 251);
    assert_eq!(CTL_KERN_SBX_EXT_V33_SUMMARY, 251);
    assert_eq!(SYSCTL_KERN_SBX_EXT_V33_SUMMARY_NAME, "kern.sbx_ext_v33_summary");
    assert_eq!(RXNU_V33_RELEASE_TAG, "v33.0.0");
    assert_eq!(RXNU_V33_MILESTONE_COUNT, 170);
    assert_eq!(RXNU_V33_VTD_DOMAINS, 34);
    assert_eq!(RXNU_V33_XNU_BSD_SYSCALLS, 455);
    assert_eq!(SBX_EXT_MAX_LEASES, 64);

    assert_eq!(
        (
            SBX_EXT_CLASS_MACH_BOOTSTRAP,
            SBX_EXT_CLASS_IOKIT_CLIENT,
            SBX_EXT_CLASS_POSIX_SHM_SEM,
            SBX_EXT_CLASS_NET_BIND,
        ),
        (1, 2, 3, 4)
    );
    assert!(!is_valid_sbx_ext_class(0));
    assert!(is_valid_sbx_ext_class(1));
    assert!(is_valid_sbx_ext_class(4));
    assert!(!is_valid_sbx_ext_class(5));

    assert_eq!(
        (SBX_TOKEN_FLAG_PID_BOUND, SBX_TOKEN_FLAG_ONE_SHOT, SBX_TOKEN_FLAGS_ALL_MASK),
        (1, 2, 0x3)
    );
    assert_eq!((SBX_OP_ISSUE_TOKEN, SBX_OP_CONSUME_TOKEN, SBX_OP_REVOKE_TOKEN), (1, 2, 3));
    assert_eq!((SBX_EXT_TOKEN_WIRE_LEN, MACF_MULTIPLEX_WIRE_LEN), (40, 24));
    assert_eq!(
        (SBXEXT_IOC_ISSUE_CONSUME, SBXEXT_IOC_MACF_EVAL),
        (0xC028_5801, 0xC018_5802)
    );
    assert_eq!(
        (
            MACF_POL_SEATBELT,
            MACF_POL_AMFI_LWCR,
            MACF_POL_ENDPOINT_SEC,
            MACF_POL_RUNNINGBOARD,
            MACF_POL_ALL_MASK,
        ),
        (1, 2, 4, 8, 0x0F)
    );
}

#[test]
fn test_m170_02_sbx_ext_token_40b_and_macf_multiplex_24b_wire_codecs() {
    assert_eq!(
        (SbxExtTokenWire::SIZE, core::mem::size_of::<SbxExtTokenWire>()),
        (40, 40)
    );
    assert_eq!(
        (MacfMultiplexEvalWire::SIZE, core::mem::size_of::<MacfMultiplexEvalWire>()),
        (24, 24)
    );

    let mut tok_w = SbxExtTokenWire::new_issue(
        SBX_EXT_CLASS_IOKIT_CLIENT,
        17002,
        SBX_TOKEN_FLAG_PID_BOUND | SBX_TOKEN_FLAG_ONE_SHOT,
        0xCAFE_BABE_1234_5678,
    );
    tok_w.hmac_tag = 0x9988_7766_5544_3322;
    tok_w.out_active_leases = 3;
    tok_w.out_consumed_ok = 1;

    let raw_tok = tok_w.encode();
    assert_eq!(raw_tok.len(), 40);
    assert_eq!(u32::from_le_bytes([raw_tok[0], raw_tok[1], raw_tok[2], raw_tok[3]]), SBX_OP_ISSUE_TOKEN);
    assert_eq!(raw_tok[4], SBX_EXT_CLASS_IOKIT_CLIENT);
    assert_eq!(u32::from_le_bytes([raw_tok[8], raw_tok[9], raw_tok[10], raw_tok[11]]), 17002);
    assert_eq!(u32::from_le_bytes([raw_tok[12], raw_tok[13], raw_tok[14], raw_tok[15]]), 0x3);
    assert_eq!(
        u64::from_le_bytes(raw_tok[16..24].try_into().unwrap()),
        0xCAFE_BABE_1234_5678
    );
    assert_eq!(
        u64::from_le_bytes(raw_tok[24..32].try_into().unwrap()),
        0x9988_7766_5544_3322
    );
    assert_eq!(u32::from_le_bytes(raw_tok[32..36].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(raw_tok[36..40].try_into().unwrap()), 1);
    assert_eq!(SbxExtTokenWire::decode(&raw_tok), Some(tok_w));
    assert_eq!(SbxExtTokenWire::decode(&raw_tok[..39]), None);
    assert!(!tok_w.encode_into(&mut [0u8; 39]));

    let mut macf_w = MacfMultiplexEvalWire::new_eval(
        MACF_POL_ALL_MASK,
        MACF_POL_SEATBELT | MACF_POL_AMFI_LWCR | MACF_POL_RUNNINGBOARD,
        MACF_POL_ENDPOINT_SEC,
        MACF_HOOK_VNODE_CHECK_EXEC,
    );
    macf_w.out_winning_veto_pol = MACF_POL_ENDPOINT_SEC;
    macf_w.out_unanimous_allow = 0;

    let raw_macf = macf_w.encode();
    assert_eq!(raw_macf.len(), 24);
    assert_eq!(MacfMultiplexEvalWire::decode(&raw_macf), Some(macf_w));
    assert_eq!(MacfMultiplexEvalWire::decode(&raw_macf[..23]), None);
    assert!(!macf_w.encode_into(&mut [0u8; 23]));
}

#[test]
fn test_m170_03_hmac_issue_and_multi_consume_across_all_four_extension_classes() {
    let sub = SbxExtV33Subsystem::new();
    let issuer_pid = 100u32;

    for (idx, ext_class) in [
        SBX_EXT_CLASS_MACH_BOOTSTRAP,
        SBX_EXT_CLASS_IOKIT_CLIENT,
        SBX_EXT_CLASS_POSIX_SHM_SEM,
        SBX_EXT_CLASS_NET_BIND,
    ]
    .into_iter()
    .enumerate()
    {
        let mut buf = SbxExtTokenWire::new_issue(
            ext_class,
            0,
            0,
            0x1700_0000_0000_0001 + idx as u64,
        )
        .encode();
        assert_eq!(
            sub.ioctl(issuer_pid, 0, SBXEXT_IOC_ISSUE_CONSUME, &mut buf),
            Ok(SBX_EXT_TOKEN_WIRE_LEN)
        );
        let issued = SbxExtTokenWire::decode(&buf).unwrap();
        let token_id = issued.resource_hash_or_token_id;
        assert_eq!(token_id, (idx as u64) + 1);
        assert_ne!(issued.hmac_tag, 0);
        assert_eq!(issued.out_active_leases, (idx as u32) + 1);
        assert_eq!(issued.out_consumed_ok, 0);

        // Non-ONE_SHOT, non-PID_BOUND token can be consumed multiple times by different PIDs.
        for consumer_pid in [200u32 + idx as u32, 300u32 + idx as u32] {
            let mut cbuf = SbxExtTokenWire::new_consume(token_id, issued.hmac_tag).encode();
            assert_eq!(
                sub.ioctl(consumer_pid, 501, SBXEXT_IOC_ISSUE_CONSUME, &mut cbuf),
                Ok(SBX_EXT_TOKEN_WIRE_LEN)
            );
            let consumed = SbxExtTokenWire::decode(&cbuf).unwrap();
            assert_eq!(consumed.out_active_leases, (idx as u32) + 1);
            assert_eq!(consumed.out_consumed_ok, 1);
        }
    }

    assert_eq!(
        (
            sub.active_leases_count(),
            sub.tokens_issued_count(),
            sub.tokens_consumed_count(),
            sub.denials_count(),
        ),
        (4, 4, 8, 0)
    );
}

#[test]
fn test_m170_04_non_root_issue_eperm_and_parameter_validation_einval() {
    let sub = SbxExtV33Subsystem::new();

    // Non-root caller attempting to issue a token increments `denials` and fails with `Eperm`.
    let mut non_root_buf =
        SbxExtTokenWire::new_issue(SBX_EXT_CLASS_MACH_BOOTSTRAP, 0, 0, 0xABCD).encode();
    assert_eq!(
        sub.ioctl(500, 501, SBXEXT_IOC_ISSUE_CONSUME, &mut non_root_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.denials_count(), 1);
    assert_eq!(sub.active_leases_count(), 0);

    // Invalid ext_class (0 and 5), invalid flag bit (0x4), zero resource_hash, PID_BOUND with target_pid == 0.
    for bad_wire in [
        SbxExtTokenWire::new_issue(0, 0, 0, 0x1111),
        SbxExtTokenWire::new_issue(5, 0, 0, 0x1111),
        SbxExtTokenWire::new_issue(SBX_EXT_CLASS_NET_BIND, 0, 0x4, 0x1111),
        SbxExtTokenWire::new_issue(SBX_EXT_CLASS_NET_BIND, 0, 0, 0),
        SbxExtTokenWire::new_issue(SBX_EXT_CLASS_NET_BIND, 0, SBX_TOKEN_FLAG_PID_BOUND, 0x1111),
    ] {
        let mut buf = bad_wire.encode();
        assert_eq!(
            sub.ioctl(1, 0, SBXEXT_IOC_ISSUE_CONSUME, &mut buf),
            Err(Errno::Einval)
        );
    }

    // Invalid op code and truncated buffer -> `Einval`, unknown ioctl cmd -> `Enotty`.
    let mut bad_op = SbxExtTokenWire::zeroed();
    bad_op.op = 99;
    let mut bad_op_buf = bad_op.encode();
    assert_eq!(
        sub.ioctl(1, 0, SBXEXT_IOC_ISSUE_CONSUME, &mut bad_op_buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(1, 0, SBXEXT_IOC_ISSUE_CONSUME, &mut [0u8; 39]),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(1, 0, 0xDEAD_BEEF, &mut bad_op_buf),
        Err(Errno::Enotty)
    );
    assert_eq!(sub.denials_count(), 1);
}

#[test]
fn test_m170_05_tampered_hmac_and_unknown_token_id_consume_eperm() {
    let sub = SbxExtV33Subsystem::new();

    let mut issue_buf =
        SbxExtTokenWire::new_issue(SBX_EXT_CLASS_POSIX_SHM_SEM, 0, 0, 0x55AA_1705).encode();
    sub.ioctl(1, 0, SBXEXT_IOC_ISSUE_CONSUME, &mut issue_buf).unwrap();
    let issued = SbxExtTokenWire::decode(&issue_buf).unwrap();
    let token_id = issued.resource_hash_or_token_id;
    let valid_hmac = issued.hmac_tag;

    // 1-bit flipped HMAC tag MUST fail constant-time MAC verification with `Eperm` & increment `denials`.
    let mut tampered = SbxExtTokenWire::new_consume(token_id, valid_hmac ^ 1).encode();
    assert_eq!(
        sub.ioctl(777, 501, SBXEXT_IOC_ISSUE_CONSUME, &mut tampered),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.denials_count(), 1);
    assert_eq!(sub.tokens_consumed_count(), 0);

    // Unknown token_id MUST fail with `Eperm` & increment `denials`.
    let mut missing = SbxExtTokenWire::new_consume(token_id + 999, valid_hmac).encode();
    assert_eq!(
        sub.ioctl(777, 501, SBXEXT_IOC_ISSUE_CONSUME, &mut missing),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.denials_count(), 2);

    // Untampered HMAC tag succeeds cleanly.
    let mut good = SbxExtTokenWire::new_consume(token_id, valid_hmac).encode();
    assert_eq!(
        sub.ioctl(777, 501, SBXEXT_IOC_ISSUE_CONSUME, &mut good),
        Ok(SBX_EXT_TOKEN_WIRE_LEN)
    );
    assert_eq!(sub.tokens_consumed_count(), 1);
}

#[test]
fn test_m170_06_pid_bound_token_enforces_caller_pid_and_blocks_target_pid_spoofing() {
    let sub = SbxExtV33Subsystem::new();
    let designated_pid = 17060u32;
    let attacker_pid = 17061u32;

    let mut issue_buf = SbxExtTokenWire::new_issue(
        SBX_EXT_CLASS_MACH_BOOTSTRAP,
        designated_pid,
        SBX_TOKEN_FLAG_PID_BOUND,
        0xBEEF_1706,
    )
    .encode();
    sub.ioctl(1, 0, SBXEXT_IOC_ISSUE_CONSUME, &mut issue_buf).unwrap();
    let issued = SbxExtTokenWire::decode(&issue_buf).unwrap();
    let (token_id, hmac_tag) = (issued.resource_hash_or_token_id, issued.hmac_tag);

    // Wrong caller PID cannot consume even if it attempts to spoof `wire.target_pid = designated_pid`!
    let mut spoof_req = SbxExtTokenWire::new_consume(token_id, hmac_tag);
    spoof_req.target_pid = designated_pid;
    let mut spoof_buf = spoof_req.encode();
    assert_eq!(
        sub.ioctl(attacker_pid, 501, SBXEXT_IOC_ISSUE_CONSUME, &mut spoof_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.denials_count(), 1);
    assert_eq!(sub.tokens_consumed_count(), 0);

    // Exact bound `designated_pid` succeeds.
    let mut valid_buf = SbxExtTokenWire::new_consume(token_id, hmac_tag).encode();
    assert_eq!(
        sub.ioctl(designated_pid, 501, SBXEXT_IOC_ISSUE_CONSUME, &mut valid_buf),
        Ok(SBX_EXT_TOKEN_WIRE_LEN)
    );
    let out = SbxExtTokenWire::decode(&valid_buf).unwrap();
    assert_eq!((out.out_consumed_ok, sub.tokens_consumed_count()), (1, 1));
}

#[test]
fn test_m170_07_one_shot_token_allows_first_consume_and_rejects_replay_eperm() {
    let sub = SbxExtV33Subsystem::new();
    let target_pid = 17070u32;

    let mut issue_buf = SbxExtTokenWire::new_issue(
        SBX_EXT_CLASS_NET_BIND,
        target_pid,
        SBX_TOKEN_FLAG_PID_BOUND | SBX_TOKEN_FLAG_ONE_SHOT,
        0x8080_1707,
    )
    .encode();
    sub.ioctl(1, 0, SBXEXT_IOC_ISSUE_CONSUME, &mut issue_buf).unwrap();
    let issued = SbxExtTokenWire::decode(&issue_buf).unwrap();
    let (token_id, hmac_tag) = (issued.resource_hash_or_token_id, issued.hmac_tag);

    // First consume by `target_pid` succeeds (`out_consumed_ok = 1`).
    let mut first_buf = SbxExtTokenWire::new_consume(token_id, hmac_tag).encode();
    assert_eq!(
        sub.ioctl(target_pid, 501, SBXEXT_IOC_ISSUE_CONSUME, &mut first_buf),
        Ok(SBX_EXT_TOKEN_WIRE_LEN)
    );
    assert_eq!(SbxExtTokenWire::decode(&first_buf).unwrap().out_consumed_ok, 1);

    // Replay of `ONE_SHOT` token is rejected with `Eperm` and increments `denials`.
    let mut replay_buf = SbxExtTokenWire::new_consume(token_id, hmac_tag).encode();
    assert_eq!(
        sub.ioctl(target_pid, 501, SBXEXT_IOC_ISSUE_CONSUME, &mut replay_buf),
        Err(Errno::Eperm)
    );
    assert_eq!((sub.tokens_consumed_count(), sub.denials_count()), (1, 1));
}
