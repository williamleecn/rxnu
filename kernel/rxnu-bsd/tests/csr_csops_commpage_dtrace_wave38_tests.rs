#![forbid(unsafe_code)]

use rxnu_bsd::csr_csops_commpage_dtrace_darwin25::*;

#[test]
fn csr_sip_check_and_effective_config() {
    assert_eq!(CSR_ALLOW_UNTRUSTED_KEXTS, 0x0001);
    assert_eq!(CSR_ALLOW_UNRESTRICTED_FS, 0x0002);
    assert_eq!(CSR_ALLOW_UNRESTRICTED_DTRACE, CSR_ALLOW_DESTRUCTIVE_DTRACE);
    assert_eq!(CSR_ALLOW_UNAUTHENTICATED_ROOT, 0x0800);
    assert_eq!(CSR_ALLOW_RESEARCH_GUESTS, 0x1000);
    assert_eq!(CSR_SYSCALL_CHECK, 0);
    assert_eq!(CSR_SYSCALL_GET_ACTIVE_CONFIG, 1);

    assert_eq!(csr_check(0, CSR_ALLOW_UNRESTRICTED_FS), Err(EPERM));
    assert_eq!(csr_check(CSR_DISABLE_FLAGS, CSR_ALLOW_TASK_FOR_PID), Ok(()));
    assert_eq!(csr_check(CSR_DISABLE_FLAGS, CSR_ALLOW_UNAUTHENTICATED_ROOT), Err(EPERM));
    assert_eq!(csr_check(CSR_VALID_FLAGS, 1 << 20), Err(EPERM));
    assert_eq!(
        csr_effective_config(CSR_VALID_FLAGS) & CSR_ALWAYS_ENFORCED_FLAGS,
        0
    );
}

#[test]
fn csops_sticky_flag_transitions() {
    let mut st = CsopsState::new(CS_VALID | CS_REQUIRE_LV, CS_VALIDATION_CATEGORY_DEVELOPER_ID, false);
    assert_eq!(st.apply_op(CS_OPS_STATUS, 0), Ok(CS_VALID | CS_REQUIRE_LV));
    assert_eq!(st.apply_op(CS_OPS_VALIDATION_CATEGORY, 0), Ok(CS_VALIDATION_CATEGORY_DEVELOPER_ID));

    // Cannot clear LV without entitlement.
    assert_eq!(st.apply_op(CS_OPS_CLEAR_LV, 0), Err(EPERM));
    st.has_clear_lv_entitlement = true;
    assert_eq!(st.apply_op(CS_OPS_CLEAR_LV, 0), Ok(CS_VALID));

    // Mark HARD and KILL (sticky); invalidating triggers CS_KILLED.
    st.apply_op(CS_OPS_MARKHARD, 0).unwrap();
    st.apply_op(CS_OPS_MARKKILL, 0).unwrap();
    let after = st.apply_op(CS_OPS_MARKINVALID, 0).unwrap();
    assert_eq!(after & CS_VALID, 0);
    assert_ne!(after & CS_KILLED, 0);
    assert_eq!(st.apply_op(CS_OPS_SET_STATUS, CS_VALID), Err(EPERM));
}

#[test]
fn csops_forced_lv_blocks_clear_even_with_entitlement() {
    let mut st = CsopsState::new(CS_VALID | CS_REQUIRE_LV | CS_FORCED_LV, CS_VALIDATION_CATEGORY_APP_STORE, true);
    assert_eq!(st.apply_op(CS_OPS_CLEAR_LV, 0), Err(EPERM));
    assert_eq!(st.apply_op(CS_OPS_CLEARPLATFORM, 0), Ok(CS_VALID | CS_REQUIRE_LV | CS_FORCED_LV));
}

#[test]
fn commpage64_populate_and_seqlock_time_math() {
    assert_eq!(COMM_PAGE64_BASE_ADDRESS, 0x0000_7fff_ffe0_0000);
    assert_eq!(OFF_COMM_PAGE_TIME_DATA_START, 0x050);
    assert_eq!(OFF_COMM_PAGE_END, 0xfff);

    let td = CommPageTimeData {
        nt_tsc_base: 1_000_000,
        nt_scale: 1u32 << 20, // 1:1 with shift 20
        nt_shift: 20,
        nt_ns_base: 500_000_000,
        nt_generation: 2,
        gtod_generation: 4,
        gtod_ns_base: 500_000_000,
        gtod_sec_base: 1_767_300_000,
    };
    let mut page = [0u8; COMM_PAGE64_AREA_LENGTH];
    populate_commpage64(&mut page, K_HAS_AES | K_HAS_AVX2_0, 8, 16 << 30, &td);

    assert_eq!(&page[0..10], b"commpage64");
    assert_eq!(u16::from_le_bytes([page[OFF_COMM_PAGE_VERSION], page[OFF_COMM_PAGE_VERSION + 1]]), COMM_PAGE_THIS_VERSION);
    assert_eq!(page[OFF_COMM_PAGE_ACTIVE_CPUS], 8);

    let read_back = CommPageTimeData::read_from_page(&page);
    assert_eq!(read_back, td);
    assert_eq!(read_back.mach_absolute_time_ns(1_000_000 + 2_500_000), Some(502_500_000));
    assert_eq!(read_back.gettimeofday(1_000_000 + 2_500_000), Some((1_767_300_000, 2_500)));
}

#[test]
fn commpage_seqlock_rejects_odd_generation() {
    let td = CommPageTimeData {
        nt_tsc_base: 0,
        nt_scale: 1,
        nt_shift: 0,
        nt_ns_base: 0,
        nt_generation: 3, // odd = writer in progress
        gtod_generation: 3,
        gtod_ns_base: 0,
        gtod_sec_base: 10,
    };
    assert_eq!(td.mach_absolute_time_ns(100), None);
    assert_eq!(td.gettimeofday(100), None);
}

#[test]
fn dtrace_constants_and_destructive_classification() {
    assert_eq!(DTRACEIOC, 0x2000_6400);
    assert_eq!(DTRACEIOC_PROVIDER, DTRACEIOC | 1);
    assert_eq!(DTRACEIOC_GO, DTRACEIOC | 12);
    assert_eq!(DTRACE_PROBESPEC_NONE, -1);
    assert_eq!(DTRACE_PROBESPEC_NAME, 3);
    assert!(!dtrace_act_is_destructive(DTRACEACT_DIFEXPR));
    assert!(dtrace_act_is_destructive(DTRACEACT_STOP));
    assert!(dtrace_act_is_destructive(DTRACEACT_PANIC));
}

#[test]
fn dif_verifier_rejects_bad_regs_and_backward_branch() {
    let bad_reg = [DifInstr::new(DIF_OP_MOV, DIF_DIR_NREGS, 0, 0), DifInstr::new(DIF_OP_RET, 0, 0, 0)];
    assert_eq!(verify_dif_program(&bad_reg, 0), Err(EINVAL));

    let back_branch = [
        DifInstr::new(DIF_OP_NOP, 0, 0, 0),
        DifInstr::new(DIF_OP_BA, 0, 0, 0),
        DifInstr::new(DIF_OP_RET, 0, 0, 0),
    ];
    assert_eq!(verify_dif_program(&back_branch, 0), Err(EINVAL));

    let no_ret = [DifInstr::new(DIF_OP_NOP, 0, 0, 0)];
    assert_eq!(verify_dif_program(&no_ret, 0), Err(EINVAL));
}

#[test]
fn dif_vm_executes_and_catches_divide_by_zero() {
    let prog = [
        DifInstr::new(DIF_OP_SETX, 0, 0, 1), // r1 = 40
        DifInstr::new(DIF_OP_SETX, 1, 0, 2), // r2 = 2
        DifInstr::new(DIF_OP_ADD, 1, 2, 3),  // r3 = 42
        DifInstr::new(DIF_OP_RET, 0, 0, 3),
    ];
    assert_eq!(exec_dif_program(&prog, &[40, 2]), Ok(42));

    let encoded = prog[0].encode();
    assert_eq!(DifInstr::decode(encoded), prog[0]);

    let div0 = [
        DifInstr::new(DIF_OP_SETX, 0, 0, 1),
        DifInstr::new(DIF_OP_UDIV, 1, 2, 3), // r2 == 0
        DifInstr::new(DIF_OP_RET, 0, 0, 3),
    ];
    assert_eq!(exec_dif_program(&div0, &[10]), Err(EINVAL));

    let spec = FasttrapProbeSpec::new(123, DTFTP_PROVIDER_USDT, DTFTP_ENTRY, 0x1000, 16);
    assert_eq!(spec.pid, 123);
    assert_eq!(FASTTRAPIOC_MAKEPROBE, DTRACEIOC | 1);
}
