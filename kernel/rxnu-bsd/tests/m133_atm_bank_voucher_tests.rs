//! Stage M133 (`v25.3.0`, Phase XXVII) — External Host Integration Tests for Darwin `ATM`
//! (`aid_t` Distributed Activity Trace) & `Bank` Cross-Process Voucher Importance / Resource
//! Charge Ledger (`MIG 5400..5403`, `MACH_VOUCHER_ATTR_KEY_ATM` / `IMPORTANCE` / `BANK`,
//! `AtmBankCtlWire` 24B `sysctl [1, 214]` Codec, Originator-vs-Daemon CPU Charge-Back,
//! `MACH_SEND_IMPORTANCE` Adaptive Boost Donation/Drop, and `on_process_exit` Reclamation).

#![forbid(unsafe_code)]

use rxnu_bsd::atm_bank_voucher::*;
use rxnu_bsd::errno::Errno;

#[test]
fn test_m133_01_atm_bank_voucher_constants_and_mig_identifiers() {
    assert_eq!(KERN_ATM_BANK_VOUCHER_SUMMARY_OID, 214);
    assert_eq!(CTL_KERN_ATM_BANK_VOUCHER_SUMMARY, 214);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_NONE, 0);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_ATM, 1);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_IMPORTANCE, 2);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_BANK, 3);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_PTHPRIORITY, 4);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_USER_DATA, 7);
    assert_eq!(MACH_VOUCHER_ATTR_KEY_ALL, u32::MAX);
    assert_eq!(
        (
            MIG_MACH_VOUCHER_SUBSYSTEM_BASE,
            MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT,
            MIG_MACH_VOUCHER_EXTRACT_ATTR_RECIPE,
            MIG_MACH_VOUCHER_EXTRACT_ALL_ATTR_RECIPES,
            MIG_MACH_VOUCHER_ATTR_CONTROL,
        ),
        (5400, 5400, 5401, 5402, 5403)
    );
    assert_eq!((ATM_SUBAID_MIN_COUNT, ATM_SUBAID_MAX_COUNT, ATM_INITIAL_AID), (1, 64, 0x1000));
    assert_eq!((BANK_INITIAL_VOUCHER_ID, MACH_SEND_IMPORTANCE, ATM_BANK_CTL_WIRE_LEN), (1, 0x0008_0000, 24));
    assert_eq!(
        (
            ATMBANK_OP_CREATE_ACTIVITY,
            ATMBANK_OP_CREATE_MERCHANT_VOUCHER,
            ATMBANK_OP_DONATE_IMPORTANCE_AND_CHARGE,
            ATMBANK_OP_DROP_BOOST_AND_CLOSE,
        ),
        (1, 2, 3, 4)
    );
}

#[test]
fn test_m133_02_atm_bank_ctl_wire_24b_codec_and_bank_account_tuple() {
    assert_eq!(AtmBankCtlWire::WIRE_LEN, 24);
    let wire = AtmBankCtlWire::new(
        ATMBANK_OP_DONATE_IMPORTANCE_AND_CHARGE,
        7,
        13302,
        0xCAFE_BABE,
        0x0000_0003,
        0x99,
    );
    let raw = wire.encode();
    assert_eq!(raw.len(), 24);
    assert_eq!(AtmBankCtlWire::decode(&raw), Some(wire));
    assert_eq!(
        AtmBankCtlWire::decode(&AtmBankCtlWire::default().encode()),
        Some(AtmBankCtlWire::default())
    );
    assert_eq!(AtmBankCtlWire::decode(&raw[..23]), None);
    assert_eq!(AtmBankCtlWire::decode(&[]), None);

    let tuple = BankAccountTuple::new(3, 1001, 2002, 501, 750_000);
    assert_eq!(
        (tuple.voucher_id, tuple.originator_pid, tuple.proximate_pid, tuple.persona_id, tuple.billed_cpu_ns),
        (3, 1001, 2002, 501, 750_000)
    );
}

#[test]
fn test_m133_03_create_and_close_atm_activity_bounds_and_ownership() {
    let sub = AtmBankVoucherSubsystem::new();
    let (pid_a, pid_b) = (13303u32, 13304u32);

    assert_eq!(sub.create_atm_activity_raw(pid_a, 0), Err(Errno::Einval));
    assert_eq!(sub.create_atm_activity_raw(pid_a, ATM_SUBAID_MAX_COUNT + 1), Err(Errno::Einval));
    assert_eq!(sub.active_activities_count(), 0);

    let aid1 = sub.create_atm_activity_raw(pid_a, 1).unwrap();
    let aid2 = sub.create_atm_activity_raw(pid_b, ATM_SUBAID_MAX_COUNT).unwrap();
    assert_eq!((aid1, aid2), (ATM_INITIAL_AID, ATM_INITIAL_AID + 1));
    assert_eq!(sub.inspect_atm_activity(aid1), Some((pid_a, 1)));
    assert_eq!(sub.inspect_atm_activity(aid2), Some((pid_b, 64)));
    assert_eq!((sub.active_activities_count(), sub.atm_activities_created_count()), (2, 2));

    // Non-owner PID cannot close `aid1`; missing `aid` returns `Enoent`.
    assert_eq!(sub.close_atm_activity_raw(pid_b, aid1), Err(Errno::Enoent));
    assert_eq!(sub.close_atm_activity_raw(pid_a, 0xDEAD_BEEF), Err(Errno::Enoent));
    assert_eq!(sub.active_activities_count(), 2);

    assert_eq!(sub.close_atm_activity_raw(pid_a, aid1), Ok(()));
    assert_eq!(sub.inspect_atm_activity(aid1), None);
    assert_eq!(sub.close_atm_activity_raw(pid_a, aid1), Err(Errno::Enoent));
    assert_eq!((sub.active_activities_count(), sub.atm_activities_created_count()), (1, 2));
}

#[test]
fn test_m133_04_create_and_inspect_bank_voucher_validation() {
    let sub = AtmBankVoucherSubsystem::new();
    let (orig_pid, prox_pid, persona_id) = (13310u32, 13320u32, 501u32);

    assert_eq!(sub.create_bank_voucher_raw(0, prox_pid, persona_id, 0x1000), Err(Errno::Einval));
    assert_eq!(sub.create_bank_voucher_raw(orig_pid, 0, persona_id, 0x1000), Err(Errno::Einval));
    assert_eq!(sub.inspect_bank_voucher(1), None);

    let aid = sub.create_atm_activity_raw(orig_pid, 8).unwrap();
    let v1 = sub.create_bank_voucher_raw(orig_pid, prox_pid, persona_id, aid).unwrap();
    let v2 = sub.create_bank_voucher_raw(orig_pid + 1, prox_pid + 1, 0, aid).unwrap();
    assert_eq!((v1, v2), (BANK_INITIAL_VOUCHER_ID, BANK_INITIAL_VOUCHER_ID + 1));
    assert_eq!(
        sub.inspect_bank_voucher(v1),
        Some(BankAccountTuple::new(v1, orig_pid, prox_pid, persona_id, 0))
    );
    assert_eq!(sub.voucher_activity_id(v1), Some(aid));
    assert_eq!((sub.active_bank_vouchers_count(), sub.bank_vouchers_created_count()), (2, 2));
}

#[test]
fn test_m133_05_donate_importance_and_charge_bills_originator_not_daemon() {
    let sub = AtmBankVoucherSubsystem::new();
    let (originator_pid, daemon_pid, persona_id) = (13330u32, 13331u32, 777u32);

    let aid = sub.create_atm_activity_raw(originator_pid, 4).unwrap();
    let vid = sub.create_bank_voucher_raw(originator_pid, daemon_pid, persona_id, aid).unwrap();

    // Missing voucher -> `Enoent`; zero `daemon_pid` -> `Einval`.
    assert_eq!(sub.donate_importance_and_charge_raw(999, daemon_pid, 10_000), Err(Errno::Enoent));
    assert_eq!(sub.donate_importance_and_charge_raw(vid, 0, 10_000), Err(Errno::Einval));

    // Two XPC message donations: CPU charge bills `originator_pid` (NOT `daemon_pid`),
    // while adaptive importance boost credits `daemon_pid` (NOT `originator_pid`).
    assert_eq!(sub.donate_importance_and_charge_raw(vid, daemon_pid, 250_000), Ok((1, 250_000)));
    assert_eq!(sub.donate_importance_and_charge_raw(vid, daemon_pid, 750_000), Ok((2, 1_000_000)));

    assert_eq!(sub.billed_cpu_ns_for_originator(originator_pid), 1_000_000);
    assert_eq!(sub.billed_cpu_ns_for_originator(daemon_pid), 0);
    assert_eq!(sub.boost_count_for_pid(daemon_pid), 2);
    assert_eq!(sub.boost_count_for_pid(originator_pid), 0);
    assert_eq!(sub.boosted_daemons_count(), 1);
    assert_eq!(sub.importance_donations_count(), 2);
    assert_eq!(sub.billed_cpu_ns_total(), 1_000_000);
    assert_eq!(sub.inspect_bank_voucher(vid).unwrap().billed_cpu_ns, 1_000_000);
}

#[test]
fn test_m133_06_drop_importance_boost_reference_counting_and_underflow_guard() {
    let sub = AtmBankVoucherSubsystem::new();
    let (originator_pid, daemon_pid) = (13340u32, 13341u32);

    assert_eq!(sub.drop_importance_boost_raw(daemon_pid), Err(Errno::Einval));

    let vid = sub.create_bank_voucher_raw(originator_pid, daemon_pid, 1, 0x1000).unwrap();
    sub.donate_importance_and_charge_raw(vid, daemon_pid, 100_000).unwrap();
    sub.donate_importance_and_charge_raw(vid, daemon_pid, 200_000).unwrap();
    assert_eq!((sub.boost_count_for_pid(daemon_pid), sub.boosted_daemons_count()), (2, 1));

    assert_eq!(sub.drop_importance_boost_raw(daemon_pid), Ok(1));
    assert_eq!((sub.boost_count_for_pid(daemon_pid), sub.boosted_daemons_count()), (1, 1));

    assert_eq!(sub.drop_importance_boost_raw(daemon_pid), Ok(0));
    assert_eq!((sub.boost_count_for_pid(daemon_pid), sub.boosted_daemons_count()), (0, 0));
    assert_eq!(sub.drop_importance_boost_raw(daemon_pid), Err(Errno::Einval));
    assert_eq!(sub.importance_drops_count(), 2);
    // Dropping adaptive boost preserves cumulative CPU ledger billing on `originator_pid`.
    assert_eq!(sub.billed_cpu_ns_for_originator(originator_pid), 300_000);
}

#[test]
fn test_m133_07_apply_sysctl_ctl_wire_end_to_end_dispatch() {
    let sub = AtmBankVoucherSubsystem::new();
    let (orig_pid, daemon_pid) = (13350u32, 13351u32);

    assert_eq!(sub.apply_sysctl_ctl_wire(orig_pid, &[0u8; 23]), Err(Errno::Einval));
    assert_eq!(
        sub.apply_sysctl_ctl_wire(orig_pid, &AtmBankCtlWire::new(99, 0, 0, 0, 0, 0).encode()),
        Err(Errno::Einval)
    );

    // 1. `ATMBANK_OP_CREATE_ACTIVITY` (`sub_aid_count = 6` -> `aid = 0x1000`)
    let w_act = AtmBankCtlWire::new(ATMBANK_OP_CREATE_ACTIVITY, 0, 6, 0, 0, 0);
    sub.apply_sysctl_ctl_wire(orig_pid, &w_act.encode()).unwrap();
    assert_eq!(sub.inspect_atm_activity(ATM_INITIAL_AID), Some((orig_pid, 6)));

    // 2. `ATMBANK_OP_CREATE_MERCHANT_VOUCHER` (`target_id = daemon_pid`, `persona = 501`, `aid = 0x1000`)
    let w_vch = AtmBankCtlWire::new(
        ATMBANK_OP_CREATE_MERCHANT_VOUCHER,
        daemon_pid,
        501,
        ATM_INITIAL_AID as u32,
        (ATM_INITIAL_AID >> 32) as u32,
        0,
    );
    sub.apply_sysctl_ctl_wire(orig_pid, &w_vch.encode()).unwrap();
    assert_eq!(
        sub.inspect_bank_voucher(1),
        Some(BankAccountTuple::new(1, orig_pid, daemon_pid, 501, 0))
    );

    // 3. `ATMBANK_OP_DONATE_IMPORTANCE_AND_CHARGE` (64-bit delta `0x1_0000_0500` ns)
    let cpu_delta: u64 = 0x0000_0001_0000_0500;
    let w_don = AtmBankCtlWire::new(
        ATMBANK_OP_DONATE_IMPORTANCE_AND_CHARGE,
        1,
        daemon_pid,
        cpu_delta as u32,
        (cpu_delta >> 32) as u32,
        0,
    );
    sub.apply_sysctl_ctl_wire(orig_pid, &w_don.encode()).unwrap();
    assert_eq!(sub.billed_cpu_ns_for_originator(orig_pid), cpu_delta);
    assert_eq!(sub.billed_cpu_ns_for_originator(daemon_pid), 0);
    assert_eq!(sub.boost_count_for_pid(daemon_pid), 1);

    // 4. `ATMBANK_OP_DROP_BOOST_AND_CLOSE` drops boost on `daemon_pid` and closes `0x1000`.
    let w_drop = AtmBankCtlWire::new(
        ATMBANK_OP_DROP_BOOST_AND_CLOSE,
        daemon_pid,
        ATM_INITIAL_AID as u32,
        (ATM_INITIAL_AID >> 32) as u32,
        0,
        0,
    );
    sub.apply_sysctl_ctl_wire(orig_pid, &w_drop.encode()).unwrap();
    assert_eq!(sub.boost_count_for_pid(daemon_pid), 0);
    assert_eq!(sub.inspect_atm_activity(ATM_INITIAL_AID), None);
    assert_eq!(sub.apply_sysctl_ctl_wire(orig_pid, &w_drop.encode()), Err(Errno::Einval));
}

#[test]
fn test_m133_08_on_process_exit_reclaims_activities_vouchers_boosts_and_ledgers() {
    let sub = AtmBankVoucherSubsystem::new();
    let (pid_exit, pid_keep, daemon_keep) = (13380u32, 13381u32, 13382u32);

    let aid_e = sub.create_atm_activity_raw(pid_exit, 2).unwrap();
    let aid_k = sub.create_atm_activity_raw(pid_keep, 4).unwrap();
    let v_orig_e = sub.create_bank_voucher_raw(pid_exit, daemon_keep, 10, aid_e).unwrap();
    let v_prox_e = sub.create_bank_voucher_raw(pid_keep, pid_exit, 10, aid_k).unwrap();
    let v_keep = sub.create_bank_voucher_raw(pid_keep, daemon_keep, 20, aid_k).unwrap();

    sub.donate_importance_and_charge_raw(v_orig_e, pid_exit, 40_000).unwrap();
    sub.donate_importance_and_charge_raw(v_keep, daemon_keep, 60_000).unwrap();
    assert_eq!(
        (sub.active_activities_count(), sub.active_bank_vouchers_count(), sub.boosted_daemons_count()),
        (2, 3, 2)
    );

    sub.on_process_exit(pid_exit);

    assert_eq!(sub.inspect_atm_activity(aid_e), None);
    assert_eq!(sub.inspect_atm_activity(aid_k), Some((pid_keep, 4)));
    assert_eq!(sub.inspect_bank_voucher(v_orig_e), None);
    assert_eq!(sub.inspect_bank_voucher(v_prox_e), None);
    assert!(sub.inspect_bank_voucher(v_keep).is_some());
    assert_eq!(sub.boost_count_for_pid(pid_exit), 0);
    assert_eq!(sub.boost_count_for_pid(daemon_keep), 1);
    assert_eq!(sub.billed_cpu_ns_for_originator(pid_exit), 0);
    assert_eq!(sub.billed_cpu_ns_for_originator(pid_keep), 60_000);
}

#[test]
fn test_m133_09_format_summary_and_telemetry_summary_exact_output() {
    let sub = AtmBankVoucherSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_atm=0 bank_vouchers=0 boosted_pids=0 atm_created=0 vouchers_created=0 boost_donations=0 billed_cpu_ns=0"
    );

    let (orig_pid, daemon_pid) = (13390u32, 13391u32);
    let aid = sub.create_atm_activity_raw(orig_pid, 3).unwrap();
    let vid = sub.create_bank_voucher_raw(orig_pid, daemon_pid, 501, aid).unwrap();
    sub.donate_importance_and_charge_raw(vid, daemon_pid, 420_000).unwrap();

    let expected =
        "active_atm=1 bank_vouchers=1 boosted_pids=1 atm_created=1 vouchers_created=1 boost_donations=1 billed_cpu_ns=420000";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
