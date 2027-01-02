#![forbid(unsafe_code)]

use rxnu_mach::bank_atm_arcade_darwin25::{
    ArcadeRegistry, ArcadeState, AtmManager, BankBillingDelta, BankLedgerManager, BankPersonaInfo,
    BankVoucherRecipe, ATM_ACTION_COLLECT, ATM_ACTION_DISCARD, ATM_ACTION_GETSUBAID,
    ATM_ACTION_LOGFAIL, ATM_ACTION_REGISTER, ATM_ACTION_UNREGISTER, ATM_ENABLE_LEGACY_LOGGING,
    ATM_FIND_MIN_SUB_AID, ATM_SUBAID32_MAX, ATM_TRACE_DISABLE, ATM_TRACE_OFF, BANK_ACCOUNT,
    BANK_ORIGINATOR_PID, BANK_ORIGINATOR_PROXIMATE_PID, BANK_PERSONA_ADOPT_ANY, BANK_PERSONA_ID,
    BANK_PERSONA_TOKEN, BANK_TASK, MACH_VOUCHER_ATTR_ATM_CREATE, MACH_VOUCHER_ATTR_ATM_NULL,
    MACH_VOUCHER_ATTR_ATM_REGISTER, MACH_VOUCHER_ATTR_BANK_CREATE,
    MACH_VOUCHER_ATTR_BANK_MODIFY_PERSONA, MACH_VOUCHER_ATTR_BANK_NULL,
    MACH_VOUCHER_BANK_CONTENT_SIZE, PROC_PERSONA_INFO_FLAG_ADOPTION_ALLOWED, SUB_AID_MAX,
};

#[test]
fn bank_voucher_recipe_wire_roundtrip() {
    assert_eq!(MACH_VOUCHER_ATTR_BANK_NULL, 601);
    assert_eq!(MACH_VOUCHER_ATTR_BANK_CREATE, 610);
    assert_eq!(MACH_VOUCHER_ATTR_BANK_MODIFY_PERSONA, 611);
    assert_eq!(MACH_VOUCHER_BANK_CONTENT_SIZE, 500);
    assert_eq!(BANK_ORIGINATOR_PID, 0x1);
    assert_eq!(BANK_PERSONA_TOKEN, 0x2);
    assert_eq!(BANK_PERSONA_ID, 0x3);
    assert_eq!(BANK_PERSONA_ADOPT_ANY, 0x4);
    assert_eq!(BANK_ORIGINATOR_PROXIMATE_PID, 0x5);
    assert_eq!(BANK_TASK, 0);
    assert_eq!(BANK_ACCOUNT, 1);

    let recipe = BankVoucherRecipe {
        command: MACH_VOUCHER_ATTR_BANK_CREATE,
        action: BANK_PERSONA_ID,
        persona_id: 1001,
        unique_pid: 0xDEAD_BEEF_0042,
    };
    let wire = recipe.encode();
    assert_eq!(BankVoucherRecipe::decode(&wire), Some(recipe));
    assert_eq!(BankVoucherRecipe::decode(&wire[..4]), None);
    let mut bad = wire;
    bad[0..4].copy_from_slice(&999u32.to_le_bytes());
    assert_eq!(BankVoucherRecipe::decode(&bad), None);
}

#[test]
fn bank_ledger_charge_settle_and_persona_modify() {
    let mut mgr = BankLedgerManager::new();
    let p1 = BankPersonaInfo {
        unique_pid: 10,
        pid: 100,
        flags: 0,
        pidversion: 1,
        persona_id: 500,
        uid: 501,
        gid: 20,
    };
    let acct = mgr.create_account(1, 2, 10, 3, p1);
    assert!(mgr.charge(acct, BankBillingDelta { cpu_time_mach: 2500, energy_nj: 900 }));
    assert!(mgr.charge(acct, BankBillingDelta { cpu_time_mach: 500, energy_nj: 100 }));
    assert_eq!(
        mgr.account(acct).unwrap().unsettled(),
        BankBillingDelta { cpu_time_mach: 3000, energy_nj: 1000 }
    );
    assert_eq!(
        mgr.settle(acct),
        Some(BankBillingDelta { cpu_time_mach: 3000, energy_nj: 1000 })
    );
    assert_eq!(
        mgr.task_billed_total(10),
        BankBillingDelta { cpu_time_mach: 3000, energy_nj: 1000 }
    );

    let p2_denied = BankPersonaInfo { persona_id: 999, flags: 0, ..p1 };
    assert!(!mgr.modify_persona(acct, p2_denied, false));
    assert!(mgr.modify_persona(acct, p2_denied, true));
    let p3_allowed = BankPersonaInfo {
        persona_id: 777,
        flags: PROC_PERSONA_INFO_FLAG_ADOPTION_ALLOWED,
        ..p1
    };
    assert!(mgr.modify_persona(acct, p3_allowed, false));
    assert_eq!(mgr.account(acct).unwrap().persona.persona_id, 777);
}

#[test]
fn atm_constants_and_trace_disable() {
    assert_eq!(MACH_VOUCHER_ATTR_ATM_NULL, 501);
    assert_eq!(MACH_VOUCHER_ATTR_ATM_CREATE, 510);
    assert_eq!(MACH_VOUCHER_ATTR_ATM_REGISTER, 511);
    assert_eq!(ATM_ACTION_DISCARD, 0x1);
    assert_eq!(ATM_ACTION_COLLECT, 0x2);
    assert_eq!(ATM_ACTION_LOGFAIL, 0x3);
    assert_eq!(ATM_FIND_MIN_SUB_AID, 0x4);
    assert_eq!(ATM_ACTION_UNREGISTER, 0x5);
    assert_eq!(ATM_ACTION_REGISTER, 0x6);
    assert_eq!(ATM_ACTION_GETSUBAID, 0x7);
    assert_eq!(SUB_AID_MAX, u64::MAX);
    assert_eq!(ATM_SUBAID32_MAX, u32::MAX);
    assert_eq!(ATM_TRACE_DISABLE, 0x0100);
    assert_eq!(ATM_TRACE_OFF, 0x0400);
    assert_eq!(ATM_ENABLE_LEGACY_LOGGING, 0x2000_0000);

    let mut atm = AtmManager::new();
    atm.set_trace_mode(ATM_TRACE_DISABLE);
    assert!(atm.trace_disabled());
    assert_eq!(atm.execute_voucher_cmd(MACH_VOUCHER_ATTR_ATM_CREATE, 0x11), None);
}

#[test]
fn atm_voucher_lifecycle_and_min_subaid() {
    let mut atm = AtmManager::new();
    assert_eq!(atm.min_active_subaid(), SUB_AID_MAX);
    assert_eq!(atm.register_mailbox(42, 0x4000), ATM_ACTION_REGISTER);

    let v1 = atm.execute_voucher_cmd(MACH_VOUCHER_ATTR_ATM_CREATE, 0xAA).unwrap();
    let v2 = atm.execute_voucher_cmd(MACH_VOUCHER_ATTR_ATM_CREATE, 0xBB).unwrap();
    assert_eq!(v1.subaid, 1);
    assert_eq!(v2.subaid, 2);
    assert_eq!(atm.min_active_subaid(), 1);
    assert_eq!(atm.execute_voucher_cmd(MACH_VOUCHER_ATTR_ATM_NULL, 0), None);
    assert_eq!(atm.execute_voucher_cmd(MACH_VOUCHER_ATTR_ATM_REGISTER, v1.aid), Some(v1));

    assert!(atm.discard_voucher(v1.aid));
    assert_eq!(atm.min_active_subaid(), 2);
    assert!(atm.unregister_mailbox(42));
}

#[test]
fn arcade_registration_port_mapping_and_upcall() {
    let mut reg = ArcadeRegistry::new();
    let id = reg.register(77, 0x303, "/Applications/Demo.app/Contents/MacOS/Demo");
    assert_eq!(reg.from_port(0x303), Some(id));
    assert_eq!(reg.to_port(id), Some(0x303));
    assert_eq!(reg.active_ids(), vec![id]);

    assert!(reg.trigger_upcall(id));
    assert_eq!(reg.get(id).unwrap().pending_upcalls, 1);
}

#[test]
fn arcade_invalidation_blocks_upcalls() {
    let mut reg = ArcadeRegistry::new();
    let id = reg.register(88, 0x403, "/Applications/Game.app/Contents/MacOS/Game");
    assert!(reg.invalidate(id));
    assert_eq!(reg.get(id).unwrap().state, ArcadeState::Invalidated);
    assert!(!reg.trigger_upcall(id));
    assert!(reg.active_ids().is_empty());
}

#[test]
fn arcade_refcount_retain_and_release_cleanup() {
    let mut reg = ArcadeRegistry::new();
    let id = reg.register(99, 0x503, "/usr/libexec/arcade_test");
    assert_eq!(reg.retain(id), Some(2));
    assert!(reg.release(id));
    assert!(reg.get(id).is_some());
    assert!(reg.release(id));
    assert!(reg.get(id).is_none());
    assert_eq!(reg.from_port(0x503), None);
}
