#![forbid(unsafe_code)]

use rxnu_mach::voucher_taskident_traptelem_mementry_darwin25::*;

#[test]
fn voucher_recipe_execution_and_content_addressed_dedup() {
    let table = IpcVoucherTable::new();
    let v1 = table
        .execute_recipes(&[
            IpcVoucherAttrRecipeData {
                key: MACH_VOUCHER_ATTR_KEY_BANK,
                command: MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
                previous_voucher: None,
                content: 0xDEAD_BEEF_1234_5678u64.to_le_bytes().to_vec(),
            },
            IpcVoucherAttrRecipeData {
                key: MACH_VOUCHER_ATTR_KEY_USER_DATA,
                command: MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
                previous_voucher: None,
                content: b"alpha".to_vec(),
            },
        ])
        .expect("v1 creation");

    let v2 = table
        .execute_recipes(&[
            IpcVoucherAttrRecipeData {
                key: MACH_VOUCHER_ATTR_KEY_USER_DATA,
                command: MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
                previous_voucher: None,
                content: b"alpha".to_vec(),
            },
            IpcVoucherAttrRecipeData {
                key: MACH_VOUCHER_ATTR_KEY_BANK,
                command: MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
                previous_voucher: None,
                content: 0xDEAD_BEEF_1234_5678u64.to_le_bytes().to_vec(),
            },
        ])
        .expect("v2 dedup");

    assert_eq!(v1, v2);
    assert_eq!(table.len(), 1);
    assert_eq!(table.lookup(v1).unwrap().refs, 2);
}

#[test]
fn voucher_copy_redeem_remove_and_release_lifecycle() {
    let table = IpcVoucherTable::new();
    let base = table
        .execute_recipes(&[
            IpcVoucherAttrRecipeData {
                key: MACH_VOUCHER_ATTR_KEY_ATM,
                command: MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
                previous_voucher: None,
                content: 42u64.to_le_bytes().to_vec(),
            },
            IpcVoucherAttrRecipeData {
                key: MACH_VOUCHER_ATTR_KEY_IMPORTANCE,
                command: MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
                previous_voucher: None,
                content: 99u64.to_le_bytes().to_vec(),
            },
        ])
        .unwrap();

    let derived = table
        .execute_recipes(&[
            IpcVoucherAttrRecipeData {
                key: MACH_VOUCHER_ATTR_KEY_ALL,
                command: MACH_VOUCHER_ATTR_COPY,
                previous_voucher: Some(base),
                content: Vec::new(),
            },
            IpcVoucherAttrRecipeData {
                key: MACH_VOUCHER_ATTR_KEY_IMPORTANCE,
                command: MACH_VOUCHER_ATTR_REMOVE,
                previous_voucher: None,
                content: Vec::new(),
            },
            IpcVoucherAttrRecipeData {
                key: MACH_VOUCHER_ATTR_KEY_ATM,
                command: MACH_VOUCHER_ATTR_REDEEM,
                previous_voucher: Some(base),
                content: b"redeem-salt".to_vec(),
            },
        ])
        .unwrap();

    assert_ne!(base, derived);
    let rec = table.lookup(derived).unwrap();
    assert!(!rec.attrs.contains_key(&MACH_VOUCHER_ATTR_KEY_IMPORTANCE));
    assert_ne!(rec.attrs[&MACH_VOUCHER_ATTR_KEY_ATM], 42);

    assert_eq!(table.release(base), Some(0));
    assert_eq!(table.release(derived), Some(0));
    assert!(table.is_empty());
}

#[test]
fn exception_policy_filters_hardened_and_contained_tasks() {
    assert_eq!(
        SET_EXCEPTION_ENTITLEMENT,
        "com.apple.private.set-exception-port"
    );
    assert!(!ipc_is_valid_exception_port(
        TaskTrustClass::Platform,
        false,
        ExceptionPortTargetKind::TaskOwned
    ));
    assert!(ipc_is_valid_exception_port(
        TaskTrustClass::Platform,
        true,
        ExceptionPortTargetKind::TaskOwned
    ));
    assert!(!ipc_exception_send_allowed(
        true,
        ExceptionPortTargetKind::InheritedExternal,
        true
    ));
    assert_eq!(
        evaluate_exception_policy(ExceptionPolicyInput {
            trust_class: TaskTrustClass::Contained,
            has_set_exception_entitlement: false,
            is_contained: true,
            is_fatal_exception: true,
            target_kind: ExceptionPortTargetKind::InheritedExternal,
            corpse_requested: true,
        }),
        ExceptionDeliveryDecision::DenyForceCorpse
    );
    assert_eq!(
        evaluate_exception_policy(ExceptionPolicyInput {
            trust_class: TaskTrustClass::HardenedThirdParty,
            has_set_exception_entitlement: false,
            is_contained: false,
            is_fatal_exception: true,
            target_kind: ExceptionPortTargetKind::TaskOwned,
            corpse_requested: false,
        }),
        ExceptionDeliveryDecision::DenyForceFatal
    );
    assert_eq!(
        evaluate_exception_policy(ExceptionPolicyInput {
            trust_class: TaskTrustClass::Platform,
            has_set_exception_entitlement: false,
            is_contained: false,
            is_fatal_exception: true,
            target_kind: ExceptionPortTargetKind::KernelCorpse,
            corpse_requested: true,
        }),
        ExceptionDeliveryDecision::AllowCorpseOnly
    );
}

#[test]
fn task_ident_token_prevents_pid_reuse_and_version_mismatch() {
    let reg = TaskIdentRegistry::new();
    let old_ident = ProcIdent { p_uniqueid: 1001, p_pid: 420, p_idversion: 1 };
    let new_ident = ProcIdent { p_uniqueid: 2002, p_pid: 420, p_idversion: 2 };
    reg.register(new_ident, 9002, false);

    let stale_token = TaskIdToken {
        ident: old_ident,
        port_name: 0x103,
        task_uniqueid: 9001,
        tidt_refs: 1,
    };
    assert_eq!(reg.verify_token(&stale_token), Err(TaskIdentError::PidReused));

    let wrong_ver = TaskIdToken {
        ident: ProcIdent { p_uniqueid: 2002, p_pid: 420, p_idversion: 1 },
        port_name: 0x103,
        task_uniqueid: 9002,
        tidt_refs: 1,
    };
    assert_eq!(reg.verify_token(&wrong_ver), Err(TaskIdentError::VersionMismatch));

    let valid = TaskIdToken {
        ident: new_ident,
        port_name: 0x103,
        task_uniqueid: 9002,
        tidt_refs: 1,
    };
    assert_eq!(reg.verify_token(&valid), Ok(9002));
}

#[test]
fn task_ident_token_corpse_uniqueid_check() {
    let reg = TaskIdentRegistry::new();
    let ident = ProcIdent { p_uniqueid: 3003, p_pid: 512, p_idversion: 7 };
    reg.register(ident, 7777, true);

    let bad_corpse = TaskIdToken {
        ident,
        port_name: 0x203,
        task_uniqueid: 8888,
        tidt_refs: 1,
    };
    assert_eq!(reg.verify_token(&bad_corpse), Err(TaskIdentError::CorpseMismatch));

    let ok_corpse = TaskIdToken {
        ident,
        port_name: 0x203,
        task_uniqueid: 7777,
        tidt_refs: 1,
    };
    assert_eq!(reg.verify_token(&ok_corpse), Ok(7777));
}

#[test]
fn trap_telemetry_ring_dedup_latency_filter_and_bt_cap() {
    let mut ring = TrapTelemetryRingBuffer::new(2, 100);
    let opts = TrapTelemetryOptions {
        telemetry_ca_event: TrapTelemetryCaEvent::Latency,
        report_once_per_site: true,
    };

    let low_lat = TrapTelemetryLatency {
        violation_cpi: 1,
        violation_freq: 1,
        violation_duration: 50,
        violation_threshold: 80,
        violation_payload: 0,
        violation_cpu_type: b'P',
    };
    assert!(!ring.report(TrapTelemetryType::LockTimeout, 1, opts, 0x1000, &[1, 2, 3], Some(low_lat)));
    assert_eq!(ring.filtered_count, 1);

    let long_bt: Vec<u64> = (0..32).collect();
    assert!(ring.report(TrapTelemetryType::KernelSoftError, 0, opts, 0x2000, &long_bt, None));
    assert!(!ring.report(TrapTelemetryType::KernelSoftError, 0, opts, 0x2000, &long_bt, None));
    assert_eq!(ring.deduped_count, 1);
    assert_eq!(ring.iter().next().unwrap().frames.len(), TRAP_TELEMETRY_BT_FRAMES);

    assert!(ring.report(TrapTelemetryType::MmioTimeout, 2, opts, 0x3000, &[9], None));
    assert!(ring.report(TrapTelemetryType::InterruptTimeout, 3, opts, 0x4000, &[8], None));
    assert_eq!(ring.len(), 2);
    assert_eq!(ring.dropped_overwritten, 1);
}

#[test]
fn resource_monitors_and_vm_named_entry_validation() {
    assert_eq!(
        evaluate_resource_monitor(MONITORS_CPU_USAGE, 50, 80, 100, K_RN_FATAL_LIMIT_FLAG),
        ResourceMonitorOutcome::WithinBudget
    );
    assert_eq!(
        evaluate_resource_monitor(MONITORS_MEM_USAGE, 85, 80, 100, K_RN_SOFT_LIMIT_FLAG),
        ResourceMonitorOutcome::SoftLimitNotify
    );
    assert_eq!(
        evaluate_resource_monitor(MONITORS_MEM_USAGE, 105, 80, 100, K_RN_HARD_LIMIT_FLAG),
        ResourceMonitorOutcome::HardLimitNotify
    );
    assert_eq!(
        evaluate_resource_monitor(MONITORS_CPU_USAGE, 120, 80, 100, K_RN_FATAL_LIMIT_FLAG),
        ResourceMonitorOutcome::FatalTerminate
    );

    let entry = VmNamedEntry {
        kind: NamedEntryKind::Share,
        offset: 4096,
        size: 8192,
        parent_size: 16384,
        protection: VM_PROT_READ | VM_PROT_WRITE,
        max_protection: VM_PROT_READ | VM_PROT_EXECUTE,
        is_copy_map_backed: false,
    };
    assert_eq!(validate_named_entry(&entry, 0, 4096, VM_PROT_READ), Ok(VM_PROT_READ));
    assert_eq!(
        validate_named_entry(&entry, 0, 4096, VM_PROT_WRITE),
        Err(VmNamedEntryError::ProtectionEscalation)
    );
    assert_eq!(
        validate_named_entry(&entry, 4096, 8192, VM_PROT_READ),
        Err(VmNamedEntryError::OutOfBounds)
    );

    let bad_submap = VmNamedEntry { kind: NamedEntryKind::Submap, is_copy_map_backed: true, ..entry };
    assert_eq!(
        validate_named_entry(&bad_submap, 0, 4096, VM_PROT_READ),
        Err(VmNamedEntryError::InvalidSubmapBacking)
    );
}
