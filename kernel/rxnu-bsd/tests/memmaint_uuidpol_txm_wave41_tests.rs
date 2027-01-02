#![forbid(unsafe_code)]

use rxnu_bsd::memmaint_uuidpol_txm_darwin25::*;

#[test]
fn memorystatus_pressure_transitions_are_edge_triggered() {
    let mut n = MemorystatusNotifier::default();
    assert_eq!(n.current_level(), VmPressureLevel::Normal);
    assert_eq!(n.update_level(VmPressureLevel::Normal), None);
    assert_eq!(n.update_level(VmPressureLevel::Warning), Some(MEMORYSTATUS_NOTE_PRESSURE_WARN));
    assert_eq!(n.update_level(VmPressureLevel::Warning), None);
    assert_eq!(n.update_level(VmPressureLevel::Critical), Some(MEMORYSTATUS_NOTE_PRESSURE_CRITICAL));
    assert!(n.emit_event(MEMORYSTATUS_NOTE_JETSAM_SNAPSHOT) == false); // not subscribed
    assert_eq!(n.update_level(VmPressureLevel::Normal), Some(MEMORYSTATUS_NOTE_PRESSURE_NORMAL));

    let events = n.drain_events();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0], (MEMORYSTATUS_NOTE_PRESSURE_WARN, VmPressureLevel::Warning));
    assert_eq!(events[1], (MEMORYSTATUS_NOTE_PRESSURE_CRITICAL, VmPressureLevel::Critical));
    assert_eq!(events[2], (MEMORYSTATUS_NOTE_PRESSURE_NORMAL, VmPressureLevel::Normal));
}

#[test]
fn memory_maintenance_darkboot_and_pfn_quarantine_dedup() {
    let mut m = MemoryMaintenanceState::new();
    assert_eq!(m.darkboot_mode(), MEMORY_MAINTENANCE_DARK_BOOT_UNSET);
    assert!(m.set_darkboot(MEMORY_MAINTENANCE_DARK_BOOT_SET_PERSISTENT).is_ok());
    assert_eq!(m.darkboot_mode(), MEMORY_MAINTENANCE_DARK_BOOT_SET_PERSISTENT);
    assert!(m.is_nvram_persisted());
    assert!(m.set_darkboot(99).is_err());
    assert!(m.set_darkboot(MEMORY_MAINTENANCE_DARK_BOOT_UNSET).is_ok());
    assert!(!m.is_nvram_persisted());

    assert!(m.retire_pfn(0x10_000));
    assert!(!m.retire_pfn(0x10_000)); // duplicate
    assert!(m.retire_pfn(0x10_001));
    assert!(m.is_pfn_retired(0x10_000));
    assert!(!m.is_pfn_retired(0x10_002));
    assert_eq!(m.retired_count(), 2);
}

#[test]
fn mman_private_flag_validation_rules() {
    assert_eq!(validate_private_mmap(PROT_READ | PROT_WRITE, MAP_TPRO | MAP_UNIX03), Ok(()));
    assert_eq!(validate_private_mmap(PROT_READ, MAP_RESILIENT_CODESIGN | MAP_RESILIENT_MEDIA), Ok(()));
    assert_eq!(validate_private_mmap(PROT_READ | PROT_EXEC, MAP_RESILIENT_CODESIGN), Err(MmanError::ResilientCodesignExecConflict));
    assert_eq!(validate_private_mmap(PROT_READ | PROT_EXEC, MAP_TPRO), Err(MmanError::TproExecForbidden));
    assert_eq!(validate_private_mmap(0x80, 0), Err(MmanError::InvalidProtection));
    assert_eq!(validate_private_mmap(PROT_READ, 0x1000_0000), Err(MmanError::InvalidFlags));
    assert_eq!(MADV_PAGEOUT, 10);
    assert_eq!(MADV_ZERO, 11);
    assert_eq!(MADV_ZERO_WIRED_PAGES, 6);
}

#[test]
fn proc_uuid_policy_add_remove_clear_bitmask_merging() {
    let mut table = ProcUuidPolicyTable::new();
    let u1 = [1u8; 16];
    let u2 = [2u8; 16];

    assert_eq!(table.apply(PROC_UUID_POLICY_OPERATION_ADD, [0u8; 16], PROC_UUID_NO_CELLULAR), Err(UuidPolicyError::ZeroUuid));
    assert_eq!(table.apply(PROC_UUID_POLICY_OPERATION_ADD, u1, PROC_UUID_NO_CELLULAR), Ok(()));
    assert_eq!(table.apply(PROC_UUID_POLICY_OPERATION_ADD, u1, PROC_UUID_NECP_APP_POLICY), Ok(()));
    assert_eq!(table.lookup(&u1), Ok(PROC_UUID_NO_CELLULAR | PROC_UUID_NECP_APP_POLICY));

    assert_eq!(table.apply(PROC_UUID_POLICY_OPERATION_ADD, u2, PROC_UUID_NO_CELLULAR | PROC_UUID_ALT_DYLD_POLICY), Ok(()));
    assert_eq!(table.apply(PROC_UUID_POLICY_OPERATION_REMOVE, u1, PROC_UUID_NO_CELLULAR), Ok(()));
    assert_eq!(table.lookup(&u1), Ok(PROC_UUID_NECP_APP_POLICY));

    // CLEAR removes specific bit across all entries and drops emptied entries.
    assert_eq!(table.apply(PROC_UUID_POLICY_OPERATION_CLEAR, [0u8; 16], PROC_UUID_NECP_APP_POLICY), Ok(()));
    assert_eq!(table.lookup(&u1), Err(UuidPolicyError::NotFound));
    assert_eq!(table.lookup(&u2), Ok(PROC_UUID_NO_CELLULAR | PROC_UUID_ALT_DYLD_POLICY));
    assert_eq!(table.len(), 1);
    assert!(table.gencount() >= 5);
}

#[test]
fn resource_private_iopol_scope_validation() {
    assert!(validate_iopol_scope(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK));
    assert!(validate_iopol_scope(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS));
    assert!(validate_iopol_scope(IOPOL_SCOPE_THREAD, IOPOL_TYPE_DISK));
    assert!(validate_iopol_scope(IOPOL_SCOPE_THREAD, IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES));
    assert!(!validate_iopol_scope(IOPOL_SCOPE_THREAD, IOPOL_TYPE_VFS_IGNORE_PERMISSIONS));
    assert!(validate_iopol_scope(IOPOL_SCOPE_DARWIN_BG, IOPOL_TYPE_DISK));
    assert!(!validate_iopol_scope(IOPOL_SCOPE_DARWIN_BG, IOPOL_TYPE_VFS_ATIME_UPDATES));
    assert!(!validate_iopol_scope(IOPOL_SCOPE_PROCESS, 99));
}

#[test]
fn trustcache_load_unload_and_txm_verdicts() {
    let mut rt = TrustCacheTxmRuntime::new();
    let static_uuid = [0xAA; 16];
    let load_uuid = [0xBB; 16];
    let h_static = [0x11; 20];
    let h_load = [0x22; 20];
    let h_unknown = [0x33; 20];

    assert!(rt.load_module(static_uuid, TrustCacheType::Static, &[h_static]));
    assert!(!rt.load_module(static_uuid, TrustCacheType::Static, &[h_static]));
    assert!(rt.load_module(load_uuid, TrustCacheType::Loadable, &[h_load]));

    assert_eq!(rt.evaluate_exec(&h_static, false), TxmVerdict::AllowPlatformBinary);
    assert_eq!(rt.evaluate_exec(&h_load, false), TxmVerdict::AllowTrustCache);
    assert_eq!(rt.evaluate_exec(&h_unknown, false), TxmVerdict::DenyUntrusted);
    assert_eq!(rt.evaluate_exec(&h_unknown, true), TxmVerdict::AllowJitEntitled);

    // Static trust caches cannot be unloaded; loadable ones are tombstoned.
    assert!(!rt.unload_module(&static_uuid));
    assert!(rt.unload_module(&load_uuid));
    assert_eq!(rt.evaluate_exec(&h_load, false), TxmVerdict::DenyUntrusted);
}

#[test]
fn txm_region_transfer_and_reclaim() {
    let mut rt = TrustCacheTxmRuntime::new();
    assert!(!rt.txm_transfer_region(0x1001, 0x1000)); // unaligned
    assert!(!rt.txm_transfer_region(0x2000, 0)); // zero size
    assert!(rt.txm_transfer_region(0x2000, 0x4000));
    assert!(!rt.txm_transfer_region(0x2000, 0x4000)); // duplicate
    assert!(rt.txm_reclaim_region(0x2000));
    assert!(!rt.txm_reclaim_region(0x2000));
}
