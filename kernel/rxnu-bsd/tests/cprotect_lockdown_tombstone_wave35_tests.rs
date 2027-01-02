#![forbid(unsafe_code)]

use rxnu_bsd::cprotect_lockdown_tombstone_darwin25::*;

#[test]
fn cprotect_constants_and_keybag_transitions() {
    assert_eq!(PROTECTION_CLASS_DIR_NONE, 0);
    assert_eq!(PROTECTION_CLASS_A, 1);
    assert_eq!(PROTECTION_CLASS_B, 2);
    assert_eq!(PROTECTION_CLASS_C, 3);
    assert_eq!(PROTECTION_CLASS_D, 4);
    assert_eq!(PROTECTION_CLASS_E, 5);
    assert_eq!(PROTECTION_CLASS_F, 6);
    assert_eq!(PROTECTION_CLASS_CX, 7);
    assert_eq!(PROTECTION_CLASS_MIN, PROTECTION_CLASS_A);
    assert_eq!(PROTECTION_CLASS_MAX, PROTECTION_CLASS_CX);
    assert_eq!(PROTECTION_CLASS_DEFAULT, -1);

    assert_eq!(CP_MAX_WRAPPEDKEYSIZE, 128);
    assert_eq!(VFS_CP_MAX_CACHEBUFLEN, 64);
    assert_eq!(CP_ACTION_LOCKED, 0);
    assert_eq!(CP_ACTION_UNLOCKED, 1);
    assert_eq!(CP_ACTION_EP_INVALIDATED, 2);
    assert_eq!(CP_ACTION_CX_EXPIRED, 3);
    assert_eq!(CP_LOCKED_STATE, 0);
    assert_eq!(CP_UNLOCKED_STATE, 1);
    assert_eq!(CP_RAW_KEY_WRAPPEDKEY, 1);

    assert_eq!(
        apply_cp_action(CP_ACTION_LOCKED, DeviceKeybagState::BeforeFirstUnlock),
        Ok(DeviceKeybagState::BeforeFirstUnlock)
    );
    assert_eq!(
        apply_cp_action(CP_ACTION_UNLOCKED, DeviceKeybagState::BeforeFirstUnlock),
        Ok(DeviceKeybagState::Unlocked)
    );
    assert_eq!(
        apply_cp_action(CP_ACTION_LOCKED, DeviceKeybagState::Unlocked),
        Ok(DeviceKeybagState::Locked)
    );
    assert_eq!(
        apply_cp_action(CP_ACTION_CX_EXPIRED, DeviceKeybagState::Unlocked),
        Ok(DeviceKeybagState::Locked)
    );
    assert_eq!(
        apply_cp_action(99, DeviceKeybagState::Unlocked),
        Err(EINVAL)
    );
    assert_eq!(DeviceKeybagState::Locked.to_cp_state(), CP_LOCKED_STATE);
    assert_eq!(DeviceKeybagState::Unlocked.to_cp_state(), CP_UNLOCKED_STATE);
}

#[test]
fn cprotect_io_matrix() {
    // Class A blocks R/W when not Unlocked.
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_A, false, DeviceKeybagState::BeforeFirstUnlock),
        Err(EPERM)
    );
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_A, true, DeviceKeybagState::Locked),
        Err(EPERM)
    );
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_A, false, DeviceKeybagState::Unlocked),
        Ok(())
    );

    // Class B allows write while Locked, blocks read while Locked, blocks both in BFU.
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_B, true, DeviceKeybagState::BeforeFirstUnlock),
        Err(EPERM)
    );
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_B, true, DeviceKeybagState::Locked),
        Ok(())
    );
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_B, false, DeviceKeybagState::Locked),
        Err(EPERM)
    );
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_B, false, DeviceKeybagState::Unlocked),
        Ok(())
    );

    // Class C blocks until first unlock, then allows both Locked and Unlocked.
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_C, true, DeviceKeybagState::BeforeFirstUnlock),
        Err(EPERM)
    );
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_C, false, DeviceKeybagState::Locked),
        Ok(())
    );

    // Class D and F always permitted.
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_D, false, DeviceKeybagState::BeforeFirstUnlock),
        Ok(())
    );
    assert_eq!(
        check_cprotect_io_permitted(PROTECTION_CLASS_F, true, DeviceKeybagState::BeforeFirstUnlock),
        Ok(())
    );
    assert_eq!(
        check_cprotect_io_permitted(42, false, DeviceKeybagState::Unlocked),
        Err(EINVAL)
    );
}

#[test]
fn doc_tombstone_preserves_document_id_across_safe_save() {
    let mut tracker = DocTombstoneTracker::new();
    assert!(tracker.is_empty());

    // Ignored names and zero document_id should not be recorded.
    tracker.record_unlink(10, 1, ".", 500, 900);
    tracker.record_unlink(10, 1, "..", 500, 900);
    tracker.record_unlink(10, 1, "note.txt", 0, 900);
    assert!(tracker.is_empty());

    // Safe-save: unlink("report.docx") followed by rename(tmp -> "report.docx").
    tracker.record_unlink(100, 7, "report.docx", 4242, 8080);
    assert_eq!(tracker.len(), 1);
    assert_eq!(
        tracker.peek(100, "report.docx").map(|e| e.document_id),
        Some(4242)
    );
    assert_eq!(tracker.consume_on_rename(101, "report.docx"), None);
    assert_eq!(tracker.consume_on_rename(100, "report.docx"), Some(4242));
    assert!(tracker.is_empty());
}

#[test]
fn lockdown_mode_and_txm_gating() {
    assert_eq!(TXM_IMAGE4_API_VERSION, 0);
    assert_eq!(LOCKDOWN_MODE_NVRAM_VAR, "ldm");

    let mut state = LockdownPolicyState::new();
    assert_eq!(state.get_lockdown_mode_state(), 0);
    assert_eq!(
        state.check_operation_permitted(LockdownOperation::UntrustedJit),
        Ok(())
    );

    state.enable_lockdown_mode();
    assert_eq!(state.get_lockdown_mode_state(), 1);
    assert!(state.is_enabled());
    assert_eq!(
        state.check_operation_permitted(LockdownOperation::UntrustedJit),
        Err(EPERM)
    );
    assert_eq!(
        state.check_operation_permitted(LockdownOperation::UnsignedFont),
        Err(EPERM)
    );
    assert_eq!(
        state.check_operation_permitted(LockdownOperation::RestrictedUsb),
        Err(EPERM)
    );
    assert_eq!(
        state.check_operation_permitted(LockdownOperation::ThirdPartyKext),
        Err(EPERM)
    );
    assert_eq!(
        state.check_operation_permitted(LockdownOperation::StandardApp),
        Ok(())
    );

    state.disable_lockdown_mode();
    assert_eq!(state.get_lockdown_mode_state(), 0);
    assert_eq!(
        state.check_operation_permitted(LockdownOperation::ThirdPartyKext),
        Ok(())
    );
}

#[test]
fn process_policy_constants_match_xnu() {
    assert_eq!(PROC_POLICY_SCOPE_PROCESS, 1);
    assert_eq!(PROC_POLICY_SCOPE_THREAD, 2);
    assert_eq!(PROC_POLICY_ACTION_APPLY, 1);
    assert_eq!(PROC_POLICY_ACTION_SET, 10);
    assert_eq!(PROC_POLICY_ACTION_HOLD, 14);
    assert_eq!(PROC_POLICY_ACTION_DROP, 15);
    assert_eq!(PROC_POLICY_NONE, 0);
    assert_eq!(PROC_POLICY_BACKGROUND, 1);
    assert_eq!(PROC_POLICY_HARDWARE_ACCESS, 2);
    assert_eq!(PROC_POLICY_RESOURCE_STARVATION, 3);
    assert_eq!(PROC_POLICY_RESOURCE_USAGE, 4);
    assert_eq!(PROC_POLICY_APPTYPE, 6);
    assert_eq!(PROC_POLICY_BOOST, 7);
    assert_eq!(PROC_POLICY_NO_SMT, 8);
    assert_eq!(PROC_POLICY_TECS, 9);
    assert_eq!(PROC_POLICY_BG_ALL_OSX, 0x07);
    assert_eq!(PROC_POLICY_BG_ALL_IOS, 0x0F);
    assert_eq!(PROC_POLICY_CPUMON_DISABLE, 0xFF);
    assert_eq!(PROC_POLICY_CPUMON_DEFAULTS, 0xFE);
    assert_eq!(PROC_POLICY_IMP_IMPORTANT, 1);
    assert_eq!(PROC_POLICY_IOS_DROPIMP, 8);
}

#[test]
fn proc_ro_invariant_checker_detects_tampering() {
    let baseline = ProcRoSnapshot {
        p_pid: 512,
        p_uniqueid: 9001,
        p_idversion: 3,
        p_orig_ppid: 1,
        p_orig_ppidversion: 1,
        p_csflags: 0x0001_0200,
        t_flags_ro: 0x0000_0040,
        ucred_uid: 501,
        ucred_gid: 20,
        platform_binary: false,
        p_platform_data: ProcPlatformRoData {
            p_platform: 1,
            p_min_sdk: 0x000E_0000,
            p_sdk: 0x0019_0000,
        },
    };
    assert_eq!(verify_proc_ro_invariants(&baseline, &baseline), Ok(()));

    let mut tampered = baseline;
    tampered.p_csflags |= 0x0400;
    tampered.ucred_uid = 0;
    tampered.platform_binary = true;
    assert_eq!(
        verify_proc_ro_invariants(&baseline, &tampered),
        Err(vec![
            ProcRoViolation::CsFlagsTampered,
            ProcRoViolation::UcredEscalation,
            ProcRoViolation::PlatformBinaryChanged,
        ])
    );
}
