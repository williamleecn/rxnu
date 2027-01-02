#![forbid(unsafe_code)]

use rxnu_mach::stackshot_extmod_auditsess_uxh_darwin25::{
    AuditInfoAddr, AuditSessionPortRegistry, ExtmodStatisticsTracker, HostStatisticsAggregator,
    StackshotConfig, StackshotConfigError, StackshotDeviceLockState, StackshotEngine,
    StackshotPasscodeStatus, StackshotTaskRecord, UxExceptionClass, UxHandlerRouter,
    EXC_ARITHMETIC, EXC_BAD_ACCESS, EXC_BAD_INSTRUCTION, EXC_BREAKPOINT, EXC_CORPSE_NOTIFY,
    EXC_GUARD, EXC_RPC_ALERT, LOAD_SCALE, STACKSHOT_COLLECT_DELTA_SNAPSHOT,
    STACKSHOT_COLLECT_SHAREDCACHE_LAYOUT, STACKSHOT_DO_COMPRESS, STACKSHOT_EXCLAVES,
    STACKSHOT_FROM_PANIC, STACKSHOT_GET_DQ, STACKSHOT_KCDATA_FORMAT, STACKSHOT_RETRIEVE_EXISTING_BUFFER,
    STACKSHOT_SAVE_IN_KERNEL_BUFFER, STACKSHOT_SKIP_EXCLAVES, STACKSHOT_TASK_SNAPSHOT_MAGIC,
    STACKSHOT_THREAD_SNAPSHOT_MAGIC, UX_HANDLER_HOST_EXC_MASK,
};
use rxnu_mach::{IpcPort, KernelObject};

#[test]
fn test_audit_sessionport_bind_lookup_and_dead_eviction() {
    let reg = AuditSessionPortRegistry::new();
    let p1 = IpcPort::new_kobject(KernelObject::None);
    let aia = AuditInfoAddr::new(42, 501, 0x0A0B);

    let bound = reg.audit_session_mksend(aia, p1.clone()).expect("bind succeeds");
    assert_eq!(bound.kuid(), p1.kuid());
    assert_eq!(reg.audit_session_porttoaia(&p1).expect("aia").asid, 42);
    assert_eq!(reg.audit_session_aiaref(42), Some(2));
    assert!(!reg.audit_session_aiaunref(42));
    assert_eq!(reg.lookup_by_asid(42).expect("lookup").1.refcount, 1);

    assert!(reg.audit_session_portdestroy(42));
    assert!(reg.lookup_by_asid(42).is_none());
    assert_eq!(reg.active_count(), 0);
}

#[test]
fn test_audit_sessionport_unref_and_prune() {
    let reg = AuditSessionPortRegistry::new();
    let p1 = IpcPort::new_kobject(KernelObject::None);
    let aia = AuditInfoAddr::new(100, 502, 0x1);
    assert!(reg.audit_session_mksend(aia, p1.clone()).is_some());
    assert_eq!(reg.active_count(), 1);
    assert_eq!(reg.prune_dead_ports(), 0);
    assert!(reg.audit_session_aiaunref(100));
    assert_eq!(reg.active_count(), 0);
    assert!(!reg.audit_session_aiaunref(100));
}

#[test]
fn test_extmod_statistics_cross_task_and_ignores() {
    let tracker = ExtmodStatisticsTracker::new();
    assert!(!tracker.extmod_statistics_incr_task_for_pid(1, 2, true));
    assert!(!tracker.extmod_statistics_incr_task_for_pid(2, 2, false));
    assert!(!tracker.extmod_statistics_incr_thread_create(0, 0, false));

    assert!(tracker.extmod_statistics_incr_task_for_pid(10, 20, false));
    assert!(tracker.extmod_statistics_incr_thread_create(10, 20, false));
    assert!(tracker.extmod_statistics_incr_thread_set_state(10, 20, false));

    let caller = tracker.task_stats(10);
    assert_eq!(caller.task_for_pid_caller_count, 1);
    assert_eq!(caller.thread_creation_caller_count, 1);
    assert_eq!(caller.thread_set_state_caller_count, 1);

    let target = tracker.task_stats(20);
    assert_eq!(target.task_for_pid_count, 1);
    assert_eq!(target.thread_creation_count, 1);
    assert_eq!(target.thread_set_state_count, 1);

    let host = tracker.host_stats();
    assert_eq!(host.task_for_pid_count, 1);
    assert_eq!(host.thread_creation_count, 1);
    assert_eq!(host.thread_set_state_count, 1);
}

#[test]
fn test_host_statistics_per_cpu_vm_stats64_aggregation() {
    let agg = HostStatisticsAggregator::new(2);
    assert!(agg.update_cpu(0, |s| {
        s.faults += 100; s.cow_faults += 15; s.page_grab_count += 200; s.free_count = 512;
    }));
    assert!(agg.update_cpu(1, |s| {
        s.faults += 250; s.cow_faults += 5; s.page_grab_count_kern += 40; s.free_count = 488;
    }));
    assert!(!agg.update_cpu(2, |_| {}));

    let total = agg.host_vm_statistics64();
    assert_eq!(total.faults, 350);
    assert_eq!(total.cow_faults, 20);
    assert_eq!(total.page_grab_count, 200);
    assert_eq!(total.page_grab_count_kern, 40);
    assert_eq!(total.free_count, 1000);
}

#[test]
fn test_host_statistics_ewma_load_scale_1000() {
    assert_eq!(LOAD_SCALE, 1000);
    let agg = HostStatisticsAggregator::new(4);
    let s1 = agg.sample_load_5s(2, 4);
    assert!(s1.avenrun[0] > s1.avenrun[1]);
    assert!(s1.avenrun[1] > s1.avenrun[2]);
    assert_eq!(s1.avenrun[0], 1264);
    assert_eq!(s1.mach_factor[0], 1264);

    let s2 = agg.sample_load_5s(8, 4);
    assert!(s2.avenrun[0] > s1.avenrun[0]);
    assert!(s2.mach_factor[0] < s1.mach_factor[0]);
}

#[test]
fn test_stackshot_config_validation_and_snapshot_records() {
    let bad_unknown = StackshotConfig {
        pid: -1, flags: 1u64 << 63, since_timestamp: 0, pagetable_mask: 0, from_panic: false,
    };
    assert_eq!(bad_unknown.validate(), Err(StackshotConfigError::UnknownFlags(1u64 << 63)));

    let bad_exclaves = StackshotConfig {
        pid: -1, flags: STACKSHOT_EXCLAVES | STACKSHOT_SKIP_EXCLAVES,
        since_timestamp: 0, pagetable_mask: 0, from_panic: false,
    };
    assert_eq!(bad_exclaves.validate(), Err(StackshotConfigError::ConflictingExclavesFlags));

    let bad_buf = StackshotConfig {
        pid: -1, flags: STACKSHOT_SAVE_IN_KERNEL_BUFFER | STACKSHOT_RETRIEVE_EXISTING_BUFFER,
        since_timestamp: 0, pagetable_mask: 0, from_panic: false,
    };
    assert_eq!(bad_buf.validate(), Err(StackshotConfigError::ConflictingBufferFlags));

    let bad_delta = StackshotConfig {
        pid: -1, flags: STACKSHOT_COLLECT_DELTA_SNAPSHOT,
        since_timestamp: 100, pagetable_mask: 0, from_panic: false,
    };
    assert_eq!(bad_delta.validate(), Err(StackshotConfigError::DeltaRequiresKcdata));

    let engine = StackshotEngine::new();
    engine.stackshot_update_lock_state(StackshotDeviceLockState::DeviceUnlocked);
    engine.stackshot_update_passcode_status(StackshotPasscodeStatus::Set);
    assert_eq!(engine.lock_state(), StackshotDeviceLockState::DeviceUnlocked);
    assert_eq!(engine.passcode_status(), StackshotPasscodeStatus::Set);

    let mut task = StackshotTaskRecord::new(1, 0x1001, STACKSHOT_GET_DQ);
    assert_eq!(task.magic, STACKSHOT_TASK_SNAPSHOT_MAGIC);
    task.push_thread(0x2001, 1, 31, 4, 8);
    assert_eq!(task.threads[0].magic, STACKSHOT_THREAD_SNAPSHOT_MAGIC);

    let cfg = StackshotConfig {
        pid: -1,
        flags: STACKSHOT_GET_DQ | STACKSHOT_COLLECT_SHAREDCACHE_LAYOUT
            | STACKSHOT_DO_COMPRESS | STACKSHOT_KCDATA_FORMAT,
        since_timestamp: 0, pagetable_mask: 0, from_panic: true,
    };
    let (eff, traced) = engine.run_snapshot(&cfg, &[task]).expect("snapshot ok");
    assert_ne!(eff & STACKSHOT_FROM_PANIC, 0);
    assert_eq!(engine.kdp_stack_snapshot_bytes_uncompressed(), 64 + 48);
    assert_eq!(traced, (64 + 48) / 2);
    assert_eq!(engine.kdp_stack_snapshot_bytes_traced(), traced);
    assert!(!engine.stackshot_active());
    assert!(!engine.panic_stackshot_active());
}

#[test]
fn test_ux_handler_registration_and_classification() {
    let router = UxHandlerRouter::new();
    let p_ux = IpcPort::new_kobject(KernelObject::None);
    let p_other = IpcPort::new_kobject(KernelObject::None);

    assert!(router.ux_handler_setup().is_none());
    router.ux_handler_init(p_ux.clone());
    assert!(router.is_ux_handler_port(&p_ux));
    assert!(!router.is_ux_handler_port(&p_other));
    assert_eq!(router.ux_handler_setup(), Some(UX_HANDLER_HOST_EXC_MASK));
    assert_eq!(router.installed_mask(), UX_HANDLER_HOST_EXC_MASK);
    assert_eq!(UX_HANDLER_HOST_EXC_MASK & (1 << EXC_RPC_ALERT), 0);
    assert_eq!(UX_HANDLER_HOST_EXC_MASK & (1 << EXC_GUARD), 0);

    assert_eq!(router.classify_exception(EXC_BAD_ACCESS), UxExceptionClass::SignalMapped { unix_signal: 11 });
    assert_eq!(router.classify_exception(EXC_BAD_INSTRUCTION), UxExceptionClass::SignalMapped { unix_signal: 4 });
    assert_eq!(router.classify_exception(EXC_ARITHMETIC), UxExceptionClass::SignalMapped { unix_signal: 8 });
    assert_eq!(router.classify_exception(EXC_BREAKPOINT), UxExceptionClass::SignalMapped { unix_signal: 5 });
    assert_eq!(router.classify_exception(EXC_RPC_ALERT), UxExceptionClass::RpcAlertExcluded);
    assert_eq!(router.classify_exception(EXC_GUARD), UxExceptionClass::GuardExcluded);
    assert_eq!(router.classify_exception(EXC_CORPSE_NOTIFY), UxExceptionClass::CorpseNotify);
}
