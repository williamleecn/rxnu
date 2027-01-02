#![forbid(unsafe_code)]

use rxnu_mach::zalloc_kalloc_recount_darwin25::{
    startup_rank_late_nth, startup_rank_nth, z_vm_tag, z_vm_tag_extract, zone_id_is_ro,
    LockGroupStatRecord, RecountPlanAccumulator, RecountUsage, StartupError, StartupPhaseTracker,
    ZoneStatsLedger, KALLOC_LOG2_MINALIGN, KALLOC_MINALIGN, KT_DATA_ONLY, KT_DEFAULT,
    KT_GRANULE_PAC, KT_PRIV_ACCT, KT_SHARED_ACCT, KT_VM, LCK_GRP_ATTR_ALLOCATED,
    LCK_GRP_ATTR_DEBUG, LCK_GRP_ATTR_ID_MASK, LCK_GRP_ATTR_NONE, LCK_GRP_ATTR_STAT,
    LCK_GRP_ATTR_TIME_STAT, LCK_GRP_MAX_NAME, RCT_CPU_EFFICIENCY_2KIND, RCT_CPU_PERFORMANCE,
    RCT_LVL_COUNT, RCT_LVL_KERNEL, RCT_LVL_SECURE, RCT_LVL_USER, RCT_TOPO_CPU_KIND,
    STARTUP_RANK_FIRST, STARTUP_RANK_FOURTH, STARTUP_RANK_LAST, STARTUP_RANK_MIDDLE,
    STARTUP_RANK_SECOND, STARTUP_RANK_THIRD, STARTUP_SUB_EARLY_BOOT, STARTUP_SUB_LOCKS,
    STARTUP_SUB_MACH_IPC, STARTUP_SUB_NONE, STARTUP_SUB_TUNABLES, STARTUP_SUB_ZALLOC,
    ZONE_ID_AMFI_OSENTITLEMENTS, ZONE_ID_ANY, ZONE_ID_IPC_PORT, ZONE_ID_PERMANENT,
    ZONE_ID_PROC_RO, ZONE_ID_THREAD_RO, Z_FULLSIZE, Z_NOFAIL, Z_NOPAGEWAIT, Z_NOWAIT, Z_PCPU,
    Z_VM_TAG_BT_BIT, Z_VM_TAG_MASK, Z_WAITOK, Z_ZERO,
};

#[test]
fn zalloc_flags_and_reserved_zone_ids() {
    assert_eq!(Z_WAITOK, 0x0000);
    assert_eq!(Z_NOWAIT, 0x0001);
    assert_eq!(Z_NOPAGEWAIT, 0x0002);
    assert_eq!(Z_ZERO, 0x0004);
    assert_eq!(Z_FULLSIZE, 0x0200);
    assert_eq!(Z_VM_TAG_BT_BIT, 0x1000);
    assert_eq!(Z_PCPU, 0x2000);
    assert_eq!(Z_NOFAIL, 0x8000);
    assert_eq!(Z_VM_TAG_MASK, 0xffff_0000);

    let tagged = z_vm_tag(Z_WAITOK | Z_ZERO, 0x0042);
    assert_eq!(z_vm_tag_extract(tagged), 0x0042);

    assert_eq!(ZONE_ID_ANY, u16::MAX);
    assert_eq!(ZONE_ID_PERMANENT, 1);
    assert_eq!(ZONE_ID_PROC_RO, 5);
    assert!(zone_id_is_ro(ZONE_ID_THREAD_RO));
    assert!(zone_id_is_ro(ZONE_ID_PROC_RO));
    assert!(zone_id_is_ro(ZONE_ID_AMFI_OSENTITLEMENTS));
    assert!(!zone_id_is_ro(ZONE_ID_PERMANENT));
    assert!(!zone_id_is_ro(ZONE_ID_IPC_PORT));
}

#[test]
fn kalloc_flags_and_zone_stats_fragmentation() {
    assert_eq!(KT_DEFAULT, 0x0001);
    assert_eq!(KT_PRIV_ACCT, 0x0002);
    assert_eq!(KT_SHARED_ACCT, 0x0004);
    assert_eq!(KT_DATA_ONLY, 0x0008);
    assert_eq!(KT_VM, 0x0010);
    assert_eq!(KT_GRANULE_PAC, 8);
    assert_eq!(KALLOC_LOG2_MINALIGN, 4);
    assert_eq!(KALLOC_MINALIGN, 16);

    let mut ledger = ZoneStatsLedger::new(ZONE_ID_IPC_PORT, 256, 4096);
    assert_eq!(ledger.fragmentation_bps(), 0);
    assert_eq!(ledger.elems_per_page(), 16);

    ledger.alloc_elems(8);
    assert_eq!(ledger.curr_elems, 8);
    assert_eq!(ledger.high_watermark, 8);
    assert_eq!(ledger.page_count, 1);
    assert_eq!(ledger.fragmentation_bps(), 5000);
    assert!((ledger.fragmentation_ratio() - 0.5).abs() < 1e-9);

    ledger.alloc_elems(12);
    assert_eq!(ledger.curr_elems, 20);
    assert_eq!(ledger.high_watermark, 20);
    assert_eq!(ledger.page_count, 2);

    ledger.free_elems(4);
    assert_eq!(ledger.curr_elems, 16);
    assert_eq!(ledger.high_watermark, 20);
    assert_eq!(ledger.fragmentation_bps(), 5000);
}

#[test]
fn recount_per_cpu_kind_accumulation_and_ipc() {
    assert_eq!(RCT_TOPO_CPU_KIND, 2);
    assert_eq!(RCT_CPU_PERFORMANCE, 0);
    assert_eq!(RCT_CPU_EFFICIENCY_2KIND, 1);
    assert_eq!(RCT_LVL_KERNEL, 0);
    assert_eq!(RCT_LVL_USER, 1);
    assert_eq!(RCT_LVL_SECURE, 2);
    assert_eq!(RCT_LVL_COUNT, 3);

    let mut acc = RecountPlanAccumulator::new();
    assert_eq!(acc.total_ipc(), 0.0);

    acc.record(
        RCT_CPU_PERFORMANCE,
        RecountUsage {
            user_time_mach: 1000,
            system_time_mach: 200,
            cycles: 1000,
            instructions: 3000,
            energy_nj: 500,
        },
    );
    acc.record(
        RCT_CPU_EFFICIENCY_2KIND,
        RecountUsage {
            user_time_mach: 800,
            system_time_mach: 100,
            cycles: 1000,
            instructions: 1000,
            energy_nj: 120,
        },
    );

    assert!((acc.ipc_for_kind(RCT_CPU_PERFORMANCE) - 3.0).abs() < 1e-9);
    assert!((acc.ipc_for_kind(RCT_CPU_EFFICIENCY_2KIND) - 1.0).abs() < 1e-9);
    assert!((acc.total_ipc() - 2.0).abs() < 1e-9);
    assert_eq!(acc.total_usage().total_time_mach(), 2100);
    assert_eq!(acc.total_usage().energy_nj, 620);
}

#[test]
fn lock_group_attrs_and_contention_ratio() {
    assert_eq!(LCK_GRP_ATTR_NONE, 0x0000_0000);
    assert_eq!(LCK_GRP_ATTR_ID_MASK, 0x0000_ffff);
    assert_eq!(LCK_GRP_ATTR_STAT, 0x0001_0000);
    assert_eq!(LCK_GRP_ATTR_TIME_STAT, 0x0002_0000);
    assert_eq!(LCK_GRP_ATTR_DEBUG, 0x0004_0000);
    assert_eq!(LCK_GRP_ATTR_ALLOCATED, 0x8000_0000);
    assert_eq!(LCK_GRP_MAX_NAME, 64);

    let mut rec = LockGroupStatRecord::new("ipc_port_grp", LCK_GRP_ATTR_STAT | LCK_GRP_ATTR_TIME_STAT);
    assert!(rec.stats_enabled());
    assert_eq!(rec.contention_ratio(), 0.0);

    rec.mtx_cnt = 4;
    rec.rw_cnt = 2;
    rec.spin_cnt = 1;
    rec.util_cnt = 200;
    rec.miss_cnt = 25;
    rec.wait_cnt = 10;
    assert!((rec.contention_ratio() - 0.125).abs() < 1e-9);
}

#[test]
fn lock_group_name_truncation_and_disabled_stats() {
    let long_name = "a".repeat(120);
    let rec = LockGroupStatRecord::new(&long_name, LCK_GRP_ATTR_NONE);
    assert_eq!(rec.grp_name.len(), LCK_GRP_MAX_NAME - 1);
    assert!(!rec.stats_enabled());
}

#[test]
fn startup_phase_dag_monotonic_and_lockdown() {
    assert_eq!(STARTUP_SUB_NONE, 0);
    assert_eq!(STARTUP_SUB_TUNABLES, 1);
    assert_eq!(STARTUP_SUB_LOCKS, 3);
    assert_eq!(STARTUP_SUB_ZALLOC, 7);
    assert_eq!(STARTUP_SUB_MACH_IPC, 14);
    assert_eq!(STARTUP_SUB_EARLY_BOOT, 18);
    assert_eq!(STARTUP_RANK_FIRST, 0);
    assert_eq!(STARTUP_RANK_SECOND, 1);
    assert_eq!(STARTUP_RANK_THIRD, 2);
    assert_eq!(STARTUP_RANK_FOURTH, 3);
    assert_eq!(STARTUP_RANK_MIDDLE, 0x7fff_ffff);
    assert_eq!(STARTUP_RANK_LAST, 0xffff_ffff);
    assert_eq!(startup_rank_nth(1), STARTUP_RANK_FIRST);
    assert_eq!(startup_rank_late_nth(0), STARTUP_RANK_MIDDLE + 1);

    let mut tracker = StartupPhaseTracker::new();
    tracker.register(STARTUP_SUB_TUNABLES, STARTUP_RANK_FIRST, "tunables").unwrap();
    tracker.advance_to(STARTUP_SUB_LOCKS, STARTUP_RANK_SECOND).unwrap();
    assert_eq!(
        tracker.register(STARTUP_SUB_TUNABLES, STARTUP_RANK_FIRST, "late_tunable"),
        Err(StartupError::OutOfOrderSubsystem {
            current: STARTUP_SUB_LOCKS,
            requested: STARTUP_SUB_TUNABLES,
        })
    );
    assert_eq!(
        tracker.register(STARTUP_SUB_LOCKS, STARTUP_RANK_FIRST, "late_lock_rank"),
        Err(StartupError::OutOfOrderRank {
            current: STARTUP_RANK_SECOND,
            requested: STARTUP_RANK_FIRST,
        })
    );
    tracker.register(STARTUP_SUB_LOCKS, STARTUP_RANK_THIRD, "locks_r3").unwrap();
    tracker.lockdown();
    assert!(tracker.is_locked_down());
    assert_eq!(
        tracker.register(STARTUP_SUB_EARLY_BOOT, STARTUP_RANK_LAST, "after_lockdown"),
        Err(StartupError::AlreadyLockedDown)
    );
}
