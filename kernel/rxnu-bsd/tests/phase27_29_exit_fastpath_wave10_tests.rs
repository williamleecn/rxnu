//! Wave 10 Track 5 — External Host Integration Tests for Phase 27, 28, 29 Subsystems
//! Lock-Free Zero-Active `on_process_exit` & `Drop`-Synced `IrqRwLock` Fast-Paths.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::atm_bank_voucher::AtmBankVoucherSubsystem;
use rxnu_bsd::bond_ipsec_esp::BondIpsecEspSubsystem;
use rxnu_bsd::content_filter_cfil::{ContentFilterCfilSubsystem, CFIL_VERDICT_ALLOW};
use rxnu_bsd::dlil_bridge_vlan::DlilBridgeVlanSubsystem;
use rxnu_bsd::driverkit_dext::{DriverKitDextSubsystem, DEXT_DMA_DIR_READ};
use rxnu_bsd::dyld_named_entry::{DyldNamedEntrySubsystem, VM_PROT_READ};
use rxnu_bsd::hypervisor_hv::{HypervisorHvSubsystem, HV_MEMORY_READ};
use rxnu_bsd::iopm_smc::{IopmSmcSubsystem, IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP};
use rxnu_bsd::mach_clock_rpc::{
    MachClockRpcSubsystem, MachTimespecTuple, SYSTEM_CLOCK, TIME_RELATIVE,
};
use rxnu_bsd::mach_corpse_kcdata::{
    MachCorpseKcdataSubsystem, EXCEPTION_DEFAULT, EXC_MASK_BAD_ACCESS,
};
use rxnu_bsd::mk_timer_sem::MkTimerSemSubsystem;
use rxnu_bsd::nstat_mptcp::{NstatMptcpSubsystem, NSTAT_PROVIDER_TCP_KERNEL};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

fn total_rw_reads(s: &LockStatSnapshot) -> u64 {
    s.rw_read_fast
        .saturating_add(s.rw_read_contended)
}

fn total_rw_writes(s: &LockStatSnapshot) -> u64 {
    s.rw_write_fast
        .saturating_add(s.rw_write_contended)
}

fn total_all_acqs(s: &LockStatSnapshot) -> u64 {
    s.spin_fast
        .saturating_add(s.spin_contended)
        .saturating_add(total_rw_reads(s))
        .saturating_add(total_rw_writes(s))
        .saturating_add(s.seqlock_reads)
}

fn assert_zero_lock_acqs(label: &str, f: impl FnOnce()) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    assert_eq!(
        total_all_acqs(&after).saturating_sub(total_all_acqs(&before)),
        0,
        "{label}: expected 0 lock acquisitions on empty on_process_exit"
    );
}

#[test]
fn test_wave10_t5_all_12_empty_on_process_exit_zero_lock_acqs() {
    let corpse = MachCorpseKcdataSubsystem::new();
    let dlil = DlilBridgeVlanSubsystem::new();
    let atm = AtmBankVoucherSubsystem::new();
    let hv = HypervisorHvSubsystem::new();
    let mksem = MkTimerSemSubsystem::new();
    let nstat = NstatMptcpSubsystem::new();
    let dyld = DyldNamedEntrySubsystem::new();
    let dext = DriverKitDextSubsystem::new();
    let clock = MachClockRpcSubsystem::new();
    let ipsec = BondIpsecEspSubsystem::new();
    let smc = IopmSmcSubsystem::new();
    let cfil = ContentFilterCfilSubsystem::new();

    for pid in [101u32, 202, 303] {
        assert_zero_lock_acqs("mach_corpse_kcdata", || corpse.on_process_exit(pid));
        assert_zero_lock_acqs("dlil_bridge_vlan", || dlil.on_process_exit(pid));
        assert_zero_lock_acqs("atm_bank_voucher", || atm.on_process_exit(pid));
        assert_zero_lock_acqs("hypervisor_hv", || hv.on_process_exit(pid));
        assert_zero_lock_acqs("mk_timer_sem", || mksem.on_process_exit(pid));
        assert_zero_lock_acqs("nstat_mptcp", || nstat.on_process_exit(pid));
        assert_zero_lock_acqs("dyld_named_entry", || dyld.on_process_exit(pid));
        assert_zero_lock_acqs("driverkit_dext", || dext.on_process_exit(pid));
        assert_zero_lock_acqs("mach_clock_rpc", || clock.on_process_exit(pid));
        assert_zero_lock_acqs("bond_ipsec_esp", || ipsec.on_process_exit(pid));
        assert_zero_lock_acqs("iopm_smc", || smc.on_process_exit(pid));
        assert_zero_lock_acqs("content_filter_cfil", || cfil.on_process_exit(pid));
    }
}

#[test]
fn test_wave10_t5_read_only_bypass_and_zero_n_zero_cleanup() {
    // 1. MachCorpseKcdataSubsystem
    let corpse = MachCorpseKcdataSubsystem::new();
    corpse
        .set_exception_ports_raw(10, EXC_MASK_BAD_ACCESS, 0x55, EXCEPTION_DEFAULT, 0)
        .unwrap();
    let b = snapshot_lock_stats();
    corpse.on_process_exit(999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    assert!(total_rw_reads(&a) > total_rw_reads(&b));
    corpse.on_process_exit(10);
    assert_zero_lock_acqs("mach_corpse_kcdata post-reap", || corpse.on_process_exit(10));

    // 2. AtmBankVoucherSubsystem
    let atm = AtmBankVoucherSubsystem::new();
    let aid = atm.create_atm_activity_raw(11, 2).unwrap();
    let vid = atm.create_bank_voucher_raw(11, 12, 1, aid).unwrap();
    let _ = atm.donate_importance_and_charge_raw(vid, 12, 5000).unwrap();
    assert_eq!(atm.active_activities_count(), 1);
    assert_eq!(atm.active_bank_vouchers_count(), 1);
    let b = snapshot_lock_stats();
    atm.on_process_exit(999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    atm.on_process_exit(11);
    assert_eq!(atm.active_activities_count(), 0);
    assert_eq!(atm.active_bank_vouchers_count(), 0);
    assert_eq!(atm.boosted_daemons_count(), 1);
    atm.on_process_exit(12);
    assert_eq!(atm.boosted_daemons_count(), 0);
    assert_zero_lock_acqs("atm_bank_voucher post-reap", || atm.on_process_exit(11));

    // 3. HypervisorHvSubsystem
    let hv = HypervisorHvSubsystem::new();
    hv.vm_create_raw(20, 0).unwrap();
    hv.vm_map_gpa_raw(20, 0x1_0000, 0x2_0000, 0x2000, HV_MEMORY_READ)
        .unwrap();
    assert_eq!(hv.active_vms_count(), 1);
    assert_eq!(hv.mapped_ept_pages_count(), 2);
    let b = snapshot_lock_stats();
    hv.on_process_exit(999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    hv.on_process_exit(20);
    assert_eq!(hv.active_vms_count(), 0);
    assert_eq!(hv.mapped_ept_pages_count(), 0);
    assert_zero_lock_acqs("hypervisor_hv post-reap", || hv.on_process_exit(20));

    // 4. MkTimerSemSubsystem
    let mksem = MkTimerSemSubsystem::new();
    let _ = mksem.timer_create_raw(30, 1).unwrap();
    let _ = mksem.semaphore_create_raw(30, 0, 1).unwrap();
    let _ = mksem.lock_set_create_raw(30, 2).unwrap();
    let b = snapshot_lock_stats();
    mksem.on_process_exit(999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    mksem.on_process_exit(30);
    assert_eq!(mksem.active_timers_count(), 0);
    assert_eq!(mksem.active_semaphores_count(), 0);
    assert_eq!(mksem.active_lock_sets_count(), 0);
    assert_zero_lock_acqs("mk_timer_sem post-reap", || mksem.on_process_exit(30));

    // 5. NstatMptcpSubsystem
    let nstat = NstatMptcpSubsystem::new();
    let _ = nstat.add_nstat_source_raw(40, NSTAT_PROVIDER_TCP_KERNEL, 1).unwrap();
    let _ = nstat.create_mptcp_session_raw(40).unwrap();
    let b = snapshot_lock_stats();
    nstat.on_process_exit(999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    nstat.on_process_exit(40);
    assert_eq!(nstat.active_nstat_sources_count(), 0);
    assert_eq!(nstat.active_mptcp_sessions_count(), 0);
    assert_zero_lock_acqs("nstat_mptcp post-reap", || nstat.on_process_exit(40));

    // 6. DyldNamedEntrySubsystem
    let dyld = DyldNamedEntrySubsystem::new();
    dyld.register_dyld_image_infos_raw(50, 0x10000, 128).unwrap();
    let eid = dyld.make_named_memory_entry_64_raw(50, 0x4000, VM_PROT_READ).unwrap();
    let _ = dyld.map_named_entry_into_pid_raw(50, eid, VM_PROT_READ).unwrap();
    dyld.subscribe_dyld_notify_port_raw(50, 51, 9).unwrap();
    let b = snapshot_lock_stats();
    dyld.on_process_exit(999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    dyld.on_process_exit(50);
    assert_eq!(dyld.active_named_entries_count(), 0);
    assert_eq!(dyld.dyld_registered_tasks_count(), 0);
    assert_zero_lock_acqs("dyld_named_entry post-reap", || dyld.on_process_exit(50));

    // 7. DriverKitDextSubsystem
    let dext = DriverKitDextSubsystem::new();
    let (sid, _) = dext.checkin_user_server_raw(0, 60, 0xABCD, 1).unwrap();
    let _ = dext.pin_dext_dma_iova_raw(60, sid, 0x10000, 0x2000, DEXT_DMA_DIR_READ).unwrap();
    let b = snapshot_lock_stats();
    dext.on_process_exit(999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    dext.on_process_exit(60);
    assert_eq!(dext.active_dext_servers_count(), 0);
    assert_eq!(dext.pinned_dma_pages_count(), 0);
    assert_eq!(dext.iotlb_teardowns_count(), 1);
    assert_zero_lock_acqs("driverkit_dext post-reap", || dext.on_process_exit(60));

    // 8. MachClockRpcSubsystem
    let clock = MachClockRpcSubsystem::new();
    let _ = clock
        .schedule_clock_alarm_raw(
            70,
            SYSTEM_CLOCK,
            TIME_RELATIVE,
            MachTimespecTuple { tv_sec: 1, tv_nsec: 0 },
            77,
            0,
        )
        .unwrap();
    let b = snapshot_lock_stats();
    clock.on_process_exit(999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    clock.on_process_exit(70);
    assert_eq!(clock.pending_alarms_count(), 0);
    assert_zero_lock_acqs("mach_clock_rpc post-reap", || clock.on_process_exit(70));

    // 9. IopmSmcSubsystem
    let smc = IopmSmcSubsystem::new();
    let _ = smc
        .create_power_assertion_raw(80, IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP)
        .unwrap();
    let b = snapshot_lock_stats();
    smc.on_process_exit(999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    smc.on_process_exit(80);
    assert_eq!(smc.active_assertions_count(), 0);
    assert_eq!(smc.assertions_released_count(), 1);
    assert_zero_lock_acqs("iopm_smc post-reap", || smc.on_process_exit(80));

    // 10. ContentFilterCfilSubsystem
    let cfil = ContentFilterCfilSubsystem::new();
    let kcunit = cfil.attach_filter_raw(0, 90, 1, 0).unwrap();
    cfil.apply_flow_verdict_raw(90, kcunit, 42, CFIL_VERDICT_ALLOW, 0)
        .unwrap();
    let b = snapshot_lock_stats();
    cfil.on_process_exit(999);
    let a = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&a) - total_rw_writes(&b), 0);
    cfil.on_process_exit(90);
    assert_eq!(cfil.active_filters_count(), 0);
    assert_zero_lock_acqs("content_filter_cfil post-reap", || cfil.on_process_exit(90));
}

#[test]
fn test_wave10_t5_8thread_barrier_concurrent_stress() {
    let corpse = Arc::new(MachCorpseKcdataSubsystem::new());
    let atm = Arc::new(AtmBankVoucherSubsystem::new());
    let hv = Arc::new(HypervisorHvSubsystem::new());
    let mksem = Arc::new(MkTimerSemSubsystem::new());
    let nstat = Arc::new(NstatMptcpSubsystem::new());
    let dyld = Arc::new(DyldNamedEntrySubsystem::new());
    let dext = Arc::new(DriverKitDextSubsystem::new());
    let clock = Arc::new(MachClockRpcSubsystem::new());
    let smc = Arc::new(IopmSmcSubsystem::new());
    let cfil = Arc::new(ContentFilterCfilSubsystem::new());

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for t in 0u32..8 {
        let pid = 1000 + t;
        let barrier = Arc::clone(&barrier);
        let corpse = Arc::clone(&corpse);
        let atm = Arc::clone(&atm);
        let hv = Arc::clone(&hv);
        let mksem = Arc::clone(&mksem);
        let nstat = Arc::clone(&nstat);
        let dyld = Arc::clone(&dyld);
        let dext = Arc::clone(&dext);
        let clock = Arc::clone(&clock);
        let smc = Arc::clone(&smc);
        let cfil = Arc::clone(&cfil);

        handles.push(thread::spawn(move || {
            barrier.wait();
            for _ in 0..8 {
                corpse
                    .set_exception_ports_raw(pid, EXC_MASK_BAD_ACCESS, 1, EXCEPTION_DEFAULT, 0)
                    .unwrap();
                let _ = atm.create_atm_activity_raw(pid, 1).unwrap();
                hv.vm_create_raw(pid, 0).unwrap();
                let _ = mksem.timer_create_raw(pid, 1).unwrap();
                let _ = nstat
                    .add_nstat_source_raw(pid, NSTAT_PROVIDER_TCP_KERNEL, 1)
                    .unwrap();
                dyld.register_dyld_image_infos_raw(pid, 0x10000, 64).unwrap();
                let _ = dext.checkin_user_server_raw(0, pid, 10 + pid, 0).unwrap();
                let _ = clock
                    .schedule_clock_alarm_raw(
                        pid,
                        SYSTEM_CLOCK,
                        TIME_RELATIVE,
                        MachTimespecTuple { tv_sec: 1, tv_nsec: 0 },
                        9,
                        0,
                    )
                    .unwrap();
                let _ = smc
                    .create_power_assertion_raw(pid, IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP)
                    .unwrap();
                let _ = cfil.attach_filter_raw(0, pid, 1, 0).unwrap();

                // Non-matching PID exit bypasses exclusive write lock.
                corpse.on_process_exit(pid + 5000);
                atm.on_process_exit(pid + 5000);
                hv.on_process_exit(pid + 5000);
                mksem.on_process_exit(pid + 5000);
                nstat.on_process_exit(pid + 5000);
                dyld.on_process_exit(pid + 5000);
                dext.on_process_exit(pid + 5000);
                clock.on_process_exit(pid + 5000);
                smc.on_process_exit(pid + 5000);
                cfil.on_process_exit(pid + 5000);

                // Own PID exit reclaims all entries.
                corpse.on_process_exit(pid);
                atm.on_process_exit(pid);
                hv.on_process_exit(pid);
                mksem.on_process_exit(pid);
                nstat.on_process_exit(pid);
                dyld.on_process_exit(pid);
                dext.on_process_exit(pid);
                clock.on_process_exit(pid);
                smc.on_process_exit(pid);
                cfil.on_process_exit(pid);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(corpse.active_corpses_count(), 0);
    assert_eq!(atm.active_activities_count(), 0);
    assert_eq!(hv.active_vms_count(), 0);
    assert_eq!(mksem.active_timers_count(), 0);
    assert_eq!(nstat.active_nstat_sources_count(), 0);
    assert_eq!(dyld.dyld_registered_tasks_count(), 0);
    assert_eq!(dext.active_dext_servers_count(), 0);
    assert_eq!(clock.pending_alarms_count(), 0);
    assert_eq!(smc.active_assertions_count(), 0);
    assert_eq!(cfil.active_filters_count(), 0);

    // After full concurrent teardown, empty exits are back to 0 lock acquisitions.
    assert_zero_lock_acqs("stress post-drain corpse", || corpse.on_process_exit(1000));
    assert_zero_lock_acqs("stress post-drain atm", || atm.on_process_exit(1000));
    assert_zero_lock_acqs("stress post-drain hv", || hv.on_process_exit(1000));
    assert_zero_lock_acqs("stress post-drain mksem", || mksem.on_process_exit(1000));
    assert_zero_lock_acqs("stress post-drain nstat", || nstat.on_process_exit(1000));
    assert_zero_lock_acqs("stress post-drain dyld", || dyld.on_process_exit(1000));
    assert_zero_lock_acqs("stress post-drain dext", || dext.on_process_exit(1000));
    assert_zero_lock_acqs("stress post-drain clock", || clock.on_process_exit(1000));
    assert_zero_lock_acqs("stress post-drain smc", || smc.on_process_exit(1000));
    assert_zero_lock_acqs("stress post-drain cfil", || cfil.on_process_exit(1000));
}
