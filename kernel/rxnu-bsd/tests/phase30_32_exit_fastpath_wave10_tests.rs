#![forbid(unsafe_code)]

//! Wave 10 Track 6 integration tests:
//! - Verifies 0 lock acquisitions (`snapshot_lock_stats()` delta == 0) across all 12
//!   Phase 30-32 subsystems' `on_process_exit(pid)` when empty.
//! - Verifies 0 lock acquisitions on unconfigured policy fast-paths (`TrustCacheExecPolSubsystem`,
//!   `TccLwcrV30Subsystem`, `LaunchConstraintsV31Subsystem`).
//! - Verifies exact `0 -> N -> 0` cleanup when populated across all 8 PID-owning subsystems.
//! - Verifies `.read()`-only bypass (`rw_write_fast + rw_write_contended` delta == 0) for
//!   non-matching PIDs when populated.
//! - Verifies 8-thread `Barrier` concurrent stress across populate/read/exit paths.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::dummynet_fqcodel::DummynetFqCodelSubsystem;
use rxnu_bsd::ioaccel_vblank::IoAccelVblankSubsystem;
use rxnu_bsd::iohid_event_sys::IohidEventSysSubsystem;
use rxnu_bsd::kperf_x86_state::{KperfX86StateSubsystem, X86DebugState64Wire};
use rxnu_bsd::launch_constraints_v31::{
    LC_REQ_SELF_PLATFORM, LaunchConstraintsV31Subsystem,
};
use rxnu_bsd::mach_audit_ool::{BOOTSTRAP_DOMAIN_USER, MachAuditOolSubsystem};
use rxnu_bsd::mach_reply_sync::MachReplySyncSubsystem;
use rxnu_bsd::pf_route_ndp::PfRouteNdpSubsystem;
use rxnu_bsd::pktap_mcast::{AF_INET_DARWIN, MCAST_INCLUDE, PktapMcastSubsystem};
use rxnu_bsd::tcc_lwcr_v30::{TCC_SVC_FULL_DISK, TccLwcrV30Subsystem};
use rxnu_bsd::trustcache_execpol::{CDHASH_LEN, TrustCacheExecPolSubsystem};
use rxnu_bsd::vm_compressor_wkdm::VmCompressorWkdmSubsystem;
use rxnu_hal::sync::{LockStatSnapshot, snapshot_lock_stats};

static LOCK_STAT_SERIAL: Mutex<()> = Mutex::new(());

fn total_rw_locks(s: &LockStatSnapshot) -> u64 {
    s.rw_read_fast + s.rw_read_contended + s.rw_write_fast + s.rw_write_contended
}

fn total_rw_writes(s: &LockStatSnapshot) -> u64 {
    s.rw_write_fast + s.rw_write_contended
}

fn total_spin_locks(s: &LockStatSnapshot) -> u64 {
    s.spin_fast + s.spin_contended
}

fn sample_dbg_state() -> X86DebugState64Wire {
    X86DebugState64Wire {
        dr0: 0x1000,
        dr1: 0,
        dr2: 0,
        dr3: 0,
        dr6: 0,
        dr7: 1,
    }
}

#[test]
fn empty_all_12_on_process_exit_zero_lock_acquisitions() {
    let _g = LOCK_STAT_SERIAL.lock().unwrap();

    let iohid = IohidEventSysSubsystem::new();
    let pfroute = PfRouteNdpSubsystem::new();
    let kperf = KperfX86StateSubsystem::new();
    let trustcache = TrustCacheExecPolSubsystem::new();
    let machboot = MachAuditOolSubsystem::new();
    let dummynet = DummynetFqCodelSubsystem::new();
    let ioaccel = IoAccelVblankSubsystem::new();
    let tcc = TccLwcrV30Subsystem::new();
    let machreply = MachReplySyncSubsystem::new();
    let pktap = PktapMcastSubsystem::new();
    let vmcomp = VmCompressorWkdmSubsystem::new();
    let launchcons = LaunchConstraintsV31Subsystem::new();

    let before = snapshot_lock_stats();

    for pid in [0u32, 1, 42, 9999] {
        iohid.on_process_exit(pid);
        pfroute.on_process_exit(pid);
        kperf.on_process_exit(pid);
        trustcache.on_process_exit(pid);
        machboot.on_process_exit(pid);
        dummynet.on_process_exit(pid);
        ioaccel.on_process_exit(pid);
        tcc.on_process_exit(pid);
        machreply.on_process_exit(pid);
        pktap.on_process_exit(pid);
        vmcomp.on_process_exit(pid);
        launchcons.on_process_exit(pid);
    }

    // Unconfigured policy evaluation fast-paths also take 0 locks
    assert_eq!(trustcache.lookup_cdhash_binary_search_raw(&[0xAB; CDHASH_LEN]), None);
    assert_eq!(tcc.resolve_responsible_pid(77), 77);
    assert_eq!(launchcons.installed_rule(77), 0);
    assert!(launchcons.check_vma_mutation_raw(77, 0x1000, 0x1000, 1).is_ok());

    let after = snapshot_lock_stats();
    assert_eq!(total_rw_locks(&after) - total_rw_locks(&before), 0);
    assert_eq!(total_spin_locks(&after) - total_spin_locks(&before), 0);
}

#[test]
fn populated_non_matching_pid_exit_is_read_only_and_matching_cleans_0_to_n_to_0() {
    let _g = LOCK_STAT_SERIAL.lock().unwrap();

    let kperf = KperfX86StateSubsystem::new();
    let machboot = MachAuditOolSubsystem::new();
    let ioaccel = IoAccelVblankSubsystem::new();
    let tcc = TccLwcrV30Subsystem::new();
    let machreply = MachReplySyncSubsystem::new();
    let pktap = PktapMcastSubsystem::new();
    let vmcomp = VmCompressorWkdmSubsystem::new();
    let launchcons = LaunchConstraintsV31Subsystem::new();

    let pid_owner = 101u32;
    let pid_other = 202u32;

    // Populate all 8 PID-owning subsystems
    kperf.set_thread_debug_state64_raw(pid_owner, sample_dbg_state()).unwrap();
    machboot
        .register_bootstrap_service_raw(0, pid_owner, BOOTSTRAP_DOMAIN_USER, "com.rxnu.test", 0x55)
        .unwrap();
    let _ev = ioaccel.create_shared_event_raw(pid_owner, 7).unwrap();
    tcc.install_tcc_lwcr_grant_raw(0, pid_owner, TCC_SVC_FULL_DISK, 0).unwrap();
    tcc.bind_responsible_pid_raw(0, 303, pid_owner).unwrap();
    let _port = machreply
        .allocate_special_reply_port_raw(pid_owner, 1, 0xCAFE, 4, 2)
        .unwrap();
    pktap
        .update_ssm_group_filter_raw(
            pid_owner,
            1,
            AF_INET_DARWIN,
            MCAST_INCLUDE,
            [239, 1, 1, 1, 0, 0, 0, 0],
            [10, 0, 0, 1, 0, 0, 0, 0],
        )
        .unwrap();
    let page = [0u8; 4096];
    let _slot = vmcomp.compress_page_wkdm_raw(pid_owner, &page).unwrap();
    launchcons
        .install_launch_rule_raw(0, pid_owner, LC_REQ_SELF_PLATFORM)
        .unwrap();
    launchcons
        .install_vma_guard_raw(pid_owner, 0x10_0000, 0x1000, 0xDEAD_BEEF)
        .unwrap();

    // Non-matching PID exit must take ONLY .read(), ZERO .write() locks
    let before = snapshot_lock_stats();
    kperf.on_process_exit(pid_other);
    machboot.on_process_exit(pid_other);
    ioaccel.on_process_exit(pid_other);
    tcc.on_process_exit(pid_other);
    machreply.on_process_exit(pid_other);
    pktap.on_process_exit(pid_other);
    vmcomp.on_process_exit(pid_other);
    launchcons.on_process_exit(pid_other);
    let after = snapshot_lock_stats();
    assert_eq!(total_rw_writes(&after) - total_rw_writes(&before), 0);
    assert!(total_rw_locks(&after) - total_rw_locks(&before) >= 8);

    // State still intact
    assert_eq!(kperf.tracked_debug_pids_count(), 1);
    assert_eq!(machboot.active_services_count(), 1);
    assert_eq!(ioaccel.active_events_count(), 1);
    assert_eq!(tcc.active_grants_count(), 1);
    assert_eq!(tcc.responsible_bindings_count(), 1);
    assert_eq!(machreply.active_special_ports_count(), 1);
    assert_eq!(pktap.active_ssm_groups_count(), 1);
    assert_eq!(vmcomp.active_cslots_count(), 1);
    assert_eq!(launchcons.active_launch_rules_count(), 1);
    assert_eq!(launchcons.active_vma_guards_count(), 1);

    // Matching PID exit cleans N -> 0
    kperf.on_process_exit(pid_owner);
    machboot.on_process_exit(pid_owner);
    ioaccel.on_process_exit(pid_owner);
    tcc.on_process_exit(pid_owner);
    machreply.on_process_exit(pid_owner);
    pktap.on_process_exit(pid_owner);
    vmcomp.on_process_exit(pid_owner);
    launchcons.on_process_exit(pid_owner);

    assert_eq!(kperf.tracked_debug_pids_count(), 0);
    assert_eq!(machboot.active_services_count(), 0);
    assert_eq!(ioaccel.active_events_count(), 0);
    assert_eq!(tcc.active_grants_count(), 0);
    assert_eq!(tcc.responsible_bindings_count(), 0);
    assert_eq!(machreply.active_special_ports_count(), 0);
    assert_eq!(pktap.active_ssm_groups_count(), 0);
    assert_eq!(vmcomp.active_cslots_count(), 0);
    assert_eq!(launchcons.active_launch_rules_count(), 0);
    assert_eq!(launchcons.active_vma_guards_count(), 0);

    // Back to 0 lock acquisitions after cleanup!
    let before_zero = snapshot_lock_stats();
    kperf.on_process_exit(pid_owner);
    machboot.on_process_exit(pid_owner);
    ioaccel.on_process_exit(pid_owner);
    tcc.on_process_exit(pid_owner);
    machreply.on_process_exit(pid_owner);
    pktap.on_process_exit(pid_owner);
    vmcomp.on_process_exit(pid_owner);
    launchcons.on_process_exit(pid_owner);
    let after_zero = snapshot_lock_stats();
    assert_eq!(total_rw_locks(&after_zero) - total_rw_locks(&before_zero), 0);
}

#[test]
fn concurrent_8_thread_barrier_stress_reaps_cleanly_to_zero() {
    let kperf = Arc::new(KperfX86StateSubsystem::new());
    let machboot = Arc::new(MachAuditOolSubsystem::new());
    let ioaccel = Arc::new(IoAccelVblankSubsystem::new());
    let tcc = Arc::new(TccLwcrV30Subsystem::new());
    let machreply = Arc::new(MachReplySyncSubsystem::new());
    let pktap = Arc::new(PktapMcastSubsystem::new());
    let vmcomp = Arc::new(VmCompressorWkdmSubsystem::new());
    let launchcons = Arc::new(LaunchConstraintsV31Subsystem::new());

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0u32..8 {
        let kp = Arc::clone(&kperf);
        let mb = Arc::clone(&machboot);
        let ia = Arc::clone(&ioaccel);
        let tc = Arc::clone(&tcc);
        let mr = Arc::clone(&machreply);
        let pk = Arc::clone(&pktap);
        let vm = Arc::clone(&vmcomp);
        let lc = Arc::clone(&launchcons);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let pid = 1000 + tid;
            b.wait();
            for iter in 0u32..16 {
                kp.set_thread_debug_state64_raw(pid, sample_dbg_state()).unwrap();
                let svc = format!("com.rxnu.t{tid}");
                let _ = mb.register_bootstrap_service_raw(0, pid, BOOTSTRAP_DOMAIN_USER, &svc, 10 + iter);
                let _ = ia.create_shared_event_raw(pid, iter as u64);
                let _ = tc.install_tcc_lwcr_grant_raw(0, pid, TCC_SVC_FULL_DISK, 0);
                let _ = mr.allocate_special_reply_port_raw(pid, tid + 1, 0xA000 + iter as u64, 4, 2);
                let _ = pk.update_ssm_group_filter_raw(
                    pid,
                    1,
                    AF_INET_DARWIN,
                    MCAST_INCLUDE,
                    [239, 1, 1, tid as u8, 0, 0, 0, 0],
                    [10, 0, 0, 1, 0, 0, 0, 0],
                );
                let _ = vm.compress_page_wkdm_raw(pid, &[0u8; 4096]);
                let _ = lc.install_launch_rule_raw(0, pid, LC_REQ_SELF_PLATFORM);
                let _ = lc.install_vma_guard_raw(pid, 0x20_0000 + (tid as u64) * 0x10_000, 0x1000, 99);

                // Non-matching PID exit
                let other = 9000 + tid;
                kp.on_process_exit(other);
                mb.on_process_exit(other);
                ia.on_process_exit(other);
                tc.on_process_exit(other);
                mr.on_process_exit(other);
                pk.on_process_exit(other);
                vm.on_process_exit(other);
                lc.on_process_exit(other);

                // Matching PID exit
                kp.on_process_exit(pid);
                mb.on_process_exit(pid);
                ia.on_process_exit(pid);
                tc.on_process_exit(pid);
                mr.on_process_exit(pid);
                pk.on_process_exit(pid);
                vm.on_process_exit(pid);
                lc.on_process_exit(pid);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(kperf.tracked_debug_pids_count(), 0);
    assert_eq!(machboot.active_services_count(), 0);
    assert_eq!(ioaccel.active_events_count(), 0);
    assert_eq!(tcc.active_grants_count(), 0);
    assert_eq!(tcc.responsible_bindings_count(), 0);
    assert_eq!(machreply.active_special_ports_count(), 0);
    assert_eq!(pktap.active_ssm_groups_count(), 0);
    assert_eq!(vmcomp.active_cslots_count(), 0);
    assert_eq!(launchcons.active_launch_rules_count(), 0);
    assert_eq!(launchcons.active_vma_guards_count(), 0);
}
