//! Stage M150 (`v29.0.0` Sesquicentennial Major Architecture GA — 150th Milestone & 30 Intel
//! VT-d IOMMU Domains!) — External Host Integration Tests for `TrustCacheExecPolSubsystem`
//! (`/dev/trustcache`, `TrustCacheLoadWire` 32B & `TrustCacheEvalWire` 28B Codecs, Root `20B`
//! `CDHash` Ingestion Gate, Duplicate `Eexist` Guard, Sorted Lexicographical `O(log N)` Binary
//! Search, `ExecutionPolicy` `CS_VALID_DARWIN` Launch Constraint Verdict Plane, `/dev/trustcache`
//! `ioctl`s, `sysctl [1, 231]` `v29.0.0` GA Summary) and End-to-End `Phase30Hub` (`M146..M150`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iohid_event_sys::{
    IOHID_LED_CAPS_LOCK, IOHID_MOD_CAPS_LOCK, IOHID_MOD_SHIFT, NX_MOUSEMOVED,
};
use rxnu_bsd::kperf_x86_state::{
    DR7_GD_BIT, KERNEL_CANONICAL_ADDR_FLOOR, KPC_CLASS_VALID_MASK, X86DebugState64Wire,
};
use rxnu_bsd::pci_ehci2::{
    EHCI2_DEFAULT_HCI_VERSION, EHCI2_PERIODIC_SLOTS, EHCI2_VTD_DOMAIN_ID,
};
use rxnu_bsd::pf_route_ndp::{NDP_NUD_REACHABLE, RTF_GATEWAY, RTF_IFSCOPE, RTF_UP};
use rxnu_bsd::phase30_hub::Phase30Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::trustcache_execpol::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m150_01_v29_sesquicentennial_ga_constants_and_trustcache_identifiers() {
    assert_eq!(DEV_TRUSTCACHE_PATH, "/dev/trustcache");
    assert_eq!(KERN_TRUSTCACHE_V29_SUMMARY_OID, 231);
    assert_eq!(CTL_KERN_TRUSTCACHE_V29_SUMMARY, 231);
    assert_eq!(RXNU_V29_RELEASE_TAG, "v29.0.0");
    assert_eq!(RXNU_V29_MILESTONE_COUNT, 150);
    assert_eq!(RXNU_V29_VTD_DOMAINS, 30);
    assert_eq!(RXNU_V29_BSD_SYSCALL_PARITY, 455);
    assert_eq!(CDHASH_LEN, 20);
    assert_eq!(
        (TC_CATEGORY_STATIC_BASE, TC_CATEGORY_ENGINEERING_LOADABLE, TC_FLAG_AMFID_BYPASS),
        (1, 2, 1)
    );
    assert_eq!((CS_VALID_DARWIN, CS_PLATFORM_BINARY_DARWIN), (0x0000_0001, 0x0400_0000));
    assert_eq!((TC_VERDICT_DENY, TC_VERDICT_ALLOW), (0, 1));
    assert_eq!((TC_LOAD_WIRE_LEN, TC_EVAL_WIRE_LEN), (32, 28));
    assert_eq!((TC_IOC_LOAD_MODULE, TC_IOC_EVAL_EXEC), (0xC020_5401, 0xC01C_5402));
}

#[test]
fn test_m150_02_trustcache_load_32b_and_eval_28b_wire_codecs() {
    assert_eq!((TrustCacheLoadWire::SIZE, TC_LOAD_WIRE_LEN), (32, 32));
    assert_eq!((TrustCacheEvalWire::SIZE, TC_EVAL_WIRE_LEN), (28, 28));

    let cdhash = [0xA5u8; CDHASH_LEN];
    let mut load_w = TrustCacheLoadWire::new(7, TC_CATEGORY_STATIC_BASE, TC_FLAG_AMFID_BYPASS, cdhash);
    load_w.out_total_entries = 4;
    let load_b = load_w.encode();
    assert_eq!((load_b.len(), TrustCacheLoadWire::decode(&load_b)), (32, Some(load_w)));
    assert_eq!(
        TrustCacheLoadWire::decode(&TrustCacheLoadWire::zeroed().encode()),
        Some(TrustCacheLoadWire::default())
    );
    assert_eq!(
        (TrustCacheLoadWire::decode(&load_b[..31]), TrustCacheLoadWire::decode(&[])),
        (None, None)
    );

    let mut eval_w = TrustCacheEvalWire::new(cdhash, CS_VALID_DARWIN | CS_PLATFORM_BINARY_DARWIN);
    eval_w.out_verdict = TC_VERDICT_ALLOW;
    let eval_b = eval_w.encode();
    assert_eq!((eval_b.len(), TrustCacheEvalWire::decode(&eval_b)), (28, Some(eval_w)));
    assert_eq!(
        TrustCacheEvalWire::decode(&TrustCacheEvalWire::zeroed().encode()),
        Some(TrustCacheEvalWire::default())
    );
    assert_eq!(
        (TrustCacheEvalWire::decode(&eval_b[..27]), TrustCacheEvalWire::decode(&[])),
        (None, None)
    );
}

#[test]
fn test_m150_03_load_cdhash_entry_raw_root_gate_validation_and_duplicate_eexist() {
    let sub = TrustCacheExecPolSubsystem::new();
    let cdhash = [0x3Cu8; CDHASH_LEN];

    assert_eq!(sub.load_cdhash_entry_raw(501, 1, TC_CATEGORY_STATIC_BASE, 0, cdhash), Err(Errno::Eperm));
    assert_eq!(
        sub.load_cdhash_entry_raw(0, 1, TC_CATEGORY_STATIC_BASE, 0, [0u8; CDHASH_LEN]),
        Err(Errno::Einval)
    );
    assert_eq!(sub.load_cdhash_entry_raw(0, 1, 0, 0, cdhash), Err(Errno::Einval));
    assert_eq!(sub.load_cdhash_entry_raw(0, 1, 3, 0, cdhash), Err(Errno::Einval));
    assert_eq!(sub.load_cdhash_entry_raw(0, 0, TC_CATEGORY_STATIC_BASE, 0, cdhash), Err(Errno::Einval));
    assert_eq!((sub.cached_cdhashes_count(), sub.entries_loaded_count()), (0, 0));

    assert_eq!(
        sub.load_cdhash_entry_raw(0, 10, TC_CATEGORY_STATIC_BASE, TC_FLAG_AMFID_BYPASS, cdhash),
        Ok(1)
    );
    assert_eq!(
        sub.load_cdhash_entry_raw(0, 99, TC_CATEGORY_ENGINEERING_LOADABLE, 0, cdhash),
        Err(Errno::Eexist)
    );
    assert_eq!((sub.cached_cdhashes_count(), sub.entries_loaded_count()), (1, 1));
}

#[test]
fn test_m150_04_unsorted_cdhash_insertion_sorted_order_and_binary_search_lookup() {
    let sub = TrustCacheExecPolSubsystem::new();
    let (h_cc, h_11, h_ff, h_44) = (
        [0xCCu8; CDHASH_LEN],
        [0x11u8; CDHASH_LEN],
        [0xFFu8; CDHASH_LEN],
        [0x44u8; CDHASH_LEN],
    );

    assert_eq!(sub.load_cdhash_entry_raw(0, 30, TC_CATEGORY_ENGINEERING_LOADABLE, 0, h_cc), Ok(1));
    assert_eq!(sub.load_cdhash_entry_raw(0, 10, TC_CATEGORY_STATIC_BASE, TC_FLAG_AMFID_BYPASS, h_11), Ok(2));
    assert_eq!(sub.load_cdhash_entry_raw(0, 40, TC_CATEGORY_ENGINEERING_LOADABLE, 0, h_ff), Ok(3));
    assert_eq!(sub.load_cdhash_entry_raw(0, 20, TC_CATEGORY_STATIC_BASE, TC_FLAG_AMFID_BYPASS, h_44), Ok(4));

    let hashes: Vec<[u8; CDHASH_LEN]> = sub.snapshot_entries().iter().map(|e| e.cdhash).collect();
    assert_eq!(hashes, vec![h_11, h_44, h_cc, h_ff]);

    assert_eq!(
        sub.lookup_cdhash_binary_search_raw(&h_11),
        Some((10, TC_CATEGORY_STATIC_BASE, TC_FLAG_AMFID_BYPASS))
    );
    assert_eq!(
        sub.lookup_cdhash_binary_search_raw(&h_44),
        Some((20, TC_CATEGORY_STATIC_BASE, TC_FLAG_AMFID_BYPASS))
    );
    assert_eq!(
        sub.lookup_cdhash_binary_search_raw(&h_cc),
        Some((30, TC_CATEGORY_ENGINEERING_LOADABLE, 0))
    );
    assert_eq!(
        sub.lookup_cdhash_binary_search_raw(&h_ff),
        Some((40, TC_CATEGORY_ENGINEERING_LOADABLE, 0))
    );
    assert_eq!(sub.lookup_cdhash_binary_search_raw(&[0x88u8; CDHASH_LEN]), None);
    assert_eq!(sub.lookups_performed_count(), 5);
}

#[test]
fn test_m150_05_evaluate_launch_constraint_raw_cs_valid_allow_vs_eperm_denials() {
    let sub = TrustCacheExecPolSubsystem::new();
    let (trusted_hash, unknown_hash) = ([0x5Au8; CDHASH_LEN], [0xE7u8; CDHASH_LEN]);

    assert_eq!(
        sub.evaluate_launch_constraint_raw(&[0u8; CDHASH_LEN], CS_VALID_DARWIN),
        Err(Errno::Einval)
    );
    assert_eq!((sub.policy_allows_count(), sub.policy_denials_count()), (0, 0));

    sub.load_cdhash_entry_raw(0, 150, TC_CATEGORY_STATIC_BASE, TC_FLAG_AMFID_BYPASS, trusted_hash)
        .unwrap();

    assert_eq!(
        sub.evaluate_launch_constraint_raw(&trusted_hash, CS_VALID_DARWIN | CS_PLATFORM_BINARY_DARWIN),
        Ok((150, TC_CATEGORY_STATIC_BASE))
    );
    assert_eq!(sub.policy_allows_count(), 1);

    assert_eq!(sub.evaluate_launch_constraint_raw(&unknown_hash, CS_VALID_DARWIN), Err(Errno::Eperm));
    assert_eq!(sub.policy_denials_count(), 1);

    assert_eq!(sub.evaluate_launch_constraint_raw(&trusted_hash, 0), Err(Errno::Eperm));
    assert_eq!(
        sub.evaluate_launch_constraint_raw(&trusted_hash, CS_PLATFORM_BINARY_DARWIN),
        Err(Errno::Eperm)
    );
    assert_eq!(
        (sub.policy_allows_count(), sub.policy_denials_count(), sub.lookups_performed_count()),
        (1, 3, 4)
    );
}

#[test]
fn test_m150_06_ioctl_dev_trustcache_end_to_end_user_vm_dispatch() {
    let sub = TrustCacheExecPolSubsystem::new();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(15040, 501, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(15041, 0, Arc::clone(&vfs), false);
    let u_va = user_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x5D00_0000, false, true, 4096, 0, VmProt::RW).unwrap();
    let r_va = root_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x5E00_0000, false, true, 4096, 0, VmProt::RW).unwrap();

    for cmd in [TC_IOC_LOAD_MODULE, TC_IOC_EVAL_EXEC] {
        assert_eq!(sub.ioctl_dev_trustcache(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_trustcache(0xDEAD_BEEF, r_va, &root_proc), Err(Errno::Enotty));

    let cdhash = [0x7Bu8; CDHASH_LEN];
    let load_req = TrustCacheLoadWire::new(1, TC_CATEGORY_STATIC_BASE, TC_FLAG_AMFID_BYPASS, cdhash);
    user_proc.task.vm.lock().write_user_bytes(u_va, &load_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_trustcache(TC_IOC_LOAD_MODULE, u_va, &user_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(r_va, &load_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_trustcache(TC_IOC_LOAD_MODULE, r_va, &root_proc), Ok(0));
    let load_raw = root_proc.task.vm.lock().read_user_bytes(r_va, TC_LOAD_WIRE_LEN).unwrap();
    assert_eq!(TrustCacheLoadWire::decode(&load_raw).unwrap().out_total_entries, 1);
    assert_eq!(sub.ioctl_dev_trustcache(TC_IOC_LOAD_MODULE, r_va, &root_proc), Err(Errno::Eexist));

    let eval_ok = TrustCacheEvalWire::new(cdhash, CS_VALID_DARWIN);
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x40, &eval_ok.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_trustcache(TC_IOC_EVAL_EXEC, u_va + 0x40, &user_proc), Ok(0));
    let eval_raw = user_proc.task.vm.lock().read_user_bytes(u_va + 0x40, TC_EVAL_WIRE_LEN).unwrap();
    assert_eq!(TrustCacheEvalWire::decode(&eval_raw).unwrap().out_verdict, TC_VERDICT_ALLOW);

    let eval_bad = TrustCacheEvalWire::new(cdhash, 0);
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x80, &eval_bad.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_trustcache(TC_IOC_EVAL_EXEC, u_va + 0x80, &user_proc), Err(Errno::Eperm));
    assert_eq!((sub.policy_allows_count(), sub.policy_denials_count()), (1, 1));
}

#[test]
fn test_m150_07_trustcache_read_at_poll_readiness_and_format_summary() {
    let sub = TrustCacheExecPolSubsystem::default();
    assert_eq!(
        sub.format_summary(),
        "release=v29.0.0 milestones=150 vtd_domains=30 xnu_bsd_syscalls=455/455 cached_cdhashes=0 loaded=0 lookups=0 allows=0 denials=0"
    );

    let (h1, h2) = ([0x21u8; CDHASH_LEN], [0x12u8; CDHASH_LEN]);
    sub.load_cdhash_entry_raw(0, 1, TC_CATEGORY_STATIC_BASE, 1, h1).unwrap();
    sub.load_cdhash_entry_raw(0, 2, TC_CATEGORY_ENGINEERING_LOADABLE, 0, h2).unwrap();
    assert!(sub.lookup_cdhash_binary_search_raw(&h2).is_some());
    assert_eq!(sub.evaluate_launch_constraint_raw(&h1, CS_VALID_DARWIN), Ok((1, TC_CATEGORY_STATIC_BASE)));
    assert_eq!(sub.evaluate_launch_constraint_raw(&[0x99u8; CDHASH_LEN], CS_VALID_DARWIN), Err(Errno::Eperm));
    sub.on_process_exit(15070);

    let expected =
        "release=v29.0.0 milestones=150 vtd_domains=30 xnu_bsd_syscalls=455/455 cached_cdhashes=2 loaded=2 lookups=3 allows=1 denials=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let mut snap_buf = [0u8; 256];
    let n = sub.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(&snap_buf[..n], format!("{expected}\n").as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut snap_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (expected.len() + 1, true));
}

#[test]
fn test_m150_08_phase30_hub_end_to_end_m146_through_m150_integration() {
    let hub = Phase30Hub::new();
    let pid = 15080u32;

    // M146: `IOHIDSystem` (`/dev/iohid`) 2x pointer acceleration, CapsLock LED, & FIFO ring dequeue.
    hub.iohid_event_sys.set_display_bounds_raw(0, 1440, 900).unwrap();
    assert_eq!(
        hub.iohid_event_sys
            .post_hid_event_raw(NX_MOUSEMOVED, 0, 10, 6, IOHID_MOD_CAPS_LOCK | IOHID_MOD_SHIFT),
        Ok((20, 12))
    );
    assert_eq!(hub.iohid_event_sys.led_mask(), IOHID_LED_CAPS_LOCK);
    assert_eq!(hub.iohid_event_sys.dequeue_hid_event_raw().unwrap().out_cursor_x, 20);

    // M147: `PF_ROUTE` (`AF_ROUTE = 17`) `RTF_IFSCOPE` LPM FIB & IPv6 `NDP` DAD conflict detection.
    hub.pf_route_ndp
        .route_add_scoped_v4_raw(0, [10, 0, 8, 0], 24, [10, 0, 8, 1], 2, RTF_UP | RTF_GATEWAY | RTF_IFSCOPE)
        .unwrap();
    assert_eq!(
        hub.pf_route_ndp.route_lookup_lpm_v4_raw([10, 0, 8, 42], Some(2)),
        Some((2, [10, 0, 8, 1], 24))
    );
    let v6_nbr = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    hub.pf_route_ndp
        .ndp_upsert_neighbor_raw(0, v6_nbr, [0x52, 0x54, 0, 0, 8, 1], 2, NDP_NUD_REACHABLE)
        .unwrap();
    assert!(hub.pf_route_ndp.ndp_check_dad_conflict_raw(v6_nbr, [0x52, 0x54, 0, 0, 8, 9], 2));

    // M148: `kperf` / `kpc` (`/dev/kperf`) PMU sampling & Ring 3 `x86_DEBUG_STATE64` kernel VA gate.
    hub.kperf_x86_state.configure_kpc_classes_raw(0, KPC_CLASS_VALID_MASK, 10_000).unwrap();
    assert_eq!(hub.kperf_x86_state.sample_pmu_counters_raw(pid, 250_000, 180_000), Ok((250_000, 180_000)));
    let san = hub
        .kperf_x86_state
        .set_thread_debug_state64_raw(pid, X86DebugState64Wire::new(0x0000_0001_0010_0000, 0, 0, 0, 0, DR7_GD_BIT | 0x01))
        .unwrap();
    assert_eq!(san.dr7, 0x01);
    assert_eq!(
        hub.kperf_x86_state.set_thread_debug_state64_raw(
            pid,
            X86DebugState64Wire::new(KERNEL_CANONICAL_ADDR_FLOOR, 0, 0, 0, 0, 0x01),
        ),
        Err(Errno::Einval)
    );

    // M149: Intel ICH9 `ich9-usb-ehci2` (`8086:293c`, VT-d Domain `30`, `/dev/ehci1`) periodic HID poll.
    hub.pci_ehci2.attach_pci_presence(true, EHCI2_DEFAULT_HCI_VERSION, 6, 0x03, EHCI2_VTD_DOMAIN_ID);
    let ehci2 = hub.pci_ehci2.query_controller_info_raw();
    assert_eq!(
        (ehci2.vendor_id, ehci2.device_id, ehci2.vtd_domain, ehci2.periodic_frames),
        (0x8086, 0x293C, 30, EHCI2_PERIODIC_SLOTS)
    );
    assert_eq!(hub.pci_ehci2.poll_periodic_hid_raw(128), Ok(0x03));

    // M150: `TrustCache` & `ExecutionPolicy` (`v29.0.0` Sesquicentennial GA) binary-search verdict.
    let launchd_hash = [0x29u8; CDHASH_LEN];
    hub.trustcache_execpol
        .load_cdhash_entry_raw(0, 1, TC_CATEGORY_STATIC_BASE, TC_FLAG_AMFID_BYPASS, launchd_hash)
        .unwrap();
    assert_eq!(
        hub.trustcache_execpol
            .evaluate_launch_constraint_raw(&launchd_hash, CS_VALID_DARWIN | CS_PLATFORM_BINARY_DARWIN),
        Ok((1, TC_CATEGORY_STATIC_BASE))
    );
    assert!(
        hub.trustcache_execpol
            .format_summary()
            .contains("release=v29.0.0 milestones=150 vtd_domains=30 xnu_bsd_syscalls=455/455")
    );
}

#[test]
fn test_m150_09_phase30_hub_atomic_on_process_exit_teardown() {
    let hub = Phase30Hub::default();
    let (pid_e, pid_k) = (15095u32, 15096u32);

    hub.kperf_x86_state.sample_pmu_counters_raw(pid_e, 100_000, 75_000).unwrap();
    hub.kperf_x86_state.sample_pmu_counters_raw(pid_k, 200_000, 140_000).unwrap();
    hub.kperf_x86_state
        .set_thread_debug_state64_raw(pid_e, X86DebugState64Wire::new(0x0000_0001_0001_0000, 0, 0, 0, 0, 0x01))
        .unwrap();
    hub.kperf_x86_state
        .set_thread_debug_state64_raw(pid_k, X86DebugState64Wire::new(0x0000_0001_0002_0000, 0, 0, 0, 0, 0x01))
        .unwrap();

    hub.trustcache_execpol
        .load_cdhash_entry_raw(0, 7, TC_CATEGORY_STATIC_BASE, 1, [0xA1u8; CDHASH_LEN])
        .unwrap();
    hub.pf_route_ndp
        .route_add_scoped_v4_raw(0, [192, 168, 30, 0], 24, [192, 168, 30, 1], 1, RTF_UP)
        .unwrap();

    hub.on_process_exit(pid_e);

    assert!(hub.kperf_x86_state.get_thread_debug_state64_raw(pid_e).is_none());
    assert!(hub.kperf_x86_state.get_task_power_info_v2_raw(pid_e).is_none());
    assert!(hub.kperf_x86_state.get_thread_debug_state64_raw(pid_k).is_some());
    assert!(hub.kperf_x86_state.get_task_power_info_v2_raw(pid_k).is_some());
    assert_eq!(hub.kperf_x86_state.tracked_debug_pids_count(), 1);
    assert_eq!(hub.trustcache_execpol.cached_cdhashes_count(), 1);
    assert_eq!(hub.pf_route_ndp.fib_routes_count(), 1);
}
