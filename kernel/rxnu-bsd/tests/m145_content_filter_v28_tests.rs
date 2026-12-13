//! Stage M145 (`v28.0.0` Major Architecture GA — 145th Milestone & 29 Intel VT-d IOMMU Domains!)
//! — External Host Integration Tests for `ContentFilterCfilSubsystem` (`/dev/cfil`,
//! `CfilAttachWire` 16B / `CfilFlowVerdictWire` 32B Codecs, Root `com.apple.content-filter`
//! Attach Gate, Zero-Copy `CFIL_VERDICT_PEEK_PASS` Offset Depletion, Unbounded `ALLOW` Fast-Pass,
//! `DROP` `Eperm` Enforcement, `/dev/cfil` `ioctl`s, `sysctl [1, 226]` `v28.0.0` GA Summary) and
//! End-to-End `Phase29Hub` (`M141..M145`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::bond_ipsec_esp::{BOND_MODE_LACP, SADB_EALG_AES_GCM16};
use rxnu_bsd::content_filter_cfil::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::iopm_smc::{
    IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP, SMC_KEY_F0AC, THERMAL_LEVEL_SERIOUS,
};
use rxnu_bsd::mach_clock_rpc::{
    MachTimespecTuple, MIG_CLOCK_ALARM_REPLY, SYSTEM_CLOCK, TIME_RELATIVE,
};
use rxnu_bsd::pci_tulip::{
    TULIP_DEFAULT_CSR5_STATUS, TULIP_DEFAULT_MAC, TULIP_SPEED_100M_MBPS, TULIP_VTD_DOMAIN_ID,
};
use rxnu_bsd::phase29_hub::Phase29Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m145_01_v28_ga_constants_and_content_filter_identifiers() {
    assert_eq!(DEV_CFIL_PATH, "/dev/cfil");
    assert_eq!(KERN_CONTENT_FILTER_V28_SUMMARY_OID, 226);
    assert_eq!(CTL_KERN_CONTENT_FILTER_V28_SUMMARY, 226);
    assert_eq!(RXNU_V28_RELEASE_TAG, "v28.0.0");
    assert_eq!(RXNU_V28_MILESTONE_COUNT, 145);
    assert_eq!(RXNU_V28_VTD_DOMAINS, 29);
    assert_eq!(RXNU_V28_BSD_SYSCALL_PARITY, 455);
    assert_eq!(CFIL_CONTROL_NAME, "com.apple.content-filter");
    assert_eq!(CFIL_DNSPROXY_CONTROL_NAME, "com.apple.net.dnsproxy");
    assert_eq!(
        (CFIL_ATTACH_FLAG_SOCKET_FILTER, CFIL_ATTACH_FLAG_DNS_PROXY),
        (1, 2)
    );
    assert_eq!(
        (
            CFIL_VERDICT_ALLOW,
            CFIL_VERDICT_DROP,
            CFIL_VERDICT_PEEK_PASS,
            CFIL_PASS_OFFSET_UNLIMITED,
            CFIL_MAX_FILTERS,
        ),
        (1, 2, 3, u64::MAX, 8)
    );
    assert_eq!(
        (CFIL_ATTACH_WIRE_LEN, CFIL_FLOW_VERDICT_WIRE_LEN, CFIL_DETACH_WIRE_LEN),
        (16, 32, 4)
    );
    assert_eq!(
        (CFIL_IOC_ATTACH_FILTER, CFIL_IOC_EVAL_FLOW, CFIL_IOC_DETACH_FILTER),
        (0xC010_4601, 0xC020_4602, 0x8004_4603)
    );
}

#[test]
fn test_m145_02_cfil_attach_16b_and_flow_verdict_32b_wire_codecs() {
    assert_eq!((CfilAttachWire::SIZE, CFIL_ATTACH_WIRE_LEN), (16, 16));
    assert_eq!((CfilFlowVerdictWire::SIZE, CFIL_FLOW_VERDICT_WIRE_LEN), (32, 32));

    let mut att = CfilAttachWire::new(7, CFIL_ATTACH_FLAG_SOCKET_FILTER | CFIL_ATTACH_FLAG_DNS_PROXY);
    att.out_kcunit = 3;
    let att_b = att.encode();
    assert_eq!((att_b.len(), CfilAttachWire::decode(&att_b)), (16, Some(att)));
    assert_eq!(
        CfilAttachWire::decode(&CfilAttachWire::zeroed().encode()),
        Some(CfilAttachWire::default())
    );
    assert_eq!((CfilAttachWire::decode(&att_b[..15]), CfilAttachWire::decode(&[])), (None, None));

    let verd = CfilFlowVerdictWire::new(3, CFIL_VERDICT_PEEK_PASS, 0xABCD_0001, 4096, 512);
    let verd_b = verd.encode();
    assert_eq!((verd_b.len(), CfilFlowVerdictWire::decode(&verd_b)), (32, Some(verd)));
    assert_eq!(
        CfilFlowVerdictWire::decode(&CfilFlowVerdictWire::zeroed().encode()),
        Some(CfilFlowVerdictWire::default())
    );
    assert_eq!(
        (CfilFlowVerdictWire::decode(&verd_b[..31]), CfilFlowVerdictWire::decode(&[])),
        (None, None)
    );
}

#[test]
fn test_m145_03_attach_filter_raw_root_gate_necp_validation_and_max_filters_cap() {
    let sub = ContentFilterCfilSubsystem::new();
    let pid = 14503u32;

    assert_eq!(sub.attach_filter_raw(501, pid, 1, CFIL_ATTACH_FLAG_SOCKET_FILTER), Err(Errno::Eperm));
    assert_eq!(sub.attach_filter_raw(0, pid, 0, CFIL_ATTACH_FLAG_SOCKET_FILTER), Err(Errno::Einval));
    assert_eq!(sub.active_filters_count(), 0);

    let kcu1 = sub
        .attach_filter_raw(0, pid, 10, CFIL_ATTACH_FLAG_SOCKET_FILTER)
        .unwrap();
    assert_eq!(kcu1, 1);
    assert_eq!(
        sub.inspect_filter(kcu1),
        Some(CfilFilterSnapshot {
            kcunit: 1,
            owner_pid: pid,
            necp_control_unit: 10,
            flags: CFIL_ATTACH_FLAG_SOCKET_FILTER,
            tracked_flows: 0,
        })
    );

    for i in 2..=(CFIL_MAX_FILTERS as u32) {
        assert_eq!(sub.attach_filter_raw(0, pid + i, 10 + i, 1).unwrap(), i);
    }
    assert_eq!(sub.attach_filter_raw(0, pid + 99, 99, 1), Err(Errno::Enomem));
    assert_eq!(
        (sub.active_filters_count(), sub.filters_attached_count()),
        (CFIL_MAX_FILTERS, CFIL_MAX_FILTERS as u64)
    );
}

#[test]
fn test_m145_04_peek_pass_zero_copy_offset_depletion_to_exhaustion() {
    let sub = ContentFilterCfilSubsystem::new();
    let (owner_pid, other_pid) = (14510u32, 14511u32);
    let kcu = sub.attach_filter_raw(0, owner_pid, 1, 1).unwrap();
    let sock_id = 0x1001u64;

    assert_eq!(sub.apply_flow_verdict_raw(other_pid, kcu, sock_id, CFIL_VERDICT_PEEK_PASS, 1024), Err(Errno::Enoent));
    assert_eq!(sub.apply_flow_verdict_raw(owner_pid, 999, sock_id, CFIL_VERDICT_PEEK_PASS, 1024), Err(Errno::Enoent));
    assert_eq!(sub.apply_flow_verdict_raw(owner_pid, kcu, 0, CFIL_VERDICT_PEEK_PASS, 1024), Err(Errno::Einval));
    assert_eq!(sub.apply_flow_verdict_raw(owner_pid, kcu, sock_id, 0, 1024), Err(Errno::Einval));
    assert_eq!(sub.apply_flow_verdict_raw(owner_pid, kcu, sock_id, 4, 1024), Err(Errno::Einval));

    // Grant a 1024-byte zero-copy `CFIL_VERDICT_PEEK_PASS` window.
    sub.apply_flow_verdict_raw(owner_pid, kcu, sock_id, CFIL_VERDICT_PEEK_PASS, 1024)
        .unwrap();
    assert_eq!(sub.inspect_stream_chunk_raw(kcu, sock_id, 0), Err(Errno::Einval));
    assert_eq!(sub.inspect_stream_chunk_raw(999, sock_id, 64), Err(Errno::Enoent));
    assert_eq!(sub.inspect_stream_chunk_raw(kcu, 0x9999, 64), Err(Errno::Enoent));

    // Deplete 600B + 424B = 1024B via kernel fast-pass (`Ok(true)`), then exhaust -> `Ok(false)`.
    assert_eq!(sub.inspect_stream_chunk_raw(kcu, sock_id, 600), Ok(true));
    assert_eq!(sub.inspect_flow(kcu, sock_id).unwrap().remaining_pass_offset, 424);
    assert_eq!(sub.inspect_stream_chunk_raw(kcu, sock_id, 500), Ok(false));
    assert_eq!(sub.inspect_stream_chunk_raw(kcu, sock_id, 424), Ok(true));
    assert_eq!(sub.inspect_flow(kcu, sock_id).unwrap().remaining_pass_offset, 0);
    assert_eq!(sub.inspect_stream_chunk_raw(kcu, sock_id, 1), Ok(false));
    assert_eq!(sub.fast_passed_bytes_count(), 1024);
}

#[test]
fn test_m145_05_unlimited_allow_fast_pass_and_drop_eperm_enforcement() {
    let sub = ContentFilterCfilSubsystem::new();
    let pid = 14520u32;
    let kcu = sub
        .attach_filter_raw(0, pid, 2, CFIL_ATTACH_FLAG_SOCKET_FILTER)
        .unwrap();
    let (sock_allow, sock_drop) = (0x2001u64, 0x2002u64);

    sub.apply_flow_verdict_raw(pid, kcu, sock_allow, CFIL_VERDICT_ALLOW, 0)
        .unwrap();
    assert_eq!(
        sub.inspect_flow(kcu, sock_allow),
        Some(CfilFlowSnapshot {
            sock_id: sock_allow,
            verdict: CFIL_VERDICT_ALLOW,
            blocked: false,
            remaining_pass_offset: CFIL_PASS_OFFSET_UNLIMITED,
        })
    );
    assert_eq!(sub.inspect_stream_chunk_raw(kcu, sock_allow, 4096), Ok(true));
    assert_eq!(sub.inspect_stream_chunk_raw(kcu, sock_allow, 8192), Ok(true));
    assert_eq!(sub.fast_passed_bytes_count(), 4096 + 8192);

    sub.apply_flow_verdict_raw(pid, kcu, sock_drop, CFIL_VERDICT_DROP, 0)
        .unwrap();
    assert_eq!(
        sub.inspect_stream_chunk_raw(kcu, sock_drop, 256),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.inspect_stream_chunk_raw(kcu, sock_drop, 128),
        Err(Errno::Eperm)
    );
    assert_eq!(
        (sub.verdict_drops_count(), sub.dropped_bytes_count(), sub.tracked_flows_count()),
        (1, 384, 2)
    );
}

#[test]
fn test_m145_06_detach_filter_raw_and_on_process_exit_cleanup() {
    let sub = ContentFilterCfilSubsystem::new();
    let (pid_a, pid_b) = (14530u32, 14531u32);

    let k_a1 = sub.attach_filter_raw(0, pid_a, 1, 1).unwrap();
    let k_a2 = sub.attach_filter_raw(0, pid_a, 2, 1).unwrap();
    let k_b1 = sub.attach_filter_raw(0, pid_b, 3, 2).unwrap();
    sub.apply_flow_verdict_raw(pid_a, k_a1, 10, CFIL_VERDICT_ALLOW, 0).unwrap();
    sub.apply_flow_verdict_raw(pid_a, k_a2, 20, CFIL_VERDICT_PEEK_PASS, 512).unwrap();
    sub.apply_flow_verdict_raw(pid_b, k_b1, 30, CFIL_VERDICT_ALLOW, 0).unwrap();

    assert_eq!(sub.detach_filter_raw(pid_b, k_a1), Err(Errno::Enoent));
    assert_eq!(sub.detach_filter_raw(pid_a, k_a1), Ok(()));
    assert_eq!(sub.detach_filter_raw(pid_a, k_a1), Err(Errno::Enoent));
    assert_eq!((sub.active_filters_count(), sub.tracked_flows_count()), (2, 2));

    sub.on_process_exit(pid_a);
    assert_eq!(sub.inspect_filter(k_a2), None);
    assert!(sub.inspect_filter(k_b1).is_some());
    assert_eq!((sub.active_filters_count(), sub.tracked_flows_count()), (1, 1));
}

#[test]
fn test_m145_07_ioctl_dev_cfil_end_to_end_user_vm_dispatch() {
    let sub = ContentFilterCfilSubsystem::new();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(14540, 501, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(14541, 0, Arc::clone(&vfs), false);
    let u_va = user_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x5800_0000, false, true, 4096, 0, VmProt::RW).unwrap();
    let r_va = root_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x5900_0000, false, true, 4096, 0, VmProt::RW).unwrap();

    let att_req = CfilAttachWire::new(5, CFIL_ATTACH_FLAG_SOCKET_FILTER);
    user_proc.task.vm.lock().write_user_bytes(u_va, &att_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_cfil(CFIL_IOC_ATTACH_FILTER, u_va, &user_proc), Err(Errno::Eperm));

    for cmd in [CFIL_IOC_ATTACH_FILTER, CFIL_IOC_EVAL_FLOW, CFIL_IOC_DETACH_FILTER] {
        assert_eq!(sub.ioctl_dev_cfil(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_cfil(0xDEAD_BEEF, r_va, &root_proc), Err(Errno::Enotty));

    root_proc.task.vm.lock().write_user_bytes(r_va, &att_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_cfil(CFIL_IOC_ATTACH_FILTER, r_va, &root_proc), Ok(0));
    let att_raw = root_proc.task.vm.lock().read_user_bytes(r_va, CFIL_ATTACH_WIRE_LEN).unwrap();
    let kcunit = CfilAttachWire::decode(&att_raw).unwrap().out_kcunit;
    assert_eq!(kcunit, 1);

    let peek_flow = CfilFlowVerdictWire::new(kcunit, CFIL_VERDICT_PEEK_PASS, 0x3001, 1024, 256);
    root_proc.task.vm.lock().write_user_bytes(r_va + 0x40, &peek_flow.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_cfil(CFIL_IOC_EVAL_FLOW, r_va + 0x40, &root_proc), Ok(0));
    assert_eq!(sub.fast_passed_bytes_count(), 256);

    let drop_flow = CfilFlowVerdictWire::new(kcunit, CFIL_VERDICT_DROP, 0x3002, 0, 128);
    root_proc.task.vm.lock().write_user_bytes(r_va + 0x80, &drop_flow.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_cfil(CFIL_IOC_EVAL_FLOW, r_va + 0x80, &root_proc), Err(Errno::Eperm));
    assert_eq!(sub.dropped_bytes_count(), 128);

    root_proc.task.vm.lock().write_user_bytes(r_va + 0xC0, &kcunit.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_cfil(CFIL_IOC_DETACH_FILTER, r_va + 0xC0, &root_proc), Ok(0));
    assert_eq!(sub.active_filters_count(), 0);
}

#[test]
fn test_m145_08_content_filter_read_at_poll_readiness_and_format_summary() {
    let sub = ContentFilterCfilSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "release=v28.0.0 milestones=145 vtd_domains=29 xnu_bsd_syscalls=455/455 active_filters=0 tracked_flows=0 filters_attached=0 verdicts=0 drops=0 fast_pass_bytes=0 dropped_bytes=0"
    );

    let k1 = sub.attach_filter_raw(0, 14580, 1, 1).unwrap();
    let k2 = sub.attach_filter_raw(0, 14581, 2, 2).unwrap();
    sub.apply_flow_verdict_raw(14580, k1, 101, CFIL_VERDICT_ALLOW, 0).unwrap();
    assert_eq!(sub.inspect_stream_chunk_raw(k1, 101, 512), Ok(true));
    sub.apply_flow_verdict_raw(14581, k2, 202, CFIL_VERDICT_DROP, 0).unwrap();
    assert_eq!(sub.inspect_stream_chunk_raw(k2, 202, 64), Err(Errno::Eperm));
    sub.detach_filter_raw(14580, k1).unwrap();

    let expected =
        "release=v28.0.0 milestones=145 vtd_domains=29 xnu_bsd_syscalls=455/455 active_filters=1 tracked_flows=1 filters_attached=2 verdicts=2 drops=1 fast_pass_bytes=512 dropped_bytes=64";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let mut snap_buf = [0u8; 256];
    let n = sub.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(&snap_buf[..n], format!("{expected}\n").as_bytes());
    assert_eq!(sub.poll_readiness(), (expected.len() + 1, true));
}

#[test]
fn test_m145_09_phase29_hub_end_to_end_m141_through_m145_integration() {
    let hub = Phase29Hub::new();
    let pid = 14590u32;

    // M141: Mach `clock` service lookup, time query, and asynchronous `clock_alarm` fire.
    assert_eq!(hub.mach_clock_rpc.get_clock_service_port_raw(pid, SYSTEM_CLOCK), Ok(0xC100));
    assert_eq!(hub.mach_clock_rpc.clock_get_time_raw(SYSTEM_CLOCK, 2_500_000_000).unwrap().tv_sec, 2);
    let aid = hub
        .mach_clock_rpc
        .schedule_clock_alarm_raw(pid, SYSTEM_CLOCK, TIME_RELATIVE, MachTimespecTuple::new(0, 50_000), 0x77, 1_000)
        .unwrap();
    assert!(hub.mach_clock_rpc.inspect_alarm(aid).is_some());
    assert_eq!(hub.mach_clock_rpc.poll_and_fire_due_alarms_raw(60_000), 1);
    assert_eq!(hub.mach_clock_rpc.last_alarm_reply_delivery(), (MIG_CLOCK_ALARM_REPLY, 0x77));

    // M142: `if_bond` IEEE `802.3ad` LACP port selection + `PF_KEY_V2` SADB & `IPsec ESP` anti-replay.
    hub.bond_ipsec_esp.create_bond_lacp_raw(0, 0, BOND_MODE_LACP).unwrap();
    hub.bond_ipsec_esp.bond_add_distributing_port_raw(0, 1).unwrap();
    hub.bond_ipsec_esp.bond_add_distributing_port_raw(0, 5).unwrap();
    assert_eq!(hub.bond_ipsec_esp.bond_select_egress_port_raw(0, 3), Ok(5));
    hub.bond_ipsec_esp.sadb_add_esp_sa_raw(0, 0x0100, [10, 0, 7, 2], SADB_EALG_AES_GCM16, 0xBEEF).unwrap();
    hub.bond_ipsec_esp.esp_check_and_advance_replay_raw(0x0100, 1, 128).unwrap();
    assert_eq!(hub.bond_ipsec_esp.esp_check_and_advance_replay_raw(0x0100, 1, 128), Err(Errno::Eacces));

    // M143: `IOPMrootDomain` sleep assertion, thermal level, and `AppleSMC` fan target.
    hub.iopm_smc.write_smc_fan_target_raw(0, 3100).unwrap();
    assert!(hub.iopm_smc.read_smc_key_raw(SMC_KEY_F0AC).is_ok());
    let pm_id = hub.iopm_smc.create_power_assertion_raw(pid, IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP).unwrap();
    assert!(hub.iopm_smc.is_system_idle_sleep_prevented());
    hub.iopm_smc.set_thermal_pressure_level_raw(0, THERMAL_LEVEL_SERIOUS).unwrap();
    hub.iopm_smc.release_power_assertion_raw(pid, pm_id).unwrap();

    // M144: DECchip `21143` `tulip` (`1011:0019`, VT-d Domain `29`) presence & L2 probe TX.
    hub.pci_tulip.attach_pci_presence(true, TULIP_DEFAULT_CSR5_STATUS, TULIP_DEFAULT_MAC, true, TULIP_SPEED_100M_MBPS, TULIP_VTD_DOMAIN_ID);
    let nic = hub.pci_tulip.query_nic_info_raw();
    assert_eq!((nic.vendor_id, nic.device_id, nic.vtd_domain, nic.speed_mbps), (0x1011, 0x0019, 29, 100));
    assert_eq!(hub.pci_tulip.transmit_eth_frame_raw(&[0x55; 64]), Ok(64));

    // M145: `ContentFilter` (`v28.0.0` GA) stream verdict engine.
    let kcu = hub.content_filter_cfil.attach_filter_raw(0, pid, 1, CFIL_ATTACH_FLAG_SOCKET_FILTER).unwrap();
    hub.content_filter_cfil.apply_flow_verdict_raw(pid, kcu, 0x9001, CFIL_VERDICT_PEEK_PASS, 256).unwrap();
    assert_eq!(hub.content_filter_cfil.inspect_stream_chunk_raw(kcu, 0x9001, 256), Ok(true));
    assert_eq!(hub.content_filter_cfil.inspect_stream_chunk_raw(kcu, 0x9001, 1), Ok(false));
    assert!(hub.content_filter_cfil.format_summary().contains("release=v28.0.0 milestones=145 vtd_domains=29 xnu_bsd_syscalls=455/455"));
}

#[test]
fn test_m145_10_phase29_hub_atomic_on_process_exit_teardown() {
    let hub = Phase29Hub::new();
    let (pid_e, pid_k) = (14595u32, 14596u32);

    let al_e = hub
        .mach_clock_rpc
        .schedule_clock_alarm_raw(pid_e, SYSTEM_CLOCK, TIME_RELATIVE, MachTimespecTuple::new(5, 0), 0x11, 0)
        .unwrap();
    let al_k = hub
        .mach_clock_rpc
        .schedule_clock_alarm_raw(pid_k, SYSTEM_CLOCK, TIME_RELATIVE, MachTimespecTuple::new(5, 0), 0x22, 0)
        .unwrap();

    let pm_e = hub.iopm_smc.create_power_assertion_raw(pid_e, IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP).unwrap();
    let pm_k = hub.iopm_smc.create_power_assertion_raw(pid_k, 2).unwrap();
    assert!(hub.iopm_smc.is_system_idle_sleep_prevented());

    let cf_e = hub.content_filter_cfil.attach_filter_raw(0, pid_e, 1, 1).unwrap();
    let cf_k = hub.content_filter_cfil.attach_filter_raw(0, pid_k, 2, 1).unwrap();
    hub.content_filter_cfil.apply_flow_verdict_raw(pid_e, cf_e, 1, CFIL_VERDICT_ALLOW, 0).unwrap();
    hub.content_filter_cfil.apply_flow_verdict_raw(pid_k, cf_k, 2, CFIL_VERDICT_ALLOW, 0).unwrap();

    hub.on_process_exit(pid_e);

    assert!(hub.mach_clock_rpc.inspect_alarm(al_e).is_none());
    assert!(hub.mach_clock_rpc.inspect_alarm(al_k).is_some());
    assert!(hub.iopm_smc.inspect_assertion(pm_e).is_none());
    assert!(hub.iopm_smc.inspect_assertion(pm_k).is_some());
    assert!(!hub.iopm_smc.is_system_idle_sleep_prevented());
    assert!(hub.content_filter_cfil.inspect_filter(cf_e).is_none());
    assert!(hub.content_filter_cfil.inspect_filter(cf_k).is_some());
    assert_eq!(
        (hub.content_filter_cfil.active_filters_count(), hub.content_filter_cfil.tracked_flows_count()),
        (1, 1)
    );
}
