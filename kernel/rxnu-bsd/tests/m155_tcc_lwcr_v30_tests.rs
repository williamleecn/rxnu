//! Stage M155 (`v30.0.0` Tricennial Major Architecture GA — 155th Milestone & 31 Intel VT-d
//! IOMMU Domains!) — External Host Integration Tests for `TccLwcrV30Subsystem` (`/dev/tcc`,
//! `TccGrantWire` 24B & `TccEvalWire` 24B Codecs, Root-Gated Multi-Hop `child -> mid -> root_resp`
//! `responsible_pid` Attribution Chain, `LightweightCodeRequirements` `LWCR` Bitmask Verdict
//! Plane, `/dev/tcc` `ioctl`s, `sysctl [1, 236]` `v30.0.0` GA Summary) and End-to-End `Phase31Hub`
//! (`M151..M155`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::dummynet_fqcodel::{
    FQCODEL_ACTION_ECN_CE_MARKED, FQCODEL_ACTION_PASS, IFCQ_SC_BE, IFCQ_SC_VO, IP_ECN_CE,
    IP_ECN_ECT0,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::ioaccel_vblank::{IOACCEL_MEM_EXEC_SHADER, IOACCEL_MEM_READ, IOACCEL_MEM_WRITE};
use rxnu_bsd::mach_audit_ool::{BOOTSTRAP_DOMAIN_SYSTEM, BOOTSTRAP_DOMAIN_USER};
use rxnu_bsd::pci_megasas::{
    MEGASAS_VTD_DOMAIN_ID, MFI_DCMD_CTRL_GET_INFO, MFI_FWSTATE_OPERATIONAL, MFI_STAT_OK,
};
use rxnu_bsd::phase31_hub::Phase31Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::tcc_lwcr_v30::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m155_01_v30_tricennial_ga_constants_and_tcc_lwcr_identifiers() {
    assert_eq!(DEV_TCC_PATH, "/dev/tcc");
    assert_eq!(KERN_TCC_LWCR_V30_SUMMARY_OID, 236);
    assert_eq!(CTL_KERN_TCC_LWCR_V30_SUMMARY, 236);
    assert_eq!(RXNU_V30_RELEASE_TAG, "v30.0.0");
    assert_eq!(RXNU_V30_MILESTONE_COUNT, 155);
    assert_eq!(RXNU_V30_VTD_DOMAINS, 31);
    assert_eq!(RXNU_V30_BSD_SYSCALL_PARITY, 455);
    assert_eq!(
        (TCC_SVC_FULL_DISK, TCC_SVC_CAMERA, TCC_SVC_MICROPHONE, TCC_SVC_SCREEN_CAPTURE, TCC_SVC_VALID_MASK),
        (1, 2, 3, 4, 0xF)
    );
    assert_eq!(
        (LWCR_CAT_PLATFORM_BINARY, LWCR_CAT_DEVELOPER_ID, LWCR_CAT_NOTARIZED),
        (1, 2, 4)
    );
    assert_eq!(TCC_MAX_RESP_CHAIN_HOPS, 8);
    assert_eq!((TCC_OP_INSTALL_GRANT, TCC_OP_BIND_RESPONSIBLE), (1, 2));
    assert_eq!((TCC_VERDICT_DENY, TCC_VERDICT_ALLOW), (0, 1));
    assert_eq!((TCC_GRANT_WIRE_LEN, TCC_EVAL_WIRE_LEN), (24, 24));
    assert_eq!((TCC_IOC_BIND_GRANT, TCC_IOC_EVAL_ACCESS), (0xC018_5411, 0xC018_5412));
    assert_eq!(
        (tcc_service_bit(0), tcc_service_bit(1), tcc_service_bit(4), tcc_service_bit(5)),
        (None, Some(1), Some(8), None)
    );
}

#[test]
fn test_m155_02_tcc_grant_24b_and_tcc_eval_24b_wire_codecs() {
    assert_eq!((TccGrantWire::SIZE, TCC_GRANT_WIRE_LEN), (24, 24));
    assert_eq!((TccEvalWire::SIZE, TCC_EVAL_WIRE_LEN), (24, 24));

    let grant_w = TccGrantWire::new_install_grant(420, 0x9, LWCR_CAT_DEVELOPER_ID | LWCR_CAT_NOTARIZED);
    let grant_b = grant_w.encode();
    assert_eq!((grant_b.len(), TccGrantWire::decode(&grant_b)), (24, Some(grant_w)));

    let bind_w = TccGrantWire::new_bind_responsible(421, 420);
    assert_eq!(TccGrantWire::decode(&bind_w.encode()), Some(bind_w));
    assert_eq!(
        TccGrantWire::decode(&TccGrantWire::zeroed().encode()),
        Some(TccGrantWire::default())
    );
    assert_eq!((TccGrantWire::decode(&grant_b[..23]), TccGrantWire::decode(&[])), (None, None));

    let mut eval_w = TccEvalWire::new(
        421,
        TCC_SVC_SCREEN_CAPTURE,
        LWCR_CAT_DEVELOPER_ID | LWCR_CAT_NOTARIZED,
    );
    eval_w.out_responsible_pid = 420;
    eval_w.out_verdict = TCC_VERDICT_ALLOW;
    let eval_b = eval_w.encode();
    assert_eq!((eval_b.len(), TccEvalWire::decode(&eval_b)), (24, Some(eval_w)));
    assert_eq!(
        TccEvalWire::decode(&TccEvalWire::zeroed().encode()),
        Some(TccEvalWire::default())
    );
    assert_eq!((TccEvalWire::decode(&eval_b[..23]), TccEvalWire::decode(&[])), (None, None));
}

#[test]
fn test_m155_03_bind_responsible_pid_raw_root_gate_and_multihop_chain_resolution() {
    let sub = TccLwcrV30Subsystem::new();

    assert_eq!(sub.bind_responsible_pid_raw(501, 200, 100), Err(Errno::Eperm));
    assert_eq!(sub.bind_responsible_pid_raw(0, 0, 100), Err(Errno::Einval));
    assert_eq!(sub.bind_responsible_pid_raw(0, 200, 0), Err(Errno::Einval));
    assert_eq!(sub.bind_responsible_pid_raw(0, 200, 200), Err(Errno::Einval));
    assert_eq!((sub.resolve_responsible_pid(0), sub.resolve_responsible_pid(999)), (0, 999));

    // Multi-hop attribution chain `child (303) -> mid (302) -> root_resp (301)`.
    sub.bind_responsible_pid_raw(0, 303, 302).unwrap();
    sub.bind_responsible_pid_raw(0, 302, 301).unwrap();
    assert_eq!(sub.responsible_bindings_count(), 2);
    assert_eq!(
        (sub.resolve_responsible_pid(303), sub.resolve_responsible_pid(302), sub.resolve_responsible_pid(301)),
        (301, 301, 301)
    );

    // Cycle protection (`303 -> 302 -> 301 -> 303`) halts cleanly without infinite recursion.
    sub.bind_responsible_pid_raw(0, 301, 303).unwrap();
    assert_eq!(sub.resolve_responsible_pid(303), 301);

    // Rebinding `302 -> 300` updates existing child entry in-place.
    sub.bind_responsible_pid_raw(0, 302, 300).unwrap();
    assert_eq!(sub.resolve_responsible_pid(303), 300);
}

#[test]
fn test_m155_04_install_tcc_lwcr_grant_raw_privileges_bounds_and_supersede() {
    let sub = TccLwcrV30Subsystem::new();

    assert_eq!(sub.install_tcc_lwcr_grant_raw(501, 400, 0x1, LWCR_CAT_PLATFORM_BINARY), Err(Errno::Eperm));
    assert_eq!(sub.install_tcc_lwcr_grant_raw(0, 0, 0x1, LWCR_CAT_PLATFORM_BINARY), Err(Errno::Einval));
    assert_eq!(sub.install_tcc_lwcr_grant_raw(0, 400, 0, LWCR_CAT_PLATFORM_BINARY), Err(Errno::Einval));
    assert_eq!(sub.install_tcc_lwcr_grant_raw(0, 400, 0x10, LWCR_CAT_PLATFORM_BINARY), Err(Errno::Einval));
    assert_eq!((sub.active_grants_count(), sub.grants_installed_count()), (0, 0));

    sub.install_tcc_lwcr_grant_raw(0, 400, 0b0011, LWCR_CAT_PLATFORM_BINARY).unwrap();
    assert_eq!((sub.active_grants_count(), sub.grants_installed_count()), (1, 1));

    sub.install_tcc_lwcr_grant_raw(0, 400, 0b0011, LWCR_CAT_DEVELOPER_ID | LWCR_CAT_NOTARIZED)
        .unwrap();
    assert_eq!((sub.active_grants_count(), sub.grants_installed_count()), (1, 2));
    assert_eq!(
        sub.snapshot_grants(),
        vec![TccGrantSnapshot {
            responsible_pid: 400,
            service_mask: 0b0011,
            required_lwcr_mask: LWCR_CAT_DEVELOPER_ID | LWCR_CAT_NOTARIZED,
        }]
    );
}

#[test]
fn test_m155_05_evaluate_tcc_access_raw_attributed_allow_vs_lwcr_and_service_denials() {
    let sub = TccLwcrV30Subsystem::new();
    let (root_resp, mid_pid, child_pid) = (500u32, 501u32, 502u32);
    let dev_notarized = LWCR_CAT_DEVELOPER_ID | LWCR_CAT_NOTARIZED;

    sub.bind_responsible_pid_raw(0, child_pid, mid_pid).unwrap();
    sub.bind_responsible_pid_raw(0, mid_pid, root_resp).unwrap();
    sub.install_tcc_lwcr_grant_raw(0, root_resp, 0x9, dev_notarized).unwrap();

    assert_eq!(sub.evaluate_tcc_access_raw(0, TCC_SVC_FULL_DISK, dev_notarized), Err(Errno::Einval));
    assert_eq!(sub.evaluate_tcc_access_raw(child_pid, 0, dev_notarized), Err(Errno::Einval));
    assert_eq!(sub.evaluate_tcc_access_raw(child_pid, 5, dev_notarized), Err(Errno::Einval));
    assert_eq!((sub.tcc_allows_count(), sub.tcc_denials_count()), (0, 0));

    // Attributed grandchild with superset `LWCR` succeeds and resolves `root_resp`.
    assert_eq!(
        sub.evaluate_tcc_access_raw(child_pid, TCC_SVC_SCREEN_CAPTURE, LWCR_CAT_PLATFORM_BINARY | dev_notarized),
        Ok(root_resp)
    );
    assert_eq!(sub.evaluate_tcc_access_raw(root_resp, TCC_SVC_FULL_DISK, dev_notarized), Ok(root_resp));
    assert_eq!(sub.tcc_allows_count(), 2);

    // Missing required `LWCR_CAT_NOTARIZED` bit or ungranted services fail with `Eperm` (`tcc_denials++`).
    assert_eq!(
        sub.evaluate_tcc_access_raw(child_pid, TCC_SVC_SCREEN_CAPTURE, LWCR_CAT_DEVELOPER_ID),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.tcc_denials_count(), 1);
    assert_eq!(sub.evaluate_tcc_access_raw(child_pid, TCC_SVC_CAMERA, dev_notarized), Err(Errno::Eperm));
    assert_eq!(sub.evaluate_tcc_access_raw(child_pid, TCC_SVC_MICROPHONE, dev_notarized), Err(Errno::Eperm));
    assert_eq!(sub.evaluate_tcc_access_raw(999, TCC_SVC_FULL_DISK, dev_notarized), Err(Errno::Eperm));
    assert_eq!((sub.tcc_allows_count(), sub.tcc_denials_count()), (2, 4));
}

#[test]
fn test_m155_06_ioctl_dev_tcc_end_to_end_user_vm_dispatch() {
    let sub = TccLwcrV30Subsystem::new();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(15540, 501, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(15541, 0, Arc::clone(&vfs), false);
    let u_va = user_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x5D00_0000, false, true, 4096, 0, VmProt::RW).unwrap();
    let r_va = root_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x5E00_0000, false, true, 4096, 0, VmProt::RW).unwrap();

    for cmd in [TCC_IOC_BIND_GRANT, TCC_IOC_EVAL_ACCESS] {
        assert_eq!(sub.ioctl_dev_tcc(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_tcc(0xDEAD_BEEF, r_va, &root_proc), Err(Errno::Enotty));

    let grant_req = TccGrantWire::new_install_grant(root_proc.pid, 0x8, LWCR_CAT_PLATFORM_BINARY);
    user_proc.task.vm.lock().write_user_bytes(u_va, &grant_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcc(TCC_IOC_BIND_GRANT, u_va, &user_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(r_va, &grant_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcc(TCC_IOC_BIND_GRANT, r_va, &root_proc), Ok(0));

    let bind_req = TccGrantWire::new_bind_responsible(user_proc.pid, root_proc.pid);
    root_proc.task.vm.lock().write_user_bytes(r_va, &bind_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcc(TCC_IOC_BIND_GRANT, r_va, &root_proc), Ok(0));

    let eval_ok = TccEvalWire::new(user_proc.pid, TCC_SVC_SCREEN_CAPTURE, LWCR_CAT_PLATFORM_BINARY);
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x40, &eval_ok.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcc(TCC_IOC_EVAL_ACCESS, u_va + 0x40, &user_proc), Ok(0));
    let eval_raw = user_proc.task.vm.lock().read_user_bytes(u_va + 0x40, TCC_EVAL_WIRE_LEN).unwrap();
    let eval_out = TccEvalWire::decode(&eval_raw).unwrap();
    assert_eq!((eval_out.out_responsible_pid, eval_out.out_verdict), (root_proc.pid, TCC_VERDICT_ALLOW));

    let eval_bad = TccEvalWire::new(user_proc.pid, TCC_SVC_SCREEN_CAPTURE, 0);
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x80, &eval_bad.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tcc(TCC_IOC_EVAL_ACCESS, u_va + 0x80, &user_proc), Err(Errno::Eperm));
    assert_eq!((sub.tcc_allows_count(), sub.tcc_denials_count()), (1, 1));
}

#[test]
fn test_m155_07_tcc_read_at_poll_readiness_and_format_summary() {
    let sub = TccLwcrV30Subsystem::default();
    assert_eq!(
        sub.format_summary(),
        "release=v30.0.0 milestones=155 vtd_domains=31 xnu_bsd_syscalls=455/455 active_grants=0 grants_installed=0 allows=0 denials=0"
    );

    sub.bind_responsible_pid_raw(0, 15571, 15570).unwrap();
    sub.install_tcc_lwcr_grant_raw(0, 15570, 0x1, LWCR_CAT_PLATFORM_BINARY).unwrap();
    assert_eq!(
        sub.evaluate_tcc_access_raw(15571, TCC_SVC_FULL_DISK, LWCR_CAT_PLATFORM_BINARY),
        Ok(15570)
    );
    assert_eq!(
        sub.evaluate_tcc_access_raw(15571, TCC_SVC_CAMERA, LWCR_CAT_PLATFORM_BINARY),
        Err(Errno::Eperm)
    );

    let expected =
        "release=v30.0.0 milestones=155 vtd_domains=31 xnu_bsd_syscalls=455/455 active_grants=1 grants_installed=1 allows=1 denials=1";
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
fn test_m155_08_phase31_hub_end_to_end_m151_through_m155_integration() {
    let hub = Phase31Hub::new();
    let pid = 15580u32;

    // M151: Mach `MACH_RCV_TRAILER_AUDIT` 32B `audit_token_t`, `Bootstrap`, & OOL guarded ports.
    let tok = hub.mach_audit_ool.stamp_kernel_audit_token_raw(pid, 0, 0, 7).unwrap();
    assert_eq!((tok.words[5], tok.words[7]), (pid, 7));
    hub.mach_audit_ool
        .register_bootstrap_service_raw(0, pid, BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.tccd.system", 0x41)
        .unwrap();
    assert_eq!(
        hub.mach_audit_ool.lookup_bootstrap_service_raw(BOOTSTRAP_DOMAIN_SYSTEM, "com.apple.tccd.system"),
        Ok((0x41, pid))
    );
    assert_eq!(
        hub.mach_audit_ool.transfer_ool_guarded_ports_raw(pid, 15581, &[0x41, 0x42], 0xCAFE, 0xCAFE),
        Ok(2)
    );

    // M152: Darwin `IFCQ` 10-Class `FQ-CoDel` (`ECN` `CE` in-place mark) & `/dev/dummynet` shaper.
    assert_eq!(hub.dummynet_fqcodel.configure_dummynet_pipe_raw(0, 1, 100_000, 5, 64), Ok(1));
    assert_eq!(
        hub.dummynet_fqcodel.evaluate_fqcodel_sojourn_raw(0x1234, IFCQ_SC_VO, 512, IP_ECN_ECT0, 1_000_000),
        Ok((FQCODEL_ACTION_PASS, IP_ECN_ECT0))
    );
    assert_eq!(
        hub.dummynet_fqcodel.evaluate_fqcodel_sojourn_raw(0x5678, IFCQ_SC_BE, 1400, IP_ECN_ECT0, 20_000_000),
        Ok((FQCODEL_ACTION_ECN_CE_MARKED, IP_ECN_CE))
    );

    // M153: IOKit `IOAcceleratorFamily2` (`/dev/ioaccel0`) `MTLSharedEvent`, W^X gate, & VBlank.
    let ev = hub.ioaccel_vblank.create_shared_event_raw(pid, 1).unwrap();
    assert_eq!(hub.ioaccel_vblank.signal_shared_event_raw(ev, 5), Ok(5));
    assert_eq!(
        hub.ioaccel_vblank.submit_command_buffer_raw(pid, ev, IOACCEL_MEM_READ | IOACCEL_MEM_EXEC_SHADER, 2048),
        Ok(1)
    );
    assert_eq!(
        hub.ioaccel_vblank.submit_command_buffer_raw(pid, ev, IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER, 2048),
        Err(Errno::Eacces)
    );

    // M154: LSI `MegaRAID SAS 2108` (`1000:0079`, VT-d Domain `31`, `/dev/megasas0`) MFI DCMD probe.
    hub.pci_megasas.attach_pci_presence(true, MFI_FWSTATE_OPERATIONAL, 1008, 80, MEGASAS_VTD_DOMAIN_ID);
    let hba = hub.pci_megasas.query_hba_info_raw();
    assert_eq!(
        (hba.vendor_id, hba.device_id, hba.vtd_domain, hba.max_cmds, hba.max_sge),
        (0x1000, 0x0079, 31, 1008, 80)
    );
    assert_eq!(hub.pci_megasas.submit_dcmd_probe_raw(MFI_DCMD_CTRL_GET_INFO), Ok(MFI_STAT_OK));

    // M155: Darwin `TCC` + `LWCR` (`v30.0.0` Tricennial GA) multi-hop attribution verdict.
    hub.tcc_lwcr_v30.bind_responsible_pid_raw(0, 15582, 15581).unwrap();
    hub.tcc_lwcr_v30.bind_responsible_pid_raw(0, 15581, pid).unwrap();
    hub.tcc_lwcr_v30.install_tcc_lwcr_grant_raw(0, pid, 0x8, LWCR_CAT_PLATFORM_BINARY).unwrap();
    assert_eq!(
        hub.tcc_lwcr_v30.evaluate_tcc_access_raw(15582, TCC_SVC_SCREEN_CAPTURE, LWCR_CAT_PLATFORM_BINARY),
        Ok(pid)
    );
    assert!(
        hub.tcc_lwcr_v30
            .format_summary()
            .contains("release=v30.0.0 milestones=155 vtd_domains=31 xnu_bsd_syscalls=455/455")
    );
}

#[test]
fn test_m155_09_phase31_hub_atomic_on_process_exit_teardown() {
    let hub = Phase31Hub::default();
    let (pid_e, pid_k) = (15590u32, 15591u32);

    hub.mach_audit_ool
        .register_bootstrap_service_raw(501, pid_e, BOOTSTRAP_DOMAIN_USER, "com.rxnu.exit", 0x11)
        .unwrap();
    hub.mach_audit_ool
        .register_bootstrap_service_raw(501, pid_k, BOOTSTRAP_DOMAIN_USER, "com.rxnu.keep", 0x22)
        .unwrap();
    hub.dummynet_fqcodel.configure_dummynet_pipe_raw(0, 1, 50_000, 10, 32).unwrap();

    let ev_e = hub.ioaccel_vblank.create_shared_event_raw(pid_e, 10).unwrap();
    let ev_k = hub.ioaccel_vblank.create_shared_event_raw(pid_k, 20).unwrap();

    hub.tcc_lwcr_v30.bind_responsible_pid_raw(0, 15595, pid_e).unwrap();
    hub.tcc_lwcr_v30.bind_responsible_pid_raw(0, 15596, pid_k).unwrap();
    hub.tcc_lwcr_v30.install_tcc_lwcr_grant_raw(0, pid_e, 0x1, LWCR_CAT_PLATFORM_BINARY).unwrap();
    hub.tcc_lwcr_v30.install_tcc_lwcr_grant_raw(0, pid_k, 0x1, LWCR_CAT_PLATFORM_BINARY).unwrap();

    hub.on_process_exit(pid_e);

    assert_eq!(
        hub.mach_audit_ool.lookup_bootstrap_service_raw(BOOTSTRAP_DOMAIN_USER, "com.rxnu.exit"),
        Err(Errno::Enoent)
    );
    assert_eq!(hub.mach_audit_ool.active_services_count(), 1);
    assert_eq!(hub.dummynet_fqcodel.active_pipes_count(), 1);
    assert_eq!(hub.ioaccel_vblank.query_shared_event_raw(ev_e), Err(Errno::Enoent));
    assert_eq!(hub.ioaccel_vblank.query_shared_event_raw(ev_k), Ok(20));
    assert_eq!(hub.ioaccel_vblank.active_events_count(), 1);
    assert_eq!(
        (hub.tcc_lwcr_v30.active_grants_count(), hub.tcc_lwcr_v30.responsible_bindings_count()),
        (1, 1)
    );
    assert_eq!(
        hub.tcc_lwcr_v30.evaluate_tcc_access_raw(15595, TCC_SVC_FULL_DISK, LWCR_CAT_PLATFORM_BINARY),
        Err(Errno::Eperm)
    );
    assert_eq!(
        hub.tcc_lwcr_v30.evaluate_tcc_access_raw(15596, TCC_SVC_FULL_DISK, LWCR_CAT_PLATFORM_BINARY),
        Ok(pid_k)
    );
}
