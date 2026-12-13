//! Stage M140 (`v27.0.0` Major Architecture GA — 140th Milestone & 28 Intel VT-d IOMMU Domains!)
//! — External Host Integration Tests for `DriverKitDextSubsystem` (`/dev/dext`,
//! `DextServerCheckinWire` 16B / `DextDmaPinWire` 32B / `DextIoReportWire` 24B Codecs, Root
//! `IOUserServer` Check-In Gate, Framekernel W^X `DEXT_DMA_EXEC_FORBIDDEN` `Eacces` Enforcement,
//! Isolated VT-d User-Space IOVA `>= 0x5000_0000` & `<= 512`-Page Cap, Crash-Safe IOTLB Teardown,
//! `sysctl [1, 221]` `v27.0.0` GA Summary) and End-to-End `Phase28Hub` (`M136..M140`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::driverkit_dext::*;
use rxnu_bsd::dyld_named_entry::{
    SM_SHARED, VM_PROT_DEFAULT, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::mk_timer_sem::{MK_TIMER_CRITICAL, SYNC_POLICY_FIFO};
use rxnu_bsd::nstat_mptcp::NSTAT_PROVIDER_TCP_KERNEL;
use rxnu_bsd::pci_rtl8139::{
    RTL8139_DEFAULT_HW_REV, RTL8139_DEFAULT_MAC, RTL8139_SPEED_100M_MBPS, RTL8139_VTD_DOMAIN_ID,
};
use rxnu_bsd::phase28_hub::Phase28Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m140_01_v27_ga_constants_and_driverkit_dext_identifiers() {
    assert_eq!(DEV_DEXT_PATH, "/dev/dext");
    assert_eq!(KERN_DRIVERKIT_DEXT_V27_SUMMARY_OID, 221);
    assert_eq!(CTL_KERN_DRIVERKIT_DEXT_V27_SUMMARY, 221);
    assert_eq!(RXNU_V27_RELEASE_TAG, "v27.0.0");
    assert_eq!(RXNU_V27_MILESTONE_COUNT, 140);
    assert_eq!(RXNU_V27_VTD_DOMAINS, 28);
    assert_eq!(RXNU_V27_BSD_SYSCALL_PARITY, 455);
    assert_eq!(
        (DEXT_DMA_DIR_READ, DEXT_DMA_DIR_WRITE, DEXT_DMA_EXEC_FORBIDDEN, DEXT_DMA_VALID_RW_MASK),
        (1, 2, 4, 3)
    );
    assert_eq!(
        (DEXT_PAGE_SIZE, DEXT_USER_IOVA_BASE, DEXT_MAX_SERVERS, DEXT_MAX_PINNED_PAGES_PER_SERVER, DEXT_RPC_TAG_PREFIX),
        (4096, 0x5000_0000, 16, 512, 0xDE70_0000)
    );
    assert_eq!(
        (DEXT_IOC_SERVER_CHECKIN, DEXT_IOC_PIN_DMA_IOVA, DEXT_IOC_EMIT_IOREPORT, DEXT_IOC_SERVER_TEARDOWN),
        (0xC010_4B01, 0xC020_4B02, 0xC018_4B03, 0x8004_4B04)
    );
    assert_eq!(
        (IOREPORT_CHANNEL_RX_PACKETS, IOREPORT_CHANNEL_TX_PACKETS, IOREPORT_CHANNEL_DMA_COMPLETIONS, IOREPORT_CHANNEL_IRQ_EVENTS),
        (1, 2, 3, 4)
    );
}

#[test]
fn test_m140_02_dext_server_checkin_16b_dma_pin_32b_and_ioreport_24b_wire_codecs() {
    assert_eq!((DextServerCheckinWire::SIZE, DEXT_SERVER_CHECKIN_WIRE_LEN), (16, 16));
    assert_eq!((DextDmaPinWire::SIZE, DEXT_DMA_PIN_WIRE_LEN), (32, 32));
    assert_eq!((DextIoReportWire::SIZE, DEXT_IOREPORT_WIRE_LEN), (24, 24));

    let mut chk = DextServerCheckinWire::new(0x10EC_8139, 28);
    chk.out_server_id = 3;
    chk.out_rpc_tag = 0xCE9C_813A;
    let chk_b = chk.encode();
    assert_eq!((chk_b.len(), DextServerCheckinWire::decode(&chk_b)), (16, Some(chk)));
    assert_eq!(DextServerCheckinWire::decode(&DextServerCheckinWire::zeroed().encode()), Some(DextServerCheckinWire::default()));
    assert_eq!((DextServerCheckinWire::decode(&chk_b[..15]), DextServerCheckinWire::decode(&[])), (None, None));

    let mut pin = DextDmaPinWire::new(3, DEXT_DMA_VALID_RW_MASK, 0x6000_0000, 0x4000);
    pin.out_iova = DEXT_USER_IOVA_BASE;
    let pin_b = pin.encode();
    assert_eq!((pin_b.len(), DextDmaPinWire::decode(&pin_b)), (32, Some(pin)));
    assert_eq!(DextDmaPinWire::decode(&DextDmaPinWire::zeroed().encode()), Some(DextDmaPinWire::default()));
    assert_eq!((DextDmaPinWire::decode(&pin_b[..31]), DextDmaPinWire::decode(&[])), (None, None));

    let mut rep = DextIoReportWire::new(3, IOREPORT_CHANNEL_RX_PACKETS, 64);
    rep.out_total_value = 128;
    let rep_b = rep.encode();
    assert_eq!((rep_b.len(), DextIoReportWire::decode(&rep_b)), (24, Some(rep)));
    assert_eq!(DextIoReportWire::decode(&DextIoReportWire::zeroed().encode()), Some(DextIoReportWire::default()));
    assert_eq!((DextIoReportWire::decode(&rep_b[..23]), DextIoReportWire::decode(&[])), (None, None));
}

#[test]
fn test_m140_03_checkin_user_server_root_gate_rpc_tag_and_max_servers_cap() {
    let sub = DriverKitDextSubsystem::new();
    let pid = 14003u32;

    assert_eq!(sub.checkin_user_server_raw(501, pid, 0xABCD_1234, 28), Err(Errno::Eperm));
    assert_eq!(sub.checkin_user_server_raw(0, pid, 0, 28), Err(Errno::Einval));
    assert_eq!(sub.active_dext_servers_count(), 0);

    let (sid1, tag1) = sub.checkin_user_server_raw(0, pid, 0x10EC_8139, 28).unwrap();
    assert_eq!((sid1, tag1), (1, 0x10EC_8139 ^ (DEXT_RPC_TAG_PREFIX | 1)));
    assert_eq!(
        sub.inspect_server(sid1),
        Some(DextServerSnapshot {
            server_id: 1,
            owner_pid: pid,
            bundle_hash: 0x10EC_8139,
            vtd_domain_hint: 28,
            rpc_tag: tag1,
            pinned_pages: 0,
        })
    );

    for i in 2..=(DEXT_MAX_SERVERS as u32) {
        assert_eq!(sub.checkin_user_server_raw(0, pid + i, 0xBEEF_0000 | i, 28).unwrap().0, i);
    }
    assert_eq!(sub.checkin_user_server_raw(0, pid + 99, 0xCAFE_9999, 28), Err(Errno::Enomem));
    assert_eq!(
        (sub.active_dext_servers_count(), sub.servers_checked_in_count()),
        (DEXT_MAX_SERVERS, DEXT_MAX_SERVERS as u64)
    );
}

#[test]
fn test_m140_04_pin_dext_dma_iova_alignment_512_page_cap_wx_eacces_and_isolated_iova() {
    let sub = DriverKitDextSubsystem::new();
    let (owner_pid, other_pid) = (14010u32, 14011u32);
    let (sid, _) = sub.checkin_user_server_raw(0, owner_pid, 0x2700_0140, 28).unwrap();

    assert_eq!(sub.pin_dext_dma_iova_raw(owner_pid, 999, 0x4000_0000, 0x1000, 1), Err(Errno::Enoent));
    assert_eq!(sub.pin_dext_dma_iova_raw(other_pid, sid, 0x4000_0000, 0x1000, 1), Err(Errno::Enoent));

    for wx_flags in [
        DEXT_DMA_EXEC_FORBIDDEN,
        DEXT_DMA_DIR_WRITE | DEXT_DMA_EXEC_FORBIDDEN,
        DEXT_DMA_VALID_RW_MASK | DEXT_DMA_EXEC_FORBIDDEN,
    ] {
        assert_eq!(
            sub.pin_dext_dma_iova_raw(owner_pid, sid, 0x4000_0000, 0x1000, wx_flags),
            Err(Errno::Eacces)
        );
    }
    assert_eq!((sub.wx_dma_rejects_count(), sub.pinned_dma_pages_count()), (3, 0));

    for (uva, sz, fl) in [
        (0u64, 0x1000u64, DEXT_DMA_DIR_READ),
        (0x2001, 0x1000, DEXT_DMA_DIR_READ),
        (0x2000, 0, DEXT_DMA_DIR_READ),
        (0x2000, 0x1800, DEXT_DMA_DIR_READ),
        (0x2000, 0x1000, 0),
        (0x2000, 0x1000, 0x8),
    ] {
        assert_eq!(sub.pin_dext_dma_iova_raw(owner_pid, sid, uva, sz, fl), Err(Errno::Einval));
    }

    let iova1 = sub
        .pin_dext_dma_iova_raw(owner_pid, sid, 0x4000_0000, 4 * DEXT_PAGE_SIZE, DEXT_DMA_VALID_RW_MASK)
        .unwrap();
    let iova2 = sub
        .pin_dext_dma_iova_raw(owner_pid, sid, 0x4100_0000, 508 * DEXT_PAGE_SIZE, DEXT_DMA_DIR_READ)
        .unwrap();
    assert!(iova1 >= DEXT_USER_IOVA_BASE);
    assert_eq!((iova1, iova2), (0x5000_0000, 0x5000_4000));
    assert_eq!(sub.pinned_dma_pages_count(), DEXT_MAX_PINNED_PAGES_PER_SERVER);
    assert_eq!(sub.inspect_server_dma_windows(sid).unwrap().len(), 2);

    assert_eq!(
        sub.pin_dext_dma_iova_raw(owner_pid, sid, 0x4200_0000, DEXT_PAGE_SIZE, DEXT_DMA_DIR_WRITE),
        Err(Errno::Enomem)
    );
    assert_eq!((sub.dma_pins_count(), sub.pinned_dma_pages_count()), (2, 512));
}

#[test]
fn test_m140_05_emit_ioreport_sample_unpin_all_dma_and_teardown_user_server() {
    let sub = DriverKitDextSubsystem::new();
    let (pid, wrong_pid) = (14020u32, 14021u32);
    let (sid, _) = sub.checkin_user_server_raw(0, pid, 0x55AA_0140, 28).unwrap();
    sub.pin_dext_dma_iova_raw(pid, sid, 0x6000_0000, 8 * DEXT_PAGE_SIZE, DEXT_DMA_VALID_RW_MASK)
        .unwrap();

    assert_eq!(sub.emit_ioreport_sample_raw(wrong_pid, sid, 1, 5), Err(Errno::Enoent));
    assert_eq!(sub.emit_ioreport_sample_raw(pid, sid, 0, 5), Err(Errno::Einval));
    assert_eq!(sub.emit_ioreport_sample_raw(pid, sid, IOREPORT_CHANNEL_RX_PACKETS, 10), Ok(10));
    assert_eq!(sub.emit_ioreport_sample_raw(pid, sid, IOREPORT_CHANNEL_RX_PACKETS, 25), Ok(35));
    assert_eq!(sub.emit_ioreport_sample_raw(pid, sid, IOREPORT_CHANNEL_DMA_COMPLETIONS, 4), Ok(4));
    assert_eq!(sub.ioreport_samples_count(), 3);

    assert_eq!(sub.unpin_all_server_dma_raw(wrong_pid, sid), Err(Errno::Enoent));
    assert_eq!(sub.unpin_all_server_dma_raw(pid, sid), Ok(8));
    assert_eq!((sub.pinned_dma_pages_count(), sub.iotlb_teardowns_count()), (0, 1));
    assert_eq!(sub.unpin_all_server_dma_raw(pid, sid), Ok(0));
    assert_eq!(sub.iotlb_teardowns_count(), 1);

    assert_eq!(sub.teardown_user_server_raw(wrong_pid, sid), Err(Errno::Enoent));
    assert_eq!(sub.teardown_user_server_raw(pid, sid), Ok(()));
    assert_eq!(sub.inspect_server(sid), None);
    assert_eq!(sub.teardown_user_server_raw(pid, sid), Err(Errno::Enoent));
    assert_eq!((sub.active_dext_servers_count(), sub.iotlb_teardowns_count()), (0, 2));
}

#[test]
fn test_m140_06_crash_safe_on_process_exit_iotlb_reclamation() {
    let sub = DriverKitDextSubsystem::new();
    let (pid_crash, pid_keep) = (14030u32, 14031u32);

    let (s_c1, _) = sub.checkin_user_server_raw(0, pid_crash, 0x1111, 28).unwrap();
    let (s_c2, _) = sub.checkin_user_server_raw(0, pid_crash, 0x2222, 28).unwrap();
    let (s_k1, _) = sub.checkin_user_server_raw(0, pid_keep, 0x3333, 28).unwrap();

    sub.pin_dext_dma_iova_raw(pid_crash, s_c1, 0x1000_0000, 3 * DEXT_PAGE_SIZE, DEXT_DMA_DIR_READ).unwrap();
    sub.pin_dext_dma_iova_raw(pid_crash, s_c2, 0x2000_0000, 5 * DEXT_PAGE_SIZE, DEXT_DMA_DIR_WRITE).unwrap();
    sub.pin_dext_dma_iova_raw(pid_keep, s_k1, 0x3000_0000, 2 * DEXT_PAGE_SIZE, DEXT_DMA_VALID_RW_MASK).unwrap();
    assert_eq!((sub.active_dext_servers_count(), sub.pinned_dma_pages_count()), (3, 10));

    sub.on_process_exit(pid_crash);

    assert_eq!((sub.inspect_server(s_c1), sub.inspect_server(s_c2)), (None, None));
    assert!(sub.inspect_server(s_k1).is_some());
    assert_eq!(
        (sub.active_dext_servers_count(), sub.pinned_dma_pages_count(), sub.iotlb_teardowns_count()),
        (1, 2, 2)
    );
}

#[test]
fn test_m140_07_ioctl_dev_dext_end_to_end_user_vm_dispatch() {
    let sub = DriverKitDextSubsystem::new();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(14040, 501, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(14041, 0, Arc::clone(&vfs), false);
    let u_va = user_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x5800_0000, false, true, 4096, 0, VmProt::RW).unwrap();
    let r_va = root_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x5900_0000, false, true, 4096, 0, VmProt::RW).unwrap();

    let chk_req = DextServerCheckinWire::new(0x10EC_8139, 28);
    user_proc.task.vm.lock().write_user_bytes(u_va, &chk_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dext(DEXT_IOC_SERVER_CHECKIN, u_va, &user_proc), Err(Errno::Eperm));

    for cmd in [DEXT_IOC_SERVER_CHECKIN, DEXT_IOC_PIN_DMA_IOVA, DEXT_IOC_EMIT_IOREPORT, DEXT_IOC_SERVER_TEARDOWN] {
        assert_eq!(sub.ioctl_dev_dext(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_dext(0xDEAD_BEEF, r_va, &root_proc), Err(Errno::Enotty));

    root_proc.task.vm.lock().write_user_bytes(r_va, &chk_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dext(DEXT_IOC_SERVER_CHECKIN, r_va, &root_proc), Ok(0));
    let chk_raw = root_proc.task.vm.lock().read_user_bytes(r_va, DEXT_SERVER_CHECKIN_WIRE_LEN).unwrap();
    let chk_out = DextServerCheckinWire::decode(&chk_raw).unwrap();
    assert_eq!((chk_out.out_server_id, chk_out.out_rpc_tag), (1, 0x10EC_8139 ^ (DEXT_RPC_TAG_PREFIX | 1)));

    let wx_pin = DextDmaPinWire::new(1, DEXT_DMA_DIR_READ | DEXT_DMA_EXEC_FORBIDDEN, r_va, 0x2000);
    root_proc.task.vm.lock().write_user_bytes(r_va + 0x40, &wx_pin.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dext(DEXT_IOC_PIN_DMA_IOVA, r_va + 0x40, &root_proc), Err(Errno::Eacces));
    assert_eq!(sub.wx_dma_rejects_count(), 1);

    let ok_pin = DextDmaPinWire::new(1, DEXT_DMA_VALID_RW_MASK, r_va, 0x2000);
    root_proc.task.vm.lock().write_user_bytes(r_va + 0x40, &ok_pin.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dext(DEXT_IOC_PIN_DMA_IOVA, r_va + 0x40, &root_proc), Ok(0));
    let pin_raw = root_proc.task.vm.lock().read_user_bytes(r_va + 0x40, DEXT_DMA_PIN_WIRE_LEN).unwrap();
    assert_eq!(DextDmaPinWire::decode(&pin_raw).unwrap().out_iova, DEXT_USER_IOVA_BASE);

    let rep_req = DextIoReportWire::new(1, IOREPORT_CHANNEL_TX_PACKETS, 42);
    root_proc.task.vm.lock().write_user_bytes(r_va + 0x80, &rep_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_dext(DEXT_IOC_EMIT_IOREPORT, r_va + 0x80, &root_proc), Ok(0));
    let rep_raw = root_proc.task.vm.lock().read_user_bytes(r_va + 0x80, DEXT_IOREPORT_WIRE_LEN).unwrap();
    assert_eq!(DextIoReportWire::decode(&rep_raw).unwrap().out_total_value, 42);

    root_proc.task.vm.lock().write_user_bytes(r_va + 0xC0, &1u32.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_dext(DEXT_IOC_SERVER_TEARDOWN, r_va + 0xC0, &root_proc), Ok(0));
    assert_eq!((sub.active_dext_servers_count(), sub.pinned_dma_pages_count()), (0, 0));
}

#[test]
fn test_m140_08_driverkit_dext_read_at_poll_readiness_and_format_summary() {
    let sub = DriverKitDextSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "release=v27.0.0 milestones=140 vtd_domains=28 xnu_bsd_syscalls=455/455 active_dexts=0 pinned_pages=0 servers_checked_in=0 dma_pins=0 wx_dma_rejects=0 iotlb_teardowns=0 ioreport_samples=0"
    );

    let (s1, _) = sub.checkin_user_server_raw(0, 14080, 0x1111, 28).unwrap();
    let (s2, _) = sub.checkin_user_server_raw(0, 14081, 0x2222, 28).unwrap();
    assert_eq!(sub.pin_dext_dma_iova_raw(14080, s1, 0x1000_0000, 0x1000, DEXT_DMA_EXEC_FORBIDDEN), Err(Errno::Eacces));
    sub.pin_dext_dma_iova_raw(14080, s1, 0x1000_0000, 3 * DEXT_PAGE_SIZE, DEXT_DMA_DIR_READ).unwrap();
    sub.pin_dext_dma_iova_raw(14081, s2, 0x2000_0000, 4 * DEXT_PAGE_SIZE, DEXT_DMA_VALID_RW_MASK).unwrap();
    sub.emit_ioreport_sample_raw(14081, s2, IOREPORT_CHANNEL_IRQ_EVENTS, 7).unwrap();
    sub.teardown_user_server_raw(14080, s1).unwrap();

    let expected =
        "release=v27.0.0 milestones=140 vtd_domains=28 xnu_bsd_syscalls=455/455 active_dexts=1 pinned_pages=4 servers_checked_in=2 dma_pins=2 wx_dma_rejects=1 iotlb_teardowns=1 ioreport_samples=1";
    assert_eq!((sub.format_summary(), sub.telemetry_summary()), (expected.to_string(), expected.to_string()));

    let mut snap_buf = [0u8; 256];
    let n = sub.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(&snap_buf[..n], format!("{expected}\n").as_bytes());
    assert_eq!(sub.poll_readiness(), (expected.len() + 1, true));
}

#[test]
fn test_m140_09_phase28_hub_end_to_end_m136_through_m140_integration() {
    let hub = Phase28Hub::new();
    let (pid, peer_pid) = (14090u32, 14091u32);

    let tid = hub.mk_timer_sem.timer_create_raw(pid, 0x91).unwrap();
    hub.mk_timer_sem.timer_arm_leeway_raw(pid, tid, MK_TIMER_CRITICAL, 5_000_000, 50_000).unwrap();
    assert_eq!(hub.mk_timer_sem.timer_cancel_raw(pid, tid), Ok(5_000_000));
    let sem = hub.mk_timer_sem.semaphore_create_raw(pid, SYNC_POLICY_FIFO, 0).unwrap();
    assert_eq!(hub.mk_timer_sem.semaphore_signal_raw(sem), Ok(1));
    assert_eq!(hub.mk_timer_sem.semaphore_trywait_raw(sem), Ok(true));
    let lset = hub.mk_timer_sem.lock_set_create_raw(pid, 2).unwrap();
    hub.mk_timer_sem.lock_acquire_handoff_raw(pid, lset, 1, 0xCAFE).unwrap();
    assert_eq!(hub.mk_timer_sem.inspect_lock_owner(lset, 1), Some((pid, 2, pid, 0xCAFE)));

    let sref = hub.nstat_mptcp.add_nstat_source_raw(pid, NSTAT_PROVIDER_TCP_KERNEL, 3).unwrap();
    hub.nstat_mptcp.record_nstat_traffic_raw(sref, 4, 512, 3).unwrap();
    assert_eq!(hub.nstat_mptcp.query_nstat_counts_raw(sref).unwrap().rx_bytes, 64 + 512);
    let msid = hub.nstat_mptcp.create_mptcp_session_raw(pid).unwrap();
    hub.nstat_mptcp.join_mptcp_subflow_raw(msid, 1, 1_500).unwrap();
    hub.nstat_mptcp.join_mptcp_subflow_raw(msid, 3, 2_500).unwrap();
    hub.nstat_mptcp.mark_mptcp_subflow_lossy_raw(msid, 1).unwrap();
    assert_eq!(hub.nstat_mptcp.mptcp_schedule_send_raw(msid, 256), Ok(3));
    hub.nstat_mptcp.configure_gif_tunnel_raw(0, 0, [10, 0, 6, 15], [10, 0, 6, 2]).unwrap();
    assert_eq!(hub.nstat_mptcp.gif_tunnels_count(), 1);

    hub.dyld_named_entry.register_dyld_image_infos_raw(pid, 0x1000_4000, 256).unwrap();
    hub.dyld_named_entry.subscribe_dyld_notify_port_raw(peer_pid, pid, 0x55).unwrap();
    assert_eq!(hub.dyld_named_entry.emit_dyld_image_load_notify_raw(pid, 12), 1);
    let eid = hub.dyld_named_entry.make_named_memory_entry_64_raw(pid, 0x4000, VM_PROT_DEFAULT).unwrap();
    assert_eq!(
        hub.dyld_named_entry.map_named_entry_into_pid_raw(peer_pid, eid, VM_PROT_WRITE | VM_PROT_EXECUTE),
        Err(Errno::Eacces)
    );
    let shared_va = hub.dyld_named_entry.map_named_entry_into_pid_raw(peer_pid, eid, VM_PROT_READ).unwrap();
    assert_eq!(hub.dyld_named_entry.query_vm_region_recurse_raw(peer_pid, shared_va, 1).unwrap().share_mode, SM_SHARED);

    hub.pci_rtl8139.attach_pci_presence(true, RTL8139_DEFAULT_HW_REV, RTL8139_DEFAULT_MAC, true, RTL8139_SPEED_100M_MBPS, RTL8139_VTD_DOMAIN_ID);
    let nic = hub.pci_rtl8139.query_nic_info_raw();
    assert_eq!((nic.vendor_id, nic.device_id, nic.vtd_domain, nic.speed_mbps), (0x10EC, 0x8139, 28, 100));
    assert_eq!(hub.pci_rtl8139.transmit_eth_frame_raw(&[0x55; 64]), Ok(64));

    let (dext_id, _) = hub.driverkit_dext.checkin_user_server_raw(0, pid, 0x10EC_8139, 28).unwrap();
    assert_eq!(hub.driverkit_dext.pin_dext_dma_iova_raw(pid, dext_id, 0x2000_0000, 0x1000, DEXT_DMA_EXEC_FORBIDDEN), Err(Errno::Eacces));
    let iova = hub.driverkit_dext.pin_dext_dma_iova_raw(pid, dext_id, 0x2000_0000, 0x2000, DEXT_DMA_VALID_RW_MASK).unwrap();
    assert!(iova >= DEXT_USER_IOVA_BASE);
    assert_eq!(hub.driverkit_dext.emit_ioreport_sample_raw(pid, dext_id, 1, 9), Ok(9));
    assert!(hub.driverkit_dext.format_summary().contains("release=v27.0.0 milestones=140 vtd_domains=28 xnu_bsd_syscalls=455/455"));
}

#[test]
fn test_m140_10_phase28_hub_atomic_on_process_exit_teardown() {
    let hub = Phase28Hub::new();
    let (pid_e, pid_k) = (14095u32, 14096u32);

    let t_e = hub.mk_timer_sem.timer_create_raw(pid_e, 0x11).unwrap();
    let t_k = hub.mk_timer_sem.timer_create_raw(pid_k, 0x22).unwrap();
    let sem_e = hub.mk_timer_sem.semaphore_create_raw(pid_e, SYNC_POLICY_FIFO, 1).unwrap();
    let ls_e = hub.mk_timer_sem.lock_set_create_raw(pid_e, 2).unwrap();

    let ns_e = hub.nstat_mptcp.add_nstat_source_raw(pid_e, NSTAT_PROVIDER_TCP_KERNEL, 1).unwrap();
    let ns_k = hub.nstat_mptcp.add_nstat_source_raw(pid_k, NSTAT_PROVIDER_TCP_KERNEL, 2).unwrap();
    hub.nstat_mptcp.create_mptcp_session_raw(pid_e).unwrap();
    hub.nstat_mptcp.create_mptcp_session_raw(pid_k).unwrap();

    hub.dyld_named_entry.register_dyld_image_infos_raw(pid_e, 0x1000_0000, 128).unwrap();
    hub.dyld_named_entry.register_dyld_image_infos_raw(pid_k, 0x2000_0000, 128).unwrap();
    let ne_e = hub.dyld_named_entry.make_named_memory_entry_64_raw(pid_e, 0x2000, VM_PROT_DEFAULT).unwrap();
    let ne_k = hub.dyld_named_entry.make_named_memory_entry_64_raw(pid_k, 0x2000, VM_PROT_DEFAULT).unwrap();

    let (dx_e, _) = hub.driverkit_dext.checkin_user_server_raw(0, pid_e, 0xAAAA, 28).unwrap();
    let (dx_k, _) = hub.driverkit_dext.checkin_user_server_raw(0, pid_k, 0xBBBB, 28).unwrap();
    hub.driverkit_dext.pin_dext_dma_iova_raw(pid_e, dx_e, 0x3000_0000, 0x4000, DEXT_DMA_DIR_READ).unwrap();
    hub.driverkit_dext.pin_dext_dma_iova_raw(pid_k, dx_k, 0x4000_0000, 0x2000, DEXT_DMA_DIR_WRITE).unwrap();

    hub.on_process_exit(pid_e);

    assert!(hub.mk_timer_sem.inspect_timer(t_e).is_none());
    assert!(hub.mk_timer_sem.inspect_timer(t_k).is_some());
    assert!(hub.mk_timer_sem.inspect_semaphore(sem_e).is_none());
    assert!(hub.mk_timer_sem.inspect_lock_owner(ls_e, 0).is_none());
    assert_eq!(hub.nstat_mptcp.query_nstat_counts_raw(ns_e), Err(Errno::Enoent));
    assert!(hub.nstat_mptcp.query_nstat_counts_raw(ns_k).is_ok());
    assert_eq!(hub.nstat_mptcp.active_mptcp_sessions_count(), 1);
    assert!(hub.dyld_named_entry.inspect_dyld_image_infos(pid_e).is_none());
    assert!(hub.dyld_named_entry.inspect_dyld_image_infos(pid_k).is_some());
    assert!(hub.dyld_named_entry.inspect_named_entry(ne_e).is_none());
    assert!(hub.dyld_named_entry.inspect_named_entry(ne_k).is_some());
    assert!(hub.driverkit_dext.inspect_server(dx_e).is_none());
    assert!(hub.driverkit_dext.inspect_server(dx_k).is_some());
    assert_eq!(
        (hub.driverkit_dext.active_dext_servers_count(), hub.driverkit_dext.pinned_dma_pages_count(), hub.driverkit_dext.iotlb_teardowns_count()),
        (1, 2, 1)
    );
}
