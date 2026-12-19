#![forbid(unsafe_code)]

//! Stage M190 (`v37.0.0` Major Architecture GA) — External Host Integration Tests for
//! `PacThreadStateV37Subsystem` Validation, 64-Frame Cap & Tombstone Ring Rotation, Exit Reaping,
//! `/dev/thstatepac` User-VA `ioctl`s, and `Phase38Hub` Aggregation (Part 2: `07..11`).

use std::sync::atomic::Ordering;
use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pac_thread_state_v37::*;
use rxnu_bsd::phase38_hub::Phase38Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const VALID_USER_RIP: u64 = 0x0000_0001_0040_1200;
const VALID_USER_RSP: u64 = 0x0000_7FFF_FFEE_C000;
const VALID_USER_RFLAGS: u64 = 0x0000_0202;

#[test]
fn test_m190_07_parameter_validation_einval_and_unknown_ioctl_enotty() {
    let sub = PacThreadStateV37Subsystem::new();

    assert_eq!(
        sub.seal_frame_raw(0, THSTATE_CTX_SIGRETURN_UC, 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS),
        Err(Errno::Einval)
    );
    for (bad_flavor, bad_tid) in [(0u32, 1u32), (3u32, 1u32), (99u32, 1u32), (1u32, 0u32)] {
        let mut buf = ThreadStateSealWire::new_seal(
            bad_flavor,
            bad_tid,
            VALID_USER_RIP,
            VALID_USER_RSP,
            VALID_USER_RFLAGS,
        )
        .encode();
        assert_eq!(
            sub.ioctl(19007, 501, TSPAC_IOC_SEAL_FRAME, &mut buf),
            Err(Errno::Einval)
        );
    }

    assert_eq!(sub.ioctl(19007, 501, TSPAC_IOC_SEAL_FRAME, &mut [0u8; 47]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(19007, 501, TSPAC_IOC_AUTH_RESTORE, &mut [0u8; 39]), Err(Errno::Einval));
    assert_eq!(sub.ioctl(19007, 501, 0xDEAD_BEEF, &mut [0u8; 48]), Err(Errno::Enotty));
    assert_eq!(sub.srop_guard_traps_count(), 0);
}

#[test]
fn test_m190_08_max_64_active_frames_enomem_and_bounded_64_entry_tombstone_ring_rotation() {
    let sub = PacThreadStateV37Subsystem::new();
    let pid = 19008u32;
    let mut sealed = Vec::new();

    for i in 0..TSPAC_MAX_FRAMES {
        let rip = VALID_USER_RIP + ((i as u64) * 16);
        let (h, tag) = sub
            .seal_frame_raw(pid, THSTATE_CTX_SIGRETURN_UC, (i + 1) as u32, rip, VALID_USER_RSP, VALID_USER_RFLAGS)
            .unwrap();
        sealed.push((h, rip, tag));
    }
    assert_eq!(sub.active_frames_count(), TSPAC_MAX_FRAMES);

    assert_eq!(
        sub.seal_frame_raw(pid, THSTATE_CTX_SIGRETURN_UC, 99, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS),
        Err(Errno::Enomem)
    );
    assert_eq!(sub.srop_guard_traps_count(), 0);

    for &(h, rip, tag) in &sealed {
        assert_eq!(sub.auth_restore_raw(pid, 501, h, rip, VALID_USER_RSP, tag), Ok(0));
    }
    assert_eq!((sub.active_frames_count(), sub.consumed_frames_count()), (0, TSPAC_TOMBSTONE_RING_CAP));

    let (h65, tag65) = sub
        .seal_frame_raw(pid, THSTATE_CTX_SIGRETURN_UC, 65, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    assert_eq!(sub.auth_restore_raw(pid, 501, h65, VALID_USER_RIP, VALID_USER_RSP, tag65), Ok(0));
    assert_eq!(sub.consumed_frames_count(), TSPAC_TOMBSTONE_RING_CAP);
    let tombstones = sub.snapshot_consumed_frames();
    assert_eq!(tombstones.first().unwrap().frame_handle, sealed[1].0);
    assert_eq!(tombstones.last().unwrap().frame_handle, h65);

    assert_eq!(
        sub.auth_restore_raw(pid, 501, h65, VALID_USER_RIP, VALID_USER_RSP, tag65),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.srop_guard_traps_count(), 1);
}

#[test]
fn test_m190_09_on_thread_exit_and_on_process_exit_reap_only_target_records() {
    let sub = PacThreadStateV37Subsystem::new();
    let (pid_a, pid_b) = (19009u32, 19010u32);

    let (ha_tid1, _) = sub
        .seal_frame_raw(pid_a, THSTATE_CTX_MACH_SET_STATE, 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    let (ha_tid2, tag_a2) = sub
        .seal_frame_raw(pid_a, THSTATE_CTX_SIGRETURN_UC, 2, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    sub.auth_restore_raw(pid_a, 501, ha_tid2, VALID_USER_RIP, VALID_USER_RSP, tag_a2)
        .unwrap();

    let (hb_tid1, tag_b1) = sub
        .seal_frame_raw(pid_b, THSTATE_CTX_MACH_SET_STATE, 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    assert_eq!((sub.active_frames_count(), sub.consumed_frames_count()), (2, 1));

    sub.on_process_exit(0);
    sub.on_thread_exit(0, 1);
    assert_eq!((sub.active_frames_count(), sub.consumed_frames_count()), (2, 1));

    sub.on_process_exit(pid_a);
    assert_eq!((sub.active_frames_count(), sub.consumed_frames_count()), (1, 0));
    assert_eq!(sub.snapshot_active_frames()[0].frame_handle, hb_tid1);

    assert_eq!(sub.auth_restore_raw(pid_b, 502, hb_tid1, VALID_USER_RIP, VALID_USER_RSP, tag_b1), Ok(0));
    assert_eq!(
        sub.auth_restore_raw(pid_a, 501, ha_tid1, VALID_USER_RIP, VALID_USER_RSP, tag_b1),
        Err(Errno::Eperm)
    );

    sub.on_thread_exit(pid_b, 1);
    assert_eq!(sub.active_frames_count(), 0);
}

#[test]
fn test_m190_10_global_subsystem_dev_thstatepac_user_vm_ioctl_read_at_and_v37_summary() {
    GLOBAL_PAC_THREAD_STATE_V37.reset_for_test();
    assert_eq!(
        GLOBAL_PAC_THREAD_STATE_V37.format_sysctl_summary(),
        "release=v37.0.0 milestones=190 vtd_domains=38 xnu_bsd_syscalls=455/455 active_frames=0 frames_sealed=0 frames_restored=0 srop_guard_traps=0"
    );

    let sub = PacThreadStateV37Subsystem::default();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(19011, 501, Arc::clone(&vfs), false);
    assert_eq!(proc.euid.load(Ordering::Relaxed), 501);

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x6400_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(sub.ioctl_dev_thstatepac(TSPAC_IOC_SEAL_FRAME, 0, &proc), Err(Errno::Efault));
    assert_eq!(sub.ioctl_dev_thstatepac(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    let seal_req = ThreadStateSealWire::new_seal(
        THSTATE_CTX_MACH_SET_STATE,
        5,
        VALID_USER_RIP,
        VALID_USER_RSP,
        VALID_USER_RFLAGS,
    );
    proc.task.vm.lock().write_user_bytes(va, &seal_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_thstatepac(TSPAC_IOC_SEAL_FRAME, va, &proc), Ok(0));
    let seal_resp = ThreadStateSealWire::decode(
        &proc.task.vm.lock().read_user_bytes(va, THREAD_STATE_SEAL_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(seal_resp.out_frame_handle, 0x5453_0037_0200_0001);
    assert_ne!(seal_resp.out_pac_tag, 0);

    let auth_ok = ThreadStateAuthWire::new_auth(
        seal_resp.out_frame_handle,
        VALID_USER_RIP,
        VALID_USER_RSP,
        seal_resp.out_pac_tag,
    );
    proc.task.vm.lock().write_user_bytes(va + 0x80, &auth_ok.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_thstatepac(TSPAC_IOC_AUTH_RESTORE, va + 0x80, &proc), Ok(0));
    let auth_ok_resp = ThreadStateAuthWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x80, THREAD_STATE_AUTH_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((auth_ok_resp.out_restored_ok, auth_ok_resp.out_srop_traps), (1, 0));

    let auth_trap = ThreadStateAuthWire::new_auth(
        seal_resp.out_frame_handle,
        VALID_USER_RIP + 0x40,
        VALID_USER_RSP,
        seal_resp.out_pac_tag,
    );
    proc.task.vm.lock().write_user_bytes(va + 0x100, &auth_trap.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_thstatepac(TSPAC_IOC_AUTH_RESTORE, va + 0x100, &proc),
        Err(Errno::Eperm)
    );
    let auth_trap_resp = ThreadStateAuthWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x100, THREAD_STATE_AUTH_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((auth_trap_resp.out_restored_ok, auth_trap_resp.out_srop_traps), (0, 1));

    let expected_summary = "release=v37.0.0 milestones=190 vtd_domains=38 xnu_bsd_syscalls=455/455 active_frames=1 frames_sealed=1 frames_restored=1 srop_guard_traps=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(expected_summary));

    let mut read_buf = [0u8; 256];
    let n = sub.read_at(0, &mut read_buf).unwrap();
    assert_eq!(&read_buf[..n], sub.format_status().as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut read_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));

    sub.reset_for_test();
    assert_eq!(
        sub.format_sysctl_summary(),
        "release=v37.0.0 milestones=190 vtd_domains=38 xnu_bsd_syscalls=455/455 active_frames=0 frames_sealed=0 frames_restored=0 srop_guard_traps=0"
    );
}

#[test]
fn test_m190_11_phase38_hub_aggregation_and_on_process_exit_forwarding() {
    let hub = Phase38Hub::default();
    let _ = (
        &hub.mach_sync_ipc_link,
        &hub.net_tcp_rack_tlp,
        &hub.iokit_iomem_pool,
        &hub.pci_i82559c,
        &hub.pac_thread_state_v37,
    );

    let (pid_exit, pid_keep) = (19020u32, 19021u32);
    hub.pac_thread_state_v37
        .seal_frame_raw(pid_exit, THSTATE_CTX_MACH_SET_STATE, 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    hub.pac_thread_state_v37
        .seal_frame_raw(pid_keep, THSTATE_CTX_MACH_SET_STATE, 1, VALID_USER_RIP, VALID_USER_RSP, VALID_USER_RFLAGS)
        .unwrap();
    assert_eq!(hub.pac_thread_state_v37.active_frames_count(), 2);

    hub.on_process_exit(pid_exit);
    assert_eq!(hub.pac_thread_state_v37.active_frames_count(), 1);
    assert!(
        hub.pac_thread_state_v37
            .format_sysctl_summary()
            .contains("release=v37.0.0 milestones=190 vtd_domains=38 xnu_bsd_syscalls=455/455")
    );
}
