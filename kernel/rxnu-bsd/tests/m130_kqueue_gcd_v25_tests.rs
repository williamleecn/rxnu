//! Stage M130 (`v25.0.0` Quarter-Bicentennial Milestone GA — 130th Milestone & 26 Intel VT-d
//! IOMMU Domains!) — External Host Integration Tests for `KqueueGcdV25Subsystem` (`#375 kevent_id`,
//! `KeventIdQosWire` 64B Codec, `EVFILT_USER = -10` `NOTE_FF*` / `NOTE_TRIGGER` / `EV_CLEAR` /
//! `EV_ONESHOT` / `EV_DISPATCH`, `EVFILT_MACHPORT = -8` Inline Message Wakeup & `data_out_va`
//! Copyout, `EVFILT_SOCK = -13` Socket State Events, `sysctl [1, 211]` `v25.0.0` GA Summary), and
//! End-to-End `Phase26Hub` (`M126..M130`) Integration & Atomic `on_process_exit` Reclamation.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::bpf_filter::{BpfInsnWire, BPF_HDR_WIRE_LEN, BPF_RET_K, DLT_EN10MB};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::iosurface_mig::IOSURFACE_PURGEABLE_VOLATILE;
use rxnu_bsd::kqueue_gcd_v25::*;
use rxnu_bsd::pci_ehci::EHCI_PORTSC_POWERED_ENABLED_CONNECTED;
use rxnu_bsd::phase26_hub::Phase26Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::thread_rt_workgroup::{
    RT_BAND_PRIORITY_BASE, THREAD_AFFINITY_POLICY, THREAD_TIME_CONSTRAINT_POLICY,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::vm::VmProt;

fn kevent_id_frame(
    id: u64,
    chg_va: u64,
    nchanges: u64,
    ev_va: u64,
    nevents: u64,
    data_out_va: u64,
    user_rsp: u64,
) -> SyscallFrame {
    SyscallFrame {
        raw_rax: 0x0200_0000 | (SYS_KEVENT_ID_NUM as u64),
        arg0_rdi: id,
        arg1_rsi: chg_va,
        arg2_rdx: nchanges,
        arg3_r10: ev_va,
        arg4_r8: nevents,
        arg5_r9: data_out_va,
        user_rip: 0x1000_0375,
        user_rsp,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn make_kevent(ident: u64, filter: i16, flags: u16, fflags: u32, udata: u64) -> KeventIdQosWire {
    KeventIdQosWire {
        ident,
        filter,
        flags,
        qos: 0x21,
        udata,
        fflags,
        ..Default::default()
    }
}

fn user_ev(ident: u64, flags: u16, fflags: u32, udata: u64) -> KeventIdQosWire {
    make_kevent(ident, EVFILT_USER_DARWIN, flags, fflags, udata)
}

#[test]
fn test_m130_01_v25_ga_constants_and_gcd_filter_identifiers() {
    assert_eq!((SYS_KEVENT64_NUM, SYS_KEVENT_QOS_NUM, SYS_KEVENT_ID_NUM), (369, 374, 375));
    assert_eq!(KERN_KQUEUE_GCD_V25_SUMMARY_OID, 211);
    assert_eq!(RXNU_V25_RELEASE_TAG, "v25.0.0");
    assert_eq!(RXNU_V25_MILESTONE_COUNT, 130);
    assert_eq!(RXNU_V25_VTD_DOMAINS, 26);
    assert_eq!(RXNU_V25_BSD_SYSCALL_PARITY, 455);
    assert_eq!(
        (EVFILT_MACHPORT_DARWIN, EVFILT_USER_DARWIN, EVFILT_SOCK_DARWIN),
        (-8, -10, -13)
    );
    assert_eq!(KEVENT_ID_WIRE_LEN, 64);
    assert_eq!((NOTE_CONNINFO_UPDATED, NOTE_CONNECTED, NOTE_DISCONNECTED), (0x01, 0x02, 0x04));
}

#[test]
fn test_m130_02_kevent_id_qos_wire_64b_codec_roundtrip() {
    assert_eq!(KeventIdQosWire::SIZE, 64);
    let wire = KeventIdQosWire {
        ident: 0x1234_5678_9ABC_DEF0,
        filter: EVFILT_MACHPORT_DARWIN,
        flags: EV_ADD_FLAG | EV_CLEAR_FLAG | EV_DISPATCH_FLAG,
        qos: 0x0021_0000,
        udata: 0xCAFE_BABE_0000_0130,
        fflags: MACH_RCV_MSG_FFLAG,
        xflags: 0x0000_0007,
        data: 128,
        ext: [0x1111_2222_3333_4444, 0x5555_6666_7777_8888, 0x9999_AAAA_BBBB_CCCC, 0],
    };
    let encoded = wire.encode();
    assert_eq!(encoded.len(), KEVENT_ID_WIRE_LEN);
    assert_eq!(KeventIdQosWire::decode(&encoded), Some(wire));
    assert_eq!(
        KeventIdQosWire::decode(&KeventIdQosWire::default().encode()),
        Some(KeventIdQosWire::default())
    );
    assert_eq!(KeventIdQosWire::decode(&encoded[..63]), None);
    assert_eq!(KeventIdQosWire::decode(&[]), None);
}

#[test]
fn test_m130_03_evfilt_user_fflags_bitwise_algebra_and_ev_clear() {
    let sub = KqueueGcdV25Subsystem::new();
    let (pid, kq_id) = (13003u32, 0x5001u64);

    assert_eq!(sub.process_kevent_id_batch_raw(pid, 0, &[], 4), Err(Errno::Einval));
    assert_eq!(
        sub.process_kevent_id_batch_raw(pid, kq_id, &[make_kevent(1, -99, EV_ADD_FLAG, 0, 0)], 4),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.process_kevent_id_batch_raw(pid, kq_id, &[user_ev(1, EV_ADD_FLAG | EV_DELETE_FLAG, 0, 0)], 4),
        Err(Errno::Einval)
    );

    // 1. Register `EVFILT_USER` with `EV_ADD | EV_CLEAR` and initial `NOTE_FFCOPY | 0x00AA_0055`.
    let add = user_ev(42, EV_ADD_FLAG | EV_CLEAR_FLAG, NOTE_FFCOPY | 0x00AA_0055, 0xABCD);
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[add], 4).unwrap().len(), 0);

    // 2. Apply `NOTE_FFOR | 0x0000_0F00` (not yet triggered), then `NOTE_FFAND` + `NOTE_TRIGGER`.
    let or_upd = user_ev(42, 0, NOTE_FFOR | 0x0000_0F00, 0xABCD);
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[or_upd], 4).unwrap().len(), 0);

    let and_trig = user_ev(42, 0, NOTE_FFAND | NOTE_TRIGGER | 0x000F_0FFF, 0xABCD);
    let evs = sub.process_kevent_id_batch_raw(pid, kq_id, &[and_trig], 4).unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(
        (evs[0].ident, evs[0].filter, evs[0].fflags, evs[0].udata),
        (42, EVFILT_USER_DARWIN, 0x000A_0F55, 0xABCD)
    );
    assert_eq!(sub.user_triggers_count(), 1);

    // 3. `EV_CLEAR` resets ready state and stored `user_fflags` after retrieval.
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[], 4).unwrap().len(), 0);
}

#[test]
fn test_m130_04_evfilt_user_ev_oneshot_and_ev_dispatch_semantics() {
    let sub = KqueueGcdV25Subsystem::new();
    let (pid, kq_id) = (13004u32, 0x5002u64);

    // `EV_ONESHOT`: automatically deletes knote on first delivery.
    let oneshot = user_ev(100, EV_ADD_FLAG | EV_ONESHOT_FLAG, NOTE_FFCOPY | NOTE_TRIGGER | 0x11, 0x100);
    let out1 = sub.process_kevent_id_batch_raw(pid, kq_id, &[oneshot], 4).unwrap();
    assert_eq!((out1.len(), out1[0].fflags), (1, 0x11));
    assert_eq!(
        sub.process_kevent_id_batch_raw(pid, kq_id, &[user_ev(100, EV_DELETE_FLAG, 0, 0)], 0),
        Err(Errno::Enoent)
    );

    // `EV_DISPATCH`: disables knote after delivery until explicitly re-enabled via `EV_ENABLE`.
    let disp = user_ev(
        200,
        EV_ADD_FLAG | EV_DISPATCH_FLAG | EV_CLEAR_FLAG,
        NOTE_FFCOPY | NOTE_TRIGGER | 0x22,
        0x200,
    );
    let out2 = sub.process_kevent_id_batch_raw(pid, kq_id, &[disp], 4).unwrap();
    assert_eq!((out2.len(), out2[0].fflags), (1, 0x22));

    let trig_disabled = user_ev(200, 0, NOTE_FFCOPY | NOTE_TRIGGER | 0x33, 0x200);
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[trig_disabled], 4).unwrap().len(), 0);

    let rearm = user_ev(200, EV_ENABLE_FLAG, NOTE_FFNOP, 0x200);
    let out3 = sub.process_kevent_id_batch_raw(pid, kq_id, &[rearm], 4).unwrap();
    assert_eq!((out3.len(), out3[0].fflags), (1, 0x33));
}

#[test]
fn test_m130_05_evfilt_machport_inline_message_delivery() {
    let sub = KqueueGcdV25Subsystem::new();
    let (pid, kq_id, port_id) = (13005u32, 0x6001u64, 0x1303u64);

    assert_eq!(sub.notify_machport_message_raw(pid, 0, port_id, b"x"), Err(Errno::Einval));
    assert_eq!(sub.notify_machport_message_raw(pid, kq_id, 0, b"x"), Err(Errno::Einval));
    assert_eq!(sub.notify_machport_message_raw(pid, kq_id, port_id, b"x"), Ok(false));

    let reg = make_kevent(
        port_id,
        EVFILT_MACHPORT_DARWIN,
        EV_ADD_FLAG | EV_CLEAR_FLAG,
        MACH_RCV_MSG_FFLAG,
        0x7777,
    );
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[reg], 4).unwrap().len(), 0);
    assert_eq!(sub.notify_machport_message_raw(pid, kq_id, 0x9999, b"miss"), Ok(false));

    let msg = b"RXNU_V25_GCD_MACH_INLINE_MSG";
    assert_eq!(sub.notify_machport_message_raw(pid, kq_id, port_id, msg), Ok(true));
    assert_eq!(sub.machport_wakeups_count(), 1);

    let evs = sub.process_kevent_id_batch_raw(pid, kq_id, &[], 4).unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(
        (evs[0].ident, evs[0].filter, evs[0].fflags, evs[0].data, evs[0].ext[0]),
        (port_id, EVFILT_MACHPORT_DARWIN, MACH_RCV_MSG_FFLAG, msg.len() as i64, msg.len() as u64)
    );
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[], 4).unwrap().len(), 0);
}

#[test]
fn test_m130_06_evfilt_sock_connected_and_disconnected_notifications() {
    let sub = KqueueGcdV25Subsystem::new();
    let (pid, kq_id, sock_fd) = (13006u32, 0x7001u64, 9u64);

    assert_eq!(sub.notify_socket_event_raw(pid, 0, sock_fd, NOTE_CONNECTED), Err(Errno::Einval));
    assert_eq!(sub.notify_socket_event_raw(pid, kq_id, sock_fd, 0), Err(Errno::Einval));
    assert_eq!(sub.notify_socket_event_raw(pid, kq_id, sock_fd, NOTE_CONNECTED), Ok(false));

    let reg = make_kevent(
        sock_fd,
        EVFILT_SOCK_DARWIN,
        EV_ADD_FLAG | EV_CLEAR_FLAG,
        NOTE_CONNECTED | NOTE_DISCONNECTED | NOTE_CONNINFO_UPDATED,
        0x8888,
    );
    sub.process_kevent_id_batch_raw(pid, kq_id, &[reg], 0).unwrap();

    assert_eq!(sub.notify_socket_event_raw(pid, kq_id, sock_fd, NOTE_CONNECTED), Ok(true));
    assert_eq!(sub.notify_socket_event_raw(pid, kq_id, sock_fd, NOTE_DISCONNECTED), Ok(true));
    assert_eq!(sub.sock_events_count(), 2);

    let evs = sub.process_kevent_id_batch_raw(pid, kq_id, &[], 4).unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(
        (evs[0].ident, evs[0].filter, evs[0].fflags),
        (sock_fd, EVFILT_SOCK_DARWIN, NOTE_CONNECTED | NOTE_DISCONNECTED)
    );
    assert_eq!(sub.process_kevent_id_batch_raw(pid, kq_id, &[], 4).unwrap().len(), 0);
}

#[test]
fn test_m130_07_handle_sys_kevent_id_user_vm_copyin_copyout_and_inline_data_out() {
    let sub = KqueueGcdV25Subsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(13070, 0, Arc::clone(&vfs), false);
    let base_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5500_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let (chg_va, ev_va, data_va, da_va, rsp_va) =
        (base_va, base_va + 0x200, base_va + 0x400, base_va + 0x600, base_va + 0x800);
    let (kq_id, port_id) = (0x2500u64, 0x44u64);

    assert_eq!(
        sub.handle_sys_kevent_id(&proc, &kevent_id_frame(0, chg_va, 0, ev_va, 0, 0, rsp_va)),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.handle_sys_kevent_id(&proc, &kevent_id_frame(kq_id, 0, 1, ev_va, 0, 0, rsp_va)),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.handle_sys_kevent_id(&proc, &kevent_id_frame(kq_id, 0, 0, 0, 1, 0, rsp_va)),
        Err(Errno::Efault)
    );

    let reg = make_kevent(
        port_id,
        EVFILT_MACHPORT_DARWIN,
        EV_ADD_FLAG | EV_CLEAR_FLAG,
        MACH_RCV_MSG_FFLAG,
        0x2500_0130,
    );
    proc.task.vm.lock().write_user_bytes(chg_va, &reg.encode()).unwrap();
    assert_eq!(
        sub.handle_sys_kevent_id(&proc, &kevent_id_frame(kq_id, chg_va, 1, ev_va, 0, 0, rsp_va)),
        Ok(0)
    );

    let payload = b"KEVENT_ID_INLINE_DATA_OUT_V25!";
    assert_eq!(sub.notify_machport_message_raw(proc.pid, kq_id, port_id, payload), Ok(true));
    proc.task.vm.lock().write_user_bytes(da_va, &128u64.to_le_bytes()).unwrap();
    proc.task.vm.lock().write_user_bytes(rsp_va + 8, &da_va.to_le_bytes()).unwrap();

    assert_eq!(
        sub.handle_sys_kevent_id(&proc, &kevent_id_frame(kq_id, 0, 0, ev_va, 2, data_va, rsp_va)),
        Ok(1)
    );

    let (ev_bytes, inline_out, rem_bytes) = {
        let mut vm = proc.task.vm.lock();
        (
            vm.read_user_bytes(ev_va, KEVENT_ID_WIRE_LEN).unwrap(),
            vm.read_user_bytes(data_va, payload.len()).unwrap(),
            vm.read_user_bytes(da_va, 8).unwrap(),
        )
    };
    let out_ev = KeventIdQosWire::decode(&ev_bytes).unwrap();
    assert_eq!(
        (out_ev.ident, out_ev.filter, out_ev.data),
        (port_id, EVFILT_MACHPORT_DARWIN, payload.len() as i64)
    );
    assert_eq!(inline_out.as_slice(), payload);
    assert_eq!(u64::from_le_bytes(rem_bytes.try_into().unwrap()), (128 - payload.len()) as u64);
}

#[test]
fn test_m130_08_kqueue_gcd_v25_on_process_exit_and_format_summary() {
    let sub = KqueueGcdV25Subsystem::new();
    assert_eq!(
        sub.format_summary(),
        "release=v25.0.0 milestones=130 vtd_domains=26 xnu_bsd_syscalls=455/455 active_workloops=0 kevent_id_calls=0 user_triggers=0 machport_wakeups=0 sock_events=0"
    );

    let (pid_exit, pid_keep) = (13080u32, 13081u32);
    sub.process_kevent_id_batch_raw(
        pid_exit,
        1,
        &[user_ev(1, EV_ADD_FLAG | EV_CLEAR_FLAG, NOTE_FFCOPY | NOTE_TRIGGER | 0x5, 1)],
        1,
    )
    .unwrap();
    sub.process_kevent_id_batch_raw(
        pid_keep,
        2,
        &[
            make_kevent(0x99, EVFILT_MACHPORT_DARWIN, EV_ADD_FLAG, MACH_RCV_MSG_FFLAG, 2),
            make_kevent(7, EVFILT_SOCK_DARWIN, EV_ADD_FLAG, NOTE_CONNECTED, 3),
        ],
        0,
    )
    .unwrap();
    assert_eq!(sub.notify_machport_message_raw(pid_keep, 2, 0x99, b"ok"), Ok(true));
    assert_eq!(sub.notify_socket_event_raw(pid_keep, 2, 7, NOTE_CONNECTED), Ok(true));
    assert_eq!(sub.active_workloops_count(), 2);

    sub.on_process_exit(pid_exit);
    assert_eq!(sub.active_workloops_count(), 1);

    let expected =
        "release=v25.0.0 milestones=130 vtd_domains=26 xnu_bsd_syscalls=455/455 active_workloops=1 kevent_id_calls=2 user_triggers=1 machport_wakeups=1 sock_events=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m130_09_phase26_hub_end_to_end_m126_through_m130_integration() {
    let hub = Phase26Hub::new();
    let pid = 13090u32;

    // 1. Stage M126 `iosurface_mig`: shared surface creation, write-lock `seed` bump, & W^X check.
    let surf = hub.iosurface_mig.create_surface_raw(pid, 64, 64, 4, 0x4247_5241).unwrap();
    assert_eq!(hub.iosurface_mig.lock_surface_raw(surf.surface_id, 0), Ok(1));
    assert_eq!(hub.iosurface_mig.unlock_surface_raw(surf.surface_id, 0), Ok(2));
    assert_eq!(
        hub.iosurface_mig.set_surface_purgeable_raw(surf.surface_id, IOSURFACE_PURGEABLE_VOLATILE),
        Ok(0)
    );
    assert_eq!(hub.iosurface_mig.map_aperture_wx_check_raw(0x03), Ok(()));

    // 2. Stage M127 `bpf_filter`: `/dev/bpf0` `en0` bind, verified DAG program, & packet capture.
    hub.bpf_filter.open_slot_for_pid_raw(0, pid, 0).unwrap();
    assert_eq!(hub.bpf_filter.bind_interface_raw(0, "en0"), Ok(DLT_EN10MB));
    hub.bpf_filter.install_filter_raw(0, &[BpfInsnWire::stmt(BPF_RET_K, 65_535)]).unwrap();
    let frame = b"PHASE26_BPF_CAPTURE!";
    assert_eq!(hub.bpf_filter.inject_or_tap_packet_raw(0, frame), Ok(frame.len()));
    let mut cap = [0u8; 64];
    let n = hub.bpf_filter.read_captured_bytes(0, &mut cap).unwrap();
    assert_eq!(&cap[BPF_HDR_WIRE_LEN..BPF_HDR_WIRE_LEN + frame.len()], frame);
    assert!(n >= BPF_HDR_WIRE_LEN + frame.len());

    // 3. Stage M128 `thread_rt_workgroup`: Band `97` EDF admission, cache affinity, & workgroup join.
    hub.thread_rt_workgroup
        .set_thread_policy_raw(pid, 1, THREAD_TIME_CONSTRAINT_POLICY, &[5_000_000, 1_000_000, 2_000_000, 1])
        .unwrap();
    hub.thread_rt_workgroup.set_thread_policy_raw(pid, 1, THREAD_AFFINITY_POLICY, &[2]).unwrap();
    assert_eq!(hub.thread_rt_workgroup.effective_band_for_thread(pid, 1), Some(RT_BAND_PRIORITY_BASE));
    assert_eq!(hub.thread_rt_workgroup.preferred_cpu_for_thread(pid, 1), Some(2));
    assert_eq!(hub.thread_rt_workgroup.join_workgroup_raw(pid, 1, 260), Ok(1));

    // 4. Stage M129 `pci_ehci`: VT-d Domain `26` Intel ICH9 `8086:293a` USB 2.0 High-Speed probe.
    hub.pci_ehci.attach_pci_presence(true, 0x0100, 6, 0x01, 26);
    let hc = hub.pci_ehci.query_hc_info_raw();
    assert_eq!((hc.vendor_id, hc.device_id, hc.vtd_domain), (0x8086, 0x293A, 26));
    assert_eq!(hub.pci_ehci.query_port_status_raw(0), Ok(EHCI_PORTSC_POWERED_ENABLED_CONNECTED));
    let desc = hub.pci_ehci.get_device_descriptor_raw(0).unwrap();
    assert_eq!((desc[0], desc[1], desc[2], desc[3]), (18, 1, 0x00, 0x02));

    // 5. Stage M130 `kqueue_gcd_v25`: `#375 kevent_id` workloop trigger & `v25.0.0` GA summary.
    let evs = hub
        .kqueue_gcd_v25
        .process_kevent_id_batch_raw(
            pid,
            26,
            &[user_ev(130, EV_ADD_FLAG | EV_CLEAR_FLAG, NOTE_FFCOPY | NOTE_TRIGGER | 0x25, 0x130)],
            4,
        )
        .unwrap();
    assert_eq!((evs.len(), evs[0].fflags), (1, 0x25));
    assert!(hub
        .kqueue_gcd_v25
        .format_summary()
        .contains("release=v25.0.0 milestones=130 vtd_domains=26 xnu_bsd_syscalls=455/455"));
}

#[test]
fn test_m130_10_phase26_hub_atomic_on_process_exit_reclaims_all_per_pid_state() {
    let hub = Phase26Hub::new();
    let (pid_e, pid_k) = (13095u32, 13096u32);

    let s_e = hub.iosurface_mig.create_surface_raw(pid_e, 32, 32, 4, 0x4247_5241).unwrap();
    let s_k = hub.iosurface_mig.create_surface_raw(pid_k, 32, 32, 4, 0x4247_5241).unwrap();
    hub.bpf_filter.open_slot_for_pid_raw(0, pid_e, 0).unwrap();
    hub.bpf_filter.open_slot_for_pid_raw(0, pid_k, 1).unwrap();
    hub.thread_rt_workgroup
        .set_thread_policy_raw(pid_e, 1, THREAD_TIME_CONSTRAINT_POLICY, &[5_000_000, 1_000_000, 2_000_000, 1])
        .unwrap();
    hub.thread_rt_workgroup
        .set_thread_policy_raw(pid_k, 2, THREAD_TIME_CONSTRAINT_POLICY, &[5_000_000, 1_000_000, 2_000_000, 1])
        .unwrap();
    hub.thread_rt_workgroup.join_workgroup_raw(pid_e, 1, 901).unwrap();
    hub.thread_rt_workgroup.join_workgroup_raw(pid_k, 2, 902).unwrap();
    hub.kqueue_gcd_v25
        .process_kevent_id_batch_raw(pid_e, 10, &[user_ev(1, EV_ADD_FLAG, 0, 0)], 0)
        .unwrap();
    hub.kqueue_gcd_v25
        .process_kevent_id_batch_raw(pid_k, 20, &[user_ev(2, EV_ADD_FLAG, 0, 0)], 0)
        .unwrap();

    hub.on_process_exit(pid_e);

    assert!(hub.iosurface_mig.inspect_surface(s_e.surface_id).is_none());
    assert!(hub.iosurface_mig.inspect_surface(s_k.surface_id).is_some());
    assert_eq!(hub.iosurface_mig.active_surfaces_count(), 1);
    assert!(!hub.bpf_filter.is_slot_open(0));
    assert!(hub.bpf_filter.is_slot_open(1));
    assert_eq!(hub.bpf_filter.open_slots_count(), 1);
    assert_eq!(hub.thread_rt_workgroup.rt_threads_count(), 1);
    assert_eq!(hub.thread_rt_workgroup.active_workgroups_count(), 1);
    assert_eq!(hub.thread_rt_workgroup.effective_band_for_thread(pid_e, 1), None);
    assert_eq!(hub.thread_rt_workgroup.effective_band_for_thread(pid_k, 2), Some(RT_BAND_PRIORITY_BASE));
    assert_eq!(hub.kqueue_gcd_v25.active_workloops_count(), 1);
}
