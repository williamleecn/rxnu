//! Stage M40 (`v7.0.0` GA) — Extended Integration Tests for `MACH_NOTIFY_PORT_DESTROYED`
//! Receive-Right Rescue, AMFI LWCR & TrustCache, `fsgetpath`, `PSPA_AU_SESSION` Audit
//! Inheritance, and Workloop/Dead-Name Notification Isolation.

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{SyscallAction, SyscallFrame, SYSCALL_CLASS_SHIFT, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: ((SYSCALL_CLASS_UNIX as u64) << SYSCALL_CLASS_SHIFT) | (num as u64),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_2000,
        user_rflags: 0x202,
        user_rsp: 0x7fff_5fbf_f000,
        rbp: 0,
        rbx: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

#[test]
fn test_wave8q_port_destroyed_rescue_amfi_lwcr_fsgetpath_and_sched_dump() {
    use rxnu_bsd::amfi_consts::{
        AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE, AMFI_SYSCALL_LAUNCH_CONSTRAINT_MATCHES_PROCESS,
    };
    use rxnu_bsd::syscall::consts::{SYS_FSGETPATH, SYS_MAC_SYSCALL, SYS_SYSCTLBYNAME};
    use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
    use rxnu_mach::MACH_NOTIFY_PORT_DESTROYED;
    use rxnu_mach::kmsg::{
        copyin_port_right, copyout_mach_message_with_trailer, KmsgDescriptor, QueuedKmsg,
        TranslatedKmsgExt,
    };
    use rxnu_mach::wire::{MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_MOVE_RECEIVE};
    use rxnu_mach::{AuditToken, MachMessage, PortName};

    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/System/Library/CoreServices/Finder.plist", 0o100644, b"<plist/>".to_vec())
        .unwrap();
    let st_info = vfs
        .stat_path_ex("/System/Library/CoreServices/Finder.plist", false)
        .unwrap();

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut st = SyscallStats::default();
    let launchd = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    let agent = BsdProcess::spawn_new(46, 0, Arc::clone(&vfs), false);

    // 1. MACH_NOTIFY_PORT_DESTROYED (69) receive-right rescue back to launchd original PortName!
    let (svc_port_name, svc_port_arc, notify_port_name) = {
        let mut ipc1 = launchd.task.ipc.lock();
        let svc_pn = ipc1.allocate_receive_port();
        let _ = ipc1.make_send_from_receive(svc_pn).unwrap();
        let notify_pn = ipc1.allocate_receive_port();
        ipc1.request_port_notification(svc_pn, MACH_NOTIFY_PORT_DESTROYED, 0, notify_pn)
            .unwrap();
        let inflight_rcv = copyin_port_right(&mut ipc1, svc_pn, MACH_MSG_TYPE_MOVE_RECEIVE)
            .unwrap()
            .unwrap();
        let port_arc = Arc::clone(&ipc1.lookup_any_port(svc_pn).unwrap());
        let xfer = QueuedKmsg {
            msg: MachMessage {
                msgh_bits: MACH_MSGH_BITS_COMPLEX | (18u32 << 8),
                msgh_id: 777,
                remote_port: PortName::NULL,
                local_port: PortName::NULL,
                payload: Vec::new(),
            },
            ext: Some(TranslatedKmsgExt {
                dest_hold: None,
                reply_right: None,
                sender_audit: AuditToken::KERNEL,
                complex_descriptors: Some((
                    vec![KmsgDescriptor::Port(Some(inflight_rcv), MACH_MSG_TYPE_MOVE_RECEIVE)],
                    Vec::new(),
                )),
            }),
        };
        let agent_box = agent.task.ipc.lock().allocate_receive_port();
        let wire_in = copyout_mach_message_with_trailer(&agent.task, xfer, agent_box, 0, 256, 0, 0)
            .ok()
            .unwrap();
        let child_rcv_raw = u32::from_le_bytes(wire_in[28..32].try_into().unwrap());
        assert_ne!(child_rcv_raw, 0);
        (svc_pn, port_arc, notify_pn)
    };

    // Simulate agent exit -> teardown_all_rights -> rescues receive right via msgh_id = 69!
    agent.task.ipc.lock().teardown_all_rights();
    assert!(svc_port_arc.is_active());

    let (qmsg, _, _) = launchd
        .task
        .ipc
        .lock()
        .try_recv_kmsg_from_port_or_pset(notify_port_name)
        .unwrap()
        .expect("expected MACH_NOTIFY_PORT_DESTROYED");
    assert_eq!(qmsg.msg.msgh_id, MACH_NOTIFY_PORT_DESTROYED);
    assert_ne!(qmsg.msg.msgh_bits & MACH_MSGH_BITS_COMPLEX, 0);
    let msg40 = copyout_mach_message_with_trailer(&launchd.task, qmsg, notify_port_name, 0, 256, 0, 0)
        .ok()
        .unwrap();
    assert_eq!(u32::from_le_bytes(msg40[4..8].try_into().unwrap()), 40);
    assert_eq!(u32::from_le_bytes(msg40[24..28].try_into().unwrap()), 1);
    let rescued_name = u32::from_le_bytes(msg40[28..32].try_into().unwrap());
    assert_eq!(rescued_name, svc_port_name.raw());
    assert_eq!(msg40[38], 16); // MACH_MSG_TYPE_PORT_RECEIVE

    let ubuf = launchd
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(
            0,
            false,
            8192,
            rxnu_mach::vm::VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .unwrap();

    // 2. AMFI #381 call=102 (LWCR out_err 5 -> 0) and call=95 (trustcache -> 1u64)
    let pol_va = ubuf + 0x200;
    let arg_va = ubuf + 0x240;
    let out_err_va = ubuf + 0x300;
    launchd.task.vm.lock().write_user_bytes(pol_va, b"AMFI\0").unwrap();
    launchd.task.vm.lock().write_user_bytes(out_err_va, &5u32.to_le_bytes()).unwrap();
    let mut lwcr_arg = [0u8; 64];
    lwcr_arg[48..56].copy_from_slice(&out_err_va.to_le_bytes());
    lwcr_arg[56..64].copy_from_slice(&0x404u64.to_le_bytes());
    launchd.task.vm.lock().write_user_bytes(arg_va, &lwcr_arg).unwrap();
    assert!(matches!(
        router.dispatch(
            &launchd,
            &bsd_frame(SYS_MAC_SYSCALL, pol_va, AMFI_SYSCALL_LAUNCH_CONSTRAINT_MATCHES_PROCESS as u64, arg_va, 0),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_err = u32::from_le_bytes(launchd.task.vm.lock().read_user_bytes(out_err_va, 4).unwrap().try_into().unwrap());
    assert_eq!(got_err, 0);

    let tc_va = ubuf + 0x380;
    let mut tc_arg = [0u8; 32];
    tc_arg[0] = 0xAA;
    launchd.task.vm.lock().write_user_bytes(tc_va, &tc_arg).unwrap();
    assert!(matches!(
        router.dispatch(
            &launchd,
            &bsd_frame(SYS_MAC_SYSCALL, pol_va, AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE as u64, tc_va, 0),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_untrusted = u64::from_le_bytes(launchd.task.vm.lock().read_user_bytes(tc_va + 24, 8).unwrap().try_into().unwrap());
    assert_eq!(got_untrusted, 0);
    let mut trusted_cdh = [0u8; 20];
    trusted_cdh[0] = 0xAA;
    rxnu_bsd::amfi::record_trusted_cdhash(trusted_cdh);
    assert!(matches!(
        router.dispatch(
            &launchd,
            &bsd_frame(SYS_MAC_SYSCALL, pol_va, AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE as u64, tc_va, 0),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let got_tc = u64::from_le_bytes(launchd.task.vm.lock().read_user_bytes(tc_va + 24, 8).unwrap().try_into().unwrap());
    assert_eq!(got_tc, 1);

    // 3. SYS_FSGETPATH (#427) returns path.len() + 1 and writes NUL-terminated path
    let fsp_va = ubuf + 0x400;
    let expected_path = "/System/Library/CoreServices/Finder.plist";
    assert!(matches!(
        router.dispatch(
            &launchd,
            &bsd_frame(SYS_FSGETPATH, fsp_va, 256, 0, st_info.ino),
            &mut st,
        ),
        SyscallAction::ReturnToUser(n) if n == (expected_path.len() + 1) as i64
    ));
    let got_p = launchd.task.vm.lock().read_user_cstring(fsp_va, 256).unwrap();
    assert_eq!(got_p, expected_path);

    // 4. sysctlbyname("kern.rxnu_sched_dump")
    let sn_va = ubuf + 0x600;
    let sb_va = ubuf + 0x680;
    let sl_va = ubuf + 0x640;
    launchd.task.vm.lock().write_user_bytes(sn_va, b"kern.rxnu_sched_dump\0").unwrap();
    launchd.task.vm.lock().write_user_bytes(sl_va, &256u64.to_le_bytes()).unwrap();
    assert!(matches!(
        router.dispatch(
            &launchd,
            &bsd_frame(SYS_SYSCTLBYNAME, sn_va, 20, sb_va, sl_va),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
}

#[test]
fn test_wave8r_pspa_au_session_inherit_on_fork_sigwait_and_kevent_evptr0() {
    use rxnu_bsd::bsm_audit_consts::{SYS_AUDIT_SESSION_SELF_CMD, SYS_SETAUDIT_ADDR};
    use rxnu_bsd::macos_cli_clang_git::{
        apply_darwin24_posix_spawn_to_child, ParsedPosixSpawnArgsDesc, ParsedSpawnPortAction,
    };
    use rxnu_bsd::macos_cli_clang_git_consts::PSPA_AU_SESSION;
    use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};

    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut st = SyscallStats::default();
    let launchd = BsdProcess::spawn_new_with_ppid(1, 0, 0, Arc::clone(&vfs), false);
    let recoveryosd = BsdProcess::spawn_new_with_ppid(17, 1, 0, Arc::clone(&vfs), false);

    // 1. recoveryosd creates Aqua audit session (ASID = 100002, ai_flags = 0x30) via setaudit_addr
    let ubuf = recoveryosd
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(
            0,
            false,
            4096,
            rxnu_mach::vm::VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .unwrap();
    let mut aia_raw = [0u8; 48];
    aia_raw[0..4].copy_from_slice(&0u32.to_le_bytes());
    aia_raw[36..40].copy_from_slice(&100_002i32.to_le_bytes());
    aia_raw[40..48].copy_from_slice(&0x30u64.to_le_bytes());
    recoveryosd
        .task
        .vm
        .lock()
        .write_user_bytes(ubuf, &aia_raw)
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &recoveryosd,
            &bsd_frame(SYS_SETAUDIT_ADDR, ubuf, 48, 0, 0),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert_eq!(recoveryosd.task.current_audit_token().vals[6], 100_002);

    // 2. Direct child of recoveryosd automatically inherits ASID 100002 onto its MachTaskContext!
    let direct_child = BsdProcess::spawn_new_with_ppid(18, 17, 0, Arc::clone(&vfs), false);
    assert_eq!(direct_child.task.current_audit_token().vals[6], 100_002);

    // 3. launchd (PID 1, ASID 100000) spawns RecoveryOS Agent (PID 55) with PSPA_AU_SESSION port!
    let au_port_name = match router.dispatch(
        &recoveryosd,
        &bsd_frame(SYS_AUDIT_SESSION_SELF_CMD, 0, 0, 0, 0),
        &mut st,
    ) {
        SyscallAction::ReturnToUser(pn) => rxnu_mach::PortName(pn as u32),
        other => panic!("expected audit_session_self port, got {:?}", other),
    };
    let au_port_obj = recoveryosd
        .task
        .ipc
        .lock()
        .lookup_receive_or_send(au_port_name)
        .unwrap();
    let launchd_au_pn = launchd
        .task
        .ipc
        .lock()
        .insert_send_right(au_port_obj)
        .unwrap();

    let agent = BsdProcess::spawn_new_with_ppid(55, 1, 0, Arc::clone(&vfs), false);
    assert_eq!(agent.task.current_audit_token().vals[6], 100_000);
    let mut desc = ParsedPosixSpawnArgsDesc::default();
    desc.port_actions.push(ParsedSpawnPortAction {
        port_type: PSPA_AU_SESSION,
        exception_mask: 0,
        new_port: launchd_au_pn.raw(),
        behavior: 0,
        flavor: 0,
        which: 0,
    });
    apply_darwin24_posix_spawn_to_child(&launchd, &agent, &desc, 0o022).unwrap();
    assert_eq!(
        agent.task.current_audit_token().vals[6],
        100_002,
        "PSPA_AU_SESSION must stamp Aqua ASID 100002 onto RecoveryOS Agent MachTaskContext"
    );

    // 4. Grand-child (Language Chooser, PID 58) spawned by RecoveryOS Agent (PID 55) inherits ASID 100002!
    let lang_chooser = BsdProcess::spawn_new_with_ppid(58, 55, 0, Arc::clone(&vfs), false);
    assert_eq!(lang_chooser.task.current_audit_token().vals[6], 100_002);

    // 5. Blocked signal pending check for SYS_SIGWAIT wakeup
    agent.signals.lock().set_blocked_mask(1u32 << (15 - 1));
    agent.signals.lock().post_signal(15).unwrap();
    assert!(!agent.signals.lock().has_deliverable_signal());
    assert!(agent.signals.lock().has_any_pending_raw());
}

#[test]
fn test_wave8s_workloop_discover_owner_0_and_send_possible_dead_name_isolation() {
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, EVFILT_WORKLOOP, EV_ADD, EV_DISABLE,
        NOTE_WL_DISCOVER_OWNER, NOTE_WL_IGNORE_ESTALE, NOTE_WL_SYNC_WAKE,
    };
    use rxnu_mach::{IpcSpace, MACH_NOTIFY_DEAD_NAME, MACH_NOTIFY_SEND_POSSIBLE, PortName};

    // 1. libdispatch __dispatch_event_loop_leave_deferred (EVFILT_WORKLOOP, ident=0, fflags=0x188)
    //    must NEVER poison has_active_workloop_sync_owner!
    let kq = KqueueInstance::new();
    let mut ipc = IpcSpace::new(1);
    let wlh: u64 = 0x7fff_4000_1000;
    let leave_def = KeventQosWire {
        ident: 0,
        filter: EVFILT_WORKLOOP,
        flags: EV_ADD | EV_DISABLE,
        qos: 0,
        udata: 0,
        fflags: NOTE_WL_SYNC_WAKE | NOTE_WL_DISCOVER_OWNER | NOTE_WL_IGNORE_ESTALE,
        xflags: 0,
        data: 0,
        ext: [0, wlh + 56, 0x38_0000_0002, 0],
    };
    let _ = kq.process_qos_full(&ipc, None, None, &[leave_def], 4, true);
    assert!(!kq.has_active_workloop_sync_owner(wlh, None));
    let read_zero = |_: u64| Some(0u64);
    assert!(!kq.has_active_workloop_sync_owner(wlh, Some(&read_zero)));

    // 2. MACH_NOTIFY_SEND_POSSIBLE (66) arm/cancel must NOT clobber MACH_NOTIFY_DEAD_NAME (72)!
    let mut peer_ipc = IpcSpace::new(2);
    let rcv_pn = peer_ipc.allocate_receive_port();
    let rcv_obj = peer_ipc.lookup_receive_only(rcv_pn).unwrap();
    let tap_pn = ipc.insert_send_right(rcv_obj).unwrap();
    let dn_notify = ipc.allocate_receive_port();
    let sp_notify = ipc.allocate_receive_port();

    assert_eq!(
        ipc.request_port_notification(tap_pn, MACH_NOTIFY_DEAD_NAME, 0, dn_notify)
            .unwrap(),
        None
    );
    // Cancel SEND_POSSIBLE when none was armed -> must return None (NOT dn_notify!)
    assert_eq!(
        ipc.request_port_notification(tap_pn, MACH_NOTIFY_SEND_POSSIBLE, 0, PortName::NULL)
            .unwrap(),
        None
    );
    // Sync=1 SEND_POSSIBLE fires SEND_POSSIBLE on sp_notify without removing dn_notify
    assert_eq!(
        ipc.request_port_notification(tap_pn, MACH_NOTIFY_SEND_POSSIBLE, 1, sp_notify)
            .unwrap(),
        None
    );
    let sp_msg = ipc.try_recv_message(sp_notify).unwrap().expect("expected SEND_POSSIBLE");
    assert_eq!(sp_msg.msgh_id, MACH_NOTIFY_SEND_POSSIBLE);

    // Destroying peer receive right still delivers MACH_NOTIFY_DEAD_NAME to dn_notify!
    peer_ipc.teardown_all_rights();
    let dn_msg = ipc.try_recv_message(dn_notify).unwrap().expect("expected DEAD_NAME");
    assert_eq!(dn_msg.msgh_id, MACH_NOTIFY_DEAD_NAME);
}
