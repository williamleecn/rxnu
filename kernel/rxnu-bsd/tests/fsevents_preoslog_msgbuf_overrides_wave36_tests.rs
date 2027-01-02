#![forbid(unsafe_code)]

use rxnu_bsd::fsevents_preoslog_msgbuf_overrides_darwin25::*;

#[test]
fn fsevents_constants_and_ioctls_match_xnu() {
    assert_eq!(FSE_INVALID, -1);
    assert_eq!(FSE_CREATE_FILE, 0);
    assert_eq!(FSE_DOCID_CREATED, 11);
    assert_eq!(FSE_DOCID_CHANGED, 12);
    assert_eq!(FSE_UNMOUNT_PENDING, 13);
    assert_eq!(FSE_CLONE, 14);
    assert_eq!(FSE_ACTIVITY, 15);
    assert_eq!(FSE_MAX_EVENTS, 16);
    assert_eq!(FSE_EVENTS_DROPPED, 999);

    assert_eq!(FSE_COMBINED_EVENTS, 0x0001);
    assert_eq!(FSE_CONTAINS_DROPPED_EVENTS, 0x0002);
    assert_eq!(
        fse_get_flags((FSE_COMBINED_EVENTS << FSE_FLAG_SHIFT) | (FSE_CREATE_FILE as u16)),
        FSE_COMBINED_EVENTS
    );

    assert_eq!(FSE_IGNORE, 0);
    assert_eq!(FSE_REPORT, 1);
    assert_eq!(FSE_ASK, 2);
    assert_eq!(fse_report_default(FSE_ACCESS_GRANTED), FSE_IGNORE);
    assert_eq!(fse_report_default(FSE_CREATE_FILE), FSE_REPORT);

    assert_eq!(FSE_ARG_VNODE, 0x0001);
    assert_eq!(FSE_ARG_STRING, 0x0002);
    assert_eq!(FSE_ARG_PATH, 0x0003);
    assert_eq!(FSE_ARG_INT32, 0x0004);
    assert_eq!(FSE_ARG_INT64, 0x0005);
    assert_eq!(FSE_ARG_RAW, 0x0006);
    assert_eq!(FSE_ARG_INO, 0x0007);
    assert_eq!(FSE_ARG_UID, 0x0008);
    assert_eq!(FSE_ARG_DEV, 0x0009);
    assert_eq!(FSE_ARG_MODE, 0x000a);
    assert_eq!(FSE_ARG_GID, 0x000b);
    assert_eq!(FSE_ARG_FINFO, 0x000c);
    assert_eq!(FSE_ARG_AUDIT_TOKEN, 0x000d);
    assert_eq!(FSE_ARG_DONE, 0xb33f);

    assert_eq!(FSEVENTS_CLONE, 0x8018_7301);
    assert_eq!(FSEVENTS_DEVICE_FILTER, 0x800c_7364);
    assert_eq!(FSEVENTS_WANT_COMPACT_EVENTS, 0x2000_7365);
    assert_eq!(FSEVENTS_WANT_EXTENDED_INFO, 0x2000_7366);
    assert_eq!(FSEVENTS_GET_CURRENT_ID, 0x4008_7367);
    assert_eq!(FSEVENTS_UNMOUNT_PENDING_ACK, 0x8004_7368);
}

#[test]
fn fsevent_binary_tlv_stream_round_trip() {
    let ev1 = FseWireRecord {
        event_type: FSE_CREATE_FILE,
        pid: 412,
        args: vec![
            FseWireArg { arg_type: FSE_ARG_STRING, data: b"/tmp/alpha\0".to_vec() },
            FseWireArg { arg_type: FSE_ARG_INO, data: 12345u64.to_le_bytes().to_vec() },
        ],
    };
    let ev2 = FseWireRecord {
        event_type: FSE_DOCID_CHANGED,
        pid: 777,
        args: vec![FseWireArg { arg_type: FSE_ARG_INT32, data: 99i32.to_le_bytes().to_vec() }],
    };

    let mut stream = encode_fsevent_wire_record(&ev1).unwrap();
    assert_eq!(u16::from_le_bytes([stream[stream.len() - 2], stream[stream.len() - 1]]), FSE_ARG_DONE);
    stream.extend_from_slice(&encode_fsevent_wire_record(&ev2).unwrap());

    assert_eq!(decode_fsevent_wire_stream(&stream).unwrap(), vec![ev1, ev2]);
    stream.truncate(stream.len() - 2);
    assert_eq!(decode_fsevent_wire_stream(&stream), Err(EINVAL));
}

#[test]
fn preoslog_header_codec_and_fslog_constants() {
    assert_eq!(FSLOG_KEY_LEVEL, "Level");
    assert_eq!(FSLOG_VAL_FACILITY, "com.apple.system.fs");
    assert_eq!(PREOSLOG_MAGIC, u32::from_be_bytes(*b"LSOP"));
    assert_eq!(PREOSLOG_SYSCTL, "kern.preoslog");
    assert_eq!(PREOSLOG_HEADER_SIZE, 14);

    let hdr = PreoslogHeader::new(4096, 128, PREOSLOG_SOURCE_IBOOT, 1);
    assert!(hdr.is_valid());
    let raw = hdr.to_le_bytes();
    assert_eq!(PreoslogHeader::from_le_bytes(&raw), Ok(hdr));

    let mut bad = raw;
    bad[0] ^= 0xff;
    assert_eq!(PreoslogHeader::from_le_bytes(&bad), Err(EINVAL));
}

#[test]
fn msgbuf_circular_ring_handles_wrap_around() {
    assert_eq!(MSG_MAGIC, 0x063061);
    assert_eq!(KernelMsgBufRing::new(0).unwrap_err(), EINVAL);

    let mut ring = KernelMsgBufRing::new(8).unwrap();
    assert_eq!(ring.msg_magic, MSG_MAGIC);
    ring.write_bytes(b"hello");
    assert_eq!(ring.unread_len(), 5);
    assert_eq!(ring.peek_all(), b"hello");

    ring.write_bytes(b" world");
    assert_eq!(ring.unread_len(), 8);
    assert_eq!(ring.read_unread(4), b"lo w");
    assert_eq!(ring.read_unread(10), b"orld");
    assert_eq!(ring.unread_len(), 0);
}

#[test]
fn system_override_tracker_refcounts_and_disable() {
    let mut tracker = SystemOverrideMaskTracker::new();
    assert_eq!(tracker.active_mask(), 0);
    assert_eq!(tracker.apply(SYS_OVERRIDE_IO_THROTTLE), Ok(SYS_OVERRIDE_IO_THROTTLE));
    assert_eq!(
        tracker.apply(SYS_OVERRIDE_IO_THROTTLE | SYS_OVERRIDE_FAST_JETSAM),
        Ok(SYS_OVERRIDE_IO_THROTTLE | SYS_OVERRIDE_FAST_JETSAM)
    );
    assert_eq!(
        tracker.apply(SYS_OVERRIDE_DISABLE | SYS_OVERRIDE_IO_THROTTLE),
        Ok(SYS_OVERRIDE_IO_THROTTLE | SYS_OVERRIDE_FAST_JETSAM)
    );
    assert_eq!(
        tracker.apply(SYS_OVERRIDE_DISABLE | SYS_OVERRIDE_IO_THROTTLE),
        Ok(SYS_OVERRIDE_FAST_JETSAM)
    );
    assert_eq!(
        tracker.apply(SYS_OVERRIDE_DISABLE | SYS_OVERRIDE_CPU_THROTTLE | SYS_OVERRIDE_FAST_JETSAM),
        Ok(0)
    );
    assert_eq!(tracker.apply(0x80), Err(EINVAL));
    assert_eq!(tracker.apply(SYS_OVERRIDE_DISABLE), Err(EINVAL));
}

#[test]
fn pgo_constants_and_metadata_footer_codec() {
    assert_eq!(PGO_HIB, 1);
    assert_eq!(PGO_WAIT_FOR_UNLOAD, 2);
    assert_eq!(PGO_METADATA, 4);
    assert_eq!(PGO_RESET_ALL, 8);
    assert_eq!(PGO_ALL_FLAGS, 15);
    assert_eq!(PGO_METADATA_MAGIC, u32::from_be_bytes(*b"meta"));

    let footer = PgoMetadataFooter::new(3, 64);
    let raw = footer.to_be_bytes();
    assert_eq!(&raw[8..12], b"meta");
    assert_eq!(PgoMetadataFooter::from_be_bytes(&raw), Ok(footer));

    let mut bad = raw;
    bad[11] = b'!';
    assert_eq!(PgoMetadataFooter::from_be_bytes(&bad), Err(EINVAL));
}

#[test]
fn kevent_id_error_events_preserves_machport_einprogress_with_rcv_msg_fflag() {
    use rio_kit::IoRegistry;
    use rxnu_hal::executor::KernelExecutor;
    use rxnu_bsd::errno::Errno;
    use rxnu_bsd::kqueue::{
        EV_ADD, EV_DELETE, EV_DISPATCH, EV_ENABLE, EV_ERROR, EV_ONESHOT, EV_UDATA_SPECIFIC,
        EVFILT_MACHPORT, KEVENT_FLAG_ERROR_EVENTS, KEVENT_FLAG_IMMEDIATE, KeventQosWire,
        MACH_RCV_MSG_FFLAG,
    };
    use rxnu_bsd::proc::BsdProcess;
    use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
    use rxnu_bsd::vfs::RamFs;
    use rxnu_hal::arch::{SyscallAction, SyscallFrame};
    use rxnu_mach::{MachMessage, PortName};
    use rxnu_mig_iokit::IokitMigServer;
    use std::sync::Arc;

    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(500, 0, vfs, false);
    let scratch_va = proc.task.vm.lock().alloc_user_rw_buffer(0x2000).unwrap();

    let wl_id = 0x6000_00aa_cc00u64;
    let dmrr_udata = 0x6000_03dc_aee0u64;
    let reply_port = proc.task.ipc.write().allocate_receive_port();
    proc.task
        .ipc
        .write()
        .post_message(
            reply_port,
            MachMessage {
                msgh_bits: 0x13,
                msgh_id: 0x200,
                remote_port: reply_port,
                local_port: PortName::NULL,
                payload: vec![1, 2, 3, 4],
            },
        )
        .unwrap();

    let ch_va = scratch_va;
    let ev_va = scratch_va + 0x200;
    let rsp_va = scratch_va + 0x800;

    let add_ev = KeventQosWire {
        ident: reply_port.raw() as u64,
        filter: EVFILT_MACHPORT,
        flags: EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT,
        qos: 0x21,
        udata: dmrr_udata,
        fflags: MACH_RCV_MSG_FFLAG,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let mut add_bytes = Vec::new();
    add_ev.encode(&mut add_bytes);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(ch_va, &add_bytes).unwrap();
        vm.write_user_bytes(rsp_va + 8, &0u64.to_le_bytes()).unwrap();
        vm.write_user_bytes(
            rsp_va + 16,
            &(KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_ERROR_EVENTS).to_le_bytes(),
        )
        .unwrap();
    }
    let frame = SyscallFrame {
        raw_rax: 0x0200_0000 | 375,
        arg0_rdi: wl_id,
        arg1_rsi: ch_va,
        arg2_rdx: 1,
        arg3_r10: ev_va,
        arg4_r8: 4,
        arg5_r9: 0,
        user_rip: 0x1000_0100,
        user_rsp: rsp_va,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    };
    let mut stats = SyscallStats::default();
    assert!(matches!(
        router.dispatch(&proc, &frame, &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    let kq = proc.workloop_kqueues.lock().get(&wl_id).cloned().unwrap();
    let polled = kq.process_workloop_qos_for_workq(&proc.task.ipc.read(), None, None, 4);
    assert_eq!(polled.len(), 1);
    assert_eq!(kq.in_flight_oneshot_count(), 1);

    let del_ev = KeventQosWire {
        ident: reply_port.raw() as u64,
        filter: EVFILT_MACHPORT,
        flags: EV_DELETE | EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT,
        qos: 0x21,
        udata: dmrr_udata,
        fflags: MACH_RCV_MSG_FFLAG,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let mut del_bytes = Vec::new();
    del_ev.encode(&mut del_bytes);
    proc.task.vm.lock().write_user_bytes(ch_va, &del_bytes).unwrap();
    assert!(
        matches!(
            router.dispatch(&proc, &frame, &mut stats),
            SyscallAction::ReturnToUser(1)
        ),
        "EV_ERROR(EINPROGRESS) must NOT be stripped by MACH_RCV_MSG copyout!"
    );
    let raw_out = proc
        .task
        .vm
        .lock()
        .read_user_bytes(ev_va, KeventQosWire::SIZE)
        .unwrap();
    let out_ev = KeventQosWire::decode(&raw_out).unwrap();
    assert_ne!(out_ev.flags & EV_ERROR, 0);
    assert_eq!(out_ev.data, Errno::Einprogress.code() as i64);
}

#[test]
fn ev_add_enable_preserves_defer_delete_and_finish_upcall_retires_or_promotes_oneshots() {
    use rxnu_bsd::errno::Errno;
    use rxnu_bsd::kqueue::{
        KeventQosWire, KqueueInstance, EVFILT_MACHPORT, EV_ADD, EV_DELETE, EV_DISABLE,
        EV_DISPATCH, EV_ENABLE, EV_ERROR, EV_ONESHOT, EV_UDATA_SPECIFIC, MACH_RCV_MSG_FFLAG,
    };
    use rxnu_mach::{IpcSpace, MachMessage, PortName};

    let mut ipc = IpcSpace::new(501);
    let p_persist = ipc.allocate_receive_port();
    ipc.post_message(
        p_persist,
        MachMessage {
            msgh_bits: 0x13,
            msgh_id: 1,
            remote_port: p_persist,
            local_port: PortName::NULL,
            payload: vec![1, 2, 3, 4],
        },
    )
    .unwrap();

    let kq = KqueueInstance::new();
    let u_persist = 0x6000_00aa_1100;
    let reg_persist = KeventQosWire {
        ident: p_persist.raw() as u64,
        filter: EVFILT_MACHPORT,
        flags: EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC,
        qos: 0x21,
        udata: u_persist,
        fflags: MACH_RCV_MSG_FFLAG,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let en_persist = KeventQosWire {
        flags: EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC,
        ..reg_persist
    };
    assert!(kq.process_qos_full(&ipc, None, None, &[reg_persist], 4, true).is_empty());
    let first = kq.process_workloop_qos_for_workq(&ipc, None, None, 4);
    assert_eq!(first.len(), 1);

    let del_persist = KeventQosWire {
        flags: EV_DELETE | EV_DISABLE | EV_UDATA_SPECIFIC,
        ..reg_persist
    };
    let err = kq.process_qos_full(&ipc, None, None, &[del_persist], 4, true);
    assert_eq!(err.len(), 1);
    assert_ne!(err[0].flags & EV_ERROR, 0);
    assert_eq!(err[0].data, Errno::Einprogress.code() as i64);

    assert!(kq.process_qos_full(&ipc, None, None, &[en_persist], 4, true).is_empty());
    let ack = kq.process_workloop_qos_for_workq(&ipc, None, None, 4);
    assert_eq!(ack.len(), 1);
    assert_eq!(
        ack[0].flags,
        EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT | EV_DELETE
    );
    assert_eq!(ack[0].udata, u_persist);

    let p_one = ipc.allocate_receive_port();
    ipc.post_message(
        p_one,
        MachMessage {
            msgh_bits: 0x13,
            msgh_id: 2,
            remote_port: p_one,
            local_port: PortName::NULL,
            payload: vec![5, 6, 7, 8],
        },
    )
    .unwrap();
    let u_one = 0x6000_00bb_2200;
    let reg_one = KeventQosWire {
        ident: p_one.raw() as u64,
        filter: EVFILT_MACHPORT,
        flags: EV_ADD | EV_ENABLE | EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT,
        qos: 0x21,
        udata: u_one,
        fflags: MACH_RCV_MSG_FFLAG,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    assert!(kq.process_qos_full(&ipc, None, None, &[reg_one], 4, true).is_empty());
    let mut batch = kq.process_workloop_qos_for_workq(&ipc, None, None, 4);
    assert_eq!(batch.len(), 1);
    kq.claim_or_prune_in_flight_oneshots_for_tid(77, &mut batch);
    assert_eq!(kq.in_flight_oneshot_count(), 1);
    kq.finish_upcall_in_flight_oneshots_for_tid(77);
    assert_eq!(kq.in_flight_oneshot_count(), 0);

    let del_one = KeventQosWire {
        flags: EV_DELETE | EV_DISABLE | EV_UDATA_SPECIFIC,
        ..reg_one
    };
    let post_retire = kq.process_qos_full(&ipc, None, None, &[del_one], 4, true);
    assert!(post_retire.is_empty(), "Completed oneshot must NOT emit stale EINPROGRESS");

    assert!(kq.process_qos_full(&ipc, None, None, &[reg_one], 4, true).is_empty());
    let mut batch2 = kq.process_workloop_qos_for_workq(&ipc, None, None, 4);
    assert_eq!(batch2.len(), 1);
    kq.claim_or_prune_in_flight_oneshots_for_tid(88, &mut batch2);
    let err2 = kq.process_qos_full(&ipc, None, None, &[del_one], 4, true);
    assert_eq!(err2.len(), 1);
    assert_eq!(err2[0].data, Errno::Einprogress.code() as i64);
    kq.finish_upcall_in_flight_oneshots_for_tid(88);
    assert_eq!(kq.in_flight_oneshot_count(), 0);
    let ack2 = kq.process_workloop_qos_for_workq(&ipc, None, None, 4);
    assert_eq!(ack2.len(), 1);
    assert_eq!(
        ack2[0].flags,
        EV_DISPATCH | EV_UDATA_SPECIFIC | EV_ONESHOT | EV_DELETE
    );
    assert_eq!(ack2[0].udata, u_one);
}
