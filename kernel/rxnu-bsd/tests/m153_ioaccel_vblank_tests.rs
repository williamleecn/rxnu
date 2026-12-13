//! Stage M153 (`v29.3.0`, Phase XXXI) — External Host Integration Tests for Darwin IOKit
//! `IOAcceleratorFamily2` / `IOFramebuffer` (`/dev/ioaccel0`, `IoAccelVblankSubsystem`),
//! `MtlSharedEventWire` (24B) & `IoAccelCmdSubmitWire` (24B) Codecs, 64-Bit Monotonic
//! `MTLSharedEvent` Timeline Fence Enforcement, Strict `W^X` Shader Command Buffer Gate
//! (`IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER` -> `Eacces` & `wx_cmd_rejects++`),
//! `CVDisplayLink` 60 Hz (`16_666_667` ns) VBlank Sequence Progression, Crash-Safe
//! `on_process_exit` Reclamation, `/dev/ioaccel0` `ioctl`s, and `sysctl [1, 234]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::ioaccel_vblank::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m153_01_ioaccel_vblank_constants() {
    assert_eq!(DEV_IOACCEL0_PATH, "/dev/ioaccel0");
    assert_eq!(KERN_IOACCEL_VBLANK_SUMMARY_OID, 234);
    assert_eq!(CTL_KERN_IOACCEL_VBLANK_SUMMARY, 234);
    assert_eq!(
        (IOACCEL_MEM_READ, IOACCEL_MEM_WRITE, IOACCEL_MEM_EXEC_SHADER),
        (1 << 0, 1 << 1, 1 << 2)
    );
    assert_eq!((IOACCEL_MEM_VALID_MASK, IOACCEL_MEM_WX_MASK), (0x7, 0x6));
    assert_eq!(CVDISPLAYLINK_REFRESH_60HZ_NS, 16_666_667);
    assert_eq!(
        (
            MTL_SHARED_EVENT_OP_CREATE,
            MTL_SHARED_EVENT_OP_SIGNAL,
            MTL_SHARED_EVENT_OP_QUERY,
        ),
        (1, 2, 3)
    );
    assert_eq!(
        (MTL_SHARED_EVENT_WIRE_LEN, IOACCEL_CMD_SUBMIT_WIRE_LEN),
        (24, 24)
    );
    assert_eq!(
        (IOACCEL_IOC_SHARED_EVENT, IOACCEL_IOC_SUBMIT_CMD),
        (0xC018_4701, 0xC018_4702)
    );
}

#[test]
fn test_m153_02_mtl_shared_event_24b_and_cmd_submit_24b_wire_codecs() {
    assert_eq!((MtlSharedEventWire::SIZE, MTL_SHARED_EVENT_WIRE_LEN), (24, 24));
    assert_eq!(
        (IoAccelCmdSubmitWire::SIZE, IOACCEL_CMD_SUBMIT_WIRE_LEN),
        (24, 24)
    );

    let mut ev_w = MtlSharedEventWire::new(MTL_SHARED_EVENT_OP_SIGNAL, 7, 42);
    ev_w.out_current_value = 42;
    let ev_b = ev_w.encode();
    assert_eq!((ev_b.len(), MtlSharedEventWire::decode(&ev_b)), (24, Some(ev_w)));
    assert_eq!(
        MtlSharedEventWire::decode(&MtlSharedEventWire::zeroed().encode()),
        Some(MtlSharedEventWire::default())
    );
    assert_eq!(
        (
            MtlSharedEventWire::decode(&ev_b[..23]),
            MtlSharedEventWire::decode(&[]),
        ),
        (None, None)
    );

    let mut cmd_w =
        IoAccelCmdSubmitWire::new(7, IOACCEL_MEM_READ | IOACCEL_MEM_EXEC_SHADER, 4096);
    cmd_w.out_vblank_seq = 5;
    let cmd_b = cmd_w.encode();
    assert_eq!(
        (cmd_b.len(), IoAccelCmdSubmitWire::decode(&cmd_b)),
        (24, Some(cmd_w))
    );
    assert_eq!(
        IoAccelCmdSubmitWire::decode(&IoAccelCmdSubmitWire::zeroed().encode()),
        Some(IoAccelCmdSubmitWire::default())
    );
    assert_eq!(
        (
            IoAccelCmdSubmitWire::decode(&cmd_b[..23]),
            IoAccelCmdSubmitWire::decode(&[]),
        ),
        (None, None)
    );
}

#[test]
fn test_m153_03_create_and_query_shared_event_raw_monotonic_ids() {
    let sub = IoAccelVblankSubsystem::new();
    assert_eq!((sub.active_events_count(), sub.events_created_count()), (0, 0));

    assert_eq!(sub.create_shared_event_raw(0, 10), Err(Errno::Einval));
    assert_eq!(sub.query_shared_event_raw(1), Err(Errno::Enoent));

    let ev1 = sub.create_shared_event_raw(15301, 100).unwrap();
    let ev2 = sub.create_shared_event_raw(15302, 0).unwrap();
    assert_eq!((ev1, ev2), (1, 2));
    assert_eq!(sub.query_shared_event_raw(ev1), Ok(100));
    assert_eq!(sub.query_shared_event_raw(ev2), Ok(0));
    assert_eq!((sub.active_events_count(), sub.events_created_count()), (2, 2));
}

#[test]
fn test_m153_04_signal_shared_event_raw_monotonic_timeline_enforcement() {
    let sub = IoAccelVblankSubsystem::new();
    assert_eq!(sub.signal_shared_event_raw(99, 10), Err(Errno::Enoent));

    let ev = sub.create_shared_event_raw(15310, 50).unwrap();
    assert_eq!(sub.signal_shared_event_raw(ev, 50), Ok(50));
    assert_eq!(sub.signal_shared_event_raw(ev, 75), Ok(75));
    assert_eq!(sub.fence_signals_count(), 2);

    // Backward timeline fence values violate `MTLSharedEvent` monotonicity (`Einval`).
    assert_eq!(sub.signal_shared_event_raw(ev, 74), Err(Errno::Einval));
    assert_eq!(sub.signal_shared_event_raw(ev, 0), Err(Errno::Einval));
    assert_eq!(sub.query_shared_event_raw(ev), Ok(75));
    assert_eq!(sub.fence_signals_count(), 2);
}

#[test]
fn test_m153_05_submit_command_buffer_raw_read_exec_vblank_advance() {
    let sub = IoAccelVblankSubsystem::new();
    let pid = 15320u32;
    let ev = sub.create_shared_event_raw(pid, 10).unwrap();

    assert_eq!(
        sub.submit_command_buffer_raw(0, ev, IOACCEL_MEM_READ, 512),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.submit_command_buffer_raw(pid, ev, IOACCEL_MEM_READ, 0),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.submit_command_buffer_raw(pid, ev, 0, 512),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.submit_command_buffer_raw(pid, ev, 0x8, 512),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.submit_command_buffer_raw(pid, 999, IOACCEL_MEM_READ, 512),
        Err(Errno::Enoent)
    );
    assert_eq!(sub.vblank_sequence(), 0);

    assert_eq!(
        sub.submit_command_buffer_raw(
            pid,
            ev,
            IOACCEL_MEM_READ | IOACCEL_MEM_EXEC_SHADER,
            2048,
        ),
        Ok(1)
    );
    assert_eq!(sub.vblank_sequence(), 1);
    assert_eq!(sub.vblank_timestamp_ns(), CVDISPLAYLINK_REFRESH_60HZ_NS);
    assert_eq!(sub.query_shared_event_raw(ev), Ok(11));

    assert_eq!(
        sub.submit_command_buffer_raw(pid, ev, IOACCEL_MEM_READ | IOACCEL_MEM_WRITE, 1024),
        Ok(2)
    );
    assert_eq!(sub.vblank_sequence(), 2);
    assert_eq!(sub.vblank_timestamp_ns(), 2 * CVDISPLAYLINK_REFRESH_60HZ_NS);
    assert_eq!(sub.query_shared_event_raw(ev), Ok(12));
    assert_eq!(
        (sub.cmd_submissions_count(), sub.wx_cmd_rejects_count()),
        (2, 0)
    );
}

#[test]
fn test_m153_06_submit_command_buffer_raw_wx_rejection_eacces_and_counter() {
    let sub = IoAccelVblankSubsystem::new();
    let pid = 15330u32;
    let ev = sub.create_shared_event_raw(pid, 5).unwrap();

    for (idx, wx_flags) in [
        IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER,
        IOACCEL_MEM_READ | IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            sub.submit_command_buffer_raw(pid, ev, wx_flags, 1024),
            Err(Errno::Eacces)
        );
        assert_eq!(sub.wx_cmd_rejects_count(), (idx + 1) as u64);
    }

    assert_eq!((sub.vblank_sequence(), sub.cmd_submissions_count()), (0, 0));
    assert_eq!(sub.query_shared_event_raw(ev), Ok(5));
}

#[test]
fn test_m153_07_on_process_exit_reclaims_owned_shared_events() {
    let sub = IoAccelVblankSubsystem::new();
    let (pid_exit, pid_keep) = (15340u32, 15341u32);

    let ev_a = sub.create_shared_event_raw(pid_exit, 1).unwrap();
    let ev_b = sub.create_shared_event_raw(pid_keep, 2).unwrap();
    let ev_c = sub.create_shared_event_raw(pid_exit, 3).unwrap();
    assert_eq!(sub.active_events_count(), 3);

    sub.on_process_exit(0);
    assert_eq!(sub.active_events_count(), 3);

    sub.on_process_exit(pid_exit);
    assert_eq!(sub.active_events_count(), 1);
    assert_eq!(sub.query_shared_event_raw(ev_a), Err(Errno::Enoent));
    assert_eq!(sub.query_shared_event_raw(ev_c), Err(Errno::Enoent));
    assert_eq!(sub.query_shared_event_raw(ev_b), Ok(2));
}

#[test]
fn test_m153_08_ioctl_dev_ioaccel0_end_to_end_user_vm_dispatch() {
    let sub = IoAccelVblankSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(15350, 501, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5A00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [IOACCEL_IOC_SHARED_EVENT, IOACCEL_IOC_SUBMIT_CMD] {
        assert_eq!(sub.ioctl_dev_ioaccel0(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_ioaccel0(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    let bad_op = MtlSharedEventWire::new(99, 0, 0);
    proc.task.vm.lock().write_user_bytes(va, &bad_op.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_ioaccel0(IOACCEL_IOC_SHARED_EVENT, va, &proc),
        Err(Errno::Einval)
    );

    let create_req = MtlSharedEventWire::new(MTL_SHARED_EVENT_OP_CREATE, 0, 10);
    proc.task.vm.lock().write_user_bytes(va, &create_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ioaccel0(IOACCEL_IOC_SHARED_EVENT, va, &proc), Ok(0));
    let created = MtlSharedEventWire::decode(
        &proc.task.vm.lock().read_user_bytes(va, MTL_SHARED_EVENT_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!((created.event_id, created.out_current_value), (1, 10));

    let sig_req = MtlSharedEventWire::new(MTL_SHARED_EVENT_OP_SIGNAL, created.event_id, 25);
    proc.task.vm.lock().write_user_bytes(va, &sig_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ioaccel0(IOACCEL_IOC_SHARED_EVENT, va, &proc), Ok(0));

    let back_req = MtlSharedEventWire::new(MTL_SHARED_EVENT_OP_SIGNAL, created.event_id, 20);
    proc.task.vm.lock().write_user_bytes(va, &back_req.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_ioaccel0(IOACCEL_IOC_SHARED_EVENT, va, &proc),
        Err(Errno::Einval)
    );

    let ok_cmd = IoAccelCmdSubmitWire::new(
        created.event_id,
        IOACCEL_MEM_READ | IOACCEL_MEM_EXEC_SHADER,
        4096,
    );
    proc.task.vm.lock().write_user_bytes(va + 0x40, &ok_cmd.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_ioaccel0(IOACCEL_IOC_SUBMIT_CMD, va + 0x40, &proc),
        Ok(0)
    );
    let ok_out = IoAccelCmdSubmitWire::decode(
        &proc.task.vm.lock().read_user_bytes(va + 0x40, IOACCEL_CMD_SUBMIT_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(ok_out.out_vblank_seq, 1);

    let qry_req = MtlSharedEventWire::new(MTL_SHARED_EVENT_OP_QUERY, created.event_id, 0);
    proc.task.vm.lock().write_user_bytes(va, &qry_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ioaccel0(IOACCEL_IOC_SHARED_EVENT, va, &proc), Ok(0));
    let qry_out = MtlSharedEventWire::decode(
        &proc.task.vm.lock().read_user_bytes(va, MTL_SHARED_EVENT_WIRE_LEN).unwrap(),
    )
    .unwrap();
    assert_eq!(qry_out.out_current_value, 26);

    let wx_cmd = IoAccelCmdSubmitWire::new(
        created.event_id,
        IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER,
        4096,
    );
    proc.task.vm.lock().write_user_bytes(va + 0x80, &wx_cmd.encode()).unwrap();
    assert_eq!(
        sub.ioctl_dev_ioaccel0(IOACCEL_IOC_SUBMIT_CMD, va + 0x80, &proc),
        Err(Errno::Eacces)
    );
    assert_eq!(sub.wx_cmd_rejects_count(), 1);
}

#[test]
fn test_m153_09_read_at_poll_readiness_and_format_summary_exact_output() {
    let sub = IoAccelVblankSubsystem::default();
    assert_eq!(
        sub.format_summary(),
        "active_events=0 vblank_seq=0 events_created=0 fence_signals=0 cmd_submits=0 wx_rejects=0"
    );

    let ev = sub.create_shared_event_raw(15390, 1).unwrap();
    sub.signal_shared_event_raw(ev, 5).unwrap();
    sub.submit_command_buffer_raw(15390, ev, IOACCEL_MEM_READ | IOACCEL_MEM_EXEC_SHADER, 1024)
        .unwrap();
    assert_eq!(
        sub.submit_command_buffer_raw(15390, ev, IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER, 1024),
        Err(Errno::Eacces)
    );

    let expected =
        "active_events=1 vblank_seq=1 events_created=1 fence_signals=1 cmd_submits=1 wx_rejects=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let mut snap_buf = [0u8; 256];
    let n = sub.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(&snap_buf[..n], format!("{expected}\n").as_bytes());
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n, &mut snap_buf), Ok(0));
    assert_eq!(sub.poll_readiness(), (expected.len() + 1, true));
}
