#![forbid(unsafe_code)]

//! Wave 8 Track 2 — Integration Tests for 16-Shard 64B-Aligned `WorkIntervalSubsystem`
//! (`CARenderServer` 60Hz frame pacing & Darwin 25 `WORK_INTERVAL_*` parity) and
//! `MachEventlinkSubsystem` (`#496`/`#497`/`#498` & `/dev/eventlink` concurrent stress).

use std::sync::Arc;
use std::thread;

use rxnu_bsd::eventlink::{
    decode_eventlink_retval, eventlink_shard_align, eventlink_shard_count, MachEventlinkSubsystem,
    EVENTLINK_ERR_NONE, EVENTLINK_ERR_TIMED_OUT, EVENTLINK_SHARDS, KERN_CLOCK_MACH_ABSOLUTE_TIME,
    MELC_OPTION_NONE, MELSW_OPTION_NO_WAIT,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::work_interval::{
    work_interval_shard_align, work_interval_shard_count, WorkIntervalSubsystem,
};
use rxnu_bsd::work_interval_consts::*;
use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::vm::VmProt;

fn mk_frame(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: 0,
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn new_proc(pid: u32, vfs: Arc<RamFs>, va: u64) -> (Arc<BsdProcess>, u64) {
    let p = BsdProcess::spawn_new(pid, 0, vfs, false);
    let mapped = p
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(va, false, true, 0x4000, 0, VmProt::RW)
        .expect("map anonymous test page");
    (p, mapped)
}

#[test]
fn test_wave8_shard_alignment_and_darwin25_constants() {
    assert_eq!(work_interval_shard_count(), 16);
    assert_eq!(work_interval_shard_count(), WORK_INTERVAL_SHARDS);
    assert!(work_interval_shard_align() >= 64);

    assert_eq!(eventlink_shard_count(), 16);
    assert_eq!(eventlink_shard_count(), EVENTLINK_SHARDS);
    assert!(eventlink_shard_align() >= 64);

    // Darwin 25 xnu-12377.121.6/bsd/sys/work_interval.h parity checks.
    assert_eq!(WORK_INTERVAL_TYPE_DEFAULT, 0x0 << 28);
    assert_eq!(WORK_INTERVAL_TYPE_COREAUDIO, 0x1 << 28);
    assert_eq!(WORK_INTERVAL_TYPE_COREANIMATION, 0x2 << 28);
    assert_eq!(WORK_INTERVAL_TYPE_CA_RENDER_SERVER, 0x2 << 28);
    assert_eq!(WORK_INTERVAL_TYPE_CA_CLIENT, 0x3 << 28);
    assert_eq!(WORK_INTERVAL_TYPE_HID_DELIVERY, 0x4 << 28);
    assert_eq!(WORK_INTERVAL_TYPE_COREMEDIA, 0x5 << 28);
    assert_eq!(WORK_INTERVAL_TYPE_ARKIT, 0x6 << 28);
    assert_eq!(WORK_INTERVAL_TYPE_FRAME_COMPOSITOR, 0x7 << 28);
    assert_eq!(WORK_INTERVAL_TYPE_LAST, 0xF << 28);
    assert_eq!(WORK_INTERVAL_FLAG_JOINABLE, 0x1);
    assert_eq!(WORK_INTERVAL_FLAG_GROUP, 0x2);
    assert_eq!(WORK_INTERVAL_FLAG_UNRESTRICTED, 0x4);
    assert_eq!(WORK_INTERVAL_FLAG_ENABLE_AUTO_JOIN, 0x8);
    assert_eq!(WORK_INTERVAL_FLAG_ENABLE_DEFERRED_FINISH, 0x10);
    assert_eq!(WORK_INTERVAL_FLAG_IGNORED, 0x20);
    assert_eq!(WORK_INTERVAL_FLAG_FINISH_AT_DEADLINE, 0x40);
    assert_eq!(WORK_INTERVAL_FLAG_HAS_WORKLOAD_ID, 0x80);
    assert_eq!(WORK_INTERVAL_FLAG_ENABLE_TELEMETRY_DATA, 0x100);
}

#[test]
fn test_wave8_ca_render_server_frame_compositor_flags_and_lifecycle() {
    let vfs = RamFs::new(false);
    let wi = WorkIntervalSubsystem::new();
    let (proc, va) = new_proc(7001, vfs, 0x3100_0000u64);

    for (idx, ty) in [
        WORK_INTERVAL_TYPE_CA_RENDER_SERVER,
        WORK_INTERVAL_TYPE_FRAME_COMPOSITOR,
    ]
    .iter()
    .enumerate()
    {
        let flags = *ty
            | WORK_INTERVAL_FLAG_JOINABLE
            | WORK_INTERVAL_FLAG_GROUP
            | WORK_INTERVAL_FLAG_FINISH_AT_DEADLINE
            | WORK_INTERVAL_FLAG_ENABLE_TELEMETRY_DATA;
        let mut params = [0u8; WORK_INTERVAL_CREATE_PARAMS_SIZE];
        params[12..16].copy_from_slice(&flags.to_le_bytes());
        proc.task.vm.lock().write_user_bytes(va, &params).unwrap();

        let rv = wi.handle_work_interval_ctl(
            &proc,
            100 + idx as u64,
            &mk_frame(
                WORK_INTERVAL_OPERATION_CREATE2 as u64,
                0,
                va,
                WORK_INTERVAL_CREATE_PARAMS_SIZE as u64,
                0,
                0,
            ),
        );
        assert_eq!(rv, Ok(0));

        let out = proc
            .task
            .vm
            .lock()
            .read_user_bytes(va, WORK_INTERVAL_CREATE_PARAMS_SIZE)
            .unwrap();
        let wi_id = u64::from_le_bytes(out[0..8].try_into().unwrap());
        let port = u32::from_le_bytes(out[8..12].try_into().unwrap());
        assert!(wi_id >= 0x100);
        assert_ne!(port, 0);

        // GET_FLAGS returns exact Darwin 25 flags.
        let get_va = va + 0x100;
        let rv = wi.handle_work_interval_ctl(
            &proc,
            100 + idx as u64,
            &mk_frame(WORK_INTERVAL_OPERATION_GET_FLAGS as u64, port as u64, get_va, 4, 0, 0),
        );
        assert_eq!(rv, Ok(0));
        let got_flags = u32::from_le_bytes(
            proc.task
                .vm
                .lock()
                .read_user_bytes(get_va, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(got_flags, flags);

        // JOIN by port.
        let join_va = va + 0x140;
        proc.task
            .vm
            .lock()
            .write_user_bytes(join_va, &port.to_le_bytes())
            .unwrap();
        assert_eq!(
            wi.handle_work_interval_ctl(
                &proc,
                200 + idx as u64,
                &mk_frame(WORK_INTERVAL_OPERATION_JOIN as u64, 0, join_va, 4, 0, 0),
            ),
            Ok(0)
        );

        // NOTIFY one on-time 60Hz frame (16.66ms deadline) and one missed frame.
        let notif_va = va + 0x200;
        let mut notif = [0u8; WORK_INTERVAL_NOTIFICATION_SIZE];
        notif[0..8].copy_from_slice(&1_000_000u64.to_le_bytes());
        notif[8..16].copy_from_slice(&12_000_000u64.to_le_bytes());
        notif[16..24].copy_from_slice(&16_666_667u64.to_le_bytes());
        notif[24..32].copy_from_slice(&17_666_667u64.to_le_bytes());
        proc.task.vm.lock().write_user_bytes(notif_va, &notif).unwrap();
        assert_eq!(
            wi.handle_work_interval_ctl(
                &proc,
                100 + idx as u64,
                &mk_frame(
                    WORK_INTERVAL_OPERATION_NOTIFY as u64,
                    wi_id,
                    notif_va,
                    WORK_INTERVAL_NOTIFICATION_SIZE as u64,
                    0,
                    0,
                ),
            ),
            Ok(0)
        );

        // DESTROY cleans up active count.
        assert_eq!(
            wi.handle_work_interval_ctl(
                &proc,
                100 + idx as u64,
                &mk_frame(WORK_INTERVAL_OPERATION_DESTROY as u64, wi_id, 0, 0, 0, 0),
            ),
            Ok(0)
        );
    }

    assert_eq!(wi.active_count(), 0);
    assert_eq!(wi.notify_count(), 2);
    assert_eq!(wi.join_count(), 2);
    let summary = wi.telemetry_summary();
    assert!(summary.contains("active_wi=0"));
    assert!(summary.contains("notifications=2"));
    assert!(summary.contains("joins=2"));
}

#[test]
fn test_wave8_concurrent_8thread_work_interval_and_eventlink_stress() {
    let vfs = RamFs::new(false);
    let wi = Arc::new(WorkIntervalSubsystem::new());
    let el = Arc::new(MachEventlinkSubsystem::new());

    const THREADS: usize = 8;
    const ITERS: usize = 16;

    let mut handles = Vec::new();
    for t in 0..THREADS {
        let vfs_c = Arc::clone(&vfs);
        let wi_c = Arc::clone(&wi);
        let el_c = Arc::clone(&el);
        handles.push(thread::spawn(move || {
            let pid = 8000 + t as u32;
            let (proc, va) = new_proc(pid, vfs_c, 0x3200_0000u64 + (t as u64) * 0x10_0000);
            let tid = 5000 + t as u64;

            for i in 0..ITERS {
                // WorkInterval CREATE2 -> JOIN -> NOTIFY -> DESTROY cycle
                let flags = if (i & 1) == 0 {
                    WORK_INTERVAL_TYPE_CA_RENDER_SERVER | WORK_INTERVAL_FLAG_JOINABLE
                } else {
                    WORK_INTERVAL_TYPE_FRAME_COMPOSITOR | WORK_INTERVAL_FLAG_JOINABLE
                };
                let mut params = [0u8; WORK_INTERVAL_CREATE_PARAMS_SIZE];
                params[12..16].copy_from_slice(&flags.to_le_bytes());
                proc.task.vm.lock().write_user_bytes(va, &params).unwrap();

                assert_eq!(
                    wi_c.handle_work_interval_ctl(
                        &proc,
                        tid,
                        &mk_frame(
                            WORK_INTERVAL_OPERATION_CREATE2 as u64,
                            0,
                            va,
                            WORK_INTERVAL_CREATE_PARAMS_SIZE as u64,
                            0,
                            0,
                        ),
                    ),
                    Ok(0)
                );
                let out = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(va, WORK_INTERVAL_CREATE_PARAMS_SIZE)
                    .unwrap();
                let wi_id = u64::from_le_bytes(out[0..8].try_into().unwrap());
                let wi_port = u32::from_le_bytes(out[8..12].try_into().unwrap());

                let join_va = va + 0x100;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(join_va, &wi_port.to_le_bytes())
                    .unwrap();
                assert_eq!(
                    wi_c.handle_work_interval_ctl(
                        &proc,
                        tid,
                        &mk_frame(WORK_INTERVAL_OPERATION_JOIN as u64, 0, join_va, 4, 0, 0),
                    ),
                    Ok(0)
                );

                let notif_va = va + 0x200;
                let mut notif = [0u8; WORK_INTERVAL_NOTIFICATION_SIZE];
                notif[0..8].copy_from_slice(&1000u64.to_le_bytes());
                notif[8..16].copy_from_slice(&5000u64.to_le_bytes());
                notif[16..24].copy_from_slice(&16_666u64.to_le_bytes());
                proc.task.vm.lock().write_user_bytes(notif_va, &notif).unwrap();
                assert_eq!(
                    wi_c.handle_work_interval_ctl(
                        &proc,
                        tid,
                        &mk_frame(
                            WORK_INTERVAL_OPERATION_NOTIFY as u64,
                            wi_id,
                            notif_va,
                            WORK_INTERVAL_NOTIFICATION_SIZE as u64,
                            0,
                            0,
                        ),
                    ),
                    Ok(0)
                );
                assert_eq!(
                    wi_c.handle_work_interval_ctl(
                        &proc,
                        tid,
                        &mk_frame(WORK_INTERVAL_OPERATION_DESTROY as u64, wi_id, 0, 0, 0, 0),
                    ),
                    Ok(0)
                );

                // MachEventlink create -> signal -> wait -> signal_wait -> destroy cycle
                let (pa, pb) = el_c.create_pair_for_proc(&proc, MELC_OPTION_NONE).unwrap();
                let sig_rv = el_c
                    .handle_sys_mach_eventlink_signal(&proc, &mk_frame(pa as u64, 0, 0, 0, 0, 0))
                    .unwrap() as u64;
                assert_eq!(decode_eventlink_retval(sig_rv), (1, EVENTLINK_ERR_NONE));

                let wait_rv = el_c
                    .handle_sys_mach_eventlink_wait_until(
                        &proc,
                        &mk_frame(
                            pb as u64,
                            0,
                            0,
                            KERN_CLOCK_MACH_ABSOLUTE_TIME as u64,
                            MELSW_OPTION_NO_WAIT as u64,
                            0,
                        ),
                    )
                    .unwrap() as u64;
                assert_eq!(decode_eventlink_retval(wait_rv), (1, EVENTLINK_ERR_NONE));

                let handoff_rv = el_c
                    .handle_sys_mach_eventlink_signal_wait_until(
                        &proc,
                        &mk_frame(
                            pb as u64,
                            1,
                            0,
                            0,
                            KERN_CLOCK_MACH_ABSOLUTE_TIME as u64,
                            MELSW_OPTION_NO_WAIT as u64,
                        ),
                    )
                    .unwrap() as u64;
                assert_eq!(decode_eventlink_retval(handoff_rv), (1, EVENTLINK_ERR_TIMED_OUT));

                el_c.destroy_port_for_proc(&proc, pa).unwrap();
            }

            wi_c.cleanup_for_pid(pid);
            assert_eq!(el_c.cleanup_for_pid(pid), 0);
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let expected = (THREADS * ITERS) as u64;
    assert_eq!(wi.active_count(), 0);
    assert_eq!(wi.notify_count(), expected);
    assert_eq!(wi.join_count(), expected);

    assert_eq!(el.active_pairs(), 0);
    assert_eq!(el.created_pairs(), expected);
    assert_eq!(el.destroyed_pairs(), expected);
    assert_eq!(el.signal_ops(), expected * 2);
    assert_eq!(el.wait_ops(), expected * 2);
    assert_eq!(el.handoff_ops(), expected);
    assert_eq!(el.timeout_ops(), expected);
    let el_summary = el.telemetry_summary();
    assert!(el_summary.contains("active_pairs=0"));
}

#[test]
fn w8_t2_workloop_kqueue_kevent_id_atomic_get_or_create_no_toctou_overwrite() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(9910, 501, Arc::clone(&vfs), false);
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for t in 0..8usize {
        let proc_c = Arc::clone(&proc);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut ptrs = Vec::with_capacity(128);
            b.wait();
            for i in 0..128u64 {
                let wl_id = 0x6000_032e_8e00u64 + i * 0x80;
                let kq = proc_c
                    .workloop_kqueues
                    .resolve_or_create_kevent_id(wl_id, false, false, |created| {
                        proc_c.vfs.register_kqueue_watcher_for_pid(proc_c.pid, created);
                    })
                    .expect("resolve_or_create_kevent_id");
                let existing = proc_c
                    .workloop_kqueues
                    .resolve_or_create_kevent_id(wl_id, true, false, |_| {})
                    .expect("MUST_EXIST must find atomically created workloop");
                assert!(Arc::ptr_eq(&kq, &existing));
                if t == 0 {
                    assert!(proc_c
                        .workloop_kqueues
                        .resolve_or_create_kevent_id(wl_id, false, true, |_| {})
                        .is_err());
                }
                ptrs.push(Arc::as_ptr(&kq) as usize);
            }
            ptrs
        }));
    }

    let all_ptrs: Vec<Vec<usize>> = handles
        .into_iter()
        .map(|h| h.join().expect("worker panicked"))
        .collect();
    for i in 0..128usize {
        let p0 = all_ptrs[0][i];
        for t in 1..8usize {
            assert_eq!(
                all_ptrs[t][i], p0,
                "workloop {i} experienced TOCTOU KqueueInstance overwrite across threads!"
            );
        }
    }
    assert_eq!(proc.workloop_kqueues.len(), 128);
}
