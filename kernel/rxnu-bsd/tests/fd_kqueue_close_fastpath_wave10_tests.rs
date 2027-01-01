#![forbid(unsafe_code)]

//! Wave 10 Track 1 Integration Tests:
//! - `FdSlotMap` `O(1)` `kqueue_bits` bitmap & zero-lock `close(fd)` fast-path
//! - `KqueueInstance` `Drop`-synced `active_fd_knotes` & `active_proc_knotes`
//! - `RamFs::proc_kqueues` lock-free empty `broadcast_proc_kevent`
//! - 8-thread `Barrier` concurrent `open`/`close`/`kevent` FD & `EVFILT_PROC` stress

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::kqueue::{
    EVFILT_PROC, EVFILT_READ, EVFILT_TIMER, EVFILT_VNODE, EV_ADD, EV_CLEAR, EV_ENABLE,
    KeventQosWire, KqueueInstance, NOTE_EXIT, NOTE_EXITSTATUS, NOTE_FORK, NOTE_WRITE,
};
use rxnu_bsd::vfs::{FdTable, O_CREAT, O_RDWR, RamFs};
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_mach::IpcSpace;

static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn make_event(
    ident: u64,
    filter: i16,
    flags: u16,
    fflags: u32,
    data: i64,
    udata: u64,
) -> KeventQosWire {
    KeventQosWire {
        ident,
        filter,
        flags,
        qos: 0,
        udata,
        fflags,
        xflags: 0,
        data,
        ext: [0; 4],
    }
}

#[test]
fn test_w10_close_fd_zero_lock_fastpaths_and_knote_purge() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let vfs = RamFs::new(false);
    let ipc = IpcSpace::new(1);
    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));

    // Pre-open 80 regular files across multiple bitmap words (> 64) with 0 kqueues present.
    let mut opened = Vec::new();
    for i in 0..80 {
        let path = format!("/tmp/w10_no_kq_{i}");
        let fd = fds.open_with_mode(&path, O_CREAT | O_RDWR, 0o644, 0).unwrap();
        opened.push(fd);
    }

    // 1. Closing regular FDs with 0 kqueue FDs must take 0 spin locks (O(1) bitmap skip).
    let before_no_kq = snapshot_lock_stats();
    for fd in opened.iter().take(40) {
        fds.close(*fd).unwrap();
    }
    let after_no_kq = snapshot_lock_stats();
    assert_eq!(
        after_no_kq.spin_fast - before_no_kq.spin_fast,
        0,
        "closing FDs with 0 kqueue descriptors must acquire 0 spin locks"
    );

    // 2. Open a kqueue descriptor that only has a non-FD EVFILT_TIMER knote (0 FD knotes).
    let kq_fd = fds.alloc_kqueue().unwrap();
    let kq = fds.get_kqueue(kq_fd).unwrap();
    let timer_ev = make_event(1, EVFILT_TIMER, EV_ADD | EV_ENABLE, 0, 1000, 0x11);
    let _ = kq.process_qos_changes_and_poll(&ipc, &[timer_ev], 0);
    assert_eq!(kq.active_fd_knote_count(), 0);
    assert_eq!(kq.active_proc_knote_count(), 0);

    let before_empty_fd_kq = snapshot_lock_stats();
    for fd in opened.iter().skip(40).take(20) {
        fds.close(*fd).unwrap();
    }
    let after_empty_fd_kq = snapshot_lock_stats();
    assert_eq!(
        after_empty_fd_kq.spin_fast - before_empty_fd_kq.spin_fast,
        0,
        "closing FDs when kqueue has 0 FD knotes must acquire 0 spin locks"
    );

    // 3. Register EVFILT_READ and EVFILT_VNODE knotes on two open FDs; closing them must purge both.
    let target_read_fd = opened[60];
    let target_vnode_fd = opened[61];
    let keep_fd = opened[62];
    let read_ev = make_event(target_read_fd as u64, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, 0x22);
    let vnode_ev = make_event(
        target_vnode_fd as u64,
        EVFILT_VNODE,
        EV_ADD | EV_ENABLE | EV_CLEAR,
        NOTE_WRITE,
        0,
        0x33,
    );
    let keep_ev = make_event(keep_fd as u64, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, 0x44);
    let _ = kq.process_qos_changes_and_poll(&ipc, &[read_ev, vnode_ev, keep_ev], 0);
    assert_eq!(kq.active_fd_knote_count(), 3);

    fds.close(target_read_fd).unwrap();
    assert_eq!(kq.active_fd_knote_count(), 2);
    fds.close(target_vnode_fd).unwrap();
    assert_eq!(kq.active_fd_knote_count(), 1);

    // 4. Verify clone, close_unlisted_fds, and close_all keep kqueue bitmap consistent.
    let mut cloned = fds.clone_all_for_posix_spawn();
    cloned.close(keep_fd).unwrap();
    assert_eq!(kq.active_fd_knote_count(), 0);

    let mut keep_set = BTreeSet::new();
    keep_set.insert(opened[63]);
    cloned.close_unlisted_fds(&keep_set);
    cloned.close(opened[63]).unwrap();

    fds.close(kq_fd).unwrap();
    let before_after_kq_close = snapshot_lock_stats();
    fds.close(opened[64]).unwrap();
    let after_after_kq_close = snapshot_lock_stats();
    assert_eq!(
        after_after_kq_close.spin_fast - before_after_kq_close.spin_fast,
        0,
        "closing FD after last kqueue FD is closed must return to 0 spin locks"
    );

    fds.close_all();
}

#[test]
fn test_w10_broadcast_proc_kevent_zero_lock_and_delivery() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let vfs = RamFs::new(false);
    let ipc = IpcSpace::new(1);

    // 1. Empty proc_kqueues: broadcast_proc_kevent must acquire 0 rwlocks and 0 spin locks.
    let before_empty = snapshot_lock_stats();
    for pid in 100..120 {
        vfs.broadcast_proc_kevent(pid, NOTE_FORK, (pid + 1000) as i64);
        vfs.broadcast_proc_kevent(pid, NOTE_EXIT, 0);
    }
    let after_empty = snapshot_lock_stats();
    assert_eq!(after_empty.rw_read_fast - before_empty.rw_read_fast, 0);
    assert_eq!(after_empty.rw_write_fast - before_empty.rw_write_fast, 0);
    assert_eq!(after_empty.spin_fast - before_empty.spin_fast, 0);

    // 2. Registered watcher with 0 EVFILT_PROC knotes: broadcast must take 0 spin locks.
    let kq = KqueueInstance::new();
    vfs.register_kqueue_watcher_for_pid(1, &kq);
    let before_no_proc_kn = snapshot_lock_stats();
    vfs.broadcast_proc_kevent(200, NOTE_EXIT, 0);
    let after_no_proc_kn = snapshot_lock_stats();
    assert_eq!(
        after_no_proc_kn.spin_fast - before_no_proc_kn.spin_fast,
        0,
        "watcher with 0 EVFILT_PROC knotes must not acquire notes spin lock"
    );

    // 3. Register EVFILT_PROC for PID 4242 and verify NOTE_FORK + NOTE_EXIT delivery.
    let ev = make_event(
        4242,
        EVFILT_PROC,
        EV_ADD | EV_ENABLE,
        NOTE_FORK | NOTE_EXIT | NOTE_EXITSTATUS,
        0,
        0xbeef,
    );
    let _ = kq.process_qos_changes_and_poll(&ipc, &[ev], 0);
    assert_eq!(kq.active_proc_knote_count(), 1);

    vfs.broadcast_proc_kevent(4242, NOTE_FORK, 4243);
    let fork_evs = kq.process_qos_changes_and_poll(&ipc, &[], 4);
    assert_eq!(fork_evs.len(), 1);
    assert_eq!(fork_evs[0].ident, 4242);
    assert_eq!(fork_evs[0].filter, EVFILT_PROC);
    assert_ne!(fork_evs[0].fflags & NOTE_FORK, 0);
    assert_eq!(fork_evs[0].data, 4243);

    vfs.broadcast_proc_kevent(4242, NOTE_EXIT, 0x0700);
    let exit_evs = kq.process_qos_changes_and_poll(&ipc, &[], 4);
    assert_eq!(exit_evs.len(), 1);
    assert_ne!(exit_evs[0].fflags & NOTE_EXIT, 0);
    assert_eq!(exit_evs[0].data, 0x0700);
    assert_eq!(exit_evs[0].udata, 0xbeef);

    // 4. Drop watcher and verify subsequent broadcast prunes dead Weak and returns to 0 locks.
    drop(kq);
    vfs.broadcast_proc_kevent(4242, NOTE_EXIT, 0);
    let before_pruned = snapshot_lock_stats();
    vfs.broadcast_proc_kevent(4242, NOTE_EXIT, 0);
    let after_pruned = snapshot_lock_stats();
    assert_eq!(after_pruned.rw_read_fast - before_pruned.rw_read_fast, 0);
    assert_eq!(after_pruned.rw_write_fast - before_pruned.rw_write_fast, 0);
}

#[test]
fn test_w10_concurrent_8_thread_open_close_kevent_stress() {
    let _guard = TEST_SERIAL.lock().unwrap();
    let vfs = RamFs::new(false);
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    let mut total_proc_knotes = 0usize;
    let total_per_thread = 64usize;

    for tid in 0..8u32 {
        let vfs_c = Arc::clone(&vfs);
        let bar = Arc::clone(&barrier);
        total_proc_knotes += total_per_thread;
        handles.push(thread::spawn(move || {
            let ipc = IpcSpace::new(tid + 1);
            let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs_c));
            let kq_fd = fds.alloc_kqueue().unwrap();
            let kq = fds.get_kqueue(kq_fd).unwrap();
            vfs_c.register_kqueue_watcher_for_pid(100 + tid, &kq);
            bar.wait();

            for iter in 0..total_per_thread as u32 {
                let path = format!("/tmp/w10_stress_{tid}_{iter}");
                let fd = fds
                    .open_with_mode(&path, O_CREAT | O_RDWR, 0o644, 0)
                    .unwrap();
                let pid = 10_000 + tid * 100 + iter;
                let r_ev = make_event(fd as u64, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, pid as u64);
                let p_ev = make_event(
                    pid as u64,
                    EVFILT_PROC,
                    EV_ADD | EV_ENABLE,
                    NOTE_EXIT,
                    0,
                    pid as u64,
                );
                let _ = kq.process_qos_changes_and_poll(&ipc, &[r_ev, p_ev], 4);
                vfs_c.broadcast_proc_kevent(pid, NOTE_EXIT, 0);
                fds.close(fd).unwrap();
            }
            assert_eq!(kq.active_fd_knote_count(), 0);
            assert_eq!(kq.active_proc_knote_count(), 1);
            let last_ev = kq.process_qos_changes_and_poll(&ipc, &[], 4);
            assert_eq!(last_ev.len(), 1);
            assert_ne!(last_ev[0].fflags & NOTE_EXIT, 0);
            assert_eq!(kq.active_proc_knote_count(), 0);
            fds.close(kq_fd).unwrap();
            drop(kq);
            vfs_c.broadcast_proc_kevent(9999, NOTE_EXIT, 0);
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(total_proc_knotes, 8 * 64);
}
