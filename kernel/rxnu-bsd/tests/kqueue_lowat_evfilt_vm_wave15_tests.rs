//! Wave 15 Track 4 integration tests:
//! `kqueue` `NOTE_LOWAT` watermark, `NOTE_OOB`, `NOTE_EXIT_DETAIL_MASK`, and `EVFILT_VM` (`-12`)
//! (`NOTE_VM_PRESSURE`, `NOTE_VM_PRESSURE_TERMINATE`, `NOTE_VM_PRESSURE_SUDDEN_TERMINATE`,
//! `NOTE_VM_ERROR`) matching Apple XNU `xnu-12377.121.6/bsd/sys/event.h`.

use core::cell::Cell;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{
    active_vm_knote_count, trigger_vm_pressure_event, Kevent64Wire, KeventQosWire, KeventWire,
    KqueueInstance, EVFILT_READ, EVFILT_VM, EVFILT_WRITE, EV_ADD, EV_CLEAR, EV_DELETE,
    EV_DISABLE, EV_DISPATCH, EV_ENABLE, EV_EOF, EV_ERROR, EV_ONESHOT, EV_RECEIPT,
    NOTE_EXIT_CSERROR, NOTE_EXIT_DECRYPTFAIL, NOTE_EXIT_DETAIL, NOTE_EXIT_DETAIL_MASK,
    NOTE_EXIT_MEMORY, NOTE_LOWAT, NOTE_OOB, NOTE_VM_ERROR, NOTE_VM_PRESSURE,
    NOTE_VM_PRESSURE_SUDDEN_TERMINATE, NOTE_VM_PRESSURE_TERMINATE,
};
use rxnu_mach::IpcSpace;
use rxnu_net::SockEventState;

#[test]
fn darwin25_event_h_constants_match_xnu_12377() {
    assert_eq!(NOTE_LOWAT, 0x0000_0001);
    assert_eq!(NOTE_OOB, 0x0000_0002);
    assert_eq!(NOTE_EXIT_DETAIL, 0x0200_0000);
    assert_eq!(NOTE_EXIT_DETAIL_MASK, 0x0007_0000);
    assert_eq!(NOTE_EXIT_DECRYPTFAIL, 0x0001_0000);
    assert_eq!(NOTE_EXIT_MEMORY, 0x0002_0000);
    assert_eq!(NOTE_EXIT_CSERROR, 0x0004_0000);
    assert_eq!(
        NOTE_EXIT_DECRYPTFAIL | NOTE_EXIT_MEMORY | NOTE_EXIT_CSERROR,
        NOTE_EXIT_DETAIL_MASK
    );
    assert_eq!(EVFILT_VM, -12);
    assert_eq!(NOTE_VM_PRESSURE, 0x8000_0000);
    assert_eq!(NOTE_VM_PRESSURE_TERMINATE, 0x4000_0000);
    assert_eq!(NOTE_VM_PRESSURE_SUDDEN_TERMINATE, 0x2000_0000);
    assert_eq!(NOTE_VM_ERROR, 0x1000_0000);
}

#[test]
fn evfilt_read_note_lowat_suppresses_below_threshold_and_wakes_at_threshold() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let avail = Cell::new(10usize);
    let poll_cb = |_fd: i32| (avail.get(), false);

    let reg = [KeventWire {
        ident: 7,
        filter: EVFILT_READ,
        flags: EV_ADD | EV_ENABLE,
        fflags: NOTE_LOWAT,
        data: 64,
        udata: 0xABCD,
    }];
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, Some(&poll_cb), None, None, &reg, 4);
    assert!(out.is_empty(), "must not fire when 10 < 64 lowat");
    assert_eq!(kq.active_lowat_knotes(), 1);

    avail.set(63);
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, Some(&poll_cb), None, None, &[], 4);
    assert!(out.is_empty(), "must not fire when 63 < 64 lowat");

    avail.set(64);
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, Some(&poll_cb), None, None, &[], 4);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].ident, 7);
    assert_eq!(out[0].filter, EVFILT_READ);
    assert_eq!(out[0].data, 64);
    assert_eq!(out[0].udata, 0xABCD);
    assert_eq!(out[0].flags & EV_EOF, 0);

    // Updating lowat via EV_ADD raises the watermark cleanly.
    let upd = [Kevent64Wire {
        ident: 7,
        filter: EVFILT_READ,
        flags: EV_ADD | EV_ENABLE,
        fflags: NOTE_LOWAT,
        data: 128,
        udata: 0x1234,
        ext: [0; 2],
    }];
    let out = kq.process_kevent64_with_lowat_and_vm(&ipc, Some(&poll_cb), None, None, &upd, 4);
    assert!(out.is_empty(), "must not fire when 64 < updated 128 lowat");

    avail.set(150);
    let out = kq.process_kevent64_with_lowat_and_vm(&ipc, Some(&poll_cb), None, None, &[], 4);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].data, 150);
    assert_eq!(out[0].udata, 0x1234);
}

#[test]
fn evfilt_read_note_lowat_fires_below_threshold_on_ev_eof_and_supports_oob() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let avail = Cell::new(4usize);
    let eof = Cell::new(false);
    let poll_cb = |_fd: i32| (avail.get(), false);
    let sock_cb = |_fd: i32| {
        if eof.get() {
            Some(SockEventState {
                read_closed: true,
                disconnected: true,
                ..SockEventState::default()
            })
        } else {
            Some(SockEventState::default())
        }
    };

    let reg = [KeventQosWire {
        ident: 9,
        filter: EVFILT_READ,
        flags: EV_ADD | EV_ENABLE,
        qos: 0,
        udata: 0xBEEF,
        fflags: NOTE_LOWAT | NOTE_OOB,
        xflags: 0,
        data: 256,
        ext: [0; 4],
    }];
    let out = kq.process_qos_with_lowat_and_vm(
        &ipc,
        Some(&poll_cb),
        Some(&sock_cb),
        None,
        None,
        &reg,
        4,
        false,
        None,
    );
    assert!(out.is_empty(), "must stay quiet while open and 4 < 256");

    eof.set(true);
    let out = kq.process_qos_with_lowat_and_vm(
        &ipc,
        Some(&poll_cb),
        Some(&sock_cb),
        None,
        None,
        &[],
        4,
        false,
        None,
    );
    assert_eq!(out.len(), 1);
    assert_ne!(out[0].flags & EV_EOF, 0, "must set EV_EOF on peer close");
    assert_eq!(out[0].data, 4);
    assert_eq!(out[0].fflags, NOTE_OOB);
}

#[test]
fn evfilt_write_note_lowat_and_fd_close_cleanup() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);
    let writable = Cell::new(true);
    let poll_cb = |_fd: i32| (0usize, writable.get());

    // Lowat above 4096 write buffer suppresses wakeup when no EOF.
    let reg_high = [KeventWire {
        ident: 11,
        filter: EVFILT_WRITE,
        flags: EV_ADD | EV_ENABLE,
        fflags: NOTE_LOWAT,
        data: 8192,
        udata: 1,
    }];
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, Some(&poll_cb), None, None, &reg_high, 4);
    assert!(out.is_empty());

    // Lower lowat to 512 -> fires with 4096 available.
    let reg_low = [KeventWire {
        ident: 11,
        filter: EVFILT_WRITE,
        flags: EV_ADD | EV_ENABLE,
        fflags: NOTE_LOWAT,
        data: 512,
        udata: 2,
    }];
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, Some(&poll_cb), None, None, &reg_low, 4);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].filter, EVFILT_WRITE);
    assert_eq!(out[0].data, 4096);

    // Non-writable suppresses wakeup.
    writable.set(false);
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, Some(&poll_cb), None, None, &[], 4);
    assert!(out.is_empty());

    // Closing the fd removes the NOTE_LOWAT rule.
    kq.remove_fd_knotes(11);
    assert_eq!(kq.active_lowat_knotes(), 0);
}

#[test]
fn evfilt_vm_rejects_empty_fflags_with_einval() {
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);

    let bad = [KeventWire {
        ident: 0,
        filter: EVFILT_VM,
        flags: EV_ADD | EV_ENABLE | EV_RECEIPT,
        fflags: 0,
        data: 0,
        udata: 0,
    }];
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &bad, 4);
    assert_eq!(out.len(), 1);
    assert_ne!(out[0].flags & EV_ERROR, 0);
    assert_eq!(out[0].data, Errno::Einval.code() as i64);
    assert_eq!(kq.active_vm_knotes(), 0);
}

#[test]
fn evfilt_vm_pressure_delivery_masking_clear_dispatch_and_delete() {
    let base_active = active_vm_knote_count();
    let kq = KqueueInstance::new();
    let ipc = IpcSpace::new(1);

    // Fast-path with zero active VM knotes does nothing.
    trigger_vm_pressure_event(NOTE_VM_PRESSURE | NOTE_VM_ERROR);

    let reg = [KeventWire {
        ident: 1,
        filter: EVFILT_VM,
        flags: EV_ADD | EV_ENABLE | EV_CLEAR,
        fflags: NOTE_VM_PRESSURE | NOTE_VM_PRESSURE_SUDDEN_TERMINATE,
        data: 0,
        udata: 0x55AA,
    }];
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &reg, 4);
    assert!(out.is_empty());
    assert_eq!(kq.active_vm_knotes(), 1);
    assert!(active_vm_knote_count() >= base_active + 1);

    // Fire a superset mask including NOTE_VM_ERROR & NOTE_VM_PRESSURE_TERMINATE.
    trigger_vm_pressure_event(
        NOTE_VM_PRESSURE | NOTE_VM_PRESSURE_TERMINATE | NOTE_VM_PRESSURE_SUDDEN_TERMINATE | NOTE_VM_ERROR,
    );
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &[], 4);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].filter, EVFILT_VM);
    assert_eq!(out[0].udata, 0x55AA);
    assert_eq!(
        out[0].fflags,
        NOTE_VM_PRESSURE | NOTE_VM_PRESSURE_SUDDEN_TERMINATE
    );

    // Subsequent poll returns nothing (pending_fflags cleared on delivery per filt_vmprocess).
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &[], 4);
    assert!(out.is_empty());

    // Direct instance notification with EV_DISABLE suppresses delivery.
    let dis = [KeventWire {
        ident: 1,
        filter: EVFILT_VM,
        flags: EV_DISABLE,
        fflags: 0,
        data: 0,
        udata: 0x55AA,
    }];
    let _ = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &dis, 4);
    assert!(!kq.notify_vm_pressure(NOTE_VM_PRESSURE));

    // Re-enable and register an EV_ONESHOT VM error watcher.
    let oneshot = [KeventWire {
        ident: 2,
        filter: EVFILT_VM,
        flags: EV_ADD | EV_ONESHOT,
        fflags: NOTE_VM_ERROR,
        data: 0,
        udata: 0x9999,
    }];
    let _ = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &oneshot, 4);
    assert_eq!(kq.active_vm_knotes(), 2);
    trigger_vm_pressure_event(NOTE_VM_ERROR);
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &[], 4);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].ident, 2);
    assert_eq!(out[0].fflags, NOTE_VM_ERROR);
    assert_eq!(kq.active_vm_knotes(), 1, "EV_ONESHOT must remove knote");

    // EV_DELETE removes the remaining VM knote and returns receipt.
    let del = [KeventWire {
        ident: 1,
        filter: EVFILT_VM,
        flags: EV_DELETE | EV_RECEIPT,
        fflags: 0,
        data: 0,
        udata: 0x55AA,
    }];
    let out = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &del, 4);
    assert_eq!(out.len(), 1);
    assert_ne!(out[0].flags & EV_ERROR, 0);
    assert_eq!(out[0].data, 0);
    assert_eq!(kq.active_vm_knotes(), 0);
    assert_eq!(active_vm_knote_count(), base_active);
}

#[test]
fn evfilt_vm_dispatch_and_drop_release_global_active_count() {
    let base_active = active_vm_knote_count();
    {
        let kq = KqueueInstance::new();
        let ipc = IpcSpace::new(1);
        let reg = [KeventWire {
            ident: 3,
            filter: EVFILT_VM,
            flags: EV_ADD | EV_DISPATCH,
            fflags: NOTE_VM_PRESSURE_TERMINATE,
            data: 0,
            udata: 0x42,
        }];
        let _ = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &reg, 4);
        assert_eq!(kq.active_vm_knotes(), 1);

        trigger_vm_pressure_event(NOTE_VM_PRESSURE_TERMINATE);
        let out = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &[], 4);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].fflags, NOTE_VM_PRESSURE_TERMINATE);

        // Disabled by EV_DISPATCH until EV_ENABLE.
        trigger_vm_pressure_event(NOTE_VM_PRESSURE_TERMINATE);
        let out = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &[], 4);
        assert!(out.is_empty());

        let out = kq.process_kevent_with_lowat_and_vm(
            &ipc,
            None,
            None,
            None,
            &[KeventWire {
                ident: 3,
                filter: EVFILT_VM,
                flags: EV_ENABLE,
                fflags: 0,
                data: 0,
                udata: 0x42,
            }],
            4,
        );
        assert_eq!(out.len(), 1, "EV_ENABLE delivers pending EVFILT_VM event");
        assert_eq!(out[0].fflags, NOTE_VM_PRESSURE_TERMINATE);
        // Re-disabled by EV_DISPATCH on delivery.
        trigger_vm_pressure_event(NOTE_VM_PRESSURE_TERMINATE);
        let out = kq.process_kevent_with_lowat_and_vm(&ipc, None, None, None, &[], 4);
        assert!(out.is_empty());
    }
    assert_eq!(
        active_vm_knote_count(),
        base_active,
        "Drop must decrement ACTIVE_VM_KNOTES"
    );
}
