//! External integration tests verifying `drv-hid-input` `HidEventQueue` dual-delivery into
//! legacy `/dev/hid0` (`HidEventWire`) AND canonical `drv-iographics` `IOHIDSystem` `EvGlobals`
//! `NXEvent` ring + Mach wakeup notifications.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use drv_hid_input::{
    HidEventQueue, HidEventWire, ABS_X, ABS_Y, BTN_LEFT, HID_EV_ABS, HID_EV_KEY, HID_EV_REL,
    HID_EV_SYN, REL_X,
};
use drv_iographics::{
    publish_hid_system, EV_GLOBALS_OFF_BOUNDS_MAXX, EV_GLOBALS_OFF_BOUNDS_MAXY,
    EV_GLOBALS_OFF_EVENT_FLAGS, EV_GLOBALS_OFF_EVENT_HEAD, EV_GLOBALS_OFF_EVENT_TAIL,
    EV_GLOBALS_OFF_TOTAL_ENQUEUED, EV_GLOBALS_PAGES, K_IOHID_EVENT_NOTIFY_ID,
    K_IOHID_GLOBAL_MEMORY, K_IOHID_USER_CONNECT_TYPE, NX_FLAGSCHANGED, NX_KEYDOWN,
    NX_DEVICELSHIFTKEYMASK, NX_LMOUSEDRAGGED, NX_LMOUSEDOWN, NX_MOUSEMOVED, NX_SHIFTMASK,
};
use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::client_wire::*;
use rxnu_mig_iokit::*;

fn read_i16_le(buf: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[test]
fn test_hid_queue_attach_syncs_bounds_and_delivers_dual_hid0_and_evglobals_with_mach_wakeups() {
    let registry = IoRegistry::new();
    let (hid_svc, hid_entry) = publish_hid_system(&registry);
    let mig = IokitMigServer::new(Arc::clone(&registry), Arc::new(KernelExecutor::new()));

    let q = HidEventQueue::new();
    q.configure_screen_bounds(1920, 1080);
    q.configure_tablet_abs_max(65535, 65535);
    q.attach_hid_system(Arc::clone(&hid_svc));

    // Initial bounds pushed into EvGlobals upon attach_hid_system
    let raw0 = hid_svc.snapshot_ev_globals_bytes();
    assert_eq!(read_i16_le(&raw0, EV_GLOBALS_OFF_BOUNDS_MAXX), 1920);
    assert_eq!(read_i16_le(&raw0, EV_GLOBALS_OFF_BOUNDS_MAXY), 1080);

    // Dynamic bounds update propagates into EvGlobals too
    q.configure_screen_bounds(1600, 900);
    q.configure_tablet_abs_max(32767, 32767);
    let raw1 = hid_svc.snapshot_ev_globals_bytes();
    assert_eq!(read_i16_le(&raw1, EV_GLOBALS_OFF_BOUNDS_MAXX), 1600);
    assert_eq!(read_i16_le(&raw1, EV_GLOBALS_OFF_BOUNDS_MAXY), 900);

    // Register cursor hook to confirm legacy hook behavior remains 100% intact
    let hook_x = Arc::new(AtomicU32::new(0));
    let hook_y = Arc::new(AtomicU32::new(0));
    let hx = Arc::clone(&hook_x);
    let hy = Arc::clone(&hook_y);
    q.set_cursor_move_hook(move |x, y| {
        hx.store(x, Ordering::Release);
        hy.store(y, Ordering::Release);
    });

    // Open IOHIDUserClient via MIG 2862, map EvGlobals via MIG 2863, register Mach wakeup via MIG 2867
    let task = MachTaskContext::new(77, 0, false);
    let svc_port = task
        .ipc
        .lock()
        .insert_send_right(hid_entry.into_service_port())
        .unwrap();
    let reply_port = task.ipc.lock().allocate_receive_port();
    let notify_port = task.ipc.lock().allocate_receive_port();

    let hid_conn = parse_single_port_complex_reply(
        &mig.handle_request_packet(
            &task,
            &build_req_2862_service_open(
                svc_port,
                PortName::NULL,
                reply_port,
                K_IOHID_USER_CONNECT_TYPE,
            ),
        ),
        MIG_IOKIT_SERVICE_OPEN_EXTENDED + 100,
    )
    .unwrap();

    let (mapped_va, mapped_size) = parse_2863_map_memory_reply(
        &mig.handle_request_packet(
            &task,
            &build_req_2863_map_memory(
                hid_conn,
                PortName::NULL,
                reply_port,
                K_IOHID_GLOBAL_MEMORY,
                0,
            ),
        ),
    )
    .unwrap();
    assert!(mapped_va != 0 && mapped_size == (EV_GLOBALS_PAGES * 4096) as u64);

    let reg_rep = mig.handle_request_packet(
        &task,
        &build_req_2867_set_notification_port(
            hid_conn,
            notify_port,
            reply_port,
            0,
            0xABCD_0001_0002_0003,
        ),
    );
    assert_eq!(read_i32_le(&reg_rep, 32), KernReturn::Success.code());

    // Push a realistic evdev input sequence through HidEventQueue::push_event
    q.push_event(HID_EV_KEY, 42, 1); // Left Shift -> NX_FLAGSCHANGED
    q.push_event(HID_EV_KEY, 30, 1); // 'A' -> NX_KEYDOWN (mac keycode 0x00)
    q.push_event(HID_EV_ABS, ABS_X, 16384); // ~800 on 1600w -> NX_MOUSEMOVED
    q.push_event(HID_EV_ABS, ABS_Y, 16384); // ~450 on 900h  -> NX_MOUSEMOVED
    q.push_event(HID_EV_KEY, BTN_LEFT, 1); // Left click    -> NX_LMOUSEDOWN
    q.push_event(HID_EV_REL, REL_X, 25); // Drag +25px    -> NX_LMOUSEDRAGGED
    q.push_event(HID_EV_SYN, 0, 0); // SYN goes to /dev/hid0 only (no NXEvent)

    // 1) Verify legacy /dev/hid0 HidEventWire delivery + pointer hook
    assert_eq!(q.total_events_pushed(), 7);
    assert_eq!(q.readable_bytes(), 7 * HidEventWire::SIZE);
    let mut wire_buf = [0u8; 7 * HidEventWire::SIZE];
    assert_eq!(q.read_wire_bytes(&mut wire_buf), wire_buf.len());
    let mut wires = Vec::new();
    for chunk in wire_buf.chunks_exact(HidEventWire::SIZE) {
        wires.push(HidEventWire::decode(chunk).unwrap());
    }
    assert_eq!((wires[0].ev_type, wires[0].code, wires[0].value), (HID_EV_KEY, 42, 1));
    assert_eq!((wires[1].ev_type, wires[1].code, wires[1].value), (HID_EV_KEY, 30, 1));
    assert_eq!((wires[6].ev_type, wires[6].code, wires[6].value), (HID_EV_SYN, 0, 0));

    let (px, py) = q.pointer_position();
    assert_eq!((px, py), (825, 450));
    assert_eq!(
        (hook_x.load(Ordering::Acquire), hook_y.load(Ordering::Acquire)),
        (825, 450)
    );

    // 2) Verify canonical IOHIDSystem EvGlobals header & NXEvent ring contents
    let raw = hid_svc.snapshot_ev_globals_bytes();
    assert_eq!(read_u32_le(&raw, EV_GLOBALS_OFF_EVENT_HEAD), 0);
    assert_eq!(read_u32_le(&raw, EV_GLOBALS_OFF_EVENT_TAIL), 6);
    let expected_lshift = NX_SHIFTMASK | NX_DEVICELSHIFTKEYMASK;
    assert_eq!(read_u32_le(&raw, EV_GLOBALS_OFF_EVENT_FLAGS), expected_lshift);
    assert_eq!(read_u64_le(&raw, EV_GLOBALS_OFF_TOTAL_ENQUEUED), 6);

    let e0 = hid_svc.read_ring_event(0).unwrap();
    assert_eq!((e0.ev_type, e0.flags, e0.timestamp_ns), (NX_FLAGSCHANGED, expected_lshift, wires[0].timestamp_ns));

    let e1 = hid_svc.read_ring_event(1).unwrap();
    assert_eq!((e1.ev_type, e1.data0, e1.flags, e1.timestamp_ns), (NX_KEYDOWN, 1 | ((b'A' as u64) << 48), expected_lshift, wires[1].timestamp_ns));

    let e2 = hid_svc.read_ring_event(2).unwrap();
    assert_eq!(e2.ev_type, NX_MOUSEMOVED);
    assert!((e2.x - 800).abs() <= 1);

    let e3 = hid_svc.read_ring_event(3).unwrap();
    assert_eq!(e3.ev_type, NX_MOUSEMOVED);
    assert!((e3.y - 450).abs() <= 1);

    let e4 = hid_svc.read_ring_event(4).unwrap();
    assert_eq!(e4.ev_type, NX_LMOUSEDOWN);

    let e5 = hid_svc.read_ring_event(5).unwrap();
    assert_eq!((e5.ev_type, e5.x), (NX_LMOUSEDRAGGED, e2.x + 25));

    // 3) Verify 6 Mach wakeup notifications arrived on the registered IOHIDUserClient port
    for _ in 0..6 {
        let msg = task
            .ipc
            .lock()
            .try_recv_message(notify_port)
            .unwrap()
            .expect("expected IOHIDSystem Mach wakeup");
        assert_eq!(msg.msgh_id, K_IOHID_EVENT_NOTIFY_ID);
        assert_eq!(read_u64_le(&msg.payload, 0), 0xABCD_0001_0002_0003);
    }
    assert!(task
        .ipc
        .lock()
        .try_recv_message(notify_port)
        .unwrap()
        .is_none());

    // 4) Release left button, then verify rapid coalesced hardware tablet sweeps collapse
    // into 1 unread NX_MOUSEMOVED slot & 1 Mach wakeup (`evMsgPending` semantics)
    q.push_event(HID_EV_KEY, BTN_LEFT, 0);
    let _ = task.ipc.lock().try_recv_message(notify_port).unwrap();
    q.push_coalesced_abs_move(Some(4096), Some(8192));
    q.push_coalesced_abs_move(Some(12288), Some(16384));
    q.push_coalesced_abs_move(Some(24576), Some(20480));
    let w1 = task
        .ipc
        .lock()
        .try_recv_message(notify_port)
        .unwrap()
        .expect("single evMsgPending wakeup");
    assert_eq!(w1.msgh_id, K_IOHID_EVENT_NOTIFY_ID);
    assert!(
        task.ipc.lock().try_recv_message(notify_port).unwrap().is_none(),
        "rapid coalesced mouse sweeps must not flood the HID Mach notification port"
    );
    let raw2 = hid_svc.snapshot_ev_globals_bytes();
    assert_eq!(read_u32_le(&raw2, EV_GLOBALS_OFF_EVENT_TAIL), 8);
    let coalesced = hid_svc.read_ring_event(7).unwrap();
    assert_eq!(coalesced.ev_type, NX_MOUSEMOVED);
    let (px, py) = q.pointer_position();
    assert!((coalesced.x - px as i32).abs() <= 1);
    assert!((coalesced.y - py as i32).abs() <= 1);
    assert!((coalesced.x - 1200).abs() <= 1);
    assert!((coalesced.y - 562).abs() <= 1);

    // 5) High-rate 500Hz motion burst within <22ms pacing window updates EvGlobals in-place
    // without flooding WindowServer, then flushes the resting coordinate once 22ms elapses
    hid_svc.post_evdev_abs_xy(Some(10_000), Some(10_000), 1_000_000_000);
    let m1 = task.ipc.lock().try_recv_message(notify_port).unwrap();
    assert!(m1.is_some(), "first move after idle must wake immediately");
    hid_svc.post_evdev_abs_xy(Some(14_000), Some(12_000), 1_004_000_000);
    hid_svc.post_evdev_abs_xy(Some(18_000), Some(14_000), 1_016_000_000);
    assert!(
        task.ipc.lock().try_recv_message(notify_port).unwrap().is_none(),
        "sub-22ms motion samples must be paced rather than starving WindowServer compositing"
    );
    assert!(!hid_svc.flush_deferred_move_notify(1_018_000_000));
    assert!(hid_svc.flush_deferred_move_notify(1_024_000_000));
    let m2 = task.ipc.lock().try_recv_message(notify_port).unwrap();
    assert!(m2.is_some(), "deferred resting coordinate must flush once 22ms window elapses");
}

#[test]
fn test_iohid_event_service_user_client_open_map_memory_and_properties() {
    use drv_hid_input::{
        HidEventQueue, IoHidEventServiceUserClient, HID_EVENT_SERVICE_QUEUE_PAGES,
        K_IOHID_ESUC_CLOSE, K_IOHID_ESUC_OPEN, K_IOHID_EVENT_SERVICE_USER_CLIENT_TYPE,
    };
    use rio_kit::{MethodArgs, TaskCredentials, UserClient};
    use rxnu_hal::sync::IrqSpinLock;
    use rxnu_osserialize::{OsValue, PropMap};

    assert_eq!(K_IOHID_EVENT_SERVICE_USER_CLIENT_TYPE, 0x6573_7563);

    let reg = IoRegistry::new();
    let (hid_svc, _hid_entry) = publish_hid_system(&reg);
    let q = HidEventQueue::new();
    q.attach_hid_system(Arc::clone(&hid_svc));

    let extra_props = Arc::new(IrqSpinLock::new(PropMap::new()));
    let uc = IoHidEventServiceUserClient::new(Arc::clone(&q), Arc::clone(&extra_props));
    assert_eq!(uc.client_class_name(), "IOHIDEventServiceUserClient");

    let mut scalars_out = Vec::new();
    let mut struct_out = Vec::new();
    let mut open_args = MethodArgs {
        scalars_in: &[0],
        struct_in: &[],
        scalars_out: &mut scalars_out,
        struct_out: &mut struct_out,
    };
    uc.call_sync(K_IOHID_ESUC_OPEN, &mut open_args).unwrap();

    let grant = uc.client_memory_for_type(0, 0).unwrap();
    assert_eq!(grant.phys_frames.len(), HID_EVENT_SERVICE_QUEUE_PAGES);
    assert!(grant.writable);
    assert!(uc.client_memory_for_type(9, 0).is_err());

    let creds = TaskCredentials::KERNEL_SELF;
    let update = OsValue::Dict(vec![
        ("HIDPointerButtonMode".to_string(), OsValue::u64(1)),
        ("HIDMouseAcceleration".to_string(), OsValue::u64(98_304)),
    ]);
    uc.set_properties(&creds, &update).unwrap();
    assert_eq!(
        extra_props
            .lock()
            .get("HIDPointerButtonMode")
            .and_then(|v| v.as_u64()),
        Some(1)
    );

    let mut close_args = MethodArgs {
        scalars_in: &[0],
        struct_in: &[],
        scalars_out: &mut scalars_out,
        struct_out: &mut struct_out,
    };
    uc.call_sync(K_IOHID_ESUC_CLOSE, &mut close_args).unwrap();
}

#[test]
fn test_hid_retina_bounds_sync_and_reentrant_hook_no_deadlock() {
    use drv_hid_input::HidEventQueue;
    use drv_iographics::{
        IoGBounds, K_IOHID_SERVER_CONNECT_TYPE, K_IOHID_UC_EXT_OPEN,
        K_IOHID_UC_EXT_SET_ONSCREEN_CURSOR_BOUNDS,
    };
    use rio_kit::{MethodArgs, ServiceInstance, TaskCredentials};

    let reg = IoRegistry::new();
    let (hid_svc, _hid_entry) = publish_hid_system(&reg);
    let q = HidEventQueue::new();
    q.attach_hid_system(Arc::clone(&hid_svc));

    // Boot at 2560x1600 physical, then open IOHIDUserClient as WindowServer (`server_opened = true`).
    q.configure_screen_bounds(2560, 1600);
    let uc = hid_svc
        .new_user_client(
            &TaskCredentials::KERNEL_SELF,
            K_IOHID_SERVER_CONNECT_TYPE,
            None,
        )
        .unwrap();
    let mut sc_out = Vec::new();
    let mut st_out = Vec::new();
    uc.call_sync(
        K_IOHID_UC_EXT_OPEN,
        &mut MethodArgs {
            scalars_in: &[],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();

    // Live switch to Retina 2.0x (`1280x800` logical on `2560x1600` physical via extSetBounds).
    q.set_screen_bounds_only(1280, 800);
    hid_svc.set_cursor_bounds(IoGBounds {
        minx: 0,
        maxx: 1280,
        miny: 0,
        maxy: 800,
    });

    // Coalesced tablet midpoint move must land at logical `(640, 400)` without reverting to 2560x1600.
    q.push_coalesced_abs_move(Some(16384), Some(16384));
    let ev = hid_svc.pop_event().expect("expected coalesced move event");
    assert_eq!(ev.ev_type, NX_MOUSEMOVED);
    assert!((ev.x - 640).abs() <= 1, "expected logical x~640, got {}", ev.x);
    assert!((ev.y - 400).abs() <= 1, "expected logical y~400, got {}", ev.y);
    assert_eq!(
        hid_svc.cursor_bounds(),
        IoGBounds {
            minx: 0,
            maxx: 1280,
            miny: 0,
            maxy: 800
        }
    );
    assert_eq!(q.screen_bounds(), (1280, 800));

    // Verify IOHIDUserClient `SET_ONSCREEN_CURSOR_BOUNDS` decodes Apple `IOGBounds`
    // (`minx, maxx, miny, maxy`) accurately without swapping `maxx`/`miny`.
    let rect = IoGBounds {
        minx: 0,
        maxx: 1920,
        miny: 0,
        maxy: 1200,
    };
    let mut payload = Vec::with_capacity(12);
    payload.extend_from_slice(&100i16.to_le_bytes());
    payload.extend_from_slice(&200i16.to_le_bytes());
    payload.extend_from_slice(&rect.encode());
    uc.call_sync(
        K_IOHID_UC_EXT_SET_ONSCREEN_CURSOR_BOUNDS,
        &mut MethodArgs {
            scalars_in: &[],
            struct_in: &payload,
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();
    assert_eq!(hid_svc.cursor_bounds(), rect);
}
