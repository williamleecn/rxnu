//! Stage M49 (`v8.4.0`) — Integration Tests for `drv-hid-input` (`virtio-keyboard-pci` &
//! `virtio-tablet-pci` `EV_KEY`/`EV_REL`/`EV_ABS` Scaling, Hardware Cursor Hook & `IOHIDSystem` Ring).

use core::sync::atomic::{AtomicU32, Ordering};
use drv_hid_input::*;
use std::sync::Arc;

#[test]
fn test_m49_tablet_ev_abs_scaling_ev_rel_clamping_and_cursor_move_hook() {
    assert_eq!(scale_tablet_abs_to_screen(0, 0, 32767, 1280), 0);
    assert_eq!(scale_tablet_abs_to_screen(32767, 0, 32767, 1280), 1279);
    assert_eq!(scale_tablet_abs_to_screen(16384, 0, 32767, 1280), 640);
    assert_eq!(scale_tablet_abs_to_screen(16384, 0, 32767, 800), 400);

    let q = HidEventQueue::new();
    q.configure_screen_bounds(1280, 800);
    q.configure_tablet_abs_max(32767, 32767);

    let last_x = Arc::new(AtomicU32::new(0));
    let last_y = Arc::new(AtomicU32::new(0));
    let lx = Arc::clone(&last_x);
    let ly = Arc::clone(&last_y);
    q.set_cursor_move_hook(move |x, y| {
        lx.store(x, Ordering::Release);
        ly.store(y, Ordering::Release);
    });

    // Tablet `EV_ABS` moves pointer to `(320, 200)` (`8192 / 32767` of `1280x800`):
    q.push_event(HID_EV_ABS, ABS_X, 8192);
    q.push_event(HID_EV_ABS, ABS_Y, 8192);
    q.push_event(HID_EV_KEY, BTN_TOUCH, 1);
    q.push_event(HID_EV_SYN, 0, 0);

    let (px, py) = q.pointer_position();
    assert_eq!((px, py), (320, 200));
    assert_eq!(
        (last_x.load(Ordering::Acquire), last_y.load(Ordering::Acquire)),
        (320, 200)
    );

    // Relative `EV_REL` nudge `(+45, -30)` -> `(365, 170)`:
    q.push_event(HID_EV_REL, REL_X, 45);
    q.push_event(HID_EV_REL, REL_Y, -30);
    assert_eq!(q.pointer_position(), (365, 170));
    assert_eq!(
        (last_x.load(Ordering::Acquire), last_y.load(Ordering::Acquire)),
        (365, 170)
    );
    assert_eq!(q.total_events_pushed(), 6);
    assert_eq!(q.readable_bytes(), 6 * HidEventWire::SIZE);

    let mut wire = [0u8; 96];
    assert_eq!(q.read_wire_bytes(&mut wire), 96);
    let ev0 = HidEventWire::decode(&wire[0..16]).unwrap();
    assert_eq!((ev0.ev_type, ev0.code, ev0.value), (HID_EV_ABS, ABS_X, 8192));
}
