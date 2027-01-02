#![forbid(unsafe_code)]
//! Wave 25 Track 4 (Phase 150) tests for `IOHIDUsageTables.h` usage pages,
//! usages, VirtIO/Linux evdev constants, and `evdev_key_to_hid_usage` translation.

use drv_hid_input::*;

#[test]
fn hid_usage_pages_match_apple_iohid_usage_tables() {
    assert_eq!(HID_PAGE_UNDEFINED, 0x00);
    assert_eq!(HID_PAGE_GENERIC_DESKTOP, 0x01);
    assert_eq!(HID_PAGE_SIMULATION, 0x02);
    assert_eq!(HID_PAGE_VR, 0x03);
    assert_eq!(HID_PAGE_SPORT, 0x04);
    assert_eq!(HID_PAGE_GAME, 0x05);
    assert_eq!(HID_PAGE_GENERIC_DEVICE_CONTROLS, 0x06);
    assert_eq!(HID_PAGE_KEYBOARD_OR_KEYPAD, 0x07);
    assert_eq!(HID_PAGE_LEDS, 0x08);
    assert_eq!(HID_PAGE_BUTTON, 0x09);
    assert_eq!(HID_PAGE_ORDINAL, 0x0A);
    assert_eq!(HID_PAGE_TELEPHONY, 0x0B);
    assert_eq!(HID_PAGE_CONSUMER, 0x0C);
    assert_eq!(HID_PAGE_DIGITIZER, 0x0D);
    assert_eq!(HID_PAGE_PID, 0x0F);
    assert_eq!(HID_PAGE_UNICODE, 0x10);
    assert_eq!(HID_PAGE_ALPHANUMERIC_DISPLAY, 0x14);
    assert_eq!(HID_PAGE_SENSOR, 0x20);
    assert_eq!(HID_PAGE_POWER_DEVICE, 0x84);
    assert_eq!(HID_PAGE_BATTERY_SYSTEM, 0x85);
    assert_eq!(HID_PAGE_FIDO_ALLIANCE, 0xF1D0);
    assert_eq!(HID_PAGE_APPLE_VENDOR, 0xFF00);
    assert_eq!(HID_PAGE_APPLE_VENDOR_KEYBOARD, 0xFF01);
    assert_eq!(HID_PAGE_APPLE_VENDOR_TOP_CASE, 0xFF0F);
}

#[test]
fn generic_desktop_and_consumer_usages_match_spec() {
    assert_eq!(HID_GD_POINTER, 0x01);
    assert_eq!(HID_GD_MOUSE, 0x02);
    assert_eq!(HID_GD_JOYSTICK, 0x04);
    assert_eq!(HID_GD_GAMEPAD, 0x05);
    assert_eq!(HID_GD_KEYBOARD, 0x06);
    assert_eq!(HID_GD_KEYPAD, 0x07);
    assert_eq!(HID_GD_MULTI_AXIS_CONTROLLER, 0x08);
    assert_eq!(HID_GD_X, 0x30);
    assert_eq!(HID_GD_Y, 0x31);
    assert_eq!(HID_GD_Z, 0x32);
    assert_eq!(HID_GD_WHEEL, 0x38);
    assert_eq!(HID_GD_SYSTEM_CONTROL, 0x80);

    assert_eq!(HID_C_PLAY_OR_PAUSE, 0xCD);
    assert_eq!(HID_C_MUTE, 0xE2);
    assert_eq!(HID_C_VOLUME_INCREMENT, 0xE9);
    assert_eq!(HID_C_VOLUME_DECREMENT, 0xEA);
    assert_eq!(HID_C_AC_PAN, 0x0238);
}

#[test]
fn evdev_types_and_mouse_buttons_match_linux_abi() {
    assert_eq!(EV_SYN, 0x00);
    assert_eq!(EV_KEY, 0x01);
    assert_eq!(EV_REL, 0x02);
    assert_eq!(EV_ABS, 0x03);
    assert_eq!(EV_MSC, 0x04);
    assert_eq!(EV_SW, 0x05);
    assert_eq!(EV_LED, 0x11);
    assert_eq!(EV_REP, 0x14);
    assert_eq!(EV_SYN, HID_EV_SYN);
    assert_eq!(EV_KEY, HID_EV_KEY);
    assert_eq!(EV_REL, HID_EV_REL);
    assert_eq!(EV_ABS, HID_EV_ABS);

    assert_eq!(BTN_LEFT, 0x110);
    assert_eq!(BTN_RIGHT, 0x111);
    assert_eq!(BTN_MIDDLE, 0x112);
    assert_eq!(BTN_SIDE, 0x113);
    assert_eq!(BTN_EXTRA, 0x114);
}

#[test]
fn evdev_translates_all_letters_and_digits() {
    let letters: [(u16, u16); 26] = [
        (30, HID_KEY_A), (48, HID_KEY_B), (46, HID_KEY_C), (32, HID_KEY_D),
        (18, HID_KEY_E), (33, HID_KEY_F), (34, HID_KEY_G), (35, HID_KEY_H),
        (23, HID_KEY_I), (36, HID_KEY_J), (37, HID_KEY_K), (38, HID_KEY_L),
        (50, HID_KEY_M), (49, HID_KEY_N), (24, HID_KEY_O), (25, HID_KEY_P),
        (16, HID_KEY_Q), (19, HID_KEY_R), (31, HID_KEY_S), (20, HID_KEY_T),
        (22, HID_KEY_U), (47, HID_KEY_V), (17, HID_KEY_W), (45, HID_KEY_X),
        (21, HID_KEY_Y), (44, HID_KEY_Z),
    ];
    for (ev, hid) in letters {
        assert_eq!(evdev_key_to_hid_usage(ev), Some((HID_PAGE_KEYBOARD_OR_KEYPAD, hid)));
    }
    for d in 0u16..9 {
        assert_eq!(
            evdev_key_to_hid_usage(2 + d),
            Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_1 + d))
        );
    }
    assert_eq!(
        evdev_key_to_hid_usage(11),
        Some((HID_PAGE_KEYBOARD_OR_KEYPAD, HID_KEY_0))
    );
}

#[test]
fn evdev_translates_modifiers_navigation_and_fkeys() {
    let cases = [
        (29, HID_KEY_LEFT_CONTROL),
        (42, HID_KEY_LEFT_SHIFT),
        (56, HID_KEY_LEFT_ALT),
        (125, HID_KEY_LEFT_GUI),
        (97, HID_KEY_RIGHT_CONTROL),
        (54, HID_KEY_RIGHT_SHIFT),
        (100, HID_KEY_RIGHT_ALT),
        (126, HID_KEY_RIGHT_GUI),
        (28, HID_KEY_RETURN_OR_ENTER),
        (1, HID_KEY_ESCAPE),
        (14, HID_KEY_DELETE_OR_BACKSPACE),
        (15, HID_KEY_TAB),
        (57, HID_KEY_SPACEBAR),
        (58, HID_KEY_CAPS_LOCK),
        (103, HID_KEY_UP_ARROW),
        (108, HID_KEY_DOWN_ARROW),
        (105, HID_KEY_LEFT_ARROW),
        (106, HID_KEY_RIGHT_ARROW),
        (59, HID_KEY_F1),
        (68, HID_KEY_F10),
        (87, HID_KEY_F11),
        (88, HID_KEY_F12),
    ];
    for (ev, hid) in cases {
        assert_eq!(
            evdev_key_to_hid_usage(ev),
            Some((HID_PAGE_KEYBOARD_OR_KEYPAD, hid)),
            "evdev code {ev} mismatch"
        );
    }
}

#[test]
fn evdev_translates_mouse_buttons_and_rejects_unknown() {
    assert_eq!(evdev_key_to_hid_usage(BTN_LEFT), Some((HID_PAGE_BUTTON, 1)));
    assert_eq!(evdev_key_to_hid_usage(BTN_RIGHT), Some((HID_PAGE_BUTTON, 2)));
    assert_eq!(evdev_key_to_hid_usage(BTN_MIDDLE), Some((HID_PAGE_BUTTON, 3)));
    assert_eq!(evdev_key_to_hid_usage(BTN_SIDE), Some((HID_PAGE_BUTTON, 4)));
    assert_eq!(evdev_key_to_hid_usage(BTN_EXTRA), Some((HID_PAGE_BUTTON, 5)));
    assert_eq!(evdev_key_to_hid_usage(0), None);
    assert_eq!(evdev_key_to_hid_usage(0x03FF), None);
}
