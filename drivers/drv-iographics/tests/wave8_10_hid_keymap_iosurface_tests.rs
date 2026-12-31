#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

use drv_iographics::*;
use rio_kit::*;
use rxnu_mach::KernReturn;

fn call_uc(
    uc: &dyn UserClient,
    selector: u32,
    scalars_in: &[u64],
    struct_in: &[u8],
) -> Result<(Vec<u64>, Vec<u8>), KernReturn> {
    let mut scalars_out = Vec::new();
    let mut struct_out = Vec::new();
    let mut args = MethodArgs {
        scalars_in,
        struct_in,
        scalars_out: &mut scalars_out,
        struct_out: &mut struct_out,
    };
    dispatch_sync_checked(uc, selector, &mut args)?;
    Ok((scalars_out, struct_out))
}

#[test]
fn test_wave8af_unrestricted_zero_cursor_bounds_preserves_screen_scaling() {
    let registry = IoRegistry::new();
    let (hid, _entry) = publish_hid_system(&registry);
    hid.set_cursor_bounds(IoGBounds {
        minx: 0,
        maxx: 1280,
        miny: 0,
        maxy: 800,
    });
    let uc = hid
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_SERVER_CONNECT_TYPE, None)
        .unwrap();

    // CoreDisplay `0x97d21` ("IOHidSetCursorBounds unrestricted") passes `{0, 0, 0, 0}` on selector 6
    let unrestricted = IoGBounds::default().encode();
    call_uc(uc.as_ref(), K_IOHID_UC_SET_CURSOR_BOUNDS, &[], &unrestricted).unwrap();

    // Subsequent VirtIO-Tablet EV_ABS (720, 440) -> (18446, 18044) MUST scale to ~(720, 440), NEVER (0, 0)!
    hid.post_evdev_event(EV_ABS, ABS_X, 18446, 1_000);
    hid.post_evdev_event(EV_ABS, ABS_Y, 18044, 1_001);
    let (sc, _) = call_uc(uc.as_ref(), K_IOHID_UC_EXT_GET_BUTTON_EVENT_NUM, &[], &[]).unwrap();
    let (cx, cy) = (sc[4] as i32, sc[5] as i32);
    assert!((718..=722).contains(&cx), "expected cx ~720, got {}", cx);
    assert!((438..=442).contains(&cy), "expected cy ~440, got {}", cy);
}

#[test]
fn test_darwin24_iosurface_limits_wire_layout_40_bytes() {
    let reg = IoRegistry::new();
    let (_shared_reg, root_node, _core_node) = register_shared_iosurface_roots(&reg);
    let uc = root_node
        .service_instance()
        .unwrap()
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();
    let (sc, lim) = call_uc(uc.as_ref(), K_IOSURFACE_SEL_GET_LIMITS_OR_MACH_PORT, &[], &[]).unwrap();
    assert!(sc.is_empty());
    assert_eq!(lim.len(), K_IOSURFACE_LIMITS_WIRE_SIZE);
    assert_eq!(lim.len(), 0x28);
    assert_eq!(u32::from_le_bytes(lim[0x00..0x04].try_into().unwrap()), 63);
    assert_eq!(u32::from_le_bytes(lim[0x04..0x08].try_into().unwrap()), 63);
    assert_eq!(
        u64::from_le_bytes(lim[0x08..0x10].try_into().unwrap()),
        K_IOSURFACE_MAX_BYTES_PER_ROW
    );
    assert_eq!(
        u64::from_le_bytes(lim[0x10..0x18].try_into().unwrap()),
        K_IOSURFACE_MAX_DIM as u64
    );
    assert_eq!(
        u64::from_le_bytes(lim[0x18..0x20].try_into().unwrap()),
        K_IOSURFACE_MAX_DIM as u64
    );
    assert_eq!(u16::from_le_bytes(lim[0x22..0x24].try_into().unwrap()), 1);
}

#[test]
fn test_wave10_us_ansi_uppercase_a_to_z_ctrl_shifted_symbols_and_special_keys() {
    let evdev_letters: [(u16, u8); 26] = [
        (30, b'a'), (48, b'b'), (46, b'c'), (32, b'd'), (18, b'e'), (33, b'f'),
        (34, b'g'), (35, b'h'), (23, b'i'), (36, b'j'), (37, b'k'), (38, b'l'),
        (50, b'm'), (49, b'n'), (24, b'o'), (25, b'p'), (16, b'q'), (19, b'r'),
        (31, b's'), (20, b't'), (22, b'u'), (47, b'v'), (17, b'w'), (45, b'x'),
        (21, b'y'), (44, b'z'),
    ];
    for (ev, lower) in evdev_letters {
        let mac = evdev_to_mac_keycode(ev) as u8;
        let upper = lower - 32;
        assert_eq!(translate_us_ansi(mac, 0), Some((lower, lower, lower as u16)));
        assert_eq!(
            translate_us_ansi(mac, NX_SHIFTMASK | NX_DEVICELSHIFTKEYMASK),
            Some((lower, upper, upper as u16))
        );
        assert_eq!(
            translate_us_ansi(mac, NX_CONTROLMASK | NX_DEVICELCTLKEYMASK),
            Some((lower, lower & 0x1F, (lower & 0x1F) as u16))
        );
    }

    let shifted_pairs: [(u16, u8, u8); 21] = [
        (2, b'1', b'!'), (3, b'2', b'@'), (4, b'3', b'#'), (5, b'4', b'$'),
        (6, b'5', b'%'), (7, b'6', b'^'), (8, b'7', b'&'), (9, b'8', b'*'),
        (10, b'9', b'('), (11, b'0', b')'), (12, b'-', b'_'), (13, b'=', b'+'),
        (26, b'[', b'{'), (27, b']', b'}'), (43, b'\\', b'|'), (39, b';', b':'),
        (40, b'\'', b'"'), (41, b'`', b'~'), (51, b',', b'<'), (52, b'.', b'>'),
        (53, b'/', b'?'),
    ];
    for (ev, base, sh) in shifted_pairs {
        let mac = evdev_to_mac_keycode(ev) as u8;
        assert_eq!(translate_us_ansi(mac, 0), Some((base, base, base as u16)));
        assert_eq!(translate_us_ansi(mac, NX_SHIFTMASK), Some((base, sh, sh as u16)));
    }

    assert_eq!(evdev_to_mac_keycode(96), 0x4C);
    assert_eq!(translate_us_ansi(0x24, 0), Some((0x0D, 0x0D, 0x000D)));
    assert_eq!(translate_us_ansi(0x4C, 0), Some((0x03, 0x03, 0x0003)));
    assert_eq!(translate_us_ansi(0x30, 0), Some((0x09, 0x09, 0x0009)));
    assert_eq!(translate_us_ansi(0x30, NX_SHIFTMASK), Some((0x09, 0x19, 0x0019)));
    assert_eq!(translate_us_ansi(0x31, 0), Some((0x20, 0x20, 0x0020)));
    assert_eq!(translate_us_ansi(0x33, 0), Some((0x7F, 0x7F, 0x007F)));
    assert_eq!(translate_us_ansi(0x35, 0), Some((0x1B, 0x1B, 0x001B)));
    assert_eq!(translate_us_ansi(0x75, 0), Some((0x00, 0x00, 0xF728)));
    assert_eq!(translate_us_ansi(0x7E, 0), Some((0x00, 0x00, 0xF700)));
    assert_eq!(translate_us_ansi(0x7D, 0), Some((0x00, 0x00, 0xF701)));
    assert_eq!(translate_us_ansi(0x7B, 0), Some((0x00, 0x00, 0xF702)));
    assert_eq!(translate_us_ansi(0x7C, 0), Some((0x00, 0x00, 0xF703)));
}

#[test]
fn test_wave10_cmd_shift_t_shifted_underscore_gt_and_96b_nxeqelement_wire_offsets() {
    let hid = IoHidSystemService::new();
    let uc = hid
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_SERVER_CONNECT_TYPE, None)
        .unwrap();

    // 1. Dual Left+Right Shift release tracking via update_modifiers_for_evdev
    let m1 = update_modifiers_for_evdev(0, 42, true).unwrap();
    assert_eq!(m1, NX_SHIFTMASK | NX_DEVICELSHIFTKEYMASK);
    let m2 = update_modifiers_for_evdev(m1, 54, true).unwrap();
    assert_eq!(m2, NX_SHIFTMASK | NX_DEVICELSHIFTKEYMASK | NX_DEVICERSHIFTKEYMASK);
    let m3 = update_modifiers_for_evdev(m2, 42, false).unwrap();
    assert_eq!(m3, NX_SHIFTMASK | NX_DEVICERSHIFTKEYMASK);
    let m4 = update_modifiers_for_evdev(m3, 54, false).unwrap();
    assert_eq!(m4, 0);

    // 2. Cmd + Shift + T (KEY_LEFTMETA=125 down, KEY_LEFTSHIFT=42 down, KEY_T=20 down)
    hid.post_evdev_event(EV_KEY, 125, 1, 1_000); // slot 0: NX_FLAGSCHANGED (Cmd)
    hid.post_evdev_event(EV_KEY, 42, 1, 2_000);  // slot 1: NX_FLAGSCHANGED (Cmd+Shift)
    hid.post_evdev_event(EV_KEY, 20, 1, 3_000);  // slot 2: NX_KEYDOWN ('T')
    hid.post_evdev_event(EV_KEY, 20, 0, 3_500);  // slot 3: NX_KEYUP ('T')
    hid.post_evdev_event(EV_KEY, 125, 0, 4_000); // slot 4: NX_FLAGSCHANGED (Shift remains!)

    // 3. Shift + '-' -> '_' (KEY_MINUS=12) and Shift + '.' -> '>' (KEY_DOT=52)
    hid.post_evdev_event(EV_KEY, 12, 1, 5_000);  // slot 5: NX_KEYDOWN ('_')
    hid.post_evdev_event(EV_KEY, 12, 0, 5_500);  // slot 6: NX_KEYUP ('_')
    hid.post_evdev_event(EV_KEY, 52, 1, 6_000);  // slot 7: NX_KEYDOWN ('>')
    hid.post_evdev_event(EV_KEY, 42, 0, 6_500);  // slot 8: NX_FLAGSCHANGED (all modifiers up)

    let raw = hid.snapshot_ev_globals_bytes();
    let slot_slice = |idx: usize| -> &[u8] {
        let off = EV_GLOBALS_HEADER_SIZE + idx * NX_EQ_ELEMENT_SIZE;
        &raw[off..off + NX_EQ_ELEMENT_SIZE]
    };
    let u16_at = |s: &[u8], o: usize| u16::from_le_bytes([s[o], s[o + 1]]);
    let u32_at = |s: &[u8], o: usize| u32::from_le_bytes([s[o], s[o + 1], s[o + 2], s[o + 3]]);

    // Inspect slot 2 (`Cmd+Shift+T`) exact 96-byte NXEQElement wire offsets
    let s2 = slot_slice(2);
    let expected_cmd_shift =
        NX_COMMANDMASK | NX_DEVICELCMDKEYMASK | NX_SHIFTMASK | NX_DEVICELSHIFTKEYMASK;
    assert_eq!(u32_at(s2, NX_EQ_OFF_TYPE), NX_KEYDOWN);
    assert_eq!(u32_at(s2, NX_EQ_OFF_FLAGS), expected_cmd_shift);
    assert_eq!(u16_at(s2, 48), 1);              // uniCharCount
    assert_eq!(u16_at(s2, 50), 0);              // repeat
    assert_eq!(u16_at(s2, 52), 0);              // charSet (NX_ASCIISET)
    assert_eq!(u16_at(s2, 54), b'T' as u16);    // charCode
    assert_eq!(u16_at(s2, 56), 0x11);           // keyCode (kVK_ANSI_T)
    assert_eq!(u16_at(s2, 58), b't' as u16);    // origCharCode
    assert_eq!(u32_at(s2, 64), K_KEYBOARD_ANSI); // keyboardType = 40
    assert_eq!(u16_at(s2, 80), b'T' as u16);    // uniChar[0]
    assert_eq!(u16_at(s2, 82), 0);              // uniChar[1]

    // Inspect slot 5 (`Shift + '-' -> '_'`)
    let s5 = slot_slice(5);
    assert_eq!(u32_at(s5, NX_EQ_OFF_FLAGS), NX_SHIFTMASK | NX_DEVICELSHIFTKEYMASK);
    assert_eq!((u16_at(s5, 48), u16_at(s5, 54), u16_at(s5, 56), u16_at(s5, 58), u16_at(s5, 80)),
               (1, b'_' as u16, 0x1B, b'-' as u16, b'_' as u16));

    // Inspect slot 7 (`Shift + '.' -> '>'`)
    let s7 = slot_slice(7);
    assert_eq!((u16_at(s7, 48), u16_at(s7, 54), u16_at(s7, 56), u16_at(s7, 58), u16_at(s7, 80)),
               (1, b'>' as u16, 0x2F, b'.' as u16, b'>' as u16));

    // 4. Verify scroll wheel events encode symmetric `IOLLEvent.h` `scrollWheel` fields with zero
    //    sign-extension into `deltaAxis2`/`deltaAxis3`/`reserved1` and respond to `HIDMouseScrollAcceleration`.
    hid.post_evdev_event(EV_REL, REL_WHEEL, -5, 7_000); // slot 9
    let s9 = hid.read_ring_event(9).unwrap();
    assert_eq!(s9.ev_type, NX_SCROLLWHEEL);
    assert_eq!(s9.data0 >> 16, 0, "negative wheel must keep deltaAxis2/deltaAxis3/reserved1 == 0");
    let down_d1 = (s9.data0 & 0xFFFF) as u16 as i16;
    let down_f1 = (s9.data1 & 0xFFFF_FFFF) as u32 as i32;
    let down_p1 = s9.scroll_point_delta1;
    assert!(down_d1 < 0 && down_f1 < 0 && down_p1 < 0);

    // Opposite-direction tick with same magnitude must be 100% symmetric!
    hid.post_evdev_event(EV_REL, REL_WHEEL, 5, 1_000_000_000); // slot 10
    let s10 = hid.read_ring_event(10).unwrap();
    assert_eq!(s10.data0 >> 16, 0);
    assert_eq!((s10.data0 & 0xFFFF) as u16 as i16, -down_d1);
    assert_eq!((s10.data1 & 0xFFFF_FFFF) as u32 as i32, -down_f1);
    assert_eq!(s10.scroll_point_delta1, -down_p1);

    // Fastest scroll setting (`HIDMouseScrollAcceleration = 1.0 = 0x10000`) must scale cleanly > default
    let param_uc = hid
        .new_user_client(&TaskCredentials::KERNEL_SELF, K_IOHID_PARAM_CONNECT_TYPE, None)
        .unwrap();
    call_uc(
        param_uc.as_ref(),
        K_IOHID_PARAM_SET,
        &[0x0001_0000],
        b"HIDMouseScrollAcceleration",
    )
    .unwrap();
    hid.post_evdev_event(EV_REL, REL_WHEEL, 1, 2_000_000_000); // slot 11
    let s11 = hid.read_ring_event(11).unwrap();
    hid.post_evdev_event(EV_REL, REL_WHEEL, -1, 3_000_000_000); // slot 12
    let s12 = hid.read_ring_event(12).unwrap();
    let fast_up = (s11.data0 & 0xFFFF) as u16 as i16;
    let fast_dn = (s12.data0 & 0xFFFF) as u16 as i16;
    assert_eq!(fast_up, 7);
    assert_eq!(fast_dn, -7);
    assert_eq!(s11.scroll_point_delta1, 70);
    assert_eq!(s12.scroll_point_delta1, -70);

    // 5. Verify 72-byte _IOHIDPostEvent with K_IOHID_SET_GLOBAL_EVENT_FLAGS persists sticky modifiers
    let mut post72 = [0u8; 72];
    post72[4..8].copy_from_slice(&NX_FLAGSCHANGED.to_le_bytes());
    post72[60..64].copy_from_slice(&K_IOHID_SET_GLOBAL_EVENT_FLAGS.to_le_bytes());
    let injected_shift = NX_SHIFTMASK | NX_DEVICERSHIFTKEYMASK;
    post72[64..68].copy_from_slice(&injected_shift.to_le_bytes());
    call_uc(uc.as_ref(), K_IOHID_UC_EXT_POST_EVENT, &[], &post72).unwrap(); // slot 13

    hid.post_evdev_event(EV_KEY, 30, 1, 3_100_000_000); // slot 14: 'A' inherits injected global Shift!
    let e14 = hid.read_ring_event(14).unwrap();
    assert_eq!((e14.flags, e14.uni_char_count, e14.uni_chars[0]), (injected_shift, 1, b'A' as u16));
}
