#![forbid(unsafe_code)]

//! Linux evdev L/R device modifier tracker (`modifier_mask_for_evdev`,
//! `update_modifiers_for_evdev`) and Apple US ANSI `kVK_*` character translator.

use crate::consts::*;

/// Maps Linux evdev modifier scancodes (`Shift`, `Ctrl`, `Option`, `Command`, `CapsLock`) to `(mask, is_toggle)`.
pub const fn modifier_mask_for_evdev(code: u16) -> Option<(u32, bool)> {
    match code {
        42 => Some((NX_SHIFTMASK | NX_DEVICELSHIFTKEYMASK, false)),
        54 => Some((NX_SHIFTMASK | NX_DEVICERSHIFTKEYMASK, false)),
        29 => Some((NX_CONTROLMASK | NX_DEVICELCTLKEYMASK, false)),
        97 => Some((NX_CONTROLMASK | NX_DEVICERCTLKEYMASK, false)),
        56 => Some((NX_ALTERNATEMASK | NX_DEVICELALTKEYMASK, false)),
        100 => Some((NX_ALTERNATEMASK | NX_DEVICERALTKEYMASK, false)),
        125 => Some((NX_COMMANDMASK | NX_DEVICELCMDKEYMASK, false)),
        126 => Some((NX_COMMANDMASK | NX_DEVICERCMDKEYMASK, false)),
        58 => Some((NX_ALPHASHIFTMASK, true)),
        _ => None,
    }
}

/// Updates sticky `IOLLEvent.h` modifier state for Linux evdev modifier keys, maintaining
/// independent Left/Right low-16-bit `NX_DEVICE*KEYMASK` bits and recomputing the corresponding
/// high-16-bit `NX_*MASK` aggregate bit so dual L+R presses release cleanly.
pub const fn update_modifiers_for_evdev(mods: u32, evdev_code: u16, down: bool) -> Option<u32> {
    let mut next = mods;
    match evdev_code {
        42 | 54 => {
            let dev = if evdev_code == 42 {
                NX_DEVICELSHIFTKEYMASK
            } else {
                NX_DEVICERSHIFTKEYMASK
            };
            if down {
                next |= dev;
            } else {
                next &= !dev;
            }
            if (next & (NX_DEVICELSHIFTKEYMASK | NX_DEVICERSHIFTKEYMASK)) != 0 {
                next |= NX_SHIFTMASK;
            } else {
                next &= !NX_SHIFTMASK;
            }
            Some(next)
        }
        29 | 97 => {
            let dev = if evdev_code == 29 {
                NX_DEVICELCTLKEYMASK
            } else {
                NX_DEVICERCTLKEYMASK
            };
            if down {
                next |= dev;
            } else {
                next &= !dev;
            }
            if (next & (NX_DEVICELCTLKEYMASK | NX_DEVICERCTLKEYMASK)) != 0 {
                next |= NX_CONTROLMASK;
            } else {
                next &= !NX_CONTROLMASK;
            }
            Some(next)
        }
        56 | 100 => {
            let dev = if evdev_code == 56 {
                NX_DEVICELALTKEYMASK
            } else {
                NX_DEVICERALTKEYMASK
            };
            if down {
                next |= dev;
            } else {
                next &= !dev;
            }
            if (next & (NX_DEVICELALTKEYMASK | NX_DEVICERALTKEYMASK)) != 0 {
                next |= NX_ALTERNATEMASK;
            } else {
                next &= !NX_ALTERNATEMASK;
            }
            Some(next)
        }
        125 | 126 => {
            let dev = if evdev_code == 125 {
                NX_DEVICELCMDKEYMASK
            } else {
                NX_DEVICERCMDKEYMASK
            };
            if down {
                next |= dev;
            } else {
                next &= !dev;
            }
            if (next & (NX_DEVICELCMDKEYMASK | NX_DEVICERCMDKEYMASK)) != 0 {
                next |= NX_COMMANDMASK;
            } else {
                next &= !NX_COMMANDMASK;
            }
            Some(next)
        }
        58 => {
            if down {
                next ^= NX_ALPHASHIFTMASK;
            }
            Some(next)
        }
        _ => None,
    }
}

/// Translates an Apple US ANSI virtual keycode (`kVK_*`) and active `NX_*MASK` modifiers into
/// `(orig_char_code, char_code, utf16_unit)` for `NXEventData.key` and `SLSEventRecord`.
pub const fn translate_us_ansi(mac_keycode: u8, mods: u32) -> Option<(u8, u8, u16)> {
    let shifted = (mods & NX_SHIFTMASK) != 0;
    let caps = (mods & NX_ALPHASHIFTMASK) != 0;
    let ctrl = (mods & NX_CONTROLMASK) != 0 && (mods & NX_COMMANDMASK) == 0;

    let letter = match mac_keycode {
        0x00 => Some(b'a'),
        0x01 => Some(b's'),
        0x02 => Some(b'd'),
        0x03 => Some(b'f'),
        0x04 => Some(b'h'),
        0x05 => Some(b'g'),
        0x06 => Some(b'z'),
        0x07 => Some(b'x'),
        0x08 => Some(b'c'),
        0x09 => Some(b'v'),
        0x0B => Some(b'b'),
        0x0C => Some(b'q'),
        0x0D => Some(b'w'),
        0x0E => Some(b'e'),
        0x0F => Some(b'r'),
        0x10 => Some(b'y'),
        0x11 => Some(b't'),
        0x1F => Some(b'o'),
        0x20 => Some(b'u'),
        0x22 => Some(b'i'),
        0x23 => Some(b'p'),
        0x25 => Some(b'l'),
        0x26 => Some(b'j'),
        0x28 => Some(b'k'),
        0x2D => Some(b'n'),
        0x2E => Some(b'm'),
        _ => None,
    };

    if let Some(base) = letter {
        if ctrl {
            let c = base & 0x1F;
            return Some((base, c, c as u16));
        }
        let ch = if shifted ^ caps { base - 32 } else { base };
        return Some((base, ch, ch as u16));
    }

    let pair = match mac_keycode {
        0x12 => Some((b'1', b'!')),
        0x13 => Some((b'2', b'@')),
        0x14 => Some((b'3', b'#')),
        0x15 => Some((b'4', b'$')),
        0x17 => Some((b'5', b'%')),
        0x16 => Some((b'6', b'^')),
        0x1A => Some((b'7', b'&')),
        0x1C => Some((b'8', b'*')),
        0x19 => Some((b'9', b'(')),
        0x1D => Some((b'0', b')')),
        0x1B => Some((b'-', b'_')),
        0x18 => Some((b'=', b'+')),
        0x21 => Some((b'[', b'{')),
        0x1E => Some((b']', b'}')),
        0x2A => Some((b'\\', b'|')),
        0x29 => Some((b';', b':')),
        0x27 => Some((b'\'', b'"')),
        0x32 => Some((b'`', b'~')),
        0x2B => Some((b',', b'<')),
        0x2F => Some((b'.', b'>')),
        0x2C => Some((b'/', b'?')),
        _ => None,
    };

    if let Some((unshifted, shift_ch)) = pair {
        if ctrl {
            match mac_keycode {
                0x21 => return Some((unshifted, 0x1B, 0x001B)),
                0x2A => return Some((unshifted, 0x1C, 0x001C)),
                0x1E => return Some((unshifted, 0x1D, 0x001D)),
                _ => {}
            }
        }
        let ch = if shifted { shift_ch } else { unshifted };
        return Some((unshifted, ch, ch as u16));
    }

    match mac_keycode {
        0x24 => Some((0x0D, 0x0D, 0x000D)),
        0x4C => Some((0x03, 0x03, 0x0003)),
        0x30 => {
            if shifted {
                Some((0x09, 0x19, 0x0019))
            } else {
                Some((0x09, 0x09, 0x0009))
            }
        }
        0x31 => Some((0x20, 0x20, 0x0020)),
        0x33 => Some((0x7F, 0x7F, 0x007F)),
        0x35 => Some((0x1B, 0x1B, 0x001B)),
        0x75 => Some((0x00, 0x00, 0xF728)),
        0x7E => Some((0x00, 0x00, 0xF700)),
        0x7D => Some((0x00, 0x00, 0xF701)),
        0x7B => Some((0x00, 0x00, 0xF702)),
        0x7C => Some((0x00, 0x00, 0xF703)),
        _ => None,
    }
}
