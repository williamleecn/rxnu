//! Stage M146 (`v28.1.0`, Phase XXX) — External Host Integration Tests for Darwin IOKit
//! `IOHIDSystem` / `IOHIDEventSystem` Unified Input Synthesis Bus (`/dev/iohid`),
//! `IohidPostEventWire` (`24B`) & `IohidBoundsWire` (`8B`) Codecs, 64-Slot `EvGlobals` FIFO
//! Event Ring, CapsLock LED Synchronization, 2x Ballistic Cursor Acceleration & Screen-Edge
//! Clamping, and `sysctl [1, 227]` (`kern.iohid_event_sys_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iohid_event_sys::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn write_user_slice(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

#[test]
fn test_m146_01_iohid_event_sys_constants_and_nx_event_validation() {
    assert_eq!(DEV_IOHID_PATH, "/dev/iohid");
    assert_eq!(KERN_IOHID_EVENT_SYS_SUMMARY_OID, 227);
    assert_eq!(CTL_KERN_IOHID_EVENT_SYS_SUMMARY, 227);

    assert_eq!((NX_LMOUSEDOWN, NX_LMOUSEUP, NX_MOUSEMOVED), (1, 2, 5));
    assert_eq!((NX_KEYDOWN, NX_KEYUP, NX_FLAGSCHANGED), (10, 11, 12));

    assert_eq!(IOHID_MOD_CAPS_LOCK, 1 << 16);
    assert_eq!(IOHID_MOD_SHIFT, 1 << 17);
    assert_eq!(IOHID_MOD_CONTROL, 1 << 18);
    assert_eq!(IOHID_MOD_COMMAND, 1 << 20);
    assert_eq!(
        IOHID_MOD_KNOWN_MASK,
        IOHID_MOD_CAPS_LOCK | IOHID_MOD_SHIFT | IOHID_MOD_CONTROL | IOHID_MOD_COMMAND
    );
    assert_eq!(IOHID_LED_CAPS_LOCK, 1 << 0);

    assert_eq!(IOHID_RING_CAPACITY, 64);
    assert_eq!((IOHID_DEFAULT_WIDTH, IOHID_DEFAULT_HEIGHT), (1280, 800));
    assert_eq!((IOHID_MIN_DISPLAY_DIM, IOHID_ACCEL_THRESHOLD), (64, 4));
    assert_eq!((IOHID_POST_EVENT_WIRE_LEN, IOHID_BOUNDS_WIRE_LEN), (24, 8));

    assert_eq!(IOHID_IOC_POST_EVENT, 0xC018_4801);
    assert_eq!(IOHID_IOC_DEQUEUE_EVENT, 0xC018_4802);
    assert_eq!(IOHID_IOC_SET_BOUNDS, 0x8008_4803);

    for valid in [
        NX_LMOUSEDOWN,
        NX_LMOUSEUP,
        NX_MOUSEMOVED,
        NX_KEYDOWN,
        NX_KEYUP,
        NX_FLAGSCHANGED,
    ] {
        assert!(is_valid_nx_event_type(valid));
    }
    for invalid in [0, 3, 4, 6, 9, 13, 99] {
        assert!(!is_valid_nx_event_type(invalid));
    }
}

#[test]
fn test_m146_02_iohid_post_event_24b_and_bounds_8b_wire_codecs() {
    assert_eq!(
        (IohidPostEventWire::SIZE, core::mem::size_of::<IohidPostEventWire>()),
        (24, 24)
    );
    assert_eq!(
        (IohidBoundsWire::SIZE, core::mem::size_of::<IohidBoundsWire>()),
        (8, 8)
    );

    let mut ev = IohidPostEventWire::new(
        NX_KEYDOWN,
        0x001E,
        -12,
        25,
        IOHID_MOD_CAPS_LOCK | IOHID_MOD_COMMAND,
    );
    ev.pad = 0x55AA;
    ev.out_cursor_x = 640;
    ev.out_cursor_y = 400;

    let ev_raw = ev.encode();
    assert_eq!(ev_raw.len(), 24);
    assert_eq!(&ev_raw[0..4], &NX_KEYDOWN.to_le_bytes());
    assert_eq!(&ev_raw[4..6], &0x001Eu16.to_le_bytes());
    assert_eq!(&ev_raw[6..8], &(-12i16).to_le_bytes());
    assert_eq!(&ev_raw[8..10], &25i16.to_le_bytes());
    assert_eq!(&ev_raw[16..20], &640u32.to_le_bytes());
    assert_eq!(&ev_raw[20..24], &400u32.to_le_bytes());
    assert_eq!(IohidPostEventWire::decode(&ev_raw), Some(ev));
    assert_eq!(
        IohidPostEventWire::decode(&IohidPostEventWire::zeroed().encode()),
        Some(IohidPostEventWire::default())
    );
    assert_eq!(IohidPostEventWire::decode(&ev_raw[..23]), None);
    assert_eq!(IohidPostEventWire::decode(&[]), None);

    let bounds = IohidBoundsWire::new(2560, 1440);
    let bounds_raw = bounds.encode();
    assert_eq!(bounds_raw.len(), 8);
    assert_eq!(&bounds_raw[0..4], &2560u32.to_le_bytes());
    assert_eq!(&bounds_raw[4..8], &1440u32.to_le_bytes());
    assert_eq!(IohidBoundsWire::decode(&bounds_raw), Some(bounds));
    assert_eq!(
        IohidBoundsWire::decode(&IohidBoundsWire::zeroed().encode()),
        Some(IohidBoundsWire::default())
    );
    assert_eq!(IohidBoundsWire::decode(&bounds_raw[..7]), None);
    assert_eq!(IohidBoundsWire::decode(&[]), None);
}

#[test]
fn test_m146_03_set_display_bounds_eperm_non_root_gate_min_dim_and_cursor_clamp() {
    let sub = IohidEventSysSubsystem::new();
    assert_eq!(sub.display_bounds(), (1280, 800));
    assert_eq!(sub.cursor_position(), (0, 0));

    assert_eq!(
        sub.set_display_bounds_raw(NON_ROOT_EUID, 1920, 1080),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.display_bounds(), (1280, 800));

    assert_eq!(sub.set_display_bounds_raw(0, 63, 800), Err(Errno::Einval));
    assert_eq!(sub.set_display_bounds_raw(0, 1280, 63), Err(Errno::Einval));
    assert_eq!(sub.set_display_bounds_raw(0, 0, 0), Err(Errno::Einval));
    assert_eq!(sub.display_bounds(), (1280, 800));

    assert_eq!(sub.set_display_bounds_raw(0, 200, 200), Ok(()));
    assert_eq!(sub.display_bounds(), (200, 200));

    // Move cursor to `(180, 190)` (2x acceleration on `dx = 90, dy = 95`).
    assert_eq!(
        sub.post_hid_event_raw(NX_MOUSEMOVED, 0, 90, 95, 0),
        Ok((180, 190))
    );
    // Shrink display bounds to `64x64`: existing cursor must clamp to `(63, 63)`.
    assert_eq!(sub.set_display_bounds_raw(0, 64, 64), Ok(()));
    assert_eq!(sub.display_bounds(), (64, 64));
    assert_eq!(sub.cursor_position(), (63, 63));
}

#[test]
fn test_m146_04_post_hid_event_capslock_led_synchronization_and_invalid_event() {
    let sub = IohidEventSysSubsystem::new();

    for bad_type in [0, 3, 7, 99] {
        assert_eq!(
            sub.post_hid_event_raw(bad_type, 0, 0, 0, IOHID_MOD_CAPS_LOCK),
            Err(Errno::Einval)
        );
    }
    assert_eq!((sub.events_posted_count(), sub.queued_events_count()), (0, 0));
    assert_eq!((sub.modifier_flags(), sub.led_mask()), (0, 0));

    // Asserting `IOHID_MOD_CAPS_LOCK` turns on `IOHID_LED_CAPS_LOCK`.
    assert_eq!(
        sub.post_hid_event_raw(
            NX_FLAGSCHANGED,
            0x39,
            0,
            0,
            IOHID_MOD_CAPS_LOCK | IOHID_MOD_SHIFT
        ),
        Ok((0, 0))
    );
    assert_eq!(sub.modifier_flags(), IOHID_MOD_CAPS_LOCK | IOHID_MOD_SHIFT);
    assert_eq!(sub.led_mask(), IOHID_LED_CAPS_LOCK);

    // Clearing `IOHID_MOD_CAPS_LOCK` turns off `IOHID_LED_CAPS_LOCK` while preserving other modifiers.
    assert_eq!(
        sub.post_hid_event_raw(NX_KEYDOWN, 0x04, 0, 0, IOHID_MOD_COMMAND),
        Ok((0, 0))
    );
    assert_eq!(sub.modifier_flags(), IOHID_MOD_COMMAND);
    assert_eq!(sub.led_mask(), 0);

    // Re-engaging `IOHID_MOD_CAPS_LOCK` re-illuminates `IOHID_LED_CAPS_LOCK`.
    assert_eq!(
        sub.post_hid_event_raw(NX_KEYUP, 0x04, 0, 0, IOHID_MOD_CAPS_LOCK),
        Ok((0, 0))
    );
    assert_eq!(sub.led_mask(), IOHID_LED_CAPS_LOCK);
}

#[test]
fn test_m146_05_post_hid_event_2x_ballistic_acceleration_and_screen_edge_clamping() {
    let sub = IohidEventSysSubsystem::new();
    sub.set_display_bounds_raw(0, 200, 100).unwrap();

    // Unaccelerated (`abs(dx) <= 4 && abs(dy) <= 4`): 1x scaling -> `(4, 4)`.
    assert_eq!(sub.post_hid_event_raw(NX_MOUSEMOVED, 0, 4, 4, 0), Ok((4, 4)));
    assert_eq!(sub.post_hid_event_raw(NX_MOUSEMOVED, 0, -2, -1, 0), Ok((2, 3)));

    // Clamp against negative origin `(0, 0)` on negative deltas.
    assert_eq!(sub.post_hid_event_raw(NX_MOUSEMOVED, 0, -4, -4, 0), Ok((0, 0)));

    // Ballistic 2x acceleration (`abs(dx) == 5 > 4` -> 2x applied to `(dx, dy)`): `(10, 6)`.
    assert_eq!(sub.post_hid_event_raw(NX_MOUSEMOVED, 0, 5, 3, 0), Ok((10, 6)));

    // Ballistic 2x acceleration (`abs(dy) == 6 > 4` -> `dx=+4`, `dy=-12` clamped at `y=0`): `(14, 0)`.
    assert_eq!(sub.post_hid_event_raw(NX_MOUSEMOVED, 0, 2, -6, 0), Ok((14, 0)));

    // Screen-edge clamp against `(width - 1, height - 1) == (199, 99)`.
    assert_eq!(
        sub.post_hid_event_raw(NX_MOUSEMOVED, 0, 500, 500, 0),
        Ok((199, 99))
    );
    assert_eq!(sub.cursor_position(), (199, 99));
}

#[test]
fn test_m146_06_evglobals_64_slot_fifo_ring_overflow_oldest_drop_and_dequeue() {
    let sub = IohidEventSysSubsystem::new();
    assert_eq!(sub.dequeue_hid_event_raw(), None);
    assert_eq!(sub.events_dequeued_count(), 0);

    // Post `70` sequential `NX_KEYDOWN` events (`0..70`), exceeding `IOHID_RING_CAPACITY` (`64`) by `6`.
    for code in 0..70u16 {
        assert_eq!(sub.post_hid_event_raw(NX_KEYDOWN, code, 1, 0, 0), Ok((u32::from(code) + 1, 0)));
    }
    assert_eq!(sub.queued_events_count(), IOHID_RING_CAPACITY);
    assert_eq!(sub.events_posted_count(), 70);
    assert_eq!(sub.events_dropped_count(), 6);

    // Oldest `6` events (`0..6`) were overwritten; FIFO dequeue must yield `6..70` in exact order.
    for expected_code in 6..70u16 {
        let ev = sub.dequeue_hid_event_raw().unwrap();
        assert_eq!(ev.event_type, NX_KEYDOWN);
        assert_eq!(ev.key_or_btn, expected_code);
        assert_eq!(ev.out_cursor_x, u32::from(expected_code) + 1);
    }
    assert_eq!(sub.queued_events_count(), 0);
    assert_eq!(sub.events_dequeued_count(), 64);
    assert_eq!(sub.dequeue_hid_event_raw(), None);
}

#[test]
fn test_m146_07_ioctl_dev_iohid_post_dequeue_eagain_and_set_bounds() {
    let sub = IohidEventSysSubsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(14670, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(14671, 0, Arc::clone(&vfs), false);

    let user_va = map_user_rw(&user_proc, 0x4800_0000, 4096);
    let root_va = map_user_rw(&root_proc, 0x4800_0000, 4096);

    for cmd in [IOHID_IOC_POST_EVENT, IOHID_IOC_DEQUEUE_EVENT, IOHID_IOC_SET_BOUNDS] {
        assert_eq!(sub.ioctl_dev_iohid(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_iohid(0xDEAD_BEEF, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(
        sub.ioctl_dev_iohid(IOHID_IOC_POST_EVENT, 0xDEAD_0000, &root_proc),
        Err(Errno::Efault)
    );

    // Empty ring `IOHID_IOC_DEQUEUE_EVENT` returns `Eagain`.
    write_user_slice(&user_proc, user_va, &IohidPostEventWire::zeroed().encode());
    assert_eq!(
        sub.ioctl_dev_iohid(IOHID_IOC_DEQUEUE_EVENT, user_va, &user_proc),
        Err(Errno::Eagain)
    );

    // Non-root `IOHID_IOC_SET_BOUNDS` returns `Eperm`; root `< 64` returns `Einval`; root `320x200` succeeds.
    write_user_slice(&user_proc, user_va + 0x40, &IohidBoundsWire::new(320, 200).encode());
    assert_eq!(
        sub.ioctl_dev_iohid(IOHID_IOC_SET_BOUNDS, user_va + 0x40, &user_proc),
        Err(Errno::Eperm)
    );

    write_user_slice(&root_proc, root_va, &IohidBoundsWire::new(32, 200).encode());
    assert_eq!(
        sub.ioctl_dev_iohid(IOHID_IOC_SET_BOUNDS, root_va, &root_proc),
        Err(Errno::Einval)
    );

    write_user_slice(&root_proc, root_va, &IohidBoundsWire::new(320, 200).encode());
    assert_eq!(sub.ioctl_dev_iohid(IOHID_IOC_SET_BOUNDS, root_va, &root_proc), Ok(0));
    assert_eq!(sub.display_bounds(), (320, 200));

    // Post an accelerated mouse move + CapsLock event via `/dev/iohid` and verify cursor write-back.
    let post_req = IohidPostEventWire::new(NX_MOUSEMOVED, 0, 10, 20, IOHID_MOD_CAPS_LOCK);
    write_user_slice(&user_proc, user_va, &post_req.encode());
    assert_eq!(sub.ioctl_dev_iohid(IOHID_IOC_POST_EVENT, user_va, &user_proc), Ok(0));
    let post_out = IohidPostEventWire::decode(&read_user_vec(&user_proc, user_va, 24)).unwrap();
    assert_eq!((post_out.out_cursor_x, post_out.out_cursor_y), (20, 40));
    assert_eq!(sub.led_mask(), IOHID_LED_CAPS_LOCK);

    // Dequeue the synthesized event into a separate buffer and confirm empty ring returns `Eagain`.
    let deq_va = user_va + 0x80;
    write_user_slice(&user_proc, deq_va, &IohidPostEventWire::zeroed().encode());
    assert_eq!(sub.ioctl_dev_iohid(IOHID_IOC_DEQUEUE_EVENT, deq_va, &user_proc), Ok(0));
    let deq_out = IohidPostEventWire::decode(&read_user_vec(&user_proc, deq_va, 24)).unwrap();
    assert_eq!(deq_out, post_out);
    assert_eq!(
        sub.ioctl_dev_iohid(IOHID_IOC_DEQUEUE_EVENT, deq_va, &user_proc),
        Err(Errno::Eagain)
    );
}

#[test]
fn test_m146_08_read_at_poll_readiness_and_on_process_exit() {
    let sub = IohidEventSysSubsystem::new();
    sub.post_hid_event_raw(NX_LMOUSEDOWN, 1, 3, 2, IOHID_MOD_SHIFT)
        .unwrap();

    let expected_line = format!("{}\n", sub.format_summary());
    assert_eq!(sub.poll_readiness(), (expected_line.len(), true));
    assert_eq!(sub.read_at(0, &mut []), Ok(0));

    let mut buf = vec![0u8; 128];
    let n = sub.read_at(0, &mut buf).unwrap();
    assert_eq!(&buf[..n], expected_line.as_bytes());

    let mut slice_buf = [0u8; 6];
    assert_eq!(sub.read_at(14, &mut slice_buf), Ok(6));
    assert_eq!(&slice_buf, &expected_line.as_bytes()[14..20]);
    assert_eq!(sub.read_at(expected_line.len(), &mut buf), Ok(0));

    sub.on_process_exit(14680);
    assert_eq!(sub.queued_events_count(), 1);
    assert_eq!(sub.cursor_position(), (3, 2));
}

#[test]
fn test_m146_09_format_summary_and_telemetry_summary_exact_output() {
    let sub = IohidEventSysSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "queued_events=0 cursor=0x0 modifiers=0x0 leds=0x0 posted=0 dequeued=0"
    );

    sub.post_hid_event_raw(NX_MOUSEMOVED, 0, 10, 5, 0).unwrap();
    sub.post_hid_event_raw(NX_KEYDOWN, 0x04, 0, 0, IOHID_MOD_CAPS_LOCK)
        .unwrap();
    assert!(sub.dequeue_hid_event_raw().is_some());

    let expected =
        "queued_events=1 cursor=20x10 modifiers=0x10000 leds=0x1 posted=2 dequeued=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
