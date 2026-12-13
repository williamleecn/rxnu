#![no_std]
#![no_main]

//! `/usr/bin/iohidctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `IOHIDSystem` / `IOHIDEventSystem` Unified Input Synthesis Bus (`/dev/iohid`) Verification
//! Utility (Stage M146, `v28.1.0`):
//! 1. Opens `/dev/iohid` (`O_RDWR = 2`) and configures `1920x1080` display cursor clamp bounds
//!    via `IOHID_IOC_SET_BOUNDS` (`0x8008_4803`).
//! 2. Posts an `NX_KEYDOWN` (`10`) event with `IOHID_MOD_CAPS_LOCK` (`1 << 16`) and an
//!    `NX_MOUSEMOVED` (`5`) event with `(dx = 20, dy = 15)` (2x ballistic acceleration -> `+40, +30`)
//!    via `IOHID_IOC_POST_EVENT` (`0xC018_4801`).
//! 3. Dequeues both synthesized events via `IOHID_IOC_DEQUEUE_EVENT` (`0xC018_4802`) and closes `fd`.
//! 4. Queries `sysctl [1, 227]` (`kern.iohid_event_sys_summary`), prints:
//!    `iohidctl: evglobals_ring=OK cursor_clamp=OK <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_IOHID_EVENT_SYS_SUMMARY_OID: i32 = 227;

const DEV_IOHID_CSTR: &[u8] = b"/dev/iohid\0";

const NX_MOUSEMOVED: u32 = 5;
const NX_KEYDOWN: u32 = 10;
const IOHID_MOD_CAPS_LOCK: u32 = 1 << 16;
const IOHID_KEYCODE_CAPS_LOCK: u16 = 0x39;

const IOHID_TARGET_WIDTH: u32 = 1920;
const IOHID_TARGET_HEIGHT: u32 = 1080;
const IOHID_TEST_DX: i16 = 20;
const IOHID_TEST_DY: i16 = 15;

const IOHID_IOC_POST_EVENT: u64 = 0xC018_4801;
const IOHID_IOC_DEQUEUE_EVENT: u64 = 0xC018_4802;
const IOHID_IOC_SET_BOUNDS: u64 = 0x8008_4803;

const IOHID_POST_EVENT_WIRE_LEN: usize = 24;
const IOHID_BOUNDS_WIRE_LEN: usize = 8;

fn encode_bounds_wire(width: u32, height: u32) -> [u8; IOHID_BOUNDS_WIRE_LEN] {
    let mut out = [0u8; IOHID_BOUNDS_WIRE_LEN];
    out[0..4].copy_from_slice(&width.to_le_bytes());
    out[4..8].copy_from_slice(&height.to_le_bytes());
    out
}

fn encode_post_event_wire(
    event_type: u32,
    key_or_btn: u16,
    dx: i16,
    dy: i16,
    modifiers: u32,
) -> [u8; IOHID_POST_EVENT_WIRE_LEN] {
    let mut out = [0u8; IOHID_POST_EVENT_WIRE_LEN];
    out[0..4].copy_from_slice(&event_type.to_le_bytes());
    out[4..6].copy_from_slice(&key_or_btn.to_le_bytes());
    out[6..8].copy_from_slice(&dx.to_le_bytes());
    out[8..10].copy_from_slice(&dy.to_le_bytes());
    out[12..16].copy_from_slice(&modifiers.to_le_bytes());
    out
}

fn decode_event_out(raw: &[u8; IOHID_POST_EVENT_WIRE_LEN]) -> (u32, u32, u32, u32) {
    let event_type = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let modifiers = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let cursor_x = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let cursor_y = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
    (event_type, modifiers, cursor_x, cursor_y)
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call iohidctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok(rax)
    }
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
    let mut valid_len = reported_len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let mut nul_pos = 0usize;
    while nul_pos < valid_len {
        if buf[nul_pos] == 0 {
            return &buf[..nul_pos];
        }
        nul_pos += 1;
    }
    &buf[..valid_len]
}

fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + key.len()] == key {
            let mut j = i + key.len();
            let mut acc = 0u64;
            let mut any = false;
            while j < haystack.len() && haystack[j].is_ascii_digit() {
                acc = acc
                    .saturating_mul(10)
                    .saturating_add((haystack[j] - b'0') as u64);
                any = true;
                j += 1;
            }
            return if any { Some(acc) } else { None };
        }
        i += 1;
    }
    None
}

#[no_mangle]
pub unsafe extern "C" fn iohidctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/iohid (O_RDWR = 2).
    let fd = match bsd_syscall6(SYS_OPEN, DEV_IOHID_CSTR.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"iohidctl: open /dev/iohid failed\n");
            return 1;
        }
    };

    // 2. Configure 1920x1080 display cursor clamp bounds via IOHID_IOC_SET_BOUNDS.
    let mut bounds_wire = encode_bounds_wire(IOHID_TARGET_WIDTH, IOHID_TARGET_HEIGHT);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOHID_IOC_SET_BOUNDS,
        bounds_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iohidctl: IOHID_IOC_SET_BOUNDS 1920x1080 failed\n");
        return 2;
    }

    // 3. Post NX_KEYDOWN (IOHID_MOD_CAPS_LOCK) via IOHID_IOC_POST_EVENT.
    let mut key_wire = encode_post_event_wire(
        NX_KEYDOWN,
        IOHID_KEYCODE_CAPS_LOCK,
        0,
        0,
        IOHID_MOD_CAPS_LOCK,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOHID_IOC_POST_EVENT,
        key_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iohidctl: IOHID_IOC_POST_EVENT NX_KEYDOWN failed\n");
        return 3;
    }
    let (_, _, base_cx, base_cy) = decode_event_out(&key_wire);

    // 4. Post NX_MOUSEMOVED (dx = 20, dy = 15) with 2x pointer acceleration (+40, +30).
    let mut move_wire = encode_post_event_wire(
        NX_MOUSEMOVED,
        0,
        IOHID_TEST_DX,
        IOHID_TEST_DY,
        IOHID_MOD_CAPS_LOCK,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOHID_IOC_POST_EVENT,
        move_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iohidctl: IOHID_IOC_POST_EVENT NX_MOUSEMOVED failed\n");
        return 4;
    }
    let (_, _, moved_cx, moved_cy) = decode_event_out(&move_wire);
    let expected_cx = base_cx.saturating_add(40).min(IOHID_TARGET_WIDTH - 1);
    let expected_cy = base_cy.saturating_add(30).min(IOHID_TARGET_HEIGHT - 1);
    if moved_cx != expected_cx || moved_cy != expected_cy {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iohidctl: unexpected accelerated cursor coordinates\n");
        return 5;
    }

    // 5. Dequeue both events from the EvGlobals FIFO ring via IOHID_IOC_DEQUEUE_EVENT.
    let mut deq1 = [0u8; IOHID_POST_EVENT_WIRE_LEN];
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOHID_IOC_DEQUEUE_EVENT,
        deq1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iohidctl: first IOHID_IOC_DEQUEUE_EVENT failed\n");
        return 6;
    }
    let (deq1_type, deq1_mods, deq1_cx, deq1_cy) = decode_event_out(&deq1);
    if deq1_type == 0
        || (deq1_mods & IOHID_MOD_CAPS_LOCK) == 0 && deq1_type == NX_KEYDOWN
        || deq1_cx >= IOHID_TARGET_WIDTH
        || deq1_cy >= IOHID_TARGET_HEIGHT
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iohidctl: unexpected first dequeued HID event\n");
        return 7;
    }

    let mut deq2 = [0u8; IOHID_POST_EVENT_WIRE_LEN];
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOHID_IOC_DEQUEUE_EVENT,
        deq2.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iohidctl: second IOHID_IOC_DEQUEUE_EVENT failed\n");
        return 8;
    }
    let (deq2_type, _, deq2_cx, deq2_cy) = decode_event_out(&deq2);
    if deq2_type == 0 || deq2_cx >= IOHID_TARGET_WIDTH || deq2_cy >= IOHID_TARGET_HEIGHT {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"iohidctl: unexpected second dequeued HID event\n");
        return 9;
    }

    // 6. Close /dev/iohid fd.
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"iohidctl: close /dev/iohid failed\n");
        return 10;
    }

    // 7. Query sysctl [1, 227] (kern.iohid_event_sys_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_IOHID_EVENT_SYS_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"iohidctl: sysctl kern.iohid_event_sys_summary [1, 227] failed\n");
        return 11;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"posted=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"dequeued=").unwrap_or(0) < 2
    {
        write_all(2, b"iohidctl: unexpected iohid_event_sys_summary telemetry\n");
        return 12;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"iohidctl: evglobals_ring=OK cursor_clamp=OK ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_all(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
