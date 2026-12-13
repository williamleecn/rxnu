#![no_std]
#![no_main]

//! `/usr/bin/machreplyctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Strict Reply-Port Defense (`IKOT_SPECIAL_REPLY`, `MPG_FLAGS_STRICT_REPLY` `EXC_GUARD`) &
//! XPC `MACH_SEND_SYNC_OVERRIDE` Turnstile QoS Priority Inheritance (`/dev/machreply`)
//! Verification Utility (Stage M156, `v30.1.0`):
//! 1. Opens `/dev/machreply` (`O_RDWR = 2`).
//! 2. Allocates a special reply port (`client_qos = 33`, `server_qos = 21`) via
//!    `MREPLY_IOC_ALLOC_SPECIAL` (`0xC018_5201`), verifying `out_boosted_qos == 33`.
//! 3. Redeems the special reply port with matching `guard_context` via
//!    `MREPLY_IOC_REDEEM_REPLY` (`0xC018_5202`), verifying `out_restored_qos == 21`.
//! 4. Allocates a second special reply port and verifies redeeming with a mismatched
//!    `supplied_context` fails with `EPERM` (`1`) and invalidates the port.
//! 5. Closes `fd`, queries `sysctl [1, 237]` (`kern.mach_reply_sync_summary`), prints:
//!    `machreplyctl: special_reply=OK sync_override=OK strict_guard=EPERM <summary> status=OK\n`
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
const EPERM: u64 = 1;

const CTL_KERN: i32 = 1;
const KERN_MACH_REPLY_SYNC_SUMMARY_OID: i32 = 237;

const DEV_MACHREPLY_CSTR: &[u8] = b"/dev/machreply\0";

const MPG_FLAGS_STRICT_REPLY: u16 = 0x0002;
const QOS_CLASS_DEFAULT_RAW: u8 = 21;
const QOS_CLASS_USER_INTERACTIVE_RAW: u8 = 33;
const SPECIAL_REPLY_PORT_BASE: u32 = 0x7101;

const MREPLY_IOC_ALLOC_SPECIAL: u64 = 0xC018_5201;
const MREPLY_IOC_REDEEM_REPLY: u64 = 0xC018_5202;
const MACH_REPLY_WIRE_LEN: usize = 24;

const GUARD_CONTEXT_1: u64 = 0x7101_CAFE_BEEF_0001;
const GUARD_CONTEXT_2: u64 = 0x7101_CAFE_BEEF_0002;
const FORGED_CONTEXT: u64 = 0xDEAD_BEEF_BAD0_C0DE;

fn encode_special_reply_wire(
    thread_id: u32,
    client_qos: u8,
    server_qos: u8,
    flags: u16,
    guard_context: u64,
) -> [u8; MACH_REPLY_WIRE_LEN] {
    let mut out = [0u8; MACH_REPLY_WIRE_LEN];
    out[0..4].copy_from_slice(&thread_id.to_le_bytes());
    out[4] = client_qos;
    out[5] = server_qos;
    out[6..8].copy_from_slice(&flags.to_le_bytes());
    out[8..16].copy_from_slice(&guard_context.to_le_bytes());
    out
}

fn decode_alloc_outputs(raw: &[u8; MACH_REPLY_WIRE_LEN]) -> (u32, u32) {
    let reply_port = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let boosted_qos = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
    (reply_port, boosted_qos)
}

fn encode_redeem_wire(
    reply_port: u32,
    sender_pid: u32,
    supplied_context: u64,
) -> [u8; MACH_REPLY_WIRE_LEN] {
    let mut out = [0u8; MACH_REPLY_WIRE_LEN];
    out[0..4].copy_from_slice(&reply_port.to_le_bytes());
    out[4..8].copy_from_slice(&sender_pid.to_le_bytes());
    out[16..24].copy_from_slice(&supplied_context.to_le_bytes());
    out
}

fn decode_restored_qos(raw: &[u8; MACH_REPLY_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machreplyctl_entry",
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
pub unsafe extern "C" fn machreplyctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machreply (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_MACHREPLY_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"machreplyctl: open /dev/machreply failed\n");
            return 1;
        }
    };

    // 2. Allocate special reply port #1 (client_qos = 33, server_qos = 21) -> boosted_qos == 33.
    let mut alloc1 = encode_special_reply_wire(
        1,
        QOS_CLASS_USER_INTERACTIVE_RAW,
        QOS_CLASS_DEFAULT_RAW,
        MPG_FLAGS_STRICT_REPLY,
        GUARD_CONTEXT_1,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MREPLY_IOC_ALLOC_SPECIAL,
        alloc1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machreplyctl: MREPLY_IOC_ALLOC_SPECIAL #1 failed\n");
        return 2;
    }
    let (reply_port1, boosted_qos1) = decode_alloc_outputs(&alloc1);
    if reply_port1 < SPECIAL_REPLY_PORT_BASE || boosted_qos1 != QOS_CLASS_USER_INTERACTIVE_RAW as u32
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machreplyctl: unexpected special reply port or boosted_qos\n");
        return 3;
    }

    // 3. Redeem special reply port #1 with matching guard_context -> out_restored_qos == 21.
    let mut redeem1 = encode_redeem_wire(reply_port1, 1, GUARD_CONTEXT_1);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MREPLY_IOC_REDEEM_REPLY,
        redeem1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machreplyctl: MREPLY_IOC_REDEEM_REPLY valid redeem failed\n");
        return 4;
    }
    if decode_restored_qos(&redeem1) != QOS_CLASS_DEFAULT_RAW as u32 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machreplyctl: unexpected out_restored_qos\n");
        return 5;
    }

    // 4. Allocate special reply port #2 and verify forged supplied_context fails with EPERM (1).
    let mut alloc2 = encode_special_reply_wire(
        2,
        QOS_CLASS_USER_INTERACTIVE_RAW,
        QOS_CLASS_DEFAULT_RAW,
        MPG_FLAGS_STRICT_REPLY,
        GUARD_CONTEXT_2,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MREPLY_IOC_ALLOC_SPECIAL,
        alloc2.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machreplyctl: MREPLY_IOC_ALLOC_SPECIAL #2 failed\n");
        return 6;
    }
    let (reply_port2, _) = decode_alloc_outputs(&alloc2);
    let mut redeem2 = encode_redeem_wire(reply_port2, 1, FORGED_CONTEXT);
    match bsd_syscall6(
        SYS_IOCTL,
        fd,
        MREPLY_IOC_REDEEM_REPLY,
        redeem2.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) {
        Err(errno) if errno == EPERM => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"machreplyctl: strict guard violation did not return EPERM\n");
            return 7;
        }
    }

    // 5. Close /dev/machreply fd.
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"machreplyctl: close /dev/machreply failed\n");
        return 8;
    }

    // 6. Query sysctl [1, 237] (kern.mach_reply_sync_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_MACH_REPLY_SYNC_SUMMARY_OID];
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
        write_all(2, b"machreplyctl: sysctl kern.mach_reply_sync_summary [1, 237] failed\n");
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"allocated=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"redeemed=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"sync_overrides=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"guard_violations=").unwrap_or(0) < 1
    {
        write_all(2, b"machreplyctl: unexpected mach_reply_sync_summary telemetry\n");
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machreplyctl: special_reply=OK sync_override=OK strict_guard=EPERM ",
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
