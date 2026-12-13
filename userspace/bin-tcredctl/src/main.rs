#![no_std]
#![no_main]

//! `/usr/bin/tcredctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M117 (`v22.2.0`) Darwin Per-Thread Kauth Identity Override (`#285 settid`,
//! `#286 gettid`, `#311 settid_with_pid`, `#287..#290 setsgroups/getsgroups/setwgroups/getwgroups`),
//! `#327 issetugid` Taint State Machine, & `sysctl [1, 198]` (`kern.thread_cred_ugid_summary`):
//! 1. Verifies `#286 gettid(&mut u, &mut g)` returns `Err(ESRCH = 3)` before override, calls
//!    `#285 settid(501, 20)`, verifies `#286 gettid` reads back `(501, 20)`, and reverts via
//!    `#285 settid(0xFFFF_FFFF, 0xFFFF_FFFF)`.
//! 2. Sets a 16-byte GUID group via `#287 setsgroups(16, guid.as_ptr())` and reads it back via
//!    `#288 getsgroups(&mut len_out, out_guid.as_mut_ptr())`.
//! 3. Verifies `#327 issetugid()` initially returns `0`, performs `#183 seteuid` credential cycle,
//!    queries `sysctl [1, 198]`, prints:
//!    `tcredctl: settid_cycle=OK sgroups_16b=OK issetugid=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr::read_volatile;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SETEUID: u32 = 183;
const SYS_SYSCTL: u32 = 202;
const SYS_SETTID: u32 = 285;
const SYS_GETTID: u32 = 286;
const SYS_SETSGROUPS: u32 = 287;
const SYS_GETSGROUPS: u32 = 288;
const SYS_ISSETUGID: u32 = 327;

const ESRCH_CODE: u64 = 3;

const ASSUMED_UID: u32 = 501;
const ASSUMED_GID: u32 = 20;
const KAUTH_UID_NONE: u64 = 0xFFFF_FFFF;
const KAUTH_GID_NONE: u64 = 0xFFFF_FFFF;

const GUID_WIRE_BYTES: usize = 16;
const SAMPLE_SGROUP_GUID: [u8; GUID_WIRE_BYTES] = [
    0xAB, 0xCD, 0xEF, 0x12, 0x34, 0x56, 0x78, 0x9A,
    0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55,
];

const KERN_THREAD_CRED_UGID_SUMMARY_OID: i32 = 198;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call tcredctl_entry",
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
) -> Result<(u64, u64), u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let mut rdx: u64 = a2;
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") rdx,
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
        Ok((rax, rdx))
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

unsafe fn query_thread_cred_ugid_summary(buf: &mut [u8; 320]) -> Option<&[u8]> {
    let mib: [i32; 2] = [1, KERN_THREAD_CRED_UGID_SUMMARY_OID];
    let mut len: usize = buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        buf.as_mut_ptr() as u64,
        (&mut len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        return None;
    }
    let mut valid_len = len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    Some(&buf[..valid_len])
}

#[no_mangle]
pub unsafe extern "C" fn tcredctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Verify `#286 gettid` returns `Err(ESRCH = 3)` before override, `#285 settid(501, 20)`,
    //    `#286 gettid` reads `(501, 20)`, and revert via `#285 settid(0xFFFF_FFFF, 0xFFFF_FFFF)`.
    let mut u: u32 = 0;
    let mut g: u32 = 0;
    match bsd_syscall6(
        SYS_GETTID,
        (&mut u as *mut u32) as u64,
        (&mut g as *mut u32) as u64,
        0,
        0,
        0,
        0,
    ) {
        Err(ESRCH_CODE) => {}
        _ => {
            write_all(2, b"tcredctl: pre-override gettid did not return ESRCH\n");
            return 1;
        }
    }

    if bsd_syscall6(SYS_SETTID, ASSUMED_UID as u64, ASSUMED_GID as u64, 0, 0, 0, 0).is_err() {
        write_all(2, b"tcredctl: settid(501, 20) failed\n");
        return 2;
    }

    if bsd_syscall6(
        SYS_GETTID,
        (&mut u as *mut u32) as u64,
        (&mut g as *mut u32) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"tcredctl: gettid after settid(501, 20) failed\n");
        return 3;
    }
    if read_volatile(&u) != ASSUMED_UID || read_volatile(&g) != ASSUMED_GID {
        write_all(2, b"tcredctl: gettid credential mismatch\n");
        return 4;
    }

    if bsd_syscall6(SYS_SETTID, KAUTH_UID_NONE, KAUTH_GID_NONE, 0, 0, 0, 0).is_err() {
        write_all(2, b"tcredctl: settid revert (KAUTH_UID_NONE) failed\n");
        return 5;
    }

    // 2. `#287 setsgroups(16, guid.as_ptr())` and `#288 getsgroups(&mut len_out, out_guid.as_mut_ptr())`.
    if bsd_syscall6(
        SYS_SETSGROUPS,
        GUID_WIRE_BYTES as u64,
        SAMPLE_SGROUP_GUID.as_ptr() as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"tcredctl: setsgroups(16) failed\n");
        return 6;
    }

    let mut len_out: u32 = 0;
    let mut out_guid = [0u8; GUID_WIRE_BYTES];
    if bsd_syscall6(
        SYS_GETSGROUPS,
        (&mut len_out as *mut u32) as u64,
        out_guid.as_mut_ptr() as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"tcredctl: getsgroups failed\n");
        return 7;
    }
    if (read_volatile(&len_out) as usize) != GUID_WIRE_BYTES || out_guid != SAMPLE_SGROUP_GUID {
        write_all(2, b"tcredctl: getsgroups 16-byte GUID mismatch\n");
        return 8;
    }

    // Clear thread sgroups cleanly (`setlen = 0`) so active state stays tidy.
    let _ = bsd_syscall6(SYS_SETSGROUPS, 0, 0, 0, 0, 0, 0);

    // 3. Verify `#327 issetugid()` initially returns `0`, run `#183 seteuid(0)`, and re-check `#327 issetugid()`.
    let Ok((init_taint, _)) = bsd_syscall6(SYS_ISSETUGID, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"tcredctl: initial issetugid() failed\n");
        return 9;
    };
    if init_taint != 0 {
        write_all(2, b"tcredctl: initial issetugid() was non-zero\n");
        return 10;
    }

    if bsd_syscall6(SYS_SETEUID, 0, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"tcredctl: seteuid(0) failed\n");
        return 11;
    }

    let Ok((post_taint, _)) = bsd_syscall6(SYS_ISSETUGID, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"tcredctl: post-seteuid issetugid() failed\n");
        return 12;
    };
    if post_taint > 1 {
        write_all(2, b"tcredctl: invalid issetugid() return value\n");
        return 13;
    }

    // 4. Query `sysctl [1, 198]` (`kern.thread_cred_ugid_summary`) and print status line.
    let mut sum_buf = [0u8; 320];
    let Some(summary) = query_thread_cred_ugid_summary(&mut sum_buf) else {
        write_all(2, b"tcredctl: sysctl [1, 198] query failed\n");
        return 14;
    };
    if parse_kv_u64(summary, b"settid_calls=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"gettid_calls=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"group_ops=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"issetugid_calls=").unwrap_or(0) < 2
    {
        write_all(2, b"tcredctl: unexpected thread_cred_ugid_summary counters\n");
        return 15;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"tcredctl: settid_cycle=OK sgroups_16b=OK issetugid=OK ",
    );
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
