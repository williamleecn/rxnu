#![no_std]
#![no_main]

//! `/usr/bin/adjtimectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M111 (`v21.1.0`) Monotonic Clock Slew & Atomic Signal
//! Mask Suspension (`#140 adjtime`, `#111 sigsuspend`, & `sysctl [1, 192]`):
//! 1. Invokes `#140 adjtime(&{0, 2500}, &mut old0)`, queries `#140 adjtime(0, &mut old1)`
//!    verifying `0 < old1.tv_usec <= 2500`, and resets `#140 adjtime(&{0, 0}, 0)`.
//! 2. Blocks `SIGUSR1 (30)` via `#48 sigprocmask`, posts `SIGUSR1` to self via `#37 kill`,
//!    calls `#111 sigsuspend(0)` verifying `Err(EINTR = 4)`, and restores the original mask.
//! 3. Queries `sysctl [1, 192]` (`kern.adjtime_sigsuspend_summary`), prints
//!    `adjtimectl: slew_readback=OK sigsuspend=EINTR <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_GETPID: u32 = 20;
const SYS_KILL: u32 = 37;
const SYS_SIGPROCMASK: u32 = 48;
const SYS_SIGSUSPEND: u32 = 111;
const SYS_ADJTIME: u32 = 140;
const SYS_SYSCTL: u32 = 202;

const EINTR: u64 = 4;

const SIG_BLOCK: u64 = 1;
const SIG_SETMASK: u64 = 3;
const SIGUSR1: u32 = 20; // SIGCHLD (default disposition Ignore -> clean EINTR wakeup)

const TEST_SLEW_DELTA_US: i64 = 2500;
const KERN_ADJTIME_SIGSUSPEND_SUMMARY_OID: i32 = 192;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timeval64 {
    tv_sec: i64,
    tv_usec: i64,
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call adjtimectl_entry",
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

fn parse_kv_i64(haystack: &[u8], key: &[u8]) -> Option<i64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + key.len()] == key {
            let mut j = i + key.len();
            let mut neg = false;
            if j < haystack.len() && haystack[j] == b'-' {
                neg = true;
                j += 1;
            }
            let mut acc = 0i64;
            let mut any = false;
            while j < haystack.len() && haystack[j].is_ascii_digit() {
                acc = acc
                    .saturating_mul(10)
                    .saturating_add((haystack[j] - b'0') as i64);
                any = true;
                j += 1;
            }
            if !any {
                return None;
            }
            return Some(if neg { -acc } else { acc });
        }
        i += 1;
    }
    None
}

unsafe fn query_adjtime_sigsuspend_summary(buf: &mut [u8; 320]) -> Option<&[u8]> {
    let mib: [i32; 2] = [1, KERN_ADJTIME_SIGSUSPEND_SUMMARY_OID];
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
pub unsafe extern "C" fn adjtimectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. `#140 adjtime(&delta_2500us, &mut old0)`, readback `#140 adjtime(0, &mut old1)`, then reset
    let delta_2500 = Timeval64 {
        tv_sec: 0,
        tv_usec: TEST_SLEW_DELTA_US,
    };
    let mut old0 = Timeval64::default();
    if !matches!(
        bsd_syscall6(
            SYS_ADJTIME,
            (&delta_2500 as *const Timeval64) as u64,
            (&mut old0 as *mut Timeval64) as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"adjtimectl: #140 adjtime(+2500us) failed\n");
        return 1;
    }

    let mut old1 = Timeval64 {
        tv_sec: -1,
        tv_usec: -1,
    };
    if !matches!(
        bsd_syscall6(
            SYS_ADJTIME,
            0,
            (&mut old1 as *mut Timeval64) as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"adjtimectl: #140 adjtime(NULL, &old1) query failed\n");
        return 2;
    }
    if old1.tv_sec != 0 || old1.tv_usec <= 0 || old1.tv_usec > TEST_SLEW_DELTA_US {
        write_all(2, b"adjtimectl: unexpected residual slew readback\n");
        return 3;
    }

    let zero_tv = Timeval64 {
        tv_sec: 0,
        tv_usec: 0,
    };
    if !matches!(
        bsd_syscall6(
            SYS_ADJTIME,
            (&zero_tv as *const Timeval64) as u64,
            0,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"adjtimectl: #140 adjtime(zero) reset failed\n");
        return 4;
    }

    // 2. Block `SIGUSR1 (30)`, post `SIGUSR1` to self, verify `#111 sigsuspend(0)` -> `Err(EINTR)`, restore mask
    let usr1_bit: u32 = 1u32 << (SIGUSR1 - 1);
    let mut saved_mask: u32 = 0;
    if !matches!(
        bsd_syscall6(
            SYS_SIGPROCMASK,
            SIG_BLOCK,
            (&usr1_bit as *const u32) as u64,
            (&mut saved_mask as *mut u32) as u64,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"adjtimectl: #48 sigprocmask(SIG_BLOCK) failed\n");
        return 5;
    }

    let Ok((my_pid, _)) = bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"adjtimectl: #20 getpid failed\n");
        return 6;
    };
    if !matches!(
        bsd_syscall6(SYS_KILL, my_pid, SIGUSR1 as u64, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(
            SYS_SIGPROCMASK,
            SIG_SETMASK,
            (&saved_mask as *const u32) as u64,
            0,
            0,
            0,
            0,
        );
        write_all(2, b"adjtimectl: #37 kill(self, SIGUSR1) failed\n");
        return 7;
    }

    if !matches!(
        bsd_syscall6(SYS_SIGSUSPEND, 0, 0, 0, 0, 0, 0),
        Err(EINTR)
    ) {
        let _ = bsd_syscall6(
            SYS_SIGPROCMASK,
            SIG_SETMASK,
            (&saved_mask as *const u32) as u64,
            0,
            0,
            0,
            0,
        );
        write_all(2, b"adjtimectl: #111 sigsuspend(0) did not return EINTR\n");
        return 8;
    }

    if !matches!(
        bsd_syscall6(
            SYS_SIGPROCMASK,
            SIG_SETMASK,
            (&saved_mask as *const u32) as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"adjtimectl: #48 sigprocmask(SIG_SETMASK) restore failed\n");
        return 9;
    }

    // 3. Query `sysctl [1, 192]` (`kern.adjtime_sigsuspend_summary`) & print verification line
    let mut sum_buf = [0u8; 320];
    let Some(summary) = query_adjtime_sigsuspend_summary(&mut sum_buf) else {
        write_all(2, b"adjtimectl: sysctl [1, 192] query failed\n");
        return 10;
    };
    if parse_kv_u64(summary, b"settime_calls=").is_none()
        || parse_kv_u64(summary, b"adjtime_calls=").unwrap_or(0) < 3
        || parse_kv_i64(summary, b"pending_slew_us=").is_none()
        || parse_kv_i64(summary, b"wall_offset_us=").is_none()
        || parse_kv_u64(summary, b"sigsuspend_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"sigsuspend_wakeups=").unwrap_or(0) < 1
    {
        write_all(2, b"adjtimectl: unexpected adjtime_sigsuspend_summary telemetry\n");
        return 11;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"adjtimectl: slew_readback=OK sigsuspend=EINTR ",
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
