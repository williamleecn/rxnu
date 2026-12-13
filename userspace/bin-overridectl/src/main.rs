#![no_std]
#![no_main]

//! `/usr/bin/overridectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M93 (`v17.3.0`) Darwin `#454 system_override` (`xnu/bsd/sys/system_override.h`),
//! `#455 vfs_purge`, `#446 proc_rlimit_control`, `#450 socket_delegate`, & `sysctl [1, 174]`:
//! 1. Enables `#454 system_override(5_000_000_000, 0x3)` (`IO_THROTTLE | CPU_THROTTLE`), queries
//!    `sysctl [1, 174]` verifying `active_mask=0x3`, then disables `#454(0, 0)`.
//! 2. Invokes `#455 vfs_purge()`, `#446 proc_rlimit_control(-1, 2, &[80u32, 15u32])` (`80%` CPU
//!    usage monitor), and `#450 socket_delegate(AF_INET=2, SOCK_DGRAM=2, 0, 1)` verifying `fd >= 3`
//!    and closing the delegated socket descriptor.
//! 3. Queries `sysctl [1, 174]` (`kern.sys_override_summary`), prints status line, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_CLOSE: u32 = 6;
const SYS_SYSCTL: u32 = 202;
const SYS_PROC_RLIMIT_CONTROL: u32 = 446;
const SYS_SOCKET_DELEGATE: u32 = 450;
const SYS_SYSTEM_OVERRIDE: u32 = 454;
const SYS_VFS_PURGE: u32 = 455;

const SYS_OVERRIDE_DISABLE: u64 = 0;
const SYS_OVERRIDE_IO_CPU_MASK: u64 = 0x3;
const SYS_OVERRIDE_TIMEOUT_5S_NS: u64 = 5_000_000_000;

const RLIMIT_CPU_USAGE_MONITOR: u64 = 0x2;

const AF_INET: u64 = 2;
const SOCK_DGRAM: u64 = 2;
const DELEGATE_TARGET_EPID: u64 = 1;

const KERN_SYS_OVERRIDE_SUMMARY_OID: i32 = 174;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call overridectl_entry",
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

fn parse_kv_hex_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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
            while j < haystack.len() {
                let b = haystack[j];
                let digit = if b.is_ascii_digit() {
                    (b - b'0') as u64
                } else if (b'a'..=b'f').contains(&b) {
                    (b - b'a' + 10) as u64
                } else if (b'A'..=b'F').contains(&b) {
                    (b - b'A' + 10) as u64
                } else {
                    break;
                };
                acc = acc.saturating_mul(16).saturating_add(digit);
                any = true;
                j += 1;
            }
            return if any { Some(acc) } else { None };
        }
        i += 1;
    }
    None
}

unsafe fn query_override_summary(buf: &mut [u8; 320]) -> Option<&[u8]> {
    let mib: [i32; 2] = [1, KERN_SYS_OVERRIDE_SUMMARY_OID];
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
pub unsafe extern "C" fn overridectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Enable `#454 system_override(5_000_000_000, 0x3)` (`IO_THROTTLE | CPU_THROTTLE`)
    if bsd_syscall6(
        SYS_SYSTEM_OVERRIDE,
        SYS_OVERRIDE_TIMEOUT_5S_NS,
        SYS_OVERRIDE_IO_CPU_MASK,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"overridectl: system_override enable failed\n");
        return 1;
    }

    let mut active_buf = [0u8; 320];
    let Some(active_sum) = query_override_summary(&mut active_buf) else {
        write_all(2, b"overridectl: sysctl [1, 174] active query failed\n");
        return 2;
    };
    if parse_kv_hex_u64(active_sum, b"active_mask=0x") != Some(SYS_OVERRIDE_IO_CPU_MASK) {
        write_all(2, b"overridectl: active_mask=0x3 verification failed\n");
        return 3;
    }

    // Disable `#454 system_override(0, 0)`
    if bsd_syscall6(
        SYS_SYSTEM_OVERRIDE,
        0,
        SYS_OVERRIDE_DISABLE,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"overridectl: system_override disable failed\n");
        return 4;
    }

    // 2. `#455 vfs_purge()`
    if bsd_syscall6(SYS_VFS_PURGE, 0, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"overridectl: vfs_purge failed\n");
        return 5;
    }

    // 3. `#446 proc_rlimit_control(-1, 2, &[80u32, 15u32])` (`80%` CPU monitor)
    let cpu_monitor_cfg: [u32; 2] = [80, 15];
    if bsd_syscall6(
        SYS_PROC_RLIMIT_CONTROL,
        (-1i64) as u64,
        RLIMIT_CPU_USAGE_MONITOR,
        cpu_monitor_cfg.as_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"overridectl: proc_rlimit_control failed\n");
        return 6;
    }

    // 4. `#450 socket_delegate(AF_INET=2, SOCK_DGRAM=2, 0, 1)` -> verify `fd >= 3` & close
    let Ok((delegated_fd, _)) = bsd_syscall6(
        SYS_SOCKET_DELEGATE,
        AF_INET,
        SOCK_DGRAM,
        0,
        DELEGATE_TARGET_EPID,
        0,
        0,
    ) else {
        write_all(2, b"overridectl: socket_delegate failed\n");
        return 7;
    };
    if (delegated_fd as i64) < 3 {
        write_all(2, b"overridectl: socket_delegate returned invalid fd < 3\n");
        return 8;
    }
    if bsd_syscall6(SYS_CLOSE, delegated_fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"overridectl: close(delegated_fd) failed\n");
        return 9;
    }

    // 5. Query `sysctl [1, 174]` (`kern.sys_override_summary`) and verify telemetry
    let mut sum_buf = [0u8; 320];
    let Some(summary) = query_override_summary(&mut sum_buf) else {
        write_all(2, b"overridectl: sysctl [1, 174] final query failed\n");
        return 10;
    };
    if parse_kv_hex_u64(summary, b"active_mask=0x") != Some(SYS_OVERRIDE_DISABLE)
        || parse_kv_u64(summary, b"override_calls=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"vfs_purges=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"rlimit_ctls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"delegated_socks=").unwrap_or(0) < 1
    {
        write_all(2, b"overridectl: unexpected sys_override_summary telemetry\n");
        return 11;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"overridectl: throttle_mask=0x3 vfs_purge=OK delegated_fd=OK ",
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
