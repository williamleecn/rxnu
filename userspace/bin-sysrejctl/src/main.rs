#![no_std]
#![no_main]

//! `/usr/bin/sysrejctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M82 (`v15.2.0`) macOS 15 Sequoia Per-Process Syscall Rejection Bitmask Sandbox Filter
//! (`#547 debug_syscall_reject` & `#548 sys_debug_syscall_reject_config`), `EXC_GUARD`
//! (`GUARD_TYPE_REJECTED_SC = 0x6`), and `sysctl kern.syscall_reject_summary` (`[1, 163]`):
//! 1. `#548 sys_debug_syscall_reject_config(39, 0, SYSCALL_REJECT_CFG_NONFATAL_EPERM)` denying `#39 getppid`.
//! 2. `#39 getppid` trap verification (`Err(EPERM = 1)`).
//! 3. `#547 debug_syscall_reject(SYSCALL_REJECT_ALLOW_BIT | 39)` live allow-override + `#39 getppid` (`>= 1`).
//! 4. `#548 sys_debug_syscall_reject_config(0, 0, SYSCALL_REJECT_CFG_RESET)` mask cleanup.
//! 5. `sysctl [1, 163]` verification (`rejected_sc >= 1`, `last_exc == 0xc000000000000027`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_GETPPID: u32 = 39;
const SYS_SYSCTL: u32 = 202;
const SYS_DEBUG_SYSCALL_REJECT: u32 = 547;
const SYS_DEBUG_SYSCALL_REJECT_CONFIG: u32 = 548;

const KERN_SYSCALL_REJECT_SUMMARY_OID: i32 = 163;

const EPERM: u64 = 1;

const SYSCALL_REJECT_ALLOW_BIT: u16 = 0x8000;
const SYSCALL_REJECT_CFG_NONFATAL_EPERM: u64 = 0x1;
const SYSCALL_REJECT_CFG_RESET: u64 = 0x4;

const EXPECTED_GETPPID_EXC_CODE: u64 = (0x6u64 << 61) | (SYS_GETPPID as u64);

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call sysrejctl_entry",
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
                let nibble = if b.is_ascii_digit() {
                    (b - b'0') as u64
                } else if (b'a'..=b'f').contains(&b) {
                    (b - b'a' + 10) as u64
                } else if (b'A'..=b'F').contains(&b) {
                    (b - b'A' + 10) as u64
                } else {
                    break;
                };
                acc = (acc << 4) | nibble;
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
pub unsafe extern "C" fn sysrejctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Configure per-process rejection of `#39 getppid` in non-fatal `EPERM` + `EXC_GUARD` mode
    if bsd_syscall6(
        SYS_DEBUG_SYSCALL_REJECT_CONFIG,
        SYS_GETPPID as u64,
        0,
        SYSCALL_REJECT_CFG_NONFATAL_EPERM,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sysrejctl: sys_debug_syscall_reject_config(deny getppid) failed\n");
        return 1;
    }

    // 2. Verify `#39 getppid` is rejected with `EPERM (1)`
    if bsd_syscall6(SYS_GETPPID, 0, 0, 0, 0, 0, 0) != Err(EPERM) {
        write_all(2, b"sysrejctl: rejected getppid did not return EPERM\n");
        return 2;
    }

    // 3. Re-allow `#39 getppid` via `#547 debug_syscall_reject` (`ALLOW_BIT | 39`)
    let allow_selector: u64 = ((SYSCALL_REJECT_ALLOW_BIT as u32) | SYS_GETPPID) as u64;
    if bsd_syscall6(SYS_DEBUG_SYSCALL_REJECT, allow_selector, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"sysrejctl: debug_syscall_reject(allow getppid) failed\n");
        return 3;
    }

    // 4. Verify `#39 getppid` now succeeds (`ppid >= 1`)
    let Ok((ppid, _)) = bsd_syscall6(SYS_GETPPID, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"sysrejctl: re-allowed getppid failed\n");
        return 4;
    };
    if ppid < 1 {
        write_all(2, b"sysrejctl: re-allowed getppid returned invalid ppid\n");
        return 5;
    }

    // 5. Reset the calling process's syscall rejection mask (`SYSCALL_REJECT_CFG_RESET = 0x4`)
    if bsd_syscall6(
        SYS_DEBUG_SYSCALL_REJECT_CONFIG,
        0,
        0,
        SYSCALL_REJECT_CFG_RESET,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sysrejctl: sys_debug_syscall_reject_config(reset) failed\n");
        return 6;
    }

    // 6. Query `sysctl kern.syscall_reject_summary` (`[1, 163]`) and verify `EXC_GUARD` telemetry
    let mib: [i32; 2] = [1, KERN_SYSCALL_REJECT_SUMMARY_OID];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sysrejctl: sysctl [1, 163] failed\n");
        return 7;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"rejected_sc=").unwrap_or(0) < 1
        || parse_kv_hex_u64(summary, b"last_exc=0x") != Some(EXPECTED_GETPPID_EXC_CODE)
    {
        write_all(2, b"sysrejctl: unexpected syscall_reject_summary telemetry\n");
        return 8;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"sysrejctl: reject_getppid=EPERM allow_override=OK ",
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
