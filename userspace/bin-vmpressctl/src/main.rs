#![no_std]
#![no_main]

//! `/usr/bin/vmpressctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M103 (`v19.3.0`) Virtual Memory Residency &
//! Fork-Inheritance Governance (`#250 minherit`, `#296 vm_pressure_monitor`,
//! `#324 mlockall`, `#325 munlockall`, & `sysctl [1, 184]`):
//! 1. Invokes `#250 minherit(0x1000_0000, 4096, VM_INHERIT_NONE)` verifying `0`, and misaligned
//!    `#250 minherit(0x1003, 4096, 2)` verifying `EINVAL (22)`.
//! 2. Invokes `#324 mlockall(MCL_CURRENT)` verifying `0` and live `mlockall_procs >= 1` /
//!    `wired_pages >= 1`, followed by `#325 munlockall(0)` verifying `0`.
//! 3. Invokes `#296 vm_pressure_monitor(0, 10, &mut reclaimed)` verifying return level `>= 0`
//!    and valid out-pointer write.
//! 4. Reads `sysctl [1, 184]` (`kern.vm_pressure_inherit_summary`), prints
//!    `vmpressctl: minherit=OK mlockall=OK pressure_lvl=<lvl> <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;
const SYS_MINHERIT: u32 = 250;
const SYS_VM_PRESSURE_MONITOR: u32 = 296;
const SYS_MLOCKALL: u32 = 324;
const SYS_MUNLOCKALL: u32 = 325;

const EINVAL: u64 = 22;

const VM_INHERIT_NONE: u64 = 2;
const MCL_CURRENT: u64 = 0x0001;
const VM_PAGE_SIZE: u64 = 4096;
const TEST_MINHERIT_VA: u64 = 0x1000_0000;
const TEST_MISALIGNED_VA: u64 = 0x1003;
const TEST_MONITOR_WINDOW_SECS: u64 = 10;
const KERN_VM_PRESSURE_INHERIT_SUMMARY_OID: i32 = 184;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vmpressctl_entry",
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

fn append_u64(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    if val == 0 {
        append_bytes(buf, pos, b"0");
        return;
    }
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    while val > 0 {
        digits[n] = b'0' + (val % 10) as u8;
        val /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        append_bytes(buf, pos, &digits[n..n + 1]);
    }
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

unsafe fn query_vm_pressure_summary(buf: &mut [u8; 320]) -> Option<&[u8]> {
    let mib: [i32; 2] = [1, KERN_VM_PRESSURE_INHERIT_SUMMARY_OID];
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
pub unsafe extern "C" fn vmpressctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. `#250 minherit(0x1000_0000, 4096, VM_INHERIT_NONE)` -> `0`
    if !matches!(
        bsd_syscall6(
            SYS_MINHERIT,
            TEST_MINHERIT_VA,
            VM_PAGE_SIZE,
            VM_INHERIT_NONE,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"vmpressctl: #250 minherit(VM_INHERIT_NONE) failed\n");
        return 1;
    }

    // Misaligned `#250 minherit(0x1003, 4096, 2)` -> `EINVAL (22)`
    if !matches!(
        bsd_syscall6(
            SYS_MINHERIT,
            TEST_MISALIGNED_VA,
            VM_PAGE_SIZE,
            VM_INHERIT_NONE,
            0,
            0,
            0,
        ),
        Err(EINVAL)
    ) {
        write_all(2, b"vmpressctl: misaligned minherit did not return EINVAL\n");
        return 2;
    }

    // 2. `#324 mlockall(MCL_CURRENT)` -> `0`, verify wired pages active, then `#325 munlockall(0)` -> `0`
    if !matches!(
        bsd_syscall6(SYS_MLOCKALL, MCL_CURRENT, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"vmpressctl: #324 mlockall(MCL_CURRENT) failed\n");
        return 3;
    }

    let mut locked_buf = [0u8; 320];
    let Some(locked_sum) = query_vm_pressure_summary(&mut locked_buf) else {
        let _ = bsd_syscall6(SYS_MUNLOCKALL, 0, 0, 0, 0, 0, 0);
        write_all(2, b"vmpressctl: sysctl [1, 184] mid-lock query failed\n");
        return 4;
    };
    if parse_kv_u64(locked_sum, b"mlockall_procs=").unwrap_or(0) < 1
        || parse_kv_u64(locked_sum, b"wired_pages=").unwrap_or(0) < 1
    {
        let _ = bsd_syscall6(SYS_MUNLOCKALL, 0, 0, 0, 0, 0, 0);
        write_all(2, b"vmpressctl: mlockall did not wire resident pages\n");
        return 5;
    }

    if !matches!(bsd_syscall6(SYS_MUNLOCKALL, 0, 0, 0, 0, 0, 0), Ok((0, _))) {
        write_all(2, b"vmpressctl: #325 munlockall failed\n");
        return 6;
    }

    // 3. `#296 vm_pressure_monitor(0, 10, &mut reclaimed)` -> `>= 0`
    let mut reclaimed: u32 = u32::MAX;
    let Ok((lvl_raw, _)) = bsd_syscall6(
        SYS_VM_PRESSURE_MONITOR,
        0,
        TEST_MONITOR_WINDOW_SECS,
        (&mut reclaimed as *mut u32) as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"vmpressctl: #296 vm_pressure_monitor failed\n");
        return 7;
    };
    if (lvl_raw as i64) < 0 || reclaimed == u32::MAX {
        write_all(2, b"vmpressctl: invalid vm_pressure_monitor level or out-param\n");
        return 8;
    }

    // 4. Read `sysctl [1, 184]` (`kern.vm_pressure_inherit_summary`) & print status line
    let mut sum_buf = [0u8; 320];
    let Some(summary) = query_vm_pressure_summary(&mut sum_buf) else {
        write_all(2, b"vmpressctl: sysctl [1, 184] final query failed\n");
        return 9;
    };
    if parse_kv_u64(summary, b"pressure_level=").is_none()
        || parse_kv_u64(summary, b"reclaimed_pages=").is_none()
        || parse_kv_u64(summary, b"monitor_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"minherit_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"inherit_none_regions=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"mlockall_procs=").is_none()
        || parse_kv_u64(summary, b"wired_pages=").is_none()
    {
        write_all(2, b"vmpressctl: unexpected vm_pressure_inherit_summary telemetry\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"vmpressctl: minherit=OK mlockall=OK pressure_lvl=",
    );
    append_u64(&mut out, &mut pos, lvl_raw);
    append_bytes(&mut out, &mut pos, b" ");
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
