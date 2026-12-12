#![no_std]
#![no_main]

//! `/usr/bin/reasonctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M80 (`v15.0.0` GA) Darwin `#439 kas_info` & Structured `os_reason` Crash/Fault Ring
//! (`#520 terminate_with_payload`, `#521 abort_with_payload`, `#529 os_fault_with_payload`):
//! 1. `#439 kas_info(0, &slide, &sz)` & `kas_info(1, &kbase, &sz)` verifying
//!    `kbase == 0xFFFF_FF80_0020_0000 + slide`, plus invalid selector `99` -> `EINVAL (22)`.
//! 2. `#529 os_fault_with_payload(OS_REASON_LIBSYSTEM = 18, 0x42, payload, 16, "m80_nonfatal_fault", 0)` -> `0`.
//! 3. `#520 terminate_with_payload(getpid(), ...)` -> `EINVAL (22)` self-target check per `xnu/bsd/sys/reason.h`.
//! 4. `#2 fork()` child calling `#521 abort_with_payload(OS_REASON_DYLD = 6, 0x7, payload, 8, "m80_child_abort", 0)`
//!    reaped by parent via `#7 wait4`.
//! 5. `sysctl` `[1, 161]` (`kern.os_reason_summary`) telemetry verification (`kas_queries>=2`, `faults>=1`, `aborts>=1`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_FORK: u32 = 2;
const SYS_WRITE: u32 = 4;
const SYS_WAIT4: u32 = 7;
const SYS_GETPID: u32 = 20;
const SYS_SYSCTL: u32 = 202;
const SYS_KAS_INFO: u32 = 439;
const SYS_TERMINATE_WITH_PAYLOAD: u32 = 520;
const SYS_ABORT_WITH_PAYLOAD: u32 = 521;
const SYS_OS_FAULT_WITH_PAYLOAD: u32 = 529;

const EINVAL: u64 = 22;

const KAS_INFO_KERNEL_TEXT_SLIDE_SELECTOR: u64 = 0;
const KAS_INFO_KERNEL_SEGMENT_VMADDR_SELECTOR: u64 = 1;
const RXNU_KERNEL_STATIC_HIGH_HALF_BASE: u64 = 0xFFFF_FF80_0020_0000;

const OS_REASON_TEST: u64 = 5;
const OS_REASON_DYLD: u64 = 6;
const OS_REASON_LIBSYSTEM: u64 = 18;

const KERN_OS_REASON_SUMMARY_OID: i32 = 161;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call reasonctl_entry",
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

#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn bsd_syscall7(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
) -> Result<(u64, u64), u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let mut rdx: u64 = a2;
    let cf: u8;
    asm!(
        "sub rsp, 16",
        "mov qword ptr [rsp], 0",
        "mov [rsp + 8], {a6}",
        "syscall",
        "setc {cf}",
        "add rsp, 16",
        a6 = in(reg) a6,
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

fn append_hex_u64(buf: &mut [u8], pos: &mut usize, val: u64) {
    append_bytes(buf, pos, b"0x");
    if val == 0 {
        append_bytes(buf, pos, b"0");
        return;
    }
    let mut digits = [0u8; 16];
    let mut n = 0usize;
    let mut cur = val;
    while cur != 0 {
        let nib = (cur & 0xF) as u8;
        digits[15 - n] = if nib < 10 {
            b'0' + nib
        } else {
            b'a' + (nib - 10)
        };
        n += 1;
        cur >>= 4;
    }
    append_bytes(buf, pos, &digits[16 - n..]);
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
pub unsafe extern "C" fn reasonctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1) `#439 kas_info` selectors 0 (`slide`), 1 (`kbase`), and invalid selector 99 (`EINVAL = 22`)
    let mut slide: u64 = u64::MAX;
    let mut sz: u64 = 8;
    if bsd_syscall6(
        SYS_KAS_INFO,
        KAS_INFO_KERNEL_TEXT_SLIDE_SELECTOR,
        (&mut slide as *mut u64) as u64,
        (&mut sz as *mut u64) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || sz != 8
    {
        write_all(2, b"reasonctl: kas_info(0) failed\n");
        return 1;
    }

    let mut kbase: u64 = 0;
    sz = 8;
    if bsd_syscall6(
        SYS_KAS_INFO,
        KAS_INFO_KERNEL_SEGMENT_VMADDR_SELECTOR,
        (&mut kbase as *mut u64) as u64,
        (&mut sz as *mut u64) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || sz != 8
        || kbase != RXNU_KERNEL_STATIC_HIGH_HALF_BASE.wrapping_add(slide)
    {
        write_all(2, b"reasonctl: kas_info(1) mismatch\n");
        return 2;
    }

    let mut dummy_val: u64 = 0;
    sz = 8;
    if bsd_syscall6(
        SYS_KAS_INFO,
        99,
        (&mut dummy_val as *mut u64) as u64,
        (&mut sz as *mut u64) as u64,
        0,
        0,
        0,
    ) != Err(EINVAL)
    {
        write_all(2, b"reasonctl: kas_info(99) did not return EINVAL\n");
        return 3;
    }

    // 2) `#529 os_fault_with_payload` non-fatal diagnostic capture
    let fault_payload: [u8; 16] = *b"RXNU_M80_FAULT!!";
    let fault_reason = b"m80_nonfatal_fault\0";
    let Ok((fault_rc, _)) = bsd_syscall6(
        SYS_OS_FAULT_WITH_PAYLOAD,
        OS_REASON_LIBSYSTEM,
        0x42,
        fault_payload.as_ptr() as u64,
        fault_payload.len() as u64,
        fault_reason.as_ptr() as u64,
        0,
    ) else {
        write_all(2, b"reasonctl: os_fault_with_payload failed\n");
        return 4;
    };
    if fault_rc != 0 {
        write_all(2, b"reasonctl: os_fault_with_payload returned non-zero\n");
        return 5;
    }

    // 3) `#520 terminate_with_payload(getpid(), ...)` must reject self-target with `EINVAL (22)`
    let Ok((self_pid, _)) = bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"reasonctl: getpid failed\n");
        return 6;
    };
    let self_reason = b"m80_self_terminate_rejected\0";
    if bsd_syscall7(
        SYS_TERMINATE_WITH_PAYLOAD,
        self_pid,
        OS_REASON_TEST,
        0x1,
        0,
        0,
        self_reason.as_ptr() as u64,
        0,
    ) != Err(EINVAL)
    {
        write_all(2, b"reasonctl: self terminate_with_payload did not return EINVAL\n");
        return 7;
    }

    // 4) Fork child calling `#521 abort_with_payload(OS_REASON_DYLD = 6, 0x7, ...)` and reap via `#7 wait4`
    let abort_payload: [u8; 8] = *b"DYLDM80!";
    let abort_reason = b"m80_child_abort\0";
    let Ok((child_pid, is_child)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"reasonctl: fork failed\n");
        return 8;
    };
    if is_child != 0 || child_pid == 0 {
        let _ = bsd_syscall6(
            SYS_ABORT_WITH_PAYLOAD,
            OS_REASON_DYLD,
            0x7,
            abort_payload.as_ptr() as u64,
            abort_payload.len() as u64,
            abort_reason.as_ptr() as u64,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 98, 0, 0, 0, 0, 0);
        loop {
            asm!("ud2", options(nomem, nostack));
        }
    }

    let mut wstatus: i32 = 0;
    if bsd_syscall6(
        SYS_WAIT4,
        child_pid,
        (&mut wstatus as *mut i32) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"reasonctl: wait4 failed\n");
        return 9;
    }
    let exit_code = (wstatus >> 8) & 0xFF;
    let term_sig = wstatus & 0x7F;
    if exit_code != 134 && term_sig != 6 {
        write_all(2, b"reasonctl: unexpected child abort wait4 status\n");
        return 10;
    }

    // 5) Query `sysctl` `[1, 161]` (`kern.os_reason_summary`) and verify telemetry counters
    let mib: [i32; 2] = [1, KERN_OS_REASON_SUMMARY_OID];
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
        write_all(2, b"reasonctl: sysctl [1, 161] failed\n");
        return 11;
    }
    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"kas_queries=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"faults=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"aborts=").unwrap_or(0) < 1
    {
        write_all(2, b"reasonctl: unexpected os_reason_summary telemetry\n");
        return 12;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"reasonctl: kas_base=");
    append_hex_u64(&mut out, &mut pos, kbase);
    append_bytes(
        &mut out,
        &mut pos,
        b" nonfatal_fault=OK self_term_einval=OK child_abort=OK ",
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
