#![no_std]
#![no_main]

//! `/usr/bin/pthcwdctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Stage M118 (`v22.3.0`) Verification Utility:
//! 1. Exercises `#348 __pthread_chdir("/tmp")` then `#349 __pthread_fchdir(-1)` verifying both return `0`.
//! 2. Verifies `#333 __pthread_canceled(0)` initially returns `Err(EINVAL = 22)`, retrieves `tid`
//!    via `#372 __thread_selfid()`, marks self canceled via `#332 __pthread_markcancel(tid)`, enables
//!    cancellation via `#333 __pthread_canceled(1)`, and verifies `#333 __pthread_canceled(0)` returns `Ok(0)`.
//! 3. Exercises `#61 chroot("/")` verifying `Ok(0)`.
//! 4. Queries `sysctl [1, 199]` (`kern.pthread_cwd_cancel_summary`), prints:
//!    `pthcwdctl: pthread_cwd=OK cancel_probe=OK chroot=OK <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_CHROOT: u32 = 61;
const SYS_SYSCTL: u32 = 202;
const SYS_PTHREAD_MARKCANCEL: u32 = 332;
const SYS_PTHREAD_CANCELED: u32 = 333;
const SYS_PTHREAD_CHDIR: u32 = 348;
const SYS_PTHREAD_FCHDIR: u32 = 349;
const SYS_THREAD_SELFID: u32 = 372;

const EINVAL: u64 = 22;

const PTHREAD_CANCELED_QUERY: u64 = 0;
const PTHREAD_CANCELED_ENABLE: u64 = 1;
const PTHREAD_FCHDIR_RESET_ARG: u64 = (-1i64) as u64;

const CTL_KERN: i32 = 1;
const KERN_PTHREAD_CWD_CANCEL_SUMMARY_OID: i32 = 199;

const TMP_DIR: &[u8] = b"/tmp\0";
const ROOT_DIR: &[u8] = b"/\0";

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call pthcwdctl_entry",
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
pub unsafe extern "C" fn pthcwdctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Per-thread working directory: `#348 __pthread_chdir("/tmp")` then `#349 __pthread_fchdir(-1)`.
    if !matches!(
        bsd_syscall6(SYS_PTHREAD_CHDIR, TMP_DIR.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"pthcwdctl: #348 __pthread_chdir(/tmp) failed\n");
        return 1;
    }

    if !matches!(
        bsd_syscall6(SYS_PTHREAD_FCHDIR, PTHREAD_FCHDIR_RESET_ARG, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"pthcwdctl: #349 __pthread_fchdir(-1) failed\n");
        return 2;
    }

    // 2. Cancellation probe: initial query -> EINVAL (22), markcancel(tid) + enable(1), query -> Ok(0).
    if !matches!(
        bsd_syscall6(SYS_PTHREAD_CANCELED, PTHREAD_CANCELED_QUERY, 0, 0, 0, 0, 0),
        Err(EINVAL)
    ) {
        write_all(
            2,
            b"pthcwdctl: initial #333 __pthread_canceled(0) did not return EINVAL (22)\n",
        );
        return 3;
    }

    let Ok((tid, _)) = bsd_syscall6(SYS_THREAD_SELFID, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"pthcwdctl: #372 __thread_selfid() failed\n");
        return 4;
    };
    if tid == 0 {
        write_all(2, b"pthcwdctl: #372 __thread_selfid() returned 0\n");
        return 5;
    }

    if !matches!(
        bsd_syscall6(SYS_PTHREAD_MARKCANCEL, tid, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"pthcwdctl: #332 __pthread_markcancel(tid) failed\n");
        return 6;
    }

    if !matches!(
        bsd_syscall6(SYS_PTHREAD_CANCELED, PTHREAD_CANCELED_ENABLE, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"pthcwdctl: #333 __pthread_canceled(1) failed\n");
        return 7;
    }

    if !matches!(
        bsd_syscall6(SYS_PTHREAD_CANCELED, PTHREAD_CANCELED_QUERY, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(
            2,
            b"pthcwdctl: post-mark #333 __pthread_canceled(0) did not return Ok(0)\n",
        );
        return 8;
    }

    // 3. Root jail ledger: `#61 chroot("/")` -> Ok(0).
    if !matches!(
        bsd_syscall6(SYS_CHROOT, ROOT_DIR.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"pthcwdctl: #61 chroot(/) failed\n");
        return 9;
    }

    // 4. Query `sysctl [1, 199]` (`kern.pthread_cwd_cancel_summary`).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_PTHREAD_CWD_CANCEL_SUMMARY_OID];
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
        write_all(
            2,
            b"pthcwdctl: sysctl kern.pthread_cwd_cancel_summary [1, 199] failed\n",
        );
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"thread_cwds=").is_none()
        || parse_kv_u64(summary, b"chroots=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"disable_sig_calls=").is_none()
        || parse_kv_u64(summary, b"markcancel_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"canceled_calls=").unwrap_or(0) < 3
        || parse_kv_u64(summary, b"thread_chdir_calls=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"chroot_calls=").unwrap_or(0) < 1
    {
        write_all(2, b"pthcwdctl: unexpected pthread_cwd_cancel_summary telemetry\n");
        return 11;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"pthcwdctl: pthread_cwd=OK cancel_probe=OK chroot=OK ",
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
