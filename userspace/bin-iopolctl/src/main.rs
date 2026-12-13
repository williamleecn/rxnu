#![no_std]
#![no_main]

//! `/usr/bin/iopolctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M113 (`v21.3.0`) Darwin `#322 iopolicysys` (`_iopol_param_t` Disk/VFS I/O Tier Engine),
//! `#323 process_policy`, `#186 thread_selfcounts` (`THSC_CPI`), `#451 telemetry`,
//! `#477 proc_trace_log`, & `sysctl [1, 194]` (`kern.iopolicysys_summary`):
//! 1. Calls `#322 iopolicysys(IOPOL_CMD_SET, &mut param)` (`PROCESS, DISK, IOPOL_THROTTLE = 3`),
//!    reads back via `IOPOL_CMD_GET` verifying `iop_policy == 3`, then restores `IOPOL_STANDARD (5)`.
//! 2. Calls `#323 process_policy(1, PROC_POLICY_ACTION_SET = 3, PROC_POLICY_BACKGROUND = 1, 2, 0, 0, 0)`
//!    and `PROC_POLICY_ACTION_GET = 4` verifying `2`.
//! 3. Calls `#186 thread_selfcounts(THSC_CPI = 1, &mut cpi_buf, 16)` verifying `instructions > 0 && cycles > 0`.
//! 4. Calls `#451 telemetry(0, 1, 0, 0)` and `#477 proc_trace_log(0, 0x1000_4200)`.
//! 5. Queries `sysctl [1, 194]`, prints
//!    `iopolctl: disk_iopol=THROTTLE->STD cpi=OK trace=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr::read_volatile;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_THREAD_SELFCOUNTS: u32 = 186;
const SYS_SYSCTL: u32 = 202;
const SYS_IOPOLICYSYS: u32 = 322;
const SYS_PROCESS_POLICY: u32 = 323;
const SYS_TELEMETRY: u32 = 451;
const SYS_PROC_TRACE_LOG: u32 = 477;

const KERN_IOPOLICYSYS_SUMMARY_OID: i32 = 194;

const IOPOL_CMD_GET: u64 = 0;
const IOPOL_CMD_SET: u64 = 1;
const IOPOL_SCOPE_PROCESS: i32 = 0;
const IOPOL_TYPE_DISK: i32 = 0;
const IOPOL_THROTTLE: i32 = 3;
const IOPOL_STANDARD: i32 = 5;

const PROC_POLICY_SCOPE_PROCESS: u64 = 1;
const PROC_POLICY_ACTION_SET: u64 = 3;
const PROC_POLICY_ACTION_GET: u64 = 4;
const PROC_POLICY_BACKGROUND: u64 = 1;
const PROC_POLICY_BG_SUBTYPE: u64 = 2;

const THSC_CPI: u64 = 1;
const THSC_CPI_WIRE_LEN: u64 = 16;

const TELEMETRY_CMD_TIMER_EVENT: u64 = 0;
const PROC_TRACE_SAMPLE_ADDR: u64 = 0x1000_4200;

#[repr(C)]
struct IoPolParamRaw {
    iop_scope: i32,
    iop_iotype: i32,
    iop_policy: i32,
    iop_pad: i32,
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call iopolctl_entry",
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

unsafe fn query_iopolicysys_summary(buf: &mut [u8; 320]) -> Option<&[u8]> {
    let mib: [i32; 2] = [1, KERN_IOPOLICYSYS_SUMMARY_OID];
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
pub unsafe extern "C" fn iopolctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. `#322 iopolicysys`: SET `PROCESS, DISK, IOPOL_THROTTLE (3)`, GET & verify `3`, restore `IOPOL_STANDARD (5)`
    let mut param = IoPolParamRaw {
        iop_scope: IOPOL_SCOPE_PROCESS,
        iop_iotype: IOPOL_TYPE_DISK,
        iop_policy: IOPOL_THROTTLE,
        iop_pad: 0,
    };
    if bsd_syscall6(
        SYS_IOPOLICYSYS,
        IOPOL_CMD_SET,
        (&mut param as *mut IoPolParamRaw) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"iopolctl: iopolicysys(SET, THROTTLE) failed\n");
        return 1;
    }

    param.iop_policy = 0;
    if bsd_syscall6(
        SYS_IOPOLICYSYS,
        IOPOL_CMD_GET,
        (&mut param as *mut IoPolParamRaw) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"iopolctl: iopolicysys(GET) failed\n");
        return 2;
    }
    if read_volatile(&param.iop_policy) != IOPOL_THROTTLE {
        write_all(2, b"iopolctl: iopolicysys(GET) did not return IOPOL_THROTTLE\n");
        return 3;
    }

    param.iop_policy = IOPOL_STANDARD;
    if bsd_syscall6(
        SYS_IOPOLICYSYS,
        IOPOL_CMD_SET,
        (&mut param as *mut IoPolParamRaw) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"iopolctl: iopolicysys(SET, STANDARD) failed\n");
        return 4;
    }

    // 2. `#323 process_policy`: SET `(1, 3, 1, 2, 0, 0, 0)` and GET verifying `2`
    if bsd_syscall6(
        SYS_PROCESS_POLICY,
        PROC_POLICY_SCOPE_PROCESS,
        PROC_POLICY_ACTION_SET,
        PROC_POLICY_BACKGROUND,
        PROC_POLICY_BG_SUBTYPE,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"iopolctl: process_policy(SET) failed\n");
        return 5;
    }

    let mut got_attr: i32 = 0;
    let Ok((got_ret, _)) = bsd_syscall6(
        SYS_PROCESS_POLICY,
        PROC_POLICY_SCOPE_PROCESS,
        PROC_POLICY_ACTION_GET,
        PROC_POLICY_BACKGROUND,
        0,
        (&mut got_attr as *mut i32) as u64,
        0,
    ) else {
        write_all(2, b"iopolctl: process_policy(GET) failed\n");
        return 6;
    };
    if got_ret != PROC_POLICY_BG_SUBTYPE && (read_volatile(&got_attr) as u64) != PROC_POLICY_BG_SUBTYPE {
        write_all(2, b"iopolctl: process_policy(GET) mismatch\n");
        return 7;
    }

    // 3. `#186 thread_selfcounts(THSC_CPI = 1, &mut cpi_buf, 16)` verifying `instructions > 0 && cycles > 0`
    let mut cpi_buf: [u64; 2] = [0, 0];
    if bsd_syscall6(
        SYS_THREAD_SELFCOUNTS,
        THSC_CPI,
        cpi_buf.as_mut_ptr() as u64,
        THSC_CPI_WIRE_LEN,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"iopolctl: thread_selfcounts(THSC_CPI) failed\n");
        return 8;
    }
    let instructions = read_volatile(&cpi_buf[0]);
    let cycles = read_volatile(&cpi_buf[1]);
    if instructions == 0 || cycles == 0 {
        write_all(2, b"iopolctl: thread_selfcounts returned zero CPI counters\n");
        return 9;
    }

    // 4. `#451 telemetry(0, 1, 0, 0)` and `#477 proc_trace_log(0, 0x1000_4200)`
    if bsd_syscall6(SYS_TELEMETRY, TELEMETRY_CMD_TIMER_EVENT, 1, 0, 0, 0, 0).is_err() {
        write_all(2, b"iopolctl: telemetry failed\n");
        return 10;
    }
    if bsd_syscall6(SYS_PROC_TRACE_LOG, 0, PROC_TRACE_SAMPLE_ADDR, 0, 0, 0, 0).is_err() {
        write_all(2, b"iopolctl: proc_trace_log failed\n");
        return 11;
    }

    // 5. Query `sysctl [1, 194]` (`kern.iopolicysys_summary`) and print status line
    let mut sum_buf = [0u8; 320];
    let Some(summary) = query_iopolicysys_summary(&mut sum_buf) else {
        write_all(2, b"iopolctl: sysctl [1, 194] query failed\n");
        return 12;
    };
    if parse_kv_u64(summary, b"iopol_calls=").unwrap_or(0) < 3
        || parse_kv_u64(summary, b"proc_policy_calls=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"selfcounts_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"telemetry_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"trace_logs=").unwrap_or(0) < 1
    {
        write_all(2, b"iopolctl: unexpected iopolicysys_summary counters\n");
        return 13;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"iopolctl: disk_iopol=THROTTLE->STD cpi=OK trace=OK ",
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
