#![no_std]
#![no_main]

//! `/usr/bin/acctcoprocctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility for Stage M106 (`v20.1.0`) BSD `#51 acct(path)` Process Exit Accounting &
//! Darwin `#67 oslog_coproc_reg` / `#68 oslog_coproc` Co-Processor Unified Firehose Bridge:
//! 1. Creates `/tmp/m106_acct.bin` (`O_CREAT | O_TRUNC | O_RDWR = 0x0602`, mode `0o600`) and closes it.
//! 2. Enables process accounting via `#51 acct("/tmp/m106_acct.bin")`.
//! 3. Forks a short-lived child (`#2 fork()`) that calls `#1 exit(7)`, waits via `#7 wait4`,
//!    disables accounting via `#51 acct(0)`, and verifies the 64-byte `AcctRecordWire` (`ac_magic == 0x4143`, `ac_stat == 7`).
//! 4. Registers a 16-byte co-processor UUID via `#67 oslog_coproc_reg`, emits a 20-byte firmware log
//!    via `#68 oslog_coproc(handle, 1, 3, msg_ptr, 20)`, and flushes (`op = 2`).
//! 5. Queries `sysctl [1, 187]` (`kern.acct_coproc_summary`), unlinks `/tmp/m106_acct.bin`, prints:
//!    `acctcoprocctl: acct_rec=64B exit_stat=7 coproc_log=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_FORK: u32 = 2;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_WAIT4: u32 = 7;
const SYS_UNLINK: u32 = 10;
const SYS_ACCT: u32 = 51;
const SYS_OSLOG_COPROC_REG: u32 = 67;
const SYS_OSLOG_COPROC: u32 = 68;
const SYS_SYSCTL: u32 = 202;

const CTL_KERN: i32 = 1;
const KERN_ACCT_COPROC_SUMMARY_OID: i32 = 187;

const O_RDONLY: u64 = 0x0000;
const O_CREAT_TRUNC_RDWR: u64 = 0x0602;
const MODE_0600: u64 = 0o600;

const ACCT_RECORD_WIRE_LEN: usize = 64;
const ACCT_WIRE_MAGIC: u16 = 0x4143;
const CHILD_EXIT_CODE: u8 = 7;

const OSLOG_COPROC_OP_WRITE: u64 = 1;
const OSLOG_COPROC_OP_FLUSH: u64 = 2;
const OSLOG_COPROC_LEVEL_INFO: u64 = 3;

const ACCT_TMP_PATH: &[u8] = b"/tmp/m106_acct.bin\0";
const COPROC_FW_MSG: &[u8; 20] = b"sep-fw: boot-ok m106";

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call acctcoprocctl_entry",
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

unsafe fn cleanup_acct_file() {
    let _ = bsd_syscall6(SYS_ACCT, 0, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_UNLINK, ACCT_TMP_PATH.as_ptr() as u64, 0, 0, 0, 0, 0);
}

#[no_mangle]
pub unsafe extern "C" fn acctcoprocctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let _ = bsd_syscall6(SYS_UNLINK, ACCT_TMP_PATH.as_ptr() as u64, 0, 0, 0, 0, 0);

    // 1. Create `/tmp/m106_acct.bin` (`O_CREAT | O_TRUNC | O_RDWR = 0x0602`, mode `0o600`) and close it.
    let Ok((creat_fd, _)) = bsd_syscall6(
        SYS_OPEN,
        ACCT_TMP_PATH.as_ptr() as u64,
        O_CREAT_TRUNC_RDWR,
        MODE_0600,
        0,
        0,
        0,
    ) else {
        write_all(2, b"acctcoprocctl: open(/tmp/m106_acct.bin, O_CREAT) failed\n");
        return 1;
    };
    let _ = bsd_syscall6(SYS_CLOSE, creat_fd, 0, 0, 0, 0, 0);

    // 2. Enable BSD process accounting via `#51 acct("/tmp/m106_acct.bin")`.
    if bsd_syscall6(SYS_ACCT, ACCT_TMP_PATH.as_ptr() as u64, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"acctcoprocctl: #51 acct(enable) failed\n");
        cleanup_acct_file();
        return 2;
    }

    // 3. Fork short-lived child exiting with status `7`, wait via `#7 wait4`, then disable `#51 acct(0)`.
    let Ok((fork_rax, fork_rdx)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"acctcoprocctl: #2 fork() failed\n");
        cleanup_acct_file();
        return 3;
    };
    if fork_rdx != 0 || fork_rax == 0 {
        let _ = bsd_syscall6(SYS_EXIT, CHILD_EXIT_CODE as u64, 0, 0, 0, 0, 0);
        loop {
            asm!("ud2", options(nomem, nostack));
        }
    }

    let mut wstatus: i32 = 0;
    if bsd_syscall6(
        SYS_WAIT4,
        fork_rax,
        (&mut wstatus as *mut i32) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"acctcoprocctl: #7 wait4(child) failed\n");
        cleanup_acct_file();
        return 4;
    }

    if bsd_syscall6(SYS_ACCT, 0, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"acctcoprocctl: #51 acct(0) disable failed\n");
        cleanup_acct_file();
        return 5;
    }

    // 4. Read `/tmp/m106_acct.bin` and verify `>= 64` bytes with `ac_magic == 0x4143` & `ac_stat == 7`.
    let Ok((rfd, _)) = bsd_syscall6(
        SYS_OPEN,
        ACCT_TMP_PATH.as_ptr() as u64,
        O_RDONLY,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"acctcoprocctl: open(/tmp/m106_acct.bin, O_RDONLY) failed\n");
        cleanup_acct_file();
        return 6;
    };
    let mut rec_buf = [0u8; 256];
    let read_res = bsd_syscall6(
        SYS_READ,
        rfd,
        rec_buf.as_mut_ptr() as u64,
        rec_buf.len() as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, rfd, 0, 0, 0, 0, 0);

    let Ok((nread_u64, _)) = read_res else {
        write_all(2, b"acctcoprocctl: read(/tmp/m106_acct.bin) failed\n");
        cleanup_acct_file();
        return 7;
    };
    let nread = nread_u64 as usize;
    if nread < ACCT_RECORD_WIRE_LEN {
        write_all(2, b"acctcoprocctl: short accounting record (< 64B)\n");
        cleanup_acct_file();
        return 8;
    }

    let mut matched = false;
    let mut off = 0usize;
    while off + ACCT_RECORD_WIRE_LEN <= nread {
        let rec = &rec_buf[off..off + ACCT_RECORD_WIRE_LEN];
        let magic = u16::from_le_bytes([rec[38], rec[39]]);
        let stat = rec[37];
        if magic == ACCT_WIRE_MAGIC && stat == CHILD_EXIT_CODE {
            matched = true;
            break;
        }
        off += ACCT_RECORD_WIRE_LEN;
    }
    if !matched {
        write_all(2, b"acctcoprocctl: invalid ac_magic or ac_stat != 7\n");
        cleanup_acct_file();
        return 9;
    }

    // 5. Register co-processor UUID (`#67 oslog_coproc_reg`) & emit 20-byte log + flush (`#68 oslog_coproc`).
    let coproc_uuid: [u8; 16] = [
        0x52, 0x58, 0x4E, 0x55, 0x4D, 0x31, 0x30, 0x36, 0x43, 0x4F, 0x50, 0x52, 0x4F, 0x43, 0x20,
        0x01,
    ];
    let Ok((handle, _)) = bsd_syscall6(
        SYS_OSLOG_COPROC_REG,
        coproc_uuid.as_ptr() as u64,
        0,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"acctcoprocctl: #67 oslog_coproc_reg failed\n");
        cleanup_acct_file();
        return 10;
    };
    if handle == 0 {
        write_all(2, b"acctcoprocctl: #67 oslog_coproc_reg returned zero handle\n");
        cleanup_acct_file();
        return 11;
    }

    let Ok((written, _)) = bsd_syscall6(
        SYS_OSLOG_COPROC,
        handle,
        OSLOG_COPROC_OP_WRITE,
        OSLOG_COPROC_LEVEL_INFO,
        COPROC_FW_MSG.as_ptr() as u64,
        COPROC_FW_MSG.len() as u64,
        0,
    ) else {
        write_all(2, b"acctcoprocctl: #68 oslog_coproc(WRITE) failed\n");
        cleanup_acct_file();
        return 12;
    };
    if written != COPROC_FW_MSG.len() as u64 {
        write_all(2, b"acctcoprocctl: #68 oslog_coproc(WRITE) short byte count\n");
        cleanup_acct_file();
        return 13;
    }

    if bsd_syscall6(
        SYS_OSLOG_COPROC,
        handle,
        OSLOG_COPROC_OP_FLUSH,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"acctcoprocctl: #68 oslog_coproc(FLUSH) failed\n");
        cleanup_acct_file();
        return 14;
    }

    // 6. Query `sysctl [1, 187]`, unlink `/tmp/m106_acct.bin`, and print verification banner.
    let mib: [i32; 2] = [CTL_KERN, KERN_ACCT_COPROC_SUMMARY_OID];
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
        write_all(2, b"acctcoprocctl: sysctl [1, 187] failed\n");
        cleanup_acct_file();
        return 15;
    }

    let _ = bsd_syscall6(SYS_UNLINK, ACCT_TMP_PATH.as_ptr() as u64, 0, 0, 0, 0, 0);

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"acct_records=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"acct_bytes=").unwrap_or(0) < 64
        || parse_kv_u64(summary, b"coproc_regs=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"coproc_logs=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"coproc_bytes=").unwrap_or(0) < 20
    {
        write_all(2, b"acctcoprocctl: unexpected sysctl [1, 187] telemetry\n");
        return 16;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"acctcoprocctl: acct_rec=64B exit_stat=7 coproc_log=OK ",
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
