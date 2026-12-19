#![no_std]
#![no_main]

//! `/usr/bin/fdinfoctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M81 (`v15.1.0`) Darwin `#545 proc_info_extended_id` (`PIF_COMPARE_IDVERSION`,
//! `PIF_COMPARE_UNIQUEID`), `#336 proc_info` Deep Descriptor & Fileport Introspection
//! (`PROC_PIDLISTFILEPORTS = 14`, `PROC_PIDFDGUARDINFO = 12`, `PROX_FDTYPE_PIPE = 6`),
//! and `sysctl kern.proc_fdinfo_summary` (`[1, 162]`):
//! 1. Opens a guarded kqueue via `#443 guarded_kqueue_np(&guard, GUARD_CLOSE | GUARD_DUP)`
//!    with `guard = 0x5258_4E55_8181_0001`.
//! 2. Creates a pipe (`#42 pipe`) and wraps its read end into a Mach fileport (`#430 fileport_makeport`).
//! 3. Queries `PROC_PIDFDGUARDINFO (12)` via 8-argument `#545 proc_info_extended_id` with valid
//!    `PIF_COMPARE_UNIQUEID (0x2)` (`0x5258_4E55_0000_0000 | pid`), verifying `24` bytes returned,
//!    `is_guarded == 1`, `guard_flags == 3`, and `guard_tag_hash != 0` (without leaking `guard`).
//! 4. Queries `#545 proc_info_extended_id` with mismatched `ext_id = 0xDEAD_BEEF` and
//!    `PIF_COMPARE_UNIQUEID`, verifying `ESRCH (3)`.
//! 5. Queries `PROC_PIDLISTFILEPORTS (14)` via `#545` (`buffer = 0` size probe, then buffer read),
//!    verifying `>= 1` fileport entry of `PROX_FDTYPE_PIPE (6)`.
//! 6. Deallocates the fileport, closes pipe FDs and guarded kqueue (`#442 guarded_close_np`),
//!    reads `sysctl [1, 162]`, and prints status summary.

mod helpers;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call fdinfoctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn fdinfoctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let Ok((pid, _)) = bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"fdinfoctl: getpid failed\n");
        return 1;
    };
    let valid_uniqueid: u64 = PID_UNIQUEID_PREFIX | (pid & 0xFFFF_FFFF);

    // 1. Open guarded kqueue via `#443 guarded_kqueue_np(&guard, GUARD_CLOSE | GUARD_DUP)`
    let guard: u64 = TEST_GUARD_ID;
    let Ok((kq_fd, _)) = bsd_syscall6(
        SYS_GUARDED_KQUEUE_NP,
        (&guard as *const u64) as u64,
        GUARD_CLOSE | GUARD_DUP,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"fdinfoctl: guarded_kqueue_np failed\n");
        return 2;
    };

    // 2. Create pipe (`#42`) + `fileport_makeport` (`#430`)
    let Ok((pipe_rfd, pipe_wfd)) = bsd_syscall6(SYS_PIPE, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"fdinfoctl: pipe failed\n");
        return 3;
    };
    let mut fileport_name: u32 = 0;
    if bsd_syscall6(
        SYS_FILEPORT_MAKEPORT,
        pipe_rfd,
        (&mut fileport_name as *mut u32) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
        || fileport_name == 0
    {
        write_all(2, b"fdinfoctl: fileport_makeport failed\n");
        return 4;
    }

    // 3. Query `PROC_PIDFDGUARDINFO (12)` via `#545` with valid `PIF_COMPARE_UNIQUEID (0x2)`
    let mut guard_info = [0u8; SIZEOF_PROC_FDGUARDINFO];
    let Ok(ginfo_ret) = bsd_syscall8(
        SYS_PROC_INFO_EXTENDED_ID,
        PROC_INFO_CALL_PIDFDINFO,
        pid,
        PROC_PIDFDGUARDINFO,
        PIF_COMPARE_UNIQUEID,
        valid_uniqueid,
        kq_fd,
        guard_info.as_mut_ptr() as u64,
        SIZEOF_PROC_FDGUARDINFO as u64,
    ) else {
        write_all(2, b"fdinfoctl: PROC_PIDFDGUARDINFO failed\n");
        return 5;
    };
    if ginfo_ret != (SIZEOF_PROC_FDGUARDINFO as u64) {
        write_all(2, b"fdinfoctl: PROC_PIDFDGUARDINFO unexpected byte count\n");
        return 6;
    }
    let guard_flags = u32::from_le_bytes([
        guard_info[8],
        guard_info[9],
        guard_info[10],
        guard_info[11],
    ]);
    let is_guarded = u32::from_le_bytes([
        guard_info[12],
        guard_info[13],
        guard_info[14],
        guard_info[15],
    ]);
    let guard_tag_hash = u64::from_le_bytes([
        guard_info[16],
        guard_info[17],
        guard_info[18],
        guard_info[19],
        guard_info[20],
        guard_info[21],
        guard_info[22],
        guard_info[23],
    ]);
    if is_guarded != 1 || guard_flags != 3 || guard_tag_hash == 0 || guard_tag_hash == guard {
        write_all(2, b"fdinfoctl: unexpected PROC_PIDFDGUARDINFO fields\n");
        return 7;
    }

    // 4. Query `#545` with mismatched `ext_id = 0xDEAD_BEEF` and `PIF_COMPARE_UNIQUEID` -> `ESRCH (3)`
    if bsd_syscall8(
        SYS_PROC_INFO_EXTENDED_ID,
        PROC_INFO_CALL_PIDFDINFO,
        pid,
        PROC_PIDFDGUARDINFO,
        PIF_COMPARE_UNIQUEID,
        MISMATCHED_EXT_ID,
        kq_fd,
        guard_info.as_mut_ptr() as u64,
        SIZEOF_PROC_FDGUARDINFO as u64,
    ) != Err(ESRCH)
    {
        write_all(2, b"fdinfoctl: mismatched uniqueid did not return ESRCH\n");
        return 8;
    }

    // 5. Query `PROC_PIDLISTFILEPORTS (14)` via `#545` (`buffer = 0` size probe, then buffer read)
    let Ok(fp_probe_bytes) = bsd_syscall8(
        SYS_PROC_INFO_EXTENDED_ID,
        PROC_INFO_CALL_PIDINFO,
        pid,
        PROC_PIDLISTFILEPORTS,
        PIF_COMPARE_UNIQUEID,
        valid_uniqueid,
        0,
        0,
        0,
    ) else {
        write_all(2, b"fdinfoctl: PROC_PIDLISTFILEPORTS size probe failed\n");
        return 9;
    };
    if fp_probe_bytes < (SIZEOF_PROC_FILEPORTINFO as u64) {
        write_all(2, b"fdinfoctl: PROC_PIDLISTFILEPORTS probe returned 0 entries\n");
        return 10;
    }

    let mut fp_buf = [0u8; 64];
    let Ok(fp_read_bytes) = bsd_syscall8(
        SYS_PROC_INFO_EXTENDED_ID,
        PROC_INFO_CALL_PIDINFO,
        pid,
        PROC_PIDLISTFILEPORTS,
        PIF_COMPARE_UNIQUEID,
        valid_uniqueid,
        0,
        fp_buf.as_mut_ptr() as u64,
        fp_buf.len() as u64,
    ) else {
        write_all(2, b"fdinfoctl: PROC_PIDLISTFILEPORTS read failed\n");
        return 11;
    };
    let fp_len = (fp_read_bytes as usize).min(fp_buf.len());
    if fp_len < SIZEOF_PROC_FILEPORTINFO || (fp_len % SIZEOF_PROC_FILEPORTINFO) != 0 {
        write_all(2, b"fdinfoctl: PROC_PIDLISTFILEPORTS invalid payload length\n");
        return 12;
    }
    let fileport_count = (fp_len / SIZEOF_PROC_FILEPORTINFO) as u64;
    let mut found_pipe_fileport = false;
    let mut off = 0usize;
    while off + SIZEOF_PROC_FILEPORTINFO <= fp_len {
        let fp_port = u32::from_le_bytes([
            fp_buf[off],
            fp_buf[off + 1],
            fp_buf[off + 2],
            fp_buf[off + 3],
        ]);
        let fp_type = u32::from_le_bytes([
            fp_buf[off + 4],
            fp_buf[off + 5],
            fp_buf[off + 6],
            fp_buf[off + 7],
        ]);
        if fp_port == fileport_name && fp_type == PROX_FDTYPE_PIPE {
            found_pipe_fileport = true;
        }
        off += SIZEOF_PROC_FILEPORTINFO;
    }
    if !found_pipe_fileport {
        write_all(2, b"fdinfoctl: missing PROX_FDTYPE_PIPE fileport entry\n");
        return 13;
    }

    // 6. Close fileport, pipe ends, and guarded kqueue (`#442 guarded_close_np`)
    let task_self = mach_trap2(MACH_TRAP_TASK_SELF, 0, 0);
    let _ = mach_trap2(MACH_TRAP_PORT_DEALLOCATE, task_self, fileport_name as u64);
    let _ = bsd_syscall6(SYS_CLOSE, pipe_rfd, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, pipe_wfd, 0, 0, 0, 0, 0);
    if bsd_syscall6(
        SYS_GUARDED_CLOSE_NP,
        kq_fd,
        (&guard as *const u64) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"fdinfoctl: guarded_close_np(kqueue) failed\n");
        return 14;
    }

    // 7. Read `sysctl [1, 162]` (`kern.proc_fdinfo_summary`)
    let mib: [i32; 2] = [1, KERN_PROC_FDINFO_SUMMARY_OID];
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
        write_all(2, b"fdinfoctl: sysctl [1, 162] failed\n");
        return 15;
    }
    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"ext_calls=").unwrap_or(0) < 4
        || parse_kv_u64(summary, b"id_mismatches=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"fileport_lists=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"guard_queries=").unwrap_or(0) < 1
    {
        write_all(2, b"fdinfoctl: unexpected proc_fdinfo_summary telemetry\n");
        return 16;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"fdinfoctl: guard_introspect=OK uniqueid_esrch=OK fileports=",
    );
    append_u64_dec(&mut out, &mut pos, fileport_count);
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
