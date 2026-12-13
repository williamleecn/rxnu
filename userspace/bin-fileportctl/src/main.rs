#![no_std]
#![no_main]

//! `/usr/bin/fileportctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M116 (`v22.1.0`, Phase XXIV) Darwin Mach `fileport`
//! Handle Bridge & Classic Special Node Syscalls (`#430 fileport_makeport`, `#431 fileport_makefd`,
//! `#132 mkfifo`, `#14 mknod`, & `sysctl [1, 197]`):
//! 1. Creates `/tmp/m116_fp.txt` (`"FILEPORT_OK"`), exports `fd` via `#430 fileport_makeport`
//!    verifying `port_name != 0`, closes original `fd`, reconstitutes `fd2` via `#431 fileport_makefd`,
//!    reads 11 bytes at offset 0 via `#153 pread` verifying `"FILEPORT_OK"`, closes `fd2`, and unlinks.
//! 2. Creates `/tmp/m116_fifo` via `#132 mkfifo(..., 0o600)` and `/tmp/m116_chr` via
//!    `#14 mknod(..., 0o020600, 0x0103)`, verifying both exist by unlinking them via `#10 unlink`.
//! 3. Queries `sysctl [1, 197]` (`kern.fileport_mknod_summary`), prints
//!    `fileportctl: port_roundtrip=OK mkfifo=OK mknod=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_UNLINK: u32 = 10;
const SYS_MKNOD: u32 = 14;
const SYS_MKFIFO: u32 = 132;
const SYS_PREAD: u32 = 153;
const SYS_SYSCTL: u32 = 202;
const SYS_FILEPORT_MAKEPORT: u32 = 430;
const SYS_FILEPORT_MAKEFD: u32 = 431;

const O_RDWR_CREAT_TRUNC: u64 = 0x0002 | 0x0200 | 0x0400;
const MODE_RW_OWNER: u64 = 0o600;
const MODE_CHR_RW_OWNER: u64 = 0o020600;
const DEV_NULL_RDEV: u64 = 0x0103;

const KERN_FILEPORT_MKNOD_SUMMARY_OID: i32 = 197;

const TEST_FP_PATH: &[u8] = b"/tmp/m116_fp.txt\0";
const TEST_FIFO_PATH: &[u8] = b"/tmp/m116_fifo\0";
const TEST_CHR_PATH: &[u8] = b"/tmp/m116_chr\0";
const TEST_PAYLOAD: &[u8] = b"FILEPORT_OK";

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call fileportctl_entry",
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

unsafe fn query_fileport_mknod_summary(buf: &mut [u8; 320]) -> Option<&[u8]> {
    let mib: [i32; 2] = [1, KERN_FILEPORT_MKNOD_SUMMARY_OID];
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
pub unsafe extern "C" fn fileportctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let _ = bsd_syscall6(SYS_UNLINK, TEST_FP_PATH.as_ptr() as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_UNLINK, TEST_FIFO_PATH.as_ptr() as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_UNLINK, TEST_CHR_PATH.as_ptr() as u64, 0, 0, 0, 0, 0);

    // 1. Open `/tmp/m116_fp.txt`, write `"FILEPORT_OK"`, round-trip via `#430` -> close -> `#431` -> `#153 pread`
    let Ok((fd, _)) = bsd_syscall6(
        SYS_OPEN,
        TEST_FP_PATH.as_ptr() as u64,
        O_RDWR_CREAT_TRUNC,
        MODE_RW_OWNER,
        0,
        0,
        0,
    ) else {
        write_all(2, b"fileportctl: open(/tmp/m116_fp.txt) failed\n");
        return 1;
    };

    if !matches!(
        bsd_syscall6(
            SYS_WRITE,
            fd,
            TEST_PAYLOAD.as_ptr() as u64,
            TEST_PAYLOAD.len() as u64,
            0,
            0,
            0,
        ),
        Ok((n, _)) if n == TEST_PAYLOAD.len() as u64
    ) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"fileportctl: write(FILEPORT_OK) failed\n");
        return 2;
    }

    let mut port_name: u32 = 0;
    if !matches!(
        bsd_syscall6(
            SYS_FILEPORT_MAKEPORT,
            fd,
            (&mut port_name as *mut u32) as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) || port_name == 0
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"fileportctl: #430 fileport_makeport failed\n");
        return 3;
    }

    if !matches!(bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0), Ok((0, _))) {
        write_all(2, b"fileportctl: close(orig_fd) failed\n");
        return 4;
    }

    let Ok((fd2, _)) = bsd_syscall6(SYS_FILEPORT_MAKEFD, port_name as u64, 0, 0, 0, 0, 0) else {
        write_all(2, b"fileportctl: #431 fileport_makefd failed\n");
        return 5;
    };

    let mut rbuf = [0u8; 11];
    if !matches!(
        bsd_syscall6(
            SYS_PREAD,
            fd2,
            rbuf.as_mut_ptr() as u64,
            rbuf.len() as u64,
            0,
            0,
            0,
        ),
        Ok((11, _))
    ) || &rbuf != TEST_PAYLOAD
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd2, 0, 0, 0, 0, 0);
        write_all(2, b"fileportctl: #153 pread verification mismatch\n");
        return 6;
    }

    if !matches!(bsd_syscall6(SYS_CLOSE, fd2, 0, 0, 0, 0, 0), Ok((0, _)))
        || !matches!(
            bsd_syscall6(SYS_UNLINK, TEST_FP_PATH.as_ptr() as u64, 0, 0, 0, 0, 0),
            Ok((0, _))
        )
    {
        write_all(2, b"fileportctl: close(fd2)/unlink(/tmp/m116_fp.txt) failed\n");
        return 7;
    }

    // 2. `#132 mkfifo("/tmp/m116_fifo", 0o600)` & `#14 mknod("/tmp/m116_chr", 0o020600, 0x0103)` + unlink checks
    if !matches!(
        bsd_syscall6(
            SYS_MKFIFO,
            TEST_FIFO_PATH.as_ptr() as u64,
            MODE_RW_OWNER,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"fileportctl: #132 mkfifo failed\n");
        return 8;
    }

    if !matches!(
        bsd_syscall6(
            SYS_MKNOD,
            TEST_CHR_PATH.as_ptr() as u64,
            MODE_CHR_RW_OWNER,
            DEV_NULL_RDEV,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_UNLINK, TEST_FIFO_PATH.as_ptr() as u64, 0, 0, 0, 0, 0);
        write_all(2, b"fileportctl: #14 mknod failed\n");
        return 9;
    }

    if !matches!(
        bsd_syscall6(SYS_UNLINK, TEST_FIFO_PATH.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) || !matches!(
        bsd_syscall6(SYS_UNLINK, TEST_CHR_PATH.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"fileportctl: unlink verification for mkfifo/mknod failed\n");
        return 10;
    }

    // 3. Query `sysctl [1, 197]` (`kern.fileport_mknod_summary`) & emit verification report
    let mut sum_buf = [0u8; 320];
    let Some(summary) = query_fileport_mknod_summary(&mut sum_buf) else {
        write_all(2, b"fileportctl: sysctl [1, 197] query failed\n");
        return 11;
    };

    if parse_kv_u64(summary, b"active_fileports=").is_none()
        || parse_kv_u64(summary, b"makeport_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"makefd_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"mknod_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"mkfifo_calls=").unwrap_or(0) < 1
    {
        write_all(2, b"fileportctl: unexpected fileport_mknod_summary telemetry\n");
        return 12;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"fileportctl: port_roundtrip=OK mkfifo=OK mknod=OK ",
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
