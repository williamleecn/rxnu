#![no_std]
#![no_main]

//! `/usr/bin/aioctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M96 (`v18.1.0`) POSIX Asynchronous I/O (`#313..#320`, `#421`) & `sysctl [1, 177]`:
//! 1. Opens `"/tmp/m96_aio.dat"` (`O_CREAT | O_RDWR | O_TRUNC = 0x0602`, mode `0o644`).
//! 2. Submits `#319 aio_write` (`"RXNU-AIO-M96"`, `12` bytes at offset `0`), verifies
//!    `#317 aio_error == 0`, `#314 aio_return == 12`, and second `#314 aio_return` -> `EINVAL` (`22`).
//! 3. Submits `#320 lio_listio(LIO_WAIT, [write_cb("@12", off 12, 3B), read_cb(off 0, 15B)], 2, 0)`,
//!    verifies `#315 aio_suspend == 0`, `#316 aio_cancel == AIO_ALLDONE (4)`, consumes both via
//!    `#314 aio_return` verifying `read_buf == b"RXNU-AIO-M96@12"`, and exercises `#313 aio_fsync`.
//! 4. Unlinks `"/tmp/m96_aio.dat"`, reads `sysctl [1, 177]`, prints status line, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_UNLINK: u32 = 10;
const SYS_SYSCTL: u32 = 202;
const SYS_AIO_FSYNC: u32 = 313;
const SYS_AIO_RETURN: u32 = 314;
const SYS_AIO_SUSPEND: u32 = 315;
const SYS_AIO_CANCEL: u32 = 316;
const SYS_AIO_ERROR: u32 = 317;
const SYS_AIO_WRITE: u32 = 319;
const SYS_LIO_LISTIO: u32 = 320;

const KERN_POSIX_AIO_SUMMARY_OID: i32 = 177;

const O_CREAT_RDWR_TRUNC: u64 = 0x0602;
const O_SYNC_AIO: u64 = 0x0080;
const EINVAL_CODE: u64 = 22;

const AIO_ALLDONE_VAL: u64 = 0x4;
const LIO_WRITE: i32 = 0x1;
const LIO_READ: i32 = 0x2;
const LIO_WAIT: u64 = 0x2;

const AIO_DAT_PATH_CS: &[u8] = b"/tmp/m96_aio.dat\0";

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Aiocb64Wire {
    pub aio_fildes: i32,
    pub _pad0: u32,
    pub aio_offset: i64,
    pub aio_buf: u64,
    pub aio_nbytes: u64,
    pub aio_reqprio: i32,
    pub aio_sigevent: [u8; 32],
    pub aio_lio_opcode: i32,
    pub _pad1: u64,
}

const _: () = assert!(core::mem::size_of::<Aiocb64Wire>() == 80);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Timespec64Wire {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

const _: () = assert!(core::mem::size_of::<Timespec64Wire>() == 16);

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call aioctl_entry",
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
fn sys6(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> Result<(u64, u64), u64> {
    unsafe { bsd_syscall6(num, a0, a1, a2, a3, a4, a5) }
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = sys6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0);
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

fn cleanup_file(fd: u64) {
    let _ = sys6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let _ = sys6(SYS_UNLINK, AIO_DAT_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
}

#[no_mangle]
pub extern "C" fn aioctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `"/tmp/m96_aio.dat"` (`O_CREAT | O_RDWR | O_TRUNC = 0x0602`, mode `0o644`)
    let Ok((fd_raw, _)) = sys6(
        SYS_OPEN,
        AIO_DAT_PATH_CS.as_ptr() as u64,
        O_CREAT_RDWR_TRUNC,
        0o644,
        0,
        0,
        0,
    ) else {
        write_all(2, b"aioctl: open /tmp/m96_aio.dat failed\n");
        return 1;
    };
    let fd = fd_raw as i32;

    // 2. Submit `#319 aio_write` (`"RXNU-AIO-M96"`, 12B @ offset 0)
    let init_payload: &[u8; 12] = b"RXNU-AIO-M96";
    let write_cb = Aiocb64Wire {
        aio_fildes: fd,
        _pad0: 0,
        aio_offset: 0,
        aio_buf: init_payload.as_ptr() as u64,
        aio_nbytes: init_payload.len() as u64,
        aio_reqprio: 0,
        aio_sigevent: [0u8; 32],
        aio_lio_opcode: 0,
        _pad1: 0,
    };
    let write_cb_va = (&write_cb as *const Aiocb64Wire) as u64;
    if !matches!(sys6(SYS_AIO_WRITE, write_cb_va, 0, 0, 0, 0, 0), Ok((0, _))) {
        cleanup_file(fd_raw);
        write_all(2, b"aioctl: #319 aio_write failed\n");
        return 2;
    }
    if !matches!(sys6(SYS_AIO_ERROR, write_cb_va, 0, 0, 0, 0, 0), Ok((0, _))) {
        cleanup_file(fd_raw);
        write_all(2, b"aioctl: #317 aio_error did not return 0\n");
        return 3;
    }
    if !matches!(sys6(SYS_AIO_RETURN, write_cb_va, 0, 0, 0, 0, 0), Ok((12, _))) {
        cleanup_file(fd_raw);
        write_all(2, b"aioctl: #314 aio_return did not return 12\n");
        return 4;
    }
    if !matches!(
        sys6(SYS_AIO_RETURN, write_cb_va, 0, 0, 0, 0, 0),
        Err(EINVAL_CODE)
    ) {
        cleanup_file(fd_raw);
        write_all(2, b"aioctl: second #314 aio_return did not fail with EINVAL\n");
        return 5;
    }

    // 3. Submit `#320 lio_listio(LIO_WAIT, [write_cb("@12", 12, 3B), read_cb(0, 15B)], 2, 0)`
    let suffix_payload: &[u8; 3] = b"@12";
    let mut read_buf = [0u8; 15];
    let lio_w_cb = Aiocb64Wire {
        aio_fildes: fd,
        _pad0: 0,
        aio_offset: 12,
        aio_buf: suffix_payload.as_ptr() as u64,
        aio_nbytes: suffix_payload.len() as u64,
        aio_reqprio: 0,
        aio_sigevent: [0u8; 32],
        aio_lio_opcode: LIO_WRITE,
        _pad1: 0,
    };
    let lio_r_cb = Aiocb64Wire {
        aio_fildes: fd,
        _pad0: 0,
        aio_offset: 0,
        aio_buf: read_buf.as_mut_ptr() as u64,
        aio_nbytes: read_buf.len() as u64,
        aio_reqprio: 0,
        aio_sigevent: [0u8; 32],
        aio_lio_opcode: LIO_READ,
        _pad1: 0,
    };
    let lio_list: [u64; 2] = [
        (&lio_w_cb as *const Aiocb64Wire) as u64,
        (&lio_r_cb as *const Aiocb64Wire) as u64,
    ];
    if !matches!(
        sys6(
            SYS_LIO_LISTIO,
            LIO_WAIT,
            lio_list.as_ptr() as u64,
            2,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        cleanup_file(fd_raw);
        write_all(2, b"aioctl: #320 lio_listio failed\n");
        return 6;
    }

    let timeout = Timespec64Wire {
        tv_sec: 0,
        tv_nsec: 1_000_000,
    };
    if !matches!(
        sys6(
            SYS_AIO_SUSPEND,
            lio_list.as_ptr() as u64,
            2,
            (&timeout as *const Timespec64Wire) as u64,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        cleanup_file(fd_raw);
        write_all(2, b"aioctl: #315 aio_suspend failed\n");
        return 7;
    }

    if !matches!(
        sys6(SYS_AIO_CANCEL, fd_raw, 0, 0, 0, 0, 0),
        Ok((AIO_ALLDONE_VAL, _))
    ) {
        cleanup_file(fd_raw);
        write_all(2, b"aioctl: #316 aio_cancel did not return AIO_ALLDONE\n");
        return 8;
    }

    if !matches!(sys6(SYS_AIO_RETURN, lio_list[0], 0, 0, 0, 0, 0), Ok((3, _)))
        || !matches!(sys6(SYS_AIO_RETURN, lio_list[1], 0, 0, 0, 0, 0), Ok((15, _)))
        || &read_buf != b"RXNU-AIO-M96@12"
    {
        cleanup_file(fd_raw);
        write_all(2, b"aioctl: lio_listio completion or payload mismatch\n");
        return 9;
    }

    // Exercise `#313 aio_fsync` and consume its completion record
    let fsync_cb = Aiocb64Wire {
        aio_fildes: fd,
        _pad0: 0,
        aio_offset: 0,
        aio_buf: 0,
        aio_nbytes: 0,
        aio_reqprio: 0,
        aio_sigevent: [0u8; 32],
        aio_lio_opcode: 0,
        _pad1: 0,
    };
    let fsync_cb_va = (&fsync_cb as *const Aiocb64Wire) as u64;
    if !matches!(
        sys6(SYS_AIO_FSYNC, O_SYNC_AIO, fsync_cb_va, 0, 0, 0, 0),
        Ok((0, _))
    ) || !matches!(sys6(SYS_AIO_ERROR, fsync_cb_va, 0, 0, 0, 0, 0), Ok((0, _)))
        || !matches!(sys6(SYS_AIO_RETURN, fsync_cb_va, 0, 0, 0, 0, 0), Ok((0, _)))
    {
        cleanup_file(fd_raw);
        write_all(2, b"aioctl: #313 aio_fsync lifecycle failed\n");
        return 10;
    }

    // 4. Close + unlink `"/tmp/m96_aio.dat"` and query `sysctl [1, 177]`
    let _ = sys6(SYS_CLOSE, fd_raw, 0, 0, 0, 0, 0);
    if sys6(SYS_UNLINK, AIO_DAT_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"aioctl: unlink /tmp/m96_aio.dat failed\n");
        return 11;
    }

    let mib: [i32; 2] = [1, KERN_POSIX_AIO_SUMMARY_OID];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if sys6(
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
        write_all(2, b"aioctl: sysctl [1, 177] failed\n");
        return 12;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"reads=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"writes=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"fsyncs=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"lio_batches=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"suspends=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"cancels=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"bytes=").unwrap_or(0) < 30
    {
        write_all(2, b"aioctl: unexpected posix_aio_summary telemetry\n");
        return 13;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"aioctl: aio_rw=OK single_consume=EINVAL lio_batch=2 cancel=ALLDONE ",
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
