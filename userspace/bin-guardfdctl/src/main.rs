#![no_std]
#![no_main]

//! `/usr/bin/guardfdctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M75 (`v14.0.0` GA) Darwin `guarded_fd` Fine-Grained Descriptor Protection
//! (`#441..#444`, `#484..#487`) & `EXC_GUARD` (`GUARD_TYPE_FD = 0x2`) Violation Trap Engine:
//! 1. `#441 guarded_open_np("/private/tmp/m75_guard.bin", &guard1, GUARD_CLOSE | GUARD_DUP | GUARD_FILEPORT | GUARD_WRITE, O_CREAT | O_RDWR | O_TRUNC, 0o600)`.
//! 2. Unguarded `#6 close`, `#41 dup`, `#430 fileport_makeport`, and `#4 write` non-fatal `EPERM (1)` traps.
//! 3. `#485 guarded_write_np` mismatch (`EPERM = 1`), then `#485 guarded_write_np`, `#486 guarded_pwrite_np`,
//!    and `#487 guarded_writev_np` (`2` `iovec`s) with `guard1`, verified via `#153 pread` & `#3 read`.
//! 4. `#2 fork` + `#7 wait4` verifying immutable close-on-fork (`EBADF = 9` in child on `GUARD_CLOSE` FD).
//! 5. `#444 change_fdguard_np` (`guard1 -> guard2`), `#442 guarded_close_np`, `#443 guarded_kqueue_np` +
//!    `#442 guarded_close_np`, and `sysctl kern.guarded_fd_summary` (`[1, 156]`).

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
    "call guardfdctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn guardfdctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let path = b"/private/tmp/m75_guard.bin\0";
    let _ = bsd_syscall6(SYS_UNLINK, path.as_ptr() as u64, 0, 0, 0, 0, 0);

    // 1. `#441 guarded_open_np` with `GUARD_CLOSE | GUARD_DUP | GUARD_FILEPORT | GUARD_WRITE`
    let guard1: u64 = GUARD1;
    let init_gflags: u64 = GUARD_CLOSE | GUARD_DUP | GUARD_FILEPORT | GUARD_WRITE;
    let Ok((fd, _)) = bsd_syscall6(
        SYS_GUARDED_OPEN_NP,
        path.as_ptr() as u64,
        (&guard1 as *const u64) as u64,
        init_gflags,
        O_CREAT | O_RDWR | O_TRUNC,
        0o600,
        0,
    ) else {
        write_all(2, b"guardfdctl: guarded_open_np failed\n");
        return 1;
    };

    // 2. Verify unguarded `close`, `dup`, `fileport_makeport`, and `write` all trap with `EPERM (1)`
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) != Err(EPERM) {
        write_all(2, b"guardfdctl: unguarded close did not return EPERM\n");
        return 2;
    }
    if bsd_syscall6(SYS_DUP, fd, 0, 0, 0, 0, 0) != Err(EPERM) {
        write_all(2, b"guardfdctl: dup did not return EPERM\n");
        return 3;
    }
    let mut port: u32 = 0;
    if bsd_syscall6(
        SYS_FILEPORT_MAKEPORT,
        fd,
        (&mut port as *mut u32) as u64,
        0,
        0,
        0,
        0,
    ) != Err(EPERM)
    {
        write_all(2, b"guardfdctl: fileport_makeport did not return EPERM\n");
        return 4;
    }
    let denied_payload = b"UNGUARDED";
    if bsd_syscall6(
        SYS_WRITE,
        fd,
        denied_payload.as_ptr() as u64,
        denied_payload.len() as u64,
        0,
        0,
        0,
    ) != Err(EPERM)
    {
        write_all(2, b"guardfdctl: unguarded write did not return EPERM\n");
        return 5;
    }

    // 3. Verify `#485 guarded_write_np` mismatch (`EPERM`), then `#485`, `#487` (`2` iovecs), and `#486`
    let bad_guard: u64 = WRONG_GUARD;
    if bsd_syscall6(
        SYS_GUARDED_WRITE_NP,
        fd,
        (&bad_guard as *const u64) as u64,
        denied_payload.as_ptr() as u64,
        denied_payload.len() as u64,
        0,
        0,
    ) != Err(EPERM)
    {
        write_all(2, b"guardfdctl: guarded_write_np wrong guard did not return EPERM\n");
        return 6;
    }

    let hdr = b"RXNU-";
    let Ok((nw1, _)) = bsd_syscall6(
        SYS_GUARDED_WRITE_NP,
        fd,
        (&guard1 as *const u64) as u64,
        hdr.as_ptr() as u64,
        hdr.len() as u64,
        0,
        0,
    ) else {
        write_all(2, b"guardfdctl: guarded_write_np failed\n");
        return 7;
    };
    if nw1 != 5 {
        return 7;
    }

    let seg_a = b"xxxx";
    let seg_b = b"-GUARDED";
    let iovs = [
        IoVec {
            iov_base: seg_a.as_ptr() as u64,
            iov_len: seg_a.len() as u64,
        },
        IoVec {
            iov_base: seg_b.as_ptr() as u64,
            iov_len: seg_b.len() as u64,
        },
    ];
    let Ok((nwv, _)) = bsd_syscall6(
        SYS_GUARDED_WRITEV_NP,
        fd,
        (&guard1 as *const u64) as u64,
        iovs.as_ptr() as u64,
        2,
        0,
        0,
    ) else {
        write_all(2, b"guardfdctl: guarded_writev_np failed\n");
        return 8;
    };
    if nwv != 12 {
        return 8;
    }

    let patch = b"M75!";
    let Ok((npw, _)) = bsd_syscall6(
        SYS_GUARDED_PWRITE_NP,
        fd,
        (&guard1 as *const u64) as u64,
        patch.as_ptr() as u64,
        patch.len() as u64,
        5,
        0,
    ) else {
        write_all(2, b"guardfdctl: guarded_pwrite_np failed\n");
        return 9;
    };
    if npw != 4 {
        return 9;
    }

    let expected = b"RXNU-M75!-GUARDED";
    let mut pread_buf = [0u8; 17];
    let Ok((npr, _)) = bsd_syscall6(
        SYS_PREAD,
        fd,
        pread_buf.as_mut_ptr() as u64,
        pread_buf.len() as u64,
        0,
        0,
        0,
    ) else {
        return 10;
    };
    if npr != 17 || &pread_buf != expected {
        write_all(2, b"guardfdctl: pread verification mismatch\n");
        return 10;
    }

    if bsd_syscall6(SYS_LSEEK, fd, 0, SEEK_SET, 0, 0, 0).is_err() {
        return 11;
    }
    let mut read_buf = [0u8; 17];
    let Ok((nrd, _)) = bsd_syscall6(
        SYS_READ,
        fd,
        read_buf.as_mut_ptr() as u64,
        read_buf.len() as u64,
        0,
        0,
        0,
    ) else {
        return 11;
    };
    if nrd != 17 || &read_buf != expected {
        write_all(2, b"guardfdctl: read verification mismatch\n");
        return 11;
    }

    // 4. `#2 fork` + `#7 wait4` verifying immutable close-on-fork (`EBADF = 9` in child)
    let Ok((child_pid, is_child)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"guardfdctl: fork failed\n");
        return 12;
    };
    if is_child != 0 || child_pid == 0 {
        let mut cbuf = [0u8; 4];
        let code = match bsd_syscall6(
            SYS_READ,
            fd,
            cbuf.as_mut_ptr() as u64,
            cbuf.len() as u64,
            0,
            0,
            0,
        ) {
            Err(err) => err & 0xFF,
            Ok(_) => 200,
        };
        let _ = bsd_syscall6(SYS_EXIT, code, 0, 0, 0, 0, 0);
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
        return 13;
    }
    let child_err = ((wstatus >> 8) & 0xFF) as u64;
    if child_err != EBADF {
        write_all(2, b"guardfdctl: child did not observe EBADF on GUARD_CLOSE fd\n");
        return 14;
    }

    // 5. Rotate `guard1 -> guard2` via `#444 change_fdguard_np`, `#442 guarded_close_np`,
    //    and test `#443 guarded_kqueue_np` + `#442 guarded_close_np`
    let guard2: u64 = GUARD2;
    let next_gflags: u64 = GUARD_CLOSE | GUARD_DUP;
    if bsd_syscall6(
        SYS_CHANGE_FDGUARD_NP,
        fd,
        (&guard1 as *const u64) as u64,
        init_gflags,
        (&guard2 as *const u64) as u64,
        next_gflags,
        0,
    )
    .is_err()
    {
        write_all(2, b"guardfdctl: change_fdguard_np failed\n");
        return 15;
    }
    if bsd_syscall6(
        SYS_GUARDED_CLOSE_NP,
        fd,
        (&guard2 as *const u64) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"guardfdctl: guarded_close_np(file) failed\n");
        return 16;
    }

    let Ok((kq_fd, _)) = bsd_syscall6(
        SYS_GUARDED_KQUEUE_NP,
        (&guard2 as *const u64) as u64,
        GUARD_CLOSE | GUARD_DUP,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"guardfdctl: guarded_kqueue_np failed\n");
        return 17;
    };
    if bsd_syscall6(
        SYS_GUARDED_CLOSE_NP,
        kq_fd,
        (&guard2 as *const u64) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"guardfdctl: guarded_close_np(kqueue) failed\n");
        return 18;
    }

    let _ = bsd_syscall6(SYS_UNLINK, path.as_ptr() as u64, 0, 0, 0, 0, 0);

    // Query `sysctl kern.guarded_fd_summary` (`[1, 156]`)
    let mib: [i32; 2] = [1, 156];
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
        write_all(2, b"guardfdctl: sysctl [1, 156] failed\n");
        return 19;
    }
    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"opens=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"closes=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"writes=").unwrap_or(0) < 3
        || parse_kv_u64(summary, b"changes=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"violations=").unwrap_or(0) < 5
    {
        write_all(2, b"guardfdctl: unexpected guarded_fd_summary telemetry\n");
        return 20;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"guardfdctl: close_trap=EPERM dup_trap=EPERM write_trap=EPERM fork_clofork=EBADF gwritev=OK ",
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
