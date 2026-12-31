#![no_std]
#![no_main]

//! `/usr/bin/fswatch` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising real-time XNU `kqueue` `EVFILT_VNODE` (`-4`) and `/dev/fsevents` (`FSEVENTS_CLONE`,
//! `FSEVENTS_GET_CURRENT_ID`, binary `kfs_event` + `FSE_ARG_DONE = 0xb33f` TLV packets).

mod helpers;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use helpers::*;

mod p65_ext;
use p65_ext::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call fswatch_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

unsafe fn run_oneshot_watch(path_cptr: *const u8, path_bytes: &[u8]) -> i32 {
    let fd = match bsd_syscall6(SYS_OPEN, path_cptr as u64, O_RDONLY, 0, 0, 0, 0) {
        Ok(v) => v as i32,
        Err(_) => {
            bsd_write(2, b"fswatch: open target failed\n");
            return 1;
        }
    };
    let kq = match bsd_syscall6(SYS_KQUEUE, 0, 0, 0, 0, 0, 0) {
        Ok(v) => v as i32,
        Err(_) => return 1,
    };
    let mut ch = [0u8; 32];
    encode_kevent32(
        &mut ch,
        fd as u64,
        EVFILT_VNODE,
        EV_ADD | EV_ONESHOT,
        0x01FF,
        0,
        0,
    );
    let zero_ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if bsd_syscall6(
        SYS_KEVENT,
        kq as u64,
        ch.as_ptr() as u64,
        1,
        0,
        0,
        (&zero_ts as *const Timespec) as u64,
    )
    .is_err()
    {
        return 1;
    }
    let nap = Timespec {
        tv_sec: 0,
        tv_nsec: 10_000_000,
    };
    let mut ev = [0u8; 32];
    for _ in 0..500 {
        if let Ok(n) = bsd_syscall6(
            SYS_KEVENT,
            kq as u64,
            0,
            0,
            ev.as_mut_ptr() as u64,
            1,
            (&zero_ts as *const Timespec) as u64,
        ) {
            if n > 0 {
                let (_, _, ff) = decode_kevent32(&ev);
                bsd_write(1, b"fswatch: event path=");
                bsd_write(1, path_bytes);
                bsd_write(1, b" fflags=");
                write_u32_hex(1, ff);
                bsd_write(1, b"\n");
                let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
                let _ = bsd_syscall6(SYS_CLOSE, kq as u64, 0, 0, 0, 0, 0);
                return 0;
            }
        }
        let _ = bsd_syscall6(
            SYS_SEMWAIT_SIGNAL,
            0,
            0,
            1,
            1,
            nap.tv_sec.max(0) as u64,
            nap.tv_nsec.clamp(0, 999_999_999) as u64,
        );
    }
    let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, kq as u64, 0, 0, 0, 0, 0);
    bsd_write(2, b"fswatch: timed out waiting for vnode event\n");
    1
}

#[no_mangle]
pub unsafe extern "C" fn fswatch_entry(argc: usize, argv: *const *const u8) -> i32 {
    if argc < 3 {
        bsd_write(
            2,
            b"usage: fswatch [--selftest <path> | -1 <existing_path>]\n",
        );
        return 1;
    }
    let mode = cstr_slice(*argv.add(1));
    let arg_ptr = *argv.add(2);
    let arg_bytes = cstr_slice(arg_ptr);
    if mode == b"--selftest" {
        run_fsevents_and_vnode_selftest(arg_bytes)
    } else if mode == b"-1" {
        run_oneshot_watch(arg_ptr, arg_bytes)
    } else {
        bsd_write(2, b"fswatch: unknown option\n");
        1
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let _ = bsd_syscall6(1, 99, 0, 0, 0, 0, 0);
        asm!("ud2", options(noreturn));
    }
}
