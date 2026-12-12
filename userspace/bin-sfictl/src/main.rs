#![no_std]
#![no_main]

//! `/usr/bin/sfictl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M77 (`v14.2.0`) Darwin `#456 sfi_ctl` / `#457 sfi_pidctl` Selective Forced Idle
//! Thermal/Energy Duty-Cycle Engine (`xnu/bsd/sys/sfi.h`, `xnu/osfmk/mach/sfi_class.h`):
//! 1. `#456 sfi_ctl(SFI_SET_WINDOW, 0, 20_000, 0)` + `SFI_GET_WINDOW == 20_000`.
//! 2. `#456 sfi_ctl(SET_CLASS_OFFTIME)` for `SFI_CLASS_DARWIN_BG (1)` = `12_000` us (`40%` duty)
//!    and `SFI_CLASS_APP_NAP (2)` = `8_000` us (`60%` duty), verified via `GET_CLASS_OFFTIME`.
//! 3. Verifies `SET_CLASS_OFFTIME` overflow (`25_000 > 20_000`) returns `EINVAL (22)` and sub-minimum
//!    `20` us clamps to `100` us (`MIN_SFI_OFFTIME_USEC`) on `SFI_CLASS_MANAGED_FOCAL (3)`.
//! 4. Exercises `#457 sfi_pidctl` `PID_SET_FLAGS(getpid(), SFI_PROCESS_SET_MANAGED)` + `PID_GET_FLAGS == 1`,
//!    verifies invalid `flags = 3` returns `EINVAL (22)`, restores `SFI_PROCESS_SET_UNMANAGED (2)`,
//!    verifies unconditional `SFI_SET_WINDOW(0)` disable and restores `20_000` us, then validates
//!    `sysctl kern.sfi_policy_summary` (`[1, 158]`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_GETPID: u32 = 20;
const SYS_SYSCTL: u32 = 202;
const SYS_SFI_CTL: u32 = 456;
const SYS_SFI_PIDCTL: u32 = 457;

const EINVAL: u64 = 22;

const SFI_CTL_OPERATION_SFI_SET_WINDOW: u64 = 0x0000_0001;
const SFI_CTL_OPERATION_SFI_GET_WINDOW: u64 = 0x0000_0002;
const SFI_CTL_OPERATION_SET_CLASS_OFFTIME: u64 = 0x0000_0003;
const SFI_CTL_OPERATION_GET_CLASS_OFFTIME: u64 = 0x0000_0004;

const SFI_PIDCTL_OPERATION_PID_SET_FLAGS: u64 = 0x0000_0001;
const SFI_PIDCTL_OPERATION_PID_GET_FLAGS: u64 = 0x0000_0002;

const SFI_PROCESS_SET_MANAGED: u64 = 0x0000_0001;
const SFI_PROCESS_SET_UNMANAGED: u64 = 0x0000_0002;
const SFI_PROCESS_SET_MANAGED_MASK: u64 = 0x0000_0003;

const SFI_CLASS_UNSPECIFIED: u64 = 0;
const SFI_CLASS_DARWIN_BG: u64 = 1;
const SFI_CLASS_APP_NAP: u64 = 2;
const SFI_CLASS_MANAGED_FOCAL: u64 = 3;

const KERN_SFI_POLICY_SUMMARY_OID: i32 = 158;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call sfictl_entry",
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

#[no_mangle]
pub unsafe extern "C" fn sfictl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Set system SFI window to `20_000` us (`20 ms`) and verify `SFI_GET_WINDOW == 20_000`
    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_SFI_SET_WINDOW,
        SFI_CLASS_UNSPECIFIED,
        20_000,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sfictl: SFI_SET_WINDOW(20000) failed\n");
        return 1;
    }

    let mut got_win: u64 = 0;
    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_SFI_GET_WINDOW,
        SFI_CLASS_UNSPECIFIED,
        0,
        (&mut got_win as *mut u64) as u64,
        0,
        0,
    )
    .is_err()
        || got_win != 20_000
    {
        write_all(2, b"sfictl: SFI_GET_WINDOW mismatch\n");
        return 2;
    }

    // 2. Configure `SFI_CLASS_DARWIN_BG (1)` = `12_000` us (`40%`) & `SFI_CLASS_APP_NAP (2)` = `8_000` us (`60%`)
    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_SET_CLASS_OFFTIME,
        SFI_CLASS_DARWIN_BG,
        12_000,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sfictl: SET_CLASS_OFFTIME(DARWIN_BG, 12000) failed\n");
        return 3;
    }

    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_SET_CLASS_OFFTIME,
        SFI_CLASS_APP_NAP,
        8_000,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sfictl: SET_CLASS_OFFTIME(APP_NAP, 8000) failed\n");
        return 4;
    }

    let mut bg_off: u64 = 0;
    let mut nap_off: u64 = 0;
    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_GET_CLASS_OFFTIME,
        SFI_CLASS_DARWIN_BG,
        0,
        (&mut bg_off as *mut u64) as u64,
        0,
        0,
    )
    .is_err()
        || bg_off != 12_000
    {
        write_all(2, b"sfictl: GET_CLASS_OFFTIME(DARWIN_BG) mismatch\n");
        return 5;
    }
    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_GET_CLASS_OFFTIME,
        SFI_CLASS_APP_NAP,
        0,
        (&mut nap_off as *mut u64) as u64,
        0,
        0,
    )
    .is_err()
        || nap_off != 8_000
    {
        write_all(2, b"sfictl: GET_CLASS_OFFTIME(APP_NAP) mismatch\n");
        return 6;
    }

    // 3. Verify `25_000 > 20_000` fails with `EINVAL (22)`, shrinking window `< 12_000` fails with `EINVAL`,
    //    and sub-minimum `20` us clamps to `100` us on `SFI_CLASS_MANAGED_FOCAL (3)`
    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_SET_CLASS_OFFTIME,
        SFI_CLASS_DARWIN_BG,
        25_000,
        0,
        0,
        0,
    ) != Err(EINVAL)
    {
        write_all(2, b"sfictl: overflow SET_CLASS_OFFTIME did not return EINVAL\n");
        return 7;
    }

    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_SFI_SET_WINDOW,
        SFI_CLASS_UNSPECIFIED,
        10_000,
        0,
        0,
        0,
    ) != Err(EINVAL)
    {
        write_all(2, b"sfictl: SFI_SET_WINDOW below active offtime did not return EINVAL\n");
        return 8;
    }

    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_SET_CLASS_OFFTIME,
        SFI_CLASS_MANAGED_FOCAL,
        20,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sfictl: SET_CLASS_OFFTIME(MANAGED_FOCAL, 20) failed\n");
        return 9;
    }

    let mut focal_off: u64 = 0;
    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_GET_CLASS_OFFTIME,
        SFI_CLASS_MANAGED_FOCAL,
        0,
        (&mut focal_off as *mut u64) as u64,
        0,
        0,
    )
    .is_err()
        || focal_off != 100
    {
        write_all(2, b"sfictl: MANAGED_FOCAL did not clamp to 100 us\n");
        return 10;
    }

    // 4. Exercise `#457 sfi_pidctl` (`PID_SET_FLAGS` / `PID_GET_FLAGS`) on `getpid()`
    let Ok((my_pid, _)) = bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"sfictl: getpid failed\n");
        return 11;
    };

    if bsd_syscall6(
        SYS_SFI_PIDCTL,
        SFI_PIDCTL_OPERATION_PID_SET_FLAGS,
        my_pid,
        SFI_PROCESS_SET_MANAGED,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sfictl: PID_SET_FLAGS(MANAGED) failed\n");
        return 12;
    }

    let mut pflags: u32 = 0;
    if bsd_syscall6(
        SYS_SFI_PIDCTL,
        SFI_PIDCTL_OPERATION_PID_GET_FLAGS,
        my_pid,
        0,
        (&mut pflags as *mut u32) as u64,
        0,
        0,
    )
    .is_err()
        || (pflags as u64) != SFI_PROCESS_SET_MANAGED
    {
        write_all(2, b"sfictl: PID_GET_FLAGS != SFI_PROCESS_SET_MANAGED\n");
        return 13;
    }

    if bsd_syscall6(
        SYS_SFI_PIDCTL,
        SFI_PIDCTL_OPERATION_PID_SET_FLAGS,
        my_pid,
        SFI_PROCESS_SET_MANAGED_MASK,
        0,
        0,
        0,
    ) != Err(EINVAL)
    {
        write_all(2, b"sfictl: invalid flags=3 did not return EINVAL\n");
        return 14;
    }

    if bsd_syscall6(
        SYS_SFI_PIDCTL,
        SFI_PIDCTL_OPERATION_PID_SET_FLAGS,
        my_pid,
        SFI_PROCESS_SET_UNMANAGED,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sfictl: PID_SET_FLAGS(UNMANAGED) failed\n");
        return 15;
    }

    // 5. Verify unconditional `SFI_SET_WINDOW(0)` disable and restore `20_000` us for `sysctl [1, 158]`
    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_SFI_SET_WINDOW,
        SFI_CLASS_UNSPECIFIED,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sfictl: SFI_SET_WINDOW(0) disable failed\n");
        return 16;
    }

    let mut disabled_win: u64 = 1;
    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_SFI_GET_WINDOW,
        SFI_CLASS_UNSPECIFIED,
        0,
        (&mut disabled_win as *mut u64) as u64,
        0,
        0,
    )
    .is_err()
        || disabled_win != 0
    {
        write_all(2, b"sfictl: SFI_GET_WINDOW after disable != 0\n");
        return 17;
    }

    if bsd_syscall6(
        SYS_SFI_CTL,
        SFI_CTL_OPERATION_SFI_SET_WINDOW,
        SFI_CLASS_UNSPECIFIED,
        20_000,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sfictl: SFI_SET_WINDOW(20000) restore failed\n");
        return 18;
    }

    // 6. Query `sysctl kern.sfi_policy_summary` (`[1, 158]`)
    let mib: [i32; 2] = [1, KERN_SFI_POLICY_SUMMARY_OID];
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
        write_all(2, b"sfictl: sysctl [1, 158] failed\n");
        return 19;
    }
    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"window_us=") != Some(20_000)
        || parse_kv_u64(summary, b"bg_off_us=") != Some(12_000)
        || parse_kv_u64(summary, b"nap_off_us=") != Some(8_000)
        || parse_kv_u64(summary, b"win_ops=").unwrap_or(0) < 3
        || parse_kv_u64(summary, b"class_ops=").unwrap_or(0) < 3
        || parse_kv_u64(summary, b"pid_ops=").unwrap_or(0) < 2
    {
        write_all(2, b"sfictl: unexpected sfi_policy_summary telemetry\n");
        return 20;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"sfictl: win_20ms=OK clamp_100us=OK overflow_einval=OK pid_managed=OK ",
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
