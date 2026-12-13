#![no_std]
#![no_main]

//! `/usr/bin/wdogctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M99 (`v18.4.0`) Intel 6300ESB PCIe Hardware Watchdog (`8086:25ab`, VT-d Domain `20`),
//! BSD `/dev/watchdog0`, and `sysctl [1, 180]` (`kern.hw_watchdog_summary`):
//! 1. Opens `/dev/watchdog0` (`O_RDWR = 2`) and queries `WDIOC_GETINFO` (`0x4020_5701`, 32 bytes)
//!    verifying `vtd_domain == 20` and `last_vtd_fsts == 0`.
//! 2. Calls `WDIOC_SETTIMEOUT` (`0xC004_5702`) with `0` verifying `EINVAL` (`22`), then with `45`
//!    (`45s`) verifying `0` return and `WDIOC_GETTIMEOUT` (`0x4004_5703`) `== 45`.
//! 3. Arms via `WDIOC_SETOPTIONS` (`WDIOS_ENABLECARD = 2`), sends 2 `WDIOC_KEEPALIVE` (`0x8004_5704`)
//!    heartbeats, and disarms cleanly via `WDIOC_SETOPTIONS` (`WDIOS_MAGICCLOSE = 4`).
//! 4. Closes `/dev/watchdog0`, queries `sysctl [1, 180]`, and prints:
//!    `wdogctl: dev=/dev/watchdog0 timeout=45s keepalive=2 magic_disarm=OK <summary> status=OK\n`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;
const EINVAL: u64 = 22;

const WDIOC_GETINFO: u64 = 0x4020_5701;
const WDIOC_SETTIMEOUT: u64 = 0xC004_5702;
const WDIOC_GETTIMEOUT: u64 = 0x4004_5703;
const WDIOC_KEEPALIVE: u64 = 0x8004_5704;
const WDIOC_SETOPTIONS: u64 = 0x8004_5705;

const WDIOS_ENABLECARD: u32 = 0x02;
const WDIOS_MAGICCLOSE: u32 = 0x04;

const KERN_HW_WATCHDOG_SUMMARY_OID: i32 = 180;
const EXPECTED_VTD_DOMAIN: u32 = 20;
const TARGET_TIMEOUT_SECS: u32 = 45;

#[repr(C)]
#[derive(Clone, Copy)]
struct WatchdogInfoWire {
    hw_online: u32,
    vtd_domain: u32,
    armed: u32,
    timeout_secs: u32,
    keepalive_pings: u64,
    last_vtd_fsts: u32,
    magic_disarms: u32,
}

impl WatchdogInfoWire {
    const fn zeroed() -> Self {
        Self {
            hw_online: 0,
            vtd_domain: 0,
            armed: 0,
            timeout_secs: 0,
            keepalive_pings: 0,
            last_vtd_fsts: 0,
            magic_disarms: 0,
        }
    }
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call wdogctl_entry",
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
pub unsafe extern "C" fn wdogctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/watchdog0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/watchdog0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"wdogctl: open /dev/watchdog0 failed\n");
            return 1;
        }
    };

    // 2. Query `WDIOC_GETINFO` (32 bytes) verifying `vtd_domain == 20` and `last_vtd_fsts == 0`.
    let mut info = WatchdogInfoWire::zeroed();
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        WDIOC_GETINFO,
        (&mut info as *mut WatchdogInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"wdogctl: WDIOC_GETINFO failed\n");
        return 2;
    }
    if info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.last_vtd_fsts != 0
        || info.hw_online > 1
        || info.armed > 1
        || info.timeout_secs == 0
        || info.keepalive_pings == u64::MAX
        || info.magic_disarms == u32::MAX
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"wdogctl: WDIOC_GETINFO unexpected domain or VT-d FSTS\n");
        return 3;
    }

    // 3. Call `WDIOC_SETTIMEOUT` with `0` verifying `EINVAL` (`22`).
    let mut invalid_timeout: u32 = 0;
    match bsd_syscall6(
        SYS_IOCTL,
        fd,
        WDIOC_SETTIMEOUT,
        (&mut invalid_timeout as *mut u32) as u64,
        0,
        0,
        0,
    ) {
        Err(errno) if errno == EINVAL => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"wdogctl: WDIOC_SETTIMEOUT(0) did not return EINVAL\n");
            return 4;
        }
    }

    // 4. Call `WDIOC_SETTIMEOUT` with `45` (`45s`) and verify `WDIOC_GETTIMEOUT == 45`.
    let mut set_timeout: u32 = TARGET_TIMEOUT_SECS;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        WDIOC_SETTIMEOUT,
        (&mut set_timeout as *mut u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || set_timeout != TARGET_TIMEOUT_SECS
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"wdogctl: WDIOC_SETTIMEOUT(45) failed\n");
        return 5;
    }

    let mut got_timeout: u32 = 0;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        WDIOC_GETTIMEOUT,
        (&mut got_timeout as *mut u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || got_timeout != TARGET_TIMEOUT_SECS
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"wdogctl: WDIOC_GETTIMEOUT mismatch\n");
        return 6;
    }

    // 5. Arm card via `WDIOC_SETOPTIONS` (`WDIOS_ENABLECARD = 2`).
    let opt_enable: u32 = WDIOS_ENABLECARD;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        WDIOC_SETOPTIONS,
        (&opt_enable as *const u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"wdogctl: WDIOC_SETOPTIONS(WDIOS_ENABLECARD) failed\n");
        return 7;
    }

    // 6. Send 2 `WDIOC_KEEPALIVE` heartbeats.
    let mut ping_idx = 0u32;
    while ping_idx < 2 {
        let token: u32 = ping_idx + 1;
        if bsd_syscall6(
            SYS_IOCTL,
            fd,
            WDIOC_KEEPALIVE,
            (&token as *const u32) as u64,
            0,
            0,
            0,
        )
        .is_err()
        {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"wdogctl: WDIOC_KEEPALIVE failed\n");
            return 8;
        }
        ping_idx += 1;
    }

    // 7. Disarm cleanly via `WDIOC_SETOPTIONS` (`WDIOS_MAGICCLOSE = 4`).
    let opt_magic_close: u32 = WDIOS_MAGICCLOSE;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        WDIOC_SETOPTIONS,
        (&opt_magic_close as *const u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"wdogctl: WDIOC_SETOPTIONS(WDIOS_MAGICCLOSE) failed\n");
        return 9;
    }

    // 8. Close `/dev/watchdog0` and query `sysctl [1, 180]` (`kern.hw_watchdog_summary`).
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);

    let mib: [i32; 2] = [1, KERN_HW_WATCHDOG_SUMMARY_OID];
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
        write_all(2, b"wdogctl: sysctl [1, 180] failed\n");
        return 10;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN as u64)
        || parse_kv_u64(summary, b"armed=") != Some(0)
        || parse_kv_u64(summary, b"timeout_s=") != Some(TARGET_TIMEOUT_SECS as u64)
        || parse_kv_u64(summary, b"pings=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"magic_disarms=").unwrap_or(0) < 1
        || seq < 6
        || (seq & 1) != 0
    {
        write_all(2, b"wdogctl: unexpected hw_watchdog_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 11;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"wdogctl: dev=/dev/watchdog0 timeout=45s keepalive=2 magic_disarm=OK ",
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
