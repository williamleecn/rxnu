#![no_std]
#![no_main]

//! `/usr/bin/machbridgectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M91 (`v17.1.0`) Darwin `#531 __mach_bridge_remote_time`,
//! `#527 ntp_adjtime` (`xnu/bsd/sys/timex.h`), `#482 thread_selfusage`, & `sysctl [1, 172]`:
//! 1. Queries `#531 __mach_bridge_remote_time(1_000_000_000)` verifying `1_500_000_000` (`+500 ms`
//!    default T2/Bridge epoch offset).
//! 2. Calls `#527 ntp_adjtime` with `modes = MOD_OFFSET | MOD_FREQUENCY | MOD_NANO`,
//!    `offset = 250_000` (`+250 us` in ns), `freq = 10 * 65536` (`+10 ppm`), verifying `TIME_OK (0)`,
//!    then re-queries `#531(1_000_000_000)` verifying `1_500_260_000`.
//! 3. Calls `#482 thread_selfusage()` twice verifying `u2 > u1 > 0`.
//! 4. Queries `sysctl [1, 172]` (`kern.mach_bridge_time_summary`), prints status line, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;
const SYS_THREAD_SELFUSAGE: u32 = 482;
const SYS_NTP_ADJTIME: u32 = 527;
const SYS_MACH_BRIDGE_REMOTE_TIME: u32 = 531;

const KERN_MACH_BRIDGE_TIME_SUMMARY_OID: i32 = 172;

const MOD_OFFSET: u32 = 0x0001;
const MOD_FREQUENCY: u32 = 0x0002;
const MOD_NANO: u32 = 0x2000;
const TIME_OK: u64 = 0;

const SAMPLE_LOCAL_TS_NS: u64 = 1_000_000_000;
const EXPECTED_INITIAL_REMOTE_NS: u64 = 1_500_000_000;
const SLEW_OFFSET_NS: i64 = 250_000;
const SLEW_FREQ_SCALED_PPM: i64 = 10 * 65_536;
const EXPECTED_SLEWED_REMOTE_NS: u64 = 1_500_260_000;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NtpTimexWire {
    pub modes: u32,
    pub pad0: u32,
    pub offset: i64,
    pub freq: i64,
    pub maxerror: i64,
    pub esterror: i64,
    pub status: i32,
    pub pad1: i32,
    pub constant: i64,
    pub precision: i64,
}

const _: () = assert!(core::mem::size_of::<NtpTimexWire>() == 64);

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machbridgectl_entry",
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

fn append_u64(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    if val == 0 {
        append_bytes(buf, pos, b"0");
        return;
    }
    let mut tmp = [0u8; 20];
    let mut idx = tmp.len();
    while val > 0 {
        idx -= 1;
        tmp[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    append_bytes(buf, pos, &tmp[idx..]);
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
pub unsafe extern "C" fn machbridgectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Query `#531 __mach_bridge_remote_time(1_000_000_000)` -> `1_500_000_000` (`+500 ms` epoch)
    let Ok((remote_init, _)) = bsd_syscall6(
        SYS_MACH_BRIDGE_REMOTE_TIME,
        SAMPLE_LOCAL_TS_NS,
        0,
        0,
        0,
        0,
        0,
    ) else {
        write_all(
            2,
            b"machbridgectl: initial __mach_bridge_remote_time failed\n",
        );
        return 1;
    };
    if remote_init != EXPECTED_INITIAL_REMOTE_NS {
        write_all(
            2,
            b"machbridgectl: initial remote_time did not equal 1500000000\n",
        );
        return 2;
    }

    // 2. `#527 ntp_adjtime`: apply `+250_000 ns` offset and `+10 ppm` (`10 * 65536`) frequency slew
    let mut tx = NtpTimexWire {
        modes: MOD_OFFSET | MOD_FREQUENCY | MOD_NANO,
        pad0: 0,
        offset: SLEW_OFFSET_NS,
        freq: SLEW_FREQ_SCALED_PPM,
        maxerror: 0,
        esterror: 0,
        status: 0,
        pad1: 0,
        constant: 0,
        precision: 0,
    };
    let Ok((ntp_state, _)) = bsd_syscall6(
        SYS_NTP_ADJTIME,
        (&mut tx as *mut NtpTimexWire) as u64,
        0,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"machbridgectl: ntp_adjtime failed\n");
        return 3;
    };
    if ntp_state != TIME_OK
        || tx.offset != SLEW_OFFSET_NS
        || tx.freq != SLEW_FREQ_SCALED_PPM
        || tx.precision != 1
    {
        write_all(2, b"machbridgectl: ntp_adjtime state or snapshot mismatch\n");
        return 4;
    }

    // Re-query `#531 __mach_bridge_remote_time(1_000_000_000)` -> `1_500_260_000`
    let Ok((remote_slew, _)) = bsd_syscall6(
        SYS_MACH_BRIDGE_REMOTE_TIME,
        SAMPLE_LOCAL_TS_NS,
        0,
        0,
        0,
        0,
        0,
    ) else {
        write_all(
            2,
            b"machbridgectl: post-slew __mach_bridge_remote_time failed\n",
        );
        return 5;
    };
    if remote_slew != EXPECTED_SLEWED_REMOTE_NS {
        write_all(
            2,
            b"machbridgectl: slewed remote_time did not equal 1500260000\n",
        );
        return 6;
    }

    // 3. `#482 thread_selfusage()` twice verifying `u2 > u1 > 0`
    let Ok((u1, _)) = bsd_syscall6(SYS_THREAD_SELFUSAGE, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"machbridgectl: first thread_selfusage failed\n");
        return 7;
    };
    let Ok((u2, _)) = bsd_syscall6(SYS_THREAD_SELFUSAGE, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"machbridgectl: second thread_selfusage failed\n");
        return 8;
    };
    if u1 == 0 || u2 <= u1 {
        write_all(2, b"machbridgectl: thread_selfusage not strictly monotonic\n");
        return 9;
    }

    // 4. Query `sysctl [1, 172]` (`kern.mach_bridge_time_summary`) and verify telemetry
    let mib: [i32; 2] = [1, KERN_MACH_BRIDGE_TIME_SUMMARY_OID];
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
        write_all(2, b"machbridgectl: sysctl [1, 172] failed\n");
        return 10;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"bridge_queries=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"ntp_adj_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"ntp_slews=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"selfusage_calls=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"offset_ns=") != Some(SLEW_OFFSET_NS as u64)
        || parse_kv_u64(summary, b"freq_sppm=") != Some(SLEW_FREQ_SCALED_PPM as u64)
    {
        write_all(
            2,
            b"machbridgectl: unexpected mach_bridge_time_summary telemetry\n",
        );
        return 11;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"machbridgectl: remote_slew=");
    append_u64(&mut out, &mut pos, remote_slew);
    append_bytes(&mut out, &mut pos, b" selfusage=OK ");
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
