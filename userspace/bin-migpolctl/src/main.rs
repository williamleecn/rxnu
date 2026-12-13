#![no_std]
#![no_main]

//! `/usr/bin/migpolctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M122 (`v23.2.0`, Phase XXV) Extended Mach Traps &
//! `sysctl kern.mach_policy_pset_summary` (`[1, 203]`):
//! 1. Allocates a Mach Port Set (`MACH_PORT_RIGHT_PORT_SET = 3`) and Receive Port
//!    (`MACH_PORT_RIGHT_RECEIVE = 1`) via `Trap -16` (`0x0100_0010`), inserts the receive port
//!    into the port set via `Trap -22` (`0x0100_0016`), and queries `Trap -17` (`0x0100_0011`
//!    `_kernelrpc_mach_port_get_set_status_trap`) verifying `count == 1 && members[0] == recv_port`.
//! 2. Allocates a thread special reply port via `Trap -50` (`0x0100_0032` `thread_get_special_reply_port`)
//!    and destructs it via `Trap -51` (`0x0100_0033` `thread_destruct_special_reply_port`).
//! 3. Exercises `Trap -62` (`0x0100_003E` `clock_sleep_trap(0, TIME_RELATIVE = 1, 0, 1000, &mut wake_ts)`)
//!    verifying return code `0` (`KERN_SUCCESS`) and normalized wakeup `mach_timespec_t`.
//! 4. Queries `sysctl [1, 203]`, prints
//!    `migpolctl: portset_members=1 special_reply=OK clock_sleep=OK <summary> status=OK\n`,
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;

const MACH_TRAP_PORT_ALLOCATE_RAW: u64 = 0x0100_0010;
const MACH_TRAP_PORT_GET_SET_STATUS_RAW: u64 = 0x0100_0011;
const MACH_TRAP_PORT_DEALLOCATE_RAW: u64 = 0x0100_0012;
const MACH_TRAP_PORT_INSERT_MEMBER_RAW: u64 = 0x0100_0016;
const MACH_TRAP_PORT_EXTRACT_MEMBER_RAW: u64 = 0x0100_0017;
const MACH_TRAP_TASK_SELF_RAW: u64 = 0x0100_001C;
const MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT_RAW: u64 = 0x0100_0032;
const MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT_RAW: u64 = 0x0100_0033;
const MACH_TRAP_CLOCK_SLEEP_RAW: u64 = 0x0100_003E;

const MACH_PORT_RIGHT_RECEIVE: u64 = 1;
const MACH_PORT_RIGHT_PORT_SET: u64 = 3;
const THREAD_SPECIAL_REPLY_PORT_ALL: u64 = 0;
const TIME_RELATIVE: u64 = 1;
const MACH_NSEC_MAX: i32 = 1_000_000_000;

const CTL_KERN: i32 = 1;
const KERN_MACH_POLICY_PSET_SUMMARY_OID: i32 = 203;

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct MachTimespecUser {
    tv_sec: u32,
    tv_nsec: i32,
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call migpolctl_entry",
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
unsafe fn mach_trap5_raw(raw_trap: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let mut rax: u64 = raw_trap;
    asm!(
        "syscall",
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        in("r10") a3,
        in("r8") a4,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    rax as i64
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

unsafe fn query_mach_policy_pset_summary(buf: &mut [u8; 384]) -> Option<&[u8]> {
    let mib: [i32; 2] = [CTL_KERN, KERN_MACH_POLICY_PSET_SUMMARY_OID];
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
pub unsafe extern "C" fn migpolctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let task_self = mach_trap5_raw(MACH_TRAP_TASK_SELF_RAW, 0, 0, 0, 0, 0) as u32;
    if task_self == 0 {
        write_all(2, b"migpolctl: task_self_trap returned 0\n");
        return 1;
    }

    // 1. Allocate port set & receive port via Trap -16, insert via Trap -22, query via Trap -17
    let mut pset_port: u32 = 0;
    let mut recv_port: u32 = 0;
    if mach_trap5_raw(
        MACH_TRAP_PORT_ALLOCATE_RAW,
        task_self as u64,
        MACH_PORT_RIGHT_PORT_SET,
        (&mut pset_port as *mut u32) as u64,
        0,
        0,
    ) != 0
        || pset_port == 0
    {
        write_all(2, b"migpolctl: Trap -16 port_set allocation failed\n");
        return 2;
    }

    if mach_trap5_raw(
        MACH_TRAP_PORT_ALLOCATE_RAW,
        task_self as u64,
        MACH_PORT_RIGHT_RECEIVE,
        (&mut recv_port as *mut u32) as u64,
        0,
        0,
    ) != 0
        || recv_port == 0
    {
        write_all(2, b"migpolctl: Trap -16 receive port allocation failed\n");
        return 3;
    }

    if mach_trap5_raw(
        MACH_TRAP_PORT_INSERT_MEMBER_RAW,
        task_self as u64,
        recv_port as u64,
        pset_port as u64,
        0,
        0,
    ) != 0
    {
        write_all(2, b"migpolctl: Trap -22 insert_member failed\n");
        return 4;
    }

    let mut members = [0u32; 8];
    let mut count: u32 = members.len() as u32;
    if mach_trap5_raw(
        MACH_TRAP_PORT_GET_SET_STATUS_RAW,
        task_self as u64,
        pset_port as u64,
        members.as_mut_ptr() as u64,
        (&mut count as *mut u32) as u64,
        0,
    ) != 0
        || count != 1
        || members[0] != recv_port
    {
        write_all(2, b"migpolctl: Trap -17 port_get_set_status verification failed\n");
        return 5;
    }

    let _ = mach_trap5_raw(
        MACH_TRAP_PORT_EXTRACT_MEMBER_RAW,
        task_self as u64,
        recv_port as u64,
        pset_port as u64,
        0,
        0,
    );
    let _ = mach_trap5_raw(
        MACH_TRAP_PORT_DEALLOCATE_RAW,
        task_self as u64,
        recv_port as u64,
        0,
        0,
        0,
    );
    let _ = mach_trap5_raw(
        MACH_TRAP_PORT_DEALLOCATE_RAW,
        task_self as u64,
        pset_port as u64,
        0,
        0,
        0,
    );

    // 2. Allocate special reply port via Trap -50 and destruct via Trap -51
    let special_port =
        mach_trap5_raw(MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT_RAW, 0, 0, 0, 0, 0) as u32;
    if special_port == 0 {
        write_all(2, b"migpolctl: Trap -50 thread_get_special_reply_port failed\n");
        return 6;
    }
    if mach_trap5_raw(
        MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT_RAW,
        special_port as u64,
        THREAD_SPECIAL_REPLY_PORT_ALL,
        0,
        0,
        0,
    ) != 0
    {
        write_all(2, b"migpolctl: Trap -51 thread_destruct_special_reply_port failed\n");
        return 7;
    }

    // 3. Exercise Trap -62 clock_sleep_trap(0, TIME_RELATIVE = 1, 0, 1000, &mut wake_ts)
    let mut wake_ts = MachTimespecUser::default();
    let _ = wake_ts.tv_sec;
    if mach_trap5_raw(
        MACH_TRAP_CLOCK_SLEEP_RAW,
        0,
        TIME_RELATIVE,
        0,
        1000,
        (&mut wake_ts as *mut MachTimespecUser) as u64,
    ) != 0
        || !(0..MACH_NSEC_MAX).contains(&wake_ts.tv_nsec)
    {
        write_all(2, b"migpolctl: Trap -62 clock_sleep_trap failed\n");
        return 8;
    }

    // 4. Query sysctl [1, 203] (kern.mach_policy_pset_summary) & emit report
    let mut sum_buf = [0u8; 384];
    let Some(summary) = query_mach_policy_pset_summary(&mut sum_buf) else {
        write_all(2, b"migpolctl: sysctl [1, 203] query failed\n");
        return 9;
    };

    if parse_kv_u64(summary, b"active_policies=").is_none()
        || parse_kv_u64(summary, b"portset_status_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"special_reply_destructs=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"clock_sleeps=").unwrap_or(0) < 1
    {
        write_all(2, b"migpolctl: unexpected mach_policy_pset_summary telemetry\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"migpolctl: portset_members=1 special_reply=OK clock_sleep=OK ",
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
