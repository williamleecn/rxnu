#![no_std]
#![no_main]

//! `/usr/bin/pidfreezectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v20.0.0` Major Milestone GA Verification Utility (Stage M105):
//! 1. Calls `#519 register_uexc_handler(0x1000_4000, 0x7000_0001_0000)` (`0`), rejects invalid
//!    high-half kernel VA `0xFFFF_8000_0000_1000` (`EINVAL`), and unregisters `(0, 0)` (`0`).
//! 2. Calls `#433 pid_suspend(1)` verifying `EPERM` (`launchd` PID 1 guard).
//! 3. Exercises `#433 pid_suspend(4242)` -> `#435 pid_hibernate(4242)` ->
//!    `#436 pid_shutdown_sockets(4242, 2)` -> `#434 pid_resume(4242)` all returning `0`.
//! 4. Queries `hw.activecpu` (`[6, 25]` == `4`) and `sysctl kern.pid_freeze_uexc_summary`
//!    (`[1, 186]`), prints:
//!    `pidfreezectl: release=v20.0.0 uexc=OK launchd_guard=EPERM freeze_cycle=OK smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;
const SYS_PID_SUSPEND: u32 = 433;
const SYS_PID_RESUME: u32 = 434;
const SYS_PID_HIBERNATE: u32 = 435;
const SYS_PID_SHUTDOWN_SOCKETS: u32 = 436;
const SYS_REGISTER_UEXC_HANDLER: u32 = 519;

const EPERM: u64 = 1;
const EINVAL: u64 = 22;

const VALID_UEXC_HANDLER_VA: u64 = 0x1000_4000;
const VALID_UEXC_STACK_VA: u64 = 0x7000_0001_0000;
const INVALID_KERNEL_HIGH_VA: u64 = 0xFFFF_8000_0000_1000;

const PID_LAUNCHD: u64 = 1;
const TEST_FREEZE_PID: u64 = 4242;
const SHUTDOWN_SOCKET_LEVEL_DISCONNECT_ALL: u64 = 2;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_PID_FREEZE_UEXC_SUMMARY_OID: i32 = 186;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 105;
const EXPECTED_VTD_DOMAINS: u64 = 21;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call pidfreezectl_entry",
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

#[no_mangle]
pub unsafe extern "C" fn pidfreezectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. `#519 register_uexc_handler`: register valid user trampoline, reject kernel VA, unregister (0, 0).
    if !matches!(
        bsd_syscall6(
            SYS_REGISTER_UEXC_HANDLER,
            VALID_UEXC_HANDLER_VA,
            VALID_UEXC_STACK_VA,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"pidfreezectl: #519 register_uexc_handler valid registration failed\n");
        return 1;
    }

    if !matches!(
        bsd_syscall6(
            SYS_REGISTER_UEXC_HANDLER,
            INVALID_KERNEL_HIGH_VA,
            VALID_UEXC_STACK_VA,
            0,
            0,
            0,
            0,
        ),
        Err(EINVAL)
    ) {
        write_all(2, b"pidfreezectl: #519 kernel high-half VA did not return EINVAL\n");
        return 2;
    }

    if !matches!(
        bsd_syscall6(SYS_REGISTER_UEXC_HANDLER, 0, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"pidfreezectl: #519 register_uexc_handler(0, 0) unregister failed\n");
        return 3;
    }

    // 2. `#433 pid_suspend(1)` must enforce `EPERM` guard for PID 1 (`/sbin/launchd`).
    if !matches!(
        bsd_syscall6(SYS_PID_SUSPEND, PID_LAUNCHD, 0, 0, 0, 0, 0),
        Err(EPERM)
    ) {
        write_all(2, b"pidfreezectl: #433 pid_suspend(1) did not return EPERM\n");
        return 4;
    }

    // 3. Full App-Nap freeze lifecycle on PID 4242: suspend -> hibernate -> shutdown_sockets(2) -> resume.
    if !matches!(
        bsd_syscall6(SYS_PID_SUSPEND, TEST_FREEZE_PID, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"pidfreezectl: #433 pid_suspend(4242) failed\n");
        return 5;
    }

    if !matches!(
        bsd_syscall6(SYS_PID_HIBERNATE, TEST_FREEZE_PID, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"pidfreezectl: #435 pid_hibernate(4242) failed\n");
        return 6;
    }

    if !matches!(
        bsd_syscall6(
            SYS_PID_SHUTDOWN_SOCKETS,
            TEST_FREEZE_PID,
            SHUTDOWN_SOCKET_LEVEL_DISCONNECT_ALL,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"pidfreezectl: #436 pid_shutdown_sockets(4242, 2) failed\n");
        return 7;
    }

    if !matches!(
        bsd_syscall6(SYS_PID_RESUME, TEST_FREEZE_PID, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"pidfreezectl: #434 pid_resume(4242) failed\n");
        return 8;
    }

    // 4. Query `hw.activecpu` (`[6, 25]` == 4) and `kern.pid_freeze_uexc_summary` (`[1, 186]`).
    let cpu_mib: [i32; 2] = [CTL_HW, HW_ACTIVECPU_OID];
    let mut active_cpus: i32 = 0;
    let mut cpu_len: usize = core::mem::size_of::<i32>();
    if bsd_syscall6(
        SYS_SYSCTL,
        cpu_mib.as_ptr() as u64,
        2,
        (&mut active_cpus as *mut i32) as u64,
        (&mut cpu_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
        || active_cpus != EXPECTED_SMP_CPUS
    {
        write_all(2, b"pidfreezectl: sysctl hw.activecpu [6, 25] != 4\n");
        return 9;
    }

    let sum_mib: [i32; 2] = [CTL_KERN, KERN_PID_FREEZE_UEXC_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"pidfreezectl: sysctl kern.pid_freeze_uexc_summary [1, 186] failed\n");
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"suspend_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"resume_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"hibernate_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"evicted_pages=").unwrap_or(0) < 32
        || parse_kv_u64(summary, b"socket_shutdowns=").unwrap_or(0) < 1
    {
        write_all(2, b"pidfreezectl: unexpected pid_freeze_uexc_summary telemetry\n");
        return 11;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"pidfreezectl: release=v20.0.0 uexc=OK launchd_guard=EPERM freeze_cycle=OK smp_cpus=4 ",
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
