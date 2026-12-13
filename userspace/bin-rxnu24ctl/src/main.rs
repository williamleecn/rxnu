#![no_std]
#![no_main]

//! `/usr/bin/rxnu24ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v24.0.0` Major Architecture GA (`125` Milestones & `25` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M125):
//! 1. Allocates a Mach receive port via `Trap -16` (`0x0100_0010` `_kernelrpc_mach_port_allocate_trap`).
//! 2. Guards the port with `context = 0xCAFE_BABE_2400_0125` (`strict = 1`) via `Trap -41`
//!    (`0x0100_0029` `_kernelrpc_mach_port_guard_trap`).
//! 3. Verifies `Trap -42` (`0x0100_002A` `_kernelrpc_mach_port_unguard_trap`) with wrong guard
//!    `0xBAD0_DEAD` fails (`!= 0`, recording a `KGUARD_EXC_INVALID_VALUE` `EXC_GUARD` violation).
//! 4. Unguards with exact `0xCAFE_BABE_2400_0125` (`== 0`) and deallocates the port via `Trap -18`.
//! 5. Reads `Commpage v14` (`0x0000_7FFF_FFE0_0000`) version/CPU count + verifies `hw.activecpu == 4`
//!    (`sysctl [6, 25]`) and queries `sysctl [1, 206]` (`kern.darwin24_parity_summary`), printing:
//!    `rxnu24ctl: release=v24.0.0 milestones=125 port_guard=OK exc_guard_trap=OK smp_cpus=4 <summary> status=OK\n`
//!    and exiting `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;

const MACH_TRAP_PORT_ALLOCATE_RAW: u64 = 0x0100_0010;
const MACH_TRAP_PORT_DEALLOCATE_RAW: u64 = 0x0100_0012;
const MACH_TRAP_TASK_SELF_RAW: u64 = 0x0100_001C;
const MACH_TRAP_PORT_GUARD_RAW: u64 = 0x0100_0029;
const MACH_TRAP_PORT_UNGUARD_RAW: u64 = 0x0100_002A;

const MACH_PORT_RIGHT_RECEIVE: u64 = 1;
const PORT_GUARD_CONTEXT: u64 = 0xCAFE_BABE_2400_0125;
const PORT_GUARD_WRONG_CONTEXT: u64 = 0xBAD0_DEAD;

const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
const EXPECTED_COMMPAGE_VERSION: u16 = 14;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_DARWIN24_PARITY_SUMMARY_OID: i32 = 206;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 125;
const EXPECTED_VTD_DOMAINS: u64 = 25;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu24ctl_entry",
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
unsafe fn mach_trap4(raw_trap_rax: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let mut rax: u64 = raw_trap_rax;
    asm!(
        "syscall",
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
        in("r10") a3,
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
pub unsafe extern "C" fn rxnu24ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let task_self = mach_trap4(MACH_TRAP_TASK_SELF_RAW, 0, 0, 0, 0) as u32;
    if task_self == 0 {
        write_all(2, b"rxnu24ctl: task_self_trap returned MACH_PORT_NULL\n");
        return 1;
    }

    // 1. Allocate a Mach receive port via Trap -16 (0x0100_0010).
    let mut port_name: u32 = 0;
    let alloc_rc = mach_trap4(
        MACH_TRAP_PORT_ALLOCATE_RAW,
        task_self as u64,
        MACH_PORT_RIGHT_RECEIVE,
        (&mut port_name as *mut u32) as u64,
        0,
    );
    if alloc_rc != 0 || port_name == 0 {
        write_all(2, b"rxnu24ctl: _kernelrpc_mach_port_allocate_trap failed\n");
        return 2;
    }

    // 2. Guard the receive port with context = 0xCAFE_BABE_2400_0125 (strict = 1) via Trap -41.
    let guard_rc = mach_trap4(
        MACH_TRAP_PORT_GUARD_RAW,
        task_self as u64,
        port_name as u64,
        PORT_GUARD_CONTEXT,
        1,
    );
    if guard_rc != 0 {
        write_all(2, b"rxnu24ctl: _kernelrpc_mach_port_guard_trap failed\n");
        return 3;
    }

    // 3. Verify Trap -42 with wrong guard 0xBAD0_DEAD fails (!= 0) and records EXC_GUARD violation.
    let bad_unguard_rc = mach_trap4(
        MACH_TRAP_PORT_UNGUARD_RAW,
        task_self as u64,
        port_name as u64,
        PORT_GUARD_WRONG_CONTEXT,
        0,
    );
    if bad_unguard_rc == 0 {
        write_all(2, b"rxnu24ctl: wrong guard context unexpectedly succeeded\n");
        return 4;
    }

    // 4. Unguard with exact context = 0xCAFE_BABE_2400_0125 (== 0) and deallocate the port.
    let ok_unguard_rc = mach_trap4(
        MACH_TRAP_PORT_UNGUARD_RAW,
        task_self as u64,
        port_name as u64,
        PORT_GUARD_CONTEXT,
        0,
    );
    if ok_unguard_rc != 0 {
        write_all(2, b"rxnu24ctl: exact _kernelrpc_mach_port_unguard_trap failed\n");
        return 5;
    }

    let dealloc_rc = mach_trap4(
        MACH_TRAP_PORT_DEALLOCATE_RAW,
        task_self as u64,
        port_name as u64,
        0,
        0,
    );
    if dealloc_rc != 0 {
        write_all(2, b"rxnu24ctl: _kernelrpc_mach_port_deallocate_trap failed\n");
        return 6;
    }

    // 5. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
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
        write_all(2, b"rxnu24ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 7;
    }

    let cp_ver = core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8);
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu24ctl: Commpage v14 version/active_cpus mismatch\n");
        return 8;
    }

    // 6. Query sysctl [1, 206] (kern.darwin24_parity_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_DARWIN24_PARITY_SUMMARY_OID];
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
        write_all(2, b"rxnu24ctl: sysctl kern.darwin24_parity_summary [1, 206] failed\n");
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"guard_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"unguard_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"guard_violations=").unwrap_or(0) < 1
    {
        write_all(2, b"rxnu24ctl: unexpected darwin24_parity_summary telemetry\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"rxnu24ctl: release=v24.0.0 milestones=125 port_guard=OK exc_guard_trap=OK smp_cpus=4 ",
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
