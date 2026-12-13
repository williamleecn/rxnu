#![no_std]
#![no_main]

//! `/usr/bin/macexecctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v23.0.0` Major Milestone GA (`455 / 455` Non-`nosys` XNU BSD Syscalls) Verification Utility
//! (Stage M120):
//! 1. Exercises `#380 __mac_execve("/bin/bash\0", 0, 0, &mac_wire)` with `"sandbox:v23_verified\0"`
//!    verifying `Ok(0)`.
//! 2. Exercises `#38 crossarch_trap(0, 0)` verifying `Ok(1)` and `#38 crossarch_trap(1, 0)`
//!    verifying `Err(ENOTSUP = 45)`.
//! 3. Exercises `#85 swapon()` verifying `Err(ENOTSUP = 45)` (as root) and
//!    `#155 nfssvc(NFSSVC_GETSTATS = 0x400, 0)` verifying `Ok(0)`.
//! 4. Verifies `hw.activecpu` (`[6, 25] == 4`) and `sysctl [1, 201]`
//!    (`kern.mac_exec_v23_summary`), prints:
//!    `macexecctl: release=v23.0.0 xnu_syscalls=455/455 mac_exec=OK crossarch=OK swapon=ENOTSUP nfssvc=OK smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_CROSSARCH_TRAP: u32 = 38;
const SYS_SWAPON: u32 = 85;
const SYS_NFSSVC: u32 = 155;
const SYS_SYSCTL: u32 = 202;
const SYS_MAC_EXECVE: u32 = 380;

const ENOTSUP: u64 = 45;

const CROSSARCH_OP_QUERY_VERSION: u64 = 0;
const CROSSARCH_OP_VALIDATE_ABI: u64 = 1;
const CROSSARCH_PROTOCOL_VERSION: u64 = 1;

const NFSSVC_GETSTATS: u64 = 0x400;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_MAC_EXEC_V23_SUMMARY_OID: i32 = 201;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 120;
const EXPECTED_VTD_DOMAINS: u64 = 24;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

const TARGET_BIN_BASH: &[u8] = b"/bin/bash\0";
const EXEC_MAC_LABEL: &[u8] = b"sandbox:v23_verified\0";

#[repr(C)]
struct User64MacWireUser {
    m_buflen: u64,
    m_string: u64,
}

const _: () = assert!(core::mem::size_of::<User64MacWireUser>() == 16);

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call macexecctl_entry",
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
pub unsafe extern "C" fn macexecctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Exercise `#380 __mac_execve("/bin/bash\0", 0, 0, &mac_wire)` with `"sandbox:v23_verified\0"`.
    let mac_wire = User64MacWireUser {
        m_buflen: EXEC_MAC_LABEL.len() as u64,
        m_string: EXEC_MAC_LABEL.as_ptr() as u64,
    };
    if !matches!(
        bsd_syscall6(
            SYS_MAC_EXECVE,
            TARGET_BIN_BASH.as_ptr() as u64,
            0,
            0,
            (&mac_wire as *const User64MacWireUser) as u64,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"macexecctl: #380 __mac_execve(/bin/bash) failed\n");
        return 1;
    }

    // 2. Exercise `#38 crossarch_trap(0, 0)` -> `Ok(1)` and `crossarch_trap(1, 0)` -> `Err(ENOTSUP = 45)`.
    if !matches!(
        bsd_syscall6(
            SYS_CROSSARCH_TRAP,
            CROSSARCH_OP_QUERY_VERSION,
            0,
            0,
            0,
            0,
            0,
        ),
        Ok((CROSSARCH_PROTOCOL_VERSION, _))
    ) {
        write_all(2, b"macexecctl: #38 crossarch_trap(0, 0) != 1\n");
        return 2;
    }
    if !matches!(
        bsd_syscall6(
            SYS_CROSSARCH_TRAP,
            CROSSARCH_OP_VALIDATE_ABI,
            0,
            0,
            0,
            0,
            0,
        ),
        Err(ENOTSUP)
    ) {
        write_all(2, b"macexecctl: #38 crossarch_trap(1, 0) != ENOTSUP (45)\n");
        return 3;
    }

    // 3. Exercise `#85 swapon()` -> `Err(ENOTSUP = 45)` and `#155 nfssvc(NFSSVC_GETSTATS, 0)` -> `Ok(0)`.
    if !matches!(bsd_syscall6(SYS_SWAPON, 0, 0, 0, 0, 0, 0), Err(ENOTSUP)) {
        write_all(2, b"macexecctl: #85 swapon() != ENOTSUP (45)\n");
        return 4;
    }
    if !matches!(
        bsd_syscall6(SYS_NFSSVC, NFSSVC_GETSTATS, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"macexecctl: #155 nfssvc(NFSSVC_GETSTATS, 0) failed\n");
        return 5;
    }

    // 4. Verify `hw.activecpu` (`[6, 25] == 4`) and `sysctl [1, 201]` (`kern.mac_exec_v23_summary`).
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
        write_all(2, b"macexecctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 6;
    }

    let sum_mib: [i32; 2] = [CTL_KERN, KERN_MAC_EXEC_V23_SUMMARY_OID];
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
        write_all(2, b"macexecctl: sysctl kern.mac_exec_v23_summary [1, 201] failed\n");
        return 7;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"mac_exec_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"crossarch_calls=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"swapon_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"nfssvc_calls=").unwrap_or(0) < 1
    {
        write_all(2, b"macexecctl: unexpected mac_exec_v23_summary telemetry\n");
        return 8;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"macexecctl: release=v23.0.0 xnu_syscalls=455/455 mac_exec=OK crossarch=OK swapon=ENOTSUP nfssvc=OK smp_cpus=4 ",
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
