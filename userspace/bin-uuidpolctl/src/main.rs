#![no_std]
#![no_main]

//! `/usr/bin/uuidpolctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M76 (`v14.1.0`) Darwin `#452 proc_uuid_policy` (`xnu/bsd/sys/proc_uuid_policy.h`)
//! & `sysctl kern.proc_uuid_policy_summary` (`[1, 157]`):
//! 1. Verifies zero-UUID `ADD` fails with `EINVAL (22)`.
//! 2. `ADD` `uuid_a` with `PROC_UUID_NO_CELLULAR | PROC_UUID_NECP_APP_POLICY (0x3)` and `ADD` `uuid_b`
//!    with `PROC_UUID_ALT_DYLD_POLICY (0x4)`.
//! 3. `REMOVE` partial flag `PROC_UUID_NO_CELLULAR (0x1)` from `uuid_a`, then `REMOVE` `uuid_a` (`flags = 0`),
//!    then verifies second `REMOVE` on `uuid_a` returns `ENOENT (2)`.
//! 4. `CLEAR` (`operation = 0`, `uuid = 0`, `uuidlen = 0`, `flags = 0`) to clear remaining `uuid_b`.
//! 5. Queries `sysctl` `[1, 157]` (`kern.proc_uuid_policy_summary`), verifies `adds>=2`, `removes>=2`,
//!    `clears>=1`, and prints status summary.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;
const SYS_PROC_UUID_POLICY: u32 = 452;

const PROC_UUID_POLICY_OPERATION_CLEAR: u64 = 0x0000_0000;
const PROC_UUID_POLICY_OPERATION_ADD: u64 = 0x0000_0001;
const PROC_UUID_POLICY_OPERATION_REMOVE: u64 = 0x0000_0002;

const PROC_UUID_POLICY_FLAGS_NONE: u64 = 0x0000_0000;
const PROC_UUID_NO_CELLULAR: u64 = 0x0000_0001;
const PROC_UUID_NECP_APP_POLICY: u64 = 0x0000_0002;
const PROC_UUID_ALT_DYLD_POLICY: u64 = 0x0000_0004;

const UUID_BYTE_LEN: u64 = 16;

const ENOENT: u64 = 2;
const EINVAL: u64 = 22;

const KERN_PROC_UUID_POLICY_SUMMARY_OID: i32 = 157;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call uuidpolctl_entry",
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
pub unsafe extern "C" fn uuidpolctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let zero_uuid: [u8; 16] = [0u8; 16];
    let uuid_a: [u8; 16] = [
        0x52, 0x58, 0x4E, 0x55, 0x00, 0x76, 0x40, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xA1,
    ];
    let uuid_b: [u8; 16] = [
        0x52, 0x58, 0x4E, 0x55, 0x00, 0x76, 0x40, 0x02, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xB2,
    ];

    // 1. Verify zero-UUID `ADD` fails with `EINVAL (22)`
    if bsd_syscall6(
        SYS_PROC_UUID_POLICY,
        PROC_UUID_POLICY_OPERATION_ADD,
        zero_uuid.as_ptr() as u64,
        UUID_BYTE_LEN,
        PROC_UUID_NO_CELLULAR,
        0,
        0,
    ) != Err(EINVAL)
    {
        write_all(2, b"uuidpolctl: zero-UUID ADD did not return EINVAL\n");
        return 1;
    }

    // 2. `ADD` `uuid_a` with `PROC_UUID_NO_CELLULAR | PROC_UUID_NECP_APP_POLICY (0x3)`
    //    and `ADD` `uuid_b` with `PROC_UUID_ALT_DYLD_POLICY (0x4)`
    if bsd_syscall6(
        SYS_PROC_UUID_POLICY,
        PROC_UUID_POLICY_OPERATION_ADD,
        uuid_a.as_ptr() as u64,
        UUID_BYTE_LEN,
        PROC_UUID_NO_CELLULAR | PROC_UUID_NECP_APP_POLICY,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"uuidpolctl: ADD uuid_a failed\n");
        return 2;
    }
    if bsd_syscall6(
        SYS_PROC_UUID_POLICY,
        PROC_UUID_POLICY_OPERATION_ADD,
        uuid_b.as_ptr() as u64,
        UUID_BYTE_LEN,
        PROC_UUID_ALT_DYLD_POLICY,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"uuidpolctl: ADD uuid_b failed\n");
        return 3;
    }

    // 3. `REMOVE` partial flag `PROC_UUID_NO_CELLULAR (0x1)` from `uuid_a`, then `REMOVE` `uuid_a`
    //    (`flags = 0`), then verify second `REMOVE` on `uuid_a` returns `ENOENT (2)`
    if bsd_syscall6(
        SYS_PROC_UUID_POLICY,
        PROC_UUID_POLICY_OPERATION_REMOVE,
        uuid_a.as_ptr() as u64,
        UUID_BYTE_LEN,
        PROC_UUID_NO_CELLULAR,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"uuidpolctl: partial REMOVE on uuid_a failed\n");
        return 4;
    }
    if bsd_syscall6(
        SYS_PROC_UUID_POLICY,
        PROC_UUID_POLICY_OPERATION_REMOVE,
        uuid_a.as_ptr() as u64,
        UUID_BYTE_LEN,
        PROC_UUID_POLICY_FLAGS_NONE,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"uuidpolctl: full REMOVE on uuid_a failed\n");
        return 5;
    }
    if bsd_syscall6(
        SYS_PROC_UUID_POLICY,
        PROC_UUID_POLICY_OPERATION_REMOVE,
        uuid_a.as_ptr() as u64,
        UUID_BYTE_LEN,
        PROC_UUID_POLICY_FLAGS_NONE,
        0,
        0,
    ) != Err(ENOENT)
    {
        write_all(2, b"uuidpolctl: duplicate REMOVE on uuid_a did not return ENOENT\n");
        return 6;
    }

    // 4. `CLEAR` (`operation = 0`, `uuid = 0`, `uuidlen = 0`, `flags = 0`) to clear remaining `uuid_b`
    if bsd_syscall6(
        SYS_PROC_UUID_POLICY,
        PROC_UUID_POLICY_OPERATION_CLEAR,
        0,
        0,
        PROC_UUID_POLICY_FLAGS_NONE,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"uuidpolctl: CLEAR all failed\n");
        return 7;
    }

    // 5. Query `sysctl` `[1, 157]` (`kern.proc_uuid_policy_summary`) and verify telemetry
    let mib: [i32; 2] = [1, KERN_PROC_UUID_POLICY_SUMMARY_OID];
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
        write_all(2, b"uuidpolctl: sysctl [1, 157] failed\n");
        return 8;
    }
    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"adds=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"removes=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"clears=").unwrap_or(0) < 1
    {
        write_all(2, b"uuidpolctl: unexpected proc_uuid_policy_summary telemetry\n");
        return 9;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"uuidpolctl: zero_uuid=EINVAL add_or=OK partial_rm=OK enoent_chk=OK ",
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
