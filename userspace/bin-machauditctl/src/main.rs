#![no_std]
#![no_main]

//! `/usr/bin/machauditctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `MACH_RCV_TRAILER_AUDIT` 32-Byte Unforgeable Kernel `audit_token_t`, `OOL_PORTS` /
//! `GUARDED_PORT` Transactional Descriptor Transfer & `Bootstrap` Domain Service Namespace Bus
//! (`/dev/machboot`) Verification Utility (Stage M151, `v29.1.0`):
//! 1. Opens `/dev/machboot` (`O_RDWR = 2`) and queries `MBOOT_IOC_FORGE_AUDIT_TRAILER`
//!    (`0x4020_4201`), verifying the unforgeable 32-byte kernel `audit_token_t` has `words[5] != 0`.
//! 2. Registers and looks up `"com.apple.rxnu.v30"` in `BOOTSTRAP_DOMAIN_SYSTEM` (`1`) with
//!    `port_right = 0x5101` via `MBOOT_IOC_REGISTER_SVC` (`0xC028_4202`).
//! 3. Executes a transactional OOL guarded port transfer (`op = 3`) and closes `fd`.
//! 4. Queries `sysctl [1, 232]` (`kern.mach_audit_ool_summary`), prints:
//!    `machauditctl: audit_token32=OK bootstrap_svc=OK <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_MACH_AUDIT_OOL_SUMMARY_OID: i32 = 232;

const DEV_MACHBOOT_CSTR: &[u8] = b"/dev/machboot\0";

const AUDIT_TOKEN_WORDS: usize = 8;
const AUDIT_TOKEN_BYTES: usize = 32;

const BOOTSTRAP_DOMAIN_SYSTEM: u32 = 1;
const BOOTSTRAP_SVC_NAME_MAX: usize = 24;

const MBOOT_OP_REGISTER: u32 = 1;
const MBOOT_OP_LOOK_UP: u32 = 2;
const MBOOT_OP_OOL_TRANSFER: u32 = 3;

const MBOOT_SVC_NAME: &[u8] = b"com.apple.rxnu.v30";
const MBOOT_TEST_PORT_RIGHT: u32 = 0x5101;
const MBOOT_TEST_GUARD_TAG: u32 = 0x5101_CAFE;

const MBOOT_IOC_FORGE_AUDIT_TRAILER: u64 = 0x4020_4201;
const MBOOT_IOC_REGISTER_SVC: u64 = 0xC028_4202;
const MACH_BOOTSTRAP_SVC_WIRE_LEN: usize = 40;

fn decode_audit_token_words(raw: &[u8; AUDIT_TOKEN_BYTES]) -> [u32; AUDIT_TOKEN_WORDS] {
    let mut words = [0u32; AUDIT_TOKEN_WORDS];
    let mut i = 0usize;
    while i < AUDIT_TOKEN_WORDS {
        let off = i * 4;
        words[i] = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        i += 1;
    }
    words
}

fn encode_bootstrap_svc_wire(
    op: u32,
    domain: u32,
    port_right: u32,
    guard_tag: u32,
    name: &[u8],
) -> [u8; MACH_BOOTSTRAP_SVC_WIRE_LEN] {
    let mut out = [0u8; MACH_BOOTSTRAP_SVC_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&domain.to_le_bytes());
    out[8..12].copy_from_slice(&port_right.to_le_bytes());
    out[12..16].copy_from_slice(&guard_tag.to_le_bytes());
    let take = name.len().min(BOOTSTRAP_SVC_NAME_MAX);
    out[16..16 + take].copy_from_slice(&name[..take]);
    out
}

fn decode_bootstrap_port_right(raw: &[u8; MACH_BOOTSTRAP_SVC_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machauditctl_entry",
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
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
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
        Ok(rax)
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
pub unsafe extern "C" fn machauditctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machboot (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_MACHBOOT_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"machauditctl: open /dev/machboot failed\n");
            return 1;
        }
    };

    // 2. Query MBOOT_IOC_FORGE_AUDIT_TRAILER and verify kernel-stamped words[5] (pid) != 0.
    let mut audit_wire = [0u8; AUDIT_TOKEN_BYTES];
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MBOOT_IOC_FORGE_AUDIT_TRAILER,
        audit_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machauditctl: MBOOT_IOC_FORGE_AUDIT_TRAILER failed\n");
        return 2;
    }
    let audit_words = decode_audit_token_words(&audit_wire);
    if audit_words[5] == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machauditctl: audit_token_t words[5] (pid) was zero\n");
        return 3;
    }

    // 3. Register "com.apple.rxnu.v30" in BOOTSTRAP_DOMAIN_SYSTEM (port_right = 0x5101).
    let mut reg_wire = encode_bootstrap_svc_wire(
        MBOOT_OP_REGISTER,
        BOOTSTRAP_DOMAIN_SYSTEM,
        MBOOT_TEST_PORT_RIGHT,
        0,
        MBOOT_SVC_NAME,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MBOOT_IOC_REGISTER_SVC,
        reg_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machauditctl: bootstrap_register com.apple.rxnu.v30 failed\n");
        return 4;
    }

    // 4. Look up "com.apple.rxnu.v30" in BOOTSTRAP_DOMAIN_SYSTEM and verify port_right == 0x5101.
    let mut lookup_wire = encode_bootstrap_svc_wire(
        MBOOT_OP_LOOK_UP,
        BOOTSTRAP_DOMAIN_SYSTEM,
        0,
        0,
        MBOOT_SVC_NAME,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MBOOT_IOC_REGISTER_SVC,
        lookup_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machauditctl: bootstrap_look_up com.apple.rxnu.v30 failed\n");
        return 5;
    }
    if decode_bootstrap_port_right(&lookup_wire) != MBOOT_TEST_PORT_RIGHT {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machauditctl: unexpected bootstrap port_right on lookup\n");
        return 6;
    }

    // 5. Execute transactional OOL guarded port transfer (op = 3).
    let mut ool_wire = encode_bootstrap_svc_wire(
        MBOOT_OP_OOL_TRANSFER,
        BOOTSTRAP_DOMAIN_SYSTEM,
        MBOOT_TEST_PORT_RIGHT,
        MBOOT_TEST_GUARD_TAG,
        MBOOT_SVC_NAME,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MBOOT_IOC_REGISTER_SVC,
        ool_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machauditctl: OOL guarded port transfer (op=3) failed\n");
        return 7;
    }

    // 6. Close /dev/machboot fd.
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"machauditctl: close /dev/machboot failed\n");
        return 8;
    }

    // 7. Query sysctl [1, 232] (kern.mach_audit_ool_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_MACH_AUDIT_OOL_SUMMARY_OID];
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
        write_all(2, b"machauditctl: sysctl kern.mach_audit_ool_summary [1, 232] failed\n");
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"audit_trailers=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"svcs_reg=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"lookups=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"ool_ports=").unwrap_or(0) < 1
    {
        write_all(2, b"machauditctl: unexpected mach_audit_ool_summary telemetry\n");
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machauditctl: audit_token32=OK bootstrap_svc=OK ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_all(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
