#![no_std]
#![no_main]

//! `/usr/bin/maclabelctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M92 (`v17.2.0`) Darwin `#382..#390` MAC Label Policy Bus & `#489 mremap_encrypted`:
//! 1. Sets process MAC label `"seatbelt/com.apple.WebContent"` via `#387 __mac_set_proc` and reads it
//!    back via `#386 __mac_get_proc` & `#390 __mac_get_pid(getpid())`, verifying exact string match.
//! 2. Maps a 4 KiB page via `mmap` (`#197`) at `0x0000_0001_3600_0000` (`PROT_READ | PROT_WRITE`),
//!    fills first 8 bytes with `b"RXNU"`-prefixed FairPlay XOR `0xA5` ciphertext, invokes
//!    `#489 mremap_encrypted(0x1_3600_0000, 4096, 1, 0x0100_0007, 3)`, and reads back `0x1_3600_0000`
//!    in Ring 3 verifying unwrapped plaintext starts with `b"RXNU"`.
//! 3. Queries `sysctl [1, 173]` (`kern.mac_label_summary`), prints status line, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_GETPID: u32 = 20;
const SYS_MMAP: u32 = 197;
const SYS_SYSCTL: u32 = 202;
const SYS_MAC_GET_PROC: u32 = 386;
const SYS_MAC_SET_PROC: u32 = 387;
const SYS_MAC_GET_PID: u32 = 390;
const SYS_MREMAP_ENCRYPTED: u32 = 489;

const KERN_MAC_LABEL_SUMMARY_OID: i32 = 173;

const PROT_READ_WRITE: u64 = 0x03;
const MAP_PRIVATE_FIXED_ANON: u64 = 0x1012;

const MREMAP_TEST_VA: u64 = 0x0000_0001_3600_0000;
const MREMAP_TEST_LEN: u64 = 4096;
const MREMAP_CRYPTID_FAIRPLAY: u64 = 1;
const CPU_TYPE_X86_64_DARWIN: u64 = 0x0100_0007;
const CPU_SUBTYPE_X86_64_ALL: u64 = 3;
const FAIRPLAY_XOR_KEY: u8 = 0xA5;

const TARGET_LABEL_BYTES: &[u8] = b"seatbelt/com.apple.WebContent";
const TARGET_LABEL_CSTR: &[u8] = b"seatbelt/com.apple.WebContent\0";

#[repr(C)]
#[derive(Clone, Copy)]
pub struct User64MacWire {
    pub m_buflen: u64,
    pub m_string: u64,
}

const _: () = assert!(core::mem::size_of::<User64MacWire>() == 16);

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call maclabelctl_entry",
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

fn cstr_bytes(buf: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < buf.len() {
        if buf[i] == 0 {
            return &buf[..i];
        }
        i += 1;
    }
    buf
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
pub unsafe extern "C" fn maclabelctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. `#387 __mac_set_proc` -> `#386 __mac_get_proc` -> `#390 __mac_get_pid(getpid())`
    let set_wire = User64MacWire {
        m_buflen: TARGET_LABEL_CSTR.len() as u64,
        m_string: TARGET_LABEL_CSTR.as_ptr() as u64,
    };
    if bsd_syscall6(
        SYS_MAC_SET_PROC,
        (&set_wire as *const User64MacWire) as u64,
        0,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"maclabelctl: __mac_set_proc failed\n");
        return 1;
    }

    let mut proc_label_buf = [0u8; 128];
    let get_proc_wire = User64MacWire {
        m_buflen: proc_label_buf.len() as u64,
        m_string: proc_label_buf.as_mut_ptr() as u64,
    };
    if bsd_syscall6(
        SYS_MAC_GET_PROC,
        (&get_proc_wire as *const User64MacWire) as u64,
        0,
        0,
        0,
        0,
        0,
    )
    .is_err()
        || cstr_bytes(&proc_label_buf) != TARGET_LABEL_BYTES
    {
        write_all(2, b"maclabelctl: __mac_get_proc mismatch\n");
        return 2;
    }

    let Ok((my_pid, _)) = bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"maclabelctl: getpid failed\n");
        return 3;
    };

    let mut pid_label_buf = [0u8; 128];
    let get_pid_wire = User64MacWire {
        m_buflen: pid_label_buf.len() as u64,
        m_string: pid_label_buf.as_mut_ptr() as u64,
    };
    if bsd_syscall6(
        SYS_MAC_GET_PID,
        my_pid,
        (&get_pid_wire as *const User64MacWire) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
        || cstr_bytes(&pid_label_buf) != TARGET_LABEL_BYTES
    {
        write_all(2, b"maclabelctl: __mac_get_pid mismatch\n");
        return 4;
    }

    // 2. `#197 mmap` 4 KiB RW page at `0x1_3600_0000`, write XOR-0xA5 ciphertext, `#489 mremap_encrypted`
    let Ok((mapped_va, _)) = bsd_syscall6(
        SYS_MMAP,
        MREMAP_TEST_VA,
        MREMAP_TEST_LEN,
        PROT_READ_WRITE,
        MAP_PRIVATE_FIXED_ANON,
        (-1i32) as u64,
        0,
    ) else {
        write_all(2, b"maclabelctl: mmap 0x1_3600_0000 failed\n");
        return 5;
    };
    if mapped_va != MREMAP_TEST_VA {
        write_all(2, b"maclabelctl: mmap unexpected VA\n");
        return 6;
    }

    let cipher8: [u8; 8] = [
        b'R' ^ FAIRPLAY_XOR_KEY,
        b'X' ^ FAIRPLAY_XOR_KEY,
        b'N' ^ FAIRPLAY_XOR_KEY,
        b'U' ^ FAIRPLAY_XOR_KEY,
        b'F' ^ FAIRPLAY_XOR_KEY,
        b'P' ^ FAIRPLAY_XOR_KEY,
        b'O' ^ FAIRPLAY_XOR_KEY,
        b'K' ^ FAIRPLAY_XOR_KEY,
    ];
    core::ptr::write_volatile(MREMAP_TEST_VA as *mut [u8; 8], cipher8);

    if bsd_syscall6(
        SYS_MREMAP_ENCRYPTED,
        MREMAP_TEST_VA,
        MREMAP_TEST_LEN,
        MREMAP_CRYPTID_FAIRPLAY,
        CPU_TYPE_X86_64_DARWIN,
        CPU_SUBTYPE_X86_64_ALL,
        0,
    )
    .is_err()
    {
        write_all(2, b"maclabelctl: mremap_encrypted failed\n");
        return 7;
    }

    let plain8 = core::ptr::read_volatile(MREMAP_TEST_VA as *const [u8; 8]);
    if &plain8[..4] != b"RXNU" || &plain8 != b"RXNUFPOK" {
        write_all(2, b"maclabelctl: FairPlay unwrap verification failed\n");
        return 8;
    }

    // 3. Query `sysctl [1, 173]` (`kern.mac_label_summary`) and verify telemetry
    let mib: [i32; 2] = [1, KERN_MAC_LABEL_SUMMARY_OID];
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
        write_all(2, b"maclabelctl: sysctl [1, 173] failed\n");
        return 9;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"label_gets=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"label_sets=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"mremap_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"decrypted_pages=").unwrap_or(0) < 1
    {
        write_all(2, b"maclabelctl: unexpected mac_label_summary telemetry\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"maclabelctl: proc_label=seatbelt/com.apple.WebContent mremap=OK ",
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
