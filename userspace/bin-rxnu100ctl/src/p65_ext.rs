//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_SELECT: u32 = 93;
pub(super) const SYS_MKDIR: u32 = 136;
pub(super) const SYS_SYSCTL: u32 = 202;
pub(super) const SYS_BSDTHREAD_CREATE: u32 = 360;
pub(super) const SYS_PIVOT_ROOT: u32 = 537;

pub(super) const EEXIST: u64 = 17;

pub(super) const TEST_THREAD_ARG: u64 = 0x42;
pub(super) const EXPECTED_WORKER_ACK: u64 = 0x142;
pub(super) const WORKER_STACK_BYTES: usize = 16384;

pub(super) const CTL_KERN: i32 = 1;
pub(super) const CTL_HW: i32 = 6;
pub(super) const HW_ACTIVECPU_OID: i32 = 25;
pub(super) const KERN_VIRTIO_CRYPTO_SUMMARY_OID: i32 = 175;
pub(super) const KERN_HW_WATCHDOG_SUMMARY_OID: i32 = 180;
pub(super) const KERN_RXNU_CENTENNIAL_SUMMARY_OID: i32 = 181;
pub(super) const EXPECTED_SMP_CPUS: i32 = 4;
pub(super) const EXPECTED_MILESTONES: u64 = 100;

pub(super) const NEWROOT_CS: &[u8] = b"/tmp/m100_newroot\0";
pub(super) const OLDROOT_CS: &[u8] = b"/tmp/m100_oldroot\0";
pub(super) const ROOT_CS: &[u8] = b"/\0";

#[repr(C)]
pub(super) struct Timeval {
    pub(super) tv_sec: i64,
    pub(super) tv_usec: i64,
}

#[repr(C, align(16))]
pub(super) struct AlignedWorkerStack(pub(super) [u8; WORKER_STACK_BYTES]);

#[no_mangle]
pub(super) static mut CENTENNIAL_WORKER_STACK: AlignedWorkerStack =
    AlignedWorkerStack([0u8; WORKER_STACK_BYTES]);

pub(super) static WORKER_ACK: AtomicU64 = AtomicU64::new(0);

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu100ctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
    ".global centennial_worker_trampoline",
    "centennial_worker_trampoline:",
    "and rsp, -16",
    "call centennial_worker_rust",
    "xor edi, edi",
    "xor esi, esi",
    "xor edx, edx",
    "xor r10d, r10d",
    "mov eax, 0x02000169",
    "syscall",
    "ud2",
);

#[no_mangle]
pub extern "C" fn centennial_worker_rust(arg: u64) {
    WORKER_ACK.store(arg ^ 0x100, Ordering::Release);
}

#[inline(always)]
pub(super) unsafe fn bsd_syscall6(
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

pub(super) unsafe fn short_yield_5ms() {
    let tv = Timeval {
        tv_sec: 0,
        tv_usec: 5_000,
    };
    let _ = bsd_syscall6(SYS_SELECT, 0, 0, 0, 0, (&tv as *const Timeval) as u64, 0);
}

pub(super) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(super) fn append_hex_u64(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if val == 0 {
        append_bytes(buf, pos, b"0");
        return;
    }
    let mut tmp = [0u8; 16];
    let mut idx = 16usize;
    while val > 0 {
        idx -= 1;
        tmp[idx] = HEX[(val & 0xF) as usize];
        val >>= 4;
    }
    append_bytes(buf, pos, &tmp[idx..]);
}

pub(super) fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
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

pub(super) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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

pub(super) unsafe fn query_sysctl_summary<'a>(oid: i32, buf: &'a mut [u8]) -> Option<&'a [u8]> {
    let mib: [i32; 2] = [CTL_KERN, oid];
    let mut out_len: usize = buf.len();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        buf.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        0,
        0,
    )
    .ok()?;
    let trimmed = trim_cstr_summary(buf, out_len);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

