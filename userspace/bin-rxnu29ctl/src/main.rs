#![no_std]
#![no_main]

//! `/usr/bin/rxnu29ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v29.0.0` Sesquicentennial Major Architecture GA (`150` Milestones & `30` Intel VT-d IOMMU
//! Domains) Verification Utility (Stage M150):
//! 1. Opens `/dev/trustcache` (`O_RDWR = 2`) and loads `20B` truncated SHA-256 `CDHash` module
//!    entries (`TC_IOC_LOAD_MODULE`).
//! 2. Verifies `O(log N)` binary-search launch constraint `ALLOW` (`CS_VALID_DARWIN`) AND verifies
//!    an unknown `20B` `CDHash` is strictly rejected with `EPERM` (`1`), then closes `fd`.
//! 3. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 231]` (`kern.trustcache_v29_summary`), prints:
//!    `rxnu29ctl: release=v29.0.0 milestones=150 trustcache_bsearch=OK untrusted_deny=EPERM smp_cpus=4 <summary> status=OK\n`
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
const ERRNO_EPERM: u64 = 1;
const ERRNO_EEXIST: u64 = 17;

const CDHASH_LEN: usize = 20;
const TC_CATEGORY_STATIC_BASE: u8 = 1;
const TC_CATEGORY_ENGINEERING_LOADABLE: u8 = 2;
const TC_FLAG_AMFID_BYPASS: u8 = 1 << 0;

const CS_VALID_DARWIN: u32 = 0x0000_0001;
const CS_PLATFORM_BINARY_DARWIN: u32 = 0x0400_0000;
const TC_VERDICT_ALLOW: u32 = 1;

const TC_IOC_LOAD_MODULE: u64 = 0xC020_5401;
const TC_IOC_EVAL_EXEC: u64 = 0xC01C_5402;

const TC_LOAD_WIRE_LEN: usize = 32;
const TC_EVAL_WIRE_LEN: usize = 28;

const TC_TEST_STATIC_MODULE_ID: u32 = 0x2900_0150;
const TC_TEST_ENG_MODULE_ID: u32 = 0x2900_0151;

const TRUSTED_STATIC_CDHASH: [u8; CDHASH_LEN] = [
    0xB4, 0x29, 0x01, 0x50, 0x7A, 0xE3, 0x91, 0xC2, 0x4D, 0x88, 0x10, 0x5F, 0x6B, 0x3C, 0x9E,
    0xD1, 0x22, 0x47, 0xA5, 0x0F,
];

const TRUSTED_LOADABLE_CDHASH: [u8; CDHASH_LEN] = [
    0x3A, 0x15, 0x00, 0x29, 0xC8, 0x64, 0xE2, 0x19, 0x5B, 0x73, 0x8D, 0xA1, 0xF0, 0x46, 0x2C,
    0x93, 0x71, 0x0E, 0xBD, 0x55,
];

const UNTRUSTED_ROGUE_CDHASH: [u8; CDHASH_LEN] = [
    0xDE, 0xAD, 0xBA, 0xD0, 0x13, 0x37, 0x99, 0xFE, 0x44, 0x02, 0x81, 0x7C, 0x6A, 0x5E, 0x3B,
    0x20, 0x11, 0x9F, 0xC4, 0xE8,
];

const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
const EXPECTED_COMMPAGE_VERSION: u16 = 14;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_TRUSTCACHE_V29_SUMMARY_OID: i32 = 231;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 150;
const EXPECTED_VTD_DOMAINS: u64 = 30;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

const DEV_TRUSTCACHE_CSTR: &[u8] = b"/dev/trustcache\0";

fn encode_load_wire(
    category: u8,
    flags: u8,
    module_id: u32,
    cdhash: &[u8; CDHASH_LEN],
) -> [u8; TC_LOAD_WIRE_LEN] {
    let mut out = [0u8; TC_LOAD_WIRE_LEN];
    out[0] = category;
    out[1] = flags;
    out[4..8].copy_from_slice(&module_id.to_le_bytes());
    out[8..28].copy_from_slice(cdhash);
    out
}

fn decode_load_total_entries(raw: &[u8; TC_LOAD_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

fn encode_eval_wire(cdhash: &[u8; CDHASH_LEN], cs_flags: u32) -> [u8; TC_EVAL_WIRE_LEN] {
    let mut out = [0u8; TC_EVAL_WIRE_LEN];
    out[0..20].copy_from_slice(cdhash);
    out[20..24].copy_from_slice(&cs_flags.to_le_bytes());
    out
}

fn decode_eval_verdict(raw: &[u8; TC_EVAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu29ctl_entry",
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
pub unsafe extern "C" fn rxnu29ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/trustcache (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_TRUSTCACHE_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu29ctl: open /dev/trustcache failed\n");
            return 1;
        }
    };

    // 2. Load static base & loadable 20B SHA-256 CDHashes in reverse lexicographical order to
    //    exercise sorted insertion (0xB4.. then 0x3A..). Tolerates EEXIST on repeated runs.
    let mut load_static = encode_load_wire(
        TC_CATEGORY_STATIC_BASE,
        TC_FLAG_AMFID_BYPASS,
        TC_TEST_STATIC_MODULE_ID,
        &TRUSTED_STATIC_CDHASH,
    );
    match bsd_syscall6(
        SYS_IOCTL,
        fd,
        TC_IOC_LOAD_MODULE,
        load_static.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) {
        Ok(_) => {
            if decode_load_total_entries(&load_static) == 0 {
                let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
                write_all(2, b"rxnu29ctl: TC_IOC_LOAD_MODULE returned 0 entries\n");
                return 2;
            }
        }
        Err(ERRNO_EEXIST) => {}
        Err(_) => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"rxnu29ctl: TC_IOC_LOAD_MODULE static failed\n");
            return 2;
        }
    }

    let mut load_eng = encode_load_wire(
        TC_CATEGORY_ENGINEERING_LOADABLE,
        0,
        TC_TEST_ENG_MODULE_ID,
        &TRUSTED_LOADABLE_CDHASH,
    );
    match bsd_syscall6(
        SYS_IOCTL,
        fd,
        TC_IOC_LOAD_MODULE,
        load_eng.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) {
        Ok(_) => {
            if decode_load_total_entries(&load_eng) < 2 {
                let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
                write_all(2, b"rxnu29ctl: TC_IOC_LOAD_MODULE loadable count < 2\n");
                return 3;
            }
        }
        Err(ERRNO_EEXIST) => {}
        Err(_) => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"rxnu29ctl: TC_IOC_LOAD_MODULE loadable failed\n");
            return 3;
        }
    }

    // 3. Verify O(log N) binary-search launch constraint ALLOW with CS_VALID_DARWIN.
    let mut eval_allow = encode_eval_wire(
        &TRUSTED_STATIC_CDHASH,
        CS_VALID_DARWIN | CS_PLATFORM_BINARY_DARWIN,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TC_IOC_EVAL_EXEC,
        eval_allow.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_eval_verdict(&eval_allow) != TC_VERDICT_ALLOW
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu29ctl: TC_IOC_EVAL_EXEC trusted ALLOW failed\n");
        return 4;
    }

    // 4. Verify an unknown 20B CDHash is strictly rejected with EPERM (1).
    let mut eval_deny = encode_eval_wire(&UNTRUSTED_ROGUE_CDHASH, CS_VALID_DARWIN);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TC_IOC_EVAL_EXEC,
        eval_deny.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EPERM)
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu29ctl: TC_IOC_EVAL_EXEC untrusted CDHash did not fail with EPERM\n",
        );
        return 5;
    }

    // 5. Close /dev/trustcache fd.
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"rxnu29ctl: close /dev/trustcache failed\n");
        return 6;
    }

    // 6. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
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
        write_all(2, b"rxnu29ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 7;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu29ctl: Commpage v14 version/active_cpus mismatch\n");
        return 8;
    }

    // 7. Query sysctl [1, 231] (kern.trustcache_v29_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_TRUSTCACHE_V29_SUMMARY_OID];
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
        write_all(
            2,
            b"rxnu29ctl: sysctl kern.trustcache_v29_summary [1, 231] failed\n",
        );
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"cached_cdhashes=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"loaded=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"lookups=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"allows=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"denials=").unwrap_or(0) < 1
    {
        write_all(2, b"rxnu29ctl: unexpected trustcache_v29_summary telemetry\n");
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu29ctl: release=v29.0.0 milestones=150 trustcache_bsearch=OK untrusted_deny=EPERM smp_cpus=4 ",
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
