#![no_std]
#![no_main]

//! `/usr/bin/pvpanicctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M104 (`v19.4.0`) PCIe QEMU `pvpanic-pci` (`1b36:0011`, Intel VT-d Domain `21`,
//! `IOVA = 0x3E00_0000`), BSD `/dev/pvpanic0`, Darwin `#185 sys_panic_with_data`, and `sysctl [1, 185]`:
//! 1. Opens `/dev/pvpanic0` (`O_RDWR = 2`) and queries `PVPANIC_IOC_GET_CAPS` (`0x4004_5001`).
//! 2. Triggers non-fatal `PVPANIC_IOC_ARM_CRASH_LOADED` (`0x2000_5002`, `GUEST_PVPANIC_CRASHLOADED`).
//! 3. Stages a 64-byte diagnostic crumb via `PVPANIC_IOC_STAGE_PANIC_CRUMB` (`0x8040_5003`) and
//!    verifies `[u64; 4]` telemetry via `PVPANIC_IOC_GET_TELEMETRY` (`0x4020_5004`).
//! 4. Invokes Darwin `#185 sys_panic_with_data` (`PVPANIC_DIAG_NONFATAL_FLAG = 0x8000_0000`),
//!    queries `sysctl [1, 185]`, and prints:
//!    `pvpanicctl: dev=/dev/pvpanic0 caps=0x<hex> crash_loaded=OK crumb=OK <summary> status=OK\n`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_PANIC_WITH_DATA: u32 = 185;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const PVPANIC_IOC_GET_CAPS: u64 = 0x4004_5001;
const PVPANIC_IOC_ARM_CRASH_LOADED: u64 = 0x2000_5002;
const PVPANIC_IOC_STAGE_PANIC_CRUMB: u64 = 0x8040_5003;
const PVPANIC_IOC_GET_TELEMETRY: u64 = 0x4020_5004;

const PVPANIC_DIAG_NONFATAL_FLAG: u32 = 0x8000_0000;
const KERN_PVPANIC_SUMMARY_OID: i32 = 185;
const EXPECTED_VTD_DOMAIN: u64 = 21;

const IOCTL_CRUMB_UUID: [u8; 16] = [
    0x10, 0x40, 0x19, 0x40, 0x1b, 0x36, 0x00, 0x11, 0x52, 0x58, 0x4e, 0x55, 0x00, 0x00, 0x01, 0x04,
];
const SYSCALL_CRUMB_UUID: [u8; 16] = [
    0x18, 0x50, 0x19, 0x40, 0x1b, 0x36, 0x00, 0x11, 0x44, 0x41, 0x52, 0x57, 0x00, 0x00, 0x01, 0x85,
];
const IOCTL_CRUMB_MSG: &[u8] = b"m104-pvpanic-ioctl-crumb";
const SYSCALL_DIAG_DATA: &[u8] = b"rxnu-m104-ext-paniclog";
const SYSCALL_CRUMB_MSG_CS: &[u8] = b"m104-sys-panic-with-data\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct PanicCrumbWire {
    uuid: [u8; 16],
    flags: u32,
    msg_len: u32,
    msg: [u8; 40],
}

impl PanicCrumbWire {
    fn build(uuid: [u8; 16], flags: u32, text: &[u8]) -> Self {
        let mut msg = [0u8; 40];
        let take = if text.len() < 40 { text.len() } else { 40 };
        msg[..take].copy_from_slice(&text[..take]);
        Self {
            uuid,
            flags,
            msg_len: take as u32,
            msg,
        }
    }
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call pvpanicctl_entry",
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

fn append_hex_u64(buf: &mut [u8], pos: &mut usize, mut val: u64) {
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
pub unsafe extern "C" fn pvpanicctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/pvpanic0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/pvpanic0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"pvpanicctl: open /dev/pvpanic0 failed\n");
            return 1;
        }
    };

    // 2. Query `PVPANIC_IOC_GET_CAPS` (`0x4004_5001`).
    let mut caps: u32 = 0;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PVPANIC_IOC_GET_CAPS,
        (&mut caps as *mut u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || caps > 0xFF
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pvpanicctl: PVPANIC_IOC_GET_CAPS failed\n");
        return 2;
    }

    // 3. Emit non-fatal `PVPANIC_IOC_ARM_CRASH_LOADED` (`0x2000_5002`).
    if bsd_syscall6(SYS_IOCTL, fd, PVPANIC_IOC_ARM_CRASH_LOADED, 0, 0, 0, 0).is_err() {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pvpanicctl: PVPANIC_IOC_ARM_CRASH_LOADED failed\n");
        return 3;
    }

    // 4. Stage a 64-byte diagnostic panic crumb via `PVPANIC_IOC_STAGE_PANIC_CRUMB` (`0x8040_5003`).
    let crumb = PanicCrumbWire::build(IOCTL_CRUMB_UUID, PVPANIC_DIAG_NONFATAL_FLAG, IOCTL_CRUMB_MSG);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PVPANIC_IOC_STAGE_PANIC_CRUMB,
        (&crumb as *const PanicCrumbWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pvpanicctl: PVPANIC_IOC_STAGE_PANIC_CRUMB failed\n");
        return 4;
    }

    // 5. Read `[u64; 4]` telemetry via `PVPANIC_IOC_GET_TELEMETRY` (`0x4020_5004`) and close `fd`.
    let mut telem: [u64; 4] = [0; 4];
    let telem_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        PVPANIC_IOC_GET_TELEMETRY,
        telem.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if telem_res.is_err()
        || ((telem[0] >> 16) & 0xFFFF) != EXPECTED_VTD_DOMAIN
        || telem[1] < 1
        || telem[2] < 1
    {
        write_all(2, b"pvpanicctl: PVPANIC_IOC_GET_TELEMETRY verification failed\n");
        return 5;
    }

    // 6. Invoke Darwin `#185 sys_panic_with_data(uuid, data, data_len, flags, msg)`.
    if bsd_syscall6(
        SYS_PANIC_WITH_DATA,
        SYSCALL_CRUMB_UUID.as_ptr() as u64,
        SYSCALL_DIAG_DATA.as_ptr() as u64,
        SYSCALL_DIAG_DATA.len() as u64,
        PVPANIC_DIAG_NONFATAL_FLAG as u64,
        SYSCALL_CRUMB_MSG_CS.as_ptr() as u64,
        0,
    )
    .is_err()
    {
        write_all(2, b"pvpanicctl: #185 sys_panic_with_data failed\n");
        return 6;
    }

    // 7. Query `sysctl [1, 185]` (`kern.pvpanic_summary`).
    let mib: [i32; 2] = [1, KERN_PVPANIC_SUMMARY_OID];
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
        write_all(2, b"pvpanicctl: sysctl [1, 185] failed\n");
        return 7;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN)
        || parse_kv_u64(summary, b"crash_loaded=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"staged_crumbs=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"panic_data_calls=").unwrap_or(0) < 1
        || seq < 4
        || (seq & 1) != 0
    {
        write_all(2, b"pvpanicctl: unexpected pvpanic_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 8;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"pvpanicctl: dev=/dev/pvpanic0 caps=0x");
    append_hex_u64(&mut out, &mut pos, caps as u64);
    append_bytes(&mut out, &mut pos, b" crash_loaded=OK crumb=OK ");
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
