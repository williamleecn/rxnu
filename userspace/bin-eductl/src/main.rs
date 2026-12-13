#![no_std]
#![no_main]

//! `/usr/bin/eductl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M119 (`v22.4.0`) PCIe QEMU `edu` DMA & Factorial Accelerator (`1234:11e8`,
//! Intel VT-d Domain `24`, `IOVA = 0x4100_0000`), BSD `/dev/edu0`, `#154 pwrite` / `#153 pread`,
//! and `sysctl [1, 200]` (`kern.pci_edu_dma_summary`):
//! 1. Opens `/dev/edu0` (`O_RDWR = 2`) and queries `EDU_IOC_GET_INFO` (`0x4010_4501`),
//!    verifying `vtd_domain == 24` and `sram_bytes == 4096`.
//! 2. Calls `EDU_IOC_LIVENESS` (`0xC008_4502`) with `0x1357_9BDF`, verifying `inverted == !0x1357_9BDF`.
//! 3. Calls `EDU_IOC_FACTORIAL` (`0xC008_4503`) with `n = 10`, verifying `result == 3_628_800` (`10!`).
//! 4. Writes `"RXNU-M119-EDU-VT-D-DMA-OK!"` (`26B`) at SRAM offset `128` via `#154 pwrite` and
//!    reads it back via `#153 pread` verifying byte-for-byte Bus-Master DMA roundtrip.
//! 5. Closes `fd`, queries `sysctl [1, 200]`, prints:
//!    `eductl: dev=/dev/edu0 fact10=3628800 dma_rw=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_PREAD: u32 = 153;
const SYS_PWRITE: u32 = 154;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const EDU_IOC_GET_INFO: u64 = 0x4010_4501;
const EDU_IOC_LIVENESS: u64 = 0xC008_4502;
const EDU_IOC_FACTORIAL: u64 = 0xC008_4503;

const KERN_PCI_EDU_DMA_SUMMARY_OID: i32 = 200;
const EXPECTED_VTD_DOMAIN: u16 = 24;
const EXPECTED_SRAM_BYTES: u32 = 4096;

const LIVENESS_CHALLENGE: u32 = 0x1357_9BDF;
const FACTORIAL_TEST_N: u32 = 10;
const EXPECTED_FACT10: u32 = 3_628_800;

const DMA_SRAM_OFFSET: u64 = 128;
const DMA_PAYLOAD_LEN: usize = 26;
const DMA_PAYLOAD: [u8; DMA_PAYLOAD_LEN] = *b"RXNU-M119-EDU-VT-D-DMA-OK!";

#[repr(C)]
#[derive(Clone, Copy)]
struct EduInfoWire {
    hw_ident: u32,
    vtd_domain: u16,
    hw_online: u16,
    sram_bytes: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EduLivenessWire {
    input: u32,
    inverted: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EduFactorialWire {
    n: u32,
    result: u32,
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call eductl_entry",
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
pub unsafe extern "C" fn eductl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/edu0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/edu0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"eductl: open /dev/edu0 failed\n");
            return 1;
        }
    };

    // 2. Query `EDU_IOC_GET_INFO` (`0x4010_4501`), verifying `vtd_domain == 24` and `sram_bytes == 4096`.
    let mut info = EduInfoWire {
        hw_ident: 0,
        vtd_domain: 0,
        hw_online: 0,
        sram_bytes: 0,
        flags: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        EDU_IOC_GET_INFO,
        (&mut info as *mut EduInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.sram_bytes != EXPECTED_SRAM_BYTES
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"eductl: EDU_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.hw_ident, info.flags);

    // 3. Call `EDU_IOC_LIVENESS` (`0xC008_4502`) with `0x1357_9BDF`, verifying `inverted == !0x1357_9BDF`.
    let mut live = EduLivenessWire {
        input: LIVENESS_CHALLENGE,
        inverted: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        EDU_IOC_LIVENESS,
        (&mut live as *mut EduLivenessWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || live.input != LIVENESS_CHALLENGE
        || live.inverted != !LIVENESS_CHALLENGE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"eductl: EDU_IOC_LIVENESS verification failed\n");
        return 3;
    }

    // 4. Call `EDU_IOC_FACTORIAL` (`0xC008_4503`) with `n = 10`, verifying `result == 3_628_800`.
    let mut fact = EduFactorialWire {
        n: FACTORIAL_TEST_N,
        result: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        EDU_IOC_FACTORIAL,
        (&mut fact as *mut EduFactorialWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || fact.n != FACTORIAL_TEST_N
        || fact.result != EXPECTED_FACT10
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"eductl: EDU_IOC_FACTORIAL verification failed\n");
        return 4;
    }

    // 5. Write `"RXNU-M119-EDU-VT-D-DMA-OK!"` (`26B`) at SRAM offset `128` via `#154 pwrite`.
    match bsd_syscall6(
        SYS_PWRITE,
        fd,
        DMA_PAYLOAD.as_ptr() as u64,
        DMA_PAYLOAD_LEN as u64,
        DMA_SRAM_OFFSET,
        0,
        0,
    ) {
        Ok((n, _)) if n == (DMA_PAYLOAD_LEN as u64) => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"eductl: #154 pwrite DMA SRAM failed\n");
            return 5;
        }
    }

    // 6. Read back `26B` at SRAM offset `128` via `#153 pread` verifying byte-for-byte roundtrip, then close `fd`.
    let mut read_buf = [0u8; DMA_PAYLOAD_LEN];
    let pread_res = bsd_syscall6(
        SYS_PREAD,
        fd,
        read_buf.as_mut_ptr() as u64,
        DMA_PAYLOAD_LEN as u64,
        DMA_SRAM_OFFSET,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    match pread_res {
        Ok((n, _)) if n == (DMA_PAYLOAD_LEN as u64) && read_buf == DMA_PAYLOAD => {}
        _ => {
            write_all(2, b"eductl: #153 pread DMA SRAM verification failed\n");
            return 6;
        }
    }

    // 7. Query `sysctl [1, 200]` (`kern.pci_edu_dma_summary`).
    let mib: [i32; 2] = [1, KERN_PCI_EDU_DMA_SUMMARY_OID];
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
        write_all(2, b"eductl: sysctl [1, 200] failed\n");
        return 7;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN as u64)
        || parse_kv_u64(summary, b"liveness_checks=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"factorial_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"dma_reads=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"dma_writes=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"dma_bytes=").unwrap_or(0) < ((DMA_PAYLOAD_LEN * 2) as u64)
        || seq < 2
        || (seq & 1) != 0
    {
        write_all(2, b"eductl: unexpected pci_edu_dma_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 8;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"eductl: dev=/dev/edu0 fact10=3628800 dma_rw=OK ",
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
