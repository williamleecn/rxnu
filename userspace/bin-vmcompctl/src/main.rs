#![no_std]
#![no_main]

//! `/usr/bin/vmcompctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Stage M158 (`v30.3.0`) Pure-RAM Mach `VM Compressor` (`WKdm` & `O(1)` Zero-Page) Utility:
//! 1. Opens `/dev/vmcomp` (`O_RDWR = 2`).
//! 2. Compresses an all-zero 4 KiB page (`synth_mode = VMCOMP_SYNTH_ZERO`), verifying
//!    `out_compressed_bytes == 0` and `out_tag == 1` (`C_SLOT_TAG_ZERO_PAGE`).
//! 3. Compresses a dictionary-compressible 4 KiB page (`synth_mode = VMCOMP_SYNTH_DICT_PATTERN`,
//!    `pattern_seed = 0x574B_444D`), verifying `out_compressed_bytes < 4096` and `out_tag == 2`
//!    (`C_SLOT_TAG_WKDM_DICT`).
//! 4. Decompresses & verifies exact `out_checksum32` match on both slots (`release_slot = 1`).
//! 5. Closes `fd`, queries `sysctl [1, 239]` (`kern.vm_compressor_wkdm_summary`), prints:
//!    `vmcompctl: wkdm_lossless=OK zero_page_o1=OK <summary> status=OK\n`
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

const WKDM_PAGE_BYTES_U32: u32 = 4096;
const C_SLOT_TAG_ZERO_PAGE: u32 = 1;
const C_SLOT_TAG_WKDM_DICT: u32 = 2;

const VMCOMP_SYNTH_ZERO: u32 = 1;
const VMCOMP_SYNTH_DICT_PATTERN: u32 = 2;
const WKDM_PATTERN_SEED: u32 = 0x574B_444D;

const VMCOMP_IOC_COMPRESS_PAGE: u64 = 0xC020_5701;
const VMCOMP_IOC_DECOMPRESS_VERIFY: u64 = 0xC010_5702;

const WKDM_COMPRESS_WIRE_LEN: usize = 32;
const WKDM_DECOMPRESS_WIRE_LEN: usize = 16;

const CTL_KERN: i32 = 1;
const KERN_VM_COMPRESSOR_WKDM_SUMMARY_OID: i32 = 239;

const DEV_VMCOMP_CSTR: &[u8] = b"/dev/vmcomp\0";

fn encode_compress_wire(
    page_va: u64,
    pattern_seed: u32,
    synth_mode: u32,
) -> [u8; WKDM_COMPRESS_WIRE_LEN] {
    let mut out = [0u8; WKDM_COMPRESS_WIRE_LEN];
    out[0..8].copy_from_slice(&page_va.to_le_bytes());
    out[8..12].copy_from_slice(&pattern_seed.to_le_bytes());
    out[12..16].copy_from_slice(&synth_mode.to_le_bytes());
    out
}

fn decode_compress_reply(raw: &[u8; WKDM_COMPRESS_WIRE_LEN]) -> (u32, u32, u32, u32) {
    let slot_id = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let comp_bytes = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
    let tag = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
    let checksum32 = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
    (slot_id, comp_bytes, tag, checksum32)
}

fn encode_decompress_wire(slot_id: u32, release_slot: u32) -> [u8; WKDM_DECOMPRESS_WIRE_LEN] {
    let mut out = [0u8; WKDM_DECOMPRESS_WIRE_LEN];
    out[0..4].copy_from_slice(&slot_id.to_le_bytes());
    out[4..8].copy_from_slice(&release_slot.to_le_bytes());
    out
}

fn decode_decompress_reply(raw: &[u8; WKDM_DECOMPRESS_WIRE_LEN]) -> (u32, u32) {
    let restored_bytes = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let checksum32 = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    (restored_bytes, checksum32)
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vmcompctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    nr: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (nr as u64);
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

fn close_fd(fd: u64) {
    let _ = unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) };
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
pub unsafe extern "C" fn vmcompctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/vmcomp (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_VMCOMP_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"vmcompctl: open /dev/vmcomp failed\n");
            return 1;
        }
    };

    // 2. Compress zero page (synth_mode = VMCOMP_SYNTH_ZERO), verify 0B & tag == 1.
    let mut zero_comp_wire = encode_compress_wire(0, 0, VMCOMP_SYNTH_ZERO);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMCOMP_IOC_COMPRESS_PAGE,
        zero_comp_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"vmcompctl: zero-page compress ioctl failed\n");
        return 2;
    }
    let (zero_slot_id, zero_comp_bytes, zero_tag, zero_checksum32) =
        decode_compress_reply(&zero_comp_wire);
    if zero_slot_id == 0 || zero_comp_bytes != 0 || zero_tag != C_SLOT_TAG_ZERO_PAGE {
        close_fd(fd);
        write_all(2, b"vmcompctl: unexpected zero-page slot state\n");
        return 3;
    }

    // 3. Compress WKdm dictionary-pattern 4 KiB page (seed = 0x574B_444D), verify < 4096 & tag == 2.
    let mut dict_comp_wire =
        encode_compress_wire(0, WKDM_PATTERN_SEED, VMCOMP_SYNTH_DICT_PATTERN);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMCOMP_IOC_COMPRESS_PAGE,
        dict_comp_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"vmcompctl: WKdm dictionary compress ioctl failed\n");
        return 4;
    }
    let (dict_slot_id, dict_comp_bytes, dict_tag, dict_checksum32) =
        decode_compress_reply(&dict_comp_wire);
    if dict_slot_id == 0
        || dict_comp_bytes == 0
        || dict_comp_bytes >= WKDM_PAGE_BYTES_U32
        || dict_tag != C_SLOT_TAG_WKDM_DICT
    {
        close_fd(fd);
        write_all(2, b"vmcompctl: unexpected WKdm dictionary slot state\n");
        return 5;
    }

    // 4. Decompress & verify exact checksum32 on zero-page slot (release_slot = 1).
    let mut zero_decomp_wire = encode_decompress_wire(zero_slot_id, 1);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMCOMP_IOC_DECOMPRESS_VERIFY,
        zero_decomp_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"vmcompctl: zero-page decompress verify failed\n");
        return 6;
    }
    let (zero_restored, zero_verified_crc) = decode_decompress_reply(&zero_decomp_wire);
    if zero_restored != WKDM_PAGE_BYTES_U32 || zero_verified_crc != zero_checksum32 {
        close_fd(fd);
        write_all(2, b"vmcompctl: zero-page checksum verification mismatch\n");
        return 7;
    }

    // 5. Decompress & verify exact checksum32 on WKdm dictionary slot (release_slot = 1).
    let mut dict_decomp_wire = encode_decompress_wire(dict_slot_id, 1);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMCOMP_IOC_DECOMPRESS_VERIFY,
        dict_decomp_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"vmcompctl: WKdm dictionary decompress verify failed\n");
        return 8;
    }
    let (dict_restored, dict_verified_crc) = decode_decompress_reply(&dict_decomp_wire);
    if dict_restored != WKDM_PAGE_BYTES_U32 || dict_verified_crc != dict_checksum32 {
        close_fd(fd);
        write_all(2, b"vmcompctl: WKdm dictionary checksum verification mismatch\n");
        return 9;
    }

    // 6. Close /dev/vmcomp fd (7-arg bsd_syscall6).
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"vmcompctl: close /dev/vmcomp failed\n");
        return 10;
    }

    // 7. Query sysctl [1, 239] (kern.vm_compressor_wkdm_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_VM_COMPRESSOR_WKDM_SUMMARY_OID];
    let mut sum_buf = [0u8; 256];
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
            b"vmcompctl: sysctl kern.vm_compressor_wkdm_summary [1, 239] failed\n",
        );
        return 11;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"compressed=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"decompressed=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"zero_shortcircuits=").unwrap_or(0) < 1
    {
        write_all(2, b"vmcompctl: unexpected vm_compressor_wkdm_summary telemetry\n");
        return 12;
    }

    let mut out_line = [0u8; 384];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"vmcompctl: wkdm_lossless=OK zero_page_o1=OK ",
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
