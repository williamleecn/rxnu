#![no_std]
#![no_main]

//! `/usr/bin/megasasctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M154 (`v29.4.0`) LSI `MegaRAID SAS 2108` (`megasas-gen2`, `1000:0079`,
//! Intel VT-d Domain `31`, `IOVA = 0x4800_0000`), BSD `/dev/megasas0`, and `sysctl [1, 235]`
//! (`kern.pci_megasas_summary`):
//! 1. Opens `/dev/megasas0` (`O_RDWR = 2`) and queries `MEGASAS_IOC_GET_INFO` (`0x4014_4D01`),
//!    verifying `vendor_id == 0x1000`, `device_id == 0x0079`, `vtd_domain == 31`.
//! 2. Submits `MFI_DCMD_CTRL_GET_INFO` (`0x0101_0000`) via `MEGASAS_IOC_DCMD_PROBE` (`0xC008_4D02`).
//! 3. Closes `fd`, queries `sysctl [1, 235]`, prints:
//!    `megasasctl: dev=/dev/megasas0 id=1000:0079 mfi_dcmd=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const MEGASAS_IOC_GET_INFO: u64 = 0x4014_4D01;
const MEGASAS_IOC_DCMD_PROBE: u64 = 0xC008_4D02;

const KERN_PCI_MEGASAS_SUMMARY_OID: i32 = 235;
const EXPECTED_LSI_VENDOR_ID: u16 = 0x1000;
const EXPECTED_MEGASAS_DEVICE_ID: u16 = 0x0079;
const EXPECTED_VTD_DOMAIN: u16 = 31;
const MFI_DCMD_CTRL_GET_INFO: u32 = 0x0101_0000;
const MFI_STAT_OK: u32 = 0x0000_0000;

#[repr(C)]
#[derive(Clone, Copy)]
struct MegasasInfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    max_cmds: u16,
    max_sge: u8,
    hw_online: u8,
    pad: u16,
    fw_state: u32,
    dcmd_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MegasasDcmdProbeWire {
    dcmd_opcode: u32,
    out_status: u32,
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call megasasctl_entry",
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
pub unsafe extern "C" fn megasasctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/megasas0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/megasas0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"megasasctl: open /dev/megasas0 failed\n");
            return 1;
        }
    };

    // 2. Query `MEGASAS_IOC_GET_INFO` (`0x4014_4D01`), verifying `1000:0079` and `vtd_domain == 31`.
    let mut info = MegasasInfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        max_cmds: 0,
        max_sge: 0,
        hw_online: 0,
        pad: 0,
        fw_state: 0,
        dcmd_count: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MEGASAS_IOC_GET_INFO,
        (&mut info as *mut MegasasInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_LSI_VENDOR_ID
        || info.device_id != EXPECTED_MEGASAS_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.max_cmds < 1
        || info.max_sge < 1
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"megasasctl: MEGASAS_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.pad, info.fw_state, info.dcmd_count);

    // 3. Submit `MFI_DCMD_CTRL_GET_INFO` (`0x0101_0000`) via `MEGASAS_IOC_DCMD_PROBE` (`0xC008_4D02`).
    let mut dcmd_req = MegasasDcmdProbeWire {
        dcmd_opcode: MFI_DCMD_CTRL_GET_INFO,
        out_status: 0xFFFF_FFFF,
    };
    let dcmd_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        MEGASAS_IOC_DCMD_PROBE,
        (&mut dcmd_req as *mut MegasasDcmdProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if dcmd_res.is_err()
        || dcmd_req.dcmd_opcode != MFI_DCMD_CTRL_GET_INFO
        || dcmd_req.out_status != MFI_STAT_OK
    {
        write_all(2, b"megasasctl: MEGASAS_IOC_DCMD_PROBE verification failed\n");
        return 3;
    }

    // 4. Query `sysctl [1, 235]` (`kern.pci_megasas_summary`).
    let mib: [i32; 2] = [1, KERN_PCI_MEGASAS_SUMMARY_OID];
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
        write_all(2, b"megasasctl: sysctl [1, 235] failed\n");
        return 4;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN as u64)
        || parse_kv_u64(summary, b"max_cmds=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"max_sge=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"info_queries=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"dcmd_probes=").unwrap_or(0) < 1
        || seq < 2
        || (seq & 1) != 0
    {
        write_all(2, b"megasasctl: unexpected pci_megasas_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 5;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"megasasctl: dev=/dev/megasas0 id=1000:0079 mfi_dcmd=OK ",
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
