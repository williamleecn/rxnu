#![no_std]
#![no_main]

//! `/usr/bin/lsi53cctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M159 (`v30.4.0`, Phase XXXII) LSI / Symbios `53C895A` Ultra2 Wide SCSI
//! HBA (`1000:0012`, Intel VT-d Domain `32`, `IOVA = 0x4900_0000`), BSD `/dev/lsi0`, and
//! `sysctl [1, 240]` (`kern.pci_lsi53c895a_summary`):
//! 1. Opens `/dev/lsi0` (`O_RDWR = 2`) and queries `LSI53C_IOC_GET_INFO` (`0x4014_4C01`),
//!    verifying `vendor_id == 0x1000`, `device_id == 0x0012`, `vtd_domain == 32`.
//! 2. Submits `SCSI_OP_INQUIRY` (`0x12`) via `LSI53C_IOC_SCRIPTS_PROBE` (`0xC008_4C02`).
//! 3. Closes `fd`, queries `sysctl [1, 240]`, prints:
//!    `lsi53cctl: dev=/dev/lsi0 id=1000:0012 scripts_dma=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const LSI53C_IOC_GET_INFO: u64 = 0x4014_4C01;
const LSI53C_IOC_SCRIPTS_PROBE: u64 = 0xC008_4C02;

const KERN_PCI_LSI53C895A_SUMMARY_OID: i32 = 240;
const EXPECTED_LSI_VENDOR_ID: u16 = 0x1000;
const EXPECTED_LSI53C_DEVICE_ID: u16 = 0x0012;
const EXPECTED_VTD_DOMAIN: u16 = 32;
const SCSI_OP_INQUIRY: u8 = 0x12;

#[repr(C)]
#[derive(Clone, Copy)]
struct Lsi53cInfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    initiator_id: u8,
    hw_online: u8,
    scratcha_sig: u32,
    sram_bytes: u32,
    scripts_probes: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Lsi53cScriptsProbeWire {
    scsi_opcode: u8,
    target_id: u8,
    pad: u16,
    out_scratcha_sig: u32,
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call lsi53cctl_entry",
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
pub unsafe extern "C" fn lsi53cctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/lsi0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/lsi0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"lsi53cctl: open /dev/lsi0 failed\n");
            return 1;
        }
    };

    // 2. Query `LSI53C_IOC_GET_INFO` (`0x4014_4C01`), verifying `1000:0012` and `vtd_domain == 32`.
    let mut info = Lsi53cInfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        initiator_id: 0,
        hw_online: 0,
        scratcha_sig: 0,
        sram_bytes: 0,
        scripts_probes: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        LSI53C_IOC_GET_INFO,
        (&mut info as *mut Lsi53cInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_LSI_VENDOR_ID
        || info.device_id != EXPECTED_LSI53C_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.sram_bytes < 1
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"lsi53cctl: LSI53C_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.initiator_id, info.scratcha_sig, info.scripts_probes);

    // 3. Submit `SCSI_OP_INQUIRY` (`0x12`) via `LSI53C_IOC_SCRIPTS_PROBE` (`0xC008_4C02`).
    let mut probe_req = Lsi53cScriptsProbeWire {
        scsi_opcode: SCSI_OP_INQUIRY,
        target_id: 0,
        pad: 0,
        out_scratcha_sig: 0,
    };
    let probe_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        LSI53C_IOC_SCRIPTS_PROBE,
        (&mut probe_req as *mut Lsi53cScriptsProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let _ = (probe_req.target_id, probe_req.pad);
    if probe_res.is_err()
        || probe_req.scsi_opcode != SCSI_OP_INQUIRY
        || probe_req.out_scratcha_sig == 0
    {
        write_all(2, b"lsi53cctl: LSI53C_IOC_SCRIPTS_PROBE verification failed\n");
        return 3;
    }

    // 4. Query `sysctl [1, 240]` (`kern.pci_lsi53c895a_summary`).
    let mib: [i32; 2] = [1, KERN_PCI_LSI53C895A_SUMMARY_OID];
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
        write_all(2, b"lsi53cctl: sysctl [1, 240] failed\n");
        return 4;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN as u64)
        || parse_kv_u64(summary, b"sram_bytes=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"info_queries=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"scripts_probes=").unwrap_or(0) < 1
        || seq < 2
        || (seq & 1) != 0
    {
        write_all(2, b"lsi53cctl: unexpected pci_lsi53c895a_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 5;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"lsi53cctl: dev=/dev/lsi0 id=1000:0012 scripts_dma=OK ",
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
