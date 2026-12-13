#![no_std]
#![no_main]

//! `/usr/bin/cxl3ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M174 (`v33.4.0`, Phase XXXV) CXL 2.0 Type-3 Volatile Memory Expander
//! PCIe Bus-2 Mailbox & HDM Controller (`8086:0d93`, Intel VT-d Domain `35`,
//! `IOVA = 0x4C00_0000`), BSD `/dev/cxl0`, and `sysctl [1, 255]`
//! (`kern.pci_cxl_type3_summary`):
//! 1. Opens `/dev/cxl0` (`O_RDWR = 2`) and queries `CXL3_IOC_GET_INFO` (`0x4020_5801`, `32` bytes),
//!    verifying `vendor_id == 0x8086`, `device_id == 0x0D93`, `vtd_domain == 35`,
//!    `pci_bus == 2`, `total_mem_mb == 256`, `lsa_size_kb == 256`,
//!    `serial_number == 0x5258_4E55_0000_0035`, `dma_iova_base == 0x4C00_0000`.
//! 2. Submits `CXL_MBOX_OPCODE_IDENTIFY_MEMDEV` (`0x4000`) via `CXL3_IOC_MBOX_PROBE`
//!    (`0xC018_5802`, `24` bytes), verifying `out_ret_code == 0` (`CXL_MBOX_RET_SUCCESS`),
//!    `out_payload_len >= 67`, and `out_mem_capacity_bytes == 268_435_456` (`256 MiB`).
//! 3. Queries `sysctl [1, 255]` (`kern.pci_cxl_type3_summary`), closes `fd`, prints:
//!    `cxl3ctl: dev=/dev/cxl0 id=8086:0d93 bus2_cxl_mbox=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const CXL3_IOC_GET_INFO: u64 = 0x4020_5801;
const CXL3_IOC_MBOX_PROBE: u64 = 0xC018_5802;

const CXL3_INFO_WIRE_LEN: usize = 32;
const CXL3_MBOX_PROBE_WIRE_LEN: usize = 24;

const CTL_KERN: i32 = 1;
const KERN_PCI_CXL_TYPE3_SUMMARY_OID: i32 = 255;

const EXPECTED_CXL3_VENDOR_ID: u16 = 0x8086;
const EXPECTED_CXL3_DEVICE_ID: u16 = 0x0D93;
const EXPECTED_VTD_DOMAIN: u16 = 35;
const EXPECTED_PCI_BUS: u8 = 2;
const EXPECTED_TOTAL_MEM_MB: u32 = 256;
const EXPECTED_LSA_SIZE_KB: u32 = 256;
const EXPECTED_SERIAL_NUMBER: u64 = 0x5258_4E55_0000_0035;
const EXPECTED_DMA_IOVA_BASE: u64 = 0x4C00_0000;

const CXL_MBOX_OPCODE_IDENTIFY_MEMDEV: u16 = 0x4000;
const CXL_MBOX_RET_SUCCESS: u32 = 0;
const MIN_IDENTIFY_PAYLOAD_LEN: u32 = 67;
const EXPECTED_MEM_CAPACITY_BYTES: u64 = 268_435_456;

#[repr(C)]
#[derive(Clone, Copy)]
struct Cxl3InfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    pci_bus: u8,
    hw_online: u8,
    total_mem_mb: u32,
    lsa_size_kb: u32,
    serial_number: u64,
    dma_iova_base: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Cxl3MboxProbeWire {
    opcode: u16,
    payload_in_len: u16,
    flags: u32,
    out_ret_code: u32,
    out_payload_len: u32,
    out_mem_capacity_bytes: u64,
}

const _: () = assert!(core::mem::size_of::<Cxl3InfoWire>() == CXL3_INFO_WIRE_LEN);
const _: () = assert!(core::mem::size_of::<Cxl3MboxProbeWire>() == CXL3_MBOX_PROBE_WIRE_LEN);

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call cxl3ctl_entry",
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
pub unsafe extern "C" fn cxl3ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/cxl0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/cxl0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"cxl3ctl: open /dev/cxl0 failed\n");
            return 1;
        }
    };

    // 2. Query `CXL3_IOC_GET_INFO` (`0x4020_5801`, 32 bytes).
    let mut info = Cxl3InfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        pci_bus: 0,
        hw_online: 0,
        total_mem_mb: 0,
        lsa_size_kb: 0,
        serial_number: 0,
        dma_iova_base: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CXL3_IOC_GET_INFO,
        (&mut info as *mut Cxl3InfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_CXL3_VENDOR_ID
        || info.device_id != EXPECTED_CXL3_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.pci_bus != EXPECTED_PCI_BUS
        || info.total_mem_mb != EXPECTED_TOTAL_MEM_MB
        || info.lsa_size_kb != EXPECTED_LSA_SIZE_KB
        || info.serial_number != EXPECTED_SERIAL_NUMBER
        || info.dma_iova_base != EXPECTED_DMA_IOVA_BASE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"cxl3ctl: CXL3_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = info.hw_online;

    // 3. Submit `CXL_MBOX_OPCODE_IDENTIFY_MEMDEV` (`0x4000`) via `CXL3_IOC_MBOX_PROBE` (`0xC018_5802`).
    let mut probe_req = Cxl3MboxProbeWire {
        opcode: CXL_MBOX_OPCODE_IDENTIFY_MEMDEV,
        payload_in_len: 0,
        flags: 0,
        out_ret_code: u32::MAX,
        out_payload_len: 0,
        out_mem_capacity_bytes: 0,
    };
    let probe_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        CXL3_IOC_MBOX_PROBE,
        (&mut probe_req as *mut Cxl3MboxProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        probe_req.opcode,
        probe_req.payload_in_len,
        probe_req.flags,
    );
    if probe_res.is_err()
        || probe_req.out_ret_code != CXL_MBOX_RET_SUCCESS
        || probe_req.out_payload_len < MIN_IDENTIFY_PAYLOAD_LEN
        || probe_req.out_mem_capacity_bytes != EXPECTED_MEM_CAPACITY_BYTES
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"cxl3ctl: CXL3_IOC_MBOX_PROBE verification failed\n");
        return 3;
    }

    // 4. Query `sysctl [1, 255]` (`kern.pci_cxl_type3_summary`) and close `fd`.
    let mib: [i32; 2] = [CTL_KERN, KERN_PCI_CXL_TYPE3_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    let sysctl_res = bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if sysctl_res.is_err() || close_res.is_err() {
        write_all(2, b"cxl3ctl: sysctl [1, 255] or close failed\n");
        return 4;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(2, b"cxl3ctl: empty pci_cxl_type3_summary telemetry\n");
        return 5;
    }
    if let Some(dom) = parse_kv_u64(summary, b"vtd_domain=") {
        if dom != (EXPECTED_VTD_DOMAIN as u64) {
            write_all(2, b"cxl3ctl: unexpected pci_cxl_type3_summary vtd_domain: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 6;
        }
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"cxl3ctl: dev=/dev/cxl0 id=8086:0d93 bus2_cxl_mbox=OK ",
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
