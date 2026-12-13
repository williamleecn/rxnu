#![no_std]
#![no_main]

//! `/usr/bin/pvscsictl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M169 (`v32.4.0`, Phase XXXIV) VMware Paravirtual SCSI (`PVSCSI`)
//! PCIe Bus-1 Ring-DMA HBA (`15ad:07c0`, Intel VT-d Domain `34`, `IOVA = 0x4B00_0000`),
//! BSD `/dev/pvscsi0`, and `sysctl [1, 250]` (`kern.pci_pvscsi_summary`):
//! 1. Opens `/dev/pvscsi0` (`O_RDWR = 2`) and queries `PVSCSI_IOC_GET_INFO` (`0x4018_5601`),
//!    verifying `vendor_id == 0x15AD`, `device_id == 0x07C0`, `vtd_domain == 34`,
//!    `pci_bus == 1`, `req_ring_slots == 32`, `cmp_ring_slots == 128`,
//!    `dma_iova_base == 0x4B00_0000`.
//! 2. Submits `SCSI_OP_INQUIRY` (`0x12`) via `PVSCSI_IOC_INQUIRY_PROBE` (`0xC010_5602`),
//!    verifying `out_host_status == 0` (`PVSCSI_BTSTAT_SUCCESS`) and `out_xfer_bytes >= 36`.
//! 3. Queries `sysctl [1, 250]` (`kern.pci_pvscsi_summary`), closes `fd`, prints:
//!    `pvscsictl: dev=/dev/pvscsi0 id=15ad:07c0 bus1_dma=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const PVSCSI_IOC_GET_INFO: u64 = 0x4018_5601;
const PVSCSI_IOC_INQUIRY_PROBE: u64 = 0xC010_5602;

const PVSCSI_INFO_WIRE_LEN: usize = 24;
const PVSCSI_INQUIRY_PROBE_WIRE_LEN: usize = 16;

const CTL_KERN: i32 = 1;
const KERN_PCI_PVSCSI_SUMMARY_OID: i32 = 250;

const EXPECTED_PVSCSI_VENDOR_ID: u16 = 0x15AD;
const EXPECTED_PVSCSI_DEVICE_ID: u16 = 0x07C0;
const EXPECTED_VTD_DOMAIN: u16 = 34;
const EXPECTED_PCI_BUS: u8 = 1;
const EXPECTED_REQ_RING_SLOTS: u32 = 32;
const EXPECTED_CMP_RING_SLOTS: u32 = 128;
const EXPECTED_DMA_IOVA_BASE: u64 = 0x4B00_0000;

const SCSI_OP_INQUIRY: u8 = 0x12;
const INQUIRY_ALLOC_LEN: u32 = 36;
const PVSCSI_BTSTAT_SUCCESS: u32 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct PvscsiInfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    pci_bus: u8,
    hw_online: u8,
    req_ring_slots: u32,
    cmp_ring_slots: u32,
    dma_iova_base: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PvscsiInquiryProbeWire {
    cdb_opcode: u8,
    target_id: u8,
    pad: u16,
    alloc_len: u32,
    out_host_status: u32,
    out_xfer_bytes: u32,
}

const _: () = assert!(core::mem::size_of::<PvscsiInfoWire>() == PVSCSI_INFO_WIRE_LEN);
const _: () =
    assert!(core::mem::size_of::<PvscsiInquiryProbeWire>() == PVSCSI_INQUIRY_PROBE_WIRE_LEN);

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call pvscsictl_entry",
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
pub unsafe extern "C" fn pvscsictl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/pvscsi0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/pvscsi0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"pvscsictl: open /dev/pvscsi0 failed\n");
            return 1;
        }
    };

    // 2. Query `PVSCSI_IOC_GET_INFO` (`0x4018_5601`).
    let mut info = PvscsiInfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        pci_bus: 0,
        hw_online: 0,
        req_ring_slots: 0,
        cmp_ring_slots: 0,
        dma_iova_base: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PVSCSI_IOC_GET_INFO,
        (&mut info as *mut PvscsiInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_PVSCSI_VENDOR_ID
        || info.device_id != EXPECTED_PVSCSI_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.pci_bus != EXPECTED_PCI_BUS
        || info.req_ring_slots != EXPECTED_REQ_RING_SLOTS
        || info.cmp_ring_slots != EXPECTED_CMP_RING_SLOTS
        || info.dma_iova_base != EXPECTED_DMA_IOVA_BASE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pvscsictl: PVSCSI_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = info.hw_online;

    // 3. Submit `SCSI_OP_INQUIRY` (`0x12`) via `PVSCSI_IOC_INQUIRY_PROBE` (`0xC010_5602`).
    let mut probe_req = PvscsiInquiryProbeWire {
        cdb_opcode: SCSI_OP_INQUIRY,
        target_id: 0,
        pad: 0,
        alloc_len: INQUIRY_ALLOC_LEN,
        out_host_status: u32::MAX,
        out_xfer_bytes: 0,
    };
    let probe_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        PVSCSI_IOC_INQUIRY_PROBE,
        (&mut probe_req as *mut PvscsiInquiryProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        probe_req.cdb_opcode,
        probe_req.target_id,
        probe_req.pad,
        probe_req.alloc_len,
    );
    if probe_res.is_err()
        || probe_req.out_host_status != PVSCSI_BTSTAT_SUCCESS
        || probe_req.out_xfer_bytes < INQUIRY_ALLOC_LEN
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"pvscsictl: PVSCSI_IOC_INQUIRY_PROBE verification failed\n",
        );
        return 3;
    }

    // 4. Query `sysctl [1, 250]` (`kern.pci_pvscsi_summary`) and close `fd`.
    let mib: [i32; 2] = [CTL_KERN, KERN_PCI_PVSCSI_SUMMARY_OID];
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
        write_all(2, b"pvscsictl: sysctl [1, 250] or close failed\n");
        return 4;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(2, b"pvscsictl: empty pci_pvscsi_summary telemetry\n");
        return 5;
    }
    if let Some(dom) = parse_kv_u64(summary, b"vtd_domain=") {
        if dom != (EXPECTED_VTD_DOMAIN as u64) {
            write_all(2, b"pvscsictl: unexpected pci_pvscsi_summary vtd_domain: ");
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
        b"pvscsictl: dev=/dev/pvscsi0 id=15ad:07c0 bus1_dma=OK ",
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
