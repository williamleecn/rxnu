#![no_std]
#![no_main]

//! `/usr/bin/vpmemctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M184 (`v35.4.0`, Phase XXXVII) VirtIO-PMEM Persistent Memory / DAX
//! Secondary PCIe Bus-4 Controller (`04:00.0`, `1af4:105b`, Intel VT-d Domain `37`,
//! `IOVA = 0x4E00_0000`), BSD `/dev/vpmem0`, and `sysctlbyname("kern.pci_virtio_pmem_summary")`:
//! 1. Opens `/dev/vpmem0` (`O_RDWR = 2`) and queries `VPMEM_IOC_GET_INFO` (`0x4020_5001`, `32` bytes),
//!    verifying `vendor_id == 0x1AF4`, `device_id == 0x105B`, `vtd_domain == 37`,
//!    `pci_bus == 4`, `region_size_bytes >= 64 * 1024 * 1024`, and `dma_iova_base == 0x4E00_0000`.
//! 2. Exercises `VPMEM_IOC_FLUSH_PROBE` (`0xC020_5002`, `32` bytes) with
//!    `op = 0` (`VIRTIO_PMEM_REQ_TYPE_FLUSH`), `window_offset_4k = 7`, and
//!    `write_pattern = 0x5258_4E55_3637_504D` (`"RXNU67PM"`), verifying `out_flush_ret == 0`,
//!    `out_flushes_completed >= 1`, and `out_readback_pattern == 0x5258_4E55_3637_504D`.
//! 3. Queries `sysctlbyname("kern.pci_virtio_pmem_summary")`, closes `fd`, prints:
//!    `vpmemctl: dev=/dev/vpmem0 id=1af4:105b bus4_pmem_flush=OK <sysctl_summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_PCI_VIRTIO_PMEM_SUMMARY_OID: i32 = 265;

const VPMEM_IOC_GET_INFO: u64 = 0x4020_5001;
const VPMEM_IOC_FLUSH_PROBE: u64 = 0xC020_5002;

const VPMEM_INFO_WIRE_LEN: usize = 32;
const VPMEM_FLUSH_PROBE_WIRE_LEN: usize = 32;

const EXPECTED_VPMEM_VENDOR_ID: u16 = 0x1AF4;
const EXPECTED_VPMEM_DEVICE_ID: u16 = 0x105B;
const EXPECTED_VTD_DOMAIN: u16 = 37;
const EXPECTED_PCI_BUS: u8 = 4;
const MIN_REGION_SIZE_BYTES: u64 = 64 * 1024 * 1024;
const EXPECTED_DMA_IOVA_BASE: u64 = 0x4E00_0000;

const VIRTIO_PMEM_REQ_TYPE_FLUSH: u32 = 0;
const PROBE_WINDOW_OFFSET_4K: u32 = 7;
const PROBE_WRITE_PATTERN: u64 = 0x5258_4E55_3637_504D;

const DEV_VPMEM0_CSTR: &[u8] = b"/dev/vpmem0\0";
const SYSCTL_VPMEM_SUMMARY_CSTR: &[u8] = b"kern.pci_virtio_pmem_summary\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct VpmemInfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    pci_bus: u8,
    hw_online: u8,
    region_base_pa: u64,
    region_size_bytes: u64,
    dma_iova_base: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VpmemFlushProbeWire {
    op: u32,
    window_offset_4k: u32,
    write_pattern: u64,
    out_flush_ret: u32,
    out_flushes_completed: u32,
    out_readback_pattern: u64,
}

const _: () = assert!(core::mem::size_of::<VpmemInfoWire>() == VPMEM_INFO_WIRE_LEN);
const _: () = assert!(core::mem::size_of::<VpmemFlushProbeWire>() == VPMEM_FLUSH_PROBE_WIRE_LEN);

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vpmemctl_entry",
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

unsafe fn sysctlbyname_or_mib_bytes(
    name_cstr: &[u8],
    fallback_ctl: i32,
    fallback_oid: i32,
    out: &mut [u8],
) -> Result<usize, u64> {
    let namelen = if !name_cstr.is_empty() && name_cstr[name_cstr.len() - 1] == 0 {
        name_cstr.len() - 1
    } else {
        name_cstr.len()
    };
    let mut out_len: usize = out.len();
    if bsd_syscall6(
        SYS_SYSCTLBYNAME,
        name_cstr.as_ptr() as u64,
        namelen as u64,
        out.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        0,
        0,
    )
    .is_ok()
    {
        return Ok(out_len);
    }
    let mib: [i32; 2] = [fallback_ctl, fallback_oid];
    out_len = out.len();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        out.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        0,
        0,
    )?;
    Ok(out_len)
}

#[no_mangle]
pub unsafe extern "C" fn vpmemctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/vpmem0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_VPMEM0_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"vpmemctl: open /dev/vpmem0 failed\n");
            return 1;
        }
    };

    // 2. Query `VPMEM_IOC_GET_INFO` (`0x4020_5001`, 32 bytes).
    let mut info = VpmemInfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        pci_bus: 0,
        hw_online: 0,
        region_base_pa: 0,
        region_size_bytes: 0,
        dma_iova_base: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VPMEM_IOC_GET_INFO,
        (&mut info as *mut VpmemInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_VPMEM_VENDOR_ID
        || info.device_id != EXPECTED_VPMEM_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.pci_bus != EXPECTED_PCI_BUS
        || info.region_size_bytes < MIN_REGION_SIZE_BYTES
        || info.dma_iova_base != EXPECTED_DMA_IOVA_BASE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vpmemctl: VPMEM_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.hw_online, info.region_base_pa);

    // 3. Submit `VPMEM_IOC_FLUSH_PROBE` (`0xC020_5002`, 32 bytes):
    //    `op = 0 (VIRTIO_PMEM_REQ_TYPE_FLUSH)`, `window_offset_4k = 7`,
    //    `write_pattern = 0x5258_4E55_3637_504D` (`"RXNU67PM"`).
    let mut flush_req = VpmemFlushProbeWire {
        op: VIRTIO_PMEM_REQ_TYPE_FLUSH,
        window_offset_4k: PROBE_WINDOW_OFFSET_4K,
        write_pattern: PROBE_WRITE_PATTERN,
        out_flush_ret: u32::MAX,
        out_flushes_completed: 0,
        out_readback_pattern: 0,
    };
    let flush_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        VPMEM_IOC_FLUSH_PROBE,
        (&mut flush_req as *mut VpmemFlushProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        flush_req.op,
        flush_req.window_offset_4k,
        flush_req.write_pattern,
    );
    if flush_res.is_err()
        || flush_req.out_flush_ret != 0
        || flush_req.out_flushes_completed < 1
        || flush_req.out_readback_pattern != PROBE_WRITE_PATTERN
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vpmemctl: VPMEM_IOC_FLUSH_PROBE verification failed\n");
        return 3;
    }

    // 4. Read `sysctlbyname("kern.pci_virtio_pmem_summary")` (`[1, 265]`) and close `fd`.
    let mut sum_buf = [0u8; 768];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        SYSCTL_VPMEM_SUMMARY_CSTR,
        CTL_KERN,
        KERN_PCI_VIRTIO_PMEM_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"vpmemctl: sysctlbyname kern.pci_virtio_pmem_summary or close failed\n",
            );
            return 4;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(2, b"vpmemctl: empty pci_virtio_pmem_summary telemetry\n");
        return 5;
    }
    if let Some(dom) = parse_kv_u64(summary, b"vtd_domain=") {
        if dom != (EXPECTED_VTD_DOMAIN as u64) {
            write_all(2, b"vpmemctl: unexpected pci_virtio_pmem_summary vtd_domain: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 6;
        }
    }

    let mut out = [0u8; 1024];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"vpmemctl: dev=/dev/vpmem0 id=1af4:105b bus4_pmem_flush=OK ",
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
