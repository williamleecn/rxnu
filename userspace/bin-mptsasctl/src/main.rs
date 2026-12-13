#![no_std]
#![no_main]

//! `/usr/bin/mptsasctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M194 (`v37.4.0`, Phase XXXIX) LSI `SAS1068` (`mptsas`) MPI Fusion-MPT
//! SAS Host Bus Adapter on Secondary PCIe Bus-6 (`06:00.0`, `1000:0054`, Intel VT-d Domain `39`,
//! `IOVA = 0x5000_0000`), BSD `/dev/mptsas0`, and `sysctlbyname("kern.pci_mptsas_summary")`:
//! 1. Opens `/dev/mptsas0` (`O_RDWR = 2`) and queries `MPTSAS_IOC_GET_INFO` (`0x4028_5301`, `40`
//!    bytes), verifying `vendor_id == 0x1000`, `device_id == 0x0054`, `vtd_domain == 39`,
//!    `pci_bus == 6`, `bar1_len_bytes >= 4096`, and `dma_iova_base == 0x5000_0000`.
//! 2. Exercises `MPTSAS_IOC_DMA_PROBE` (`0xC020_5302`, `32` bytes):
//!    - `op = 1` (`INQUIRY`), `target_id = 0`, `probe_tag = 0x1000_0054_0039_0006`: verifies
//!      `out_ioc_status == 0`, `out_mpi_cmds_completed >= 1`, and `out_product_or_blocks != 0`.
//!    - `op = 2` (`READ_CAPACITY10`), `target_id = 0`, `probe_tag = 0x5258_4E55_5341_5330`:
//!      verifies `out_ioc_status == 0` and `out_product_or_blocks >= 1`.
//! 3. Queries `sysctlbyname("kern.pci_mptsas_summary")` (`[1, 275]` fallback), closes `fd`, prints:
//!    `mptsasctl: dev=/dev/mptsas0 id=1000:0054 bus6_mpi_dma=OK <sysctl_summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::mem::{offset_of, size_of};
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
const KERN_PCI_MPTSAS_SUMMARY_OID: i32 = 275;

const MPTSAS_IOC_GET_INFO: u64 = 0x4028_5301;
const MPTSAS_IOC_DMA_PROBE: u64 = 0xC020_5302;

const MPTSAS_INFO_WIRE_LEN: usize = 40;
const MPTSAS_DMA_PROBE_WIRE_LEN: usize = 32;

const EXPECTED_MPTSAS_VENDOR_ID: u16 = 0x1000;
const EXPECTED_MPTSAS_DEVICE_ID: u16 = 0x0054;
const EXPECTED_VTD_DOMAIN: u16 = 39;
const EXPECTED_PCI_BUS: u8 = 6;
const MIN_BAR1_LEN_BYTES: u64 = 4096;
const EXPECTED_DMA_IOVA_BASE: u64 = 0x5000_0000;

const MPTSAS_PROBE_OP_INQUIRY: u32 = 1;
const MPTSAS_PROBE_OP_READ_CAPACITY10: u32 = 2;
const MPTSAS_PROBE_TARGET_ID_0: u32 = 0;
const MPTSAS_TAG_INQUIRY: u64 = 0x1000_0054_0039_0006;
const MPTSAS_TAG_READ_CAPACITY10: u64 = 0x5258_4E55_5341_5330;

const DEV_MPTSAS0_CSTR: &[u8] = b"/dev/mptsas0\0";
const SYSCTL_MPTSAS_SUMMARY_CSTR: &[u8] = b"kern.pci_mptsas_summary\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct MptsasInfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    pci_bus: u8,
    hw_online: u8,
    sas_address: u64,
    bar1_len_bytes: u64,
    target0_blocks: u64,
    dma_iova_base: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MptsasDmaProbeWire {
    op: u32,
    target_id: u32,
    probe_tag: u64,
    out_ioc_status: u32,
    out_mpi_cmds_completed: u32,
    out_product_or_blocks: u64,
}

const _: () = {
    assert!(size_of::<MptsasInfoWire>() == MPTSAS_INFO_WIRE_LEN);
    assert!(offset_of!(MptsasInfoWire, vendor_id) == 0);
    assert!(offset_of!(MptsasInfoWire, device_id) == 2);
    assert!(offset_of!(MptsasInfoWire, vtd_domain) == 4);
    assert!(offset_of!(MptsasInfoWire, pci_bus) == 6);
    assert!(offset_of!(MptsasInfoWire, hw_online) == 7);
    assert!(offset_of!(MptsasInfoWire, sas_address) == 8);
    assert!(offset_of!(MptsasInfoWire, bar1_len_bytes) == 16);
    assert!(offset_of!(MptsasInfoWire, target0_blocks) == 24);
    assert!(offset_of!(MptsasInfoWire, dma_iova_base) == 32);

    assert!(size_of::<MptsasDmaProbeWire>() == MPTSAS_DMA_PROBE_WIRE_LEN);
    assert!(offset_of!(MptsasDmaProbeWire, op) == 0);
    assert!(offset_of!(MptsasDmaProbeWire, target_id) == 4);
    assert!(offset_of!(MptsasDmaProbeWire, probe_tag) == 8);
    assert!(offset_of!(MptsasDmaProbeWire, out_ioc_status) == 16);
    assert!(offset_of!(MptsasDmaProbeWire, out_mpi_cmds_completed) == 20);
    assert!(offset_of!(MptsasDmaProbeWire, out_product_or_blocks) == 24);
};

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call mptsasctl_entry",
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
pub unsafe extern "C" fn mptsasctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/mptsas0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_MPTSAS0_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"mptsasctl: open /dev/mptsas0 failed\n");
            return 1;
        }
    };

    // 2. Query `MPTSAS_IOC_GET_INFO` (`0x4028_5301`, 40 bytes).
    let mut info = MptsasInfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        pci_bus: 0,
        hw_online: 0,
        sas_address: 0,
        bar1_len_bytes: 0,
        target0_blocks: 0,
        dma_iova_base: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPTSAS_IOC_GET_INFO,
        (&mut info as *mut MptsasInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_MPTSAS_VENDOR_ID
        || info.device_id != EXPECTED_MPTSAS_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.pci_bus != EXPECTED_PCI_BUS
        || info.bar1_len_bytes < MIN_BAR1_LEN_BYTES
        || info.dma_iova_base != EXPECTED_DMA_IOVA_BASE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"mptsasctl: MPTSAS_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.hw_online, info.sas_address, info.target0_blocks);

    // 3.1 Submit `MPTSAS_IOC_DMA_PROBE` (`0xC020_5302`, 32 bytes):
    //     `op = 1 (INQUIRY)`, `target_id = 0`, `probe_tag = 0x1000_0054_0039_0006`.
    let mut inquiry_req = MptsasDmaProbeWire {
        op: MPTSAS_PROBE_OP_INQUIRY,
        target_id: MPTSAS_PROBE_TARGET_ID_0,
        probe_tag: MPTSAS_TAG_INQUIRY,
        out_ioc_status: u32::MAX,
        out_mpi_cmds_completed: 0,
        out_product_or_blocks: 0,
    };
    let inquiry_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPTSAS_IOC_DMA_PROBE,
        (&mut inquiry_req as *mut MptsasDmaProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        inquiry_req.op,
        inquiry_req.target_id,
        inquiry_req.probe_tag,
    );
    if inquiry_res.is_err()
        || inquiry_req.out_ioc_status != 0
        || inquiry_req.out_mpi_cmds_completed < 1
        || inquiry_req.out_product_or_blocks == 0
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"mptsasctl: MPTSAS_IOC_DMA_PROBE INQUIRY failed\n");
        return 3;
    }

    // 3.2 Submit `MPTSAS_IOC_DMA_PROBE` (`0xC020_5302`, 32 bytes):
    //     `op = 2 (READ_CAPACITY10)`, `target_id = 0`, `probe_tag = 0x5258_4E55_5341_5330`.
    let mut cap_req = MptsasDmaProbeWire {
        op: MPTSAS_PROBE_OP_READ_CAPACITY10,
        target_id: MPTSAS_PROBE_TARGET_ID_0,
        probe_tag: MPTSAS_TAG_READ_CAPACITY10,
        out_ioc_status: u32::MAX,
        out_mpi_cmds_completed: 0,
        out_product_or_blocks: 0,
    };
    let cap_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPTSAS_IOC_DMA_PROBE,
        (&mut cap_req as *mut MptsasDmaProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        cap_req.op,
        cap_req.target_id,
        cap_req.probe_tag,
        cap_req.out_mpi_cmds_completed,
    );
    if cap_res.is_err() || cap_req.out_ioc_status != 0 || cap_req.out_product_or_blocks < 1 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"mptsasctl: MPTSAS_IOC_DMA_PROBE READ_CAPACITY10 failed\n");
        return 4;
    }

    // 4. Read `sysctlbyname("kern.pci_mptsas_summary")` (`[1, 275]`) and close `fd`.
    let mut sum_buf = [0u8; 768];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        SYSCTL_MPTSAS_SUMMARY_CSTR,
        CTL_KERN,
        KERN_PCI_MPTSAS_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"mptsasctl: sysctlbyname kern.pci_mptsas_summary or close failed\n",
            );
            return 5;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(2, b"mptsasctl: empty pci_mptsas_summary telemetry\n");
        return 6;
    }
    if let Some(dom) = parse_kv_u64(summary, b"vtd_domain=") {
        if dom != (EXPECTED_VTD_DOMAIN as u64) {
            write_all(2, b"mptsasctl: unexpected pci_mptsas_summary vtd_domain: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 7;
        }
    }

    let mut out = [0u8; 1024];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"mptsasctl: dev=/dev/mptsas0 id=1000:0054 bus6_mpi_dma=OK ",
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
