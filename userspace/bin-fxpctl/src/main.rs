#![no_std]
#![no_main]

//! `/usr/bin/fxpctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M189 (`v36.4.0`, Phase XXXVIII) Intel `82559C` (`fxp`) `10/100MbE`
//! Secondary PCIe Bus-5 Fast Ethernet Controller (`05:00.0`, `8086:1229`, Intel VT-d Domain `38`,
//! `IOVA = 0x4F00_0000`), BSD `/dev/fxp0`, and `sysctlbyname("kern.pci_i82559c_summary")`:
//! 1. Opens `/dev/fxp0` (`O_RDWR = 2`) and queries `FXP_IOC_GET_INFO` (`0x4020_4601`, `32` bytes),
//!    verifying `vendor_id == 0x8086`, `device_id == 0x1229`, `vtd_domain == 38`,
//!    `pci_bus == 5`, `link_speed_mbps == 100`, `bar0_len_bytes >= 4096`, and
//!    `dma_iova_base == 0x4F00_0000`.
//! 2. Exercises `FXP_IOC_DMA_PROBE` (`0xC020_4602`, `32` bytes):
//!    - `op = 1` (`SELFTEST_CU_DUMP`), `payload_len = 64`,
//!      `probe_cookie = 0x8086_1229_0038_0005`: verifies `out_selftest_status == 0`,
//!      `out_cu_cmds_completed >= 1`, and `out_echo_cookie == 0x8086_1229_0038_0005`.
//!    - `op = 2` (`LOOPBACK_TX`), `payload_len = 64`,
//!      `probe_cookie = 0x5258_4E55_4658_5030`: verifies `out_selftest_status == 0` and
//!      `out_echo_cookie == 0x5258_4E55_4658_5030`.
//! 3. Queries `sysctlbyname("kern.pci_i82559c_summary")` (`[1, 270]` fallback), closes `fd`, prints:
//!    `fxpctl: dev=/dev/fxp0 id=8086:1229 bus5_cu_dma=OK <sysctl_summary> status=OK\n`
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
const KERN_PCI_I82559C_SUMMARY_OID: i32 = 270;

const FXP_IOC_GET_INFO: u64 = 0x4020_4601;
const FXP_IOC_DMA_PROBE: u64 = 0xC020_4602;

const FXP_INFO_WIRE_LEN: usize = 32;
const FXP_DMA_PROBE_WIRE_LEN: usize = 32;

const EXPECTED_FXP_VENDOR_ID: u16 = 0x8086;
const EXPECTED_FXP_DEVICE_ID: u16 = 0x1229;
const EXPECTED_VTD_DOMAIN: u16 = 38;
const EXPECTED_PCI_BUS: u8 = 5;
const EXPECTED_LINK_SPEED_MBPS: u16 = 100;
const MIN_BAR0_LEN_BYTES: u64 = 4096;
const EXPECTED_DMA_IOVA_BASE: u64 = 0x4F00_0000;

const FXP_PROBE_OP_SELFTEST_CU_DUMP: u32 = 1;
const FXP_PROBE_OP_LOOPBACK_TX: u32 = 2;
const FXP_PROBE_PAYLOAD_LEN: u32 = 64;
const FXP_COOKIE_SELFTEST_CU_DUMP: u64 = 0x8086_1229_0038_0005;
const FXP_COOKIE_LOOPBACK_TX: u64 = 0x5258_4E55_4658_5030;

const DEV_FXP0_CSTR: &[u8] = b"/dev/fxp0\0";
const SYSCTL_FXP_SUMMARY_CSTR: &[u8] = b"kern.pci_i82559c_summary\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct FxpInfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    pci_bus: u8,
    hw_online: u8,
    mac_addr: [u8; 6],
    link_speed_mbps: u16,
    bar0_len_bytes: u64,
    dma_iova_base: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FxpDmaProbeWire {
    op: u32,
    payload_len: u32,
    probe_cookie: u64,
    out_selftest_status: u32,
    out_cu_cmds_completed: u32,
    out_echo_cookie: u64,
}

const _: () = {
    assert!(size_of::<FxpInfoWire>() == FXP_INFO_WIRE_LEN);
    assert!(offset_of!(FxpInfoWire, vendor_id) == 0);
    assert!(offset_of!(FxpInfoWire, device_id) == 2);
    assert!(offset_of!(FxpInfoWire, vtd_domain) == 4);
    assert!(offset_of!(FxpInfoWire, pci_bus) == 6);
    assert!(offset_of!(FxpInfoWire, hw_online) == 7);
    assert!(offset_of!(FxpInfoWire, mac_addr) == 8);
    assert!(offset_of!(FxpInfoWire, link_speed_mbps) == 14);
    assert!(offset_of!(FxpInfoWire, bar0_len_bytes) == 16);
    assert!(offset_of!(FxpInfoWire, dma_iova_base) == 24);

    assert!(size_of::<FxpDmaProbeWire>() == FXP_DMA_PROBE_WIRE_LEN);
    assert!(offset_of!(FxpDmaProbeWire, op) == 0);
    assert!(offset_of!(FxpDmaProbeWire, payload_len) == 4);
    assert!(offset_of!(FxpDmaProbeWire, probe_cookie) == 8);
    assert!(offset_of!(FxpDmaProbeWire, out_selftest_status) == 16);
    assert!(offset_of!(FxpDmaProbeWire, out_cu_cmds_completed) == 20);
    assert!(offset_of!(FxpDmaProbeWire, out_echo_cookie) == 24);
};

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call fxpctl_entry",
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
pub unsafe extern "C" fn fxpctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/fxp0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_FXP0_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"fxpctl: open /dev/fxp0 failed\n");
            return 1;
        }
    };

    // 2. Query `FXP_IOC_GET_INFO` (`0x4020_4601`, 32 bytes).
    let mut info = FxpInfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        pci_bus: 0,
        hw_online: 0,
        mac_addr: [0u8; 6],
        link_speed_mbps: 0,
        bar0_len_bytes: 0,
        dma_iova_base: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        FXP_IOC_GET_INFO,
        (&mut info as *mut FxpInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_FXP_VENDOR_ID
        || info.device_id != EXPECTED_FXP_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.pci_bus != EXPECTED_PCI_BUS
        || info.link_speed_mbps != EXPECTED_LINK_SPEED_MBPS
        || info.bar0_len_bytes < MIN_BAR0_LEN_BYTES
        || info.dma_iova_base != EXPECTED_DMA_IOVA_BASE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"fxpctl: FXP_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.hw_online, info.mac_addr);

    // 3.1 Submit `FXP_IOC_DMA_PROBE` (`0xC020_4602`, 32 bytes):
    //     `op = 1 (SELFTEST_CU_DUMP)`, `payload_len = 64`,
    //     `probe_cookie = 0x8086_1229_0038_0005`.
    let mut selftest_req = FxpDmaProbeWire {
        op: FXP_PROBE_OP_SELFTEST_CU_DUMP,
        payload_len: FXP_PROBE_PAYLOAD_LEN,
        probe_cookie: FXP_COOKIE_SELFTEST_CU_DUMP,
        out_selftest_status: u32::MAX,
        out_cu_cmds_completed: 0,
        out_echo_cookie: 0,
    };
    let selftest_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        FXP_IOC_DMA_PROBE,
        (&mut selftest_req as *mut FxpDmaProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        selftest_req.op,
        selftest_req.payload_len,
        selftest_req.probe_cookie,
    );
    if selftest_res.is_err()
        || selftest_req.out_selftest_status != 0
        || selftest_req.out_cu_cmds_completed < 1
        || selftest_req.out_echo_cookie != FXP_COOKIE_SELFTEST_CU_DUMP
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"fxpctl: FXP_IOC_DMA_PROBE SELFTEST_CU_DUMP failed\n");
        return 3;
    }

    // 3.2 Submit `FXP_IOC_DMA_PROBE` (`0xC020_4602`, 32 bytes):
    //     `op = 2 (LOOPBACK_TX)`, `payload_len = 64`,
    //     `probe_cookie = 0x5258_4E55_4658_5030`.
    let mut loopback_req = FxpDmaProbeWire {
        op: FXP_PROBE_OP_LOOPBACK_TX,
        payload_len: FXP_PROBE_PAYLOAD_LEN,
        probe_cookie: FXP_COOKIE_LOOPBACK_TX,
        out_selftest_status: u32::MAX,
        out_cu_cmds_completed: 0,
        out_echo_cookie: 0,
    };
    let loopback_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        FXP_IOC_DMA_PROBE,
        (&mut loopback_req as *mut FxpDmaProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        loopback_req.op,
        loopback_req.payload_len,
        loopback_req.probe_cookie,
        loopback_req.out_cu_cmds_completed,
    );
    if loopback_res.is_err()
        || loopback_req.out_selftest_status != 0
        || loopback_req.out_echo_cookie != FXP_COOKIE_LOOPBACK_TX
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"fxpctl: FXP_IOC_DMA_PROBE LOOPBACK_TX failed\n");
        return 4;
    }

    // 4. Read `sysctlbyname("kern.pci_i82559c_summary")` (`[1, 270]`) and close `fd`.
    let mut sum_buf = [0u8; 768];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        SYSCTL_FXP_SUMMARY_CSTR,
        CTL_KERN,
        KERN_PCI_I82559C_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"fxpctl: sysctlbyname kern.pci_i82559c_summary or close failed\n",
            );
            return 5;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(2, b"fxpctl: empty pci_i82559c_summary telemetry\n");
        return 6;
    }
    if let Some(dom) = parse_kv_u64(summary, b"vtd_domain=") {
        if dom != (EXPECTED_VTD_DOMAIN as u64) {
            write_all(2, b"fxpctl: unexpected pci_i82559c_summary vtd_domain: ");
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
        b"fxpctl: dev=/dev/fxp0 id=8086:1229 bus5_cu_dma=OK ",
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
