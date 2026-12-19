#![no_std]
#![no_main]

//! `/usr/bin/em82545ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M199 (`v38.4.0`, Phase XL) Intel `82545EM` (`e1000`) Gigabit Ethernet
//! NIC on Secondary PCIe Bus-7 (`07:00.0`, `8086:100f`, Intel VT-d Domain `40`,
//! `IOVA = 0x5100_0000`), BSD `/dev/em0`, and `sysctlbyname("kern.pci_e1000_82545em_summary")`:
//! 1. Opens `/dev/em0` (`O_RDWR = 2`) and queries `EM82545_IOC_GET_INFO` (`0x4028_4501`, `40`
//!    bytes), verifying `vendor_id == 0x8086`, `device_id == 0x100F`, `vtd_domain == 40`,
//!    `pci_bus == 7`, `speed_mbps == 1000`, `bar0_len_bytes >= 4096`, and
//!    `dma_iova_base == 0x5100_0000`.
//! 2. Exercises `EM82545_IOC_DMA_PROBE` (`0xC020_4502`, `32` bytes):
//!    - `op = 1` (`EEPROM_PHY`), `frame_len = 64`, `probe_tag = 0x8086_100F_0040_0007`: verifies
//!      `out_status == 0`, `out_dma_ops_completed >= 1`, and `out_digest_or_phy != 0`.
//!    - `op = 2` (`TX_DMA_RING`), `frame_len = 128`, `probe_tag = 0x5258_4E55_454D_3037`:
//!      verifies `out_status == 0` and `out_digest_or_phy != 0`.
//! 3. Queries `sysctlbyname("kern.pci_e1000_82545em_summary")` (`[1, 280]` fallback), closes `fd`,
//!    prints:
//!    `em82545ctl: dev=/dev/em0 id=8086:100f bus7_gbe_dma=OK <sysctl_summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::mem::{offset_of, size_of};
use core::panic::PanicInfo;

mod p65_ext;
use p65_ext::*;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_PCI_E1000_82545EM_SUMMARY_OID: i32 = 280;

const EM82545_IOC_GET_INFO: u64 = 0x4028_4501;
const EM82545_IOC_DMA_PROBE: u64 = 0xC020_4502;

const EM82545_INFO_WIRE_LEN: usize = 40;
const EM82545_DMA_PROBE_WIRE_LEN: usize = 32;

const EXPECTED_EM82545_VENDOR_ID: u16 = 0x8086;
const EXPECTED_EM82545_DEVICE_ID: u16 = 0x100F;
const EXPECTED_VTD_DOMAIN: u16 = 40;
const EXPECTED_PCI_BUS: u8 = 7;
const EXPECTED_SPEED_MBPS: u32 = 1000;
const MIN_BAR0_LEN_BYTES: u64 = 4096;
const EXPECTED_DMA_IOVA_BASE: u64 = 0x5100_0000;

const EM82545_PROBE_OP_EEPROM_PHY: u32 = 1;
const EM82545_PROBE_OP_TX_DMA_RING: u32 = 2;
const EM82545_FRAME_LEN_EEPROM_PHY: u32 = 64;
const EM82545_FRAME_LEN_TX_DMA_RING: u32 = 128;
const EM82545_TAG_EEPROM_PHY: u64 = 0x8086_100F_0040_0007;
const EM82545_TAG_TX_DMA_RING: u64 = 0x5258_4E55_454D_3037;

const DEV_EM0_CSTR: &[u8] = b"/dev/em0\0";
const SYSCTL_EM82545_SUMMARY_CSTR: &[u8] = b"kern.pci_e1000_82545em_summary\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct Em82545InfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    pci_bus: u8,
    hw_online: u8,
    mac: [u8; 6],
    reserved: u16,
    speed_mbps: u32,
    reserved2: u32,
    bar0_len_bytes: u64,
    dma_iova_base: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Em82545DmaProbeWire {
    op: u32,
    frame_len: u32,
    probe_tag: u64,
    out_status: u32,
    out_dma_ops_completed: u32,
    out_digest_or_phy: u64,
}

const _: () = {
    assert!(size_of::<Em82545InfoWire>() == EM82545_INFO_WIRE_LEN);
    assert!(offset_of!(Em82545InfoWire, vendor_id) == 0);
    assert!(offset_of!(Em82545InfoWire, device_id) == 2);
    assert!(offset_of!(Em82545InfoWire, vtd_domain) == 4);
    assert!(offset_of!(Em82545InfoWire, pci_bus) == 6);
    assert!(offset_of!(Em82545InfoWire, hw_online) == 7);
    assert!(offset_of!(Em82545InfoWire, mac) == 8);
    assert!(offset_of!(Em82545InfoWire, reserved) == 14);
    assert!(offset_of!(Em82545InfoWire, speed_mbps) == 16);
    assert!(offset_of!(Em82545InfoWire, reserved2) == 20);
    assert!(offset_of!(Em82545InfoWire, bar0_len_bytes) == 24);
    assert!(offset_of!(Em82545InfoWire, dma_iova_base) == 32);

    assert!(size_of::<Em82545DmaProbeWire>() == EM82545_DMA_PROBE_WIRE_LEN);
    assert!(offset_of!(Em82545DmaProbeWire, op) == 0);
    assert!(offset_of!(Em82545DmaProbeWire, frame_len) == 4);
    assert!(offset_of!(Em82545DmaProbeWire, probe_tag) == 8);
    assert!(offset_of!(Em82545DmaProbeWire, out_status) == 16);
    assert!(offset_of!(Em82545DmaProbeWire, out_dma_ops_completed) == 20);
    assert!(offset_of!(Em82545DmaProbeWire, out_digest_or_phy) == 24);
};

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call em82545ctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn em82545ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/em0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_EM0_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"em82545ctl: open /dev/em0 failed\n");
            return 1;
        }
    };

    // 2. Query `EM82545_IOC_GET_INFO` (`0x4028_4501`, 40 bytes).
    let mut info = Em82545InfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        pci_bus: 0,
        hw_online: 0,
        mac: [0u8; 6],
        reserved: 0,
        speed_mbps: 0,
        reserved2: 0,
        bar0_len_bytes: 0,
        dma_iova_base: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        EM82545_IOC_GET_INFO,
        (&mut info as *mut Em82545InfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_EM82545_VENDOR_ID
        || info.device_id != EXPECTED_EM82545_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.pci_bus != EXPECTED_PCI_BUS
        || info.speed_mbps != EXPECTED_SPEED_MBPS
        || info.bar0_len_bytes < MIN_BAR0_LEN_BYTES
        || info.dma_iova_base != EXPECTED_DMA_IOVA_BASE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"em82545ctl: EM82545_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.hw_online, info.mac, info.reserved, info.reserved2);

    // 3.1 Submit `EM82545_IOC_DMA_PROBE` (`0xC020_4502`, 32 bytes):
    //     `op = 1 (EEPROM_PHY)`, `frame_len = 64`, `probe_tag = 0x8086_100F_0040_0007`.
    let mut eeprom_req = Em82545DmaProbeWire {
        op: EM82545_PROBE_OP_EEPROM_PHY,
        frame_len: EM82545_FRAME_LEN_EEPROM_PHY,
        probe_tag: EM82545_TAG_EEPROM_PHY,
        out_status: u32::MAX,
        out_dma_ops_completed: 0,
        out_digest_or_phy: 0,
    };
    let eeprom_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        EM82545_IOC_DMA_PROBE,
        (&mut eeprom_req as *mut Em82545DmaProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        eeprom_req.op,
        eeprom_req.frame_len,
        eeprom_req.probe_tag,
    );
    if eeprom_res.is_err()
        || eeprom_req.out_status != 0
        || eeprom_req.out_dma_ops_completed < 1
        || eeprom_req.out_digest_or_phy == 0
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"em82545ctl: EM82545_IOC_DMA_PROBE EEPROM_PHY failed\n");
        return 3;
    }

    // 3.2 Submit `EM82545_IOC_DMA_PROBE` (`0xC020_4502`, 32 bytes):
    //     `op = 2 (TX_DMA_RING)`, `frame_len = 128`, `probe_tag = 0x5258_4E55_454D_3037`.
    let mut tx_req = Em82545DmaProbeWire {
        op: EM82545_PROBE_OP_TX_DMA_RING,
        frame_len: EM82545_FRAME_LEN_TX_DMA_RING,
        probe_tag: EM82545_TAG_TX_DMA_RING,
        out_status: u32::MAX,
        out_dma_ops_completed: 0,
        out_digest_or_phy: 0,
    };
    let tx_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        EM82545_IOC_DMA_PROBE,
        (&mut tx_req as *mut Em82545DmaProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        tx_req.op,
        tx_req.frame_len,
        tx_req.probe_tag,
        tx_req.out_dma_ops_completed,
    );
    if tx_res.is_err() || tx_req.out_status != 0 || tx_req.out_digest_or_phy == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"em82545ctl: EM82545_IOC_DMA_PROBE TX_DMA_RING failed\n");
        return 4;
    }

    // 4. Read `sysctlbyname("kern.pci_e1000_82545em_summary")` (`[1, 280]`) and close `fd`.
    let mut sum_buf = [0u8; 768];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        SYSCTL_EM82545_SUMMARY_CSTR,
        CTL_KERN,
        KERN_PCI_E1000_82545EM_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"em82545ctl: sysctlbyname kern.pci_e1000_82545em_summary or close failed\n",
            );
            return 5;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(
            2,
            b"em82545ctl: empty pci_e1000_82545em_summary telemetry\n",
        );
        return 6;
    }
    if let Some(dom) = parse_kv_u64(summary, b"vtd_domain=") {
        if dom != (EXPECTED_VTD_DOMAIN as u64) {
            write_all(
                2,
                b"em82545ctl: unexpected pci_e1000_82545em_summary vtd_domain: ",
            );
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
        b"em82545ctl: dev=/dev/em0 id=8086:100f bus7_gbe_dma=OK ",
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
