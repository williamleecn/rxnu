#![no_std]
#![no_main]

//! `/usr/bin/vmxnetctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M134 (`v25.4.0`) VMware `vmxnet3` Paravirtual `10GbE` Ethernet NIC
//! (`15ad:07b0`, Intel VT-d Domain `27`, `IOVA = 0x4400_0000`), BSD `/dev/vmxnet0`, and
//! `sysctl [1, 215]` (`kern.pci_vmxnet3_summary`):
//! 1. Opens `/dev/vmxnet0` (`O_RDWR = 2`) and queries `VMXNET3_IOC_GET_INFO` (`0x4018_5601`),
//!    verifying `vendor_id == 0x15AD`, `device_id == 0x07B0`, `vtd_domain == 27`, `speed_mbps >= 1000`.
//! 2. Submits a 64-byte Ethernet probe frame via `VMXNET3_IOC_TX_PROBE` (`0xC008_5602`),
//!    verifying `out_tx_pkts >= 1`.
//! 3. Closes `fd`, queries `sysctl [1, 215]`, prints:
//!    `vmxnetctl: dev=/dev/vmxnet0 id=15ad:07b0 tx_probe=64B <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const VMXNET3_IOC_GET_INFO: u64 = 0x4018_5601;
const VMXNET3_IOC_TX_PROBE: u64 = 0xC008_5602;

const KERN_PCI_VMXNET3_SUMMARY_OID: i32 = 215;
const EXPECTED_VMWARE_VENDOR_ID: u16 = 0x15AD;
const EXPECTED_VMXNET3_DEVICE_ID: u16 = 0x07B0;
const EXPECTED_VTD_DOMAIN: u16 = 27;
const MIN_EXPECTED_SPEED_MBPS: u32 = 1000;
const TX_PROBE_FRAME_LEN: u32 = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct Vmxnet3InfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    hw_online: u16,
    speed_mbps: u32,
    ver_mask: u32,
    mac: [u8; 6],
    link_up: u8,
    pad: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Vmxnet3TxProbeWire {
    frame_len: u32,
    out_tx_pkts: u32,
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vmxnetctl_entry",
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
pub unsafe extern "C" fn vmxnetctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/vmxnet0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/vmxnet0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"vmxnetctl: open /dev/vmxnet0 failed\n");
            return 1;
        }
    };

    // 2. Query `VMXNET3_IOC_GET_INFO` (`0x4018_5601`), verifying `15ad:07b0`, `vtd_domain == 27`, `speed_mbps >= 1000`.
    let mut info = Vmxnet3InfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        hw_online: 0,
        speed_mbps: 0,
        ver_mask: 0,
        mac: [0u8; 6],
        link_up: 0,
        pad: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMXNET3_IOC_GET_INFO,
        (&mut info as *mut Vmxnet3InfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_VMWARE_VENDOR_ID
        || info.device_id != EXPECTED_VMXNET3_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.speed_mbps < MIN_EXPECTED_SPEED_MBPS
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vmxnetctl: VMXNET3_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.ver_mask, info.mac, info.link_up, info.pad);

    // 3. Submit a 64-byte Ethernet probe frame via `VMXNET3_IOC_TX_PROBE` (`0xC008_5602`).
    let mut tx_req = Vmxnet3TxProbeWire {
        frame_len: TX_PROBE_FRAME_LEN,
        out_tx_pkts: 0,
    };
    let tx_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMXNET3_IOC_TX_PROBE,
        (&mut tx_req as *mut Vmxnet3TxProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if tx_res.is_err() || tx_req.frame_len != TX_PROBE_FRAME_LEN || tx_req.out_tx_pkts < 1 {
        write_all(2, b"vmxnetctl: VMXNET3_IOC_TX_PROBE verification failed\n");
        return 3;
    }

    // 4. Query `sysctl [1, 215]` (`kern.pci_vmxnet3_summary`).
    let mib: [i32; 2] = [1, KERN_PCI_VMXNET3_SUMMARY_OID];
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
        write_all(2, b"vmxnetctl: sysctl [1, 215] failed\n");
        return 4;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN as u64)
        || parse_kv_u64(summary, b"speed_mbps=").unwrap_or(0) < (MIN_EXPECTED_SPEED_MBPS as u64)
        || parse_kv_u64(summary, b"info_queries=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"tx_probes=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"tx_bytes=").unwrap_or(0) < (TX_PROBE_FRAME_LEN as u64)
        || seq < 2
        || (seq & 1) != 0
    {
        write_all(2, b"vmxnetctl: unexpected pci_vmxnet3_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 5;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"vmxnetctl: dev=/dev/vmxnet0 id=15ad:07b0 tx_probe=64B ",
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
