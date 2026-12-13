#![no_std]
#![no_main]

//! `/usr/bin/ehcictl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M129 (`v24.4.0`) Intel ICH9 USB 2.0 High-Speed (`480 Mb/s`) EHCI Host Controller
//! (`8086:293a`, Intel VT-d Domain `26`, `IOVA = 0x4300_0000`), BSD `/dev/ehci0`, and
//! `sysctl [1, 210]` (`kern.pci_ehci_usb2_summary`):
//! 1. Opens `/dev/ehci0` (`O_RDONLY = 0`) and queries `EHCI_IOC_GET_HC_INFO` (`0x4010_4501`),
//!    verifying `vendor_id == 0x8086`, `device_id == 0x293A`, `vtd_domain == 26`, `num_ports >= 1`.
//! 2. Calls `EHCI_IOC_PORT_STATUS` (`0xC008_4502`) on `port_index = 0`.
//! 3. Calls `EHCI_IOC_GET_DEV_DESC` (`0xC018_4503`) on `port_index = 0`, verifying
//!    `desc[0] == 18 && desc[1] == 1` (`USB_DT_DEVICE`).
//! 4. Closes `fd`, queries `sysctl [1, 210]`, prints:
//!    `ehcictl: dev=/dev/ehci0 ich9_id=8086:293a usb2_desc=18B <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDONLY: u64 = 0x0000;

const EHCI_IOC_GET_HC_INFO: u64 = 0x4010_4501;
const EHCI_IOC_PORT_STATUS: u64 = 0xC008_4502;
const EHCI_IOC_GET_DEV_DESC: u64 = 0xC018_4503;

const KERN_PCI_EHCI_USB2_SUMMARY_OID: i32 = 210;
const EXPECTED_INTEL_VENDOR_ID: u16 = 0x8086;
const EXPECTED_ICH9_DEVICE_ID: u16 = 0x293A;
const EXPECTED_VTD_DOMAIN: u16 = 26;
const EHCI_USB2_DEV_DESC_LEN: usize = 18;
const USB_DT_DEVICE: u8 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct EhciHcInfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    hw_online: u16,
    hci_version: u16,
    num_ports: u8,
    connected_mask: u8,
    uframe_index: u16,
    pad0: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EhciPortStatusWire {
    port_index: u32,
    status: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EhciDevDescWire {
    port_index: u32,
    status: u16,
    desc: [u8; EHCI_USB2_DEV_DESC_LEN],
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call ehcictl_entry",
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
pub unsafe extern "C" fn ehcictl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/ehci0` (`O_RDONLY = 0`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/ehci0\0".as_ptr() as u64,
        O_RDONLY,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"ehcictl: open /dev/ehci0 failed\n");
            return 1;
        }
    };

    // 2. Query `EHCI_IOC_GET_HC_INFO` (`0x4010_4501`), verifying `8086:293a`, `vtd_domain == 26`, `num_ports >= 1`.
    let mut info = EhciHcInfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        hw_online: 0,
        hci_version: 0,
        num_ports: 0,
        connected_mask: 0,
        uframe_index: 0,
        pad0: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        EHCI_IOC_GET_HC_INFO,
        (&mut info as *mut EhciHcInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_INTEL_VENDOR_ID
        || info.device_id != EXPECTED_ICH9_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.num_ports < 1
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"ehcictl: EHCI_IOC_GET_HC_INFO verification failed\n");
        return 2;
    }
    let _ = (
        info.hci_version,
        info.connected_mask,
        info.uframe_index,
        info.pad0,
    );

    // 3. Call `EHCI_IOC_PORT_STATUS` (`0xC008_4502`) on `port_index = 0`.
    let mut port_req = EhciPortStatusWire {
        port_index: 0,
        status: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        EHCI_IOC_PORT_STATUS,
        (&mut port_req as *mut EhciPortStatusWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || port_req.port_index != 0
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"ehcictl: EHCI_IOC_PORT_STATUS verification failed\n");
        return 3;
    }
    let _ = port_req.status;

    // 4. Call `EHCI_IOC_GET_DEV_DESC` (`0xC018_4503`) on `port_index = 0`, verifying `desc[0] == 18 && desc[1] == 1`.
    let mut desc_req = EhciDevDescWire {
        port_index: 0,
        status: 0,
        desc: [0u8; EHCI_USB2_DEV_DESC_LEN],
    };
    let desc_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        EHCI_IOC_GET_DEV_DESC,
        (&mut desc_req as *mut EhciDevDescWire) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if desc_res.is_err()
        || desc_req.port_index != 0
        || desc_req.desc[0] != (EHCI_USB2_DEV_DESC_LEN as u8)
        || desc_req.desc[1] != USB_DT_DEVICE
    {
        write_all(2, b"ehcictl: EHCI_IOC_GET_DEV_DESC verification failed\n");
        return 4;
    }
    let _ = desc_req.status;

    // 5. Query `sysctl [1, 210]` (`kern.pci_ehci_usb2_summary`).
    let mib: [i32; 2] = [1, KERN_PCI_EHCI_USB2_SUMMARY_OID];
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
        write_all(2, b"ehcictl: sysctl [1, 210] failed\n");
        return 5;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN as u64)
        || parse_kv_u64(summary, b"ports=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"uframe_queries=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"port_probes=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"async_desc_xfers=").unwrap_or(0) < 1
        || seq < 2
        || (seq & 1) != 0
    {
        write_all(2, b"ehcictl: unexpected pci_ehci_usb2_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 6;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"ehcictl: dev=/dev/ehci0 ich9_id=8086:293a usb2_desc=18B ",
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
