#![no_std]
#![no_main]

//! `/usr/bin/ehci2ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M149 (`v28.4.0`) Intel ICH9 Secondary USB 2.0 High-Speed (`480 Mb/s`) EHCI
//! Controller `ich9-usb-ehci2` (`8086:293c`, Intel VT-d Domain `30`, `IOVA = 0x4700_0000`), BSD
//! `/dev/ehci1`, and `sysctl [1, 230]` (`kern.pci_ehci2_usb2_summary`):
//! 1. Opens `/dev/ehci1` (`O_RDWR = 2`) and queries `EHCI2_IOC_GET_INFO` (`0x4014_4501`),
//!    verifying `vendor_id == 0x8086`, `device_id == 0x293c`, `vtd_domain == 30`,
//!    `periodic_frames == 1024`.
//! 2. Runs `EHCI2_IOC_POLL_PERIODIC` (`0xC008_4502`) with `requested_frames = 8`.
//! 3. Closes `fd`, queries `sysctl [1, 230]`, prints:
//!    `ehci2ctl: dev=/dev/ehci1 id=8086:293c periodic_dma=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const EHCI2_IOC_GET_INFO: u64 = 0x4014_4501;
const EHCI2_IOC_POLL_PERIODIC: u64 = 0xC008_4502;

const KERN_PCI_EHCI2_USB2_SUMMARY_OID: i32 = 230;
const EXPECTED_INTEL_VENDOR_ID: u16 = 0x8086;
const EXPECTED_EHCI2_DEVICE_ID: u16 = 0x293C;
const EXPECTED_VTD_DOMAIN: u16 = 30;
const EXPECTED_PERIODIC_FRAMES: u32 = 1024;
const POLL_REQUESTED_FRAMES: u32 = 8;

#[repr(C)]
#[derive(Clone, Copy)]
struct Ehci2InfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    hci_version: u16,
    num_ports: u8,
    hw_online: u8,
    pad: u16,
    connected_mask: u32,
    periodic_frames: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Ehci2PeriodicPollWire {
    requested_frames: u32,
    out_connected_mask: u32,
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call ehci2ctl_entry",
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
pub unsafe extern "C" fn ehci2ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/ehci1` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/ehci1\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"ehci2ctl: open /dev/ehci1 failed\n");
            return 1;
        }
    };

    // 2. Query `EHCI2_IOC_GET_INFO` (`0x4014_4501`), verifying `8086:293c`, `vtd_domain == 30`, `periodic_frames == 1024`.
    let mut info = Ehci2InfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        hci_version: 0,
        num_ports: 0,
        hw_online: 0,
        pad: 0,
        connected_mask: 0,
        periodic_frames: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        EHCI2_IOC_GET_INFO,
        (&mut info as *mut Ehci2InfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_INTEL_VENDOR_ID
        || info.device_id != EXPECTED_EHCI2_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.periodic_frames != EXPECTED_PERIODIC_FRAMES
        || info.num_ports < 1
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"ehci2ctl: EHCI2_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.hci_version, info.pad, info.connected_mask);

    // 3. Poll periodic schedule & HID topology via `EHCI2_IOC_POLL_PERIODIC` (`0xC008_4502`, `requested_frames = 8`).
    let mut poll_req = Ehci2PeriodicPollWire {
        requested_frames: POLL_REQUESTED_FRAMES,
        out_connected_mask: 0,
    };
    let poll_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        EHCI2_IOC_POLL_PERIODIC,
        (&mut poll_req as *mut Ehci2PeriodicPollWire) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if poll_res.is_err() || poll_req.requested_frames != POLL_REQUESTED_FRAMES {
        write_all(2, b"ehci2ctl: EHCI2_IOC_POLL_PERIODIC verification failed\n");
        return 3;
    }
    let _ = poll_req.out_connected_mask;

    // 4. Query `sysctl [1, 230]` (`kern.pci_ehci2_usb2_summary`).
    let mib: [i32; 2] = [1, KERN_PCI_EHCI2_USB2_SUMMARY_OID];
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
        write_all(2, b"ehci2ctl: sysctl [1, 230] failed\n");
        return 4;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN as u64)
        || parse_kv_u64(summary, b"ports=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"info_queries=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"periodic_polls=").unwrap_or(0) < 1
        || seq < 2
        || (seq & 1) != 0
    {
        write_all(2, b"ehci2ctl: unexpected pci_ehci2_usb2_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 5;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"ehci2ctl: dev=/dev/ehci1 id=8086:293c periodic_dma=OK ",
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
