#![no_std]
#![no_main]

//! `/usr/bin/vballoonctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M84 (`v15.4.0`) PCIe VirtIO 1.0 Modern Dynamic Memory Balloon (`1af4:1045` /
//! `1af4:1002`, VT-d Domain `17`, `IOVA 0x3A00_0000`), BSD `/dev/vballoon0`, and Darwin Jetsam
//! `#534 memorystatus_available_memory` Pressure Bridge:
//! 1. Opens `/dev/vballoon0` (`O_RDWR`) and queries `VBALLOON_IOC_GET_INFO` (`0x4018_4201`, 24 bytes)
//!    verifying `vtd_domain == 17`.
//! 2. Queries baseline `#534 memorystatus_available_memory`, inflates `16` pages (`64 KiB`) via
//!    `VBALLOON_IOC_INFLATE_PAGES` (`0x8004_4202`), and verifies `GET_INFO` reports
//!    `current_pages == 16` and `reclaimed_bytes == 65536`.
//! 3. Deflates `6` pages via `VBALLOON_IOC_DEFLATE_PAGES` (`0x8004_4203`, verifying `current_pages == 10`),
//!    then triggers `VBALLOON_IOC_JETSAM_RELIEF` (`0xC004_4204`, `10`), verifying `10` pages reclaimed
//!    and `current_pages == 0`.
//! 4. Closes `/dev/vballoon0`, queries `sysctl [1, 165]` (`kern.virtio_balloon_summary`), and prints:
//!    `vballoonctl: dev=/dev/vballoon0 inflated=16 jetsam_reclaimed=10 <summary> status=OK\n`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_MEMORYSTATUS_AVAILABLE_MEMORY: u32 = 534;

const O_RDWR: u64 = 0x0002;

const VBALLOON_IOC_GET_INFO: u64 = 0x4018_4201;
const VBALLOON_IOC_INFLATE_PAGES: u64 = 0x8004_4202;
const VBALLOON_IOC_DEFLATE_PAGES: u64 = 0x8004_4203;
const VBALLOON_IOC_JETSAM_RELIEF: u64 = 0xC004_4204;

const KERN_VIRTIO_BALLOON_SUMMARY_OID: i32 = 165;
const EXPECTED_VTD_DOMAIN: u32 = 17;
const INFLATE_TARGET_PAGES: u32 = 16;
const INFLATE_TARGET_BYTES: u64 = 65_536;
const DEFLATE_STEP_PAGES: u32 = 6;
const REMAINING_AFTER_DEFLATE: u32 = 10;

#[repr(C)]
#[derive(Clone, Copy)]
struct VballoonInfoWire {
    hw_online: u32,
    vtd_domain: u32,
    current_pages: u32,
    peak_pages: u32,
    reclaimed_bytes: u64,
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vballoonctl_entry",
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

unsafe fn query_info(fd: u64) -> Option<VballoonInfoWire> {
    let mut info = VballoonInfoWire {
        hw_online: 0,
        vtd_domain: 0,
        current_pages: 0,
        peak_pages: 0,
        reclaimed_bytes: 0,
    };
    bsd_syscall6(
        SYS_IOCTL,
        fd,
        VBALLOON_IOC_GET_INFO,
        (&mut info as *mut VballoonInfoWire) as u64,
        0,
        0,
        0,
    )
    .ok()?;
    Some(info)
}

#[no_mangle]
pub unsafe extern "C" fn vballoonctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/vballoon0` (`O_RDWR`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/vballoon0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"vballoonctl: open /dev/vballoon0 failed\n");
            return 1;
        }
    };

    // 2. Query `VBALLOON_IOC_GET_INFO` (24 bytes) and verify `vtd_domain == 17`.
    let Some(init_info) = query_info(fd) else {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vballoonctl: VBALLOON_IOC_GET_INFO failed\n");
        return 2;
    };
    if init_info.vtd_domain != EXPECTED_VTD_DOMAIN || init_info.hw_online > 1 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"vballoonctl: VBALLOON_IOC_GET_INFO unexpected vtd_domain (expected 17)\n",
        );
        return 3;
    }
    if init_info.current_pages != 0 {
        let mut drain_all: u32 = 0;
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            VBALLOON_IOC_JETSAM_RELIEF,
            (&mut drain_all as *mut u32) as u64,
            0,
            0,
            0,
        );
    }

    // 3. Read baseline `#534 memorystatus_available_memory`.
    let baseline_avail = match bsd_syscall6(SYS_MEMORYSTATUS_AVAILABLE_MEMORY, 0, 0, 0, 0, 0, 0) {
        Ok((avail, _)) if avail >= INFLATE_TARGET_BYTES => avail,
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"vballoonctl: #534 memorystatus_available_memory baseline failed\n");
            return 4;
        }
    };

    // 4. Inflate `16` pages (`64 KiB`) via `VBALLOON_IOC_INFLATE_PAGES`.
    let inflate_req: u32 = INFLATE_TARGET_PAGES;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VBALLOON_IOC_INFLATE_PAGES,
        (&inflate_req as *const u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vballoonctl: VBALLOON_IOC_INFLATE_PAGES(16) failed\n");
        return 5;
    }

    let Some(after_inflate) = query_info(fd) else {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vballoonctl: GET_INFO after inflate failed\n");
        return 6;
    };
    if after_inflate.current_pages != INFLATE_TARGET_PAGES
        || after_inflate.reclaimed_bytes != INFLATE_TARGET_BYTES
        || after_inflate.peak_pages < INFLATE_TARGET_PAGES
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"vballoonctl: GET_INFO after inflate(16) mismatch (expected 16 pages / 65536 bytes)\n",
        );
        return 7;
    }

    let inflated_avail = match bsd_syscall6(SYS_MEMORYSTATUS_AVAILABLE_MEMORY, 0, 0, 0, 0, 0, 0) {
        Ok((avail, _)) => avail,
        Err(_) => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"vballoonctl: #534 memorystatus_available_memory post-inflate failed\n");
            return 8;
        }
    };
    if inflated_avail > baseline_avail.saturating_sub(INFLATE_TARGET_BYTES) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"vballoonctl: #534 memorystatus_available_memory did not subtract 65536 inflated bytes\n",
        );
        return 9;
    }

    // 5. Deflate `6` pages via `VBALLOON_IOC_DEFLATE_PAGES` (verifying `current_pages == 10`).
    let deflate_req: u32 = DEFLATE_STEP_PAGES;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VBALLOON_IOC_DEFLATE_PAGES,
        (&deflate_req as *const u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vballoonctl: VBALLOON_IOC_DEFLATE_PAGES(6) failed\n");
        return 10;
    }

    let Some(after_deflate) = query_info(fd) else {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vballoonctl: GET_INFO after deflate(6) failed\n");
        return 11;
    };
    if after_deflate.current_pages != REMAINING_AFTER_DEFLATE {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"vballoonctl: GET_INFO after deflate(6) expected current_pages=10\n",
        );
        return 12;
    }

    // 6. Trigger `VBALLOON_IOC_JETSAM_RELIEF` (`10`), verifying `10` pages reclaimed and `current_pages == 0`.
    let mut jetsam_pages: u32 = REMAINING_AFTER_DEFLATE;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VBALLOON_IOC_JETSAM_RELIEF,
        (&mut jetsam_pages as *mut u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || jetsam_pages != REMAINING_AFTER_DEFLATE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"vballoonctl: VBALLOON_IOC_JETSAM_RELIEF(10) did not reclaim 10 pages\n",
        );
        return 13;
    }

    let Some(after_jetsam) = query_info(fd) else {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vballoonctl: GET_INFO after jetsam_relief failed\n");
        return 14;
    };
    if after_jetsam.current_pages != 0 || after_jetsam.reclaimed_bytes != 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"vballoonctl: GET_INFO after jetsam_relief expected current_pages=0\n",
        );
        return 15;
    }

    if let Ok((restored_avail, _)) =
        bsd_syscall6(SYS_MEMORYSTATUS_AVAILABLE_MEMORY, 0, 0, 0, 0, 0, 0)
    {
        if restored_avail < inflated_avail.saturating_add(INFLATE_TARGET_BYTES) {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(
                2,
                b"vballoonctl: #534 memorystatus_available_memory did not restore reclaimed bytes\n",
            );
            return 16;
        }
    }

    // 7. Close `/dev/vballoon0` and query `sysctl [1, 165]` (`kern.virtio_balloon_summary`).
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);

    let mib: [i32; 2] = [1, KERN_VIRTIO_BALLOON_SUMMARY_OID];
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
        write_all(2, b"vballoonctl: sysctl [1, 165] failed\n");
        return 17;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"vtd_domain=") != Some(17)
        || parse_kv_u64(summary, b"cur_pages=") != Some(0)
        || parse_kv_u64(summary, b"peak_pages=").unwrap_or(0) < 16
        || parse_kv_u64(summary, b"inflate_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"deflate_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"jetsam_reliefs=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"balloon_bytes=") != Some(0)
        || parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0) < 2
    {
        write_all(2, b"vballoonctl: unexpected virtio_balloon_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 18;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"vballoonctl: dev=/dev/vballoon0 inflated=16 jetsam_reclaimed=10 ",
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
