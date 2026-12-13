#![no_std]
#![no_main]

//! `/usr/bin/sdhcictl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M114 (`v21.4.0`) PCIe `sdhci-pci` SD/MMC Storage (`Intel VT-d Domain 23`,
//! `IOVA = 0x4000_0000`), BSD `/dev/mmcblk0`, `#153 pread`, and `sysctl [1, 195]` (`kern.sdhci_summary`):
//! 1. Opens `/dev/mmcblk0` (`O_RDWR = 2`) and queries `SDHCI_IOC_GET_CARD_INFO` (`0x4018_4D01`),
//!    verifying `vtd_domain == 23` and `block_size == 512`.
//! 2. Writes a `512`-byte sector pattern (`"RXNU-M114-SDHCI-LBA17!"` header) to `LBA 17` via
//!    `SDHCI_IOC_WRITE_SECTOR` (`0x8208_4D03`), then reads it back via BOTH `SDHCI_IOC_READ_SECTOR`
//!    (`0xC208_4D02`) and `#153 pread(fd, &mut hdr, 22, 17 * 512)` verifying byte-for-byte match.
//! 3. Closes `fd`, reads `sysctl [1, 195]`, prints:
//!    `sdhcictl: dev=/dev/mmcblk0 lba17_rw=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_PREAD: u32 = 153;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const SDHCI_IOC_GET_CARD_INFO: u64 = 0x4018_4D01;
const SDHCI_IOC_READ_SECTOR: u64 = 0xC208_4D02;
const SDHCI_IOC_WRITE_SECTOR: u64 = 0x8208_4D03;

const KERN_SDHCI_SUMMARY_OID: i32 = 195;
const EXPECTED_VTD_DOMAIN: u16 = 23;
const EXPECTED_BLOCK_SIZE: u16 = 512;
const MIN_FALLBACK_SECTORS: u64 = 128;

const TEST_LBA: u32 = 17;
const SECTOR_BYTES: usize = 512;
const LBA17_HEADER_LEN: usize = 22;
const LBA17_HEADER: [u8; LBA17_HEADER_LEN] = *b"RXNU-M114-SDHCI-LBA17!";

#[repr(C)]
#[derive(Clone, Copy)]
struct SdhciCardInfoWire {
    spec_version: u16,
    vtd_domain: u16,
    hw_online: u16,
    block_size: u16,
    total_sectors: u64,
    caps_reg: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SdhciSectorIoWire {
    lba: u32,
    flags: u32,
    data: [u8; SECTOR_BYTES],
}

impl SdhciSectorIoWire {
    fn new_lba17_write() -> Self {
        let mut data = [0u8; SECTOR_BYTES];
        data[..LBA17_HEADER_LEN].copy_from_slice(&LBA17_HEADER);
        let mut i = LBA17_HEADER_LEN;
        while i < SECTOR_BYTES {
            data[i] = ((i as u8).wrapping_mul(37)) ^ 0xA5;
            i += 1;
        }
        Self {
            lba: TEST_LBA,
            flags: 0,
            data,
        }
    }

    const fn new_read(lba: u32) -> Self {
        Self {
            lba,
            flags: 0,
            data: [0u8; SECTOR_BYTES],
        }
    }
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call sdhcictl_entry",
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
pub unsafe extern "C" fn sdhcictl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/mmcblk0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/mmcblk0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"sdhcictl: open /dev/mmcblk0 failed\n");
            return 1;
        }
    };

    // 2. Query `SDHCI_IOC_GET_CARD_INFO` (`0x4018_4D01`), verifying `vtd_domain == 23` and `block_size == 512`.
    let mut info = SdhciCardInfoWire {
        spec_version: 0,
        vtd_domain: 0,
        hw_online: 0,
        block_size: 0,
        total_sectors: 0,
        caps_reg: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SDHCI_IOC_GET_CARD_INFO,
        (&mut info as *mut SdhciCardInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.block_size != EXPECTED_BLOCK_SIZE
        || info.total_sectors < MIN_FALLBACK_SECTORS
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"sdhcictl: SDHCI_IOC_GET_CARD_INFO verification failed\n");
        return 2;
    }
    let _ = (info.spec_version, info.caps_reg);

    // 3. Write 512-byte sector pattern (`"RXNU-M114-SDHCI-LBA17!"` header) to `LBA 17` via `SDHCI_IOC_WRITE_SECTOR`.
    let write_req = SdhciSectorIoWire::new_lba17_write();
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SDHCI_IOC_WRITE_SECTOR,
        (&write_req as *const SdhciSectorIoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"sdhcictl: SDHCI_IOC_WRITE_SECTOR failed\n");
        return 3;
    }

    // 4. Read back `LBA 17` via `SDHCI_IOC_READ_SECTOR` (`0xC208_4D02`) and verify all 512 bytes match.
    let mut read_req = SdhciSectorIoWire::new_read(TEST_LBA);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SDHCI_IOC_READ_SECTOR,
        (&mut read_req as *mut SdhciSectorIoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || read_req.lba != TEST_LBA
        || read_req.data != write_req.data
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"sdhcictl: SDHCI_IOC_READ_SECTOR verification failed\n");
        return 4;
    }

    // 5. Read back 22-byte header via `#153 pread(fd, &mut hdr, 22, 17 * 512)` and verify byte-for-byte match.
    let mut hdr = [0u8; LBA17_HEADER_LEN];
    let pread_off: u64 = (TEST_LBA as u64) * (SECTOR_BYTES as u64);
    let pread_res = bsd_syscall6(
        SYS_PREAD,
        fd,
        hdr.as_mut_ptr() as u64,
        LBA17_HEADER_LEN as u64,
        pread_off,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    match pread_res {
        Ok((n, _))
            if n == (LBA17_HEADER_LEN as u64)
                && hdr == LBA17_HEADER
                && hdr == read_req.data[..LBA17_HEADER_LEN] => {}
        _ => {
            write_all(2, b"sdhcictl: #153 pread LBA17 verification failed\n");
            return 5;
        }
    }

    // 6. Query `sysctl [1, 195]` (`kern.sdhci_summary`).
    let mib: [i32; 2] = [1, KERN_SDHCI_SUMMARY_OID];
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
        write_all(2, b"sdhcictl: sysctl [1, 195] failed\n");
        return 6;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN as u64)
        || parse_kv_u64(summary, b"read_blks=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"write_blks=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"bytes_xfer=").unwrap_or(0) < 1536
        || seq < 2
        || (seq & 1) != 0
    {
        write_all(2, b"sdhcictl: unexpected sdhci_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 7;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"sdhcictl: dev=/dev/mmcblk0 lba17_rw=OK ",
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
