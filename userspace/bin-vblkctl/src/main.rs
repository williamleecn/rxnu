#![no_std]
#![no_main]

//! `/usr/bin/vblkctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising live PCIe `virtio-blk-pci` (`1af4:1042`, VT-d Domain `14`) raw storage persistence on
//! `/dev/rdisk2s1`: `DKIOC*` `ioctl` geometry queries, `16 KiB` (`32`-sector) chained DMA `pwrite`/`pread`
//! with IEEE CRC-32 verification, unaligned partial-sector read-modify-write, `DKIOCSYNCHRONIZECACHE`,
//! and `fsync` (`VIRTIO_BLK_T_FLUSH`) (`Stage M56` — `v10.1.0`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_FSYNC: u32 = 95;
const SYS_PREAD: u32 = 153;
const SYS_PWRITE: u32 = 154;

const O_RDWR: u64 = 0x0002;

const DKIOCSYNCHRONIZECACHE: u64 = 0x2000_6416;
const DKIOCGETBLOCKSIZE: u64 = 0x4004_6418;
const DKIOCGETBLOCKCOUNT: u64 = 0x4008_6419;
const DKIOCGETBSDUNIT: u64 = 0x4004_641B;
const DKIOCISWRITABLE: u64 = 0x4004_641D;

const PAYLOAD_BYTES: usize = 16_384;
const HEADER_MAGIC: &[u8] = b"RXNU_M56_VIRTIO_BLK_PERSIST_OK\n";
const UNALIGNED_MARKER: &[u8] = b"VBLK_UNALIGNED_RMW_OK";
const UNALIGNED_OFFSET: u64 = (PAYLOAD_BYTES as u64) + 137;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vblkctl_entry",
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
        in("rdx") a2,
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

#[inline(always)]
unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
    let _ = bsd_syscall6(
        SYS_WRITE,
        fd as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
        0,
        0,
        0,
    );
}

fn write_u64_dec(fd: i32, mut val: u64) {
    let mut buf = [0u8; 20];
    if val == 0 {
        unsafe { bsd_write(fd, b"0") };
        return;
    }
    let mut i = 20usize;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    unsafe { bsd_write(fd, &buf[i..20]) };
}

fn write_u32_hex(fd: i32, val: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 10];
    out[0] = b'0';
    out[1] = b'x';
    for i in 0..8 {
        let nib = ((val >> ((7 - i) * 4)) & 0xF) as usize;
        out[2 + i] = HEX[nib];
    }
    unsafe { bsd_write(fd, &out) };
}

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

static mut TX_BUF: [u8; PAYLOAD_BYTES] = [0u8; PAYLOAD_BYTES];
static mut RX_BUF: [u8; PAYLOAD_BYTES] = [0u8; PAYLOAD_BYTES];

#[no_mangle]
pub extern "C" fn vblkctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let dev_cstr = b"/dev/rdisk2s1\0";
    let fd = match unsafe { bsd_syscall6(SYS_OPEN, dev_cstr.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) }
    {
        Ok(v) => v as i32,
        Err(e) => {
            unsafe { bsd_write(2, b"vblkctl: open /dev/rdisk2s1 failed errno=") };
            write_u64_dec(2, e);
            unsafe { bsd_write(2, b"\n") };
            return 1;
        }
    };

    let mut blk_size: u32 = 0;
    let mut blk_count: u64 = 0;
    let mut bsd_unit: u32 = 0;
    let mut writable: u32 = 0;

    unsafe {
        if bsd_syscall6(
            SYS_IOCTL,
            fd as u64,
            DKIOCGETBLOCKSIZE,
            (&mut blk_size as *mut u32) as u64,
            0,
            0,
            0,
        )
        .is_err()
            || bsd_syscall6(
                SYS_IOCTL,
                fd as u64,
                DKIOCGETBLOCKCOUNT,
                (&mut blk_count as *mut u64) as u64,
                0,
                0,
                0,
            )
            .is_err()
            || bsd_syscall6(
                SYS_IOCTL,
                fd as u64,
                DKIOCGETBSDUNIT,
                (&mut bsd_unit as *mut u32) as u64,
                0,
                0,
                0,
            )
            .is_err()
            || bsd_syscall6(
                SYS_IOCTL,
                fd as u64,
                DKIOCISWRITABLE,
                (&mut writable as *mut u32) as u64,
                0,
                0,
                0,
            )
            .is_err()
        {
            bsd_write(2, b"vblkctl: DKIOC* ioctl query failed\n");
            let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
            return 2;
        }
    }

    if blk_size != 512 || writable != 1 || bsd_unit != 2 || blk_count < 64 {
        unsafe { bsd_write(2, b"vblkctl: unexpected geometry or read-only disk\n") };
        unsafe {
            let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        }
        return 3;
    }

    let expected_crc: u32;
    let written: usize;
    unsafe {
        let tx = &mut *core::ptr::addr_of_mut!(TX_BUF);
        tx[..HEADER_MAGIC.len()].copy_from_slice(HEADER_MAGIC);
        let mut lfsr: u32 = 0x5258_4E55;
        for idx in HEADER_MAGIC.len()..(PAYLOAD_BYTES - 4) {
            lfsr ^= lfsr << 13;
            lfsr ^= lfsr >> 17;
            lfsr ^= lfsr << 5;
            tx[idx] = (lfsr & 0xFF) as u8;
        }
        let body_crc = ieee_crc32(&tx[..(PAYLOAD_BYTES - 4)]);
        tx[(PAYLOAD_BYTES - 4)..PAYLOAD_BYTES].copy_from_slice(&body_crc.to_le_bytes());
        expected_crc = ieee_crc32(tx);

        written = match bsd_syscall6(
            SYS_PWRITE,
            fd as u64,
            tx.as_ptr() as u64,
            PAYLOAD_BYTES as u64,
            0,
            0,
            0,
        ) {
            Ok(n) => n as usize,
            Err(_) => {
                bsd_write(2, b"vblkctl: 16KiB pwrite failed\n");
                let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
                return 4;
            }
        };
    }
    if written != PAYLOAD_BYTES {
        unsafe { bsd_write(2, b"vblkctl: short pwrite\n") };
        return 5;
    }

    // Exercise unaligned partial-sector read-modify-write at offset 16384 + 137!
    let mut rmw_check = [0u8; UNALIGNED_MARKER.len()];
    let rmw_ok = unsafe {
        bsd_syscall6(
            SYS_PWRITE,
            fd as u64,
            UNALIGNED_MARKER.as_ptr() as u64,
            UNALIGNED_MARKER.len() as u64,
            UNALIGNED_OFFSET,
            0,
            0,
        )
        .ok()
            == Some(UNALIGNED_MARKER.len() as u64)
            && bsd_syscall6(
                SYS_IOCTL,
                fd as u64,
                DKIOCSYNCHRONIZECACHE,
                0,
                0,
                0,
                0,
            )
            .is_ok()
            && bsd_syscall6(SYS_FSYNC, fd as u64, 0, 0, 0, 0, 0).is_ok()
            && bsd_syscall6(
                SYS_PREAD,
                fd as u64,
                rmw_check.as_mut_ptr() as u64,
                rmw_check.len() as u64,
                UNALIGNED_OFFSET,
                0,
                0,
            )
            .ok()
                == Some(UNALIGNED_MARKER.len() as u64)
            && rmw_check == *UNALIGNED_MARKER
    };

    let read_crc_ok = unsafe {
        let rx = &mut *core::ptr::addr_of_mut!(RX_BUF);
        rx.fill(0);
        let got = bsd_syscall6(
            SYS_PREAD,
            fd as u64,
            rx.as_ptr() as u64,
            PAYLOAD_BYTES as u64,
            0,
            0,
            0,
        )
        .unwrap_or(0) as usize;
        let tx = &*core::ptr::addr_of!(TX_BUF);
        got == PAYLOAD_BYTES && ieee_crc32(rx) == expected_crc && rx == tx
    };

    unsafe {
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
    }

    if !rmw_ok || !read_crc_ok {
        unsafe { bsd_write(2, b"vblkctl: verification mismatch\n") };
        return 6;
    }

    unsafe {
        bsd_write(1, b"vblkctl: dev=/dev/rdisk2s1 unit=");
        write_u64_dec(1, bsd_unit as u64);
        bsd_write(1, b" blk_size=");
        write_u64_dec(1, blk_size as u64);
        bsd_write(1, b" blocks=");
        write_u64_dec(1, blk_count);
        bsd_write(1, b" written=");
        write_u64_dec(1, written as u64);
        bsd_write(1, b" crc32=");
        write_u32_hex(1, expected_crc);
        bsd_write(1, b" unaligned_rmw=OK flush=OK status=OK\n");
    }
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
