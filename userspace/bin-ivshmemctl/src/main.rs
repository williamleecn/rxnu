#![no_std]
#![no_main]

//! `/usr/bin/ivshmemctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M109 (`v20.4.0`) PCIe QEMU `ivshmem` (`1af4:1110`, Intel VT-d Domain `22`,
//! `IOVA = 0x3F00_0000`), BSD `/dev/ivshmem0`, `#153 pread`, and `sysctl [1, 190]` (`kern.ivshmem_summary`):
//! 1. Opens `/dev/ivshmem0` (`O_RDWR = 2`) and queries `IVSHMEM_IOC_GET_INFO` (`0x4010_5601`),
//!    verifying `vtd_domain == 22` and `shm_size >= 65536`.
//! 2. Writes 24-byte magic payload `"RXNU-M109-IVSHMEM-BAR2!"` at BAR2 offset `0x100` via
//!    `IVSHMEM_IOC_WRITE_SLOT` (`0x8048_5604`), then reads it back via BOTH `IVSHMEM_IOC_READ_SLOT`
//!    (`0xC048_5603`) and `#153 pread(fd, &mut buf, 24, 0x100)` verifying byte-for-byte equality.
//! 3. Rings BAR0 doorbell `(peer_id = 0, vector = 1)` via `IVSHMEM_IOC_RING_DOORBELL` (`0x8004_5602`),
//!    closes `fd`, queries `sysctl [1, 190]`, prints:
//!    `ivshmemctl: dev=/dev/ivshmem0 bar2_rw=OK doorbell=OK <summary> status=OK\n` and exits `0`.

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

const IVSHMEM_IOC_GET_INFO: u64 = 0x4010_5601;
const IVSHMEM_IOC_RING_DOORBELL: u64 = 0x8004_5602;
const IVSHMEM_IOC_READ_SLOT: u64 = 0xC048_5603;
const IVSHMEM_IOC_WRITE_SLOT: u64 = 0x8048_5604;

const KERN_IVSHMEM_SUMMARY_OID: i32 = 190;
const EXPECTED_VTD_DOMAIN: u16 = 22;
const MIN_SHM_SIZE_BYTES: u64 = 65536;

const BAR2_TEST_OFFSET: u32 = 0x100;
const BAR2_MAGIC_LEN: usize = 24;
const BAR2_MAGIC_PAYLOAD: [u8; BAR2_MAGIC_LEN] = *b"RXNU-M109-IVSHMEM-BAR2!\0";

const DOORBELL_PEER_ID: u16 = 0;
const DOORBELL_VECTOR: u16 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct IvshmemInfoWire {
    ivposition: u32,
    vtd_domain: u16,
    hw_online: u16,
    shm_size: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IvshmemSlotIoWire {
    offset: u32,
    len: u32,
    data: [u8; 64],
}

impl IvshmemSlotIoWire {
    fn new_write(offset: u32, src: &[u8; BAR2_MAGIC_LEN]) -> Self {
        let mut data = [0u8; 64];
        data[..BAR2_MAGIC_LEN].copy_from_slice(src);
        Self {
            offset,
            len: BAR2_MAGIC_LEN as u32,
            data,
        }
    }

    const fn new_read(offset: u32, len: u32) -> Self {
        Self {
            offset,
            len,
            data: [0u8; 64],
        }
    }
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call ivshmemctl_entry",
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
pub unsafe extern "C" fn ivshmemctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/ivshmem0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/ivshmem0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"ivshmemctl: open /dev/ivshmem0 failed\n");
            return 1;
        }
    };

    // 2. Query `IVSHMEM_IOC_GET_INFO` (`0x4010_5601`), verifying `vtd_domain == 22` and `shm_size >= 65536`.
    let mut info = IvshmemInfoWire {
        ivposition: 0,
        vtd_domain: 0,
        hw_online: 0,
        shm_size: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IVSHMEM_IOC_GET_INFO,
        (&mut info as *mut IvshmemInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.shm_size < MIN_SHM_SIZE_BYTES
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"ivshmemctl: IVSHMEM_IOC_GET_INFO verification failed\n");
        return 2;
    }

    // 3. Write 24-byte magic payload `"RXNU-M109-IVSHMEM-BAR2!"` at BAR2 offset `0x100` via `IVSHMEM_IOC_WRITE_SLOT`.
    let write_slot = IvshmemSlotIoWire::new_write(BAR2_TEST_OFFSET, &BAR2_MAGIC_PAYLOAD);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IVSHMEM_IOC_WRITE_SLOT,
        (&write_slot as *const IvshmemSlotIoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"ivshmemctl: IVSHMEM_IOC_WRITE_SLOT failed\n");
        return 3;
    }

    // 4. Read back via `IVSHMEM_IOC_READ_SLOT` (`0xC048_5603`) at offset `0x100` and verify equality.
    let mut read_slot = IvshmemSlotIoWire::new_read(BAR2_TEST_OFFSET, BAR2_MAGIC_LEN as u32);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IVSHMEM_IOC_READ_SLOT,
        (&mut read_slot as *mut IvshmemSlotIoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || read_slot.len != (BAR2_MAGIC_LEN as u32)
        || read_slot.data[..BAR2_MAGIC_LEN] != BAR2_MAGIC_PAYLOAD
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"ivshmemctl: IVSHMEM_IOC_READ_SLOT verification failed\n");
        return 4;
    }

    // 5. Read back via `#153 pread(fd, &mut buf, 24, 0x100)` and verify byte-for-byte equality.
    let mut pread_buf = [0u8; BAR2_MAGIC_LEN];
    match bsd_syscall6(
        SYS_PREAD,
        fd,
        pread_buf.as_mut_ptr() as u64,
        BAR2_MAGIC_LEN as u64,
        BAR2_TEST_OFFSET as u64,
        0,
        0,
    ) {
        Ok((n, _))
            if n == (BAR2_MAGIC_LEN as u64)
                && pread_buf == BAR2_MAGIC_PAYLOAD
                && pread_buf == read_slot.data[..BAR2_MAGIC_LEN] => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"ivshmemctl: #153 pread BAR2 verification failed\n");
            return 5;
        }
    }

    // 6. Ring BAR0 doorbell `(peer_id = 0, vector = 1)` via `IVSHMEM_IOC_RING_DOORBELL` (`0x8004_5602`) and close `fd`.
    let doorbell_word: u32 = ((DOORBELL_PEER_ID as u32) << 16) | (DOORBELL_VECTOR as u32);
    let doorbell_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        IVSHMEM_IOC_RING_DOORBELL,
        (&doorbell_word as *const u32) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if doorbell_res.is_err() {
        write_all(2, b"ivshmemctl: IVSHMEM_IOC_RING_DOORBELL failed\n");
        return 6;
    }

    // 7. Query `sysctl [1, 190]` (`kern.ivshmem_summary`).
    let mib: [i32; 2] = [1, KERN_IVSHMEM_SUMMARY_OID];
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
        write_all(2, b"ivshmemctl: sysctl [1, 190] failed\n");
        return 7;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    let _ = info.ivposition;
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN as u64)
        || parse_kv_u64(summary, b"shm_bytes=").unwrap_or(0) < MIN_SHM_SIZE_BYTES
        || parse_kv_u64(summary, b"doorbells=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"shm_reads=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"shm_writes=").unwrap_or(0) < 1
        || seq < 2
        || (seq & 1) != 0
    {
        write_all(2, b"ivshmemctl: unexpected ivshmem_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 8;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"ivshmemctl: dev=/dev/ivshmem0 bar2_rw=OK doorbell=OK ",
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
