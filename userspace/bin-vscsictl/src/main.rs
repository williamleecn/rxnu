#![no_std]
#![no_main]

//! `/usr/bin/vscsictl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M89 (`v16.4.0`) PCIe VirtIO 1.0 Modern SCSI HBA (`virtio-scsi-pci` `1af4:1048` /
//! `1af4:1004`, VT-d Domain `18`), BSD `/dev/vscsi0`, and `sysctl [1, 170]` (`kern.virtio_scsi_summary`):
//! 1. Opens `/dev/vscsi0` (`O_RDWR`) and queries `VSCSI_IOC_GET_INFO` (`0x4018_5301`, 24 bytes)
//!    verifying `vtd_domain == 18` and `sector_size == 512`.
//! 2. Executes `INQUIRY (0x12)` via `VSCSI_IOC_EXEC_CDB` (`0xC228_5302`, 552 bytes) verifying
//!    `scsi_status == 0` and non-empty vendor/product string.
//! 3. Executes `READ_CAPACITY_10 (0x25)` verifying `block_len == 512` and `total_blocks >= 2048`.
//! 4. Executes `WRITE_10 (0x2A)` at `LBA 42` with a 512-byte pattern prefixed by
//!    `b"RXNU-M89-VIRTIO-SCSI-LBA42-VERIFIED!"`, followed by `READ_10 (0x28)` at `LBA 42`, verifying
//!    all 512 bytes round-trip identically.
//! 5. Closes `/dev/vscsi0`, queries `sysctl [1, 170]`, and prints:
//!    `vscsictl: dev=/dev/vscsi0 inquiry=OK lba42_rw=OK <summary> status=OK\n`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const VSCSI_IOC_GET_INFO: u64 = 0x4018_5301;
const VSCSI_IOC_EXEC_CDB: u64 = 0xC228_5302;

const VSCSI_DIR_IN: u8 = 1;
const VSCSI_DIR_OUT: u8 = 2;

const SCSI_OP_INQUIRY: u8 = 0x12;
const SCSI_OP_READ_CAPACITY_10: u8 = 0x25;
const SCSI_OP_READ_10: u8 = 0x28;
const SCSI_OP_WRITE_10: u8 = 0x2A;
const SCSI_STATUS_GOOD: u8 = 0x00;

const KERN_VIRTIO_SCSI_SUMMARY_OID: i32 = 170;
const EXPECTED_VTD_DOMAIN: u32 = 18;
const EXPECTED_SECTOR_BYTES: u32 = 512;
const MIN_EXPECTED_BLOCKS: u64 = 2048;
const TEST_LBA: u32 = 42;
const PATTERN_PREFIX: &[u8] = b"RXNU-M89-VIRTIO-SCSI-LBA42-VERIFIED!";

#[repr(C)]
#[derive(Clone, Copy)]
struct VscsiInfoWire {
    hw_online: u32,
    vtd_domain: u32,
    max_target: u16,
    max_lun: u16,
    sector_size: u32,
    total_blocks: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VscsiExecCdbWire {
    lun: u16,
    cdb_len: u8,
    direction: u8,
    data_len: u16,
    scsi_status: u8,
    response_code: u8,
    cdb: [u8; 16],
    sense_prefix: [u8; 16],
    data: [u8; 512],
}

impl VscsiExecCdbWire {
    const fn zeroed() -> Self {
        Self {
            lun: 0,
            cdb_len: 0,
            direction: 0,
            data_len: 0,
            scsi_status: 0xFF,
            response_code: 0xFF,
            cdb: [0u8; 16],
            sense_prefix: [0u8; 16],
            data: [0u8; 512],
        }
    }
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vscsictl_entry",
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

fn has_printable_nonspace(slice: &[u8]) -> bool {
    let mut i = 0usize;
    while i < slice.len() {
        let b = slice[i];
        if b > b' ' && b <= b'~' {
            return true;
        }
        i += 1;
    }
    false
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

fn build_lba42_pattern() -> [u8; 512] {
    let mut sector = [0u8; 512];
    sector[..PATTERN_PREFIX.len()].copy_from_slice(PATTERN_PREFIX);
    let mut idx = PATTERN_PREFIX.len();
    while idx < 512 {
        sector[idx] = (((idx * 13) ^ 0xA5) & 0xFF) as u8;
        idx += 1;
    }
    sector
}

unsafe fn exec_cdb_ioctl(fd: u64, req: &mut VscsiExecCdbWire) -> bool {
    bsd_syscall6(
        SYS_IOCTL,
        fd,
        VSCSI_IOC_EXEC_CDB,
        (req as *mut VscsiExecCdbWire) as u64,
        0,
        0,
        0,
    )
    .is_ok()
        && req.response_code == 0
        && req.scsi_status == SCSI_STATUS_GOOD
}

#[no_mangle]
pub unsafe extern "C" fn vscsictl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/vscsi0` (`O_RDWR`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/vscsi0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"vscsictl: open /dev/vscsi0 failed\n");
            return 1;
        }
    };

    // 2. Query `VSCSI_IOC_GET_INFO` (24 bytes) verifying `vtd_domain == 18` and `sector_size == 512`.
    let mut info = VscsiInfoWire {
        hw_online: 0,
        vtd_domain: 0,
        max_target: 0,
        max_lun: 0,
        sector_size: 0,
        total_blocks: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VSCSI_IOC_GET_INFO,
        (&mut info as *mut VscsiInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vscsictl: VSCSI_IOC_GET_INFO failed\n");
        return 2;
    }
    if info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.sector_size != EXPECTED_SECTOR_BYTES
        || info.total_blocks < MIN_EXPECTED_BLOCKS
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"vscsictl: VSCSI_IOC_GET_INFO unexpected vtd_domain/sector_size\n",
        );
        return 3;
    }

    // 3. Execute SPC-4 `INQUIRY (0x12)` (36 bytes) and verify `scsi_status == 0` & vendor/product present.
    let mut inq = VscsiExecCdbWire::zeroed();
    inq.lun = 0;
    inq.cdb_len = 6;
    inq.direction = VSCSI_DIR_IN;
    inq.data_len = 36;
    inq.cdb[0] = SCSI_OP_INQUIRY;
    inq.cdb[4] = 36;
    if !exec_cdb_ioctl(fd, &mut inq)
        || !has_printable_nonspace(&inq.data[8..16])
        || !has_printable_nonspace(&inq.data[16..32])
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vscsictl: SCSI INQUIRY (0x12) failed\n");
        return 4;
    }

    // 4. Execute SBC-3 `READ_CAPACITY_10 (0x25)` (8 bytes) verifying `block_len == 512` & `total_blocks >= 2048`.
    let mut cap = VscsiExecCdbWire::zeroed();
    cap.lun = 0;
    cap.cdb_len = 10;
    cap.direction = VSCSI_DIR_IN;
    cap.data_len = 8;
    cap.cdb[0] = SCSI_OP_READ_CAPACITY_10;
    if !exec_cdb_ioctl(fd, &mut cap) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vscsictl: SCSI READ_CAPACITY_10 (0x25) failed\n");
        return 5;
    }
    let last_lba = u32::from_be_bytes([cap.data[0], cap.data[1], cap.data[2], cap.data[3]]);
    let block_len = u32::from_be_bytes([cap.data[4], cap.data[5], cap.data[6], cap.data[7]]);
    let total_blocks = (last_lba as u64).saturating_add(1);
    if block_len != EXPECTED_SECTOR_BYTES || total_blocks < MIN_EXPECTED_BLOCKS {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"vscsictl: READ_CAPACITY_10 unexpected block_len or total_blocks\n",
        );
        return 6;
    }

    // 5. Execute `WRITE_10 (0x2A)` at `LBA 42` with 512-byte pattern (`b"RXNU-M89-VIRTIO-SCSI-LBA42-VERIFIED!"`).
    let expected_sector = build_lba42_pattern();
    let lba_be = TEST_LBA.to_be_bytes();
    let xfer_one_be = 1u16.to_be_bytes();

    let mut wr = VscsiExecCdbWire::zeroed();
    wr.lun = 0;
    wr.cdb_len = 10;
    wr.direction = VSCSI_DIR_OUT;
    wr.data_len = 512;
    wr.cdb[0] = SCSI_OP_WRITE_10;
    wr.cdb[2..6].copy_from_slice(&lba_be);
    wr.cdb[7..9].copy_from_slice(&xfer_one_be);
    wr.data = expected_sector;
    if !exec_cdb_ioctl(fd, &mut wr) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vscsictl: SCSI WRITE_10 (0x2A) LBA 42 failed\n");
        return 7;
    }

    // 6. Execute `READ_10 (0x28)` at `LBA 42` and verify all 512 bytes round-trip identically.
    let mut rd = VscsiExecCdbWire::zeroed();
    rd.lun = 0;
    rd.cdb_len = 10;
    rd.direction = VSCSI_DIR_IN;
    rd.data_len = 512;
    rd.cdb[0] = SCSI_OP_READ_10;
    rd.cdb[2..6].copy_from_slice(&lba_be);
    rd.cdb[7..9].copy_from_slice(&xfer_one_be);
    if !exec_cdb_ioctl(fd, &mut rd) || rd.data != expected_sector {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vscsictl: SCSI READ_10 (0x28) LBA 42 verify mismatch\n");
        return 8;
    }

    // 7. Close `/dev/vscsi0` and query `sysctl [1, 170]` (`kern.virtio_scsi_summary`).
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);

    let mib: [i32; 2] = [1, KERN_VIRTIO_SCSI_SUMMARY_OID];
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
        write_all(2, b"vscsictl: sysctl [1, 170] failed\n");
        return 9;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"vtd_domain=") != Some(18)
        || parse_kv_u64(summary, b"cdb_ops=").unwrap_or(0) < 4
        || parse_kv_u64(summary, b"inquiry_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"read_blocks=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"write_blocks=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"bytes_xfer=").unwrap_or(0) < 1024
        || parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0) < 2
    {
        write_all(2, b"vscsictl: unexpected virtio_scsi_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"vscsictl: dev=/dev/vscsi0 inquiry=OK lba42_rw=OK ",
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
