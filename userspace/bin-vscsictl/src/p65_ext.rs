//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;

pub(super) const O_RDWR: u64 = 0x0002;

pub(super) const VSCSI_IOC_GET_INFO: u64 = 0x4018_5301;
pub(super) const VSCSI_IOC_EXEC_CDB: u64 = 0xC228_5302;

pub(super) const VSCSI_DIR_IN: u8 = 1;
pub(super) const VSCSI_DIR_OUT: u8 = 2;

pub(super) const SCSI_OP_INQUIRY: u8 = 0x12;
pub(super) const SCSI_OP_READ_CAPACITY_10: u8 = 0x25;
pub(super) const SCSI_OP_READ_10: u8 = 0x28;
pub(super) const SCSI_OP_WRITE_10: u8 = 0x2A;
pub(super) const SCSI_STATUS_GOOD: u8 = 0x00;

pub(super) const KERN_VIRTIO_SCSI_SUMMARY_OID: i32 = 170;
pub(super) const EXPECTED_VTD_DOMAIN: u32 = 18;
pub(super) const EXPECTED_SECTOR_BYTES: u32 = 512;
pub(super) const MIN_EXPECTED_BLOCKS: u64 = 2048;
pub(super) const TEST_LBA: u32 = 42;
pub(super) const PATTERN_PREFIX: &[u8] = b"RXNU-M89-VIRTIO-SCSI-LBA42-VERIFIED!";

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct VscsiInfoWire {
    pub(super) hw_online: u32,
    pub(super) vtd_domain: u32,
    pub(super) max_target: u16,
    pub(super) max_lun: u16,
    pub(super) sector_size: u32,
    pub(super) total_blocks: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct VscsiExecCdbWire {
    pub(super) lun: u16,
    pub(super) cdb_len: u8,
    pub(super) direction: u8,
    pub(super) data_len: u16,
    pub(super) scsi_status: u8,
    pub(super) response_code: u8,
    pub(super) cdb: [u8; 16],
    pub(super) sense_prefix: [u8; 16],
    pub(super) data: [u8; 512],
}

impl VscsiExecCdbWire {
    pub(super) const fn zeroed() -> Self {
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
pub(super) unsafe fn bsd_syscall6(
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

pub(super) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(super) fn has_printable_nonspace(slice: &[u8]) -> bool {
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

pub(super) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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

pub(super) fn build_lba42_pattern() -> [u8; 512] {
    let mut sector = [0u8; 512];
    sector[..PATTERN_PREFIX.len()].copy_from_slice(PATTERN_PREFIX);
    let mut idx = PATTERN_PREFIX.len();
    while idx < 512 {
        sector[idx] = (((idx * 13) ^ 0xA5) & 0xFF) as u8;
        idx += 1;
    }
    sector
}

pub(super) unsafe fn exec_cdb_ioctl(fd: u64, req: &mut VscsiExecCdbWire) -> bool {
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

