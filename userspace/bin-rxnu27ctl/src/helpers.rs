//! Syscall wrappers, wire constants, and formatting helpers for `bin-rxnu27ctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const ERRNO_EACCES: u64 = 13;

pub(crate) const DEXT_DMA_DIR_READ: u32 = 1 << 0;
pub(crate) const DEXT_DMA_DIR_WRITE: u32 = 1 << 1;
pub(crate) const DEXT_DMA_EXEC_FORBIDDEN: u32 = 1 << 2;

pub(crate) const DEXT_USER_IOVA_BASE: u64 = 0x0000_0000_5000_0000;
pub(crate) const DEXT_RPC_TAG_PREFIX: u32 = 0xDE70_0000;

pub(crate) const DEXT_IOC_SERVER_CHECKIN: u64 = 0xC010_4B01;
pub(crate) const DEXT_IOC_PIN_DMA_IOVA: u64 = 0xC020_4B02;
pub(crate) const DEXT_IOC_EMIT_IOREPORT: u64 = 0xC018_4B03;
pub(crate) const DEXT_IOC_SERVER_TEARDOWN: u64 = 0x8004_4B04;

pub(crate) const DEXT_SERVER_CHECKIN_WIRE_LEN: usize = 16;
pub(crate) const DEXT_DMA_PIN_WIRE_LEN: usize = 32;
pub(crate) const DEXT_IOREPORT_WIRE_LEN: usize = 24;

pub(crate) const DEXT_TEST_BUNDLE_HASH: u32 = 0x2700_0140;
pub(crate) const DEXT_TEST_VTD_DOMAIN_HINT: u32 = 28;
pub(crate) const DEXT_DMA_WINDOW_SIZE: u64 = 16 * 1024;
pub(crate) const DEXT_WX_TEST_SIZE: u64 = 4096;
pub(crate) const DEXT_TEST_IOREPORT_CHANNEL: u32 = 1;
pub(crate) const DEXT_TEST_IOREPORT_DELTA: u64 = 4;

pub(crate) const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
pub(crate) const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
pub(crate) const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
pub(crate) const EXPECTED_COMMPAGE_VERSION: u16 = 14;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const CTL_HW: i32 = 6;
pub(crate) const HW_ACTIVECPU_OID: i32 = 25;
pub(crate) const KERN_DRIVERKIT_DEXT_V27_SUMMARY_OID: i32 = 221;

pub(crate) const EXPECTED_SMP_CPUS: i32 = 4;
pub(crate) const EXPECTED_MILESTONES: u64 = 140;
pub(crate) const EXPECTED_VTD_DOMAINS: u64 = 28;
pub(crate) const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

pub(crate) const DEV_DEXT_CSTR: &[u8] = b"/dev/dext\0";

#[repr(C, align(4096))]
pub(crate) struct PageAlignedDextDma(pub(crate) [u8; DEXT_DMA_WINDOW_SIZE as usize]);

pub(crate) static DEXT_DMA_BACKING: PageAlignedDextDma =
    PageAlignedDextDma([0u8; DEXT_DMA_WINDOW_SIZE as usize]);

pub(crate) fn encode_checkin_wire(bundle_hash: u32, vtd_domain_hint: u32) -> [u8; DEXT_SERVER_CHECKIN_WIRE_LEN] {
    let mut out = [0u8; DEXT_SERVER_CHECKIN_WIRE_LEN];
    out[0..4].copy_from_slice(&bundle_hash.to_le_bytes());
    out[4..8].copy_from_slice(&vtd_domain_hint.to_le_bytes());
    out
}

pub(crate) fn decode_checkin_out(raw: &[u8; DEXT_SERVER_CHECKIN_WIRE_LEN]) -> (u32, u32) {
    let server_id = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let rpc_tag = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    (server_id, rpc_tag)
}

pub(crate) fn encode_dma_pin_wire(
    server_id: u32,
    dma_flags: u32,
    uva: u64,
    size_bytes: u64,
) -> [u8; DEXT_DMA_PIN_WIRE_LEN] {
    let mut out = [0u8; DEXT_DMA_PIN_WIRE_LEN];
    out[0..4].copy_from_slice(&server_id.to_le_bytes());
    out[4..8].copy_from_slice(&dma_flags.to_le_bytes());
    out[8..16].copy_from_slice(&uva.to_le_bytes());
    out[16..24].copy_from_slice(&size_bytes.to_le_bytes());
    out
}

pub(crate) fn decode_dma_pin_iova(raw: &[u8; DEXT_DMA_PIN_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

pub(crate) fn encode_ioreport_wire(
    server_id: u32,
    channel_id: u32,
    delta_value: u64,
) -> [u8; DEXT_IOREPORT_WIRE_LEN] {
    let mut out = [0u8; DEXT_IOREPORT_WIRE_LEN];
    out[0..4].copy_from_slice(&server_id.to_le_bytes());
    out[4..8].copy_from_slice(&channel_id.to_le_bytes());
    out[8..16].copy_from_slice(&delta_value.to_le_bytes());
    out
}

pub(crate) fn decode_ioreport_total(raw: &[u8; DEXT_IOREPORT_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

#[inline(always)]
pub(crate) unsafe fn bsd_syscall6(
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

pub(crate) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(crate) fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
    let mut valid_len = reported_len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let mut nul_pos = 0usize;
    while nul_pos < valid_len {
        if buf[nul_pos] == 0 {
            return &buf[..nul_pos];
        }
        nul_pos += 1;
    }
    &buf[..valid_len]
}

pub(crate) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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
