//! Wire descriptors, Darwin `x86_64` `SYSCALL` helpers, and `#![no_std]` panic handler for `bondipsecctl`.

use core::arch::asm;
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;

pub(super) const O_RDWR: u64 = 0x0002;
pub(super) const ERRNO_EACCES: u64 = 13;

pub(super) const BOND_MODE_LACP: u32 = 1;
pub(super) const BOND_OP_CREATE_LACP: u32 = 1;
pub(super) const BOND_OP_ADD_PORT: u32 = 2;
pub(super) const BOND_OP_HASH_SELECT: u32 = 3;
pub(super) const BOND_OP_DESTROY: u32 = 4;

pub(super) const SADB_WIRE_OP_ADD: u32 = 1;
pub(super) const SADB_WIRE_OP_DELETE: u32 = 2;
pub(super) const SADB_AALG_SHA256HMAC: u8 = 5;
pub(super) const SADB_EALG_AES_GCM16: u8 = 20;

pub(super) const IPSEC_IOC_BOND_CFG: u64 = 0xC010_5301;
pub(super) const IPSEC_IOC_SADB_SA: u64 = 0xC018_5302;
pub(super) const IPSEC_IOC_ESP_VERIFY_SEQ: u64 = 0xC010_5303;

pub(super) const TEST_ESP_SPI: u32 = 0x1001;
pub(super) const TEST_ESP_PAYLOAD_BYTES: u32 = 128;
pub(super) const TEST_ESP_KEY_TAG: u64 = 0xAEAD_2702_8023_0050;

pub(super) const CTL_KERN: i32 = 1;
pub(super) const KERN_BOND_IPSEC_ESP_SUMMARY_OID: i32 = 223;

pub(super) const DEV_IPSEC_CSTR: &[u8] = b"/dev/ipsec\0";

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct BondLacpCfgWire {
    pub(super) bond_unit: u32,
    pub(super) op: u32,
    pub(super) port_or_flow_hash: u32,
    pub(super) out_selected_port: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct IpsecSadbWire {
    pub(super) op: u32,
    pub(super) spi_be: u32,
    pub(super) dst_ipv4: [u8; 4],
    pub(super) ealg: u8,
    pub(super) aalg: u8,
    pub(super) replay_win: u16,
    pub(super) key_tag: u64,
}

pub(super) fn encode_esp_seq_wire(spi_be: u32, seq_no: u64, payload_bytes: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&spi_be.to_le_bytes());
    out[4..12].copy_from_slice(&seq_no.to_le_bytes());
    out[12..16].copy_from_slice(&payload_bytes.to_le_bytes());
    out
}

#[inline(always)]
pub(super) unsafe fn bsd_syscall6(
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

pub(super) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(super) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0usize;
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

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
