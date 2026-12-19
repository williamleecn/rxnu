//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;

pub(super) const O_RDWR: u64 = 0x0002;

pub(super) const VCRYPTO_IOC_GET_INFO: u64 = 0x4018_4B01;
pub(super) const VCRYPTO_IOC_CREATE_SESSION: u64 = 0xC030_4B02;
pub(super) const VCRYPTO_IOC_DESTROY_SESSION: u64 = 0x8008_4B03;
pub(super) const VCRYPTO_IOC_EXEC_OP: u64 = 0xC248_4B04;

pub(super) const VCRYPTO_ALGO_SHA256: u32 = 4;
pub(super) const VCRYPTO_ALGO_AES_256_CTR: u32 = 9;

pub(super) const VCRYPTO_OP_ENCRYPT: u32 = 0;
pub(super) const VCRYPTO_OP_DECRYPT: u32 = 1;
pub(super) const VCRYPTO_OP_DIGEST: u32 = 2;

pub(super) const KERN_VIRTIO_CRYPTO_SUMMARY_OID: i32 = 175;
pub(super) const EXPECTED_VTD_DOMAIN: u32 = 19;

pub(super) const SHA256_ABC_PREFIX4: [u8; 4] = [0xba, 0x78, 0x16, 0xbf];
pub(super) const TEST_PLAINTEXT: &[u8; 32] = b"RXNU-M94-VIRTIO-CRYPTO-VERIFIED!";
pub(super) const TEST_KEY: [u8; 32] = [
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
    0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
];
pub(super) const TEST_IV: [u8; 16] = [
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
];

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct VcryptoInfoWire {
    pub(super) hw_online: u32,
    pub(super) vtd_domain: u32,
    pub(super) services_mask: u32,
    pub(super) max_dataqueues: u32,
    pub(super) active_sessions: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct VcryptoSessionWire {
    pub(super) algo: u32,
    pub(super) key_len: u32,
    pub(super) key: [u8; 32],
    pub(super) out_session_id: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct VcryptoExecOpWire {
    pub(super) session_id: u64,
    pub(super) op: u32,
    pub(super) algo: u32,
    pub(super) data_len: u32,
    pub(super) out_len: u32,
    pub(super) iv: [u8; 16],
    pub(super) digest: [u8; 32],
    pub(super) input: [u8; 256],
    pub(super) output: [u8; 256],
}

impl VcryptoExecOpWire {
    pub(super) const fn zeroed() -> Self {
        Self {
            session_id: 0,
            op: 0,
            algo: 0,
            data_len: 0,
            out_len: 0,
            iv: [0u8; 16],
            digest: [0u8; 32],
            input: [0u8; 256],
            output: [0u8; 256],
        }
    }
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vcryptoctl_entry",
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

