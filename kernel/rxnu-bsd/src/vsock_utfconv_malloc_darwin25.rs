//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity definitions for:
//! - `bsd/sys/vsock.h` (+ `AF_VSOCK` from `bsd/sys/socket.h`)
//! - `bsd/sys/utfconv.h` (+ SFM table from `bsd/vfs/vfs_utfconv.c`)
//! - `bsd/sys/malloc.h` (`_MALLOC` flags and `XNU_KERNEL_PRIVATE` `M_*` type tags)
//! - `bsd/sys/disklabel.h` (+ `MAXPARTITIONS` from `bsd/{i386,arm}/disklabel.h`)

#![forbid(unsafe_code)]

use alloc::string::String;

// ============================================================================
// 1. bsd/sys/vsock.h — AF_VSOCK constants, ioctl, and sockaddr_vm codec
// ============================================================================

/// `AF_VSOCK` / `PF_VSOCK` from `bsd/sys/socket.h` line 440.
pub const AF_VSOCK: u8 = 40;
pub const PF_VSOCK: u8 = AF_VSOCK;

pub const VMADDR_CID_ANY: u32 = u32::MAX; // (-1U)
pub const VMADDR_CID_HYPERVISOR: u32 = 0;
pub const VMADDR_CID_RESERVED: u32 = 1;
pub const VMADDR_CID_HOST: u32 = 2;
pub const VMADDR_PORT_ANY: u32 = u32::MAX; // (-1U)

/// `_IOR('s', 209, uint32_t)` = `IOC_OUT | (4 << 16) | ('s' << 8) | 209`.
pub const IOCTL_VM_SOCKETS_GET_LOCAL_CID: u32 =
    0x4000_0000 | (4 << 16) | ((b's' as u32) << 8) | 209;

/// Exact packed `sizeof(struct sockaddr_vm)` in `xnu-12377.121.6/bsd/sys/vsock.h`.
pub const SOCKADDR_VM_DARWIN_SIZE: usize = 12;
/// 12-byte packed `struct sockaddr_vm` padded with 4 zero bytes to 16-byte `sockaddr`.
pub const SOCKADDR_VM_WIRE_SIZE: usize = 16;

/// Darwin `struct sockaddr_vm` LE wire representation.
///
/// NOTE: In XNU `xnu-12377.121.6/bsd/sys/vsock.h` (lines 49-55), `struct sockaddr_vm`
/// is `__attribute__((__packed__))` and has `sizeof == 12` (1 + 1 + 2 + 4 + 4).
/// `encode_12` / `decode_12` implement the exact 12-byte Darwin ABI layout, while
/// `encode_le` / `decode_le` implement the 16-byte zero-padded wire form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockaddrVmWire {
    pub svm_len: u8,
    pub svm_family: u8,
    pub svm_reserved1: u16,
    pub svm_port: u32,
    pub svm_cid: u32,
}

impl SockaddrVmWire {
    #[inline]
    pub const fn new(cid: u32, port: u32) -> Self {
        Self {
            svm_len: SOCKADDR_VM_DARWIN_SIZE as u8,
            svm_family: AF_VSOCK,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
        }
    }

    /// Encode exact 12-byte packed Darwin `struct sockaddr_vm` (little-endian).
    #[inline]
    pub fn encode_12(&self) -> [u8; SOCKADDR_VM_DARWIN_SIZE] {
        let mut buf = [0u8; SOCKADDR_VM_DARWIN_SIZE];
        buf[0] = self.svm_len;
        buf[1] = self.svm_family;
        buf[2..4].copy_from_slice(&self.svm_reserved1.to_le_bytes());
        buf[4..8].copy_from_slice(&self.svm_port.to_le_bytes());
        buf[8..12].copy_from_slice(&self.svm_cid.to_le_bytes());
        buf
    }

    /// Decode exact 12-byte packed Darwin `struct sockaddr_vm` (little-endian).
    #[inline]
    pub fn decode_12(buf: &[u8; SOCKADDR_VM_DARWIN_SIZE]) -> Self {
        Self {
            svm_len: buf[0],
            svm_family: buf[1],
            svm_reserved1: u16::from_le_bytes([buf[2], buf[3]]),
            svm_port: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            svm_cid: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
        }
    }

    /// Encode 16-byte wire form (12-byte `struct sockaddr_vm` + 4 trailing zero bytes).
    #[inline]
    pub fn encode_le(&self) -> [u8; SOCKADDR_VM_WIRE_SIZE] {
        let mut buf = [0u8; SOCKADDR_VM_WIRE_SIZE];
        let packed = self.encode_12();
        buf[..SOCKADDR_VM_DARWIN_SIZE].copy_from_slice(&packed);
        buf
    }

    /// Decode 16-byte wire form, returning `None` if trailing 4 pad bytes are non-zero.
    #[inline]
    pub fn decode_le(buf: &[u8; SOCKADDR_VM_WIRE_SIZE]) -> Option<Self> {
        if buf[12..16] != [0, 0, 0, 0] {
            return None;
        }
        let mut packed = [0u8; SOCKADDR_VM_DARWIN_SIZE];
        packed.copy_from_slice(&buf[..SOCKADDR_VM_DARWIN_SIZE]);
        Some(Self::decode_12(&packed))
    }
}

// ============================================================================
// 2. bsd/sys/utfconv.h + bsd/vfs/vfs_utfconv.c — UTF flags & SFM codec
// ============================================================================

pub const UTF_REVERSE_ENDIAN: u32 = 0x0001;
pub const UTF_NO_NULL_TERM: u32 = 0x0002;
pub const UTF_DECOMPOSED: u32 = 0x0004;
pub const UTF_PRECOMPOSED: u32 = 0x0008;
pub const UTF_ESCAPE_ILLEGAL: u32 = 0x0010;
pub const UTF_SFM_CONVERSIONS: u32 = 0x0020;

#[cfg(target_endian = "big")]
pub const UTF_BIG_ENDIAN: u32 = 0;
#[cfg(target_endian = "little")]
pub const UTF_BIG_ENDIAN: u32 = UTF_REVERSE_ENDIAN;

#[cfg(target_endian = "little")]
pub const UTF_LITTLE_ENDIAN: u32 = 0;
#[cfg(target_endian = "big")]
pub const UTF_LITTLE_ENDIAN: u32 = UTF_REVERSE_ENDIAN;

pub const SFM_PREFIX_MASK: u16 = 0xF000;
pub const MAX_SFM2MAC: u16 = 0x29;

/// Verbatim `sfm2mac[]` table from `xnu-12377.121.6/bsd/vfs/vfs_utfconv.c`.
const SFM2MAC: [u8; 0x2A] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, // 00 - 07
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, // 08 - 0F
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, // 10 - 17
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, // 18 - 1F
    0x22, 0x2a, 0x3a, 0x3c, 0x3e, 0x3f, 0x5c, 0x7c, // 20 - 27: " * : < > ? \ |
    0x20, 0x2e, // 28 - 29: trailing ' ' and '.'
];

/// Verbatim `mac2sfm[]` table (ASCII `0x20..=0x7F`) from `vfs_utfconv.c`.
const MAC2SFM: [u8; 0x60] = [
    0x20, 0x21, 0x20, 0x23, 0x24, 0x25, 0x26, 0x27, // 20 - 27
    0x28, 0x29, 0x21, 0x2b, 0x2c, 0x2d, 0x2e, 0x22, // 28 - 2f
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, // 30 - 37
    0x38, 0x39, 0x22, 0x3b, 0x23, 0x3d, 0x24, 0x25, // 38 - 3f
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, // 40 - 47
    0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, // 48 - 4f
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, // 50 - 57
    0x58, 0x59, 0x5a, 0x5b, 0x26, 0x5d, 0x5e, 0x5f, // 58 - 5f
    0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, // 60 - 67
    0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, // 68 - 6f
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, // 70 - 77
    0x78, 0x79, 0x7a, 0x7b, 0x27, 0x7d, 0x7e, 0x7f, // 78 - 7f
];

/// Map a single UCS-2/BMP code unit to its SFM private-use equivalent if illegal
/// in NTFS/SMB filenames (`xnu-12377.121.6/bsd/vfs/vfs_utfconv.c` `ucs_to_sfm`).
#[inline]
pub const fn ucs_to_sfm(ucs_ch: u16, last_char: bool) -> u16 {
    if last_char {
        if ucs_ch == 0x20 {
            return 0xF028;
        } else if ucs_ch == 0x2E {
            return 0xF029;
        }
    }
    if ucs_ch >= 0x01 && ucs_ch <= 0x1F {
        return ucs_ch | SFM_PREFIX_MASK;
    }
    if ucs_ch >= 0x20 && ucs_ch <= 0x7F {
        let lsb = MAC2SFM[(ucs_ch - 0x20) as usize] as u16;
        if lsb != ucs_ch {
            return SFM_PREFIX_MASK | lsb;
        }
    }
    ucs_ch
}

/// Decode a single SFM private-use code unit back to its Mac/POSIX character
/// (`xnu-12377.121.6/bsd/vfs/vfs_utfconv.c` `sfm_to_ucs`).
#[inline]
pub const fn sfm_to_ucs(ucs_ch: u16) -> u16 {
    if (ucs_ch & 0xFFC0) == SFM_PREFIX_MASK && (ucs_ch & 0x003F) <= MAX_SFM2MAC {
        return SFM2MAC[(ucs_ch & 0x003F) as usize] as u16;
    }
    ucs_ch
}

/// Encode a filename string using Apple `UTF_SFM_CONVERSIONS` semantics.
pub fn sfm_encode_filename(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut it = input.chars().peekable();
    while let Some(ch) = it.next() {
        let is_last = it.peek().is_none();
        let code = ch as u32;
        if code <= 0x7F {
            let mapped = ucs_to_sfm(code as u16, is_last);
            if let Some(mc) = char::from_u32(mapped as u32) {
                out.push(mc);
                continue;
            }
        }
        out.push(ch);
    }
    out
}

/// Decode an SFM-encoded filename string back to Mac/POSIX characters.
pub fn sfm_decode_filename(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if code <= 0xFFFF {
            let mapped = sfm_to_ucs(code as u16);
            if let Some(mc) = char::from_u32(mapped as u32) {
                out.push(mc);
                continue;
            }
        }
        out.push(ch);
    }
    out
}

/// Estimate the number of UTF-16 code units required to represent a valid UTF-8 string.
#[inline]
pub fn utf8_to_utf16_len(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

// ============================================================================
// 3. bsd/sys/malloc.h — Kernel `_MALLOC` flags and `XNU_KERNEL_PRIVATE` types
// ============================================================================

pub const M_WAITOK: u32 = 0x0000;
pub const M_NOWAIT: u32 = 0x0001;
pub const M_ZERO: u32 = 0x0004;
pub const M_NULL: u32 = 0x0008;

// Note: Darwin 25 `bsd/sys/malloc.h` defines only the 36 active `M_*` tags below
// under `XNU_KERNEL_PRIVATE`; legacy `M_FREE`/`M_LAST` are no longer defined.
pub const M_PCB: u32 = 4;
pub const M_RTABLE: u32 = 5;
pub const M_IFADDR: u32 = 9;
pub const M_SONAME: u32 = 11;
pub const M_PGRP: u32 = 17;
pub const M_FHANDLE: u32 = 21;
pub const M_VNODE: u32 = 25;
pub const M_CACHE: u32 = 26;
pub const M_DQUOT: u32 = 27;
pub const M_PROC_UUID_POLICY: u32 = 28;
pub const M_SHM: u32 = 29;
pub const M_LOCKF: u32 = 40;
pub const M_PROC: u32 = 41;
pub const M_NETADDR: u32 = 49;
pub const M_NFSSVC: u32 = 50;
pub const M_NFSD: u32 = 52;
pub const M_IPMOPTS: u32 = 53;
pub const M_TTYS: u32 = 65;
pub const M_OFILETABL: u32 = 73;
pub const M_TEMP: u32 = 80;
pub const M_SECA: u32 = 81;
pub const M_UDFNODE: u32 = 84;
pub const M_UDFMNT: u32 = 85;
pub const M_KQUEUE: u32 = 94;
pub const M_KAUTH: u32 = 100;
pub const M_SBUF: u32 = 105;
pub const M_SELECT: u32 = 107;
pub const M_IP6MOPTS: u32 = 113;
pub const M_IP6CGA: u32 = 117;
pub const M_NECP: u32 = 118;
pub const M_FD_VN_DATA: u32 = 122;
pub const M_FD_DIRBUF: u32 = 123;
pub const M_EVENTHANDLER: u32 = 125;
pub const M_LLTABLE: u32 = 126;
pub const M_CFIL: u32 = 128;
pub const M_TRACKER: u32 = 129;

/// Return the canonical Darwin 25 `M_*` tag name for known `XNU_KERNEL_PRIVATE` types.
pub const fn malloc_type_name(tag: u32) -> Option<&'static str> {
    match tag {
        M_PCB => Some("M_PCB"),
        M_RTABLE => Some("M_RTABLE"),
        M_IFADDR => Some("M_IFADDR"),
        M_SONAME => Some("M_SONAME"),
        M_PGRP => Some("M_PGRP"),
        M_FHANDLE => Some("M_FHANDLE"),
        M_VNODE => Some("M_VNODE"),
        M_CACHE => Some("M_CACHE"),
        M_DQUOT => Some("M_DQUOT"),
        M_PROC_UUID_POLICY => Some("M_PROC_UUID_POLICY"),
        M_SHM => Some("M_SHM"),
        M_LOCKF => Some("M_LOCKF"),
        M_PROC => Some("M_PROC"),
        M_NETADDR => Some("M_NETADDR"),
        M_NFSSVC => Some("M_NFSSVC"),
        M_NFSD => Some("M_NFSD"),
        M_IPMOPTS => Some("M_IPMOPTS"),
        M_TTYS => Some("M_TTYS"),
        M_OFILETABL => Some("M_OFILETABL"),
        M_TEMP => Some("M_TEMP"),
        M_SECA => Some("M_SECA"),
        M_UDFNODE => Some("M_UDFNODE"),
        M_UDFMNT => Some("M_UDFMNT"),
        M_KQUEUE => Some("M_KQUEUE"),
        M_KAUTH => Some("M_KAUTH"),
        M_SBUF => Some("M_SBUF"),
        M_SELECT => Some("M_SELECT"),
        M_IP6MOPTS => Some("M_IP6MOPTS"),
        M_IP6CGA => Some("M_IP6CGA"),
        M_NECP => Some("M_NECP"),
        M_FD_VN_DATA => Some("M_FD_VN_DATA"),
        M_FD_DIRBUF => Some("M_FD_DIRBUF"),
        M_EVENTHANDLER => Some("M_EVENTHANDLER"),
        M_LLTABLE => Some("M_LLTABLE"),
        M_CFIL => Some("M_CFIL"),
        M_TRACKER => Some("M_TRACKER"),
        _ => None,
    }
}

// ============================================================================
// 4. bsd/sys/disklabel.h — BSD disklabel magic, drive/FS types, and checksum
// ============================================================================

pub const DISKMAGIC: u32 = 0x8256_4557;
/// `MAXPARTITIONS` in both `bsd/i386/disklabel.h` and `bsd/arm/disklabel.h`.
pub const MAXPARTITIONS: usize = 8;
pub const MAXMAXPARTITIONS: usize = 22;
pub const NDDATA: usize = 5;
pub const NSPARE: usize = 5;

// Drive types (`d_type`) verbatim from `bsd/sys/disklabel.h` (note: 9 is unassigned).
pub const DTYPE_SMD: u16 = 1;
pub const DTYPE_MSCP: u16 = 2;
pub const DTYPE_DEC: u16 = 3;
pub const DTYPE_SCSI: u16 = 4;
pub const DTYPE_ESDI: u16 = 5;
pub const DTYPE_ST506: u16 = 6;
pub const DTYPE_HPIB: u16 = 7;
pub const DTYPE_HPFL: u16 = 8;
pub const DTYPE_FLOPPY: u16 = 10;

// Filesystem types (`p_fstype`) verbatim from `bsd/sys/disklabel.h`.
pub const FS_UNUSED: u8 = 0;
pub const FS_SWAP: u8 = 1;
pub const FS_V6: u8 = 2;
pub const FS_V7: u8 = 3;
pub const FS_SYSV: u8 = 4;
pub const FS_V71K: u8 = 5;
pub const FS_V8: u8 = 6;
pub const FS_BSDFFS: u8 = 7;
pub const FS_MSDOS: u8 = 8;
pub const FS_BSDLFS: u8 = 9;
pub const FS_OTHER: u8 = 10;
pub const FS_HPFS: u8 = 11;
pub const FS_ISO9660: u8 = 12;
pub const FS_BOOT: u8 = 13;
pub const FS_ADOS: u8 = 14;
pub const FS_HFS: u8 = 15;

// Shared drive flags (`d_flags`) from `bsd/sys/disklabel.h`.
pub const D_REMOVABLE: u32 = 0x01;
pub const D_ECC: u32 = 0x02;
pub const D_BADSECT: u32 = 0x04;
pub const D_RAMDISK: u32 = 0x08;
pub const D_CHAIN: u32 = 0x10;
pub const D_SSE: u32 = 0x01;

/// Pure BSD 16-bit XOR disklabel checksum helper (`dkcksum`).
#[inline]
pub fn bsd_dkcksum(words: &[u16]) -> u16 {
    let mut sum: u16 = 0;
    for &w in words {
        sum ^= w;
    }
    sum
}
