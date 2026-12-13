#![forbid(unsafe_code)]

//! Stage M158 (`v30.3.0`) of Phase XXXII — Pure-RAM Mach `VM Compressor` (`/dev/vmcomp`),
//! `WKdm` 16-Word Dictionary 4 KiB Lossless Page Codec, `O(1)` Zero-Page Short-Circuit,
//! `c_seg` Compressed Slot Pool, `sysctl kern.vm_compressor_wkdm_summary` (`[1, 239]`),
//! and Fixed-Size Little-Endian `/dev/vmcomp` `ioctl` Wire Codecs.

/// VFS character device path for the pure-RAM Mach `VM Compressor` (`/dev/vmcomp`).
pub const DEV_VMCOMP_PATH: &str = "/dev/vmcomp";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.vm_compressor_wkdm_summary` (`[1, 239]`).
pub const KERN_VM_COMPRESSOR_WKDM_SUMMARY_OID: i32 = 239;

/// Alias for `KERN_VM_COMPRESSOR_WKDM_SUMMARY_OID` (`239`).
pub const CTL_KERN_VM_COMPRESSOR_WKDM_SUMMARY: i32 = KERN_VM_COMPRESSOR_WKDM_SUMMARY_OID;

/// Mach x86_64 4 KiB virtual memory page size in bytes (`4096`).
pub const WKDM_PAGE_BYTES: usize = 4096;

/// Number of 32-bit little-endian words in a 4 KiB Mach VM page (`1024`).
pub const WKDM_PAGE_WORDS: usize = 1024;

/// Number of 32-bit entries in the `WKdm` dictionary (`16`).
pub const WKDM_DICT_WORDS: usize = 16;

/// Packed 2-bit word tag header size in bytes (`1024` words * `2` bits / `8` = `256` bytes).
pub const WKDM_TAG_HEADER_BYTES: usize = WKDM_PAGE_WORDS / 4;

/// Number of low-order offset bits in a `WKdm` partial-word dictionary match (`10` bits).
pub const WKDM_LOW_BITS: u32 = 10;

/// Bitmask for the low 10 bits of a 32-bit `WKdm` word (`0x0000_03FF`).
pub const WKDM_LOW_MASK: u32 = (1u32 << WKDM_LOW_BITS) - 1;

/// Bitmask for the high 22 prefix bits of a 32-bit `WKdm` word (`0xFFFF_FC00`).
pub const WKDM_HIGH_MASK: u32 = !WKDM_LOW_MASK;

/// `WKdm` 2-bit word tag `0`: exact `0x0000_0000` zero word (`0` extra payload bytes).
pub const WKDM_WORD_TAG_ZERO: u8 = 0;

/// `WKdm` 2-bit word tag `1`: exact 32-bit dictionary hit (`[1B dict_idx]`).
pub const WKDM_WORD_TAG_EXACT: u8 = 1;

/// `WKdm` 2-bit word tag `2`: high-22-bit prefix dictionary match (`[1B dict_idx, 2B low10]`).
pub const WKDM_WORD_TAG_PARTIAL: u8 = 2;

/// `WKdm` 2-bit word tag `3`: uncompressed 32-bit literal word (`[4B word]`).
pub const WKDM_WORD_TAG_LITERAL: u8 = 3;

/// `c_seg` slot tag `1`: `O(1)` zero-byte short-circuited all-zero 4 KiB page.
pub const C_SLOT_TAG_ZERO_PAGE: u8 = 1;

/// `c_seg` slot tag `2`: `WKdm` 16-word dictionary-compressed 4 KiB page (`< 4096` bytes).
pub const C_SLOT_TAG_WKDM_DICT: u8 = 2;

/// `c_seg` slot tag `3`: raw uncompressed 4096-byte fallback slot for high-entropy pages.
pub const C_SLOT_TAG_RAW_FALLBACK: u8 = 3;

/// `WkdmCompressWire::synth_mode` (`1`) when `page_va == 0`: synthesize an all-zero 4 KiB page.
pub const VMCOMP_SYNTH_ZERO: u32 = 1;

/// `WkdmCompressWire::synth_mode` (`2`) when `page_va == 0`: synthesize a deterministic
/// dictionary-compressible 4 KiB page seeded by `pattern_seed`.
pub const VMCOMP_SYNTH_DICT_PATTERN: u32 = 2;

/// Fixed byte length for `WkdmCompressWire` (`32` bytes).
pub const WKDM_COMPRESS_WIRE_LEN: usize = 32;

/// Fixed byte length for `WkdmDecompressWire` (`16` bytes).
pub const WKDM_DECOMPRESS_WIRE_LEN: usize = 16;

/// Darwin `ioctl` `_IOWR('W', 1, WkdmCompressWire)` (`32` bytes): compress a 4 KiB VM page.
pub const VMCOMP_IOC_COMPRESS_PAGE: u64 = 0xC020_5701;

/// Darwin `ioctl` `_IOWR('W', 2, WkdmDecompressWire)` (`16` bytes): decompress & verify a `c_seg` slot.
pub const VMCOMP_IOC_DECOMPRESS_VERIFY: u64 = 0xC010_5702;

/// Computes the deterministic 32-bit FNV-1a checksum over a 4 KiB (`4096`-byte) VM page.
#[inline]
pub const fn fnv1a_page_checksum32(page: &[u8; 4096]) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    let mut i: usize = 0;
    while i < WKDM_PAGE_BYTES {
        hash ^= page[i] as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        i += 1;
    }
    hash
}

/// Synthesizes a deterministic 4 KiB (`1024`-word) dictionary-compressible test page from
/// `pattern_seed`, exercising zero words, exact 32-bit dictionary hits, high-22-bit partial
/// matches, and dictionary-populating literals.
pub const fn synthesize_wkdm_dict_page(pattern_seed: u32) -> [u8; WKDM_PAGE_BYTES] {
    let seed = if pattern_seed == 0 {
        0x574B_444D
    } else {
        pattern_seed
    };
    let mut bases = [0u32; 8];
    let mut b: usize = 0;
    while b < 8 {
        let mixed = seed
            .wrapping_add((b as u32).wrapping_mul(0x9E37_79B9))
            .rotate_left(((b * 3) + 5) as u32);
        let high = (mixed & WKDM_HIGH_MASK) | (((b as u32) + 1) << 12);
        bases[b] = high | (((b as u32) * 17 + 3) & WKDM_LOW_MASK);
        b += 1;
    }

    let mut page = [0u8; WKDM_PAGE_BYTES];
    let mut w: usize = 0;
    while w < WKDM_PAGE_WORDS {
        let base = bases[w & 7];
        let word: u32 = match w & 3 {
            0 => 0,
            1 => base,
            2 => (base & WKDM_HIGH_MASK) | (((w as u32) * 7) & WKDM_LOW_MASK),
            _ => base,
        };
        let le = word.to_le_bytes();
        let off = w * 4;
        page[off] = le[0];
        page[off + 1] = le[1];
        page[off + 2] = le[2];
        page[off + 3] = le[3];
        w += 1;
    }
    page
}

/// 32-byte wire payload for `VMCOMP_IOC_COMPRESS_PAGE` (`0xC020_5701`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WkdmCompressWire {
    /// User virtual address of a 4096-byte page (`0` = synthesize from `synth_mode` & `pattern_seed`).
    pub page_va: u64,
    /// Deterministic 32-bit pattern seed used when `page_va == 0` and `synth_mode == VMCOMP_SYNTH_DICT_PATTERN`.
    pub pattern_seed: u32,
    /// Page synthesis selector when `page_va == 0` (`1` = zero page, `2` = dictionary pattern).
    pub synth_mode: u32,
    /// Allocated monotonic `c_seg` compressed slot identifier (`>= 1`).
    pub out_slot_id: u32,
    /// Compressed byte count stored in the `c_seg` RAM pool (`0` for zero-page short-circuit).
    pub out_compressed_bytes: u32,
    /// `c_seg` slot codec tag (`1` = zero page, `2` = WKdm dictionary stream, `3` = raw fallback).
    pub out_tag: u32,
    /// 32-bit FNV-1a checksum of the uncompressed 4096-byte input page.
    pub out_checksum32: u32,
}

impl WkdmCompressWire {
    pub const SIZE: usize = WKDM_COMPRESS_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            page_va: 0,
            pattern_seed: 0,
            synth_mode: 0,
            out_slot_id: 0,
            out_compressed_bytes: 0,
            out_tag: 0,
            out_checksum32: 0,
        }
    }

    #[inline]
    pub const fn new(page_va: u64, pattern_seed: u32, synth_mode: u32) -> Self {
        Self {
            page_va,
            pattern_seed,
            synth_mode,
            out_slot_id: 0,
            out_compressed_bytes: 0,
            out_tag: 0,
            out_checksum32: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; WKDM_COMPRESS_WIRE_LEN] {
        let mut out = [0u8; WKDM_COMPRESS_WIRE_LEN];
        out[0..8].copy_from_slice(&self.page_va.to_le_bytes());
        out[8..12].copy_from_slice(&self.pattern_seed.to_le_bytes());
        out[12..16].copy_from_slice(&self.synth_mode.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_slot_id.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_compressed_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_tag.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_checksum32.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < WKDM_COMPRESS_WIRE_LEN {
            return None;
        }
        Some(Self {
            page_va: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            pattern_seed: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            synth_mode: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_slot_id: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_compressed_bytes: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_tag: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_checksum32: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}

/// 16-byte wire payload for `VMCOMP_IOC_DECOMPRESS_VERIFY` (`0xC010_5702`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WkdmDecompressWire {
    /// Target `c_seg` compressed slot identifier (`>= 1`).
    pub slot_id: u32,
    /// Non-zero (`1`) to release the slot and reclaim its `compressed_pool_bytes` after verification.
    pub release_slot: u32,
    /// Restored uncompressed page byte length (`4096` on success).
    pub out_restored_bytes: u32,
    /// Verified 32-bit FNV-1a checksum of the reconstructed 4096-byte page.
    pub out_checksum32: u32,
}

impl WkdmDecompressWire {
    pub const SIZE: usize = WKDM_DECOMPRESS_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            slot_id: 0,
            release_slot: 0,
            out_restored_bytes: 0,
            out_checksum32: 0,
        }
    }

    #[inline]
    pub const fn new(slot_id: u32, release_slot: u32) -> Self {
        Self {
            slot_id,
            release_slot,
            out_restored_bytes: 0,
            out_checksum32: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; WKDM_DECOMPRESS_WIRE_LEN] {
        let mut out = [0u8; WKDM_DECOMPRESS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.slot_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.release_slot.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_restored_bytes.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_checksum32.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < WKDM_DECOMPRESS_WIRE_LEN {
            return None;
        }
        Some(Self {
            slot_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            release_slot: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_restored_bytes: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_checksum32: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}
