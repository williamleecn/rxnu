#![forbid(unsafe_code)]

//! Apple APFS Signed System Volume (`SSV`) Integrity Metadata (`integrity_meta_phys_t`),
//! Sealed File-Extent Tree (`fext_tree_key_t`, `fext_tree_val_t`), and pure-Rust FIPS 180-4
//! SHA-256 Merkle Seal Verifier.

use alloc::vec::Vec;

use crate::btree_pack::fletcher64_apfs;
pub use crate::consts::{
    APFS_SEAL_BROKEN, FEXT_CRYPTO_ID_IS_TWEAK, FILE_EXTENT_LEN_MASK, INTEGRITY_META_VERSION_1,
    INTEGRITY_META_VERSION_2,
};

/// Raw object type for SSV Integrity Metadata (`OBJECT_TYPE_INTEGRITY_META = 0x21`).
pub const OBJECT_TYPE_INTEGRITY_META: u32 = 0x0000_0021;

/// Raw object type for Sealed File-Extent Tree (`OBJECT_TYPE_FEXT_TREE = 0x22`).
pub const OBJECT_TYPE_FEXT_TREE: u32 = 0x0000_0022;

/// Fixed header size of `integrity_meta_phys_t` before `root_hash` (`64` bytes LE).
pub const INTEGRITY_META_HDR_SIZE: usize = 64;

/// Wire size of `fext_tree_key_t` (`16` bytes LE).
pub const FEXT_TREE_KEY_WIRE_SIZE: usize = 16;

/// Wire size of `fext_tree_val_t` (`16` bytes LE).
pub const FEXT_TREE_VAL_WIRE_SIZE: usize = 16;

/// Bit shift for flags inside `fext_tree_val_t.len_and_flags`.
pub const FEXT_FLAGS_SHIFT: u32 = 56;

/// Errors returned by APFS SSV integrity metadata and `fext_tree` codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegritySpecError {
    Truncated,
    BadChecksum,
    InvalidVersion,
    InvalidHashType,
    InvalidHashLength,
    InvalidHashOffset,
}

/// Hash algorithms defined for APFS SSV `integrity_meta_phys_t.im_hash_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ApfsHashType {
    Invalid = 0,
    Sha256 = 1,
    Sha512_256 = 2,
    Sha384 = 3,
    Sha512 = 4,
}

impl ApfsHashType {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Sha256,
            2 => Self::Sha512_256,
            3 => Self::Sha384,
            4 => Self::Sha512,
            _ => Self::Invalid,
        }
    }

    pub const fn digest_len(self) -> Option<usize> {
        match self {
            Self::Invalid => None,
            Self::Sha256 => Some(32),
            Self::Sha512_256 => Some(32),
            Self::Sha384 => Some(48),
            Self::Sha512 => Some(64),
        }
    }
}

#[inline]
fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn rd_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off], buf[off + 1], buf[off + 2], buf[off + 3], buf[off + 4], buf[off + 5], buf[off + 6],
        buf[off + 7],
    ])
}

/// On-disk `integrity_meta_phys_t` (64-byte header + root hash bytes at `im_root_hash_offset`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityMetaPhysWire {
    pub o_oid: u64,
    pub o_xid: u64,
    pub o_type: u32,
    pub o_subtype: u32,
    pub im_version: u32,
    pub im_flags: u32,
    pub im_hash_type: ApfsHashType,
    pub im_root_hash_offset: u32,
    pub im_broken_xid: u64,
    pub im_reserved: [u8; 8],
    pub root_hash: Vec<u8>,
}

impl IntegrityMetaPhysWire {
    /// Encodes and signs with APFS Fletcher-64 checksum over `[8..]`.
    pub fn encode_signed_le(&self) -> Result<Vec<u8>, IntegritySpecError> {
        if self.im_version != INTEGRITY_META_VERSION_1
            && self.im_version != INTEGRITY_META_VERSION_2
        {
            return Err(IntegritySpecError::InvalidVersion);
        }
        let expected_len = self
            .im_hash_type
            .digest_len()
            .ok_or(IntegritySpecError::InvalidHashType)?;
        if self.root_hash.len() != expected_len {
            return Err(IntegritySpecError::InvalidHashLength);
        }
        let hash_off = self.im_root_hash_offset as usize;
        if hash_off < INTEGRITY_META_HDR_SIZE {
            return Err(IntegritySpecError::InvalidHashOffset);
        }
        let total = hash_off
            .checked_add(expected_len)
            .ok_or(IntegritySpecError::InvalidHashOffset)?;
        let mut out = Vec::with_capacity(total);
        out.resize(total, 0);
        out[8..16].copy_from_slice(&self.o_oid.to_le_bytes());
        out[16..24].copy_from_slice(&self.o_xid.to_le_bytes());
        out[24..28].copy_from_slice(&self.o_type.to_le_bytes());
        out[28..32].copy_from_slice(&self.o_subtype.to_le_bytes());
        out[32..36].copy_from_slice(&self.im_version.to_le_bytes());
        out[36..40].copy_from_slice(&self.im_flags.to_le_bytes());
        out[40..44].copy_from_slice(&(self.im_hash_type as u32).to_le_bytes());
        out[44..48].copy_from_slice(&self.im_root_hash_offset.to_le_bytes());
        out[48..56].copy_from_slice(&self.im_broken_xid.to_le_bytes());
        out[56..64].copy_from_slice(&self.im_reserved);
        out[hash_off..total].copy_from_slice(&self.root_hash);
        let cksum = fletcher64_apfs(&out[8..]);
        out[0..8].copy_from_slice(&cksum.to_le_bytes());
        Ok(out)
    }

    /// Decodes `integrity_meta_phys_t`, verifying Fletcher-64, version, hash type, and digest length.
    pub fn decode_verified_le(buf: &[u8]) -> Result<Self, IntegritySpecError> {
        if buf.len() < INTEGRITY_META_HDR_SIZE {
            return Err(IntegritySpecError::Truncated);
        }
        if rd_u64_le(buf, 0) != fletcher64_apfs(&buf[8..]) {
            return Err(IntegritySpecError::BadChecksum);
        }
        let im_version = rd_u32_le(buf, 32);
        if im_version != INTEGRITY_META_VERSION_1 && im_version != INTEGRITY_META_VERSION_2 {
            return Err(IntegritySpecError::InvalidVersion);
        }
        let im_hash_type = ApfsHashType::from_u32(rd_u32_le(buf, 40));
        let digest_len = im_hash_type
            .digest_len()
            .ok_or(IntegritySpecError::InvalidHashType)?;
        let im_root_hash_offset = rd_u32_le(buf, 44);
        let hash_off = im_root_hash_offset as usize;
        if hash_off < INTEGRITY_META_HDR_SIZE {
            return Err(IntegritySpecError::InvalidHashOffset);
        }
        let hash_end = hash_off
            .checked_add(digest_len)
            .ok_or(IntegritySpecError::InvalidHashOffset)?;
        if buf.len() < hash_end {
            return Err(IntegritySpecError::Truncated);
        }
        let mut im_reserved = [0u8; 8];
        im_reserved.copy_from_slice(&buf[56..64]);
        Ok(Self {
            o_oid: rd_u64_le(buf, 8),
            o_xid: rd_u64_le(buf, 16),
            o_type: rd_u32_le(buf, 24),
            o_subtype: rd_u32_le(buf, 28),
            im_version,
            im_flags: rd_u32_le(buf, 36),
            im_hash_type,
            im_root_hash_offset,
            im_broken_xid: rd_u64_le(buf, 48),
            im_reserved,
            root_hash: buf[hash_off..hash_end].to_vec(),
        })
    }
}

/// On-disk `fext_tree_key_t` (16 bytes LE: raw `private_id`, `logical_addr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FextTreeKeyWire {
    pub private_id: u64,
    pub logical_addr: u64,
}

impl FextTreeKeyWire {
    pub fn encode_le(&self) -> [u8; FEXT_TREE_KEY_WIRE_SIZE] {
        let mut out = [0u8; FEXT_TREE_KEY_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.private_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.logical_addr.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, IntegritySpecError> {
        if buf.len() < FEXT_TREE_KEY_WIRE_SIZE {
            return Err(IntegritySpecError::Truncated);
        }
        Ok(Self {
            private_id: rd_u64_le(buf, 0),
            logical_addr: rd_u64_le(buf, 8),
        })
    }
}

/// On-disk `fext_tree_val_t` (16 bytes LE: `len_and_flags`, `phys_block_num`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FextTreeValWire {
    pub len_and_flags: u64,
    pub phys_block_num: u64,
}

impl FextTreeValWire {
    pub fn encode_le(&self) -> [u8; FEXT_TREE_VAL_WIRE_SIZE] {
        let mut out = [0u8; FEXT_TREE_VAL_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.len_and_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.phys_block_num.to_le_bytes());
        out
    }

    pub fn decode_le(buf: &[u8]) -> Result<Self, IntegritySpecError> {
        if buf.len() < FEXT_TREE_VAL_WIRE_SIZE {
            return Err(IntegritySpecError::Truncated);
        }
        Ok(Self {
            len_and_flags: rd_u64_le(buf, 0),
            phys_block_num: rd_u64_le(buf, 8),
        })
    }

    #[inline]
    pub const fn byte_len(&self) -> u64 {
        self.len_and_flags & FILE_EXTENT_LEN_MASK
    }

    #[inline]
    pub const fn flags(&self) -> u8 {
        (self.len_and_flags >> FEXT_FLAGS_SHIFT) as u8
    }

    #[inline]
    pub const fn is_crypto_id_tweak(&self) -> bool {
        (self.flags() as u64 & FEXT_CRYPTO_ID_IS_TWEAK) != 0
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Pure-Rust `#![no_std]` FIPS 180-4 SHA-256 digest.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes a binary SHA-256 Merkle root over `leaf_hashes`, duplicating any odd trailing node.
pub fn compute_ssv_merkle_root_sha256(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    if leaf_hashes.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = leaf_hashes.to_vec();
    let mut pair = [0u8; 64];
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            pair[..32].copy_from_slice(&chunk[0]);
            pair[32..].copy_from_slice(if chunk.len() == 2 { &chunk[1] } else { &chunk[0] });
            next.push(sha256_digest(&pair));
        }
        level = next;
    }
    level[0]
}

/// Verifies `leaf_hashes` against an SSV `IntegrityMetaPhysWire` seal.
pub fn verify_ssv_seal_against_meta(meta: &IntegrityMetaPhysWire, leaf_hashes: &[[u8; 32]]) -> bool {
    if (meta.im_flags & APFS_SEAL_BROKEN) != 0
        || meta.im_hash_type != ApfsHashType::Sha256
        || meta.root_hash.len() != 32
    {
        return false;
    }
    compute_ssv_merkle_root_sha256(leaf_hashes).as_slice() == meta.root_hash.as_slice()
}
