#![forbid(unsafe_code)]

//! Apple `LC_CODE_SIGNATURE` (`CS_SuperBlob` / `CS_CodeDirectory` `v0x20100..=v0x20600` /
//! DER Entitlements) verifier, ad-hoc builder, and 20-byte `CDHash` calculator.
//!
//! Grounded verbatim in `xnu-12377.121.6/osfmk/kern/cs_blobs.h`.

use alloc::vec::Vec;

pub const CSMAGIC_REQUIREMENT: u32 = 0xFADE_0C00;
pub const CSMAGIC_REQUIREMENTS: u32 = 0xFADE_0C01;
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
pub const CSMAGIC_DETACHED_SIGNATURE: u32 = 0xFADE_0CC1;
pub const CSMAGIC_BLOBWRAPPER: u32 = 0xFADE_0B01;
pub const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xFADE_7171;
pub const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xFADE_7172;

pub const CSSLOT_CODEDIRECTORY: u32 = 0;
pub const CSSLOT_INFOSLOT: u32 = 1;
pub const CSSLOT_REQUIREMENTS: u32 = 2;
pub const CSSLOT_RESOURCEDIR: u32 = 3;
pub const CSSLOT_APPLICATION: u32 = 4;
pub const CSSLOT_ENTITLEMENTS: u32 = 5;
pub const CSSLOT_DER_ENTITLEMENTS: u32 = 7;
pub const CSSLOT_ALTERNATE_CODEDIRECTORIES: u32 = 0x1000;
pub const CSSLOT_SIGNATURESLOT: u32 = 0x1_0000;

pub const CS_SUPPORTSSCATTER: u32 = 0x20100;
pub const CS_SUPPORTSTEAMID: u32 = 0x20200;
pub const CS_SUPPORTSCODELIMIT64: u32 = 0x20300;
pub const CS_SUPPORTSEXECSEG: u32 = 0x20400;
pub const CS_SUPPORTSRUNTIME: u32 = 0x20500;
pub const CS_SUPPORTSLINKAGE: u32 = 0x20600;

pub const CS_HASHTYPE_SHA1: u8 = 1;
pub const CS_HASHTYPE_SHA256: u8 = 2;
pub const CS_HASHTYPE_SHA256_TRUNCATED: u8 = 3;
pub const CS_HASHTYPE_SHA384: u8 = 4;

pub const CS_ADHOC: u32 = 0x0000_0002;
pub const CS_SHA256_LEN: usize = 32;
pub const CS_CDHASH_LEN: usize = 20;
pub const CS_DEFAULT_PAGE_LOG2: u8 = 12; // 4096 bytes

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeSigError {
    BufferTooShort,
    InvalidMagic,
    InvalidLength,
    InvalidVersion,
    SlotOutOfBounds,
    MissingCodeDirectory,
    UnsupportedHashType,
    CodeSlotMismatch,
}

#[inline]
fn read_be_u32(buf: &[u8], off: usize) -> Result<u32, CodeSigError> {
    let end = off.checked_add(4).ok_or(CodeSigError::BufferTooShort)?;
    let s = buf.get(off..end).ok_or(CodeSigError::BufferTooShort)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_be_u64(buf: &[u8], off: usize) -> Result<u64, CodeSigError> {
    let end = off.checked_add(8).ok_or(CodeSigError::BufferTooShort)?;
    let s = buf.get(off..end).ok_or(CodeSigError::BufferTooShort)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Zero-copy view over a big-endian Apple `CS_SuperBlob`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsSuperBlobView<'a> {
    blob: &'a [u8],
    pub magic: u32,
    pub length: u32,
    pub count: u32,
}

impl<'a> CsSuperBlobView<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, CodeSigError> {
        if data.len() < 12 {
            return Err(CodeSigError::BufferTooShort);
        }
        let magic = read_be_u32(data, 0)?;
        if magic != CSMAGIC_EMBEDDED_SIGNATURE && magic != CSMAGIC_DETACHED_SIGNATURE {
            return Err(CodeSigError::InvalidMagic);
        }
        let length = read_be_u32(data, 4)? as usize;
        if length < 12 || length > data.len() {
            return Err(CodeSigError::InvalidLength);
        }
        let count = read_be_u32(data, 8)?;
        let index_end = 12usize
            .checked_add((count as usize).checked_mul(8).ok_or(CodeSigError::InvalidLength)?)
            .ok_or(CodeSigError::InvalidLength)?;
        if index_end > length {
            return Err(CodeSigError::InvalidLength);
        }
        Ok(Self {
            blob: &data[..length],
            magic,
            length: length as u32,
            count,
        })
    }

    pub fn slot_entry(&self, idx: u32) -> Result<(u32, u32), CodeSigError> {
        if idx >= self.count {
            return Err(CodeSigError::SlotOutOfBounds);
        }
        let off = 12 + (idx as usize) * 8;
        Ok((read_be_u32(self.blob, off)?, read_be_u32(self.blob, off + 4)?))
    }

    pub fn find_slot(&self, slot_type: u32) -> Option<&'a [u8]> {
        for i in 0..self.count {
            let (ty, rel) = self.slot_entry(i).ok()?;
            if ty == slot_type {
                let start = rel as usize;
                let sub_len = read_be_u32(self.blob, start + 4).ok()? as usize;
                let end = start.checked_add(sub_len)?;
                if sub_len >= 8 && end <= self.blob.len() {
                    return Some(&self.blob[start..end]);
                }
                return None;
            }
        }
        None
    }

    pub fn code_directory(&self) -> Result<CsCodeDirectoryView<'a>, CodeSigError> {
        let cd_bytes = self
            .find_slot(CSSLOT_CODEDIRECTORY)
            .ok_or(CodeSigError::MissingCodeDirectory)?;
        CsCodeDirectoryView::parse(cd_bytes)
    }

    pub fn der_entitlements_payload(&self) -> Option<&'a [u8]> {
        let raw = self.find_slot(CSSLOT_DER_ENTITLEMENTS)?;
        if raw.len() < 8 || read_be_u32(raw, 0).ok()? != CSMAGIC_EMBEDDED_DER_ENTITLEMENTS {
            return None;
        }
        Some(&raw[8..])
    }
}

/// Zero-copy view over a big-endian Apple `CS_CodeDirectory` (`v0x20100..=v0x20600`).
#[derive(Debug, Clone, Copy)]
pub struct CsCodeDirectoryView<'a> {
    blob: &'a [u8],
    pub version: u32,
    pub flags: u32,
    pub hash_offset: u32,
    pub ident_offset: u32,
    pub n_special_slots: u32,
    pub n_code_slots: u32,
    pub code_limit: u32,
    pub hash_size: u8,
    pub hash_type: u8,
    pub platform: u8,
    pub page_size_log2: u8,
    pub scatter_offset: u32,
    pub team_offset: u32,
    pub code_limit_64: u64,
    pub exec_seg_base: u64,
    pub exec_seg_limit: u64,
    pub exec_seg_flags: u64,
    pub runtime: u32,
}

impl<'a> CsCodeDirectoryView<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, CodeSigError> {
        if data.len() < 44 {
            return Err(CodeSigError::BufferTooShort);
        }
        if read_be_u32(data, 0)? != CSMAGIC_CODEDIRECTORY {
            return Err(CodeSigError::InvalidMagic);
        }
        let length = read_be_u32(data, 4)? as usize;
        if length < 44 || length > data.len() {
            return Err(CodeSigError::InvalidLength);
        }
        let version = read_be_u32(data, 8)?;
        if version < 0x20000 {
            return Err(CodeSigError::InvalidVersion);
        }
        let blob = &data[..length];
        let scatter_offset = if version >= CS_SUPPORTSSCATTER && length >= 48 {
            read_be_u32(blob, 44)?
        } else {
            0
        };
        let team_offset = if version >= CS_SUPPORTSTEAMID && length >= 52 {
            read_be_u32(blob, 48)?
        } else {
            0
        };
        let code_limit_64 = if version >= CS_SUPPORTSCODELIMIT64 && length >= 64 {
            read_be_u64(blob, 56)?
        } else {
            0
        };
        let (exec_seg_base, exec_seg_limit, exec_seg_flags) =
            if version >= CS_SUPPORTSEXECSEG && length >= 88 {
                (read_be_u64(blob, 64)?, read_be_u64(blob, 72)?, read_be_u64(blob, 80)?)
            } else {
                (0, 0, 0)
            };
        let runtime = if version >= CS_SUPPORTSRUNTIME && length >= 96 {
            read_be_u32(blob, 88)?
        } else {
            0
        };
        Ok(Self {
            blob,
            version,
            flags: read_be_u32(blob, 12)?,
            hash_offset: read_be_u32(blob, 16)?,
            ident_offset: read_be_u32(blob, 20)?,
            n_special_slots: read_be_u32(blob, 24)?,
            n_code_slots: read_be_u32(blob, 28)?,
            code_limit: read_be_u32(blob, 32)?,
            hash_size: blob[36],
            hash_type: blob[37],
            platform: blob[38],
            page_size_log2: blob[39],
            scatter_offset,
            team_offset,
            code_limit_64,
            exec_seg_base,
            exec_seg_limit,
            exec_seg_flags,
            runtime,
        })
    }

    pub fn raw_bytes(&self) -> &'a [u8] {
        self.blob
    }

    pub fn ident(&self) -> Option<&'a str> {
        let start = self.ident_offset as usize;
        let tail = self.blob.get(start..)?;
        let nul = tail.iter().position(|&b| b == 0)?;
        core::str::from_utf8(&tail[..nul]).ok()
    }

    pub fn code_slot_hash(&self, slot_idx: u32) -> Option<&'a [u8]> {
        if slot_idx >= self.n_code_slots {
            return None;
        }
        let hs = self.hash_size as usize;
        let start = (self.hash_offset as usize).checked_add((slot_idx as usize).checked_mul(hs)?)?;
        let end = start.checked_add(hs)?;
        self.blob.get(start..end)
    }

    pub fn cdhash_sha256(&self) -> [u8; CS_CDHASH_LEN] {
        let full = sha256(self.blob);
        let mut out = [0u8; CS_CDHASH_LEN];
        out.copy_from_slice(&full[..CS_CDHASH_LEN]);
        out
    }

    pub fn verify_code_pages(&self, code_bytes: &[u8]) -> Result<(), CodeSigError> {
        if self.hash_type != CS_HASHTYPE_SHA256 || self.hash_size != CS_SHA256_LEN as u8 {
            return Err(CodeSigError::UnsupportedHashType);
        }
        let page_size = if self.page_size_log2 == 0 {
            code_bytes.len().max(1)
        } else {
            1usize << (self.page_size_log2 as u32)
        };
        let limit = (self.code_limit as usize).min(code_bytes.len());
        let target = &code_bytes[..limit];
        for slot in 0..self.n_code_slots {
            let start = (slot as usize) * page_size;
            let end = (start + page_size).min(target.len());
            let page = target.get(start..end).ok_or(CodeSigError::CodeSlotMismatch)?;
            let expected = self
                .code_slot_hash(slot)
                .ok_or(CodeSigError::CodeSlotMismatch)?;
            if sha256(page).as_slice() != expected {
                return Err(CodeSigError::CodeSlotMismatch);
            }
        }
        Ok(())
    }
}

/// Builds an ad-hoc SHA-256 `CS_SuperBlob` with a `v0x20500` `CodeDirectory` and optional DER entitlements.
pub fn build_adhoc_codesig_superblob(
    ident: &str,
    code_bytes: &[u8],
    der_entitlements: Option<&[u8]>,
    exec_seg_flags: u64,
) -> Vec<u8> {
    let page_size = 1usize << CS_DEFAULT_PAGE_LOG2;
    let n_code_slots = if code_bytes.is_empty() {
        0u32
    } else {
        ((code_bytes.len() + page_size - 1) / page_size) as u32
    };
    let n_special_slots = if der_entitlements.is_some() {
        CSSLOT_DER_ENTITLEMENTS
    } else {
        0
    };

    let der_blob = der_entitlements.map(|payload| {
        let mut b = Vec::with_capacity(8 + payload.len());
        b.extend_from_slice(&CSMAGIC_EMBEDDED_DER_ENTITLEMENTS.to_be_bytes());
        b.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        b.extend_from_slice(payload);
        b
    });

    let header_len = 96usize; // v0x20500
    let ident_offset = header_len;
    let ident_len = ident.len() + 1;
    let special_bytes = (n_special_slots as usize) * CS_SHA256_LEN;
    let hash_offset = ident_offset + ident_len + special_bytes;
    let cd_len = hash_offset + (n_code_slots as usize) * CS_SHA256_LEN;

    let mut cd = Vec::with_capacity(cd_len);
    cd.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    cd.extend_from_slice(&(cd_len as u32).to_be_bytes());
    cd.extend_from_slice(&CS_SUPPORTSRUNTIME.to_be_bytes());
    cd.extend_from_slice(&CS_ADHOC.to_be_bytes());
    cd.extend_from_slice(&(hash_offset as u32).to_be_bytes());
    cd.extend_from_slice(&(ident_offset as u32).to_be_bytes());
    cd.extend_from_slice(&n_special_slots.to_be_bytes());
    cd.extend_from_slice(&n_code_slots.to_be_bytes());
    cd.extend_from_slice(&(code_bytes.len() as u32).to_be_bytes());
    cd.push(CS_SHA256_LEN as u8);
    cd.push(CS_HASHTYPE_SHA256);
    cd.push(0); // platform
    cd.push(CS_DEFAULT_PAGE_LOG2);
    cd.extend_from_slice(&0u32.to_be_bytes()); // spare2
    cd.extend_from_slice(&0u32.to_be_bytes()); // scatterOffset
    cd.extend_from_slice(&0u32.to_be_bytes()); // teamOffset
    cd.extend_from_slice(&0u32.to_be_bytes()); // spare3
    cd.extend_from_slice(&(code_bytes.len() as u64).to_be_bytes()); // codeLimit64
    cd.extend_from_slice(&0u64.to_be_bytes()); // execSegBase
    cd.extend_from_slice(&(code_bytes.len() as u64).to_be_bytes()); // execSegLimit
    cd.extend_from_slice(&exec_seg_flags.to_be_bytes()); // execSegFlags
    cd.extend_from_slice(&0u32.to_be_bytes()); // runtime
    cd.extend_from_slice(&0u32.to_be_bytes()); // preEncryptOffset
    cd.extend_from_slice(ident.as_bytes());
    cd.push(0);

    // Special slots (-n_special_slots .. -1)
    if let Some(ref db) = der_blob {
        cd.extend_from_slice(&sha256(db));
        for _ in 1..n_special_slots {
            cd.extend_from_slice(&[0u8; CS_SHA256_LEN]);
        }
    }
    // Ordinary code slots
    for slot in 0..n_code_slots {
        let start = (slot as usize) * page_size;
        let end = (start + page_size).min(code_bytes.len());
        cd.extend_from_slice(&sha256(&code_bytes[start..end]));
    }

    let slot_count = if der_blob.is_some() { 2u32 } else { 1u32 };
    let cd_offset = 12 + (slot_count as usize) * 8;
    let total_len = cd_offset + cd.len() + der_blob.as_ref().map_or(0, Vec::len);

    let mut sb = Vec::with_capacity(total_len);
    sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    sb.extend_from_slice(&(total_len as u32).to_be_bytes());
    sb.extend_from_slice(&slot_count.to_be_bytes());
    sb.extend_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
    sb.extend_from_slice(&(cd_offset as u32).to_be_bytes());
    if let Some(ref db) = der_blob {
        sb.extend_from_slice(&CSSLOT_DER_ENTITLEMENTS.to_be_bytes());
        sb.extend_from_slice(&((cd_offset + cd.len()) as u32).to_be_bytes());
        sb.extend_from_slice(&cd);
        sb.extend_from_slice(db);
    } else {
        sb.extend_from_slice(&cd);
    }
    sb
}

/// Pure safe Rust FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 64];
    for chunk in msg.chunks_exact(64) {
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
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
