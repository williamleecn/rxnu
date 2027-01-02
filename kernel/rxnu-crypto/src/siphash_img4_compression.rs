#![forbid(unsafe_code)]

//! Pure Safe Zero-`alloc` (`#![no_std]`) `SipHash-2-4` / `4-8` / `1-3`
//! (`bsd/net/siphash.h`), Apple `Image4` (`IMG4`/`IM4P`/`IM4M`) ASN.1 DER
//! manifest parser & digest verifier (`libkern/img4/interface.h`), and
//! `libkern/compression` `bv41`/`bv4-`/`bv4$` framed LZ4 codec.

use crate::{ct_eq_slice, sha256, sha384};

// ============================================================================
// 1. SipHash-2-4 / SipHash-4-8 / SipHash-1-3 (bsd/net/siphash.{h,c})
// ============================================================================

/// SipHash block size in bytes (`SIPHASH_BLOCK_LENGTH`).
pub const SIPHASH_BLOCK_LENGTH: usize = 8;
/// SipHash key size in bytes (`SIPHASH_KEY_LENGTH`).
pub const SIPHASH_KEY_LENGTH: usize = 16;
/// SipHash output digest size in bytes (`SIPHASH_DIGEST_LENGTH`).
pub const SIPHASH_DIGEST_LENGTH: usize = 8;

/// Streaming SipHash context mirroring XNU `SIPHASH_CTX`.
#[derive(Clone, Copy)]
pub struct SipHashCtx {
    v: [u64; 4],
    buf: [u8; 8],
    bytes: u64,
    buflen: u8,
    rounds_compr: u8,
    rounds_final: u8,
}

impl SipHashCtx {
    /// Initializes a keyed SipHash context with `(rc, rf)` rounds.
    pub fn init(key: &[u8; SIPHASH_KEY_LENGTH], rc: u8, rf: u8) -> Self {
        let k0 = u64::from_le_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]]);
        let k1 = u64::from_le_bytes([key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15]]);
        Self {
            v: [
                0x736f_6d65_7073_6575 ^ k0,
                0x646f_7261_6e64_6f6d ^ k1,
                0x6c79_6765_6e65_7261 ^ k0,
                0x7465_6462_7974_6573 ^ k1,
            ],
            buf: [0u8; 8],
            bytes: 0,
            buflen: 0,
            rounds_compr: rc,
            rounds_final: rf,
        }
    }

    #[inline] pub fn new_24(key: &[u8; SIPHASH_KEY_LENGTH]) -> Self { Self::init(key, 2, 4) }
    #[inline] pub fn new_48(key: &[u8; SIPHASH_KEY_LENGTH]) -> Self { Self::init(key, 4, 8) }
    #[inline] pub fn new_13(key: &[u8; SIPHASH_KEY_LENGTH]) -> Self { Self::init(key, 1, 3) }

    #[inline]
    fn sip_rounds(&mut self, rounds: u8) {
        let mut r = 0u8;
        while r < rounds {
            self.v[0] = self.v[0].wrapping_add(self.v[1]);
            self.v[2] = self.v[2].wrapping_add(self.v[3]);
            self.v[1] = self.v[1].rotate_left(13);
            self.v[3] = self.v[3].rotate_left(16);
            self.v[1] ^= self.v[0];
            self.v[3] ^= self.v[2];
            self.v[0] = self.v[0].rotate_left(32);
            self.v[2] = self.v[2].wrapping_add(self.v[1]);
            self.v[0] = self.v[0].wrapping_add(self.v[3]);
            self.v[1] = self.v[1].rotate_left(17);
            self.v[3] = self.v[3].rotate_left(21);
            self.v[1] ^= self.v[2];
            self.v[3] ^= self.v[0];
            self.v[2] = self.v[2].rotate_left(32);
            r += 1;
        }
    }

    #[inline]
    fn absorb_word(&mut self, m: u64) {
        self.v[3] ^= m;
        self.sip_rounds(self.rounds_compr);
        self.v[0] ^= m;
    }

    /// Feeds bytes into the running SipHash state.
    pub fn update(&mut self, mut src: &[u8]) {
        self.bytes = self.bytes.wrapping_add(src.len() as u64);
        if self.buflen > 0 {
            let need = 8 - (self.buflen as usize);
            let take = need.min(src.len());
            self.buf[self.buflen as usize..self.buflen as usize + take].copy_from_slice(&src[..take]);
            self.buflen += take as u8;
            src = &src[take..];
            if self.buflen == 8 {
                let m = u64::from_le_bytes(self.buf);
                self.absorb_word(m);
                self.buf = [0u8; 8];
                self.buflen = 0;
            }
        }
        while src.len() >= 8 {
            let m = u64::from_le_bytes([src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7]]);
            self.absorb_word(m);
            src = &src[8..];
        }
        if !src.is_empty() {
            self.buf[..src.len()].copy_from_slice(src);
            self.buflen = src.len() as u8;
        }
    }

    /// Finalizes and returns the 64-bit SipHash output.
    pub fn finish(mut self) -> u64 {
        self.buf[7] = (self.bytes & 0xff) as u8;
        let last = u64::from_le_bytes(self.buf);
        self.absorb_word(last);
        self.v[2] ^= 0xff;
        self.sip_rounds(self.rounds_final);
        (self.v[0] ^ self.v[1]) ^ (self.v[2] ^ self.v[3])
    }

    /// Finalizes and returns the 8-byte little-endian SipHash digest.
    #[inline]
    pub fn finish_bytes(self) -> [u8; SIPHASH_DIGEST_LENGTH] {
        self.finish().to_le_bytes()
    }
}

#[inline]
pub fn siphash_x(rc: u8, rf: u8, key: &[u8; SIPHASH_KEY_LENGTH], msg: &[u8]) -> u64 {
    let mut ctx = SipHashCtx::init(key, rc, rf);
    ctx.update(msg);
    ctx.finish()
}

#[inline] pub fn siphash24(key: &[u8; SIPHASH_KEY_LENGTH], msg: &[u8]) -> u64 { siphash_x(2, 4, key, msg) }
#[inline] pub fn siphash48(key: &[u8; SIPHASH_KEY_LENGTH], msg: &[u8]) -> u64 { siphash_x(4, 8, key, msg) }
#[inline] pub fn siphash13(key: &[u8; SIPHASH_KEY_LENGTH], msg: &[u8]) -> u64 { siphash_x(1, 3, key, msg) }

// ============================================================================
// 2. Apple Image4 (IMG4/IM4P/IM4M) Zero-Alloc DER Parser & Verifier
// ============================================================================

/// Matches `IMG4_INTERFACE_VERSION` in `libkern/img4/interface.h`.
pub const IMG4_INTERFACE_VERSION: u32 = 20;

/// Errors returned by `IMG4` / `IM4P` / `IM4M` parsing and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Img4VerifyError {
    MalformedDer,
    BadMagic,
    MissingManifest,
    MissingDigest,
    UnsupportedDigestLength(usize),
    DigestMismatch,
    PropertyMismatch(&'static str),
}

/// Zero-copy ASN.1 DER TLV node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerTlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub rest: &'a [u8],
}

/// Parses a single strict DER TLV from `input`.
pub fn der_read_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let (len, hdr_len) = match input[1] {
        l if l < 0x80 => (l as usize, 2usize),
        n @ 0x81..=0x84 => {
            let count = (n & 0x7f) as usize;
            if input.len() < 2 + count || input[2] == 0 {
                return None;
            }
            let mut l = 0usize;
            let mut i = 0usize;
            while i < count {
                l = (l << 8) | (input[2 + i] as usize);
                i += 1;
            }
            if l < 0x80 {
                return None;
            }
            (l, 2 + count)
        }
        _ => return None,
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some(DerTlv { tag, value: &input[hdr_len..end], rest: &input[end..] })
}

fn der_read_expect<'a>(input: &'a [u8], tag: u8) -> Option<DerTlv<'a>> {
    let tlv = der_read_tlv(input)?;
    if tlv.tag == tag { Some(tlv) } else { None }
}

fn der_read_4cc(input: &[u8]) -> Option<([u8; 4], &[u8])> {
    let tlv = der_read_expect(input, 0x16)?; // IA5String
    if tlv.value.len() != 4 {
        return None;
    }
    Some(([tlv.value[0], tlv.value[1], tlv.value[2], tlv.value[3]], tlv.rest))
}

fn der_read_u64(tlv: DerTlv<'_>) -> Option<u64> {
    if tlv.tag != 0x02 || tlv.value.is_empty() || (tlv.value[0] & 0x80) != 0 {
        return None;
    }
    let body = if tlv.value[0] == 0 && tlv.value.len() > 1 { &tlv.value[1..] } else { tlv.value };
    if body.len() > 8 {
        return None;
    }
    let mut v = 0u64;
    let mut i = 0usize;
    while i < body.len() {
        v = (v << 8) | (body[i] as u64);
        i += 1;
    }
    Some(v)
}

/// Decoded `IM4P` payload section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Im4pPayload<'a> {
    pub tag_4cc: [u8; 4],
    pub description: &'a [u8],
    pub payload: &'a [u8],
    pub kbag: Option<&'a [u8]>,
}

/// Decoded `IMG4` container holding its `IM4P` payload and raw `IM4M` manifest DER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Img4Container<'a> {
    pub payload: Im4pPayload<'a>,
    pub manifest_raw: &'a [u8],
}

/// Extracted `IM4M`/`MANB`/`MANP` manifest identity & security properties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Img4ManifestProps {
    pub bord: Option<u64>,
    pub chip: Option<u64>,
    pub ecid: Option<u64>,
    pub sdom: Option<u64>,
    pub cpro: Option<bool>,
    pub csec: Option<bool>,
}

/// Parses an `IM4P` ASN.1 DER sequence.
pub fn parse_im4p(der: &[u8]) -> Option<Im4pPayload<'_>> {
    let outer = der_read_expect(der, 0x30)?;
    if !outer.rest.is_empty() {
        return None;
    }
    let (magic, r) = der_read_4cc(outer.value)?;
    if &magic != b"IM4P" {
        return None;
    }
    let (tag_4cc, r) = der_read_4cc(r)?;
    let desc = der_read_expect(r, 0x16)?;
    let data = der_read_expect(desc.rest, 0x04)?;
    let kbag = if data.rest.is_empty() {
        None
    } else {
        let kb = der_read_expect(data.rest, 0x04)?;
        Some(kb.value)
    };
    Some(Im4pPayload { tag_4cc, description: desc.value, payload: data.value, kbag })
}

/// Parses an `IMG4` ASN.1 DER container (`IM4P` + `[0]` `IM4M`).
pub fn parse_img4(der: &[u8]) -> Option<Img4Container<'_>> {
    let outer = der_read_expect(der, 0x30)?;
    if !outer.rest.is_empty() {
        return None;
    }
    let (magic, r) = der_read_4cc(outer.value)?;
    if &magic != b"IMG4" {
        return None;
    }
    let im4p_tlv = der_read_expect(r, 0x30)?;
    let im4p_len = im4p_tlv.value.len();
    let im4p_total = r.len() - im4p_tlv.rest.len();
    let payload = parse_im4p(&r[..im4p_total])?;
    let _ = im4p_len;
    let man_ctx = der_read_expect(im4p_tlv.rest, 0xa0)?;
    Some(Img4Container { payload, manifest_raw: man_ctx.value })
}

fn find_prop_in_set<'a>(set_bytes: &'a [u8], key_4cc: &[u8; 4]) -> Option<DerTlv<'a>> {
    let mut cur = set_bytes;
    while !cur.is_empty() {
        let entry = der_read_tlv(cur)?;
        cur = entry.rest;
        // Private constructed wrapper (0xff..) or SEQUENCE
        if let Some(seq) = der_read_expect(entry.value, 0x30) {
            if let Some((tag, after_tag)) = der_read_4cc(seq.value) {
                if &tag == key_4cc {
                    return der_read_tlv(after_tag);
                }
            }
        }
    }
    None
}

/// Finds a property TLV inside `IM4M -> SET -> MANB -> SET -> section_4cc -> SET -> prop_4cc`.
pub fn find_im4m_manifest_property<'a>(
    im4m_der: &'a [u8],
    section_4cc: &[u8; 4],
    prop_4cc: &[u8; 4],
) -> Option<DerTlv<'a>> {
    let outer = der_read_expect(im4m_der, 0x30)?;
    let (magic, r) = der_read_4cc(outer.value)?;
    if &magic != b"IM4M" {
        return None;
    }
    let _version = der_read_expect(r, 0x02)?;
    let man_set = der_read_expect(_version.rest, 0x31)?;
    let manb_set = find_prop_in_set(man_set.value, b"MANB")?;
    if manb_set.tag != 0x31 {
        return None;
    }
    let sec_set = find_prop_in_set(manb_set.value, section_4cc)?;
    if sec_set.tag != 0x31 {
        return None;
    }
    find_prop_in_set(sec_set.value, prop_4cc)
}

/// Extracts `BORD`, `CHIP`, `ECID`, `SDOM`, `CPRO`, and `CSEC` from `IM4M/MANB/MANP`.
pub fn extract_im4m_props(im4m_der: &[u8]) -> Option<Img4ManifestProps> {
    let get_u64 = |k: &[u8; 4]| find_im4m_manifest_property(im4m_der, b"MANP", k).and_then(der_read_u64);
    let get_bool = |k: &[u8; 4]| {
        let t = find_im4m_manifest_property(im4m_der, b"MANP", k)?;
        if t.tag == 0x01 && t.value.len() == 1 { Some(t.value[0] != 0) } else { None }
    };
    Some(Img4ManifestProps {
        bord: get_u64(b"BORD"),
        chip: get_u64(b"CHIP"),
        ecid: get_u64(b"ECID"),
        sdom: get_u64(b"SDOM"),
        cpro: get_bool(b"CPRO"),
        csec: get_bool(b"CSEC"),
    })
}

/// Verifies an `IMG4` container's `IM4P` payload digest (`SHA-384` or `SHA-256`)
/// against `IM4M/MANB/<tag_4cc>/DGST` and optional expected `MANP` properties.
pub fn verify_img4_payload_digest<'a>(
    img4_der: &'a [u8],
    expected_props: Option<&Img4ManifestProps>,
) -> Result<Im4pPayload<'a>, Img4VerifyError> {
    let img4 = parse_img4(img4_der).ok_or(Img4VerifyError::MalformedDer)?;
    let dgst = find_im4m_manifest_property(img4.manifest_raw, &img4.payload.tag_4cc, b"DGST")
        .ok_or(Img4VerifyError::MissingDigest)?;
    if dgst.tag != 0x04 {
        return Err(Img4VerifyError::MalformedDer);
    }
    match dgst.value.len() {
        48 => {
            let actual = sha384(img4.payload.payload);
            if !ct_eq_slice(&actual, dgst.value) {
                return Err(Img4VerifyError::DigestMismatch);
            }
        }
        32 => {
            let actual = sha256(img4.payload.payload);
            if !ct_eq_slice(&actual, dgst.value) {
                return Err(Img4VerifyError::DigestMismatch);
            }
        }
        n => return Err(Img4VerifyError::UnsupportedDigestLength(n)),
    }
    if let Some(exp) = expected_props {
        let got = extract_im4m_props(img4.manifest_raw).ok_or(Img4VerifyError::MissingManifest)?;
        if let Some(v) = exp.bord { if got.bord != Some(v) { return Err(Img4VerifyError::PropertyMismatch("BORD")); } }
        if let Some(v) = exp.chip { if got.chip != Some(v) { return Err(Img4VerifyError::PropertyMismatch("CHIP")); } }
        if let Some(v) = exp.ecid { if got.ecid != Some(v) { return Err(Img4VerifyError::PropertyMismatch("ECID")); } }
        if let Some(v) = exp.sdom { if got.sdom != Some(v) { return Err(Img4VerifyError::PropertyMismatch("SDOM")); } }
        if let Some(v) = exp.cpro { if got.cpro != Some(v) { return Err(Img4VerifyError::PropertyMismatch("CPRO")); } }
        if let Some(v) = exp.csec { if got.csec != Some(v) { return Err(Img4VerifyError::PropertyMismatch("CSEC")); } }
    }
    Ok(img4.payload)
}

// ============================================================================
// 3. libkern/compression Constants & bv41/bv4-/bv4$ Framed LZ4 Codec
// ============================================================================

pub const COMPRESSION_LZ4: u32 = 0x100;
pub const COMPRESSION_LZ4_RAW: u32 = 0x101;
pub const COMPRESSION_SMB_LZNT1: u32 = 0xC00;
pub const COMPRESSION_SMB_LZ77: u32 = 0xC10;
pub const COMPRESSION_SMB_LZ77H: u32 = 0xC20;

pub const BV41_MAGIC: [u8; 4] = *b"bv41";
pub const BV4_RAW_MAGIC: [u8; 4] = *b"bv4-";
pub const BV4_EOS_MAGIC: [u8; 4] = *b"bv4$";

/// Errors returned by `bv41`/`bv4-`/`bv4$` LZ4 framing operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionError {
    OutputTooSmall,
    TruncatedInput,
    BadMagic,
    MissingEndOfStream,
    TrailingBytes,
    CorruptStream,
}

/// Identifies the compression algorithm from the first 4 bytes of a stream.
pub fn identify_bv4_algorithm(data: &[u8]) -> Option<u32> {
    if data.len() < 4 {
        return None;
    }
    match [data[0], data[1], data[2], data[3]] {
        BV41_MAGIC | BV4_RAW_MAGIC | BV4_EOS_MAGIC => Some(COMPRESSION_LZ4),
        _ => None,
    }
}

fn lz4_write_len(mut rem: usize, dst: &mut [u8], pos: &mut usize) -> Result<(), CompressionError> {
    while rem >= 255 {
        if *pos >= dst.len() { return Err(CompressionError::OutputTooSmall); }
        dst[*pos] = 255;
        *pos += 1;
        rem -= 255;
    }
    if *pos >= dst.len() { return Err(CompressionError::OutputTooSmall); }
    dst[*pos] = rem as u8;
    *pos += 1;
    Ok(())
}

/// Minimal zero-`alloc` raw LZ4 block compressor using a 4 KiB stack hash table.
pub fn lz4_raw_compress_block(src: &[u8], dst: &mut [u8]) -> Result<usize, CompressionError> {
    let mut table = [u16::MAX; 2048];
    let mut sp = 0usize;
    let mut anchor = 0usize;
    let mut dp = 0usize;
    let limit = src.len().saturating_sub(12);

    while sp < limit && sp <= u16::MAX as usize {
        let h_val = u32::from_le_bytes([src[sp], src[sp + 1], src[sp + 2], src[sp + 3]]);
        let h = ((h_val.wrapping_mul(2_654_435_761)) >> 21) as usize & 2047;
        let cand = table[h];
        table[h] = sp as u16;
        if cand != u16::MAX {
            let mp = cand as usize;
            let offset = sp.saturating_sub(mp);
            if offset > 0 && offset <= 65535 && src[mp..mp + 4] == src[sp..sp + 4] {
                let mut mlen = 4usize;
                while sp + mlen < src.len().saturating_sub(5) && src[mp + mlen] == src[sp + mlen] {
                    mlen += 1;
                }
                let lit_len = sp - anchor;
                let tok_pos = dp;
                if dp >= dst.len() { return Err(CompressionError::OutputTooSmall); }
                dp += 1;
                let lit_n = lit_len.min(15);
                if lit_len >= 15 { lz4_write_len(lit_len - 15, dst, &mut dp)?; }
                if dp + lit_len > dst.len() { return Err(CompressionError::OutputTooSmall); }
                dst[dp..dp + lit_len].copy_from_slice(&src[anchor..sp]);
                dp += lit_len;
                if dp + 2 > dst.len() { return Err(CompressionError::OutputTooSmall); }
                dst[dp..dp + 2].copy_from_slice(&(offset as u16).to_le_bytes());
                dp += 2;
                let match_n = (mlen - 4).min(15);
                dst[tok_pos] = ((lit_n as u8) << 4) | (match_n as u8);
                if mlen - 4 >= 15 { lz4_write_len(mlen - 19, dst, &mut dp)?; }
                sp += mlen;
                anchor = sp;
                continue;
            }
        }
        sp += 1;
    }

    let lit_len = src.len() - anchor;
    if lit_len > 0 || src.is_empty() {
        if dp >= dst.len() { return Err(CompressionError::OutputTooSmall); }
        let lit_n = lit_len.min(15);
        dst[dp] = (lit_n as u8) << 4;
        dp += 1;
        if lit_len >= 15 { lz4_write_len(lit_len - 15, dst, &mut dp)?; }
        if dp + lit_len > dst.len() { return Err(CompressionError::OutputTooSmall); }
        dst[dp..dp + lit_len].copy_from_slice(&src[anchor..]);
        dp += lit_len;
    }
    Ok(dp)
}

/// Bounds-checked zero-`alloc` raw LZ4 block decompressor.
pub fn lz4_raw_decompress_block(src: &[u8], dst: &mut [u8], expected_len: usize) -> Result<usize, CompressionError> {
    if expected_len > dst.len() {
        return Err(CompressionError::OutputTooSmall);
    }
    let mut sp = 0usize;
    let mut dp = 0usize;
    while sp < src.len() {
        let token = src[sp];
        sp += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if sp >= src.len() { return Err(CompressionError::TruncatedInput); }
                let add = src[sp] as usize;
                sp += 1;
                lit_len = lit_len.checked_add(add).ok_or(CompressionError::CorruptStream)?;
                if add != 255 { break; }
            }
        }
        if sp + lit_len > src.len() { return Err(CompressionError::TruncatedInput); }
        if dp + lit_len > expected_len { return Err(CompressionError::OutputTooSmall); }
        dst[dp..dp + lit_len].copy_from_slice(&src[sp..sp + lit_len]);
        sp += lit_len;
        dp += lit_len;
        if sp == src.len() {
            break;
        }
        if sp + 2 > src.len() { return Err(CompressionError::TruncatedInput); }
        let offset = u16::from_le_bytes([src[sp], src[sp + 1]]) as usize;
        sp += 2;
        if offset == 0 || offset > dp { return Err(CompressionError::CorruptStream); }
        let mut mlen = ((token & 0x0f) as usize) + 4;
        if (token & 0x0f) == 15 {
            loop {
                if sp >= src.len() { return Err(CompressionError::TruncatedInput); }
                let add = src[sp] as usize;
                sp += 1;
                mlen = mlen.checked_add(add).ok_or(CompressionError::CorruptStream)?;
                if add != 255 { break; }
            }
        }
        if dp + mlen > expected_len { return Err(CompressionError::OutputTooSmall); }
        let mut i = 0usize;
        while i < mlen {
            dst[dp + i] = dst[dp - offset + i];
            i += 1;
        }
        dp += mlen;
    }
    if dp != expected_len {
        return Err(CompressionError::CorruptStream);
    }
    Ok(dp)
}

/// Encodes `src` into an Apple `bv41`/`bv4-`/`bv4$` framed LZ4 buffer.
pub fn bv4_encode_frame(
    src: &[u8],
    dst: &mut [u8],
    force_uncompressed: bool,
) -> Result<usize, CompressionError> {
    if !force_uncompressed && dst.len() >= 12 + 4 {
        let dst_end = dst.len() - 4;
        if let Ok(comp_len) = lz4_raw_compress_block(src, &mut dst[12..dst_end]) {
            if comp_len < src.len() {
                dst[0..4].copy_from_slice(&BV41_MAGIC);
                dst[4..8].copy_from_slice(&(src.len() as u32).to_le_bytes());
                dst[8..12].copy_from_slice(&(comp_len as u32).to_le_bytes());
                let eos = 12 + comp_len;
                dst[eos..eos + 4].copy_from_slice(&BV4_EOS_MAGIC);
                return Ok(eos + 4);
            }
        }
    }
    let total = 8usize.checked_add(src.len()).and_then(|v| v.checked_add(4)).ok_or(CompressionError::OutputTooSmall)?;
    if dst.len() < total {
        return Err(CompressionError::OutputTooSmall);
    }
    dst[0..4].copy_from_slice(&BV4_RAW_MAGIC);
    dst[4..8].copy_from_slice(&(src.len() as u32).to_le_bytes());
    dst[8..8 + src.len()].copy_from_slice(src);
    dst[8 + src.len()..total].copy_from_slice(&BV4_EOS_MAGIC);
    Ok(total)
}

/// Decodes an Apple `bv41`/`bv4-`/`bv4$` framed LZ4 buffer into `dst`.
pub fn bv4_decode_frame(src: &[u8], dst: &mut [u8]) -> Result<usize, CompressionError> {
    let mut sp = 0usize;
    let mut dp = 0usize;
    while sp < src.len() {
        if src.len() - sp < 4 {
            return Err(CompressionError::TruncatedInput);
        }
        let magic = [src[sp], src[sp + 1], src[sp + 2], src[sp + 3]];
        sp += 4;
        match magic {
            BV4_EOS_MAGIC => {
                if sp != src.len() {
                    return Err(CompressionError::TrailingBytes);
                }
                return Ok(dp);
            }
            BV4_RAW_MAGIC => {
                if src.len() - sp < 4 { return Err(CompressionError::TruncatedInput); }
                let len = u32::from_le_bytes([src[sp], src[sp + 1], src[sp + 2], src[sp + 3]]) as usize;
                sp += 4;
                if src.len() - sp < len { return Err(CompressionError::TruncatedInput); }
                if dst.len() - dp < len { return Err(CompressionError::OutputTooSmall); }
                dst[dp..dp + len].copy_from_slice(&src[sp..sp + len]);
                sp += len;
                dp += len;
            }
            BV41_MAGIC => {
                if src.len() - sp < 8 { return Err(CompressionError::TruncatedInput); }
                let plain_len = u32::from_le_bytes([src[sp], src[sp + 1], src[sp + 2], src[sp + 3]]) as usize;
                let comp_len = u32::from_le_bytes([src[sp + 4], src[sp + 5], src[sp + 6], src[sp + 7]]) as usize;
                sp += 8;
                if src.len() - sp < comp_len { return Err(CompressionError::TruncatedInput); }
                if dst.len() - dp < plain_len { return Err(CompressionError::OutputTooSmall); }
                let wrote = lz4_raw_decompress_block(&src[sp..sp + comp_len], &mut dst[dp..dp + plain_len], plain_len)?;
                sp += comp_len;
                dp += wrote;
            }
            _ => return Err(CompressionError::BadMagic),
        }
    }
    Err(CompressionError::MissingEndOfStream)
}
