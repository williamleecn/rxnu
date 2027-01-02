#![forbid(unsafe_code)]

//! Pure safe `#![no_std]` + `alloc` RFC 1950 (`Zlib`) & RFC 1951 (`DEFLATE`) codec
//! for Apple UDIF `.dmg` `UDZO` (`0x80000005`) compressed chunks.
//! Decompressor supports `BTYPE=00` (stored), `BTYPE=01` (fixed), and `BTYPE=10` (dynamic Huffman).

use alloc::vec;
use alloc::vec::Vec;

pub const UDIF_BLOCK_TYPE_ZLIB_UDZO: u32 = 0x8000_0005;
pub const ZLIB_CM_DEFLATE: u8 = 8;
pub const ZLIB_CINFO_32K: u8 = 7;
pub const ZLIB_MAX_WINDOW_BYTES: usize = 32_768;
pub const ADLER32_MOD: u32 = 65_521;
const MAX_BITS: usize = 15;
const MAX_STORED_BLOCK: usize = 65_535;

pub const DEFLATE_CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZlibDeflateError {
    TruncatedInput,
    InvalidZlibHeader,
    UnsupportedCompressionMethod(u8),
    InvalidWindowInfo(u8),
    PresetDictionaryUnsupported,
    FcheckMismatch,
    InvalidBlockType,
    StoredLengthMismatch,
    InvalidHuffmanCode,
    InvalidCodeLengthTree,
    InvalidDistance,
    OutputLimitExceeded,
    Adler32Mismatch { expected: u32, actual: u32 },
    TrailingData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZlibHeader {
    pub cm: u8,
    pub cinfo: u8,
    pub fcheck: u8,
    pub fdict: bool,
    pub flevel: u8,
}

/// Computes the RFC 1950 Adler-32 checksum over `data`.
pub fn adler32(data: &[u8]) -> u32 {
    let (mut s1, mut s2) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= ADLER32_MOD;
        s2 %= ADLER32_MOD;
    }
    (s2 << 16) | s1
}

/// Parses and validates an RFC 1950 Zlib header (`CMF`/`FLG`, `FCHECK` mod 31).
pub fn parse_zlib_header(data: &[u8]) -> Result<(ZlibHeader, usize), ZlibDeflateError> {
    if data.len() < 2 { return Err(ZlibDeflateError::TruncatedInput); }
    let (cmf, flg) = (data[0], data[1]);
    let (cm, cinfo) = (cmf & 0x0F, cmf >> 4);
    if cm != ZLIB_CM_DEFLATE { return Err(ZlibDeflateError::UnsupportedCompressionMethod(cm)); }
    if cinfo > ZLIB_CINFO_32K { return Err(ZlibDeflateError::InvalidWindowInfo(cinfo)); }
    if (((cmf as u16) << 8) | (flg as u16)) % 31 != 0 { return Err(ZlibDeflateError::FcheckMismatch); }
    let fdict = (flg & 0x20) != 0;
    if fdict { return Err(ZlibDeflateError::PresetDictionaryUnsupported); }
    Ok((ZlibHeader { cm, cinfo, fcheck: flg & 0x1F, fdict, flevel: (flg >> 6) & 0x03 }, 2))
}

/// Builds a 2-byte RFC 1950 Zlib header with a valid `FCHECK`.
pub const fn make_zlib_header(flevel: u8) -> [u8; 2] {
    let cmf: u8 = (ZLIB_CINFO_32K << 4) | ZLIB_CM_DEFLATE;
    let base_flg: u8 = (flevel & 0x03) << 6;
    let rem = (((cmf as u16) << 8) | (base_flg as u16)) % 31;
    let check = if rem == 0 { 0 } else { (31 - rem) as u8 };
    [cmf, base_flg | check]
}

struct BitReader<'a> { data: &'a [u8], pos: usize, buf: u64, bits: u32 }

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self { Self { data, pos: 0, buf: 0, bits: 0 } }
    fn fill(&mut self, n: u32) {
        while self.bits < n && self.pos < self.data.len() {
            self.buf |= (self.data[self.pos] as u64) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
    }
    fn read_bits(&mut self, n: u32) -> Result<u32, ZlibDeflateError> {
        if n == 0 { return Ok(0); }
        self.fill(n);
        if self.bits < n { return Err(ZlibDeflateError::TruncatedInput); }
        let val = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.bits -= n;
        Ok(val)
    }
    fn align_to_byte(&mut self) {
        let drop = self.bits & 7;
        self.buf >>= drop;
        self.bits -= drop;
    }
    fn read_aligned_bytes(&mut self, dst: &mut [u8]) -> Result<(), ZlibDeflateError> {
        let mut out_idx = 0;
        while out_idx < dst.len() && self.bits >= 8 {
            dst[out_idx] = (self.buf & 0xFF) as u8;
            self.buf >>= 8;
            self.bits -= 8;
            out_idx += 1;
        }
        let rem = dst.len() - out_idx;
        if self.pos + rem > self.data.len() { return Err(ZlibDeflateError::TruncatedInput); }
        dst[out_idx..].copy_from_slice(&self.data[self.pos..self.pos + rem]);
        self.pos += rem;
        Ok(())
    }
    fn consumed_bytes(&self) -> usize { self.pos - (self.bits as usize / 8) }
}

/// Canonical Huffman decoder table (RFC 1951 Section 3.2.2).
struct HuffmanTable {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, ZlibDeflateError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &l in lengths {
            let l = l as usize;
            if l > MAX_BITS {
                return Err(ZlibDeflateError::InvalidCodeLengthTree);
            }
            if l > 0 {
                counts[l] = counts[l]
                    .checked_add(1)
                    .ok_or(ZlibDeflateError::InvalidCodeLengthTree)?;
            }
        }
        // Check over-subscribed Kraft inequality (allow empty or single-symbol tree).
        let mut left: i32 = 1;
        for len in 1..=MAX_BITS {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(ZlibDeflateError::InvalidCodeLengthTree);
            }
        }
        let mut offsets = [0usize; MAX_BITS + 1];
        let mut sum = 0usize;
        for len in 1..=MAX_BITS {
            offsets[len] = sum;
            sum += counts[len] as usize;
        }
        let mut symbols = vec![0u16; sum];
        for (sym, &l) in lengths.iter().enumerate() {
            let l = l as usize;
            if l > 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, ZlibDeflateError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=MAX_BITS {
            let bit = br.read_bits(1)? as i32;
            code |= bit;
            let count = self.counts[len] as i32;
            if code - count < first {
                let sym_idx = index + (code - first) as usize;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or(ZlibDeflateError::InvalidHuffmanCode);
            }
            index += count as usize;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(ZlibDeflateError::InvalidHuffmanCode)
    }
}

fn fixed_lit_len_table() -> Result<HuffmanTable, ZlibDeflateError> {
    let mut lengths = [0u8; 288];
    for l in &mut lengths[0..=143] {
        *l = 8;
    }
    for l in &mut lengths[144..=255] {
        *l = 9;
    }
    for l in &mut lengths[256..=279] {
        *l = 7;
    }
    for l in &mut lengths[280..=287] {
        *l = 8;
    }
    HuffmanTable::from_lengths(&lengths)
}

fn fixed_dist_table() -> Result<HuffmanTable, ZlibDeflateError> {
    HuffmanTable::from_lengths(&[5u8; 32])
}

fn decode_dynamic_tables(
    br: &mut BitReader<'_>,
) -> Result<(HuffmanTable, HuffmanTable), ZlibDeflateError> {
    let hlit = (br.read_bits(5)? as usize) + 257;
    let hdist = (br.read_bits(5)? as usize) + 1;
    let hclen = (br.read_bits(4)? as usize) + 4;
    if hlit > 286 || hdist > 30 {
        return Err(ZlibDeflateError::InvalidCodeLengthTree);
    }

    let mut cl_lengths = [0u8; 19];
    for i in 0..hclen {
        cl_lengths[DEFLATE_CODE_LENGTH_ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&cl_lengths)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(br)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or(ZlibDeflateError::InvalidCodeLengthTree)?;
                let repeat = (br.read_bits(2)? as usize) + 3;
                if lengths.len() + repeat > total {
                    return Err(ZlibDeflateError::InvalidCodeLengthTree);
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = (br.read_bits(3)? as usize) + 3;
                if lengths.len() + repeat > total {
                    return Err(ZlibDeflateError::InvalidCodeLengthTree);
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = (br.read_bits(7)? as usize) + 11;
                if lengths.len() + repeat > total {
                    return Err(ZlibDeflateError::InvalidCodeLengthTree);
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(ZlibDeflateError::InvalidCodeLengthTree),
        }
    }

    let lit_table = HuffmanTable::from_lengths(&lengths[..hlit])?;
    let dist_table = HuffmanTable::from_lengths(&lengths[hlit..])?;
    Ok((lit_table, dist_table))
}

fn inflate_huffman_block(
    br: &mut BitReader<'_>,
    lit_table: &HuffmanTable,
    dist_table: &HuffmanTable,
    out: &mut Vec<u8>,
    max_out: usize,
) -> Result<(), ZlibDeflateError> {
    loop {
        let sym = lit_table.decode(br)?;
        if sym < 256 {
            if out.len() >= max_out {
                return Err(ZlibDeflateError::OutputLimitExceeded);
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else if sym <= 285 {
            let l_idx = (sym - 257) as usize;
            let extra = br.read_bits(LEN_EXTRA[l_idx] as u32)? as usize;
            let length = (LEN_BASE[l_idx] as usize) + extra;

            let d_sym = dist_table.decode(br)? as usize;
            if d_sym >= 30 {
                return Err(ZlibDeflateError::InvalidDistance);
            }
            let d_extra = br.read_bits(DIST_EXTRA[d_sym] as u32)? as usize;
            let distance = (DIST_BASE[d_sym] as usize) + d_extra;
            if distance == 0 || distance > out.len() || distance > ZLIB_MAX_WINDOW_BYTES {
                return Err(ZlibDeflateError::InvalidDistance);
            }
            if out.len().saturating_add(length) > max_out {
                return Err(ZlibDeflateError::OutputLimitExceeded);
            }
            // Byte-by-byte copy preserves overlapping RLE semantics (distance < length).
            for _ in 0..length {
                let b = out[out.len() - distance];
                out.push(b);
            }
        } else {
            return Err(ZlibDeflateError::InvalidHuffmanCode);
        }
    }
}

/// Decompresses a raw RFC 1951 DEFLATE stream, returning `(output, consumed_bytes)`.
pub fn inflate_deflate_raw(src: &[u8], max_out: usize) -> Result<(Vec<u8>, usize), ZlibDeflateError> {
    let mut br = BitReader::new(src);
    let mut out = Vec::new();
    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                br.align_to_byte();
                let mut hdr = [0u8; 4];
                br.read_aligned_bytes(&mut hdr)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if (len as u16) != !nlen {
                    return Err(ZlibDeflateError::StoredLengthMismatch);
                }
                if out.len().saturating_add(len) > max_out {
                    return Err(ZlibDeflateError::OutputLimitExceeded);
                }
                let start = out.len();
                out.resize(start + len, 0);
                br.read_aligned_bytes(&mut out[start..start + len])?;
            }
            1 => {
                let lit_table = fixed_lit_len_table()?;
                let dist_table = fixed_dist_table()?;
                inflate_huffman_block(&mut br, &lit_table, &dist_table, &mut out, max_out)?;
            }
            2 => {
                let (lit_table, dist_table) = decode_dynamic_tables(&mut br)?;
                inflate_huffman_block(&mut br, &lit_table, &dist_table, &mut out, max_out)?;
            }
            _ => return Err(ZlibDeflateError::InvalidBlockType),
        }
        if bfinal != 0 {
            break;
        }
    }
    br.align_to_byte();
    Ok((out, br.consumed_bytes()))
}

/// Decompresses an RFC 1950 Zlib stream and verifies its big-endian `Adler-32` trailer.
pub fn decompress_zlib(src: &[u8], max_out: usize) -> Result<Vec<u8>, ZlibDeflateError> {
    let (_hdr, body_off) = parse_zlib_header(src)?;
    let (out, consumed) = inflate_deflate_raw(&src[body_off..], max_out)?;
    let trailer_off = body_off + consumed;
    if src.len() < trailer_off + 4 {
        return Err(ZlibDeflateError::TruncatedInput);
    }
    if src.len() > trailer_off + 4 {
        return Err(ZlibDeflateError::TrailingData);
    }
    let expected = u32::from_be_bytes([
        src[trailer_off],
        src[trailer_off + 1],
        src[trailer_off + 2],
        src[trailer_off + 3],
    ]);
    let actual = adler32(&out);
    if expected != actual {
        return Err(ZlibDeflateError::Adler32Mismatch { expected, actual });
    }
    Ok(out)
}

/// Decompresses an Apple UDIF `.dmg` `UDZO` (`0x80000005`) chunk.
pub fn decompress_udzo_chunk(
    chunk_type: u32,
    src: &[u8],
    expected_len: usize,
) -> Result<Vec<u8>, ZlibDeflateError> {
    if chunk_type != UDIF_BLOCK_TYPE_ZLIB_UDZO {
        return Err(ZlibDeflateError::InvalidBlockType);
    }
    decompress_zlib(src, expected_len)
}

struct BitWriter { out: Vec<u8>, buf: u64, bits: u32 }

impl BitWriter {
    fn new(cap: usize) -> Self { Self { out: Vec::with_capacity(cap), buf: 0, bits: 0 } }
    fn write_bits(&mut self, val: u32, n: u32) {
        self.buf |= (val as u64) << self.bits;
        self.bits += n;
        while self.bits >= 8 {
            self.out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
    }
    fn write_huffman_bits(&mut self, code: u32, n: u32) {
        let mut rev = 0u32;
        for i in 0..n { rev = (rev << 1) | ((code >> i) & 1); }
        self.write_bits(rev, n);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 { self.out.push((self.buf & 0xFF) as u8); }
        self.out
    }
}

fn write_fixed_lit(bw: &mut BitWriter, sym: u16) {
    match sym {
        0..=143 => bw.write_huffman_bits(0x30 + sym as u32, 8),
        144..=255 => bw.write_huffman_bits(0x190 + (sym - 144) as u32, 9),
        256..=279 => bw.write_huffman_bits((sym - 256) as u32, 7),
        280..=287 => bw.write_huffman_bits(0xC0 + (sym - 280) as u32, 8),
        _ => {}
    }
}

fn write_fixed_match(bw: &mut BitWriter, length: usize, distance: usize) {
    let mut l_idx = 28usize;
    for i in 0..29 {
        let base = LEN_BASE[i] as usize;
        let max_len = base + ((1usize << LEN_EXTRA[i]) - 1);
        if length >= base && length <= max_len {
            l_idx = i;
            break;
        }
    }
    write_fixed_lit(bw, 257 + l_idx as u16);
    if LEN_EXTRA[l_idx] > 0 {
        bw.write_bits((length - LEN_BASE[l_idx] as usize) as u32, LEN_EXTRA[l_idx] as u32);
    }

    let mut d_idx = 29usize;
    for i in 0..30 {
        let base = DIST_BASE[i] as usize;
        let max_d = base + ((1usize << DIST_EXTRA[i]) - 1);
        if distance >= base && distance <= max_d {
            d_idx = i;
            break;
        }
    }
    bw.write_huffman_bits(d_idx as u32, 5);
    if DIST_EXTRA[d_idx] > 0 {
        bw.write_bits(
            (distance - DIST_BASE[d_idx] as usize) as u32,
            DIST_EXTRA[d_idx] as u32,
        );
    }
}

/// Compresses `data` into raw RFC 1951 stored blocks (`BTYPE = 00`).
pub fn compress_deflate_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5 * ((data.len() / MAX_STORED_BLOCK) + 1));
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
        return out;
    }
    let chunks = data.chunks(MAX_STORED_BLOCK);
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        let is_final = idx + 1 == total_chunks;
        out.push(if is_final { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Compresses `data` into a raw RFC 1951 fixed-Huffman LZ77 stream (`BTYPE = 01`).
pub fn compress_deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::new(data.len().max(16));
    bw.write_bits(1, 1); // BFINAL = 1
    bw.write_bits(1, 2); // BTYPE = 01 (fixed Huffman)

    let mut pos = 0usize;
    let mut head = [u32::MAX; 4096];
    while pos < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if pos + 3 <= data.len() {
            let h = (((data[pos] as usize) << 5)
                ^ ((data[pos + 1] as usize) << 2)
                ^ (data[pos + 2] as usize))
                & 0x0FFF;
            let cand = head[h];
            head[h] = pos as u32;
            if cand != u32::MAX {
                let cand = cand as usize;
                let dist = pos - cand;
                if dist > 0 && dist <= ZLIB_MAX_WINDOW_BYTES {
                    let max_match = (data.len() - pos).min(258);
                    let mut m = 0usize;
                    while m < max_match && data[cand + m] == data[pos + m] {
                        m += 1;
                    }
                    if m >= 3 {
                        best_len = m;
                        best_dist = dist;
                    }
                }
            }
        }
        if best_len >= 3 {
            write_fixed_match(&mut bw, best_len, best_dist);
            pos += best_len;
        } else {
            write_fixed_lit(&mut bw, data[pos] as u16);
            pos += 1;
        }
    }
    write_fixed_lit(&mut bw, 256);
    bw.finish()
}

fn wrap_zlib(deflate_body: Vec<u8>, data: &[u8], flevel: u8) -> Vec<u8> {
    let hdr = make_zlib_header(flevel);
    let mut out = Vec::with_capacity(2 + deflate_body.len() + 4);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&deflate_body);
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

/// Compresses `data` into an RFC 1950 Zlib stream using stored blocks (`BTYPE = 00`).
pub fn compress_zlib_stored(data: &[u8]) -> Vec<u8> {
    wrap_zlib(compress_deflate_stored(data), data, 0)
}

/// Compresses `data` into an RFC 1950 Zlib stream using fixed Huffman LZ77 (`BTYPE = 01`).
pub fn compress_zlib_fixed(data: &[u8]) -> Vec<u8> {
    wrap_zlib(compress_deflate_fixed(data), data, 2)
}

/// Compresses `data` into the smaller of fixed-Huffman and stored RFC 1950 Zlib streams.
pub fn compress_zlib_best(data: &[u8]) -> Vec<u8> {
    let fixed = compress_zlib_fixed(data);
    let stored = compress_zlib_stored(data);
    if fixed.len() <= stored.len() {
        fixed
    } else {
        stored
    }
}
