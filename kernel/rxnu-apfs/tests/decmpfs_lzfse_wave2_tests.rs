#![forbid(unsafe_code)]

//! Wave 2 Track 8: Apple `LZFSE` (`bvx-`, `bvxn`, `bvx1`, `bvx2`, `bvx$`) & `com.apple.decmpfs`
//! Type `11` inline / Type `12` chunked `PreparedCompressedWindow` integration tests.

use rxnu_apfs::consts::DECMPFS_MAGIC;
use rxnu_apfs::decmpfs::lzfse::{
    LZFSE_MAGIC_EOS, LZFSE_MAGIC_LZVN, LZFSE_MAGIC_UNCOMPRESSED, LZFSE_MAGIC_V1, LZFSE_MAGIC_V2,
};
use rxnu_apfs::decmpfs::{
    decode_decmpfs_lzfse_inline, decode_prepared_window, decompress_lzfse_into, DecmpfsCodec,
    DecmpfsHeader, PreparedCompressedWindow, DECMPFS_TYPE_LZFSE_INLINE,
};

struct FseWriter {
    buf: Vec<u8>,
    accum: u64,
    bits: u32,
}

impl FseWriter {
    fn new() -> Self {
        Self { buf: Vec::new(), accum: 0, bits: 0 }
    }
    fn push(&mut self, val: u32, n: u32) {
        if n == 0 {
            return;
        }
        let mask = if n >= 32 { u64::MAX } else { (1u64 << n) - 1 };
        self.accum |= ((val as u64) & mask) << self.bits;
        self.bits += n;
        while self.bits >= 8 {
            self.buf.push((self.accum & 0xFF) as u8);
            self.accum >>= 8;
            self.bits -= 8;
        }
    }
    fn finish(mut self) -> (Vec<u8>, i32) {
        if self.bits > 0 {
            self.buf.push((self.accum & 0xFF) as u8);
            let ib = (self.bits as i32) - 8;
            (self.buf, ib)
        } else {
            (self.buf, 0)
        }
    }
}

fn single_symbol_freq(len: usize, nstates: usize, sym: usize) -> Vec<u16> {
    let mut f = vec![0u16; len];
    f[sym] = nstates as u16;
    f
}

fn encode_lit_fse_4way(lits: &[u8], freq: &[u16; 256]) -> (Vec<u8>, i32, [u16; 4]) {
    let nstates = 1024usize;
    let n_clz = nstates.leading_zeros();
    let mut enc = [(0i32, 0u32, 0i32, 0i32); 256];
    let mut off = 0i32;
    for (i, &fr) in freq.iter().enumerate() {
        if fr == 0 {
            continue;
        }
        let f = fr as usize;
        let k = f.leading_zeros() - n_clz;
        let s0 = (f << k) as i32 - nstates as i32;
        let d0 = off - f as i32 + (nstates >> k) as i32;
        let d1 = if k > 0 { off - f as i32 + (nstates >> (k - 1)) as i32 } else { off - f as i32 };
        enc[i] = (s0, k, d0, d1);
        off += f as i32;
    }
    let mut st = [0usize; 4];
    let mut w = FseWriter::new();
    for i in (0..lits.len()).rev() {
        let lane = i % 4;
        let (s0, k, d0, d1) = enc[lits[i] as usize];
        let nb = if st[lane] as i32 >= s0 { k } else { k - 1 };
        w.push(st[lane] as u32, nb);
        st[lane] = if st[lane] as i32 >= s0 {
            (d0 + (st[lane] >> k) as i32) as usize
        } else {
            (d1 + (st[lane] >> (k - 1)) as i32) as usize
        };
    }
    let (bytes, ib) = w.finish();
    (bytes, ib, [st[0] as u16, st[1] as u16, st[2] as u16, st[3] as u16])
}

/// Builds a valid spec-compliant `bvx1` block encoding `lits` followed by 1 LZ77 match `(m_len, d)`.
fn build_bvx1_lz77_block(lits: &[u8], m_len: usize, d: usize, n_raw: usize) -> Vec<u8> {
    assert!(lits.len() <= 15 && m_len <= 15 && d <= 3);
    let mut lit_freq = [0u16; 256];
    // Give 256 states to each distinct symbol in [b'A', b'B', b'C', b'D'].
    for b in [b'A', b'B', b'C', b'D'] {
        lit_freq[b as usize] = 256;
    }
    let (lit_payload, lit_bits, lit_st) = encode_lit_fse_4way(lits, &lit_freq);
    let l_freq = single_symbol_freq(20, 64, lits.len());
    let m_freq = single_symbol_freq(20, 64, m_len);
    let d_freq = single_symbol_freq(64, 256, d);

    let mut hdr = vec![0u8; 772];
    let n_payload = lit_payload.len();
    hdr[0..4].copy_from_slice(&LZFSE_MAGIC_V1.to_le_bytes());
    hdr[4..8].copy_from_slice(&(n_raw as u32).to_le_bytes());
    hdr[8..12].copy_from_slice(&(n_payload as u32).to_le_bytes());
    hdr[12..16].copy_from_slice(&(lits.len() as u32).to_le_bytes());
    hdr[16..20].copy_from_slice(&1u32.to_le_bytes()); // n_matches = 1
    hdr[20..24].copy_from_slice(&(lit_payload.len() as u32).to_le_bytes());
    hdr[24..28].copy_from_slice(&0u32.to_le_bytes()); // n_lmd_payload = 0 (single-symbol FSE)
    hdr[28..32].copy_from_slice(&lit_bits.to_le_bytes());
    for (i, s) in lit_st.iter().enumerate() {
        hdr[32 + i * 2..34 + i * 2].copy_from_slice(&s.to_le_bytes());
    }
    let mut off = 50usize;
    for v in &l_freq {
        hdr[off..off + 2].copy_from_slice(&v.to_le_bytes());
        off += 2;
    }
    for v in &m_freq {
        hdr[off..off + 2].copy_from_slice(&v.to_le_bytes());
        off += 2;
    }
    for v in &d_freq {
        hdr[off..off + 2].copy_from_slice(&v.to_le_bytes());
        off += 2;
    }
    for v in &lit_freq {
        hdr[off..off + 2].copy_from_slice(&v.to_le_bytes());
        off += 2;
    }
    hdr.extend_from_slice(&lit_payload);
    hdr
}

fn pack_v2_freq(freqs: &[u16]) -> Vec<u8> {
    let mut w = FseWriter::new();
    for &f in freqs {
        match f {
            0 => w.push(0b00, 2),
            1 => w.push(0b10, 2),
            2 => w.push(0b001, 3),
            3 => w.push(0b101, 3),
            4 => w.push(0b0_0011, 5),
            5 => w.push(0b0_1011, 5),
            6 => w.push(0b1_0011, 5),
            7 => w.push(0b1_1011, 5),
            8..=23 => w.push(0b0111 | (((f - 8) as u32) << 4), 8),
            24..=1047 => w.push(0b1111 | (((f - 24) as u32) << 4), 14),
            _ => panic!("freq out of range"),
        }
    }
    w.finish().0
}

fn build_bvx2_lz77_block(lits: &[u8], m_len: usize, d: usize, n_raw: usize) -> Vec<u8> {
    let mut lit_freq = [0u16; 256];
    for b in [b'A', b'B', b'C', b'D'] {
        lit_freq[b as usize] = 256;
    }
    let (lit_payload, lit_bits, lit_st) = encode_lit_fse_4way(lits, &lit_freq);
    let mut freqs = vec![0u16; 360];
    freqs[lits.len()] = 64;
    freqs[20 + m_len] = 64;
    freqs[40 + d] = 256;
    for b in [b'A', b'B', b'C', b'D'] {
        freqs[104 + b as usize] = 256;
    }
    let packed_freq = pack_v2_freq(&freqs);
    let header_size = 32 + packed_freq.len();
    let p0: u64 = (lits.len() as u64)
        | ((lit_payload.len() as u64) << 20)
        | (1u64 << 40)
        | (((lit_bits + 7) as u64 & 7) << 60);
    let p1: u64 = (lit_st[0] as u64)
        | ((lit_st[1] as u64) << 10)
        | ((lit_st[2] as u64) << 20)
        | ((lit_st[3] as u64) << 30)
        | (7u64 << 60);
    let p2: u64 = header_size as u64;

    let mut out = Vec::with_capacity(header_size + lit_payload.len());
    out.extend_from_slice(&LZFSE_MAGIC_V2.to_le_bytes());
    out.extend_from_slice(&(n_raw as u32).to_le_bytes());
    out.extend_from_slice(&p0.to_le_bytes());
    out.extend_from_slice(&p1.to_le_bytes());
    out.extend_from_slice(&p2.to_le_bytes());
    out.extend_from_slice(&packed_freq);
    out.extend_from_slice(&lit_payload);
    out
}

#[test]
fn test_lzfse_bvx_uncompressed_and_lzvn_blocks() {
    let raw = b"Hello APFS LZFSE!";
    let mut stream = Vec::new();
    stream.extend_from_slice(&LZFSE_MAGIC_UNCOMPRESSED.to_le_bytes());
    stream.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    stream.extend_from_slice(raw);
    stream.extend_from_slice(&LZFSE_MAGIC_EOS.to_le_bytes());
    let mut out = vec![0u8; raw.len()];
    let n = decompress_lzfse_into(&stream, &mut out).unwrap();
    assert_eq!(&out[..n], raw);

    // LZVN literal block (`0xE0 | len` = `0xE4` for 4 bytes) + EOS (`0x06`).
    let lzvn_payload = [0xE4u8, b'R', b'X', b'N', b'U', 0x06];
    let mut lzvn_stream = Vec::new();
    lzvn_stream.extend_from_slice(&LZFSE_MAGIC_LZVN.to_le_bytes());
    lzvn_stream.extend_from_slice(&4u32.to_le_bytes());
    lzvn_stream.extend_from_slice(&(lzvn_payload.len() as u32).to_le_bytes());
    lzvn_stream.extend_from_slice(&lzvn_payload);
    lzvn_stream.extend_from_slice(&LZFSE_MAGIC_EOS.to_le_bytes());
    let mut out2 = [0u8; 4];
    let n2 = decompress_lzfse_into(&lzvn_stream, &mut out2).unwrap();
    assert_eq!(&out2[..n2], b"RXNU");
}

#[test]
fn test_lzfse_bvx1_and_bvx2_fse_lz77_backreference() {
    let lits = b"ABCD";
    // Overlapping LZ77 match: distance = 2, length = 6 -> repeats "CD" 3 times -> "ABCDCDCDCD"
    let expected = b"ABCDCDCDCD";
    let mut s1 = build_bvx1_lz77_block(lits, 6, 2, expected.len());
    s1.extend_from_slice(&LZFSE_MAGIC_EOS.to_le_bytes());
    let mut out1 = vec![0u8; expected.len()];
    assert_eq!(decompress_lzfse_into(&s1, &mut out1).unwrap(), expected.len());
    assert_eq!(&out1, expected);

    let mut s2 = build_bvx2_lz77_block(lits, 6, 2, expected.len());
    s2.extend_from_slice(&LZFSE_MAGIC_EOS.to_le_bytes());
    let mut out2 = vec![0u8; expected.len()];
    assert_eq!(decompress_lzfse_into(&s2, &mut out2).unwrap(), expected.len());
    assert_eq!(&out2, expected);
}

#[test]
fn test_decmpfs_type11_inline_and_type12_prepared_window() {
    assert_eq!(DECMPFS_MAGIC, 0x636D_7066);
    // Type 11 `0xFF` raw escape
    let mut esc = vec![0xFFu8];
    esc.extend_from_slice(b"INLINE_RAW");
    assert_eq!(decode_decmpfs_lzfse_inline(&esc, 10).unwrap(), b"INLINE_RAW");

    // Type 11 inline `bvx1` FSE + LZ77
    let mut inline_bvx1 = build_bvx1_lz77_block(b"ABAB", 4, 2, 8);
    inline_bvx1.extend_from_slice(&LZFSE_MAGIC_EOS.to_le_bytes());
    assert_eq!(DECMPFS_TYPE_LZFSE_INLINE, 11);
    assert_eq!(decode_decmpfs_lzfse_inline(&inline_bvx1, 8).unwrap(), b"ABABABAB");

    // Type 12 chunked `PreparedCompressedWindow::DecodeChunk` -> `decode_prepared_window`
    let mut chunk = build_bvx2_lz77_block(b"ABCD", 6, 2, 10);
    chunk.extend_from_slice(&LZFSE_MAGIC_EOS.to_le_bytes());
    let prep = PreparedCompressedWindow::DecodeChunk {
        oid: 42,
        chunk_idx: 0,
        win_base: 0,
        codec: DecmpfsCodec::Lzfse,
        expected: 10,
        comp_buf: chunk,
    };
    let dec = decode_prepared_window(prep).unwrap().expect("decoded window");
    assert_eq!(dec.oid, 42);
    assert_eq!(dec.chunk_idx, Some(0));
    assert_eq!(&*dec.win_bytes, b"ABCDCDCDCD");
    let _ = DecmpfsHeader { comp_type: 12, uncompressed_size: 10 };
}
