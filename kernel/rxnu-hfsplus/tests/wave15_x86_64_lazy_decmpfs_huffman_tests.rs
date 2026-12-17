//! Wave 15 (`Phase LI`, `M254`, `v50.0.0` Golden Jubilee GA) — Unit & Integration Tests for
//! `O(1)` `mru_fast` Sequential `4 KiB` Sub-Chunk Hit Accounting (`DecmpfsChunkLruCache` /
//! `DecmpfsScratchPool`) and `9`-Bit Primary Huffman LUT (`1..=15` Bits) Fixed/Dynamic DEFLATE.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rxnu_hfsplus::consts::*;
use rxnu_hfsplus::deflate_lzvn::{
    decompress_zlib_or_raw_deflate, decompress_zlib_or_raw_deflate_into,
};
use rxnu_hfsplus::xattr_decmpfs::{DecmpfsChunkLruCache, DecmpfsScratchPool};
use rxnu_hfsplus::HfsError;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self { out: Vec::new(), acc: 0, bits: 0 }
    }

    fn write_bits_lsb(&mut self, val: u32, n: u8) {
        if n == 0 {
            return;
        }
        self.acc |= ((val as u64) & ((1u64 << n) - 1)) << self.bits;
        self.bits += n;
        while self.bits >= 8 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }

    fn write_huffman(&mut self, canonical_code: u16, len: u8) {
        for shift in (0..len).rev() {
            self.write_bits_lsb(((canonical_code >> shift) & 1) as u32, 1);
        }
    }

    fn align_to_byte(&mut self) {
        if self.bits > 0 {
            self.out.push((self.acc & 0xFF) as u8);
            self.acc = 0;
            self.bits = 0;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.align_to_byte();
        self.out
    }
}

fn canonical_codes(lengths: &[u8]) -> Vec<u16> {
    let mut bl_count = [0u16; 16];
    for &l in lengths {
        if l > 0 {
            bl_count[l as usize] += 1;
        }
    }
    let mut next_code = [0u16; 16];
    let mut code = 0u32;
    for bits in 1..=15 {
        code = (code + bl_count[bits - 1] as u32) << 1;
        next_code[bits] = code as u16;
    }
    let mut out = vec![0u16; lengths.len()];
    for (sym, &l) in lengths.iter().enumerate() {
        if l > 0 {
            out[sym] = next_code[l as usize];
            next_code[l as usize] = next_code[l as usize].wrapping_add(1);
        }
    }
    out
}

fn find_len_code(length: usize) -> (usize, u32, u8) {
    for i in (0..29).rev() {
        let base = LENGTH_BASE[i] as usize;
        let eb = LENGTH_EXTRA[i];
        if length >= base && length - base <= ((1usize << eb) - 1) {
            return (257 + i, (length - base) as u32, eb);
        }
    }
    unreachable!()
}

fn find_dist_code(dist: usize) -> (usize, u32, u8) {
    for i in (0..30).rev() {
        let base = DIST_BASE[i] as usize;
        if dist >= base {
            return (i, (dist - base) as u32, DIST_EXTRA[i]);
        }
    }
    unreachable!()
}

#[derive(Clone, Copy)]
enum DeflateToken {
    Lit(u8),
    Match { len: usize, dist: usize },
}

fn emit_tokens(
    bw: &mut BitWriter,
    tokens: &[DeflateToken],
    lit_codes: &[u16],
    lit_lens: &[u8],
    dist_codes: &[u16],
    dist_lens: &[u8],
) {
    for &tok in tokens {
        match tok {
            DeflateToken::Lit(b) => bw.write_huffman(lit_codes[b as usize], lit_lens[b as usize]),
            DeflateToken::Match { len, dist } => {
                let (lsym, lextra, lbits) = find_len_code(len);
                bw.write_huffman(lit_codes[lsym], lit_lens[lsym]);
                bw.write_bits_lsb(lextra, lbits);
                let (dsym, dextra, dbits) = find_dist_code(dist);
                bw.write_huffman(dist_codes[dsym], dist_lens[dsym]);
                bw.write_bits_lsb(dextra, dbits);
            }
        }
    }
    bw.write_huffman(lit_codes[256], lit_lens[256]);
}

/// Compresses `raw` into a genuine `BTYPE=01` Fixed-Huffman RFC 1950 `zlib` stream using 4-byte hash LZ77!
fn encode_zlib_fixed_huffman(raw: &[u8]) -> Vec<u8> {
    let mut lit_lens = [0u8; 288];
    lit_lens[0..144].fill(8);
    lit_lens[144..256].fill(9);
    lit_lens[256..280].fill(7);
    lit_lens[280..288].fill(8);
    let dist_lens = [5u8; 32];
    let lit_codes = canonical_codes(&lit_lens);
    let dist_codes = canonical_codes(&dist_lens);

    let mut tokens = Vec::new();
    let mut head = [-1i32; 4096];
    let mut pos = 0usize;
    let hash4 = |s: &[u8], p: usize| -> usize {
        (((s[p] as usize) * 251)
            ^ ((s[p + 1] as usize) << 4)
            ^ ((s[p + 2] as usize) << 7)
            ^ (s[p + 3] as usize))
            & 4095
    };
    while pos < raw.len() {
        let mut best: Option<(usize, usize)> = None;
        if pos + 4 <= raw.len() {
            let h = hash4(raw, pos);
            let prev = head[h];
            head[h] = pos as i32;
            if prev >= 0 && (1..=32_768).contains(&(pos - prev as usize)) {
                let p = prev as usize;
                let max_l = (raw.len() - pos).min(258);
                let mut mlen = 0usize;
                while mlen < max_l && raw[p + mlen] == raw[pos + mlen] {
                    mlen += 1;
                }
                if mlen >= 4 {
                    best = Some((mlen, pos - p));
                }
            }
        }
        if let Some((len, dist)) = best {
            tokens.push(DeflateToken::Match { len, dist });
            for step in 1..len {
                if pos + step + 4 <= raw.len() {
                    head[hash4(raw, pos + step)] = (pos + step) as i32;
                }
            }
            pos += len;
        } else {
            tokens.push(DeflateToken::Lit(raw[pos]));
            pos += 1;
        }
    }

    let mut bw = BitWriter::new();
    bw.out.extend_from_slice(&[0x78, 0x9C]);
    bw.write_bits_lsb(1, 1);
    bw.write_bits_lsb(0b01, 2);
    emit_tokens(&mut bw, &tokens, &lit_codes, &lit_lens, &dist_codes, &dist_lens);
    bw.finish()
}

/// Emits a `BTYPE=10` Dynamic-Huffman block into `bw` (using `CLEN` RLE opcodes `16`, `17`, `18`!).
fn write_dynamic_block(
    bw: &mut BitWriter,
    bfinal: bool,
    lit_lens: &[u8],
    dist_lens: &[u8],
    tokens: &[DeflateToken],
) {
    bw.write_bits_lsb(u32::from(bfinal), 1);
    bw.write_bits_lsb(0b10, 2);
    bw.write_bits_lsb((lit_lens.len() - 257) as u32, 5);
    bw.write_bits_lsb((dist_lens.len() - 1) as u32, 5);
    bw.write_bits_lsb(19 - 4, 4);

    let mut clen_lens = [0u8; 19];
    for (idx, slot) in clen_lens.iter_mut().enumerate() {
        *slot = if idx < 13 { 4 } else { 5 };
    }
    for &sym in &CLEN_ORDER {
        bw.write_bits_lsb(clen_lens[sym] as u32, 3);
    }
    let clen_codes = canonical_codes(&clen_lens);

    let mut combined = Vec::with_capacity(lit_lens.len() + dist_lens.len());
    combined.extend_from_slice(lit_lens);
    combined.extend_from_slice(dist_lens);

    let mut i = 0usize;
    while i < combined.len() {
        let v = combined[i];
        let mut run = 1usize;
        while i + run < combined.len() && combined[i + run] == v {
            run += 1;
        }
        if v == 0 && run >= 11 {
            let take = run.min(138);
            bw.write_huffman(clen_codes[18], clen_lens[18]);
            bw.write_bits_lsb((take - 11) as u32, 7);
            i += take;
        } else if v == 0 && run >= 3 {
            let take = run.min(10);
            bw.write_huffman(clen_codes[17], clen_lens[17]);
            bw.write_bits_lsb((take - 3) as u32, 3);
            i += take;
        } else {
            bw.write_huffman(clen_codes[v as usize], clen_lens[v as usize]);
            i += 1;
            let mut rem = run - 1;
            while rem >= 3 {
                let take = rem.min(6);
                bw.write_huffman(clen_codes[16], clen_lens[16]);
                bw.write_bits_lsb((take - 3) as u32, 2);
                i += take;
                rem -= take;
            }
        }
    }

    let lit_codes = canonical_codes(lit_lens);
    let dist_codes = canonical_codes(dist_lens);
    emit_tokens(bw, tokens, &lit_codes, lit_lens, &dist_codes, dist_lens);
}

/// (b) `O(1)` `mru_fast` sequential `4 KiB` sub-chunk reads report exact chunk hit counts and
/// stay coherent across `get`, `insert`, eviction (`1`-chunk & `2`-chunk budgets), `clear`, and `DecmpfsScratchPool`!
#[test]
fn test_w15_o1_mru_fast_slot_sequential_4k_exact_hits_and_eviction_coherence() {
    assert_eq!(DECMPFS_SCRATCH_POOL_CAPACITY, 4);

    let mut pool = DecmpfsScratchPool::new();
    assert!(pool.is_empty());
    let mut taken = Vec::new();
    for _ in 0..6 {
        let (c, d) = pool.take();
        assert!(c.capacity() >= DECMPFS_CHUNK_SIZE + 64 && d.capacity() >= DECMPFS_CHUNK_SIZE);
        taken.push((c, d));
    }
    for (mut c, mut d) in taken {
        c.extend_from_slice(b"dirty_comp");
        d.extend_from_slice(b"dirty_decomp");
        pool.put(c, d);
    }
    assert_eq!(pool.len(), DECMPFS_SCRATCH_POOL_CAPACITY);
    let (reused_c, reused_d) = pool.take();
    assert!(reused_c.is_empty() && reused_c.capacity() >= DECMPFS_CHUNK_SIZE + 64);
    assert!(reused_d.is_empty() && reused_d.capacity() >= DECMPFS_CHUNK_SIZE);

    let mut cache = DecmpfsChunkLruCache::with_max_bytes(2 * DECMPFS_CHUNK_SIZE);
    for chunk_idx in 0..4u32 {
        let fill = (0x10 + chunk_idx as u8).wrapping_mul(3);
        for sub_page in 0..16usize {
            let arc = match cache.get((777, chunk_idx)) {
                Some(hit) => hit,
                None => {
                    assert_eq!(sub_page, 0);
                    let fresh: Arc<[u8]> = Arc::from(vec![fill; DECMPFS_CHUNK_SIZE]);
                    cache.insert((777, chunk_idx), Arc::clone(&fresh));
                    fresh
                }
            };
            assert_eq!(arc[sub_page * 4096], fill);
        }
    }
    assert_eq!(cache.stats(), (2, 2 * DECMPFS_CHUNK_SIZE, 60, 4));
    assert!(cache.get((777, 0)).is_none() && cache.get((777, 1)).is_none());

    for _ in 0..6 {
        assert!(cache.get((777, 2)).is_some());
    }
    assert_eq!(cache.stats(), (2, 2 * DECMPFS_CHUNK_SIZE, 66, 4));
    cache.insert((777, 4), Arc::from(vec![0xEE; DECMPFS_CHUNK_SIZE]));
    assert!(cache.get((777, 3)).is_none(), "older chunk (777, 3) must be evicted");
    assert!(cache.get((777, 2)).is_some(), "MRU-promoted chunk (777, 2) must survive");

    let mut one = DecmpfsChunkLruCache::with_max_bytes(DECMPFS_CHUNK_SIZE);
    one.insert((1, 0), Arc::from(vec![0xAA; DECMPFS_CHUNK_SIZE]));
    assert_eq!(one.get((1, 0)).unwrap()[0], 0xAA);
    one.insert((1, 1), Arc::from(vec![0xBB; DECMPFS_CHUNK_SIZE]));
    assert!(one.get((1, 0)).is_none());
    assert_eq!(one.get((1, 1)).unwrap()[0], 0xBB);
    one.clear();
    assert!(one.get((1, 1)).is_none() && one.stats().0 == 0);
}

/// (d) `9`-bit primary Huffman LUT (`fast_lut: [u16; 512]`) + `10..=15`-bit fallback matches
/// complex Fixed (`BTYPE=01`), 15-bit Dynamic (`BTYPE=10`), Stored (`BTYPE=00`), and `< 9`-bit
/// exact-EOF raw DEFLATE payloads byte-for-byte!
#[test]
fn test_w15_9bit_huffman_lut_fixed_and_dynamic_1_to_15bit_deflate_byte_for_byte() {
    let mut fixed_plain: Vec<u8> = (0..=255u8).collect();
    while fixed_plain.len() < DECMPFS_CHUNK_SIZE {
        let take = (DECMPFS_CHUNK_SIZE - fixed_plain.len()).min(193);
        let start = fixed_plain.len() - 256;
        for k in 0..take {
            fixed_plain.push(fixed_plain[start + (k % 97)].wrapping_add((k & 3) as u8));
        }
    }
    let fixed_z = encode_zlib_fixed_huffman(&fixed_plain);
    let mut out64 = vec![0u8; DECMPFS_CHUNK_SIZE];
    assert_eq!(decompress_zlib_or_raw_deflate_into(&fixed_z, &mut out64).unwrap(), DECMPFS_CHUNK_SIZE);
    assert_eq!(out64, fixed_plain);

    let mut lit_lens = vec![0u8; 266];
    for sym in 0..13usize {
        lit_lens[sym] = (sym + 1) as u8;
    }
    lit_lens[257] = 14;
    lit_lens[200] = 15;
    lit_lens[256] = 15;

    let mut dist_lens = vec![0u8; 16];
    for d in 0..11usize {
        dist_lens[d] = (d + 1) as u8;
    }
    dist_lens[11] = 12;
    dist_lens[15] = 12;

    let mut dyn_tokens = Vec::new();
    let mut dyn_expected = Vec::new();
    for round in 0..40usize {
        for sym in 0..13u8 {
            dyn_tokens.push(DeflateToken::Lit(sym));
            dyn_expected.push(sym);
        }
        dyn_tokens.push(DeflateToken::Lit(200));
        dyn_expected.push(200);
        let use_d = if round % 2 == 1 && dyn_expected.len() >= 195 { 195 } else { 4 };
        dyn_tokens.push(DeflateToken::Match { len: 3, dist: use_d });
        for _ in 0..3 {
            dyn_expected.push(dyn_expected[dyn_expected.len() - use_d]);
        }
    }

    let mut bw = BitWriter::new();
    bw.out.extend_from_slice(&[0x78, 0x01]);
    write_dynamic_block(&mut bw, false, &lit_lens, &dist_lens, &dyn_tokens);

    let stored_chunk: Vec<u8> = (0..65_000usize).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    bw.write_bits_lsb(0, 1);
    bw.write_bits_lsb(0b00, 2);
    bw.align_to_byte();
    let slen = stored_chunk.len() as u16;
    bw.out.extend_from_slice(&slen.to_le_bytes());
    bw.out.extend_from_slice(&(!slen).to_le_bytes());
    bw.out.extend_from_slice(&stored_chunk);

    write_dynamic_block(&mut bw, true, &lit_lens, &dist_lens, &dyn_tokens);
    let multi_stream = bw.finish();

    let mut multi_expected = Vec::new();
    multi_expected.extend_from_slice(&dyn_expected);
    multi_expected.extend_from_slice(&stored_chunk);
    multi_expected.extend_from_slice(&dyn_expected);
    assert!(multi_expected.len() > DECMPFS_CHUNK_SIZE);

    assert_eq!(
        decompress_zlib_or_raw_deflate(&multi_stream, multi_expected.len() + 64).unwrap(),
        multi_expected
    );
    let mut exact_slice = vec![0u8; multi_expected.len()];
    assert_eq!(
        decompress_zlib_or_raw_deflate_into(&multi_stream, &mut exact_slice).unwrap(),
        multi_expected.len()
    );
    assert_eq!(exact_slice, multi_expected);

    let mut tiny_lit = vec![0u8; 257];
    tiny_lit[b'A' as usize] = 1;
    tiny_lit[b'B' as usize] = 2;
    tiny_lit[256] = 2;
    let mut raw_bw = BitWriter::new();
    write_dynamic_block(
        &mut raw_bw,
        true,
        &tiny_lit,
        &[1u8; 1],
        &[DeflateToken::Lit(b'A'), DeflateToken::Lit(b'B')],
    );
    let mut tiny_out = [0u8; 8];
    assert_eq!(decompress_zlib_or_raw_deflate_into(&raw_bw.finish(), &mut tiny_out).unwrap(), 2);
    assert_eq!(&tiny_out[..2], b"AB");

    let mut corrupt_hdr = BitWriter::new();
    corrupt_hdr.write_bits_lsb(1, 1);
    corrupt_hdr.write_bits_lsb(0b10, 2);
    corrupt_hdr.write_bits_lsb(0, 5);
    corrupt_hdr.write_bits_lsb(0, 5);
    corrupt_hdr.write_bits_lsb(15, 4);
    for &s in &CLEN_ORDER {
        corrupt_hdr.write_bits_lsb(if s <= 1 { 1 } else { 0 }, 3);
    }
    for idx in 0..258 {
        corrupt_hdr.write_bits_lsb(if idx < 3 { 1 } else { 0 }, 1);
    }
    assert_eq!(
        decompress_zlib_or_raw_deflate_into(&corrupt_hdr.finish(), &mut tiny_out).unwrap_err(),
        HfsError::CorruptBTree
    );
}
