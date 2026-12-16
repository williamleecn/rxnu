//! Wave 15 (`Phase LI`, `M254`, `v50.0.0` Golden Jubilee GA) — Integration & Unit Tests for
//! `256 KiB` Lazy `decmpfs` Page-Source on Multi-MiB Universal2 (`x86_64` + `arm64e`) Binaries,
//! `O(1)` `mru_fast` Sequential `4 KiB` Sub-Chunk Hit Accounting, `read_file_at` Single-Chunk
//! Header Probes & RAII `DecmpfsScratchPool` Recovery, and `9`-Bit Primary Huffman LUT (`1..=15` Bits).

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use rxnu_hfsplus::consts::*;
use rxnu_hfsplus::deflate_lzvn::{
    decompress_zlib_or_raw_deflate, decompress_zlib_or_raw_deflate_into,
};
use rxnu_hfsplus::xattr_decmpfs::{
    DecmpfsChunkLruCache, DecmpfsScratchPool, ATTR_RECORD_INLINE_DATA, DECMPFS_MAGIC, UF_COMPRESSED,
};
use rxnu_hfsplus::{HfsError, HfsPlusVolume};
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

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

fn make_lzvn_chunk(seed: u8, len: usize) -> (Vec<u8>, Vec<u8>) {
    let mut plain = Vec::with_capacity(len);
    let mut lzvn = Vec::new();
    let mut motif_idx = 0u8;
    while plain.len() < len {
        let rem = len - plain.len();
        if rem >= 256 {
            let mut motif = [0u8; 16];
            for (i, slot) in motif.iter_mut().enumerate() {
                *slot = seed.wrapping_add(motif_idx.wrapping_mul(17)).wrapping_add(i as u8);
            }
            motif_idx = motif_idx.wrapping_add(1);
            lzvn.extend_from_slice(&[0xE0, 0x00]);
            lzvn.extend_from_slice(&motif);
            plain.extend_from_slice(&motif);
            lzvn.extend_from_slice(&[5 << 3, 16, 0xF0, 216]);
            for _ in 0..15 {
                plain.extend_from_slice(&motif);
            }
        } else {
            let take = rem.min(15);
            lzvn.push(0xE0 | (take as u8));
            for i in 0..take {
                let b = seed.wrapping_add(i as u8) ^ 0x3C;
                lzvn.push(b);
                plain.push(b);
            }
        }
    }
    lzvn.push(0x06);
    (plain, lzvn)
}

struct TrackingBlockDevice {
    data: Vec<u8>,
    block_size: usize,
    read_calls: AtomicU64,
    touched_alloc_blocks: Mutex<BTreeSet<u32>>,
}

impl TrackingBlockDevice {
    fn new(data: Vec<u8>, block_size: usize) -> Arc<Self> {
        Arc::new(Self {
            data,
            block_size,
            read_calls: AtomicU64::new(0),
            touched_alloc_blocks: Mutex::new(BTreeSet::new()),
        })
    }

    fn has_touched_any_in_range(&self, start_blk: u32, end_blk_inclusive: u32) -> bool {
        let set = self.touched_alloc_blocks.lock().unwrap();
        (start_blk..=end_blk_inclusive).any(|b| set.contains(&b))
    }
}

impl BlockDevice for TrackingBlockDevice {
    fn total_sectors(&self) -> u64 {
        (self.data.len() / SECTOR_SIZE) as u64
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        let start = (lba as usize).checked_mul(SECTOR_SIZE).ok_or(StorageError::OutOfBounds)?;
        let end = start.checked_add(dst.len()).ok_or(StorageError::OutOfBounds)?;
        if end > self.data.len() {
            return Err(StorageError::OutOfBounds);
        }
        dst.copy_from_slice(&self.data[start..end]);
        self.read_calls.fetch_add(1, Ordering::AcqRel);
        let mut set = self.touched_alloc_blocks.lock().unwrap();
        for b in ((start / self.block_size) as u32)..=((end.saturating_sub(1) / self.block_size) as u32) {
            set.insert(b);
        }
        Ok(())
    }

    fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}

fn write_bt_header_node(node: &mut [u8], node_sz: u16, root_leaf: u32, leaf_recs: u32, max_key: u16) {
    node[8] = BT_HEADER_NODE as u8;
    node[10..12].copy_from_slice(&1u16.to_be_bytes());
    let r = &mut node[14..56];
    r[0..2].copy_from_slice(&(if leaf_recs > 0 { 1u16 } else { 0u16 }).to_be_bytes());
    r[2..6].copy_from_slice(&root_leaf.to_be_bytes());
    r[6..10].copy_from_slice(&leaf_recs.to_be_bytes());
    r[10..14].copy_from_slice(&root_leaf.to_be_bytes());
    r[14..18].copy_from_slice(&root_leaf.to_be_bytes());
    r[18..20].copy_from_slice(&node_sz.to_be_bytes());
    r[20..22].copy_from_slice(&max_key.to_be_bytes());
    r[22..26].copy_from_slice(&2u32.to_be_bytes());
    r[37] = KEY_COMPARE_BINARY;
    r[38..42].copy_from_slice(&BT_BIG_KEYS_MASK.to_be_bytes());
    let nsz = node.len();
    node[nsz - 2..nsz].copy_from_slice(&14u16.to_be_bytes());
    node[nsz - 4..nsz - 2].copy_from_slice(&56u16.to_be_bytes());
}

fn append_leaf_records(node: &mut [u8], records: &[Vec<u8>]) {
    node[8] = BT_LEAF_NODE as u8;
    node[9] = 1;
    node[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());
    let nsz = node.len();
    let mut cur = 14usize;
    node[nsz - 2..nsz].copy_from_slice(&(cur as u16).to_be_bytes());
    for (i, rec) in records.iter().enumerate() {
        node[cur..cur + rec.len()].copy_from_slice(rec);
        cur += rec.len();
        let fpos = nsz - 2 * (i + 2);
        node[fpos..fpos + 2].copy_from_slice(&(cur as u16).to_be_bytes());
    }
}

fn make_catalog_file_rec(
    parent: u32,
    name: &str,
    cnid: u32,
    rsrc_start_blk: u32,
    rsrc_blks: u32,
    rsrc_sz: u64,
) -> Vec<u8> {
    let u16s: Vec<u16> = name.encode_utf16().collect();
    let klen = (6 + u16s.len() * 2) as u16;
    let mut rec = Vec::with_capacity(2 + klen as usize + 248);
    rec.extend_from_slice(&klen.to_be_bytes());
    rec.extend_from_slice(&parent.to_be_bytes());
    rec.extend_from_slice(&(u16s.len() as u16).to_be_bytes());
    for u in u16s {
        rec.extend_from_slice(&u.to_be_bytes());
    }
    if (rec.len() & 1) != 0 {
        rec.push(0);
    }
    let mut val = vec![0u8; 248];
    val[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    val[8..12].copy_from_slice(&cnid.to_be_bytes());
    val[41] = UF_COMPRESSED as u8;
    val[42..44].copy_from_slice(&(S_IFREG | 0o755).to_be_bytes());
    val[168..176].copy_from_slice(&rsrc_sz.to_be_bytes());
    val[180..184].copy_from_slice(&rsrc_blks.to_be_bytes());
    val[184..188].copy_from_slice(&rsrc_start_blk.to_be_bytes());
    val[188..192].copy_from_slice(&rsrc_blks.to_be_bytes());
    rec.extend_from_slice(&val);
    rec
}

fn make_decmpfs_attr_rec(cnid: u32, comp_type: u32, uncomp_sz: u64) -> Vec<u8> {
    let u16s: Vec<u16> = "com.apple.decmpfs".encode_utf16().collect();
    let klen = (12 + u16s.len() * 2) as u16;
    let mut rec = Vec::new();
    rec.extend_from_slice(&klen.to_be_bytes());
    rec.extend_from_slice(&0u16.to_be_bytes());
    rec.extend_from_slice(&cnid.to_be_bytes());
    rec.extend_from_slice(&0u32.to_be_bytes());
    rec.extend_from_slice(&(u16s.len() as u16).to_be_bytes());
    for u in u16s {
        rec.extend_from_slice(&u.to_be_bytes());
    }
    if (rec.len() & 1) != 0 {
        rec.push(0);
    }
    rec.extend_from_slice(&ATTR_RECORD_INLINE_DATA.to_be_bytes());
    rec.extend_from_slice(&0u64.to_be_bytes());
    rec.extend_from_slice(&16u32.to_be_bytes());
    rec.extend_from_slice(&DECMPFS_MAGIC.to_le_bytes());
    rec.extend_from_slice(&comp_type.to_le_bytes());
    rec.extend_from_slice(&uncomp_sz.to_le_bytes());
    rec
}

fn build_type4_rsrc_fork(encoded_chunks: &[Vec<u8>]) -> (Vec<u8>, Vec<usize>) {
    let mut rfork = vec![0u8; 260];
    rfork[0..4].copy_from_slice(&256u32.to_be_bytes());
    let n = encoded_chunks.len();
    rfork.extend_from_slice(&(n as u32).to_le_bytes());
    let mut rel_cursor = (4 + n * 8) as u32;
    let mut abs_starts = Vec::with_capacity(n);
    for ch in encoded_chunks {
        abs_starts.push(260 + (rel_cursor as usize));
        rfork.extend_from_slice(&rel_cursor.to_le_bytes());
        rfork.extend_from_slice(&(ch.len() as u32).to_le_bytes());
        rel_cursor += ch.len() as u32;
    }
    for ch in encoded_chunks {
        rfork.extend_from_slice(ch);
    }
    (rfork, abs_starts)
}

fn build_type8_rsrc_fork(encoded_chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut rfork = Vec::new();
    let mut off_cursor = ((encoded_chunks.len() + 1) * 4) as u32;
    rfork.extend_from_slice(&off_cursor.to_le_bytes());
    for ch in encoded_chunks {
        off_cursor += ch.len() as u32;
        rfork.extend_from_slice(&off_cursor.to_le_bytes());
    }
    for ch in encoded_chunks {
        rfork.extend_from_slice(ch);
    }
    rfork
}

/// Mounts a synthetic 4 KiB-block HFS+ volume containing `(name, cnid, comp_type, uncomp_sz, rfork)` files.
fn mount_synthetic_decmpfs_volume(
    files: &[(&str, u32, u32, u64, Vec<u8>)],
) -> (Arc<TrackingBlockDevice>, Arc<HfsPlusVolume>, Vec<(u32, u32)>) {
    let bsz = 4096usize;
    let mut cur_blk = 16u32;
    let mut spans = Vec::with_capacity(files.len());
    for (_, _, _, _, rfork) in files {
        let blks = ((rfork.len() + bsz - 1) / bsz).max(1) as u32;
        spans.push((cur_blk, blks));
        cur_blk += blks + 8;
    }
    let total_blks = cur_blk + 8;
    let mut img = vec![0u8; (total_blks as usize) * bsz];
    for ((_, _, _, _, rfork), &(start_blk, _)) in files.iter().zip(spans.iter()) {
        let off = (start_blk as usize) * bsz;
        img[off..off + rfork.len()].copy_from_slice(rfork);
    }

    let vh = &mut img[1024..1536];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&(files.len() as u32).to_be_bytes());
    vh[36..40].copy_from_slice(&1u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(bsz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blks.to_be_bytes());
    vh[272..280].copy_from_slice(&8192u64.to_be_bytes());
    vh[284..296].copy_from_slice(&[0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 2]);
    vh[352..360].copy_from_slice(&8192u64.to_be_bytes());
    vh[364..376].copy_from_slice(&[0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0, 2]);

    let mut cat_entries: Vec<(&str, Vec<u8>)> = files
        .iter()
        .zip(spans.iter())
        .map(|(&(name, cnid, _, _, ref rfork), &(sblk, nblks))| {
            (name, make_catalog_file_rec(2, name, cnid, sblk, nblks, rfork.len() as u64))
        })
        .collect();
    cat_entries.sort_by_key(|&(name, _)| name);
    let cat_recs: Vec<Vec<u8>> = cat_entries.into_iter().map(|(_, r)| r).collect();
    write_bt_header_node(&mut img[2 * bsz..3 * bsz], 4096, 1, cat_recs.len() as u32, 266);
    append_leaf_records(&mut img[3 * bsz..4 * bsz], &cat_recs);

    let mut attr_entries: Vec<(u32, Vec<u8>)> = files
        .iter()
        .map(|&(_, cnid, ctype, usz, _)| (cnid, make_decmpfs_attr_rec(cnid, ctype, usz)))
        .collect();
    attr_entries.sort_by_key(|&(cnid, _)| cnid);
    let attr_recs: Vec<Vec<u8>> = attr_entries.into_iter().map(|(_, r)| r).collect();
    write_bt_header_node(&mut img[4 * bsz..5 * bsz], 4096, 1, attr_recs.len() as u32, 266);
    append_leaf_records(&mut img[5 * bsz..6 * bsz], &attr_recs);

    let dev = TrackingBlockDevice::new(img, bsz);
    let vol = HfsPlusVolume::mount_auto(Arc::clone(&dev) as Arc<dyn BlockDevice>).unwrap();
    (dev, vol, spans)
}

/// (a) Multi-MiB Universal2 (`x86_64` first half + `arm64e` second half) Type-4 `zlib` file
/// opened via default `make_node_page_source` decodes `0` chunks at open and `0` `arm64e` chunks
/// when demand-paging the `x86_64` slice in `4 KiB` pages and `128 KiB` clusters!
#[test]
fn test_w15_universal2_multi_mib_type4_zlib_lazy_page_source_zero_arm64e_chunk_decode() {
    let bsz = 4096usize;
    let total_chunks = 64usize; // 64 * 64 KiB = 4 MiB Universal2 binary
    let half_chunks = 32usize; // 0..32 = 2 MiB x86_64 slice, 32..64 = 2 MiB arm64e slice
    let file_size = total_chunks * DECMPFS_CHUNK_SIZE;
    let x86_64_end = half_chunks * DECMPFS_CHUNK_SIZE;

    let mut fat_image = vec![0u8; file_size];
    fat_image[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    fat_image[4..8].copy_from_slice(&2u32.to_be_bytes());
    fat_image[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    fat_image[16..20].copy_from_slice(&4096u32.to_be_bytes());
    fat_image[20..24].copy_from_slice(&((x86_64_end - 4096) as u32).to_be_bytes());
    fat_image[28..32].copy_from_slice(&0x0100_000Cu32.to_be_bytes());
    fat_image[32..36].copy_from_slice(&0x8000_0002u32.to_be_bytes());
    fat_image[36..40].copy_from_slice(&(x86_64_end as u32).to_be_bytes());
    fat_image[40..44].copy_from_slice(&((file_size - x86_64_end) as u32).to_be_bytes());

    for c in 0..total_chunks {
        let base = c * DECMPFS_CHUNK_SIZE;
        let arch_tag: u8 = if c < half_chunks { 0x86 } else { 0xA6 };
        for j in (if c == 0 { 48 } else { 0 })..DECMPFS_CHUNK_SIZE {
            fat_image[base + j] = arch_tag
                .wrapping_add((c as u8).wrapping_mul(11))
                .wrapping_add((j & 31) as u8)
                .wrapping_add(((j >> 10) as u8).wrapping_mul(3));
        }
    }
    fat_image[4096..4100].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    fat_image[x86_64_end..x86_64_end + 4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());

    let mut encoded_chunks = Vec::with_capacity(total_chunks);
    for c in 0..total_chunks {
        let mut z =
            encode_zlib_fixed_huffman(&fat_image[c * DECMPFS_CHUNK_SIZE..(c + 1) * DECMPFS_CHUNK_SIZE]);
        z.resize(z.len().max(8192), 0);
        encoded_chunks.push(z);
    }

    let (rfork, chunk_rsrc_starts) = build_type4_rsrc_fork(&encoded_chunks);
    let (dev, vol, spans) =
        mount_synthetic_decmpfs_volume(&[("Universal2Framework", 100, 4, file_size as u64, rfork)]);
    let (rfork_start_blk, rfork_blks) = spans[0];
    let arm64e_unreached_first_blk = rfork_start_blk
        + ((chunk_rsrc_starts[half_chunks] + bsz - 1) / bsz) as u32
        + MAX_CLUSTER_READAHEAD_BLOCKS;
    let arm64e_last_blk = rfork_start_blk + rfork_blks - 1;
    assert!(arm64e_unreached_first_blk < arm64e_last_blk);

    let (_, info) = vol.lookup_path("/Universal2Framework", true).unwrap();
    let ps = vol.make_node_page_source(&info).unwrap();
    assert_eq!(ps.file_len(), file_size as u64);
    assert_eq!(vol.decmpfs_cache_stats(), (0, 0, 0, 0));
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (0, 0, 0, 0));
    assert!(!dev.has_touched_any_in_range(arm64e_unreached_first_blk, arm64e_last_blk));

    let mut page4k = [0u8; 4096];
    for page_idx in 0..256usize {
        let off = page_idx * 4096;
        assert_eq!(ps.read_at(off as u64, &mut page4k).unwrap(), 4096);
        assert_eq!(&page4k[..], &fat_image[off..off + 4096]);
    }
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (16, 16 * DECMPFS_CHUNK_SIZE, 240, 16));

    let mut cluster128k = vec![0u8; 128 * 1024];
    for cl_idx in 0..8usize {
        let off = (1024 * 1024) + cl_idx * (128 * 1024);
        assert_eq!(ps.read_at(off as u64, &mut cluster128k).unwrap(), 128 * 1024);
        assert_eq!(&cluster128k[..], &fat_image[off..off + 128 * 1024]);
    }

    assert_eq!(vol.decmpfs_cache_stats(), (0, 0, 0, 0));
    assert_eq!(
        vol.decmpfs_chunk_cache_stats(),
        (half_chunks, half_chunks * DECMPFS_CHUNK_SIZE, 240, 32)
    );
    assert!(!dev.has_touched_any_in_range(arm64e_unreached_first_blk, arm64e_last_blk));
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

/// (c) `read_file_at` partial header probe on `> 256 KiB` Type-4 (`zlib`) and Type-8 (`LZVN`) files
/// decodes ONLY chunk 0 (0 eager entries, 0 tail disk reads) and returns scratch buffers on `Err`!
#[test]
fn test_w15_read_file_at_partial_header_probe_decodes_only_chunk0_and_returns_scratch_on_err() {
    let nchunks = 8usize;
    let file_sz = nchunks * DECMPFS_CHUNK_SIZE;

    let mut expected4 = Vec::with_capacity(file_sz);
    let mut chunks4 = Vec::with_capacity(nchunks);
    for c in 0..nchunks {
        let raw: Vec<u8> = (0..DECMPFS_CHUNK_SIZE)
            .map(|j| ((c as u8).wrapping_mul(37)).wrapping_add((j & 15) as u8).wrapping_add((j >> 9) as u8))
            .collect();
        let mut z = encode_zlib_fixed_huffman(&raw);
        z.resize(z.len().max(8192), 0);
        chunks4.push(z);
        expected4.extend_from_slice(&raw);
    }
    let (rfork4, _) = build_type4_rsrc_fork(&chunks4);

    let mut expected8 = Vec::with_capacity(file_sz);
    let mut chunks8 = Vec::with_capacity(nchunks);
    for c in 0..nchunks {
        let (plain, mut lzvn) = make_lzvn_chunk(0x21 + (c as u8) * 19, DECMPFS_CHUNK_SIZE);
        lzvn.resize(lzvn.len().max(8192), 0);
        chunks8.push(lzvn);
        expected8.extend_from_slice(&plain);
    }
    let rfork8 = build_type8_rsrc_fork(&chunks8);

    let mut corrupt_chunks = chunks4.clone();
    corrupt_chunks[1] = vec![0x78, 0x9C, 0xFF, 0xFF, 0xFF, 0xFF];
    let (rfork_bad, _) = build_type4_rsrc_fork(&corrupt_chunks);

    let (dev, vol, spans) = mount_synthetic_decmpfs_volume(&[
        ("FatBinaryType4", 60, 4, file_sz as u64, rfork4),
        ("FatDylibType8.dylib", 61, 8, file_sz as u64, rfork8),
        ("CorruptChunk1Type4", 62, 4, file_sz as u64, rfork_bad),
    ]);
    let rfork4_tail_blk = spans[0].0 + spans[0].1 - 1;
    let rfork8_tail_blk = spans[1].0 + spans[1].1 - 1;

    let mut probe = [0u8; 4096];
    assert_eq!(vol.read_file_at("/FatBinaryType4", 0, &mut probe).unwrap(), 4096);
    assert_eq!(&probe[..], &expected4[..4096]);
    assert_eq!(vol.decmpfs_cache_stats(), (0, 0, 0, 0));
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (1, DECMPFS_CHUNK_SIZE, 0, 1));
    assert!(!dev.has_touched_any_in_range(rfork4_tail_blk, rfork4_tail_blk));

    assert_eq!(vol.read_file_at("/FatDylibType8.dylib", 0, &mut probe).unwrap(), 4096);
    assert_eq!(&probe[..], &expected8[..4096]);
    assert_eq!(vol.decmpfs_cache_stats(), (0, 0, 0, 0));
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (2, 2 * DECMPFS_CHUNK_SIZE, 0, 2));
    assert!(!dev.has_touched_any_in_range(rfork8_tail_blk, rfork8_tail_blk));

    assert_eq!(vol.read_file_at("/FatBinaryType4", 4096, &mut probe).unwrap(), 4096);
    assert_eq!(&probe[..], &expected4[4096..8192]);
    assert_eq!(vol.decmpfs_chunk_cache_stats(), (2, 2 * DECMPFS_CHUNK_SIZE, 1, 2));

    assert_eq!(
        vol.read_file_at("/CorruptChunk1Type4", DECMPFS_CHUNK_SIZE as u64, &mut probe).unwrap_err(),
        HfsError::CorruptBTree
    );
    assert_eq!(
        vol.read_file_at("/FatBinaryType4", DECMPFS_CHUNK_SIZE as u64, &mut probe).unwrap(),
        4096
    );
    assert_eq!(&probe[..], &expected4[DECMPFS_CHUNK_SIZE..DECMPFS_CHUNK_SIZE + 4096]);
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
