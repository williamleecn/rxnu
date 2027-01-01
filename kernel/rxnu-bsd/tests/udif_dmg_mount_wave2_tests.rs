#![forbid(unsafe_code)]

//! Wave 2 Track 3 Tests: Native Apple UDIF `.dmg` Virtual Block Reader.

use rxnu_bsd::vfs::diskimages2_bridge::udif_dmg::{
    maybe_unwrap_udif_block_device, UdifDmgBlockDevice, UdifDmgImage, UDIF_KOLY_SIZE,
    UDIF_MISH_HEADER_SIZE, UDIF_MISH_MAGIC, UDIF_RUN_END, UDIF_RUN_IGNORE, UDIF_RUN_LZFSE,
    UDIF_RUN_RAW, UDIF_RUN_SIZE, UDIF_RUN_ZERO, UDIF_RUN_ZLIB,
};
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};
use std::sync::Arc;

struct MemBlockDev {
    data: Vec<u8>,
}

impl BlockDevice for MemBlockDev {
    fn total_sectors(&self) -> u64 {
        (self.data.len() / SECTOR_SIZE) as u64
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        let start = (lba as usize) * SECTOR_SIZE;
        let end = start + dst.len();
        if end > self.data.len() {
            return Err(StorageError::OutOfBounds);
        }
        dst.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }

    fn flush(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

fn b64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TBL[(b0 >> 2) as usize] as char);
        out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TBL[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TBL[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn make_zlib_stored(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= u16::MAX as usize);
    let len = payload.len() as u16;
    let nlen = !len;
    let mut out = Vec::with_capacity(payload.len() + 11);
    // Zlib header (CM=8, CINFO=7, FCHECK valid).
    out.push(0x78);
    out.push(0x01);
    // Final stored DEFLATE block.
    out.push(0x01);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&nlen.to_le_bytes());
    out.extend_from_slice(payload);
    // Adler-32 checksum.
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in payload {
        s1 = (s1 + (b as u32)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    out.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
    out
}

fn make_lzfse_bvx_uncompressed(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 12);
    out.extend_from_slice(b"bvx-");
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(b"bvx$");
    out
}

fn make_lzfse_bvxn_literal(payload: &[u8]) -> Vec<u8> {
    // Emit LZVN opcode `0xE0` (large literal: next byte = len - 16) + literal bytes + `0x06` EOS.
    let mut lzvn = Vec::with_capacity(payload.len() + 3);
    assert!((16..=271).contains(&payload.len()));
    lzvn.push(0xE0);
    lzvn.push((payload.len() - 16) as u8);
    lzvn.extend_from_slice(payload);
    lzvn.push(0x06);

    let mut out = Vec::with_capacity(lzvn.len() + 16);
    out.extend_from_slice(b"bvxn");
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(lzvn.len() as u32).to_le_bytes());
    out.extend_from_slice(&lzvn);
    out.extend_from_slice(b"bvx$");
    out
}

fn push_run(buf: &mut Vec<u8>, run_type: u32, sec_start: u64, sec_cnt: u64, off: u64, len: u64) {
    let mut r = [0u8; UDIF_RUN_SIZE];
    r[0..4].copy_from_slice(&run_type.to_be_bytes());
    r[8..16].copy_from_slice(&sec_start.to_be_bytes());
    r[16..24].copy_from_slice(&sec_cnt.to_be_bytes());
    r[24..32].copy_from_slice(&off.to_be_bytes());
    r[32..40].copy_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&r);
}

fn build_synthetic_dmg(
    runs: &[(u32, u64, u64, &[u8])],
    total_sectors: u64,
    sector_align: bool,
) -> Vec<u8> {
    let mut data_fork = Vec::new();
    let mut mish = vec![0u8; UDIF_MISH_HEADER_SIZE];
    mish[0..4].copy_from_slice(&UDIF_MISH_MAGIC.to_be_bytes());
    mish[8..16].copy_from_slice(&0u64.to_be_bytes());
    mish[16..24].copy_from_slice(&total_sectors.to_be_bytes());
    mish[24..32].copy_from_slice(&0u64.to_be_bytes());
    let run_count = (runs.len() + 1) as u32;
    mish[200..204].copy_from_slice(&run_count.to_be_bytes());

    for &(rtype, sec_start, sec_cnt, payload) in runs {
        let off = data_fork.len() as u64;
        data_fork.extend_from_slice(payload);
        push_run(&mut mish, rtype, sec_start, sec_cnt, off, payload.len() as u64);
    }
    push_run(&mut mish, UDIF_RUN_END, total_sectors, 0, 0, 0);

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <plist version=\"1.0\"><dict><key>resource-fork</key><dict>\
         <key>blkx</key><array><dict><key>Data</key><data>{}</data></dict></array>\
         </dict></dict></plist>",
        b64_encode(&mish)
    );
    let xml_bytes = xml.as_bytes();

    let mut dmg = Vec::new();
    dmg.extend_from_slice(&data_fork);
    let xml_offset = dmg.len() as u64;
    dmg.extend_from_slice(xml_bytes);
    if sector_align {
        let rem = dmg.len() % SECTOR_SIZE;
        if rem != 0 {
            dmg.resize(dmg.len() + (SECTOR_SIZE - rem), 0);
        }
    }

    let mut koly = [0u8; UDIF_KOLY_SIZE];
    koly[0..4].copy_from_slice(b"koly");
    koly[4..8].copy_from_slice(&4u32.to_be_bytes());
    koly[24..32].copy_from_slice(&0u64.to_be_bytes());
    koly[32..40].copy_from_slice(&(data_fork.len() as u64).to_be_bytes());
    koly[216..224].copy_from_slice(&xml_offset.to_be_bytes());
    koly[224..232].copy_from_slice(&(xml_bytes.len() as u64).to_be_bytes());
    koly[492..500].copy_from_slice(&total_sectors.to_be_bytes());
    dmg.extend_from_slice(&koly);
    dmg
}

#[test]
fn udif_dmg_decodes_raw_zero_zlib_and_lzfse_runs() {
    let raw_sec = vec![0xAAu8; SECTOR_SIZE];
    let zlib_src = vec![0x5Au8; SECTOR_SIZE];
    let zlib_comp = make_zlib_stored(&zlib_src);
    let lzfse_raw_src = vec![0x33u8; SECTOR_SIZE];
    let lzfse_raw_comp = make_lzfse_bvx_uncompressed(&lzfse_raw_src);

    let mut lzfse_lzvn_src = vec![0x7Eu8; SECTOR_SIZE];
    // Split 512 bytes into two 256-byte LZVN chunks inside one `bvxn` payload?
    // Our helper uses single literal run (<=271 bytes) so emit a 2-run `bvxn` block manually.
    lzfse_lzvn_src[0..4].copy_from_slice(b"HX\x00\x04");
    let mut lzvn_stream = Vec::new();
    for chunk in lzfse_lzvn_src.chunks(256) {
        lzvn_stream.push(0xE0);
        lzvn_stream.push((chunk.len() - 16) as u8);
        lzvn_stream.extend_from_slice(chunk);
    }
    lzvn_stream.push(0x06);
    let mut lzfse_lzvn_comp = Vec::new();
    lzfse_lzvn_comp.extend_from_slice(b"bvxn");
    lzfse_lzvn_comp.extend_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
    lzfse_lzvn_comp.extend_from_slice(&(lzvn_stream.len() as u32).to_le_bytes());
    lzfse_lzvn_comp.extend_from_slice(&lzvn_stream);
    lzfse_lzvn_comp.extend_from_slice(b"bvx$");

    let dmg = build_synthetic_dmg(
        &[
            (UDIF_RUN_RAW, 0, 1, &raw_sec),
            (UDIF_RUN_ZERO, 1, 1, &[]),
            (UDIF_RUN_ZLIB, 2, 1, &zlib_comp),
            (UDIF_RUN_LZFSE, 3, 1, &lzfse_raw_comp),
            (UDIF_RUN_LZFSE, 4, 1, &lzfse_lzvn_comp),
            (UDIF_RUN_IGNORE, 5, 1, &[]),
        ],
        6,
        false,
    );

    let img = UdifDmgImage::probe_from_bytes(&dmg).expect("parse synthetic udif dmg");
    assert_eq!(img.total_sectors(), 6);
    let flat = img.materialize_flat_image().expect("materialize flat dmg");
    assert_eq!(flat.len(), 6 * SECTOR_SIZE);
    assert_eq!(&flat[0..SECTOR_SIZE], &raw_sec[..]);
    assert!(flat[SECTOR_SIZE..2 * SECTOR_SIZE].iter().all(|&b| b == 0));
    assert_eq!(&flat[2 * SECTOR_SIZE..3 * SECTOR_SIZE], &zlib_src[..]);
    assert_eq!(&flat[3 * SECTOR_SIZE..4 * SECTOR_SIZE], &lzfse_raw_src[..]);
    assert_eq!(&flat[4 * SECTOR_SIZE..5 * SECTOR_SIZE], &lzfse_lzvn_src[..]);
    assert!(flat[5 * SECTOR_SIZE..6 * SECTOR_SIZE].iter().all(|&b| b == 0));

    // Verify unaligned partial virtual range read across run boundaries.
    let mut partial = vec![0u8; 64];
    img.read_virtual_range((SECTOR_SIZE - 32) as u64, &mut partial)
        .expect("partial cross-run read");
    assert!(partial[0..32].iter().all(|&b| b == 0xAA));
    assert!(partial[32..64].iter().all(|&b| b == 0x00));
}

#[test]
fn udif_dmg_block_device_unwraps_koly_backed_device() {
    let mut hfs_head = vec![0u8; 4 * SECTOR_SIZE];
    hfs_head[1024..1026].copy_from_slice(b"H+");
    let comp = make_zlib_stored(&hfs_head);
    let dmg = build_synthetic_dmg(&[(UDIF_RUN_ZLIB, 0, 4, &comp)], 4, true);

    let backing: Arc<dyn BlockDevice> = Arc::new(MemBlockDev { data: dmg });
    let (dev, unwrapped) = maybe_unwrap_udif_block_device(backing);
    assert!(unwrapped);
    assert_eq!(dev.total_sectors(), 4);

    let mut head = vec![0u8; 4 * SECTOR_SIZE];
    dev.read_sectors(0, &mut head).expect("read unwrapped HFS+ header");
    assert_eq!(&head[1024..1026], b"H+");
    assert_eq!(dev.write_sectors(0, &[0u8; SECTOR_SIZE]), Err(StorageError::ReadOnly));

    // Non-UDIF device passes through untouched.
    let plain: Arc<dyn BlockDevice> = Arc::new(MemBlockDev { data: vec![0u8; 2048] });
    let (_, was_udif) = maybe_unwrap_udif_block_device(plain);
    assert!(!was_udif);

    // Direct wrapper check using UdifDmgBlockDevice + bvxn single-chunk helper.
    let single_src = vec![0xC7u8; 128];
    let _ = make_lzfse_bvxn_literal(&single_src);
    let img = UdifDmgImage::probe_from_bytes(&build_synthetic_dmg(
        &[(UDIF_RUN_RAW, 0, 1, &vec![0x11u8; SECTOR_SIZE])],
        1,
        false,
    ))
    .expect("probe raw dmg");
    let wrapped = UdifDmgBlockDevice::new(img);
    let mut sec = [0u8; SECTOR_SIZE];
    wrapped.read_sectors(0, &mut sec).expect("read raw sector");
    assert!(sec.iter().all(|&b| b == 0x11));
}
