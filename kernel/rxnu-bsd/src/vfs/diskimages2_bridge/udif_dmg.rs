#![forbid(unsafe_code)]

//! Native Apple UDIF (`.dmg`) Virtual Block Reader.
//! Parses 512B `koly` v4 trailer, XML `<key>blkx</key>` base64 `mish` (`0x6D697368`) tables,
//! and serves virtual 512B sectors for raw, zero/ignore, zlib (`0x8000_0005`), LZVN
//! (`0x8000_0006`/`0x8000_0008`), and LZFSE (`0x8000_0007`) runs.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_apfs::decmpfs::{
    decompress_lzfse_into, decompress_lzvn_into, decompress_zlib_or_raw_deflate_into,
};
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

pub const UDIF_KOLY_MAGIC: &[u8; 4] = b"koly";
pub const UDIF_KOLY_SIZE: usize = 512;
pub const UDIF_KOLY_VERSION: u32 = 4;
pub const UDIF_MISH_MAGIC: u32 = 0x6D69_7368;
pub const UDIF_MISH_HEADER_SIZE: usize = 204;
pub const UDIF_RUN_SIZE: usize = 40;
pub const UDIF_SECTOR_BYTES: u64 = 512;
pub const UDIF_MAX_FLAT_IMAGE_BYTES: usize = 128 * 1024 * 1024;
const UDIF_MAX_RUN_BYTES: usize = 64 * 1024 * 1024;

pub const UDIF_RUN_ZERO: u32 = 0x0000_0000;
pub const UDIF_RUN_RAW: u32 = 0x0000_0001;
pub const UDIF_RUN_IGNORE: u32 = 0x0000_0002;
pub const UDIF_RUN_ZLIB: u32 = 0x8000_0005;
pub const UDIF_RUN_LZVN: u32 = 0x8000_0006;
pub const UDIF_RUN_LZFSE: u32 = 0x8000_0007;
pub const UDIF_RUN_LZVN_ALT: u32 = 0x8000_0008;
pub const UDIF_RUN_COMMENT: u32 = 0x7FFF_FFFE;
pub const UDIF_RUN_END: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdifError {
    TooSmall,
    BadKolyMagic,
    UnsupportedVersion(u32),
    InvalidRange,
    MissingBlkx,
    BadBase64,
    BadMishMagic,
    UnsupportedRunType(u32),
    DecompressFailed,
    ImageTooLarge,
    IoError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdifKolyHeader {
    pub version: u32,
    pub data_fork_offset: u64,
    pub data_fork_length: u64,
    pub xml_offset: u64,
    pub xml_length: u64,
    pub sector_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdifBlkxRun {
    pub run_type: u32,
    pub abs_sector_start: u64,
    pub sector_count: u64,
    pub phys_offset: u64,
    pub comp_length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdifMishTable {
    pub first_sector_number: u64,
    pub sector_count: u64,
    pub data_start: u64,
    pub runs: Vec<UdifBlkxRun>,
}

enum UdifBacking {
    Bytes(Vec<u8>),
    Device(Arc<dyn BlockDevice>),
}

impl UdifBacking {
    fn total_len(&self) -> u64 {
        match self {
            Self::Bytes(b) => b.len() as u64,
            Self::Device(dev) => dev.total_sectors().saturating_mul(SECTOR_SIZE as u64),
        }
    }

    fn read_exact_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, UdifError> {
        let end = offset.checked_add(len as u64).ok_or(UdifError::InvalidRange)?;
        if end > self.total_len() {
            return Err(UdifError::InvalidRange);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        match self {
            Self::Bytes(b) => {
                let s = usize::try_from(offset).map_err(|_| UdifError::InvalidRange)?;
                let e = s.checked_add(len).ok_or(UdifError::InvalidRange)?;
                Ok(b[s..e].to_vec())
            }
            Self::Device(dev) => {
                let sec_sz = SECTOR_SIZE as u64;
                let first_lba = offset / sec_sz;
                let skip = (offset % sec_sz) as usize;
                let span = skip.checked_add(len).ok_or(UdifError::InvalidRange)?;
                let buf_len = span.div_ceil(SECTOR_SIZE).checked_mul(SECTOR_SIZE).ok_or(UdifError::InvalidRange)?;
                let mut tmp = vec![0u8; buf_len];
                dev.read_sectors(first_lba, &mut tmp).map_err(|_| UdifError::IoError)?;
                Ok(tmp[skip..skip + len].to_vec())
            }
        }
    }
}

/// Decoded UDIF `.dmg` image exposing random-access virtual sector reads.
pub struct UdifDmgImage {
    koly: UdifKolyHeader,
    tables: Vec<UdifMishTable>,
    runs: Vec<UdifBlkxRun>,
    total_sectors: u64,
    backing: UdifBacking,
}

#[inline]
fn be_u32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

#[inline]
fn be_u64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}

/// Parses a 512-byte Apple UDIF `koly` trailer.
pub fn parse_koly_trailer(trailer: &[u8]) -> Result<UdifKolyHeader, UdifError> {
    if trailer.len() < UDIF_KOLY_SIZE {
        return Err(UdifError::TooSmall);
    }
    if &trailer[0..4] != UDIF_KOLY_MAGIC {
        return Err(UdifError::BadKolyMagic);
    }
    let version = be_u32(trailer, 4);
    if version != UDIF_KOLY_VERSION {
        return Err(UdifError::UnsupportedVersion(version));
    }
    Ok(UdifKolyHeader {
        version,
        data_fork_offset: be_u64(trailer, 24),
        data_fork_length: be_u64(trailer, 32),
        xml_offset: be_u64(trailer, 216),
        xml_length: be_u64(trailer, 224),
        sector_count: be_u64(trailer, 492),
    })
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64(input: &[u8]) -> Result<Vec<u8>, UdifError> {
    let mut out = Vec::with_capacity((input.len() / 4).saturating_mul(3));
    let (mut quad, mut qlen, mut pad) = ([0u8; 4], 0usize, 0usize);
    for &b in input {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        if b == b'=' {
            quad[qlen] = 0;
            qlen += 1;
            pad += 1;
        } else {
            if pad > 0 {
                return Err(UdifError::BadBase64);
            }
            quad[qlen] = b64_val(b).ok_or(UdifError::BadBase64)?;
            qlen += 1;
        }
        if qlen == 4 {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            if pad < 2 {
                out.push((quad[1] << 4) | (quad[2] >> 2));
            }
            if pad < 1 {
                out.push((quad[2] << 6) | quad[3]);
            }
            qlen = 0;
            pad = 0;
        }
    }
    if qlen != 0 {
        return Err(UdifError::BadBase64);
    }
    Ok(out)
}

fn find_sub(hay: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start + needle.len() > hay.len() {
        return None;
    }
    hay[start..].windows(needle.len()).position(|w| w == needle).map(|r| start + r)
}

fn extract_blkx_data_blobs(xml: &[u8]) -> Result<Vec<Vec<u8>>, UdifError> {
    let key_pos = find_sub(xml, b"<key>blkx</key>", 0).ok_or(UdifError::MissingBlkx)?;
    let arr_start = find_sub(xml, b"<array>", key_pos).ok_or(UdifError::MissingBlkx)?;
    let (mut cur, mut depth, mut arr_end) = (arr_start + 7, 1usize, None);
    while cur < xml.len() {
        match (find_sub(xml, b"<array>", cur), find_sub(xml, b"</array>", cur)) {
            (Some(o), Some(c)) if o < c => {
                depth += 1;
                cur = o + 7;
            }
            (_, Some(c)) => {
                depth -= 1;
                if depth == 0 {
                    arr_end = Some(c);
                    break;
                }
                cur = c + 8;
            }
            _ => break,
        }
    }
    let slice = &xml[arr_start..arr_end.ok_or(UdifError::MissingBlkx)?];
    let (mut blobs, mut pos) = (Vec::new(), 0usize);
    while let Some(d_open) = find_sub(slice, b"<data>", pos) {
        let s = d_open + 6;
        let e = find_sub(slice, b"</data>", s).ok_or(UdifError::MissingBlkx)?;
        blobs.push(decode_base64(&slice[s..e])?);
        pos = e + 7;
    }
    if blobs.is_empty() { Err(UdifError::MissingBlkx) } else { Ok(blobs) }
}

/// Parses a single `mish` (`0x6D697368`) block table and its 40-byte `BLKXRun` entries.
pub fn parse_mish_table(raw: &[u8], data_fork_offset: u64) -> Result<UdifMishTable, UdifError> {
    if raw.len() < UDIF_MISH_HEADER_SIZE || be_u32(raw, 0) != UDIF_MISH_MAGIC {
        return Err(UdifError::BadMishMagic);
    }
    let first_sector_number = be_u64(raw, 8);
    let sector_count = be_u64(raw, 16);
    let data_start = be_u64(raw, 24);
    let run_count = be_u32(raw, 200) as usize;
    let base_phys = data_fork_offset.checked_add(data_start).ok_or(UdifError::InvalidRange)?;

    let mut runs = Vec::with_capacity(run_count.min(1024));
    for i in 0..run_count {
        let off = UDIF_MISH_HEADER_SIZE
            .checked_add(i.checked_mul(UDIF_RUN_SIZE).ok_or(UdifError::InvalidRange)?)
            .ok_or(UdifError::InvalidRange)?;
        if off + UDIF_RUN_SIZE > raw.len() {
            return Err(UdifError::InvalidRange);
        }
        let run_type = be_u32(raw, off);
        if run_type == UDIF_RUN_END {
            break;
        }
        if run_type == UDIF_RUN_COMMENT {
            continue;
        }
        runs.push(UdifBlkxRun {
            run_type,
            abs_sector_start: first_sector_number.checked_add(be_u64(raw, off + 8)).ok_or(UdifError::InvalidRange)?,
            sector_count: be_u64(raw, off + 16),
            phys_offset: base_phys.checked_add(be_u64(raw, off + 24)).ok_or(UdifError::InvalidRange)?,
            comp_length: be_u64(raw, off + 32),
        });
    }
    Ok(UdifMishTable { first_sector_number, sector_count, data_start, runs })
}

impl UdifDmgImage {
    fn from_backing(backing: UdifBacking) -> Result<Self, UdifError> {
        let file_len = backing.total_len();
        if file_len < UDIF_KOLY_SIZE as u64 {
            return Err(UdifError::TooSmall);
        }
        let koly = parse_koly_trailer(&backing.read_exact_range(file_len - UDIF_KOLY_SIZE as u64, UDIF_KOLY_SIZE)?)?;
        if koly.xml_length == 0 || koly.xml_length > (16 * 1024 * 1024) {
            return Err(UdifError::InvalidRange);
        }
        let xml_len = usize::try_from(koly.xml_length).map_err(|_| UdifError::InvalidRange)?;
        let blobs = extract_blkx_data_blobs(&backing.read_exact_range(koly.xml_offset, xml_len)?)?;
        let (mut tables, mut runs, mut total_sectors) = (Vec::with_capacity(blobs.len()), Vec::new(), koly.sector_count);
        for blob in blobs {
            let tbl = parse_mish_table(&blob, koly.data_fork_offset)?;
            total_sectors = total_sectors.max(tbl.first_sector_number.saturating_add(tbl.sector_count));
            for r in &tbl.runs {
                total_sectors = total_sectors.max(r.abs_sector_start.saturating_add(r.sector_count));
                runs.push(*r);
            }
            tables.push(tbl);
        }
        Ok(Self { koly, tables, runs, total_sectors, backing })
    }

    pub fn probe_from_bytes(bytes: &[u8]) -> Result<Self, UdifError> {
        Self::from_backing(UdifBacking::Bytes(bytes.to_vec()))
    }

    /// Constructs a `UdifDmgImage` directly from owned bytes without an extra copy.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, UdifError> {
        Self::from_backing(UdifBacking::Bytes(bytes))
    }

    pub fn probe_from_device(dev: Arc<dyn BlockDevice>) -> Result<Self, UdifError> {
        Self::from_backing(UdifBacking::Device(dev))
    }

    #[inline] pub fn koly(&self) -> &UdifKolyHeader { &self.koly }
    #[inline] pub fn tables(&self) -> &[UdifMishTable] { &self.tables }
    #[inline] pub fn total_sectors(&self) -> u64 { self.total_sectors }
    #[inline] pub fn total_bytes(&self) -> u64 { self.total_sectors.saturating_mul(UDIF_SECTOR_BYTES) }

    /// Reads virtual byte range `[byte_offset, byte_offset + dst.len())` from the DMG.
    pub fn read_virtual_range(&self, byte_offset: u64, dst: &mut [u8]) -> Result<(), UdifError> {
        let req_end = byte_offset.checked_add(dst.len() as u64).ok_or(UdifError::InvalidRange)?;
        if req_end > self.total_bytes() {
            return Err(UdifError::InvalidRange);
        }
        dst.fill(0);
        if dst.is_empty() {
            return Ok(());
        }
        for run in &self.runs {
            if run.sector_count == 0 {
                continue;
            }
            let r_start = run.abs_sector_start.saturating_mul(UDIF_SECTOR_BYTES);
            let r_bytes = run.sector_count.saturating_mul(UDIF_SECTOR_BYTES);
            let r_end = r_start.saturating_add(r_bytes);
            if r_end <= byte_offset || r_start >= req_end {
                continue;
            }
            let (ov_start, ov_end) = (byte_offset.max(r_start), req_end.min(r_end));
            let (dst_off, ov_len, run_rel) =
                ((ov_start - byte_offset) as usize, (ov_end - ov_start) as usize, (ov_start - r_start) as usize);
            match run.run_type {
                UDIF_RUN_ZERO | UDIF_RUN_IGNORE => {}
                UDIF_RUN_RAW => {
                    let phys = run.phys_offset.checked_add(run_rel as u64).ok_or(UdifError::InvalidRange)?;
                    let chunk = self.backing.read_exact_range(phys, ov_len)?;
                    dst[dst_off..dst_off + ov_len].copy_from_slice(&chunk);
                }
                UDIF_RUN_ZLIB | UDIF_RUN_LZVN | UDIF_RUN_LZVN_ALT | UDIF_RUN_LZFSE => {
                    let out_len = usize::try_from(r_bytes).map_err(|_| UdifError::InvalidRange)?;
                    let comp_len = usize::try_from(run.comp_length).map_err(|_| UdifError::InvalidRange)?;
                    if out_len > UDIF_MAX_RUN_BYTES {
                        return Err(UdifError::ImageTooLarge);
                    }
                    let comp = self.backing.read_exact_range(run.phys_offset, comp_len)?;
                    let mut decomp = vec![0u8; out_len];
                    let written = match run.run_type {
                        UDIF_RUN_ZLIB => decompress_zlib_or_raw_deflate_into(&comp, &mut decomp),
                        UDIF_RUN_LZVN | UDIF_RUN_LZVN_ALT => decompress_lzvn_into(&comp, &mut decomp),
                        UDIF_RUN_LZFSE => decompress_lzfse_into(&comp, &mut decomp),
                        _ => unreachable!(),
                    }
                    .map_err(|_| UdifError::DecompressFailed)?;
                    if written < run_rel + ov_len {
                        return Err(UdifError::DecompressFailed);
                    }
                    dst[dst_off..dst_off + ov_len].copy_from_slice(&decomp[run_rel..run_rel + ov_len]);
                }
                other => return Err(UdifError::UnsupportedRunType(other)),
            }
        }
        Ok(())
    }

    /// Materializes the entire virtual DMG payload into a flat buffer (capped at `128 MiB`).
    pub fn materialize_flat_image(&self) -> Result<Vec<u8>, UdifError> {
        let total = usize::try_from(self.total_bytes()).map_err(|_| UdifError::ImageTooLarge)?;
        if total > UDIF_MAX_FLAT_IMAGE_BYTES {
            return Err(UdifError::ImageTooLarge);
        }
        let mut out = vec![0u8; total];
        self.read_virtual_range(0, &mut out)?;
        Ok(out)
    }
}

/// Read-only `BlockDevice` adapter exposing a decoded `UdifDmgImage` as virtual 512B sectors.
pub struct UdifDmgBlockDevice {
    image: UdifDmgImage,
}

impl UdifDmgBlockDevice {
    pub fn new(image: UdifDmgImage) -> Arc<Self> {
        Arc::new(Self { image })
    }
}

impl BlockDevice for UdifDmgBlockDevice {
    #[inline]
    fn total_sectors(&self) -> u64 {
        self.image.total_sectors()
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (dst.len() / SECTOR_SIZE) as u64;
        if lba.checked_add(secs).ok_or(StorageError::OutOfBounds)? > self.total_sectors() {
            return Err(StorageError::OutOfBounds);
        }
        self.image.read_virtual_range(lba.saturating_mul(SECTOR_SIZE as u64), dst).map_err(|_| StorageError::IoError)
    }

    fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }

    fn flush(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Transparently wraps `dev` in a `UdifDmgBlockDevice` if its final sector holds a valid `koly` v4 trailer.
pub fn maybe_unwrap_udif_block_device(dev: Arc<dyn BlockDevice>) -> (Arc<dyn BlockDevice>, bool) {
    let total_secs = dev.total_sectors();
    if total_secs < 2 {
        return (dev, false);
    }
    let mut trailer = [0u8; UDIF_KOLY_SIZE];
    if dev.read_sectors(total_secs - 1, &mut trailer).is_err() || parse_koly_trailer(&trailer).is_err() {
        return (dev, false);
    }
    match UdifDmgImage::probe_from_device(Arc::clone(&dev)) {
        Ok(img) => (UdifDmgBlockDevice::new(img), true),
        Err(_) => (dev, false),
    }
}
