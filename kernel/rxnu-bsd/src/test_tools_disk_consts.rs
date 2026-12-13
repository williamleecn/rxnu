#![forbid(unsafe_code)]

//! External RXNU Test-Tools Disk Image (`RXNUTD01`) Wire Format, FNV-1a-64 Integrity Codec,
//! and Layered Block-Device / Slice Unpacker (`v38.0.0` Kernel Slimming Architecture).
//!
//! Decouples all `144+` Ring 3 `*ctl.macho` verification utilities from `KERNEL.ELF` onto an
//! external read-only SATA Port 4 (`ide.4`) disk image (or optional non-default
//! `embedded-test-tools` Cargo feature archive).

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_storage::{BlockDevice, StorageError};

use crate::vfs::RamFs;

/// 8-byte superblock magic at LBA `0` (`"RXNUTD01"`).
pub const RXTD_MAGIC: [u8; 8] = *b"RXNUTD01";
/// Wire format version `1`.
pub const RXTD_VERSION_V1: u32 = 1;
/// Standard 512-byte disk sector size.
pub const RXTD_SECTOR_BYTES: usize = 512;
/// Fixed 64-byte directory record size (`8` entries per 512B sector).
pub const RXTD_ENTRY_BYTES: usize = 64;
/// Maximum tools packed in a single `RXNUTD01` test-tools image.
pub const RXTD_MAX_ENTRIES: usize = 512;
/// Maximum UTF-8 binary basename length in bytes.
pub const RXTD_NAME_MAX_BYTES: usize = 40;
/// Dedicated Q35 ICH9 AHCI SATA port (`bus=ide.4`) carrying the external test-tools disk.
pub const RXTD_SATA_PORT_IDX: u64 = 4;
/// Maximum sectors transferred per AHCI SG-DMA command (`128 * 512 = 64 KiB`).
pub const RXTD_MAX_DMA_SECTORS_PER_CHUNK: usize = 128;
/// Per-binary sanity ceiling (`4 MiB`).
pub const RXTD_MAX_TOOL_BYTES: usize = 4 * 1024 * 1024;

/// 64-bit FNV-1a offset basis.
pub const FNV1A64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// 64-bit FNV-1a prime.
pub const FNV1A64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Computes deterministic 64-bit FNV-1a checksum over `bytes`.
#[inline]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h = FNV1A64_OFFSET_BASIS;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(FNV1A64_PRIME);
    }
    h
}

/// LBA `0` (`512B`) superblock of an `RXNUTD01` external test-tools disk image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxtdSuperblockWire {
    pub version: u32,
    pub entry_count: u32,
    pub dir_start_lba: u32,
    pub dir_sectors: u32,
    pub total_sectors: u64,
    pub dir_fnv1a64: u64,
}

impl RxtdSuperblockWire {
    pub fn encode(&self) -> [u8; RXTD_SECTOR_BYTES] {
        let mut out = [0u8; RXTD_SECTOR_BYTES];
        out[0..8].copy_from_slice(&RXTD_MAGIC);
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out[12..16].copy_from_slice(&self.entry_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.dir_start_lba.to_le_bytes());
        out[20..24].copy_from_slice(&self.dir_sectors.to_le_bytes());
        out[24..32].copy_from_slice(&self.total_sectors.to_le_bytes());
        out[32..40].copy_from_slice(&self.dir_fnv1a64.to_le_bytes());
        out
    }

    pub fn decode(sec0: &[u8]) -> Option<Self> {
        if sec0.len() < RXTD_SECTOR_BYTES || sec0[0..8] != RXTD_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes([sec0[8], sec0[9], sec0[10], sec0[11]]);
        let entry_count = u32::from_le_bytes([sec0[12], sec0[13], sec0[14], sec0[15]]);
        let dir_start_lba = u32::from_le_bytes([sec0[16], sec0[17], sec0[18], sec0[19]]);
        let dir_sectors = u32::from_le_bytes([sec0[20], sec0[21], sec0[22], sec0[23]]);
        let total_sectors = u64::from_le_bytes([
            sec0[24], sec0[25], sec0[26], sec0[27], sec0[28], sec0[29], sec0[30], sec0[31],
        ]);
        let dir_fnv1a64 = u64::from_le_bytes([
            sec0[32], sec0[33], sec0[34], sec0[35], sec0[36], sec0[37], sec0[38], sec0[39],
        ]);
        if version != RXTD_VERSION_V1 || (entry_count as usize) > RXTD_MAX_ENTRIES {
            return None;
        }
        let expected_dir_sectors =
            ((entry_count as usize) * RXTD_ENTRY_BYTES).div_ceil(RXTD_SECTOR_BYTES) as u32;
        if dir_start_lba < 1 || dir_sectors < expected_dir_sectors {
            return None;
        }
        let min_total = (dir_start_lba as u64).saturating_add(dir_sectors as u64);
        if total_sectors < min_total {
            return None;
        }
        Some(Self {
            version,
            entry_count,
            dir_start_lba,
            dir_sectors,
            total_sectors,
            dir_fnv1a64,
        })
    }
}

/// Fixed `64`-byte directory entry describing one `/usr/bin/<name>` Mach-O payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxtdDirEntryWire {
    pub name_bytes: [u8; RXTD_NAME_MAX_BYTES],
    pub name_len: usize,
    pub start_lba: u64,
    pub byte_len: u64,
    pub payload_fnv1a64: u64,
}

impl RxtdDirEntryWire {
    pub fn new(name: &str, start_lba: u64, payload: &[u8]) -> Option<Self> {
        let nb = name.as_bytes();
        if nb.is_empty()
            || nb.len() > RXTD_NAME_MAX_BYTES
            || name == "."
            || name == ".."
            || nb.iter().any(|&c| c == 0 || c == b'/' || c == 0x5Cu8)
        {
            return None;
        }
        if payload.is_empty() || payload.len() > RXTD_MAX_TOOL_BYTES {
            return None;
        }
        let mut name_bytes = [0u8; RXTD_NAME_MAX_BYTES];
        name_bytes[..nb.len()].copy_from_slice(nb);
        Some(Self {
            name_bytes,
            name_len: nb.len(),
            start_lba,
            byte_len: payload.len() as u64,
            payload_fnv1a64: fnv1a64(payload),
        })
    }

    pub fn name_str(&self) -> Option<&str> {
        let s = core::str::from_utf8(&self.name_bytes[..self.name_len]).ok()?;
        if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.as_bytes().contains(&0x5Cu8) {
            return None;
        }
        Some(s)
    }

    pub fn encode(&self) -> [u8; RXTD_ENTRY_BYTES] {
        let mut out = [0u8; RXTD_ENTRY_BYTES];
        out[0..RXTD_NAME_MAX_BYTES].copy_from_slice(&self.name_bytes);
        out[40..48].copy_from_slice(&self.start_lba.to_le_bytes());
        out[48..56].copy_from_slice(&self.byte_len.to_le_bytes());
        out[56..64].copy_from_slice(&self.payload_fnv1a64.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < RXTD_ENTRY_BYTES {
            return None;
        }
        let mut name_bytes = [0u8; RXTD_NAME_MAX_BYTES];
        name_bytes.copy_from_slice(&raw[0..RXTD_NAME_MAX_BYTES]);
        let name_len = name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(RXTD_NAME_MAX_BYTES);
        let start_lba = u64::from_le_bytes([
            raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
        ]);
        let byte_len = u64::from_le_bytes([
            raw[48], raw[49], raw[50], raw[51], raw[52], raw[53], raw[54], raw[55],
        ]);
        let payload_fnv1a64 = u64::from_le_bytes([
            raw[56], raw[57], raw[58], raw[59], raw[60], raw[61], raw[62], raw[63],
        ]);
        let ent = Self {
            name_bytes,
            name_len,
            start_lba,
            byte_len,
            payload_fnv1a64,
        };
        let _ = ent.name_str()?;
        if byte_len == 0 || (byte_len as usize) > RXTD_MAX_TOOL_BYTES {
            return None;
        }
        Some(ent)
    }
}

fn read_sectors_chunked(
    dev: &dyn BlockDevice,
    start_lba: u64,
    sector_count: usize,
    dst: &mut [u8],
) -> Result<(), &'static str> {
    if dst.len() < sector_count * RXTD_SECTOR_BYTES {
        return Err("dst_buffer_too_small");
    }
    let mut done_sectors = 0usize;
    while done_sectors < sector_count {
        let step = (sector_count - done_sectors).min(RXTD_MAX_DMA_SECTORS_PER_CHUNK);
        let byte_off = done_sectors * RXTD_SECTOR_BYTES;
        let byte_end = byte_off + step * RXTD_SECTOR_BYTES;
        dev.read_sectors(start_lba + (done_sectors as u64), &mut dst[byte_off..byte_end])
            .map_err(|_| "block_read_failed")?;
        done_sectors += step;
    }
    Ok(())
}

/// Unpacks an `RXNUTD01` test-tools image from `dev` into `/usr/bin/<name>` on `vfs`,
/// applying ad-hoc Mach-O code signing and AMFI hash caching.
/// Returns `Ok((0, 0))` when no disk or no `RXNUTD01` header is present.
pub fn unpack_rxtd_from_block_device(
    vfs: &RamFs,
    dev: &dyn BlockDevice,
) -> Result<(usize, usize), &'static str> {
    let mut sec0 = [0u8; RXTD_SECTOR_BYTES];
    if dev.read_sectors(0, &mut sec0).is_err() || sec0[0..8] != RXTD_MAGIC {
        return Ok((0, 0));
    }
    let sb = RxtdSuperblockWire::decode(&sec0).ok_or("invalid_rxtd_superblock")?;
    if sb.entry_count == 0 {
        return Ok((0, 0));
    }
    let dir_sec = sb.dir_sectors as usize;
    let mut dir_buf = vec![0u8; dir_sec * RXTD_SECTOR_BYTES];
    read_sectors_chunked(dev, sb.dir_start_lba as u64, dir_sec, &mut dir_buf)?;
    let used_dir_bytes = (sb.entry_count as usize) * RXTD_ENTRY_BYTES;
    if fnv1a64(&dir_buf[..used_dir_bytes]) != sb.dir_fnv1a64 {
        return Err("rxtd_directory_checksum_mismatch");
    }

    let _ = vfs.mkdir("/usr");
    let _ = vfs.mkdir("/usr/bin");
    let mut installed = 0usize;
    let mut total_bytes = 0usize;
    for idx in 0..(sb.entry_count as usize) {
        let off = idx * RXTD_ENTRY_BYTES;
        let ent =
            RxtdDirEntryWire::decode(&dir_buf[off..off + RXTD_ENTRY_BYTES]).ok_or("bad_dir_entry")?;
        let name = ent.name_str().ok_or("bad_entry_name")?;
        let plen = ent.byte_len as usize;
        let psec = plen.div_ceil(RXTD_SECTOR_BYTES);
        if ent.start_lba.saturating_add(psec as u64) > sb.total_sectors {
            return Err("entry_out_of_bounds");
        }
        let mut raw = vec![0u8; psec * RXTD_SECTOR_BYTES];
        read_sectors_chunked(dev, ent.start_lba, psec, &mut raw)?;
        let payload = &raw[..plen];
        if fnv1a64(payload) != ent.payload_fnv1a64 {
            return Err("rxtd_payload_checksum_mismatch");
        }
        let dst_path = format!("/usr/bin/{}", name);
        let ident = format!("com.apple.{}", name);
        if crate::amfi::provision_adhoc_signed_macho_bytes(vfs, &dst_path, payload, &ident).is_ok() {
            let _ = crate::amfi::verify_and_cache_macho_path(vfs, &dst_path);
            installed += 1;
            total_bytes += plen;
        }
    }
    Ok((installed, total_bytes))
}

struct SliceBlockAdapter<'a> {
    raw: &'a [u8],
}

impl BlockDevice for SliceBlockAdapter<'_> {
    fn total_sectors(&self) -> u64 {
        (self.raw.len() / RXTD_SECTOR_BYTES) as u64
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if buf.len() % RXTD_SECTOR_BYTES != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let start = (lba as usize)
            .checked_mul(RXTD_SECTOR_BYTES)
            .ok_or(StorageError::OutOfBounds)?;
        let end = start.checked_add(buf.len()).ok_or(StorageError::OutOfBounds)?;
        if end > self.raw.len() {
            return Err(StorageError::OutOfBounds);
        }
        buf.copy_from_slice(&self.raw[start..end]);
        Ok(())
    }

    fn write_sectors(&self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }

    fn flush(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Unpacks an in-memory `RXNUTD01` archive slice (used by optional `embedded-test-tools` feature and host tests).
pub fn unpack_rxtd_from_slice(vfs: &RamFs, image: &[u8]) -> Result<(usize, usize), &'static str> {
    if image.len() < RXTD_SECTOR_BYTES {
        return Ok((0, 0));
    }
    let adapter = SliceBlockAdapter { raw: image };
    unpack_rxtd_from_block_device(vfs, &adapter)
}

/// Builds a sector-aligned `RXNUTD01` disk image from `(basename, macho_bytes)` pairs.
pub fn build_rxtd_image_bytes(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, &'static str> {
    if entries.len() > RXTD_MAX_ENTRIES {
        return Err("too_many_entries");
    }
    let dir_sectors = (entries.len() * RXTD_ENTRY_BYTES)
        .div_ceil(RXTD_SECTOR_BYTES)
        .max(1);
    let mut cur_lba = 1u64 + (dir_sectors as u64);
    let mut dir_buf = vec![0u8; dir_sectors * RXTD_SECTOR_BYTES];
    let mut payloads: Vec<&[u8]> = Vec::with_capacity(entries.len());

    for (idx, &(name, payload)) in entries.iter().enumerate() {
        let ent = RxtdDirEntryWire::new(name, cur_lba, payload).ok_or("invalid_entry")?;
        let off = idx * RXTD_ENTRY_BYTES;
        dir_buf[off..off + RXTD_ENTRY_BYTES].copy_from_slice(&ent.encode());
        cur_lba += payload.len().div_ceil(RXTD_SECTOR_BYTES) as u64;
        payloads.push(payload);
    }

    let used_dir = entries.len() * RXTD_ENTRY_BYTES;
    let sb = RxtdSuperblockWire {
        version: RXTD_VERSION_V1,
        entry_count: entries.len() as u32,
        dir_start_lba: 1,
        dir_sectors: dir_sectors as u32,
        total_sectors: cur_lba,
        dir_fnv1a64: fnv1a64(&dir_buf[..used_dir]),
    };

    let mut out = vec![0u8; (cur_lba as usize) * RXTD_SECTOR_BYTES];
    out[0..RXTD_SECTOR_BYTES].copy_from_slice(&sb.encode());
    out[RXTD_SECTOR_BYTES..RXTD_SECTOR_BYTES + dir_buf.len()].copy_from_slice(&dir_buf);
    let mut write_lba = 1usize + dir_sectors;
    for payload in payloads {
        let off = write_lba * RXTD_SECTOR_BYTES;
        out[off..off + payload.len()].copy_from_slice(payload);
        write_lba += payload.len().div_ceil(RXTD_SECTOR_BYTES);
    }
    Ok(out)
}
