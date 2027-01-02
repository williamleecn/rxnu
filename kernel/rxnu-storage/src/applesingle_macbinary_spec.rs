#![forbid(unsafe_code)]

//! RFC 1740 `AppleSingle` v2 (`0x0005_1600`) & `MacBinary II / III` (`"mBIN"` CRC-16-CCITT)
//! wire codecs for preserving classic macOS data/resource forks and Finder metadata.

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const APPLESINGLE_MAGIC: u32 = 0x0005_1600;
pub const APPLESINGLE_VERSION_2: u32 = 0x0002_0000;
pub const APPLESINGLE_HEADER_LEN: usize = 26;
pub const APPLESINGLE_ENTRY_LEN: usize = 12;

pub const AS_ENTRY_DATA_FORK: u32 = 1;
pub const AS_ENTRY_RESOURCE_FORK: u32 = 2;
pub const AS_ENTRY_REAL_NAME: u32 = 3;
pub const AS_ENTRY_FILE_DATES: u32 = 8;
pub const AS_ENTRY_FINDER_INFO: u32 = 9;

pub const MACBINARY_HEADER_LEN: usize = 128;
pub const MACBINARY_SIGNATURE_OFFSET: usize = 102;
pub const MACBINARY_SIGNATURE: &[u8; 4] = b"mBIN";
pub const MACBINARY_VERSION_II: u8 = 129;
pub const MACBINARY_VERSION_III: u8 = 130;
pub const MACBINARY_CRC_OFFSET: usize = 124;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    Truncated,
    InvalidMagic,
    UnsupportedVersion,
    OutOfBounds,
    OverlappingEntries,
    InvalidEntryCount,
    InvalidNameLength,
    CrcMismatch { expected: u16, actual: u16 },
    Overflow,
}

/// Raw RFC 1740 entry descriptor (`12` bytes big-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleSingleEntryDesc {
    pub entry_id: u32,
    pub offset: u32,
    pub length: u32,
}

/// Decoded RFC 1740 `AppleSingle` v2 archive container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleSingleFile {
    pub version: u32,
    pub filler: [u8; 16],
    pub entries: Vec<(u32, Vec<u8>)>,
}

impl AppleSingleFile {
    pub fn get_entry(&self, entry_id: u32) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|(id, _)| *id == entry_id)
            .map(|(_, data)| data.as_slice())
    }

    pub fn data_fork(&self) -> Option<&[u8]> {
        self.get_entry(AS_ENTRY_DATA_FORK)
    }

    pub fn resource_fork(&self) -> Option<&[u8]> {
        self.get_entry(AS_ENTRY_RESOURCE_FORK)
    }

    pub fn real_name(&self) -> Option<&[u8]> {
        self.get_entry(AS_ENTRY_REAL_NAME)
    }

    pub fn file_dates(&self) -> Option<&[u8]> {
        self.get_entry(AS_ENTRY_FILE_DATES)
    }

    pub fn finder_info(&self) -> Option<&[u8]> {
        self.get_entry(AS_ENTRY_FINDER_INFO)
    }

    /// Encodes an RFC 1740 `AppleSingle` v2 container in big-endian wire order.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let count = u16::try_from(self.entries.len()).map_err(|_| CodecError::InvalidEntryCount)?;
        let header_end = APPLESINGLE_HEADER_LEN
            .checked_add((count as usize).checked_mul(APPLESINGLE_ENTRY_LEN).ok_or(CodecError::Overflow)?)
            .ok_or(CodecError::Overflow)?;
        let mut total_payload = 0usize;
        for (_, data) in &self.entries {
            total_payload = total_payload.checked_add(data.len()).ok_or(CodecError::Overflow)?;
        }
        let total_len = header_end.checked_add(total_payload).ok_or(CodecError::Overflow)?;
        let _ = u32::try_from(total_len).map_err(|_| CodecError::Overflow)?;

        let mut out = vec![0u8; total_len];
        out[0..4].copy_from_slice(&APPLESINGLE_MAGIC.to_be_bytes());
        out[4..8].copy_from_slice(&self.version.to_be_bytes());
        out[8..24].copy_from_slice(&self.filler);
        out[24..26].copy_from_slice(&count.to_be_bytes());

        let mut cur_off = header_end;
        for (i, (id, data)) in self.entries.iter().enumerate() {
            let desc_off = APPLESINGLE_HEADER_LEN + i * APPLESINGLE_ENTRY_LEN;
            out[desc_off..desc_off + 4].copy_from_slice(&id.to_be_bytes());
            out[desc_off + 4..desc_off + 8].copy_from_slice(&(cur_off as u32).to_be_bytes());
            out[desc_off + 8..desc_off + 12].copy_from_slice(&(data.len() as u32).to_be_bytes());
            out[cur_off..cur_off + data.len()].copy_from_slice(data);
            cur_off += data.len();
        }
        Ok(out)
    }

    /// Parses and validates an RFC 1740 `AppleSingle` v2 container, rejecting
    /// out-of-bounds descriptors and any overlapping payload regions.
    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < APPLESINGLE_HEADER_LEN {
            return Err(CodecError::Truncated);
        }
        let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != APPLESINGLE_MAGIC {
            return Err(CodecError::InvalidMagic);
        }
        let version = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if version != APPLESINGLE_VERSION_2 {
            return Err(CodecError::UnsupportedVersion);
        }
        let mut filler = [0u8; 16];
        filler.copy_from_slice(&buf[8..24]);
        let count = u16::from_be_bytes([buf[24], buf[25]]) as usize;
        let header_end = APPLESINGLE_HEADER_LEN
            .checked_add(count.checked_mul(APPLESINGLE_ENTRY_LEN).ok_or(CodecError::Overflow)?)
            .ok_or(CodecError::Overflow)?;
        if buf.len() < header_end {
            return Err(CodecError::Truncated);
        }

        let mut descs = Vec::with_capacity(count);
        for i in 0..count {
            let d = APPLESINGLE_HEADER_LEN + i * APPLESINGLE_ENTRY_LEN;
            let entry_id = u32::from_be_bytes([buf[d], buf[d + 1], buf[d + 2], buf[d + 3]]);
            let offset = u32::from_be_bytes([buf[d + 4], buf[d + 5], buf[d + 6], buf[d + 7]]);
            let length = u32::from_be_bytes([buf[d + 8], buf[d + 9], buf[d + 10], buf[d + 11]]);
            let start = offset as usize;
            let end = start.checked_add(length as usize).ok_or(CodecError::Overflow)?;
            if length > 0 && (start < header_end || end > buf.len()) {
                return Err(CodecError::OutOfBounds);
            }
            if end > buf.len() {
                return Err(CodecError::OutOfBounds);
            }
            descs.push(AppleSingleEntryDesc { entry_id, offset, length });
        }

        // Check for pairwise payload overlap across all non-empty descriptors.
        let mut spans: Vec<(usize, usize)> = descs
            .iter()
            .filter(|d| d.length > 0)
            .map(|d| (d.offset as usize, d.offset as usize + d.length as usize))
            .collect();
        spans.sort_unstable();
        for w in spans.windows(2) {
            if w[0].1 > w[1].0 {
                return Err(CodecError::OverlappingEntries);
            }
        }

        let mut entries = Vec::with_capacity(count);
        for d in descs {
            let s = d.offset as usize;
            let e = s + d.length as usize;
            entries.push((d.entry_id, buf[s..e].to_vec()));
        }
        Ok(Self { version, filler, entries })
    }
}

/// Computes the exact XMODEM CRC-16-CCITT (`poly = 0x1021`, `init = 0x0000`) used by
/// MacBinary II / III over header bytes `[0..124]`.
pub fn macbinary_crc16_ccitt(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &b in bytes {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

#[inline]
pub fn macbinary_round_up_128(len: usize) -> Result<usize, CodecError> {
    let rem = len % 128;
    if rem == 0 {
        Ok(len)
    } else {
        len.checked_add(128 - rem).ok_or(CodecError::Overflow)
    }
}

/// Parsed 128-byte `MacBinary II / III` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacBinaryHeader {
    pub filename: String,
    pub file_type: [u8; 4],
    pub file_creator: [u8; 4],
    pub finder_flags: u16,
    pub data_fork_len: u32,
    pub rsrc_fork_len: u32,
    pub creation_date: u32,
    pub mod_date: u32,
    pub version: u8,
    pub min_version: u8,
    pub is_macbinary_iii: bool,
    pub crc16: u16,
}

impl MacBinaryHeader {
    pub fn encode(&self) -> Result<[u8; MACBINARY_HEADER_LEN], CodecError> {
        let name_bytes = self.filename.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > 63 {
            return Err(CodecError::InvalidNameLength);
        }
        let mut h = [0u8; MACBINARY_HEADER_LEN];
        h[0] = 0; // old version == 0
        h[1] = name_bytes.len() as u8;
        h[2..2 + name_bytes.len()].copy_from_slice(name_bytes);
        h[65..69].copy_from_slice(&self.file_type);
        h[69..73].copy_from_slice(&self.file_creator);
        h[73] = (self.finder_flags >> 8) as u8;
        h[74] = 0;
        h[82] = 0;
        h[83..87].copy_from_slice(&self.data_fork_len.to_be_bytes());
        h[87..91].copy_from_slice(&self.rsrc_fork_len.to_be_bytes());
        h[91..95].copy_from_slice(&self.creation_date.to_be_bytes());
        h[95..99].copy_from_slice(&self.mod_date.to_be_bytes());
        h[101] = (self.finder_flags & 0xFF) as u8;
        if self.is_macbinary_iii {
            h[MACBINARY_SIGNATURE_OFFSET..MACBINARY_SIGNATURE_OFFSET + 4]
                .copy_from_slice(MACBINARY_SIGNATURE);
        }
        h[122] = self.version;
        h[123] = self.min_version;
        let crc = macbinary_crc16_ccitt(&h[0..MACBINARY_CRC_OFFSET]);
        h[MACBINARY_CRC_OFFSET..MACBINARY_CRC_OFFSET + 2].copy_from_slice(&crc.to_be_bytes());
        Ok(h)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() < MACBINARY_HEADER_LEN {
            return Err(CodecError::Truncated);
        }
        if buf[0] != 0 || buf[74] != 0 || buf[82] != 0 {
            return Err(CodecError::InvalidMagic);
        }
        let name_len = buf[1] as usize;
        if name_len == 0 || name_len > 63 {
            return Err(CodecError::InvalidNameLength);
        }
        let expected_crc =
            u16::from_be_bytes([buf[MACBINARY_CRC_OFFSET], buf[MACBINARY_CRC_OFFSET + 1]]);
        let actual_crc = macbinary_crc16_ccitt(&buf[0..MACBINARY_CRC_OFFSET]);
        if expected_crc != actual_crc {
            return Err(CodecError::CrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        let version = buf[122];
        if version != MACBINARY_VERSION_II && version != MACBINARY_VERSION_III {
            return Err(CodecError::UnsupportedVersion);
        }
        let is_macbinary_iii =
            &buf[MACBINARY_SIGNATURE_OFFSET..MACBINARY_SIGNATURE_OFFSET + 4] == MACBINARY_SIGNATURE;
        let filename = core::str::from_utf8(&buf[2..2 + name_len])
            .map(String::from)
            .map_err(|_| CodecError::InvalidNameLength)?;
        let mut file_type = [0u8; 4];
        let mut file_creator = [0u8; 4];
        file_type.copy_from_slice(&buf[65..69]);
        file_creator.copy_from_slice(&buf[69..73]);
        let finder_flags = ((buf[73] as u16) << 8) | (buf[101] as u16);
        let data_fork_len = u32::from_be_bytes([buf[83], buf[84], buf[85], buf[86]]);
        let rsrc_fork_len = u32::from_be_bytes([buf[87], buf[88], buf[89], buf[90]]);
        let creation_date = u32::from_be_bytes([buf[91], buf[92], buf[93], buf[94]]);
        let mod_date = u32::from_be_bytes([buf[95], buf[96], buf[97], buf[98]]);

        Ok(Self {
            filename,
            file_type,
            file_creator,
            finder_flags,
            data_fork_len,
            rsrc_fork_len,
            creation_date,
            mod_date,
            version,
            min_version: buf[123],
            is_macbinary_iii,
            crc16: expected_crc,
        })
    }

    /// Extracts `(data_fork, rsrc_fork)` slices from a full MacBinary archive using
    /// 128-byte block padding after each fork.
    pub fn extract_forks<'a>(&self, archive: &'a [u8]) -> Result<(&'a [u8], &'a [u8]), CodecError> {
        let data_len = self.data_fork_len as usize;
        let rsrc_len = self.rsrc_fork_len as usize;
        let data_padded = macbinary_round_up_128(data_len)?;
        let rsrc_start = MACBINARY_HEADER_LEN
            .checked_add(data_padded)
            .ok_or(CodecError::Overflow)?;
        let rsrc_end = rsrc_start.checked_add(rsrc_len).ok_or(CodecError::Overflow)?;
        if rsrc_end > archive.len() {
            return Err(CodecError::OutOfBounds);
        }
        Ok((
            &archive[MACBINARY_HEADER_LEN..MACBINARY_HEADER_LEN + data_len],
            &archive[rsrc_start..rsrc_end],
        ))
    }
}

/// Builds a complete 128-byte padded `MacBinary III` archive with valid CRC-16-CCITT.
pub fn build_macbinary_archive(
    header: &MacBinaryHeader,
    data_fork: &[u8],
    rsrc_fork: &[u8],
) -> Result<Vec<u8>, CodecError> {
    let mut hdr = header.clone();
    hdr.data_fork_len = u32::try_from(data_fork.len()).map_err(|_| CodecError::Overflow)?;
    hdr.rsrc_fork_len = u32::try_from(rsrc_fork.len()).map_err(|_| CodecError::Overflow)?;
    let encoded = hdr.encode()?;
    let data_padded = macbinary_round_up_128(data_fork.len())?;
    let rsrc_padded = macbinary_round_up_128(rsrc_fork.len())?;
    let total = MACBINARY_HEADER_LEN
        .checked_add(data_padded)
        .and_then(|v| v.checked_add(rsrc_padded))
        .ok_or(CodecError::Overflow)?;
    let mut out = vec![0u8; total];
    out[0..MACBINARY_HEADER_LEN].copy_from_slice(&encoded);
    out[MACBINARY_HEADER_LEN..MACBINARY_HEADER_LEN + data_fork.len()].copy_from_slice(data_fork);
    let rsrc_off = MACBINARY_HEADER_LEN + data_padded;
    out[rsrc_off..rsrc_off + rsrc_fork.len()].copy_from_slice(rsrc_fork);
    Ok(out)
}
