#![forbid(unsafe_code)]

//! Apple TN1150 HFS+ `HotFiles` B-Tree (`HotFilesInfo`, `HotFileKey`) and
//! HFSJ Journal (`JournalInfoBlock`, `journal_header`, XNU `calc_checksum`)
//! wire specification and validators.

use core::cmp::Ordering;

/// Hot Files B-Tree magic (`HFC_MAGIC = 0xFF28_FF26`).
pub const HFC_MAGIC: u32 = 0xFF28_FF26;

/// Hot Files B-Tree format version (`HFC_VERSION = 1`).
pub const HFC_VERSION: u32 = 1;

/// Default Hot Files tracking window duration in seconds (`60` hours).
pub const HFC_DEFAULT_DURATION: u32 = 3600 * 60;

/// Sentinel lookup tag for Hot Files B-Tree queries (`HFC_LOOKUPTAG`).
pub const HFC_LOOKUPTAG: u32 = 0xFFFF_FFFF;

/// Serialized size of `HotFilesInfoWire` (`32` bytes BE).
pub const HOT_FILES_INFO_WIRE_SIZE: usize = 32;

/// Serialized size of `HotFileKeyWire` (`12` bytes BE including `keyLength`).
pub const HOT_FILE_KEY_WIRE_SIZE: usize = 12;

/// Required `keyLength` for `HotFileKey` (`10` bytes after `keyLength`).
pub const HOT_FILE_KEY_LENGTH: u16 = 10;

/// Journal is stored inside the HFS+ volume (`kJIJournalInFSMask`).
pub const JOURNAL_INFO_IN_FS: u32 = 0x0000_0001;

/// Journal is stored on another device (`kJIJournalOnOtherDeviceMask`).
pub const JOURNAL_INFO_OTHER_DEV: u32 = 0x0000_0002;

/// Journal needs initialization (`kJIJournalNeedInitMask`).
pub const JOURNAL_INFO_NEED_INIT: u32 = 0x0000_0004;

/// Serialized size of `JournalInfoBlock` (`180` bytes BE).
pub const JOURNAL_INFO_BLOCK_WIRE_SIZE: usize = 180;

/// `journal_header.magic` (`"JNLx"`).
pub const JOURNAL_HEADER_MAGIC: u32 = 0x4A4E_4C78;

/// `journal_header.endian` sentinel (`0x1234_5678`).
pub const JOURNAL_ENDIAN_MAGIC: u32 = 0x1234_5678;

/// Minimum serialized size of `journal_header` (without `sequence_num`: `44` bytes).
pub const HFS_JOURNAL_HEADER_MIN_SIZE: usize = 44;

/// Full serialized size of `journal_header` including `sequence_num` (`48` bytes).
pub const HFS_JOURNAL_HEADER_WIRE_SIZE: usize = 48;

/// Errors returned by HFS+ Hot Files and Journal wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotFilesJournalSpecError {
    /// Input buffer is shorter than the required wire structure size.
    Truncated,
    /// Magic or version did not match the specification constant.
    InvalidMagic,
    /// `keyLength` field did not equal `10`.
    InvalidKeyLength,
    /// `endian` field did not match `JOURNAL_ENDIAN_MAGIC` in either byte order.
    InvalidEndian,
}

#[inline]
fn rd_u32_be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn rd_u64_be(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Big-endian on-disk `HotFilesInfo` header (`32` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotFilesInfoWire {
    pub magic: u32,
    pub version: u32,
    pub duration: u32,
    pub timebase: u32,
    pub timeleft: u32,
    pub threshold: u32,
    pub maxfileblks: u32,
    pub maxfilecnt: u32,
}

impl HotFilesInfoWire {
    pub fn encode_be(&self) -> [u8; HOT_FILES_INFO_WIRE_SIZE] {
        let mut out = [0u8; HOT_FILES_INFO_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.magic.to_be_bytes());
        out[4..8].copy_from_slice(&self.version.to_be_bytes());
        out[8..12].copy_from_slice(&self.duration.to_be_bytes());
        out[12..16].copy_from_slice(&self.timebase.to_be_bytes());
        out[16..20].copy_from_slice(&self.timeleft.to_be_bytes());
        out[20..24].copy_from_slice(&self.threshold.to_be_bytes());
        out[24..28].copy_from_slice(&self.maxfileblks.to_be_bytes());
        out[28..32].copy_from_slice(&self.maxfilecnt.to_be_bytes());
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, HotFilesJournalSpecError> {
        if buf.len() < HOT_FILES_INFO_WIRE_SIZE {
            return Err(HotFilesJournalSpecError::Truncated);
        }
        let magic = rd_u32_be(buf, 0);
        if magic != HFC_MAGIC {
            return Err(HotFilesJournalSpecError::InvalidMagic);
        }
        Ok(Self {
            magic,
            version: rd_u32_be(buf, 4),
            duration: rd_u32_be(buf, 8),
            timebase: rd_u32_be(buf, 12),
            timeleft: rd_u32_be(buf, 16),
            threshold: rd_u32_be(buf, 20),
            maxfileblks: rd_u32_be(buf, 24),
            maxfilecnt: rd_u32_be(buf, 28),
        })
    }
}

/// Big-endian on-disk `HotFileKey` (`12` bytes including `keyLength = 10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotFileKeyWire {
    pub fork_type: u8,
    pub temperature: u32,
    pub file_id: u32,
}

impl HotFileKeyWire {
    pub fn encode_be(&self) -> [u8; HOT_FILE_KEY_WIRE_SIZE] {
        let mut out = [0u8; HOT_FILE_KEY_WIRE_SIZE];
        out[0..2].copy_from_slice(&HOT_FILE_KEY_LENGTH.to_be_bytes());
        out[2] = self.fork_type;
        out[3] = 0; // pad
        out[4..8].copy_from_slice(&self.temperature.to_be_bytes());
        out[8..12].copy_from_slice(&self.file_id.to_be_bytes());
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, HotFilesJournalSpecError> {
        if buf.len() < HOT_FILE_KEY_WIRE_SIZE {
            return Err(HotFilesJournalSpecError::Truncated);
        }
        let key_len = u16::from_be_bytes([buf[0], buf[1]]);
        if key_len != HOT_FILE_KEY_LENGTH {
            return Err(HotFilesJournalSpecError::InvalidKeyLength);
        }
        Ok(Self {
            fork_type: buf[2],
            temperature: rd_u32_be(buf, 4),
            file_id: rd_u32_be(buf, 8),
        })
    }

    /// TN1150 temperature-ranking comparator: `(temperature, file_id, fork_type)`.
    #[inline]
    pub fn cmp_temperature(&self, other: &Self) -> Ordering {
        self.temperature
            .cmp(&other.temperature)
            .then_with(|| self.file_id.cmp(&other.file_id))
            .then_with(|| self.fork_type.cmp(&other.fork_type))
    }
}

impl Ord for HotFileKeyWire {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_temperature(other)
    }
}

impl PartialOrd for HotFileKeyWire {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Big-endian on-disk `JournalInfoBlock` (`180` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalInfoBlockWire {
    pub flags: u32,
    pub device_signature: [u32; 8],
    pub offset: u64,
    pub size: u64,
}

impl JournalInfoBlockWire {
    pub fn encode_be(&self) -> [u8; JOURNAL_INFO_BLOCK_WIRE_SIZE] {
        let mut out = [0u8; JOURNAL_INFO_BLOCK_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.flags.to_be_bytes());
        for (i, &word) in self.device_signature.iter().enumerate() {
            let off = 4 + i * 4;
            out[off..off + 4].copy_from_slice(&word.to_be_bytes());
        }
        out[36..44].copy_from_slice(&self.offset.to_be_bytes());
        out[44..52].copy_from_slice(&self.size.to_be_bytes());
        // Bytes 52..180 are reserved zero padding.
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, HotFilesJournalSpecError> {
        if buf.len() < JOURNAL_INFO_BLOCK_WIRE_SIZE {
            return Err(HotFilesJournalSpecError::Truncated);
        }
        let mut device_signature = [0u32; 8];
        for (i, slot) in device_signature.iter_mut().enumerate() {
            *slot = rd_u32_be(buf, 4 + i * 4);
        }
        Ok(Self {
            flags: rd_u32_be(buf, 0),
            device_signature,
            offset: rd_u64_be(buf, 36),
            size: rd_u64_be(buf, 44),
        })
    }
}

/// Exact XNU HFSJ `calc_checksum` function:
/// `cksum = (cksum << 8) ^ (cksum + byte)`, finalized as `!cksum`.
pub fn calc_journal_checksum(data: &[u8]) -> u32 {
    let mut cksum: u32 = 0;
    for &b in data {
        cksum = (cksum << 8) ^ cksum.wrapping_add(b as u32);
    }
    !cksum
}

/// On-disk HFSJ `journal_header` (`44` or `48` bytes with `sequence_num`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfsJournalHeaderWire {
    pub magic: u32,
    pub endian: u32,
    pub start: u64,
    pub end: u64,
    pub size: u64,
    pub blhdr_size: u32,
    pub checksum: u32,
    pub jhdr_size: u32,
    pub sequence_num: u32,
}

impl HfsJournalHeaderWire {
    fn encode_with_order(&self, little_endian: bool) -> [u8; HFS_JOURNAL_HEADER_WIRE_SIZE] {
        let mut out = [0u8; HFS_JOURNAL_HEADER_WIRE_SIZE];
        let wr32 = |buf: &mut [u8], off: usize, v: u32| {
            let b = if little_endian {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf[off..off + 4].copy_from_slice(&b);
        };
        let wr64 = |buf: &mut [u8], off: usize, v: u64| {
            let b = if little_endian {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf[off..off + 8].copy_from_slice(&b);
        };
        wr32(&mut out, 0, self.magic);
        wr32(&mut out, 4, self.endian);
        wr64(&mut out, 8, self.start);
        wr64(&mut out, 16, self.end);
        wr64(&mut out, 24, self.size);
        wr32(&mut out, 32, self.blhdr_size);
        wr32(&mut out, 36, self.checksum);
        wr32(&mut out, 40, self.jhdr_size);
        wr32(&mut out, 44, self.sequence_num);
        out
    }

    pub fn encode_le(&self) -> [u8; HFS_JOURNAL_HEADER_WIRE_SIZE] {
        self.encode_with_order(true)
    }

    pub fn encode_be(&self) -> [u8; HFS_JOURNAL_HEADER_WIRE_SIZE] {
        self.encode_with_order(false)
    }

    /// Computes the XNU journal header checksum with bytes `[36..40]` zeroed.
    pub fn compute_header_checksum(buf: &[u8]) -> Option<u32> {
        if buf.len() < HFS_JOURNAL_HEADER_MIN_SIZE {
            return None;
        }
        let len = buf.len().min(HFS_JOURNAL_HEADER_WIRE_SIZE);
        let mut tmp = [0u8; HFS_JOURNAL_HEADER_WIRE_SIZE];
        tmp[..len].copy_from_slice(&buf[..len]);
        tmp[36..40].fill(0);
        Some(calc_journal_checksum(&tmp[..len]))
    }

    /// Verifies the stored checksum field at `[36..40]` against `compute_header_checksum`.
    pub fn verify_header_checksum(buf: &[u8]) -> bool {
        let Some((is_le, hdr)) = Self::decode_auto(buf).ok() else {
            return false;
        };
        let _ = is_le;
        Self::compute_header_checksum(buf) == Some(hdr.checksum)
    }

    /// Decodes a `journal_header` (`44` or `48` bytes), auto-detecting byte order via `endian`.
    pub fn decode_auto(buf: &[u8]) -> Result<(bool, Self), HotFilesJournalSpecError> {
        if buf.len() < HFS_JOURNAL_HEADER_MIN_SIZE {
            return Err(HotFilesJournalSpecError::Truncated);
        }
        let endian_le = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let endian_be = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let is_le = if endian_le == JOURNAL_ENDIAN_MAGIC {
            true
        } else if endian_be == JOURNAL_ENDIAN_MAGIC {
            false
        } else {
            return Err(HotFilesJournalSpecError::InvalidEndian);
        };
        let r32 = |off: usize| -> u32 {
            let b = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
            if is_le {
                u32::from_le_bytes(b)
            } else {
                u32::from_be_bytes(b)
            }
        };
        let r64 = |off: usize| -> u64 {
            let b = [
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ];
            if is_le {
                u64::from_le_bytes(b)
            } else {
                u64::from_be_bytes(b)
            }
        };
        let magic = r32(0);
        if magic != JOURNAL_HEADER_MAGIC {
            return Err(HotFilesJournalSpecError::InvalidMagic);
        }
        let sequence_num = if buf.len() >= HFS_JOURNAL_HEADER_WIRE_SIZE {
            r32(44)
        } else {
            0
        };
        Ok((
            is_le,
            Self {
                magic,
                endian: JOURNAL_ENDIAN_MAGIC,
                start: r64(8),
                end: r64(16),
                size: r64(24),
                blhdr_size: r32(32),
                checksum: r32(36),
                jhdr_size: r32(40),
                sequence_num,
            },
        ))
    }
}
