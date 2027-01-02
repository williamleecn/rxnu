#![forbid(unsafe_code)]

//! Wave 39 Track 5 (Phase 273): Apple TN1150 HFS+ Journal Transaction Ring Replay Engine.
//!
//! Reuses `JournalInfoBlockWire`, `HfsJournalHeaderWire`, and `calc_journal_checksum` from
//! `crate::hotfiles_journal_spec` to implement circular ring wrap-around reads,
//! `block_list_header` / `block_info` parsing, checksum verification, and atomic
//! multi-transaction replay into an in-memory volume image.

use alloc::vec;
use alloc::vec::Vec;

pub use crate::hotfiles_journal_spec::{
    calc_journal_checksum, HfsJournalHeaderWire, HotFilesJournalSpecError, JournalInfoBlockWire,
    HFS_JOURNAL_HEADER_MIN_SIZE, HFS_JOURNAL_HEADER_WIRE_SIZE, JOURNAL_ENDIAN_MAGIC,
    JOURNAL_HEADER_MAGIC, JOURNAL_INFO_BLOCK_WIRE_SIZE, JOURNAL_INFO_IN_FS,
    JOURNAL_INFO_NEED_INIT, JOURNAL_INFO_OTHER_DEV,
};

pub const BLOCK_INFO_WIRE_SIZE: usize = 16;
pub const BLOCK_LIST_HEADER_FIXED_SIZE: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalReplayError {
    Spec(HotFilesJournalSpecError),
    JournalNeedsInit,
    JournalOnOtherDevice,
    RingBoundsInvalid,
    HeaderTruncated,
    BlockListTruncated,
    BlockListChecksumMismatch { expected: u32, computed: u32 },
    BlockListCountInvalid { num_blocks: u16, max_blocks: u16 },
    TargetBlockOutOfRange { bnum: u64, bsize: u32 },
    TransactionPayloadTruncated,
    TornTransaction { offset: u64 },
}

impl From<HotFilesJournalSpecError> for JournalReplayError {
    fn from(e: HotFilesJournalSpecError) -> Self {
        Self::Spec(e)
    }
}

/// TN1150 `block_info` (`16` bytes: `bnum: u64`, `bsize: u32`, `next: u32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockInfoWire {
    pub bnum: u64,
    pub bsize: u32,
    pub next: u32,
}

impl BlockInfoWire {
    pub fn encode(&self, is_le: bool) -> [u8; BLOCK_INFO_WIRE_SIZE] {
        let mut out = [0u8; BLOCK_INFO_WIRE_SIZE];
        if is_le {
            out[0..8].copy_from_slice(&self.bnum.to_le_bytes());
            out[8..12].copy_from_slice(&self.bsize.to_le_bytes());
            out[12..16].copy_from_slice(&self.next.to_le_bytes());
        } else {
            out[0..8].copy_from_slice(&self.bnum.to_be_bytes());
            out[8..12].copy_from_slice(&self.bsize.to_be_bytes());
            out[12..16].copy_from_slice(&self.next.to_be_bytes());
        }
        out
    }

    pub fn decode(buf: &[u8], is_le: bool) -> Result<Self, JournalReplayError> {
        if buf.len() < BLOCK_INFO_WIRE_SIZE {
            return Err(JournalReplayError::BlockListTruncated);
        }
        let bnum = if is_le {
            u64::from_le_bytes(buf[0..8].try_into().unwrap())
        } else {
            u64::from_be_bytes(buf[0..8].try_into().unwrap())
        };
        let bsize = if is_le {
            u32::from_le_bytes(buf[8..12].try_into().unwrap())
        } else {
            u32::from_be_bytes(buf[8..12].try_into().unwrap())
        };
        let next = if is_le {
            u32::from_le_bytes(buf[12..16].try_into().unwrap())
        } else {
            u32::from_be_bytes(buf[12..16].try_into().unwrap())
        };
        Ok(Self { bnum, bsize, next })
    }
}

/// TN1150 `block_list_header` (`16`B fixed header + `binfo[num_blocks]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockListHeaderWire {
    pub max_blocks: u16,
    pub num_blocks: u16,
    pub bytes_used: u32,
    pub checksum: u32,
    pub flags: u32,
    pub binfo: Vec<BlockInfoWire>,
}

impl BlockListHeaderWire {
    /// Computes TN1150 checksum over `blhdr` bytes with the `checksum` field (`+8..+12`) zeroed.
    pub fn compute_checksum(raw: &[u8]) -> u32 {
        let mut copy = raw.to_vec();
        if copy.len() >= 12 {
            copy[8..12].fill(0);
        }
        calc_journal_checksum(&copy)
    }

    pub fn encode_signed(&self, is_le: bool, blhdr_size: usize) -> Result<Vec<u8>, JournalReplayError> {
        let needed = BLOCK_LIST_HEADER_FIXED_SIZE + self.binfo.len() * BLOCK_INFO_WIRE_SIZE;
        if blhdr_size < needed {
            return Err(JournalReplayError::BlockListTruncated);
        }
        let mut out = vec![0u8; blhdr_size];
        if is_le {
            out[0..2].copy_from_slice(&self.max_blocks.to_le_bytes());
            out[2..4].copy_from_slice(&(self.binfo.len() as u16).to_le_bytes());
            out[4..8].copy_from_slice(&self.bytes_used.to_le_bytes());
            out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        } else {
            out[0..2].copy_from_slice(&self.max_blocks.to_be_bytes());
            out[2..4].copy_from_slice(&(self.binfo.len() as u16).to_be_bytes());
            out[4..8].copy_from_slice(&self.bytes_used.to_be_bytes());
            out[12..16].copy_from_slice(&self.flags.to_be_bytes());
        }
        for (i, bi) in self.binfo.iter().enumerate() {
            let off = BLOCK_LIST_HEADER_FIXED_SIZE + i * BLOCK_INFO_WIRE_SIZE;
            out[off..off + BLOCK_INFO_WIRE_SIZE].copy_from_slice(&bi.encode(is_le));
        }
        let cksum = Self::compute_checksum(&out);
        if is_le {
            out[8..12].copy_from_slice(&cksum.to_le_bytes());
        } else {
            out[8..12].copy_from_slice(&cksum.to_be_bytes());
        }
        Ok(out)
    }

    pub fn decode_verified(raw: &[u8], is_le: bool) -> Result<Self, JournalReplayError> {
        if raw.len() < BLOCK_LIST_HEADER_FIXED_SIZE {
            return Err(JournalReplayError::BlockListTruncated);
        }
        let max_blocks = if is_le {
            u16::from_le_bytes([raw[0], raw[1]])
        } else {
            u16::from_be_bytes([raw[0], raw[1]])
        };
        let num_blocks = if is_le {
            u16::from_le_bytes([raw[2], raw[3]])
        } else {
            u16::from_be_bytes([raw[2], raw[3]])
        };
        let bytes_used = if is_le {
            u32::from_le_bytes(raw[4..8].try_into().unwrap())
        } else {
            u32::from_be_bytes(raw[4..8].try_into().unwrap())
        };
        let expected = if is_le {
            u32::from_le_bytes(raw[8..12].try_into().unwrap())
        } else {
            u32::from_be_bytes(raw[8..12].try_into().unwrap())
        };
        let flags = if is_le {
            u32::from_le_bytes(raw[12..16].try_into().unwrap())
        } else {
            u32::from_be_bytes(raw[12..16].try_into().unwrap())
        };

        let computed = Self::compute_checksum(raw);
        if expected != computed {
            return Err(JournalReplayError::BlockListChecksumMismatch { expected, computed });
        }
        if num_blocks == 0 || (max_blocks > 0 && num_blocks > max_blocks) {
            return Err(JournalReplayError::BlockListCountInvalid {
                num_blocks,
                max_blocks,
            });
        }
        let needed = BLOCK_LIST_HEADER_FIXED_SIZE + (num_blocks as usize) * BLOCK_INFO_WIRE_SIZE;
        if raw.len() < needed {
            return Err(JournalReplayError::BlockListTruncated);
        }
        let mut binfo = Vec::with_capacity(num_blocks as usize);
        for i in 0..(num_blocks as usize) {
            let off = BLOCK_LIST_HEADER_FIXED_SIZE + i * BLOCK_INFO_WIRE_SIZE;
            binfo.push(BlockInfoWire::decode(&raw[off..off + BLOCK_INFO_WIRE_SIZE], is_le)?);
        }
        Ok(Self {
            max_blocks,
            num_blocks,
            bytes_used,
            checksum: expected,
            flags,
            binfo,
        })
    }
}

/// Circular ring reader over `[jhdr_size .. size)` inside an HFS+ journal buffer.
pub fn ring_read(
    journal: &[u8],
    jhdr_size: u64,
    size: u64,
    offset: u64,
    len: usize,
) -> Result<(Vec<u8>, u64), JournalReplayError> {
    if jhdr_size >= size || (size as usize) > journal.len() || offset < jhdr_size || offset >= size {
        return Err(JournalReplayError::RingBoundsInvalid);
    }
    let data_span = size - jhdr_size;
    if (len as u64) > data_span {
        return Err(JournalReplayError::TransactionPayloadTruncated);
    }
    let mut out = Vec::with_capacity(len);
    let mut cur = offset;
    let mut remaining = len;
    while remaining > 0 {
        let avail = (size - cur) as usize;
        let take = remaining.min(avail);
        let start = cur as usize;
        out.extend_from_slice(&journal[start..start + take]);
        remaining -= take;
        cur += take as u64;
        if cur == size {
            cur = jhdr_size;
        }
    }
    Ok((out, cur))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaySummary {
    pub transactions_replayed: u32,
    pub blocks_written: u32,
    pub new_start: u64,
    pub is_little_endian: bool,
}

/// Atomically replays all journal transactions between `start` and `end` into `volume_image`.
/// Validates every `block_list_header` checksum and target bounds BEFORE mutating `volume_image`
/// or advancing `journal_header.start = end`.
pub fn replay_journal_atomic(
    jib: &JournalInfoBlockWire,
    journal: &mut [u8],
    volume_image: &mut [u8],
    sector_size: usize,
) -> Result<ReplaySummary, JournalReplayError> {
    if (jib.flags & JOURNAL_INFO_NEED_INIT) != 0 {
        return Err(JournalReplayError::JournalNeedsInit);
    }
    if (jib.flags & JOURNAL_INFO_OTHER_DEV) != 0 {
        return Err(JournalReplayError::JournalOnOtherDevice);
    }
    if journal.len() < HFS_JOURNAL_HEADER_WIRE_SIZE {
        return Err(JournalReplayError::HeaderTruncated);
    }
    let (is_le, mut hdr) = HfsJournalHeaderWire::decode_auto(&journal[..HFS_JOURNAL_HEADER_WIRE_SIZE])?;
    if hdr.jhdr_size as u64 >= hdr.size || (hdr.size as usize) > journal.len() {
        return Err(JournalReplayError::RingBoundsInvalid);
    }

    if hdr.start == hdr.end {
        return Ok(ReplaySummary {
            transactions_replayed: 0,
            blocks_written: 0,
            new_start: hdr.start,
            is_little_endian: is_le,
        });
    }

    let data_span = hdr.size - hdr.jhdr_size as u64;
    let mut remaining_bytes = if hdr.end > hdr.start {
        hdr.end - hdr.start
    } else {
        (hdr.size - hdr.start) + (hdr.end - hdr.jhdr_size as u64)
    };
    if remaining_bytes > data_span {
        return Err(JournalReplayError::RingBoundsInvalid);
    }

    // Phase 1: Stage & validate all transactions (no mutation to volume_image or journal header).
    let mut staged_writes: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut cur = hdr.start;
    let mut transactions_replayed = 0u32;

    while remaining_bytes > 0 {
        let blhdr_size = hdr.blhdr_size as usize;
        if blhdr_size < BLOCK_LIST_HEADER_FIXED_SIZE || (blhdr_size as u64) > remaining_bytes {
            return Err(JournalReplayError::TornTransaction { offset: cur });
        }
        let (blhdr_raw, next_after_hdr) =
            ring_read(journal, hdr.jhdr_size as u64, hdr.size, cur, blhdr_size)?;
        let blhdr = BlockListHeaderWire::decode_verified(&blhdr_raw, is_le)?;
        let tx_total = blhdr.bytes_used as u64;
        if tx_total < blhdr_size as u64 || tx_total > remaining_bytes {
            return Err(JournalReplayError::TornTransaction { offset: cur });
        }

        cur = next_after_hdr;
        let mut payload_consumed = blhdr_size as u64;

        for bi in &blhdr.binfo {
            let bsize = bi.bsize as usize;
            if payload_consumed + (bsize as u64) > tx_total {
                return Err(JournalReplayError::TransactionPayloadTruncated);
            }
            let target_off = bi
                .bnum
                .checked_mul(sector_size as u64)
                .ok_or(JournalReplayError::TargetBlockOutOfRange {
                    bnum: bi.bnum,
                    bsize: bi.bsize,
                })? as usize;
            let target_end = target_off
                .checked_add(bsize)
                .ok_or(JournalReplayError::TargetBlockOutOfRange {
                    bnum: bi.bnum,
                    bsize: bi.bsize,
                })?;
            if target_end > volume_image.len() {
                return Err(JournalReplayError::TargetBlockOutOfRange {
                    bnum: bi.bnum,
                    bsize: bi.bsize,
                });
            }
            let (payload, next_cur) =
                ring_read(journal, hdr.jhdr_size as u64, hdr.size, cur, bsize)?;
            staged_writes.push((target_off, payload));
            cur = next_cur;
            payload_consumed += bsize as u64;
        }

        if payload_consumed < tx_total {
            let pad = (tx_total - payload_consumed) as usize;
            let (_, next_cur) = ring_read(journal, hdr.jhdr_size as u64, hdr.size, cur, pad)?;
            cur = next_cur;
        }

        remaining_bytes -= tx_total;
        transactions_replayed += 1;
    }

    // Phase 2: Commit staged writes and advance journal_header.start = end.
    let blocks_written = staged_writes.len() as u32;
    for (off, data) in staged_writes {
        volume_image[off..off + data.len()].copy_from_slice(&data);
    }
    hdr.start = hdr.end;
    let encoded_hdr = if is_le { hdr.encode_le() } else { hdr.encode_be() };
    journal[..HFS_JOURNAL_HEADER_WIRE_SIZE].copy_from_slice(&encoded_hdr);

    Ok(ReplaySummary {
        transactions_replayed,
        blocks_written,
        new_start: hdr.start,
        is_little_endian: is_le,
    })
}
