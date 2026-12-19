#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `bpf_filter_consts.rs`.

use super::{
    BPF_HDR_RAW_LEN,
    BPF_HDR_WIRE_LEN,
    BPF_PROGRAM_WIRE_LEN,
    BPF_STAT_WIRE_LEN,
};

/// 20-byte `BPF_WORDALIGN`-padded Darwin `struct bpf_hdr` (`18B` raw fields + `2B` alignment pad):
/// - `[0..4]`   `bh_tstamp_sec: u32`  (`timeval32.tv_sec`)
/// - `[4..8]`   `bh_tstamp_usec: u32` (`timeval32.tv_usec`)
/// - `[8..12]`  `bh_caplen: u32`      (captured payload byte count)
/// - `[12..16]` `bh_datalen: u32`     (original wire packet byte length)
/// - `[16..18]` `bh_hdrlen: u16`      (`20` = `BPF_WORDALIGN(18)`)
/// - `[18..20]` `bh_pad: u16`         (`0` alignment padding so packet payload begins at offset `20`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfHdrWire {
    pub bh_tstamp_sec: u32,
    pub bh_tstamp_usec: u32,
    pub bh_caplen: u32,
    pub bh_datalen: u32,
    pub bh_hdrlen: u16,
    pub bh_pad: u16,
}

const _: () = assert!(core::mem::size_of::<BpfHdrWire>() == BPF_HDR_WIRE_LEN);

impl Default for BpfHdrWire {
    #[inline]
    fn default() -> Self {
        Self::new(0, 0, 0, 0)
    }
}

impl BpfHdrWire {
    /// Raw unaligned field width (`18` bytes).
    pub const RAW_SIZE: usize = BPF_HDR_RAW_LEN;

    /// `BPF_WORDALIGN` header length (`20` bytes).
    pub const SIZE: usize = BPF_HDR_WIRE_LEN;

    /// Constructs a canonical 20-byte `BpfHdrWire` (`bh_hdrlen = 20`, `bh_pad = 0`).
    #[inline]
    pub const fn new(
        bh_tstamp_sec: u32,
        bh_tstamp_usec: u32,
        bh_caplen: u32,
        bh_datalen: u32,
    ) -> Self {
        Self {
            bh_tstamp_sec,
            bh_tstamp_usec,
            bh_caplen,
            bh_datalen,
            bh_hdrlen: BPF_HDR_WIRE_LEN as u16,
            bh_pad: 0,
        }
    }

    /// Encodes `self` into a 20-byte little-endian `BPF_WORDALIGN` header buffer.
    #[inline]
    pub fn encode(&self) -> [u8; BPF_HDR_WIRE_LEN] {
        let mut out = [0u8; BPF_HDR_WIRE_LEN];
        out[0..4].copy_from_slice(&self.bh_tstamp_sec.to_le_bytes());
        out[4..8].copy_from_slice(&self.bh_tstamp_usec.to_le_bytes());
        out[8..12].copy_from_slice(&self.bh_caplen.to_le_bytes());
        out[12..16].copy_from_slice(&self.bh_datalen.to_le_bytes());
        out[16..18].copy_from_slice(&self.bh_hdrlen.to_le_bytes());
        out[18..20].copy_from_slice(&self.bh_pad.to_le_bytes());
        out
    }

    /// Decodes a `BpfHdrWire` from `raw` (`>= 18` bytes; reads `[18..20]` pad when `>= 20` bytes).
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < BPF_HDR_RAW_LEN {
            return None;
        }
        let bh_pad = if raw.len() >= BPF_HDR_WIRE_LEN {
            u16::from_le_bytes([raw[18], raw[19]])
        } else {
            0
        };
        Some(Self {
            bh_tstamp_sec: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            bh_tstamp_usec: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            bh_caplen: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            bh_datalen: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            bh_hdrlen: u16::from_le_bytes([raw[16], raw[17]]),
            bh_pad,
        })
    }
}

/// 8-byte Darwin `struct bpf_stat` wire payload (`xnu/bsd/net/bpf.h`) returned by `BIOCGSTATS`:
/// - `[0..4]` `bs_recv: u32` (packets received by this BPF descriptor)
/// - `[4..8]` `bs_drop: u32` (packets dropped / filtered on this BPF descriptor)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BpfStatWire {
    pub bs_recv: u32,
    pub bs_drop: u32,
}

const _: () = assert!(core::mem::size_of::<BpfStatWire>() == BPF_STAT_WIRE_LEN);

impl BpfStatWire {
    /// Serialized wire size of `struct bpf_stat` (`8` bytes).
    pub const SIZE: usize = BPF_STAT_WIRE_LEN;

    /// Constructs a `BpfStatWire` with `(bs_recv, bs_drop)`.
    #[inline]
    pub const fn new(bs_recv: u32, bs_drop: u32) -> Self {
        Self { bs_recv, bs_drop }
    }

    /// Encodes `self` into an 8-byte little-endian `struct bpf_stat` buffer.
    #[inline]
    pub fn encode(&self) -> [u8; BPF_STAT_WIRE_LEN] {
        let mut out = [0u8; BPF_STAT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.bs_recv.to_le_bytes());
        out[4..8].copy_from_slice(&self.bs_drop.to_le_bytes());
        out
    }

    /// Decodes an 8-byte little-endian `BpfStatWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < BPF_STAT_WIRE_LEN {
            return None;
        }
        Some(Self {
            bs_recv: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            bs_drop: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// 16-byte LP64 Darwin `struct bpf_program` wire descriptor passed to `BIOCSETF` (`0x8010_4267`):
/// - `[0..4]`  `bf_len: u32`      (number of `BpfInsnWire` instructions, `1..=512`)
/// - `[4..8]`  `pad: u32`         (LP64 alignment padding)
/// - `[8..16]` `bf_insns_va: u64` (user-space virtual pointer to `[BpfInsnWire; bf_len]`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BpfProgramWire {
    pub bf_len: u32,
    pub pad: u32,
    pub bf_insns_va: u64,
}

const _: () = assert!(core::mem::size_of::<BpfProgramWire>() == BPF_PROGRAM_WIRE_LEN);

impl BpfProgramWire {
    /// Serialized LP64 wire size of `struct bpf_program` (`16` bytes).
    pub const SIZE: usize = BPF_PROGRAM_WIRE_LEN;

    /// Constructs an LP64 `BpfProgramWire` descriptor for `(bf_len, bf_insns_va)`.
    #[inline]
    pub const fn new(bf_len: u32, bf_insns_va: u64) -> Self {
        Self {
            bf_len,
            pad: 0,
            bf_insns_va,
        }
    }

    /// Encodes `self` into a 16-byte little-endian LP64 `struct bpf_program` buffer.
    #[inline]
    pub fn encode(&self) -> [u8; BPF_PROGRAM_WIRE_LEN] {
        let mut out = [0u8; BPF_PROGRAM_WIRE_LEN];
        out[0..4].copy_from_slice(&self.bf_len.to_le_bytes());
        out[4..8].copy_from_slice(&self.pad.to_le_bytes());
        out[8..16].copy_from_slice(&self.bf_insns_va.to_le_bytes());
        out
    }

    /// Decodes a 16-byte LP64 `BpfProgramWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < BPF_PROGRAM_WIRE_LEN {
            return None;
        }
        Some(Self {
            bf_len: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            pad: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            bf_insns_va: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}
