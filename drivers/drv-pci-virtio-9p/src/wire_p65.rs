#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `wire.rs`.

use super::*;

/// `23`-byte `P9_TATTACH` (`104`, `fid`, `afid = P9_NOFID`, `uname = ""`, `aname = ""`, `n_uname = 0`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct P9TattachWire {
    pub tag: u16,
    pub fid: u32,
    pub afid: u32,
    pub n_uname: u32,
}

impl P9TattachWire {
    pub const SIZE: usize = P9_TATTACH_EMPTY_WIRE_BYTES;

    #[inline]
    pub const fn new_root(tag: u16, fid: u32) -> Self {
        Self {
            tag,
            fid,
            afid: P9_NOFID,
            n_uname: 0,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..7]
            .copy_from_slice(&P9HeaderWire::new(Self::SIZE as u32, P9_TATTACH, self.tag).encode());
        out[7..11].copy_from_slice(&self.fid.to_le_bytes());
        out[11..15].copy_from_slice(&self.afid.to_le_bytes());
        out[15..17].copy_from_slice(&0u16.to_le_bytes());
        out[17..19].copy_from_slice(&0u16.to_le_bytes());
        out[19..23].copy_from_slice(&self.n_uname.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let hdr = P9HeaderWire::decode(raw)?;
        if hdr.ptype != P9_TATTACH || (hdr.size as usize) < Self::SIZE {
            return None;
        }
        let fid = u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]);
        let afid = u32::from_le_bytes([raw[11], raw[12], raw[13], raw[14]]);
        let ulen = u16::from_le_bytes([raw[15], raw[16]]) as usize;
        let alen = u16::from_le_bytes([raw[17], raw[18]]) as usize;
        let n_off = 19 + ulen + alen;
        if raw.len() < n_off + 4 {
            return None;
        }
        let n_uname =
            u32::from_le_bytes([raw[n_off], raw[n_off + 1], raw[n_off + 2], raw[n_off + 3]]);
        Some(Self {
            tag: hdr.tag,
            fid,
            afid,
            n_uname,
        })
    }
}

/// `11`-byte `P9_TCLUNK` (`120`, `[size = 11, ptype = 120, tag, fid]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct P9TclunkWire {
    pub tag: u16,
    pub fid: u32,
}

impl P9TclunkWire {
    pub const SIZE: usize = P9_TCLUNK_WIRE_BYTES;

    #[inline]
    pub const fn new(tag: u16, fid: u32) -> Self {
        Self { tag, fid }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..7]
            .copy_from_slice(&P9HeaderWire::new(Self::SIZE as u32, P9_TCLUNK, self.tag).encode());
        out[7..11].copy_from_slice(&self.fid.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let hdr = P9HeaderWire::decode(raw)?;
        if hdr.ptype != P9_TCLUNK || (hdr.size as usize) < Self::SIZE {
            return None;
        }
        Some(Self {
            tag: hdr.tag,
            fid: u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]),
        })
    }
}

/// Normalizes `requested_msize` (`0` -> `8192`, `64..=1048576` -> wire `4096..=8192`).
#[inline]
pub const fn normalize_requested_msize(requested_msize: u32) -> Option<u32> {
    if requested_msize == 0 {
        return Some(P9_DEFAULT_MSIZE);
    }
    if requested_msize < P9_WIRE_MIN_MSIZE || requested_msize > P9_MAX_REQUESTED_MSIZE {
        return None;
    }
    let clamped = if requested_msize < P9_QEMU_MIN_MSIZE {
        P9_QEMU_MIN_MSIZE
    } else if requested_msize > P9_DEFAULT_MSIZE {
        P9_DEFAULT_MSIZE
    } else {
        requested_msize
    };
    Some(clamped)
}

/// Computes a deterministic non-zero FNV-1a-64 digest over `mount_tag`, `9P2000.L` replies, & cookie.
pub fn compute_p9_rpc_digest(mount_tag: &[u8], frames: &[&[u8]], probe_cookie: u64) -> u64 {
    let mut hash = FNV1A64_OFFSET_BASIS;
    for &b in mount_tag {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV1A64_PRIME);
    }
    for frame in frames {
        for &b in *frame {
            hash ^= b as u64;
            hash = hash.wrapping_mul(FNV1A64_PRIME);
        }
    }
    for b in probe_cookie.to_le_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV1A64_PRIME);
    }
    if hash == 0 { 1 } else { hash }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIO9PTransport`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Virtio9pTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub aer_cap_offset: u16,
    pub ats_cap_offset: u16,
    pub mount_tag_feature: bool,
    pub mount_tag: [u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES],
    pub mount_tag_len: u8,
    pub negotiated_msize: u32,
    pub bar4_len_bytes: u64,
    pub iova_base: u64,
    pub completed_rpcs: u32,
    pub last_probe_op: u32,
    pub last_reply_ptype: u8,
    pub last_root_qid: P9QidWire,
    pub last_probe_digest: u64,
}

impl Default for Virtio9pTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl Virtio9pTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_VIRTIO_9P_DOMAIN_ID,
            pci_bus: VIRTIO_9P_SECONDARY_BUS_DEFAULT,
            aer_cap_offset: VIRTIO_9P_QEMU_AER_CAP_OFFSET_DEFAULT,
            ats_cap_offset: VIRTIO_9P_QEMU_ATS_CAP_OFFSET_DEFAULT,
            mount_tag_feature: false,
            mount_tag: [0u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES],
            mount_tag_len: 0,
            negotiated_msize: 0,
            bar4_len_bytes: 0,
            iova_base: VIRTIO_9P_DMA_IOVA_BASE,
            completed_rpcs: 0,
            last_probe_op: 0,
            last_reply_ptype: 0,
            last_root_qid: P9QidWire {
                qtype: 0,
                version: 0,
                path: 0,
            },
            last_probe_digest: 0,
        }
    }
}
