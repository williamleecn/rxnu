#![forbid(unsafe_code)]

//! `9P2000.L` (`Virtio9pConfigWire`, `P9HeaderWire`, `P9QidWire`, `P9VersionWire`,
//! `P9TattachWire`, `P9TclunkWire`) Wire Codecs, `msize` Normalizer, FNV-1a-64 Digest,
//! and `Virtio9pTelemetry`.

use crate::consts::*;

/// `18`-byte mirror codec for OASIS VirtIO 1.2 §5.9.4 `virtio_9p_config` (`BAR4 + 0x2000`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Virtio9pConfigWire {
    pub tag_len: u16,
    pub mount_tag: [u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES],
}

impl Default for Virtio9pConfigWire {
    fn default() -> Self {
        Self::qemu_default()
    }
}

impl Virtio9pConfigWire {
    pub const SIZE: usize = VIRTIO_9P_CONFIG_MIRROR_BYTES;

    #[inline]
    pub const fn qemu_default() -> Self {
        Self {
            tag_len: VIRTIO_9P_DEFAULT_MOUNT_TAG_LEN as u16,
            mount_tag: VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
        }
    }

    pub fn from_tag_bytes(raw_tag: &[u8]) -> Self {
        if raw_tag.is_empty() || raw_tag.iter().all(|&b| b == 0 || b == 0xFF) {
            return Self::qemu_default();
        }
        let mut buf = [0u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES];
        let take = raw_tag.len().min(VIRTIO_9P_MOUNT_TAG_BUF_BYTES);
        let mut trimmed = 0usize;
        while trimmed < take && raw_tag[trimmed] != 0 {
            buf[trimmed] = raw_tag[trimmed];
            trimmed += 1;
        }
        if trimmed == 0 {
            return Self::qemu_default();
        }
        Self {
            tag_len: trimmed as u16,
            mount_tag: buf,
        }
    }

    #[inline]
    pub const fn effective_len(&self) -> u8 {
        if self.tag_len as usize > VIRTIO_9P_MOUNT_TAG_BUF_BYTES {
            VIRTIO_9P_MOUNT_TAG_BUF_BYTES as u8
        } else {
            self.tag_len as u8
        }
    }

    #[inline]
    pub fn tag_slice(&self) -> &[u8] {
        &self.mount_tag[..self.effective_len() as usize]
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.tag_len.to_le_bytes());
        out[2..Self::SIZE].copy_from_slice(&self.mount_tag);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 2 {
            return None;
        }
        let raw_len = u16::from_le_bytes([raw[0], raw[1]]);
        if raw_len == 0 || raw_len == u16::MAX {
            return Some(Self::qemu_default());
        }
        let take = (raw_len as usize)
            .min(VIRTIO_9P_MOUNT_TAG_BUF_BYTES)
            .min(raw.len().saturating_sub(2));
        if take == 0 {
            return Some(Self::qemu_default());
        }
        Some(Self::from_tag_bytes(&raw[2..2 + take]))
    }
}

/// `7`-byte `9P2000.L` PDU header (`[size: u32 LE, ptype: u8, tag: u16 LE]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct P9HeaderWire {
    pub size: u32,
    pub ptype: u8,
    pub tag: u16,
}

impl P9HeaderWire {
    pub const SIZE: usize = P9_HEADER_BYTES;

    #[inline]
    pub const fn new(size: u32, ptype: u8, tag: u16) -> Self {
        Self { size, ptype, tag }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.size.to_le_bytes());
        out[4] = self.ptype;
        out[5..7].copy_from_slice(&self.tag.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            size: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            ptype: raw[4],
            tag: u16::from_le_bytes([raw[5], raw[6]]),
        })
    }
}

/// `13`-byte `9P2000.L` Server QID (`[qtype: u8, version: u32 LE, path: u64 LE]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct P9QidWire {
    pub qtype: u8,
    pub version: u32,
    pub path: u64,
}

impl P9QidWire {
    pub const SIZE: usize = 13;

    #[inline]
    pub const fn root_dir_default() -> Self {
        Self {
            qtype: P9_QTDIR,
            version: 0,
            path: P9_DEFAULT_ROOT_QID_PATH,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0] = self.qtype;
        out[1..5].copy_from_slice(&self.version.to_le_bytes());
        out[5..13].copy_from_slice(&self.path.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            qtype: raw[0],
            version: u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]),
            path: u64::from_le_bytes([
                raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11], raw[12],
            ]),
        })
    }
}

/// `21`-byte `P9_TVERSION` (`100`) / `P9_RVERSION` (`101`) `"9P2000.L"` wire codec.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct P9VersionWire {
    pub ptype: u8,
    pub tag: u16,
    pub msize: u32,
    pub version: [u8; 8],
}

impl P9VersionWire {
    pub const SIZE: usize = P9_TVERSION_WIRE_BYTES;

    #[inline]
    pub const fn new_tversion(msize: u32) -> Self {
        Self {
            ptype: P9_TVERSION,
            tag: P9_NOTAG,
            msize,
            version: P9_VERSION_STR,
        }
    }

    #[inline]
    pub const fn new_rversion(msize: u32) -> Self {
        Self {
            ptype: P9_RVERSION,
            tag: P9_NOTAG,
            msize,
            version: P9_VERSION_STR,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..7]
            .copy_from_slice(&P9HeaderWire::new(Self::SIZE as u32, self.ptype, self.tag).encode());
        out[7..11].copy_from_slice(&self.msize.to_le_bytes());
        out[11..13].copy_from_slice(&P9_VERSION_STR_LEN.to_le_bytes());
        out[13..21].copy_from_slice(&self.version);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let hdr = P9HeaderWire::decode(raw)?;
        if (hdr.size as usize) < 19 {
            return None;
        }
        let msize = u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]);
        let vlen = u16::from_le_bytes([raw[11], raw[12]]) as usize;
        if vlen != 8 || raw.len() < 13 + vlen {
            return None;
        }
        let mut version = [0u8; 8];
        version.copy_from_slice(&raw[13..21]);
        Some(Self {
            ptype: hdr.ptype,
            tag: hdr.tag,
            msize,
            version,
        })
    }
}

#[path = "wire_p65.rs"]
mod wire_p65;
pub use self::wire_p65::*;
