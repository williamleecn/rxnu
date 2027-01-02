#![forbid(unsafe_code)]

//! OASIS VirtIO 1.2 §5.5 Traditional Memory Balloon Complete Spec & Wire-Codec Parity
//! (`Wave 28 Track 2`).

use crate::consts::VirtioBalloonStat;

/// VirtIO 1.2 §5 Device Type ID for Traditional Memory Balloon.
pub const VIRTIO_ID_BALLOON: u16 = 5;

/// VirtIO 1.2 §5.5.3 Memory Balloon feature bit numbers (`0..=5`).
pub const VIRTIO_BALLOON_F_MUST_TELL_HOST_BIT: u32 = 0;
pub const VIRTIO_BALLOON_F_STATS_VQ_BIT: u32 = 1;
pub const VIRTIO_BALLOON_F_DEFLATE_ON_OOM_BIT: u32 = 2;
pub const VIRTIO_BALLOON_F_FREE_PAGE_HINT_BIT: u32 = 3;
pub const VIRTIO_BALLOON_F_PAGE_POISON_BIT: u32 = 4;
pub const VIRTIO_BALLOON_F_REPORTING_BIT: u32 = 5;

/// VirtIO 1.2 §5.5.3 Memory Balloon feature bit masks missing from base `consts.rs`.
pub const VIRTIO_BALLOON_F_PAGE_POISON: u32 = 1 << VIRTIO_BALLOON_F_PAGE_POISON_BIT;
pub const VIRTIO_BALLOON_F_REPORTING: u32 = 1 << VIRTIO_BALLOON_F_REPORTING_BIT;

/// VirtIO 1.2 §5.5.2 additional virtqueue indices for free-page hinting & reporting.
pub const VQ_FREE_PAGE_HINT: u16 = 3;
pub const VQ_REPORTING: u16 = 4;

/// VirtIO 1.2 §5.5.4 extended `struct virtio_balloon_config` field offsets.
pub const CFG_FREE_PAGE_HINT_CMD_ID_OFFSET: usize = 8;
pub const CFG_POISON_VAL_OFFSET: usize = 12;
pub const CFG_FREE_PAGE_REPORT_CMD_ID_OFFSET: usize = 16;
pub const CFG_BALLOON_EXT_BYTES: usize = 20;

/// VirtIO 1.2 §5.5.6.2 Free-page hinting command IDs.
pub const VIRTIO_BALLOON_CMD_ID_STOP: u32 = 0;
pub const VIRTIO_BALLOON_CMD_ID_DONE: u32 = 1;

/// VirtIO 1.2 §5.5.6.3 Memory Statistics tags `8..=10`.
pub const VIRTIO_BALLOON_S_HTLB_PGALLOC: u16 = 8;
pub const VIRTIO_BALLOON_S_HTLB_PGFAIL: u16 = 9;
pub const VIRTIO_BALLOON_S_OOM_KILL: u16 = 10;
pub const VIRTIO_BALLOON_S_NR: usize = 11;

pub const S_HTLB_PGALLOC: u16 = VIRTIO_BALLOON_S_HTLB_PGALLOC;
pub const S_HTLB_PGFAIL: u16 = VIRTIO_BALLOON_S_HTLB_PGFAIL;
pub const S_OOM_KILL: u16 = VIRTIO_BALLOON_S_OOM_KILL;

/// Packed 10-byte little-endian VirtIO 1.2 §5.5.6.3 `struct virtio_balloon_stat` wire codec
/// (`tag: u16`, `val: u64`) implemented strictly over byte arrays without unaligned UB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioBalloonStatWire {
    pub tag: u16,
    pub val: u64,
}

impl VirtioBalloonStatWire {
    pub const SIZE: usize = 10;

    #[inline]
    pub const fn new(tag: u16, val: u64) -> Self {
        Self { tag, val }
    }

    #[inline]
    pub const fn from_stat(stat: VirtioBalloonStat) -> Self {
        Self {
            tag: stat.tag,
            val: stat.val,
        }
    }

    #[inline]
    pub const fn to_stat(self) -> VirtioBalloonStat {
        VirtioBalloonStat::new(self.tag, self.val)
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.tag.to_le_bytes());
        out[2..10].copy_from_slice(&self.val.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            tag: u16::from_le_bytes([raw[0], raw[1]]),
            val: u64::from_le_bytes([
                raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8], raw[9],
            ]),
        })
    }
}

/// Exact 20-byte little-endian VirtIO 1.2 §5.5.4 `struct virtio_balloon_config` wire codec
/// (`num_pages`, `actual`, `free_page_hint_cmd_id`, `poison_val`, `free_page_report_cmd_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioBalloonConfigWire {
    pub num_pages: u32,
    pub actual: u32,
    pub free_page_hint_cmd_id: u32,
    pub poison_val: u32,
    pub free_page_report_cmd_id: u32,
}

impl VirtioBalloonConfigWire {
    pub const SIZE: usize = CFG_BALLOON_EXT_BYTES;

    #[inline]
    pub const fn new(
        num_pages: u32,
        actual: u32,
        free_page_hint_cmd_id: u32,
        poison_val: u32,
    ) -> Self {
        Self {
            num_pages,
            actual,
            free_page_hint_cmd_id,
            poison_val,
            free_page_report_cmd_id: 0,
        }
    }

    #[inline]
    pub const fn with_report_cmd_id(mut self, report_cmd_id: u32) -> Self {
        self.free_page_report_cmd_id = report_cmd_id;
        self
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.num_pages.to_le_bytes());
        out[4..8].copy_from_slice(&self.actual.to_le_bytes());
        out[8..12].copy_from_slice(&self.free_page_hint_cmd_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.poison_val.to_le_bytes());
        out[16..20].copy_from_slice(&self.free_page_report_cmd_id.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            num_pages: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            actual: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            free_page_hint_cmd_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            poison_val: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            free_page_report_cmd_id: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
        })
    }
}
