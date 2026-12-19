#![forbid(unsafe_code)]

//! Skywalk `nxprov_reg`, `ch_init`, `ch_info`, `TxRingHeaderWire`, & `RxRingHeaderWire` Codecs.

use super::*;

#[inline]
fn read_le_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// 96-byte `struct nxprov_reg` wire layout (`#504 __nexus_register`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NxprovRegWire {
    pub nxpreg_version: u32,
    pub nxpreg_name: [u8; NXPROV_NAME_MAX],
    pub nxpreg_type: u32,
    pub nxpreg_flags: u32,
    pub nxpreg_tx_rings: u32,
    pub nxpreg_rx_rings: u32,
    pub nxpreg_tx_slots: u32,
    pub nxpreg_rx_slots: u32,
    pub nxpreg_slot_size: u32,
}

impl NxprovRegWire {
    pub fn encode(&self) -> [u8; NXPROV_REG_BYTES] {
        let mut b = [0u8; NXPROV_REG_BYTES];
        b[0..4].copy_from_slice(&self.nxpreg_version.to_le_bytes());
        b[4..68].copy_from_slice(&self.nxpreg_name);
        b[68..72].copy_from_slice(&self.nxpreg_type.to_le_bytes());
        b[72..76].copy_from_slice(&self.nxpreg_flags.to_le_bytes());
        b[76..80].copy_from_slice(&self.nxpreg_tx_rings.to_le_bytes());
        b[80..84].copy_from_slice(&self.nxpreg_rx_rings.to_le_bytes());
        b[84..88].copy_from_slice(&self.nxpreg_tx_slots.to_le_bytes());
        b[88..92].copy_from_slice(&self.nxpreg_rx_slots.to_le_bytes());
        b[92..96].copy_from_slice(&self.nxpreg_slot_size.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < NXPROV_REG_BYTES {
            return None;
        }
        let mut name = [0u8; NXPROV_NAME_MAX];
        name.copy_from_slice(&b[NXPROV_REG_OFF_NAME..NXPROV_REG_OFF_NAME + NXPROV_NAME_MAX]);
        Some(Self {
            nxpreg_version: read_le_u32(b, NXPROV_REG_OFF_VERSION),
            nxpreg_name: name,
            nxpreg_type: read_le_u32(b, NXPROV_REG_OFF_TYPE),
            nxpreg_flags: read_le_u32(b, NXPROV_REG_OFF_FLAGS),
            nxpreg_tx_rings: read_le_u32(b, NXPROV_REG_OFF_TX_RINGS),
            nxpreg_rx_rings: read_le_u32(b, NXPROV_REG_OFF_RX_RINGS),
            nxpreg_tx_slots: read_le_u32(b, NXPROV_REG_OFF_TX_SLOTS),
            nxpreg_rx_slots: read_le_u32(b, NXPROV_REG_OFF_RX_SLOTS),
            nxpreg_slot_size: read_le_u32(b, NXPROV_REG_OFF_SLOT_SIZE),
        })
    }
}

/// 64-byte `struct ch_init` wire layout (`#510 __channel_open`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChInitWire {
    pub ci_version: u32,
    pub ci_ch_mode: u32,
    pub ci_nx_uuid: [u8; SKYWALK_UUID_BYTES],
    pub ci_nx_port: u32,
    pub ci_ring_id: i32,
    pub ci_key: [u8; SKYWALK_UUID_BYTES],
    pub ci_tx_ring_uaddr_out: u64,
    pub ci_arena_size_out: u64,
}

impl ChInitWire {
    pub fn encode(&self) -> [u8; CH_INIT_BYTES] {
        let mut b = [0u8; CH_INIT_BYTES];
        b[0..4].copy_from_slice(&self.ci_version.to_le_bytes());
        b[4..8].copy_from_slice(&self.ci_ch_mode.to_le_bytes());
        b[8..24].copy_from_slice(&self.ci_nx_uuid);
        b[24..28].copy_from_slice(&self.ci_nx_port.to_le_bytes());
        b[28..32].copy_from_slice(&self.ci_ring_id.to_le_bytes());
        b[32..48].copy_from_slice(&self.ci_key);
        b[48..56].copy_from_slice(&self.ci_tx_ring_uaddr_out.to_le_bytes());
        b[56..64].copy_from_slice(&self.ci_arena_size_out.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < CH_INIT_BYTES {
            return None;
        }
        let mut nx_uuid = [0u8; SKYWALK_UUID_BYTES];
        nx_uuid.copy_from_slice(&b[CH_INIT_OFF_NX_UUID..CH_INIT_OFF_NX_UUID + SKYWALK_UUID_BYTES]);
        let mut key = [0u8; SKYWALK_UUID_BYTES];
        key.copy_from_slice(&b[CH_INIT_OFF_KEY..CH_INIT_OFF_KEY + SKYWALK_UUID_BYTES]);
        Some(Self {
            ci_version: read_le_u32(b, CH_INIT_OFF_VERSION),
            ci_ch_mode: read_le_u32(b, CH_INIT_OFF_CH_MODE),
            ci_nx_uuid: nx_uuid,
            ci_nx_port: read_le_u32(b, CH_INIT_OFF_NX_PORT),
            ci_ring_id: read_le_i32(b, CH_INIT_OFF_RING_ID),
            ci_key: key,
            ci_tx_ring_uaddr_out: read_le_u64(b, CH_INIT_OFF_TX_RING_UADDR_OUT),
            ci_arena_size_out: read_le_u64(b, CH_INIT_OFF_ARENA_SIZE_OUT),
        })
    }
}

/// 80-byte `struct ch_info` wire layout (`#511 __channel_get_info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChInfoWire {
    pub cinfo_nx_uuid: [u8; SKYWALK_UUID_BYTES],
    pub cinfo_nx_port: u32,
    pub cinfo_num_tx_rings: u32,
    pub cinfo_num_rx_rings: u32,
    pub cinfo_tx_slots: u32,
    pub cinfo_rx_slots: u32,
    pub cinfo_slot_bytes: u32,
    pub cinfo_arena_vaddr: u64,
    pub cinfo_arena_bytes: u64,
    pub cinfo_tx_synced_pkts: u64,
    pub cinfo_rx_synced_pkts: u64,
    pub cinfo_en1_bridged_pkts: u64,
}

impl ChInfoWire {
    pub fn encode(&self) -> [u8; CH_INFO_BYTES] {
        let mut b = [0u8; CH_INFO_BYTES];
        b[0..16].copy_from_slice(&self.cinfo_nx_uuid);
        b[16..20].copy_from_slice(&self.cinfo_nx_port.to_le_bytes());
        b[20..24].copy_from_slice(&self.cinfo_num_tx_rings.to_le_bytes());
        b[24..28].copy_from_slice(&self.cinfo_num_rx_rings.to_le_bytes());
        b[28..32].copy_from_slice(&self.cinfo_tx_slots.to_le_bytes());
        b[32..36].copy_from_slice(&self.cinfo_rx_slots.to_le_bytes());
        b[36..40].copy_from_slice(&self.cinfo_slot_bytes.to_le_bytes());
        b[40..48].copy_from_slice(&self.cinfo_arena_vaddr.to_le_bytes());
        b[48..56].copy_from_slice(&self.cinfo_arena_bytes.to_le_bytes());
        b[56..64].copy_from_slice(&self.cinfo_tx_synced_pkts.to_le_bytes());
        b[64..72].copy_from_slice(&self.cinfo_rx_synced_pkts.to_le_bytes());
        b[72..80].copy_from_slice(&self.cinfo_en1_bridged_pkts.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < CH_INFO_BYTES {
            return None;
        }
        let mut nx_uuid = [0u8; SKYWALK_UUID_BYTES];
        nx_uuid.copy_from_slice(&b[CH_INFO_OFF_NX_UUID..CH_INFO_OFF_NX_UUID + SKYWALK_UUID_BYTES]);
        Some(Self {
            cinfo_nx_uuid: nx_uuid,
            cinfo_nx_port: read_le_u32(b, CH_INFO_OFF_NX_PORT),
            cinfo_num_tx_rings: read_le_u32(b, CH_INFO_OFF_NUM_TX_RINGS),
            cinfo_num_rx_rings: read_le_u32(b, CH_INFO_OFF_NUM_RX_RINGS),
            cinfo_tx_slots: read_le_u32(b, CH_INFO_OFF_TX_SLOTS),
            cinfo_rx_slots: read_le_u32(b, CH_INFO_OFF_RX_SLOTS),
            cinfo_slot_bytes: read_le_u32(b, CH_INFO_OFF_SLOT_BYTES),
            cinfo_arena_vaddr: read_le_u64(b, CH_INFO_OFF_ARENA_VADDR),
            cinfo_arena_bytes: read_le_u64(b, CH_INFO_OFF_ARENA_BYTES),
            cinfo_tx_synced_pkts: read_le_u64(b, CH_INFO_OFF_TX_SYNCED_PKTS),
            cinfo_rx_synced_pkts: read_le_u64(b, CH_INFO_OFF_RX_SYNCED_PKTS),
            cinfo_en1_bridged_pkts: read_le_u64(b, CH_INFO_OFF_EN1_BRIDGED_PKTS),
        })
    }
}

/// Shared-ring `TxRingHeader` (`0x0000..0x0018` inside `0x0000..0x0040`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRingHeaderWire {
    pub head: u32,
    pub tail: u32,
    pub slot_count: u32,
    pub slot_bytes: u32,
    pub dropped: u64,
}

impl TxRingHeaderWire {
    pub fn encode(&self) -> [u8; SKYWALK_RING_HDR_WIRE_BYTES] {
        let mut b = [0u8; SKYWALK_RING_HDR_WIRE_BYTES];
        b[0..4].copy_from_slice(&self.head.to_le_bytes());
        b[4..8].copy_from_slice(&self.tail.to_le_bytes());
        b[8..12].copy_from_slice(&self.slot_count.to_le_bytes());
        b[12..16].copy_from_slice(&self.slot_bytes.to_le_bytes());
        b[16..24].copy_from_slice(&self.dropped.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < SKYWALK_RING_HDR_WIRE_BYTES {
            return None;
        }
        Some(Self {
            head: read_le_u32(b, 0),
            tail: read_le_u32(b, 4),
            slot_count: read_le_u32(b, 8),
            slot_bytes: read_le_u32(b, 12),
            dropped: read_le_u64(b, 16),
        })
    }
}

/// Shared-ring `RxRingHeader` (`0x0040..0x0058` inside `0x0040..0x0080`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxRingHeaderWire {
    pub head: u32,
    pub tail: u32,
    pub slot_count: u32,
    pub slot_bytes: u32,
    pub available: u64,
}

impl RxRingHeaderWire {
    pub fn encode(&self) -> [u8; SKYWALK_RING_HDR_WIRE_BYTES] {
        let mut b = [0u8; SKYWALK_RING_HDR_WIRE_BYTES];
        b[0..4].copy_from_slice(&self.head.to_le_bytes());
        b[4..8].copy_from_slice(&self.tail.to_le_bytes());
        b[8..12].copy_from_slice(&self.slot_count.to_le_bytes());
        b[12..16].copy_from_slice(&self.slot_bytes.to_le_bytes());
        b[16..24].copy_from_slice(&self.available.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < SKYWALK_RING_HDR_WIRE_BYTES {
            return None;
        }
        Some(Self {
            head: read_le_u32(b, 0),
            tail: read_le_u32(b, 4),
            slot_count: read_le_u32(b, 8),
            slot_bytes: read_le_u32(b, 12),
            available: read_le_u64(b, 16),
        })
    }
}
