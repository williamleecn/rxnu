#![forbid(unsafe_code)]

//! Intel `82545EM` (`e1000-82545em` `8086:100f`) `16B` Legacy Tx/Rx Descriptor Wire Codecs,
//! Marvell `88E1011` PHY/MAC signature & FNV-1a-64 probe frame helpers, and `Em82545Telemetry`.

use super::*;

/// `16`-byte Intel `82545EM` Legacy Transmit Descriptor (`Page 0`, `0x5100_0000 + slot * 16`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct E1000TxDescWire {
    pub buffer_addr: u64,
    pub length: u16,
    pub cso: u8,
    pub cmd: u8,
    pub status: u8,
    pub css: u8,
    pub special: u16,
}

impl E1000TxDescWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_legacy_eop(buffer_addr: u64, length: u16) -> Self {
        Self {
            buffer_addr,
            length,
            cso: 0,
            cmd: TX_CMD_LEGACY_EOP_IFCS_RS,
            status: 0,
            css: 0,
            special: 0,
        }
    }

    #[inline]
    pub const fn is_done(&self) -> bool {
        (self.status & TX_STA_DD) != 0
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.buffer_addr.to_le_bytes());
        out[8..10].copy_from_slice(&self.length.to_le_bytes());
        out[10] = self.cso;
        out[11] = self.cmd;
        out[12] = self.status;
        out[13] = self.css;
        out[14..16].copy_from_slice(&self.special.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            buffer_addr: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            length: u16::from_le_bytes([raw[8], raw[9]]),
            cso: raw[10],
            cmd: raw[11],
            status: raw[12],
            css: raw[13],
            special: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}

/// `16`-byte Intel `82545EM` Legacy Receive Descriptor (`Page 1`, `0x5100_1000 + slot * 16`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct E1000RxDescWire {
    pub buffer_addr: u64,
    pub length: u16,
    pub checksum: u16,
    pub status: u8,
    pub errors: u8,
    pub special: u16,
}

impl E1000RxDescWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_armed(buffer_addr: u64) -> Self {
        Self {
            buffer_addr,
            length: 0,
            checksum: 0,
            status: 0,
            errors: 0,
            special: 0,
        }
    }

    #[inline]
    pub const fn is_done(&self) -> bool {
        (self.status & RX_STA_DD) != 0
    }

    #[inline]
    pub const fn is_eop(&self) -> bool {
        (self.status & RX_STA_EOP) != 0
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.buffer_addr.to_le_bytes());
        out[8..10].copy_from_slice(&self.length.to_le_bytes());
        out[10..12].copy_from_slice(&self.checksum.to_le_bytes());
        out[12] = self.status;
        out[13] = self.errors;
        out[14..16].copy_from_slice(&self.special.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            buffer_addr: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            length: u16::from_le_bytes([raw[8], raw[9]]),
            checksum: u16::from_le_bytes([raw[10], raw[11]]),
            status: raw[12],
            errors: raw[13],
            special: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}

/// Decodes `REG_STATUS` (`+0x0008`, `SPEED[7:6]`) into `10`, `100`, or `1000` Mbps.
#[inline]
pub const fn decode_status_speed_mbps(status_reg: u32) -> u32 {
    match status_reg & STATUS_SPEED_MASK {
        STATUS_SPEED_10 => EM82545_SPEED_10M_MBPS,
        STATUS_SPEED_100 => EM82545_SPEED_100M_MBPS,
        _ => EM82545_LINK_SPEED_MBPS,
    }
}

/// Packs Marvell `88E1011` MII PHY IDs (`reg 2`, `reg 3`) and 48-bit MAC into a non-zero `u64`.
#[inline]
pub const fn pack_phy_mac_sig(phy_id1: u16, phy_id2: u16, mac: [u8; 6]) -> u64 {
    let phy_mix = (phy_id1 ^ (phy_id2 & MARVELL_88E1011_PHY_ID2_MODEL_MASK)) as u64;
    let mac48 = ((mac[0] as u64) << 40)
        | ((mac[1] as u64) << 32)
        | ((mac[2] as u64) << 24)
        | ((mac[3] as u64) << 16)
        | ((mac[4] as u64) << 8)
        | (mac[5] as u64);
    let sig = (phy_mix << 48) | mac48;
    if sig == 0 {
        1
    } else {
        sig
    }
}

/// Computes a deterministic non-zero FNV-1a-64 digest over an Ethernet frame payload.
pub fn fnv1a64_digest(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A64_OFFSET_BASIS;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV1A64_PRIME);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Builds a `64..=1514` byte IEEE 802.3 Ethernet II DMA probe frame (`0` defaults to `64` bytes).
pub fn build_em82545_probe_frame(
    src_mac: [u8; 6],
    requested_len: usize,
    probe_tag: u64,
    out: &mut [u8; EM82545_ETH_MAX_FRAME_BYTES],
) -> Option<usize> {
    let target = if requested_len == 0 {
        EM82545_ETH_MIN_FRAME_BYTES
    } else {
        requested_len
    };
    if !(EM82545_ETH_MIN_FRAME_BYTES..=EM82545_ETH_MAX_FRAME_BYTES).contains(&target) {
        return None;
    }
    out[0..6].copy_from_slice(&[0xFF; 6]);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&EM82545_PROBE_ETHERTYPE.to_be_bytes());
    out[EM82545_PROBE_MAGIC_OFFSET..EM82545_PROBE_MAGIC_OFFSET + 8]
        .copy_from_slice(&EM82545_PROBE_MAGIC);
    out[EM82545_PROBE_TAG_OFFSET..EM82545_PROBE_TAG_OFFSET + 8]
        .copy_from_slice(&probe_tag.to_le_bytes());
    let tag_bytes = probe_tag.to_le_bytes();
    let mut idx = EM82545_PROBE_TAG_OFFSET + 8;
    while idx < target {
        out[idx] = (idx as u8).wrapping_mul(0x9D) ^ tag_bytes[idx & 7];
        idx += 1;
    }
    Some(target)
}

/// Extracts `probe_tag: u64` from an IEEE 802.3 Ethernet II DMA probe frame (`+22..30`).
pub fn extract_em82545_probe_tag(frame: &[u8]) -> Option<u64> {
    if frame.len() < EM82545_PROBE_TAG_OFFSET + 8 {
        return None;
    }
    if frame[EM82545_PROBE_MAGIC_OFFSET..EM82545_PROBE_MAGIC_OFFSET + 8] != EM82545_PROBE_MAGIC {
        return None;
    }
    let t = &frame[EM82545_PROBE_TAG_OFFSET..EM82545_PROBE_TAG_OFFSET + 8];
    Some(u64::from_le_bytes([
        t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7],
    ]))
}

/// Lock-free `SeqLock`-published telemetry snapshot for Darwin `AppleIntel8254XEthernet` (`en6`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Em82545Telemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub link_up: bool,
    pub link_speed_mbps: u32,
    pub mac_addr: [u8; 6],
    pub bar0_len_bytes: u64,
    pub iova_base: u64,
    pub status_reg: u32,
    pub phy_id1: u16,
    pub phy_id2: u16,
    pub mdi_bmsr: u16,
    pub eeprom_checksum: u16,
    pub dma_ops_completed: u32,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub last_probe_op: u32,
    pub last_probe_result: u64,
}

pub type E100082545emTelemetry = Em82545Telemetry;

impl Em82545Telemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_E1000_82545EM_DOMAIN_ID,
            pci_bus: EM82545_SECONDARY_BUS_DEFAULT,
            link_up: false,
            link_speed_mbps: 0,
            mac_addr: [0u8; 6],
            bar0_len_bytes: 0,
            iova_base: EM82545_DMA_IOVA_BASE,
            status_reg: 0,
            phy_id1: 0,
            phy_id2: 0,
            mdi_bmsr: 0,
            eeprom_checksum: 0,
            dma_ops_completed: 0,
            tx_packets: 0,
            tx_bytes: 0,
            rx_packets: 0,
            last_probe_op: 0,
            last_probe_result: 0,
        }
    }
}
