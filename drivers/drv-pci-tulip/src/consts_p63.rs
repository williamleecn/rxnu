#![forbid(unsafe_code)]

//! DECchip `21143` (`tulip` `1011:0019`) `16B` Dual-Ring Bus-Master `TulipTxDescWire` &
//! `TulipRxDescWire` Codecs, `192B` Perfect-Filter Setup Frame Builder, and `TulipTelemetry`.

use super::*;

/// 16-byte DECchip `21143` (`tulip`) Bus-Master Transmit Descriptor (`QEMU hw/net/tulip.c`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TulipTxDescWire {
    pub status: u32,
    pub control: u32,
    pub buf1_iova: u32,
    pub buf2_iova: u32,
}

impl TulipTxDescWire {
    pub const SIZE: usize = 16;
    pub const OWN: u32 = TDES0_OWN;
    pub const IC: u32 = TDES1_IC;
    pub const LS: u32 = TDES1_LS;
    pub const FS: u32 = TDES1_FS;
    pub const SET: u32 = TDES1_SET;
    pub const TER: u32 = TDES1_TER;
    pub const TBS1_MASK: u32 = TDES1_TBS1_MASK;

    /// Constructs a 16-byte DEC `21143` TX frame descriptor (`TDES0..TDES3`).
    #[inline]
    pub const fn new_frame(
        buf1_iova: u32,
        len: u16,
        own: bool,
        fs: bool,
        ls: bool,
        ter: bool,
    ) -> Self {
        let status = if own { TDES0_OWN } else { 0 };
        let fs_bit = if fs { TDES1_FS } else { 0 };
        let ls_bit = if ls { TDES1_LS } else { 0 };
        let ter_bit = if ter { TDES1_TER } else { 0 };
        Self {
            status,
            control: ((len as u32) & TDES1_TBS1_MASK) | fs_bit | ls_bit | ter_bit,
            buf1_iova,
            buf2_iova: 0,
        }
    }

    /// Constructs a 16-byte DEC `21143` `192B` Perfect-Filter Setup Frame TX descriptor (`TDES1_SET`).
    #[inline]
    pub const fn new_setup_frame(setup_iova: u32, own: bool, ter: bool) -> Self {
        let status = if own { TDES0_OWN } else { 0 };
        let ter_bit = if ter { TDES1_TER } else { 0 };
        Self {
            status,
            control: (TULIP_SETUP_FRAME_BYTES as u32) | TDES1_SET | ter_bit,
            buf1_iova: setup_iova,
            buf2_iova: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> u16 {
        (self.control & TDES1_TBS1_MASK) as u16
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub const fn own(&self) -> bool {
        (self.status & TDES0_OWN) != 0
    }

    #[inline]
    pub const fn ic(&self) -> bool {
        (self.control & TDES1_IC) != 0
    }

    #[inline]
    pub const fn fs(&self) -> bool {
        (self.control & TDES1_FS) != 0
    }

    #[inline]
    pub const fn ls(&self) -> bool {
        (self.control & TDES1_LS) != 0
    }

    #[inline]
    pub const fn is_setup(&self) -> bool {
        (self.control & TDES1_SET) != 0
    }

    #[inline]
    pub const fn ter(&self) -> bool {
        (self.control & TDES1_TER) != 0
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.status.to_le_bytes());
        out[4..8].copy_from_slice(&self.control.to_le_bytes());
        out[8..12].copy_from_slice(&self.buf1_iova.to_le_bytes());
        out[12..16].copy_from_slice(&self.buf2_iova.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            status: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            control: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            buf1_iova: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            buf2_iova: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 16-byte DECchip `21143` (`tulip`) Bus-Master Receive Descriptor (`QEMU hw/net/tulip.c`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TulipRxDescWire {
    pub status: u32,
    pub control: u32,
    pub buf1_iova: u32,
    pub buf2_iova: u32,
}

impl TulipRxDescWire {
    pub const SIZE: usize = 16;
    pub const OWN: u32 = RDES0_OWN;
    pub const RER: u32 = RDES1_RER;
    pub const RBS1_MASK: u32 = RDES1_RBS1_MASK;

    /// Constructs a 16-byte DEC `21143` RX buffer descriptor (`RDES0..RDES3`).
    #[inline]
    pub const fn new_buffer(buf1_iova: u32, buf1_len: u16, own: bool, rer: bool) -> Self {
        let status = if own { RDES0_OWN } else { 0 };
        let rer_bit = if rer { RDES1_RER } else { 0 };
        Self {
            status,
            control: ((buf1_len as u32) & RDES1_RBS1_MASK) | rer_bit,
            buf1_iova,
            buf2_iova: 0,
        }
    }

    #[inline]
    pub const fn buf1_len(&self) -> u16 {
        (self.control & RDES1_RBS1_MASK) as u16
    }

    #[inline]
    pub const fn frame_len(&self) -> u16 {
        ((self.status & RDES0_FL_MASK) >> RDES0_FL_SHIFT) as u16
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.buf1_len() == 0
    }

    #[inline]
    pub const fn own(&self) -> bool {
        (self.status & RDES0_OWN) != 0
    }

    #[inline]
    pub const fn rer(&self) -> bool {
        (self.control & RDES1_RER) != 0
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.status.to_le_bytes());
        out[4..8].copy_from_slice(&self.control.to_le_bytes());
        out[8..12].copy_from_slice(&self.buf1_iova.to_le_bytes());
        out[12..16].copy_from_slice(&self.buf2_iova.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            status: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            control: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            buf1_iova: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            buf2_iova: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// Builds the authentic `192`-byte DECchip `21143` Perfect-Filter Setup Frame (`16` entries x
/// `12` bytes = `48` little-endian `u32` words, `QEMU hw/net/tulip.c` `tulip_filter`), populating
/// entries `0..15` with the station unicast `mac` and entry `15` with Ethernet broadcast
/// `ff:ff:ff:ff:ff:ff`.
pub fn build_tulip_perfect_setup_frame(mac: [u8; 6]) -> [u8; TULIP_SETUP_FRAME_BYTES] {
    let mut frame = [0u8; TULIP_SETUP_FRAME_BYTES];
    let mut idx = 0;
    while idx < TULIP_SETUP_FRAME_ENTRIES {
        let entry_mac = if idx + 1 == TULIP_SETUP_FRAME_ENTRIES {
            [0xFF; 6]
        } else {
            mac
        };
        let base = idx * 12;
        frame[base] = entry_mac[0];
        frame[base + 1] = entry_mac[1];
        frame[base + 4] = entry_mac[2];
        frame[base + 5] = entry_mac[3];
        frame[base + 8] = entry_mac[4];
        frame[base + 9] = entry_mac[5];
        idx += 1;
    }
    frame
}

/// Extracts the 6-byte Ethernet MAC address stored in 12-byte entry `slot` (`0..16`) of a
/// `192`-byte DECchip `21143` Perfect-Filter Setup Frame.
pub fn decode_tulip_setup_frame_entry(
    frame: &[u8; TULIP_SETUP_FRAME_BYTES],
    slot: usize,
) -> Option<[u8; 6]> {
    if slot >= TULIP_SETUP_FRAME_ENTRIES {
        return None;
    }
    let b = slot * 12;
    Some([
        frame[b],
        frame[b + 1],
        frame[b + 4],
        frame[b + 5],
        frame[b + 8],
        frame[b + 9],
    ])
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleTulipEthernet`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TulipTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub csr5_status: u32,
    pub link_up: bool,
    pub speed_mbps: u32,
    pub mac_addr: [u8; 6],
    pub tx_packets: u64,
    pub tx_bytes: u64,
}

impl TulipTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_TULIP_DOMAIN_ID,
            iova_base: TULIP_DMA_IOVA_BASE,
            csr5_status: 0,
            link_up: false,
            speed_mbps: 0,
            mac_addr: [0u8; 6],
            tx_packets: 0,
            tx_bytes: 0,
        }
    }
}
