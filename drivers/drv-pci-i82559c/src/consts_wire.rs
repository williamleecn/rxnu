#![forbid(unsafe_code)]

//! Intel `82559C` PRO/100+ (`8086:1229`) Wire Codecs (`PORT_SELFTEST`, `CBL`, `RxFD`),
//! Ethernet Probe Frame Helpers, and `I82559cTelemetry`.

use super::*;

/// `16`-byte aligned `PORT_SELFTEST` DMA result block (`Page 0`, `0x4F00_0000`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SelfTestWire {
    pub signature: u32,
    pub results: u32,
    pub reserved: [u32; 2],
}

impl Default for SelfTestWire {
    fn default() -> Self {
        Self::pending()
    }
}

impl SelfTestWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn pending() -> Self {
        Self {
            signature: 0,
            results: SELFTEST_PENDING_RESULTS,
            reserved: [0, 0],
        }
    }

    #[inline]
    pub const fn passed(signature: u32) -> Self {
        Self {
            signature,
            results: SELFTEST_PASS_RESULTS,
            reserved: [0, 0],
        }
    }

    #[inline]
    pub const fn is_passed(&self) -> bool {
        self.signature != 0 && self.results == SELFTEST_PASS_RESULTS
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.signature.to_le_bytes());
        out[4..8].copy_from_slice(&self.results.to_le_bytes());
        out[8..12].copy_from_slice(&self.reserved[0].to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved[1].to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            signature: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            results: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            reserved: [
                u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
                u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            ],
        })
    }
}

/// `16`-byte `CmdIASetup` (`0x4001 | EL = 0xC001`) Individual Address Setup CB (`Page 1 + 0x00`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CmdIASetupWire {
    pub status: u16,
    pub command: u16,
    pub link: u32,
    pub mac_addr: [u8; 6],
    pub pad: u16,
}

impl CmdIASetupWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_el(mac_addr: [u8; 6]) -> Self {
        Self {
            status: 0,
            command: CMD_IA_SETUP_EL,
            link: CB_NULL_LINK,
            mac_addr,
            pad: 0,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link.to_le_bytes());
        out[8..14].copy_from_slice(&self.mac_addr);
        out[14..16].copy_from_slice(&self.pad.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut mac_addr = [0u8; 6];
        mac_addr.copy_from_slice(&raw[8..14]);
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            mac_addr,
            pad: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}

/// `32`-byte `CmdConfigure` (`0x8002`) 22-byte Configuration Command Block (`Page 1 + 0x40`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CmdConfigureWire {
    pub status: u16,
    pub command: u16,
    pub link: u32,
    pub params: [u8; I82559C_CONFIG_PARAM_BYTES],
    pub pad: [u8; 2],
}

impl Default for CmdConfigureWire {
    fn default() -> Self {
        Self::new_default_el()
    }
}

impl CmdConfigureWire {
    pub const SIZE: usize = 32;

    #[inline]
    pub const fn new_default_el() -> Self {
        Self {
            status: 0,
            command: CMD_CONFIGURE_EL,
            link: CB_NULL_LINK,
            params: DEFAULT_I82559C_CONFIG_22B,
            pad: [0, 0],
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link.to_le_bytes());
        out[8..30].copy_from_slice(&self.params);
        out[30..32].copy_from_slice(&self.pad);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut params = [0u8; I82559C_CONFIG_PARAM_BYTES];
        params.copy_from_slice(&raw[8..30]);
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            params,
            pad: [raw[30], raw[31]],
        })
    }
}

/// `16`-byte `CmdDump` (`0x8006`) Internal Register / Statistics Dump CB (`Page 1 + 0x80`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct CmdDumpWire {
    pub status: u16,
    pub command: u16,
    pub link: u32,
    pub buffer_addr: u32,
    pub pad: u32,
}

impl CmdDumpWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_el(buffer_addr: u32) -> Self {
        Self {
            status: 0,
            command: CMD_DUMP_EL,
            link: CB_NULL_LINK,
            buffer_addr,
            pad: 0,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link.to_le_bytes());
        out[8..12].copy_from_slice(&self.buffer_addr.to_le_bytes());
        out[12..16].copy_from_slice(&self.pad.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            buffer_addr: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pad: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// `16`-byte Simplified `CmdTransmit` (`0x8004`) Transmit Command Block header (`Page 1 + 0x100`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TxCbWire {
    pub status: u16,
    pub command: u16,
    pub link: u32,
    pub tbd_array_addr: u32,
    pub tcb_bytes: u16,
    pub tx_threshold: u8,
    pub tbd_count: u8,
}

impl TxCbWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_simplified_el(wire_len: u16) -> Self {
        Self {
            status: 0,
            command: CMD_TRANSMIT_EL,
            link: CB_NULL_LINK,
            tbd_array_addr: TXCB_TBD_ARRAY_SIMPLIFIED,
            tcb_bytes: TXCB_EOF | (wire_len & TXCB_COUNT_MASK),
            tx_threshold: TXCB_DEFAULT_THRESHOLD,
            tbd_count: 0,
        }
    }

    #[inline]
    pub const fn inline_byte_len(&self) -> u16 {
        self.tcb_bytes & TXCB_COUNT_MASK
    }
    #[inline]
    pub const fn is_eof(&self) -> bool {
        (self.tcb_bytes & TXCB_EOF) != 0
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link.to_le_bytes());
        out[8..12].copy_from_slice(&self.tbd_array_addr.to_le_bytes());
        out[12..14].copy_from_slice(&self.tcb_bytes.to_le_bytes());
        out[14] = self.tx_threshold;
        out[15] = self.tbd_count;
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            tbd_array_addr: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            tcb_bytes: u16::from_le_bytes([raw[12], raw[13]]),
            tx_threshold: raw[14],
            tbd_count: raw[15],
        })
    }
}

/// `16`-byte Simplified Receive Frame Descriptor (`RxFD`) header (`Page 3 + 0x000`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct RxFdWire {
    pub status: u16,
    pub command: u16,
    pub link: u32,
    pub rx_buf_addr: u32,
    pub actual_count: u16,
    pub size: u16,
}

impl RxFdWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new_simplified_el(buf_size: u16) -> Self {
        Self {
            status: 0,
            command: CB_CMD_EL,
            link: CB_NULL_LINK,
            rx_buf_addr: RXFD_BUF_ADDR_SIMPLIFIED,
            actual_count: 0,
            size: buf_size & RXFD_ACTUAL_COUNT_MASK,
        }
    }

    #[inline]
    pub const fn received_len(&self) -> u16 {
        self.actual_count & RXFD_ACTUAL_COUNT_MASK
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.status.to_le_bytes());
        out[2..4].copy_from_slice(&self.command.to_le_bytes());
        out[4..8].copy_from_slice(&self.link.to_le_bytes());
        out[8..12].copy_from_slice(&self.rx_buf_addr.to_le_bytes());
        out[12..14].copy_from_slice(&self.actual_count.to_le_bytes());
        out[14..16].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            command: u16::from_le_bytes([raw[2], raw[3]]),
            link: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            rx_buf_addr: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            actual_count: u16::from_le_bytes([raw[12], raw[13]]),
            size: u16::from_le_bytes([raw[14], raw[15]]),
        })
    }
}

/// Builds an IEEE 802.3 Ethernet II DMA probe frame encoding `probe_cookie` at `+22..30`.
pub fn build_i82559c_probe_frame(
    src_mac: [u8; 6],
    requested_len: usize,
    probe_cookie: u64,
    out: &mut [u8; I82559C_ETH_MAX_FRAME_BYTES],
) -> Option<usize> {
    if requested_len > I82559C_ETH_MAX_FRAME_BYTES {
        return None;
    }
    let target = if requested_len == 0 {
        I82559C_ETH_DEFAULT_PROBE_BYTES
    } else {
        requested_len.max(I82559C_ETH_MIN_WIRE_BYTES)
    };
    out[..target].fill(0);
    out[0..6].copy_from_slice(&[0xFF; 6]);
    out[6..12].copy_from_slice(&src_mac);
    out[12..14].copy_from_slice(&I82559C_PROBE_ETHERTYPE.to_be_bytes());
    out[I82559C_PROBE_MAGIC_OFFSET..I82559C_PROBE_MAGIC_OFFSET + 8]
        .copy_from_slice(&I82559C_PROBE_MAGIC);
    out[I82559C_PROBE_COOKIE_OFFSET..I82559C_PROBE_COOKIE_OFFSET + 8]
        .copy_from_slice(&probe_cookie.to_le_bytes());
    Some(target)
}

/// Extracts `probe_cookie: u64` from an IEEE 802.3 Ethernet II DMA probe frame (`+22..30`).
pub fn extract_i82559c_probe_cookie(frame: &[u8]) -> Option<u64> {
    if frame.len() < I82559C_PROBE_COOKIE_OFFSET + 8 {
        return None;
    }
    if frame[I82559C_PROBE_MAGIC_OFFSET..I82559C_PROBE_MAGIC_OFFSET + 8] != I82559C_PROBE_MAGIC {
        return None;
    }
    let c = &frame[I82559C_PROBE_COOKIE_OFFSET..I82559C_PROBE_COOKIE_OFFSET + 8];
    Some(u64::from_le_bytes([
        c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7],
    ]))
}

/// Lock-free `SeqLock`-published telemetry snapshot for Darwin `AppleIntel8255xEthernet` (`en5`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct I82559cTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub link_up: bool,
    pub link_speed_mbps: u16,
    pub mac_addr: [u8; 6],
    pub bar0_len_bytes: u64,
    pub bar2_flash_len_bytes: u64,
    pub iova_base: u64,
    pub selftest_signature: u32,
    pub selftest_status: u32,
    pub scb_status: u16,
    pub mdi_bmsr: u16,
    pub cu_cmds_completed: u32,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub last_probe_op: u32,
    pub last_echo_cookie: u64,
}

impl I82559cTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_I82559C_DOMAIN_ID,
            pci_bus: I82559C_SECONDARY_BUS_DEFAULT,
            link_up: false,
            link_speed_mbps: 0,
            mac_addr: [0u8; 6],
            bar0_len_bytes: 0,
            bar2_flash_len_bytes: 0,
            iova_base: I82559C_DMA_IOVA_BASE,
            selftest_signature: 0,
            selftest_status: SELFTEST_PENDING_RESULTS,
            scb_status: 0,
            mdi_bmsr: 0,
            cu_cmds_completed: 0,
            tx_packets: 0,
            tx_bytes: 0,
            last_probe_op: 0,
            last_echo_cookie: 0,
        }
    }
}
