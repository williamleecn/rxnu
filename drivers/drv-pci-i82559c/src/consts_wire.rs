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

#[path = "consts_wire_p65.rs"]
mod consts_wire_p65;
pub use self::consts_wire_p65::*;
