#![forbid(unsafe_code)]

//! Wave 28 Track 4 (Phase 171) — VMware PVSCSI (`0x15AD:0x07C0`) complete
//! `BTSTAT_*` status codes, SGE chain flag, and 16-byte `PvscsiSgeWire` LE codec.

/// Alias matching `PVSCSI_CMD_UNPLUG` (`9`) for `PVSCSI_CMD_DEVICE_UNPLUG`.
pub const PVSCSI_CMD_UNPLUG: u32 = crate::PVSCSI_CMD_DEVICE_UNPLUG;

/// Host-Bus Adapter status (`BTSTAT_*`) completion codes (`vmw_pvscsi.h`).
pub const BTSTAT_LINKED_COMMAND_COMPLETED: u16 = 0x0A;
pub const BTSTAT_BUSFREE: u16 = 0x13;
pub const BTSTAT_INVPHASE: u16 = 0x14;
pub const BTSTAT_LUNMISMATCH: u16 = 0x17;
pub const BTSTAT_SENSFAILED: u16 = 0x1B;
pub const BTSTAT_TAGREJECT: u16 = 0x1C;
/// Spec value for `BTSTAT_BADMSG` (`0x1D`); kept prefixed to avoid colliding with
/// legacy `crate::BTSTAT_BADMSG` (`0x22`).
pub const PVSCSI_BTSTAT_BADMSG: u16 = 0x1D;
pub const BTSTAT_HAHARDWARE: u16 = 0x20;
pub const BTSTAT_NORESPONSE: u16 = 0x21;
pub const BTSTAT_SENTRST: u16 = 0x22;
pub const BTSTAT_RECVRST: u16 = 0x23;
pub const BTSTAT_DISCONNECT: u16 = 0x24;
pub const BTSTAT_BUSRESET: u16 = 0x25;
pub const BTSTAT_ABORTQUEUE: u16 = 0x26;
pub const BTSTAT_HASOFTWARE: u16 = 0x27;
pub const BTSTAT_HATIMEOUT: u16 = 0x30;
pub const BTSTAT_SCSIPARITY: u16 = 0x34;

/// `PvscsiSgeWire::flags` bit indicating the entry points to a chained SGE page.
pub const PVSCSI_SGE_FLAG_CHAIN_ELEMENT: u32 = 1 << 0;

/// 16-byte VMware PVSCSI scatter-gather element (`PVSCSISGElement`, little-endian).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct PvscsiSgeWire {
    pub addr: u64,
    pub length: u32,
    pub flags: u32,
}

impl PvscsiSgeWire {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn new(addr: u64, length: u32, flags: u32) -> Self {
        Self { addr, length, flags }
    }

    #[inline]
    pub const fn is_chain(&self) -> bool {
        (self.flags & PVSCSI_SGE_FLAG_CHAIN_ELEMENT) != 0
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    #[inline]
    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.addr.to_le_bytes());
        out[8..12].copy_from_slice(&self.length.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            addr: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            length: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            flags: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// Returns `true` for successful `BTSTAT_*` host-bus adapter statuses.
#[inline]
pub const fn pvscsi_btstat_is_ok(code: u16) -> bool {
    code == crate::BTSTAT_SUCCESS || code == BTSTAT_LINKED_COMMAND_COMPLETED
}

/// Static human-readable label for common `BTSTAT_*` codes.
#[inline]
pub const fn pvscsi_btstat_name(code: u16) -> &'static str {
    match code {
        0x00 => "SUCCESS",
        0x0A => "LINKED_COMMAND_COMPLETED",
        0x0C => "DATA_UNDERRUN",
        0x11 => "SELTIMEO",
        0x12 => "DATARUN",
        0x13 => "BUSFREE",
        0x14 => "INVPHASE",
        0x17 => "LUNMISMATCH",
        0x1B => "SENSFAILED",
        0x1C => "TAGREJECT",
        0x1D => "BADMSG",
        0x20 => "HAHARDWARE",
        0x21 => "NORESPONSE",
        0x22 => "SENTRST",
        0x23 => "RECVRST",
        0x24 => "DISCONNECT",
        0x25 => "BUSRESET",
        0x26 => "ABORTQUEUE",
        0x27 => "HASOFTWARE",
        0x30 => "HATIMEOUT",
        0x34 => "SCSIPARITY",
        _ => "UNKNOWN",
    }
}
