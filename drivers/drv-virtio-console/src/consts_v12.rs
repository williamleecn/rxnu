#![forbid(unsafe_code)]

//! OASIS VirtIO 1.2 §5.3 Console Device Complete Spec & Wire-Codec Parity (`Wave 28 Track 2`).

use crate::consts::{
    VirtioConsoleControl, VirtioConsoleResize, VIRTIO_CONSOLE_DEVICE_ADD,
    VIRTIO_CONSOLE_DEVICE_REMOVE,
};

/// VirtIO 1.2 §5 Device Type ID for Console (`virtio-console`).
pub const VIRTIO_ID_CONSOLE: u16 = 3;

/// VirtIO 1.2 §5.3.3 Console feature bit numbers (`0..=2`).
pub const VIRTIO_CONSOLE_F_SIZE_BIT: u32 = 0;
pub const VIRTIO_CONSOLE_F_MULTIPORT_BIT: u32 = 1;
pub const VIRTIO_CONSOLE_F_EMERG_WRITE_BIT: u32 = 2;

/// VirtIO 1.2 §5.3.4 `struct virtio_console_config` total wire length in bytes.
pub const VIRTIO_CONSOLE_CONFIG_SIZE: usize = 12;

/// VirtIO 1.2 §5.3.6 control event aliases matching canonical `PORT_ADD` / `PORT_REMOVE` names.
pub const VIRTIO_CONSOLE_PORT_ADD: u16 = VIRTIO_CONSOLE_DEVICE_ADD;
pub const VIRTIO_CONSOLE_PORT_REMOVE: u16 = VIRTIO_CONSOLE_DEVICE_REMOVE;

/// VirtIO 1.2 §5.3.2 receiveq index for `port_id`:
/// port 0 -> `0` (control rxq is `2`, control txq is `3`), port `n >= 1` -> `2 * (n + 1)`.
#[inline]
pub const fn port_rxq_index(port_id: u32) -> u32 {
    if port_id == 0 {
        0
    } else {
        2 * (port_id + 1)
    }
}

/// VirtIO 1.2 §5.3.2 transmitq index for `port_id`:
/// port 0 -> `1`, port `n >= 1` -> `2 * (n + 1) + 1`.
#[inline]
pub const fn port_txq_index(port_id: u32) -> u32 {
    if port_id == 0 {
        1
    } else {
        2 * (port_id + 1) + 1
    }
}

/// Exact 8-byte little-endian VirtIO 1.2 §5.3.6 `struct virtio_console_control` wire codec
/// (`id: u32`, `event: u16`, `value: u16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioConsoleControlWire {
    pub id: u32,
    pub event: u16,
    pub value: u16,
}

impl VirtioConsoleControlWire {
    pub const SIZE: usize = 8;

    #[inline]
    pub const fn new(id: u32, event: u16, value: u16) -> Self {
        Self { id, event, value }
    }

    #[inline]
    pub const fn from_control(ctrl: VirtioConsoleControl) -> Self {
        Self {
            id: ctrl.id,
            event: ctrl.event,
            value: ctrl.value,
        }
    }

    #[inline]
    pub const fn to_control(self) -> VirtioConsoleControl {
        VirtioConsoleControl::new(self.id, self.event, self.value)
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.id.to_le_bytes());
        out[4..6].copy_from_slice(&self.event.to_le_bytes());
        out[6..8].copy_from_slice(&self.value.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            event: u16::from_le_bytes([raw[4], raw[5]]),
            value: u16::from_le_bytes([raw[6], raw[7]]),
        })
    }
}

/// Exact 4-byte little-endian VirtIO 1.2 §5.3.6.2 `struct virtio_console_resize` wire codec
/// (`cols: u16`, `rows: u16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioConsoleResizeWire {
    pub cols: u16,
    pub rows: u16,
}

impl VirtioConsoleResizeWire {
    pub const SIZE: usize = 4;

    #[inline]
    pub const fn new(cols: u16, rows: u16) -> Self {
        Self { cols, rows }
    }

    #[inline]
    pub const fn from_resize(r: VirtioConsoleResize) -> Self {
        Self {
            cols: r.cols,
            rows: r.rows,
        }
    }

    #[inline]
    pub const fn to_resize(self) -> VirtioConsoleResize {
        VirtioConsoleResize::new(self.cols, self.rows)
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.cols.to_le_bytes());
        out[2..4].copy_from_slice(&self.rows.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            cols: u16::from_le_bytes([raw[0], raw[1]]),
            rows: u16::from_le_bytes([raw[2], raw[3]]),
        })
    }
}

/// Exact 12-byte little-endian VirtIO 1.2 §5.3.4 `struct virtio_console_config` wire codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioConsoleConfigWire {
    pub cols: u16,
    pub rows: u16,
    pub max_nr_ports: u32,
    pub emerg_wr: u32,
}

impl VirtioConsoleConfigWire {
    pub const SIZE: usize = VIRTIO_CONSOLE_CONFIG_SIZE;

    #[inline]
    pub const fn new(cols: u16, rows: u16, max_nr_ports: u32, emerg_wr: u32) -> Self {
        Self {
            cols,
            rows,
            max_nr_ports,
            emerg_wr,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.cols.to_le_bytes());
        out[2..4].copy_from_slice(&self.rows.to_le_bytes());
        out[4..8].copy_from_slice(&self.max_nr_ports.to_le_bytes());
        out[8..12].copy_from_slice(&self.emerg_wr.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            cols: u16::from_le_bytes([raw[0], raw[1]]),
            rows: u16::from_le_bytes([raw[2], raw[3]]),
            max_nr_ports: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            emerg_wr: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        })
    }
}
