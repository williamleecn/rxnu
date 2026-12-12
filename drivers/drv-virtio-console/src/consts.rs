//! Stage M79 (`v14.4.0`) — PCIe VirtIO 1.0/1.2 Modern Multi-Port Console Device
//! (`virtio-console-pci`, Spec 5.3, `1af4:1043` / `1af4:1003`) Register Offsets, Feature Bits,
//! Split Virtqueue Layout, 8-Byte `VirtioConsoleControl` & 4-Byte `VirtioConsoleResize` Wire Codecs,
//! 4-Slot `ConsoleTxRotator`, and Lock-Free `SeqLock<VirtioConsoleTelemetry>` Snapshot.

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_CONSOLE_MODERN_DEV_ID: u16 = 0x1043;
pub const VIRTIO_CONSOLE_TRANSITIONAL_DEV_ID: u16 = 0x1003;

/// Isolated Intel VT-d IOMMU domain & non-identity DMA IOVA aperture for `virtio-console-pci`.
pub const VIRTIO_CONSOLE_VTD_DOMAIN_ID: u16 = 16;
pub const VIRTIO_CONSOLE_IOVA_BASE: u64 = 0x0000_0000_3900_0000;
pub const VIRTIO_CONSOLE_PAGE_BYTES: usize = 4096;

/// VirtIO 1.0 device status register bits (`virtio_config.h`).
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

/// VirtIO 1.2 Sec 5.3.3 Console device feature bits (bank 0 `0..31`).
pub const VIRTIO_CONSOLE_F_SIZE: u32 = 1 << 0;
pub const VIRTIO_CONSOLE_F_MULTIPORT: u32 = 1 << 1;
pub const VIRTIO_CONSOLE_F_EMERG_WRITE: u32 = 1 << 2;

/// VirtIO 1.0 Transport feature bits (bank 1 `32..63`).
pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

/// VirtIO-PCI `virtio_pci_common_cfg` register offsets.
pub const COMMON_CFG_DFSELECT: usize = 0x00;
pub const COMMON_CFG_DF: usize = 0x04;
pub const COMMON_CFG_GFSELECT: usize = 0x08;
pub const COMMON_CFG_GF: usize = 0x0C;
pub const COMMON_CFG_STATUS: usize = 0x14;
pub const COMMON_CFG_Q_SELECT: usize = 0x16;
pub const COMMON_CFG_Q_SIZE: usize = 0x18;
pub const COMMON_CFG_Q_MSIX: usize = 0x1A;
pub const COMMON_CFG_Q_ENABLE: usize = 0x1C;
pub const COMMON_CFG_Q_NOFF: usize = 0x1E;
pub const COMMON_CFG_Q_DESCLO: usize = 0x20;
pub const COMMON_CFG_Q_AVAILLO: usize = 0x28;
pub const COMMON_CFG_Q_USEDLO: usize = 0x30;

/// VirtIO 1.2 Sec 5.3.4 `struct virtio_console_config` offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const CFG_COLS_OFFSET: usize = 0;
pub const CFG_ROWS_OFFSET: usize = 2;
pub const CFG_MAX_NR_PORTS_OFFSET: usize = 4;
pub const CFG_EMERG_WR_OFFSET: usize = 8;

/// Default terminal geometry & multi-port ceiling when device config is omitted or zero.
pub const DEFAULT_CONSOLE_COLS: u16 = 80;
pub const DEFAULT_CONSOLE_ROWS: u16 = 25;
pub const DEFAULT_CONSOLE_MAX_PORTS: u32 = 4;

/// VirtIO 1.2 Sec 5.3.2 Virtqueue indices (`receiveq0`, `transmitq0`, `control receiveq`, `control transmitq`).
pub const VQ_PORT0_RX: u16 = 0;
pub const VQ_PORT0_TX: u16 = 1;
pub const VQ_CTRL_RX: u16 = 2;
pub const VQ_CTRL_TX: u16 = 3;

/// Split Virtqueue ring capacity & 4-slot bounce-buffer layout inside 4 KiB VT-d DMA pages.
pub const CONSOLE_QUEUE_SIZE: u16 = 8;
pub const CONSOLE_TX_SLOTS: usize = 4;
pub const CONSOLE_RX_SLOTS: usize = 4;
pub const CONSOLE_CTRL_RX_SLOTS: usize = 4;
pub const CONSOLE_CTRL_TX_SLOTS: usize = 4;
pub const CONSOLE_SLOT_BYTES: usize = 1024;
pub const CONSOLE_CTRL_SLOT_BYTES: usize = 64;
pub const CONSOLE_TX_POLL_SPINS: usize = 65_536;
pub const CONSOLE_CTRL_POLL_SPINS: usize = 16_384;

/// Split Virtqueue intra-page offsets (`desc` @ `0x000`, `avail` @ `0x400`, `used` @ `0x800`).
pub const VRING_AVAIL_OFF: u64 = 0x400;
pub const VRING_AVAIL_IDX_OFF: usize = 0x402;
pub const VRING_AVAIL_RING_OFF: usize = 0x404;
pub const VRING_USED_OFF: u64 = 0x800;
pub const VRING_USED_IDX_OFF: usize = 0x802;
pub const VRING_USED_RING_OFF: usize = 0x804;
pub const VRING_DESC_STRIDE: usize = 16;
pub const VRING_USED_ELEM_STRIDE: usize = 8;
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

/// Non-identity VT-d Domain `16` IOVA page offsets relative to `VIRTIO_CONSOLE_IOVA_BASE`.
pub const IOVA_OFF_PORT0_RX_RING: u64 = 0x0000;
pub const IOVA_OFF_PORT0_TX_RING: u64 = 0x1000;
pub const IOVA_OFF_PORT0_RX_BUF: u64 = 0x2000;
pub const IOVA_OFF_PORT0_TX_BUF: u64 = 0x3000;
pub const IOVA_OFF_CTRL_RX_RING: u64 = 0x4000;
pub const IOVA_OFF_CTRL_TX_RING: u64 = 0x5000;
pub const IOVA_OFF_CTRL_RX_BUF: u64 = 0x6000;
pub const IOVA_OFF_CTRL_TX_BUF: u64 = 0x7000;

/// VirtIO 1.2 Sec 5.3.6 `struct virtio_console_control` event codes.
pub const VIRTIO_CONSOLE_DEVICE_READY: u16 = 0;
pub const VIRTIO_CONSOLE_DEVICE_ADD: u16 = 1;
pub const VIRTIO_CONSOLE_DEVICE_REMOVE: u16 = 2;
pub const VIRTIO_CONSOLE_PORT_READY: u16 = 3;
pub const VIRTIO_CONSOLE_CONSOLE_PORT: u16 = 4;
pub const VIRTIO_CONSOLE_RESIZE: u16 = 5;
pub const VIRTIO_CONSOLE_PORT_OPEN: u16 = 6;
pub const VIRTIO_CONSOLE_PORT_NAME: u16 = 7;

/// Exact 8-byte VirtIO 1.2 Sec 5.3.6 `struct virtio_console_control` wire header (`le32 id, le16 event, le16 value`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioConsoleControl {
    pub id: u32,
    pub event: u16,
    pub value: u16,
}

impl VirtioConsoleControl {
    pub const SIZE: usize = 8;

    #[inline]
    pub const fn new(id: u32, event: u16, value: u16) -> Self {
        Self { id, event, value }
    }

    /// Encodes `self` into the exact 8-byte little-endian VirtIO multi-port control message.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.id.to_le_bytes());
        out[4..6].copy_from_slice(&self.event.to_le_bytes());
        out[6..8].copy_from_slice(&self.value.to_le_bytes());
        out
    }

    /// Decodes an 8-byte little-endian VirtIO multi-port control message from `raw`.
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

/// Exact 4-byte VirtIO 1.2 Sec 5.3.6.2 `struct virtio_console_resize` payload (`le16 cols, le16 rows`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioConsoleResize {
    pub cols: u16,
    pub rows: u16,
}

impl VirtioConsoleResize {
    pub const SIZE: usize = 4;

    #[inline]
    pub const fn new(cols: u16, rows: u16) -> Self {
        Self { cols, rows }
    }

    /// Encodes `(cols, rows)` into the exact 4-byte little-endian `VIRTIO_CONSOLE_RESIZE` payload.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..2].copy_from_slice(&self.cols.to_le_bytes());
        out[2..4].copy_from_slice(&self.rows.to_le_bytes());
        out
    }

    /// Decodes a 4-byte little-endian `VIRTIO_CONSOLE_RESIZE` payload from `raw`.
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

/// 4-slot circular TX bounce-buffer rotator (`0 -> 1 -> 2 -> 3 -> 0`) tracking slot rotations & byte totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleTxRotator {
    next_idx: u8,
    pub rotations: u64,
    pub last_slot: u8,
    pub bytes_tx: u64,
}

impl Default for ConsoleTxRotator {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsoleTxRotator {
    #[inline]
    pub const fn new() -> Self {
        Self {
            next_idx: 0,
            rotations: 0,
            last_slot: 0,
            bytes_tx: 0,
        }
    }

    /// Returns the upcoming TX descriptor slot (`0..4`) without advancing the rotator.
    #[inline]
    pub const fn peek_next_slot(&self) -> usize {
        (self.next_idx as usize) % CONSOLE_TX_SLOTS
    }

    /// Advances the 4-slot circular TX rotator (`0 -> 1 -> 2 -> 3 -> 0`) for a frame of `frame_bytes`.
    #[inline]
    pub fn next_slot(&mut self, frame_bytes: usize) -> usize {
        let slot = (self.next_idx as usize) % CONSOLE_TX_SLOTS;
        self.last_slot = slot as u8;
        self.next_idx = ((slot + 1) % CONSOLE_TX_SLOTS) as u8;
        self.rotations = self.rotations.saturating_add(1);
        self.bytes_tx = self.bytes_tx.saturating_add(frame_bytes as u64);
        slot
    }

    /// Alias for `next_slot(frame_bytes)`.
    #[inline]
    pub fn rotate(&mut self, frame_bytes: usize) -> usize {
        self.next_slot(frame_bytes)
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIOConsole`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioConsoleTelemetry {
    pub vtd_domain_id: u16,
    pub cols: u16,
    pub rows: u16,
    pub max_ports: u32,
    pub multiport: bool,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub ctrl_events: u64,
    pub tx_rotations: u64,
}

impl Default for VirtioConsoleTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl VirtioConsoleTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vtd_domain_id: VIRTIO_CONSOLE_VTD_DOMAIN_ID,
            cols: DEFAULT_CONSOLE_COLS,
            rows: DEFAULT_CONSOLE_ROWS,
            max_ports: 1,
            multiport: false,
            tx_frames: 0,
            rx_frames: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            ctrl_events: 0,
            tx_rotations: 0,
        }
    }
}
