//! Stage M69 (`v12.4.0`) — PCIe VirtIO 1.0 Modern Network (`1af4:1041` / `1af4:1000`)
//! Hardware Register Offsets, Feature Bits, Virtqueue Constants & Lock-Free Telemetry Snapshot.

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_NET_MODERN_DEV_ID: u16 = 0x1041;
pub const VIRTIO_NET_TRANS_DEV_ID: u16 = 0x1000;

pub const VIRTIO_NET_VTD_DOMAIN_ID: u16 = 1;
pub const VIRTIO_NET_IOVA_BASE: u64 = 0x0000_0000_D000_0000;
pub const VIRTIO_NET_PAGE_BYTES: usize = 4096;

pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

/// VirtIO 1.0 Network device feature bits (`virtio_net.h`, bank 0 `0..31`).
pub const VIRTIO_NET_F_CSUM: u32 = 1 << 0;
pub const VIRTIO_NET_F_MTU: u32 = 1 << 3;
pub const VIRTIO_NET_F_MAC: u32 = 1 << 5;
pub const VIRTIO_NET_F_MRG_RXBUF: u32 = 1 << 15;
pub const VIRTIO_NET_F_STATUS: u32 = 1 << 16;
pub const VIRTIO_NET_F_MQ: u32 = 1 << 22;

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

/// VirtIO-Net `virtio_net_config` register offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const VIRTIO_NET_CFG_MAC_OFF: usize = 0;
pub const VIRTIO_NET_CFG_STATUS_OFF: usize = 6;
pub const VIRTIO_NET_CFG_MAX_VQ_PAIRS_OFF: usize = 8;
pub const VIRTIO_NET_CFG_MTU_OFF: usize = 10;

pub const VIRTIO_NET_S_LINK_UP: u16 = 1;
pub const VIRTIO_NET_DEFAULT_MTU: u16 = 1500;

/// Split Virtqueue layout inside a 4 KiB coherent DMA ring page (`QUEUE_SIZE = 8`).
pub const QUEUE_SIZE: u16 = 8;
pub const RX_RING_SLOTS: usize = 4;
pub const TX_RING_SLOTS: usize = 4;
pub const SLOT_BUF_BYTES: usize = 2048;

pub const VRING_AVAIL_IDX_OFF: usize = 0x402;
pub const VRING_AVAIL_RING_OFF: usize = 0x404;
pub const VRING_USED_IDX_OFF: usize = 0x802;
pub const VRING_USED_RING_OFF: usize = 0x804;

pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VIRTIO_NET_HDR_V1_LEN: usize = 12;

/// Ethernet & ARP probe constants (`en1` subnet `10.0.4.15 -> 10.0.4.2`).
pub const ETH_TYPE_ARP: u16 = 0x0806;
pub const ARP_HTYPE_ETHERNET: u16 = 1;
pub const ARP_PTYPE_IPV4: u16 = 0x0800;
pub const ARP_OPER_REQUEST: u16 = 1;
pub const ARP_FRAME_LEN: usize = 42;

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIONetController` (`en1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioNetTelemetrySnapshot {
    pub vtd_domain_id: u16,
    pub vtd_iova_active: bool,
    pub link_up: bool,
    pub mrg_rxbuf_offered: bool,
    pub mq_offered: bool,
    pub mtu: u16,
    pub max_vq_pairs: u16,
    pub rx_slots: u16,
    pub tx_slots: u16,
    pub mac: [u8; 6],
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_ring_rotations: u64,
    pub rx_reposted: u64,
    pub last_tx_slot: u16,
}

impl VirtioNetTelemetrySnapshot {
    pub const fn zeroed() -> Self {
        Self {
            vtd_domain_id: VIRTIO_NET_VTD_DOMAIN_ID,
            vtd_iova_active: false,
            link_up: false,
            mrg_rxbuf_offered: false,
            mq_offered: false,
            mtu: VIRTIO_NET_DEFAULT_MTU,
            max_vq_pairs: 1,
            rx_slots: RX_RING_SLOTS as u16,
            tx_slots: TX_RING_SLOTS as u16,
            mac: [0; 6],
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_ring_rotations: 0,
            rx_reposted: 0,
            last_tx_slot: 0,
        }
    }
}
