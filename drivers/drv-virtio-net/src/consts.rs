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

// === Wave 27 Track 3 (Phase 163): VirtIO 1.2 Spec & Wire Codec Parity ===

/// Remaining VirtIO 1.2 §5.1.3 Network Device feature bits (bank 0 `0..31`).
pub const VIRTIO_NET_F_GUEST_CSUM: u32 = 1 << 1;
pub const VIRTIO_NET_F_CTRL_GUEST_OFFLOADS: u32 = 1 << 2;
pub const VIRTIO_NET_F_GSO: u32 = 1 << 6;
pub const VIRTIO_NET_F_GUEST_TSO4: u32 = 1 << 7;
pub const VIRTIO_NET_F_GUEST_TSO6: u32 = 1 << 8;
pub const VIRTIO_NET_F_GUEST_ECN: u32 = 1 << 9;
pub const VIRTIO_NET_F_GUEST_UFO: u32 = 1 << 10;
pub const VIRTIO_NET_F_HOST_TSO4: u32 = 1 << 11;
pub const VIRTIO_NET_F_HOST_TSO6: u32 = 1 << 12;
pub const VIRTIO_NET_F_HOST_ECN: u32 = 1 << 13;
pub const VIRTIO_NET_F_HOST_UFO: u32 = 1 << 14;
pub const VIRTIO_NET_F_CTRL_VQ: u32 = 1 << 17;
pub const VIRTIO_NET_F_CTRL_RX: u32 = 1 << 18;
pub const VIRTIO_NET_F_CTRL_VLAN: u32 = 1 << 19;
pub const VIRTIO_NET_F_CTRL_RX_EXTRA: u32 = 1 << 20;
pub const VIRTIO_NET_F_GUEST_ANNOUNCE: u32 = 1 << 21;
pub const VIRTIO_NET_F_CTRL_MAC_ADDR: u32 = 1 << 23;

/// VirtIO 1.2 §5.1.3 Network Device feature bits (bank 1 `32..63`, shifted by 32).
pub const VIRTIO_NET_F_HASH_REPORT_HI: u32 = 1 << (57 - 32);
pub const VIRTIO_NET_F_GUEST_HDRLEN_HI: u32 = 1 << (59 - 32);
pub const VIRTIO_NET_F_RSS_HI: u32 = 1 << (60 - 32);
pub const VIRTIO_NET_F_RSC_EXT_HI: u32 = 1 << (61 - 32);
pub const VIRTIO_NET_F_STANDBY_HI: u32 = 1 << (62 - 32);
pub const VIRTIO_NET_F_SPEED_DUPLEX_HI: u32 = 1 << (63 - 32);

/// VirtIO 1.2 §5.1.6 `struct virtio_net_hdr_v1` flags.
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
pub const VIRTIO_NET_HDR_F_DATA_VALID: u8 = 2;
pub const VIRTIO_NET_HDR_F_RSC_INFO: u8 = 4;

/// VirtIO 1.2 §5.1.6 `struct virtio_net_hdr_v1` GSO types & ECN flag.
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_UDP: u8 = 3;
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
pub const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// VirtIO 1.2 §5.1.4 Link status bit (`VIRTIO_NET_S_LINK_UP = 1` defined above).
pub const VIRTIO_NET_S_ANNOUNCE: u16 = 2;

/// VirtIO 1.2 §5.1.6.5 Control virtqueue classes & ack values.
pub const VIRTIO_NET_CTRL_RX: u8 = 0;
pub const VIRTIO_NET_CTRL_MAC: u8 = 1;
pub const VIRTIO_NET_CTRL_VLAN: u8 = 2;
pub const VIRTIO_NET_CTRL_ANNOUNCE: u8 = 3;
pub const VIRTIO_NET_CTRL_MQ: u8 = 4;
pub const VIRTIO_NET_CTRL_GUEST_OFFLOADS: u8 = 5;
pub const VIRTIO_NET_OK: u8 = 0;
pub const VIRTIO_NET_ERR: u8 = 1;

pub const VIRTIO_NET_CTRL_RX_PROMISC: u8 = 0;
pub const VIRTIO_NET_CTRL_RX_ALLMULTI: u8 = 1;
pub const VIRTIO_NET_CTRL_MAC_TABLE_SET: u8 = 0;
pub const VIRTIO_NET_CTRL_MAC_ADDR_SET: u8 = 1;
pub const VIRTIO_NET_CTRL_VLAN_ADD: u8 = 0;
pub const VIRTIO_NET_CTRL_VLAN_DEL: u8 = 1;
pub const VIRTIO_NET_CTRL_ANNOUNCE_ACK: u8 = 0;
pub const VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET: u8 = 0;
pub const VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN: u16 = 1;
pub const VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX: u16 = 0x8000;
pub const VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET: u8 = 0;

/// Pure 12-byte little-endian VirtIO 1.2 §5.1.6 `struct virtio_net_hdr_v1` wire codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioNetHdrV1Wire {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub num_buffers: u16,
}

impl VirtioNetHdrV1Wire {
    pub const SIZE: usize = VIRTIO_NET_HDR_V1_LEN;

    #[inline]
    pub const fn needs_csum(&self) -> bool {
        (self.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0
    }

    #[inline]
    pub const fn has_ecn(&self) -> bool {
        (self.gso_type & VIRTIO_NET_HDR_GSO_ECN) != 0
    }

    #[inline]
    pub const fn gso_proto(&self) -> u8 {
        self.gso_type & !VIRTIO_NET_HDR_GSO_ECN
    }

    #[inline]
    pub fn encode(&self) -> [u8; VIRTIO_NET_HDR_V1_LEN] {
        let mut out = [0u8; VIRTIO_NET_HDR_V1_LEN];
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
        out[10..12].copy_from_slice(&self.num_buffers.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VIRTIO_NET_HDR_V1_LEN {
            return None;
        }
        Some(Self {
            flags: raw[0],
            gso_type: raw[1],
            hdr_len: u16::from_le_bytes([raw[2], raw[3]]),
            gso_size: u16::from_le_bytes([raw[4], raw[5]]),
            csum_start: u16::from_le_bytes([raw[6], raw[7]]),
            csum_offset: u16::from_le_bytes([raw[8], raw[9]]),
            num_buffers: u16::from_le_bytes([raw[10], raw[11]]),
        })
    }
}
