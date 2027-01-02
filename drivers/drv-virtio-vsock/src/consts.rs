//! Stage M74 (`v13.4.0`) — PCIe VirtIO 1.0 Modern Socket Device (`virtio-vsock-pci`, Spec 5.10,
//! `1af4:1053` / `1af4:1012`) Register Offsets, Virtqueues, 44-Byte `VirtioVsockHdr` Wire Codec,
//! Wrap-Safe Credit Window Calculator, and `SeqLock` Telemetry Snapshot.

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_VSOCK_MODERN_DEV_ID: u16 = 0x1053;
pub const VIRTIO_VSOCK_TRANS_DEV_ID: u16 = 0x1012;

pub const VIRTIO_VSOCK_VTD_DOMAIN_ID: u16 = 15;
pub const VIRTIO_VSOCK_IOVA_BASE: u64 = 0x0000_0000_3800_0000;
pub const VIRTIO_VSOCK_PAGE_BYTES: usize = 4096;

pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

/// VirtIO 1.0 Socket device feature bits (`virtio_vsock.h`, bank 0 `0..31`).
pub const VIRTIO_VSOCK_F_STREAM: u32 = 1 << 0;
pub const VIRTIO_VSOCK_F_SEQPACKET: u32 = 1 << 1;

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

/// VirtIO 1.0 Spec 5.10.4 `virtio_vsock_config` (`le64 guest_cid` at offset `0`).
pub const VIRTIO_VSOCK_CFG_GUEST_CID_OFF: usize = 0;
pub const VIRTIO_VSOCK_CFG_GUEST_CID_HI_OFF: usize = 4;
pub const VIRTIO_VSOCK_DEFAULT_GUEST_CID: u64 = 3;

/// Well-known VirtIO / VM Sockets Context IDs (`CID`).
pub const VMADDR_CID_ANY: u32 = 0xFFFF_FFFF;
pub const VMADDR_CID_HYPERVISOR: u32 = 0;
pub const VMADDR_CID_LOCAL: u32 = 1;
pub const VMADDR_CID_HOST: u32 = 2;
pub const VMADDR_PORT_ANY: u32 = 0xFFFF_FFFF;

/// Darwin `AF_VSOCK` & `/dev/vsock` ABI constants.
pub const AF_VSOCK_DARWIN: u8 = 40;
pub const SOCKADDR_VM_LEN: usize = 16;
pub const IOCTL_VM_SOCKETS_GET_LOCAL_CID: u64 = 0x7B9;

/// VirtIO 1.0 Spec 5.10.2 Virtqueue indices & split-ring parameters.
pub const VSOCK_VQ_RX: u16 = 0;
pub const VSOCK_VQ_TX: u16 = 1;
pub const VSOCK_VQ_EVENT: u16 = 2;
pub const QUEUE_SIZE: u16 = 8;
pub const RX_SLOTS: usize = 4;
pub const TX_SLOTS: usize = 4;
pub const EVENT_SLOTS: usize = 2;
pub const SLOT_BUF_BYTES: usize = 2048;
pub const EVENT_SLOT_STRIDE: usize = 16;

pub const VIRTIO_VSOCK_EVENT_LEN: usize = 4;
pub const VIRTIO_VSOCK_EVENT_TRANSPORT_RESET: u32 = 0;

pub const VRING_AVAIL_IDX_OFF: usize = 0x402;
pub const VRING_AVAIL_RING_OFF: usize = 0x404;
pub const VRING_USED_IDX_OFF: usize = 0x802;
pub const VRING_USED_RING_OFF: usize = 0x804;
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;

/// VirtIO 1.0 Spec 5.10.6 `struct virtio_vsock_hdr` (`44` bytes little-endian).
pub const VIRTIO_VSOCK_HDR_LEN: usize = 44;
pub const VIRTIO_VSOCK_MAX_SLOT_PAYLOAD: usize = SLOT_BUF_BYTES - VIRTIO_VSOCK_HDR_LEN;
pub const VIRTIO_VSOCK_DEFAULT_BUF_ALLOC: u32 = 65_536;

pub const VSOCK_HDR_OFF_SRC_CID: usize = 0;
pub const VSOCK_HDR_OFF_DST_CID: usize = 8;
pub const VSOCK_HDR_OFF_SRC_PORT: usize = 16;
pub const VSOCK_HDR_OFF_DST_PORT: usize = 20;
pub const VSOCK_HDR_OFF_LEN: usize = 24;
pub const VSOCK_HDR_OFF_TYPE: usize = 28;
pub const VSOCK_HDR_OFF_OP: usize = 30;
pub const VSOCK_HDR_OFF_FLAGS: usize = 32;
pub const VSOCK_HDR_OFF_BUF_ALLOC: usize = 36;
pub const VSOCK_HDR_OFF_FWD_CNT: usize = 40;

/// `virtio_vsock_hdr.type_` socket types.
pub const VIRTIO_VSOCK_TYPE_STREAM: u16 = 1;
pub const VIRTIO_VSOCK_TYPE_SEQPACKET: u16 = 2;

/// `virtio_vsock_hdr.op` packet operations.
pub const VIRTIO_VSOCK_OP_INVALID: u16 = 0;
pub const VIRTIO_VSOCK_OP_REQUEST: u16 = 1;
pub const VIRTIO_VSOCK_OP_RESPONSE: u16 = 2;
pub const VIRTIO_VSOCK_OP_RST: u16 = 3;
pub const VIRTIO_VSOCK_OP_SHUTDOWN: u16 = 4;
pub const VIRTIO_VSOCK_OP_RW: u16 = 5;
pub const VIRTIO_VSOCK_OP_CREDIT_UPDATE: u16 = 6;
pub const VIRTIO_VSOCK_OP_CREDIT_REQUEST: u16 = 7;

/// `virtio_vsock_hdr.flags` bits for `OP_SHUTDOWN` and `TYPE_SEQPACKET`.
pub const VIRTIO_VSOCK_SHUTDOWN_RCV: u32 = 1;
pub const VIRTIO_VSOCK_SHUTDOWN_SEND: u32 = 2;
pub const VIRTIO_VSOCK_SHUTDOWN_MASK: u32 =
    VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND;
pub const VIRTIO_VSOCK_SEQ_EOM: u32 = 1;
pub const VIRTIO_VSOCK_SEQ_EOR: u32 = 2;

/// Exact 44-byte VirtIO 1.0 Spec 5.10.6 `struct virtio_vsock_hdr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioVsockHdr {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub type_: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VirtioVsockHdr {
    /// Encodes `self` into the exact 44-byte little-endian VirtIO 1.0 wire header.
    #[inline]
    pub fn encode_44b(&self) -> [u8; VIRTIO_VSOCK_HDR_LEN] {
        let mut out = [0u8; VIRTIO_VSOCK_HDR_LEN];
        out[VSOCK_HDR_OFF_SRC_CID..VSOCK_HDR_OFF_SRC_CID + 8]
            .copy_from_slice(&self.src_cid.to_le_bytes());
        out[VSOCK_HDR_OFF_DST_CID..VSOCK_HDR_OFF_DST_CID + 8]
            .copy_from_slice(&self.dst_cid.to_le_bytes());
        out[VSOCK_HDR_OFF_SRC_PORT..VSOCK_HDR_OFF_SRC_PORT + 4]
            .copy_from_slice(&self.src_port.to_le_bytes());
        out[VSOCK_HDR_OFF_DST_PORT..VSOCK_HDR_OFF_DST_PORT + 4]
            .copy_from_slice(&self.dst_port.to_le_bytes());
        out[VSOCK_HDR_OFF_LEN..VSOCK_HDR_OFF_LEN + 4].copy_from_slice(&self.len.to_le_bytes());
        out[VSOCK_HDR_OFF_TYPE..VSOCK_HDR_OFF_TYPE + 2]
            .copy_from_slice(&self.type_.to_le_bytes());
        out[VSOCK_HDR_OFF_OP..VSOCK_HDR_OFF_OP + 2].copy_from_slice(&self.op.to_le_bytes());
        out[VSOCK_HDR_OFF_FLAGS..VSOCK_HDR_OFF_FLAGS + 4]
            .copy_from_slice(&self.flags.to_le_bytes());
        out[VSOCK_HDR_OFF_BUF_ALLOC..VSOCK_HDR_OFF_BUF_ALLOC + 4]
            .copy_from_slice(&self.buf_alloc.to_le_bytes());
        out[VSOCK_HDR_OFF_FWD_CNT..VSOCK_HDR_OFF_FWD_CNT + 4]
            .copy_from_slice(&self.fwd_cnt.to_le_bytes());
        out
    }

    /// Decodes a 44-byte little-endian VirtIO 1.0 wire header from `raw`.
    #[inline]
    pub fn decode_44b(raw: &[u8]) -> Option<Self> {
        if raw.len() < VIRTIO_VSOCK_HDR_LEN {
            return None;
        }
        Some(Self {
            src_cid: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            dst_cid: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            src_port: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            dst_port: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            len: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            type_: u16::from_le_bytes([raw[28], raw[29]]),
            op: u16::from_le_bytes([raw[30], raw[31]]),
            flags: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            buf_alloc: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            fwd_cnt: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
        })
    }
}

/// VirtIO 1.0 Spec 5.10.6.3 wrap-safe credit window free-space calculator:
/// `free_credit = peer_buf_alloc - (tx_cnt - peer_fwd_cnt)` using modular 32-bit `wrapping_sub`.
#[inline]
pub const fn peer_free_credit(peer_buf_alloc: u32, peer_fwd_cnt: u32, tx_cnt: u32) -> u32 {
    peer_buf_alloc.saturating_sub(tx_cnt.wrapping_sub(peer_fwd_cnt))
}

/// Maps monotonically advancing `tx_avail_idx` onto one of `TX_SLOTS` (`0..4`).
#[inline]
pub const fn select_tx_slot_index(tx_avail_idx: u16) -> usize {
    (tx_avail_idx as usize) % TX_SLOTS
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIOVsock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioVsockTelemetrySnapshot {
    pub vtd_domain_id: u16,
    pub vtd_iova_active: bool,
    pub seqpacket_offered: bool,
    pub guest_cid: u64,
    pub rx_slots: u16,
    pub tx_slots: u16,
    pub event_slots: u16,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_payload_bytes: u64,
    pub rx_payload_bytes: u64,
    pub tx_ring_rotations: u64,
    pub rx_reposted: u64,
    pub transport_resets: u64,
    pub last_tx_slot: u16,
    pub last_tx_op: u16,
    pub last_rx_op: u16,
}

impl VirtioVsockTelemetrySnapshot {
    pub const fn zeroed() -> Self {
        Self {
            vtd_domain_id: VIRTIO_VSOCK_VTD_DOMAIN_ID,
            vtd_iova_active: false,
            seqpacket_offered: false,
            guest_cid: VIRTIO_VSOCK_DEFAULT_GUEST_CID,
            rx_slots: RX_SLOTS as u16,
            tx_slots: TX_SLOTS as u16,
            event_slots: EVENT_SLOTS as u16,
            tx_packets: 0,
            rx_packets: 0,
            tx_payload_bytes: 0,
            rx_payload_bytes: 0,
            tx_ring_rotations: 0,
            rx_reposted: 0,
            transport_resets: 0,
            last_tx_slot: 0,
            last_tx_op: 0,
            last_rx_op: 0,
        }
    }
}

// === Wave 27 Track 3 (Phase 163): VirtIO 1.2 Spec & Wire Codec Parity ===

/// Validates whether `type_` is a defined VirtIO 1.2 §5.10.6 socket type (`STREAM` or `SEQPACKET`).
#[inline]
pub const fn vsock_type_is_valid(type_: u16) -> bool {
    type_ == VIRTIO_VSOCK_TYPE_STREAM || type_ == VIRTIO_VSOCK_TYPE_SEQPACKET
}

/// Validates whether `op` is a defined VirtIO 1.2 §5.10.6 packet operation (`REQUEST..=CREDIT_REQUEST`).
#[inline]
pub const fn vsock_op_is_valid(op: u16) -> bool {
    op >= VIRTIO_VSOCK_OP_REQUEST && op <= VIRTIO_VSOCK_OP_CREDIT_REQUEST
}

/// Pure 44-byte little-endian VirtIO 1.2 §5.10.6 `VirtioVsockHdrWire` codec wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioVsockHdrWire {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub type_: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VirtioVsockHdrWire {
    pub const SIZE: usize = VIRTIO_VSOCK_HDR_LEN;

    #[inline]
    pub const fn to_hdr(&self) -> VirtioVsockHdr {
        VirtioVsockHdr {
            src_cid: self.src_cid,
            dst_cid: self.dst_cid,
            src_port: self.src_port,
            dst_port: self.dst_port,
            len: self.len,
            type_: self.type_,
            op: self.op,
            flags: self.flags,
            buf_alloc: self.buf_alloc,
            fwd_cnt: self.fwd_cnt,
        }
    }

    #[inline]
    pub const fn from_hdr(h: VirtioVsockHdr) -> Self {
        Self {
            src_cid: h.src_cid,
            dst_cid: h.dst_cid,
            src_port: h.src_port,
            dst_port: h.dst_port,
            len: h.len,
            type_: h.type_,
            op: h.op,
            flags: h.flags,
            buf_alloc: h.buf_alloc,
            fwd_cnt: h.fwd_cnt,
        }
    }

    #[inline]
    pub const fn is_seqpacket_eom(&self) -> bool {
        self.type_ == VIRTIO_VSOCK_TYPE_SEQPACKET && (self.flags & VIRTIO_VSOCK_SEQ_EOM) != 0
    }

    #[inline]
    pub const fn is_seqpacket_eor(&self) -> bool {
        self.type_ == VIRTIO_VSOCK_TYPE_SEQPACKET && (self.flags & VIRTIO_VSOCK_SEQ_EOR) != 0
    }

    #[inline]
    pub fn encode(&self) -> [u8; VIRTIO_VSOCK_HDR_LEN] {
        self.to_hdr().encode_44b()
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        VirtioVsockHdr::decode_44b(raw).map(Self::from_hdr)
    }
}

/// Encodes a 4-byte little-endian VirtIO 1.2 §5.10.6.4 `struct virtio_vsock_event`.
#[inline]
pub fn encode_vsock_event(id: u32) -> [u8; VIRTIO_VSOCK_EVENT_LEN] {
    id.to_le_bytes()
}

/// Decodes a 4-byte little-endian VirtIO 1.2 §5.10.6.4 `struct virtio_vsock_event`.
#[inline]
pub fn decode_vsock_event(raw: &[u8]) -> Option<u32> {
    if raw.len() < VIRTIO_VSOCK_EVENT_LEN {
        return None;
    }
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}
