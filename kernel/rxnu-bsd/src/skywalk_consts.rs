#![forbid(unsafe_code)]

//! Stage M72 (`v13.2.0`) — Darwin Skywalk `nexus` & `os_channel` (`#503..#514`,
//! `xnu/bsd/skywalk/nexus/nexus.h` & `xnu/bsd/skywalk/channel/channel_var.h`) Constants,
//! Wire Struct Codecs, Telemetry Snapshot Layout, and 16 KiB Zero-Copy Shared-Ring Geometry.

#[path = "skywalk_consts_p64.rs"]
mod skywalk_consts_p64;
pub use self::skywalk_consts_p64::*;

#[path = "skywalk_pf_darwin25.rs"]
mod skywalk_pf_darwin25;
pub use self::skywalk_pf_darwin25::*;

/// Darwin XNU BSD syscall numbers (`xnu/bsd/kern/syscalls.master` `#503..#514`).
pub const SYS_NEXUS_OPEN: u32 = 503;
pub const SYS_NEXUS_REGISTER: u32 = 504;
pub const SYS_NEXUS_DEREGISTER: u32 = 505;
pub const SYS_NEXUS_CREATE: u32 = 506;
pub const SYS_NEXUS_DESTROY: u32 = 507;
pub const SYS_NEXUS_GET_OPT: u32 = 508;
pub const SYS_NEXUS_SET_OPT: u32 = 509;
pub const SYS_CHANNEL_OPEN: u32 = 510;
pub const SYS_CHANNEL_GET_INFO: u32 = 511;
pub const SYS_CHANNEL_SYNC: u32 = 512;
pub const SYS_CHANNEL_GET_OPT: u32 = 513;
pub const SYS_CHANNEL_SET_OPT: u32 = 514;

/// `sysctl kern.skywalk_summary` (`[CTL_KERN = 1, 153]`).
pub const SYSCTL_KERN_SKYWALK_SUMMARY_OID: i32 = 153;

/// Protocol versions, UUID width, and ring bounds.
pub const SKYWALK_UUID_BYTES: usize = 16;
pub const NXCTL_INIT_VERSION_1: u32 = 1;
pub const NXPROV_REG_VERSION_1: u32 = 1;
pub const NXPROV_NAME_MAX: usize = 64;
pub const CH_INIT_VERSION_1: u32 = 1;
pub const SKYWALK_MAX_RINGS: u32 = 16;

/// Disjoint internal kernel handle bases for `nxctl` vs `os_channel` descriptors.
pub const SKYWALK_CTL_HANDLE_BASE: u64 = 0x0010_0001;
pub const SKYWALK_CHAN_HANDLE_BASE: u64 = 1;

/// Skywalk nexus provider types (`nx_type_t`).
pub const NEXUS_TYPE_USER_PIPE: u32 = 0;
pub const NEXUS_TYPE_FLOW_SWITCH: u32 = 1;
pub const NEXUS_TYPE_NET_IF: u32 = 2;

/// Skywalk channel synchronization modes (`sync_mode_t`).
pub const CHANNEL_SYNC_TX: u32 = 0;
pub const CHANNEL_SYNC_RX: u32 = 1;
pub const CHANNEL_SYNC_UPP: u32 = 2;

/// Skywalk channel & nexus options (`#508/#509`, `#513/#514`).
pub const CHOPT_TX_LOWAT_THRESH: u32 = 1;
pub const CHOPT_RX_LOWAT_THRESH: u32 = 2;
pub const CHOPT_IF_ADV_INTERVAL: u32 = 3;
pub const NXOPT_ENABLE_EN1_BRIDGE: u32 = 100;

/// Wire sizes and byte offsets for `struct nxctl_init` (`24` bytes).
pub const NXCTL_INIT_BYTES: usize = 24;
pub const NXCTL_INIT_OFF_VERSION: usize = 0;
pub const NXCTL_INIT_OFF_FLAGS: usize = 4;
pub const NXCTL_INIT_OFF_GUARD_OR_UUID: usize = 8;

/// Wire sizes and byte offsets for `struct nxprov_reg` (`96` bytes).
pub const NXPROV_REG_BYTES: usize = 96;
pub const NXPROV_REG_OFF_VERSION: usize = 0;
pub const NXPROV_REG_OFF_NAME: usize = 4;
pub const NXPROV_REG_OFF_TYPE: usize = 68;
pub const NXPROV_REG_OFF_FLAGS: usize = 72;
pub const NXPROV_REG_OFF_TX_RINGS: usize = 76;
pub const NXPROV_REG_OFF_RX_RINGS: usize = 80;
pub const NXPROV_REG_OFF_TX_SLOTS: usize = 84;
pub const NXPROV_REG_OFF_RX_SLOTS: usize = 88;
pub const NXPROV_REG_OFF_SLOT_SIZE: usize = 92;

/// Wire sizes and byte offsets for `struct ch_init` (`64` bytes).
pub const CH_INIT_BYTES: usize = 64;
pub const CH_INIT_OFF_VERSION: usize = 0;
pub const CH_INIT_OFF_CH_MODE: usize = 4;
pub const CH_INIT_OFF_NX_UUID: usize = 8;
pub const CH_INIT_OFF_NX_PORT: usize = 24;
pub const CH_INIT_OFF_RING_ID: usize = 28;
pub const CH_INIT_OFF_KEY: usize = 32;
pub const CH_INIT_OFF_TX_RING_UADDR_OUT: usize = 48;
pub const CH_INIT_OFF_ARENA_SIZE_OUT: usize = 56;

/// Wire sizes and byte offsets for `struct ch_info` (`80` bytes).
pub const CH_INFO_BYTES: usize = 80;
pub const CH_INFO_OFF_NX_UUID: usize = 0;
pub const CH_INFO_OFF_NX_PORT: usize = 16;
pub const CH_INFO_OFF_NUM_TX_RINGS: usize = 20;
pub const CH_INFO_OFF_NUM_RX_RINGS: usize = 24;
pub const CH_INFO_OFF_TX_SLOTS: usize = 28;
pub const CH_INFO_OFF_RX_SLOTS: usize = 32;
pub const CH_INFO_OFF_SLOT_BYTES: usize = 36;
pub const CH_INFO_OFF_ARENA_VADDR: usize = 40;
pub const CH_INFO_OFF_ARENA_BYTES: usize = 48;
pub const CH_INFO_OFF_TX_SYNCED_PKTS: usize = 56;
pub const CH_INFO_OFF_RX_SYNCED_PKTS: usize = 64;
pub const CH_INFO_OFF_EN1_BRIDGED_PKTS: usize = 72;

/// Shared User-Kernel Zero-Copy Ring Arena Geometry (`16384` bytes = `4` x 4 KiB pages).
pub const SKYWALK_ARENA_PAGES: usize = 4;
pub const SKYWALK_ARENA_BYTES: usize = 16_384;
pub const SKYWALK_ARENA_USER_BASE: u64 = 0x0000_0001_6800_0000;
pub const SKYWALK_ARENA_STRIDE: u64 = 0x0001_0000;

pub const SKYWALK_RING_SLOTS: u32 = 8;
pub const SKYWALK_SLOT_BYTES: u32 = 512;

pub const SKYWALK_TX_RING_HDR_OFF: usize = 0x0000;
pub const SKYWALK_RX_RING_HDR_OFF: usize = 0x0040;
pub const SKYWALK_RING_HDR_WIRE_BYTES: usize = 24;

pub const SKYWALK_TX_SLOT_META_OFF: usize = 0x0080;
pub const SKYWALK_RX_SLOT_META_OFF: usize = 0x0090;
pub const SKYWALK_SLOT_META_BYTES: usize = 16;

pub const SKYWALK_TX_SLOTS_OFF: usize = 0x1000;
pub const SKYWALK_RX_SLOTS_OFF: usize = 0x2000;

/// Synthetic `en1` VirtIO-Net L2 ARP responder constants for host/headless fallback.
pub const ETH_HEADER_BYTES: usize = 14;
pub const ETH_ARP_FRAME_BYTES: usize = 42;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ARP_HTYPE_ETHERNET: u16 = 0x0001;
pub const ARP_PTYPE_IPV4: u16 = 0x0800;
pub const ARP_OP_REQUEST: u16 = 0x0001;
pub const ARP_OP_REPLY: u16 = 0x0002;
pub const SKYWALK_EN1_GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x04, 0x02];

/// Lock-free `SeqLock`-published telemetry snapshot for `sysctl kern.skywalk_summary` (`[1, 153]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SkywalkTelemetrySnapshot {
    pub providers: u64,
    pub nexuses: u64,
    pub active_channels: u64,
    pub tx_syncs: u64,
    pub rx_syncs: u64,
    pub ring_tx_pkts: u64,
    pub ring_rx_pkts: u64,
    pub ring_bytes: u64,
    pub en1_bridged_pkts: u64,
}

impl SkywalkTelemetrySnapshot {
    pub const ZERO: Self = Self {
        providers: 0,
        nexuses: 0,
        active_channels: 0,
        tx_syncs: 0,
        rx_syncs: 0,
        ring_tx_pkts: 0,
        ring_rx_pkts: 0,
        ring_bytes: 0,
        en1_bridged_pkts: 0,
    };
}

#[inline]
pub fn ring_pending_count(head: u32, tail: u32, slot_count: u32) -> u32 {
    if slot_count == 0 {
        0
    } else if tail >= head {
        (tail - head).min(slot_count)
    } else if head < slot_count && tail < slot_count {
        slot_count - head + tail
    } else {
        tail.wrapping_sub(head).min(slot_count)
    }
}

/// Synthesizes an RFC 826 ARP reply (or L2 loopback echo) into `out`, returning frame length.
pub fn synthesize_en1_reply_into(tx_frame: &[u8], out: &mut [u8; SKYWALK_SLOT_BYTES as usize]) -> usize {
    if tx_frame.len() >= ETH_ARP_FRAME_BYTES {
        let ethertype = u16::from_be_bytes([tx_frame[12], tx_frame[13]]);
        let htype = u16::from_be_bytes([tx_frame[14], tx_frame[15]]);
        let ptype = u16::from_be_bytes([tx_frame[16], tx_frame[17]]);
        let oper = u16::from_be_bytes([tx_frame[20], tx_frame[21]]);
        if ethertype == ETHERTYPE_ARP
            && htype == ARP_HTYPE_ETHERNET
            && ptype == ARP_PTYPE_IPV4
            && tx_frame[18] == 6
            && tx_frame[19] == 4
            && oper == ARP_OP_REQUEST
        {
            out[0..6].copy_from_slice(&tx_frame[6..12]);
            out[6..12].copy_from_slice(&SKYWALK_EN1_GATEWAY_MAC);
            out[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
            out[14..16].copy_from_slice(&ARP_HTYPE_ETHERNET.to_be_bytes());
            out[16..18].copy_from_slice(&ARP_PTYPE_IPV4.to_be_bytes());
            out[18] = 6;
            out[19] = 4;
            out[20..22].copy_from_slice(&ARP_OP_REPLY.to_be_bytes());
            out[22..28].copy_from_slice(&SKYWALK_EN1_GATEWAY_MAC);
            out[28..32].copy_from_slice(&tx_frame[38..42]);
            out[32..38].copy_from_slice(&tx_frame[22..28]);
            out[38..42].copy_from_slice(&tx_frame[28..32]);
            return ETH_ARP_FRAME_BYTES;
        }
    }
    let n = tx_frame.len().min(SKYWALK_SLOT_BYTES as usize);
    out[..n].copy_from_slice(&tx_frame[..n]);
    if n >= ETH_HEADER_BYTES {
        out[0..6].copy_from_slice(&tx_frame[6..12]);
        out[6..12].copy_from_slice(&SKYWALK_EN1_GATEWAY_MAC);
    }
    n
}

#[inline]
fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// 24-byte `struct nxctl_init` wire layout (`#503 __nexus_open`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NxctlInitWire {
    pub ni_version: u32,
    pub ni_flags: u32,
    pub ni_guard_or_uuid: [u8; SKYWALK_UUID_BYTES],
}

impl NxctlInitWire {
    pub fn encode(&self) -> [u8; NXCTL_INIT_BYTES] {
        let mut b = [0u8; NXCTL_INIT_BYTES];
        b[0..4].copy_from_slice(&self.ni_version.to_le_bytes());
        b[4..8].copy_from_slice(&self.ni_flags.to_le_bytes());
        b[8..24].copy_from_slice(&self.ni_guard_or_uuid);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < NXCTL_INIT_BYTES {
            return None;
        }
        let mut uuid = [0u8; SKYWALK_UUID_BYTES];
        uuid.copy_from_slice(&b[NXCTL_INIT_OFF_GUARD_OR_UUID..NXCTL_INIT_BYTES]);
        Some(Self {
            ni_version: read_le_u32(b, NXCTL_INIT_OFF_VERSION),
            ni_flags: read_le_u32(b, NXCTL_INIT_OFF_FLAGS),
            ni_guard_or_uuid: uuid,
        })
    }
}
