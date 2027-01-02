#![forbid(unsafe_code)]

//! Stage M132 (`v25.2.0`, Phase XXVII) — Darwin `DLIL` Data Link Interface Layer
//! (`xnu/bsd/net/dlil.h`), `if_bridge` (`bridge0..bridge3` MAC-Learning L2 Virtual Switch),
//! IEEE `802.1Q` `if_vlan` (`vlan0..vlan3` `0x8100` Tag Push/Pop), `feth0..feth3`
//! (`PF_NDRV` / `AF_NDRV = 27`) Paired Virtual Ethernet Plane, `/dev/dlil` `DLIL_IOC_*`
//! Character Device `ioctl` Wire Codecs, & `sysctl kern.dlil_bridge_vlan_summary` (`[1, 213]`).

/// Canonical Darwin DLIL character device control node (`/dev/dlil`).
pub const DEV_DLIL_PATH: &str = "/dev/dlil";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.dlil_bridge_vlan_summary` (`[1, 213]`).
pub const KERN_DLIL_BRIDGE_VLAN_SUMMARY_OID: i32 = 213;

/// Darwin raw Network Driver address family (`AF_NDRV = 27`, `xnu/bsd/sys/socket.h`).
pub const AF_NDRV_DARWIN: i32 = 27;

/// Darwin raw Network Driver protocol family alias (`PF_NDRV = AF_NDRV = 27`).
pub const PF_NDRV_DARWIN: i32 = AF_NDRV_DARWIN;

/// IEEE 802.3 Ethernet II IPv4 EtherType (`0x0800`).
pub const ETHERTYPE_IPV4: u16 = 0x0800;

/// IEEE 802.1Q Customer VLAN Tag Protocol Identifier (`TPID = 0x8100`).
pub const ETHERTYPE_VLAN_8021Q: u16 = 0x8100;

/// Alias for IEEE 802.1Q VLAN EtherType (`0x8100`, `xnu/bsd/net/ethernet.h` `ETHERTYPE_VLAN`).
pub const ETHERTYPE_VLAN: u16 = ETHERTYPE_VLAN_8021Q;

/// Minimum usable IEEE 802.1Q 12-bit VLAN Identifier (`1`; `0` is priority-only).
pub const VLAN_ID_MIN: u16 = 1;

/// Maximum usable IEEE 802.1Q 12-bit VLAN Identifier (`4094`; `4095` is reserved).
pub const VLAN_ID_MAX: u16 = 4094;

/// Maximum 3-bit IEEE 802.1p Priority Code Point (`PCP`, `0..=7`).
pub const VLAN_PCP_MAX: u8 = 7;

/// Standard untagged IEEE 802.3 Ethernet II header length (`6B dst + 6B src + 2B EtherType = 14B`).
pub const ETH_HEADER_LEN: usize = 14;

/// IEEE 802.1Q 4-byte VLAN tag header length (`2B TPID 0x8100 + 2B TCI`).
pub const VLAN_8021Q_TAG_LEN: usize = 4;

/// Minimum IEEE 802.1Q single-tagged Ethernet II frame length (`14B + 4B = 18B`).
pub const VLAN_TAGGED_ETH_MIN_LEN: usize = ETH_HEADER_LEN + VLAN_8021Q_TAG_LEN;

/// Maximum `if_bridge` L2 virtual switch instances (`bridge0..bridge3`).
pub const MAX_BRIDGE_UNITS: usize = 4;

/// Alias for `MAX_BRIDGE_UNITS` (`bridge0..bridge3`).
pub const MAX_BRIDGES: usize = MAX_BRIDGE_UNITS;

/// Maximum member port ID span per `if_bridge` instance (`0..31` inside a 32-bit port mask).
pub const MAX_BRIDGE_MEMBER_PORTS: u32 = 32;

/// Default L2 frame size accounted by `DLIL_IOC_BRIDGE_FWD_TEST` synthetic forwarding probes (`64B`).
pub const DEFAULT_BRIDGE_FWD_TEST_FRAME_LEN: usize = 64;

/// Maximum `if_vlan` IEEE 802.1Q virtual sub-interfaces (`vlan0..vlan3`).
pub const MAX_VLAN_UNITS: usize = 4;

/// Alias for `MAX_VLAN_UNITS` (`vlan0..vlan3`).
pub const MAX_VLANS: usize = MAX_VLAN_UNITS;

/// Maximum `if_fake` (`feth0..feth3`) virtual Ethernet units (`AF_NDRV = 27` peer plane).
pub const MAX_FETH_UNITS: usize = 4;

/// Alias for `MAX_FETH_UNITS` (`feth0..feth3` virtual peer plane capacity).
pub const MAX_FETH_PAIRS: usize = MAX_FETH_UNITS;

/// Maximum learned unicast MAC Forwarding Database (`FDB`) entries per `bridge` unit (`128`).
pub const MAX_BRIDGE_FDB_ENTRIES: usize = 128;

/// Serialized wire length of `DlilBridgeCfgWire` (`16` bytes).
pub const DLIL_BRIDGE_CFG_WIRE_LEN: usize = 16;

/// Serialized wire length of `DlilVlanCfgWire` (`16` bytes).
pub const DLIL_VLAN_CFG_WIRE_LEN: usize = 16;

/// Serialized wire length of `DlilBridgeFwdWire` (`24` bytes).
pub const DLIL_BRIDGE_FWD_WIRE_LEN: usize = 24;

/// `/dev/dlil` `_IOWR('D', 1, DlilBridgeCfgWire)` (`0xC010_4401`): create/add-member/destroy `bridge0..bridge3`.
pub const DLIL_IOC_BRIDGE_CFG: u64 = 0xC010_4401;

/// `/dev/dlil` `_IOWR('D', 2, DlilVlanCfgWire)` (`0xC010_4402`): attach/detach `vlan0..vlan3` (`802.1Q`).
pub const DLIL_IOC_VLAN_CFG: u64 = 0xC010_4402;

/// `/dev/dlil` `_IOWR('D', 3, DlilBridgeFwdWire)` (`0xC018_4403`): inject MAC-learning L2 switch test probe.
pub const DLIL_IOC_BRIDGE_FWD_TEST: u64 = 0xC018_4403;

/// `DlilBridgeCfgWire::op` code `1`: create `bridge{bridge_unit}`.
pub const DLIL_BRIDGE_OP_CREATE: u32 = 1;

/// `DlilBridgeCfgWire::op` code `2`: add `port_id` (`0..31`) to `bridge{bridge_unit}`.
pub const DLIL_BRIDGE_OP_ADD_MEMBER_PORT: u32 = 2;

/// `DlilBridgeCfgWire::op` code `3`: destroy `bridge{bridge_unit}`.
pub const DLIL_BRIDGE_OP_DESTROY: u32 = 3;

/// `DlilVlanCfgWire::op` code `1`: attach `vlan{vlan_unit}` with `(vlan_tag, pcp, parent_port_id)`.
pub const DLIL_VLAN_OP_ATTACH: u32 = 1;

/// `DlilVlanCfgWire::op` code `2`: detach `vlan{vlan_unit}`.
pub const DLIL_VLAN_OP_DETACH: u32 = 2;

/// 16-byte `/dev/dlil` `DLIL_IOC_BRIDGE_CFG` (`0xC010_4401`) wire payload:
/// - `[0..4]`   `bridge_unit: u32` (`0..=3` for `bridge0..bridge3`)
/// - `[4..8]`   `op: u32`          (`1 = create`, `2 = add_member_port`, `3 = destroy`)
/// - `[8..12]`  `port_id: u32`     (`0..=31` member port ID for `op == 2`)
/// - `[12..16]` `out_members: u32` (populated with active member port count on return)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DlilBridgeCfgWire {
    pub bridge_unit: u32,
    pub op: u32,
    pub port_id: u32,
    pub out_members: u32,
}

const _: () = assert!(core::mem::size_of::<DlilBridgeCfgWire>() == DLIL_BRIDGE_CFG_WIRE_LEN);

impl DlilBridgeCfgWire {
    /// Serialized wire size of `DlilBridgeCfgWire` (`16` bytes).
    pub const SIZE: usize = DLIL_BRIDGE_CFG_WIRE_LEN;

    /// Constructs a `DlilBridgeCfgWire` request/response descriptor.
    #[inline]
    pub const fn new(bridge_unit: u32, op: u32, port_id: u32, out_members: u32) -> Self {
        Self {
            bridge_unit,
            op,
            port_id,
            out_members,
        }
    }

    /// Encodes `self` into a 16-byte little-endian buffer.
    #[inline]
    pub fn encode(&self) -> [u8; DLIL_BRIDGE_CFG_WIRE_LEN] {
        let mut out = [0u8; DLIL_BRIDGE_CFG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.bridge_unit.to_le_bytes());
        out[4..8].copy_from_slice(&self.op.to_le_bytes());
        out[8..12].copy_from_slice(&self.port_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_members.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `DlilBridgeCfgWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DLIL_BRIDGE_CFG_WIRE_LEN {
            return None;
        }
        Some(Self {
            bridge_unit: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            op: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            port_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_members: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 16-byte `/dev/dlil` `DLIL_IOC_VLAN_CFG` (`0xC010_4402`) wire payload:
/// - `[0..4]`   `vlan_unit: u32`      (`0..=3` for `vlan0..vlan3`)
/// - `[4..8]`   `op: u32`             (`1 = attach`, `2 = detach`)
/// - `[8..10]`  `vlan_tag: u16`       (IEEE 802.1Q VID `1..=4094`)
/// - `[10]`     `pcp: u8`             (IEEE 802.1p PCP `0..=7`)
/// - `[11]`     `pad: u8`             (explicit alignment padding)
/// - `[12..16]` `parent_port_id: u32` (trunk parent interface port identifier)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DlilVlanCfgWire {
    pub vlan_unit: u32,
    pub op: u32,
    pub vlan_tag: u16,
    pub pcp: u8,
    pub pad: u8,
    pub parent_port_id: u32,
}

const _: () = assert!(core::mem::size_of::<DlilVlanCfgWire>() == DLIL_VLAN_CFG_WIRE_LEN);

impl DlilVlanCfgWire {
    /// Serialized wire size of `DlilVlanCfgWire` (`16` bytes).
    pub const SIZE: usize = DLIL_VLAN_CFG_WIRE_LEN;

    /// Constructs a canonical `DlilVlanCfgWire` (`pad = 0`).
    #[inline]
    pub const fn new(
        vlan_unit: u32,
        op: u32,
        vlan_tag: u16,
        pcp: u8,
        parent_port_id: u32,
    ) -> Self {
        Self {
            vlan_unit,
            op,
            vlan_tag,
            pcp,
            pad: 0,
            parent_port_id,
        }
    }

    /// Encodes `self` into a 16-byte little-endian buffer.
    #[inline]
    pub fn encode(&self) -> [u8; DLIL_VLAN_CFG_WIRE_LEN] {
        let mut out = [0u8; DLIL_VLAN_CFG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.vlan_unit.to_le_bytes());
        out[4..8].copy_from_slice(&self.op.to_le_bytes());
        out[8..10].copy_from_slice(&self.vlan_tag.to_le_bytes());
        out[10] = self.pcp;
        out[11] = self.pad;
        out[12..16].copy_from_slice(&self.parent_port_id.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `DlilVlanCfgWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DLIL_VLAN_CFG_WIRE_LEN {
            return None;
        }
        Some(Self {
            vlan_unit: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            op: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            vlan_tag: u16::from_le_bytes([raw[8], raw[9]]),
            pcp: raw[10],
            pad: raw[11],
            parent_port_id: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 24-byte `/dev/dlil` `DLIL_IOC_BRIDGE_FWD_TEST` (`0xC018_4403`) wire payload:
/// - `[0..4]`   `bridge_unit: u32`     (`0..=3` for `bridge0..bridge3`)
/// - `[4..8]`   `ingress_port: u32`    (ingress member port `0..=31`)
/// - `[8..14]`  `dst_mac: [u8; 6]`     (destination 48-bit IEEE 802.3 MAC address)
/// - `[14..20]` `src_mac: [u8; 6]`     (source 48-bit IEEE 802.3 MAC address)
/// - `[20..24]` `out_egress_mask: u32` (computed L2 switch egress port bitmask `1u32 << port_id`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DlilBridgeFwdWire {
    pub bridge_unit: u32,
    pub ingress_port: u32,
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub out_egress_mask: u32,
}

const _: () = assert!(core::mem::size_of::<DlilBridgeFwdWire>() == DLIL_BRIDGE_FWD_WIRE_LEN);

impl DlilBridgeFwdWire {
    /// Serialized wire size of `DlilBridgeFwdWire` (`24` bytes).
    pub const SIZE: usize = DLIL_BRIDGE_FWD_WIRE_LEN;

    /// Constructs a `DlilBridgeFwdWire` L2 forwarding probe descriptor.
    #[inline]
    pub const fn new(
        bridge_unit: u32,
        ingress_port: u32,
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        out_egress_mask: u32,
    ) -> Self {
        Self {
            bridge_unit,
            ingress_port,
            dst_mac,
            src_mac,
            out_egress_mask,
        }
    }

    /// Encodes `self` into a 24-byte little-endian buffer.
    #[inline]
    pub fn encode(&self) -> [u8; DLIL_BRIDGE_FWD_WIRE_LEN] {
        let mut out = [0u8; DLIL_BRIDGE_FWD_WIRE_LEN];
        out[0..4].copy_from_slice(&self.bridge_unit.to_le_bytes());
        out[4..8].copy_from_slice(&self.ingress_port.to_le_bytes());
        out[8..14].copy_from_slice(&self.dst_mac);
        out[14..20].copy_from_slice(&self.src_mac);
        out[20..24].copy_from_slice(&self.out_egress_mask.to_le_bytes());
        out
    }

    /// Decodes a 24-byte little-endian `DlilBridgeFwdWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DLIL_BRIDGE_FWD_WIRE_LEN {
            return None;
        }
        let mut dst_mac = [0u8; 6];
        let mut src_mac = [0u8; 6];
        dst_mac.copy_from_slice(&raw[8..14]);
        src_mac.copy_from_slice(&raw[14..20]);
        Some(Self {
            bridge_unit: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            ingress_port: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            dst_mac,
            src_mac,
            out_egress_mask: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

// --- Wave 28 Track 7 (Phase 174): Apple XNU xnu-12377.121.6 if_bridgevar.h / bridgestp.h / if_vlan_var.h ---

// `SIOCSDRVSPEC` bridge control commands (`xnu/bsd/net/if_bridgevar.h`, lines 118-157).
pub const BRDGADD: u64 = 0;
pub const BRDGDEL: u64 = 1;
pub const BRDGGIFFLGS: u64 = 2;
pub const BRDGSIFFLGS: u64 = 3;
pub const BRDGSCACHE: u64 = 4;
pub const BRDGGCACHE: u64 = 5;
pub const BRDGGIFS: u64 = 6;
pub const BRDGRTS: u64 = 7;
pub const BRDGSADDR: u64 = 8;
pub const BRDGSTO: u64 = 9;
pub const BRDGGTO: u64 = 10;
pub const BRDGDADDR: u64 = 11;
pub const BRDGFLUSH: u64 = 12;
pub const BRDGGPRI: u64 = 13;
pub const BRDGSPRI: u64 = 14;
pub const BRDGGHT: u64 = 15;
pub const BRDGSHT: u64 = 16;
pub const BRDGGFD: u64 = 17;
pub const BRDGSFD: u64 = 18;
pub const BRDGGMA: u64 = 19;
pub const BRDGSMA: u64 = 20;
pub const BRDGSIFPRIO: u64 = 21;
pub const BRDGSIFCOST: u64 = 22;
pub const BRDGGFILT: u64 = 23;
pub const BRDGSFILT: u64 = 24;
pub const BRDGPURGE: u64 = 25;
pub const BRDGADDS: u64 = 26;
pub const BRDGDELS: u64 = 27;
pub const BRDGPARAM: u64 = 28;
pub const BRDGGRTE: u64 = 29;
pub const BRDGGIFSSTP: u64 = 30;
pub const BRDGSPROTO: u64 = 31;
pub const BRDGSTXHC: u64 = 32;
pub const BRDGSIFAMAX: u64 = 33;
pub const BRDGGHOSTFILTER: u64 = 34;
pub const BRDGSHOSTFILTER: u64 = 35;
pub const BRDGGMACNATLIST: u64 = 36;
pub const BRDGGIFSTATS: u64 = 37;
pub const BRDGGDHCPXIDLIST: u64 = 38;

// Bridge member interface flags (`BRDGGIFFLGS`/`BRDGSIFFLGS`, `if_bridgevar.h`).
pub const IFBIF_LEARNING: u32 = 0x0001;
pub const IFBIF_DISCOVER: u32 = 0x0002;
pub const IFBIF_STP: u32 = 0x0004;
pub const IFBIF_SPAN: u32 = 0x0008;
pub const IFBIF_STICKY: u32 = 0x0010;
pub const IFBIF_BSTP_EDGE: u32 = 0x0020;
pub const IFBIF_BSTP_AUTOEDGE: u32 = 0x0040;
pub const IFBIF_BSTP_PTP: u32 = 0x0080;
pub const IFBIF_BSTP_AUTOPTP: u32 = 0x0100;
pub const IFBIF_BSTP_ADMEDGE: u32 = 0x0200;
pub const IFBIF_BSTP_ADMCOST: u32 = 0x0400;
pub const IFBIF_PRIVATE: u32 = 0x0800;
pub const IFBIF_MAC_NAT: u32 = 0x8000;
pub const IFBIF_CHECKSUM_OFFLOAD: u32 = 0x10000;
pub const IFBIF_USES_VIRTIO: u32 = 0x20000;
pub const IFBIFMASK: u32 = !(IFBIF_BSTP_EDGE
    | IFBIF_BSTP_AUTOEDGE
    | IFBIF_BSTP_PTP
    | IFBIF_BSTP_AUTOPTP
    | IFBIF_BSTP_ADMEDGE
    | IFBIF_BSTP_ADMCOST);

// Bridge flush flags (`BRDGFLUSH`).
pub const IFBF_FLUSHDYN: u32 = 0x00;
pub const IFBF_FLUSHALL: u32 = 0x01;

// Bridge filter flags (`BRDGSFILT`).
pub const IFBF_FILT_USEIPF: u32 = 0x0000_0001;
pub const IFBF_FILT_MEMBER: u32 = 0x0000_0002;
pub const IFBF_FILT_ONLYIP: u32 = 0x0000_0004;
pub const IFBF_FILT_MASK: u32 = 0x0000_0007;

// Bridge address table entry flags (`if_bridgevar.h`).
pub const IFBAF_TYPEMASK: u8 = 0x03;
pub const IFBAF_DYNAMIC: u8 = 0x00;
pub const IFBAF_STATIC: u8 = 0x01;
pub const IFBAF_STICKY: u8 = 0x02;

// Bridge member host filter flags (`if_bridgevar.h`).
pub const IFBRHF_ENABLED: u32 = 0x01;
pub const IFBRHF_HWSRC: u32 = 0x02;
pub const IFBRHF_IPSRC: u32 = 0x04;

// RSTP / STP port states & roles (`xnu/bsd/net/bridgestp.h`).
pub const BSTP_IFSTATE_DISABLED: u8 = 0;
pub const BSTP_IFSTATE_LISTENING: u8 = 1;
pub const BSTP_IFSTATE_LEARNING: u8 = 2;
pub const BSTP_IFSTATE_FORWARDING: u8 = 3;
pub const BSTP_IFSTATE_BLOCKING: u8 = 4;
pub const BSTP_IFSTATE_DISCARDING: u8 = 5;

pub const BSTP_ROLE_DISABLED: u8 = 0;
pub const BSTP_ROLE_ROOT: u8 = 1;
pub const BSTP_ROLE_DESIGNATED: u8 = 2;
pub const BSTP_ROLE_ALTERNATE: u8 = 3;
pub const BSTP_ROLE_BACKUP: u8 = 4;

// IEEE 802.1Q VLAN definitions (`xnu/bsd/net/if_vlan_var.h`).
pub const ETHER_VLAN_ENCAP_LEN: usize = 4;
pub const EVL_VLID_MASK: u16 = 0x0FFF;
pub const EVL_CFI_MASK: u16 = 0x1000;
pub const EVL_PRI_MASK: u16 = 0xE000;
pub const VLANCTL_PROTO: i32 = 1;
pub const VLANCTL_MAX: i32 = 2;

/// Extracts the 12-bit VLAN ID (`EVL_VLANOFTAG`).
#[inline]
pub const fn evl_vlanoftag(tag: u16) -> u16 {
    tag & EVL_VLID_MASK
}

/// Extracts the 3-bit IEEE 802.1p Priority Code Point (`EVL_PRIOFTAG`).
#[inline]
pub const fn evl_prioftag(tag: u16) -> u8 {
    ((tag >> 13) & 7) as u8
}

/// Extracts the 1-bit Drop Eligible / Canonical Format Indicator from an 802.1Q TCI.
#[inline]
pub const fn evl_cfioftag(tag: u16) -> bool {
    (tag & EVL_CFI_MASK) != 0
}

/// Encodes `(pcp, dei, vid)` into a 16-bit IEEE 802.1Q Tag Control Information (`TCI`) word.
#[inline]
pub const fn encode_8021q_tci(pcp: u8, dei: bool, vid: u16) -> u16 {
    (((pcp & 7) as u16) << 13) | (if dei { EVL_CFI_MASK } else { 0 }) | (vid & EVL_VLID_MASK)
}

/// Decodes a 16-bit IEEE 802.1Q Tag Control Information (`TCI`) word into `(pcp, dei, vid)`.
#[inline]
pub const fn decode_8021q_tci(tci: u16) -> (u8, bool, u16) {
    (evl_prioftag(tci), evl_cfioftag(tci), evl_vlanoftag(tci))
}
