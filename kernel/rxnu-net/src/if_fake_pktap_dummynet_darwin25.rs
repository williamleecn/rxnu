#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) parity for:
//! - `bsd/net/if_fake_var.h` & `bsd/net/if_redirect.h` (`feth` peer bridge & `rd` redirect rules)
//! - `bsd/net/pktap.h` (`pktap_header` v1 & `pktap_v2_hdr` wire codec + filter evaluation)
//! - `bsd/net/restricted_in_port.h` (65536-port bitmap & entitlement policy check)
//! - `bsd/net/net_api_stats.h` (signed 64-bit saturating networking API telemetry)
//! - `bsd/netinet/ip_dummynet.h` (token-bucket shaper, delay line, PLR & drop-tail pipe)

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wave41Error {
    BufferTooShort, InvalidHeaderLength, InvalidVersion, LoopbackPeerRejected,
    InterfaceNotFound, PeerAlreadyPaired, DequeueStalled, QueueFull,
    PacketDroppedByPlr, RestrictedPortDenied,
}

// --- bsd/net/if_fake_var.h & bsd/net/if_redirect.h ---
pub const IF_FAKE_S_CMD_NONE: u32 = 0; pub const IF_FAKE_S_CMD_SET_PEER: u32 = 1;
pub const IF_FAKE_S_CMD_SET_MEDIA: u32 = 2; pub const IF_FAKE_S_CMD_SET_DEQUEUE_STALL: u32 = 3;
pub const IF_FAKE_G_CMD_NONE: u32 = 0; pub const IF_FAKE_G_CMD_GET_PEER: u32 = 1;
pub const IF_FAKE_MEDIA_LIST_MAX: usize = 27;

pub const RD_CREATE_PARAMS_TYPE: u16 = 0x2D27;
pub const RD_CREATE_PARAMS_TYPE_NOATTACH: u16 = 0x2D28;
pub const RD_S_CMD_NONE: u32 = 0;
pub const RD_S_CMD_SET_DELEGATE: u32 = 1;

pub const FAKE_OFFLOAD_CSUM_IP: u32 = 1 << 0; pub const FAKE_OFFLOAD_CSUM_TCP: u32 = 1 << 1;
pub const FAKE_OFFLOAD_CSUM_UDP: u32 = 1 << 2; pub const FAKE_OFFLOAD_TSO_V4: u32 = 1 << 3;
pub const FAKE_OFFLOAD_TSO_V6: u32 = 1 << 4; pub const FAKE_OFFLOAD_VLAN_TAGGING: u32 = 1 << 5;
pub const FAKE_OFFLOAD_VLAN_MTU: u32 = 1 << 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeEthIf {
    pub name: String, pub peer: Option<String>, pub offload_flags: u32, pub dequeue_stall: bool,
    pub current_media: i32, pub rx_queue: VecDeque<Vec<u8>>,
    pub tx_packets: u64, pub rx_packets: u64, pub tx_drops: u64,
}

impl FakeEthIf {
    pub fn new(name: &str, offload_flags: u32) -> Self {
        Self {
            name: name.to_string(), peer: None, offload_flags, dequeue_stall: false,
            current_media: 0, rx_queue: VecDeque::new(), tx_packets: 0, rx_packets: 0, tx_drops: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectRule {
    pub rd_name: String,
    pub delegate_name: Option<String>,
    pub auto_attach_fsw: bool,
}

impl RedirectRule {
    pub fn new(rd_name: &str, create_params_type: u16) -> Self {
        Self {
            rd_name: rd_name.to_string(),
            delegate_name: None,
            auto_attach_fsw: create_params_type != RD_CREATE_PARAMS_TYPE_NOATTACH,
        }
    }
}

#[derive(Debug, Default)]
pub struct FakeEthBridge {
    ifaces: BTreeMap<String, FakeEthIf>,
    redirects: BTreeMap<String, RedirectRule>,
}

impl FakeEthBridge {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_iface(&mut self, name: &str, offload_flags: u32) {
        self.ifaces.insert(name.to_string(), FakeEthIf::new(name, offload_flags));
    }

    pub fn set_peer(&mut self, a: &str, b: &str) -> Result<(), Wave41Error> {
        if a == b {
            return Err(Wave41Error::LoopbackPeerRejected);
        }
        if !self.ifaces.contains_key(a) || !self.ifaces.contains_key(b) {
            return Err(Wave41Error::InterfaceNotFound);
        }
        if self.ifaces[a].peer.is_some() || self.ifaces[b].peer.is_some() {
            return Err(Wave41Error::PeerAlreadyPaired);
        }
        if let Some(ifa) = self.ifaces.get_mut(a) {
            ifa.peer = Some(b.to_string());
        }
        if let Some(ifb) = self.ifaces.get_mut(b) {
            ifb.peer = Some(a.to_string());
        }
        Ok(())
    }

    pub fn get_peer(&self, name: &str) -> Result<Option<&str>, Wave41Error> {
        Ok(self.ifaces.get(name).ok_or(Wave41Error::InterfaceNotFound)?.peer.as_deref())
    }

    pub fn set_dequeue_stall(&mut self, name: &str, stall: bool) -> Result<(), Wave41Error> {
        self.ifaces.get_mut(name).ok_or(Wave41Error::InterfaceNotFound)?.dequeue_stall = stall;
        Ok(())
    }

    pub fn transmit(&mut self, src: &str, frame: Vec<u8>) -> Result<(), Wave41Error> {
        let (peer_name, stalled) = {
            let s = self.ifaces.get(src).ok_or(Wave41Error::InterfaceNotFound)?;
            (s.peer.clone(), s.dequeue_stall)
        };
        if stalled {
            if let Some(s) = self.ifaces.get_mut(src) {
                s.tx_drops = s.tx_drops.saturating_add(1);
            }
            return Err(Wave41Error::DequeueStalled);
        }
        let Some(peer) = peer_name else {
            if let Some(s) = self.ifaces.get_mut(src) {
                s.tx_drops = s.tx_drops.saturating_add(1);
            }
            return Err(Wave41Error::InterfaceNotFound);
        };
        if let Some(s) = self.ifaces.get_mut(src) {
            s.tx_packets = s.tx_packets.saturating_add(1);
        }
        let d = self.ifaces.get_mut(&peer).ok_or(Wave41Error::InterfaceNotFound)?;
        d.rx_packets = d.rx_packets.saturating_add(1);
        d.rx_queue.push_back(frame);
        Ok(())
    }

    pub fn recv(&mut self, dst: &str) -> Result<Option<Vec<u8>>, Wave41Error> {
        Ok(self.ifaces.get_mut(dst).ok_or(Wave41Error::InterfaceNotFound)?.rx_queue.pop_front())
    }

    pub fn create_redirect(&mut self, rd_name: &str, create_params_type: u16) {
        self.redirects.insert(rd_name.to_string(), RedirectRule::new(rd_name, create_params_type));
    }

    pub fn set_redirect_delegate(&mut self, rd_name: &str, delegate: &str) -> Result<(), Wave41Error> {
        self.redirects.get_mut(rd_name).ok_or(Wave41Error::InterfaceNotFound)?.delegate_name =
            Some(delegate.to_string());
        Ok(())
    }

    pub fn get_redirect(&self, rd_name: &str) -> Option<&RedirectRule> {
        self.redirects.get(rd_name)
    }
}

// --- bsd/net/pktap.h ---
pub const PKTAP_IFXNAMESIZE: usize = 24;
pub const PKTAP_MAX_COMM_SIZE: usize = 17;
pub const PKTAP_MAX_FILTERS: usize = 8;

pub const PKTP_CMD_FILTER_GET: u32 = 1;
pub const PKTP_CMD_FILTER_SET: u32 = 3;
pub const PKTP_CMD_TAP_COUNT: u32 = 4;

pub const PKTAP_FILTER_OP_NONE: u32 = 0;
pub const PKTAP_FILTER_OP_PASS: u32 = 1;
pub const PKTAP_FILTER_OP_SKIP: u32 = 2;

pub const PKTAP_FILTER_PARAM_NONE: u32 = 0;
pub const PKTAP_FILTER_PARAM_IF_TYPE: u32 = 1;
pub const PKTAP_FILTER_PARAM_IF_NAME: u32 = 2;

pub const PTH_TYPE_NONE: u32 = 0;
pub const PTH_TYPE_PACKET: u32 = 1;
pub const PTH_TYPE_DROP: u32 = 2;

pub const PTH_FLAG_DIR_IN: u32 = 0x0000_0001; pub const PTH_FLAG_DIR_OUT: u32 = 0x0000_0002;
pub const PTH_FLAG_PROC_DELEGATED: u32 = 0x0000_0004; pub const PTH_FLAG_IF_DELEGATED: u32 = 0x0000_0008;
pub const PTH_FLAG_DELAY_PKTAP: u32 = 0x0000_1000; pub const PTH_FLAG_TSTAMP: u32 = 0x0000_2000;
pub const PTH_FLAG_NEW_FLOW: u32 = 0x0000_4000; pub const PTH_FLAG_REXMIT: u32 = 0x0000_8000;
pub const PTH_FLAG_KEEP_ALIVE: u32 = 0x0001_0000; pub const PTH_FLAG_SOCKET: u32 = 0x0002_0000;
pub const PTH_FLAG_NEXUS_CHAN: u32 = 0x0004_0000; pub const PTH_FLAG_V2_HDR: u32 = 0x0008_0000;
pub const PTH_FLAG_WAKE_PKT: u32 = 0x0010_0000; pub const PTH_FLAG_ULPN: u32 = 0x0020_0000;
pub const PTH_FLAG_LPW: u32 = 0x0040_0000;

/// Packed little-endian wire size for `pktap_header` v1:
/// 4*8 + 24 + 17*2 + 1 + 2*3 + 4*6 + 16*2 = 153 bytes.
pub const PKTAP_V1_WIRE_LEN: usize = 153;
/// Fixed base wire size for `pktap_v2_hdr` (little-endian).
pub const PKTAP_V2_BASE_WIRE_LEN: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PktapFilter {
    pub filter_op: u32,
    pub filter_param: u32,
    pub if_type: u32,
    pub if_name: [u8; PKTAP_IFXNAMESIZE],
}

fn cstr_bytes_equal(field: &[u8], s: &str) -> bool {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end] == s.as_bytes()
}

pub fn pktap_eval_filters(filters: &[PktapFilter], if_type: u32, if_name: &str) -> bool {
    for f in filters.iter().take(PKTAP_MAX_FILTERS) {
        if f.filter_op == PKTAP_FILTER_OP_NONE {
            break;
        }
        let matched = match f.filter_param {
            PKTAP_FILTER_PARAM_IF_TYPE => f.if_type == 0 || f.if_type == if_type,
            PKTAP_FILTER_PARAM_IF_NAME => cstr_bytes_equal(&f.if_name, if_name),
            _ => false,
        };
        if matched {
            return f.filter_op == PKTAP_FILTER_OP_PASS;
        }
    }
    if_type == 0x06 || if_type == 0xFF
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PktapHeader {
    pub pth_length: u32, pub pth_type_next: u32, pub pth_dlt: u32,
    pub pth_ifname: [u8; PKTAP_IFXNAMESIZE], pub pth_flags: u32, pub pth_protocol_family: u32,
    pub pth_frame_pre_length: u32, pub pth_frame_post_length: u32, pub pth_pid: i32,
    pub pth_comm: [u8; PKTAP_MAX_COMM_SIZE], pub pth_ipproto: u8, pub pth_trace_tag: u16,
    pub pth_svc: u32, pub pth_iftype: u16, pub pth_ifunit: u16, pub pth_epid: i32,
    pub pth_ecomm: [u8; PKTAP_MAX_COMM_SIZE], pub pth_flowid: u32, pub pth_comp_gencnt: u32,
    pub pth_tstamp_sec: i32, pub pth_tstamp_usec: i32, pub pth_uuid: [u8; 16], pub pth_euuid: [u8; 16],
}

impl Default for PktapHeader {
    fn default() -> Self {
        Self {
            pth_length: PKTAP_V1_WIRE_LEN as u32, pth_type_next: PTH_TYPE_PACKET, pth_dlt: 1,
            pth_ifname: [0u8; PKTAP_IFXNAMESIZE], pth_flags: 0, pth_protocol_family: 2,
            pth_frame_pre_length: 0, pth_frame_post_length: 0, pth_pid: 0,
            pth_comm: [0u8; PKTAP_MAX_COMM_SIZE], pth_ipproto: 0, pth_trace_tag: 0, pth_svc: 0,
            pth_iftype: 0, pth_ifunit: 0, pth_epid: 0, pth_ecomm: [0u8; PKTAP_MAX_COMM_SIZE],
            pth_flowid: 0, pth_comp_gencnt: 0, pth_tstamp_sec: 0, pth_tstamp_usec: 0,
            pth_uuid: [0u8; 16], pth_euuid: [0u8; 16],
        }
    }
}

impl PktapHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PKTAP_V1_WIRE_LEN);
        for v in [PKTAP_V1_WIRE_LEN as u32, self.pth_type_next, self.pth_dlt] { out.extend_from_slice(&v.to_le_bytes()); }
        out.extend_from_slice(&self.pth_ifname);
        for v in [self.pth_flags, self.pth_protocol_family, self.pth_frame_pre_length, self.pth_frame_post_length, self.pth_pid as u32] { out.extend_from_slice(&v.to_le_bytes()); }
        out.extend_from_slice(&self.pth_comm); out.push(self.pth_ipproto);
        out.extend_from_slice(&self.pth_trace_tag.to_le_bytes()); out.extend_from_slice(&self.pth_svc.to_le_bytes());
        out.extend_from_slice(&self.pth_iftype.to_le_bytes()); out.extend_from_slice(&self.pth_ifunit.to_le_bytes());
        out.extend_from_slice(&self.pth_epid.to_le_bytes()); out.extend_from_slice(&self.pth_ecomm);
        for v in [self.pth_flowid, self.pth_comp_gencnt, self.pth_tstamp_sec as u32, self.pth_tstamp_usec as u32] { out.extend_from_slice(&v.to_le_bytes()); }
        out.extend_from_slice(&self.pth_uuid); out.extend_from_slice(&self.pth_euuid);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, Wave41Error> {
        if buf.len() < PKTAP_V1_WIRE_LEN {
            return Err(Wave41Error::BufferTooShort);
        }
        let mut o = 0usize;
        let ru32 = |o: &mut usize| { let v = u32::from_le_bytes([buf[*o], buf[*o + 1], buf[*o + 2], buf[*o + 3]]); *o += 4; v };
        let ri32 = |o: &mut usize| { let v = i32::from_le_bytes([buf[*o], buf[*o + 1], buf[*o + 2], buf[*o + 3]]); *o += 4; v };
        let ru16 = |o: &mut usize| { let v = u16::from_le_bytes([buf[*o], buf[*o + 1]]); *o += 2; v };
        let pth_length = ru32(&mut o);
        if (pth_length as usize) < PKTAP_V1_WIRE_LEN {
            return Err(Wave41Error::InvalidHeaderLength);
        }
        let (pth_type_next, pth_dlt) = (ru32(&mut o), ru32(&mut o));
        let mut pth_ifname = [0u8; PKTAP_IFXNAMESIZE];
        pth_ifname.copy_from_slice(&buf[o..o + PKTAP_IFXNAMESIZE]);
        o += PKTAP_IFXNAMESIZE;
        let (pth_flags, pth_protocol_family) = (ru32(&mut o), ru32(&mut o));
        let (pth_frame_pre_length, pth_frame_post_length) = (ru32(&mut o), ru32(&mut o));
        let pth_pid = ri32(&mut o);
        let mut pth_comm = [0u8; PKTAP_MAX_COMM_SIZE];
        pth_comm.copy_from_slice(&buf[o..o + PKTAP_MAX_COMM_SIZE]);
        o += PKTAP_MAX_COMM_SIZE;
        let pth_ipproto = buf[o];
        o += 1;
        let pth_trace_tag = ru16(&mut o);
        let pth_svc = ru32(&mut o);
        let (pth_iftype, pth_ifunit) = (ru16(&mut o), ru16(&mut o));
        let pth_epid = ri32(&mut o);
        let mut pth_ecomm = [0u8; PKTAP_MAX_COMM_SIZE];
        pth_ecomm.copy_from_slice(&buf[o..o + PKTAP_MAX_COMM_SIZE]);
        o += PKTAP_MAX_COMM_SIZE;
        let (pth_flowid, pth_comp_gencnt) = (ru32(&mut o), ru32(&mut o));
        let (pth_tstamp_sec, pth_tstamp_usec) = (ri32(&mut o), ri32(&mut o));
        let mut pth_uuid = [0u8; 16];
        pth_uuid.copy_from_slice(&buf[o..o + 16]);
        o += 16;
        let mut pth_euuid = [0u8; 16];
        pth_euuid.copy_from_slice(&buf[o..o + 16]);
        Ok(Self {
            pth_length, pth_type_next, pth_dlt, pth_ifname, pth_flags,
            pth_protocol_family, pth_frame_pre_length, pth_frame_post_length,
            pth_pid, pth_comm, pth_ipproto, pth_trace_tag, pth_svc,
            pth_iftype, pth_ifunit, pth_epid, pth_ecomm, pth_flowid,
            pth_comp_gencnt, pth_tstamp_sec, pth_tstamp_usec, pth_uuid, pth_euuid,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PktapV2Header {
    pub pth_length: u8, pub pth_uuid_offset: u8, pub pth_e_uuid_offset: u8,
    pub pth_ifname_offset: u8, pub pth_comm_offset: u8, pub pth_e_comm_offset: u8,
    pub pth_dlt: u16, pub pth_frame_pre_length: u16, pub pth_frame_post_length: u16,
    pub pth_iftype: u16, pub pth_ipproto: u16, pub pth_protocol_family: u32,
    pub pth_svc: u32, pub pth_flowid: u32, pub pth_pid: i32, pub pth_e_pid: i32, pub pth_flags: u32,
}

impl PktapV2Header {
    pub fn from_v1(s: &PktapHeader) -> Self {
        Self {
            pth_length: PKTAP_V2_BASE_WIRE_LEN as u8, pth_uuid_offset: 0, pth_e_uuid_offset: 0,
            pth_ifname_offset: 0, pth_comm_offset: 0, pth_e_comm_offset: 0,
            pth_dlt: s.pth_dlt as u16, pth_frame_pre_length: s.pth_frame_pre_length as u16,
            pth_frame_post_length: s.pth_frame_post_length as u16, pth_iftype: s.pth_iftype,
            pth_ipproto: s.pth_ipproto as u16, pth_protocol_family: s.pth_protocol_family,
            pth_svc: s.pth_svc, pth_flowid: s.pth_flowid, pth_pid: s.pth_pid,
            pth_e_pid: s.pth_epid, pth_flags: s.pth_flags | PTH_FLAG_V2_HDR,
        }
    }

    pub fn encode(&self) -> [u8; PKTAP_V2_BASE_WIRE_LEN] {
        let mut b = [0u8; PKTAP_V2_BASE_WIRE_LEN];
        b[0..6].copy_from_slice(&[self.pth_length, self.pth_uuid_offset, self.pth_e_uuid_offset,
            self.pth_ifname_offset, self.pth_comm_offset, self.pth_e_comm_offset]);
        b[6..8].copy_from_slice(&self.pth_dlt.to_le_bytes()); b[8..10].copy_from_slice(&self.pth_frame_pre_length.to_le_bytes());
        b[10..12].copy_from_slice(&self.pth_frame_post_length.to_le_bytes()); b[12..14].copy_from_slice(&self.pth_iftype.to_le_bytes());
        b[14..16].copy_from_slice(&self.pth_ipproto.to_le_bytes()); b[16..20].copy_from_slice(&self.pth_protocol_family.to_le_bytes());
        b[20..24].copy_from_slice(&self.pth_svc.to_le_bytes()); b[24..28].copy_from_slice(&self.pth_flowid.to_le_bytes());
        b[28..32].copy_from_slice(&self.pth_pid.to_le_bytes()); b[32..36].copy_from_slice(&self.pth_e_pid.to_le_bytes());
        b[36..40].copy_from_slice(&self.pth_flags.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, Wave41Error> {
        if b.len() < PKTAP_V2_BASE_WIRE_LEN {
            return Err(Wave41Error::BufferTooShort);
        }
        let pth_flags = u32::from_le_bytes([b[36], b[37], b[38], b[39]]);
        if (pth_flags & PTH_FLAG_V2_HDR) == 0 {
            return Err(Wave41Error::InvalidVersion);
        }
        Ok(Self {
            pth_length: b[0], pth_uuid_offset: b[1], pth_e_uuid_offset: b[2],
            pth_ifname_offset: b[3], pth_comm_offset: b[4], pth_e_comm_offset: b[5],
            pth_dlt: u16::from_le_bytes([b[6], b[7]]),
            pth_frame_pre_length: u16::from_le_bytes([b[8], b[9]]),
            pth_frame_post_length: u16::from_le_bytes([b[10], b[11]]),
            pth_iftype: u16::from_le_bytes([b[12], b[13]]),
            pth_ipproto: u16::from_le_bytes([b[14], b[15]]),
            pth_protocol_family: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            pth_svc: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            pth_flowid: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
            pth_pid: i32::from_le_bytes([b[28], b[29], b[30], b[31]]),
            pth_e_pid: i32::from_le_bytes([b[32], b[33], b[34], b[35]]),
            pth_flags,
        })
    }
}

// --- bsd/net/restricted_in_port.h ---
pub const PORT_FLAGS_LISTENER: u32 = 0x00;
pub const PORT_FLAGS_SKYWALK: u32 = 0x01;
pub const PORT_FLAGS_BSD: u32 = 0x02;
pub const PORT_FLAGS_PF: u32 = 0x03;
pub const PORT_FLAGS_MAX: u32 = 0x03;

#[derive(Debug, Clone)]
pub struct RestrictedPortBitmap {
    words: Vec<u64>,
}

impl Default for RestrictedPortBitmap {
    fn default() -> Self {
        Self { words: alloc::vec![0u64; 1024] }
    }
}

impl RestrictedPortBitmap {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set_restricted(&mut self, port_host: u16) {
        self.words[(port_host as usize) / 64] |= 1u64 << ((port_host as usize) % 64);
    }
    pub fn clear_restricted(&mut self, port_host: u16) {
        self.words[(port_host as usize) / 64] &= !(1u64 << ((port_host as usize) % 64));
    }
    pub fn is_restricted_in_port_be(&self, port_be: u16) -> bool {
        let p = u16::from_be(port_be) as usize;
        (self.words[p / 64] & (1u64 << (p % 64))) != 0
    }
    pub fn can_use_restricted_in_port(
        &self, port_be: u16, _protocol: u8, port_flags: u32, has_entitlement: bool,
    ) -> Result<(), Wave41Error> {
        if port_flags > PORT_FLAGS_MAX {
            return Err(Wave41Error::RestrictedPortDenied);
        }
        if !self.is_restricted_in_port_be(port_be) || has_entitlement {
            Ok(())
        } else {
            Err(Wave41Error::RestrictedPortDenied)
        }
    }
}

// --- bsd/net/net_api_stats.h ---
pub const NAS_HAS_FLTR_OS_COUNTS: u32 = 1;

#[inline]
pub fn inc_atomic_int64_lim(counter: &mut i64) {
    if *counter < i64::MAX {
        *counter += 1;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetApiStats {
    pub nas_iflt_attach_count: i64, pub nas_iflt_attach_total: i64, pub nas_ipf_add_total: i64,
    pub nas_sfltr_register_total: i64, pub nas_socket_alloc_total: i64, pub nas_socket_in_kernel_total: i64,
    pub nas_socket_necp_clientuuid_total: i64, pub nas_socket_domain_inet_total: i64, pub nas_socket_domain_inet6_total: i64,
    pub nas_socket_inet_stream_total: i64, pub nas_socket_inet_dgram_total: i64, pub nas_socket_inet_dgram_dns: i64,
    pub nas_ifnet_alloc_total: i64, pub nas_pf_addrule_total: i64, pub nas_vmnet_total: i64,
}

impl NetApiStats {
    pub fn saturating_merge(&mut self, o: &Self) {
        let add = |a: &mut i64, b: i64| *a = a.saturating_add(b.max(0)).max(0);
        add(&mut self.nas_iflt_attach_count, o.nas_iflt_attach_count); add(&mut self.nas_iflt_attach_total, o.nas_iflt_attach_total);
        add(&mut self.nas_ipf_add_total, o.nas_ipf_add_total); add(&mut self.nas_sfltr_register_total, o.nas_sfltr_register_total);
        add(&mut self.nas_socket_alloc_total, o.nas_socket_alloc_total); add(&mut self.nas_socket_in_kernel_total, o.nas_socket_in_kernel_total);
        add(&mut self.nas_socket_necp_clientuuid_total, o.nas_socket_necp_clientuuid_total);
        add(&mut self.nas_socket_domain_inet_total, o.nas_socket_domain_inet_total); add(&mut self.nas_socket_domain_inet6_total, o.nas_socket_domain_inet6_total);
        add(&mut self.nas_socket_inet_stream_total, o.nas_socket_inet_stream_total); add(&mut self.nas_socket_inet_dgram_total, o.nas_socket_inet_dgram_total);
        add(&mut self.nas_socket_inet_dgram_dns, o.nas_socket_inet_dgram_dns); add(&mut self.nas_ifnet_alloc_total, o.nas_ifnet_alloc_total);
        add(&mut self.nas_pf_addrule_total, o.nas_pf_addrule_total); add(&mut self.nas_vmnet_total, o.nas_vmnet_total);
    }
}

// --- bsd/netinet/ip_dummynet.h ---
pub const DN_MY_M: u32 = 16;
pub const DN_MAX_HASH_SIZE: usize = 65_536;
pub const DN_HAVE_FLOW_MASK: u16 = 0x0001; pub const DN_IS_RED: u16 = 0x0002;
pub const DN_IS_GENTLE_RED: u16 = 0x0004; pub const DN_QSIZE_IS_BYTES: u16 = 0x0008;
pub const DN_NOERROR: u16 = 0x0010; pub const DN_IS_PIPE: u16 = 0x4000; pub const DN_IS_QUEUE: u16 = 0x8000;
pub const DN_PLR_MAX: i32 = i32::MAX;
pub const DN_INOUT: u32 = 0; pub const DN_IN: u32 = 1; pub const DN_OUT: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum DummynetEventCode {
    RuleConfig = 0, RuleDelete = 1, PipeConfig = 2, PipeDelete = 3, NlcDisabled = 4,
}

#[inline]
pub const fn dn_key_lt(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DummynetPipeConfig {
    pub pipe_nr: i32,
    pub bandwidth_bytes_per_tick: usize,
    pub delay_ticks: u64,
    pub qsize: usize,
    pub flags_fs: u16,
    pub plr: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DelayedPacket {
    ready_tick: u64,
    bytes: Vec<u8>,
}

#[derive(Debug)]
pub struct DummynetPipe {
    pub cfg: DummynetPipeConfig,
    credit_bytes: usize,
    delay_line: VecDeque<DelayedPacket>,
    queued_bytes: usize,
    prng_state: u32,
    pub drops_plr: u64,
    pub drops_qfull: u64,
    pub forwarded_pkts: u64,
}

impl DummynetPipe {
    pub fn new(cfg: DummynetPipeConfig, seed: u32) -> Self {
        Self {
            credit_bytes: cfg.bandwidth_bytes_per_tick, cfg, delay_line: VecDeque::new(),
            queued_bytes: 0, prng_state: if seed == 0 { 0x9E37_79B9 } else { seed },
            drops_plr: 0, drops_qfull: 0, forwarded_pkts: 0,
        }
    }

    fn next_rand_i31(&mut self) -> i32 {
        let mut x = self.prng_state;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.prng_state = x;
        (x & (i32::MAX as u32)) as i32
    }

    pub fn enqueue(&mut self, bytes: Vec<u8>, now_tick: u64) -> Result<(), Wave41Error> {
        if self.cfg.plr > 0 && (self.cfg.plr >= DN_PLR_MAX || self.next_rand_i31() < self.cfg.plr) {
            self.drops_plr = self.drops_plr.saturating_add(1);
            return Err(Wave41Error::PacketDroppedByPlr);
        }
        let pkt_len = bytes.len();
        let is_bytes = (self.cfg.flags_fs & DN_QSIZE_IS_BYTES) != 0;
        let over = if self.cfg.qsize == 0 {
            false
        } else if is_bytes {
            self.queued_bytes.saturating_add(pkt_len) > self.cfg.qsize
        } else {
            self.delay_line.len() >= self.cfg.qsize
        };
        if over {
            self.drops_qfull = self.drops_qfull.saturating_add(1);
            return Err(Wave41Error::QueueFull);
        }
        self.queued_bytes = self.queued_bytes.saturating_add(pkt_len);
        self.delay_line.push_back(DelayedPacket {
            ready_tick: now_tick.saturating_add(self.cfg.delay_ticks),
            bytes,
        });
        Ok(())
    }

    pub fn replenish_tokens(&mut self, delta_ticks: u64) {
        let add = (self.cfg.bandwidth_bytes_per_tick as u64).saturating_mul(delta_ticks);
        let max_burst = (self.cfg.bandwidth_bytes_per_tick.max(1) as u64).saturating_mul(2);
        self.credit_bytes = (self.credit_bytes as u64).saturating_add(add).min(max_burst) as usize;
    }

    pub fn dequeue_ready(&mut self, now_tick: u64) -> Option<Vec<u8>> {
        let front = self.delay_line.front()?;
        if dn_key_lt(now_tick, front.ready_tick) {
            return None;
        }
        if self.cfg.bandwidth_bytes_per_tick > 0 && front.bytes.len() > self.credit_bytes {
            return None;
        }
        let pkt = self.delay_line.pop_front()?;
        self.queued_bytes = self.queued_bytes.saturating_sub(pkt.bytes.len());
        if self.cfg.bandwidth_bytes_per_tick > 0 {
            self.credit_bytes = self.credit_bytes.saturating_sub(pkt.bytes.len());
        }
        self.forwarded_pkts = self.forwarded_pkts.saturating_add(1);
        Some(pkt.bytes)
    }

    pub fn queue_len(&self) -> usize {
        self.delay_line.len()
    }

    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }
}
