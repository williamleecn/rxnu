#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) wire & state-machine parity for:
//! - IEEE 802.1D-2004 `RSTP` / `STP` (`bsd/net/bridgestp.h`)
//! - IEEE 802.3ad `LACP` & Marker Protocol (`bsd/net/{ieee8023ad,lacp}.h`)
//! - `tcp_syncookie.h`, `tcp_pacing.h`, `tcp_cache.h`, `ip_encap.h`

// ---------------------------------------------------------------------------
// 1. IEEE 802.1D-2004 RSTP / STP (bsd/net/bridgestp.h)
// ---------------------------------------------------------------------------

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

pub const BSTP_PDU_PRMASK: u8 = 0x0c;
pub const BSTP_PDU_PRSHIFT: u8 = 2;
pub const BSTP_PDU_F_UNKN: u8 = 0x00;
pub const BSTP_PDU_F_ALT: u8 = 0x01;
pub const BSTP_PDU_F_ROOT: u8 = 0x02;
pub const BSTP_PDU_F_DESG: u8 = 0x03;

pub const BSTP_PDU_STPMASK: u8 = 0x81;
pub const BSTP_PDU_RSTPMASK: u8 = 0x7f;
pub const BSTP_PDU_F_TC: u8 = 0x01;
pub const BSTP_PDU_F_P: u8 = 0x02;
pub const BSTP_PDU_F_L: u8 = 0x10;
pub const BSTP_PDU_F_F: u8 = 0x20;
pub const BSTP_PDU_F_A: u8 = 0x40;
pub const BSTP_PDU_F_TCA: u8 = 0x80;

pub const BSTP_MSGTYPE_CFG: u8 = 0x00;
pub const BSTP_MSGTYPE_RSTP: u8 = 0x02;
pub const BSTP_MSGTYPE_TCN: u8 = 0x80;
pub const BSTP_PROTO_ID: u16 = 0x0000;
pub const BSTP_PROTO_STP: u8 = 0x00;
pub const BSTP_PROTO_RSTP: u8 = 0x02;

pub const STP_BPDU_LEN: usize = 35;
pub const RSTP_BPDU_LEN: usize = 36;
pub const BSTP_BPDU_STP_LEN: usize = 3 + STP_BPDU_LEN;
pub const BSTP_BPDU_RSTP_LEN: usize = 3 + RSTP_BPDU_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wave38WireError { Truncated, InvalidProtocol, InvalidVersion, InvalidType, InvalidLength }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeIdWire { pub priority: u16, pub mac: [u8; 6] }

impl BridgeIdWire {
    pub const fn to_u64(self) -> u64 {
        u64::from_be_bytes([
            (self.priority >> 8) as u8, self.priority as u8,
            self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5],
        ])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgePriorityVector {
    pub root_id: BridgeIdWire,
    pub root_path_cost: u32,
    pub bridge_id: BridgeIdWire,
    pub port_id: u16,
}

impl BridgePriorityVector {
    /// Returns true if `self` is strictly superior (smaller) than `other`.
    pub const fn is_superior_to(&self, other: &Self) -> bool {
        let r1 = self.root_id.to_u64();
        let r2 = other.root_id.to_u64();
        if r1 != r2 { return r1 < r2; }
        if self.root_path_cost != other.root_path_cost {
            return self.root_path_cost < other.root_path_cost;
        }
        let b1 = self.bridge_id.to_u64();
        let b2 = other.bridge_id.to_u64();
        if b1 != b2 { return b1 < b2; }
        self.port_id < other.port_id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpduWire {
    pub proto_id: u16,
    pub version: u8,
    pub bpdu_type: u8,
    pub flags: u8,
    pub root_id: BridgeIdWire,
    pub root_path_cost: u32,
    pub bridge_id: BridgeIdWire,
    pub port_id: u16,
    pub message_age: u16,
    pub max_age: u16,
    pub hello_time: u16,
    pub forward_delay: u16,
    pub version1_len: u8,
}

impl BpduWire {
    pub const fn port_role_bits(&self) -> u8 { (self.flags & BSTP_PDU_PRMASK) >> BSTP_PDU_PRSHIFT }

    pub const fn priority_vector(&self) -> BridgePriorityVector {
        BridgePriorityVector {
            root_id: self.root_id, root_path_cost: self.root_path_cost,
            bridge_id: self.bridge_id, port_id: self.port_id,
        }
    }

    pub fn encode_stp_35(&self) -> [u8; STP_BPDU_LEN] {
        let mut b = [0u8; STP_BPDU_LEN];
        self.write_common(&mut b, BSTP_PROTO_STP, BSTP_MSGTYPE_CFG, self.flags & BSTP_PDU_STPMASK);
        b
    }

    pub fn encode_rstp_36(&self) -> [u8; RSTP_BPDU_LEN] {
        let mut b = [0u8; RSTP_BPDU_LEN];
        self.write_common(&mut b[..35], BSTP_PROTO_RSTP, BSTP_MSGTYPE_RSTP, self.flags & BSTP_PDU_RSTPMASK);
        b[35] = self.version1_len;
        b
    }

    fn write_common(&self, b: &mut [u8], version: u8, bpdu_type: u8, flags: u8) {
        b[0..2].copy_from_slice(&self.proto_id.to_be_bytes());
        b[2] = version;
        b[3] = bpdu_type;
        b[4] = flags;
        b[5..7].copy_from_slice(&self.root_id.priority.to_be_bytes());
        b[7..13].copy_from_slice(&self.root_id.mac);
        b[13..17].copy_from_slice(&self.root_path_cost.to_be_bytes());
        b[17..19].copy_from_slice(&self.bridge_id.priority.to_be_bytes());
        b[19..25].copy_from_slice(&self.bridge_id.mac);
        b[25..27].copy_from_slice(&self.port_id.to_be_bytes());
        b[27..29].copy_from_slice(&self.message_age.to_be_bytes());
        b[29..31].copy_from_slice(&self.max_age.to_be_bytes());
        b[31..33].copy_from_slice(&self.hello_time.to_be_bytes());
        b[33..35].copy_from_slice(&self.forward_delay.to_be_bytes());
    }

    pub fn decode(b: &[u8]) -> Result<Self, Wave38WireError> {
        if b.len() < STP_BPDU_LEN { return Err(Wave38WireError::Truncated); }
        let proto_id = u16::from_be_bytes([b[0], b[1]]);
        if proto_id != BSTP_PROTO_ID { return Err(Wave38WireError::InvalidProtocol); }
        let version = b[2];
        let version1_len = match version {
            BSTP_PROTO_STP => 0,
            BSTP_PROTO_RSTP => {
                if b.len() < RSTP_BPDU_LEN { return Err(Wave38WireError::Truncated); }
                b[35]
            }
            _ => return Err(Wave38WireError::InvalidVersion),
        };
        Ok(Self {
            proto_id, version, bpdu_type: b[3], flags: b[4],
            root_id: BridgeIdWire {
                priority: u16::from_be_bytes([b[5], b[6]]),
                mac: [b[7], b[8], b[9], b[10], b[11], b[12]],
            },
            root_path_cost: u32::from_be_bytes([b[13], b[14], b[15], b[16]]),
            bridge_id: BridgeIdWire {
                priority: u16::from_be_bytes([b[17], b[18]]),
                mac: [b[19], b[20], b[21], b[22], b[23], b[24]],
            },
            port_id: u16::from_be_bytes([b[25], b[26]]),
            message_age: u16::from_be_bytes([b[27], b[28]]),
            max_age: u16::from_be_bytes([b[29], b[30]]),
            hello_time: u16::from_be_bytes([b[31], b[32]]),
            forward_delay: u16::from_be_bytes([b[33], b[34]]),
            version1_len,
        })
    }
}

// ---------------------------------------------------------------------------
// 2. IEEE 802.3ad LACP & Marker Protocol (bsd/net/{ieee8023ad,lacp}.h)
// ---------------------------------------------------------------------------

pub const IEEE8023AD_SLOW_PROTO_ETHERTYPE: u16 = 0x8809;
pub const IEEE8023AD_SLOW_PROTO_MULTICAST: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x02];
pub const SLOWPROTOCOLS_SUBTYPE_LACP: u8 = 0x01;
pub const SLOWPROTOCOLS_SUBTYPE_MARKER: u8 = 0x02;
pub const LACP_VERSION: u8 = 1;

pub const LACPDU_TLV_TYPE_TERMINATOR: u8 = 0x00;
pub const LACPDU_TLV_TYPE_ACTOR: u8 = 0x01;
pub const LACPDU_TLV_TYPE_PARTNER: u8 = 0x02;
pub const LACPDU_TLV_TYPE_COLLECTOR: u8 = 0x03;

pub const LACP_STATE_ACTIVITY: u8 = 0x01;
pub const LACP_STATE_TIMEOUT: u8 = 0x02;
pub const LACP_STATE_AGGREGATION: u8 = 0x04;
pub const LACP_STATE_SYNCHRONIZATION: u8 = 0x08;
pub const LACP_STATE_COLLECTING: u8 = 0x10;
pub const LACP_STATE_DISTRIBUTING: u8 = 0x20;
pub const LACP_STATE_DEFAULTED: u8 = 0x40;
pub const LACP_STATE_EXPIRED: u8 = 0x80;

pub const LA_MARKER_TLV_MARKER: u8 = 0x01;
pub const LA_MARKER_TLV_MARKER_RESPONSE: u8 = 0x02;
pub const LACPDU_PAYLOAD_SIZE: usize = 110;
pub const LACPDU_FRAME_SIZE: usize = 124; // 14B Ethernet II + 110B LACPDU

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LacpInfoTlv {
    pub system_priority: u16,
    pub system_mac: [u8; 6],
    pub key: u16,
    pub port_priority: u16,
    pub port: u16,
    pub state: u8,
}

impl LacpInfoTlv {
    fn encode_into(self, tlv_type: u8, out: &mut [u8]) {
        out[0] = tlv_type; out[1] = 20;
        out[2..4].copy_from_slice(&self.system_priority.to_be_bytes());
        out[4..10].copy_from_slice(&self.system_mac);
        out[10..12].copy_from_slice(&self.key.to_be_bytes());
        out[12..14].copy_from_slice(&self.port_priority.to_be_bytes());
        out[14..16].copy_from_slice(&self.port.to_be_bytes());
        out[16] = self.state;
        out[17..20].copy_from_slice(&[0, 0, 0]);
    }

    fn decode(expected_type: u8, b: &[u8]) -> Result<Self, Wave38WireError> {
        if b.len() < 20 || b[0] != expected_type || b[1] != 20 {
            return Err(Wave38WireError::InvalidType);
        }
        Ok(Self {
            system_priority: u16::from_be_bytes([b[2], b[3]]),
            system_mac: [b[4], b[5], b[6], b[7], b[8], b[9]],
            key: u16::from_be_bytes([b[10], b[11]]),
            port_priority: u16::from_be_bytes([b[12], b[13]]),
            port: u16::from_be_bytes([b[14], b[15]]),
            state: b[16],
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LacpPduWire {
    pub actor: LacpInfoTlv,
    pub partner: LacpInfoTlv,
    pub collector_max_delay: u16,
}

impl LacpPduWire {
    pub fn encode_payload_110(&self) -> [u8; LACPDU_PAYLOAD_SIZE] {
        let mut b = [0u8; LACPDU_PAYLOAD_SIZE];
        b[0] = SLOWPROTOCOLS_SUBTYPE_LACP;
        b[1] = LACP_VERSION;
        self.actor.encode_into(LACPDU_TLV_TYPE_ACTOR, &mut b[2..22]);
        self.partner.encode_into(LACPDU_TLV_TYPE_PARTNER, &mut b[22..42]);
        b[42] = LACPDU_TLV_TYPE_COLLECTOR;
        b[43] = 16;
        b[44..46].copy_from_slice(&self.collector_max_delay.to_be_bytes());
        b[58] = LACPDU_TLV_TYPE_TERMINATOR;
        b[59] = 0;
        b
    }

    pub fn encode_frame_124(&self, src_mac: [u8; 6]) -> [u8; LACPDU_FRAME_SIZE] {
        let mut f = [0u8; LACPDU_FRAME_SIZE];
        f[0..6].copy_from_slice(&IEEE8023AD_SLOW_PROTO_MULTICAST);
        f[6..12].copy_from_slice(&src_mac);
        f[12..14].copy_from_slice(&IEEE8023AD_SLOW_PROTO_ETHERTYPE.to_be_bytes());
        f[14..124].copy_from_slice(&self.encode_payload_110());
        f
    }

    pub fn decode_payload(b: &[u8]) -> Result<Self, Wave38WireError> {
        if b.len() < LACPDU_PAYLOAD_SIZE { return Err(Wave38WireError::Truncated); }
        if b[0] != SLOWPROTOCOLS_SUBTYPE_LACP { return Err(Wave38WireError::InvalidType); }
        if b[1] != LACP_VERSION { return Err(Wave38WireError::InvalidVersion); }
        let actor = LacpInfoTlv::decode(LACPDU_TLV_TYPE_ACTOR, &b[2..22])?;
        let partner = LacpInfoTlv::decode(LACPDU_TLV_TYPE_PARTNER, &b[22..42])?;
        if b[42] != LACPDU_TLV_TYPE_COLLECTOR || b[43] != 16 {
            return Err(Wave38WireError::InvalidLength);
        }
        Ok(Self { actor, partner, collector_max_delay: u16::from_be_bytes([b[44], b[45]]) })
    }

    pub fn decode_frame_124(f: &[u8]) -> Result<Self, Wave38WireError> {
        if f.len() < LACPDU_FRAME_SIZE { return Err(Wave38WireError::Truncated); }
        if u16::from_be_bytes([f[12], f[13]]) != IEEE8023AD_SLOW_PROTO_ETHERTYPE {
            return Err(Wave38WireError::InvalidProtocol);
        }
        Self::decode_payload(&f[14..])
    }
}

/// Evaluates IEEE 802.3ad MUX readiness for Collecting + Distributing.
pub const fn lacp_mux_can_collect_distribute(actor: &LacpInfoTlv, partner: &LacpInfoTlv) -> bool {
    let agg_both = (actor.state & LACP_STATE_AGGREGATION) != 0
        && (partner.state & LACP_STATE_AGGREGATION) != 0;
    let sync_both = (actor.state & LACP_STATE_SYNCHRONIZATION) != 0
        && (partner.state & LACP_STATE_SYNCHRONIZATION) != 0;
    let expired = (actor.state & LACP_STATE_EXPIRED) != 0 || (partner.state & LACP_STATE_EXPIRED) != 0;
    let defaulted = (actor.state & LACP_STATE_DEFAULTED) != 0 || (partner.state & LACP_STATE_DEFAULTED) != 0;
    agg_both && sync_both && !expired && !defaulted && actor.key != 0 && partner.key != 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaMarkerPduWire {
    pub tlv_type: u8,
    pub requestor_port: u16,
    pub requestor_system: [u8; 6],
    pub transaction_id: u32,
}

impl LaMarkerPduWire {
    pub fn encode_payload_110(&self) -> [u8; LACPDU_PAYLOAD_SIZE] {
        let mut b = [0u8; LACPDU_PAYLOAD_SIZE];
        b[0] = SLOWPROTOCOLS_SUBTYPE_MARKER;
        b[1] = LACP_VERSION;
        b[2] = self.tlv_type;
        b[3] = 16;
        b[4..6].copy_from_slice(&self.requestor_port.to_be_bytes());
        b[6..12].copy_from_slice(&self.requestor_system);
        b[12..16].copy_from_slice(&self.transaction_id.to_be_bytes());
        b
    }

    pub fn decode_payload(b: &[u8]) -> Result<Self, Wave38WireError> {
        if b.len() < LACPDU_PAYLOAD_SIZE { return Err(Wave38WireError::Truncated); }
        if b[0] != SLOWPROTOCOLS_SUBTYPE_MARKER { return Err(Wave38WireError::InvalidType); }
        if b[1] != LACP_VERSION { return Err(Wave38WireError::InvalidVersion); }
        if (b[2] != LA_MARKER_TLV_MARKER && b[2] != LA_MARKER_TLV_MARKER_RESPONSE) || b[3] != 16 {
            return Err(Wave38WireError::InvalidLength);
        }
        Ok(Self {
            tlv_type: b[2],
            requestor_port: u16::from_be_bytes([b[4], b[5]]),
            requestor_system: [b[6], b[7], b[8], b[9], b[10], b[11]],
            transaction_id: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        })
    }
}

// ---------------------------------------------------------------------------
// 3. TCP SYN-Cookie, Pacing & TFO/ECN Cache (bsd/netinet/tcp_*.h)
// ---------------------------------------------------------------------------

pub const SYNCOOKIE_SECRET_SIZE: usize = 16;
pub const SYNCOOKIE_LIFETIME: u32 = 15;
pub const SC_ECN_SETUP: u8 = 0x01;
pub const SC_ACE_SETUP_NOT_ECT: u8 = 0x02;
pub const SC_ACE_SETUP_ECT1: u8 = 0x04;
pub const SC_ACE_SETUP_ECT0: u8 = 0x08;
pub const SC_ACE_SETUP_CE: u8 = 0x10;
pub const TFO_COOKIE_LEN_MAX: usize = 16;
pub const ECN_MIN_CE_PROBES: u32 = 20;
pub const ECN_MAX_CE_RATIO: u32 = 18;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncookieParams {
    pub odd_even: bool,
    pub sack_ok: bool,
    pub ecn_ok: bool,
    pub wscale_idx: u8, // 3 bits (0..=7)
    pub mss_idx: u8,    // 2 bits (0..=3)
}

impl SyncookieParams {
    pub const fn pack(self) -> u8 {
        (self.odd_even as u8)
            | ((self.sack_ok as u8) << 1)
            | ((self.ecn_ok as u8) << 2)
            | ((self.wscale_idx & 0x07) << 3)
            | ((self.mss_idx & 0x03) << 6)
    }

    pub const fn unpack(b: u8) -> Self {
        Self {
            odd_even: (b & 0x01) != 0,
            sack_ok: (b & 0x02) != 0,
            ecn_ok: (b & 0x04) != 0,
            wscale_idx: (b >> 3) & 0x07,
            mss_idx: (b >> 6) & 0x03,
        }
    }
}

fn sip_hash24_compact(key: &[u8; SYNCOOKIE_SECRET_SIZE], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]]);
    let k1 = u64::from_le_bytes([key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15]]);
    let (mut v0, mut v1, mut v2, mut v3) = (
        0x736f_6d65_7073_6575u64 ^ k0, 0x646f_7261_6e64_6f6du64 ^ k1,
        0x6c79_6765_6e65_7261u64 ^ k0, 0x7465_6462_7974_6573u64 ^ k1,
    );
    let round = |v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64| {
        *v0 = v0.wrapping_add(*v1); *v1 = v1.rotate_left(13) ^ *v0; *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3); *v3 = v3.rotate_left(16) ^ *v2;
        *v0 = v0.wrapping_add(*v3); *v3 = v3.rotate_left(21) ^ *v0;
        *v2 = v2.wrapping_add(*v1); *v1 = v1.rotate_left(17) ^ *v2; *v2 = v2.rotate_left(32);
    };
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let m = u64::from_le_bytes([
            data[i], data[i + 1], data[i + 2], data[i + 3],
            data[i + 4], data[i + 5], data[i + 6], data[i + 7],
        ]);
        v3 ^= m; round(&mut v0, &mut v1, &mut v2, &mut v3); round(&mut v0, &mut v1, &mut v2, &mut v3); v0 ^= m;
        i += 8;
    }
    let mut tail = (data.len() as u64) << 56;
    for (j, &byte) in data[i..].iter().enumerate() { tail |= (byte as u64) << (j * 8); }
    v3 ^= tail; round(&mut v0, &mut v1, &mut v2, &mut v3); round(&mut v0, &mut v1, &mut v2, &mut v3); v0 ^= tail;
    v2 ^= 0xff;
    for _ in 0..4 { round(&mut v0, &mut v1, &mut v2, &mut v3); }
    v0 ^ v1 ^ v2 ^ v3
}

pub struct SyncookieSecret {
    pub keys: [[u8; SYNCOOKIE_SECRET_SIZE]; 2],
    pub last_updated_sec: u32,
}

impl SyncookieSecret {
    fn tag24(&self, slot: usize, src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16, irs: u32, params: u8) -> u32 {
        let mut msg = [0u8; 17];
        msg[0..4].copy_from_slice(&src_ip);
        msg[4..8].copy_from_slice(&dst_ip);
        msg[8..10].copy_from_slice(&src_port.to_be_bytes());
        msg[10..12].copy_from_slice(&dst_port.to_be_bytes());
        msg[12..16].copy_from_slice(&irs.to_be_bytes());
        msg[16] = params;
        (sip_hash24_compact(&self.keys[slot & 1], &msg) & 0x00FF_FFFF) as u32
    }

    pub fn generate(&self, src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16, irs: u32, mut params: SyncookieParams, now_sec: u32) -> u32 {
        let slot = ((now_sec / SYNCOOKIE_LIFETIME) & 1) as usize;
        params.odd_even = slot != 0;
        let packed = params.pack();
        let tag = self.tag24(slot, src_ip, dst_ip, src_port, dst_port, irs, packed);
        ((packed as u32) << 24) | tag
    }

    pub fn verify(&self, src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16, irs: u32, cookie: u32, now_sec: u32) -> Option<SyncookieParams> {
        let packed = (cookie >> 24) as u8;
        let tag = cookie & 0x00FF_FFFF;
        let params = SyncookieParams::unpack(packed);
        let cur_epoch = now_sec / SYNCOOKIE_LIFETIME;
        let slot = params.odd_even as usize;
        // Reject if slot doesn't match current or immediately previous epoch.
        if now_sec < self.last_updated_sec || now_sec - self.last_updated_sec > SYNCOOKIE_LIFETIME * 2 {
            return None;
        }
        if (cur_epoch & 1) as usize != slot && cur_epoch.wrapping_sub(1) & 1 != slot as u32 {
            return None;
        }
        let expected = self.tag24(slot, src_ip, dst_ip, src_port, dst_port, irs, packed);
        (expected == tag).then_some(params)
    }
}

/// TCP Pacing scheduler (`bsd/netinet/tcp_pacing.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpPacer {
    pub pacing_rate_bps: u64,
    pub next_tx_time_ns: u64,
}

impl TcpPacer {
    /// Computes packet release time (ns) and advances `next_tx_time_ns`.
    pub fn get_packet_tx_time_ns(&mut self, pkt_len: usize, now_ns: u64) -> u64 {
        let tx = if now_ns >= self.next_tx_time_ns { now_ns } else { self.next_tx_time_ns };
        let gap_ns = if self.pacing_rate_bps == 0 {
            0
        } else {
            ((pkt_len as u128) * 1_000_000_000u128 / (self.pacing_rate_bps as u128)) as u64
        };
        self.next_tx_time_ns = tx.saturating_add(gap_ns);
        tx
    }
}

/// TCP heuristics & TFO cookie cache (`bsd/netinet/tcp_cache.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpHeuristicsCache {
    pub tfo_cookie: [u8; TFO_COOKIE_LEN_MAX],
    pub tfo_cookie_len: u8,
    pub tfo_data_loss: u8,
    pub tfo_data_rst: u8,
    pub tfo_backoff_until: u32,
    pub ecn_synrst: u8,
    pub ecn_droprst: u8,
    pub ecn_backoff_until: u32,
}

impl TcpHeuristicsCache {
    pub fn set_tfo_cookie(&mut self, cookie: &[u8]) {
        let len = cookie.len().min(TFO_COOKIE_LEN_MAX);
        self.tfo_cookie[..len].copy_from_slice(&cookie[..len]);
        self.tfo_cookie_len = len as u8;
    }

    pub fn record_tfo_loss(&mut self, now_sec: u32) {
        self.tfo_data_loss = self.tfo_data_loss.saturating_add(1);
        let shift = (self.tfo_data_loss as u32).min(6);
        self.tfo_backoff_until = now_sec.saturating_add(60u32 << shift);
    }

    pub fn do_tfo(&self, now_sec: u32) -> bool {
        now_sec >= self.tfo_backoff_until && self.tfo_cookie_len > 0
    }

    pub fn record_ecn_synrst(&mut self, now_sec: u32) {
        self.ecn_synrst = self.ecn_synrst.saturating_add(1);
        if self.ecn_synrst >= 2 {
            self.ecn_backoff_until = now_sec.saturating_add(3600);
        }
    }

    pub fn do_ecn(&self, now_sec: u32) -> bool {
        now_sec >= self.ecn_backoff_until
    }
}
