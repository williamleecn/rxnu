#![forbid(unsafe_code)]

//! 40-byte `/dev/tcpao` `TCPAO_IOC_VERIFY_SEGMENT` (`0xC028_4102`) wire codec (`TcpAoSegmentVerifyWire`).

use super::TCPAO_VERIFY_WIRE_LEN;

/// 40-byte `/dev/tcpao` `TCPAO_IOC_VERIFY_SEGMENT` (`0xC028_4102`) wire payload:
/// - `[0..4]`   `conn_id: u32`            (protected TCP connection identifier)
/// - `[4..8]`   `tcp_seq: u32`            (segment 32-bit TCP `SEG.SEQ`)
/// - `[8..12]`  `ts_val: u32`             (RFC 7323 TCP Timestamps option `TSval`)
/// - `[12]`     `key_id: u8`              (RFC 5925 `TCP-AO` option `KeyID`)
/// - `[13]`     `seg_flags: u8`           (TCP header control flags, e.g., `TCP_FLAG_RST = 0x04`)
/// - `[14..16]` `reserved: u16`           (reserved alignment padding)
/// - `[16..24]` `mac64: u64`              (inbound 64-bit `TCP-AO` authentication tag)
/// - `[24..28]` `rcv_nxt: u32`            (receiver expected next sequence number `RCV.NXT`)
/// - `[28..32]` `out_accepted: u32`       (`1` if segment passed MAC + PAWS + RST guards, else `0`)
/// - `[32..36]` `out_mac_drops: u32`      (cumulative `TCP-AO` MAC / `KeyID` verification drops)
/// - `[36..40]` `out_paws_rst_drops: u32` (cumulative RFC 7323 `PAWS` & RFC 5961 blind `RST` drops)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpAoSegmentVerifyWire {
    pub conn_id: u32,
    pub tcp_seq: u32,
    pub ts_val: u32,
    pub key_id: u8,
    pub seg_flags: u8,
    pub reserved: u16,
    pub mac64: u64,
    pub rcv_nxt: u32,
    pub out_accepted: u32,
    pub out_mac_drops: u32,
    pub out_paws_rst_drops: u32,
}

const _: () = assert!(core::mem::size_of::<TcpAoSegmentVerifyWire>() == TCPAO_VERIFY_WIRE_LEN);

impl TcpAoSegmentVerifyWire {
    /// Serialized wire size of `TcpAoSegmentVerifyWire` (`40` bytes).
    pub const SIZE: usize = TCPAO_VERIFY_WIRE_LEN;

    /// Returns a zero-initialized `TcpAoSegmentVerifyWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            conn_id: 0,
            tcp_seq: 0,
            ts_val: 0,
            key_id: 0,
            seg_flags: 0,
            reserved: 0,
            mac64: 0,
            rcv_nxt: 0,
            out_accepted: 0,
            out_mac_drops: 0,
            out_paws_rst_drops: 0,
        }
    }

    /// Constructs a `TCPAO_IOC_VERIFY_SEGMENT` request with zeroed output fields.
    #[inline]
    pub const fn new_verify(
        conn_id: u32,
        tcp_seq: u32,
        ts_val: u32,
        key_id: u8,
        seg_flags: u8,
        mac64: u64,
        rcv_nxt: u32,
    ) -> Self {
        Self {
            conn_id,
            tcp_seq,
            ts_val,
            key_id,
            seg_flags,
            mac64,
            rcv_nxt,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 40-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; TCPAO_VERIFY_WIRE_LEN] {
        let mut out = [0u8; TCPAO_VERIFY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.conn_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.tcp_seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.ts_val.to_le_bytes());
        out[12] = self.key_id;
        out[13] = self.seg_flags;
        out[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        out[16..24].copy_from_slice(&self.mac64.to_le_bytes());
        out[24..28].copy_from_slice(&self.rcv_nxt.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_accepted.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_mac_drops.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_paws_rst_drops.to_le_bytes());
        out
    }

    /// Writes `self` in little-endian format into the leading `40` bytes of `dst`.
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[..TCPAO_VERIFY_WIRE_LEN].copy_from_slice(&self.encode());
    }

    /// Decodes a 40-byte little-endian `TcpAoSegmentVerifyWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCPAO_VERIFY_WIRE_LEN {
            return None;
        }
        Some(Self {
            conn_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            tcp_seq: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ts_val: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            key_id: raw[12],
            seg_flags: raw[13],
            reserved: u16::from_le_bytes([raw[14], raw[15]]),
            mac64: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            rcv_nxt: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_accepted: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_mac_drops: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_paws_rst_drops: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}

// --- Wave 28 Track 7 (Phase 174): Apple XNU xnu-12377.121.6 tcp.h / tcp_var.h / in_pcb.h ---

// `tcp_connection_info.tcpi_flags` (`xnu/bsd/netinet/tcp.h`).
pub const TCPCI_FLAG_LOSSRECOVERY: u32 = 0x0000_0001;
pub const TCPCI_FLAG_REORDERING_DETECTED: u32 = 0x0000_0002;

// `struct tcpcb.t_flags` (`xnu/bsd/netinet/tcp_var.h`, lines 431-461).
pub const TF_ACKNOW: u32 = 0x0000_0001;
pub const TF_DELACK: u32 = 0x0000_0002;
pub const TF_NODELAY: u32 = 0x0000_0004;
pub const TF_NOOPT: u32 = 0x0000_0008;
pub const TF_SENTFIN: u32 = 0x0000_0010;
pub const TF_REQ_SCALE: u32 = 0x0000_0020;
pub const TF_RCVD_SCALE: u32 = 0x0000_0040;
pub const TF_REQ_TSTMP: u32 = 0x0000_0080;
pub const TF_RCVD_TSTMP: u32 = 0x0000_0100;
pub const TF_SACK_PERMIT: u32 = 0x0000_0200;
pub const TF_NEEDSYN: u32 = 0x0000_0400;
pub const TF_NEEDFIN: u32 = 0x0000_0800;
pub const TF_NOPUSH: u32 = 0x0000_1000;
pub const TF_MORETOCOME: u32 = 0x0001_0000;
pub const TF_LOCAL: u32 = 0x0002_0000;
pub const TF_RXWIN0SENT: u32 = 0x0004_0000;
pub const TF_SLOWLINK: u32 = 0x0008_0000;
pub const TF_LASTIDLE: u32 = 0x0010_0000;
pub const TF_FASTRECOVERY: u32 = 0x0020_0000;
pub const TF_WASFRECOVERY: u32 = 0x0040_0000;
pub const TF_SIGNATURE: u32 = 0x0080_0000;
pub const TF_MAXSEGSNT: u32 = 0x0100_0000;
pub const TF_PMTUD: u32 = 0x0400_0000;
pub const TF_CLOSING: u32 = 0x0800_0000;
pub const TF_TSO: u32 = 0x1000_0000;
pub const TF_BLACKHOLE: u32 = 0x2000_0000;
pub const TF_TIMER_ONLIST: u32 = 0x4000_0000;

// `struct tcpcb.t_flagsext` (`xnu/bsd/netinet/tcp_var.h`, lines 671-700).
pub const TF_RXTFINDROP: u32 = 0x0000_0001;
pub const TF_SACK_ENABLE: u32 = 0x0000_0020;
pub const TF_QUICKACK: u32 = 0x0000_0200;
pub const TF_SYN_COOKIE_ENABLED: u32 = 0x0000_0400;
pub const TF_NOTIMEWAIT: u32 = 0x0000_0800;
pub const TF_SENT_TLPROBE: u32 = 0x0000_1000;
pub const TF_PKTS_REORDERED: u32 = 0x0000_2000;
pub const TF_DELAY_RECOVERY: u32 = 0x0000_4000;
pub const TF_FORCE: u32 = 0x0000_8000;
pub const TF_RESCUE_RXT: u32 = 0x0008_0000;
pub const TF_CWND_NONVALIDATED: u32 = 0x0010_0000;
pub const TF_IF_PROBING: u32 = 0x0020_0000;
pub const TF_FASTOPEN: u32 = 0x0040_0000;
pub const TF_REASS_INPROG: u32 = 0x0080_0000;
pub const TF_FASTOPEN_FORCE_ENABLE: u32 = 0x0100_0000;
pub const TF_L4S_ENABLED: u32 = 0x0800_0000;
pub const TF_L4S_DISABLED: u32 = 0x1000_0000;
pub const TF_RACK_ENABLED: u32 = 0x2000_0000;
pub const TF_TLP_IS_RETRANS: u32 = 0x4000_0000;

// `struct tcpcb.t_ecn_flags` (`xnu/bsd/netinet/tcp_var.h`, lines 567-596).
pub const TE_SETUPSENT: u32 = 0x0000_0001;
pub const TE_SETUPRECEIVED: u32 = 0x0000_0002;
pub const TE_SENDIPECT: u32 = 0x0000_0004;
pub const TE_SENDCWR: u32 = 0x0000_0008;
pub const TE_SENDECE: u32 = 0x0000_0010;
pub const TE_INRECOVERY: u32 = 0x0000_0020;
pub const TE_RECV_ECN_CE: u32 = 0x0000_0040;
pub const TE_RECV_ECN_ECE: u32 = 0x0000_0080;
pub const TE_ECN_MODE_ENABLE: u32 = 0x0000_0400;
pub const TE_ECN_MODE_DISABLE: u32 = 0x0000_0800;
pub const TE_ENABLE_ECN: u32 = 0x0000_1000;
pub const TE_ECN_ON: u32 = TE_SETUPSENT | TE_SETUPRECEIVED;
pub const TE_ACE_SETUPSENT: u32 = 0x0010_0000;
pub const TE_ACE_SETUPRECEIVED: u32 = 0x0020_0000;
pub const TE_ACC_ECN_ON: u32 = TE_ACE_SETUPSENT | TE_ACE_SETUPRECEIVED;

// `struct inpcb.inp_vflag` (`xnu/bsd/netinet/in_pcb.h`, lines 584-586).
pub const INP_IPV4: u8 = 0x01;
pub const INP_IPV6: u8 = 0x02;
pub const INP_V4MAPPEDV6: u8 = 0x04;

// `struct inpcb.inp_flags` (`xnu/bsd/netinet/in_pcb.h`, lines 789-834).
pub const INP_RECVOPTS: u32 = 0x0000_0001;
pub const INP_RECVRETOPTS: u32 = 0x0000_0002;
pub const INP_RECVDSTADDR: u32 = 0x0000_0004;
pub const INP_HDRINCL: u32 = 0x0000_0008;
pub const INP_HIGHPORT: u32 = 0x0000_0010;
pub const INP_LOWPORT: u32 = 0x0000_0020;
pub const INP_ANONPORT: u32 = 0x0000_0040;
pub const INP_RECVIF: u32 = 0x0000_0080;
pub const INP_MTUDISC: u32 = 0x0000_0100;
pub const INP_STRIPHDR: u32 = 0x0000_0200;
pub const INP_RECV_ANYIF: u32 = 0x0000_0400;
pub const INP_INADDR_ANY: u32 = 0x0000_0800;
pub const INP_IN6ADDR_ANY: u32 = INP_INADDR_ANY;
pub const INP_RECVTTL: u32 = 0x0000_1000;
pub const INP_UDP_NOCKSUM: u32 = 0x0000_2000;
pub const INP_BOUND_IF: u32 = 0x0000_4000;
pub const IN6P_IPV6_V6ONLY: u32 = 0x0000_8000;
pub const IN6P_PKTINFO: u32 = 0x0001_0000;
pub const IN6P_HOPLIMIT: u32 = 0x0002_0000;
pub const IN6P_HOPOPTS: u32 = 0x0004_0000;
pub const IN6P_DSTOPTS: u32 = 0x0008_0000;
pub const IN6P_RTHDR: u32 = 0x0010_0000;
pub const IN6P_RTHDRDSTOPTS: u32 = 0x0020_0000;
pub const IN6P_TCLASS: u32 = 0x0040_0000;
pub const INP_RECVTOS: u32 = IN6P_TCLASS;
pub const IN6P_AUTOFLOWLABEL: u32 = 0x0080_0000;
pub const IN6P_BINDV6ONLY: u32 = 0x0100_0000;
pub const IN6P_RFC2292: u32 = 0x0200_0000;
pub const IN6P_MTU: u32 = 0x0400_0000;
pub const INP_PKTINFO: u32 = 0x0800_0000;
pub const INP_FLOW_SUSPENDED: u32 = 0x1000_0000;
pub const INP_NO_IFT_CELLULAR: u32 = 0x2000_0000;
pub const INP_FLOW_CONTROLLED: u32 = 0x4000_0000;
pub const INP_FC_FEEDBACK: u32 = 0x8000_0000;
