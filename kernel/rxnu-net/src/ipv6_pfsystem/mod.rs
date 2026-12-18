#![forbid(unsafe_code)]

//! Stage M44 (`v7.4.0`) & Phase LVIII (`M286b`) — Darwin `PF_SYSTEM` (`SYSPROTO_CONTROL` / `SYSPROTO_EVENT`),
//! Dual-Stack IPv6 (`AF_INET6 = 30`, `SockAddrIn6`, `[::1]` Loopback TCP/UDP, EUI-64 `fe80::`, RFC 4443 `ICMPv6` Echo),
//! & `net.inet.{tcp,udp,raw}.pcblist_n` Binary `sysctl` Encoder (`#pragma pack(4)` `XSO_*` Chunks).

mod stack_ops;

use super::*;
use crate::socket_entry::SocketProtoKind;

/// 28-byte Darwin `struct sockaddr_in6` (`xnu/bsd/netinet6/in6.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockAddrIn6 {
    pub port: u16,
    pub flowinfo: u32,
    pub addr: [u8; 16],
    pub scope_id: u32,
}

impl SockAddrIn6 {
    pub const SIZE: usize = 28;
    pub const LOOPBACK_ADDR: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    pub const UNSPEC_ADDR: [u8; 16] = [0; 16];

    pub fn loopback(port: u16) -> Self {
        Self {
            port,
            flowinfo: 0,
            addr: Self::LOOPBACK_ADDR,
            scope_id: 0,
        }
    }

    /// Derives an RFC 4291 Modified EUI-64 link-local IPv6 address (`fe80::...`).
    /// When `kame_embed_scope` is `true`, embeds `if_index` into `addr[2..4]` per XNU `in6_embedscope`
    /// so Darwin `getifaddrs` / `/sbin/ifconfig` / `/usr/sbin/netstat` recover `%lo0` / `%en0` `scopeid`!
    pub fn link_local_eui64(mac: [u8; 6], if_index: u16, kame_embed_scope: bool) -> [u8; 16] {
        let hi = if kame_embed_scope {
            if_index.to_be_bytes()
        } else {
            [0, 0]
        };
        [
            0xFE,
            0x80,
            hi[0],
            hi[1],
            0,
            0,
            0,
            0,
            mac[0] ^ 0x02,
            mac[1],
            mac[2],
            0xFF,
            0xFE,
            mac[3],
            mac[4],
            mac[5],
        ]
    }

    pub fn link_local_lo0(kame_embed_scope: bool) -> [u8; 16] {
        let hi = if kame_embed_scope { [0, 1] } else { [0, 0] };
        [0xFE, 0x80, hi[0], hi[1], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    }

    pub fn prefix_mask(prefix_bits: u8) -> [u8; 16] {
        let mut mask = [0u8; 16];
        let full = (prefix_bits / 8).min(16) as usize;
        for b in &mut mask[..full] {
            *b = 0xFF;
        }
        let rem = prefix_bits % 8;
        if full < 16 && rem > 0 {
            mask[full] = 0xFFu8 << (8 - rem);
        }
        mask
    }

    pub fn strip_kame_scope(mut addr: [u8; 16]) -> ([u8; 16], u32) {
        if addr[0] == 0xFE && (addr[1] & 0xC0) == 0x80 {
            let embedded = u16::from_be_bytes([addr[2], addr[3]]) as u32;
            addr[2] = 0;
            addr[3] = 0;
            (addr, embedded)
        } else {
            (addr, 0)
        }
    }

    pub fn encode_darwin(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0] = Self::SIZE as u8;
        b[1] = AF_INET6;
        b[2..4].copy_from_slice(&self.port.to_be_bytes());
        b[4..8].copy_from_slice(&self.flowinfo.to_be_bytes());
        b[8..24].copy_from_slice(&self.addr);
        b[24..28].copy_from_slice(&self.scope_id.to_le_bytes());
        b
    }

    pub fn decode_darwin(raw: &[u8]) -> Result<Self, NetError> {
        if raw.len() < Self::SIZE {
            return Err(NetError::BadPacket);
        }
        let fam = if raw[1] != 0 { raw[1] } else { raw[0] };
        if fam != AF_INET6 {
            return Err(NetError::BadFamily);
        }
        let port = u16::from_be_bytes([raw[2], raw[3]]);
        let flowinfo = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&raw[8..24]);
        let mut scope_id = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
        let (clean_addr, embedded) = Self::strip_kame_scope(addr);
        if scope_id == 0 && embedded != 0 {
            scope_id = embedded;
        }
        Ok(Self {
            port,
            flowinfo,
            addr: clean_addr,
            scope_id,
        })
    }
}

/// Resolves Apple builtin `PF_SYSTEM` (`SYSPROTO_CONTROL`) kernel control names (`CTLIOCGINFO`)
/// to deterministic non-zero `ctl_id` identifiers (`xnu/bsd/kern/kern_control.c`).
pub fn resolve_darwin_kern_control_id(name: &str) -> u32 {
    match name {
        "com.apple.net.necp_control" => 1,
        "com.apple.net.netagent" => 2,
        "com.apple.net.utun_control" => 3,
        "com.apple.network.statistics" => 4,
        "com.apple.network.advisory" => 5,
        "com.apple.flow-divert" => 6,
        "com.apple.content-filter" => 7,
        "com.apple.net.ipsec_control" => 8,
        _ => {
            let mut h = 0x811C_9DC5u32;
            for &b in name.as_bytes() {
                h ^= b as u32;
                h = h.wrapping_mul(0x0100_0193);
            }
            (h & 0x0000_FFFF).max(16)
        }
    }
}

/// Computes the RFC 4443 16-bit one's-complement ICMPv6 checksum over the 40-byte IPv6 pseudo-header
/// (`src_v6` + `dst_v6` + `u32 upper_len` + `[0, 0, 0, 58]`) plus `icmp6_pkt` (zeroing bytes `2..4`).
pub fn compute_icmpv6_checksum(src: [u8; 16], dst: [u8; 16], icmp6_pkt: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    let plen = (icmp6_pkt.len() as u32).to_be_bytes();
    sum += u16::from_be_bytes([plen[0], plen[1]]) as u32;
    sum += u16::from_be_bytes([plen[2], plen[3]]) as u32;
    sum += IPPROTO_ICMPV6 as u32;

    let mut i = 0usize;
    while i + 1 < icmp6_pkt.len() {
        if i != 2 {
            sum += u16::from_be_bytes([icmp6_pkt[i], icmp6_pkt[i + 1]]) as u32;
        }
        i += 2;
    }
    if i < icmp6_pkt.len() {
        sum += u16::from_be_bytes([icmp6_pkt[i], 0]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xFFFF } else { res }
}

/// Builds Darwin 4-byte-aligned ancillary control data (`__DARWIN_ALIGN32(sizeof(cmsghdr)) == 12`)
/// carrying both RFC 3542 (`IPV6_HOPLIMIT = 47`, `IPV6_PKTINFO = 46`) and RFC 2292 (`20`, `19`)
/// control messages for `IPPROTO_ICMPV6` / `AF_INET6` `recvmsg()` (`network_cmds/ping6.tproj/ping6.c`).
pub fn encode_darwin_ipv6_pktinfo_hoplimit_cmsgs(dst_addr: [u8; 16], if_index: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    let hop_limit: i32 = 64;
    for &(hop_type, pkt_type) in &[
        (IPV6_3542HOPLIMIT, IPV6_3542PKTINFO),
        (IPV6_2292HOPLIMIT, IPV6_2292PKTINFO),
    ] {
        // `IPV6_HOPLIMIT`: `cmsghdr (12B) + int (4B) = 16B`
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&IPPROTO_IPV6.to_le_bytes());
        out.extend_from_slice(&hop_type.to_le_bytes());
        out.extend_from_slice(&hop_limit.to_le_bytes());

        // `IPV6_PKTINFO`: `cmsghdr (12B) + in6_pktinfo (16B addr + 4B ifindex = 20B) = 32B`
        out.extend_from_slice(&32u32.to_le_bytes());
        out.extend_from_slice(&IPPROTO_IPV6.to_le_bytes());
        out.extend_from_slice(&pkt_type.to_le_bytes());
        out.extend_from_slice(&dst_addr);
        out.extend_from_slice(&if_index.to_le_bytes());
    }
    out
}

fn tcp_state_to_darwin_tcps(st: TcpState) -> i32 {
    match st {
        TcpState::Closed => TCPS_CLOSED,
        TcpState::Listen => TCPS_LISTEN,
        TcpState::SynSent => TCPS_SYN_SENT,
        TcpState::SynReceived => TCPS_SYN_RECEIVED,
        TcpState::Established => TCPS_ESTABLISHED,
        TcpState::CloseWait => TCPS_CLOSE_WAIT,
        TcpState::FinWait1 => TCPS_FIN_WAIT_1,
    }
}

impl NetStack {
    /// Encodes `net.inet.{tcp,udp,raw}.pcblist_n` (`xnu/bsd/netinet/in_pcb.c` `get_pcblist_n`)
    /// in exact `#pragma pack(4)` + `ROUNDUP64` tagged `XSO_*` format for `/usr/sbin/netstat`!
    pub fn encode_pcblist_n(&self, target_proto: u8) -> Vec<u8> {
        let g = self.inner.lock();
        let is_tcp = target_proto == IPPROTO_TCP;
        let matching: Vec<(&u32, &SocketEntry)> = g
            .sockets
            .iter()
            .filter(|(_, s)| {
                (s.domain == AF_INET || s.domain == AF_INET6)
                    && match target_proto {
                        IPPROTO_TCP => {
                            s.proto_kind == SocketProtoKind::TcpOrUdp && s.sock_type == SOCK_STREAM
                        }
                        IPPROTO_UDP => {
                            s.proto_kind == SocketProtoKind::TcpOrUdp && s.sock_type == SOCK_DGRAM
                        }
                        _ => s.proto_kind == SocketProtoKind::Icmp,
                    }
            })
            .collect();

        let count = matching.len() as u32;
        let gen: u64 = (count as u64) + 1;
        let mut out = Vec::with_capacity(64 + matching.len() * 624);

        // Leading 24-byte `struct xinpgen`
        let mut xig = [0u8; 24];
        xig[0..4].copy_from_slice(&24u32.to_le_bytes());
        xig[4..8].copy_from_slice(&count.to_le_bytes());
        xig[8..16].copy_from_slice(&gen.to_le_bytes());
        xig[16..24].copy_from_slice(&gen.to_le_bytes());
        out.extend_from_slice(&xig);

        for (&sid, s) in &matching {
            let handle = 0xFFFF_8000_1000_0000u64 | ((sid as u64) << 8);
            // 1. `xsocket_n` (`104` bytes, `XSO_SOCKET = 0x001`)
            let mut xso = [0u8; 104];
            xso[0..4].copy_from_slice(&104u32.to_le_bytes());
            xso[4..8].copy_from_slice(&XSO_SOCKET.to_le_bytes());
            xso[8..16].copy_from_slice(&handle.to_le_bytes());
            xso[16..18].copy_from_slice(&(s.sock_type as i16).to_le_bytes());
            let so_state: i16 = if s.remote.is_some() { 0x0002 } else { 0 };
            xso[26..28].copy_from_slice(&so_state.to_le_bytes());
            xso[28..36].copy_from_slice(&(handle + 0x40).to_le_bytes());
            xso[36..40].copy_from_slice(&(target_proto as i32).to_le_bytes());
            xso[40..44].copy_from_slice(&(s.domain as i32).to_le_bytes());
            let qlim: i16 = if s.tcp_state == TcpState::Listen { 128 } else { 0 };
            xso[48..50].copy_from_slice(&qlim.to_le_bytes());
            xso[68..72].copy_from_slice(&(s.owner_pid as i32).to_le_bytes());
            xso[76..84].copy_from_slice(&1u64.to_le_bytes());
            out.extend_from_slice(&xso);

            // 2. `xsockbuf_n` (`32` bytes, `XSO_RCVBUF = 0x002`)
            let mut rcv = [0u8; 32];
            rcv[0..4].copy_from_slice(&32u32.to_le_bytes());
            rcv[4..8].copy_from_slice(&XSO_RCVBUF.to_le_bytes());
            rcv[8..12].copy_from_slice(&(s.rx_stream.len() as u32).to_le_bytes());
            rcv[12..16].copy_from_slice(&65536u32.to_le_bytes());
            out.extend_from_slice(&rcv);

            // 3. `xsockbuf_n` (`32` bytes, `XSO_SNDBUF = 0x004`)
            let mut snd = [0u8; 32];
            snd[0..4].copy_from_slice(&32u32.to_le_bytes());
            snd[4..8].copy_from_slice(&XSO_SNDBUF.to_le_bytes());
            snd[12..16].copy_from_slice(&65536u32.to_le_bytes());
            out.extend_from_slice(&snd);

            // 4. `xsockstat_n` (`136` bytes, `XSO_STATS = 0x008`)
            let mut xst = [0u8; 136];
            xst[0..4].copy_from_slice(&136u32.to_le_bytes());
            xst[4..8].copy_from_slice(&XSO_STATS.to_le_bytes());
            out.extend_from_slice(&xst);

            // 5. `xinpcb_n` (`104` bytes, `XSO_INPCB = 0x010`)
            let mut inp = [0u8; 104];
            inp[0..4].copy_from_slice(&104u32.to_le_bytes());
            inp[4..8].copy_from_slice(&XSO_INPCB.to_le_bytes());
            inp[8..16].copy_from_slice(&(handle + 0x40).to_le_bytes());
            let lport = s
                .local_v6
                .map(|v| v.port)
                .or_else(|| s.local.map(|v| v.port))
                .unwrap_or(0);
            let fport = s
                .remote_v6
                .map(|v| v.port)
                .or_else(|| s.remote.map(|v| v.port))
                .unwrap_or(0);
            inp[16..18].copy_from_slice(&fport.to_be_bytes());
            inp[18..20].copy_from_slice(&lport.to_be_bytes());
            inp[20..28].copy_from_slice(&(handle + 0x80).to_le_bytes());
            inp[28..36].copy_from_slice(&1u64.to_le_bytes()); // inp_gencnt = 1 <= xig_gen
            inp[45] = 64; // inp_ip_ttl
            inp[46] = target_proto;
            if s.domain == AF_INET6 {
                inp[44] = INP_IPV6;
                let fa6 = s.remote_v6.map(|v| v.addr).unwrap_or([0; 16]);
                let la6 = s.local_v6.map(|v| v.addr).unwrap_or([0; 16]);
                inp[48..64].copy_from_slice(&fa6);
                inp[64..80].copy_from_slice(&la6);
            } else {
                inp[44] = INP_IPV4;
                let fa4 = s.remote.map(|v| v.ip).unwrap_or([0; 4]);
                let la4 = s.local.map(|v| v.ip).unwrap_or([0; 4]);
                inp[60..64].copy_from_slice(&fa4);
                inp[76..80].copy_from_slice(&la4);
            }
            out.extend_from_slice(&inp);

            // 6. `xtcpcb_n` (`204` bytes padded to `ROUNDUP64(204) = 208`, `XSO_TCPCB = 0x020`)
            if is_tcp {
                let mut xtp = [0u8; 208];
                xtp[0..4].copy_from_slice(&204u32.to_le_bytes());
                xtp[4..8].copy_from_slice(&XSO_TCPCB.to_le_bytes());
                let tst = tcp_state_to_darwin_tcps(s.tcp_state);
                xtp[36..40].copy_from_slice(&tst.to_le_bytes());
                xtp[84..88].copy_from_slice(&(s.rcv_wnd as u32).to_le_bytes());
                xtp[92..96].copy_from_slice(&(s.snd_wnd as u32).to_le_bytes());
                xtp[96..100].copy_from_slice(&s.cwnd.to_le_bytes());
                xtp[100..104].copy_from_slice(&s.ssthresh.to_le_bytes());
                out.extend_from_slice(&xtp);
            }
        }

        // Trailing 24-byte `xinpgen` terminator
        out.extend_from_slice(&xig);
        out
    }
}
