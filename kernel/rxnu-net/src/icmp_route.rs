//! Stage M37 (`v6.2.0`) & Stage M44 (`v7.4.0`) — Darwin `IPPROTO_ICMP` / `IPPROTO_ICMPV6`,
//! `AF_ROUTE` (`PF_ROUTE`), `AF_SYSTEM` (`PF_SYSTEM`), and Dual-Stack IPv4/IPv6
//! `sysctl([CTL_NET, PF_ROUTE, 0, af, NET_RT_*])` Binary Wire Codecs
//! (`xnu/bsd/net/if.h`, `xnu/bsd/net/if_var.h`, `xnu/bsd/net/route.h`, `xnu/bsd/netinet6/in6.h`).

use super::*;
use crate::consts_route::*;
use crate::socket_entry::SocketProtoKind;

#[derive(Debug, Clone, Copy)]
pub struct NetIfSnapshot {
    pub local_mac: [u8; 6],
    pub local_ip: [u8; 4],
    pub subnet_mask: [u8; 4],
    pub broadcast_ip: [u8; 4],
    pub gateway_ip: [u8; 4],
    pub packets_routed: u64,
}

#[inline]
fn encode_sockaddr_in_raw(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = 16;
    b[1] = AF_INET;
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip);
    b
}

#[inline]
fn encode_sockaddr_in6_raw(addr: [u8; 16], scope_id: u32) -> [u8; 28] {
    SockAddrIn6 {
        port: 0,
        flowinfo: 0,
        addr,
        scope_id,
    }
    .encode_darwin()
}

/// Encodes a 20-byte 4-byte-aligned Darwin `struct sockaddr_dl` (`bsd/net/if_dl.h`).
pub fn encode_sockaddr_dl(if_index: u16, if_type: u8, name: &[u8], mac: &[u8]) -> [u8; 20] {
    let mut b = [0u8; 20];
    let nlen = name.len().min(6);
    let alen = mac.len().min(6);
    b[0] = 20;
    b[1] = AF_LINK;
    b[2..4].copy_from_slice(&if_index.to_le_bytes());
    b[4] = if_type;
    b[5] = nlen as u8;
    b[6] = alen as u8;
    b[7] = 0;
    b[8..8 + nlen].copy_from_slice(&name[..nlen]);
    b[8 + nlen..8 + nlen + alen].copy_from_slice(&mac[..alen]);
    b
}

/// Builds a 20-byte IPv4 header + ICMP payload buffer as delivered by Darwin `rip_inp_input` to
/// `SOCK_RAW` / `SOCK_DGRAM` `IPPROTO_ICMP` sockets (`network_cmds/ping.tproj/ping.c` `pr_pack`).
pub(crate) fn wrap_ipv4_plus_icmp_for_user(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    icmp_bytes: &[u8],
) -> Vec<u8> {
    let total_len = (20 + icmp_bytes.len()).min(65535) as u16;
    let mut pkt = Vec::with_capacity(20 + icmp_bytes.len());
    let mut hdr = [0u8; 20];
    hdr[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    hdr[1] = 0;
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[4..6].copy_from_slice(&1u16.to_be_bytes());
    hdr[6..8].copy_from_slice(&0u16.to_be_bytes());
    hdr[8] = 64; // TTL = 64
    hdr[9] = IPPROTO_ICMP;
    hdr[12..16].copy_from_slice(&src_ip);
    hdr[16..20].copy_from_slice(&dst_ip);
    let csum = internet_checksum(&hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(&hdr);
    pkt.extend_from_slice(icmp_bytes);
    pkt
}

#[allow(clippy::too_many_arguments)]
fn encode_if_msghdr_common(
    use_v2: bool,
    if_index: u16,
    flags: i32,
    if_type: u8,
    addrlen: u8,
    hdrlen: u8,
    mtu: u32,
    baudrate: u64,
    pkts: u64,
    sdl: &[u8; 20],
) -> Vec<u8> {
    if use_v2 {
        // `sizeof(struct if_msghdr2)` under `#pragma pack(4)` on Darwin LP64 = 32 + 128 (`sizeof(if_data64)`) = 160B + 20B `sockaddr_dl` = 180B
        let msglen: u16 = 160 + (sdl.len() as u16);
        let mut m = vec![0u8; msglen as usize];
        m[0..2].copy_from_slice(&msglen.to_le_bytes());
        m[2] = RTM_VERSION;
        m[3] = RTM_IFINFO2;
        m[4..8].copy_from_slice(&RTA_IFP.to_le_bytes());
        m[8..12].copy_from_slice(&flags.to_le_bytes());
        m[12..14].copy_from_slice(&if_index.to_le_bytes());
        m[20..24].copy_from_slice(&128i32.to_le_bytes()); // ifm_snd_maxlen
        // `ifm_data` (`struct if_data64`, 128B) starts at offset 32:
        m[32] = if_type;
        m[35] = addrlen;
        m[36] = hdrlen;
        m[40..44].copy_from_slice(&mtu.to_le_bytes());
        m[48..56].copy_from_slice(&baudrate.to_le_bytes());
        m[56..64].copy_from_slice(&pkts.to_le_bytes()); // ifi_ipackets
        m[72..80].copy_from_slice(&pkts.to_le_bytes()); // ifi_opackets
        m[96..104].copy_from_slice(&(pkts * 128).to_le_bytes()); // ifi_ibytes
        m[104..112].copy_from_slice(&(pkts * 128).to_le_bytes()); // ifi_obytes
        m[160..180].copy_from_slice(sdl);
        m
    } else {
        // `sizeof(struct if_msghdr)` under `#pragma pack(4)` on Darwin LP64 = 16 + 96 (`sizeof(if_data)`) = 112B + 20B `sockaddr_dl` = 132B
        let msglen: u16 = 112 + (sdl.len() as u16);
        let mut m = vec![0u8; msglen as usize];
        m[0..2].copy_from_slice(&msglen.to_le_bytes());
        m[2] = RTM_VERSION;
        m[3] = RTM_IFINFO;
        m[4..8].copy_from_slice(&RTA_IFP.to_le_bytes());
        m[8..12].copy_from_slice(&flags.to_le_bytes());
        m[12..14].copy_from_slice(&if_index.to_le_bytes());
        // `ifm_data` (`struct if_data`, 96B) starts at offset 16:
        m[16] = if_type;
        m[19] = addrlen;
        m[20] = hdrlen;
        m[24..28].copy_from_slice(&mtu.to_le_bytes());
        m[32..36].copy_from_slice(&(baudrate.min(u32::MAX as u64) as u32).to_le_bytes());
        let p32 = pkts.min(u32::MAX as u64) as u32;
        m[36..40].copy_from_slice(&p32.to_le_bytes());
        m[44..48].copy_from_slice(&p32.to_le_bytes());
        m[112..132].copy_from_slice(sdl);
        m
    }
}

fn encode_ifa_newaddr(
    if_index: u16,
    flags: i32,
    addr: [u8; 4],
    netmask: [u8; 4],
    brd_or_dst: [u8; 4],
) -> Vec<u8> {
    // `sizeof(struct ifa_msghdr)` = 20B + 3 * `sizeof(sockaddr_in)` (48B) = 68B
    // Canonical XNU `RTAX_*` order: `RTA_NETMASK (0x04)`, `RTA_IFA (0x20)`, `RTA_BRD (0x80)`!
    let msglen: u16 = 20 + 48;
    let addrs = RTA_NETMASK | RTA_IFA | RTA_BRD;
    let mut m = vec![0u8; msglen as usize];
    m[0..2].copy_from_slice(&msglen.to_le_bytes());
    m[2] = RTM_VERSION;
    m[3] = RTM_NEWADDR;
    m[4..8].copy_from_slice(&addrs.to_le_bytes());
    m[8..12].copy_from_slice(&flags.to_le_bytes());
    m[12..14].copy_from_slice(&if_index.to_le_bytes());
    m[20..36].copy_from_slice(&encode_sockaddr_in_raw(netmask, 0));
    m[36..52].copy_from_slice(&encode_sockaddr_in_raw(addr, 0));
    m[52..68].copy_from_slice(&encode_sockaddr_in_raw(brd_or_dst, 0));
    m
}

fn encode_ifa_newaddr_v6(
    if_index: u16,
    flags: i32,
    addr6: [u8; 16],
    prefix_bits: u8,
) -> Vec<u8> {
    // `sizeof(struct ifa_msghdr)` = 20B + 2 * `ROUNDUP(sizeof(sockaddr_in6))` (`2 * 28 = 56B`) = 76B
    // Canonical XNU `RTAX_*` order: `RTA_NETMASK (0x04)` then `RTA_IFA (0x20)`!
    let msglen: u16 = 20 + 56;
    let addrs = RTA_NETMASK | RTA_IFA;
    let mask6 = SockAddrIn6::prefix_mask(prefix_bits);
    let mut m = vec![0u8; msglen as usize];
    m[0..2].copy_from_slice(&msglen.to_le_bytes());
    m[2] = RTM_VERSION;
    m[3] = RTM_NEWADDR;
    m[4..8].copy_from_slice(&addrs.to_le_bytes());
    m[8..12].copy_from_slice(&flags.to_le_bytes());
    m[12..14].copy_from_slice(&if_index.to_le_bytes());
    m[20..48].copy_from_slice(&encode_sockaddr_in6_raw(mask6, 0));
    m[48..76].copy_from_slice(&encode_sockaddr_in6_raw(addr6, 0));
    m
}

#[allow(clippy::too_many_arguments)]
fn encode_rt_msghdr_entry(
    use_v2: bool,
    rtm_type: u8,
    if_index: u16,
    rtm_flags: i32,
    pid: i32,
    seq: i32,
    mtu: u32,
    dst: [u8; 4],
    gw: [u8; 4],
    mask_opt: Option<[u8; 4]>,
) -> Vec<u8> {
    // `sizeof(struct rt_msghdr)` == `sizeof(struct rt_msghdr2)` == 36 + 56 = 92 bytes!
    let addrs = RTA_DST | RTA_GATEWAY | if mask_opt.is_some() { RTA_NETMASK } else { 0 };
    let extra = if mask_opt.is_some() { 48usize } else { 32usize };
    let msglen = (92 + extra) as u16;
    let mut m = vec![0u8; msglen as usize];
    m[0..2].copy_from_slice(&msglen.to_le_bytes());
    m[2] = RTM_VERSION;
    m[3] = rtm_type;
    m[4..6].copy_from_slice(&if_index.to_le_bytes());
    m[8..12].copy_from_slice(&rtm_flags.to_le_bytes());
    m[12..16].copy_from_slice(&addrs.to_le_bytes());
    if use_v2 {
        m[16..20].copy_from_slice(&1i32.to_le_bytes()); // rtm_refcnt = 1
    } else {
        m[16..20].copy_from_slice(&pid.to_le_bytes());
        m[20..24].copy_from_slice(&seq.to_le_bytes());
    }
    // `rtm_rmx.rmx_mtu` sits at `36 + 4 = 40`
    m[40..44].copy_from_slice(&mtu.to_le_bytes());
    m[92..108].copy_from_slice(&encode_sockaddr_in_raw(dst, 0));
    m[108..124].copy_from_slice(&encode_sockaddr_in_raw(gw, 0));
    if let Some(mask) = mask_opt {
        m[124..140].copy_from_slice(&encode_sockaddr_in_raw(mask, 0));
    }
    m
}

#[allow(clippy::too_many_arguments)]
fn encode_rt_msghdr_v6_entry(
    use_v2: bool,
    rtm_type: u8,
    if_index: u16,
    rtm_flags: i32,
    pid: i32,
    seq: i32,
    mtu: u32,
    dst6: [u8; 16],
    gw_bytes: &[u8],
    prefix_bits_opt: Option<u8>,
) -> Vec<u8> {
    let addrs = RTA_DST | RTA_GATEWAY | if prefix_bits_opt.is_some() { RTA_NETMASK } else { 0 };
    let extra = 28 + gw_bytes.len() + if prefix_bits_opt.is_some() { 28 } else { 0 };
    let msglen = (92 + extra) as u16;
    let mut m = vec![0u8; msglen as usize];
    m[0..2].copy_from_slice(&msglen.to_le_bytes());
    m[2] = RTM_VERSION;
    m[3] = rtm_type;
    m[4..6].copy_from_slice(&if_index.to_le_bytes());
    m[8..12].copy_from_slice(&rtm_flags.to_le_bytes());
    m[12..16].copy_from_slice(&addrs.to_le_bytes());
    if use_v2 {
        m[16..20].copy_from_slice(&1i32.to_le_bytes());
    } else {
        m[16..20].copy_from_slice(&pid.to_le_bytes());
        m[20..24].copy_from_slice(&seq.to_le_bytes());
    }
    m[40..44].copy_from_slice(&mtu.to_le_bytes());
    m[92..120].copy_from_slice(&encode_sockaddr_in6_raw(dst6, 0));
    let gw_end = 120 + gw_bytes.len();
    m[120..gw_end].copy_from_slice(gw_bytes);
    if let Some(bits) = prefix_bits_opt {
        let mask6 = SockAddrIn6::prefix_mask(bits);
        m[gw_end..gw_end + 28].copy_from_slice(&encode_sockaddr_in6_raw(mask6, 0));
    }
    m
}

impl NetStack {
    pub fn set_socket_owner_pid(&self, sid: u32, pid: u32) {
        if let Some(s) = self.inner.lock().sockets.get_mut(&sid) {
            s.owner_pid = pid;
        }
    }

    pub fn is_icmp_socket(&self, sid: u32) -> bool {
        self.inner
            .lock()
            .sockets
            .get(&sid)
            .map(|s| s.proto_kind == SocketProtoKind::Icmp)
            .unwrap_or(false)
    }

    pub fn interface_snapshot(&self) -> NetIfSnapshot {
        let g = self.inner.lock();
        let ip = g.local_ip;
        NetIfSnapshot {
            local_mac: g.local_mac,
            local_ip: ip,
            subnet_mask: [255, 255, 255, 0],
            broadcast_ip: [ip[0], ip[1], ip[2], 255],
            gateway_ip: g.gateway_ip,
            packets_routed: g.packets_routed,
        }
    }

    pub fn socket_with_proto(
        &self,
        domain: u8,
        sock_type: i32,
        protocol: i32,
    ) -> Result<u32, NetError> {
        let raw_type = sock_type & 0xFF;
        let (eff_type, proto_kind) = match domain {
            AF_ROUTE => (SOCK_DGRAM, SocketProtoKind::Route),
            AF_SYSTEM => (SOCK_DGRAM, SocketProtoKind::SystemControl),
            1 | AF_INET | AF_INET6 => {
                if (domain == AF_INET || domain == AF_INET6)
                    && (protocol == (IPPROTO_ICMP as i32) || protocol == (IPPROTO_ICMPV6 as i32))
                    && (raw_type == SOCK_DGRAM || raw_type == SOCK_RAW)
                {
                    (SOCK_DGRAM, SocketProtoKind::Icmp)
                } else {
                    let t = if raw_type == SOCK_RAW {
                        SOCK_DGRAM
                    } else {
                        raw_type
                    };
                    if t != SOCK_STREAM && t != SOCK_DGRAM {
                        return Err(NetError::BadSockType);
                    }
                    (t, SocketProtoKind::TcpOrUdp)
                }
            }
            _ => return Err(NetError::BadFamily),
        };
        let mut g = self.inner.lock();
        let id = g.next_sock_id;
        g.next_sock_id += 1;
        let mut ent = SocketEntry::new(id, eff_type);
        ent.domain = domain;
        ent.proto_kind = proto_kind;
        g.sockets.insert(id, ent);
        Ok(id)
    }

    pub(crate) fn deliver_icmp_to_raw_sockets_locked(
        g: &mut NetStackInner,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        icmp_l4: &[u8],
    ) {
        if icmp_l4.first().copied() == Some(8) {
            return;
        }
        let has_icmp_sock = g
            .sockets
            .values()
            .any(|s| s.domain == AF_INET && s.proto_kind == SocketProtoKind::Icmp);
        if !has_icmp_sock {
            return;
        }
        let wrapped = wrap_ipv4_plus_icmp_for_user(src_ip, dst_ip, icmp_l4);
        let from_sa = SockAddrIn {
            ip: src_ip,
            port: 0,
        };
        for sock in g.sockets.values_mut() {
            if sock.domain == AF_INET && sock.proto_kind == SocketProtoKind::Icmp {
                sock.rx_dgrams.push_back((from_sa, wrapped.clone()));
            }
        }
    }

    pub(crate) fn handle_special_sendto(
        &self,
        sid: u32,
        proto_kind: SocketProtoKind,
        payload: &[u8],
        dst_override: Option<SockAddrIn>,
    ) -> Result<usize, NetError> {
        match proto_kind {
            SocketProtoKind::SystemControl => Ok(payload.len()),
            SocketProtoKind::Route => {
                let snap = self.interface_snapshot();
                let mut g = self.inner.lock();
                let req_type = payload.get(3).copied().unwrap_or(RTM_GET);
                let wire_pid = if payload.len() >= 20 {
                    i32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]])
                } else {
                    0
                };
                let owner_pid = g.sockets.get(&sid).map(|s| s.owner_pid as i32).unwrap_or(0);
                let req_pid = if wire_pid != 0 { wire_pid } else { owner_pid };
                let req_seq = if payload.len() >= 24 {
                    i32::from_le_bytes([payload[20], payload[21], payload[22], payload[23]])
                } else {
                    1
                };
                let reply = if payload.len() >= 120 && payload[93] == AF_INET6 {
                    let gw6 = encode_sockaddr_in6_raw(SockAddrIn6::LOOPBACK_ADDR, 0);
                    encode_rt_msghdr_v6_entry(
                        false,
                        req_type,
                        1,
                        RTF_UP | RTF_HOST | RTF_STATIC | RTF_DONE,
                        req_pid,
                        req_seq,
                        16384,
                        SockAddrIn6::LOOPBACK_ADDR,
                        &gw6,
                        None,
                    )
                } else {
                    let target_ip = if payload.len() >= 100 && payload[93] == AF_INET {
                        [payload[96], payload[97], payload[98], payload[99]]
                    } else {
                        [0, 0, 0, 0]
                    };
                    let (if_idx, flags, dst, gw, mask_opt, mtu) = if target_ip[0] == 127 {
                        (
                            1u16,
                            RTF_UP | RTF_HOST | RTF_STATIC | RTF_DONE,
                            [127, 0, 0, 1],
                            [127, 0, 0, 1],
                            None,
                            16384u32,
                        )
                    } else {
                        (
                            2u16,
                            RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_DONE,
                            [0, 0, 0, 0],
                            snap.gateway_ip,
                            Some([0, 0, 0, 0]),
                            1500u32,
                        )
                    };
                    encode_rt_msghdr_entry(
                        false,
                        req_type,
                        if_idx,
                        flags,
                        req_pid,
                        req_seq,
                        mtu,
                        dst,
                        gw,
                        mask_opt,
                    )
                };
                if let Some(sock) = g.sockets.get_mut(&sid) {
                    sock.rx_dgrams.push_back((
                        SockAddrIn {
                            ip: [0, 0, 0, 0],
                            port: 0,
                        },
                        reply,
                    ));
                }
                Ok(payload.len())
            }
            SocketProtoKind::Icmp => {
                if payload.len() < 8 {
                    return Err(NetError::BadPacket);
                }
                let mut g = self.inner.lock();
                let dst = {
                    let sock = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
                    dst_override.or(sock.remote).ok_or(NetError::NotConnected)?
                };
                let icmp_slice = if payload[0] == 0x45 && payload.len() >= 28 {
                    &payload[20..]
                } else {
                    payload
                };
                let mut icmp_pkt = icmp_slice.to_vec();
                if internet_checksum(&icmp_pkt) != 0 {
                    icmp_pkt[2] = 0;
                    icmp_pkt[3] = 0;
                    let csum = internet_checksum(&icmp_pkt);
                    icmp_pkt[2..4].copy_from_slice(&csum.to_be_bytes());
                }
                let src_ip = if dst.ip[0] == 127 {
                    [127, 0, 0, 1]
                } else {
                    g.local_ip
                };
                Self::route_ipv4_locked(&self.pf, &mut g, src_ip, dst.ip, IPPROTO_ICMP, &icmp_pkt)?;
                Ok(payload.len())
            }
            SocketProtoKind::TcpOrUdp => Err(NetError::BadSockType),
        }
    }

    /// Encodes binary Darwin `CTL_NET` (`4`) / `PF_ROUTE` (`17`) `sysctl` output for:
    /// - `NET_RT_IFLIST` (`3`) & `NET_RT_IFLIST2` (`6`) (`getifaddrs` / `/sbin/ifconfig` / `configd`)
    /// - `NET_RT_DUMP` (`1`), `NET_RT_FLAGS` (`2`), `NET_RT_DUMP2` (`7`) (`netstat -rn` / `/sbin/route`)
    pub fn encode_net_rt_sysctl(&self, op: i32, af_filter: i32) -> Vec<u8> {
        self.encode_net_rt_sysctl_filtered(op, af_filter, 0)
    }

    pub fn encode_net_rt_sysctl_filtered(
        &self,
        op: i32,
        af_filter: i32,
        if_index_filter: u16,
    ) -> Vec<u8> {
        let snap = self.interface_snapshot();
        let include_v4 = af_filter == 0 || af_filter == (AF_INET as i32);
        let include_v6 = af_filter == 0 || af_filter == (AF_INET6 as i32);
        let mut out = Vec::with_capacity(1024);

        match op {
            NET_RT_IFLIST | NET_RT_IFLIST2 => {
                let use_v2 = op == NET_RT_IFLIST2;
                if if_index_filter == 0 || if_index_filter == 1 {
                    let sdl_lo0 = encode_sockaddr_dl(1, IFT_LOOP, b"lo0", &[]);
                    out.extend_from_slice(&encode_if_msghdr_common(
                        use_v2,
                        1,
                        LO0_IFF_FLAGS,
                        IFT_LOOP,
                        0,
                        0,
                        16384,
                        10_000_000_000,
                        snap.packets_routed.max(4),
                        &sdl_lo0,
                    ));
                    if include_v4 {
                        out.extend_from_slice(&encode_ifa_newaddr(
                            1,
                            LO0_IFF_FLAGS,
                            [127, 0, 0, 1],
                            [255, 0, 0, 0],
                            [127, 0, 0, 1],
                        ));
                    }
                    if include_v6 {
                        out.extend_from_slice(&encode_ifa_newaddr_v6(
                            1,
                            LO0_IFF_FLAGS,
                            SockAddrIn6::LOOPBACK_ADDR,
                            128,
                        ));
                        out.extend_from_slice(&encode_ifa_newaddr_v6(
                            1,
                            LO0_IFF_FLAGS,
                            SockAddrIn6::link_local_lo0(true),
                            64,
                        ));
                    }
                }

                if if_index_filter == 0 || if_index_filter == 2 {
                    let sdl_en0 = encode_sockaddr_dl(2, IFT_ETHER, b"en0", &snap.local_mac);
                    out.extend_from_slice(&encode_if_msghdr_common(
                        use_v2,
                        2,
                        EN0_IFF_FLAGS,
                        IFT_ETHER,
                        6,
                        14,
                        1500,
                        1_000_000_000,
                        snap.packets_routed.max(8),
                        &sdl_en0,
                    ));
                    if include_v4 {
                        out.extend_from_slice(&encode_ifa_newaddr(
                            2,
                            EN0_IFF_FLAGS,
                            snap.local_ip,
                            snap.subnet_mask,
                            snap.broadcast_ip,
                        ));
                    }
                    if include_v6 {
                        out.extend_from_slice(&encode_ifa_newaddr_v6(
                            2,
                            EN0_IFF_FLAGS,
                            SockAddrIn6::link_local_eui64(snap.local_mac, 2, true),
                            64,
                        ));
                    }
                }
            }
            NET_RT_DUMP | NET_RT_FLAGS | NET_RT_DUMP2 => {
                let use_v2 = op == NET_RT_DUMP2;
                if include_v4 {
                    // 1. Default route `0.0.0.0/0 -> gateway_ip` on `en0` (index 2)
                    out.extend_from_slice(&encode_rt_msghdr_entry(
                        use_v2,
                        RTM_GET,
                        2,
                        RTF_UP | RTF_GATEWAY | RTF_STATIC,
                        0,
                        0,
                        1500,
                        [0, 0, 0, 0],
                        snap.gateway_ip,
                        Some([0, 0, 0, 0]),
                    ));
                    // 2. Directly connected `/24` subnet on `en0`
                    out.extend_from_slice(&encode_rt_msghdr_entry(
                        use_v2,
                        RTM_GET,
                        2,
                        RTF_UP | RTF_CLONING,
                        0,
                        0,
                        1500,
                        [snap.local_ip[0], snap.local_ip[1], snap.local_ip[2], 0],
                        snap.local_ip,
                        Some(snap.subnet_mask),
                    ));
                    // 3. Loopback host route `127.0.0.1` on `lo0` (index 1)
                    out.extend_from_slice(&encode_rt_msghdr_entry(
                        use_v2,
                        RTM_GET,
                        1,
                        RTF_UP | RTF_HOST | RTF_STATIC | RTF_LOCAL,
                        0,
                        0,
                        16384,
                        [127, 0, 0, 1],
                        [127, 0, 0, 1],
                        None,
                    ));
                }
                if include_v6 {
                    // 1. IPv6 loopback host route `::1` on `lo0` (index 1)
                    let gw_lo6 = encode_sockaddr_in6_raw(SockAddrIn6::LOOPBACK_ADDR, 0);
                    out.extend_from_slice(&encode_rt_msghdr_v6_entry(
                        use_v2,
                        RTM_GET,
                        1,
                        RTF_UP | RTF_HOST | RTF_STATIC | RTF_LOCAL,
                        0,
                        0,
                        16384,
                        SockAddrIn6::LOOPBACK_ADDR,
                        &gw_lo6,
                        None,
                    ));
                    // 2. IPv6 link-local `fe80::%lo0/64` on `lo0` (index 1)
                    let gw_ll_lo = encode_sockaddr_in6_raw(SockAddrIn6::link_local_lo0(true), 0);
                    out.extend_from_slice(&encode_rt_msghdr_v6_entry(
                        use_v2,
                        RTM_GET,
                        1,
                        RTF_UP | RTF_STATIC,
                        0,
                        0,
                        16384,
                        [0xFE, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        &gw_ll_lo,
                        Some(64),
                    ));
                    // 3. IPv6 connected link-local `fe80::%en0/64` on `en0` (index 2)
                    let sdl_en0 = encode_sockaddr_dl(2, IFT_ETHER, b"en0", &snap.local_mac);
                    out.extend_from_slice(&encode_rt_msghdr_v6_entry(
                        use_v2,
                        RTM_GET,
                        2,
                        RTF_UP | RTF_CLONING,
                        0,
                        0,
                        1500,
                        [0xFE, 0x80, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        &sdl_en0,
                        Some(64),
                    ));
                }
            }
            _ => {}
        }
        out
    }
}
