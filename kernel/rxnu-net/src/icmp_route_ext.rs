//! Darwin `sysctl([CTL_NET, PF_ROUTE, 0, af, NET_RT_*])` Binary Interface & Routing Table Wire Encoders.

use alloc::vec;
use alloc::vec::Vec;

use super::{
    encode_rt_msghdr_entry, encode_rt_msghdr_v6_entry, encode_sockaddr_dl, encode_sockaddr_in6_raw,
    encode_sockaddr_in_raw,
};
use crate::consts::AF_INET;
use crate::consts_route::*;
use crate::{NetStack, SockAddrIn6};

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

impl NetStack {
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
