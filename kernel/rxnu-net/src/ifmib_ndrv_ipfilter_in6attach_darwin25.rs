#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity for `kpi_interface.h`, `if_mib.h`,
//! `ndrv.h`, `packet_mangler.h`, `kpi_ipfilter.h`, and `in6_ifattach.h`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

// --- 1. bsd/net/kpi_interface.h ---
pub const IFNET_FAMILY_ANY: u32 = 0;
pub const IFNET_FAMILY_LOOPBACK: u32 = 1;
pub const IFNET_FAMILY_ETHERNET: u32 = 2;
pub const IFNET_FAMILY_SLIP: u32 = 3;
pub const IFNET_FAMILY_TUN: u32 = 4;
pub const IFNET_FAMILY_VLAN: u32 = 5;
pub const IFNET_FAMILY_PPP: u32 = 6;
pub const IFNET_FAMILY_GIF: u32 = 10;
pub const IFNET_FAMILY_STF: u32 = 12;
pub const IFNET_FAMILY_BOND: u32 = 14;
pub const IFNET_FAMILY_CELLULAR: u32 = 15;
pub const IFNET_FAMILY_UTUN: u32 = 17;
pub const IFNET_FAMILY_IPSEC: u32 = 18;

pub const IFNET_SUBFAMILY_ANY: u32 = 0;
pub const IFNET_SUBFAMILY_USB: u32 = 1;
pub const IFNET_SUBFAMILY_BLUETOOTH: u32 = 2;
pub const IFNET_SUBFAMILY_WIFI: u32 = 3;
pub const IFNET_SUBFAMILY_THUNDERBOLT: u32 = 4;
pub const IFNET_SUBFAMILY_DEFAULT: u32 = 8;
pub const IFNET_SUBFAMILY_VMNET: u32 = 9;
pub const IFNET_SUBFAMILY_MANAGEMENT: u32 = 12;

pub const IFNET_CSUM_IP: u32 = 0x0000_0001;
pub const IFNET_CSUM_TCP: u32 = 0x0000_0002;
pub const IFNET_CSUM_UDP: u32 = 0x0000_0004;
pub const IFNET_CSUM_FRAGMENT: u32 = 0x0000_0008;
pub const IFNET_CSUM_TCPIPV6: u32 = 0x0000_0020;
pub const IFNET_CSUM_UDPIPV6: u32 = 0x0000_0040;
pub const IFNET_CSUM_PARTIAL: u32 = 0x0000_1000;
pub const IFNET_CSUM_ZERO_INVERT: u32 = 0x0000_2000;
pub const IFNET_VLAN_TAGGING: u32 = 0x0001_0000;
pub const IFNET_VLAN_MTU: u32 = 0x0002_0000;
pub const IFNET_MULTIPAGES: u32 = 0x0010_0000;
pub const IFNET_TSO_IPV4: u32 = 0x0020_0000;
pub const IFNET_TSO_IPV6: u32 = 0x0040_0000;
pub const IFNET_TX_STATUS: u32 = 0x0080_0000;
pub const IFNET_HW_TIMESTAMP: u32 = 0x0100_0000;
pub const IFNET_LRO: u32 = 0x1000_0000;
pub const IFNET_RX_CSUM: u32 = 0x2000_0000;
pub const IFNET_LRO_NUM_SEG: u32 = 0x4000_0000;
pub const IFNET_CHECKSUMF: u32 = IFNET_CSUM_IP | IFNET_CSUM_TCP | IFNET_CSUM_UDP
    | IFNET_CSUM_FRAGMENT | IFNET_CSUM_TCPIPV6 | IFNET_CSUM_UDPIPV6
    | IFNET_CSUM_PARTIAL | IFNET_CSUM_ZERO_INVERT;
pub const IFNET_TSOF: u32 = IFNET_TSO_IPV4 | IFNET_TSO_IPV6;

pub const IFF_UP: u32 = 0x1;
pub const IFF_PROMISC: u32 = 0x100;
pub const IFNAMSIZ: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfnetKpiError {
    InvalidMtu, NotPromiscuous, InvalidDemuxSpec,
    TooManyDemuxEntries, NotFound, PacketTooShort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfnetDescriptor {
    pub name: [u8; IFNAMSIZ],
    pub family: u32,
    pub subfamily: u32,
    pub hw_offload: u32,
    pub enabled_offload: u32,
    pub mtu: u32,
    pub min_mtu: u32,
    pub max_mtu: u32,
    pub flags: u32,
    pub promisc_refcount: u32,
}

impl IfnetDescriptor {
    pub fn new(
        name: &str, family: u32, subfamily: u32,
        hw_offload: u32, mtu: u32, min_mtu: u32, max_mtu: u32,
    ) -> Self {
        let mut buf = [0u8; IFNAMSIZ];
        let n = name.len().min(IFNAMSIZ - 1);
        buf[..n].copy_from_slice(&name.as_bytes()[..n]);
        Self { name: buf, family, subfamily, hw_offload, enabled_offload: 0, mtu, min_mtu, max_mtu, flags: IFF_UP, promisc_refcount: 0 }
    }

    pub fn negotiate_offload(&mut self, requested: u32) -> u32 {
        let mut eff = requested & self.hw_offload;
        if (eff & IFNET_TSO_IPV4) != 0 && (eff & (IFNET_CSUM_IP | IFNET_CSUM_TCP)) != (IFNET_CSUM_IP | IFNET_CSUM_TCP) {
            eff &= !IFNET_TSO_IPV4;
        }
        if (eff & IFNET_TSO_IPV6) != 0 && (eff & IFNET_CSUM_TCPIPV6) == 0 {
            eff &= !IFNET_TSO_IPV6;
        }
        self.enabled_offload = eff;
        eff
    }

    pub fn set_mtu(&mut self, new_mtu: u32) -> Result<(), IfnetKpiError> {
        if new_mtu < self.min_mtu || new_mtu > self.max_mtu {
            return Err(IfnetKpiError::InvalidMtu);
        }
        self.mtu = new_mtu;
        Ok(())
    }

    pub fn add_promisc(&mut self) -> u32 {
        self.promisc_refcount = self.promisc_refcount.saturating_add(1);
        self.flags |= IFF_PROMISC;
        self.promisc_refcount
    }

    pub fn remove_promisc(&mut self) -> Result<u32, IfnetKpiError> {
        if self.promisc_refcount == 0 { return Err(IfnetKpiError::NotPromiscuous); }
        self.promisc_refcount -= 1;
        if self.promisc_refcount == 0 { self.flags &= !IFF_PROMISC; }
        Ok(self.promisc_refcount)
    }
}

// --- 2. bsd/net/if_mib.h ---
pub const NETLINK_GENERIC: u32 = 0;
pub const IFMIB_SYSTEM: u32 = 1;
pub const IFMIB_IFDATA: u32 = 2;
pub const IFMIB_IFALLDATA: u32 = 3;
pub const IFMIB_IFCOUNT: u32 = 1;
pub const IFDATA_GENERAL: u32 = 1;
pub const IFDATA_LINKSPECIFIC: u32 = 2;
pub const IFDATA_ADDRS: u32 = 3;
pub const IFDATA_MULTIADDRS: u32 = 4;
pub const IFMIB_ENCODED_LEN: usize = 16 + (5 * 4) + (4 * 4) + 8 + (2 * 4) + (12 * 8) + (4 * 4);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IfData64 {
    pub ifi_type: u8, pub ifi_typelen: u8, pub ifi_physical: u8, pub ifi_addrlen: u8,
    pub ifi_hdrlen: u8, pub ifi_recvquota: u8, pub ifi_xmitquota: u8, pub ifi_unused1: u8,
    pub ifi_mtu: u32, pub ifi_metric: u32,
    pub ifi_baudrate: u64, pub ifi_ipackets: u64, pub ifi_ierrors: u64,
    pub ifi_opackets: u64, pub ifi_oerrors: u64, pub ifi_collisions: u64,
    pub ifi_ibytes: u64, pub ifi_obytes: u64, pub ifi_imcasts: u64,
    pub ifi_omcasts: u64, pub ifi_iqdrops: u64, pub ifi_noproto: u64,
    pub ifi_recvtiming: u32, pub ifi_xmittiming: u32,
    pub ifi_lastchange_sec: u32, pub ifi_lastchange_usec: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IfMibData {
    pub ifmd_name: [u8; IFNAMSIZ],
    pub ifmd_pcount: u32,
    pub ifmd_flags: u32,
    pub ifmd_snd_len: u32,
    pub ifmd_snd_maxlen: u32,
    pub ifmd_snd_drops: u32,
    pub ifmd_filler: [u32; 4],
    pub ifmd_data: IfData64,
}

#[inline]
fn rd_u32(buf: &[u8], off: &mut usize) -> u32 {
    let v = u32::from_le_bytes([buf[*off], buf[*off + 1], buf[*off + 2], buf[*off + 3]]);
    *off += 4;
    v
}

#[inline]
fn rd_u64(buf: &[u8], off: &mut usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&buf[*off..*off + 8]);
    *off += 8;
    u64::from_le_bytes(a)
}

impl IfMibData {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(IFMIB_ENCODED_LEN);
        out.extend_from_slice(&self.ifmd_name);
        for v in [self.ifmd_pcount, self.ifmd_flags, self.ifmd_snd_len, self.ifmd_snd_maxlen, self.ifmd_snd_drops] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for f in self.ifmd_filler { out.extend_from_slice(&f.to_le_bytes()); }
        let d = &self.ifmd_data;
        out.extend_from_slice(&[
            d.ifi_type, d.ifi_typelen, d.ifi_physical, d.ifi_addrlen,
            d.ifi_hdrlen, d.ifi_recvquota, d.ifi_xmitquota, d.ifi_unused1,
        ]);
        out.extend_from_slice(&d.ifi_mtu.to_le_bytes());
        out.extend_from_slice(&d.ifi_metric.to_le_bytes());
        for v in [
            d.ifi_baudrate, d.ifi_ipackets, d.ifi_ierrors, d.ifi_opackets, d.ifi_oerrors, d.ifi_collisions,
            d.ifi_ibytes, d.ifi_obytes, d.ifi_imcasts, d.ifi_omcasts, d.ifi_iqdrops, d.ifi_noproto,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in [d.ifi_recvtiming, d.ifi_xmittiming, d.ifi_lastchange_sec, d.ifi_lastchange_usec] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < IFMIB_ENCODED_LEN { return None; }
        let mut off = 0usize;
        let mut ifmd_name = [0u8; IFNAMSIZ];
        ifmd_name.copy_from_slice(&bytes[off..off + IFNAMSIZ]);
        off += IFNAMSIZ;
        let (ifmd_pcount, ifmd_flags) = (rd_u32(bytes, &mut off), rd_u32(bytes, &mut off));
        let (ifmd_snd_len, ifmd_snd_maxlen, ifmd_snd_drops) = (rd_u32(bytes, &mut off), rd_u32(bytes, &mut off), rd_u32(bytes, &mut off));
        let ifmd_filler = [rd_u32(bytes, &mut off), rd_u32(bytes, &mut off), rd_u32(bytes, &mut off), rd_u32(bytes, &mut off)];
        let b = &bytes[off..off + 8];
        off += 8;
        let (ifi_mtu, ifi_metric) = (rd_u32(bytes, &mut off), rd_u32(bytes, &mut off));
        let ifmd_data = IfData64 {
            ifi_type: b[0], ifi_typelen: b[1], ifi_physical: b[2], ifi_addrlen: b[3],
            ifi_hdrlen: b[4], ifi_recvquota: b[5], ifi_xmitquota: b[6], ifi_unused1: b[7],
            ifi_mtu, ifi_metric,
            ifi_baudrate: rd_u64(bytes, &mut off), ifi_ipackets: rd_u64(bytes, &mut off),
            ifi_ierrors: rd_u64(bytes, &mut off), ifi_opackets: rd_u64(bytes, &mut off),
            ifi_oerrors: rd_u64(bytes, &mut off), ifi_collisions: rd_u64(bytes, &mut off),
            ifi_ibytes: rd_u64(bytes, &mut off), ifi_obytes: rd_u64(bytes, &mut off),
            ifi_imcasts: rd_u64(bytes, &mut off), ifi_omcasts: rd_u64(bytes, &mut off),
            ifi_iqdrops: rd_u64(bytes, &mut off), ifi_noproto: rd_u64(bytes, &mut off),
            ifi_recvtiming: rd_u32(bytes, &mut off), ifi_xmittiming: rd_u32(bytes, &mut off),
            ifi_lastchange_sec: rd_u32(bytes, &mut off), ifi_lastchange_usec: rd_u32(bytes, &mut off),
        };
        Some(Self { ifmd_name, ifmd_pcount, ifmd_flags, ifmd_snd_len, ifmd_snd_maxlen, ifmd_snd_drops, ifmd_filler, ifmd_data })
    }
}

pub fn query_ifmib_sysctl(mib: &[u32], ifaces: &[IfMibData]) -> Option<Vec<u8>> {
    if mib.len() < 3 || mib[0] != NETLINK_GENERIC { return None; }
    match (mib[1], mib[2]) {
        (IFMIB_SYSTEM, IFMIB_IFCOUNT) => Some((ifaces.len() as u32).to_le_bytes().to_vec()),
        (IFMIB_IFDATA, idx) if mib.len() >= 4 && mib[3] == IFDATA_GENERAL => {
            Some(ifaces.get((idx as usize).checked_sub(1)?)?.encode())
        }
        (IFMIB_IFDATA, idx) if mib.len() >= 4 && mib[3] == IFDATA_LINKSPECIFIC => {
            Some(ifaces.get((idx as usize).checked_sub(1)?)?.ifmd_data.ifi_baudrate.to_le_bytes().to_vec())
        }
        _ => None,
    }
}

// --- 3. bsd/net/ndrv.h ---
pub const AF_NDRV: u8 = 27;
pub const NDRV_DEMUXTYPE_ETHERTYPE: u16 = 4;
pub const NDRV_DEMUXTYPE_SAP: u16 = 5;
pub const NDRV_DEMUXTYPE_SNAP: u16 = 6;
pub const NDRVPROTO_NDRV: u32 = 0;
pub const SOL_NDRVPROTO: u32 = NDRVPROTO_NDRV;
pub const NDRV_PROTOCOL_DESC_VERS: u32 = 1;
pub const NDRV_DELDMXSPEC: u32 = 0x02;
pub const NDRV_SETDMXSPEC: u32 = 0x04;
pub const NDRV_ADDMULTICAST: u32 = 0x05;
pub const NDRV_DELMULTICAST: u32 = 0x06;
pub const NDRV_DMUX_MAX_DESCR: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NdrvDemuxDesc { EtherType(u16), Sap([u8; 3]), Snap([u8; 5]) }

#[derive(Debug, Default)]
pub struct NdrvDemuxTable {
    entries: BTreeMap<NdrvDemuxDesc, u32>,
    sock_descs: BTreeMap<u32, Vec<NdrvDemuxDesc>>,
    multicast_refs: BTreeMap<[u8; 6], BTreeMap<u32, u32>>,
}

impl NdrvDemuxTable {
    pub fn new() -> Self { Self::default() }

    pub fn set_spec(&mut self, socket_id: u32, version: u32, descs: &[NdrvDemuxDesc]) -> Result<(), IfnetKpiError> {
        if version != NDRV_PROTOCOL_DESC_VERS || descs.is_empty() { return Err(IfnetKpiError::InvalidDemuxSpec); }
        if self.entries.len() + descs.len() > NDRV_DMUX_MAX_DESCR { return Err(IfnetKpiError::TooManyDemuxEntries); }
        self.del_spec(socket_id);
        for &d in descs { self.entries.insert(d, socket_id); }
        self.sock_descs.insert(socket_id, descs.to_vec());
        Ok(())
    }

    pub fn del_spec(&mut self, socket_id: u32) {
        if let Some(old) = self.sock_descs.remove(&socket_id) {
            for d in old { if self.entries.get(&d) == Some(&socket_id) { self.entries.remove(&d); } }
        }
    }

    pub fn match_ethertype(&self, ethertype: u16) -> Option<u32> { self.entries.get(&NdrvDemuxDesc::EtherType(ethertype)).copied() }
    pub fn match_sap(&self, sap: [u8; 3]) -> Option<u32> { self.entries.get(&NdrvDemuxDesc::Sap(sap)).copied() }
    pub fn match_snap(&self, snap: [u8; 5]) -> Option<u32> { self.entries.get(&NdrvDemuxDesc::Snap(snap)).copied() }

    pub fn add_multicast(&mut self, socket_id: u32, mac: [u8; 6]) -> u32 {
        let per_sock = self.multicast_refs.entry(mac).or_default();
        let cnt = per_sock.entry(socket_id).or_insert(0);
        *cnt = cnt.saturating_add(1);
        per_sock.values().sum()
    }

    pub fn del_multicast(&mut self, socket_id: u32, mac: [u8; 6]) -> Result<u32, IfnetKpiError> {
        let per_sock = self.multicast_refs.get_mut(&mac).ok_or(IfnetKpiError::NotFound)?;
        let cnt = per_sock.get_mut(&socket_id).ok_or(IfnetKpiError::NotFound)?;
        *cnt -= 1;
        if *cnt == 0 { per_sock.remove(&socket_id); }
        let total: u32 = per_sock.values().sum();
        if total == 0 { self.multicast_refs.remove(&mac); }
        Ok(total)
    }
}

// --- 4. bsd/net/packet_mangler.h & bsd/netinet/kpi_ipfilter.h ---
pub const PACKET_MANGLER_CONTROL_NAME: &str = "com.apple.packet-mangler";
pub const PKT_MNGLR_TCP_ACT_NOP_MPTCP: u32 = 0x0000_0001;
pub const PKT_MNGLR_TCP_ACT_SWAP_L_PORT: u32 = 0x0000_0002;
pub const PKT_MNGLR_TCP_ACT_SWAP_R_PORT: u32 = 0x0000_0004;
pub const PKT_MNGLR_TCP_ACT_DSS_DROP: u32 = 0x0000_0008;
pub const PKT_MNGLR_IP_ACT_FLT_L_IP: u32 = 0x0000_0001;
pub const PKT_MNGLR_IP_ACT_FLT_R_IP: u32 = 0x0000_0002;
pub const PKT_MNGLR_IP_ACT_SWAP_L_IP: u32 = 0x0000_0004;
pub const PKT_MNGLR_IP_ACT_SWAP_R_IP: u32 = 0x0000_0008;
pub const PKT_MNGLR_IP_ACT_DROP_PACKET: u32 = 0x0000_0010;
pub const IPPOF_MCAST_OPTS: u32 = 0x1;
pub const IPF_EJUSTRETURN: i32 = -2;

#[inline]
pub fn csum_fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16); }
    !(sum as u16)
}

#[inline]
pub fn csum_update_u16(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    csum_fold((!old_csum as u32) + (!old_val as u32) + (new_val as u32))
}

#[inline]
pub fn csum_update_u32(old_csum: u16, old_val: u32, new_val: u32) -> u16 {
    let c1 = csum_update_u16(old_csum, (old_val >> 16) as u16, (new_val >> 16) as u16);
    csum_update_u16(c1, old_val as u16, new_val as u16)
}

pub fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() { sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32; i += 2; }
    if i < data.len() { sum += (data[i] as u32) << 8; }
    csum_fold(sum)
}

pub fn l4_checksum_ipv4(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, l4: &[u8]) -> u16 {
    let mut sum = u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32
        + u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32
        + u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32
        + u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32
        + proto as u32 + l4.len() as u32;
    let mut i = 0;
    while i + 1 < l4.len() { sum += u16::from_be_bytes([l4[i], l4[i + 1]]) as u32; i += 2; }
    if i < l4.len() { sum += (l4[i] as u32) << 8; }
    csum_fold(sum)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFilterVerdict { Pass, Drop, JustReturn }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpFilterRewriteV4 {
    pub new_src_ip: Option<[u8; 4]>,
    pub new_dst_ip: Option<[u8; 4]>,
    pub new_src_port: Option<u16>,
    pub new_dst_port: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct IpFilterEntry {
    pub id: u32,
    pub is_v6: bool,
    pub verdict: IpFilterVerdict,
    pub rewrite_v4: Option<IpFilterRewriteV4>,
}

#[derive(Debug, Default)]
pub struct IpFilterChain {
    v4: Vec<IpFilterEntry>,
    v6: Vec<IpFilterEntry>,
    next_id: u32,
    pub detach_count: u64,
}

impl IpFilterChain {
    pub fn new() -> Self { Self::default() }

    pub fn add_v4(&mut self, verdict: IpFilterVerdict, rewrite_v4: Option<IpFilterRewriteV4>) -> u32 {
        self.next_id += 1;
        let id = self.next_id;
        self.v4.push(IpFilterEntry { id, is_v6: false, verdict, rewrite_v4 });
        id
    }

    pub fn add_v6(&mut self, verdict: IpFilterVerdict) -> u32 {
        self.next_id += 1;
        let id = self.next_id;
        self.v6.push(IpFilterEntry { id, is_v6: true, verdict, rewrite_v4: None });
        id
    }

    pub fn remove(&mut self, id: u32) -> bool {
        let (b4, b6) = (self.v4.len(), self.v6.len());
        self.v4.retain(|f| f.id != id);
        self.v6.retain(|f| f.id != id);
        let removed = self.v4.len() != b4 || self.v6.len() != b6;
        if removed { self.detach_count += 1; }
        removed
    }

    pub fn apply_v4(&self, pkt: &mut [u8]) -> Result<IpFilterVerdict, IfnetKpiError> {
        if pkt.len() < 20 { return Err(IfnetKpiError::PacketTooShort); }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl { return Err(IfnetKpiError::PacketTooShort); }
        let proto = pkt[9];
        for f in &self.v4 {
            if let Some(rw) = f.rewrite_v4 { apply_ipv4_rewrite(pkt, ihl, proto, rw); }
            if f.verdict != IpFilterVerdict::Pass { return Ok(f.verdict); }
        }
        Ok(IpFilterVerdict::Pass)
    }

    pub fn apply_v6(&self, pkt: &[u8]) -> Result<IpFilterVerdict, IfnetKpiError> {
        if pkt.len() < 40 { return Err(IfnetKpiError::PacketTooShort); }
        for f in &self.v6 {
            if f.verdict != IpFilterVerdict::Pass { return Ok(f.verdict); }
        }
        Ok(IpFilterVerdict::Pass)
    }
}

fn apply_ipv4_rewrite(pkt: &mut [u8], ihl: usize, proto: u8, rw: IpFilterRewriteV4) {
    let l4_off = match proto { 6 => Some(ihl + 16), 17 => Some(ihl + 6), _ => None };
    let mut ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
    let mut l4_csum = l4_off.filter(|&o| pkt.len() >= o + 2).map(|o| u16::from_be_bytes([pkt[o], pkt[o + 1]]));
    let udp_zero = proto == 17 && l4_csum == Some(0);
    for (ip_off, new_ip) in [(12usize, rw.new_src_ip), (16usize, rw.new_dst_ip)] {
        if let Some(nip) = new_ip {
            let old_u = u32::from_be_bytes([pkt[ip_off], pkt[ip_off + 1], pkt[ip_off + 2], pkt[ip_off + 3]]);
            let new_u = u32::from_be_bytes(nip);
            pkt[ip_off..ip_off + 4].copy_from_slice(&nip);
            ip_csum = csum_update_u32(ip_csum, old_u, new_u);
            if !udp_zero { if let Some(ref mut c) = l4_csum { *c = csum_update_u32(*c, old_u, new_u); } }
        }
    }
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    for (p_off, new_p) in [(ihl, rw.new_src_port), (ihl + 2, rw.new_dst_port)] {
        if let Some(np) = new_p {
            if pkt.len() >= p_off + 2 {
                let old_p = u16::from_be_bytes([pkt[p_off], pkt[p_off + 1]]);
                pkt[p_off..p_off + 2].copy_from_slice(&np.to_be_bytes());
                if !udp_zero { if let Some(ref mut c) = l4_csum { *c = csum_update_u16(*c, old_p, np); } }
            }
        }
    }
    if let (Some(off), Some(c)) = (l4_off, l4_csum) {
        if !udp_zero { pkt[off..off + 2].copy_from_slice(&c.to_be_bytes()); }
    }
}

// --- 5. bsd/netinet6/in6_ifattach.h ---
#[inline]
pub fn modified_eui64_iid(mac: [u8; 6]) -> [u8; 8] {
    [mac[0] ^ 0x02, mac[1], mac[2], 0xFF, 0xFE, mac[3], mac[4], mac[5]]
}

#[inline]
pub fn link_local_from_mac(mac: [u8; 6]) -> [u8; 16] {
    let iid = modified_eui64_iid(mac);
    [0xFE, 0x80, 0, 0, 0, 0, 0, 0, iid[0], iid[1], iid[2], iid[3], iid[4], iid[5], iid[6], iid[7]]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum In6DadState { Tentative, Preferred, Duplicated }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct In6IfAttachState {
    pub link_local: [u8; 16],
    pub dad_state: In6DadState,
    pub dad_attempts: u32,
    pub dad_collisions: u32,
}

impl In6IfAttachState {
    pub fn from_mac(mac: [u8; 6]) -> Self {
        Self { link_local: link_local_from_mac(mac), dad_state: In6DadState::Tentative, dad_attempts: 1, dad_collisions: 0 }
    }
    pub fn record_dad_collision(&mut self) {
        self.dad_collisions = self.dad_collisions.saturating_add(1);
        self.dad_state = In6DadState::Duplicated;
    }
    pub fn complete_dad(&mut self) {
        if self.dad_state == In6DadState::Tentative { self.dad_state = In6DadState::Preferred; }
    }
    pub fn is_usable(&self) -> bool { self.dad_state == In6DadState::Preferred }
}
