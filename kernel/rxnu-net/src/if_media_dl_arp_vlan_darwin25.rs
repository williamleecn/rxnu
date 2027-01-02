#![forbid(unsafe_code)]

//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity module for:
//! - `bsd/net/if_media.h`: `IFM_*` masks, media types, Ethernet subtypes (10M–400G),
//!   options, status bits, word encode/decode, and Ethernet link speed lookup
//! - `bsd/net/if_dl.h`: `AF_LINK = 18` `sockaddr_dl` wire encoder/decoder (`LLADDR`)
//! - `bsd/net/ethernet.h` & IEEE 802.1Q VLAN: `ETHER_*`, `ETHERTYPE_*`, MAC classifiers,
//!   14-byte Ethernet II and 18-byte 802.1Q `VlanTci` frame codec
//! - `bsd/net/if_arp.h`: RFC 826 28-byte `ArpEthIpv4Packet`, `ATF_*`, probe/gratuitous
//!   detectors, and `build_arp_reply_for_request`.
//!
//! Exposed strictly as `rxnu_net::if_media_dl_arp_vlan_darwin25` (no crate-root glob re-export).

use alloc::vec::Vec;

// 1. bsd/net/if_media.h — Media word layout, types, subtypes, options & status
pub const IFM_TMASK_COMPAT: u32 = 0x0000_001f; // if_media.h:294
pub const IFM_TMASK_EXT: u32 = 0x000f_0000; // if_media.h:295
pub const IFM_TMASK_EXT_SHIFT: u32 = 11; // if_media.h:296

/// XNU `IFM_X_SUBTYPE(x)` (`if_media.h:297-298`).
#[inline]
pub const fn ifm_x_subtype(x: u32) -> u32 {
    (x & IFM_TMASK_COMPAT) | ((x & (IFM_TMASK_EXT >> IFM_TMASK_EXT_SHIFT)) << IFM_TMASK_EXT_SHIFT)
}

pub const IFM_NMASK: u32 = 0x0000_00e0; // if_media.h:303
pub const IFM_TMASK: u32 = IFM_TMASK_COMPAT | IFM_TMASK_EXT; // if_media.h:304
pub const IFM_IMASK: u32 = 0xf000_0000; // if_media.h:305
pub const IFM_ISHIFT: u32 = 28; // if_media.h:306
pub const IFM_OMASK: u32 = 0x0000_ff00; // if_media.h:307
pub const IFM_GMASK: u32 = 0x0ff0_0000; // if_media.h:308
pub const IFM_INST_MAX: u32 = (IFM_IMASK & IFM_IMASK) >> IFM_ISHIFT; // 15

// Network types
pub const IFM_ETHER: u32 = 0x0000_0020; // if_media.h:112
pub const IFM_TOKEN: u32 = 0x0000_0040; // if_media.h:236
pub const IFM_FDDI: u32 = 0x0000_0060; // if_media.h:253
pub const IFM_IEEE80211: u32 = 0x0000_0080; // if_media.h:262

// Shared subtypes
pub const IFM_AUTO: u32 = 0; // if_media.h:275
pub const IFM_MANUAL: u32 = 1; // if_media.h:276
pub const IFM_NONE: u32 = 2; // if_media.h:277

// Ethernet subtypes (if_media.h:113-231)
pub const IFM_10_T: u32 = 3;
pub const IFM_100_TX: u32 = 6;
pub const IFM_1000_SX: u32 = 11;
pub const IFM_1000_LX: u32 = 14;
pub const IFM_1000_CX: u32 = 15;
pub const IFM_1000_T: u32 = 16;
pub const IFM_10G_SR: u32 = 18;
pub const IFM_10G_LR: u32 = 19;
pub const IFM_10G_CX4: u32 = 20;
pub const IFM_10G_T: u32 = 21;
pub const IFM_2500_T: u32 = 22;
pub const IFM_5000_T: u32 = 23;
pub const IFM_OTHER: u32 = 31;
pub const IFM_2500_SX: u32 = ifm_x_subtype(32);
pub const IFM_40G_CR4: u32 = ifm_x_subtype(37);
pub const IFM_40G_SR4: u32 = ifm_x_subtype(38);
pub const IFM_100G_CR4: u32 = ifm_x_subtype(47);
pub const IFM_100G_SR4: u32 = ifm_x_subtype(48);
pub const IFM_25G_CR: u32 = ifm_x_subtype(53);
pub const IFM_25G_SR: u32 = ifm_x_subtype(55);
pub const IFM_25G_T: u32 = ifm_x_subtype(65);
pub const IFM_50G_SR: u32 = ifm_x_subtype(82);

// Shared (global) options (if_media.h:282-289)
pub const IFM_FDX: u32 = 0x0010_0000;
pub const IFM_HDX: u32 = 0x0020_0000;
pub const IFM_FLOW: u32 = 0x0040_0000;
pub const IFM_EEE: u32 = 0x0080_0000;
pub const IFM_FLAG0: u32 = 0x0100_0000;
pub const IFM_FLAG1: u32 = 0x0200_0000;
pub const IFM_FLAG2: u32 = 0x0400_0000;
pub const IFM_LOOP: u32 = 0x0800_0000;

// Status bits (if_media.h:313-315)
pub const IFM_AVALID: u32 = 0x0000_0001;
pub const IFM_ACTIVE: u32 = 0x0000_0002;
pub const IFM_WAKESAMENET: u32 = 0x0000_0004;

/// Encodes a Darwin `if_media` word (`IFM_MAKEWORD`, `if_media.h:331-332`).
#[inline]
pub const fn encode_ifm_word(media_type: u32, subtype: u32, options: u32, instance: u32) -> u32 {
    (media_type & IFM_NMASK)
        | (subtype & IFM_TMASK)
        | (options & (IFM_OMASK | IFM_GMASK))
        | ((instance & IFM_INST_MAX) << IFM_ISHIFT)
}

#[inline]
pub const fn ifm_type(word: u32) -> u32 {
    word & IFM_NMASK
}

#[inline]
pub const fn ifm_subtype(word: u32) -> u32 {
    word & IFM_TMASK
}

#[inline]
pub const fn ifm_type_options(word: u32) -> u32 {
    word & IFM_OMASK
}

#[inline]
pub const fn ifm_options(word: u32) -> u32 {
    word & (IFM_OMASK | IFM_GMASK)
}

#[inline]
pub const fn ifm_inst(word: u32) -> u32 {
    (word & IFM_IMASK) >> IFM_ISHIFT
}

/// Returns the nominal Ethernet link speed in Mbps for an `IFM_ETHER` media word.
#[inline]
pub const fn ifm_ether_link_speed_mbps(word: u32) -> Option<u32> {
    if ifm_type(word) != IFM_ETHER {
        return None;
    }
    match ifm_subtype(word) {
        IFM_10_T => Some(10),
        IFM_100_TX => Some(100),
        IFM_1000_SX | IFM_1000_LX | IFM_1000_CX | IFM_1000_T => Some(1_000),
        IFM_2500_T | IFM_2500_SX => Some(2_500),
        IFM_5000_T => Some(5_000),
        IFM_10G_SR | IFM_10G_LR | IFM_10G_CX4 | IFM_10G_T => Some(10_000),
        IFM_25G_CR | IFM_25G_SR | IFM_25G_T => Some(25_000),
        IFM_40G_CR4 | IFM_40G_SR4 => Some(40_000),
        IFM_50G_SR => Some(50_000),
        IFM_100G_CR4 | IFM_100G_SR4 => Some(100_000),
        _ => None,
    }
}

// 2. bsd/net/if_dl.h — AF_LINK sockaddr_dl wire codec
pub const AF_LINK: u8 = 18;
pub const DLIL_SDLMAXLEN: usize = 64; // if_dl.h:72
pub const SOCKADDR_DL_HDR_LEN: usize = 8; // offsetof(struct sockaddr_dl, sdl_data)
pub const SOCKADDR_DL_MIN_LEN: usize = 20; // 8-byte header + 12-byte sdl_data[12]

/// Parsed Darwin `struct sockaddr_dl` (`bsd/net/if_dl.h:96-112`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SockAddrDl {
    pub sdl_index: u16,
    pub sdl_type: u8,
    pub name: Vec<u8>,
    pub lladdr: Vec<u8>,
    pub selector: Vec<u8>,
}

impl SockAddrDl {
    pub fn new(sdl_index: u16, sdl_type: u8, name: &[u8], lladdr: &[u8]) -> Option<Self> {
        if name.len() > u8::MAX as usize || lladdr.len() > u8::MAX as usize {
            return None;
        }
        let data_len = name.len().checked_add(lladdr.len())?;
        if SOCKADDR_DL_HDR_LEN + data_len > u8::MAX as usize {
            return None;
        }
        Some(Self {
            sdl_index,
            sdl_type,
            name: name.to_vec(),
            lladdr: lladdr.to_vec(),
            selector: Vec::new(),
        })
    }

    /// Encodes into Darwin wire format, padded to at least `SOCKADDR_DL_MIN_LEN` (20 bytes).
    pub fn encode(&self) -> Option<Vec<u8>> {
        let data_len = self
            .name
            .len()
            .checked_add(self.lladdr.len())?
            .checked_add(self.selector.len())?;
        let total_len = SOCKADDR_DL_HDR_LEN.checked_add(data_len)?.max(SOCKADDR_DL_MIN_LEN);
        if total_len > u8::MAX as usize {
            return None;
        }
        let mut out = Vec::with_capacity(total_len);
        out.push(total_len as u8); // sdl_len
        out.push(AF_LINK); // sdl_family
        out.extend_from_slice(&self.sdl_index.to_ne_bytes()); // sdl_index (host endian)
        out.push(self.sdl_type); // sdl_type
        out.push(self.name.len() as u8); // sdl_nlen
        out.push(self.lladdr.len() as u8); // sdl_alen
        out.push(self.selector.len() as u8); // sdl_slen
        out.extend_from_slice(&self.name);
        out.extend_from_slice(&self.lladdr);
        out.extend_from_slice(&self.selector);
        out.resize(total_len, 0);
        Some(out)
    }

    /// Decodes a Darwin `sockaddr_dl` buffer (`LLADDR` offset = `8 + sdl_nlen`).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < SOCKADDR_DL_HDR_LEN || bytes[1] != AF_LINK {
            return None;
        }
        let sdl_len = bytes[0] as usize;
        if sdl_len < SOCKADDR_DL_HDR_LEN || bytes.len() < sdl_len {
            return None;
        }
        let sdl_index = u16::from_ne_bytes([bytes[2], bytes[3]]);
        let sdl_type = bytes[4];
        let nlen = bytes[5] as usize;
        let alen = bytes[6] as usize;
        let slen = bytes[7] as usize;
        let name_end = SOCKADDR_DL_HDR_LEN.checked_add(nlen)?;
        let addr_end = name_end.checked_add(alen)?;
        let sel_end = addr_end.checked_add(slen)?;
        if sel_end > sdl_len {
            return None;
        }
        Some(Self {
            sdl_index,
            sdl_type,
            name: bytes[SOCKADDR_DL_HDR_LEN..name_end].to_vec(),
            lladdr: bytes[name_end..addr_end].to_vec(),
            selector: bytes[addr_end..sel_end].to_vec(),
        })
    }

    /// Extracts a 6-byte Ethernet MAC address (`LLADDR`) if `sdl_alen == 6`.
    #[inline]
    pub fn mac_addr(&self) -> Option<[u8; ETHER_ADDR_LEN]> {
        if self.lladdr.len() != ETHER_ADDR_LEN {
            return None;
        }
        let mut mac = [0u8; ETHER_ADDR_LEN];
        mac.copy_from_slice(&self.lladdr);
        Some(mac)
    }
}

// 3. bsd/net/ethernet.h & IEEE 802.1Q VLAN codec
pub const ETHER_ADDR_LEN: usize = 6; // ethernet.h:47
pub const ETHER_TYPE_LEN: usize = 2; // ethernet.h:52
pub const ETHER_CRC_LEN: usize = 4; // ethernet.h:57
pub const ETHER_HDR_LEN: usize = 14; // ethernet.h:62
pub const ETHER_VLAN_HDR_LEN: usize = 18; // 14 + 4-byte 802.1Q tag
pub const ETHER_MIN_LEN: usize = 64; // ethernet.h:67
pub const ETHER_MAX_LEN: usize = 1518; // ethernet.h:72
pub const ETHER_ALIGN: usize = 2; // ethernet.h:80
pub const ETHERMTU: usize = ETHER_MAX_LEN - ETHER_HDR_LEN - ETHER_CRC_LEN; // 1500
pub const ETHERMIN: usize = ETHER_MIN_LEN - ETHER_HDR_LEN - ETHER_CRC_LEN; // 46

pub const ETHERTYPE_PUP: u16 = 0x0200; // ethernet.h:106
pub const ETHERTYPE_IP: u16 = 0x0800; // ethernet.h:107
pub const ETHERTYPE_ARP: u16 = 0x0806; // ethernet.h:108
pub const ETHERTYPE_REVARP: u16 = 0x8035; // ethernet.h:109
pub const ETHERTYPE_VLAN: u16 = 0x8100; // ethernet.h:110 (802.1Q)
pub const ETHERTYPE_IPV6: u16 = 0x86dd; // ethernet.h:111
pub const ETHERTYPE_QINQ: u16 = 0x88a8; // IEEE 802.1ad QinQ S-Tag
pub const ETHERTYPE_PAE: u16 = 0x888e; // ethernet.h:112
pub const ETHERTYPE_PTP: u16 = 0x88f7; // ethernet.h:115
pub const ETHERTYPE_LOOPBACK: u16 = 0x9000; // ethernet.h:116

pub const ETHER_BROADCAST_ADDR: [u8; ETHER_ADDR_LEN] = [0xff; ETHER_ADDR_LEN];

/// XNU `ETHER_IS_VALID_LEN(len)` (`ethernet.h:85-86`).
#[inline]
pub const fn ether_is_valid_len(len: usize) -> bool {
    len >= ETHER_MIN_LEN && len <= ETHER_MAX_LEN
}

/// XNU `ETHER_IS_MULTICAST(addr)` (`ethernet.h:166`).
#[inline]
pub const fn mac_is_multicast(mac: &[u8; ETHER_ADDR_LEN]) -> bool {
    (mac[0] & 0x01) != 0
}

#[inline]
pub const fn mac_is_broadcast(mac: &[u8; ETHER_ADDR_LEN]) -> bool {
    mac[0] == 0xff
        && mac[1] == 0xff
        && mac[2] == 0xff
        && mac[3] == 0xff
        && mac[4] == 0xff
        && mac[5] == 0xff
}

#[inline]
pub const fn mac_is_locally_administered(mac: &[u8; ETHER_ADDR_LEN]) -> bool {
    (mac[0] & 0x02) != 0
}

/// RFC 1112 IPv4 multicast MAC mapping (`01:00:5e` + low 23 bits of IPv4 address).
#[inline]
pub const fn ipv4_multicast_mac(ip: [u8; 4]) -> [u8; ETHER_ADDR_LEN] {
    [0x01, 0x00, 0x5e, ip[1] & 0x7f, ip[2], ip[3]]
}

/// RFC 2464 IPv6 multicast MAC mapping (`33:33` + low 32 bits of IPv6 address).
#[inline]
pub const fn ipv6_multicast_mac(ip6: [u8; 16]) -> [u8; ETHER_ADDR_LEN] {
    [0x33, 0x33, ip6[12], ip6[13], ip6[14], ip6[15]]
}

/// IEEE 802.1Q Tag Control Information (PCP 3b | DEI 1b | VID 12b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlanTci {
    pub pcp: u8,
    pub dei: bool,
    pub vid: u16,
}

impl VlanTci {
    #[inline]
    pub const fn new(pcp: u8, dei: bool, vid: u16) -> Self {
        Self {
            pcp: pcp & 0x07,
            dei,
            vid: vid & 0x0fff,
        }
    }

    #[inline]
    pub const fn to_raw(self) -> u16 {
        ((self.pcp as u16 & 0x07) << 13) | ((self.dei as u16) << 12) | (self.vid & 0x0fff)
    }

    #[inline]
    pub const fn from_raw(raw: u16) -> Self {
        Self {
            pcp: ((raw >> 13) & 0x07) as u8,
            dei: ((raw >> 12) & 0x01) != 0,
            vid: raw & 0x0fff,
        }
    }
}

/// Parsed 14-byte Ethernet II or 18-byte IEEE 802.1Q header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetHeaderWire {
    pub dst: [u8; ETHER_ADDR_LEN],
    pub src: [u8; ETHER_ADDR_LEN],
    pub vlan: Option<VlanTci>,
    pub ethertype: u16,
}

impl EthernetHeaderWire {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(if self.vlan.is_some() {
            ETHER_VLAN_HDR_LEN
        } else {
            ETHER_HDR_LEN
        });
        out.extend_from_slice(&self.dst);
        out.extend_from_slice(&self.src);
        if let Some(tci) = self.vlan {
            out.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
            out.extend_from_slice(&tci.to_raw().to_be_bytes());
        }
        out.extend_from_slice(&self.ethertype.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<(Self, usize)> {
        if bytes.len() < ETHER_HDR_LEN {
            return None;
        }
        let mut dst = [0u8; ETHER_ADDR_LEN];
        let mut src = [0u8; ETHER_ADDR_LEN];
        dst.copy_from_slice(&bytes[0..6]);
        src.copy_from_slice(&bytes[6..12]);
        let outer_type = u16::from_be_bytes([bytes[12], bytes[13]]);
        if outer_type == ETHERTYPE_VLAN {
            if bytes.len() < ETHER_VLAN_HDR_LEN {
                return None;
            }
            let tci = VlanTci::from_raw(u16::from_be_bytes([bytes[14], bytes[15]]));
            let inner_type = u16::from_be_bytes([bytes[16], bytes[17]]);
            Some((
                Self {
                    dst,
                    src,
                    vlan: Some(tci),
                    ethertype: inner_type,
                },
                ETHER_VLAN_HDR_LEN,
            ))
        } else {
            Some((
                Self {
                    dst,
                    src,
                    vlan: None,
                    ethertype: outer_type,
                },
                ETHER_HDR_LEN,
            ))
        }
    }
}

// 4. bsd/net/if_arp.h — RFC 826 28-byte Ethernet/IPv4 ARP packet codec
pub const ARPHRD_ETHER: u16 = 1; // if_arp.h:82
pub const ARPHRD_IEEE802: u16 = 6; // if_arp.h:83
pub const ARPHRD_FRELAY: u16 = 15; // if_arp.h:84
pub const ARPHRD_IEEE1394: u16 = 24; // if_arp.h:85
pub const ARPHRD_IEEE1394_EUI64: u16 = 27; // if_arp.h:86

pub const ARPOP_REQUEST: u16 = 1; // if_arp.h:91
pub const ARPOP_REPLY: u16 = 2; // if_arp.h:92
pub const ARPOP_REVREQUEST: u16 = 3; // if_arp.h:93
pub const ARPOP_REVREPLY: u16 = 4; // if_arp.h:94
pub const ARPOP_INVREQUEST: u16 = 8; // if_arp.h:95
pub const ARPOP_INVREPLY: u16 = 9; // if_arp.h:96

pub const ATF_INUSE: u32 = 0x01; // if_arp.h:118
pub const ATF_COM: u32 = 0x02; // if_arp.h:119
pub const ATF_PERM: u32 = 0x04; // if_arp.h:120
pub const ATF_PUBL: u32 = 0x08; // if_arp.h:121
pub const ATF_USETRAILERS: u32 = 0x10; // if_arp.h:122

/// RFC 826 28-byte Ethernet/IPv4 ARP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpEthIpv4Packet {
    pub op: u16,
    pub sha: [u8; ETHER_ADDR_LEN],
    pub spa: [u8; 4],
    pub tha: [u8; ETHER_ADDR_LEN],
    pub tpa: [u8; 4],
}

impl ArpEthIpv4Packet {
    pub const WIRE_LEN: usize = 28;

    #[inline]
    pub const fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let h = ARPHRD_ETHER.to_be_bytes();
        let p = ETHERTYPE_IP.to_be_bytes();
        let op = self.op.to_be_bytes();
        [
            h[0], h[1], p[0], p[1], 6, 4, op[0], op[1],
            self.sha[0], self.sha[1], self.sha[2], self.sha[3], self.sha[4], self.sha[5],
            self.spa[0], self.spa[1], self.spa[2], self.spa[3],
            self.tha[0], self.tha[1], self.tha[2], self.tha[3], self.tha[4], self.tha[5],
            self.tpa[0], self.tpa[1], self.tpa[2], self.tpa[3],
        ]
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        let hrd = u16::from_be_bytes([bytes[0], bytes[1]]);
        let pro = u16::from_be_bytes([bytes[2], bytes[3]]);
        if hrd != ARPHRD_ETHER || pro != ETHERTYPE_IP || bytes[4] != 6 || bytes[5] != 4 {
            return None;
        }
        let op = u16::from_be_bytes([bytes[6], bytes[7]]);
        let mut sha = [0u8; 6];
        let mut spa = [0u8; 4];
        let mut tha = [0u8; 6];
        let mut tpa = [0u8; 4];
        sha.copy_from_slice(&bytes[8..14]);
        spa.copy_from_slice(&bytes[14..18]);
        tha.copy_from_slice(&bytes[18..24]);
        tpa.copy_from_slice(&bytes[24..28]);
        Some(Self { op, sha, spa, tha, tpa })
    }

    /// Returns `true` for RFC 5227 ARP Probe (`op == REQUEST && spa == 0.0.0.0`).
    #[inline]
    pub const fn is_probe(&self) -> bool {
        self.op == ARPOP_REQUEST
            && self.spa[0] == 0
            && self.spa[1] == 0
            && self.spa[2] == 0
            && self.spa[3] == 0
    }

    /// Returns `true` for Gratuitous ARP (`spa == tpa && spa != 0.0.0.0`).
    #[inline]
    pub const fn is_gratuitous(&self) -> bool {
        (self.op == ARPOP_REQUEST || self.op == ARPOP_REPLY)
            && self.spa[0] == self.tpa[0]
            && self.spa[1] == self.tpa[1]
            && self.spa[2] == self.tpa[2]
            && self.spa[3] == self.tpa[3]
            && (self.spa[0] | self.spa[1] | self.spa[2] | self.spa[3]) != 0
    }
}

/// Builds an `ARPOP_REPLY` answering `req` if `req` is an `ARPOP_REQUEST` for `our_ip`.
#[inline]
pub const fn build_arp_reply_for_request(
    req: &ArpEthIpv4Packet,
    our_mac: [u8; ETHER_ADDR_LEN],
    our_ip: [u8; 4],
) -> Option<ArpEthIpv4Packet> {
    if req.op != ARPOP_REQUEST
        || req.tpa[0] != our_ip[0]
        || req.tpa[1] != our_ip[1]
        || req.tpa[2] != our_ip[2]
        || req.tpa[3] != our_ip[3]
    {
        return None;
    }
    Some(ArpEthIpv4Packet {
        op: ARPOP_REPLY,
        sha: our_mac,
        spa: our_ip,
        tha: req.sha,
        tpa: req.spa,
    })
}
