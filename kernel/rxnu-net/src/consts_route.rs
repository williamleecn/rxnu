//! Darwin Routing (`AF_ROUTE`), Link-Layer (`AF_LINK`), Dual-Stack IPv6 (`AF_INET6`),
//! Kernel Control/Event (`AF_SYSTEM` / `PF_SYSTEM`), Interface Flags (`IFF_*`, `IFEF_*`,
//! `IFXF_*`, `IFCAP_*`), `SIOCGIF*_IN6`, & `sysctl` (`NET_RT_*`, `pcblist_n` `XSO_*`)
//! Wire Constants (`Stage M37`, `Stage M44`, & `Wave 20 Track 2 / Phase 113`).

pub const AF_LINK: u8 = 18;
pub const AF_ROUTE: u8 = 17;
pub const AF_INET6: u8 = 30;
pub const AF_SYSTEM: u8 = 32;

pub const SOCK_RAW: i32 = 3;

pub const IPPROTO_IPV6: i32 = 41;
pub const IPPROTO_ICMPV6: u8 = 58;

// RFC 4443 ICMPv6 message types (`xnu/bsd/netinet/icmp6.h`)
pub const ICMP6_ECHO_REQUEST: u8 = 128;
pub const ICMP6_ECHO_REPLY: u8 = 129;

// Darwin `IPPROTO_IPV6` socket options & ancillary `cmsg_type`s (`xnu/bsd/netinet6/in6.h`)
pub const IPV6_2292PKTINFO: i32 = 19;
pub const IPV6_2292HOPLIMIT: i32 = 20;
pub const IPV6_UNICAST_HOPS: i32 = 4;
pub const IPV6_MULTICAST_IF: i32 = 9;
pub const IPV6_MULTICAST_HOPS: i32 = 10;
pub const IPV6_V6ONLY: i32 = 27;
pub const IPV6_RECVTCLASS: i32 = 35;
pub const IPV6_TCLASS: i32 = 36;
pub const IPV6_RECVHOPLIMIT: i32 = 37;
pub const IPV6_3542PKTINFO: i32 = 46;
pub const IPV6_3542HOPLIMIT: i32 = 47;
pub const IPV6_RECVPKTINFO: i32 = 61;

// Darwin `PF_SYSTEM` (`xnu/bsd/sys/sys_domain.h`, `kern_control.h`, `kern_event.h`)
pub const SYSPROTO_EVENT: i32 = 1;
pub const SYSPROTO_CONTROL: i32 = 2;
pub const AF_SYS_CONTROL: u16 = 2;

pub const KEV_ANY_VENDOR: u32 = 0;
pub const KEV_VENDOR_APPLE: u32 = 1;
pub const KEV_NETWORK_CLASS: u32 = 1;
pub const KEV_IOKIT_CLASS: u32 = 2;
pub const KEV_SYSTEM_CLASS: u32 = 3;

// Darwin `bsd/net/if.h` complete standard interface flags (`IFF_*`, 16 bits)
pub const IFF_UP: i32 = 0x0001;
pub const IFF_BROADCAST: i32 = 0x0002;
pub const IFF_DEBUG: i32 = 0x0004;
pub const IFF_LOOPBACK: i32 = 0x0008;
pub const IFF_POINTOPOINT: i32 = 0x0010;
pub const IFF_NOTRAILERS: i32 = 0x0020;
pub const IFF_RUNNING: i32 = 0x0040;
pub const IFF_NOARP: i32 = 0x0080;
pub const IFF_PROMISC: i32 = 0x0100;
pub const IFF_ALLMULTI: i32 = 0x0200;
pub const IFF_OACTIVE: i32 = 0x0400;
pub const IFF_SIMPLEX: i32 = 0x0800;
pub const IFF_LINK0: i32 = 0x1000;
pub const IFF_LINK1: i32 = 0x2000;
pub const IFF_LINK2: i32 = 0x4000;
pub const IFF_ALTPHYS: i32 = IFF_LINK2;
pub const IFF_MULTICAST: i32 = 0x8000;

pub const LO0_IFF_FLAGS: i32 = IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_MULTICAST; // 0x8049
pub const EN0_IFF_FLAGS: i32 =
    IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_SIMPLEX | IFF_MULTICAST; // 0x8863

// Darwin 25 `bsd/net/if_private.h` extended interface flags (`IFEF_*`, 32 bits)
pub const IFEF_AUTOCONFIGURING: u32 = 0x0000_0001;
pub const IFEF_ENQUEUE_MULTI: u32 = 0x0000_0002;
pub const IFEF_DELAY_START: u32 = 0x0000_0004;
pub const IFEF_PROBE_CONNECTIVITY: u32 = 0x0000_0008;
pub const IFEF_ADV_REPORT: u32 = 0x0000_0010;
pub const IFEF_IPV6_DISABLED: u32 = 0x0000_0020;
pub const IFEF_ACCEPT_RTADV: u32 = 0x0000_0040;
pub const IFEF_TXSTART: u32 = 0x0000_0080;
pub const IFEF_RXPOLL: u32 = 0x0000_0100;
pub const IFEF_VLAN: u32 = 0x0000_0200;
pub const IFEF_BOND: u32 = 0x0000_0400;
pub const IFEF_ARPLL: u32 = 0x0000_0800;
pub const IFEF_CLAT46: u32 = 0x0000_1000;
pub const IFEF_NOAUTOIPV6LL: u32 = 0x0000_2000;
pub const IFEF_EXPENSIVE: u32 = 0x0000_4000;
pub const IFEF_IPV4_ROUTER: u32 = 0x0000_8000;
pub const IFEF_CLONE: u32 = 0x0001_0000;
pub const IFEF_LOCALNET_PRIVATE: u32 = 0x0002_0000;
pub const IFEF_SERVICE_TRIGGERED: u32 = IFEF_LOCALNET_PRIVATE;
pub const IFEF_IPV6_ND6ALT: u32 = 0x0004_0000;
pub const IFEF_RESTRICTED_RECV: u32 = 0x0008_0000;
pub const IFEF_AWDL: u32 = 0x0010_0000;
pub const IFEF_NOACKPRI: u32 = 0x0020_0000;
pub const IFEF_AWDL_RESTRICTED: u32 = 0x0040_0000;
pub const IFEF_2KCL: u32 = 0x0080_0000;
pub const IFEF_UNUSED1: u32 = 0x0100_0000;
pub const IFEF_UNUSED2: u32 = 0x0200_0000;
pub const IFEF_SKYWALK_NATIVE: u32 = 0x0400_0000;
pub const IFEF_3CA: u32 = 0x0800_0000;
pub const IFEF_SENDLIST: u32 = 0x1000_0000;
pub const IFEF_DIRECTLINK: u32 = 0x2000_0000;
pub const IFEF_QOSMARKING_ENABLED: u32 = 0x4000_0000;
pub const IFEF_UPDOWNCHANGE: u32 = 0x8000_0000;

/// Valid non-unused `IFEF_*` bitmask (`xnu-12377.121.6/bsd/net/if_private.h`).
pub const IFEF_VALID_MASK: u32 = !(IFEF_UNUSED1 | IFEF_UNUSED2);

// Darwin 25 `bsd/net/if_private.h` extra flags (`IFXF_*`)
pub const IFXF_LOW_INTERNET_UL: u32 = 0x0000_0010;
pub const IFXF_LOW_INTERNET_DL: u32 = 0x0000_0020;
pub const IFXF_CONSTRAINED: u32 = 0x0000_0200;
pub const IFXF_ULTRA_CONSTRAINED: u32 = 0x0000_8000;

// Darwin 25 `bsd/net/if.h` offload capability flags (`IFCAP_*`)
pub const IFCAP_RXCSUM: u32 = 0x0000_0001;
pub const IFCAP_TXCSUM: u32 = 0x0000_0002;
pub const IFCAP_VLAN_MTU: u32 = 0x0000_0004;
pub const IFCAP_VLAN_HWTAGGING: u32 = 0x0000_0008;
pub const IFCAP_JUMBO_MTU: u32 = 0x0000_0010;
pub const IFCAP_TSO4: u32 = 0x0000_0020;
pub const IFCAP_TSO6: u32 = 0x0000_0040;
pub const IFCAP_LRO: u32 = 0x0000_0080;
pub const IFCAP_AV: u32 = 0x0000_0100;
pub const IFCAP_TXSTATUS: u32 = 0x0000_0200;
pub const IFCAP_SKYWALK: u32 = 0x0000_0400;
pub const IFCAP_HW_TIMESTAMP: u32 = 0x0000_0800;
pub const IFCAP_SW_TIMESTAMP: u32 = 0x0000_1000;
pub const IFCAP_CSUM_PARTIAL: u32 = 0x0000_2000;
pub const IFCAP_CSUM_ZERO_INVERT: u32 = 0x0000_4000;
pub const IFCAP_LRO_NUM_SEG: u32 = 0x0000_8000;
pub const IFCAP_HWCSUM: u32 = IFCAP_RXCSUM | IFCAP_TXCSUM;
pub const IFCAP_TSO: u32 = IFCAP_TSO4 | IFCAP_TSO6;
pub const IFCAP_VALID: u32 = IFCAP_HWCSUM
    | IFCAP_TSO
    | IFCAP_LRO
    | IFCAP_VLAN_MTU
    | IFCAP_VLAN_HWTAGGING
    | IFCAP_JUMBO_MTU
    | IFCAP_AV
    | IFCAP_TXSTATUS
    | IFCAP_SKYWALK
    | IFCAP_SW_TIMESTAMP
    | IFCAP_HW_TIMESTAMP
    | IFCAP_CSUM_PARTIAL
    | IFCAP_CSUM_ZERO_INVERT
    | IFCAP_LRO_NUM_SEG;

// Darwin `bsd/netinet6/nd6.h` & `in6_var.h`
pub const ND6_IFF_PERFORMNUD: u32 = 0x0001;
pub const ND6_INFINITE_LIFETIME: u32 = 0xFFFF_FFFF;

// Darwin `bsd/net/if_types.h`
pub const IFT_ETHER: u8 = 0x06;
pub const IFT_LOOP: u8 = 0x18;

// Darwin `bsd/net/route.h` complete `RTM_*`, `RTF_*`, `RTA_*`
pub const RTM_VERSION: u8 = 5;
pub const RTM_ADD: u8 = 0x01;
pub const RTM_DELETE: u8 = 0x02;
pub const RTM_CHANGE: u8 = 0x03;
pub const RTM_GET: u8 = 0x04;
pub const RTM_LOSING: u8 = 0x05;
pub const RTM_REDIRECT: u8 = 0x06;
pub const RTM_MISS: u8 = 0x07;
pub const RTM_LOCK: u8 = 0x08;
pub const RTM_OLDADD: u8 = 0x09;
pub const RTM_OLDDEL: u8 = 0x0A;
pub const RTM_RESOLVE: u8 = 0x0B;
pub const RTM_NEWADDR: u8 = 0x0C;
pub const RTM_DELADDR: u8 = 0x0D;
pub const RTM_IFINFO: u8 = 0x0E;
pub const RTM_NEWMADDR: u8 = 0x0F;
pub const RTM_DELMADDR: u8 = 0x10;
pub const RTM_IFINFO2: u8 = 0x12;
pub const RTM_NEWMADDR2: u8 = 0x13;
pub const RTM_GET2: u8 = 0x14;

pub const RTF_UP: i32 = 0x0001;
pub const RTF_GATEWAY: i32 = 0x0002;
pub const RTF_HOST: i32 = 0x0004;
pub const RTF_REJECT: i32 = 0x0008;
pub const RTF_DYNAMIC: i32 = 0x0010;
pub const RTF_MODIFIED: i32 = 0x0020;
pub const RTF_DONE: i32 = 0x0040;
pub const RTF_DELCLONE: i32 = 0x0080;
pub const RTF_CLONING: i32 = 0x0100;
pub const RTF_XRESOLVE: i32 = 0x0200;
pub const RTF_LLINFO: i32 = 0x0400;
pub const RTF_STATIC: i32 = 0x0800;
pub const RTF_BLACKHOLE: i32 = 0x1000;
pub const RTF_NOIFREF: i32 = 0x2000;
pub const RTF_PROTO2: i32 = 0x4000;
pub const RTF_PROTO1: i32 = 0x8000;
pub const RTF_PRCLONING: i32 = 0x0001_0000;
pub const RTF_WASCLONED: i32 = 0x0002_0000;
pub const RTF_PROTO3: i32 = 0x0004_0000;
pub const RTF_PINNED: i32 = 0x0010_0000;
pub const RTF_LOCAL: i32 = 0x0020_0000;
pub const RTF_BROADCAST: i32 = 0x0040_0000;
pub const RTF_MULTICAST: i32 = 0x0080_0000;
pub const RTF_IFSCOPE: i32 = 0x0100_0000;
pub const RTF_CONDEMNED: i32 = 0x0200_0000;
pub const RTF_IFREF: i32 = 0x0400_0000;
pub const RTF_PROXY: i32 = 0x0800_0000;
pub const RTF_ROUTER: i32 = 0x1000_0000;
pub const RTF_DEAD: i32 = 0x2000_0000;
pub const RTF_GLOBAL: i32 = 0x4000_0000;

pub const RTA_DST: i32 = 0x01;
pub const RTA_GATEWAY: i32 = 0x02;
pub const RTA_NETMASK: i32 = 0x04;
pub const RTA_GENMASK: i32 = 0x08;
pub const RTA_IFP: i32 = 0x10;
pub const RTA_IFA: i32 = 0x20;
pub const RTA_AUTHOR: i32 = 0x40;
pub const RTA_BRD: i32 = 0x80;

// Darwin `bsd/sys/socket.h` `CTL_NET` (`4`), `PF_ROUTE` (`17`) operations
pub const NET_RT_DUMP: i32 = 1;
pub const NET_RT_FLAGS: i32 = 2;
pub const NET_RT_IFLIST: i32 = 3;
pub const NET_RT_STAT: i32 = 4;
pub const NET_RT_TRASH: i32 = 5;
pub const NET_RT_IFLIST2: i32 = 6;
pub const NET_RT_DUMP2: i32 = 7;

// Darwin socket `ioctl` commands (`bsd/sys/sockio.h`, `sockio_private.h`, `in6_var.h`, `kern_control.h`, `kern_event.h`)
pub const SIOCSIFFLAGS_DARWIN: u64 = 0x8020_6910;
pub const SIOCGIFFLAGS_DARWIN: u64 = 0xC020_6911;
pub const SIOCGIFADDR_DARWIN: u64 = 0xC020_6921;
pub const SIOCGIFDSTADDR_DARWIN: u64 = 0xC020_6922;
pub const SIOCGIFBRDADDR_DARWIN: u64 = 0xC020_6923;
pub const SIOCGIFCONF32_DARWIN: u64 = 0xC00C_6924;
pub const SIOCGIFCONF64_DARWIN: u64 = 0xC020_6924;
pub const SIOCGIFNETMASK_DARWIN: u64 = 0xC020_6925;
pub const SIOCGIFMETRIC_DARWIN: u64 = 0xC020_6917;
pub const SIOCGIFMTU_DARWIN: u64 = 0xC020_6933;
pub const SIOCGIFPHYS_DARWIN: u64 = 0xC020_6935;
pub const SIOCGIFMEDIA32_DARWIN: u64 = 0xC028_6938;
pub const SIOCGIFMEDIA64_DARWIN: u64 = 0xC02C_6938;
pub const SIOCGIFXMEDIA_DARWIN: u64 = 0xC02C_6948;
pub const SIOCGIFCAP_DARWIN: u64 = 0xC020_695B;
pub const SIOCGIFINDEX_DARWIN: u64 = 0xC020_6920;

pub const CTLIOCGCOUNT_DARWIN: u64 = 0x4004_4E02;
pub const CTLIOCGINFO_DARWIN: u64 = 0xC064_4E03;

pub const SIOCGKEVID_DARWIN: u64 = 0x4004_6501;
pub const SIOCSKEVFILT_DARWIN: u64 = 0x800C_6502;
pub const SIOCGKEVFILT_DARWIN: u64 = 0x400C_6503;
pub const SIOCGKEVVENDOR_DARWIN: u64 = 0xC068_6504;

// Low-16-bit `'i'` (`0x69xx`) IPv6 & CLAT46/NAT64 ioctl codes (`in6_var.h`, `sockio_private.h`)
pub const IOC_LOW_SIOCGIFADDR_IN6: u16 = 0x6921; // ('i' << 8) | 33
pub const IOC_LOW_SIOCGIFDSTADDR_IN6: u16 = 0x6922; // ('i' << 8) | 34
pub const IOC_LOW_SIOCGIFNETMASK_IN6: u16 = 0x6925; // ('i' << 8) | 37
pub const IOC_LOW_SIOCGIFAFLAG_IN6: u16 = 0x6949; // ('i' << 8) | 73
pub const IOC_LOW_SIOCGIFINFO_IN6: u16 = 0x694C; // ('i' << 8) | 76
pub const IOC_LOW_SIOCGIFALIFETIME_IN6: u16 = 0x6951; // ('i' << 8) | 81
pub const IOC_LOW_SIOCGIFSTAT_IN6: u16 = 0x6953; // ('i' << 8) | 83
pub const IOC_LOW_SIOCGIFSTAT_ICMP6: u16 = 0x6954; // ('i' << 8) | 84
pub const IOC_LOW_SIOCGDEFIFACE_IN6: u16 = 0x6956; // ('i' << 8) | 86
pub const IOC_LOW_SIOCSIFINFO_FLAGS: u16 = 0x6957; // ('i' << 8) | 87
pub const IOC_LOW_OSIOCGIFINFO_IN6: u16 = 0x696C; // ('i' << 8) | 108
pub const IOC_LOW_SIOCGIFNAT64PREFIX: u16 = 0x69C1; // ('i' << 8) | 193
pub const IOC_LOW_SIOCGIFCLAT46ADDR: u16 = 0x69C9; // ('i' << 8) | 201

// Darwin `pcblist_n` (`xnu/bsd/sys/socketvar.h`, `in_pcb.h`, `tcp_var.h`)
pub const XSO_SOCKET: u32 = 0x001;
pub const XSO_RCVBUF: u32 = 0x002;
pub const XSO_SNDBUF: u32 = 0x004;
pub const XSO_STATS: u32 = 0x008;
pub const XSO_INPCB: u32 = 0x010;
pub const XSO_TCPCB: u32 = 0x020;

pub const INP_IPV4: u8 = 0x1;
pub const INP_IPV6: u8 = 0x2;

// Darwin `TCPS_*` states (`xnu/bsd/netinet/tcp_fsm.h`) for `/usr/sbin/netstat`
pub const TCPS_CLOSED: i32 = 0;
pub const TCPS_LISTEN: i32 = 1;
pub const TCPS_SYN_SENT: i32 = 2;
pub const TCPS_SYN_RECEIVED: i32 = 3;
pub const TCPS_ESTABLISHED: i32 = 4;
pub const TCPS_CLOSE_WAIT: i32 = 5;
pub const TCPS_FIN_WAIT_1: i32 = 6;

/// Returns `true` if `mask` contains only defined (non-unused) Darwin 25 `IFEF_*` bits.
#[inline]
pub const fn is_valid_ifef_mask(mask: u32) -> bool {
    (mask & !IFEF_VALID_MASK) == 0
}

/// Returns the canonical Darwin `RTM_*` routing message name for `rtm_type`, or `"UNKNOWN"`.
#[inline]
pub const fn rtm_type_name(rtm_type: u8) -> &'static str {
    match rtm_type {
        RTM_ADD => "RTM_ADD",
        RTM_DELETE => "RTM_DELETE",
        RTM_CHANGE => "RTM_CHANGE",
        RTM_GET => "RTM_GET",
        RTM_LOSING => "RTM_LOSING",
        RTM_REDIRECT => "RTM_REDIRECT",
        RTM_MISS => "RTM_MISS",
        RTM_LOCK => "RTM_LOCK",
        RTM_OLDADD => "RTM_OLDADD",
        RTM_OLDDEL => "RTM_OLDDEL",
        RTM_RESOLVE => "RTM_RESOLVE",
        RTM_NEWADDR => "RTM_NEWADDR",
        RTM_DELADDR => "RTM_DELADDR",
        RTM_IFINFO => "RTM_IFINFO",
        RTM_NEWMADDR => "RTM_NEWMADDR",
        RTM_DELMADDR => "RTM_DELMADDR",
        RTM_IFINFO2 => "RTM_IFINFO2",
        RTM_NEWMADDR2 => "RTM_NEWMADDR2",
        RTM_GET2 => "RTM_GET2",
        _ => "UNKNOWN",
    }
}

// Wave 23 Track 2 (Phase 134): Darwin 25 (`xnu-12377.121.6`) `RTM_RTTUNIT`, `RTAX_*`,
// and `bsd/net/bpf.h` `BPF_*`, `DLT_*`, & LP64 `BIOC*` ioctl constants.
pub const RTM_RTTUNIT: u32 = 1_000_000;

pub const RTAX_DST: usize = 0;
pub const RTAX_GATEWAY: usize = 1;
pub const RTAX_NETMASK: usize = 2;
pub const RTAX_GENMASK: usize = 3;
pub const RTAX_IFP: usize = 4;
pub const RTAX_IFA: usize = 5;
pub const RTAX_AUTHOR: usize = 6;
pub const RTAX_BRD: usize = 7;
pub const RTAX_MAX: usize = 8;

// `xnu-12377.121.6/bsd/net/bpf.h` buffer/version/instruction limits
pub const BPF_MAXINSNS: u32 = 512;
pub const BPF_MAXBUFSIZE: u32 = 0x8_0000;
pub const BPF_MINBUFSIZE: u32 = 32;
pub const BPF_MAJOR_VERSION: u16 = 1;
pub const BPF_MINOR_VERSION: u16 = 1;

// `xnu-12377.121.6/bsd/net/bpf.h` link-layer data link types (`DLT_*`)
pub const DLT_NULL: u32 = 0;
pub const DLT_EN10MB: u32 = 1;
pub const DLT_EN3MB: u32 = 2;
pub const DLT_AX25: u32 = 3;
pub const DLT_PRONET: u32 = 4;
pub const DLT_CHAOS: u32 = 5;
pub const DLT_IEEE802: u32 = 6;
pub const DLT_ARCNET: u32 = 7;
pub const DLT_SLIP: u32 = 8;
pub const DLT_PPP: u32 = 9;
pub const DLT_FDDI: u32 = 10;
pub const DLT_RAW: u32 = 12;
pub const DLT_PFSYNC: u32 = 18;
pub const DLT_IEEE802_11: u32 = 105;
pub const DLT_LOOP: u32 = 108;
pub const DLT_PFLOG: u32 = 117;
pub const DLT_IEEE802_11_RADIO: u32 = 127;
pub const DLT_USER0: u32 = 147;
pub const DLT_USER1: u32 = 148;
pub const DLT_USER2: u32 = 149;
/// Apple Packet Tap link-layer type (libpcap `DLT_PKTAP = 258`; `pktap.h` documents the header,
/// while `xnu-12377.121.6/bsd/net/bpf.h` assigns `DLT_USER2 = 149`).
pub const DLT_PKTAP: u32 = 258;

// `xnu-12377.121.6/bsd/net/bpf.h` & `bsd/sys/ioccom.h` LP64 `BIOC*` ioctl encodings.
// Note: `struct bpf_dltlist` is declared under `#pragma pack(4)` => sizeof = 12 (`0x0C`).
pub const BIOCGBLEN: u64 = 0x4004_4266;
pub const BIOCSBLEN: u64 = 0xC004_4266;
pub const BIOCSETF: u64 = 0x8010_4267;
pub const BIOCFLUSH: u64 = 0x2000_4268;
pub const BIOCPROMISC: u64 = 0x2000_4269;
pub const BIOCGDLT: u64 = 0x4004_426A;
pub const BIOCGETIF: u64 = 0x4020_426B;
pub const BIOCSETIF: u64 = 0x8020_426C;
pub const BIOCSRTIMEOUT: u64 = 0x8010_426D;
pub const BIOCGRTIMEOUT: u64 = 0x4010_426E;
pub const BIOCGSTATS: u64 = 0x4008_426F;
pub const BIOCIMMEDIATE: u64 = 0x8004_4270;
pub const BIOCVERSION: u64 = 0x4004_4271;
pub const BIOCGRSIG: u64 = 0x4004_4272;
pub const BIOCSRSIG: u64 = 0x8004_4273;
pub const BIOCGHDRCMPLT: u64 = 0x4004_4274;
pub const BIOCSHDRCMPLT: u64 = 0x8004_4275;
pub const BIOCGSEESENT: u64 = 0x4004_4276;
pub const BIOCSSEESENT: u64 = 0x8004_4277;
pub const BIOCSDLT: u64 = 0x8004_4278;
pub const BIOCGDLTLIST: u64 = 0xC00C_4279;
pub const BIOCSETFNR: u64 = 0x8010_427E;
