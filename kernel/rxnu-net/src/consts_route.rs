//! Darwin Routing (`AF_ROUTE`), Link-Layer (`AF_LINK`), Dual-Stack IPv6 (`AF_INET6`),
//! Kernel Control/Event (`AF_SYSTEM` / `PF_SYSTEM`), Interface Flags (`IFF_*`), `SIOCGIF*_IN6`,
//! & `sysctl` (`NET_RT_*`, `pcblist_n` `XSO_*`) Wire Constants (`Stage M37` & `Stage M44`).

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

// Darwin `bsd/net/if.h` interface flags (`IFF_*`)
pub const IFF_UP: i32 = 0x0001;
pub const IFF_BROADCAST: i32 = 0x0002;
pub const IFF_LOOPBACK: i32 = 0x0008;
pub const IFF_RUNNING: i32 = 0x0040;
pub const IFF_SIMPLEX: i32 = 0x0800;
pub const IFF_MULTICAST: i32 = 0x8000;

pub const LO0_IFF_FLAGS: i32 = IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_MULTICAST; // 0x8049
pub const EN0_IFF_FLAGS: i32 =
    IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_SIMPLEX | IFF_MULTICAST; // 0x8863

// Darwin `bsd/netinet6/nd6.h` & `in6_var.h`
pub const ND6_IFF_PERFORMNUD: u32 = 0x0001;
pub const ND6_INFINITE_LIFETIME: u32 = 0xFFFF_FFFF;

// Darwin `bsd/net/if_types.h`
pub const IFT_ETHER: u8 = 0x06;
pub const IFT_LOOP: u8 = 0x18;

// Darwin `bsd/net/route.h`
pub const RTM_VERSION: u8 = 5;
pub const RTM_ADD: u8 = 0x01;
pub const RTM_DELETE: u8 = 0x02;
pub const RTM_CHANGE: u8 = 0x03;
pub const RTM_GET: u8 = 0x04;
pub const RTM_NEWADDR: u8 = 0x0C;
pub const RTM_DELADDR: u8 = 0x0D;
pub const RTM_IFINFO: u8 = 0x0E;
pub const RTM_IFINFO2: u8 = 0x12;

pub const RTF_UP: i32 = 0x0001;
pub const RTF_GATEWAY: i32 = 0x0002;
pub const RTF_HOST: i32 = 0x0004;
pub const RTF_DONE: i32 = 0x0040;
pub const RTF_CLONING: i32 = 0x0100;
pub const RTF_STATIC: i32 = 0x0800;
pub const RTF_IFSCOPE: i32 = 0x0100_0000;
pub const RTF_LOCAL: i32 = 0x0020_0000;

pub const RTA_DST: i32 = 0x01;
pub const RTA_GATEWAY: i32 = 0x02;
pub const RTA_NETMASK: i32 = 0x04;
pub const RTA_IFP: i32 = 0x10;
pub const RTA_IFA: i32 = 0x20;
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
