//! Ethernet, IPv4, TCP/UDP, BSD Socket & DHCP Protocol Constants.

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

// Darwin `AF_*` address families (`xnu-12377.121.6/bsd/sys/socket.h`)
// Note: `AF_ROUTE` (17), `AF_LINK` (18), `AF_INET6` (30), and `AF_SYSTEM` (32)
// are defined in `consts_route.rs` and re-exported at the crate root.
pub const AF_UNSPEC: u8 = 0;
pub const AF_UNIX: u8 = 1;
pub const AF_LOCAL: u8 = AF_UNIX;
pub const AF_INET: u8 = 2;
pub const AF_IMPLINK: u8 = 3;
pub const AF_PUP: u8 = 4;
pub const AF_CHAOS: u8 = 5;
pub const AF_NS: u8 = 6;
pub const AF_ISO: u8 = 7;
pub const AF_OSI: u8 = AF_ISO;
pub const AF_ECMA: u8 = 8;
pub const AF_DATAKIT: u8 = 9;
pub const AF_CCITT: u8 = 10;
pub const AF_SNA: u8 = 11;
pub const AF_DECNET: u8 = 12;
pub const AF_DLI: u8 = 13;
pub const AF_LAT: u8 = 14;
pub const AF_HYLINK: u8 = 15;
pub const AF_APPLETALK: u8 = 16;
pub const AF_COIP: u8 = 20;
pub const AF_CNT: u8 = 21;
pub const AF_IPX: u8 = 23;
pub const AF_SIP: u8 = 24;
pub const AF_NDRV: u8 = 27;
pub const AF_ISDN: u8 = 28;
pub const AF_E164: u8 = AF_ISDN;
pub const AF_NATM: u8 = 31;
pub const AF_NETBIOS: u8 = 33;
pub const AF_PPP: u8 = 34;
pub const AF_RESERVED_36: u8 = 36;
pub const AF_IEEE80211: u8 = 37;
pub const AF_UTUN: u8 = 38;
pub const AF_VSOCK: u8 = 40;
pub const AF_MAX: u8 = 41;

pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;

// BSD `shutdown(2)` directional half-close modes (`xnu/bsd/sys/socket.h`)
pub const SHUT_RD: i32 = 0;
pub const SHUT_WR: i32 = 1;
pub const SHUT_RDWR: i32 = 2;

// Darwin `SOL_SOCKET` (`0xFFFF`) option identifiers (`xnu/bsd/sys/socket.h`)
pub const SOL_SOCKET_DARWIN: i32 = 0xFFFF;
pub const SO_REUSEADDR: i32 = 0x0004;
pub const SO_KEEPALIVE: i32 = 0x0008;
pub const SO_LINGER: i32 = 0x0080;
pub const SO_REUSEPORT: i32 = 0x0200;
pub const SO_SNDBUF: i32 = 0x1001;
pub const SO_RCVBUF: i32 = 0x1002;
pub const SO_ERROR: i32 = 0x1007;
pub const SO_TYPE: i32 = 0x1008;
pub const SO_NREAD: i32 = 0x1020;
pub const SO_NOSIGPIPE: i32 = 0x1022;
pub const SO_NWRITE: i32 = 0x1024;
pub const SO_REUSESHAREUID: i32 = 0x1025;
pub const SO_RANDOMPORT: i32 = 0x1082;
pub const SO_NP_EXTENSIONS: i32 = 0x1083;
pub const SO_TRAFFIC_CLASS: i32 = 0x1086;
pub const SO_DELEGATED: i32 = 0x1107;
pub const SO_DELEGATED_UUID: i32 = 0x1108;
pub const SO_NECP_ATTRIBUTES: i32 = 0x1109;
pub const SO_NECP_CLIENTUUID: i32 = 0x1111;
pub const SO_NET_SERVICE_TYPE: i32 = 0x1116;
pub const SO_NECP_LISTENUUID: i32 = 0x1120;

// Darwin `AF_UNIX` `SOL_LOCAL` (`0`) options (`xnu-12377.121.6/bsd/sys/un.h`)
pub const SOL_LOCAL: i32 = 0;
pub const LOCAL_PEERCRED: i32 = 0x001;
pub const LOCAL_PEERPID: i32 = 0x002;
pub const LOCAL_PEEREPID: i32 = 0x003;
pub const LOCAL_PEERUUID: i32 = 0x004;
pub const LOCAL_PEEREUUID: i32 = 0x005;
pub const LOCAL_PEERTOKEN: i32 = 0x006;

// Darwin `MSG_*` constants (`xnu-12377.121.6/bsd/sys/socket.h`)
pub const MSG_OOB: i32 = 0x0001;
pub const MSG_PEEK: i32 = 0x0002;
pub const MSG_DONTROUTE: i32 = 0x0004;
pub const MSG_EOR: i32 = 0x0008;
pub const MSG_TRUNC: i32 = 0x0010;
pub const MSG_CTRUNC: i32 = 0x0020;
pub const MSG_WAITALL: i32 = 0x0040;
pub const MSG_DONTWAIT: i32 = 0x0080;
pub const MSG_EOF: i32 = 0x0100;
pub const MSG_WAITSTREAM: i32 = 0x0200;
pub const MSG_FLUSH: i32 = 0x0400;
pub const MSG_HOLD: i32 = 0x0800;
pub const MSG_SEND: i32 = 0x1000;
pub const MSG_HAVEMORE: i32 = 0x2000;
pub const MSG_RCVMORE: i32 = 0x4000;
pub const MSG_NEEDSA: i32 = 0x0001_0000;
pub const MSG_NOSIGNAL: i32 = 0x0008_0000;
pub const MSG_USEUPCALL: i32 = 0x8000_0000u32 as i32;

// Darwin `SCM_*` control message types (`xnu-12377.121.6/bsd/sys/{socket.h, socket_private.h}`)
pub const SCM_RIGHTS: i32 = 0x0001;
pub const SCM_TIMESTAMP: i32 = 0x0002;
pub const SCM_CREDS: i32 = 0x0003;
pub const SCM_TIMESTAMP_MONOTONIC: i32 = 0x0004;
/// `xnu-12377.121.6/bsd/sys/socket_private.h` line 573
pub const SCM_TIMESTAMP_CONTINUOUS: i32 = 0x0007;

// Darwin `SIOCGIFEFLAGS` (`xnu-12377.121.6/bsd/sys/sockio_private.h`)
pub const SIOCGIFEFLAGS_DARWIN: u64 = 0xC020_698E;

// IANA / Darwin ephemeral client port range (`49152..=65535`)
pub const EPHEMERAL_PORT_MIN: u16 = 49_152;
pub const EPHEMERAL_PORT_MAX: u16 = 65_535;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

pub const DEFAULT_TCP_WINDOW: usize = 65535;
pub const TCP_DEFAULT_MSS: u32 = 1460;
pub const DHCP_MSG_DISCOVER: u8 = 1;
pub const DHCP_MSG_OFFER: u8 = 2;
pub const DHCP_MSG_REQUEST: u8 = 3;
pub const DHCP_MSG_ACK: u8 = 5;

// TRACK7_PATCH_APPLIED — Darwin 25 (`xnu-12377.121.6`) complete socket option constants
pub const SOL_SOCKET: i32 = SOL_SOCKET_DARWIN;
pub const SO_DEBUG: i32 = 0x0001;
pub const SO_ACCEPTCONN: i32 = 0x0002;
pub const SO_DONTROUTE: i32 = 0x0010;
pub const SO_BROADCAST: i32 = 0x0020;
pub const SO_USELOOPBACK: i32 = 0x0040;
pub const SO_OOBINLINE: i32 = 0x0100;
pub const SO_TIMESTAMP: i32 = 0x0400;
pub const SO_TIMESTAMP_MONOTONIC: i32 = 0x0800;
pub const SO_ACCEPTFILTER: i32 = 0x1000;
pub const SO_SNDLOWAT: i32 = 0x1003;
pub const SO_RCVLOWAT: i32 = 0x1004;
pub const SO_SNDTIMEO: i32 = 0x1005;
pub const SO_RCVTIMEO: i32 = 0x1006;
pub const SO_NKE: i32 = 0x1021;
pub const SO_NOADDRERR: i32 = 0x1023;
pub const SO_NOTIFYCONFLICT: i32 = 0x1026;
pub const SO_UPCALLCLOSEWAIT: i32 = 0x1027;
pub const SO_LINGER_SEC: i32 = 0x1080;
pub const SO_RESTRICTIONS: i32 = 0x1081;
pub const SO_NUMRCVPKT: i32 = 0x1112;
pub const SO_NETSVC_MARKING_LEVEL: i32 = 0x1119;
pub const SO_RESOLVER_SIGNATURE: i32 = 0x1131;
pub const SO_BINDTODEVICE: i32 = 0x1134;
pub const SO_DONTTRUNC: i32 = 0x2000;
pub const SO_WANTMORE: i32 = 0x4000;
pub const SO_WANTOOBFLAG: i32 = 0x8000;

// `IPPROTO_IP` (`0`) options (`xnu-12377.121.6/bsd/netinet/in.h`)
pub const IPPROTO_IP: i32 = 0;
pub const IP_OPTIONS: i32 = 1;
pub const IP_HDRINCL: i32 = 2;
pub const IP_TOS: i32 = 3;
pub const IP_TTL: i32 = 4;
pub const IP_RECVOPTS: i32 = 5;
pub const IP_RECVRETOPTS: i32 = 6;
pub const IP_RECVDSTADDR: i32 = 7;
pub const IP_RETOPTS: i32 = 8;
pub const IP_MULTICAST_IF: i32 = 9;
pub const IP_MULTICAST_TTL: i32 = 10;
pub const IP_MULTICAST_LOOP: i32 = 11;
pub const IP_ADD_MEMBERSHIP: i32 = 12;
pub const IP_DROP_MEMBERSHIP: i32 = 13;
pub const IP_PORTRANGE: i32 = 19;
pub const IP_RECVIF: i32 = 20;
pub const IP_STRIPHDR: i32 = 23;
pub const IP_RECVTTL: i32 = 24;
pub const IP_BOUND_IF: i32 = 25;
pub const IP_PKTINFO: i32 = 26;
pub const IP_RECVPKTINFO: i32 = 26;
pub const IP_RECVTOS: i32 = 27;
pub const IP_DONTFRAG: i32 = 28;
pub const IP_MULTICAST_IFINDEX: i32 = 66;

// Additional `IPPROTO_IPV6` (`41`) options (`xnu-12377.121.6/bsd/netinet6/in6.h`)
// Note: `IPV6_UNICAST_HOPS` (4), `IPV6_MULTICAST_IF` (9), `IPV6_MULTICAST_HOPS` (10),
// `IPV6_2292PKTINFO` (19), `IPV6_2292HOPLIMIT` (20), `IPV6_V6ONLY` (27),
// `IPV6_RECVTCLASS` (35), `IPV6_TCLASS` (36), `IPV6_RECVHOPLIMIT` (37),
// `IPV6_3542PKTINFO` (46), `IPV6_3542HOPLIMIT` (47), and `IPV6_RECVPKTINFO` (61)
// are defined in `consts_route.rs` and re-exported at the crate root.
pub const IPV6_MULTICAST_LOOP: i32 = 11;
pub const IPV6_JOIN_GROUP: i32 = 12;
pub const IPV6_LEAVE_GROUP: i32 = 13;
pub const IPV6_PORTRANGE: i32 = 14;
pub const IPV6_2292NEXTHOP: i32 = 21;
pub const IPV6_2292HOPOPTS: i32 = 22;
pub const IPV6_2292DSTOPTS: i32 = 23;
pub const IPV6_2292RTHDR: i32 = 24;
pub const IPV6_2292PKTOPTIONS: i32 = 25;
pub const IPV6_PKTINFO: i32 = 46;
pub const IPV6_HOPLIMIT: i32 = 47;
pub const IPV6_CHECKSUM: i32 = 26;
pub const IPV6_DONTFRAG: i32 = 62;
pub const IPV6_PREFER_TEMPADDR: i32 = 63;
pub const IPV6_BOUND_IF: i32 = 125;

// `IPPROTO_TCP` (`6`) options (`xnu-12377.121.6/bsd/netinet/{tcp.h, tcp_private.h}`)
pub const TCP_NODELAY: i32 = 0x01;
pub const TCP_MAXSEG: i32 = 0x02;
pub const TCP_NOPUSH: i32 = 0x04;
pub const TCP_NOOPT: i32 = 0x08;
pub const TCP_KEEPALIVE: i32 = 0x10;
pub const TCP_CONNECTIONTIMEOUT: i32 = 0x20;
pub const TCP_RXT_CONNDROPTIME: i32 = 0x80;
pub const TCP_RXT_FINDROP: i32 = 0x100;
pub const TCP_KEEPINTVL: i32 = 0x101;
pub const TCP_KEEPCNT: i32 = 0x102;
pub const TCP_SENDMOREACKS: i32 = 0x103;
pub const TCP_ENABLE_ECN: i32 = 0x104;
pub const TCP_FASTOPEN: i32 = 0x105;
pub const TCP_CONNECTION_INFO: i32 = 0x106;
pub const TCP_INFO: i32 = 0x200;
pub const TCP_NOTSENT_LOWAT: i32 = 0x201;
pub const TCP_MEASURE_SND_BW: i32 = 0x202;
pub const TCP_MEASURE_BW_BURST: i32 = 0x203;
pub const TCP_PEER_PID: i32 = 0x204;
pub const TCP_ADAPTIVE_READ_TIMEOUT: i32 = 0x205;
pub const TCP_ADAPTIVE_WRITE_TIMEOUT: i32 = 0x207;
pub const TCP_NOTIMEWAIT: i32 = 0x208;
pub const TCP_DISABLE_BLACKHOLE_DETECTION: i32 = 0x209;
pub const TCP_ECN_MODE: i32 = 0x210;
pub const TCP_KEEPALIVE_OFFLOAD: i32 = 0x211;
pub const TCP_NOTIFY_ACKNOWLEDGEMENT: i32 = 0x212;
pub const TCP_RXT_MINIMUM_TIMEOUT: i32 = 0x215;
pub const TCP_RXT_MINIMUM_TIMEOUT_LIMIT: i32 = 5 * 60;
/// `xnu-12377.121.6/bsd/netinet/tcp_private.h` line 141 (`TCP_FASTOPEN_FORCE_ENABLE`).
pub const TCP_FASTOPEN_FORCE_ENABLE: i32 = 0x218;
pub const TCP_ENABLE_L4S: i32 = 0x21B;

// `TCP_ECN_MODE` values (`xnu-12377.121.6/bsd/netinet/tcp_private.h`)
pub const ECN_MODE_DEFAULT: i32 = 0x0;
pub const ECN_MODE_ENABLE: i32 = 0x1;
pub const ECN_MODE_DISABLE: i32 = 0x2;

// `tcp_connection_info.tcpi_flags` (`xnu-12377.121.6/bsd/netinet/tcp.h`)
pub const TCPCI_FLAG_LOSSRECOVERY: u32 = 0x0000_0001;
pub const TCPCI_FLAG_REORDERING_DETECTED: u32 = 0x0000_0002;
// `tcp_info.tcpi_flags` (`xnu-12377.121.6/bsd/netinet/tcp_private.h`)
pub const TCPI_FLAG_LOSSRECOVERY: u32 = 0x01;

// Wave 23 Track 2 (Phase 134): Darwin 25 (`xnu-12377.121.6`) complete `IPPROTO_*`,
// `IPV6_*`, `ICMP6_*`, `MLD_*`, and `ND_*` constants.
// Note: `IPPROTO_IP` (0), `IPPROTO_ICMP` (1), `IPPROTO_TCP` (6), `IPPROTO_UDP` (17)
// are defined above; `IPPROTO_IPV6` (41), `IPPROTO_ICMPV6` (58), `ICMP6_ECHO_REQUEST` (128),
// and `ICMP6_ECHO_REPLY` (129) are defined in `consts_route.rs`.

// `xnu-12377.121.6/bsd/netinet/in.h` protocol numbers
pub const IPPROTO_HOPOPTS: i32 = 0;
pub const IPPROTO_IGMP: u8 = 2;
pub const IPPROTO_IPV4: u8 = 4;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_ESP: u8 = 50;
pub const IPPROTO_AH: u8 = 51;
pub const IPPROTO_NONE: u8 = 59;
pub const IPPROTO_DSTOPTS: u8 = 60;
pub const IPPROTO_SCTP: u8 = 132;
pub const IPPROTO_RAW: u8 = 255;

// `xnu-12377.121.6/bsd/netinet6/in6.h` remaining `IPV6_*` & `ICMP6_FILTER` options
pub const IPV6_SOCKOPT_RESERVED1: i32 = 3;
pub const IPV6_RECVDSTADDR: i32 = 7;
pub const ICMP6_FILTER: i32 = 18;
pub const IPV6_IPSEC_POLICY: i32 = 28;
pub const IPV6_FAITH: i32 = 29;
pub const IPV6_RECVRTHDR: i32 = 38;
pub const IPV6_RECVHOPOPTS: i32 = 39;
pub const IPV6_RECVDSTOPTS: i32 = 40;
pub const IPV6_USE_MIN_MTU: i32 = 42;
pub const IPV6_RECVPATHMTU: i32 = 43;
pub const IPV6_PATHMTU: i32 = 44;
pub const IPV6_REACHCONF: i32 = 45;
pub const IPV6_3542NEXTHOP: i32 = 48;
pub const IPV6_3542HOPOPTS: i32 = 49;
pub const IPV6_3542DSTOPTS: i32 = 50;
pub const IPV6_3542RTHDR: i32 = 51;
pub const IPV6_NEXTHOP: i32 = IPV6_3542NEXTHOP;
pub const IPV6_HOPOPTS: i32 = IPV6_3542HOPOPTS;
pub const IPV6_DSTOPTS: i32 = IPV6_3542DSTOPTS;
pub const IPV6_RTHDR: i32 = IPV6_3542RTHDR;
pub const IPV6_RTHDR_LOOSE: i32 = 0;
pub const IPV6_RTHDR_STRICT: i32 = 1;
pub const IPV6_RTHDR_TYPE_0: i32 = 0;

// `xnu-12377.121.6/bsd/netinet/icmp6.h` message types & error codes
pub const ICMP6_DST_UNREACH: u8 = 1;
pub const ICMP6_PACKET_TOO_BIG: u8 = 2;
pub const ICMP6_TIME_EXCEEDED: u8 = 3;
pub const ICMP6_PARAM_PROB: u8 = 4;

pub const MLD_LISTENER_QUERY: u8 = 130;
pub const MLD_LISTENER_REPORT: u8 = 131;
pub const MLD_LISTENER_DONE: u8 = 132;
pub const MLD_LISTENER_REDUCTION: u8 = MLD_LISTENER_DONE;

pub const ND_ROUTER_SOLICIT: u8 = 133;
pub const ND_ROUTER_ADVERT: u8 = 134;
pub const ND_NEIGHBOR_SOLICIT: u8 = 135;
pub const ND_NEIGHBOR_ADVERT: u8 = 136;
pub const ND_REDIRECT: u8 = 137;

pub const ICMP6_DST_UNREACH_NOROUTE: u8 = 0;
pub const ICMP6_DST_UNREACH_ADMIN: u8 = 1;
pub const ICMP6_DST_UNREACH_BEYONDSCOPE: u8 = 2;
pub const ICMP6_DST_UNREACH_ADDR: u8 = 3;
pub const ICMP6_DST_UNREACH_NOPORT: u8 = 4;

pub const ICMP6_TIME_EXCEED_TRANSIT: u8 = 0;
pub const ICMP6_TIME_EXCEED_REASSEMBLY: u8 = 1;

pub const ICMP6_PARAMPROB_HEADER: u8 = 0;
pub const ICMP6_PARAMPROB_NEXTHEADER: u8 = 1;
pub const ICMP6_PARAMPROB_OPTION: u8 = 2;
pub const ICMP6_PARAMPROB_FIRSTFRAG_INCOMP_HDR: u8 = 3;
