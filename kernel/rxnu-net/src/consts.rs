//! Ethernet, IPv4, TCP/UDP, BSD Socket & DHCP Protocol Constants.

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

pub const AF_INET: u8 = 2;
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

// Darwin `MSG_*` & `SCM_*` constants (`xnu-12377.121.6/bsd/sys/socket.h`)
pub const MSG_TRUNC: i32 = 0x0010;
pub const SCM_TIMESTAMP: i32 = 0x0002;
pub const SCM_CREDS: i32 = 0x0003;
pub const SCM_TIMESTAMP_MONOTONIC: i32 = 0x0004;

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
pub const TCP_NOTSENT_LOWAT: i32 = 0x201;
pub const TCP_ADAPTIVE_READ_TIMEOUT: i32 = 0x205;
pub const TCP_ADAPTIVE_WRITE_TIMEOUT: i32 = 0x207;
