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
