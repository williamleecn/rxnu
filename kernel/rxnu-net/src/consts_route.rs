//! Darwin Routing (`AF_ROUTE`), Link-Layer (`AF_LINK`), Kernel Control (`AF_SYSTEM`),
//! Interface Flags (`IFF_*`) & `sysctl([CTL_NET, PF_ROUTE, ...])` Wire Constants (`Stage M37`).

pub const AF_LINK: u8 = 18;
pub const AF_ROUTE: u8 = 17;
pub const AF_INET6: u8 = 30;
pub const AF_SYSTEM: u8 = 32;

pub const SOCK_RAW: i32 = 3;

pub const IPPROTO_ICMPV6: u8 = 58;

pub const SYSPROTO_EVENT: i32 = 1;
pub const SYSPROTO_CONTROL: i32 = 2;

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
pub const RTF_LOCAL: i32 = 0x200000;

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

// Darwin socket `ioctl` commands (`bsd/sys/sockio.h` & `bsd/sys/kern_control.h`)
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
pub const CTLIOCGINFO_DARWIN: u64 = 0xC064_4E03;
