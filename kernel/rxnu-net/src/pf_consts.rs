//! Darwin / OpenBSD Packet Filter (`/dev/pf`) Constants & Wire Sizes (`xnu/bsd/net/pfvar.h`).

/// `enum { PF_PASS, PF_DROP, PF_SCRUB, ... }` (`xnu/bsd/net/pfvar.h`).
pub const PF_PASS: u8 = 0;
pub const PF_DROP: u8 = 1;
pub const PF_SCRUB: u8 = 2;

/// `enum { PF_INOUT, PF_IN, PF_OUT }` (`xnu/bsd/net/pfvar.h`).
pub const PF_INOUT: u8 = 0;
pub const PF_IN: u8 = 1;
pub const PF_OUT: u8 = 2;

/// `keep_state` policy (`xnu/bsd/net/pfvar.h`).
pub const PF_STATE_NONE: u8 = 0;
pub const PF_STATE_NORMAL: u8 = 1;
pub const PF_STATE_MODULATE: u8 = 2;
pub const PF_STATE_SYNPROXY: u8 = 3;

/// Rule evaluation modifier flags.
pub const PFRULE_QUICK: u8 = 0x01;

/// `struct pf_status` dimensions & LP64 wire layout (`xnu/bsd/net/pfvar.h` lines 1674..1690).
pub const PFRES_MATCH: usize = 0;
pub const PFRES_MAX: usize = 17;
pub const LCNT_MAX: usize = 7;
pub const FCNT_STATE_SEARCH: usize = 0;
pub const FCNT_STATE_INSERT: usize = 1;
pub const FCNT_STATE_REMOVALS: usize = 2;
pub const FCNT_MAX: usize = 3;
pub const SCNT_MAX: usize = 3;
pub const PF_IFNAMSIZ: usize = 16;
pub const PF_MD5_DIGEST_LENGTH: usize = 16;
pub const PF_STATUS_SIZE: usize = 440;

pub const PF_STATUS_OFF_COUNTERS: usize = 0; // 17 * 8 = 136
pub const PF_STATUS_OFF_LCOUNTERS: usize = 136; // 7 * 8 = 56
pub const PF_STATUS_OFF_FCOUNTERS: usize = 192; // 3 * 8 = 24
pub const PF_STATUS_OFF_SCOUNTERS: usize = 216; // 3 * 8 = 24
pub const PF_STATUS_OFF_PCOUNTERS: usize = 240; // 2*2*3 * 8 = 96
pub const PF_STATUS_OFF_BCOUNTERS: usize = 336; // 2*2 * 8 = 32
pub const PF_STATUS_OFF_STATEID: usize = 368; // u64
pub const PF_STATUS_OFF_RUNNING: usize = 376; // u32
pub const PF_STATUS_OFF_STATES: usize = 380; // u32
pub const PF_STATUS_OFF_SRC_NODES: usize = 384; // u32
pub const PF_STATUS_OFF_SINCE: usize = 392; // u64 (8-byte aligned)
pub const PF_STATUS_OFF_DEBUG: usize = 400; // u32
pub const PF_STATUS_OFF_HOSTID: usize = 404; // u32
pub const PF_STATUS_OFF_IFNAME: usize = 408; // [u8; 16]
pub const PF_STATUS_OFF_CHKSUM: usize = 424; // [u8; 16]

/// Fixed-size compact 96-byte rule `ioctl` wire struct (`PfRuleIoctlWire`) & 64-byte state wire struct (`PfStateWire`).
pub const PF_RULE_IOCTL_WIRE_SIZE: usize = 96;
pub const PF_STATE_WIRE_SIZE: usize = 64;
pub const PF_STATES_IOCTL_WIRE_SIZE: usize = 16;

/// `/dev/pf` Darwin `'D'` (`0x44`) `ioctl` commands (`xnu/bsd/net/pfvar.h`).
pub const DIOCSTART: u64 = 0x2000_4401;
pub const DIOCSTOP: u64 = 0x2000_4402;
pub const DIOCGETSTATUS: u64 = 0xC1B8_4415;
pub const DIOCCLRSTATUS: u64 = 0x2000_4416;
pub const DIOCCLRRULECTRS: u64 = 0x2000_4426;

pub const DIOCADDRULE_LITE: u64 = 0xC060_4404;
pub const DIOCGETRULES_LITE: u64 = 0xC060_4406;
pub const DIOCGETRULE_LITE: u64 = 0xC060_4407;
pub const DIOCCLRSTATES_LITE: u64 = 0xC008_4412;
pub const DIOCGETSTATES_LITE: u64 = 0xC010_4419;
pub const DIOCBEGINRULES_LITE: u64 = 0xC008_4451;
pub const DIOCCOMMITRULES_LITE: u64 = 0x8008_4452;
