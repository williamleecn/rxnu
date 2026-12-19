#![forbid(unsafe_code)]

//! Stage M127 (`v24.2.0`, Phase XXVI) — Darwin `BPF` (`/dev/bpf0..bpf3`, `xnu/bsd/net/bpf.h`)
//! Classic Bytecode Opcodes, Data-Link Types (`DLT_NULL`, `DLT_EN10MB`, `DLT_RAW`), `BIOC*`
//! Character Device `ioctl` Commands, Wire Codecs (`BpfInsnWire` `8B`, `BpfHdrWire` `18B`/`20B`
//! `BPF_WORDALIGN`, `BpfStatWire` `8B`, `BpfProgramWire` `16B`), & `sysctl kern.bpf_capture_summary`
//! (`[1, 208]`) Constants.

#[path = "bpf_filter_consts_p65.rs"]
mod bpf_filter_consts_p65;
pub use self::bpf_filter_consts_p65::*;

/// Canonical primary Darwin BPF character device node (`/dev/bpf0`).
pub const DEV_BPF0_PATH: &str = "/dev/bpf0";

/// Secondary Darwin BPF character device node (`/dev/bpf1`).
pub const DEV_BPF1_PATH: &str = "/dev/bpf1";

/// Tertiary Darwin BPF character device node (`/dev/bpf2`).
pub const DEV_BPF2_PATH: &str = "/dev/bpf2";

/// Quaternary Darwin BPF character device node (`/dev/bpf3`).
pub const DEV_BPF3_PATH: &str = "/dev/bpf3";

/// Number of cloneable `/dev/bpf0..bpf3` capture slots supported by `BpfFilterSubsystem`.
pub const MAX_BPF_SLOTS: usize = 4;

/// Ordered table of `/dev/bpf0..bpf3` character device paths indexed by `slot_id` (`0..4`).
pub const DEV_BPF_PATHS: [&str; MAX_BPF_SLOTS] = [
    DEV_BPF0_PATH,
    DEV_BPF1_PATH,
    DEV_BPF2_PATH,
    DEV_BPF3_PATH,
];

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.bpf_capture_summary` (`[1, 208]`).
pub const KERN_BPF_CAPTURE_SUMMARY_OID: i32 = 208;

/// Maximum classic BPF program length accepted by `BIOCSETF` (`xnu/bsd/net/bpf.h` `BPF_MAXINSNS`).
pub const BPF_MAXINSNS: usize = 512;

/// Default per-buffer Store/Hold capture ring capacity in bytes (`32 KiB`, `xnu/bsd/net/bpf.h`).
pub const BPF_DEFAULT_BUFLEN: u32 = 32768;

/// Minimum clamping bound for `BIOCSBLEN` capture buffer sizing (`64` bytes).
pub const BPF_MIN_BUFLEN: u32 = 64;

/// Maximum clamping bound for `BIOCSBLEN` capture buffer sizing (`1 MiB`).
pub const BPF_MAX_BUFLEN: u32 = 1_048_576;

/// Default accept-all snaplen applied when no filter program is installed on an open BPF slot.
pub const BPF_DEFAULT_ACCEPT_ALL_SNAPLEN: u32 = 65_535;

/// Maximum single tapped or injected packet frame size (`65535` bytes).
pub const BPF_MAX_PACKET_LEN: usize = 65_535;

/// 4-byte `BPF_WORDALIGN` record alignment boundary (`sizeof(int32_t)` on Darwin LP64).
pub const BPF_ALIGNMENT: usize = 4;

/// Serialized wire size of a single classic BPF instruction (`struct bpf_insn`, `8` bytes).
pub const BPF_INSN_WIRE_LEN: usize = 8;

/// Serialized wire size of Darwin `struct bpf_stat` (`bs_recv: u32, bs_drop: u32`, `8` bytes).
pub const BPF_STAT_WIRE_LEN: usize = 8;

/// Raw unpadded field size of Darwin `struct bpf_hdr` (`8 + 4 + 4 + 2 = 18` bytes).
pub const BPF_HDR_RAW_LEN: usize = 18;

/// `BPF_WORDALIGN(18)` wire header length prepended to every captured packet (`20` bytes).
pub const BPF_HDR_WIRE_LEN: usize = 20;

/// Serialized LP64 wire size of Darwin `struct bpf_program` (`bf_len: u32, pad: u32, bf_insns: u64`, `16` bytes).
pub const BPF_PROGRAM_WIRE_LEN: usize = 16;

/// Serialized `struct ifreq` payload size used by `BIOCGETIF` / `BIOCSETIF` (`32` bytes).
pub const BPF_IFREQ_WIRE_LEN: usize = 32;

/// `IFNAMSIZ` interface name prefix width inside `struct ifreq` (`16` bytes).
pub const BPF_IFNAMESIZ: usize = 16;

/// BSD loopback / `utun` 4-byte address-family encapsulation (`DLT_NULL = 0`, `xnu/bsd/net/bpf.h`).
pub const DLT_NULL: u32 = 0;

/// IEEE 802.3 Ethernet II (`10Mb` and above) data-link type (`DLT_EN10MB = 1`, `xnu/bsd/net/bpf.h`).
pub const DLT_EN10MB: u32 = 1;

/// Raw IPv4/IPv6 L3 packet encapsulation (`DLT_RAW = 12`, `xnu/bsd/net/bpf.h`).
pub const DLT_RAW: u32 = 12;

/// `BPF_LD | BPF_W | BPF_ABS` (`0x20`): load big-endian `u32` at packet byte offset `k` into `A`.
pub const BPF_LD_W_ABS: u16 = 0x20;

/// `BPF_LD | BPF_H | BPF_ABS` (`0x28`): load big-endian `u16` at packet byte offset `k` into `A`.
pub const BPF_LD_H_ABS: u16 = 0x28;

/// `BPF_LD | BPF_B | BPF_ABS` (`0x30`): load `u8` at packet byte offset `k` into `A`.
pub const BPF_LD_B_ABS: u16 = 0x30;

/// `BPF_LD | BPF_W | BPF_LEN` (`0x80`): load total packet byte length into accumulator `A`.
pub const BPF_LD_W_LEN: u16 = 0x80;

/// `BPF_JMP | BPF_JA` (`0x05`): unconditional forward jump `pc += 1 + k`.
pub const BPF_JMP_JA: u16 = 0x05;

/// `BPF_JMP | BPF_JEQ | BPF_K` (`0x15`): conditional jump `if A == k { +jt } else { +jf }`.
pub const BPF_JMP_JEQ_K: u16 = 0x15;

/// `BPF_JMP | BPF_JGT | BPF_K` (`0x25`): conditional jump `if A > k { +jt } else { +jf }`.
pub const BPF_JMP_JGT_K: u16 = 0x25;

/// `BPF_JMP | BPF_JSET | BPF_K` (`0x45`): conditional jump `if (A & k) != 0 { +jt } else { +jf }`.
pub const BPF_JMP_JSET_K: u16 = 0x45;

/// `BPF_ALU | BPF_ADD | BPF_K` (`0x04`): `A = A.wrapping_add(k)`.
pub const BPF_ALU_ADD_K: u16 = 0x04;

/// `BPF_ALU | BPF_DIV | BPF_K` (`0x34`): `A /= k` (verifier rejects `k == 0`).
pub const BPF_ALU_DIV_K: u16 = 0x34;

/// `BPF_ALU | BPF_AND | BPF_K` (`0x54`): `A &= k`.
pub const BPF_ALU_AND_K: u16 = 0x54;

/// `BPF_ALU | BPF_RSH | BPF_K` (`0x74`): `A >>= k` (`0` if `k >= 32`).
pub const BPF_ALU_RSH_K: u16 = 0x74;

/// `BPF_RET | BPF_K` (`0x06`): terminate filter returning constant snaplen `k` (`0` = drop).
pub const BPF_RET_K: u16 = 0x06;

/// `BPF_RET | BPF_A` (`0x16`): terminate filter returning accumulator `A` as snaplen (`0` = drop).
pub const BPF_RET_A: u16 = 0x16;

/// Darwin `_IOR('B', 102, u_int)` (`0x4004_4266`): get capture buffer length (`u32`).
pub const BIOCGBLEN_CMD: u64 = 0x4004_4266;

/// Darwin `_IOWR('B', 102, u_int)` (`0xC004_4266`): set capture buffer length (`u32`).
pub const BIOCSBLEN_CMD: u64 = 0xC004_4266;

/// Darwin `_IOW('B', 103, struct bpf_program)` (`0x8010_4267`): install validated classic BPF filter (`16B`).
pub const BIOCSETF_CMD: u64 = 0x8010_4267;

/// Darwin `_IO('B', 105)` (`0x2000_4269`): enable promiscuous mode on bound interface.
pub const BIOCPROMISC_CMD: u64 = 0x2000_4269;

/// Darwin `_IOR('B', 106, u_int)` (`0x4004_426A`): query bound interface data-link type (`DLT_*`).
pub const BIOCGDLT_CMD: u64 = 0x4004_426A;

/// Darwin `_IOR('B', 107, struct ifreq)` (`0x4020_426B`): query bound interface name (`32B` `ifreq`).
pub const BIOCGETIF_CMD: u64 = 0x4020_426B;

/// Darwin `_IOW('B', 108, struct ifreq)` (`0x8020_426C`): bind BPF slot to interface (`32B` `ifreq`).
pub const BIOCSETIF_CMD: u64 = 0x8020_426C;

/// Darwin `_IOR('B', 111, struct bpf_stat)` (`0x4008_426F`): query `8B` `BpfStatWire` (`bs_recv`, `bs_drop`).
pub const BIOCGSTATS_CMD: u64 = 0x4008_426F;

/// Darwin `_IOW('B', 112, u_int)` (`0x8004_4270`): toggle immediate read readiness (`u32`).
pub const BIOCIMMEDIATE_CMD: u64 = 0x8004_4270;

/// Darwin `_IOW('B', 81, u_int)` (`0x8004_4251`): configure filter-drop disposition (`u32`).
pub const BIOCSFILDROP_CMD: u64 = 0x8004_4251;

/// `BIOCSFILDROP` mode `0`: pass packets normally (`BPF_FILDROP_PASS`).
pub const BPF_FILDROP_PASS: u32 = 0;

/// `BIOCSFILDROP` mode `1`: capture and mark filter-drop (`BPF_FILDROP_CAPTURE`).
pub const BPF_FILDROP_CAPTURE: u32 = 1;

/// `BIOCSFILDROP` mode `2`: drop matching packets (`BPF_FILDROP_DROP`).
pub const BPF_FILDROP_DROP: u32 = 2;

/// Aligns `len` upward to Darwin's 4-byte `BPF_WORDALIGN` record boundary.
#[inline]
pub const fn bpf_wordalign(len: usize) -> usize {
    (len + (BPF_ALIGNMENT - 1)) & !(BPF_ALIGNMENT - 1)
}

/// Resolves `"/dev/bpf0"`..`"/dev/bpf3"` to `Some(0..=3)`.
#[inline]
pub fn parse_dev_bpf_slot(path: &str) -> Option<usize> {
    match path {
        DEV_BPF0_PATH => Some(0),
        DEV_BPF1_PATH => Some(1),
        DEV_BPF2_PATH => Some(2),
        DEV_BPF3_PATH => Some(3),
        _ => None,
    }
}

/// 8-byte classic BPF instruction (`struct bpf_insn`, `xnu/bsd/net/bpf.h`):
/// - `[0..2]` `code: u16` (little-endian opcode)
/// - `[2]`    `jt: u8`    (true branch relative forward offset)
/// - `[3]`    `jf: u8`    (false branch relative forward offset)
/// - `[4..8]` `k: u32`    (little-endian generic constant / offset / snaplen)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BpfInsnWire {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const _: () = assert!(core::mem::size_of::<BpfInsnWire>() == BPF_INSN_WIRE_LEN);

impl BpfInsnWire {
    /// Serialized wire size of `struct bpf_insn` (`8` bytes).
    pub const SIZE: usize = BPF_INSN_WIRE_LEN;

    /// Constructs a classic BPF instruction `(code, jt, jf, k)`.
    #[inline]
    pub const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Self {
        Self { code, jt, jf, k }
    }

    /// `BPF_STMT(code, k)` convenience constructor (`jt = 0, jf = 0`).
    #[inline]
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self::new(code, 0, 0, k)
    }

    /// `BPF_JUMP(code, k, jt, jf)` convenience constructor.
    #[inline]
    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self::new(code, jt, jf, k)
    }

    /// Encodes `self` into an 8-byte little-endian `struct bpf_insn` wire array.
    #[inline]
    pub fn encode(&self) -> [u8; BPF_INSN_WIRE_LEN] {
        let mut out = [0u8; BPF_INSN_WIRE_LEN];
        out[0..2].copy_from_slice(&self.code.to_le_bytes());
        out[2] = self.jt;
        out[3] = self.jf;
        out[4..8].copy_from_slice(&self.k.to_le_bytes());
        out
    }

    /// Decodes an 8-byte little-endian `BpfInsnWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < BPF_INSN_WIRE_LEN {
            return None;
        }
        Some(Self {
            code: u16::from_le_bytes([raw[0], raw[1]]),
            jt: raw[2],
            jf: raw[3],
            k: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}
