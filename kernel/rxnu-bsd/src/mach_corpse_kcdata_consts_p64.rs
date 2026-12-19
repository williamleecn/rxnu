#![forbid(unsafe_code)]

//! `/dev/corpse` `CorpseGenWire`, `CorpseReadWire`, and 168-byte `X86ThreadState64Wire` codecs.

use super::*;

/// 16-byte wire payload transferred by `ioctl(fd, CORPSE_IOC_GEN_CORPSE, &mut wire)` (`0xC010_4302`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CorpseGenWire {
    pub target_pid: u32,
    pub crash_sig: u32,
    pub out_corpse_id: u32,
    pub out_kcdata_bytes: u32,
}

const _: () = assert!(core::mem::size_of::<CorpseGenWire>() == CORPSE_GEN_WIRE_LEN);

impl CorpseGenWire {
    pub const SIZE: usize = CORPSE_GEN_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            target_pid: 0,
            crash_sig: 0,
            out_corpse_id: 0,
            out_kcdata_bytes: 0,
        }
    }

    #[inline]
    pub const fn new_req(target_pid: u32, crash_sig: u32) -> Self {
        Self {
            target_pid,
            crash_sig,
            out_corpse_id: 0,
            out_kcdata_bytes: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CORPSE_GEN_WIRE_LEN] {
        let mut out = [0u8; CORPSE_GEN_WIRE_LEN];
        out[0..4].copy_from_slice(&self.target_pid.to_le_bytes());
        out[4..8].copy_from_slice(&self.crash_sig.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_corpse_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.out_kcdata_bytes.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CORPSE_GEN_WIRE_LEN {
            return None;
        }
        Some(Self {
            target_pid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            crash_sig: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_corpse_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            out_kcdata_bytes: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// 16-byte wire payload transferred by `ioctl(fd, CORPSE_IOC_READ_KCDATA, &wire)` (`0xC010_4303`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CorpseReadWire {
    pub corpse_id: u32,
    pub max_bytes: u32,
    pub user_buf_va: u64,
}

const _: () = assert!(core::mem::size_of::<CorpseReadWire>() == CORPSE_READ_WIRE_LEN);

impl CorpseReadWire {
    pub const SIZE: usize = CORPSE_READ_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            corpse_id: 0,
            max_bytes: 0,
            user_buf_va: 0,
        }
    }

    #[inline]
    pub const fn new(corpse_id: u32, max_bytes: u32, user_buf_va: u64) -> Self {
        Self {
            corpse_id,
            max_bytes,
            user_buf_va,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; CORPSE_READ_WIRE_LEN] {
        let mut out = [0u8; CORPSE_READ_WIRE_LEN];
        out[0..4].copy_from_slice(&self.corpse_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.max_bytes.to_le_bytes());
        out[8..16].copy_from_slice(&self.user_buf_va.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < CORPSE_READ_WIRE_LEN {
            return None;
        }
        Some(Self {
            corpse_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            max_bytes: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            user_buf_va: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}

/// 168-byte Darwin `_STRUCT_X86_THREAD_STATE64` (`flavor = 4, count = 42`) wire codec
/// (`rax..r15` in `gprs[0..16]`, `rsp` in `gprs[7]`, followed by `rip, rflags, cs, fs, gs`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct X86ThreadState64Wire {
    pub gprs: [u64; X86_THREAD_STATE64_GPR_COUNT],
    pub rip: u64,
    pub rflags: u64,
    pub cs: u64,
    pub fs: u64,
    pub gs: u64,
}

const _: () = assert!(core::mem::size_of::<X86ThreadState64Wire>() == X86_THREAD_STATE64_WIRE_LEN);

impl X86ThreadState64Wire {
    pub const SIZE: usize = X86_THREAD_STATE64_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            gprs: [0u64; X86_THREAD_STATE64_GPR_COUNT],
            rip: 0,
            rflags: 0,
            cs: 0,
            fs: 0,
            gs: 0,
        }
    }

    /// Constructs a canonical 64-bit user crash register frame (`gprs[7] = rsp`, `cs = 0x2B`, `rflags = 0x202`).
    #[inline]
    pub const fn from_crash_rip_rsp(rip: u64, rsp: u64) -> Self {
        let mut gprs = [0u64; X86_THREAD_STATE64_GPR_COUNT];
        gprs[X86_THREAD_STATE64_RSP_INDEX] = rsp;
        Self {
            gprs,
            rip,
            rflags: X86_THREAD_STATE64_USER_RFLAGS,
            cs: X86_THREAD_STATE64_USER_CS,
            fs: 0,
            gs: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; X86_THREAD_STATE64_WIRE_LEN] {
        let mut out = [0u8; X86_THREAD_STATE64_WIRE_LEN];
        let mut idx = 0usize;
        while idx < X86_THREAD_STATE64_GPR_COUNT {
            let off = idx * 8;
            out[off..off + 8].copy_from_slice(&self.gprs[idx].to_le_bytes());
            idx += 1;
        }
        out[128..136].copy_from_slice(&self.rip.to_le_bytes());
        out[136..144].copy_from_slice(&self.rflags.to_le_bytes());
        out[144..152].copy_from_slice(&self.cs.to_le_bytes());
        out[152..160].copy_from_slice(&self.fs.to_le_bytes());
        out[160..168].copy_from_slice(&self.gs.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < X86_THREAD_STATE64_WIRE_LEN {
            return None;
        }
        let mut gprs = [0u64; X86_THREAD_STATE64_GPR_COUNT];
        let mut idx = 0usize;
        while idx < X86_THREAD_STATE64_GPR_COUNT {
            let o = idx * 8;
            gprs[idx] = u64::from_le_bytes([
                raw[o],
                raw[o + 1],
                raw[o + 2],
                raw[o + 3],
                raw[o + 4],
                raw[o + 5],
                raw[o + 6],
                raw[o + 7],
            ]);
            idx += 1;
        }
        let read_u64 = |o: usize| -> u64 {
            u64::from_le_bytes([
                raw[o],
                raw[o + 1],
                raw[o + 2],
                raw[o + 3],
                raw[o + 4],
                raw[o + 5],
                raw[o + 6],
                raw[o + 7],
            ])
        };
        Some(Self {
            gprs,
            rip: read_u64(128),
            rflags: read_u64(136),
            cs: read_u64(144),
            fs: read_u64(152),
            gs: read_u64(160),
        })
    }
}
