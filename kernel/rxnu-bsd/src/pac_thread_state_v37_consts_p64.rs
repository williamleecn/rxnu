#![forbid(unsafe_code)]

//! Fixed-size little-endian `48B` / `40B` `/dev/thstatepac` wire codecs
//! (`ThreadStateSealWire` & `ThreadStateAuthWire`).

use super::{THREAD_STATE_AUTH_WIRE_LEN, THREAD_STATE_SEAL_WIRE_LEN};

/// 48-byte wire payload for `TSPAC_IOC_SEAL_FRAME` (`0xC030_5401`).
///
/// Exact byte offsets:
/// - `[0..4]`   `ctx_flavor: u32` (`THSTATE_CTX_SIGRETURN_UC = 1`, `THSTATE_CTX_MACH_SET_STATE = 2`)
/// - `[4..8]`   `tid: u32` (`!= 0`)
/// - `[8..16]`  `user_rip: u64`
/// - `[16..24]` `user_rsp: u64`
/// - `[24..32]` `user_rflags: u64`
/// - `[32..40]` `out_frame_handle: u64`
/// - `[40..48]` `out_pac_tag: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThreadStateSealWire {
    pub ctx_flavor: u32,
    pub tid: u32,
    pub user_rip: u64,
    pub user_rsp: u64,
    pub user_rflags: u64,
    pub out_frame_handle: u64,
    pub out_pac_tag: u64,
}

impl ThreadStateSealWire {
    pub const SIZE: usize = THREAD_STATE_SEAL_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            ctx_flavor: 0,
            tid: 0,
            user_rip: 0,
            user_rsp: 0,
            user_rflags: 0,
            out_frame_handle: 0,
            out_pac_tag: 0,
        }
    }

    #[inline]
    pub const fn new_seal(
        ctx_flavor: u32,
        tid: u32,
        user_rip: u64,
        user_rsp: u64,
        user_rflags: u64,
    ) -> Self {
        Self {
            ctx_flavor,
            tid,
            user_rip,
            user_rsp,
            user_rflags,
            out_frame_handle: 0,
            out_pac_tag: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; THREAD_STATE_SEAL_WIRE_LEN] {
        let mut out = [0u8; THREAD_STATE_SEAL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.ctx_flavor.to_le_bytes());
        out[4..8].copy_from_slice(&self.tid.to_le_bytes());
        out[8..16].copy_from_slice(&self.user_rip.to_le_bytes());
        out[16..24].copy_from_slice(&self.user_rsp.to_le_bytes());
        out[24..32].copy_from_slice(&self.user_rflags.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_frame_handle.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_pac_tag.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < THREAD_STATE_SEAL_WIRE_LEN {
            return false;
        }
        dst[..THREAD_STATE_SEAL_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < THREAD_STATE_SEAL_WIRE_LEN {
            return None;
        }
        Some(Self {
            ctx_flavor: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            tid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            user_rip: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            user_rsp: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            user_rflags: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_frame_handle: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_pac_tag: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte wire payload for `TSPAC_IOC_AUTH_RESTORE` (`0xC028_5402`).
///
/// Exact byte offsets:
/// - `[0..8]`   `frame_handle: u64`
/// - `[8..16]`  `verify_rip: u64`
/// - `[16..24]` `verify_rsp: u64`
/// - `[24..32]` `verify_pac_tag: u64`
/// - `[32..36]` `out_restored_ok: u32`
/// - `[36..40]` `out_srop_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThreadStateAuthWire {
    pub frame_handle: u64,
    pub verify_rip: u64,
    pub verify_rsp: u64,
    pub verify_pac_tag: u64,
    pub out_restored_ok: u32,
    pub out_srop_traps: u32,
}

impl ThreadStateAuthWire {
    pub const SIZE: usize = THREAD_STATE_AUTH_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            frame_handle: 0,
            verify_rip: 0,
            verify_rsp: 0,
            verify_pac_tag: 0,
            out_restored_ok: 0,
            out_srop_traps: 0,
        }
    }

    #[inline]
    pub const fn new_auth(
        frame_handle: u64,
        verify_rip: u64,
        verify_rsp: u64,
        verify_pac_tag: u64,
    ) -> Self {
        Self {
            frame_handle,
            verify_rip,
            verify_rsp,
            verify_pac_tag,
            out_restored_ok: 0,
            out_srop_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; THREAD_STATE_AUTH_WIRE_LEN] {
        let mut out = [0u8; THREAD_STATE_AUTH_WIRE_LEN];
        out[0..8].copy_from_slice(&self.frame_handle.to_le_bytes());
        out[8..16].copy_from_slice(&self.verify_rip.to_le_bytes());
        out[16..24].copy_from_slice(&self.verify_rsp.to_le_bytes());
        out[24..32].copy_from_slice(&self.verify_pac_tag.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_restored_ok.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_srop_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < THREAD_STATE_AUTH_WIRE_LEN {
            return false;
        }
        dst[..THREAD_STATE_AUTH_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < THREAD_STATE_AUTH_WIRE_LEN {
            return None;
        }
        Some(Self {
            frame_handle: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            verify_rip: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            verify_rsp: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            verify_pac_tag: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_restored_ok: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_srop_traps: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
