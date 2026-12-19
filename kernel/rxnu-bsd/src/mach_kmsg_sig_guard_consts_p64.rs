#![forbid(unsafe_code)]

//! Fixed-size little-endian `48B` / `40B` `/dev/machkmsgsig` `ioctl` wire codecs
//! (`MachKmsgEnqueueSignWire` & `MachKmsgVerifyDequeueWire`).

use super::{MACH_KMSG_SIGN_WIRE_LEN, MACH_KMSG_VERIFY_WIRE_LEN};

/// 48-byte little-endian wire payload for `MKMSG_IOC_ENQUEUE_SIGN` (`0xC030_4D01`).
///
/// Exact byte layout:
/// - `[0..4]`   `port_name: u32` (`!= 0`)
/// - `[4..8]`   `msg_id: u32`
/// - `[8..12]`  `body_bytes: u32` (`24..=65_536`)
/// - `[12..16]` `ool_desc_count: u32` (`<= 16`)
/// - `[16..20]` `sender_base_qos: u32` (`<= 63`)
/// - `[20..24]` `relpri_delta: i32` (`-16..=16`; `> 0` requires `euid == 0`)
/// - `[24..32]` `body_digest: u64`
/// - `[32..40]` `out_kmsg_handle: u64`
/// - `[40..48]` `out_ikm_signature: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachKmsgEnqueueSignWire {
    pub port_name: u32,
    pub msg_id: u32,
    pub body_bytes: u32,
    pub ool_desc_count: u32,
    pub sender_base_qos: u32,
    pub relpri_delta: i32,
    pub body_digest: u64,
    pub out_kmsg_handle: u64,
    pub out_ikm_signature: u64,
}

impl MachKmsgEnqueueSignWire {
    pub const SIZE: usize = MACH_KMSG_SIGN_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            port_name: 0,
            msg_id: 0,
            body_bytes: 0,
            ool_desc_count: 0,
            sender_base_qos: 0,
            relpri_delta: 0,
            body_digest: 0,
            out_kmsg_handle: 0,
            out_ikm_signature: 0,
        }
    }

    #[inline]
    pub const fn new_enqueue(
        port_name: u32,
        msg_id: u32,
        body_bytes: u32,
        ool_desc_count: u32,
        sender_base_qos: u32,
        relpri_delta: i32,
        body_digest: u64,
    ) -> Self {
        Self {
            port_name,
            msg_id,
            body_bytes,
            ool_desc_count,
            sender_base_qos,
            relpri_delta,
            body_digest,
            out_kmsg_handle: 0,
            out_ikm_signature: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_KMSG_SIGN_WIRE_LEN] {
        let mut out = [0u8; MACH_KMSG_SIGN_WIRE_LEN];
        out[0..4].copy_from_slice(&self.port_name.to_le_bytes());
        out[4..8].copy_from_slice(&self.msg_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.body_bytes.to_le_bytes());
        out[12..16].copy_from_slice(&self.ool_desc_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.sender_base_qos.to_le_bytes());
        out[20..24].copy_from_slice(&self.relpri_delta.to_le_bytes());
        out[24..32].copy_from_slice(&self.body_digest.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_kmsg_handle.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_ikm_signature.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        if dst.len() >= MACH_KMSG_SIGN_WIRE_LEN {
            dst[..MACH_KMSG_SIGN_WIRE_LEN].copy_from_slice(&self.encode());
        }
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_KMSG_SIGN_WIRE_LEN {
            return None;
        }
        Some(Self {
            port_name: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            msg_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            body_bytes: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            ool_desc_count: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            sender_base_qos: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            relpri_delta: i32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            body_digest: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_kmsg_handle: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_ikm_signature: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte little-endian wire payload for `MKMSG_IOC_VERIFY_DEQUEUE` (`0xC028_4D02`).
///
/// Exact byte layout:
/// - `[0..8]`   `kmsg_handle: u64`
/// - `[8..16]`  `expected_sig: u64`
/// - `[16..24]` `verify_body_digest: u64`
/// - `[24..28]` `expected_msg_id: u32`
/// - `[28..32]` `consume_flag: u32` (`0` = peek, `1` = dequeue)
/// - `[32..36]` `out_effective_qos: u32`
/// - `[36..40]` `out_sig_traps: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachKmsgVerifyDequeueWire {
    pub kmsg_handle: u64,
    pub expected_sig: u64,
    pub verify_body_digest: u64,
    pub expected_msg_id: u32,
    pub consume_flag: u32,
    pub out_effective_qos: u32,
    pub out_sig_traps: u32,
}

impl MachKmsgVerifyDequeueWire {
    pub const SIZE: usize = MACH_KMSG_VERIFY_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            kmsg_handle: 0,
            expected_sig: 0,
            verify_body_digest: 0,
            expected_msg_id: 0,
            consume_flag: 0,
            out_effective_qos: 0,
            out_sig_traps: 0,
        }
    }

    #[inline]
    pub const fn new_verify(
        kmsg_handle: u64,
        expected_sig: u64,
        verify_body_digest: u64,
        expected_msg_id: u32,
        consume_flag: u32,
    ) -> Self {
        Self {
            kmsg_handle,
            expected_sig,
            verify_body_digest,
            expected_msg_id,
            consume_flag,
            out_effective_qos: 0,
            out_sig_traps: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_KMSG_VERIFY_WIRE_LEN] {
        let mut out = [0u8; MACH_KMSG_VERIFY_WIRE_LEN];
        out[0..8].copy_from_slice(&self.kmsg_handle.to_le_bytes());
        out[8..16].copy_from_slice(&self.expected_sig.to_le_bytes());
        out[16..24].copy_from_slice(&self.verify_body_digest.to_le_bytes());
        out[24..28].copy_from_slice(&self.expected_msg_id.to_le_bytes());
        out[28..32].copy_from_slice(&self.consume_flag.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_effective_qos.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_sig_traps.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        if dst.len() >= MACH_KMSG_VERIFY_WIRE_LEN {
            dst[..MACH_KMSG_VERIFY_WIRE_LEN].copy_from_slice(&self.encode());
        }
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_KMSG_VERIFY_WIRE_LEN {
            return None;
        }
        Some(Self {
            kmsg_handle: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            expected_sig: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            verify_body_digest: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            expected_msg_id: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            consume_flag: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_effective_qos: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_sig_traps: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
