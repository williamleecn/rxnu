#![forbid(unsafe_code)]

//! VirtIO 1.2 Sec 5.9.6/5.9.7 `VirtioCryptoSessionInput`, `VirtioCryptoOpHeader`,
//! `VirtioCryptoOpDataReq`, `VirtioCryptoInhdr` Wire Codecs, and `VirtioCryptoTelemetry`.

use super::*;

/// Exact 16-byte VirtIO 1.2 Sec 5.9.6.1 `struct virtio_crypto_session_input`
/// device-writable response (`session_id: le64`, `status: le32`, `pad: le32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioCryptoSessionInput {
    pub session_id: u64,
    pub status: u32,
    pub pad: u32,
}

impl VirtioCryptoSessionInput {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            session_id: 0,
            status: 0,
            pad: 0,
        }
    }

    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.status == VIRTIO_CRYPTO_OK as u32
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.session_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.status.to_le_bytes());
        out[12..16].copy_from_slice(&self.pad.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            session_id: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            status: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pad: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// Exact 24-byte VirtIO 1.2 Sec 5.9.7 `struct virtio_crypto_op_header`
/// (`opcode: le32`, `algo: le32`, `session_id: le64`, `flag: le32`, `padding: le32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioCryptoOpHeader {
    pub opcode: u32,
    pub algo: u32,
    pub session_id: u64,
    pub flag: u32,
    pub padding: u32,
}

impl VirtioCryptoOpHeader {
    pub const SIZE: usize = 24;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            opcode: 0,
            algo: 0,
            session_id: 0,
            flag: 0,
            padding: 0,
        }
    }

    #[inline]
    pub const fn new(opcode: u32, algo: u32, session_id: u64, flag: u32) -> Self {
        Self {
            opcode,
            algo,
            session_id,
            flag,
            padding: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.opcode.to_le_bytes());
        out[4..8].copy_from_slice(&self.algo.to_le_bytes());
        out[8..16].copy_from_slice(&self.session_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.flag.to_le_bytes());
        out[20..24].copy_from_slice(&self.padding.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            opcode: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            algo: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            session_id: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            flag: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            padding: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// Exact 72-byte VirtIO 1.2 Sec 5.9.7 `struct virtio_crypto_op_data_req`
/// (`24B VirtioCryptoOpHeader` + `48B` fixed-length service union `payload`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioCryptoOpDataReq {
    pub header: VirtioCryptoOpHeader,
    pub payload: [u8; Self::PAYLOAD_SIZE],
}

impl Default for VirtioCryptoOpDataReq {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl VirtioCryptoOpDataReq {
    pub const SIZE: usize = 72;
    pub const PAYLOAD_SIZE: usize = 48;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            header: VirtioCryptoOpHeader::zeroed(),
            payload: [0u8; Self::PAYLOAD_SIZE],
        }
    }

    #[inline]
    pub fn cipher_data(
        opcode: u32,
        algo: u32,
        session_id: u64,
        iv_len: u32,
        src_len: u32,
        dst_len: u32,
    ) -> Self {
        let mut payload = [0u8; Self::PAYLOAD_SIZE];
        payload[0..4].copy_from_slice(&iv_len.to_le_bytes());
        payload[4..8].copy_from_slice(&src_len.to_le_bytes());
        payload[8..12].copy_from_slice(&dst_len.to_le_bytes());
        payload[40..44].copy_from_slice(&VIRTIO_CRYPTO_SYM_OP_CIPHER.to_le_bytes());
        Self {
            header: VirtioCryptoOpHeader::new(opcode, algo, session_id, 0),
            payload,
        }
    }

    #[inline]
    pub fn hash_data(algo: u32, session_id: u64, src_len: u32, hash_result_len: u32) -> Self {
        let mut payload = [0u8; Self::PAYLOAD_SIZE];
        payload[0..4].copy_from_slice(&src_len.to_le_bytes());
        payload[4..8].copy_from_slice(&hash_result_len.to_le_bytes());
        Self {
            header: VirtioCryptoOpHeader::new(VIRTIO_CRYPTO_HASH_OP, algo, session_id, 0),
            payload,
        }
    }

    #[inline]
    pub fn cipher_data_params(&self) -> (u32, u32, u32, u32) {
        let p = &self.payload;
        (
            u32::from_le_bytes([p[0], p[1], p[2], p[3]]),
            u32::from_le_bytes([p[4], p[5], p[6], p[7]]),
            u32::from_le_bytes([p[8], p[9], p[10], p[11]]),
            u32::from_le_bytes([p[40], p[41], p[42], p[43]]),
        )
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..24].copy_from_slice(&self.header.encode());
        out[24..72].copy_from_slice(&self.payload);
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let header = VirtioCryptoOpHeader::decode(&raw[0..24])?;
        let mut payload = [0u8; Self::PAYLOAD_SIZE];
        payload.copy_from_slice(&raw[24..72]);
        Some(Self { header, payload })
    }
}

/// 1-byte VirtIO 1.2 Sec 5.9.7 `struct virtio_crypto_inhdr` trailing status record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioCryptoInhdr {
    pub status: u8,
}

impl VirtioCryptoInhdr {
    pub const SIZE: usize = 1;

    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.status == VIRTIO_CRYPTO_OK
    }

    #[inline]
    pub const fn encode(&self) -> [u8; Self::SIZE] {
        [self.status]
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        raw.first().copied().map(|status| Self { status })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIOCrypto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioCryptoTelemetry {
    pub vtd_domain_id: u16,
    pub hw_ready: u8,
    pub max_dataqueues: u16,
    pub services_mask: u32,
    pub sessions_created: u64,
    pub data_ops: u64,
    pub bytes_processed: u64,
    pub errors: u64,
}

impl Default for VirtioCryptoTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl VirtioCryptoTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vtd_domain_id: VIRTIO_CRYPTO_VTD_DOMAIN_ID,
            hw_ready: 0,
            max_dataqueues: 0,
            services_mask: 0,
            sessions_created: 0,
            data_ops: 0,
            bytes_processed: 0,
            errors: 0,
        }
    }
}
