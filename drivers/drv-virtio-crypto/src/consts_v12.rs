#![forbid(unsafe_code)]

//! OASIS VirtIO 1.2 §5.9 Crypto Device Complete Spec & AKCIPHER/AEAD/HASH/CIPHER Wire-Codec Parity
//! (`Wave 28 Track 2`).

use crate::consts::{VirtioCryptoCtrlHeader, VirtioCryptoOpHeader, VIRTIO_CRYPTO_OP_ENCRYPT};

/// VirtIO 1.2 §5 Device Type ID for Crypto Accelerator (`virtio-crypto`).
pub const VIRTIO_ID_CRYPTO: u16 = 20;

/// VirtIO 1.2 §5.9.3 Crypto device feature bit masks (bank 0 `0..31`).
pub const VIRTIO_CRYPTO_F_CIPHER_STATELESS_MODE: u32 = 1 << 1;
pub const VIRTIO_CRYPTO_F_HASH_STATELESS_MODE: u32 = 1 << 2;
pub const VIRTIO_CRYPTO_F_MAC_STATELESS_MODE: u32 = 1 << 3;
pub const VIRTIO_CRYPTO_F_AEAD_STATELESS_MODE: u32 = 1 << 4;
pub const VIRTIO_CRYPTO_F_AKCIPHER_STATELESS_MODE: u32 = 1 << 5;

/// VirtIO 1.2 §5.9.4 config offset for supported AKCIPHER algorithms.
pub const CFG_AKCIPHER_ALGO: usize = 44;

/// VirtIO 1.2 §5.9.6 Crypto service ID & mask for Asymmetric Key Cipher (`AKCIPHER`).
pub const VIRTIO_CRYPTO_SERVICE_AKCIPHER: u32 = 4;
pub const VIRTIO_CRYPTO_SVC_AKCIPHER_MASK: u32 = 1 << VIRTIO_CRYPTO_SERVICE_AKCIPHER;

/// VirtIO 1.2 §5.9.6.5 AEAD algorithm identifiers.
pub const VIRTIO_CRYPTO_NO_AEAD: u32 = 0;
pub const VIRTIO_CRYPTO_AEAD_GCM: u32 = 1;
pub const VIRTIO_CRYPTO_AEAD_CCM: u32 = 2;
pub const VIRTIO_CRYPTO_AEAD_CHACHA20_POLY1305: u32 = 3;

/// VirtIO 1.2 §5.9.6.6 Asymmetric Key Cipher (`AKCIPHER`) algorithm identifiers.
pub const VIRTIO_CRYPTO_NO_AKCIPHER: u32 = 0;
pub const VIRTIO_CRYPTO_AKCIPHER_RSA: u32 = 1;
pub const VIRTIO_CRYPTO_AKCIPHER_ECDSA: u32 = 2;

/// VirtIO 1.2 §5.9.6.6 RSA padding modes.
pub const VIRTIO_CRYPTO_RSA_RAW_PADDING: u32 = 0;
pub const VIRTIO_CRYPTO_RSA_PKCS1_PADDING: u32 = 1;

/// VirtIO 1.2 §5.9.6.6 RSA hash algorithm identifiers.
pub const VIRTIO_CRYPTO_RSA_NO_HASH: u32 = 0;
pub const VIRTIO_CRYPTO_RSA_MD2: u32 = 1;
pub const VIRTIO_CRYPTO_RSA_MD3: u32 = 2;
pub const VIRTIO_CRYPTO_RSA_MD4: u32 = 3;
pub const VIRTIO_CRYPTO_RSA_MD5: u32 = 4;
pub const VIRTIO_CRYPTO_RSA_SHA1: u32 = 5;
pub const VIRTIO_CRYPTO_RSA_SHA256: u32 = 6;
pub const VIRTIO_CRYPTO_RSA_SHA384: u32 = 7;
pub const VIRTIO_CRYPTO_RSA_SHA512: u32 = 8;
pub const VIRTIO_CRYPTO_RSA_SHA224: u32 = 9;

/// VirtIO 1.2 §5.9.6 controlq & dataq opcodes (`(service << 8) | op`).
pub const VIRTIO_CRYPTO_HASH_CREATE_SESSION: u32 = 0x0102;
pub const VIRTIO_CRYPTO_HASH_DESTROY_SESSION: u32 = 0x0103;
pub const VIRTIO_CRYPTO_MAC_MAC: u32 = 0x0200;
pub const VIRTIO_CRYPTO_MAC_CREATE_SESSION: u32 = 0x0202;
pub const VIRTIO_CRYPTO_MAC_DESTROY_SESSION: u32 = 0x0203;
pub const VIRTIO_CRYPTO_AEAD_ENCRYPT: u32 = 0x0300;
pub const VIRTIO_CRYPTO_AEAD_DECRYPT: u32 = 0x0301;
pub const VIRTIO_CRYPTO_AEAD_CREATE_SESSION: u32 = 0x0302;
pub const VIRTIO_CRYPTO_AEAD_DESTROY_SESSION: u32 = 0x0303;
pub const VIRTIO_CRYPTO_AKCIPHER_ENCRYPT: u32 = 0x0400;
pub const VIRTIO_CRYPTO_AKCIPHER_DECRYPT: u32 = 0x0401;
pub const VIRTIO_CRYPTO_AKCIPHER_SIGN: u32 = 0x0402;
pub const VIRTIO_CRYPTO_AKCIPHER_VERIFY: u32 = 0x0403;
pub const VIRTIO_CRYPTO_AKCIPHER_CREATE_SESSION: u32 = 0x0404;
pub const VIRTIO_CRYPTO_AKCIPHER_DESTROY_SESSION: u32 = 0x0405;

/// VirtIO 1.2 §5.9.6 additional completion status code (`KEY_REJECTED = 6`).
pub const VIRTIO_CRYPTO_KEY_REJECTED: u8 = 6;

/// Exact 72-byte little-endian VirtIO 1.2 §5.9.6.1 `virtio_crypto_op_ctrl_req` wire codec
/// (`16B VirtioCryptoCtrlHeader` + `56B` control payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioCryptoCtrlHeaderWire {
    pub header: VirtioCryptoCtrlHeader,
    pub payload: [u8; Self::PAYLOAD_SIZE],
}

impl Default for VirtioCryptoCtrlHeaderWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl VirtioCryptoCtrlHeaderWire {
    pub const SIZE: usize = 72;
    pub const PAYLOAD_SIZE: usize = 56;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            header: VirtioCryptoCtrlHeader::zeroed(),
            payload: [0u8; Self::PAYLOAD_SIZE],
        }
    }

    #[inline]
    pub fn akcipher_create_session(
        algo: u32,
        key_type: u32,
        key_len: u32,
        padding_algo: u32,
        hash_algo: u32,
        queue_id: u32,
    ) -> Self {
        let mut payload = [0u8; Self::PAYLOAD_SIZE];
        payload[0..4].copy_from_slice(&algo.to_le_bytes());
        payload[4..8].copy_from_slice(&key_type.to_le_bytes());
        payload[8..12].copy_from_slice(&key_len.to_le_bytes());
        payload[12..16].copy_from_slice(&padding_algo.to_le_bytes());
        payload[16..20].copy_from_slice(&hash_algo.to_le_bytes());
        Self {
            header: VirtioCryptoCtrlHeader::new(
                VIRTIO_CRYPTO_AKCIPHER_CREATE_SESSION,
                algo,
                0,
                queue_id,
            ),
            payload,
        }
    }

    #[inline]
    pub fn akcipher_destroy_session(session_id: u64) -> Self {
        let mut payload = [0u8; Self::PAYLOAD_SIZE];
        payload[0..8].copy_from_slice(&session_id.to_le_bytes());
        Self {
            header: VirtioCryptoCtrlHeader::new(VIRTIO_CRYPTO_AKCIPHER_DESTROY_SESSION, 0, 0, 0),
            payload,
        }
    }

    #[inline]
    pub fn aead_create_session(
        algo: u32,
        key_len: u32,
        tag_len: u32,
        aad_len: u32,
        queue_id: u32,
    ) -> Self {
        let mut payload = [0u8; Self::PAYLOAD_SIZE];
        payload[0..4].copy_from_slice(&algo.to_le_bytes());
        payload[4..8].copy_from_slice(&key_len.to_le_bytes());
        payload[8..12].copy_from_slice(&VIRTIO_CRYPTO_OP_ENCRYPT.to_le_bytes());
        payload[12..16].copy_from_slice(&tag_len.to_le_bytes());
        payload[16..20].copy_from_slice(&aad_len.to_le_bytes());
        Self {
            header: VirtioCryptoCtrlHeader::new(
                VIRTIO_CRYPTO_AEAD_CREATE_SESSION,
                algo,
                0,
                queue_id,
            ),
            payload,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..16].copy_from_slice(&self.header.encode());
        out[16..72].copy_from_slice(&self.payload);
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let header = VirtioCryptoCtrlHeader::decode(&raw[0..16])?;
        let mut payload = [0u8; Self::PAYLOAD_SIZE];
        payload.copy_from_slice(&raw[16..72]);
        Some(Self { header, payload })
    }
}

/// Exact 24-byte little-endian VirtIO 1.2 §5.9.7 `struct virtio_crypto_op_header` wire codec
/// (`opcode: u32`, `algo: u32`, `session_id: u64`, `flag: u32`, `padding: u32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioCryptoOpHeaderWire {
    pub opcode: u32,
    pub algo: u32,
    pub session_id: u64,
    pub flag: u32,
    pub padding: u32,
}

impl VirtioCryptoOpHeaderWire {
    pub const SIZE: usize = 24;

    #[inline]
    pub const fn new(opcode: u32, algo: u32, session_id: u64, flag: u32, padding: u32) -> Self {
        Self {
            opcode,
            algo,
            session_id,
            flag,
            padding,
        }
    }

    #[inline]
    pub const fn from_header(h: VirtioCryptoOpHeader) -> Self {
        Self {
            opcode: h.opcode,
            algo: h.algo,
            session_id: h.session_id,
            flag: h.flag,
            padding: h.padding,
        }
    }

    #[inline]
    pub const fn to_header(self) -> VirtioCryptoOpHeader {
        VirtioCryptoOpHeader {
            opcode: self.opcode,
            algo: self.algo,
            session_id: self.session_id,
            flag: self.flag,
            padding: self.padding,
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
