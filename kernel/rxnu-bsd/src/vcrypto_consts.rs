#![forbid(unsafe_code)]

//! Stage M94 (`v17.4.0`) — BSD `/dev/vcrypto0` VirtIO-Crypto Constants, Cryptographic Service
//! Algorithms & Operations (`AES-256-CTR = 9`, `SHA-256 = 4`, `HMAC-SHA256 = 51`), Darwin `ioctl`
//! Commands (`VCRYPTO_IOC_GET_INFO = 0x4018_4B01`, `VCRYPTO_IOC_CREATE_SESSION = 0xC030_4B02`,
//! `VCRYPTO_IOC_DESTROY_SESSION = 0x8008_4B03`, `VCRYPTO_IOC_EXEC_OP = 0xC248_4B04`), `24`-Byte
//! `VcryptoInfoWire`, `48`-Byte `VcryptoSessionWire`, & `584`-Byte `VcryptoExecOpWire` Codecs,
//! and Lock-Free `SeqLock` Telemetry Snapshot (`sysctl [1, 175]`).

use alloc::format;
use alloc::string::String;

/// VFS character device path for VirtIO-Crypto accelerator `/dev/vcrypto0`.
pub const DEV_VCRYPTO0_PATH: &str = "/dev/vcrypto0";

/// `sysctl` MIB leaf OID for `kern.virtio_crypto_summary` (`[CTL_KERN = 1, 175]`).
pub const KERN_VIRTIO_CRYPTO_SUMMARY_OID: i32 = 175;
pub const CTL_KERN_VIRTIO_CRYPTO_SUMMARY: i32 = KERN_VIRTIO_CRYPTO_SUMMARY_OID;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `virtio-crypto-pci` (`1af4:1054`).
pub const VIRTIO_CRYPTO_VTD_DOMAIN: u32 = 19;

/// VirtIO-Crypto service capability bitflags (`CIPHER = 0`, `HASH = 1`, `MAC = 2`, `AEAD = 3`).
pub const VIRTIO_CRYPTO_SERVICE_CIPHER_MASK: u32 = 1 << 0;
pub const VIRTIO_CRYPTO_SERVICE_HASH_MASK: u32 = 1 << 1;
pub const VIRTIO_CRYPTO_SERVICE_MAC_MASK: u32 = 1 << 2;

/// Default service mask (`CIPHER | HASH | MAC`) and dataqueue count when running without PCIe hardware.
pub const DEFAULT_VCRYPTO_SERVICES_MASK: u32 = VIRTIO_CRYPTO_SERVICE_CIPHER_MASK
    | VIRTIO_CRYPTO_SERVICE_HASH_MASK
    | VIRTIO_CRYPTO_SERVICE_MAC_MASK;
pub const DEFAULT_VCRYPTO_MAX_DATAQUEUES: u32 = 1;

/// Supported `/dev/vcrypto0` VirtIO-Crypto algorithm identifiers.
pub const VCRYPTO_ALGO_SHA256: u32 = 4;
pub const VCRYPTO_ALGO_AES_256_CTR: u32 = 9;
pub const VCRYPTO_ALGO_HMAC_SHA256: u32 = 51;

/// Supported `/dev/vcrypto0` execution operation codes (`VcryptoExecOpWire::op`).
pub const VCRYPTO_OP_ENCRYPT: u32 = 0;
pub const VCRYPTO_OP_DECRYPT: u32 = 1;
pub const VCRYPTO_OP_DIGEST: u32 = 2;

/// Fixed key, IV, digest, payload, and session table bounds for `/dev/vcrypto0`.
pub const VCRYPTO_MAX_KEY_LEN: usize = 32;
pub const VCRYPTO_AES_256_KEY_LEN: usize = 32;
pub const VCRYPTO_IV_LEN: usize = 16;
pub const VCRYPTO_SHA256_DIGEST_LEN: usize = 32;
pub const VCRYPTO_MAX_DATA_LEN: usize = 256;
pub const VCRYPTO_MAX_SESSIONS: usize = 256;

/// Darwin `ioctl` commands on `/dev/vcrypto0` (`'K' = 0x4B`).
pub const VCRYPTO_IOC_GET_INFO: u64 = 0x4018_4B01;
pub const VCRYPTO_IOC_CREATE_SESSION: u64 = 0xC030_4B02;
pub const VCRYPTO_IOC_DESTROY_SESSION: u64 = 0x8008_4B03;
pub const VCRYPTO_IOC_EXEC_OP: u64 = 0xC248_4B04;

/// Fixed wire payload sizes for `/dev/vcrypto0` `ioctl` commands.
pub const VCRYPTO_INFO_WIRE_LEN: usize = 24;
pub const VCRYPTO_SESSION_WIRE_LEN: usize = 48;
pub const VCRYPTO_DESTROY_SESSION_WIRE_LEN: usize = 8;
pub const VCRYPTO_EXEC_OP_WIRE_LEN: usize = 584;

/// Encodes an 8-byte little-endian `session_id` payload for `VCRYPTO_IOC_DESTROY_SESSION`.
#[inline]
pub const fn encode_session_id_wire(session_id: u64) -> [u8; VCRYPTO_DESTROY_SESSION_WIRE_LEN] {
    session_id.to_le_bytes()
}

/// Decodes an 8-byte little-endian `session_id` payload for `VCRYPTO_IOC_DESTROY_SESSION`.
#[inline]
pub fn decode_session_id_wire(raw: &[u8]) -> Option<u64> {
    if raw.len() < VCRYPTO_DESTROY_SESSION_WIRE_LEN {
        return None;
    }
    Some(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

/// 24-byte wire structure returned by `ioctl(fd, VCRYPTO_IOC_GET_INFO, &mut info)` on `/dev/vcrypto0`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcryptoInfoWire {
    pub hw_online: u32,
    pub vtd_domain: u32,
    pub services_mask: u32,
    pub max_dataqueues: u32,
    pub active_sessions: u64,
}

impl Default for VcryptoInfoWire {
    fn default() -> Self {
        Self::new(
            0,
            VIRTIO_CRYPTO_VTD_DOMAIN,
            DEFAULT_VCRYPTO_SERVICES_MASK,
            DEFAULT_VCRYPTO_MAX_DATAQUEUES,
            0,
        )
    }
}

impl VcryptoInfoWire {
    pub const SIZE: usize = VCRYPTO_INFO_WIRE_LEN;

    #[inline]
    pub const fn new(
        hw_online: u32,
        vtd_domain: u32,
        services_mask: u32,
        max_dataqueues: u32,
        active_sessions: u64,
    ) -> Self {
        Self {
            hw_online,
            vtd_domain,
            services_mask,
            max_dataqueues,
            active_sessions,
        }
    }

    /// Encodes `self` into the exact 24-byte little-endian `VCRYPTO_IOC_GET_INFO` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.hw_online.to_le_bytes());
        out[4..8].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[8..12].copy_from_slice(&self.services_mask.to_le_bytes());
        out[12..16].copy_from_slice(&self.max_dataqueues.to_le_bytes());
        out[16..24].copy_from_slice(&self.active_sessions.to_le_bytes());
        out
    }

    /// Decodes a 24-byte little-endian `VCRYPTO_IOC_GET_INFO` wire buffer from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            hw_online: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            vtd_domain: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            services_mask: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            max_dataqueues: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            active_sessions: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}

/// 48-byte wire structure exchanged via `ioctl(fd, VCRYPTO_IOC_CREATE_SESSION, &mut sess)` on `/dev/vcrypto0`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcryptoSessionWire {
    pub algo: u32,
    pub key_len: u32,
    pub key: [u8; VCRYPTO_MAX_KEY_LEN],
    pub out_session_id: u64,
}

impl Default for VcryptoSessionWire {
    fn default() -> Self {
        Self::empty()
    }
}

impl VcryptoSessionWire {
    pub const SIZE: usize = VCRYPTO_SESSION_WIRE_LEN;

    #[inline]
    pub const fn empty() -> Self {
        Self {
            algo: 0,
            key_len: 0,
            key: [0u8; VCRYPTO_MAX_KEY_LEN],
            out_session_id: 0,
        }
    }

    /// Encodes `self` into the exact 48-byte little-endian `VCRYPTO_IOC_CREATE_SESSION` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.algo.to_le_bytes());
        out[4..8].copy_from_slice(&self.key_len.to_le_bytes());
        out[8..40].copy_from_slice(&self.key);
        out[40..48].copy_from_slice(&self.out_session_id.to_le_bytes());
        out
    }

    /// Decodes a 48-byte little-endian `VCRYPTO_IOC_CREATE_SESSION` wire buffer from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut key = [0u8; VCRYPTO_MAX_KEY_LEN];
        key.copy_from_slice(&raw[8..40]);
        Some(Self {
            algo: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            key_len: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            key,
            out_session_id: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 584-byte wire structure exchanged via `ioctl(fd, VCRYPTO_IOC_EXEC_OP, &mut req)` on `/dev/vcrypto0`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcryptoExecOpWire {
    pub session_id: u64,
    pub op: u32,
    pub algo: u32,
    pub data_len: u32,
    pub out_len: u32,
    pub iv: [u8; VCRYPTO_IV_LEN],
    pub digest: [u8; VCRYPTO_SHA256_DIGEST_LEN],
    pub input: [u8; VCRYPTO_MAX_DATA_LEN],
    pub output: [u8; VCRYPTO_MAX_DATA_LEN],
}

impl Default for VcryptoExecOpWire {
    fn default() -> Self {
        Self::empty()
    }
}

impl VcryptoExecOpWire {
    pub const SIZE: usize = VCRYPTO_EXEC_OP_WIRE_LEN;

    #[inline]
    pub const fn empty() -> Self {
        Self {
            session_id: 0,
            op: VCRYPTO_OP_ENCRYPT,
            algo: 0,
            data_len: 0,
            out_len: 0,
            iv: [0u8; VCRYPTO_IV_LEN],
            digest: [0u8; VCRYPTO_SHA256_DIGEST_LEN],
            input: [0u8; VCRYPTO_MAX_DATA_LEN],
            output: [0u8; VCRYPTO_MAX_DATA_LEN],
        }
    }

    /// Encodes `self` into the exact 584-byte little-endian `VCRYPTO_IOC_EXEC_OP` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.session_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.op.to_le_bytes());
        out[12..16].copy_from_slice(&self.algo.to_le_bytes());
        out[16..20].copy_from_slice(&self.data_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_len.to_le_bytes());
        out[24..40].copy_from_slice(&self.iv);
        out[40..72].copy_from_slice(&self.digest);
        out[72..328].copy_from_slice(&self.input);
        out[328..584].copy_from_slice(&self.output);
        out
    }

    /// Decodes a 584-byte little-endian `VCRYPTO_IOC_EXEC_OP` wire buffer from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut iv = [0u8; VCRYPTO_IV_LEN];
        iv.copy_from_slice(&raw[24..40]);
        let mut digest = [0u8; VCRYPTO_SHA256_DIGEST_LEN];
        digest.copy_from_slice(&raw[40..72]);
        let mut input = [0u8; VCRYPTO_MAX_DATA_LEN];
        input.copy_from_slice(&raw[72..328]);
        let mut output = [0u8; VCRYPTO_MAX_DATA_LEN];
        output.copy_from_slice(&raw[328..584]);
        Some(Self {
            session_id: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            op: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            algo: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            data_len: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_len: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            iv,
            digest,
            input,
            output,
        })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 175]` (`kern.virtio_crypto_summary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcryptoTelemetrySnapshot {
    pub hw_pci: bool,
    pub active_sessions: u64,
    pub sessions_created: u64,
    pub sessions_destroyed: u64,
    pub cipher_ops: u64,
    pub hash_ops: u64,
    pub bytes_processed: u64,
}

impl Default for VcryptoTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl VcryptoTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            active_sessions: 0,
            sessions_created: 0,
            sessions_destroyed: 0,
            cipher_ops: 0,
            hash_ops: 0,
            bytes_processed: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain=19 active_sessions={} cipher_ops={} hash_ops={} bytes_processed={} seqlock_seq={}",
            u8::from(hw_pci),
            self.active_sessions,
            self.cipher_ops,
            self.hash_ops,
            self.bytes_processed,
            seqlock_seq,
        )
    }
}
