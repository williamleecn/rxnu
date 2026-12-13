//! Stage M94 (`v17.4.0`) — PCIe VirtIO 1.0/1.2 Modern Crypto Accelerator
//! (`virtio-crypto-pci`, Spec 5.9, `1af4:1054`) Register Offsets, Feature Bits,
//! Split Virtqueue Layout (`dataq0` + `controlq`), Service/Cipher/Hash/MAC Opcodes,
//! 72-Byte `VirtioCryptoOpCtrlReq` & `VirtioCryptoOpDataReq` Wire Codecs,
//! 16-Byte `VirtioCryptoSessionInput`, and Lock-Free `SeqLock<VirtioCryptoTelemetry>`.

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
/// VirtIO 1.2 Modern PCI Device ID for Crypto Accelerator (`0x1040 + 20`).
pub const VIRTIO_CRYPTO_MODERN_DEV_ID: u16 = 0x1054;

/// Isolated Intel VT-d IOMMU domain & non-identity DMA IOVA aperture for `virtio-crypto-pci`.
pub const VIRTIO_CRYPTO_VTD_DOMAIN_ID: u16 = 19;
pub const VIRTIO_CRYPTO_IOVA_BASE: u64 = 0x0000_0000_3C00_0000;
pub const VIRTIO_CRYPTO_PAGE_BYTES: usize = 4096;

/// VirtIO 1.0/1.2 device status register bits (`virtio_config.h`).
pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

/// VirtIO 1.2 Sec 5.9.3 Crypto device feature bit (bank 0 `0..31`).
pub const VIRTIO_CRYPTO_F_REVISION_1: u32 = 1 << 0;

/// VirtIO 1.0/1.2 Transport feature bits (bank 1 `32..63`).
pub const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0;
pub const VIRTIO_F_ACCESS_PLATFORM_HI: u32 = 1 << 1;

/// VirtIO-PCI `virtio_pci_common_cfg` register offsets.
pub const COMMON_CFG_DFSELECT: usize = 0x00;
pub const COMMON_CFG_DF: usize = 0x04;
pub const COMMON_CFG_GFSELECT: usize = 0x08;
pub const COMMON_CFG_GF: usize = 0x0C;
pub const COMMON_CFG_STATUS: usize = 0x14;
pub const COMMON_CFG_Q_SELECT: usize = 0x16;
pub const COMMON_CFG_Q_SIZE: usize = 0x18;
pub const COMMON_CFG_Q_MSIX: usize = 0x1A;
pub const COMMON_CFG_Q_ENABLE: usize = 0x1C;
pub const COMMON_CFG_Q_NOFF: usize = 0x1E;
pub const COMMON_CFG_Q_DESCLO: usize = 0x20;
pub const COMMON_CFG_Q_AVAILLO: usize = 0x28;
pub const COMMON_CFG_Q_USEDLO: usize = 0x30;

/// VirtIO 1.2 Sec 5.9.4 `struct virtio_crypto_config` offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const CFG_STATUS: usize = 0;
pub const CFG_MAX_DATAQUEUES: usize = 4;
pub const CFG_CRYPTO_SERVICES: usize = 8;
pub const CFG_CIPHER_ALGO_L: usize = 12;
pub const CFG_CIPHER_ALGO_H: usize = 16;
pub const CFG_HASH_ALGO: usize = 20;
pub const CFG_MAC_ALGO_L: usize = 24;
pub const CFG_MAC_ALGO_H: usize = 28;
pub const CFG_AEAD_ALGO: usize = 32;
pub const CFG_MAX_CIPHER_KEY_LEN: usize = 36;
pub const CFG_MAX_AUTH_KEY_LEN: usize = 40;
pub const CFG_MAX_SIZE: usize = 48;

/// `CFG_STATUS` hardware readiness flag (`1 << 0`).
pub const VIRTIO_CRYPTO_S_HW_READY: u32 = 1;

/// `CFG_CRYPTO_SERVICES` bitmask flags (`1 << VIRTIO_CRYPTO_SERVICE_*`).
pub const VIRTIO_CRYPTO_SVC_CIPHER_MASK: u32 = 1 << 0;
pub const VIRTIO_CRYPTO_SVC_HASH_MASK: u32 = 1 << 1;
pub const VIRTIO_CRYPTO_SVC_MAC_MASK: u32 = 1 << 2;
pub const VIRTIO_CRYPTO_SVC_AEAD_MASK: u32 = 1 << 3;

/// VirtIO 1.2 Sec 5.9.2 Virtqueue indices: `dataq0..dataq(N-1)` first, then `controlq` at `max_dataqueues`.
pub const VQ_DATAQ0: u16 = 0;
pub const DEFAULT_VQ_CONTROLQ: u16 = 1;
pub const CRYPTO_QUEUE_SIZE: u16 = 8;
pub const CRYPTO_POLL_SPINS: usize = 262_144;

/// Split Virtqueue intra-page offsets (`desc` @ `0x000`, `avail` @ `0x400`, `used` @ `0x800`).
pub const VRING_AVAIL_OFF: u64 = 0x400;
pub const VRING_AVAIL_IDX_OFF: usize = 0x402;
pub const VRING_AVAIL_RING_OFF: usize = 0x404;
pub const VRING_USED_OFF: u64 = 0x800;
pub const VRING_USED_IDX_OFF: usize = 0x802;
pub const VRING_USED_RING_OFF: usize = 0x804;
pub const VRING_DESC_STRIDE: usize = 16;
pub const VRING_USED_ELEM_STRIDE: usize = 8;
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

/// Non-identity VT-d Domain `19` IOVA page offsets relative to `VIRTIO_CRYPTO_IOVA_BASE`.
pub const IOVA_OFF_DATAQ0_RING: u64 = 0x0000;
pub const IOVA_OFF_DATAQ0_OUT_BUF: u64 = 0x1000;
pub const IOVA_OFF_DATAQ0_IN_BUF: u64 = 0x2000;
pub const IOVA_OFF_CONTROLQ_RING: u64 = 0x3000;
pub const IOVA_OFF_CONTROLQ_OUT_BUF: u64 = 0x4000;
pub const IOVA_OFF_CONTROLQ_IN_BUF: u64 = 0x5000;

/// VirtIO 1.2 Sec 5.9.6 Crypto service IDs.
pub const VIRTIO_CRYPTO_SERVICE_CIPHER: u32 = 0;
pub const VIRTIO_CRYPTO_SERVICE_HASH: u32 = 1;
pub const VIRTIO_CRYPTO_SERVICE_MAC: u32 = 2;
pub const VIRTIO_CRYPTO_SERVICE_AEAD: u32 = 3;

/// Cipher, Hash, and MAC algorithm identifiers.
pub const VIRTIO_CRYPTO_NO_CIPHER: u32 = 0;
pub const VIRTIO_CRYPTO_WIRE_AES_CBC: u32 = 3;
pub const VIRTIO_CRYPTO_WIRE_AES_CTR: u32 = 4;
pub const VIRTIO_CRYPTO_CIPHER_AES_CBC: u32 = 7;
pub const VIRTIO_CRYPTO_CIPHER_AES_CTR: u32 = 9;
pub const VIRTIO_CRYPTO_HASH_SHA256: u32 = 4;
pub const VIRTIO_CRYPTO_MAC_HMAC_SHA256: u32 = 51;

/// `VIRTIO_CRYPTO_OPCODE(service, op) = ((service << 8) | op)` controlq & dataq opcodes.
pub const VIRTIO_CRYPTO_CIPHER_CREATE_SESSION: u32 = 0x0002;
pub const VIRTIO_CRYPTO_CIPHER_DESTROY_SESSION: u32 = 0x0003;
pub const VIRTIO_CRYPTO_CIPHER_ENCRYPT: u32 = 0x0000;
pub const VIRTIO_CRYPTO_CIPHER_DECRYPT: u32 = 0x0001;
pub const VIRTIO_CRYPTO_HASH_OP: u32 = 0x0100;

/// Symmetric session operation direction & `sym_create_session` / `sym_data_req` operation types.
pub const VIRTIO_CRYPTO_OP_ENCRYPT: u32 = 1;
pub const VIRTIO_CRYPTO_OP_DECRYPT: u32 = 2;
pub const VIRTIO_CRYPTO_SYM_OP_NONE: u32 = 0;
pub const VIRTIO_CRYPTO_SYM_OP_CIPHER: u32 = 1;
pub const VIRTIO_CRYPTO_SYM_OP_ALGORITHM_CHAINING: u32 = 2;

/// VirtIO 1.2 Sec 5.9.6 Device completion status codes (`virtio_crypto_inhdr`).
pub const VIRTIO_CRYPTO_OK: u8 = 0;
pub const VIRTIO_CRYPTO_ERR: u8 = 1;
pub const VIRTIO_CRYPTO_BADMSG: u8 = 2;
pub const VIRTIO_CRYPTO_NOTSUPP: u8 = 3;
pub const VIRTIO_CRYPTO_INVSESS: u8 = 4;
pub const VIRTIO_CRYPTO_NOSPC: u8 = 5;
pub const VIRTIO_CRYPTO_STATUS_PENDING_SENTINEL: u8 = 0xFF;

/// Builds `((service << 8) | op)` per VirtIO 1.2 Sec 5.9.6 `VIRTIO_CRYPTO_OPCODE`.
#[inline]
pub const fn virtio_crypto_opcode(service: u32, op: u32) -> u32 {
    (service << 8) | (op & 0xFF)
}

/// Resolves `algo` against hardware `CFG_CIPHER_ALGO_L` bitmask for QEMU `cryptodev-backend-builtin`.
#[inline]
pub const fn resolve_hw_cipher_algo(algo: u32, cipher_algo_l: u32) -> u32 {
    if algo == VIRTIO_CRYPTO_CIPHER_AES_CBC
        && (cipher_algo_l & (1u32 << VIRTIO_CRYPTO_WIRE_AES_CBC)) != 0
        && (cipher_algo_l & (1u32 << VIRTIO_CRYPTO_CIPHER_AES_CBC)) == 0
    {
        return VIRTIO_CRYPTO_WIRE_AES_CBC;
    }
    if algo == VIRTIO_CRYPTO_CIPHER_AES_CTR
        && (cipher_algo_l & (1u32 << VIRTIO_CRYPTO_WIRE_AES_CTR)) != 0
        && (cipher_algo_l & (1u32 << VIRTIO_CRYPTO_CIPHER_AES_CTR)) == 0
    {
        return VIRTIO_CRYPTO_WIRE_AES_CTR;
    }
    algo
}

/// 16-byte VirtIO 1.2 Sec 5.9.6.1 `struct virtio_crypto_ctrl_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioCryptoCtrlHeader {
    pub opcode: u32,
    pub algo: u32,
    pub flag: u32,
    pub queue_id: u32,
}

impl VirtioCryptoCtrlHeader {
    pub const SIZE: usize = 16;

    #[inline]
    pub const fn zeroed() -> Self {
        Self { opcode: 0, algo: 0, flag: 0, queue_id: 0 }
    }

    #[inline]
    pub const fn new(opcode: u32, algo: u32, flag: u32, queue_id: u32) -> Self {
        Self { opcode, algo, flag, queue_id }
    }

    #[inline]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.opcode.to_le_bytes());
        out[4..8].copy_from_slice(&self.algo.to_le_bytes());
        out[8..12].copy_from_slice(&self.flag.to_le_bytes());
        out[12..16].copy_from_slice(&self.queue_id.to_le_bytes());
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
            flag: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            queue_id: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

/// Exact 72-byte VirtIO 1.2 Sec 5.9.6.1 `struct virtio_crypto_op_ctrl_req`
/// (`16B VirtioCryptoCtrlHeader` + `56B` fixed-length control union `payload`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioCryptoOpCtrlReq {
    pub header: VirtioCryptoCtrlHeader,
    pub payload: [u8; Self::PAYLOAD_SIZE],
}

impl Default for VirtioCryptoOpCtrlReq {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl VirtioCryptoOpCtrlReq {
    pub const SIZE: usize = 72;
    pub const PAYLOAD_SIZE: usize = 56;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            header: VirtioCryptoCtrlHeader::zeroed(),
            payload: [0u8; Self::PAYLOAD_SIZE],
        }
    }

    /// Constructs a 72-byte `VIRTIO_CRYPTO_CIPHER_CREATE_SESSION` (`0x0002`) control packet.
    #[inline]
    pub fn cipher_create_session(algo: u32, key_len: u32, op_dir: u32, queue_id: u32) -> Self {
        let mut payload = [0u8; Self::PAYLOAD_SIZE];
        payload[0..4].copy_from_slice(&algo.to_le_bytes());
        payload[4..8].copy_from_slice(&key_len.to_le_bytes());
        payload[8..12].copy_from_slice(&op_dir.to_le_bytes());
        payload[48..52].copy_from_slice(&VIRTIO_CRYPTO_SYM_OP_CIPHER.to_le_bytes());
        Self {
            header: VirtioCryptoCtrlHeader::new(VIRTIO_CRYPTO_CIPHER_CREATE_SESSION, algo, 0, queue_id),
            payload,
        }
    }

    /// Constructs a 72-byte `VIRTIO_CRYPTO_CIPHER_DESTROY_SESSION` (`0x0003`) control packet.
    #[inline]
    pub fn cipher_destroy_session(session_id: u64) -> Self {
        let mut payload = [0u8; Self::PAYLOAD_SIZE];
        payload[0..8].copy_from_slice(&session_id.to_le_bytes());
        Self {
            header: VirtioCryptoCtrlHeader::new(VIRTIO_CRYPTO_CIPHER_DESTROY_SESSION, 0, 0, 0),
            payload,
        }
    }

    #[inline]
    pub fn cipher_session_params(&self) -> (u32, u32, u32, u32) {
        let p = &self.payload;
        (
            u32::from_le_bytes([p[0], p[1], p[2], p[3]]),
            u32::from_le_bytes([p[4], p[5], p[6], p[7]]),
            u32::from_le_bytes([p[8], p[9], p[10], p[11]]),
            u32::from_le_bytes([p[48], p[49], p[50], p[51]]),
        )
    }

    #[inline]
    pub fn destroy_session_id(&self) -> u64 {
        let p = &self.payload;
        u64::from_le_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]])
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
        Self { session_id: 0, status: 0, pad: 0 }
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
        Self { opcode: 0, algo: 0, session_id: 0, flag: 0, padding: 0 }
    }

    #[inline]
    pub const fn new(opcode: u32, algo: u32, session_id: u64, flag: u32) -> Self {
        Self { opcode, algo, session_id, flag, padding: 0 }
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
