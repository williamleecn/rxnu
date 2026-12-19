#![forbid(unsafe_code)]

//! Stage M94 (`v17.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/vcrypto0` VirtIO-Crypto Subsystem,
//! Hardware PCIe `VirtioCryptoController` Cipher Offload Hook, Writer-Preferring
//! `IrqRwLock<BTreeMap<u64, VcryptoSessionRecord>>` Session Registry, Deterministic FIPS 180-4
//! `SHA-256`, RFC 2104 `HMAC-SHA256`, & Symmetric `AES-256-CTR` / `SHA256-CTR` Keystream Engine,
//! and Lock-Free `SeqLock` Telemetry (`sysctl [1, 175]`).

#[path = "vcrypto_p64.rs"]
mod vcrypto_p64;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::vcrypto_consts::*;

/// Hardware cipher offload bridge hook:
/// `fn(op, algo, key, iv, input) -> Option<output>`.
pub type HwVcryptoCipherFn = fn(u32, u32, &[u8], &[u8], &[u8]) -> Option<Vec<u8>>;

static GLOBAL_HW_VCRYPTO_HOOK: IrqSpinLock<Option<HwVcryptoCipherFn>> = IrqSpinLock::new(None);

/// Global static `/dev/vcrypto0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_VIRTIO_CRYPTO: VirtioCryptoSubsystem = VirtioCryptoSubsystem::new();

/// Registers the live PCIe `1af4:1054` `VirtioCryptoController` cipher execution bridge hook.
pub fn register_hw_vcrypto_hook(hook: Option<HwVcryptoCipherFn>) {
    *GLOBAL_HW_VCRYPTO_HOOK.lock() = hook;
}

/// Returns `true` when a live PCIe `VirtioCryptoController` cipher bridge hook is registered.
#[inline]
pub fn has_hw_vcrypto_pci() -> bool {
    GLOBAL_HW_VCRYPTO_HOOK.lock().is_some()
}

/// Active cryptographic session state stored inside `VirtioCryptoSubsystem::sessions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcryptoSessionRecord {
    pub session_id: u64,
    pub algo: u32,
    pub key_len: u32,
    pub key: [u8; VCRYPTO_MAX_KEY_LEN],
}

struct VcryptoMeta {
    next_session_id: u64,
    hw_attached: bool,
    services_mask: u32,
    max_dataqueues: u32,
    snap: VcryptoTelemetrySnapshot,
}

impl VcryptoMeta {
    const fn new() -> Self {
        Self {
            next_session_id: 1,
            hw_attached: false,
            services_mask: DEFAULT_VCRYPTO_SERVICES_MASK,
            max_dataqueues: DEFAULT_VCRYPTO_MAX_DATAQUEUES,
            snap: VcryptoTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> VcryptoTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Deterministic symmetric `SHA256(key || iv || block_counter_u32_be)` keystream XOR engine.
fn apply_sha256_ctr_keystream(
    key: &[u8; VCRYPTO_AES_256_KEY_LEN],
    iv: &[u8; VCRYPTO_IV_LEN],
    src: &[u8],
    dst: &mut [u8],
) {
    let mut material = [0u8; 52];
    material[0..32].copy_from_slice(key);
    material[32..48].copy_from_slice(iv);

    let mut off = 0usize;
    let mut block_ctr = 0u32;
    while off < src.len() {
        material[48..52].copy_from_slice(&block_ctr.to_be_bytes());
        let ks = rxnu_crypto::sha256(&material);
        let take = (src.len() - off).min(VCRYPTO_SHA256_DIGEST_LEN);
        let mut i = 0usize;
        while i < take {
            dst[off + i] = src[off + i] ^ ks[i];
            i += 1;
        }
        off += take;
        block_ctr = block_ctr.wrapping_add(1);
    }
}

pub struct VirtioCryptoSubsystem {
    sessions: IrqRwLock<BTreeMap<u64, VcryptoSessionRecord>>,
    telemetry_seqlock: SeqLock<VcryptoTelemetrySnapshot>,
    meta: IrqSpinLock<VcryptoMeta>,
}

impl Default for VirtioCryptoSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioCryptoSubsystem {
    /// Const-constructible `/dev/vcrypto0` subsystem with zero upfront RAM allocation (`BTreeMap::new()`).
    pub const fn new() -> Self {
        Self {
            sessions: IrqRwLock::new(BTreeMap::new()),
            telemetry_seqlock: SeqLock::new(VcryptoTelemetrySnapshot::initial()),
            meta: IrqSpinLock::new(VcryptoMeta::new()),
        }
    }

    /// Marks PCIe `VirtioCryptoController` attachment state, `services_mask`, and `max_dataqueues`.
    pub fn set_hw_attached(&self, attached: bool, services_mask: u32, max_dataqueues: u32) {
        let active_sessions = self.sessions.read().len() as u64;
        let hw_hook = has_hw_vcrypto_pci();
        let mut m = self.meta.lock();
        m.hw_attached = attached;
        m.services_mask = if services_mask == 0 {
            DEFAULT_VCRYPTO_SERVICES_MASK
        } else {
            services_mask
        };
        m.max_dataqueues = if max_dataqueues == 0 {
            DEFAULT_VCRYPTO_MAX_DATAQUEUES
        } else {
            max_dataqueues
        };
        m.snap.active_sessions = active_sessions;
        let snap = m.sync_snapshot(hw_hook);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCIe `VirtioCryptoController` hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.lock().hw_attached || has_hw_vcrypto_pci()
    }

    /// Number of currently active cryptographic sessions in the `IrqRwLock` session registry.
    #[inline]
    pub fn active_session_count(&self) -> usize {
        self.sessions.read().len()
    }

    /// Builds the 24-byte `VcryptoInfoWire` descriptor for `VCRYPTO_IOC_GET_INFO` (`0x4018_4B01`).
    pub fn info_wire(&self) -> VcryptoInfoWire {
        let active_sessions = self.sessions.read().len() as u64;
        let hw_hook = has_hw_vcrypto_pci();
        let m = self.meta.lock();
        let hw_online = u32::from(m.hw_attached || hw_hook);
        VcryptoInfoWire::new(
            hw_online,
            VIRTIO_CRYPTO_VTD_DOMAIN,
            m.services_mask,
            m.max_dataqueues,
            active_sessions,
        )
    }

    /// Encodes the 24-byte `VcryptoInfoWire` payload for `VCRYPTO_IOC_GET_INFO`.
    #[inline]
    pub fn encode_info_wire(&self) -> [u8; VCRYPTO_INFO_WIRE_LEN] {
        self.info_wire().encode()
    }

    /// Reads the 24-byte `VcryptoInfoWire` snapshot when `/dev/vcrypto0` is read via `SYS_READ`.
    pub fn read_bytes(&self, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let wire = self.encode_info_wire();
        let take = dst.len().min(wire.len());
        dst[..take].copy_from_slice(&wire[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (VCRYPTO_INFO_WIRE_LEN, true)
    }

    /// Creates a new cryptographic session (`VCRYPTO_IOC_CREATE_SESSION`, `0xC030_4B02`).
    pub fn create_session_wire(&self, req: &mut VcryptoSessionWire) -> BsdResult<u64> {
        let key_len = req.key_len as usize;
        match req.algo {
            VCRYPTO_ALGO_AES_256_CTR => {
                if key_len != VCRYPTO_AES_256_KEY_LEN {
                    return Err(Errno::Einval);
                }
            }
            VCRYPTO_ALGO_HMAC_SHA256 => {
                if key_len == 0 || key_len > VCRYPTO_MAX_KEY_LEN {
                    return Err(Errno::Einval);
                }
            }
            VCRYPTO_ALGO_SHA256 => {
                if key_len != 0 {
                    return Err(Errno::Einval);
                }
            }
            _ => return Err(Errno::Einval),
        }

        let hw_hook = has_hw_vcrypto_pci();
        let mut sessions = self.sessions.write();
        if sessions.len() >= VCRYPTO_MAX_SESSIONS {
            return Err(Errno::Enospc);
        }

        let mut m = self.meta.lock();
        let mut sid = m.next_session_id;
        if sid == 0 {
            sid = 1;
        }
        while sessions.contains_key(&sid) {
            sid = sid.wrapping_add(1);
            if sid == 0 {
                sid = 1;
            }
        }
        m.next_session_id = sid.wrapping_add(1);
        if m.next_session_id == 0 {
            m.next_session_id = 1;
        }

        let mut clean_key = [0u8; VCRYPTO_MAX_KEY_LEN];
        clean_key[..key_len].copy_from_slice(&req.key[..key_len]);
        sessions.insert(
            sid,
            VcryptoSessionRecord {
                session_id: sid,
                algo: req.algo,
                key_len: req.key_len,
                key: clean_key,
            },
        );
        req.out_session_id = sid;

        m.snap.sessions_created = m.snap.sessions_created.saturating_add(1);
        m.snap.active_sessions = sessions.len() as u64;
        let snap = m.sync_snapshot(hw_hook);
        self.telemetry_seqlock.write(snap);
        Ok(sid)
    }

    /// Destroys an existing cryptographic session (`VCRYPTO_IOC_DESTROY_SESSION`, `0x8008_4B03`).
    pub fn destroy_session_id(&self, session_id: u64) -> BsdResult<()> {
        if session_id == 0 {
            return Err(Errno::Einval);
        }
        let hw_hook = has_hw_vcrypto_pci();
        let mut sessions = self.sessions.write();
        if sessions.remove(&session_id).is_none() {
            return Err(Errno::Enoent);
        }

        let mut m = self.meta.lock();
        m.snap.sessions_destroyed = m.snap.sessions_destroyed.saturating_add(1);
        m.snap.active_sessions = sessions.len() as u64;
        let snap = m.sync_snapshot(hw_hook);
        self.telemetry_seqlock.write(snap);
        Ok(())
    }
}
