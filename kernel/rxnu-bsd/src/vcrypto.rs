#![forbid(unsafe_code)]

//! Stage M94 (`v17.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/vcrypto0` VirtIO-Crypto Subsystem,
//! Hardware PCIe `VirtioCryptoController` Cipher Offload Hook, 16-Shard 64B-Aligned Writer-Preferring
//! `IrqRwLock<BTreeMap<u64, VcryptoSessionRecord>>` Session Registry, Deterministic FIPS 180-4
//! `SHA-256`, RFC 2104 `HMAC-SHA256`, & Symmetric `AES-256-CTR` / `SHA256-CTR` Keystream Engine,
//! and Lock-Free `SeqLock` Telemetry (`sysctl [1, 175]`).
//!
//! Wave 11 Track 5: upgraded all `IrqSpinLock` instances to `IrqRwLock` with 16-shard 64B-aligned
//! session table and `Drop`-synced `active_sessions` / shard counts + hook `present` flag.

#[path = "vcrypto_p64.rs"]
mod vcrypto_p64;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::vcrypto_consts::*;

/// Hardware cipher offload bridge hook:
/// `fn(op, algo, key, iv, input) -> Option<output>`.
pub type HwVcryptoCipherFn = fn(u32, u32, &[u8], &[u8], &[u8]) -> Option<Vec<u8>>;

const VCRYPTO_SESSION_SHARDS: usize = 16;

struct SyncedVcryptoHookSlot {
    present: AtomicBool,
    slot: IrqRwLock<Option<HwVcryptoCipherFn>>,
}

struct SyncedVcryptoHookWriteGuard<'a> {
    present: &'a AtomicBool,
    guard: IrqRwWriteGuard<'a, Option<HwVcryptoCipherFn>>,
}

impl Drop for SyncedVcryptoHookWriteGuard<'_> {
    fn drop(&mut self) {
        self.present.store(self.guard.is_some(), Ordering::Release);
    }
}

impl SyncedVcryptoHookSlot {
    const fn new() -> Self {
        Self {
            present: AtomicBool::new(false),
            slot: IrqRwLock::new(None),
        }
    }

    #[inline]
    fn is_some(&self) -> bool {
        self.present.load(Ordering::Acquire)
    }

    #[inline]
    fn get(&self) -> Option<HwVcryptoCipherFn> {
        if !self.present.load(Ordering::Acquire) {
            return None;
        }
        *self.slot.read()
    }

    #[inline]
    fn set(&self, val: Option<HwVcryptoCipherFn>) {
        let mut g = SyncedVcryptoHookWriteGuard {
            present: &self.present,
            guard: self.slot.write(),
        };
        *g.guard = val;
    }
}

static GLOBAL_HW_VCRYPTO_HOOK: SyncedVcryptoHookSlot = SyncedVcryptoHookSlot::new();

/// Global static `/dev/vcrypto0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_VIRTIO_CRYPTO: VirtioCryptoSubsystem = VirtioCryptoSubsystem::new();

/// Registers the live PCIe `1af4:1054` `VirtioCryptoController` cipher execution bridge hook.
pub fn register_hw_vcrypto_hook(hook: Option<HwVcryptoCipherFn>) {
    GLOBAL_HW_VCRYPTO_HOOK.set(hook);
}

/// Returns `true` when a live PCIe `VirtioCryptoController` cipher bridge hook is registered.
#[inline]
pub fn has_hw_vcrypto_pci() -> bool {
    GLOBAL_HW_VCRYPTO_HOOK.is_some()
}

/// Active cryptographic session state stored inside `VirtioCryptoSubsystem::shards`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VcryptoSessionRecord {
    pub session_id: u64,
    pub algo: u32,
    pub key_len: u32,
    pub key: [u8; VCRYPTO_MAX_KEY_LEN],
}

#[repr(align(64))]
struct VcryptoSessionShard {
    count: AtomicUsize,
    sessions: IrqRwLock<BTreeMap<u64, VcryptoSessionRecord>>,
}

impl VcryptoSessionShard {
    const fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
            sessions: IrqRwLock::new(BTreeMap::new()),
        }
    }
}

struct VcryptoShardWriteGuard<'a> {
    shard_count: &'a AtomicUsize,
    total_active: &'a AtomicUsize,
    guard: IrqRwWriteGuard<'a, BTreeMap<u64, VcryptoSessionRecord>>,
}

impl Deref for VcryptoShardWriteGuard<'_> {
    type Target = BTreeMap<u64, VcryptoSessionRecord>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for VcryptoShardWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for VcryptoShardWriteGuard<'_> {
    fn drop(&mut self) {
        let new_len = self.guard.len();
        let old_len = self.shard_count.swap(new_len, Ordering::AcqRel);
        if new_len > old_len {
            self.total_active
                .fetch_add(new_len - old_len, Ordering::AcqRel);
        } else if old_len > new_len {
            self.total_active
                .fetch_sub(old_len - new_len, Ordering::AcqRel);
        }
    }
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

#[inline]
const fn shard_index(session_id: u64) -> usize {
    (session_id as usize) & (VCRYPTO_SESSION_SHARDS - 1)
}

pub struct VirtioCryptoSubsystem {
    active_sessions: AtomicUsize,
    shards: [VcryptoSessionShard; VCRYPTO_SESSION_SHARDS],
    telemetry_seqlock: SeqLock<VcryptoTelemetrySnapshot>,
    meta: IrqRwLock<VcryptoMeta>,
}

impl Default for VirtioCryptoSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioCryptoSubsystem {
    /// Const-constructible `/dev/vcrypto0` subsystem with zero upfront RAM allocation.
    pub const fn new() -> Self {
        Self {
            active_sessions: AtomicUsize::new(0),
            shards: [const { VcryptoSessionShard::new() }; VCRYPTO_SESSION_SHARDS],
            telemetry_seqlock: SeqLock::new(VcryptoTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(VcryptoMeta::new()),
        }
    }

    #[inline]
    fn write_shard(&self, session_id: u64) -> VcryptoShardWriteGuard<'_> {
        let shard = &self.shards[shard_index(session_id)];
        VcryptoShardWriteGuard {
            shard_count: &shard.count,
            total_active: &self.active_sessions,
            guard: shard.sessions.write(),
        }
    }

    #[inline]
    fn lookup_session_read(&self, session_id: u64) -> Option<VcryptoSessionRecord> {
        if self.active_sessions.load(Ordering::Acquire) == 0 {
            return None;
        }
        let shard = &self.shards[shard_index(session_id)];
        if shard.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        shard.sessions.read().get(&session_id).copied()
    }

    /// Marks PCIe `VirtioCryptoController` attachment state, `services_mask`, and `max_dataqueues`.
    pub fn set_hw_attached(&self, attached: bool, services_mask: u32, max_dataqueues: u32) {
        let active_sessions = self.active_sessions.load(Ordering::Acquire) as u64;
        let hw_hook = has_hw_vcrypto_pci();
        let mut m = self.meta.write();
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
        self.meta.read().hw_attached || has_hw_vcrypto_pci()
    }

    /// Number of currently active cryptographic sessions (zero-lock atomic fast-path).
    #[inline]
    pub fn active_session_count(&self) -> usize {
        self.active_sessions.load(Ordering::Acquire)
    }

    /// Builds the 24-byte `VcryptoInfoWire` descriptor for `VCRYPTO_IOC_GET_INFO` (`0x4018_4B01`).
    pub fn info_wire(&self) -> VcryptoInfoWire {
        let active_sessions = self.active_sessions.load(Ordering::Acquire) as u64;
        let hw_hook = has_hw_vcrypto_pci();
        let m = self.meta.read();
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

        if self.active_sessions.load(Ordering::Acquire) >= VCRYPTO_MAX_SESSIONS {
            return Err(Errno::Enospc);
        }

        let hw_hook = has_hw_vcrypto_pci();
        let mut clean_key = [0u8; VCRYPTO_MAX_KEY_LEN];
        clean_key[..key_len].copy_from_slice(&req.key[..key_len]);

        let sid = {
            let mut m = self.meta.write();
            if self.active_sessions.load(Ordering::Acquire) >= VCRYPTO_MAX_SESSIONS {
                return Err(Errno::Enospc);
            }
            let mut candidate = m.next_session_id;
            if candidate == 0 {
                candidate = 1;
            }
            let mut attempts = 0usize;
            let chosen = loop {
                if attempts > VCRYPTO_MAX_SESSIONS.saturating_add(16) {
                    return Err(Errno::Enospc);
                }
                let mut shard = self.write_shard(candidate);
                if !shard.contains_key(&candidate) {
                    shard.insert(
                        candidate,
                        VcryptoSessionRecord {
                            session_id: candidate,
                            algo: req.algo,
                            key_len: req.key_len,
                            key: clean_key,
                        },
                    );
                    break candidate;
                }
                drop(shard);
                candidate = candidate.wrapping_add(1);
                if candidate == 0 {
                    candidate = 1;
                }
                attempts = attempts.saturating_add(1);
            };

            m.next_session_id = chosen.wrapping_add(1);
            if m.next_session_id == 0 {
                m.next_session_id = 1;
            }
            m.snap.sessions_created = m.snap.sessions_created.saturating_add(1);
            m.snap.active_sessions = self.active_sessions.load(Ordering::Acquire) as u64;
            let snap = m.sync_snapshot(hw_hook);
            self.telemetry_seqlock.write(snap);
            chosen
        };

        req.out_session_id = sid;
        Ok(sid)
    }

    /// Destroys an existing cryptographic session (`VCRYPTO_IOC_DESTROY_SESSION`, `0x8008_4B03`).
    /// Zero-lock fast-path when `active_sessions == 0` or target shard is empty.
    pub fn destroy_session_id(&self, session_id: u64) -> BsdResult<()> {
        if session_id == 0 {
            return Err(Errno::Einval);
        }
        if self.active_sessions.load(Ordering::Acquire) == 0 {
            return Err(Errno::Enoent);
        }
        let shard_ref = &self.shards[shard_index(session_id)];
        if shard_ref.count.load(Ordering::Acquire) == 0 {
            return Err(Errno::Enoent);
        }

        let hw_hook = has_hw_vcrypto_pci();
        {
            let mut shard = self.write_shard(session_id);
            if shard.remove(&session_id).is_none() {
                return Err(Errno::Enoent);
            }
        }

        let mut m = self.meta.write();
        m.snap.sessions_destroyed = m.snap.sessions_destroyed.saturating_add(1);
        m.snap.active_sessions = self.active_sessions.load(Ordering::Acquire) as u64;
        let snap = m.sync_snapshot(hw_hook);
        self.telemetry_seqlock.write(snap);
        Ok(())
    }
}
