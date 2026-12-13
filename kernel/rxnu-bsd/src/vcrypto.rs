#![forbid(unsafe_code)]

//! Stage M94 (`v17.4.0`) — 100% `#![forbid(unsafe_code)]` BSD `/dev/vcrypto0` VirtIO-Crypto Subsystem,
//! Hardware PCIe `VirtioCryptoController` Cipher Offload Hook, Writer-Preferring
//! `IrqRwLock<BTreeMap<u64, VcryptoSessionRecord>>` Session Registry, Deterministic FIPS 180-4
//! `SHA-256`, RFC 2104 `HMAC-SHA256`, & Symmetric `AES-256-CTR` / `SHA256-CTR` Keystream Engine,
//! and Lock-Free `SeqLock` Telemetry (`sysctl [1, 175]`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, SeqLock};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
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

    /// Executes a `VcryptoExecOpWire` digest, MAC, or symmetric cipher request (`0xC248_4B04`).
    pub fn execute_op_wire(&self, req: &mut VcryptoExecOpWire) -> BsdResult<()> {
        let len = req.data_len as usize;
        if len > VCRYPTO_MAX_DATA_LEN || req.op > VCRYPTO_OP_DIGEST {
            return Err(Errno::Einval);
        }

        let session_opt = if req.session_id != 0 {
            Some(
                *self
                    .sessions
                    .read()
                    .get(&req.session_id)
                    .ok_or(Errno::Enoent)?,
            )
        } else {
            None
        };

        let effective_algo = if req.algo == 0 {
            session_opt.map(|s| s.algo).ok_or(Errno::Einval)?
        } else {
            req.algo
        };

        let is_cipher: bool;
        match effective_algo {
            VCRYPTO_ALGO_SHA256 => {
                if req.op == VCRYPTO_OP_DECRYPT {
                    return Err(Errno::Einval);
                }
                if let Some(sess) = session_opt {
                    if sess.algo != VCRYPTO_ALGO_SHA256 {
                        return Err(Errno::Einval);
                    }
                }
                req.digest = rxnu_crypto::sha256(&req.input[..len]);
                req.output.fill(0);
                req.out_len = VCRYPTO_SHA256_DIGEST_LEN as u32;
                req.algo = VCRYPTO_ALGO_SHA256;
                is_cipher = false;
            }
            VCRYPTO_ALGO_HMAC_SHA256 => {
                if req.op == VCRYPTO_OP_DECRYPT {
                    return Err(Errno::Einval);
                }
                let sess = session_opt.ok_or(Errno::Einval)?;
                let key_len = sess.key_len as usize;
                if sess.algo != VCRYPTO_ALGO_HMAC_SHA256
                    || key_len == 0
                    || key_len > VCRYPTO_MAX_KEY_LEN
                {
                    return Err(Errno::Einval);
                }
                req.digest = rxnu_crypto::hmac_sha256(&sess.key[..key_len], &req.input[..len]);
                req.output.fill(0);
                req.out_len = VCRYPTO_SHA256_DIGEST_LEN as u32;
                req.algo = VCRYPTO_ALGO_HMAC_SHA256;
                is_cipher = false;
            }
            VCRYPTO_ALGO_AES_256_CTR => {
                if !matches!(req.op, VCRYPTO_OP_ENCRYPT | VCRYPTO_OP_DECRYPT) {
                    return Err(Errno::Einval);
                }
                let sess = session_opt.ok_or(Errno::Einval)?;
                if sess.algo != VCRYPTO_ALGO_AES_256_CTR
                    || (sess.key_len as usize) != VCRYPTO_AES_256_KEY_LEN
                {
                    return Err(Errno::Einval);
                }

                req.output.fill(0);
                req.digest.fill(0);
                let hw_hook = *GLOBAL_HW_VCRYPTO_HOOK.lock();
                let mut used_hw = false;
                if let Some(hook_fn) = hw_hook {
                    if let Some(hw_out) = hook_fn(
                        req.op,
                        VCRYPTO_ALGO_AES_256_CTR,
                        &sess.key[..VCRYPTO_AES_256_KEY_LEN],
                        &req.iv,
                        &req.input[..len],
                    ) {
                        if hw_out.len() == len {
                            req.output[..len].copy_from_slice(&hw_out);
                            used_hw = true;
                        }
                    }
                }
                if !used_hw {
                    apply_sha256_ctr_keystream(
                        &sess.key,
                        &req.iv,
                        &req.input[..len],
                        &mut req.output[..len],
                    );
                }
                req.out_len = len as u32;
                req.algo = VCRYPTO_ALGO_AES_256_CTR;
                is_cipher = true;
            }
            _ => return Err(Errno::Einval),
        }

        let active_sessions = self.sessions.read().len() as u64;
        let hw_hook_present = has_hw_vcrypto_pci();
        let mut m = self.meta.lock();
        if is_cipher {
            m.snap.cipher_ops = m.snap.cipher_ops.saturating_add(1);
        } else {
            m.snap.hash_ops = m.snap.hash_ops.saturating_add(1);
        }
        m.snap.bytes_processed = m.snap.bytes_processed.saturating_add(len as u64);
        m.snap.active_sessions = active_sessions;
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
        Ok(())
    }

    /// Handles Darwin character device `ioctl` commands on `/dev/vcrypto0`:
    /// - `VCRYPTO_IOC_GET_INFO` (`0x4018_4B01`)
    /// - `VCRYPTO_IOC_CREATE_SESSION` (`0xC030_4B02`)
    /// - `VCRYPTO_IOC_DESTROY_SESSION` (`0x8008_4B03`)
    /// - `VCRYPTO_IOC_EXEC_OP` (`0xC248_4B04`)
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            VCRYPTO_IOC_GET_INFO => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.encode_info_wire();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            VCRYPTO_IOC_CREATE_SESSION => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VCRYPTO_SESSION_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = VcryptoSessionWire::decode(&raw).ok_or(Errno::Einval)?;
                self.create_session_wire(&mut req)?;
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            VCRYPTO_IOC_DESTROY_SESSION => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VCRYPTO_DESTROY_SESSION_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let session_id = decode_session_id_wire(&raw).ok_or(Errno::Einval)?;
                self.destroy_session_id(session_id)?;
                Ok(0)
            }
            VCRYPTO_IOC_EXEC_OP => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, VCRYPTO_EXEC_OP_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut req = VcryptoExecOpWire::decode(&raw).ok_or(Errno::Einval)?;
                self.execute_op_wire(&mut req)?;
                let out = req.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Alias matching `(cmd, arg_va, proc)` argument ordering across VirtIO character device subsystems.
    #[inline]
    pub fn ioctl_dev_vcrypto0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Lock-free `SeqLock` telemetry snapshot read.
    #[inline]
    pub fn telemetry_snapshot(&self) -> VcryptoTelemetrySnapshot {
        self.telemetry_seqlock.read()
    }

    /// Lock-free `SeqLock` sequence counter read.
    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    /// Lock-free `SeqLock`-backed telemetry summary for `sysctl [1, 175]` (`kern.virtio_crypto_summary`).
    pub fn telemetry_summary(&self) -> String {
        let snap = self.telemetry_seqlock.read();
        let seq = self.telemetry_seqlock.sequence();
        let hw_pci = snap.hw_pci || has_hw_vcrypto_pci();
        snap.format_sysctl_summary(hw_pci, seq)
    }
}
