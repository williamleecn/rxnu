#![forbid(unsafe_code)]

//! Stage M73 (`v13.3.0`) — Darwin XNU Mach `ipc_voucher` Object, `IrqRwLock`-Deduplicated
//! Recipe Bank (`GlobalVoucherTable`), Per-Thread Bound Voucher & Clutch/QoS Priority Propagation,
//! and `ipc_kmsg` Voucher Attribution (`xnu/osfmk/ipc/ipc_voucher.c`).


mod ops_p64;
mod table;

pub use self::ops_p64::*;
pub use table::{GlobalVoucherTable, VoucherTelemetrySnapshot, GLOBAL_VOUCHER_TABLE};

use crate::voucher_consts::*;
use crate::{IpcPort, KObjectOps, MACH_PORT_NULL};
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use rxnu_hal::sync::IrqRwLock;

/// Number of cache-line-aligned (`64B`) shards for voucher recipe banks, ID maps, and thread bindings.
pub const VOUCHER_SHARDS: usize = 16;

/// SplitMix64 mixing function for shard selection on `tid`, `voucher_id`, and recipe content hashes.
#[inline]
pub const fn voucher_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Maps a 64-bit key (`tid`, `voucher_id`, or recipe digest) to a shard index in `0..VOUCHER_SHARDS`.
#[inline]
pub const fn voucher_shard_index(key: u64) -> usize {
    (voucher_splitmix64(key) as usize) & (VOUCHER_SHARDS - 1)
}

/// Optional scheduler callback `(tid, qos_priority_hint)` invoked whenever a thread binds, swaps,
/// or clears a Mach voucher carrying `MACH_VOUCHER_ATTR_KEY_PTHPRIORITY`.
pub type ThreadVoucherQosHookFn = fn(u64, Option<u8>);

pub(super) static THREAD_VOUCHER_QOS_HOOK_SET: AtomicBool = AtomicBool::new(false);
pub(super) static THREAD_VOUCHER_QOS_HOOK: IrqRwLock<Option<ThreadVoucherQosHookFn>> =
    IrqRwLock::new(None);

pub fn register_thread_voucher_qos_hook(hook: Option<ThreadVoucherQosHookFn>) {
    let mut wg = THREAD_VOUCHER_QOS_HOOK.write();
    *wg = hook;
    THREAD_VOUCHER_QOS_HOOK_SET.store(hook.is_some(), Ordering::Release);
}

#[inline]
pub(super) fn invoke_thread_voucher_qos_hook(tid: u64, qos_hint: Option<u8>) {
    if !THREAD_VOUCHER_QOS_HOOK_SET.load(Ordering::Acquire) {
        return;
    }
    let hook_opt = *THREAD_VOUCHER_QOS_HOOK.read();
    if let Some(hook) = hook_opt {
        hook(tid, qos_hint);
    }
}

#[inline]
pub(super) const fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
pub const fn is_valid_specific_voucher_key(key: u32) -> bool {
    key != MACH_VOUCHER_ATTR_KEY_NONE && key != MACH_VOUCHER_ATTR_KEY_ALL && key <= 64
}

#[inline]
const fn canonical_recipe_command_for_key(key: u32) -> u32 {
    match key {
        MACH_VOUCHER_ATTR_KEY_IMPORTANCE => MACH_VOUCHER_ATTR_IMPORTANCE_SELF,
        MACH_VOUCHER_ATTR_KEY_ATM => MACH_VOUCHER_ATTR_ATM_CREATE,
        MACH_VOUCHER_ATTR_KEY_BANK => MACH_VOUCHER_ATTR_BANK_CREATE,
        MACH_VOUCHER_ATTR_KEY_PTHPRIORITY => MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE,
        MACH_VOUCHER_ATTR_KEY_USER_DATA | MACH_VOUCHER_ATTR_KEY_TEST => {
            MACH_VOUCHER_ATTR_USER_DATA_STORE
        }
        _ => MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
    }
}

pub(super) fn append_recipe_wire(out: &mut Vec<u8>, key: u32, cmd: u32, content: &[u8]) {
    out.extend_from_slice(&key.to_le_bytes());
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&MACH_PORT_NULL.to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(content);
}

pub(super) fn compute_canonical_attrs_hash(
    attrs: &BTreeMap<u32, Vec<u8>>,
    legacy_raw16: Option<&[u8; 16]>,
) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for (&key, val) in attrs {
        for b in key.to_le_bytes() {
            h = (h ^ (b as u64)).wrapping_mul(0x0100_0000_01B3);
        }
        for b in (val.len() as u32).to_le_bytes() {
            h = (h ^ (b as u64)).wrapping_mul(0x0100_0000_01B3);
        }
        for &b in val {
            h = (h ^ (b as u64)).wrapping_mul(0x0100_0000_01B3);
        }
    }
    if let Some(raw) = legacy_raw16 {
        for &b in raw {
            h = (h ^ (b as u64)).wrapping_mul(0x0100_0000_01B3);
        }
    }
    h
}

/// `IrqRwLock`-backed cached Mach port slot preserving `.lock()` compatibility for sibling modules.
pub struct VoucherCachedPortLock(IrqRwLock<Option<Weak<IpcPort>>>);

impl VoucherCachedPortLock {
    #[inline]
    pub const fn new(val: Option<Weak<IpcPort>>) -> Self {
        Self(IrqRwLock::new(val))
    }

    #[inline]
    pub fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, Option<Weak<IpcPort>>> {
        self.0.read()
    }

    #[inline]
    pub fn write(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, Option<Weak<IpcPort>>> {
        self.0.write()
    }

    #[inline]
    pub fn lock(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, Option<Weak<IpcPort>>> {
        self.0.write()
    }
}

/// Immutable, content-deduplicated Mach `ipc_voucher` kernel object (`KObjectOps::type_name() == "IpcVoucher"`).
pub struct IpcVoucherObject {
    pub(super) attrs: BTreeMap<u32, Vec<u8>>,
    voucher_id: u64,
    content_hash: u64,
    pub importance_count: AtomicU32,
    pub(super) legacy_raw16: Option<[u8; 16]>,
    pub(super) cached_port: VoucherCachedPortLock,
}

impl IpcVoucherObject {
    pub fn new(
        voucher_id: u64,
        content_hash: u64,
        attrs: BTreeMap<u32, Vec<u8>>,
        legacy_raw16: Option<[u8; 16]>,
    ) -> Self {
        let init_imp = match attrs.get(&MACH_VOUCHER_ATTR_KEY_IMPORTANCE) {
            Some(b) if b.len() >= 4 => read_le_u32(b, 0).max(1),
            Some(_) => 1,
            None => 0,
        };
        Self {
            attrs,
            voucher_id,
            content_hash,
            importance_count: AtomicU32::new(init_imp),
            legacy_raw16,
            cached_port: VoucherCachedPortLock::new(None),
        }
    }

    #[inline]
    pub const fn voucher_id(&self) -> u64 {
        self.voucher_id
    }
    #[inline]
    pub const fn content_hash(&self) -> u64 {
        self.content_hash
    }
    #[inline]
    pub fn attributes(&self) -> &BTreeMap<u32, Vec<u8>> {
        &self.attrs
    }
    #[inline]
    pub fn attr_count(&self) -> usize {
        self.attrs.len()
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.attrs.is_empty()
    }
    #[inline]
    pub fn importance_count(&self) -> u32 {
        self.importance_count.load(Ordering::Acquire)
    }

    /// Atomically adjusts `importance_count` by signed `delta` (saturating at `0..=u32::MAX`).
    pub fn adjust_importance(&self, delta: i32) -> u32 {
        let mut cur = self.importance_count.load(Ordering::Acquire);
        loop {
            let next = if delta >= 0 {
                cur.saturating_add(delta as u32)
            } else {
                cur.saturating_sub(delta.unsigned_abs())
            };
            match self.importance_count.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn extract_content(&self, key: u32) -> Option<&[u8]> {
        self.attrs.get(&key).map(Vec::as_slice)
    }

    pub fn encode_single_recipe(&self, key: u32) -> Option<Vec<u8>> {
        if let Some(raw16) = self.legacy_raw16 {
            if key == MACH_VOUCHER_ATTR_KEY_ATM || key == MACH_VOUCHER_ATTR_KEY_ALL {
                return Some(raw16.to_vec());
            }
        }
        let content = self.attrs.get(&key)?;
        let mut out = Vec::with_capacity(MACH_VOUCHER_RECIPE_HDR_BYTES + content.len());
        append_recipe_wire(&mut out, key, canonical_recipe_command_for_key(key), content);
        Some(out)
    }

    pub fn encode_all_recipes(&self) -> Vec<u8> {
        if let Some(raw16) = self.legacy_raw16 {
            return raw16.to_vec();
        }
        let total: usize = self
            .attrs
            .values()
            .map(|v| MACH_VOUCHER_RECIPE_HDR_BYTES + v.len())
            .sum();
        let mut out = Vec::with_capacity(total);
        for (&key, content) in &self.attrs {
            append_recipe_wire(&mut out, key, canonical_recipe_command_for_key(key), content);
        }
        out
    }

    pub fn qos_priority_hint(&self) -> Option<u8> {
        let b = self.attrs.get(&MACH_VOUCHER_ATTR_KEY_PTHPRIORITY)?;
        let raw: u64 = match b.len() {
            0 => return None,
            1 => b[0] as u64,
            2..=3 => u16::from_le_bytes([b[0], b[1]]) as u64,
            4..=7 => read_le_u32(b, 0) as u64,
            _ => u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        };
        if raw == 0 {
            return None;
        }
        if raw <= 127 {
            return Some((raw as u8).clamp(1, 63));
        }
        let qos_class_bits = (raw >> 8) & 0x3FFF;
        if qos_class_bits != 0 {
            let mapped = match qos_class_bits {
                0x21 => 47,
                0x19 => 37,
                0x15 => 31,
                0x11 => 20,
                0x09 => 4,
                0x05 => 2,
                _ => ((raw & 0xFF) as u8).clamp(1, 63),
            };
            return Some(mapped);
        }
        Some(((raw & 0x7F) as u8).clamp(1, 63))
    }

    pub fn bank_originator_pid(&self) -> Option<u32> {
        let b = self.attrs.get(&MACH_VOUCHER_ATTR_KEY_BANK)?;
        (b.len() >= 4).then(|| read_le_u32(b, 0))
    }

    pub fn user_data_u64(&self) -> Option<u64> {
        let b = self.attrs.get(&MACH_VOUCHER_ATTR_KEY_USER_DATA)?;
        (b.len() >= 8).then(|| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    /// Shared-`.read()` fast-path lookup for a live cached voucher Mach port.
    pub fn lookup_cached_port(&self) -> Option<Arc<IpcPort>> {
        let rg = self.cached_port.read();
        let weak = rg.as_ref()?;
        let existing = weak.upgrade()?;
        existing.is_active().then_some(existing)
    }

    /// Shared-`.read()` fast-path returning a live cached port, upgrading to `.write()` only on miss/expiry.
    pub fn get_or_init_cached_port<F: FnOnce() -> Arc<IpcPort>>(&self, create: F) -> Arc<IpcPort> {
        if let Some(existing) = self.lookup_cached_port() {
            return existing;
        }
        let mut wg = self.cached_port.write();
        if let Some(ref weak) = *wg {
            if let Some(existing) = weak.upgrade() {
                if existing.is_active() {
                    return existing;
                }
            }
        }
        let port = create();
        *wg = Some(Arc::downgrade(&port));
        port
    }
}

impl KObjectOps for IpcVoucherObject {
    fn type_name(&self) -> &'static str {
        "IpcVoucher"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
