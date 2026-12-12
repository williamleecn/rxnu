//! Stage M73 (`v13.3.0`) — Darwin XNU Mach `ipc_voucher` Object, `IrqRwLock`-Deduplicated
//! Recipe Bank (`GlobalVoucherTable`), Per-Thread Bound Voucher & Clutch/QoS Priority Propagation,
//! and `ipc_kmsg` Voucher Attribution (`xnu/osfmk/ipc/ipc_voucher.c`).

use crate::vm::MachTaskContext;
use crate::voucher_consts::*;
use crate::{IpcPort, KObjectOps, KernReturn, KernelObject, PortName, MACH_PORT_NULL};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};

/// Optional scheduler callback `(tid, qos_priority_hint)` invoked whenever a thread binds, swaps,
/// or clears a Mach voucher carrying `MACH_VOUCHER_ATTR_KEY_PTHPRIORITY`.
pub type ThreadVoucherQosHookFn = fn(u64, Option<u8>);

static THREAD_VOUCHER_QOS_HOOK: IrqSpinLock<Option<ThreadVoucherQosHookFn>> = IrqSpinLock::new(None);

pub fn register_thread_voucher_qos_hook(hook: Option<ThreadVoucherQosHookFn>) {
    *THREAD_VOUCHER_QOS_HOOK.lock() = hook;
}

#[inline]
const fn read_le_u32(b: &[u8], off: usize) -> u32 {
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
        MACH_VOUCHER_ATTR_KEY_USER_DATA | MACH_VOUCHER_ATTR_KEY_TEST => MACH_VOUCHER_ATTR_USER_DATA_STORE,
        _ => MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
    }
}

fn append_recipe_wire(out: &mut Vec<u8>, key: u32, cmd: u32, content: &[u8]) {
    out.extend_from_slice(&key.to_le_bytes());
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&MACH_PORT_NULL.to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(content);
}

fn compute_canonical_attrs_hash(attrs: &BTreeMap<u32, Vec<u8>>, legacy_raw16: Option<&[u8; 16]>) -> u64 {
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

/// Immutable, content-deduplicated Mach `ipc_voucher` kernel object (`KObjectOps::type_name() == "IpcVoucher"`).
pub struct IpcVoucherObject {
    attrs: BTreeMap<u32, Vec<u8>>,
    voucher_id: u64,
    content_hash: u64,
    pub importance_count: AtomicU32,
    legacy_raw16: Option<[u8; 16]>,
    cached_port: IrqSpinLock<Option<Weak<IpcPort>>>,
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
            cached_port: IrqSpinLock::new(None),
        }
    }

    #[inline]
    pub const fn voucher_id(&self) -> u64 { self.voucher_id }
    #[inline]
    pub const fn content_hash(&self) -> u64 { self.content_hash }
    #[inline]
    pub fn attributes(&self) -> &BTreeMap<u32, Vec<u8>> { &self.attrs }
    #[inline]
    pub fn attr_count(&self) -> usize { self.attrs.len() }
    #[inline]
    pub fn is_empty(&self) -> bool { self.attrs.is_empty() }
    #[inline]
    pub fn importance_count(&self) -> u32 { self.importance_count.load(Ordering::Acquire) }

    /// Atomically adjusts `importance_count` by signed `delta` (saturating at `0..=u32::MAX`).
    pub fn adjust_importance(&self, delta: i32) -> u32 {
        let mut cur = self.importance_count.load(Ordering::Acquire);
        loop {
            let next = if delta >= 0 {
                cur.saturating_add(delta as u32)
            } else {
                cur.saturating_sub(delta.unsigned_abs())
            };
            match self.importance_count.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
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
        let total: usize = self.attrs.values().map(|v| MACH_VOUCHER_RECIPE_HDR_BYTES + v.len()).sum();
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
}

impl KObjectOps for IpcVoucherObject {
    fn type_name(&self) -> &'static str { "IpcVoucher" }
    fn as_any(&self) -> &dyn Any { self }
}

pub fn voucher_to_ipc_port(voucher: &Arc<IpcVoucherObject>) -> Arc<IpcPort> {
    let mut guard = voucher.cached_port.lock();
    if let Some(ref weak) = *guard {
        if let Some(existing) = weak.upgrade() {
            if existing.is_active() {
                return existing;
            }
        }
    }
    let kobj: Arc<dyn KObjectOps> = Arc::<IpcVoucherObject>::clone(voucher);
    let port = IpcPort::new_kobject(KernelObject::IoService(kobj));
    *guard = Some(Arc::downgrade(&port));
    port
}

pub fn insert_voucher_send_right(
    task: &MachTaskContext,
    voucher: &Arc<IpcVoucherObject>,
) -> Result<PortName, KernReturn> {
    task.ipc.lock().insert_send_right(voucher_to_ipc_port(voucher))
}

struct VoucherRecipeBank {
    by_hash: BTreeMap<u64, Vec<Arc<IpcVoucherObject>>>,
    by_id: BTreeMap<u64, Arc<IpcVoucherObject>>,
}

impl VoucherRecipeBank {
    const fn new() -> Self {
        Self { by_hash: BTreeMap::new(), by_id: BTreeMap::new() }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VoucherTelemetrySnapshot {
    pub created: u64,
    pub dedup_hits: u64,
    pub active_bank: usize,
    pub bound_threads: usize,
    pub extract_ops: u64,
    pub attr_cmds: u64,
    pub thread_binds: u64,
    pub thread_swaps: u64,
    pub qos_propagations: u64,
    pub kmsg_deliveries: u64,
}

pub struct GlobalVoucherTable {
    bank: IrqRwLock<VoucherRecipeBank>,
    pub thread_vouchers: IrqRwLock<BTreeMap<u64, Arc<IpcVoucherObject>>>,
    bound_thread_count: AtomicUsize,
    next_voucher_id: AtomicU64,
    created: AtomicU64,
    dedup_hits: AtomicU64,
    extract_ops: AtomicU64,
    attr_cmds: AtomicU64,
    thread_binds: AtomicU64,
    thread_swaps: AtomicU64,
    qos_propagations: AtomicU64,
    kmsg_deliveries: AtomicU64,
}

pub static GLOBAL_VOUCHER_TABLE: GlobalVoucherTable = GlobalVoucherTable::new();

impl GlobalVoucherTable {
    pub const fn new() -> Self {
        Self {
            bank: IrqRwLock::new(VoucherRecipeBank::new()),
            thread_vouchers: IrqRwLock::new(BTreeMap::new()),
            bound_thread_count: AtomicUsize::new(0),
            next_voucher_id: AtomicU64::new(1),
            created: AtomicU64::new(0),
            dedup_hits: AtomicU64::new(0),
            extract_ops: AtomicU64::new(0),
            attr_cmds: AtomicU64::new(0),
            thread_binds: AtomicU64::new(0),
            thread_swaps: AtomicU64::new(0),
            qos_propagations: AtomicU64::new(0),
            kmsg_deliveries: AtomicU64::new(0),
        }
    }

    pub fn lookup_by_id(&self, voucher_id: u64) -> Option<Arc<IpcVoucherObject>> {
        self.bank.read().by_id.get(&voucher_id).cloned()
    }

    fn intern_canonical_attrs(
        &self,
        attrs: BTreeMap<u32, Vec<u8>>,
        legacy_raw16: Option<[u8; 16]>,
    ) -> Arc<IpcVoucherObject> {
        let hash = compute_canonical_attrs_hash(&attrs, legacy_raw16.as_ref());
        {
            let rg = self.bank.read();
            if let Some(bucket) = rg.by_hash.get(&hash) {
                for existing in bucket {
                    if existing.attrs == attrs && existing.legacy_raw16 == legacy_raw16 {
                        self.dedup_hits.fetch_add(1, Ordering::Relaxed);
                        return Arc::clone(existing);
                    }
                }
            }
        }
        let mut wg = self.bank.write();
        if let Some(bucket) = wg.by_hash.get(&hash) {
            for existing in bucket {
                if existing.attrs == attrs && existing.legacy_raw16 == legacy_raw16 {
                    self.dedup_hits.fetch_add(1, Ordering::Relaxed);
                    return Arc::clone(existing);
                }
            }
        }
        let vid = self.next_voucher_id.fetch_add(1, Ordering::Relaxed);
        let obj = Arc::new(IpcVoucherObject::new(vid, hash, attrs, legacy_raw16));
        wg.by_hash.entry(hash).or_default().push(Arc::clone(&obj));
        wg.by_id.insert(vid, Arc::clone(&obj));
        self.created.fetch_add(1, Ordering::Relaxed);
        obj
    }

    pub fn create_voucher_from_raw_recipes(
        &self,
        task: &MachTaskContext,
        raw_recipes: &[u8],
    ) -> Result<Arc<IpcVoucherObject>, KernReturn> {
        if raw_recipes.len() > MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE {
            return Err(KernReturn::InvalidArgument);
        }
        if raw_recipes.len() == MACH_VOUCHER_RECIPE_HDR_BYTES
            && read_le_u32(raw_recipes, 4) == LEGACY_M5_VOUCHER_CMD_MAGIC
            && read_le_u32(raw_recipes, 12) == LEGACY_M5_VOUCHER_SZ_MAGIC
        {
            let mut raw16 = [0u8; 16];
            raw16.copy_from_slice(raw_recipes);
            let mut m5_attrs = BTreeMap::new();
            m5_attrs.insert(MACH_VOUCHER_ATTR_KEY_ATM, raw_recipes.to_vec());
            return Ok(self.intern_canonical_attrs(m5_attrs, Some(raw16)));
        }

        let mut attrs: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut off = 0usize;
        while off < raw_recipes.len() {
            if raw_recipes[off..].iter().all(|&b| b == 0) {
                break;
            }
            if raw_recipes.len() - off < MACH_VOUCHER_RECIPE_HDR_BYTES {
                return Err(KernReturn::InvalidArgument);
            }
            let key = read_le_u32(raw_recipes, off);
            let cmd = read_le_u32(raw_recipes, off + 4);
            let prev_raw = read_le_u32(raw_recipes, off + 8);
            let content_sz = read_le_u32(raw_recipes, off + 12) as usize;
            if content_sz > MACH_VOUCHER_ATTR_CONTENT_SIZE_MAX {
                return Err(KernReturn::InvalidArgument);
            }
            let payload_start = off + MACH_VOUCHER_RECIPE_HDR_BYTES;
            let next_off = payload_start.checked_add(content_sz).ok_or(KernReturn::InvalidArgument)?;
            if next_off > raw_recipes.len() {
                return Err(KernReturn::InvalidArgument);
            }
            let content = &raw_recipes[payload_start..next_off];
            off = next_off;

            let prev_voucher = if prev_raw != MACH_PORT_NULL {
                Some(lookup_voucher_port_in_task(task, PortName(prev_raw))?)
            } else {
                None
            };

            match cmd {
                MACH_VOUCHER_ATTR_NOOP => {}
                MACH_VOUCHER_ATTR_COPY
                | MACH_VOUCHER_ATTR_AUTO_REDEEM
                | MACH_VOUCHER_ATTR_REDEEM
                | MACH_VOUCHER_ATTR_SEND_PREPROCESS => {
                    if let Some(prev) = prev_voucher {
                        if key == MACH_VOUCHER_ATTR_KEY_ALL {
                            for (&pk, pv) in &prev.attrs {
                                attrs.insert(pk, pv.clone());
                            }
                        } else if is_valid_specific_voucher_key(key) {
                            if let Some(pv) = prev.attrs.get(&key) {
                                attrs.insert(key, pv.clone());
                            }
                        } else {
                            return Err(KernReturn::InvalidArgument);
                        }
                    } else if !content.is_empty() && is_valid_specific_voucher_key(key) {
                        attrs.insert(key, content.to_vec());
                    } else if key != MACH_VOUCHER_ATTR_KEY_ALL && !is_valid_specific_voucher_key(key) {
                        return Err(KernReturn::InvalidArgument);
                    }
                }
                MACH_VOUCHER_ATTR_REMOVE => {
                    if key == MACH_VOUCHER_ATTR_KEY_ALL {
                        attrs.clear();
                    } else if is_valid_specific_voucher_key(key) {
                        attrs.remove(&key);
                    } else if key != MACH_VOUCHER_ATTR_KEY_NONE {
                        return Err(KernReturn::InvalidArgument);
                    }
                }
                cmd_val if cmd_val == MACH_VOUCHER_ATTR_SET_VALUE_HANDLE || cmd_val >= 11 => {
                    if key == MACH_VOUCHER_ATTR_KEY_NONE {
                        continue;
                    }
                    if !is_valid_specific_voucher_key(key) {
                        return Err(KernReturn::InvalidArgument);
                    }
                    let stored = if !content.is_empty() {
                        content.to_vec()
                    } else {
                        match key {
                            MACH_VOUCHER_ATTR_KEY_IMPORTANCE => 1u32.to_le_bytes().to_vec(),
                            MACH_VOUCHER_ATTR_KEY_BANK => {
                                let mut b = Vec::with_capacity(8);
                                b.extend_from_slice(&task.pid.to_le_bytes());
                                b.extend_from_slice(&task.effective_uid().to_le_bytes());
                                b
                            }
                            MACH_VOUCHER_ATTR_KEY_ATM => 1u64.to_le_bytes().to_vec(),
                            _ => Vec::new(),
                        }
                    };
                    attrs.insert(key, stored);
                }
                _ => {
                    if is_valid_specific_voucher_key(key) && !content.is_empty() {
                        attrs.insert(key, content.to_vec());
                    }
                }
            }
        }
        Ok(self.intern_canonical_attrs(attrs, None))
    }

    pub fn create_voucher_port(
        &self,
        task: &MachTaskContext,
        raw_recipes: &[u8],
    ) -> Result<(PortName, Arc<IpcVoucherObject>), KernReturn> {
        let voucher = self.create_voucher_from_raw_recipes(task, raw_recipes)?;
        let pname = insert_voucher_send_right(task, &voucher)?;
        Ok((pname, voucher))
    }

    #[inline]
    pub fn record_extract_op(&self) { self.extract_ops.fetch_add(1, Ordering::Relaxed); }
    #[inline]
    pub fn record_attr_cmd(&self) { self.attr_cmds.fetch_add(1, Ordering::Relaxed); }

    #[inline]
    pub fn get_thread_voucher(&self, tid: u64) -> Option<Arc<IpcVoucherObject>> {
        if self.bound_thread_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.thread_vouchers.read().get(&tid).cloned()
    }

    fn apply_thread_voucher_change(
        &self,
        tid: u64,
        voucher: Option<Arc<IpcVoucherObject>>,
        is_swap: bool,
    ) -> Option<Arc<IpcVoucherObject>> {
        let qos_hint = voucher.as_ref().and_then(|v| v.qos_priority_hint());
        let prev = {
            let mut wg = self.thread_vouchers.write();
            let res = match voucher {
                Some(v) => wg.insert(tid, v),
                None => wg.remove(&tid),
            };
            self.bound_thread_count.store(wg.len(), Ordering::Release);
            res
        };
        if is_swap {
            self.thread_swaps.fetch_add(1, Ordering::Relaxed);
        } else {
            self.thread_binds.fetch_add(1, Ordering::Relaxed);
        }
        let prev_qos = prev.as_ref().and_then(|p| p.qos_priority_hint());
        if qos_hint.is_some() || prev_qos.is_some() {
            self.qos_propagations.fetch_add(1, Ordering::Relaxed);
        }
        let hook_opt = *THREAD_VOUCHER_QOS_HOOK.lock();
        if let Some(hook) = hook_opt {
            hook(tid, qos_hint);
        }
        prev
    }

    pub fn set_thread_voucher(&self, tid: u64, voucher: Option<Arc<IpcVoucherObject>>) {
        let _ = self.apply_thread_voucher_change(tid, voucher, false);
    }

    pub fn swap_thread_voucher(
        &self,
        tid: u64,
        new_voucher: Option<Arc<IpcVoucherObject>>,
    ) -> Option<Arc<IpcVoucherObject>> {
        self.apply_thread_voucher_change(tid, new_voucher, true)
    }

    pub fn clear_thread_voucher(&self, tid: u64) {
        let removed = {
            let mut wg = self.thread_vouchers.write();
            let r = wg.remove(&tid).is_some();
            self.bound_thread_count.store(wg.len(), Ordering::Release);
            r
        };
        if removed {
            let hook_opt = *THREAD_VOUCHER_QOS_HOOK.lock();
            if let Some(hook) = hook_opt {
                hook(tid, None);
            }
        }
    }

    pub fn propagate_kmsg_voucher(
        &self,
        sender_tid: u64,
        explicit_voucher_port: Option<&Arc<IpcPort>>,
    ) -> Option<Arc<IpcVoucherObject>> {
        let resolved = match explicit_voucher_port {
            Some(port) => voucher_from_ipc_port(port).ok().or_else(|| self.get_thread_voucher(sender_tid)),
            None => self.get_thread_voucher(sender_tid),
        };
        if resolved.is_some() {
            self.kmsg_deliveries.fetch_add(1, Ordering::Relaxed);
        }
        resolved
    }

    pub fn telemetry_snapshot(&self) -> VoucherTelemetrySnapshot {
        VoucherTelemetrySnapshot {
            created: self.created.load(Ordering::Relaxed),
            dedup_hits: self.dedup_hits.load(Ordering::Relaxed),
            active_bank: self.bank.read().by_id.len(),
            bound_threads: self.thread_vouchers.read().len(),
            extract_ops: self.extract_ops.load(Ordering::Relaxed),
            attr_cmds: self.attr_cmds.load(Ordering::Relaxed),
            thread_binds: self.thread_binds.load(Ordering::Relaxed),
            thread_swaps: self.thread_swaps.load(Ordering::Relaxed),
            qos_propagations: self.qos_propagations.load(Ordering::Relaxed),
            kmsg_deliveries: self.kmsg_deliveries.load(Ordering::Relaxed),
        }
    }
}

pub fn voucher_from_ipc_port(port: &IpcPort) -> Result<Arc<IpcVoucherObject>, KernReturn> {
    if !port.is_active() {
        return Err(KernReturn::InvalidRight);
    }
    match *port.kobject() {
        KernelObject::IoService(ref kobj) => {
            let vref = kobj.as_any().downcast_ref::<IpcVoucherObject>().ok_or(KernReturn::InvalidRight)?;
            Ok(GLOBAL_VOUCHER_TABLE.lookup_by_id(vref.voucher_id()).unwrap_or_else(|| {
                Arc::new(IpcVoucherObject::new(
                    vref.voucher_id(),
                    vref.content_hash(),
                    vref.attributes().clone(),
                    vref.legacy_raw16,
                ))
            }))
        }
        KernelObject::Voucher(ref raw_bytes) => {
            let mut attrs = BTreeMap::new();
            let mut legacy_raw16 = None;
            if raw_bytes.len() == MACH_VOUCHER_RECIPE_HDR_BYTES {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(raw_bytes);
                legacy_raw16 = Some(arr);
                attrs.insert(MACH_VOUCHER_ATTR_KEY_ATM, raw_bytes.as_ref().clone());
            } else if raw_bytes.len() >= MACH_VOUCHER_RECIPE_HDR_BYTES {
                let key = read_le_u32(raw_bytes, 0);
                let csz = read_le_u32(raw_bytes, 12) as usize;
                if is_valid_specific_voucher_key(key) && MACH_VOUCHER_RECIPE_HDR_BYTES + csz <= raw_bytes.len() {
                    attrs.insert(
                        key,
                        raw_bytes[MACH_VOUCHER_RECIPE_HDR_BYTES..MACH_VOUCHER_RECIPE_HDR_BYTES + csz].to_vec(),
                    );
                } else {
                    attrs.insert(MACH_VOUCHER_ATTR_KEY_USER_DATA, raw_bytes.as_ref().clone());
                }
            }
            Ok(GLOBAL_VOUCHER_TABLE.intern_canonical_attrs(attrs, legacy_raw16))
        }
        _ => Err(KernReturn::InvalidRight),
    }
}

pub fn lookup_voucher_port_in_task(
    task: &MachTaskContext,
    name: PortName,
) -> Result<Arc<IpcVoucherObject>, KernReturn> {
    let port = task.ipc.lock().lookup_receive_or_send(name)?;
    voucher_from_ipc_port(&port)
}

#[inline]
pub fn create_voucher_from_raw_recipes(
    task: &MachTaskContext,
    raw_recipes: &[u8],
) -> Result<Arc<IpcVoucherObject>, KernReturn> {
    GLOBAL_VOUCHER_TABLE.create_voucher_from_raw_recipes(task, raw_recipes)
}

#[inline]
pub fn create_voucher_send_right_from_raw_recipes(
    task: &MachTaskContext,
    raw_recipes: &[u8],
) -> Result<PortName, KernReturn> {
    GLOBAL_VOUCHER_TABLE.create_voucher_port(task, raw_recipes).map(|(pname, _)| pname)
}

pub fn extract_voucher_attr_content(voucher: &IpcVoucherObject, key: u32) -> Result<Vec<u8>, KernReturn> {
    if !is_valid_specific_voucher_key(key) {
        return Err(KernReturn::InvalidArgument);
    }
    GLOBAL_VOUCHER_TABLE.record_extract_op();
    Ok(voucher.extract_content(key).map(|s| s.to_vec()).unwrap_or_default())
}

pub fn extract_voucher_attr_recipe(voucher: &IpcVoucherObject, key: u32) -> Result<Vec<u8>, KernReturn> {
    if key == MACH_VOUCHER_ATTR_KEY_ALL {
        GLOBAL_VOUCHER_TABLE.record_extract_op();
        return Ok(voucher.encode_all_recipes());
    }
    if !is_valid_specific_voucher_key(key) {
        return Err(KernReturn::InvalidArgument);
    }
    GLOBAL_VOUCHER_TABLE.record_extract_op();
    if let Some(recipe) = voucher.encode_single_recipe(key) {
        return Ok(recipe);
    }
    let mut noop = Vec::with_capacity(MACH_VOUCHER_RECIPE_HDR_BYTES);
    append_recipe_wire(&mut noop, key, MACH_VOUCHER_ATTR_NOOP, &[]);
    Ok(noop)
}

pub fn extract_voucher_all_attr_recipes(voucher: &IpcVoucherObject) -> Vec<u8> {
    GLOBAL_VOUCHER_TABLE.record_extract_op();
    voucher.encode_all_recipes()
}

pub fn extract_voucher_attr_recipe_trap(
    task: &MachTaskContext,
    voucher_name: PortName,
    key: u32,
) -> Result<Vec<u8>, KernReturn> {
    let port = task.ipc.lock().lookup_send(voucher_name)?;
    if let KernelObject::Voucher(ref raw) = *port.kobject() {
        GLOBAL_VOUCHER_TABLE.record_extract_op();
        return Ok(raw.as_ref().clone());
    }
    let voucher = voucher_from_ipc_port(&port)?;
    extract_voucher_attr_recipe(&voucher, key)
}

pub fn execute_voucher_attr_command(
    voucher: &IpcVoucherObject,
    key: u32,
    command: u32,
    in_content: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    if !is_valid_specific_voucher_key(key) {
        return Err(KernReturn::InvalidArgument);
    }
    GLOBAL_VOUCHER_TABLE.record_attr_cmd();
    if key == MACH_VOUCHER_ATTR_KEY_IMPORTANCE {
        let amount = if in_content.len() >= 4 {
            read_le_u32(in_content, 0).min(i32::MAX as u32) as i32
        } else {
            1
        };
        let updated = match command {
            MACH_VOUCHER_IMPORTANCE_ATTR_ADD_EXTERNAL
            | MACH_VOUCHER_ATTR_IMPORTANCE_ADD_EXTERNAL
            | MACH_VOUCHER_ATTR_IMPORTANCE_SELF => voucher.adjust_importance(amount.max(1)),
            MACH_VOUCHER_IMPORTANCE_ATTR_DROP_EXTERNAL
            | MACH_VOUCHER_ATTR_IMPORTANCE_DROP_EXTERNAL => voucher.adjust_importance(-(amount.max(1))),
            _ => voucher.importance_count(),
        };
        return Ok(updated.to_le_bytes().to_vec());
    }
    Ok(voucher.extract_content(key).map(|s| s.to_vec()).unwrap_or_default())
}

#[inline]
pub fn get_thread_voucher(tid: u64) -> Option<Arc<IpcVoucherObject>> {
    GLOBAL_VOUCHER_TABLE.get_thread_voucher(tid)
}

#[inline]
pub fn set_thread_voucher(tid: u64, voucher: Option<Arc<IpcVoucherObject>>) {
    GLOBAL_VOUCHER_TABLE.set_thread_voucher(tid, voucher);
}

#[inline]
pub fn swap_thread_voucher(tid: u64, new_voucher: Option<Arc<IpcVoucherObject>>) -> Option<Arc<IpcVoucherObject>> {
    GLOBAL_VOUCHER_TABLE.swap_thread_voucher(tid, new_voucher)
}

#[inline]
pub fn propagate_kmsg_voucher(
    sender_tid: u64,
    explicit_voucher_port: Option<&Arc<IpcPort>>,
) -> Option<Arc<IpcVoucherObject>> {
    GLOBAL_VOUCHER_TABLE.propagate_kmsg_voucher(sender_tid, explicit_voucher_port)
}

pub fn voucher_telemetry_summary() -> String {
    let s = GLOBAL_VOUCHER_TABLE.telemetry_snapshot();
    format!(
        "created={} dedup_hits={} bank_entries={} extract_ops={} attr_cmds={} thread_binds={} thread_swaps={} qos_propagations={} kmsg_deliveries={}",
        s.created, s.dedup_hits, s.active_bank, s.extract_ops, s.attr_cmds,
        s.thread_binds, s.thread_swaps, s.qos_propagations, s.kmsg_deliveries,
    )
}
