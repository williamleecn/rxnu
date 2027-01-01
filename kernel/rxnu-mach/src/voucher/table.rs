//! 16-Shard 64B-Aligned `IrqRwLock`-Deduplicated Recipe Bank (`GlobalVoucherTable`)
//! & Sharded Per-Thread Voucher Binding.

use super::{
    compute_canonical_attrs_hash, insert_voucher_send_right, invoke_thread_voucher_qos_hook,
    is_valid_specific_voucher_key, lookup_voucher_port_in_task, read_le_u32,
    voucher_from_ipc_port, voucher_shard_index, IpcVoucherObject, VOUCHER_SHARDS,
};
use crate::vm::MachTaskContext;
use crate::voucher_consts::*;
use crate::{IpcPort, KernReturn, PortName, MACH_PORT_NULL};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

struct VoucherRecipeBank {
    by_hash: BTreeMap<u64, Vec<Arc<IpcVoucherObject>>>,
}

impl VoucherRecipeBank {
    const fn new() -> Self {
        Self {
            by_hash: BTreeMap::new(),
        }
    }
}

#[repr(align(64))]
struct VoucherBankShard {
    inner: IrqRwLock<VoucherRecipeBank>,
}

impl VoucherBankShard {
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(VoucherRecipeBank::new()),
        }
    }
}

#[repr(align(64))]
struct VoucherIdShard {
    inner: IrqRwLock<BTreeMap<u64, Arc<IpcVoucherObject>>>,
}

impl VoucherIdShard {
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(BTreeMap::new()),
        }
    }
}

#[repr(align(64))]
struct ThreadVoucherShard {
    inner: IrqRwLock<BTreeMap<u64, Arc<IpcVoucherObject>>>,
}

impl ThreadVoucherShard {
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(BTreeMap::new()),
        }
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
    bank_shards: [VoucherBankShard; VOUCHER_SHARDS],
    id_shards: [VoucherIdShard; VOUCHER_SHARDS],
    thread_vouchers: [ThreadVoucherShard; VOUCHER_SHARDS],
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
            bank_shards: [const { VoucherBankShard::new() }; VOUCHER_SHARDS],
            id_shards: [const { VoucherIdShard::new() }; VOUCHER_SHARDS],
            thread_vouchers: [const { ThreadVoucherShard::new() }; VOUCHER_SHARDS],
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
        let shard = voucher_shard_index(voucher_id);
        self.id_shards[shard].inner.read().get(&voucher_id).cloned()
    }

    pub(super) fn intern_canonical_attrs(
        &self,
        attrs: BTreeMap<u32, Vec<u8>>,
        legacy_raw16: Option<[u8; 16]>,
    ) -> Arc<IpcVoucherObject> {
        let hash = compute_canonical_attrs_hash(&attrs, legacy_raw16.as_ref());
        let h_shard = voucher_shard_index(hash);
        {
            let rg = self.bank_shards[h_shard].inner.read();
            if let Some(bucket) = rg.by_hash.get(&hash) {
                for existing in bucket {
                    if existing.attrs == attrs && existing.legacy_raw16 == legacy_raw16 {
                        self.dedup_hits.fetch_add(1, Ordering::Relaxed);
                        return Arc::clone(existing);
                    }
                }
            }
        }
        let mut wg = self.bank_shards[h_shard].inner.write();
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
        let id_shard = voucher_shard_index(vid);
        self.id_shards[id_shard]
            .inner
            .write()
            .insert(vid, Arc::clone(&obj));
        wg.by_hash.entry(hash).or_default().push(Arc::clone(&obj));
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
            let next_off = payload_start
                .checked_add(content_sz)
                .ok_or(KernReturn::InvalidArgument)?;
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
                MACH_VOUCHER_ATTR_COPY => {
                    if !content.is_empty() {
                        return Err(KernReturn::InvalidArgument);
                    }
                    if let Some(prev) = prev_voucher {
                        if key == MACH_VOUCHER_ATTR_KEY_ALL {
                            attrs.clear();
                            for (&pk, pv) in &prev.attrs {
                                attrs.insert(pk, pv.clone());
                            }
                        } else if is_valid_specific_voucher_key(key) {
                            if let Some(pv) = prev.attrs.get(&key) {
                                attrs.insert(key, pv.clone());
                            } else {
                                attrs.remove(&key);
                            }
                        } else {
                            return Err(KernReturn::InvalidArgument);
                        }
                    } else if key != MACH_VOUCHER_ATTR_KEY_ALL
                        && !is_valid_specific_voucher_key(key)
                    {
                        return Err(KernReturn::InvalidArgument);
                    }
                }
                MACH_VOUCHER_ATTR_AUTO_REDEEM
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
                    } else if key != MACH_VOUCHER_ATTR_KEY_ALL
                        && !is_valid_specific_voucher_key(key)
                    {
                        return Err(KernReturn::InvalidArgument);
                    }
                }
                MACH_VOUCHER_ATTR_REMOVE => {
                    if !content.is_empty() {
                        return Err(KernReturn::InvalidArgument);
                    }
                    if key == MACH_VOUCHER_ATTR_KEY_ALL {
                        if let Some(prev) = prev_voucher {
                            attrs.retain(|pk, pv| prev.attrs.get(pk) != Some(pv));
                        } else {
                            attrs.clear();
                        }
                    } else if is_valid_specific_voucher_key(key) {
                        if let Some(prev) = prev_voucher {
                            if attrs.get(&key) == prev.attrs.get(&key) {
                                attrs.remove(&key);
                            }
                        } else {
                            attrs.remove(&key);
                        }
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
    pub fn record_extract_op(&self) {
        self.extract_ops.fetch_add(1, Ordering::Relaxed);
    }
    #[inline]
    pub fn record_attr_cmd(&self) {
        self.attr_cmds.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn get_thread_voucher(&self, tid: u64) -> Option<Arc<IpcVoucherObject>> {
        if self.bound_thread_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let shard = voucher_shard_index(tid);
        self.thread_vouchers[shard].inner.read().get(&tid).cloned()
    }

    fn apply_thread_voucher_change(
        &self,
        tid: u64,
        voucher: Option<Arc<IpcVoucherObject>>,
        is_swap: bool,
    ) -> Option<Arc<IpcVoucherObject>> {
        let qos_hint = voucher.as_ref().and_then(|v| v.qos_priority_hint());
        let shard = voucher_shard_index(tid);
        let prev = {
            let mut wg = self.thread_vouchers[shard].inner.write();
            let is_some = voucher.is_some();
            let res = match voucher {
                Some(v) => wg.insert(tid, v),
                None => wg.remove(&tid),
            };
            match (res.is_some(), is_some) {
                (false, true) => {
                    self.bound_thread_count.fetch_add(1, Ordering::Release);
                }
                (true, false) => {
                    self.bound_thread_count.fetch_sub(1, Ordering::Release);
                }
                _ => {}
            }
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
        invoke_thread_voucher_qos_hook(tid, qos_hint);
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
        let shard = voucher_shard_index(tid);
        let removed = {
            let mut wg = self.thread_vouchers[shard].inner.write();
            let r = wg.remove(&tid).is_some();
            if r {
                self.bound_thread_count.fetch_sub(1, Ordering::Release);
            }
            r
        };
        if removed {
            invoke_thread_voucher_qos_hook(tid, None);
        }
    }

    pub fn propagate_kmsg_voucher(
        &self,
        sender_tid: u64,
        explicit_voucher_port: Option<&Arc<IpcPort>>,
    ) -> Option<Arc<IpcVoucherObject>> {
        let resolved = match explicit_voucher_port {
            Some(port) => voucher_from_ipc_port(port)
                .ok()
                .or_else(|| self.get_thread_voucher(sender_tid)),
            None => self.get_thread_voucher(sender_tid),
        };
        if resolved.is_some() {
            self.kmsg_deliveries.fetch_add(1, Ordering::Relaxed);
        }
        resolved
    }

    pub fn telemetry_snapshot(&self) -> VoucherTelemetrySnapshot {
        let active_bank = self.id_shards.iter().map(|s| s.inner.read().len()).sum();
        let bound_threads = self
            .thread_vouchers
            .iter()
            .map(|s| s.inner.read().len())
            .sum();
        VoucherTelemetrySnapshot {
            created: self.created.load(Ordering::Relaxed),
            dedup_hits: self.dedup_hits.load(Ordering::Relaxed),
            active_bank,
            bound_threads,
            extract_ops: self.extract_ops.load(Ordering::Relaxed),
            attr_cmds: self.attr_cmds.load(Ordering::Relaxed),
            thread_binds: self.thread_binds.load(Ordering::Relaxed),
            thread_swaps: self.thread_swaps.load(Ordering::Relaxed),
            qos_propagations: self.qos_propagations.load(Ordering::Relaxed),
            kmsg_deliveries: self.kmsg_deliveries.load(Ordering::Relaxed),
        }
    }
}
