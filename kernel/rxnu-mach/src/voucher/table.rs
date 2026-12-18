//! `IrqRwLock`-Deduplicated Recipe Bank (`GlobalVoucherTable`) & Per-Thread Voucher Binding.

use super::{
    compute_canonical_attrs_hash, insert_voucher_send_right, is_valid_specific_voucher_key,
    lookup_voucher_port_in_task, read_le_u32, voucher_from_ipc_port, IpcVoucherObject,
    THREAD_VOUCHER_QOS_HOOK,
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
    by_id: BTreeMap<u64, Arc<IpcVoucherObject>>,
}

impl VoucherRecipeBank {
    const fn new() -> Self {
        Self {
            by_hash: BTreeMap::new(),
            by_id: BTreeMap::new(),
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

    pub(super) fn intern_canonical_attrs(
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
                    } else if key != MACH_VOUCHER_ATTR_KEY_ALL
                        && !is_valid_specific_voucher_key(key)
                    {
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
