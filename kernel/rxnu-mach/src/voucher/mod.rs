//! Stage M73 (`v13.3.0`) — Darwin XNU Mach `ipc_voucher` Object, `IrqRwLock`-Deduplicated
//! Recipe Bank (`GlobalVoucherTable`), Per-Thread Bound Voucher & Clutch/QoS Priority Propagation,
//! and `ipc_kmsg` Voucher Attribution (`xnu/osfmk/ipc/ipc_voucher.c`).

mod table;

pub use table::{GlobalVoucherTable, VoucherTelemetrySnapshot, GLOBAL_VOUCHER_TABLE};

use crate::vm::MachTaskContext;
use crate::voucher_consts::*;
use crate::{IpcPort, KObjectOps, KernReturn, KernelObject, PortName, MACH_PORT_NULL};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU32, Ordering};
use rxnu_hal::sync::IrqSpinLock;

/// Optional scheduler callback `(tid, qos_priority_hint)` invoked whenever a thread binds, swaps,
/// or clears a Mach voucher carrying `MACH_VOUCHER_ATTR_KEY_PTHPRIORITY`.
pub type ThreadVoucherQosHookFn = fn(u64, Option<u8>);

pub(super) static THREAD_VOUCHER_QOS_HOOK: IrqSpinLock<Option<ThreadVoucherQosHookFn>> =
    IrqSpinLock::new(None);

pub fn register_thread_voucher_qos_hook(hook: Option<ThreadVoucherQosHookFn>) {
    *THREAD_VOUCHER_QOS_HOOK.lock() = hook;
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
        MACH_VOUCHER_ATTR_KEY_USER_DATA | MACH_VOUCHER_ATTR_KEY_TEST => {
            MACH_VOUCHER_ATTR_USER_DATA_STORE
        }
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

/// Immutable, content-deduplicated Mach `ipc_voucher` kernel object (`KObjectOps::type_name() == "IpcVoucher"`).
pub struct IpcVoucherObject {
    pub(super) attrs: BTreeMap<u32, Vec<u8>>,
    voucher_id: u64,
    content_hash: u64,
    pub importance_count: AtomicU32,
    pub(super) legacy_raw16: Option<[u8; 16]>,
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
}

impl KObjectOps for IpcVoucherObject {
    fn type_name(&self) -> &'static str {
        "IpcVoucher"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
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
    task.ipc
        .lock()
        .insert_send_right(voucher_to_ipc_port(voucher))
}

pub fn voucher_from_ipc_port(port: &IpcPort) -> Result<Arc<IpcVoucherObject>, KernReturn> {
    if !port.is_active() {
        return Err(KernReturn::InvalidRight);
    }
    match *port.kobject() {
        KernelObject::IoService(ref kobj) => {
            let vref = kobj
                .as_any()
                .downcast_ref::<IpcVoucherObject>()
                .ok_or(KernReturn::InvalidRight)?;
            Ok(GLOBAL_VOUCHER_TABLE
                .lookup_by_id(vref.voucher_id())
                .unwrap_or_else(|| {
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
                if is_valid_specific_voucher_key(key)
                    && MACH_VOUCHER_RECIPE_HDR_BYTES + csz <= raw_bytes.len()
                {
                    attrs.insert(
                        key,
                        raw_bytes
                            [MACH_VOUCHER_RECIPE_HDR_BYTES..MACH_VOUCHER_RECIPE_HDR_BYTES + csz]
                            .to_vec(),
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
    GLOBAL_VOUCHER_TABLE
        .create_voucher_port(task, raw_recipes)
        .map(|(pname, _)| pname)
}

pub fn extract_voucher_attr_content(
    voucher: &IpcVoucherObject,
    key: u32,
) -> Result<Vec<u8>, KernReturn> {
    if !is_valid_specific_voucher_key(key) {
        return Err(KernReturn::InvalidArgument);
    }
    GLOBAL_VOUCHER_TABLE.record_extract_op();
    Ok(voucher
        .extract_content(key)
        .map(|s| s.to_vec())
        .unwrap_or_default())
}

pub fn extract_voucher_attr_recipe(
    voucher: &IpcVoucherObject,
    key: u32,
) -> Result<Vec<u8>, KernReturn> {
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
            | MACH_VOUCHER_ATTR_IMPORTANCE_DROP_EXTERNAL => {
                voucher.adjust_importance(-(amount.max(1)))
            }
            _ => voucher.importance_count(),
        };
        return Ok(updated.to_le_bytes().to_vec());
    }
    Ok(voucher
        .extract_content(key)
        .map(|s| s.to_vec())
        .unwrap_or_default())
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
pub fn swap_thread_voucher(
    tid: u64,
    new_voucher: Option<Arc<IpcVoucherObject>>,
) -> Option<Arc<IpcVoucherObject>> {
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
