#![forbid(unsafe_code)]

//! `ipc_voucher` Mach Port Conversion, Recipe Extraction, Attribute Commands, & Thread Binding APIs.

use super::{
    append_recipe_wire, is_valid_specific_voucher_key, read_le_u32, IpcVoucherObject,
    GLOBAL_VOUCHER_TABLE,
};
use crate::vm::MachTaskContext;
use crate::voucher_consts::*;
use crate::{IpcPort, KObjectOps, KernReturn, KernelObject, PortName};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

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
