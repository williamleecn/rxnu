//! Stage M73 (`v13.3.0`) — Darwin XNU Mach `ipc_voucher` & `thread_act` Voucher MIG Wire Server
//! (`MIG 222` `host_create_mach_voucher`, `MIG 5400..5404` `mach_voucher_*`, and
//! `MIG 3625..3627` `thread_{get,set,swap}_mach_voucher`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_mach::kmsg::copyin_port_right;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::voucher::{
    create_voucher_send_right_from_raw_recipes, execute_voucher_attr_command,
    extract_voucher_all_attr_recipes, extract_voucher_attr_content, extract_voucher_attr_recipe,
    get_thread_voucher, insert_voucher_send_right, lookup_voucher_port_in_task,
    set_thread_voucher, swap_thread_voucher, voucher_from_ipc_port, IpcVoucherObject,
};
use rxnu_mach::voucher_consts::*;
use rxnu_mach::wire::{
    encode_mig_error_reply, finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire,
    MachOolDescriptor64Wire, MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX,
    MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{KernReturn, KernelObject, PortName, MACH_PORT_NULL};

use crate::wire_helpers::WireReader;

/// MIG Routine `5404`: `mach_voucher_debug_info` (`xnu/osfmk/mach/ipc_space.defs` / `mach_voucher.defs`).
pub const MIG_MACH_VOUCHER_DEBUG_INFO: i32 = 5404;

fn encode_single_port_reply(req_hdr: &MachMsgHeaderWire, port_name: PortName) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
        msgh_size: 0,
        msgh_remote_port: req_hdr.msgh_local_port,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: req_hdr.msgh_id.wrapping_add(100),
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: port_name,
        disposition: MACH_MSG_TYPE_MOVE_SEND,
    }
    .encode(&mut out);
    finalize_mach_msg_size(&mut out);
    out
}

fn encode_byte_array_reply(req_hdr: &MachMsgHeaderWire, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(40 + ((payload.len() + 3) & !3));
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
        msgh_size: 0,
        msgh_remote_port: req_hdr.msgh_local_port,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: req_hdr.msgh_id.wrapping_add(100),
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    finalize_mach_msg_size(&mut out);
    out
}

fn resolve_target_thread_tid(
    task: &MachTaskContext,
    remote_port: PortName,
) -> Result<u64, KernReturn> {
    if let Ok(port) = task.ipc.lock().lookup_receive_or_send(remote_port) {
        return match *port.kobject() {
            KernelObject::Thread { tid, .. } => Ok(tid),
            _ => Ok(((task.pid as u64) << 32) | (remote_port.raw() as u64)),
        };
    }
    if task.is_single_user_null_bootstrap() {
        return Ok(((task.pid as u64) << 16) | 1);
    }
    Err(KernReturn::InvalidArgument)
}

fn extract_voucher_arg_from_thread_req(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Option<Arc<IpcVoucherObject>>, KernReturn> {
    if req_hdr.is_complex() {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let desc_cnt = r.read_u32()?;
        if desc_cnt == 0 {
            return Err(KernReturn::MigTypeError);
        }
        let pd = MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        if desc_cnt >= 2
            && body.len() >= MachMsgHeaderWire::SIZE + 4 + MachPortDescriptorWire::SIZE * 2
        {
            if let Ok(pd_old) =
                MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)
            {
                if pd_old.name.raw() != MACH_PORT_NULL
                    && pd_old.disposition == MACH_MSG_TYPE_MOVE_SEND
                {
                    let _ =
                        copyin_port_right(&mut task.ipc.lock(), pd_old.name, pd_old.disposition);
                }
            }
        }
        if pd.name.raw() == MACH_PORT_NULL || pd.name == PortName::DEAD {
            return Ok(None);
        }
        let voucher_opt = match lookup_voucher_port_in_task(task, pd.name) {
            Ok(v) => Some(v),
            Err(_) if task.is_single_user_null_bootstrap() => None,
            Err(e) => return Err(e),
        };
        if pd.disposition == MACH_MSG_TYPE_MOVE_SEND {
            let _ = copyin_port_right(&mut task.ipc.lock(), pd.name, pd.disposition);
        }
        return Ok(voucher_opt);
    }

    // Inline port-name fallback (`[Header][NDR][port_name]` or `[Header][port_name]`).
    let raw_name = if body.len() >= MachMsgHeaderWire::SIZE + 12 {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        r.read_u32()?
    } else if body.len() >= MachMsgHeaderWire::SIZE + 4 {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.read_u32()?
    } else {
        return Err(KernReturn::MigBadArguments);
    };

    if raw_name == MACH_PORT_NULL || raw_name == PortName::DEAD.raw() {
        Ok(None)
    } else {
        match lookup_voucher_port_in_task(task, PortName(raw_name)) {
            Ok(v) => Ok(Some(v)),
            Err(_) if task.is_single_user_null_bootstrap() => Ok(None),
            Err(e) => Err(e),
        }
    }
}

fn srv_222_host_create_mach_voucher(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    let host_port = task
        .ipc
        .lock()
        .lookup_receive_or_send(req_hdr.msgh_remote_port)?;
    if !matches!(*host_port.kobject(), KernelObject::Host) {
        return Err(KernReturn::InvalidArgument);
    }

    let raw_recipes: Vec<u8> = if req_hdr.is_complex() {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let desc_cnt = r.read_u32()?;
        if desc_cnt != 1 {
            return Err(KernReturn::MigTypeError);
        }
        let ool = MachOolDescriptor64Wire::decode(r.read_bytes(MachOolDescriptor64Wire::SIZE)?)?;
        let sz = ool.size as usize;
        if sz > MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE {
            return Err(KernReturn::InvalidArgument);
        }
        if sz == 0 {
            Vec::new()
        } else {
            task.vm.lock().read_user_bytes(ool.address, sz)?
        }
    } else {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let cnt = r.read_u32()? as usize;
        if cnt > MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE {
            return Err(KernReturn::InvalidArgument);
        }
        r.read_bytes(cnt)?.to_vec()
    };

    let vport_name = create_voucher_send_right_from_raw_recipes(task, &raw_recipes)?;
    Ok(encode_single_port_reply(req_hdr, vport_name))
}

fn srv_5400_extract_attr_content(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    let voucher = lookup_voucher_port_in_task(task, req_hdr.msgh_remote_port)?;
    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
    r.skip_ndr()?;
    let key = r.read_u32()?;
    let max_cnt = r
        .read_u32()
        .unwrap_or(MACH_VOUCHER_ATTR_CONTENT_SIZE_MAX as u32) as usize;
    let content = extract_voucher_attr_content(&voucher, key)?;
    if content.len() > max_cnt {
        return Err(KernReturn::NoSpace);
    }
    Ok(encode_byte_array_reply(req_hdr, &content))
}

fn srv_5401_extract_attr_recipe(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    let voucher = lookup_voucher_port_in_task(task, req_hdr.msgh_remote_port)?;
    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
    r.skip_ndr()?;
    let key = r.read_u32()?;
    let max_cnt = r
        .read_u32()
        .unwrap_or(MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE as u32) as usize;
    let recipe = extract_voucher_attr_recipe(&voucher, key)?;
    if recipe.len() > max_cnt {
        return Err(KernReturn::NoSpace);
    }
    Ok(encode_byte_array_reply(req_hdr, &recipe))
}

fn srv_5402_extract_all_attr_recipes(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    let voucher = lookup_voucher_port_in_task(task, req_hdr.msgh_remote_port)?;
    let max_cnt = if body.len() >= MachMsgHeaderWire::SIZE + 12 {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let _ = r.skip_ndr();
        r.read_u32()
            .unwrap_or(MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE as u32) as usize
    } else {
        MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE
    };
    let recipes = extract_voucher_all_attr_recipes(&voucher);
    if recipes.len() > max_cnt {
        return Err(KernReturn::NoSpace);
    }
    Ok(encode_byte_array_reply(req_hdr, &recipes))
}

fn srv_5403_voucher_attr_command(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    let voucher = lookup_voucher_port_in_task(task, req_hdr.msgh_remote_port)?;
    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
    r.skip_ndr()?;
    let key = r.read_u32()?;
    let command = r.read_u32()?;
    let in_cnt = r.read_u32().unwrap_or(0) as usize;
    if in_cnt > MACH_VOUCHER_ATTR_CONTENT_SIZE_MAX {
        return Err(KernReturn::InvalidArgument);
    }
    let in_content = if in_cnt > 0 {
        let s = r.read_bytes(in_cnt)?;
        r.align4();
        s
    } else {
        &[]
    };
    let max_out = r
        .read_u32()
        .unwrap_or(MACH_VOUCHER_ATTR_CONTENT_SIZE_MAX as u32) as usize;
    let out_bytes = execute_voucher_attr_command(&voucher, key, command, in_content)?;
    if out_bytes.len() > max_out {
        return Err(KernReturn::NoSpace);
    }
    Ok(encode_byte_array_reply(req_hdr, &out_bytes))
}

/// `MIG 5404` (`mach_voucher_debug_info(ipc_space_t task, mach_port_name_t target_port_name, ...)`):
/// Decodes `(voucher_name: u32, max_len: u32)` after `NDR` (`40`-byte request) and encodes the
/// `40 + align4(recipe_len)` non-complex byte-array reply verified against Darwin 25
/// `libsystem_kernel.dylib` (`40` bytes when empty, `Err(KernReturn::InvalidName)` when `voucher_name == 0`).
pub(crate) fn srv_5404_mach_voucher_debug_info(
    target: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
    r.skip_ndr()?;
    let voucher_name = r.read_u32()?;
    let max_len = (r
        .read_u32()
        .unwrap_or(MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE as u32) as usize)
        .min(MACH_VOUCHER_ATTR_MAX_RAW_RECIPE_ARRAY_SIZE);
    if voucher_name == MACH_PORT_NULL || voucher_name == PortName::DEAD.raw() {
        return Err(KernReturn::InvalidName);
    }
    let port_opt = target
        .ipc
        .lock()
        .lookup_receive_or_send(PortName(voucher_name))
        .ok();
    let Some(port) = port_opt else {
        if target.is_single_user_null_bootstrap() {
            return Ok(encode_byte_array_reply(req_hdr, &[]));
        }
        return Err(KernReturn::InvalidName);
    };
    let recipes = match voucher_from_ipc_port(&port) {
        Ok(voucher) => extract_voucher_all_attr_recipes(&voucher),
        Err(_) => Vec::new(),
    };
    if recipes.len() > max_len {
        return Err(KernReturn::NoSpace);
    }
    Ok(encode_byte_array_reply(req_hdr, &recipes))
}

fn srv_3625_thread_get_mach_voucher(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    let tid = resolve_target_thread_tid(task, req_hdr.msgh_remote_port)?;
    if body.len() >= MachMsgHeaderWire::SIZE + 12 {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let selector = r.read_u32()?;
        if selector > MACH_VOUCHER_SELECTOR_EFFECTIVE {
            return Err(KernReturn::InvalidArgument);
        }
    }
    let pname = match get_thread_voucher(tid) {
        Some(v) => insert_voucher_send_right(task, &v)?,
        None => PortName::NULL,
    };
    Ok(encode_single_port_reply(req_hdr, pname))
}

fn srv_3626_thread_set_mach_voucher(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    let tid = resolve_target_thread_tid(task, req_hdr.msgh_remote_port)?;
    let voucher_opt = extract_voucher_arg_from_thread_req(task, req_hdr, body)?;
    set_thread_voucher(tid, voucher_opt);
    Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
}

fn srv_3627_thread_swap_mach_voucher(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    let tid = resolve_target_thread_tid(task, req_hdr.msgh_remote_port)?;
    let new_voucher_opt = extract_voucher_arg_from_thread_req(task, req_hdr, body)?;
    let prev_opt = swap_thread_voucher(tid, new_voucher_opt);
    let prev_pname = match prev_opt {
        Some(prev_v) => insert_voucher_send_right(task, &prev_v)?,
        None => PortName::NULL,
    };
    Ok(encode_single_port_reply(req_hdr, prev_pname))
}

/// Dispatches Stage M73 / M264 Mach Voucher & Thread Voucher MIG routines (`222`, `3625..3627`, `5400..5404`),
/// returning `Some(reply_packet)` when `req_hdr.msgh_id` matches and `None` otherwise.
pub fn try_handle_voucher_mig(
    task: &Arc<MachTaskContext>,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Option<Vec<u8>> {
    let res = match req_hdr.msgh_id {
        MIG_HOST_CREATE_MACH_VOUCHER => srv_222_host_create_mach_voucher(task, req_hdr, body),
        MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT => {
            srv_5400_extract_attr_content(task, req_hdr, body)
        }
        MIG_MACH_VOUCHER_EXTRACT_ATTR_RECIPE => srv_5401_extract_attr_recipe(task, req_hdr, body),
        MIG_MACH_VOUCHER_EXTRACT_ALL_ATTR_RECIPES => {
            srv_5402_extract_all_attr_recipes(task, req_hdr, body)
        }
        MIG_MACH_VOUCHER_ATTR_COMMAND => srv_5403_voucher_attr_command(task, req_hdr, body),
        MIG_MACH_VOUCHER_DEBUG_INFO => {
            let is_foreign_task = task
                .ipc
                .lock()
                .lookup_receive_or_send(req_hdr.msgh_remote_port)
                .ok()
                .is_some_and(|p| {
                    matches!(*p.kobject(), KernelObject::Task { pid, .. } if pid != task.pid)
                });
            if is_foreign_task {
                return None;
            }
            srv_5404_mach_voucher_debug_info(task, req_hdr, body)
        }
        MIG_THREAD_GET_MACH_VOUCHER => srv_3625_thread_get_mach_voucher(task, req_hdr, body),
        MIG_THREAD_SET_MACH_VOUCHER => srv_3626_thread_set_mach_voucher(task, req_hdr, body),
        MIG_THREAD_SWAP_MACH_VOUCHER => srv_3627_thread_swap_mach_voucher(task, req_hdr, body),
        _ => return None,
    };
    Some(match res {
        Ok(reply) => reply,
        Err(kr) => encode_mig_error_reply(req_hdr, kr),
    })
}
