#![forbid(unsafe_code)]

use super::*;
use rxnu_mach::voucher::{get_thread_voucher, insert_voucher_send_right, set_thread_voucher, swap_thread_voucher};

pub(super) fn srv_3625_thread_get_mach_voucher(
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

pub(super) fn srv_3626_thread_set_mach_voucher(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<Vec<u8>, KernReturn> {
    let tid = resolve_target_thread_tid(task, req_hdr.msgh_remote_port)?;
    let voucher_opt = extract_voucher_arg_from_thread_req(task, req_hdr, body)?;
    set_thread_voucher(tid, voucher_opt);
    Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
}

pub(super) fn srv_3627_thread_swap_mach_voucher(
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

