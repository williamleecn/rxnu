//! Shared test helpers for `phase58_malloc_history_mig_tests`.

use rxnu_mach::PortName;
use rxnu_mach::wire::{
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    MachMsgHeaderWire, MachPortDescriptorWire, NDR_RECORD_X86_64, finalize_mach_msg_size,
    mach_msgh_bits,
};

pub(crate) const MIG_TASK_SUSPEND2: i32 = 3436;

pub(crate) const MIG_TASK_RESUME2: i32 = 3437;

pub(crate) const MIG_MACH_VM_READ: i32 = 4804;

pub(crate) const MIG_MACH_VM_REMAP: i32 = 4813;

pub(crate) const MIG_MACH_VM_REMAP_NEW: i32 = 4821;

pub(crate) const MACH_PORT_TYPE_SEND_ONCE: u32 = 0x0004_0000;

pub(crate) fn build_simple_req_with_remote_disp(
    msgh_id: i32,
    remote_disp: u8,
    remote: PortName,
    reply: PortName,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(remote_disp, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    if !payload.is_empty() {
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(payload);
    }
    finalize_mach_msg_size(&mut out);
    out
}

pub(crate) fn build_simple_req(msgh_id: i32, remote: PortName, reply: PortName, payload: &[u8]) -> Vec<u8> {
    build_simple_req_with_remote_disp(msgh_id, MACH_MSG_TYPE_COPY_SEND, remote, reply, payload)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_remap_4813_req(
    target_port: PortName,
    reply_port: PortName,
    src_task_port: PortName,
    target_addr: u64,
    size: u64,
    mask: u64,
    flags: u32,
    src_addr: u64,
    copy: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(92);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: target_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_REMAP,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: src_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&target_addr.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&mask.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&src_addr.to_le_bytes());
    out.extend_from_slice(&u32::from(copy).to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes()); // VM_INHERIT_NONE
    finalize_mach_msg_size(&mut out);
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_remap_new_4821_req(
    target_port: PortName,
    reply_port: PortName,
    src_task_port: PortName,
    target_addr: u64,
    size: u64,
    mask: u64,
    flags: u32,
    src_addr: u64,
    copy: bool,
    cur_prot: i32,
    max_prot: i32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(100);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: target_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_REMAP_NEW,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: src_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&target_addr.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&mask.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&src_addr.to_le_bytes());
    out.extend_from_slice(&u32::from(copy).to_le_bytes());
    out.extend_from_slice(&(cur_prot as u32).to_le_bytes());
    out.extend_from_slice(&(max_prot as u32).to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes()); // VM_INHERIT_NONE
    finalize_mach_msg_size(&mut out);
    out
}

#[inline]
pub(crate) fn rd_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline]
pub(crate) fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline]
pub(crate) fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
