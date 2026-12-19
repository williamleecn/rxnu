#![forbid(unsafe_code)]

//! Client-side Mach MIG `2800` Service-Open, Map-Memory, Notification, & Registry Request Builders.

use super::*;

#[path = "client_wire_methods.rs"]
mod client_wire_methods;
pub use self::client_wire_methods::*;

pub fn build_req_2881_matching_bin(
    main_port: PortName,
    reply_port: PortName,
    matching_bin: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + matching_bin.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: main_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_GET_MATCHING_SERVICES_BIN,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&(matching_bin.len() as u32).to_le_bytes());
    out.extend_from_slice(matching_bin);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    finalize_mach_msg_size(&mut out);
    out
}

pub fn build_req_simple_no_args(
    msgh_id: i32,
    target_port: PortName,
    reply_port: PortName,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 24,
        msgh_remote_port: target_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    out
}

pub fn build_req_2815_service_open(
    service_port: PortName,
    owning_task_port: PortName,
    reply_port: PortName,
    connect_type: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(52);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: service_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_SERVICE_OPEN,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: owning_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&connect_type.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub fn build_req_2820_connect_add_client(
    connect_port: PortName,
    peer_connect_port: PortName,
    reply_port: PortName,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_ADD_CLIENT,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: peer_connect_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    finalize_mach_msg_size(&mut out);
    out
}

pub fn build_req_2840_get_parent_entry(
    entry_port: PortName,
    reply_port: PortName,
    plane: &str,
) -> Vec<u8> {
    let bytes = plane.as_bytes();
    let cnt = (bytes.len() + 1) as u32;
    let mut out = Vec::with_capacity(48 + bytes.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: entry_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_REGISTRY_ENTRY_GET_PARENT_ENTRY,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&0u32.to_le_bytes()); // offset = 0
    out.extend_from_slice(&cnt.to_le_bytes()); // count = strlen + 1
    out.extend_from_slice(bytes);
    out.push(0);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    finalize_mach_msg_size(&mut out);
    out
}

pub fn build_req_2862_service_open(
    service_port: PortName,
    owning_task_port: PortName,
    reply_port: PortName,
    connect_type: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: service_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_SERVICE_OPEN_EXTENDED,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: owning_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&connect_type.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub fn build_req_2863_map_memory(
    connect_port: PortName,
    into_task_port: PortName,
    reply_port: PortName,
    memory_type: u32,
    flags: u32,
) -> Vec<u8> {
    build_req_2863_map_memory_at(
        connect_port,
        into_task_port,
        reply_port,
        memory_type,
        0,
        0,
        flags,
    )
}

pub fn build_req_2863_map_memory_at(
    connect_port: PortName,
    into_task_port: PortName,
    reply_port: PortName,
    memory_type: u32,
    req_addr: u64,
    req_size: u64,
    flags: u32,
) -> Vec<u8> {
    // Apple `#pragma pack(4)` layout (72 bytes): Header(24) + Body(4) + Port(12) + NDR(8)
    // + memory_type(4) + address(8) + size(8) + flags(4).
    let mut out = Vec::with_capacity(72);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_MAP_MEMORY_INTO_TASK,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: into_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&memory_type.to_le_bytes());
    out.extend_from_slice(&req_addr.to_le_bytes());
    out.extend_from_slice(&req_size.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub fn build_req_2864_unmap_memory(
    connect_port: PortName,
    from_task_port: PortName,
    reply_port: PortName,
    memory_type: u32,
    address: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(60);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_UNMAP_MEMORY_FROM_TASK,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: from_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&memory_type.to_le_bytes());
    out.extend_from_slice(&address.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub fn build_req_2867_set_notification_port(
    connect_port: PortName,
    notify_port: PortName,
    reply_port: PortName,
    notification_type: u32,
    reference: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(60);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_SET_NOTIFICATION_PORT_64,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: notify_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&notification_type.to_le_bytes());
    out.extend_from_slice(&reference.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}
