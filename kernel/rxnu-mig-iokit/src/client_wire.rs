//! Client-side Mach MIG `2800` Request/Reply Wire Builders & Parsers.

use super::*;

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

#[allow(clippy::too_many_arguments)]
pub fn build_req_2865_connect_method(
    connect_port: PortName,
    reply_port: PortName,
    selector: u32,
    scalars_in: &[u64],
    inband_in: &[u8],
    ool_in_addr: u64,
    ool_in_size: u64,
    inband_out_max: u32,
    scalar_out_max: u32,
    ool_out_addr: u64,
    ool_out_max: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + scalars_in.len() * 8 + inband_in.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_METHOD,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&selector.to_le_bytes());
    out.extend_from_slice(&(scalars_in.len() as u32).to_le_bytes());
    for &s in scalars_in {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out.extend_from_slice(&(inband_in.len() as u32).to_le_bytes());
    out.extend_from_slice(inband_in);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    out.extend_from_slice(&ool_in_addr.to_le_bytes());
    out.extend_from_slice(&ool_in_size.to_le_bytes());
    out.extend_from_slice(&inband_out_max.to_le_bytes());
    out.extend_from_slice(&scalar_out_max.to_le_bytes());
    out.extend_from_slice(&ool_out_addr.to_le_bytes());
    out.extend_from_slice(&ool_out_max.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub fn build_req_2866_connect_async_method(
    connect_port: PortName,
    reply_port: PortName,
    wake_port: PortName,
    async_ref: &[u64; 8],
    selector: u32,
    scalars_in: &[u64],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(160 + scalars_in.len() * 8);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_ASYNC_METHOD,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: wake_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&8u32.to_le_bytes());
    for &r in async_ref {
        out.extend_from_slice(&r.to_le_bytes());
    }
    out.extend_from_slice(&selector.to_le_bytes());
    out.extend_from_slice(&(scalars_in.len() as u32).to_le_bytes());
    for &s in scalars_in {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub fn build_req_2872_var_output(
    connect_port: PortName,
    reply_port: PortName,
    selector: u32,
    scalars_in: &[u64],
    ool_in_addr: u64,
    ool_in_size: u64,
) -> Vec<u8> {
    build_req_2872_var_output_full(
        connect_port,
        reply_port,
        selector,
        scalars_in,
        &[],
        ool_in_addr,
        ool_in_size,
        IO_STRUCT_INBAND_MAX as u32,
        IO_SCALAR_INBAND_MAX as u32,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_req_2872_var_output_full(
    connect_port: PortName,
    reply_port: PortName,
    selector: u32,
    scalars_in: &[u64],
    inband_in: &[u8],
    ool_in_addr: u64,
    ool_in_size: u64,
    inband_out_max: u32,
    scalar_out_max: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(88 + scalars_in.len() * 8 + inband_in.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_METHOD_VAR_OUTPUT,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&selector.to_le_bytes());
    out.extend_from_slice(&(scalars_in.len() as u32).to_le_bytes());
    for &s in scalars_in {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out.extend_from_slice(&(inband_in.len() as u32).to_le_bytes());
    out.extend_from_slice(inband_in);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    out.extend_from_slice(&ool_in_addr.to_le_bytes());
    out.extend_from_slice(&ool_in_size.to_le_bytes());
    out.extend_from_slice(&inband_out_max.to_le_bytes());
    out.extend_from_slice(&scalar_out_max.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub fn parse_single_port_complex_reply(reply: &[u8], expected_id: i32) -> Result<PortName, KernReturn> {
    let hdr = MachMsgHeaderWire::decode(reply)?;
    if hdr.msgh_id != expected_id || !hdr.is_complex() {
        return Err(KernReturn::MigReplyMismatch);
    }
    let desc = MachPortDescriptorWire::decode(&reply[28..40])?;
    Ok(desc.name)
}

pub fn parse_2863_map_memory_reply(reply: &[u8]) -> Result<(u64, u64), KernReturn> {
    let hdr = MachMsgHeaderWire::decode(reply)?;
    if hdr.msgh_id != MIG_IOKIT_CONNECT_MAP_MEMORY_INTO_TASK + 100
        || reply.len() < MIG_2863_REPLY_PACKED_BYTES
    {
        return Err(KernReturn::MigReplyMismatch);
    }
    let ret = i32::from_le_bytes([reply[32], reply[33], reply[34], reply[35]]);
    if ret != 0 {
        return Err(KernReturn::Failure);
    }
    let off = if reply.len() >= MIG_2863_REPLY_PADDED_BYTES {
        40
    } else {
        36
    };
    let addr = u64::from_le_bytes([
        reply[off],
        reply[off + 1],
        reply[off + 2],
        reply[off + 3],
        reply[off + 4],
        reply[off + 5],
        reply[off + 6],
        reply[off + 7],
    ]);
    let size = u64::from_le_bytes([
        reply[off + 8],
        reply[off + 9],
        reply[off + 10],
        reply[off + 11],
        reply[off + 12],
        reply[off + 13],
        reply[off + 14],
        reply[off + 15],
    ]);
    Ok((addr, size))
}

pub fn parse_2871_entry_id_reply(reply: &[u8]) -> Result<u64, KernReturn> {
    let hdr = MachMsgHeaderWire::decode(reply)?;
    if hdr.msgh_id != MIG_IOKIT_REGISTRY_ENTRY_GET_ID + 100
        || reply.len() < MIG_2871_REPLY_PACKED_BYTES
    {
        return Err(KernReturn::MigReplyMismatch);
    }
    let ret = i32::from_le_bytes([reply[32], reply[33], reply[34], reply[35]]);
    if ret != 0 {
        return Err(KernReturn::Failure);
    }
    let off = if reply.len() >= MIG_2871_REPLY_PADDED_BYTES {
        40
    } else {
        36
    };
    Ok(u64::from_le_bytes([
        reply[off],
        reply[off + 1],
        reply[off + 2],
        reply[off + 3],
        reply[off + 4],
        reply[off + 5],
        reply[off + 6],
        reply[off + 7],
    ]))
}

pub fn parse_2865_connect_method_reply(
    reply: &[u8],
) -> Result<(Vec<u8>, Vec<u64>, u64), KernReturn> {
    let hdr = MachMsgHeaderWire::decode(reply)?;
    if hdr.msgh_id != MIG_IOKIT_CONNECT_METHOD + 100 {
        return Err(KernReturn::MigReplyMismatch);
    }
    let mut r = WireReader::new(reply, MachMsgHeaderWire::SIZE);
    r.skip_ndr()?;
    let ret = r.read_u32()? as i32;
    if ret != 0 {
        return Err(KernReturn::IoBadArgument);
    }
    let inb_len = r.read_u32()? as usize;
    let inb = r.read_bytes(inb_len)?.to_vec();
    r.align4();
    let sc_cnt = r.read_u32()? as usize;
    let mut scalars = Vec::with_capacity(sc_cnt);
    for _ in 0..sc_cnt {
        scalars.push(r.read_u64()?);
    }
    let ool_out_sz = r.read_u64()?;
    Ok((inb, scalars, ool_out_sz))
}

pub fn parse_single_ool_complex_reply(
    reply: &[u8],
    expected_id: i32,
) -> Result<(u64, usize), KernReturn> {
    let hdr = MachMsgHeaderWire::decode(reply)?;
    if hdr.msgh_id != expected_id || !hdr.is_complex() || reply.len() < 56 {
        return Err(KernReturn::MigReplyMismatch);
    }
    let ool = MachOolDescriptor64Wire::decode(&reply[28..44])?;
    Ok((ool.address, ool.size as usize))
}

pub fn parse_2872_var_output_reply(
    reply: &[u8],
) -> Result<(u64, usize, Vec<u8>, Vec<u64>), KernReturn> {
    let hdr = MachMsgHeaderWire::decode(reply)?;
    if hdr.msgh_id != MIG_IOKIT_CONNECT_METHOD_VAR_OUTPUT + 100 || !hdr.is_complex() {
        return Err(KernReturn::MigReplyMismatch);
    }
    let mut r = WireReader::new(reply, MachMsgHeaderWire::SIZE);
    let dc = r.read_u32()?;
    if dc != 1 {
        return Err(KernReturn::MigTypeError);
    }
    let ool = MachOolDescriptor64Wire::decode(r.read_bytes(MachOolDescriptor64Wire::SIZE)?)?;
    r.skip_ndr()?;
    let inb_len = r.read_u32()? as usize;
    let inb = r.read_bytes(inb_len)?.to_vec();
    r.align4();
    let sc_cnt = r.read_u32()? as usize;
    let mut scalars = Vec::with_capacity(sc_cnt);
    for _ in 0..sc_cnt {
        scalars.push(r.read_u64()?);
    }
    let var_cnt = r.read_u32()? as usize;
    Ok((ool.address, var_cnt, inb, scalars))
}
