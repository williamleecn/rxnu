#![forbid(unsafe_code)]

//! Darwin IOKit UserClient & Registry Relationship MIG Handlers (`2815`, `2817`, `2820`, `2840`,
//! `2862`, `2863`, `2864`, `2865`, `2867`, `2871`, `2872`) with Apple `#pragma pack(4)` wire compatibility.

use super::iosurface_connect_mig::{
    clamp_iosurface_scalars_with_struct, evict_iosurface_task_va_by_addr,
    extract_request_sid_hint, finalize_iosurface_method_outputs,
    normalize_iosurface_client_data_size, resolve_iosurface_lookup_inputs, K_IO_MAP_ANYWHERE,
    K_IO_MAP_READ_ONLY,
};
use super::*;
use alloc::sync::Arc;
use rio_kit::{
    dispatch_sync_checked, MethodArgs, UserClient, HDIX_USER_CLIENT_CLASS_NAME,
    HDI_IMAGE_CREATE_BLOCK64_SIGNATURE, HDI_IMAGE_CREATE_BLOCK64_SIZE, HDI_MAX_XML_DATA_SIZE,
};
use rxnu_osserialize::OsValue;

fn expand_hdix_create_drive64_input(
    task: &MachTaskContext,
    uc: &dyn UserClient,
    selector: u32,
    struct_in_bytes: &[u8],
) -> Result<Option<Vec<u8>>, KernReturn> {
    if uc.client_class_name() == HDIX_USER_CLIENT_CLASS_NAME
        && selector == 0
        && struct_in_bytes.len() == HDI_IMAGE_CREATE_BLOCK64_SIZE
        && u32::from_le_bytes([
            struct_in_bytes[0],
            struct_in_bytes[1],
            struct_in_bytes[2],
            struct_in_bytes[3],
        ]) == HDI_IMAGE_CREATE_BLOCK64_SIGNATURE
    {
        let xml_va = u64::from_le_bytes(struct_in_bytes[8..16].try_into().unwrap());
        let xml_len = u64::from_le_bytes(struct_in_bytes[16..24].try_into().unwrap());
        if !(1..=(HDI_MAX_XML_DATA_SIZE as u64)).contains(&xml_len) {
            return Err(KernReturn::IoBadArgument);
        }
        if xml_va == 0 {
            return Err(KernReturn::InvalidAddress);
        }
        let xml_bytes = task
            .vm
            .lock()
            .read_user_bytes(xml_va, xml_len as usize)
            .map_err(|_| KernReturn::InvalidAddress)?;
        let mut combined = Vec::with_capacity(HDI_IMAGE_CREATE_BLOCK64_SIZE + xml_bytes.len());
        combined.extend_from_slice(struct_in_bytes);
        combined.extend_from_slice(&xml_bytes);
        return Ok(Some(combined));
    }
    Ok(None)
}

fn parse_optional_complex_prefix(
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<(usize, Option<PortName>), KernReturn> {
    if !req_hdr.is_complex() {
        return Ok((MachMsgHeaderWire::SIZE, None));
    }
    let mut r0 = WireReader::new(body, MachMsgHeaderWire::SIZE);
    let dc = r0.read_u32()? as usize;
    if dc > 64 {
        return Err(KernReturn::MigTypeError);
    }
    let mut pos = MachMsgHeaderWire::SIZE + 4;
    let mut first_port = None;
    for _ in 0..dc {
        if pos + 12 > body.len() {
            return Err(KernReturn::MigTypeError);
        }
        match body[pos + 11] {
            0 => {
                let pd = MachPortDescriptorWire::decode(&body[pos..pos + 12])?;
                if first_port.is_none() {
                    first_port = Some(pd.name);
                }
                pos += 12;
            }
            1..=4 if pos + 16 <= body.len() => pos += 16,
            _ => return Err(KernReturn::MigTypeError),
        }
    }
    Ok((pos, first_port))
}

fn lookup_user_client_kobj(
    task: &MachTaskContext,
    port_name: PortName,
) -> Result<(Arc<dyn UserClient>, Option<Arc<RegistryEntry>>), KernReturn> {
    let port = task.ipc.lock().lookup_send(port_name)?;
    let KernelObject::IoUserClient(ref k_uc) = *port.kobject() else {
        return Err(KernReturn::InvalidRight);
    };
    let uc_kobj = k_uc
        .as_any()
        .downcast_ref::<UserClientKObject>()
        .ok_or(KernReturn::InvalidRight)?;
    Ok((Arc::clone(uc_kobj.client()), uc_kobj.service_entry()))
}

fn lookup_service_entry(
    task: &MachTaskContext,
    port_name: PortName,
) -> Result<Arc<RegistryEntry>, KernReturn> {
    let port = task.ipc.lock().lookup_send(port_name)?;
    let KernelObject::IoService(ref k_svc) = *port.kobject() else {
        return Err(KernReturn::InvalidRight);
    };
    k_svc
        .as_any()
        .downcast_ref::<RegistryEntry>()
        .ok_or(KernReturn::InvalidRight)?
        .upgrade_self()
        .ok_or(KernReturn::InvalidRight)
}

fn open_user_client_for_task(
    task: &MachTaskContext,
    service_port: PortName,
    connect_type: u32,
    init_props: Option<&OsValue>,
) -> Result<PortName, KernReturn> {
    let entry = lookup_service_entry(task, service_port)?;
    let eff_uid = task.effective_uid();
    let creds = TaskCredentials {
        pid: task.pid,
        uid: eff_uid,
        is_root: eff_uid == 0,
    };
    let client_port = entry.open_user_client(&creds, connect_type, init_props)?;
    task.ipc.lock().insert_send_right(client_port)
}

impl IokitMigServer {
    /// `2815`: `io_service_open(service, owningTask, connect_type, out connection)`.
    pub(crate) fn srv_2815_service_open(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        if req_hdr.is_complex() {
            let desc_count = r.read_u32()?;
            if desc_count < 1 {
                return Err(KernReturn::MigTypeError);
            }
            let _ = MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
            for _ in 1..desc_count {
                let _ = r.read_bytes(MachPortDescriptorWire::SIZE)?;
            }
        }
        let connect_type = if r.remaining() >= 12 {
            r.skip_ndr()?;
            r.read_u32()?
        } else {
            0
        };
        let conn_name =
            open_user_client_for_task(task, req_hdr.msgh_remote_port, connect_type, None)?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, conn_name, None))
    }

    /// `2817`: `io_connect_get_service(connection, out service)`.
    pub(crate) fn srv_2817_connect_get_service(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let (_uc, entry_opt) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        let entry = entry_opt.ok_or(KernReturn::IoNotFound)?;
        let svc_name = task.ipc.lock().insert_send_right(entry.into_service_port())?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, svc_name, None))
    }

    /// `2820`: `io_connect_add_client(connection, connect_to)`.
    pub(crate) fn srv_2820_connect_add_client(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if !req_hdr.is_complex() {
            return Err(KernReturn::MigTypeError);
        }
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        if r.read_u32()? < 1 {
            return Err(KernReturn::MigTypeError);
        }
        let peer_desc =
            MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        let (uc, _) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        let (peer_uc, _) = lookup_user_client_kobj(task, peer_desc.name)?;
        uc.add_client(&peer_uc)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `2840`: `io_registry_entry_get_parent_entry(registry_entry, in plane, out parent)`.
    pub(crate) fn srv_2840_get_parent_entry(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let entry = lookup_service_entry(task, req_hdr.msgh_remote_port)?;
        if body.len() > MachMsgHeaderWire::SIZE {
            let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
            if r.skip_ndr().is_ok() && r.remaining() >= 8 {
                let _off = r.read_u32()?;
                let len = r.read_u32()? as usize;
                if len <= 128 && r.remaining() >= len {
                    let _ = r.read_bytes(len)?;
                }
            }
        }
        let parent = entry.parent().ok_or(KernReturn::IoNotFound)?;
        let parent_name = task.ipc.lock().insert_send_right(parent.into_service_port())?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, parent_name, None))
    }

    /// `2862`: `io_service_open_extended(service, owningTask, connect_type, ndr, properties, out result, out connection)`.
    pub(crate) fn srv_2862_service_open(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if !req_hdr.is_complex() {
            return Err(KernReturn::MigTypeError);
        }
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let desc_count = r.read_u32()?;
        if desc_count < 1 {
            return Err(KernReturn::MigTypeError);
        }
        let _ = MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        let mut init_props = None;
        if desc_count >= 2 {
            let prop_ool =
                MachOolDescriptor64Wire::decode(r.read_bytes(MachOolDescriptor64Wire::SIZE)?)?;
            if prop_ool.address != 0 && prop_ool.size > 0 {
                let raw = task
                    .vm
                    .lock()
                    .acquire_ool_input(prop_ool.address, prop_ool.size as usize)?;
                init_props = Some(decode_auto(&raw).map_err(|_| KernReturn::IoBadArgument)?);
            }
        }
        r.skip_ndr()?;
        let connect_type = r.read_u32()?;
        let conn_name = open_user_client_for_task(
            task,
            req_hdr.msgh_remote_port,
            connect_type,
            init_props.as_ref(),
        )?;
        Ok(Self::encode_single_port_complex_reply(
            req_hdr,
            conn_name,
            Some(KernReturn::Success),
        ))
    }

    /// `2863`: `io_connect_map_memory_into_task`.
    pub(crate) fn srv_2863_map_memory_into_task(
        &self,
        task: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (start, into_port_opt) = parse_optional_complex_prefix(req_hdr, body)?;
        let target_task = match into_port_opt {
            Some(pn) if pn != PortName::NULL => self.resolve_target_task(task, pn),
            _ => Arc::clone(task),
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let memory_type = r.read_u32()?;
        if r.remaining() >= MIG_2863_TAIL_PADDED_BYTES {
            let _pad = r.read_u32()?;
        } else if r.remaining() < MIG_2863_TAIL_PACKED_BYTES {
            return Err(KernReturn::MigBadArguments);
        }
        let req_addr = r.read_u64()?;
        let _req_size = r.read_u64()?;
        let flags = r.read_u32()?;

        let (uc, _) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        let desc = uc.client_memory_descriptor(memory_type, flags)?;
        let writable = desc.writable && (flags & K_IO_MAP_READ_ONLY) == 0;
        let fixed_va = ((flags & K_IO_MAP_ANYWHERE) == 0 && req_addr != 0).then_some(req_addr);
        let (mapped_va, mapped_size) = target_task
            .vm
            .lock()
            .map_driver_shared_pages_at(desc.phys_frames, writable, fixed_va)?;

        let byte_off = desc.byte_offset.min(mapped_size);
        let out_va = mapped_va.saturating_add(byte_off as u64);
        let avail = mapped_size.saturating_sub(byte_off);
        let out_size = (if desc.byte_len == 0 { avail } else { desc.byte_len.min(avail) }) as u64;

        let mut out = Vec::with_capacity(MIG_2863_REPLY_PACKED_BYTES);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id + 100,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&out_va.to_le_bytes());
        out.extend_from_slice(&out_size.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `2864`: `io_connect_unmap_memory_from_task`.
    pub(crate) fn srv_2864_unmap_memory_from_task(
        &self,
        task: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (start, from_port_opt) = parse_optional_complex_prefix(req_hdr, body)?;
        let target_task = match from_port_opt {
            Some(pn) if pn != PortName::NULL => self.resolve_target_task(task, pn),
            _ => Arc::clone(task),
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let _memory_type = r.read_u32()?;
        if r.remaining() >= MIG_2864_TAIL_PADDED_BYTES {
            let _pad = r.read_u32()?;
        } else if r.remaining() < MIG_2864_TAIL_PACKED_BYTES {
            return Err(KernReturn::MigBadArguments);
        }
        let address = r.read_u64()?;
        target_task.vm.lock().unmap_region(address)?;
        evict_iosurface_task_va_by_addr(target_task.pid, address);
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `2865`: `io_connect_method` — supports optional complex port descriptors, `IOHDIXControllerUserClient`
    /// `createDrive64` (`HDIImageCreateBlock64` `fXMLData` copy-in), `IOSurfaceClientData`, and `IOSurface` ports.
    pub(crate) fn srv_2865_connect_method(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (start, first_port_desc) = parse_optional_complex_prefix(req_hdr, body)?;
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let selector = r.read_u32()?;

        let scalar_in_cnt = r.read_u32()? as usize;
        if scalar_in_cnt > IO_SCALAR_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let mut scalars_in = Vec::with_capacity(scalar_in_cnt.max(1));
        for _ in 0..scalar_in_cnt {
            scalars_in.push(r.read_u64()?);
        }
        let inband_in_len = r.read_u32()? as usize;
        if inband_in_len > IO_STRUCT_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let inband_in_slice = r.read_bytes(inband_in_len)?;
        r.align4();

        let ool_input_addr = r.read_u64()?;
        let ool_input_size = r.read_u64()? as usize;
        let inband_out_max = r.read_u32()? as usize;
        let scalar_out_max = r.read_u32()? as usize;
        let ool_output_addr = r.read_u64()?;
        let ool_output_max = r.read_u64()? as usize;

        if ool_input_addr != 0 && (ool_input_size == 0 || inband_in_len != 0) {
            return Err(KernReturn::IoBadArgument);
        }
        if ool_output_addr != 0 && (ool_output_max == 0 || inband_out_max != 0) {
            return Err(KernReturn::IoBadArgument);
        }
        let ool_guard = if ool_input_addr != 0 && ool_input_size > 0 {
            Some(task.vm.lock().acquire_ool_input(ool_input_addr, ool_input_size)?)
        } else {
            None
        };
        let struct_in_bytes: &[u8] = ool_guard.as_ref().map_or(inband_in_slice, |v| v.as_slice());

        let (uc, _) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        resolve_iosurface_lookup_inputs(
            task,
            uc.as_ref(),
            selector,
            first_port_desc,
            &mut scalars_in,
            struct_in_bytes,
        );
        let hdix_expanded =
            expand_hdix_create_drive64_input(task, uc.as_ref(), selector, struct_in_bytes)?;
        let eff_struct_in: &[u8] = hdix_expanded.as_deref().unwrap_or(struct_in_bytes);
        let had_inputs = !scalars_in.is_empty() || !eff_struct_in.is_empty();
        let req_sid_hint = extract_request_sid_hint(&scalars_in, eff_struct_in);

        let mut scalars_out = Vec::new();
        let mut struct_out = Vec::new();
        {
            let mut args = MethodArgs {
                scalars_in: &scalars_in,
                struct_in: eff_struct_in,
                scalars_out: &mut scalars_out,
                struct_out: &mut struct_out,
            };
            dispatch_sync_checked(uc.as_ref(), selector, &mut args)?;
        }

        clamp_iosurface_scalars_with_struct(
            uc.as_ref(),
            &struct_out,
            &mut scalars_out,
            scalar_out_max,
        )?;
        finalize_iosurface_method_outputs(
            task,
            &uc,
            selector,
            had_inputs,
            req_sid_hint,
            &mut scalars_out,
            &mut struct_out,
        )?;
        normalize_iosurface_client_data_size(
            uc.as_ref(),
            &mut struct_out,
            ool_output_addr,
            ool_output_max,
            inband_out_max,
            false,
        );

        let mut actual_inband_out: &[u8] = &[];
        let mut actual_ool_out_size: u64 = 0;
        if ool_output_addr != 0 {
            if struct_out.len() > ool_output_max {
                return Err(KernReturn::NoSpace);
            }
            task.vm.lock().write_user_bytes(ool_output_addr, &struct_out)?;
            actual_ool_out_size = struct_out.len() as u64;
        } else {
            if struct_out.len() > inband_out_max || struct_out.len() > IO_STRUCT_INBAND_MAX {
                return Err(KernReturn::NoSpace);
            }
            actual_inband_out = &struct_out;
        }

        let mut out = Vec::with_capacity(64 + actual_inband_out.len() + scalars_out.len() * 8);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id + 100,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&(actual_inband_out.len() as u32).to_le_bytes());
        out.extend_from_slice(actual_inband_out);
        while (out.len() & 3) != 0 {
            out.push(0);
        }
        out.extend_from_slice(&(scalars_out.len() as u32).to_le_bytes());
        for &val in &scalars_out {
            out.extend_from_slice(&val.to_le_bytes());
        }
        out.extend_from_slice(&actual_ool_out_size.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `2872`: `io_connect_method_var_output` — encodes exact Apple complex OOL reply (`no RetCode`).
    pub(crate) fn srv_2872_connect_method_var_output(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (start, first_port_desc) = parse_optional_complex_prefix(req_hdr, body)?;
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let selector = r.read_u32()?;

        let scalar_in_cnt = r.read_u32()? as usize;
        if scalar_in_cnt > IO_SCALAR_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let mut scalars_in = Vec::with_capacity(scalar_in_cnt.max(1));
        for _ in 0..scalar_in_cnt {
            scalars_in.push(r.read_u64()?);
        }
        let inband_in_len = r.read_u32()? as usize;
        if inband_in_len > IO_STRUCT_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let inband_in_slice = r.read_bytes(inband_in_len)?;
        r.align4();
        let ool_input_addr = r.read_u64()?;
        let ool_input_size = r.read_u64()? as usize;
        let (_inband_out_max, scalar_out_max) = if r.remaining() >= 8 {
            (r.read_u32()? as usize, r.read_u32()? as usize)
        } else {
            (IO_STRUCT_INBAND_MAX, IO_SCALAR_INBAND_MAX)
        };

        let ool_guard = if ool_input_addr != 0 && ool_input_size > 0 {
            if inband_in_len != 0 {
                return Err(KernReturn::IoBadArgument);
            }
            Some(task.vm.lock().acquire_ool_input(ool_input_addr, ool_input_size)?)
        } else {
            None
        };
        let struct_in_bytes: &[u8] = ool_guard.as_ref().map_or(inband_in_slice, |v| v.as_slice());

        let (uc, _) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        resolve_iosurface_lookup_inputs(
            task,
            uc.as_ref(),
            selector,
            first_port_desc,
            &mut scalars_in,
            struct_in_bytes,
        );
        let hdix_expanded =
            expand_hdix_create_drive64_input(task, uc.as_ref(), selector, struct_in_bytes)?;
        let eff_struct_in: &[u8] = hdix_expanded.as_deref().unwrap_or(struct_in_bytes);
        let had_inputs = !scalars_in.is_empty() || !eff_struct_in.is_empty();
        let req_sid_hint = extract_request_sid_hint(&scalars_in, eff_struct_in);

        let mut scalars_out = Vec::new();
        let mut struct_out = Vec::new();
        {
            let mut args = MethodArgs {
                scalars_in: &scalars_in,
                struct_in: eff_struct_in,
                scalars_out: &mut scalars_out,
                struct_out: &mut struct_out,
            };
            dispatch_sync_checked(uc.as_ref(), selector, &mut args)?;
        }

        clamp_iosurface_scalars_with_struct(
            uc.as_ref(),
            &struct_out,
            &mut scalars_out,
            scalar_out_max,
        )?;
        finalize_iosurface_method_outputs(
            task,
            &uc,
            selector,
            had_inputs,
            req_sid_hint,
            &mut scalars_out,
            &mut struct_out,
        )?;
        normalize_iosurface_client_data_size(uc.as_ref(), &mut struct_out, 0, 0, 0, true);

        let len = struct_out.len() as u32;
        let ool_va = if len == 0 {
            0
        } else {
            task.vm.lock().map_ool_readonly(Arc::new(struct_out))?
        };

        let mut out = Vec::with_capacity(64 + scalars_out.len() * 8);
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
        MachOolDescriptor64Wire {
            address: ool_va,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: len,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(scalars_out.len() as u32).to_le_bytes());
        for &val in &scalars_out {
            out.extend_from_slice(&val.to_le_bytes());
        }
        out.extend_from_slice(&len.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `2867`: `io_connect_set_notification_port_64`.
    pub(crate) fn srv_2867_set_notification_port(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if !req_hdr.is_complex() {
            return Err(KernReturn::MigTypeError);
        }
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        if r.read_u32()? != 1 {
            return Err(KernReturn::MigTypeError);
        }
        let port_desc =
            MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        r.skip_ndr()?;
        let notification_type = r.read_u32()?;
        if r.remaining() >= MIG_2867_TAIL_PADDED_BYTES {
            let _pad = r.read_u32()?;
        } else if r.remaining() < MIG_2867_TAIL_PACKED_BYTES {
            return Err(KernReturn::MigBadArguments);
        }
        let reference = r.read_u64()?;

        let (uc, _) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        uc.register_notification_port(notification_type, port_desc.name, reference)?;
        if port_desc.name != PortName::NULL {
            let notify_port = task.ipc.lock().lookup_receive_or_send(port_desc.name)?;
            uc.register_notification_port_arc(notification_type, notify_port, reference)?;
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `2871`: `io_registry_entry_get_registry_entry_id` — exact Apple `#pragma pack(4)` 44B reply.
    pub(crate) fn srv_2871_get_entry_id(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let entry = lookup_service_entry(task, req_hdr.msgh_remote_port)?;
        let mut out = Vec::with_capacity(MIG_2871_REPLY_PACKED_BYTES);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id + 100,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&entry.entry_id().to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }
}
