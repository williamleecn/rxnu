//! Darwin IOKit UserClient & Registry Relationship MIG Handlers (`2815`, `2817`, `2820`, `2840`,
//! `2862`, `2863`, `2864`, `2865`, `2867`, `2871`, `2872`) with Apple `#pragma pack(4)` wire compatibility.

use super::*;
use alloc::sync::Arc;
use rio_kit::UserClient;
use rxnu_osserialize::OsValue;

use crate::iosurface_connect_mig::{
    evict_iosurface_task_va_by_addr, K_IO_MAP_ANYWHERE, K_IO_MAP_READ_ONLY,
};

#[path = "connect_mig_ext.rs"]
mod connect_mig_ext;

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
    server: &IokitMigServer,
    task: &MachTaskContext,
    port_name: PortName,
) -> Result<(Arc<dyn UserClient>, Option<Arc<RegistryEntry>>), KernReturn> {
    if let Some(entry) = server.lookup_connection(task.pid, port_name) {
        return Ok((entry.client, entry.service_entry));
    }
    let port = task.ipc.read().lookup_send(port_name)?;
    let KernelObject::IoUserClient(ref k_uc) = *port.kobject() else {
        return Err(KernReturn::InvalidRight);
    };
    let uc_kobj = k_uc
        .as_any()
        .downcast_ref::<UserClientKObject>()
        .ok_or(KernReturn::InvalidRight)?;
    let uc = Arc::clone(uc_kobj.client());
    let svc_entry = uc_kobj.service_entry();
    server.register_connection(
        task.pid,
        port_name,
        Arc::clone(&port),
        Arc::clone(&uc),
        svc_entry.clone(),
    );
    Ok((uc, svc_entry))
}

fn lookup_service_entry(
    task: &MachTaskContext,
    port_name: PortName,
) -> Result<Arc<RegistryEntry>, KernReturn> {
    let port = task.ipc.read().lookup_send(port_name)?;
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
    server: &IokitMigServer,
    task: &Arc<MachTaskContext>,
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
    let mut cached_uc = None;
    let mut cached_svc = None;
    if let KernelObject::IoUserClient(ref k_uc) = *client_port.kobject() {
        if let Some(uc_kobj) = k_uc.as_any().downcast_ref::<UserClientKObject>() {
            uc_kobj.client().bind_owner_task(Arc::clone(task));
            cached_uc = Some(Arc::clone(uc_kobj.client()));
            cached_svc = uc_kobj.service_entry();
        }
    }
    let conn_name = task.ipc.lock().insert_send_right(Arc::clone(&client_port))?;
    if let Some(uc) = cached_uc {
        server.register_connection(task.pid, conn_name, client_port, uc, cached_svc);
    }
    Ok(conn_name)
}

impl IokitMigServer {
    /// `2815`: `io_service_open(service, owningTask, connect_type, out connection)`.
    #[allow(dead_code)]
    pub(crate) fn srv_2815_service_open(
        &self,
        task: &Arc<MachTaskContext>,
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
        let conn_name = open_user_client_for_task(
            self,
            task,
            req_hdr.msgh_remote_port,
            connect_type,
            None,
        )?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, conn_name, None))
    }

    /// `2817`: `io_connect_get_service(connection, out service)`.
    pub(crate) fn srv_2817_connect_get_service(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let (_uc, entry_opt) = lookup_user_client_kobj(self, task, req_hdr.msgh_remote_port)?;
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
        let (uc, _) = lookup_user_client_kobj(self, task, req_hdr.msgh_remote_port)?;
        let (peer_uc, _) = lookup_user_client_kobj(self, task, peer_desc.name)?;
        uc.add_client(&peer_uc)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `2840`: `io_registry_entry_get_parent_entry(registry_entry, in plane, out parent)`.
    #[allow(dead_code)]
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
        task: &Arc<MachTaskContext>,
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
            self,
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

        let (uc, _) = lookup_user_client_kobj(self, task, req_hdr.msgh_remote_port)?;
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
        self.record_memory_entry(target_task.pid, req_hdr.msgh_remote_port, memory_type, out_va);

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
        let memory_type = r.read_u32()?;
        if r.remaining() >= MIG_2864_TAIL_PADDED_BYTES {
            let _pad = r.read_u32()?;
        } else if r.remaining() < MIG_2864_TAIL_PACKED_BYTES {
            return Err(KernReturn::MigBadArguments);
        }
        let address = r.read_u64()?;
        target_task.vm.lock().unmap_region(address)?;
        self.remove_memory_entry(target_task.pid, req_hdr.msgh_remote_port, memory_type);
        evict_iosurface_task_va_by_addr(target_task.pid, address);
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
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

        let (uc, _) = lookup_user_client_kobj(self, task, req_hdr.msgh_remote_port)?;
        uc.register_notification_port(notification_type, port_desc.name, reference)?;
        if port_desc.name != PortName::NULL {
            let notify_port = task.ipc.read().lookup_receive_or_send(port_desc.name)?;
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
