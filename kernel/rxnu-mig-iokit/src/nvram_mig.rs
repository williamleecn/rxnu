//! Stage M61 (`v11.1.0`) — `IORegistry` & `IODTNVRAM` Property Mutation / Byte-Query MIG Routines
//! (`xnu/osfmk/device/device.defs`: `2812 io_registry_entry_get_property_bytes`,
//! `2821 io_connect_set_properties`, and `2828 io_registry_entry_set_properties`).

use super::*;
use alloc::string::String;
use rxnu_osserialize::OsValue;

fn extract_raw_property_bytes(val: &OsValue) -> Vec<u8> {
    match val {
        OsValue::Data(b) => b.clone(),
        OsValue::Str(s) | OsValue::Symbol(s) => {
            let mut v = s.as_bytes().to_vec();
            v.push(0);
            v
        }
        OsValue::Number { value, bit_width } => match *bit_width {
            8 => alloc::vec![*value as u8],
            16 => (*value as u16).to_le_bytes().to_vec(),
            32 => (*value as u32).to_le_bytes().to_vec(),
            _ => value.to_le_bytes().to_vec(),
        },
        OsValue::Bool(b) => alloc::vec![u8::from(*b)],
        _ => Vec::new(),
    }
}

fn decode_set_properties_payload(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<OsValue, KernReturn> {
    if req_hdr.is_complex() {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let dcnt = r.read_u32()?;
        if dcnt < 1 {
            return Err(KernReturn::MigTypeError);
        }
        let ool = MachOolDescriptor64Wire::decode(r.read_bytes(MachOolDescriptor64Wire::SIZE)?)?;
        if ool.address == 0 || ool.size == 0 || (ool.size as usize) > 1024 * 1024 {
            return Err(KernReturn::IoBadArgument);
        }
        let raw = task
            .vm
            .lock()
            .acquire_ool_input(ool.address, ool.size as usize)?;
        decode_auto(&raw).map_err(|_| KernReturn::IoBadArgument)
    } else {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let blen = r.read_u32()? as usize;
        if blen == 0 || blen > IO_STRUCT_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let raw = r.read_bytes(blen)?;
        decode_auto(raw).map_err(|_| KernReturn::IoBadArgument)
    }
}

fn encode_set_properties_reply(req_hdr: &MachMsgHeaderWire, op_result: KernReturn) -> Vec<u8> {
    // `device.defs`: `routine io_registry_entry_set_properties(..., out result : kern_return_t)`
    // Reply layout (40 bytes): `MachMsgHeader(24) + NDR(8) + RetCode(0, 4B) + result(op_result, 4B)`.
    let mut out = Vec::with_capacity(40);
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
    out.extend_from_slice(&op_result.code().to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

fn accepts_windowserver_registry_props(entry: &RegistryEntry) -> bool {
    entry.class_name() == "IOResources"
        || entry.name() == "IOResources"
        || entry.conforms_to("IODisplayWrangler")
        || entry.conforms_to("IOFramebuffer")
        || entry.conforms_to("IOHIDSystem")
}

fn apply_fallback_entry_properties(reg: &IoRegistry, entry: &RegistryEntry, props: &OsValue) {
    let is_res = entry.class_name() == "IOResources" || entry.name() == "IOResources";
    if let OsValue::Dict(entries) = props {
        for (k, v) in entries {
            entry.set_property(k, v.clone());
            if is_res {
                reg.publish_resource(k);
            }
        }
    }
}

impl IokitMigServer {
    /// `2812`: `io_registry_entry_get_property_bytes(entry, in property_name: io_name_t, out data: io_struct_inband_t, CountInOut)`
    pub(crate) fn srv_2812_get_property_bytes(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoService(ref k_svc) = *port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let entry = k_svc
            .as_any()
            .downcast_ref::<RegistryEntry>()
            .and_then(|e| e.upgrade_self())
            .ok_or(KernReturn::InvalidRight)?;

        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let _off = r.read_u32()?;
        let slen = r.read_u32()? as usize;
        if slen > 256 {
            return Err(KernReturn::IoBadArgument);
        }
        let sraw = r.read_bytes(slen)?;
        r.align4();
        let max_cnt = (r.read_u32().unwrap_or(IO_STRUCT_INBAND_MAX as u32) as usize)
            .min(IO_STRUCT_INBAND_MAX);
        let end = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
        let prop_name = String::from_utf8_lossy(&sraw[..end]);

        let val = entry
            .lookup_service_property(&prop_name)
            .ok_or(KernReturn::IoNotFound)?;
        let bytes = extract_raw_property_bytes(&val);
        if bytes.len() > max_cnt {
            return Err(KernReturn::NoSpace);
        }

        let mut out = Vec::with_capacity(44 + bytes.len());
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
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&bytes);
        while (out.len() & 3) != 0 {
            out.push(0);
        }
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `2821`: `io_connect_set_properties(connection, in properties: io_buf_ptr_t, out result: kern_return_t)`
    pub(crate) fn srv_2821_connect_set_properties(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoUserClient(ref k_uc) = *port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let uc_kobj = k_uc
            .as_any()
            .downcast_ref::<UserClientKObject>()
            .ok_or(KernReturn::InvalidRight)?;
        let uc = uc_kobj.client();
        let props = decode_set_properties_payload(task, req_hdr, body)?;
        let eff_uid = task.effective_uid();
        let creds = TaskCredentials {
            pid: task.pid,
            uid: eff_uid,
            is_root: eff_uid == 0,
        };
        let op_res = match uc.set_properties(&creds, &props) {
            Ok(()) => KernReturn::Success,
            Err(KernReturn::IoUnsupported) => {
                if let Some(entry) = uc_kobj.service_entry() {
                    if accepts_windowserver_registry_props(&entry) {
                        apply_fallback_entry_properties(&self.registry, &entry, &props);
                        return Ok(encode_set_properties_reply(req_hdr, KernReturn::Success));
                    }
                }
                KernReturn::IoUnsupported
            }
            Err(kr) => kr,
        };
        Ok(encode_set_properties_reply(req_hdr, op_res))
    }

    /// `2828`: `io_registry_entry_set_properties(entry, in properties: io_buf_ptr_t, out result: kern_return_t)`
    pub(crate) fn srv_2828_registry_entry_set_properties(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
        let props = decode_set_properties_payload(task, req_hdr, body)?;
        let eff_uid = task.effective_uid();
        let creds = TaskCredentials {
            pid: task.pid,
            uid: eff_uid,
            is_root: eff_uid == 0,
        };
        let op_res = match *port.kobject() {
            KernelObject::IoService(ref k_svc) => {
                let entry = k_svc
                    .as_any()
                    .downcast_ref::<RegistryEntry>()
                    .and_then(|e| e.upgrade_self())
                    .ok_or(KernReturn::InvalidRight)?;
                match entry.set_properties(&creds, &props) {
                    Ok(()) => KernReturn::Success,
                    Err(KernReturn::IoUnsupported) if accepts_windowserver_registry_props(&entry) => {
                        apply_fallback_entry_properties(&self.registry, &entry, &props);
                        KernReturn::Success
                    }
                    Err(kr) => kr,
                }
            }
            KernelObject::IoUserClient(ref k_uc) => {
                let uc_kobj = k_uc
                    .as_any()
                    .downcast_ref::<UserClientKObject>()
                    .ok_or(KernReturn::InvalidRight)?;
                match uc_kobj.client().set_properties(&creds, &props) {
                    Ok(()) => KernReturn::Success,
                    Err(KernReturn::IoUnsupported) => {
                        if let Some(entry) = uc_kobj.service_entry() {
                            if accepts_windowserver_registry_props(&entry) {
                                apply_fallback_entry_properties(&self.registry, &entry, &props);
                                return Ok(encode_set_properties_reply(req_hdr, KernReturn::Success));
                            }
                        }
                        KernReturn::IoUnsupported
                    }
                    Err(kr) => kr,
                }
            }
            _ => return Err(KernReturn::InvalidRight),
        };
        Ok(encode_set_properties_reply(req_hdr, op_res))
    }
}
