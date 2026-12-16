//! Stage M61 (`v11.1.0`) & Wave 13 (`Phase XLIX`) — `IORegistry`, `IODeviceTree` & `IODTNVRAM`
//! Property Mutation, Byte-Query, Child-Entry, Bundle-ID, and Property-Table Match MIG Routines
//! (`xnu/osfmk/device/device.defs`: `2812`, `2821`, `2828`, `2841`, `2842`, `2861`, `2883`).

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

fn lookup_entry_from_send_port(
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
        .and_then(|e| e.upgrade_self())
        .ok_or(KernReturn::InvalidRight)
}

fn read_mig_or_inline_cstr_after_ndr(
    body: &[u8],
    max_cap: usize,
) -> Result<String, KernReturn> {
    if body.len() <= MachMsgHeaderWire::SIZE + 8 {
        return Ok(String::new());
    }
    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
    r.skip_ndr()?;
    let rem = &body[MachMsgHeaderWire::SIZE + 8..];
    if rem.len() >= 8 {
        let w0 = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
        let w1 = u32::from_le_bytes([rem[4], rem[5], rem[6], rem[7]]) as usize;
        if w0 == 0 && (1..=max_cap).contains(&w1) && rem.len() >= 8 + w1 {
            let _ = r.read_u32()?;
            let _ = r.read_u32()?;
            let raw = r.read_bytes(w1)?;
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            return Ok(String::from_utf8_lossy(&raw[..end]).into_owned());
        }
    }
    let scan = &rem[..rem.len().min(max_cap)];
    let end = scan.iter().position(|&b| b == 0).unwrap_or(scan.len());
    Ok(String::from_utf8_lossy(&scan[..end]).into_owned())
}

fn find_matching_child(parent: &RegistryEntry, seg: &str) -> Option<Arc<RegistryEntry>> {
    let children = parent.children();
    if let Some(exact) = children.iter().find(|c| c.name() == seg) {
        return Some(Arc::clone(exact));
    }
    if seg.eq_ignore_ascii_case("rom@e0000") {
        if let Some(rom0) = children.iter().find(|c| c.name() == "rom@0") {
            return Some(Arc::clone(rom0));
        }
    }
    let base_name = seg.split('@').next().unwrap_or(seg);
    children
        .into_iter()
        .find(|c| {
            c.name() == base_name
                || c.name().split('@').next() == Some(base_name)
                || c.class_name() == base_name
        })
}

fn walk_segments_from(start: &Arc<RegistryEntry>, segs: &[&str]) -> Option<Arc<RegistryEntry>> {
    let mut cur = Arc::clone(start);
    for &seg in segs {
        cur = find_matching_child(&cur, seg)?;
    }
    Some(cur)
}

/// Resolves plane-prefixed (`"IODeviceTree:/..."`, `"IOService:/..."`) and unprefixed paths
/// across both `registry.platform_expert_entry()` and `registry.root()`.
pub(crate) fn resolve_devicetree_or_registry_path(
    registry: &IoRegistry,
    raw_path: &str,
    default_devicetree: bool,
) -> Option<Arc<RegistryEntry>> {
    let (plane_opt, after_colon) = match raw_path.split_once(':') {
        Some((pl, rest)) => (Some(pl.trim()), rest),
        None => (None, raw_path),
    };
    let is_dt = match plane_opt {
        Some(pl) => pl == "IODeviceTree",
        None => default_devicetree,
    };
    let trimmed = after_colon.trim_matches('/');
    if trimmed.is_empty() || trimmed == "Root" {
        return if is_dt {
            Some(Arc::clone(registry.platform_expert_entry()))
        } else {
            Some(Arc::clone(registry.root()))
        };
    }
    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return if is_dt {
            Some(Arc::clone(registry.platform_expert_entry()))
        } else {
            Some(Arc::clone(registry.root()))
        };
    }
    if is_dt {
        walk_segments_from(registry.platform_expert_entry(), &segs)
            .or_else(|| walk_segments_from(registry.root(), &segs))
    } else {
        walk_segments_from(registry.root(), &segs)
            .or_else(|| walk_segments_from(registry.platform_expert_entry(), &segs))
    }
}

fn find_bundle_id_for_class_dfs(node: &RegistryEntry, target_cls: &str) -> Option<String> {
    if node.class_name() == target_cls {
        if let Some(bid) = node
            .snapshot_properties()
            .get("CFBundleIdentifier")
            .and_then(OsValue::as_str)
            .filter(|s| !s.is_empty())
        {
            return Some(String::from(bid));
        }
    }
    for child in node.children() {
        if let Some(found) = find_bundle_id_for_class_dfs(&child, target_cls) {
            return Some(found);
        }
    }
    None
}

impl IokitMigServer {
    /// `2812`: `io_registry_entry_get_property_bytes(entry, in property_name: io_name_t, out data: io_struct_inband_t, CountInOut)`
    pub(crate) fn srv_2812_get_property_bytes(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let entry = lookup_entry_from_send_port(task, req_hdr.msgh_remote_port)?;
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

    /// `2841`: `io_registry_entry_get_child_entry(registry_entry, in plane: io_name_t, out child: io_object_t)`
    pub(crate) fn srv_2841_get_child_entry(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let entry = lookup_entry_from_send_port(task, req_hdr.msgh_remote_port)?;
        let plane = read_mig_or_inline_cstr_after_ndr(body, 128).unwrap_or_default();
        let pe = self.registry.platform_expert_entry();
        let root = self.registry.root();
        let child = if plane == "IODeviceTree"
            && (entry.entry_id() == root.entry_id() || entry.entry_id() == pe.entry_id())
        {
            pe.children()
                .into_iter()
                .next()
                .or_else(|| {
                    root.children()
                        .into_iter()
                        .find(|c| c.entry_id() != pe.entry_id())
                })
                .ok_or(KernReturn::IoNotFound)?
        } else {
            entry
                .children()
                .into_iter()
                .next()
                .ok_or(KernReturn::IoNotFound)?
        };
        let child_name = task.ipc.lock().insert_send_right(child.into_service_port())?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, child_name, None))
    }

    /// `2842`: `io_service_match_property_table(service, in matching: io_string_t, out matches: boolean_t)`
    pub(crate) fn srv_2842_match_property_table(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let entry = lookup_entry_from_send_port(task, req_hdr.msgh_remote_port)?;
        let xml = read_mig_or_inline_cstr_after_ndr(body, IO_STRUCT_INBAND_MAX)?;
        if xml.is_empty() {
            return Err(KernReturn::IoBadArgument);
        }
        let dict = decode_auto(xml.as_bytes()).map_err(|_| KernReturn::IoBadArgument)?;
        let matched = self.entry_matches_table(&entry, &dict);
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
        out.extend_from_slice(&u32::from(matched).to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `2883`: `io_service_match_property_table_ool(service, in matching: io_buf_ptr_t, out result: kern_return_t, out matches: boolean_t)`
    pub(crate) fn srv_2883_match_property_table_ool(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if !req_hdr.is_complex() {
            return Err(KernReturn::MigTypeError);
        }
        let entry = lookup_entry_from_send_port(task, req_hdr.msgh_remote_port)?;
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
        let dict = decode_auto(&raw).map_err(|_| KernReturn::IoBadArgument)?;
        let matched = self.entry_matches_table(&entry, &dict);

        let mut out = Vec::with_capacity(44);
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
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&u32::from(matched).to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// Resolves `CFBundleIdentifier` for `MIG 2861` (`io_object_get_bundle_identifier`).
    pub(crate) fn resolve_2861_bundle_identifier(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> String {
        let cls = read_mig_or_inline_cstr_after_ndr(body, 128).unwrap_or_default();
        if let Ok(entry) = lookup_entry_from_send_port(task, req_hdr.msgh_remote_port) {
            if cls.is_empty() || entry.class_name() == cls {
                if let Some(bid) = entry
                    .snapshot_properties()
                    .get("CFBundleIdentifier")
                    .and_then(OsValue::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return String::from(bid);
                }
            }
        }
        if !cls.is_empty() {
            if let Some(bid) = find_bundle_id_for_class_dfs(self.registry.root(), &cls) {
                return bid;
            }
        }
        String::from("com.apple.kernel.iokit")
    }

    fn entry_matches_table(&self, entry: &RegistryEntry, dict: &OsValue) -> bool {
        let it = self.registry.find_matching_services(dict);
        while let Some(cand) = it.next() {
            if cand.entry_id() == entry.entry_id() {
                return true;
            }
        }
        false
    }
}
