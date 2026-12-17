#![forbid(unsafe_code)]

//! `IORegistry` & `IODeviceTree` MIG (`2800..2890`) XML/OOL Reply Encoders,
//! C-String/Path Readers, and Multi-Plane Registry Path Traversal Helpers.

use super::*;
use alloc::format;
use alloc::string::String;
use rxnu_osserialize::{encode_base64, OsValue, PropMap};

fn encode_xml_body(v: &OsValue, out: &mut String) {
    match v {
        OsValue::Bool(true) => out.push_str("<true/>"),
        OsValue::Bool(false) => out.push_str("<false/>"),
        OsValue::Number { value, .. } => out.push_str(&format!("<integer>{}</integer>", value)),
        OsValue::Str(s) | OsValue::Symbol(s) => out.push_str(&format!("<string>{}</string>", s)),
        OsValue::Data(b) => {
            out.push_str("<data>");
            out.push_str(&encode_base64(b));
            out.push_str("</data>");
        }
        OsValue::Array(items) | OsValue::Set(items) => {
            out.push_str("<array>");
            for it in items {
                encode_xml_body(it, out);
            }
            out.push_str("</array>");
        }
        OsValue::Dict(map) => {
            out.push_str("<dict>");
            for (k, val) in map {
                out.push_str(&format!("<key>{}</key>", k));
                encode_xml_body(val, out);
            }
            out.push_str("</dict>");
        }
    }
}

pub(super) fn encode_xml(v: &OsValue) -> String {
    let mut s = String::from("<plist version=\"1.0\">");
    encode_xml_body(v, &mut s);
    s.push_str("</plist>");
    s
}

pub(super) const IOKIT_SERVER_VERSION_VAL: u64 = 2024_0207;
pub(super) const K_IO_REGISTRY_ITERATE_RECURSIVELY: u32 = 0x0000_0001;
pub(super) const K_IO_REGISTRY_ITERATE_PARENTS: u32 = 0x0000_0002;

pub(super) fn read_mig_cstring(r: &mut WireReader<'_>, max_cap: usize) -> Result<String, KernReturn> {
    let _off = r.read_u32()?;
    let len = r.read_u32()? as usize;
    if len > max_cap {
        return Err(KernReturn::IoBadArgument);
    }
    let raw = r.read_bytes(len)?;
    r.align4();
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Ok(String::from_utf8_lossy(&raw[..end]).into_owned())
}

/// Decodes either a MIG dynamic C-string (`[offset: u32 = 0, len: u32 <= 512, bytes...]`)
/// or a fixed 512-byte inline `io_string_t` buffer (`"IOPower:/..."`) after `NDR`.
pub(super) fn read_mig_or_inline_path_512(body: &[u8]) -> Result<String, KernReturn> {
    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
    r.skip_ndr()?;
    let rem = &body[MachMsgHeaderWire::SIZE + 8..];
    if rem.is_empty() {
        return Err(KernReturn::IoBadArgument);
    }
    if rem.len() >= 8 {
        let w0 = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
        let w1 = u32::from_le_bytes([rem[4], rem[5], rem[6], rem[7]]) as usize;
        if w0 == 0 && (1..=512).contains(&w1) && rem.len() >= 8 + w1 {
            return read_mig_cstring(&mut r, 512);
        }
    }
    let scan = &rem[..rem.len().min(512)];
    let end = scan.iter().position(|&b| b == 0).unwrap_or(scan.len());
    Ok(String::from_utf8_lossy(&scan[..end]).into_owned())
}

pub(super) fn encode_mig_cstring_reply(req_hdr: &MachMsgHeaderWire, s: &str, max_cap: usize) -> Vec<u8> {
    let bytes = s.as_bytes();
    let take = bytes.len().min(max_cap.saturating_sub(1));
    let wire_cnt = (take + 1) as u32;
    let mut out = Vec::with_capacity(48 + take + 4);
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
    out.extend_from_slice(&0u32.to_le_bytes()); // offset = 0
    out.extend_from_slice(&wire_cnt.to_le_bytes()); // count = strlen + 1
    out.extend_from_slice(&bytes[..take]);
    out.push(0);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    finalize_mach_msg_size(&mut out);
    out
}

pub(super) fn encode_mig_u32_reply(req_hdr: &MachMsgHeaderWire, val: u32) -> Vec<u8> {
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
    out.extend_from_slice(&val.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub(super) fn encode_mig_u64_reply(req_hdr: &MachMsgHeaderWire, val: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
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
    out.extend_from_slice(&val.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub(crate) fn encode_apple_ool_only_reply(
    req_hdr: &MachMsgHeaderWire,
    ool_addr: u64,
    ool_len: u32,
) -> Vec<u8> {
    // Standard Apple MIG complex reply (`no RetCode`): `Header(24) + Body(4) + OOL(16) + NDR(8) + cnt(4) = 56B`
    let mut out = Vec::with_capacity(56);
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
        address: ool_addr,
        deallocate: false,
        copy_options: MACH_MSG_VIRTUAL_COPY,
        size: ool_len,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&ool_len.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub(super) fn encode_apple_bin_buf_reply(
    req_hdr: &MachMsgHeaderWire,
    out_bufsize: u64,
    ool_addr: u64,
    ool_len: u32,
) -> Vec<u8> {
    // MIG `2888` / `2889` complex reply: `Header(24) + Body(4) + OOL(16) + NDR(8) + bufsize(8) + propertiesCnt(4) = 64B`
    let mut out = Vec::with_capacity(64);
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
        address: ool_addr,
        deallocate: false,
        copy_options: MACH_MSG_VIRTUAL_COPY,
        size: ool_len,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&out_bufsize.to_le_bytes());
    out.extend_from_slice(&ool_len.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

pub(super) fn lookup_registry_entry(
    task: &MachTaskContext,
    port_name: PortName,
) -> Result<Arc<RegistryEntry>, KernReturn> {
    let port = task.ipc.lock().lookup_send(port_name)?;
    let KernelObject::IoService(ref k_svc) = *port.kobject() else {
        return Err(KernReturn::InvalidRight);
    };
    let entry_ref = k_svc
        .as_any()
        .downcast_ref::<RegistryEntry>()
        .ok_or(KernReturn::InvalidRight)?;
    entry_ref.upgrade_self().ok_or(KernReturn::InvalidRight)
}

pub(super) fn build_registry_path(entry: &RegistryEntry, plane: &str) -> String {
    let eff_plane = if plane.is_empty() { "IOService" } else { plane };
    let is_dt = eff_plane == "IODeviceTree";
    if is_dt && (entry.class_name() == "IOPlatformExpertDevice" || entry.name() == "Root") {
        return String::from("IODeviceTree:/");
    }
    let mut segs = Vec::new();
    segs.push(String::from(entry.name()));
    let mut cur = entry.parent();
    while let Some(p) = cur {
        if p.parent().is_some() && !(is_dt && p.class_name() == "IOPlatformExpertDevice") {
            segs.push(String::from(p.name()));
        }
        cur = p.parent();
    }
    segs.reverse();
    if segs.len() == 1 && segs[0] == "Root" {
        format!("{}:/", eff_plane)
    } else {
        let mut s = format!("{}:", eff_plane);
        for seg in segs {
            if seg != "Root" {
                s.push('/');
                s.push_str(&seg);
            }
        }
        s
    }
}

fn find_descendant_by_segment(
    node: &Arc<RegistryEntry>,
    seg: &str,
    base_name: &str,
) -> Option<Arc<RegistryEntry>> {
    let children = node.children();
    for child in &children {
        if child.name() == seg || child.name() == base_name || child.class_name() == base_name {
            return Some(Arc::clone(child));
        }
    }
    for child in &children {
        if let Some(found) = find_descendant_by_segment(child, seg, base_name) {
            return Some(found);
        }
    }
    None
}

/// Resolves multi-plane IOKit paths (`"IOPower:/IOPowerConnection/IOPMrootDomain"`,
/// `"IOService:/IOResources/IODisplayWrangler"`, `"IODeviceTree:/options"`, `"IODeviceTree:/efi"`,
/// `"IODeviceTree:/rom@0"`, `"IODeviceTree:/rom@e0000"`, `"IODeviceTree:/chosen/asmb"`) across `IoRegistry`.
pub(super) fn resolve_entry_for_2809(registry: &IoRegistry, raw_path: &str) -> Option<Arc<RegistryEntry>> {
    if let Some(exact) = crate::nvram_mig::resolve_devicetree_or_registry_path(registry, raw_path, false) {
        return Some(exact);
    }
    if raw_path.contains("IOPMrootDomain")
        || raw_path.trim_end_matches('/').ends_with("IOPowerConnection")
    {
        return Some(Arc::clone(registry.pm_root_domain_entry()));
    }
    let after_colon = raw_path.split_once(':').map_or(raw_path, |(_, r)| r);
    let last_seg = after_colon
        .trim_matches('/')
        .rsplit('/')
        .find(|s| !s.is_empty())?;
    let base_name = last_seg.split('@').next().unwrap_or(last_seg);
    if let Some(desc) = find_descendant_by_segment(registry.root(), last_seg, base_name) {
        return Some(desc);
    }
    match base_name {
        "IOResources" => return Some(Arc::clone(registry.io_resources_entry())),
        "IODisplayWrangler" => return Some(Arc::clone(registry.io_resources_entry())),
        "options" => {
            if let Some(nv) = find_descendant_by_segment(registry.root(), "IODTNVRAM", "IODTNVRAM")
            {
                return Some(nv);
            }
            let opt_node = RegistryEntry::new("options", "IODTNVRAM", PropMap::new());
            RegistryEntry::attach_child(registry.platform_expert_entry(), Arc::clone(&opt_node));
            return Some(opt_node);
        }
        _ => {}
    }
    None
}

pub(super) fn lookup_single_property(
    entry: &Arc<RegistryEntry>,
    prop_name: &str,
    recursive: bool,
    parents: bool,
) -> Option<OsValue> {
    if let Some(v) = entry.lookup_service_property(prop_name) {
        return Some(v);
    }
    if recursive {
        if parents {
            let mut cur = entry.parent();
            while let Some(p) = cur {
                if let Some(v) = p.lookup_service_property(prop_name) {
                    return Some(v);
                }
                cur = p.parent();
            }
        } else {
            for ch in entry.children() {
                if let Some(v) = lookup_single_property(&ch, prop_name, true, false) {
                    return Some(v);
                }
            }
        }
    }
    None
}

pub(super) fn find_superclass_in_registry(node: &RegistryEntry, target_cls: &str) -> Option<&'static str> {
    if node.class_name() == target_cls {
        return Some(node.superclass_name());
    }
    for child in node.children() {
        if let Some(sup) = find_superclass_in_registry(&child, target_cls) {
            return Some(sup);
        }
    }
    None
}
