#![forbid(unsafe_code)]

//! Stage M61 (`v11.1.0`) & Wave 13 (`Phase XLIX`) — `IORegistry`, `IODeviceTree` & `IODTNVRAM`
//! Property Mutation, Byte-Query, Child-Entry, Bundle-ID, and Property-Table Match MIG Routines
//! (`xnu/osfmk/device/device.defs`: `2812`, `2821`, `2828`, `2841`, `2842`, `2861`, `2883`).

use super::*;
use alloc::string::String;
use rxnu_osserialize::OsValue;

#[path = "nvram_mig_p63.rs"]
mod nvram_mig_p63;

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
