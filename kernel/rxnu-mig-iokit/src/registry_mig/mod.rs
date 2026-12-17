#![forbid(unsafe_code)]

//! Stage M38 (`v6.3.0`) .. Wave 13 (`Phase XLIX`) — Complete `IORegistry` & `IODeviceTree`
//! Mach MIG (`2800..2890`) Server Routines (`xnu/osfmk/device/device.defs` & `xnu/iokit/Kernel/IOUserClient.cpp`),
//! powering unmodified Apple `/usr/sbin/ioreg`, `/usr/sbin/diskutil`, `diskarbitrationd`, `/usr/sbin/nvram`,
//! `Startup Security Utility.app`, `Time Machine System Restore.app`, `securityd`, `CoreDisplay`, & `IOSurface`.


mod wire_path;

pub(crate) use self::wire_path::encode_apple_ool_only_reply;
use self::wire_path::*;
use super::*;
use alloc::format;
use alloc::string::String;
use rxnu_osserialize::{encode_binary, OsValue};

impl IokitMigServer {
    pub(crate) fn try_handle_registry_mig(
        &self,
        task: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Option<Result<Vec<u8>, KernReturn>> {
        let res = match req_hdr.msgh_id {
            // `2800`: `io_object_get_class`
            2800 => (|| {
                let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
                let cls = match *port.kobject() {
                    KernelObject::IoService(ref k_svc) => k_svc
                        .as_any()
                        .downcast_ref::<RegistryEntry>()
                        .map(|e| String::from(e.class_name()))
                        .unwrap_or_else(|| String::from("IOService")),
                    KernelObject::IoIterator(_) => String::from("IOIterator"),
                    KernelObject::IoUserClient(ref u) => String::from(u.type_name()),
                    _ => String::from("OSObject"),
                };
                Ok(encode_mig_cstring_reply(req_hdr, &cls, 128))
            })(),

            // `2801`: `io_object_conforms_to`
            2801 => (|| {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let want = read_mig_cstring(&mut r, 128)?;
                let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
                let ok = match *port.kobject() {
                    KernelObject::IoService(ref k_svc) => k_svc
                        .as_any()
                        .downcast_ref::<RegistryEntry>()
                        .map(|e| e.conforms_to(&want))
                        .unwrap_or(false),
                    KernelObject::IoUserClient(ref k_uc) => {
                        let cls = k_uc.type_name();
                        cls == want
                            || matches!(
                                want.as_str(),
                                "IOUserClient" | "IOService" | "IORegistryEntry" | "OSObject"
                            )
                            || rio_kit::builtin_superclasses(cls).contains(&want.as_str())
                    }
                    KernelObject::IoIterator(_) => {
                        matches!(want.as_str(), "IOIterator" | "IORegistryIterator" | "OSObject")
                    }
                    _ => want == "OSObject",
                };
                Ok(encode_mig_u32_reply(req_hdr, u32::from(ok)))
            })(),

            // `2805`: `io_registry_entry_get_property` (XML OOL)
            2805 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let prop_name = read_mig_cstring(&mut r, 128)?;
                let val = lookup_single_property(&entry, &prop_name, false, false)
                    .ok_or(KernReturn::IoNotFound)?;
                let mut xml = encode_xml(&val).into_bytes();
                xml.push(0);
                let len = xml.len() as u32;
                let ool_va = task.vm.lock().map_ool_readonly(Arc::new(xml))?;
                Ok(encode_apple_ool_only_reply(req_hdr, ool_va, len))
            })(),

            // `2806`: `io_registry_create_iterator(main_port, plane, options)`
            2806 => (|| {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let _plane = read_mig_cstring(&mut r, 128)?;
                let options = r.read_u32()?;
                let recursive = (options & K_IO_REGISTRY_ITERATE_RECURSIVELY) != 0;
                let iter = RegistryIterator::new_tree(self.registry.root().children(), recursive);
                let name = task.ipc.lock().insert_send_right(iter.into_iterator_port())?;
                Ok(Self::encode_single_port_complex_reply(req_hdr, name, None))
            })(),

            // `2807`: `io_registry_iterator_enter_entry`
            2807 => (|| {
                let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
                let KernelObject::IoIterator(ref k_it) = *port.kobject() else {
                    return Err(KernReturn::InvalidRight);
                };
                let iter = k_it
                    .as_any()
                    .downcast_ref::<RegistryIterator>()
                    .ok_or(KernReturn::InvalidRight)?;
                iter.enter_entry();
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            })(),

            // `2808`: `io_registry_iterator_exit_entry`
            2808 => (|| {
                let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
                let KernelObject::IoIterator(ref k_it) = *port.kobject() else {
                    return Err(KernReturn::InvalidRight);
                };
                let iter = k_it
                    .as_any()
                    .downcast_ref::<RegistryIterator>()
                    .ok_or(KernReturn::InvalidRight)?;
                let kr = if iter.exit_entry() {
                    KernReturn::Success
                } else {
                    KernReturn::Failure
                };
                Ok(encode_mig_error_reply(req_hdr, kr))
            })(),

            // `2809`: `io_registry_entry_from_path` & `2886`: `io_registry_entry_from_path_ool`
            2809 | 2886 => (|| {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let path_str = if req_hdr.msgh_id == 2886 && req_hdr.is_complex() {
                    let _cnt = r.read_u32()?;
                    let ool = MachOolDescriptor64Wire::decode(
                        r.read_bytes(MachOolDescriptor64Wire::SIZE)?,
                    )?;
                    r.skip_ndr()?;
                    let inb = read_mig_cstring(&mut r, 4096)?;
                    if !inb.is_empty() || ool.address == 0 || ool.size == 0 {
                        inb
                    } else {
                        let raw = task.vm.lock().acquire_ool_input(ool.address, ool.size as usize)?;
                        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                        String::from_utf8_lossy(&raw[..end]).into_owned()
                    }
                } else {
                    read_mig_or_inline_path_512(body)?
                };
                let port_name = match resolve_entry_for_2809(&self.registry, &path_str) {
                    Some(ent) => task.ipc.lock().insert_send_right(ent.into_service_port())?,
                    None => PortName::NULL,
                };
                let trail = if req_hdr.msgh_id == 2886 {
                    Some(KernReturn::Success)
                } else {
                    None
                };
                Ok(Self::encode_single_port_complex_reply(req_hdr, port_name, trail))
            })(),

            // `2810`: `io_registry_entry_get_name` & `2843`: `io_registry_entry_get_name_in_plane`
            2810 | 2843 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let base_name = entry
                    .name()
                    .split_once('@')
                    .map(|(n, _)| n)
                    .unwrap_or_else(|| entry.name());
                Ok(encode_mig_cstring_reply(req_hdr, base_name, 128))
            })(),

            // `2811`: `io_registry_entry_get_properties` (XML OOL)
            2811 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let mut xml =
                    encode_xml(&entry.snapshot_user_properties().into_os_value()).into_bytes();
                xml.push(0);
                let len = xml.len() as u32;
                let ool_va = task.vm.lock().map_ool_readonly(Arc::new(xml))?;
                Ok(encode_apple_ool_only_reply(req_hdr, ool_va, len))
            })(),

            // `2812`: `io_registry_entry_get_property_bytes`
            2812 => self.srv_2812_get_property_bytes(task, req_hdr, body),
            // `2821`: `io_connect_set_properties`
            2821 => self.srv_2821_connect_set_properties(task, req_hdr, body),
            // `2828`: `io_registry_entry_set_properties` (`IORegistryEntrySetCFProperties` / `IODTNVRAM`)
            2828 => self.srv_2828_registry_entry_set_properties(task, req_hdr, body),

            // `2813`: `io_registry_entry_get_child_iterator`
            2813 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let iter = RegistryIterator::new(entry.children());
                let name = task.ipc.lock().insert_send_right(iter.into_iterator_port())?;
                Ok(Self::encode_single_port_complex_reply(req_hdr, name, None))
            })(),

            // `2814`: `io_registry_entry_get_parent_iterator`
            2814 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let parents: Vec<Arc<RegistryEntry>> = entry.parent().into_iter().collect();
                let iter = RegistryIterator::new(parents);
                let name = task.ipc.lock().insert_send_right(iter.into_iterator_port())?;
                Ok(Self::encode_single_port_complex_reply(req_hdr, name, None))
            })(),

            // `2826`: `io_registry_entry_get_path` & `2885`: `io_registry_entry_get_path_ool`
            2826 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let plane = if r.skip_ndr().is_ok() {
                    read_mig_cstring(&mut r, 128).unwrap_or_default()
                } else {
                    String::new()
                };
                let p = build_registry_path(&entry, &plane);
                Ok(encode_mig_cstring_reply(req_hdr, &p, 512))
            })(),
            2885 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let plane = if r.skip_ndr().is_ok() {
                    read_mig_cstring(&mut r, 128).unwrap_or_default()
                } else {
                    String::new()
                };
                let p = build_registry_path(&entry, &plane);
                let bytes = p.as_bytes();
                let take = bytes.len().min(4095);
                let wire_cnt = (take + 1) as u32;
                let mut out = Vec::with_capacity(72 + take);
                MachMsgHeaderWire {
                    msgh_bits: MACH_MSGH_BITS_COMPLEX
                        | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
                    msgh_size: 0,
                    msgh_remote_port: req_hdr.msgh_local_port,
                    msgh_local_port: PortName::NULL,
                    msgh_voucher_port: 0,
                    msgh_id: req_hdr.msgh_id.wrapping_add(100),
                }
                .encode(&mut out);
                out.extend_from_slice(&1u32.to_le_bytes());
                MachOolDescriptor64Wire {
                    address: 0,
                    deallocate: false,
                    copy_options: MACH_MSG_VIRTUAL_COPY,
                    size: 0,
                }
                .encode(&mut out);
                out.extend_from_slice(&NDR_RECORD_X86_64);
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&wire_cnt.to_le_bytes());
                out.extend_from_slice(&bytes[..take]);
                out.push(0);
                while (out.len() & 3) != 0 {
                    out.push(0);
                }
                out.extend_from_slice(&0u32.to_le_bytes()); // path_oolCnt = 0
                finalize_mach_msg_size(&mut out);
                Ok(out)
            })(),

            // `2827`: `io_registry_get_root_entry`
            2827 => (|| {
                let root_port = self.registry.root().into_service_port();
                let name = task.ipc.lock().insert_send_right(root_port)?;
                Ok(Self::encode_single_port_complex_reply(req_hdr, name, None))
            })(),

            // `2829`: `io_registry_entry_in_plane`, `2830`: `io_object_get_retain_count`, `2834`: `io_iterator_is_valid`
            2829 | 2834 => Ok(encode_mig_u32_reply(req_hdr, 1)),
            2830 => Ok(encode_mig_u32_reply(req_hdr, 2)),
            // `2831`: `io_service_get_busy_state`
            2831 => Ok(encode_mig_u32_reply(req_hdr, 0)),
            // `2832` / `2890`: `io_service_wait_quiet`
            2832 | 2890 => Ok(encode_mig_error_reply(req_hdr, KernReturn::Success)),

            // `2833`: `io_registry_entry_create_iterator(entry, plane, options)`
            2833 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let _plane = read_mig_cstring(&mut r, 128)?;
                let options = r.read_u32()?;
                let items = if (options & K_IO_REGISTRY_ITERATE_PARENTS) != 0 {
                    let mut anc = Vec::new();
                    let mut cur = entry.parent();
                    while let Some(p) = cur {
                        let next_p = p.parent();
                        anc.push(p);
                        if (options & K_IO_REGISTRY_ITERATE_RECURSIVELY) == 0 {
                            break;
                        }
                        cur = next_p;
                    }
                    anc
                } else {
                    entry.children()
                };
                let recursive = (options & K_IO_REGISTRY_ITERATE_RECURSIVELY) != 0
                    && (options & K_IO_REGISTRY_ITERATE_PARENTS) == 0;
                let iter = RegistryIterator::new_tree(items, recursive);
                let name = task.ipc.lock().insert_send_right(iter.into_iterator_port())?;
                Ok(Self::encode_single_port_complex_reply(req_hdr, name, None))
            })(),

            // `2836` / `2847`: `io_catalog_send_data` & `2838` / `2852`: `io_catalog_get_data`
            zone_memory_mig::MIG_IO_CATALOG_SEND_DATA
            | zone_memory_mig::MIG_IO_CATALOG_SEND_DATA_LEGACY => {
                self.srv_io_catalog_send_data(task, req_hdr, body)
            }
            zone_memory_mig::MIG_IO_CATALOG_GET_DATA
            | zone_memory_mig::MIG_IO_CATALOG_GET_DATA_LEGACY => {
                self.srv_io_catalog_get_data(task, req_hdr)
            }

            // `2854`: `io_registry_entry_get_location_in_plane`
            2854 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                if let Some((_, loc)) = entry.name().split_once('@') {
                    Ok(encode_mig_cstring_reply(req_hdr, loc, 128))
                } else {
                    let props = entry.snapshot_properties();
                    if let Some(loc_v) = props.get("IOLocation") {
                        Ok(encode_mig_cstring_reply(
                            req_hdr,
                            loc_v.as_str().unwrap_or(""),
                            128,
                        ))
                    } else if let Some(OsValue::Number { value, .. }) = props.get("Partition ID") {
                        let loc_s = format!("{}", value);
                        Ok(encode_mig_cstring_reply(req_hdr, &loc_s, 128))
                    } else {
                        Err(KernReturn::IoNotFound)
                    }
                }
            })(),

            // `2855`: `io_registry_entry_get_property_recursively` (XML OOL)
            // `2879`: `io_registry_entry_get_property_bin` (Binary OOL)
            2855 | 2879 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let plane = read_mig_cstring(&mut r, 128)?;
                let prop_name = read_mig_cstring(&mut r, 128)?;
                let options = r.read_u32()?;
                let rec = (options & K_IO_REGISTRY_ITERATE_RECURSIVELY) != 0 && !plane.is_empty();
                let par = (options & K_IO_REGISTRY_ITERATE_PARENTS) != 0;
                let val = lookup_single_property(&entry, &prop_name, rec, par)
                    .ok_or(KernReturn::IoNotFound)?;
                let payload = if req_hdr.msgh_id == 2879 {
                    encode_binary(&val).map_err(|_| KernReturn::Failure)?
                } else {
                    let mut x = encode_xml(&val).into_bytes();
                    x.push(0);
                    x
                };
                let len = payload.len() as u32;
                let ool_va = task.vm.lock().map_ool_readonly(Arc::new(payload))?;
                Ok(encode_apple_ool_only_reply(req_hdr, ool_va, len))
            })(),

            // `2856`: `io_service_get_state(out state: u64, out busy_state: u62, out accum_busy: u64)`
            2856 => {
                let mut out = Vec::with_capacity(64);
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
                out.extend_from_slice(&6u64.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u64.to_le_bytes());
                finalize_mach_msg_size(&mut out);
                Ok(out)
            }

            // `2860`: `io_object_get_superclass`, `2861`: `io_object_get_bundle_identifier`
            2860 => (|| {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let cls = if r.skip_ndr().is_ok() {
                    read_mig_cstring(&mut r, 128).unwrap_or_default()
                } else {
                    String::new()
                };
                let direct_sup = lookup_registry_entry(task, req_hdr.msgh_remote_port)
                    .ok()
                    .and_then(|entry| {
                        if cls.is_empty() || entry.class_name() == cls {
                            Some(entry.superclass_name())
                        } else {
                            None
                        }
                    });
                let sup = if let Some(s) = direct_sup {
                    s
                } else if !cls.is_empty() {
                    find_superclass_in_registry(self.registry.root(), &cls)
                        .unwrap_or_else(|| rio_kit::builtin_superclass_name(&cls))
                } else {
                    "IOService"
                };
                Ok(encode_mig_cstring_reply(req_hdr, sup, 128))
            })(),
            2861 => {
                let bid = self.resolve_2861_bundle_identifier(task, req_hdr, body);
                Ok(encode_mig_cstring_reply(req_hdr, &bid, 128))
            }

            // `2868`: `io_service_add_notification_64` (inband XML), `2870`: OOL, `2884`: binary inband
            2868 | 2870 | 2884 => (|| {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let mut is_ool_2870 = false;
                let mut ool_desc_opt = None;
                if req_hdr.is_complex() {
                    let dcnt = r.read_u32()?;
                    let mut pos = MachMsgHeaderWire::SIZE + 4;
                    for _ in 0..dcnt {
                        if pos + 12 > body.len() {
                            return Err(KernReturn::MigTypeError);
                        }
                        let dtype = body[pos + 11];
                        if dtype == 1 {
                            is_ool_2870 = true;
                            ool_desc_opt =
                                Some(MachOolDescriptor64Wire::decode(&body[pos..pos + 16])?);
                            pos += 16;
                        } else {
                            pos += 12;
                        }
                    }
                    r = WireReader::new(body, pos);
                }
                r.skip_ndr()?;
                let notif_type = read_mig_cstring(&mut r, 128)?;
                let dict_opt = if req_hdr.msgh_id == 2884 {
                    let blen = r.read_u32()? as usize;
                    if blen > IO_STRUCT_INBAND_MAX {
                        return Err(KernReturn::IoBadArgument);
                    }
                    let raw = r.read_bytes(blen)?;
                    decode_auto(raw).ok()
                } else if is_ool_2870 {
                    if let Some(ool) = ool_desc_opt {
                        let raw = task
                            .vm
                            .lock()
                            .acquire_ool_input(ool.address, ool.size as usize)?;
                        decode_auto(&raw).ok()
                    } else {
                        None
                    }
                } else {
                    let s = read_mig_cstring(&mut r, 4096)?;
                    decode_auto(s.as_bytes()).ok()
                };
                let iter = if notif_type.contains("Terminate") {
                    RegistryIterator::new(Vec::new())
                } else if let Some(ref dict) = dict_opt {
                    self.registry.find_matching_services(dict)
                } else {
                    RegistryIterator::new(Vec::new())
                };
                let pn = task.ipc.lock().insert_send_right(iter.into_iterator_port())?;
                let trail = if req_hdr.msgh_id == 2870 {
                    Some(KernReturn::Success)
                } else {
                    None
                };
                Ok(Self::encode_single_port_complex_reply(req_hdr, pn, trail))
            })(),

            // `2822` / `2869`: `io_service_add_interest_notification` / `io_service_add_interest_notification_64`
            // (`_IORegisterForSystemPower` `"IOAppPowerStateInterest"` -> complex reply `2969` with non-null `io_object_t`)
            2822 | 2869 => (|| {
                if req_hdr.msgh_remote_port.raw() != 0 {
                    let _ = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
                }
                if req_hdr.is_complex() {
                    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                    let dc = r.read_u32()?;
                    if dc < 1 {
                        return Err(KernReturn::MigTypeError);
                    }
                    let _wake_pd =
                        MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
                }
                let notif_obj = RegistryIterator::new(Vec::new());
                let pn = task.ipc.lock().insert_send_right(notif_obj.into_iterator_port())?;
                Ok(Self::encode_single_port_complex_reply(req_hdr, pn, None))
            })(),

            // `2882`: `io_service_match_property_table_bin(service, matching, out matches)`
            2882 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let blen = r.read_u32()? as usize;
                if blen > IO_STRUCT_INBAND_MAX {
                    return Err(KernReturn::IoBadArgument);
                }
                let raw = r.read_bytes(blen)?;
                let dict = decode_auto(raw).map_err(|_| KernReturn::IoBadArgument)?;
                let mut matched = false;
                let it = self.registry.find_matching_services(&dict);
                while let Some(cand) = it.next() {
                    if cand.entry_id() == entry.entry_id() {
                        matched = true;
                        break;
                    }
                }
                Ok(encode_mig_u32_reply(req_hdr, u32::from(matched)))
            })(),

            // `2887`: `io_device_tree_entry_exists_with_name`
            2887 => (|| {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let exists = if r.skip_ndr().is_ok() {
                    if let Ok(nm) = read_mig_cstring(&mut r, 128) {
                        crate::nvram_mig::resolve_devicetree_or_registry_path(&self.registry, &nm, true)
                            .is_some()
                    } else {
                        false
                    }
                } else {
                    false
                };
                Ok(encode_mig_u32_reply(req_hdr, u32::from(exists)))
            })(),

            // `2873`: `io_service_get_matching_service` (XML), `2880`: `io_service_get_matching_service_bin`
            2873 | 2880 => (|| {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let raw_match = if req_hdr.msgh_id == 2880 {
                    let blen = r.read_u32()? as usize;
                    if blen > IO_STRUCT_INBAND_MAX {
                        return Err(KernReturn::IoBadArgument);
                    }
                    r.read_bytes(blen)?
                } else {
                    let _off = r.read_u32()?;
                    let slen = r.read_u32()? as usize;
                    r.read_bytes(slen)?
                };
                let dict = decode_auto(raw_match).map_err(|_| KernReturn::IoBadArgument)?;
                let iter = self.registry.find_matching_services(&dict);
                let svc_name = match iter.next() {
                    Some(entry) => task.ipc.lock().insert_send_right(entry.into_service_port())?,
                    None => PortName::NULL,
                };
                Ok(Self::encode_single_port_complex_reply(req_hdr, svc_name, None))
            })(),

            // `2877`: `io_server_version` -> enables `kIOCFSerializeToBinary` in `IOKit.framework`!
            2877 => Ok(encode_mig_u64_reply(req_hdr, IOKIT_SERVER_VERSION_VAL)),

            // `2888`: `io_registry_entry_get_properties_bin_buf(entry, buf, inout bufsize)`
            2888 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let buf_va = r.read_u64()?;
                let in_bufsize = r.read_u64()? as usize;
                let props_bin = entry.serialize_properties_binary()?;
                let len = props_bin.len();
                if buf_va != 0 && len <= in_bufsize {
                    task.vm.lock().write_user_bytes(buf_va, &props_bin)?;
                    Ok(encode_apple_bin_buf_reply(req_hdr, len as u64, 0, 0))
                } else {
                    let ool_va = task.vm.lock().map_ool_readonly(Arc::new(props_bin))?;
                    Ok(encode_apple_bin_buf_reply(req_hdr, 0, ool_va, len as u32))
                }
            })(),

            // `2889`: `io_registry_entry_get_property_bin_buf(entry, plane, prop_name, options, buf, inout bufsize)`
            2889 => (|| {
                let entry = lookup_registry_entry(task, req_hdr.msgh_remote_port)?;
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let plane = read_mig_cstring(&mut r, 128)?;
                let prop_name = read_mig_cstring(&mut r, 128)?;
                let options = r.read_u32()?;
                let buf_va = r.read_u64()?;
                let in_bufsize = r.read_u64()? as usize;
                let rec = (options & K_IO_REGISTRY_ITERATE_RECURSIVELY) != 0 && !plane.is_empty();
                let par = (options & K_IO_REGISTRY_ITERATE_PARENTS) != 0;
                let val = lookup_single_property(&entry, &prop_name, rec, par)
                    .ok_or(KernReturn::IoNotFound)?;
                let bin = encode_binary(&val).map_err(|_| KernReturn::Failure)?;
                let len = bin.len();
                if buf_va != 0 && len <= in_bufsize {
                    task.vm.lock().write_user_bytes(buf_va, &bin)?;
                    Ok(encode_apple_bin_buf_reply(req_hdr, len as u64, 0, 0))
                } else {
                    let ool_va = task.vm.lock().map_ool_readonly(Arc::new(bin))?;
                    Ok(encode_apple_bin_buf_reply(req_hdr, 0, ool_va, len as u32))
                }
            })(),

            _ => return None,
        };
        Some(res)
    }
}
