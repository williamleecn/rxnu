#![forbid(unsafe_code)]

//! `IORegistry` & `IOService` State, Superclass/Bundle Introspection, Service/Interest
//! Notifications, Matching, and Binary Property Buffer (`2822`, `2856..=2889`) MIG Handlers.

use super::wire_path::*;
use super::*;
use alloc::string::String;
use rxnu_osserialize::encode_binary;

impl IokitMigServer {
    pub(super) fn try_handle_registry_mig_ext(
        &self,
        task: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Option<Result<Vec<u8>, KernReturn>> {
        let res = match req_hdr.msgh_id {
            // `2856`: `io_service_get_state(out state: u64, out busy_state: u32, out accum_busy: u64)`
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

            // `2868`: `io_service_add_notification_64` (inband XML), `2870`: OOL, `2883`/`2884`: binary inband
            2868 | 2870 | 2883 | 2884 => (|| {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let mut is_ool_2870 = false;
                let mut ool_desc_opt = None;
                let mut wake_port_name = PortName::NULL;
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
                            if dtype == 0 && wake_port_name == PortName::NULL {
                                if let Ok(pd) = MachPortDescriptorWire::decode(&body[pos..pos + 12]) {
                                    wake_port_name = pd.name;
                                }
                            }
                            pos += 12;
                        }
                    }
                    r = WireReader::new(body, pos);
                }
                r.skip_ndr()?;
                let notif_type = read_mig_cstring(&mut r, 128)?;
                let dict_opt = if req_hdr.msgh_id == 2883 || req_hdr.msgh_id == 2884 {
                    let blen = r.read_u32()? as usize;
                    if blen > IO_STRUCT_INBAND_MAX {
                        return Err(KernReturn::IoBadArgument);
                    }
                    let raw = r.read_bytes(blen)?;
                    r.align4();
                    decode_auto(raw).ok()
                } else if is_ool_2870 {
                    if let Some(ool) = ool_desc_opt {
                        // Skip inline `matchingCnt: u32` if present before `referenceCnt`.
                        if r.remaining() >= 4 {
                            let _ool_cnt = r.read_u32()?;
                        }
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

                // Parse trailing `io_async_ref64_t` (`referenceCnt: u32` + `reference[..referenceCnt]`).
                let mut reference64 = [0u64; 8];
                if r.remaining() >= 4 {
                    if let Ok(ref_cnt_raw) = r.read_u32() {
                        let ref_cnt = (ref_cnt_raw as usize).min(8);
                        for slot in reference64.iter_mut().take(ref_cnt) {
                            if r.remaining() >= 8 {
                                if let Ok(v) = r.read_u64() {
                                    *slot = v;
                                }
                            }
                        }
                    }
                }

                let initial_matches = if notif_type.contains("Terminate") {
                    Vec::new()
                } else if let Some(ref dict) = dict_opt {
                    let existing = self.registry.find_matching_services(dict);
                    let mut items = Vec::new();
                    while let Some(e) = existing.next() {
                        items.push(e);
                    }
                    items
                } else {
                    Vec::new()
                };
                let iter = RegistryIterator::new_notification(initial_matches);
                let iter_port = Arc::clone(&iter).into_iterator_port();
                let pn = task
                    .ipc
                    .lock()
                    .insert_send_right(Arc::clone(&iter_port))?;
                if wake_port_name != PortName::NULL {
                    if let (Ok(wake_port), Some(dict)) = (
                        task.ipc.lock().lookup_receive_or_send(wake_port_name),
                        dict_opt,
                    ) {
                        self.registry.register_matching_notification(
                            &notif_type,
                            dict,
                            wake_port,
                            iter_port,
                            pn,
                            reference64,
                            iter,
                        );
                    }
                }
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
