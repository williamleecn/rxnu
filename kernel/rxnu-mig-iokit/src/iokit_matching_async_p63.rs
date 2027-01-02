#![forbid(unsafe_code)]

//! `IokitMigServer` Iterator (`2802`/`2803`), Service Matching (`2804`/`2857`/`2881`),
//! Service Close (`2816`), Async Method (`2866`), & Binary Properties (`2878`) Handlers.

use super::*;

impl IokitMigServer {
    pub(crate) fn srv_2802_iterator_next(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let port = task.ipc.read().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoIterator(ref k_it) = *port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let iter = k_it
            .as_any()
            .downcast_ref::<RegistryIterator>()
            .ok_or(KernReturn::InvalidRight)?;

        let next_name = match iter.next() {
            Some(entry) => task.ipc.lock().insert_send_right(entry.into_service_port())?,
            None => PortName::NULL,
        };
        Ok(Self::encode_single_port_complex_reply(req_hdr, next_name, None))
    }

    pub(crate) fn srv_2803_iterator_reset(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let port = task.ipc.read().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoIterator(ref k_it) = *port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let iter = k_it
            .as_any()
            .downcast_ref::<RegistryIterator>()
            .ok_or(KernReturn::InvalidRight)?;
        iter.reset();
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    pub(crate) fn srv_2804_matching_xml(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let _str_off = r.read_u32()?;
        let str_len = r.read_u32()? as usize;
        let xml_bytes = r.read_bytes(str_len)?;
        let dict = decode_auto(xml_bytes).map_err(|_| KernReturn::IoBadArgument)?;
        let iter = self.registry.find_matching_services(&dict);
        // Match real XNU `IOService::getMatchingServices` + macOS `MouseExtension` expectation:
        // when zero services match, return `MACH_PORT_NULL` (`0`) with `KERN_SUCCESS`.
        let iter_name = if iter.is_empty() {
            PortName::NULL
        } else {
            task.ipc.lock().insert_send_right(iter.into_iterator_port())?
        };
        Ok(Self::encode_single_port_complex_reply(req_hdr, iter_name, None))
    }

    pub(crate) fn srv_2881_matching_bin(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let byte_len = r.read_u32()? as usize;
        if byte_len > IO_STRUCT_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let bin_bytes = r.read_bytes(byte_len)?;
        let dict = decode_auto(bin_bytes).map_err(|_| KernReturn::IoBadArgument)?;
        let iter = self.registry.find_matching_services(&dict);
        // Match real XNU `IOService::getMatchingServices` + macOS `MouseExtension` expectation:
        // when zero services match, return `MACH_PORT_NULL` (`0`) with `KERN_SUCCESS`.
        let iter_name = if iter.is_empty() {
            PortName::NULL
        } else {
            task.ipc.lock().insert_send_right(iter.into_iterator_port())?
        };
        Ok(Self::encode_single_port_complex_reply(req_hdr, iter_name, None))
    }

    pub(crate) fn srv_2857_matching_ool(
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
        if desc_count != 1 {
            return Err(KernReturn::MigTypeError);
        }
        let ool = MachOolDescriptor64Wire::decode(r.read_bytes(MachOolDescriptor64Wire::SIZE)?)?;
        let data = task.vm.lock().acquire_ool_input(ool.address, ool.size as usize)?;
        let dict = decode_auto(&data).map_err(|_| KernReturn::IoBadArgument)?;
        let iter = self.registry.find_matching_services(&dict);
        let iter_name = if iter.is_empty() {
            PortName::NULL
        } else {
            task.ipc.lock().insert_send_right(iter.into_iterator_port())?
        };
        Ok(Self::encode_single_port_complex_reply(
            req_hdr,
            iter_name,
            Some(KernReturn::Success),
        ))
    }

    pub(crate) fn srv_2816_service_close(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let uc_opt = task
            .ipc
            .read()
            .lookup_send(req_hdr.msgh_remote_port)
            .ok()
            .and_then(|port| match *port.kobject() {
                KernelObject::IoUserClient(ref k_uc) => k_uc
                    .as_any()
                    .downcast_ref::<UserClientKObject>()
                    .map(|u| Arc::clone(u.client())),
                _ => None,
            });
        if let Some(uc) = uc_opt {
            uc.on_client_close();
        }
        task.ipc.lock().deallocate_port(req_hdr.msgh_remote_port)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    pub(crate) fn srv_2866_connect_async_method(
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
        if desc_count != 1 {
            return Err(KernReturn::MigTypeError);
        }
        let wake_desc = MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        let wake_port = wake_desc.name;

        r.skip_ndr()?;
        let ref_cnt = r.read_u32()? as usize;
        if ref_cnt > 8 {
            return Err(KernReturn::IoBadArgument);
        }
        let mut async_ref = [0u64; 8];
        for slot in async_ref.iter_mut().take(ref_cnt) {
            *slot = r.read_u64()?;
        }
        let selector = r.read_u32()?;

        let scalar_in_cnt = r.read_u32()? as usize;
        if scalar_in_cnt > IO_SCALAR_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let mut scalars_in = Vec::with_capacity(scalar_in_cnt);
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

        let struct_in_arc = if ool_input_addr != 0 && ool_input_size > 0 {
            if inband_in_len != 0 {
                return Err(KernReturn::IoBadArgument);
            }
            task.vm.lock().acquire_ool_input(ool_input_addr, ool_input_size)?
        } else {
            Arc::new(inband_in_slice.to_vec())
        };

        let (conn_port, wake_port_obj) = {
            let ipc = task.ipc.read();
            let cp = ipc.lookup_send(req_hdr.msgh_remote_port)?;
            let wp = ipc.lookup_receive_or_send(wake_port)?;
            (cp, wp)
        };
        let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let uc = Arc::clone(
            k_uc.as_any()
                .downcast_ref::<UserClientKObject>()
                .ok_or(KernReturn::InvalidRight)?
                .client(),
        );

        let _ = validate_method_inputs(
            uc.as_ref(),
            selector,
            scalars_in.len(),
            struct_in_arc.len(),
            true,
        )?;

        let owned_args = OwnedMethodArgs {
            scalars_in,
            struct_in: struct_in_arc,
            wake_port,
            async_ref,
        };

        self.executor.spawn(async move {
            let res = uc.call_async(selector, owned_args).await;
            let (kr, out_scalars) = match res {
                Ok(ar) => (KernReturn::Success, ar.scalars_out),
                Err(e) => (e, Vec::new()),
            };
            let notify_payload =
                encode_io_async_completion_payload(&async_ref, kr, &out_scalars);
            let _ = wake_port_obj.enqueue_message(MachMessage {
                msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
                msgh_id: K_OS_NOTIFICATION_MESSAGE_ID,
                remote_port: wake_port,
                local_port: PortName::NULL,
                payload: notify_payload,
            });
        });

        let mut out = Vec::with_capacity(52);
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
        out.extend_from_slice(&0u32.to_le_bytes()); // inband_outputCnt = 0
        out.extend_from_slice(&0u32.to_le_bytes()); // scalar_outputCnt = 0
        out.extend_from_slice(&0u64.to_le_bytes()); // ool_output_size = 0
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `2815`: `io_connect_map_shared_memory(connection, memory_type, into_task, inout address, inout size, flags, property_name, out inband_output)`.
    pub(crate) fn srv_2815_map_shared_memory(
        &self,
        task: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut rep = self.srv_2863_map_memory_into_task(task, req_hdr, body)?;
        // Append trailing `inband_outputCnt = 0u32` per `device.defs` `io_connect_map_shared_memory`.
        rep.extend_from_slice(&0u32.to_le_bytes());
        finalize_mach_msg_size(&mut rep);
        Ok(rep)
    }

    pub(crate) fn srv_2878_get_properties_bin(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let port = task.ipc.read().lookup_send(req_hdr.msgh_remote_port)?;
        let props_bin = match *port.kobject() {
            KernelObject::IoService(ref k_svc) => {
                let entry = k_svc
                    .as_any()
                    .downcast_ref::<RegistryEntry>()
                    .ok_or(KernReturn::InvalidRight)?;
                entry.serialize_properties_binary()?
            }
            KernelObject::IoUserClient(ref k_uc) => {
                let uc_kobj = k_uc
                    .as_any()
                    .downcast_ref::<UserClientKObject>()
                    .ok_or(KernReturn::InvalidRight)?;
                let entry = uc_kobj.service_entry().ok_or(KernReturn::InvalidRight)?;
                entry.serialize_properties_binary()?
            }
            _ => return Err(KernReturn::InvalidRight),
        };
        let len = props_bin.len() as u32;
        let ool_va = task.vm.lock().map_ool_readonly(Arc::new(props_bin))?;
        Ok(registry_mig::encode_apple_ool_only_reply(req_hdr, ool_va, len))
    }
}
