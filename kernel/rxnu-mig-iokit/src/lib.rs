#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-mig-iokit` — 100% `#![forbid(unsafe_code)]` binary MIG `2800` (`iokit` KernelServer)
//! router, wire-packet decoder/encoder, OOL zero-copy dispatcher, and `wake_port` async notifier.
//!
//! Routine IDs verified via `gcc -E -D__LP64__=1 -DIOKIT=1 -DKERNEL_SERVER=1` on `xnu/osfmk/device/device.defs`:
//! - `2802`: `io_iterator_next`
//! - `2803`: `io_iterator_reset`
//! - `2804`: `io_service_get_matching_services`
//! - `2816`: `io_service_close`
//! - `2857`: `io_service_get_matching_services_ool`
//! - `2862`: `io_service_open_extended`
//! - `2863`: `io_connect_map_memory_into_task`
//! - `2864`: `io_connect_unmap_memory_from_task`
//! - `2865`: `io_connect_method`
//! - `2866`: `io_connect_async_method`
//! - `2867`: `io_connect_set_notification_port_64`
//! - `2871`: `io_registry_entry_get_registry_entry_id`
//! - `2872`: `io_connect_method_var_output`
//! - `2878`: `io_registry_entry_get_properties_bin`
//! - `2881`: `io_service_get_matching_services_bin`

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use rio_kit::{
    dispatch_sync_checked, validate_method_inputs, IoRegistry, MethodArgs, OwnedMethodArgs,
    RegistryEntry, RegistryIterator, TaskCredentials, UserClientKObject,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    encode_io_async_completion_payload, encode_mig_error_reply, finalize_mach_msg_size,
    mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire, MachPortDescriptorWire,
    K_OS_NOTIFICATION_MESSAGE_ID, MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND_ONCE,
    MACH_MSG_VIRTUAL_COPY, NDR_RECORD_X86_64,
};
use rxnu_mach::{BootstrapSpace, IpcPort, KernReturn, KernelObject, MachMessage, PortName, TASK_BOOTSTRAP_PORT, TASK_HOST_PORT, TASK_KERNEL_PORT};
use rxnu_osserialize::decode_auto;

pub const MIG_IOKIT_ITERATOR_NEXT: i32 = 2802;
pub const MIG_IOKIT_ITERATOR_RESET: i32 = 2803;
pub const MIG_IOKIT_GET_MATCHING_SERVICES: i32 = 2804;
pub const MIG_IOKIT_SERVICE_CLOSE: i32 = 2816;
pub const MIG_IOKIT_GET_MATCHING_SERVICES_OOL: i32 = 2857;
pub const MIG_IOKIT_SERVICE_OPEN_EXTENDED: i32 = 2862;
pub const MIG_IOKIT_CONNECT_MAP_MEMORY_INTO_TASK: i32 = 2863;
pub const MIG_IOKIT_CONNECT_UNMAP_MEMORY_FROM_TASK: i32 = 2864;
pub const MIG_IOKIT_CONNECT_METHOD: i32 = 2865;
pub const MIG_IOKIT_CONNECT_ASYNC_METHOD: i32 = 2866;
pub const MIG_IOKIT_CONNECT_SET_NOTIFICATION_PORT_64: i32 = 2867;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_ID: i32 = 2871;
pub const MIG_IOKIT_CONNECT_METHOD_VAR_OUTPUT: i32 = 2872;
pub const MIG_IOKIT_REGISTRY_ENTRY_GET_PROPERTIES_BIN: i32 = 2878;
pub const MIG_IOKIT_GET_MATCHING_SERVICES_BIN: i32 = 2881;
pub const MIG_TASK_GET_SPECIAL_PORT: i32 = 3409;
pub const MIG_BOOTSTRAP_REGISTER: i32 = 404;
pub const MIG_BOOTSTRAP_LOOK_UP: i32 = 405;

pub const IO_STRUCT_INBAND_MAX: usize = 4096;
pub const IO_SCALAR_INBAND_MAX: usize = 16;

/// Stateless wire reader over a MIG request body.
struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8], start: usize) -> Self {
        Self { buf, pos: start }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], KernReturn> {
        let s = self
            .buf
            .get(self.pos..self.pos.saturating_add(n))
            .ok_or(KernReturn::MigBadArguments)?;
        self.pos += n;
        Ok(s)
    }

    fn align4(&mut self) {
        self.pos = (self.pos + 3) & !3;
    }

    fn read_u32(&mut self) -> Result<u32, KernReturn> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, KernReturn> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn skip_ndr(&mut self) -> Result<(), KernReturn> {
        let _ = self.read_bytes(8)?;
        Ok(())
    }
}

/// MIG `2800` (`iokit` KernelServer) binary message server.
pub struct IokitMigServer {
    registry: Arc<IoRegistry>,
    executor: Arc<KernelExecutor>,
    bootstrap: Arc<BootstrapSpace>,
}

impl IokitMigServer {
    pub fn new(registry: Arc<IoRegistry>, executor: Arc<KernelExecutor>) -> Arc<Self> {
        Arc::new(Self {
            registry,
            executor,
            bootstrap: BootstrapSpace::new(),
        })
    }

    #[inline]
    pub fn bootstrap_space(&self) -> &Arc<BootstrapSpace> {
        &self.bootstrap
    }

    /// Processes a raw binary Mach MIG request packet sent by `task` and returns the raw binary MIG reply packet.
    pub fn handle_request_packet(&self, task: &Arc<MachTaskContext>, packet: &[u8]) -> Vec<u8> {
        let Ok(req_hdr) = MachMsgHeaderWire::decode(packet) else {
            return Vec::new();
        };
        let msg_len = (req_hdr.msgh_size as usize).min(packet.len());
        let body = &packet[..msg_len];

        let outcome = match req_hdr.msgh_id {
            MIG_IOKIT_ITERATOR_NEXT => self.srv_2802_iterator_next(task, &req_hdr),
            MIG_IOKIT_ITERATOR_RESET => self.srv_2803_iterator_reset(task, &req_hdr),
            MIG_IOKIT_GET_MATCHING_SERVICES => self.srv_2804_matching_xml(task, &req_hdr, body),
            MIG_IOKIT_SERVICE_CLOSE => self.srv_2816_service_close(task, &req_hdr),
            MIG_IOKIT_GET_MATCHING_SERVICES_OOL => self.srv_2857_matching_ool(task, &req_hdr, body),
            MIG_IOKIT_SERVICE_OPEN_EXTENDED => self.srv_2862_service_open(task, &req_hdr, body),
            MIG_IOKIT_CONNECT_MAP_MEMORY_INTO_TASK => {
                self.srv_2863_map_memory_into_task(task, &req_hdr, body)
            }
            MIG_IOKIT_CONNECT_UNMAP_MEMORY_FROM_TASK => {
                self.srv_2864_unmap_memory_from_task(task, &req_hdr, body)
            }
            MIG_IOKIT_CONNECT_METHOD => self.srv_2865_connect_method(task, &req_hdr, body),
            MIG_IOKIT_CONNECT_ASYNC_METHOD => {
                self.srv_2866_connect_async_method(task, &req_hdr, body)
            }
            MIG_IOKIT_CONNECT_SET_NOTIFICATION_PORT_64 => {
                self.srv_2867_set_notification_port(task, &req_hdr, body)
            }
            MIG_IOKIT_REGISTRY_ENTRY_GET_ID => self.srv_2871_get_entry_id(task, &req_hdr),
            MIG_IOKIT_CONNECT_METHOD_VAR_OUTPUT => {
                self.srv_2872_connect_method_var_output(task, &req_hdr, body)
            }
            MIG_IOKIT_REGISTRY_ENTRY_GET_PROPERTIES_BIN => {
                self.srv_2878_get_properties_bin(task, &req_hdr)
            }
            MIG_IOKIT_GET_MATCHING_SERVICES_BIN => {
                self.srv_2881_matching_bin(task, &req_hdr, body)
            }
            MIG_TASK_GET_SPECIAL_PORT => self.srv_3409_task_get_special_port(task, &req_hdr, body),
            MIG_BOOTSTRAP_REGISTER => self.srv_404_bootstrap_register(task, &req_hdr, body),
            MIG_BOOTSTRAP_LOOK_UP => self.srv_405_bootstrap_look_up(task, &req_hdr, body),
            _ => Err(KernReturn::MigBadId),
        };

        match outcome {
            Ok(reply_bytes) => reply_bytes,
            Err(err) => encode_mig_error_reply(&req_hdr, err),
        }
    }

    /// Executes Mach Trap `#100` (`iokit_user_client_trap`) directly via O(1) `IpcSpace` lookup!
    #[allow(clippy::too_many_arguments)]
    pub fn handle_fast_trap_100(
        &self,
        task: &MachTaskContext,
        user_client_port: PortName,
        index: u32,
        p1: u64,
        p2: u64,
        p3: u64,
        p4: u64,
        p5: u64,
        p6: u64,
    ) -> Result<u64, KernReturn> {
        let port = task.ipc.lock().lookup_send(user_client_port)?;
        let KernelObject::IoUserClient(ref k_uc) = *port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let uc = k_uc
            .as_any()
            .downcast_ref::<UserClientKObject>()
            .ok_or(KernReturn::InvalidRight)?
            .client();
        uc.call_trap(index, p1, p2, p3, p4, p5, p6)
    }

    fn encode_single_port_complex_reply(
        req_hdr: &MachMsgHeaderWire,
        port_name: PortName,
        trailing_result: Option<KernReturn>,
    ) -> Vec<u8> {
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
        // `msgh_body_t`: 1 descriptor
        out.extend_from_slice(&1u32.to_le_bytes());
        MachPortDescriptorWire {
            name: port_name,
            disposition: MACH_MSG_TYPE_MOVE_SEND,
        }
        .encode(&mut out);
        if let Some(res) = trailing_result {
            out.extend_from_slice(&NDR_RECORD_X86_64);
            out.extend_from_slice(&res.code().to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        out
    }

    fn encode_single_ool_complex_reply(
        req_hdr: &MachMsgHeaderWire,
        ool_addr: u64,
        ool_len: u32,
        inband_scalars: Option<&[u64]>,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&1u32.to_le_bytes()); // 1 OOL descriptor
        MachOolDescriptor64Wire {
            address: ool_addr,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: ool_len,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        if let Some(scalars) = inband_scalars {
            out.extend_from_slice(&(scalars.len() as u32).to_le_bytes());
            for &s in scalars {
                out.extend_from_slice(&s.to_le_bytes());
            }
        }
        out.extend_from_slice(&ool_len.to_le_bytes()); // `propertiesCnt` / `var_outputCnt`
        finalize_mach_msg_size(&mut out);
        out
    }

    fn srv_2802_iterator_next(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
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

    fn srv_2803_iterator_reset(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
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

    fn srv_2804_matching_xml(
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
        let iter_name = task.ipc.lock().insert_send_right(iter.into_iterator_port())?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, iter_name, None))
    }

    fn srv_2881_matching_bin(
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
        let iter_name = task.ipc.lock().insert_send_right(iter.into_iterator_port())?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, iter_name, None))
    }

    fn srv_2857_matching_ool(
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
        let iter_name = task.ipc.lock().insert_send_right(iter.into_iterator_port())?;
        Ok(Self::encode_single_port_complex_reply(
            req_hdr,
            iter_name,
            Some(KernReturn::Success),
        ))
    }

    fn srv_2816_service_close(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        task.ipc.lock().deallocate_port(req_hdr.msgh_remote_port)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    fn srv_2862_service_open(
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
        // Descriptor 0: `owningTask` port; Optional Descriptor 1: `properties` OOL
        let _owning_task_desc =
            MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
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

        let svc_port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoService(ref k_svc) = *svc_port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let entry = k_svc
            .as_any()
            .downcast_ref::<RegistryEntry>()
            .ok_or(KernReturn::InvalidRight)?;

        let creds = TaskCredentials {
            pid: task.pid,
            uid: task.uid,
            is_root: task.uid == 0,
        };
        let client_port = entry.open_user_client(&creds, connect_type, init_props.as_ref())?;
        let conn_name = task.ipc.lock().insert_send_right(client_port)?;
        Ok(Self::encode_single_port_complex_reply(
            req_hdr,
            conn_name,
            Some(KernReturn::Success),
        ))
    }

    fn srv_2863_map_memory_into_task(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let start = if req_hdr.is_complex() {
            let mut r0 = WireReader::new(body, MachMsgHeaderWire::SIZE);
            let dc = r0.read_u32()? as usize;
            // Skip `into_task` port descriptor(s)
            MachMsgHeaderWire::SIZE + 4 + dc * MachPortDescriptorWire::SIZE
        } else {
            MachMsgHeaderWire::SIZE
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let memory_type = r.read_u32()?;
        let _pad = r.read_u32()?;
        let _req_addr = r.read_u64()?;
        let _req_size = r.read_u64()?;
        let flags = r.read_u32()?;

        let conn_port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let uc = k_uc
            .as_any()
            .downcast_ref::<UserClientKObject>()
            .ok_or(KernReturn::InvalidRight)?
            .client();

        let grant = uc.client_memory_for_type(memory_type, flags)?;
        let (mapped_va, mapped_size) = task
            .vm
            .lock()
            .map_driver_shared_pages(grant.phys_frames, grant.writable)?;

        let mut out = Vec::with_capacity(56);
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
        out.extend_from_slice(&0u32.to_le_bytes()); // 8-byte align pad before `mach_vm_address_t`
        out.extend_from_slice(&mapped_va.to_le_bytes());
        out.extend_from_slice(&(mapped_size as u64).to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn srv_2864_unmap_memory_from_task(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let start = if req_hdr.is_complex() {
            let mut r0 = WireReader::new(body, MachMsgHeaderWire::SIZE);
            let dc = r0.read_u32()? as usize;
            MachMsgHeaderWire::SIZE + 4 + dc * MachPortDescriptorWire::SIZE
        } else {
            MachMsgHeaderWire::SIZE
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let _memory_type = r.read_u32()?;
        let _pad = r.read_u32()?;
        let address = r.read_u64()?;
        task.vm.lock().unmap_region(address)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    fn srv_2865_connect_method(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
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
        let inband_out_max = r.read_u32()? as usize;
        let scalar_out_max = r.read_u32()? as usize;
        let ool_output_addr = r.read_u64()?;
        let ool_output_max = r.read_u64()? as usize;

        // Enforce exact XNU `IOUserClient.cpp:5174` rule: OOL input MUST be `> 4096B`!
        if ool_input_addr != 0 && ool_input_size <= IO_STRUCT_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        if ool_output_addr != 0 && ool_output_max <= IO_STRUCT_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }

        let ool_guard = if ool_input_addr != 0 && ool_input_size > 0 {
            Some(task.vm.lock().acquire_ool_input(ool_input_addr, ool_input_size)?)
        } else {
            None
        };
        let struct_in_bytes: &[u8] = match ool_guard {
            Some(ref arc_vec) => arc_vec.as_slice(),
            None => inband_in_slice,
        };

        let conn_port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let uc = k_uc
            .as_any()
            .downcast_ref::<UserClientKObject>()
            .ok_or(KernReturn::InvalidRight)?
            .client();

        let mut scalars_out = Vec::new();
        let mut struct_out = Vec::new();
        {
            let mut args = MethodArgs {
                scalars_in: &scalars_in,
                struct_in: struct_in_bytes,
                scalars_out: &mut scalars_out,
                struct_out: &mut struct_out,
            };
            dispatch_sync_checked(uc.as_ref(), selector, &mut args)?;
        }

        if scalars_out.len() > scalar_out_max {
            return Err(KernReturn::NoSpace);
        }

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

        // `inband_output` (`u32` count + 4B-padded bytes)
        out.extend_from_slice(&(actual_inband_out.len() as u32).to_le_bytes());
        out.extend_from_slice(actual_inband_out);
        while (out.len() & 3) != 0 {
            out.push(0);
        }

        // `scalar_output` (`u32` count + `N * u64`)
        out.extend_from_slice(&(scalars_out.len() as u32).to_le_bytes());
        for &val in &scalars_out {
            out.extend_from_slice(&val.to_le_bytes());
        }

        // `ool_output_size` (`u64`)
        out.extend_from_slice(&actual_ool_out_size.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn srv_2866_connect_async_method(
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
            if ool_input_size <= IO_STRUCT_INBAND_MAX {
                return Err(KernReturn::IoBadArgument);
            }
            task.vm.lock().acquire_ool_input(ool_input_addr, ool_input_size)?
        } else {
            Arc::new(inband_in_slice.to_vec())
        };

        let conn_port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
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

        let task_clone = Arc::clone(task);
        let owned_args = OwnedMethodArgs {
            scalars_in,
            struct_in: struct_in_arc,
            wake_port,
            async_ref,
        };

        // Spawn onto `KernelExecutor`; when completed, deliver `OSNotificationHeader64` to `wake_port`!
        self.executor.spawn(async move {
            let res = uc.call_async(selector, owned_args).await;
            let (kr, out_scalars) = match res {
                Ok(ar) => (KernReturn::Success, ar.scalars_out),
                Err(e) => (e, Vec::new()),
            };
            let notify_payload =
                encode_io_async_completion_payload(&async_ref, kr, &out_scalars);
            let _ = task_clone.ipc.lock().post_message(
                wake_port,
                MachMessage {
                    msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
                    msgh_id: K_OS_NOTIFICATION_MESSAGE_ID,
                    remote_port: wake_port,
                    local_port: PortName::NULL,
                    payload: notify_payload,
                },
            );
        });

        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    fn srv_2867_set_notification_port(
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
        let port_desc = MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        r.skip_ndr()?;
        let notification_type = r.read_u32()?;
        let _pad = r.read_u32()?;
        let reference = r.read_u64()?;

        let conn_port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let uc = k_uc
            .as_any()
            .downcast_ref::<UserClientKObject>()
            .ok_or(KernReturn::InvalidRight)?
            .client();
        uc.register_notification_port(notification_type, port_desc.name, reference)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    fn srv_2871_get_entry_id(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoService(ref k_svc) = *port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let entry = k_svc
            .as_any()
            .downcast_ref::<RegistryEntry>()
            .ok_or(KernReturn::InvalidRight)?;

        let mut out = Vec::with_capacity(48);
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
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&entry.entry_id().to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn srv_2872_connect_method_var_output(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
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

        let ool_guard = if ool_input_addr != 0 && ool_input_size > 0 {
            if ool_input_size <= IO_STRUCT_INBAND_MAX {
                return Err(KernReturn::IoBadArgument);
            }
            Some(task.vm.lock().acquire_ool_input(ool_input_addr, ool_input_size)?)
        } else {
            None
        };
        let struct_in_bytes: &[u8] = match ool_guard {
            Some(ref arc_vec) => arc_vec.as_slice(),
            None => inband_in_slice,
        };

        let conn_port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let uc = k_uc
            .as_any()
            .downcast_ref::<UserClientKObject>()
            .ok_or(KernReturn::InvalidRight)?
            .client();

        let mut scalars_out = Vec::new();
        let mut struct_out = Vec::new();
        {
            let mut args = MethodArgs {
                scalars_in: &scalars_in,
                struct_in: struct_in_bytes,
                scalars_out: &mut scalars_out,
                struct_out: &mut struct_out,
            };
            dispatch_sync_checked(uc.as_ref(), selector, &mut args)?;
        }

        let len = struct_out.len() as u32;
        let ool_va = task.vm.lock().map_ool_readonly(Arc::new(struct_out))?;
        Ok(Self::encode_single_ool_complex_reply(
            req_hdr,
            ool_va,
            len,
            Some(&scalars_out),
        ))
    }

    fn srv_2878_get_properties_bin(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
        let KernelObject::IoService(ref k_svc) = *port.kobject() else {
            return Err(KernReturn::InvalidRight);
        };
        let entry = k_svc
            .as_any()
            .downcast_ref::<RegistryEntry>()
            .ok_or(KernReturn::InvalidRight)?;

        let props_bin = entry.serialize_properties_binary()?;
        let len = props_bin.len() as u32;
        let ool_va = task.vm.lock().map_ool_readonly(Arc::new(props_bin))?;
        Ok(Self::encode_single_ool_complex_reply(req_hdr, ool_va, len, None))
    }

    fn srv_3409_task_get_special_port(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let which = r.read_u32()? as i32;
        let kobj = match which {
            TASK_BOOTSTRAP_PORT => KernelObject::Bootstrap(Arc::clone(&self.bootstrap)),
            TASK_KERNEL_PORT => KernelObject::Task {
                pid: task.pid,
                uid: task.uid,
            },
            TASK_HOST_PORT => KernelObject::Host,
            _ => return Err(KernReturn::InvalidArgument),
        };
        let port_name = task.ipc.lock().insert_send_right(IpcPort::new_kobject(kobj))?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, port_name, None))
    }

    fn srv_404_bootstrap_register(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if !req_hdr.is_complex() {
            return Err(KernReturn::MigTypeError);
        }
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let dc = r.read_u32()?;
        if dc != 1 {
            return Err(KernReturn::MigTypeError);
        }
        let svc_desc = MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        r.skip_ndr()?;
        let name_len = r.read_u32()? as usize;
        if name_len == 0 || name_len > 256 {
            return Err(KernReturn::InvalidArgument);
        }
        let raw_name = r.read_bytes(name_len)?;
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
        let svc_name = core::str::from_utf8(&raw_name[..end]).map_err(|_| KernReturn::InvalidArgument)?;

        let shared_port = task.ipc.lock().lookup_receive_or_send(svc_desc.name)?;
        self.bootstrap.register(svc_name, shared_port)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    fn srv_405_bootstrap_look_up(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let name_len = r.read_u32()? as usize;
        if name_len == 0 || name_len > 256 {
            return Err(KernReturn::InvalidArgument);
        }
        let raw_name = r.read_bytes(name_len)?;
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
        let svc_name = core::str::from_utf8(&raw_name[..end]).map_err(|_| KernReturn::InvalidArgument)?;

        let shared_port = self.bootstrap.look_up(svc_name)?;
        let caller_port_name = task.ipc.lock().insert_send_right(shared_port)?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, caller_port_name, None))
    }
}

// --- Client-Side Wire Packet Builders (mirroring `IOKitUser/IOKitLib.c` MIG stubs) ---

pub mod client_wire {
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
        let mut out = Vec::with_capacity(80);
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
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // address inout
        out.extend_from_slice(&0u64.to_le_bytes()); // size inout
        out.extend_from_slice(&flags.to_le_bytes());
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
        out.extend_from_slice(&0u32.to_le_bytes()); // inband_in len = 0
        out.extend_from_slice(&0u64.to_le_bytes()); // ool_in_addr
        out.extend_from_slice(&0u64.to_le_bytes()); // ool_in_size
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
        let mut out = Vec::with_capacity(80 + scalars_in.len() * 8);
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
        out.extend_from_slice(&0u32.to_le_bytes()); // inband_in len = 0
        out.extend_from_slice(&ool_in_addr.to_le_bytes());
        out.extend_from_slice(&ool_in_size.to_le_bytes());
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
        if hdr.msgh_id != MIG_IOKIT_CONNECT_MAP_MEMORY_INTO_TASK + 100 || reply.len() < 56 {
            return Err(KernReturn::MigReplyMismatch);
        }
        let ret = i32::from_le_bytes([reply[32], reply[33], reply[34], reply[35]]);
        if ret != 0 {
            return Err(KernReturn::Failure);
        }
        let addr = u64::from_le_bytes([
            reply[40], reply[41], reply[42], reply[43], reply[44], reply[45], reply[46], reply[47],
        ]);
        let size = u64::from_le_bytes([
            reply[48], reply[49], reply[50], reply[51], reply[52], reply[53], reply[54], reply[55],
        ]);
        Ok((addr, size))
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
}

#[cfg(test)]
mod tests {
    use super::client_wire::*;
    use super::*;
    use alloc::boxed::Box;
    use alloc::vec;
    use core::future::Future;
    use core::pin::Pin;
    use rio_kit::{AsyncResult, CountSpec, MethodSpec, ServiceInstance, SizeSpec, UserClient};
    use rxnu_hal::executor::YieldOnce;
    use rxnu_mach::wire::decode_io_async_completion_payload;
    use rxnu_mach::IpcPort;
    use rxnu_osserialize::{encode_binary, OsValue, PropMap};

    static MOCK_METHODS: [MethodSpec; 2] = [
        MethodSpec {
            selector: 0,
            scalar_in: CountSpec::Exact(1),
            struct_in: SizeSpec::Any,
            scalar_out: CountSpec::Exact(2),
            struct_out: SizeSpec::Any,
            allow_async: false,
        },
        MethodSpec {
            selector: 1,
            scalar_in: CountSpec::Exact(1),
            struct_in: SizeSpec::Exact(0),
            scalar_out: CountSpec::Exact(1),
            struct_out: SizeSpec::Exact(0),
            allow_async: true,
        },
    ];

    struct MockClient;
    impl UserClient for MockClient {
        fn client_class_name(&self) -> &'static str {
            "MockClient"
        }
        fn method_table(&self) -> &'static [MethodSpec] {
            &MOCK_METHODS
        }
        fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
            assert_eq!(selector, 0);
            args.scalars_out.push(args.scalars_in[0] + 100);
            args.scalars_out.push(args.struct_in.len() as u64);
            args.struct_out.extend_from_slice(b"OK_MIG_2865");
            Ok(())
        }
        fn call_async<'a>(
            &'a self,
            _selector: u32,
            args: OwnedMethodArgs,
        ) -> Pin<Box<dyn Future<Output = Result<AsyncResult, KernReturn>> + Send + 'a>> {
            Box::pin(async move {
                YieldOnce::new().await;
                Ok(AsyncResult {
                    scalars_out: vec![args.scalars_in[0] * 7],
                    struct_out: Vec::new(),
                })
            })
        }
    }

    struct MockService;
    impl ServiceInstance for MockService {
        fn class_name(&self) -> &'static str {
            "MockService"
        }
        fn export_properties(&self, out: &mut PropMap) {
            out.insert("MockVersion", OsValue::u32(0x300));
        }
        fn new_user_client(
            &self,
            _creds: &TaskCredentials,
            _connect_type: u32,
            _init_props: Option<&OsValue>,
        ) -> Result<Arc<dyn UserClient>, KernReturn> {
            Ok(Arc::new(MockClient))
        }
    }

    #[test]
    fn test_mig_2800_wire_sync_ool_and_async_wake_port() {
        let reg = IoRegistry::new();
        let svc_node = RegistryEntry::with_service("Mock0", "org.rxnu.mock", Arc::new(MockService));
        RegistryEntry::attach_child(reg.root(), svc_node);

        let exec = Arc::new(KernelExecutor::new());
        let srv = IokitMigServer::new(reg, Arc::clone(&exec));
        let task = MachTaskContext::new(888, 501, false);

        let (main_port, task_port, reply_port, wake_port) = {
            let mut ipc = task.ipc.lock();
            let mp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Host)).unwrap();
            let tp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 888, uid: 501 }))
                .unwrap();
            let rp = ipc.allocate_receive_port();
            let wp = ipc.allocate_receive_port();
            let _ = ipc.make_send_from_receive(wp).unwrap();
            (mp, tp, rp, wp)
        };

        // 1. MIG 2881 (`io_service_get_matching_services_bin`) -> MIG 2802 (`io_iterator_next`) -> MIG 2862 (`io_service_open_extended`)
        let mut m = PropMap::new();
        m.insert("IOProviderClass", OsValue::sym("MockService"));
        let req_2881 = build_req_2881_matching_bin(
            main_port,
            reply_port,
            &encode_binary(&m.into_os_value()).unwrap(),
        );
        let iter_port = parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_2881), 2981).unwrap();

        let req_2802 = build_req_simple_no_args(MIG_IOKIT_ITERATOR_NEXT, iter_port, reply_port);
        let svc_port = parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_2802), 2902).unwrap();

        let req_2862 = build_req_2862_service_open(svc_port, task_port, reply_port, 0);
        let conn_port = parse_single_port_complex_reply(&srv.handle_request_packet(&task, &req_2862), 2962).unwrap();

        // 2. MIG 2865 with 8192-byte zero-copy OOL input (`> 4096B`)!
        let big_payload = Arc::new(vec![0x5Au8; 8192]);
        let ool_va = task.vm.lock().map_ool_readonly(big_payload).unwrap();
        let req_2865 = build_req_2865_connect_method(
            conn_port,
            reply_port,
            0,
            &[23],
            &[],
            ool_va,
            8192,
            64,
            4,
            0,
            0,
        );
        let (inb_out, sc_out, _) =
            parse_2865_connect_method_reply(&srv.handle_request_packet(&task, &req_2865)).unwrap();
        assert_eq!(&inb_out, b"OK_MIG_2865");
        assert_eq!(sc_out, vec![123, 8192]);

        // 3. MIG 2866 (`io_connect_async_method`) -> poll executor -> inspect `OSNotificationHeader64` on `wake_port`!
        let async_ref = [wake_port.raw() as u64, 0xCAFE_1234, 0x9999, 0, 0, 0, 0, 0];
        let req_2866 =
            build_req_2866_connect_async_method(conn_port, reply_port, wake_port, &async_ref, 1, &[6]);
        let rep_2866 = srv.handle_request_packet(&task, &req_2866);
        assert_eq!(MachMsgHeaderWire::decode(&rep_2866).unwrap().msgh_id, 2966);

        exec.run_until_idle();
        let wake_msg = task.ipc.lock().try_recv_message(wake_port).unwrap().unwrap();
        assert_eq!(wake_msg.msgh_id, K_OS_NOTIFICATION_MESSAGE_ID);
        let notif = decode_io_async_completion_payload(&wake_msg.payload).unwrap();
        assert_eq!(notif.async_reference[1], 0xCAFE_1234);
        assert_eq!(notif.result, 0);
        assert_eq!(notif.args, vec![42]);
    }
}
