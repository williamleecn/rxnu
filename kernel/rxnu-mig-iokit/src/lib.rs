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

pub mod client_wire;
pub mod consts;
mod core_mach_mig;

pub use consts::*;

/// Stateless wire reader over a MIG request body.
mod wire_helpers;
use wire_helpers::WireReader;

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
            MIG_HOST_INFO | MIG_HOST_STATISTICS | MIG_HOST_STATISTICS64 => {
                self.srv_200_host_info(&req_hdr, body)
            }
            MIG_HOST_KERNEL_VERSION => self.srv_201_host_kernel_version(&req_hdr),
            MIG_HOST_PAGE_SIZE => self.srv_202_host_page_size(&req_hdr),
            MIG_HOST_GET_CLOCK_SERVICE
            | MIG_HOST_GET_IO_MAIN
            | MIG_HOST_GET_CLOCK_CONTROL
            | MIG_SEMAPHORE_CREATE => task
                .ipc
                .lock()
                .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .map(|pname| Self::encode_single_port_complex_reply(&req_hdr, pname, None)),
            MIG_HOST_GET_SPECIAL_PORT
                        | MIG_TASK_GET_MACH_VOUCHER
            | MIG_TASK_SWAP_MACH_VOUCHER
            | MIG_THREAD_GET_SPECIAL_PORT
            | MIG_THREAD_GET_MACH_VOUCHER
            | MIG_THREAD_SWAP_MACH_VOUCHER => {
                Ok(Self::encode_single_port_complex_reply(&req_hdr, PortName::NULL, None))
            }
            MIG_CLOCK_GET_TIME => self.srv_1000_clock_get_time(&req_hdr),
            MIG_MACH_PORT_TYPE => self.srv_3206_mach_port_type(task, &req_hdr, body),
            MIG_MACH_PORT_ALLOCATE => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let right = if r.skip_ndr().is_ok() { r.read_u32().unwrap_or(1) } else { 1 };
                let p = if right == rxnu_mach::MACH_PORT_RIGHT_PORT_SET {
                    task.ipc.lock().allocate_port_set()
                } else {
                    task.ipc.lock().allocate_receive_port()
                };
                Ok(Self::encode_single_u32_reply(&req_hdr, p.raw()))
            }
            MIG_MACH_PORT_REQUEST_NOTIFICATION => {
                // Complex MIG 3213: `[msgh_body_t(4) + mach_msg_port_descriptor_t(12) + NDR(8) + name(4) + msgid(4) + sync(4)]`
                let body_slice = &packet[MachMsgHeaderWire::SIZE..];
                if body_slice.len() >= 36 {
                    let notify_raw = u32::from_le_bytes([body_slice[4], body_slice[5], body_slice[6], body_slice[7]]);
                    let target_raw = u32::from_le_bytes([body_slice[24], body_slice[25], body_slice[26], body_slice[27]]);
                    let msgid = i32::from_le_bytes([body_slice[28], body_slice[29], body_slice[30], body_slice[31]]);
                    let sync = u32::from_le_bytes([body_slice[32], body_slice[33], body_slice[34], body_slice[35]]);
                    let prev = task
                        .ipc
                        .lock()
                        .request_port_notification(PortName(target_raw), msgid, sync, PortName(notify_raw))
                        .unwrap_or(None)
                        .unwrap_or(PortName::NULL);
                    Ok(Self::encode_single_port_complex_reply(&req_hdr, prev, None))
                } else {
                    Ok(Self::encode_single_port_complex_reply(&req_hdr, PortName::NULL, None))
                }
            }
            MIG_MACH_PORT_DESTROY | MIG_MACH_PORT_DEALLOCATE => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let Ok(raw_p) = r.read_u32() {
                        let _ = task.ipc.lock().deallocate_port(PortName(raw_p));
                    }
                }
                Ok(encode_mig_error_reply(&req_hdr, KernReturn::Success))
            }
            MIG_MACH_PORT_GET_REFS => Ok(Self::encode_single_u32_reply(&req_hdr, 1)),
            MIG_MACH_PORT_GET_ATTRIBUTES => self.srv_3218_mach_port_get_attributes(&req_hdr, body),
            MIG_MACH_PORT_GET_CONTEXT => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let ctx = if r.skip_ndr().is_ok() {
                    r.read_u32()
                        .ok()
                        .and_then(|raw| task.ipc.lock().lookup_receive_or_send(PortName(raw)).ok())
                        .map(|p| p.context())
                        .unwrap_or(0)
                } else {
                    0
                };
                Ok(Self::encode_single_u64_reply(&req_hdr, ctx))
            }
            3229 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                if r.skip_ndr().is_ok() {
                    if let (Ok(raw), Ok(ctx)) = (r.read_u32(), r.read_u64()) {
                        if let Ok(p) = task.ipc.lock().lookup_receive_or_send(PortName(raw)) {
                            p.set_context(ctx);
                        }
                    }
                }
                Ok(encode_mig_error_reply(&req_hdr, KernReturn::Success))
            }
            3234 => {
                // `mach_port_construct` (`osfmk/mach/mach_port.defs`): options.flags at NDR+0
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let flags = if r.skip_ndr().is_ok() {
                    r.read_u32().unwrap_or(0)
                } else {
                    0
                };
                let p = {
                    let mut ipc = task.ipc.lock();
                    let pname = ipc.allocate_receive_port();
                    if (flags & 0x10) != 0 {
                        let _ = ipc.make_send_from_receive(pname);
                    }
                    pname
                };
                Ok(Self::encode_single_u32_reply(&req_hdr, p.raw()))
            }
            3202 | MIG_MACH_PORT_MOD_REFS | 3210 | 3212 | 3214 | 3216
            | MIG_MACH_PORT_SET_ATTRIBUTES | 3226 | 3227 | 3232 | 3233 | 3235 | 3236
            | 3237 | 3238 => Ok(encode_mig_error_reply(&req_hdr, KernReturn::Success)),
            MIG_TASK_INFO | MIG_TASK_POLICY_GET => self.srv_3405_task_info(task, &req_hdr, body),
            MIG_TASK_GET_SPECIAL_PORT => self.srv_3409_task_get_special_port(task, &req_hdr, body),
            MIG_TASK_IS_SELF => Ok(Self::encode_single_u32_reply(&req_hdr, 1)),
            MIG_HOST_REQUEST_NOTIFICATION
            | 3403
            | MIG_TASK_SET_INFO
            | MIG_TASK_SET_SPECIAL_PORT
            | 3413
            | MIG_SEMAPHORE_DESTROY
            | MIG_TASK_POLICY_SET
            | 3423
            | 3432
            | 3435
            | MIG_TASK_SET_MACH_VOUCHER
            | 3445
            | 3447..=3449
            | 3453
            | MIG_TASK_DYLD_INFO_NOTIFY_REGISTER
            | 3459 | 8000 | 8001 => Ok(encode_mig_error_reply(&req_hdr, KernReturn::Success)),
            MIG_TASK_REGISTER_DYLD_IMAGE_INFOS => {
                self.srv_3439_register_dyld_image_infos(task, &req_hdr, body)
            }
            MIG_THREAD_GET_STATE | MIG_THREAD_INFO | MIG_THREAD_POLICY_GET => {
                self.srv_3612_thread_info_or_state(&req_hdr, body)
            }
            3604 | 3609 | MIG_THREAD_SET_SPECIAL_PORT | 3613 | MIG_THREAD_POLICY
            | MIG_THREAD_POLICY_SET | MIG_THREAD_SET_POLICY | MIG_THREAD_SET_MACH_VOUCHER => {
                Ok(encode_mig_error_reply(&req_hdr, KernReturn::Success))
            }
            MIG_MACH_VM_ALLOCATE => self.srv_4800_mach_vm_allocate(task, &req_hdr, body),
            MIG_MACH_VM_DEALLOCATE => self.srv_4801_mach_vm_deallocate(task, &req_hdr, body),
            MIG_MACH_VM_PROTECT => self.srv_4802_mach_vm_protect(task, &req_hdr, body),
            4803 | 4809 | 4810 | 4812 => Ok(encode_mig_error_reply(&req_hdr, KernReturn::Success)),
            MIG_MACH_VM_MAP => self.srv_4811_mach_vm_map(task, &req_hdr, body),
            MIG_MACH_VM_REGION_RECURSE => self.srv_4815_mach_vm_region_recurse(task, &req_hdr, body),
            MIG_MACH_VM_REGION => self.srv_4816_mach_vm_region(task, &req_hdr, body),
            MIG_MACH_VM_PURGABLE_CONTROL => Ok(Self::encode_single_u32_reply(&req_hdr, 0)),
            3404 => Err(KernReturn::Failure),
            4822..=4825 => Err(KernReturn::NotSupported),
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

}
