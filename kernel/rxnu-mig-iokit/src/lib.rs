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
pub const MIG_HOST_INFO: i32 = 200;
pub const MIG_HOST_KERNEL_VERSION: i32 = 201;
pub const MIG_HOST_PAGE_SIZE: i32 = 202;
pub const MIG_HOST_GET_IO_MAIN: i32 = 205;
pub const MIG_HOST_GET_CLOCK_SERVICE: i32 = 206;
pub const MIG_HOST_STATISTICS: i32 = 216;
pub const MIG_HOST_REQUEST_NOTIFICATION: i32 = 217;
pub const MIG_HOST_STATISTICS64: i32 = 219;
pub const MIG_BOOTSTRAP_REGISTER: i32 = 404;
pub const MIG_BOOTSTRAP_LOOK_UP: i32 = 405;
pub const MIG_HOST_GET_CLOCK_CONTROL: i32 = 408;
pub const MIG_HOST_GET_SPECIAL_PORT: i32 = 412;
pub const MIG_CLOCK_GET_TIME: i32 = 1000;
pub const MIG_MACH_PORT_TYPE: i32 = 3201;
pub const MIG_MACH_PORT_ALLOCATE: i32 = 3204;
pub const MIG_MACH_PORT_DESTROY: i32 = 3205;
pub const MIG_MACH_PORT_DEALLOCATE: i32 = 3206;
pub const MIG_MACH_PORT_GET_REFS: i32 = 3207;
pub const MIG_MACH_PORT_MOD_REFS: i32 = 3208;
pub const MIG_MACH_PORT_REQUEST_NOTIFICATION: i32 = 3213;
pub const MIG_MACH_PORT_GET_ATTRIBUTES: i32 = 3217;
pub const MIG_MACH_PORT_SET_ATTRIBUTES: i32 = 3218;
pub const MIG_MACH_PORT_GET_CONTEXT: i32 = 3228;
pub const MIG_TASK_THREADS: i32 = 3402;
pub const MIG_TASK_INFO: i32 = 3405;
pub const MIG_TASK_SET_INFO: i32 = 3406;
pub const MIG_TASK_GET_SPECIAL_PORT: i32 = 3409;
pub const MIG_TASK_SET_SPECIAL_PORT: i32 = 3410;
pub const MIG_SEMAPHORE_CREATE: i32 = 3418;
pub const MIG_SEMAPHORE_DESTROY: i32 = 3419;
pub const MIG_TASK_POLICY_SET: i32 = 3420;
pub const MIG_TASK_POLICY_GET: i32 = 3421;
pub const MIG_TASK_GET_MACH_VOUCHER: i32 = 3439;
pub const MIG_TASK_SET_MACH_VOUCHER: i32 = 3440;
pub const MIG_TASK_SWAP_MACH_VOUCHER: i32 = 3441;
pub const MIG_TASK_REGISTER_DYLD_IMAGE_INFOS: i32 = 3444;
pub const MIG_TASK_IS_SELF: i32 = 3455;
pub const MIG_TASK_DYLD_INFO_NOTIFY_REGISTER: i32 = 3456;
pub const MIG_THREAD_GET_STATE: i32 = 3603;
pub const MIG_THREAD_GET_SPECIAL_PORT: i32 = 3610;
pub const MIG_THREAD_SET_SPECIAL_PORT: i32 = 3611;
pub const MIG_THREAD_INFO: i32 = 3612;
pub const MIG_THREAD_POLICY: i32 = 3616;
pub const MIG_THREAD_POLICY_SET: i32 = 3617;
pub const MIG_THREAD_POLICY_GET: i32 = 3618;
pub const MIG_THREAD_SET_POLICY: i32 = 3624;
pub const MIG_THREAD_GET_MACH_VOUCHER: i32 = 3625;
pub const MIG_THREAD_SET_MACH_VOUCHER: i32 = 3626;
pub const MIG_THREAD_SWAP_MACH_VOUCHER: i32 = 3627;
pub const MIG_MACH_VM_ALLOCATE: i32 = 4800;
pub const MIG_MACH_VM_DEALLOCATE: i32 = 4801;
pub const MIG_MACH_VM_PROTECT: i32 = 4802;
pub const MIG_MACH_VM_MAP: i32 = 4811;
pub const MIG_MACH_VM_REGION_RECURSE: i32 = 4815;
pub const MIG_MACH_VM_REGION: i32 = 4816;
pub const MIG_MACH_VM_PURGABLE_CONTROL: i32 = 4818;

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
            | MIG_MACH_PORT_REQUEST_NOTIFICATION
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
                let p = task.ipc.lock().allocate_receive_port();
                Ok(Self::encode_single_u32_reply(&req_hdr, p.raw()))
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

    fn encode_simple_word_array_reply(
        req_hdr: &MachMsgHeaderWire,
        words: &[u32],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(40 + words.len() * 4);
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
        out.extend_from_slice(&(words.len() as u32).to_le_bytes());
        for &w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        out
    }

    fn srv_200_host_info(
        &self,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(68);
        let mut words = alloc::vec![0u32; req_cnt];
        if req_hdr.msgh_id == MIG_HOST_INFO {
            match flavor {
                1 => {
                    // HOST_BASIC_INFO (up to 12 words)
                    let vals: [u32; 12] = [
                        2,                 // max_cpus
                        2,                 // avail_cpus
                        0x4000_0000,       // memory_size (1 GiB)
                        0x0100_0007,       // CPU_TYPE_X86_64
                        3,                 // CPU_SUBTYPE_X86_64_ALL
                        3,                 // thread_cpu_subtype
                        2,                 // physical_cpu
                        2,                 // physical_cpu_max
                        2,                 // logical_cpu
                        2,                 // logical_cpu_max
                        0x4000_0000,       // max_mem low 32
                        0,                 // max_mem high 32
                    ];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                }
                5 => {
                    // HOST_PRIORITY_INFO (8 words)
                    let vals: [u32; 8] = [80, 63, 63, 31, 0, 0, 0, 63];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                }
                _ => {
                    if !words.is_empty() {
                        words[0] = 180_000; // free_count for VM info
                    }
                }
            }
        } else if !words.is_empty() {
            words[0] = 180_000; // free_count
            if words.len() > 1 {
                words[1] = 16_000; // active_count
            }
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }

    fn srv_201_host_kernel_version(&self, req_hdr: &MachMsgHeaderWire) -> Result<Vec<u8>, KernReturn> {
        let mut out = Vec::with_capacity(560);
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
        let ver = b"Darwin Kernel Version 24.2.0: RXNU Pure-Rust x86_64 Framekernel\0";
        out.extend_from_slice(&0u32.to_le_bytes()); // mig string offset
        out.extend_from_slice(&(ver.len() as u32).to_le_bytes());
        let mut padded = [0u8; 512];
        padded[..ver.len()].copy_from_slice(ver);
        out.extend_from_slice(&padded);
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn encode_single_u32_reply(req_hdr: &MachMsgHeaderWire, val: u32) -> Vec<u8> {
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

    fn encode_single_u64_reply(req_hdr: &MachMsgHeaderWire, val: u64) -> Vec<u8> {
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
        out.extend_from_slice(&val.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        out
    }

    fn srv_1000_clock_get_time(&self, req_hdr: &MachMsgHeaderWire) -> Result<Vec<u8>, KernReturn> {
        let (sec, usec) = rxnu_hal::time::wall_clock_unix_us();
        let packed = (sec as u64 & 0xFFFF_FFFF) | (((usec as u64) * 1000) << 32);
        Ok(Self::encode_single_u64_reply(req_hdr, packed))
    }

    fn srv_202_host_page_size(&self, req_hdr: &MachMsgHeaderWire) -> Result<Vec<u8>, KernReturn> {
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
        out.extend_from_slice(&4096u32.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn srv_3206_mach_port_type(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let pname = PortName(r.read_u32()?);
        let ptype = task.ipc.lock().port_type_mask(pname).unwrap_or(0);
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
        out.extend_from_slice(&ptype.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn srv_3218_mach_port_get_attributes(
        &self,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let _name = r.read_u32()?;
        let _flavor = r.read_u32()?;
        let cnt = (r.read_u32()? as usize).min(17);
        let mut words = alloc::vec![0u32; cnt];
        if !words.is_empty() {
            words[0] = 5; // qlimit = MACH_PORT_QLIMIT_DEFAULT
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }

    fn srv_3405_task_info(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let cnt = (r.read_u32()? as usize).min(94);
        let mut words = alloc::vec![0u32; cnt];
        if flavor == 15 && cnt >= 8 {
            // TASK_AUDIT_TOKEN (`audit_token_t`: [auid, euid, egid, ruid, rgid, pid, asid, pidversion])
            words[0] = task.uid;
            words[1] = task.uid;
            words[2] = 0;
            words[3] = task.uid;
            words[4] = 0;
            words[5] = task.pid;
            words[6] = 100_000;
            words[7] = 1;
        } else if flavor == 17 && cnt >= 5 {
            // TASK_DYLD_INFO
            let (addr, sz) = task.dyld_all_image_info();
            words[0] = addr as u32;
            words[1] = (addr >> 32) as u32;
            words[2] = sz as u32;
            words[3] = (sz >> 32) as u32;
            words[4] = 1; // TASK_DYLD_ALL_IMAGE_INFO_64
        } else if flavor == 22 && cnt >= 6 {
            // TASK_VM_INFO: virtual_size(u64), region_count(i32), page_size(i32), resident_size(u64)
            let (vmas, res) = {
                let vm = task.vm.lock();
                (vm.vma_count() as u32, vm.resident_page_count() as u64)
            };
            let res_bytes = res * 4096;
            words[2] = vmas;
            words[3] = 4096;
            words[4] = res_bytes as u32;
            words[5] = (res_bytes >> 32) as u32;
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }

    fn srv_3439_register_dyld_image_infos(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr = r.read_u64().unwrap_or(0);
        let size = r.read_u64().unwrap_or(0);
        task.set_dyld_all_image_info(addr, size);
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    fn srv_3612_thread_info_or_state(
        &self,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let _flavor = r.read_u32().unwrap_or(0);
        let cnt = (r.read_u32().unwrap_or(32) as usize).min(144);
        let words = alloc::vec![0u32; cnt];
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }

    fn srv_4800_mach_vm_allocate(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr_in = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let flags = r.read_u32()? as i32;
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;
        let out_va = task.vm.lock().map_mach_vm_anonymous_lazy(
            addr_in,
            anywhere,
            overwrite,
            size.max(4096),
            0xFFF,
            rxnu_mach::vm::VmProt::RW,
        )?;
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
        out.extend_from_slice(&out_va.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn srv_4801_mach_vm_deallocate(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr = r.read_u64()?;
        let size = r.read_u64()? as usize;
        if size > 0 {
            let page_va = addr & !0xFFFu64;
            let span = size.saturating_add((addr & 0xFFF) as usize);
            let _ = task.vm.lock().unmap_range(page_va, span);
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    fn srv_4802_mach_vm_protect(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let _set_max = r.read_u32()?;
        let new_prot = (r.read_u32()? as i32) & 0x07;
        if size > 0 {
            let prot = rxnu_mach::vm::VmProt::from_mach_prot(new_prot)?;
            let page_va = addr & !0xFFFu64;
            let span = size.saturating_add((addr & 0xFFF) as usize);
            task.vm.lock().mprotect_region(page_va, span, prot)?;
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    fn srv_4811_mach_vm_map(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let start = if req_hdr.is_complex() {
            MachMsgHeaderWire::SIZE + 4 + MachPortDescriptorWire::SIZE
        } else {
            MachMsgHeaderWire::SIZE
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let addr_in = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let mask = r.read_u64()?;
        let flags = r.read_u32()? as i32;
        let _offset = r.read_u64()?;
        let _copy = r.read_u32()?;
        let cur_prot = (r.read_u32()? as i32) & 0x07;
        let prot = rxnu_mach::vm::VmProt::from_mach_prot(cur_prot)?;
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;
        let out_va = task.vm.lock().map_mach_vm_anonymous_lazy(
            addr_in,
            anywhere,
            overwrite,
            size.max(4096),
            mask,
            prot,
        )?;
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
        out.extend_from_slice(&out_va.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn srv_4815_mach_vm_region_recurse(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let query_addr = r.read_u64()?;
        let _depth = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(19);
        let Some((vma_start, vma_sz, vma_prot)) = task.vm.lock().query_vm_region(query_addr) else {
            return Err(KernReturn::InvalidAddress);
        };
        let mut words = alloc::vec![0u32; req_cnt];
        if !words.is_empty() {
            words[0] = vma_prot.to_mach_prot() as u32;
        }
        if words.len() > 1 {
            words[1] = 7; // max_protection
        }
        if words.len() > 2 {
            words[2] = 1; // VM_INHERIT_COPY
        }
        let mut out = Vec::with_capacity(60 + words.len() * 4);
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
        out.extend_from_slice(&vma_start.to_le_bytes());
        out.extend_from_slice(&vma_sz.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // nesting_depth = 0
        out.extend_from_slice(&(words.len() as u32).to_le_bytes());
        for &w in &words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    fn srv_4816_mach_vm_region(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let query_addr = r.read_u64()?;
        let _flavor = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(10);
        let Some((vma_start, vma_sz, vma_prot)) = task.vm.lock().query_vm_region(query_addr) else {
            return Err(KernReturn::InvalidAddress);
        };
        let mut words = alloc::vec![0u32; req_cnt];
        if !words.is_empty() {
            words[0] = vma_prot.to_mach_prot() as u32;
        }
        if words.len() > 1 {
            words[1] = 7; // max_protection
        }
        if words.len() > 2 {
            words[2] = 1; // VM_INHERIT_COPY
        }
        let mut out = Vec::with_capacity(68 + words.len() * 4);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&1u32.to_le_bytes()); // 1 port descriptor (`object_name = NULL`)
        MachPortDescriptorWire {
            name: PortName::NULL,
            disposition: MACH_MSG_TYPE_MOVE_SEND,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&vma_start.to_le_bytes());
        out.extend_from_slice(&vma_sz.to_le_bytes());
        out.extend_from_slice(&(words.len() as u32).to_le_bytes());
        for &w in &words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        Ok(out)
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
        if which == TASK_BOOTSTRAP_PORT && task.is_single_user_null_bootstrap() {
            return Ok(Self::encode_single_port_complex_reply(
                req_hdr,
                PortName::NULL,
                None,
            ));
        }
        let kobj = match which {
            TASK_BOOTSTRAP_PORT => KernelObject::Bootstrap(Arc::clone(&self.bootstrap)),
            TASK_KERNEL_PORT => KernelObject::Task {
                pid: task.pid,
                uid: task.uid,
            },
            TASK_HOST_PORT => KernelObject::Host,
            1..=32 => {
                return Ok(Self::encode_single_port_complex_reply(
                    req_hdr,
                    PortName::NULL,
                    None,
                ))
            }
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
