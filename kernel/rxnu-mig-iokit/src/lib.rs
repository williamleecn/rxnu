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
//! - `2841`: `io_registry_entry_get_child_entry`
//! - `2842`: `io_service_match_property_table`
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
//! - `2883`: `io_service_match_property_table_ool`

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use rxnu_hal::sync::IrqSpinLock;

use rio_kit::{
    validate_method_inputs, IoRegistry, OwnedMethodArgs, RegistryEntry, RegistryIterator,
    TaskCredentials, UserClientKObject,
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
use rxnu_mach::{
    BootstrapSpace, IpcPort, KernReturn, KernelObject, MachMessage, PortName, TASK_BOOTSTRAP_PORT,
    TASK_HOST_PORT, TASK_KERNEL_PORT,
};
use rxnu_osserialize::decode_auto;

pub mod client_wire;
mod connect_mig;
pub mod consts;
mod core_mach_mig;
mod dirhelper_xpc_mig;
pub mod exc_mig;
mod host_pset_mig;
mod iosurface_connect_mig;
mod launchd_mach_mig;
mod mach_port_space_mig;
mod nvram_mig;
mod registry_mig;
pub mod thread_debug_hooks;
pub mod thread_policy_mig;
pub mod vm_memory_entry_mig;
pub mod vm_mig;
mod vm_read_query_mig;
pub mod voucher_mig;
pub mod zone_memory_mig;

pub use consts::*;
pub use exc_mig::mach_exc_ports_ops_count;
pub use host_pset_mig::encode_live_per_cpu_load_words;
pub use iosurface_connect_mig::{
    cleanup_iosurface_va_cache_for_pid, iosurface_va_cache_count_for_pid,
};
pub use thread_debug_hooks::LiveThreadState64;
pub use thread_policy_mig::{mig_thread_policy_ops_count, register_thread_policy_hooks};

/// Stateless wire reader over a MIG request body.
mod wire_helpers;
mod iokit_matching_async_p63;
use wire_helpers::WireReader;

/// MIG `2800` (`iokit` KernelServer) binary message server.
pub struct IokitMigServer {
    pub(crate) registry: Arc<IoRegistry>,
    pub(crate) executor: Arc<KernelExecutor>,
    pub(crate) bootstrap: Arc<BootstrapSpace>,
    pub(crate) tasks_by_pid: IrqSpinLock<BTreeMap<u32, Weak<MachTaskContext>>>,
    pub(crate) host_special_ports: IrqSpinLock<BTreeMap<i32, Arc<IpcPort>>>,
    pub(crate) host_exception_ports: IrqSpinLock<Vec<(u32, Arc<IpcPort>, i32, i32)>>,
}

impl IokitMigServer {
    pub fn new(registry: Arc<IoRegistry>, executor: Arc<KernelExecutor>) -> Arc<Self> {
        Arc::new(Self {
            registry,
            executor,
            bootstrap: BootstrapSpace::new(),
            tasks_by_pid: IrqSpinLock::new(BTreeMap::new()),
            host_special_ports: IrqSpinLock::new(BTreeMap::new()),
            host_exception_ports: IrqSpinLock::new(Vec::new()),
        })
    }

    #[inline]
    pub fn bootstrap_space(&self) -> &Arc<BootstrapSpace> {
        &self.bootstrap
    }

    /// Processes a raw binary Mach MIG request packet sent by `task` and returns the raw binary MIG reply packet.
    pub fn handle_request_packet(&self, task: &Arc<MachTaskContext>, packet: &[u8]) -> Vec<u8> {
        self.register_task(task);
        let Ok(req_hdr) = MachMsgHeaderWire::decode(packet) else {
            return Vec::new();
        };
        let msg_len = if req_hdr.msgh_size == 0 {
            packet.len()
        } else {
            (req_hdr.msgh_size as usize).min(packet.len())
        };
        let body = &packet[..msg_len];
        if let Some(reply_bytes) = voucher_mig::try_handle_voucher_mig(task, &req_hdr, body) {
            return reply_bytes;
        }

        let outcome = match req_hdr.msgh_id {
            MIG_IOKIT_ITERATOR_NEXT => self.srv_2802_iterator_next(task, &req_hdr),
            MIG_IOKIT_ITERATOR_RESET => self.srv_2803_iterator_reset(task, &req_hdr),
            MIG_IOKIT_GET_MATCHING_SERVICES => self.srv_2804_matching_xml(task, &req_hdr, body),
            MIG_IOKIT_CONNECT_MAP_SHARED_MEMORY => {
                self.srv_2863_map_memory_into_task(task, &req_hdr, body)
            }
            MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ITERATOR => (|| {
                let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
                let KernelObject::IoService(ref k_svc) = *port.kobject() else {
                    return Err(KernReturn::InvalidRight);
                };
                let ent = k_svc
                    .as_any()
                    .downcast_ref::<RegistryEntry>()
                    .ok_or(KernReturn::InvalidRight)?;
                let iter = RegistryIterator::new(ent.children());
                let name = task.ipc.lock().insert_send_right(iter.into_iterator_port())?;
                Ok(Self::encode_single_port_complex_reply(&req_hdr, name, None))
            })(),
            MIG_IOKIT_REGISTRY_ENTRY_GET_PARENT_ITERATOR => (|| {
                let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
                let KernelObject::IoService(ref k_svc) = *port.kobject() else {
                    return Err(KernReturn::InvalidRight);
                };
                let ent = k_svc
                    .as_any()
                    .downcast_ref::<RegistryEntry>()
                    .ok_or(KernReturn::InvalidRight)?;
                let parents = ent.parent().into_iter().collect();
                let iter = RegistryIterator::new(parents);
                let name = task.ipc.lock().insert_send_right(iter.into_iterator_port())?;
                Ok(Self::encode_single_port_complex_reply(&req_hdr, name, None))
            })(),
            MIG_IOKIT_SERVICE_CLOSE => self.srv_2816_service_close(task, &req_hdr),
            MIG_IOKIT_CONNECT_GET_SERVICE => self.srv_2817_connect_get_service(task, &req_hdr),
            MIG_IOKIT_CONNECT_ADD_CLIENT => self.srv_2820_connect_add_client(task, &req_hdr, body),
            MIG_IOKIT_CATALOG_MODULE_LOADED | MIG_IOKIT_CATALOG_RESET => {
                Ok(encode_mig_error_reply(&req_hdr, KernReturn::Success))
            }
            MIG_IOKIT_SERVICE_REQUEST_PROBE => (|| {
                let port = task.ipc.lock().lookup_send(req_hdr.msgh_remote_port)?;
                if !matches!(*port.kobject(), KernelObject::IoService(_)) {
                    Err(KernReturn::InvalidRight)
                } else {
                    Ok(encode_mig_error_reply(&req_hdr, KernReturn::Success))
                }
            })(),
            MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE => {
                self.srv_2842_match_property_table(task, &req_hdr, body)
            }
            MIG_IOKIT_GET_MATCHING_SERVICES_OOL => self.srv_2857_matching_ool(task, &req_hdr, body),
            MIG_IOKIT_SERVICE_MATCH_PROPERTY_TABLE_OOL => {
                self.srv_2883_match_property_table_ool(task, &req_hdr, body)
            }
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
            _ => {
                if let Some(reg_res) = self.try_handle_registry_mig(task, &req_hdr, body) {
                    reg_res
                } else {
                    self.dispatch_core_and_launchd_mig(task, &req_hdr, body, packet)
                }
            }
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
        let res = uc.call_trap(index, p1, p2, p3, p4, p5, p6)?;
        if uc.client_class_name().starts_with("IOSurface") {
            if index == 5 {
                iosurface_connect_mig::evict_iosurface_task_va(task.pid, p1 as u32);
            } else if index == 2 || index == 3 {
                if p3 != 0 {
                    let seed_u32 = res as u32;
                    task.vm.lock().write_user_bytes(p3, &seed_u32.to_le_bytes())?;
                }
                return Ok(0);
            }
        }
        Ok(res)
    }

    pub(crate) fn encode_single_port_complex_reply(
        req_hdr: &MachMsgHeaderWire,
        port_name: PortName,
        trailing_result: Option<KernReturn>,
    ) -> Vec<u8> {
        Self::encode_single_port_complex_reply_with_disp(
            req_hdr,
            port_name,
            MACH_MSG_TYPE_MOVE_SEND,
            trailing_result,
        )
    }

    pub(crate) fn encode_single_port_complex_reply_with_disp(
        req_hdr: &MachMsgHeaderWire,
        port_name: PortName,
        disposition: u8,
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
        out.extend_from_slice(&1u32.to_le_bytes());
        MachPortDescriptorWire {
            name: port_name,
            disposition,
        }
        .encode(&mut out);
        if let Some(res) = trailing_result {
            out.extend_from_slice(&NDR_RECORD_X86_64);
            out.extend_from_slice(&res.code().to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        out
    }

    pub(crate) fn encode_single_ool_complex_reply(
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
        out.extend_from_slice(&1u32.to_le_bytes());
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
        out.extend_from_slice(&ool_len.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        out
    }
}
