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
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use rio_kit::{
    validate_method_inputs, IoRegistry, OwnedMethodArgs, RegistryEntry, RegistryIterator,
    TaskCredentials, UserClient, UserClientKObject,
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
pub mod mach_defs_remaining_darwin25;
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
pub use dirhelper_xpc_mig::{is_dirhelper_mkdir_hook_registered, register_dirhelper_mkdir_hook};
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

/// Number of cache-aligned shards for MIG `2800` port/handle-keyed tables.
pub const MIG_IOKIT_SHARDS: usize = 16;

/// SplitMix64 finalizer used to distribute port/handle keys uniformly across 16 shards.
#[inline]
pub const fn mig_iokit_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Maps a 64-bit MIG handle/port key to one of [`MIG_IOKIT_SHARDS`] shards via SplitMix64.
#[inline]
pub const fn mig_iokit_shard_index(key: u64) -> usize {
    (mig_iokit_splitmix64(key) as usize) & (MIG_IOKIT_SHARDS - 1)
}

/// Packs `(pid, port_name)` into a 64-bit key for sharded connection/iterator tables.
#[inline]
pub const fn mig_iokit_conn_key(pid: u32, port: PortName) -> u64 {
    ((pid as u64) << 32) | (port.raw() as u64)
}

/// Packs `(pid, port_name, memory_type)` into a 64-bit key for sharded memory entry tracking.
#[inline]
pub const fn mig_iokit_mem_key(pid: u32, port: PortName, memory_type: u32) -> u64 {
    let base = mig_iokit_conn_key(pid, port);
    base ^ mig_iokit_splitmix64(memory_type as u64)
}

/// 64-byte cache-line-aligned `IrqRwLock` shard wrapper eliminating false sharing across cores.
#[repr(align(64))]
pub struct MigIokitShard<T>(pub(crate) IrqRwLock<T>);

impl<T> MigIokitShard<T> {
    pub const fn new(val: T) -> Self {
        Self(IrqRwLock::new(val))
    }

    #[inline]
    pub fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.0.read()
    }

    #[inline]
    pub fn write(&self) -> IrqRwWriteGuard<'_, T> {
        self.0.write()
    }

    #[inline]
    pub fn try_read(&self) -> Option<IrqRwReadGuard<'_, T>> {
        self.0.try_read()
    }

    #[inline]
    pub fn try_write(&self) -> Option<IrqRwWriteGuard<'_, T>> {
        self.0.try_write()
    }
}

/// `IrqRwLock` wrapper providing a backwards-compatible `.lock()` write-guard shim for sibling modules.
pub struct CompatIrqRwLock<T>(IrqRwLock<T>);

impl<T> CompatIrqRwLock<T> {
    pub const fn new(val: T) -> Self {
        Self(IrqRwLock::new(val))
    }

    #[inline]
    pub fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.0.read()
    }

    #[inline]
    pub fn write(&self) -> IrqRwWriteGuard<'_, T> {
        self.0.write()
    }

    #[inline]
    pub fn lock(&self) -> IrqRwWriteGuard<'_, T> {
        self.0.write()
    }
}

/// Cached entry in the 16-shard MIG `2800` active user-client connection table.
#[derive(Clone)]
pub(crate) struct MigConnectionEntry {
    pub(crate) port: Arc<IpcPort>,
    pub(crate) client: Arc<dyn UserClient>,
    pub(crate) service_entry: Option<Arc<RegistryEntry>>,
}

#[inline]
fn new_sharded_map<V>() -> [MigIokitShard<BTreeMap<u64, V>>; MIG_IOKIT_SHARDS] {
    [
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
        MigIokitShard::new(BTreeMap::new()),
    ]
}

/// MIG `2800` (`iokit` KernelServer) binary message server.
pub struct IokitMigServer {
    pub(crate) registry: Arc<IoRegistry>,
    pub(crate) executor: Arc<KernelExecutor>,
    pub(crate) bootstrap: Arc<BootstrapSpace>,
    pub(crate) tasks_by_pid: CompatIrqRwLock<BTreeMap<u32, Weak<MachTaskContext>>>,
    pub(crate) host_special_ports: CompatIrqRwLock<BTreeMap<i32, Arc<IpcPort>>>,
    pub(crate) active_host_special_ports: AtomicUsize,
    pub(crate) host_exception_ports: CompatIrqRwLock<Vec<(u32, Arc<IpcPort>, i32, i32)>>,
    pub(crate) connections: [MigIokitShard<BTreeMap<u64, MigConnectionEntry>>; MIG_IOKIT_SHARDS],
    pub(crate) active_connections: AtomicUsize,
    pub(crate) iterators: [MigIokitShard<BTreeMap<u64, Arc<IpcPort>>>; MIG_IOKIT_SHARDS],
    pub(crate) active_iterators: AtomicUsize,
    pub(crate) memory_entries: [MigIokitShard<BTreeMap<u64, u64>>; MIG_IOKIT_SHARDS],
    pub(crate) active_memory_entries: AtomicUsize,
}

impl IokitMigServer {
    pub fn new(registry: Arc<IoRegistry>, executor: Arc<KernelExecutor>) -> Arc<Self> {
        Arc::new(Self {
            registry,
            executor,
            bootstrap: BootstrapSpace::new(),
            tasks_by_pid: CompatIrqRwLock::new(BTreeMap::new()),
            host_special_ports: CompatIrqRwLock::new(BTreeMap::new()),
            active_host_special_ports: AtomicUsize::new(0),
            host_exception_ports: CompatIrqRwLock::new(Vec::new()),
            connections: new_sharded_map(),
            active_connections: AtomicUsize::new(0),
            iterators: new_sharded_map(),
            active_iterators: AtomicUsize::new(0),
            memory_entries: new_sharded_map(),
            active_memory_entries: AtomicUsize::new(0),
        })
    }

    #[inline]
    pub fn bootstrap_space(&self) -> &Arc<BootstrapSpace> {
        &self.bootstrap
    }

    #[inline]
    pub fn active_host_special_ports_count(&self) -> usize {
        self.active_host_special_ports.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn get_host_special_port(&self, which: i32) -> Option<Arc<IpcPort>> {
        if self.active_host_special_ports.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.host_special_ports
            .read()
            .get(&which)
            .filter(|p| p.is_active())
            .cloned()
    }

    pub(crate) fn set_host_special_port(&self, which: i32, port: Option<Arc<IpcPort>>) {
        let mut g = self.host_special_ports.write();
        match port {
            Some(p) => {
                g.insert(which, p);
            }
            None => {
                g.remove(&which);
            }
        }
        self.active_host_special_ports.store(g.len(), Ordering::Release);
    }

    #[inline]
    pub fn active_connections_count(&self) -> usize {
        self.active_connections.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn active_iterators_count(&self) -> usize {
        self.active_iterators.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn active_memory_entries_count(&self) -> usize {
        self.active_memory_entries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn connection_shard_alignment() -> usize {
        core::mem::align_of::<MigIokitShard<BTreeMap<u64, MigConnectionEntry>>>()
    }

    #[inline]
    pub fn iterator_shard_alignment() -> usize {
        core::mem::align_of::<MigIokitShard<BTreeMap<u64, Arc<IpcPort>>>>()
    }

    #[inline]
    pub fn memory_entry_shard_alignment() -> usize {
        core::mem::align_of::<MigIokitShard<BTreeMap<u64, u64>>>()
    }

    pub fn shard_counts_connections(&self) -> [usize; MIG_IOKIT_SHARDS] {
        let mut counts = [0usize; MIG_IOKIT_SHARDS];
        for (i, shard) in self.connections.iter().enumerate() {
            counts[i] = shard.read().len();
        }
        counts
    }

    pub fn shard_counts_iterators(&self) -> [usize; MIG_IOKIT_SHARDS] {
        let mut counts = [0usize; MIG_IOKIT_SHARDS];
        for (i, shard) in self.iterators.iter().enumerate() {
            counts[i] = shard.read().len();
        }
        counts
    }

    pub(crate) fn register_connection(
        &self,
        pid: u32,
        port_name: PortName,
        port: Arc<IpcPort>,
        client: Arc<dyn UserClient>,
        service_entry: Option<Arc<RegistryEntry>>,
    ) {
        let key = mig_iokit_conn_key(pid, port_name);
        let idx = mig_iokit_shard_index(key);
        let prev = self.connections[idx].write().insert(
            key,
            MigConnectionEntry {
                port,
                client,
                service_entry,
            },
        );
        if prev.is_none() {
            self.active_connections.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn lookup_connection(
        &self,
        pid: u32,
        port_name: PortName,
    ) -> Option<MigConnectionEntry> {
        let key = mig_iokit_conn_key(pid, port_name);
        let idx = mig_iokit_shard_index(key);
        let guard = self.connections[idx].read();
        guard.get(&key).filter(|e| e.port.is_active()).cloned()
    }

    pub(crate) fn unregister_connection(&self, pid: u32, port_name: PortName) -> bool {
        let key = mig_iokit_conn_key(pid, port_name);
        let idx = mig_iokit_shard_index(key);
        let removed = self.connections[idx].write().remove(&key).is_some();
        if removed {
            self.active_connections.fetch_sub(1, Ordering::Relaxed);
        }
        removed
    }

    pub(crate) fn register_iterator(&self, pid: u32, port_name: PortName, port: Arc<IpcPort>) {
        let key = mig_iokit_conn_key(pid, port_name);
        let idx = mig_iokit_shard_index(key);
        let prev = self.iterators[idx].write().insert(key, port);
        if prev.is_none() {
            self.active_iterators.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_memory_entry(
        &self,
        pid: u32,
        port_name: PortName,
        memory_type: u32,
        mapped_va: u64,
    ) {
        let key = mig_iokit_mem_key(pid, port_name, memory_type);
        let idx = mig_iokit_shard_index(key);
        let prev = self.memory_entries[idx].write().insert(key, mapped_va);
        if prev.is_none() {
            self.active_memory_entries.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn remove_memory_entry(
        &self,
        pid: u32,
        port_name: PortName,
        memory_type: u32,
    ) -> Option<u64> {
        let key = mig_iokit_mem_key(pid, port_name, memory_type);
        let idx = mig_iokit_shard_index(key);
        let removed = self.memory_entries[idx].write().remove(&key);
        if removed.is_some() {
            self.active_memory_entries.fetch_sub(1, Ordering::Relaxed);
        }
        removed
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
                self.srv_2815_map_shared_memory(task, &req_hdr, body)
            }
            MIG_IOKIT_REGISTRY_ENTRY_GET_CHILD_ITERATOR => (|| {
                let port = task.ipc.read().lookup_send(req_hdr.msgh_remote_port)?;
                let KernelObject::IoService(ref k_svc) = *port.kobject() else {
                    return Err(KernReturn::InvalidRight);
                };
                let ent = k_svc
                    .as_any()
                    .downcast_ref::<RegistryEntry>()
                    .ok_or(KernReturn::InvalidRight)?;
                let iter = RegistryIterator::new(ent.children());
                let iter_port = iter.into_iterator_port();
                let name = task.ipc.lock().insert_send_right(Arc::clone(&iter_port))?;
                self.register_iterator(task.pid, name, iter_port);
                Ok(Self::encode_single_port_complex_reply(&req_hdr, name, None))
            })(),
            MIG_IOKIT_REGISTRY_ENTRY_GET_PARENT_ITERATOR => (|| {
                let port = task.ipc.read().lookup_send(req_hdr.msgh_remote_port)?;
                let KernelObject::IoService(ref k_svc) = *port.kobject() else {
                    return Err(KernReturn::InvalidRight);
                };
                let ent = k_svc
                    .as_any()
                    .downcast_ref::<RegistryEntry>()
                    .ok_or(KernReturn::InvalidRight)?;
                let parents = ent.parent().into_iter().collect();
                let iter = RegistryIterator::new(parents);
                let iter_port = iter.into_iterator_port();
                let name = task.ipc.lock().insert_send_right(Arc::clone(&iter_port))?;
                self.register_iterator(task.pid, name, iter_port);
                Ok(Self::encode_single_port_complex_reply(&req_hdr, name, None))
            })(),
            MIG_IOKIT_SERVICE_CLOSE => {
                let res = self.srv_2816_service_close(task, &req_hdr);
                self.unregister_connection(task.pid, req_hdr.msgh_remote_port);
                res
            }
            MIG_IOKIT_CONNECT_GET_SERVICE => self.srv_2817_connect_get_service(task, &req_hdr),
            MIG_IOKIT_CONNECT_ADD_CLIENT => self.srv_2820_connect_add_client(task, &req_hdr, body),
            MIG_IOKIT_CATALOG_MODULE_LOADED | MIG_IOKIT_CATALOG_RESET => {
                Ok(encode_mig_error_reply(&req_hdr, KernReturn::Success))
            }
            MIG_IOKIT_SERVICE_REQUEST_PROBE => (|| {
                let port = task.ipc.read().lookup_send(req_hdr.msgh_remote_port)?;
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
        let port = task.ipc.read().lookup_send(user_client_port)?;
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
