#![forbid(unsafe_code)]

//! Apple `DiskImages2` (`com.apple.driver.DiskImages2`) `AppleDiskImagesController`,
//! `AppleDiskImageDevice`, and `DIDeviceIOUserClient` virtual block device kernel ABI.
//!
//! Backs macOS 26.7 `DiskImageMounter.app`, `/usr/bin/hdiutil attach`,
//! `diskimagescontroller.xpc`, and `/usr/libexec/diskimagesiod` (ABI v9).

use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{mach_msgh_bits, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{IpcPort, KernReturn, MachMessage, PortName};
use rxnu_osserialize::{OsValue, PropMap};

use crate::{
    wake_mach_port, CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance,
    SizeSpec, TaskCredentials, UserClient,
};

pub const DI2_CONTROLLER_CLASS_NAME: &str = "AppleDiskImagesController";
pub const DI2_CONTROLLER_USER_CLIENT_CLASS_NAME: &str = "AppleDiskImagesControllerUserClient";
pub const DI2_DEVICE_CLASS_NAME: &str = "AppleDiskImageDevice";
pub const DI2_DEVICE_USER_CLIENT_CLASS_NAME: &str = "DIDeviceIOUserClient";
pub const DI2_BUNDLE_ID: &str = "com.apple.driver.DiskImages2";

pub const DI2_CREATE_DEVICE_IN_SIZE: usize = 0x840;
pub const DI2_CREATE_DEVICE_OUT_SIZE: usize = 0x0c;
pub const DI2_DRIVER_CONNECT_IN_SIZE: usize = 0x440;
pub const DI2_FETCH_REQ_STATS_OUT_SIZE: usize = 0x784;
pub const DI2_MAX_QUEUE_DEPTH: usize = 16;
pub const DI2_CMD_HEADER_SIZE: usize = 0x18;
pub const DI2_CMD_BUF_ENTRY_SIZE: usize = 0x10;
pub const DI2_IO_TIMEOUT_NS: u64 = 15_000_000_000;

pub const DI2_OP_READ: u8 = 0;
pub const DI2_OP_WRITE: u8 = 1;
pub const DI2_OP_FLUSH: u8 = 3;
pub const DI2_OP_BARRIER: u8 = 4;
pub const DI2_OP_EJECT: u8 = 5;
pub const DI2_OP_UNMAP: u8 = 6;

#[derive(Clone)]
pub struct DiskImages2ConnectRequest {
    pub device_entry: Arc<RegistryEntry>,
    pub registry: Arc<IoRegistry>,
    pub session: Arc<DiskImages2Session>,
    pub block_count: u64,
    pub block_size: u32,
    pub read_only: bool,
    pub solid_state: bool,
    pub instance_uuid: [u8; 16],
    pub image_url: String,
}

pub struct DiskImages2AttachResult {
    pub bsd_unit: u32,
    pub whole_iomedia: Arc<RegistryEntry>,
}

pub type DiskImages2ConnectHookFn =
    fn(DiskImages2ConnectRequest) -> Result<DiskImages2AttachResult, KernReturn>;
pub type DiskImages2ProbeHookFn =
    fn(&Arc<IoRegistry>, &Arc<RegistryEntry>, u32, &Arc<DiskImages2Session>) -> Result<(), KernReturn>;
pub type DiskImages2CloseHookFn = fn(&Arc<IoRegistry>, &Arc<RegistryEntry>, u32);

#[derive(Clone, Copy)]
pub struct DiskImages2Hooks {
    pub on_connect: DiskImages2ConnectHookFn,
    pub on_probe: DiskImages2ProbeHookFn,
    pub on_close: DiskImages2CloseHookFn,
}

static DI2_HOOKS: IrqSpinLock<Option<DiskImages2Hooks>> = IrqSpinLock::new(None);

pub fn register_diskimages2_hooks(hooks: DiskImages2Hooks) {
    *DI2_HOOKS.lock() = Some(hooks);
}

pub fn clear_diskimages2_hooks() {
    *DI2_HOOKS.lock() = None;
}

struct CommandSlotState {
    in_use: AtomicBool,
    done: AtomicBool,
    status: AtomicI32,
}

impl CommandSlotState {
    fn new() -> Self {
        Self {
            in_use: AtomicBool::new(false),
            done: AtomicBool::new(false),
            status: AtomicI32::new(0),
        }
    }
}

/// Active kernel-to-`diskimagesiod` shared-memory I/O session for one `AppleDiskImageDevice`.
pub struct DiskImages2Session {
    owner_task: Arc<MachTaskContext>,
    owner_pid: u32,
    ports: Vec<Arc<IpcPort>>,
    slots: Vec<CommandSlotState>,
    command_queue_va: u64,
    command_size: usize,
    max_cmd_bufs: usize,
    shared_buffer_va: u64,
    max_io_size: u32,
    shared_buffer_size: u32,
    bufs_per_slot: usize,
    pub block_count: u64,
    pub block_size: u32,
    pub read_only: bool,
    closed: AtomicBool,
}

impl DiskImages2Session {
    #[inline]
    pub fn owner_pid(&self) -> u32 {
        self.owner_pid
    }

    #[inline]
    pub fn total_bytes(&self) -> u64 {
        self.block_count.saturating_mul(self.block_size as u64)
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        for s in &self.slots {
            s.status.store(5, Ordering::Release); // EIO
            s.done.store(true, Ordering::Release);
        }
    }

    pub fn complete_slot(&self, slot_idx: usize, abs_errno: u64) -> Result<(), KernReturn> {
        let Some(slot) = self.slots.get(slot_idx) else {
            return Err(KernReturn::IoBadArgument);
        };
        slot.status.store(abs_errno as i32, Ordering::Release);
        slot.done.store(true, Ordering::Release);
        Ok(())
    }

    fn acquire_slot(&self) -> Result<usize, KernReturn> {
        let deadline = rxnu_hal::time::monotonic_ns().saturating_add(DI2_IO_TIMEOUT_NS);
        loop {
            if self.is_closed() {
                return Err(KernReturn::IoNotReady);
            }
            for (idx, s) in self.slots.iter().enumerate() {
                if s.in_use
                    .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return Ok(idx);
                }
            }
            if rxnu_hal::time::monotonic_ns() >= deadline {
                return Err(KernReturn::OperationTimedOut);
            }
            core::hint::spin_loop();
        }
    }

    fn release_slot(&self, idx: usize) {
        if let Some(s) = self.slots.get(idx) {
            s.in_use.store(false, Ordering::Release);
        }
    }

    fn dispatch_and_wait(&self, slot_idx: usize) -> Result<i32, KernReturn> {
        let slot = &self.slots[slot_idx];
        slot.done.store(false, Ordering::Release);
        slot.status.store(0, Ordering::Release);

        let port = &self.ports[slot_idx];
        if !port.is_active() {
            self.mark_closed();
            return Err(KernReturn::IoNotReady);
        }
        port.enqueue_message(MachMessage {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
            msgh_id: 0,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload: Vec::new(),
        })?;
        wake_mach_port(port);

        let start_ns = rxnu_hal::time::monotonic_ns();
        let deadline = start_ns.saturating_add(DI2_IO_TIMEOUT_NS);
        let mut next_wake_ns = start_ns.saturating_add(20_000_000);
        let mut spins: u32 = 0;
        while !slot.done.load(Ordering::Acquire) {
            if self.is_closed() || !port.is_active() {
                return Err(KernReturn::IoNotReady);
            }
            spins = spins.wrapping_add(1);
            if (spins & 0x3FFF) == 0 {
                let now = rxnu_hal::time::monotonic_ns();
                if now >= deadline {
                    return Err(KernReturn::OperationTimedOut);
                }
                if now >= next_wake_ns {
                    wake_mach_port(port);
                    next_wake_ns = now.saturating_add(20_000_000);
                }
            }
            core::hint::spin_loop();
        }
        Ok(slot.status.load(Ordering::Acquire))
    }

    /// Reads exact byte range `[byte_offset .. byte_offset + out.len()]` from `diskimagesiod`.
    pub fn read_bytes(&self, byte_offset: u64, out: &mut [u8]) -> Result<(), KernReturn> {
        if out.is_empty() {
            return Ok(());
        }
        let total = self.total_bytes();
        if byte_offset.saturating_add(out.len() as u64) > total {
            return Err(KernReturn::IoBadArgument);
        }
        let sb_size = (self.shared_buffer_size as usize).max(4096);
        let slot_buf_cap = self.bufs_per_slot.min(self.max_cmd_bufs).max(1);
        // Reserve up to 1 buffer of headroom when `slot_buf_cap >= 2` so `diskimagesiod` can
        // align reads down to its chunk boundary without overflowing the provided sg_vec.
        let max_req_bufs = if slot_buf_cap >= 2 {
            slot_buf_cap - 1
        } else {
            1
        };
        let max_chunk = (self.max_io_size as usize)
            .min(max_req_bufs.saturating_mul(sb_size))
            .max(512);

        let slot_idx = self.acquire_slot()?;
        let slot_buf_base = self.shared_buffer_va.saturating_add(
            (slot_idx as u64)
                .saturating_mul(self.bufs_per_slot as u64)
                .saturating_mul(sb_size as u64),
        );
        let cmd_va = self
            .command_queue_va
            .saturating_add((slot_idx as u64).saturating_mul(self.command_size as u64));

        let mut done = 0usize;
        let result = (|| -> Result<(), KernReturn> {
            while done < out.len() {
                let cur_off = byte_offset + (done as u64);
                let chunk_len = (out.len() - done).min(max_chunk);
                let head_pad = (cur_off as usize) % sb_size;
                let num_bufs = head_pad
                    .saturating_add(chunk_len)
                    .div_ceil(sb_size)
                    .clamp(1, slot_buf_cap);

                let mut cmd_buf =
                    vec![0u8; DI2_CMD_HEADER_SIZE + num_bufs * DI2_CMD_BUF_ENTRY_SIZE];
                cmd_buf[0..8].copy_from_slice(&cur_off.to_le_bytes());
                cmd_buf[8..16].copy_from_slice(&(chunk_len as u64).to_le_bytes());
                cmd_buf[16] = DI2_OP_READ;
                cmd_buf[17] = 0;
                cmd_buf[18..20].copy_from_slice(&(num_bufs as u16).to_le_bytes());
                cmd_buf[20..24].copy_from_slice(&(sb_size as u32).to_le_bytes());
                for k in 0..num_bufs {
                    let b_va = slot_buf_base.saturating_add((k as u64) * (sb_size as u64));
                    let pos = DI2_CMD_HEADER_SIZE + k * DI2_CMD_BUF_ENTRY_SIZE;
                    cmd_buf[pos..pos + 8].copy_from_slice(&b_va.to_le_bytes());
                    cmd_buf[pos + 8..pos + 12].copy_from_slice(&(sb_size as u32).to_le_bytes());
                }

                self.owner_task.vm.lock().write_user_bytes(cmd_va, &cmd_buf)?;
                let status = self.dispatch_and_wait(slot_idx)?;
                if status != 0 {
                    return Err(KernReturn::Failure);
                }

                let ret_hdr = self
                    .owner_task
                    .vm
                    .lock()
                    .read_user_bytes(cmd_va, DI2_CMD_HEADER_SIZE)?;
                let ret_start = u64::from_le_bytes(ret_hdr[0..8].try_into().unwrap());
                let ret_size = u64::from_le_bytes(ret_hdr[8..16].try_into().unwrap());
                let ret_nbufs = (u16::from_le_bytes(ret_hdr[18..20].try_into().unwrap()) as usize)
                    .min(self.max_cmd_bufs);
                if ret_start > cur_off
                    || ret_start.saturating_add(ret_size) < cur_off.saturating_add(chunk_len as u64)
                    || ret_nbufs == 0
                {
                    return Err(KernReturn::Failure);
                }

                let ret_entries = self.owner_task.vm.lock().read_user_bytes(
                    cmd_va + DI2_CMD_HEADER_SIZE as u64,
                    ret_nbufs * DI2_CMD_BUF_ENTRY_SIZE,
                )?;
                let mut skip = (cur_off - ret_start) as usize;
                let mut copied = 0usize;
                for k in 0..ret_nbufs {
                    if copied >= chunk_len {
                        break;
                    }
                    let pos = k * DI2_CMD_BUF_ENTRY_SIZE;
                    let b_va = u64::from_le_bytes(ret_entries[pos..pos + 8].try_into().unwrap());
                    let raw_len =
                        u32::from_le_bytes(ret_entries[pos + 8..pos + 12].try_into().unwrap())
                            as usize;
                    let b_len = if raw_len == 0 { sb_size } else { raw_len };
                    if skip >= b_len {
                        skip -= b_len;
                        continue;
                    }
                    let avail = b_len - skip;
                    let take = avail.min(chunk_len - copied);
                    let slice_bytes = self
                        .owner_task
                        .vm
                        .lock()
                        .read_user_bytes(b_va.saturating_add(skip as u64), take)?;
                    out[done + copied..done + copied + take].copy_from_slice(&slice_bytes);
                    skip = 0;
                    copied += take;
                }
                if copied != chunk_len {
                    return Err(KernReturn::Failure);
                }
                done += chunk_len;
            }
            Ok(())
        })();

        self.release_slot(slot_idx);
        result
    }

    /// Writes exact byte range `[byte_offset .. byte_offset + data.len()]` to `diskimagesiod`.
    pub fn write_bytes(&self, byte_offset: u64, data: &[u8]) -> Result<(), KernReturn> {
        if self.read_only {
            return Err(KernReturn::IoNotPrivileged);
        }
        if data.is_empty() {
            return Ok(());
        }
        let total = self.total_bytes();
        if byte_offset.saturating_add(data.len() as u64) > total {
            return Err(KernReturn::IoBadArgument);
        }
        let sb_size = (self.shared_buffer_size as usize).max(4096);
        let slot_buf_cap = self.bufs_per_slot.min(self.max_cmd_bufs).max(1);
        let max_chunk = (self.max_io_size as usize)
            .min(slot_buf_cap.saturating_mul(sb_size))
            .max(512);

        let slot_idx = self.acquire_slot()?;
        let slot_buf_base = self.shared_buffer_va.saturating_add(
            (slot_idx as u64)
                .saturating_mul(self.bufs_per_slot as u64)
                .saturating_mul(sb_size as u64),
        );
        let cmd_va = self
            .command_queue_va
            .saturating_add((slot_idx as u64).saturating_mul(self.command_size as u64));

        let mut done = 0usize;
        let result = (|| -> Result<(), KernReturn> {
            while done < data.len() {
                let cur_off = byte_offset + (done as u64);
                let chunk_len = (data.len() - done).min(max_chunk);
                let num_bufs = chunk_len.div_ceil(sb_size).clamp(1, slot_buf_cap);

                let mut cmd_buf =
                    vec![0u8; DI2_CMD_HEADER_SIZE + num_bufs * DI2_CMD_BUF_ENTRY_SIZE];
                cmd_buf[0..8].copy_from_slice(&cur_off.to_le_bytes());
                cmd_buf[8..16].copy_from_slice(&(chunk_len as u64).to_le_bytes());
                cmd_buf[16] = DI2_OP_WRITE;
                cmd_buf[17] = 0;
                cmd_buf[18..20].copy_from_slice(&(num_bufs as u16).to_le_bytes());
                cmd_buf[20..24].copy_from_slice(&(sb_size as u32).to_le_bytes());

                let mut rem = chunk_len;
                let mut src_off = done;
                for k in 0..num_bufs {
                    let take = rem.min(sb_size);
                    let b_va = slot_buf_base.saturating_add((k as u64) * (sb_size as u64));
                    self.owner_task
                        .vm
                        .lock()
                        .write_user_bytes(b_va, &data[src_off..src_off + take])?;
                    let pos = DI2_CMD_HEADER_SIZE + k * DI2_CMD_BUF_ENTRY_SIZE;
                    cmd_buf[pos..pos + 8].copy_from_slice(&b_va.to_le_bytes());
                    cmd_buf[pos + 8..pos + 12].copy_from_slice(&(take as u32).to_le_bytes());
                    src_off += take;
                    rem -= take;
                }

                self.owner_task.vm.lock().write_user_bytes(cmd_va, &cmd_buf)?;
                let status = self.dispatch_and_wait(slot_idx)?;
                if status != 0 {
                    return Err(KernReturn::Failure);
                }
                done += chunk_len;
            }
            Ok(())
        })();

        self.release_slot(slot_idx);
        result
    }

    pub fn flush(&self) -> Result<(), KernReturn> {
        if self.is_closed() || self.read_only {
            return Ok(());
        }
        let slot_idx = self.acquire_slot()?;
        let cmd_va = self
            .command_queue_va
            .saturating_add((slot_idx as u64).saturating_mul(self.command_size as u64));
        let mut cmd_buf = [0u8; DI2_CMD_HEADER_SIZE];
        cmd_buf[16] = DI2_OP_FLUSH;
        let res = (|| -> Result<(), KernReturn> {
            self.owner_task.vm.lock().write_user_bytes(cmd_va, &cmd_buf)?;
            let status = self.dispatch_and_wait(slot_idx)?;
            if status != 0 {
                return Err(KernReturn::Failure);
            }
            Ok(())
        })();
        self.release_slot(slot_idx);
        res
    }
}

fn format_uuid_be(u: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13],
        u[14], u[15]
    )
}

fn read_cstr_slice(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

struct DiskImages2DeviceState {
    entry: IrqSpinLock<Weak<RegistryEntry>>,
    registry: Weak<IoRegistry>,
    block_count: u64,
    block_size: u32,
    solid_state: bool,
    high_throughput: bool,
    instance_uuid: [u8; 16],
    disk_image_url: String,
    shadow_url: String,
    cache_url: IrqSpinLock<String>,
    session: IrqSpinLock<Option<Arc<DiskImages2Session>>>,
    probed: AtomicBool,
    attached_unit: AtomicU32,
}

impl DiskImages2DeviceState {
    fn maybe_probe_partitions(&self, _caller_pid: u32) -> Result<(), KernReturn> {
        let session_opt = self.session.lock().clone();
        let Some(session) = session_opt else {
            return Ok(());
        };
        if session.is_closed() {
            return Ok(());
        }
        let unit = self.attached_unit.load(Ordering::Acquire);
        if unit == u32::MAX {
            return Ok(());
        }
        if self
            .probed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        let hooks_opt = *DI2_HOOKS.lock();
        let Some(hooks) = hooks_opt else {
            return Ok(());
        };
        let Some(reg) = self.registry.upgrade() else {
            return Ok(());
        };
        let Some(dev_entry) = self.entry.lock().upgrade() else {
            return Ok(());
        };
        if let Err(e) = (hooks.on_probe)(&reg, &dev_entry, unit, &session) {
            self.probed.store(false, Ordering::Release);
            return Err(e);
        }
        Ok(())
    }
}

pub struct AppleDiskImageDeviceService {
    state: Arc<DiskImages2DeviceState>,
}

impl ServiceInstance for AppleDiskImageDeviceService {
    fn class_name(&self) -> &'static str {
        DI2_DEVICE_CLASS_NAME
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &[
            "IOBlockStorageDevice",
            "IOService",
            "IORegistryEntry",
            "OSObject",
        ]
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string(DI2_DEVICE_CLASS_NAME));
        out.insert(
            "IOUserClientClass",
            OsValue::string(DI2_DEVICE_USER_CLIENT_CLASS_NAME),
        );
        out.insert(
            "Protocol Characteristics",
            OsValue::Dict(vec![
                (
                    String::from("Physical Interconnect"),
                    OsValue::string("Virtual Interface"),
                ),
                (
                    String::from("Physical Interconnect Location"),
                    OsValue::string("Internal"),
                ),
            ]),
        );
        let medium = if self.state.solid_state {
            "Solid State"
        } else {
            "Rotational"
        };
        out.insert(
            "Device Characteristics",
            OsValue::Dict(vec![
                (String::from("Vendor Name"), OsValue::string("Apple")),
                (String::from("Product Name"), OsValue::string("Disk Image")),
                (String::from("Medium Type"), OsValue::string(medium)),
                (
                    String::from("Logical Block Size"),
                    OsValue::u64(self.state.block_size as u64),
                ),
                (
                    String::from("Physical Block Size"),
                    OsValue::u64(self.state.block_size as u64),
                ),
            ]),
        );
        if self.state.high_throughput {
            out.insert("High Throughput", OsValue::Bool(true));
        }
        if !self.state.disk_image_url.is_empty() {
            out.insert("DiskImageURL", OsValue::string(&self.state.disk_image_url));
        }
        if !self.state.shadow_url.is_empty() {
            out.insert("ShadowURL", OsValue::string(&self.state.shadow_url));
        }
        let cache_url = self.state.cache_url.lock().clone();
        if !cache_url.is_empty() {
            out.insert("CacheURL", OsValue::string(&cache_url));
        }
        if self.state.instance_uuid.iter().any(|&b| b != 0) {
            out.insert(
                "InstanceID",
                OsValue::string(&format_uuid_be(&self.state.instance_uuid)),
            );
        }
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        if connect_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Arc::new(DiDeviceIoUserClient {
            state: Arc::clone(&self.state),
            owner_task: IrqSpinLock::new(None),
            queue_depth: AtomicU32::new(0),
            notify_ports: IrqSpinLock::new(Vec::new()),
            session: IrqSpinLock::new(None),
            uc_entry: IrqSpinLock::new(None),
        }))
    }

    fn wait_quiet(&self, caller_pid: u32) -> Result<(), KernReturn> {
        self.state.maybe_probe_partitions(caller_pid)
    }
}

static DI_DEVICE_UC_METHODS: [MethodSpec; 5] = [
    // Selector 0: driverConnect(struct_in[0x440])
    MethodSpec {
        selector: 0,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(DI2_DRIVER_CONNECT_IN_SIZE),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    // Selector 1: complete_function_uc(scalar_in=[slot_idx, abs_errno])
    MethodSpec {
        selector: 1,
        scalar_in: CountSpec::Exact(2),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    // Selector 2: IOAllocatePortsArrayCallMethod(scalar_in=[req_depth], scalar_out=[actual_depth])
    MethodSpec {
        selector: 2,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    // Selector 3: fetchCacheStat(scalar_out=[hits, misses])
    MethodSpec {
        selector: 3,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(2),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    // Selector 4: fetchRequestsStat(struct_out[0x784])
    MethodSpec {
        selector: 4,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(DI2_FETCH_REQ_STATS_OUT_SIZE),
        allow_async: false,
    },
];

pub struct DiDeviceIoUserClient {
    state: Arc<DiskImages2DeviceState>,
    owner_task: IrqSpinLock<Option<Arc<MachTaskContext>>>,
    queue_depth: AtomicU32,
    notify_ports: IrqSpinLock<Vec<Option<Arc<IpcPort>>>>,
    session: IrqSpinLock<Option<Arc<DiskImages2Session>>>,
    uc_entry: IrqSpinLock<Option<Arc<RegistryEntry>>>,
}

impl UserClient for DiDeviceIoUserClient {
    fn client_class_name(&self) -> &'static str {
        DI2_DEVICE_USER_CLIENT_CLASS_NAME
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &DI_DEVICE_UC_METHODS
    }

    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.state.entry.lock().upgrade()
    }

    fn bind_owner_task(&self, task: Arc<MachTaskContext>) {
        *self.owner_task.lock() = Some(task);
    }

    fn register_notification_port_arc(
        &self,
        notify_type: u32,
        port: Arc<IpcPort>,
        _refcon: u64,
    ) -> Result<(), KernReturn> {
        let idx = notify_type as usize;
        let mut ports = self.notify_ports.lock();
        if idx >= ports.len() {
            if idx >= DI2_MAX_QUEUE_DEPTH {
                return Err(KernReturn::IoBadArgument);
            }
            ports.resize(idx + 1, None);
        }
        ports[idx] = Some(port);
        Ok(())
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            2 => {
                let req = args.scalars_in[0] as usize;
                let depth = req.clamp(1, DI2_MAX_QUEUE_DEPTH);
                self.queue_depth.store(depth as u32, Ordering::Release);
                let mut ports = self.notify_ports.lock();
                ports.clear();
                ports.resize(depth, None);
                args.scalars_out.clear();
                args.scalars_out.push(depth as u64);
                Ok(())
            }
            0 => {
                let s = args.struct_in;
                let abi_ver = u32::from_le_bytes(s[0..4].try_into().unwrap());
                if abi_ver != 9 {
                    return Err(KernReturn::IoBadArgument);
                }
                let command_queue_va = u64::from_le_bytes(s[0x20..0x28].try_into().unwrap());
                let shared_buffer_va = u64::from_le_bytes(s[0x28..0x30].try_into().unwrap());
                let max_io_size = u32::from_le_bytes(s[0x30..0x34].try_into().unwrap());
                let shared_buffer_size = u32::from_le_bytes(s[0x34..0x38].try_into().unwrap());
                let extra_buffers = u16::from_le_bytes(s[0x38..0x3a].try_into().unwrap()) as usize;
                let num_shared_buffers =
                    u16::from_le_bytes(s[0x3c..0x3e].try_into().unwrap()) as usize;
                let read_only = s[0x3e] != 0;

                if command_queue_va < 0x1000
                    || shared_buffer_va < 0x1000
                    || max_io_size == 0
                    || shared_buffer_size == 0
                {
                    return Err(KernReturn::IoBadArgument);
                }

                let depth = (self.queue_depth.load(Ordering::Acquire) as usize).max(1);
                let ports: Vec<Arc<IpcPort>> = {
                    let g = self.notify_ports.lock();
                    if g.len() < depth {
                        return Err(KernReturn::IoNotReady);
                    }
                    let mut out = Vec::with_capacity(depth);
                    for p_opt in g.iter().take(depth) {
                        let Some(p) = p_opt else {
                            return Err(KernReturn::IoNotReady);
                        };
                        out.push(Arc::clone(p));
                    }
                    out
                };

                let owner_task = self
                    .owner_task
                    .lock()
                    .clone()
                    .ok_or(KernReturn::IoNotReady)?;
                let owner_pid = owner_task.pid;

                let cache_url = read_cstr_slice(&s[0x40..0x440]);
                if !cache_url.is_empty() {
                    *self.state.cache_url.lock() = cache_url;
                }
                let image_url = self.state.disk_image_url.clone();

                let base_bufs = (max_io_size as usize).div_ceil(shared_buffer_size as usize);
                let max_cmd_bufs = base_bufs.saturating_add(extra_buffers).max(1);
                let command_size = DI2_CMD_HEADER_SIZE + max_cmd_bufs * DI2_CMD_BUF_ENTRY_SIZE;
                let bufs_per_slot = (num_shared_buffers / depth).max(1);

                let mut slots = Vec::with_capacity(depth);
                for _ in 0..depth {
                    slots.push(CommandSlotState::new());
                }

                let session = Arc::new(DiskImages2Session {
                    owner_task,
                    owner_pid,
                    ports,
                    slots,
                    command_queue_va,
                    command_size,
                    max_cmd_bufs,
                    shared_buffer_va,
                    max_io_size,
                    shared_buffer_size,
                    bufs_per_slot,
                    block_count: self.state.block_count,
                    block_size: self.state.block_size,
                    read_only,
                    closed: AtomicBool::new(false),
                });

                *self.session.lock() = Some(Arc::clone(&session));
                *self.state.session.lock() = Some(Arc::clone(&session));

                if let Some(dev_entry) = self.state.entry.lock().upgrade() {
                    let mut uc_props = PropMap::new();
                    uc_props.insert("CFBundleIdentifier", OsValue::string(DI2_BUNDLE_ID));
                    uc_props.insert("IOName", OsValue::string(DI2_DEVICE_USER_CLIENT_CLASS_NAME));
                    uc_props.insert(
                        "IOUserClientCreator",
                        OsValue::string(&format!("pid {}, diskimagesiod", owner_pid)),
                    );
                    let uc_node = RegistryEntry::new(
                        DI2_DEVICE_USER_CLIENT_CLASS_NAME,
                        DI2_DEVICE_USER_CLIENT_CLASS_NAME,
                        uc_props,
                    );
                    if let Some(old_uc) = self.uc_entry.lock().replace(Arc::clone(&uc_node)) {
                        dev_entry.detach_child(&old_uc);
                    }
                    RegistryEntry::attach_child(&dev_entry, uc_node);
                }

                let hooks_opt = *DI2_HOOKS.lock();
                if let (Some(hooks), Some(reg), Some(dev_entry)) = (
                    hooks_opt,
                    self.state.registry.upgrade(),
                    self.state.entry.lock().upgrade(),
                ) {
                    let attached = (hooks.on_connect)(DiskImages2ConnectRequest {
                        device_entry: dev_entry,
                        registry: reg,
                        session,
                        block_count: self.state.block_count,
                        block_size: self.state.block_size,
                        read_only,
                        solid_state: self.state.solid_state,
                        instance_uuid: self.state.instance_uuid,
                        image_url,
                    })?;
                    self.state
                        .attached_unit
                        .store(attached.bsd_unit, Ordering::Release);
                }
                Ok(())
            }
            1 => {
                let slot_idx = args.scalars_in[0] as usize;
                let abs_errno = args.scalars_in[1];
                let sess = self.session.lock().clone().ok_or(KernReturn::IoNotReady)?;
                sess.complete_slot(slot_idx, abs_errno)
            }
            3 => {
                args.scalars_out.clear();
                args.scalars_out.push(0);
                args.scalars_out.push(0);
                Ok(())
            }
            4 => {
                args.struct_out.clear();
                args.struct_out.resize(DI2_FETCH_REQ_STATS_OUT_SIZE, 0);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn on_client_close(&self) {
        if let Some(sess) = self.session.lock().take() {
            sess.mark_closed();
        }
        if let Some(sess) = self.state.session.lock().take() {
            sess.mark_closed();
        }
        let unit = self.state.attached_unit.swap(u32::MAX, Ordering::AcqRel);
        if unit != u32::MAX {
            let hooks_opt = *DI2_HOOKS.lock();
            if let (Some(hooks), Some(reg), Some(dev_entry)) = (
                hooks_opt,
                self.state.registry.upgrade(),
                self.state.entry.lock().upgrade(),
            ) {
                (hooks.on_close)(&reg, &dev_entry, unit);
            }
        }
        if let Some(dev_entry) = self.state.entry.lock().upgrade() {
            if let Some(uc_node) = self.uc_entry.lock().take() {
                dev_entry.detach_child(&uc_node);
            }
            if let Some(parent) = dev_entry.parent() {
                parent.detach_child(&dev_entry);
            }
            if let Some(reg) = self.state.registry.upgrade() {
                reg.notify_service_terminated(&dev_entry);
            }
        }
    }
}

static DI2_CONTROLLER_UC_METHODS: [MethodSpec; 2] = [
    // Selector 0: createDevice(struct_in[0x840], struct_out[0x0c])
    MethodSpec {
        selector: 0,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(DI2_CREATE_DEVICE_IN_SIZE),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(DI2_CREATE_DEVICE_OUT_SIZE),
        allow_async: false,
    },
    // Selector 1: setQuarantine / metadata(struct_in[..=8192])
    MethodSpec {
        selector: 1,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Max(8192),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
];

pub struct AppleDiskImagesControllerService {
    self_entry: IrqSpinLock<Weak<RegistryEntry>>,
    registry: IrqSpinLock<Weak<IoRegistry>>,
}

impl Default for AppleDiskImagesControllerService {
    fn default() -> Self {
        Self {
            self_entry: IrqSpinLock::new(Weak::new()),
            registry: IrqSpinLock::new(Weak::new()),
        }
    }
}

impl AppleDiskImagesControllerService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    pub fn bind_entry(&self, entry: &Arc<RegistryEntry>) {
        *self.self_entry.lock() = Arc::downgrade(entry);
    }
    pub fn bind_registry(&self, registry: &Arc<IoRegistry>) {
        *self.registry.lock() = Arc::downgrade(registry);
    }
}

impl ServiceInstance for AppleDiskImagesControllerService {
    fn class_name(&self) -> &'static str {
        DI2_CONTROLLER_CLASS_NAME
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string(DI2_CONTROLLER_CLASS_NAME));
        out.insert(
            "IOUserClientClass",
            OsValue::string(DI2_CONTROLLER_USER_CLIENT_CLASS_NAME),
        );
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        if connect_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Arc::new(AppleDiskImagesControllerUserClient {
            entry: self.self_entry.lock().clone(),
            registry: self.registry.lock().clone(),
        }))
    }
}

pub struct AppleDiskImagesControllerUserClient {
    entry: Weak<RegistryEntry>,
    registry: Weak<IoRegistry>,
}

impl UserClient for AppleDiskImagesControllerUserClient {
    fn client_class_name(&self) -> &'static str {
        DI2_CONTROLLER_USER_CLIENT_CLASS_NAME
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &DI2_CONTROLLER_UC_METHODS
    }

    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.entry.upgrade()
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            0 => {
                let s = args.struct_in;
                let abi_ver = u32::from_le_bytes(s[0..4].try_into().unwrap());
                if abi_ver != 9 {
                    return Err(KernReturn::IoBadArgument);
                }
                let flags = s[7];
                let solid_state = (flags & 1) != 0;
                let high_throughput = (flags & 2) != 0;
                let block_count = u64::from_le_bytes(s[8..16].try_into().unwrap());
                let block_size = u32::from_le_bytes(s[16..20].try_into().unwrap());
                if block_count == 0
                    || !(512..=65_536).contains(&block_size)
                    || !block_size.is_power_of_two()
                {
                    return Err(KernReturn::IoBadArgument);
                }
                let mut instance_uuid = [0u8; 16];
                instance_uuid.copy_from_slice(&s[0x28..0x38]);
                let disk_image_url = read_cstr_slice(&s[0x40..0x440]);
                let shadow_url = read_cstr_slice(&s[0x440..0x840]);

                let ctrl_entry = self.entry.upgrade().ok_or(KernReturn::IoNotReady)?;
                let state = Arc::new(DiskImages2DeviceState {
                    entry: IrqSpinLock::new(Weak::new()),
                    registry: self.registry.clone(),
                    block_count,
                    block_size,
                    solid_state,
                    high_throughput,
                    instance_uuid,
                    disk_image_url,
                    shadow_url,
                    cache_url: IrqSpinLock::new(String::new()),
                    session: IrqSpinLock::new(None),
                    probed: AtomicBool::new(false),
                    attached_unit: AtomicU32::new(u32::MAX),
                });
                let dev_svc = Arc::new(AppleDiskImageDeviceService {
                    state: Arc::clone(&state),
                });
                let dev_entry = ctrl_entry.publish_named_child(
                    DI2_DEVICE_CLASS_NAME,
                    DI2_BUNDLE_ID,
                    dev_svc as Arc<dyn ServiceInstance>,
                );
                *state.entry.lock() = Arc::downgrade(&dev_entry);

                args.struct_out.clear();
                args.struct_out
                    .extend_from_slice(&dev_entry.entry_id().to_le_bytes());
                // +0x08: `isNewDevice` (`1` = newly created, `0` = attaching to existing device).
                args.struct_out.extend_from_slice(&[1u8, 0, 0, 0]);
                Ok(())
            }
            1 => Ok(()),
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}

/// Publishes `AppleDiskImagesController` (`bundle_id = "com.apple.driver.DiskImages2"`)
/// under `/IOResources` idempotently.
pub fn publish_apple_disk_images_controller(registry: &Arc<IoRegistry>) -> Arc<RegistryEntry> {
    let io_res = registry.io_resources_entry();
    if let Some(existing) = io_res
        .children()
        .into_iter()
        .find(|c| c.class_name() == DI2_CONTROLLER_CLASS_NAME)
    {
        return existing;
    }
    let svc = AppleDiskImagesControllerService::new();
    svc.bind_registry(registry);
    let entry = io_res.publish_named_child(
        DI2_CONTROLLER_CLASS_NAME,
        DI2_BUNDLE_ID,
        Arc::clone(&svc) as Arc<dyn ServiceInstance>,
    );
    svc.bind_entry(&entry);
    entry
}
