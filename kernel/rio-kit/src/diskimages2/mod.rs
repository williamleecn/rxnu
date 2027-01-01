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

use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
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

static HAS_DI2_HOOKS: AtomicBool = AtomicBool::new(false);
static DI2_HOOKS_INNER: IrqRwLock<Option<DiskImages2Hooks>> = IrqRwLock::new(None);

pub(super) struct Di2HooksGuard(Option<DiskImages2Hooks>);

impl core::ops::Deref for Di2HooksGuard {
    type Target = Option<DiskImages2Hooks>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub(super) struct Di2HooksSlot;

impl Di2HooksSlot {
    #[inline]
    pub(super) fn get(&self) -> Option<DiskImages2Hooks> {
        if !HAS_DI2_HOOKS.load(Ordering::Acquire) {
            return None;
        }
        *DI2_HOOKS_INNER.read()
    }

    #[inline]
    pub(super) fn lock(&self) -> Di2HooksGuard {
        Di2HooksGuard(self.get())
    }
}

pub(super) static DI2_HOOKS: Di2HooksSlot = Di2HooksSlot;

pub fn has_diskimages2_hooks() -> bool {
    HAS_DI2_HOOKS.load(Ordering::Acquire)
}

pub fn diskimages2_hooks() -> Option<DiskImages2Hooks> {
    DI2_HOOKS.get()
}

pub fn register_diskimages2_hooks(hooks: DiskImages2Hooks) {
    *DI2_HOOKS_INNER.write() = Some(hooks);
    HAS_DI2_HOOKS.store(true, Ordering::Release);
}

pub fn clear_diskimages2_hooks() {
    HAS_DI2_HOOKS.store(false, Ordering::Release);
    *DI2_HOOKS_INNER.write() = None;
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

pub(super) fn format_uuid_be(u: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13],
        u[14], u[15]
    )
}

pub(super) fn read_cstr_slice(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}


mod device_service;
mod user_clients;

pub use device_service::AppleDiskImageDeviceService;
pub use user_clients::{
    publish_apple_disk_images_controller, AppleDiskImagesControllerService,
    AppleDiskImagesControllerUserClient, DiDeviceIoUserClient,
};
