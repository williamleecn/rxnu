#![forbid(unsafe_code)]

//! Stage M153 (`v29.3.0`) of Phase XXXI — Darwin IOKit `IOAcceleratorFamily2` / `IOFramebuffer`
//! (`/dev/ioaccel0`), `MTLSharedEvent` 64-Bit Monotonic Timeline Fence, W^X Command Buffer
//! Sanitizer, and `CVDisplayLink` VBlank Phase Bus:
//! - Monotonic 64-bit `MTLSharedEvent` Timeline Fence Allocation, Monotonic Signaling, & Query
//! - Strict W^X Shader Command Buffer Security Gate (`IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER`
//!   -> `wx_cmd_rejects++` & `Err(Errno::Eacces)`)
//! - `CVDisplayLink` 60 Hz (`16_666_667` ns) VBlank Phase Sequence Progression
//! - Crash-Safe Process Exit Event Reclamation (`on_process_exit`) and `sysctl [1, 234]`
//!   (`kern.ioaccel_vblank_summary`).

pub use crate::ioaccel_vblank_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/ioaccel0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_IOACCEL_VBLANK: IoAccelVblankSubsystem = IoAccelVblankSubsystem::new();

#[derive(Clone, Copy)]
struct MtlSharedEventEntry {
    owner_pid: u32,
    value: u64,
}

struct IoAccelTable {
    next_event_id: u32,
    events: BTreeMap<u32, MtlSharedEventEntry>,
}

impl IoAccelTable {
    const fn new() -> Self {
        Self {
            next_event_id: 1,
            events: BTreeMap::new(),
        }
    }
}

/// Kernel-wide Stage M153 (`v29.3.0`) Darwin IOKit `IOAcceleratorFamily2` / `IOFramebuffer`
/// (`/dev/ioaccel0`), `MTLSharedEvent` timeline fence, W^X command buffer sanitizer, and
/// `CVDisplayLink` VBlank phase bus subsystem.
struct IoAccelTrackedRwLock {
    inner: IrqRwLock<IoAccelTable>,
    active_items: AtomicUsize,
}

struct IoAccelTrackedRwLockWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, IoAccelTable>,
    active_items: &'a AtomicUsize,
}

impl core::ops::Deref for IoAccelTrackedRwLockWriteGuard<'_> {
    type Target = IoAccelTable;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for IoAccelTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for IoAccelTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let s = &*self.guard;
        self.active_items.store(s.events.len(), Ordering::Release);
    }
}

impl IoAccelTrackedRwLock {
    const fn new(inner: IoAccelTable) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, IoAccelTable> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> IoAccelTrackedRwLockWriteGuard<'_> {
        IoAccelTrackedRwLockWriteGuard {
            guard: self.inner.write(),
            active_items: &self.active_items,
        }
    }
}

pub struct IoAccelVblankSubsystem {
    table: IoAccelTrackedRwLock,
    vblank_seq: AtomicU64,
    events_created: AtomicU64,
    fence_signals: AtomicU64,
    cmd_submissions: AtomicU64,
    wx_cmd_rejects: AtomicU64,
}

impl Default for IoAccelVblankSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IoAccelVblankSubsystem {
    /// Const-constructible `IoAccelVblankSubsystem` with empty `MTLSharedEvent` table and zeroed telemetry.
    pub const fn new() -> Self {
        Self {
            table: IoAccelTrackedRwLock::new(IoAccelTable::new()),
            vblank_seq: AtomicU64::new(0),
            events_created: AtomicU64::new(0),
            fence_signals: AtomicU64::new(0),
            cmd_submissions: AtomicU64::new(0),
            wx_cmd_rejects: AtomicU64::new(0),
        }
    }

    /// Allocates a new 64-bit monotonic `MTLSharedEvent` owned by `pid`:
    /// - Rejects `pid == 0` with `Err(Errno::Einval)`.
    /// - Allocates monotonic `event_id >= 1`, seeds `initial_value`, and increments `events_created`.
    pub fn create_shared_event_raw(&self, pid: u32, initial_value: u64) -> BsdResult<u32> {
        if pid == 0 {
            return Err(Errno::Einval);
        }
        let event_id = {
            let mut tbl = self.table.write();
            if tbl.next_event_id == 0 {
                tbl.next_event_id = 1;
            }
            let id = tbl.next_event_id;
            tbl.next_event_id = tbl.next_event_id.checked_add(1).ok_or(Errno::Enomem)?;
            tbl.events.insert(
                id,
                MtlSharedEventEntry {
                    owner_pid: pid,
                    value: initial_value,
                },
            );
            id
        };
        self.events_created.fetch_add(1, Ordering::Relaxed);
        Ok(event_id)
    }

    /// Monotonically signals an existing `MTLSharedEvent` to `new_value`:
    /// - Returns `Err(Errno::Enoent)` if `event_id` does not exist.
    /// - Returns `Err(Errno::Einval)` if `new_value < current_value` (monotonic timeline invariant).
    /// - Updates the timeline fence value, increments `fence_signals`, and returns `Ok(new_value)`.
    pub fn signal_shared_event_raw(&self, event_id: u32, new_value: u64) -> BsdResult<u64> {
        {
            let mut tbl = self.table.write();
            let entry = tbl.events.get_mut(&event_id).ok_or(Errno::Enoent)?;
            if new_value < entry.value {
                return Err(Errno::Einval);
            }
            entry.value = new_value;
        }
        self.fence_signals.fetch_add(1, Ordering::Relaxed);
        Ok(new_value)
    }

    /// Queries the current 64-bit timeline fence value of `event_id` (`Err(Errno::Enoent)` if missing).
    pub fn query_shared_event_raw(&self, event_id: u32) -> BsdResult<u64> {
        let tbl = self.table.read();
        let entry = tbl.events.get(&event_id).ok_or(Errno::Enoent)?;
        Ok(entry.value)
    }

    /// Validates and submits an `IOAcceleratorFamily2` GPU command buffer synchronized to `event_id`:
    /// - Rejects `pid == 0`, `cmd_bytes == 0`, `prot_flags == 0`, or `(prot_flags & !0x7) != 0` with `Err(Errno::Einval)`.
    /// - Enforces the W^X Shader Gate: if `(prot_flags & (IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER))`
    ///   equals `IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER`, increments `wx_cmd_rejects` and returns `Err(Errno::Eacces)`.
    /// - Verifies `event_id` exists (`Err(Errno::Enoent)`), advances `event` timeline by `+1`,
    ///   advances `vblank_seq` by `+1`, increments `cmd_submissions`, and returns `Ok(vblank_seq)`.
    pub fn submit_command_buffer_raw(
        &self,
        pid: u32,
        event_id: u32,
        prot_flags: u32,
        cmd_bytes: u64,
    ) -> BsdResult<u64> {
        if pid == 0
            || cmd_bytes == 0
            || prot_flags == 0
            || (prot_flags & !IOACCEL_MEM_VALID_MASK) != 0
        {
            return Err(Errno::Einval);
        }
        if (prot_flags & IOACCEL_MEM_WX_MASK) == IOACCEL_MEM_WX_MASK {
            self.wx_cmd_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eacces);
        }
        let seq = {
            let mut tbl = self.table.write();
            let entry = tbl.events.get_mut(&event_id).ok_or(Errno::Enoent)?;
            if entry.owner_pid != 0 && entry.owner_pid != pid {
                return Err(Errno::Eperm);
            }
            entry.value = entry.value.saturating_add(1);
            self.vblank_seq
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1)
        };
        self.cmd_submissions.fetch_add(1, Ordering::Relaxed);
        Ok(seq)
    }

    /// Serves a newline-terminated human-readable `/dev/ioaccel0` telemetry snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let line = format!("{}\n", self.format_summary());
        let bytes = line.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/ioaccel0`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Darwin `/dev/ioaccel0` character device `ioctl` commands:
    /// - `IOACCEL_IOC_SHARED_EVENT` (`0xC018_4701`): creates (`op = 1`), signals (`op = 2`), or
    ///   queries (`op = 3`) a 64-bit monotonic `MTLSharedEvent`.
    /// - `IOACCEL_IOC_SUBMIT_CMD` (`0xC018_4702`): enforces W^X shader command buffer rules,
    ///   advances `MTLSharedEvent` + `CVDisplayLink` VBlank phase sequence, and writes `out_vblank_seq`.
    pub fn ioctl_dev_ioaccel0(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            IOACCEL_IOC_SHARED_EVENT => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, MTL_SHARED_EVENT_WIRE_LEN)?;
                let mut req = MtlSharedEventWire::decode(&raw).ok_or(Errno::Einval)?;
                match req.op {
                    MTL_SHARED_EVENT_OP_CREATE => {
                        let id = self.create_shared_event_raw(proc.pid, req.signal_value)?;
                        req.event_id = id;
                        req.out_current_value = req.signal_value;
                    }
                    MTL_SHARED_EVENT_OP_SIGNAL => {
                        let cur = self.signal_shared_event_raw(req.event_id, req.signal_value)?;
                        req.out_current_value = cur;
                    }
                    MTL_SHARED_EVENT_OP_QUERY => {
                        let cur = self.query_shared_event_raw(req.event_id)?;
                        req.out_current_value = cur;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            IOACCEL_IOC_SUBMIT_CMD => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, IOACCEL_CMD_SUBMIT_WIRE_LEN)?;
                let mut req = IoAccelCmdSubmitWire::decode(&raw).ok_or(Errno::Einval)?;
                let seq = self.submit_command_buffer_raw(
                    proc.pid,
                    req.event_id,
                    req.prot_flags,
                    req.cmd_bytes,
                )?;
                req.out_vblank_seq = seq;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Crash-safe process exit cleanup: reclaims all `MTLSharedEvent` objects owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.table.active_count() == 0 {
            return;
        }
        let has_pid = self
            .table
            .read()
            .events
            .values()
            .any(|entry| entry.owner_pid == pid);
        if !has_pid {
            return;
        }
        let mut tbl = self.table.write();
        tbl.events.retain(|_, entry| entry.owner_pid != pid);
    }

    #[inline]
    pub fn active_events_count(&self) -> usize {
        self.table.read().events.len()
    }

    #[inline]
    pub fn vblank_sequence(&self) -> u64 {
        self.vblank_seq.load(Ordering::Relaxed)
    }

    /// Nominal `CVDisplayLink` 60 Hz (`16_666_667` ns) monotonic VBlank presentation timestamp.
    #[inline]
    pub fn vblank_timestamp_ns(&self) -> u64 {
        self.vblank_sequence()
            .saturating_mul(CVDISPLAYLINK_REFRESH_60HZ_NS)
    }

    #[inline]
    pub fn events_created_count(&self) -> u64 {
        self.events_created.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fence_signals_count(&self) -> u64 {
        self.fence_signals.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cmd_submissions_count(&self) -> u64 {
        self.cmd_submissions.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn wx_cmd_rejects_count(&self) -> u64 {
        self.wx_cmd_rejects.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.ioaccel_vblank_summary` (`[1, 234]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_events={} vblank_seq={} events_created={} fence_signals={} cmd_submits={} wx_rejects={}",
            self.active_events_count(),
            self.vblank_sequence(),
            self.events_created_count(),
            self.fence_signals_count(),
            self.cmd_submissions_count(),
            self.wx_cmd_rejects_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase31Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
