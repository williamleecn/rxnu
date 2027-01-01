#![forbid(unsafe_code)]

//! Stage M168 (`v32.3.0`) of Phase XXXIV — Darwin IOKit `IOReporter` Multi-Channel Structured
//! Hardware Telemetry (`IOSimpleReporter` / `IOStateReporter` / `IOHistogramReporter` 64B
//! Snapshots) & `MIG 2807 IOServiceAddInterestNotification` Subscription Bus (`/dev/ioreport`):
//! - Multi-Channel `IOReport` Hardware Telemetry Registry (`IOREPORT_MAX_CHANNELS = 64`),
//!   enforcing `caller_euid == 0` on sample recording (`IOREP_OP_RECORD_SAMPLE`) while serving
//!   lock-consistent unprivileged 64-byte channel snapshots (`IOREP_OP_READ_SNAPSHOT`)
//! - `MIG 2807 IOServiceAddInterestNotification` Event Bus (`IOREPORT_MAX_SUBSCRIPTIONS = 64`,
//!   `IOREPORT_SUB_QUEUE_CAP = 64`), per-PID subscription ownership, privileged multi-subscriber
//!   fanout broadcast (`IOINT_OP_POST_EVENT`), and FIFO dequeue (`IOINT_OP_DEQUEUE_EVENT`)
//! - Crash-safe `on_process_exit(pid)` subscription teardown preserving kernel `IOReport`
//!   hardware telemetry channels across user process exits, and `sysctl [1, 249]`
//!   (`kern.iokit_reporter_summary`).

#[path = "iokit_reporter_p65.rs"]
mod iokit_reporter_p65;

pub use crate::iokit_reporter_consts::*;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};
use crate::errno::{BsdResult, Errno};

#[path = "iokit_reporter_ext.rs"]
mod iokit_reporter_ext;





/// Global static `/dev/ioreport` subsystem instance for kernel drivers and VFS/sysctl callers.
pub static GLOBAL_IOKIT_REPORTER: IoKitReporterSubsystem = IoKitReporterSubsystem::new();

/// Read-only snapshot of an active kernel `IOReport` telemetry channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoReportChannelSnapshot {
    pub channel_id: u64,
    pub registry_entry_id: u64,
    pub format: u8,
    pub current_state_index: u8,
    pub category: u16,
    pub sample_count: u64,
    pub simple_val: u64,
    pub state_residency: [u64; IOREPORT_STATE_SLOT_COUNT],
    pub accum_latency: u64,
    pub hist: [u32; IOREPORT_HIST_BUCKET_COUNT],
}

/// Read-only snapshot of an active `MIG 2807 IOServiceAddInterestNotification` subscription.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoServiceInterestSubSnapshot {
    pub sub_id: u32,
    pub owner_pid: u32,
    pub registry_entry_id: u64,
    pub interest_type: u32,
    pub pending_events: usize,
}

#[derive(Clone, Copy, Debug)]
struct IoReportChannelState {
    channel_id: u64,
    registry_entry_id: u64,
    format: u8,
    current_state_index: u8,
    category: u16,
    sample_count: u64,
    simple_val: u64,
    state_residency: [u64; IOREPORT_STATE_SLOT_COUNT],
    accum_latency: u64,
    hist: [u32; IOREPORT_HIST_BUCKET_COUNT],
}

impl IoReportChannelState {
    #[inline]
    const fn new(
        channel_id: u64,
        registry_entry_id: u64,
        format: u8,
        state_index: u8,
        category: u16,
    ) -> Self {
        Self {
            channel_id,
            registry_entry_id,
            format,
            current_state_index: if format == IOREPORT_FMT_STATE {
                state_index
            } else {
                0
            },
            category,
            sample_count: 0,
            simple_val: 0,
            state_residency: [0; IOREPORT_STATE_SLOT_COUNT],
            accum_latency: 0,
            hist: [0; IOREPORT_HIST_BUCKET_COUNT],
        }
    }

    #[inline]
    fn populate_wire_outputs(&self, wire: &mut IoReportChannelSampleWire) {
        wire.format = self.format;
        wire.state_index = self.current_state_index;
        wire.category = self.category;
        wire.registry_entry_id = self.registry_entry_id;
        match self.format {
            IOREPORT_FMT_SIMPLE => {
                wire.out_total_count = self.simple_val;
                wire.out_accum_or_residency = self.sample_count;
                wire.out_hist_b0 = 0;
                wire.out_hist_b1 = 0;
                wire.out_hist_b2 = 0;
                wire.out_hist_b3 = 0;
            }
            IOREPORT_FMT_STATE => {
                let idx = (self.current_state_index as usize)
                    .min(IOREPORT_STATE_SLOT_COUNT.saturating_sub(1));
                wire.out_total_count = self.sample_count;
                wire.out_accum_or_residency = self.state_residency[idx];
                wire.out_hist_b0 = 0;
                wire.out_hist_b1 = 0;
                wire.out_hist_b2 = 0;
                wire.out_hist_b3 = 0;
            }
            IOREPORT_FMT_HISTOGRAM => {
                wire.out_total_count = self.sample_count;
                wire.out_accum_or_residency = self.accum_latency;
                wire.out_hist_b0 = self.hist[0];
                wire.out_hist_b1 = self.hist[1];
                wire.out_hist_b2 = self.hist[2];
                wire.out_hist_b3 = self.hist[3];
            }
            _ => {}
        }
    }
}

struct InterestSubscriptionState {
    sub_id: u32,
    owner_pid: u32,
    registry_entry_id: u64,
    interest_type: u32,
    queue: VecDeque<u32>,
}

struct IoKitReporterTable {
    next_sub_id: u32,
    channels: BTreeMap<u64, IoReportChannelState>,
    subscriptions: Vec<InterestSubscriptionState>,
}

impl IoKitReporterTable {
    const fn new() -> Self {
        Self {
            next_sub_id: 1,
            channels: BTreeMap::new(),
            subscriptions: Vec::new(),
        }
    }

    fn alloc_sub_id(&mut self) -> BsdResult<u32> {
        let start = if self.next_sub_id == 0 {
            1
        } else {
            self.next_sub_id
        };
        let mut candidate = start;
        loop {
            if candidate != 0 && !self.subscriptions.iter().any(|s| s.sub_id == candidate) {
                self.next_sub_id = if candidate == u32::MAX {
                    1
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate == u32::MAX {
                1
            } else {
                candidate + 1
            };
            if candidate == start {
                return Err(Errno::Enomem);
            }
        }
    }
}

/// Kernel-wide Stage M168 (`v32.3.0`) Darwin IOKit `IOReporter` Multi-Channel Structured Hardware
/// Telemetry & `MIG 2807 IOServiceAddInterestNotification` Subscription Bus (`/dev/ioreport`).

struct ActiveTrackedRwLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: Option<IrqRwWriteGuard<'a, T>>,
    active: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard dropped")
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard dropped")
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let count = (self.count_fn)(&*guard);
            self.active.store(count, Ordering::Release);
            drop(guard);
        }
    }
}

impl<T> ActiveTrackedRwLock<T> {
    #[inline]
    const fn new(data: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(data),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: Some(self.inner.write()),
            active: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

pub struct IoKitReporterSubsystem {
    table: ActiveTrackedRwLock<IoKitReporterTable>,
    sample_updates: AtomicU64,
    interest_events: AtomicU64,
    unpriv_denials: AtomicU64,
}

impl Default for IoKitReporterSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IoKitReporterSubsystem {
    /// Const-constructible `IoKitReporterSubsystem` with empty channel & subscription tables.
    pub const fn new() -> Self {
        Self {
            table: ActiveTrackedRwLock::new(IoKitReporterTable::new(), |tbl| tbl.subscriptions.len()),
            sample_updates: AtomicU64::new(0),
            interest_events: AtomicU64::new(0),
            unpriv_denials: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/ioreport` buffer-oriented `ioctl` commands:
    /// - `IOREP_IOC_UPDATE_SAMPLE` (`0xC040_4901`, `64` bytes): records a hardware telemetry
    ///   sample (`IOREP_OP_RECORD_SAMPLE`, requiring `caller_euid == 0`) or reads an unprivileged
    ///   64-byte channel snapshot (`IOREP_OP_READ_SNAPSHOT`).
    /// - `IOREP_IOC_INTEREST_NOTIFY` (`0xC020_4902`, `32` bytes): subscribes (`IOINT_OP_SUBSCRIBE`),
    ///   posts a privileged `MIG 2807` fanout event (`IOINT_OP_POST_EVENT`, requiring
    ///   `caller_euid == 0`), or dequeues a pending notification (`IOINT_OP_DEQUEUE_EVENT`).
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            IOREP_IOC_UPDATE_SAMPLE => {
                let mut req =
                    IoReportChannelSampleWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    IOREP_OP_RECORD_SAMPLE => {
                        self.handle_record_sample(caller_euid, &mut req)?;
                    }
                    IOREP_OP_READ_SNAPSHOT => {
                        self.handle_read_snapshot(&mut req)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..IOREPORT_SAMPLE_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(IOREPORT_SAMPLE_WIRE_LEN)
            }
            IOREP_IOC_INTEREST_NOTIFY => {
                let mut req = IoServiceInterestWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    IOINT_OP_SUBSCRIBE => {
                        self.handle_subscribe(caller_pid, &mut req)?;
                    }
                    IOINT_OP_POST_EVENT => {
                        self.handle_post_event(caller_euid, &mut req)?;
                    }
                    IOINT_OP_DEQUEUE_EVENT => {
                        self.handle_dequeue_event(caller_pid, &mut req)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..IOSERVICE_INTEREST_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(IOSERVICE_INTEREST_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_record_sample(
        &self,
        caller_euid: u32,
        req: &mut IoReportChannelSampleWire,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if req.channel_id == 0
            || !is_valid_ioreport_format(req.format)
            || !is_valid_ioreport_category(req.category)
        {
            return Err(Errno::Einval);
        }
        if req.format == IOREPORT_FMT_STATE
            && (req.state_index as usize) >= IOREPORT_STATE_SLOT_COUNT
        {
            return Err(Errno::Einval);
        }

        {
            let mut tbl = self.table.write();
            if let Some(existing) = tbl.channels.get(&req.channel_id) {
                if existing.format != req.format {
                    return Err(Errno::Einval);
                }
            } else if tbl.channels.len() >= IOREPORT_MAX_CHANNELS {
                return Err(Errno::Enospc);
            }

            let ch = tbl.channels.entry(req.channel_id).or_insert_with(|| {
                IoReportChannelState::new(
                    req.channel_id,
                    req.registry_entry_id,
                    req.format,
                    req.state_index,
                    req.category,
                )
            });

            ch.category = req.category;
            if req.registry_entry_id != 0 {
                ch.registry_entry_id = req.registry_entry_id;
            }

            match req.format {
                IOREPORT_FMT_SIMPLE => {
                    ch.simple_val = ch.simple_val.saturating_add(req.value_or_delta);
                    ch.sample_count = ch.sample_count.saturating_add(1);
                }
                IOREPORT_FMT_STATE => {
                    let idx = req.state_index as usize;
                    ch.current_state_index = req.state_index;
                    ch.sample_count = ch.sample_count.saturating_add(1);
                    ch.state_residency[idx] =
                        ch.state_residency[idx].saturating_add(req.value_or_delta);
                }
                IOREPORT_FMT_HISTOGRAM => {
                    let bucket = classify_histogram_bucket(req.value_or_delta);
                    ch.hist[bucket] = ch.hist[bucket].saturating_add(1);
                    ch.sample_count = ch.sample_count.saturating_add(1);
                    ch.accum_latency = ch.accum_latency.saturating_add(req.value_or_delta);
                }
                _ => return Err(Errno::Einval),
            }

            ch.populate_wire_outputs(req);
        }

        self.sample_updates.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}
