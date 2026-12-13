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

pub use crate::iokit_reporter_consts::*;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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
pub struct IoKitReporterSubsystem {
    table: IrqRwLock<IoKitReporterTable>,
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
            table: IrqRwLock::new(IoKitReporterTable::new()),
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

    fn handle_read_snapshot(&self, req: &mut IoReportChannelSampleWire) -> BsdResult<()> {
        if req.channel_id == 0 {
            return Err(Errno::Enoent);
        }
        let tbl = self.table.read();
        let ch = tbl.channels.get(&req.channel_id).ok_or(Errno::Enoent)?;
        ch.populate_wire_outputs(req);
        Ok(())
    }

    fn handle_subscribe(
        &self,
        caller_pid: u32,
        req: &mut IoServiceInterestWire,
    ) -> BsdResult<()> {
        if caller_pid == 0
            || req.registry_entry_id == 0
            || !is_valid_interest_type(req.interest_type)
        {
            return Err(Errno::Einval);
        }

        let mut tbl = self.table.write();
        if tbl.subscriptions.len() >= IOREPORT_MAX_SUBSCRIPTIONS {
            return Err(Errno::Enospc);
        }
        let sub_id = tbl.alloc_sub_id()?;
        tbl.subscriptions.push(InterestSubscriptionState {
            sub_id,
            owner_pid: caller_pid,
            registry_entry_id: req.registry_entry_id,
            interest_type: req.interest_type,
            queue: VecDeque::new(),
        });

        req.sub_id = sub_id;
        req.out_pending_events = 0;
        Ok(())
    }

    fn handle_post_event(
        &self,
        caller_euid: u32,
        req: &mut IoServiceInterestWire,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        let msg_type = req.msg_type_or_fanout;
        if req.registry_entry_id == 0
            || !is_valid_interest_type(req.interest_type)
            || msg_type == 0
        {
            return Err(Errno::Einval);
        }

        let fanout = {
            let mut tbl = self.table.write();
            let mut delivered = 0u32;
            for sub in tbl.subscriptions.iter_mut() {
                if sub.registry_entry_id == req.registry_entry_id
                    && sub.interest_type == req.interest_type
                    && sub.queue.len() < IOREPORT_SUB_QUEUE_CAP
                {
                    sub.queue.push_back(msg_type);
                    delivered = delivered.saturating_add(1);
                }
            }
            delivered
        };

        if fanout > 0 {
            self.interest_events
                .fetch_add(u64::from(fanout), Ordering::Relaxed);
        }
        req.msg_type_or_fanout = fanout;
        Ok(())
    }

    fn handle_dequeue_event(
        &self,
        caller_pid: u32,
        req: &mut IoServiceInterestWire,
    ) -> BsdResult<()> {
        if req.sub_id == 0 {
            return Err(Errno::Enoent);
        }
        let mut tbl = self.table.write();
        let sub = tbl
            .subscriptions
            .iter_mut()
            .find(|s| s.sub_id == req.sub_id)
            .ok_or(Errno::Enoent)?;
        if sub.owner_pid != caller_pid {
            return Err(Errno::Eperm);
        }
        let msg_type = sub.queue.pop_front().ok_or(Errno::Eagain)?;
        req.interest_type = sub.interest_type;
        req.registry_entry_id = sub.registry_entry_id;
        req.msg_type_or_fanout = msg_type;
        req.out_pending_events = sub.queue.len() as u32;
        Ok(())
    }

    /// Services VFS `/dev/ioreport` user-VA `ioctl` calls on behalf of `proc`.
    pub fn ioctl_dev_ioreport(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            IOREP_IOC_UPDATE_SAMPLE => IOREPORT_SAMPLE_WIRE_LEN,
            IOREP_IOC_INTEREST_NOTIFY => IOSERVICE_INTEREST_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        if arg_va == 0 {
            return Err(Errno::Efault);
        }
        let mut raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg_va, wire_len)
            .map_err(Errno::from_kern_return)?;
        let euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, euid, cmd, &mut raw)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg_va, &raw[..wire_len])
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/ioreport` character device status snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status();
        let bytes = status.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/ioreport`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/ioreport` human-readable subsystem status including MIG 2807 and telemetry counters.
    pub fn format_status(&self) -> String {
        format!(
            "ioreport dev={} mig_interest_id={} {}\n",
            DEV_IOREPORT_PATH,
            MIG_IOSERVICE_ADD_INTEREST_ID,
            self.format_sysctl_summary(),
        )
    }

    /// Formats `sysctl kern.iokit_reporter_summary` (`[1, 249]`) telemetry summary string:
    /// `active_channels={} active_interest_subs={} sample_updates={} interest_events={} unpriv_denials={}`
    pub fn format_sysctl_summary(&self) -> String {
        let (active_channels, active_interest_subs) = {
            let tbl = self.table.read();
            (tbl.channels.len(), tbl.subscriptions.len())
        };
        format!(
            "active_channels={} active_interest_subs={} sample_updates={} interest_events={} unpriv_denials={}",
            active_channels,
            active_interest_subs,
            self.sample_updates.load(Ordering::Relaxed),
            self.interest_events.load(Ordering::Relaxed),
            self.unpriv_denials.load(Ordering::Relaxed),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase34Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase34Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Crash-safe process exit teardown: removes all `IOService` interest subscriptions owned by
    /// `pid` while keeping kernel `IOReport` hardware telemetry channels intact across exits.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        self.table
            .write()
            .subscriptions
            .retain(|sub| sub.owner_pid != pid);
    }

    /// Resets all channels, interest subscriptions, and atomic telemetry counters for deterministic tests.
    pub fn reset_for_test(&self) {
        let mut tbl = self.table.write();
        tbl.next_sub_id = 1;
        tbl.channels.clear();
        tbl.subscriptions.clear();
        self.sample_updates.store(0, Ordering::Relaxed);
        self.interest_events.store(0, Ordering::Relaxed);
        self.unpriv_denials.store(0, Ordering::Relaxed);
    }

    /// Returns a read-only snapshot of an active `IOReport` channel by `channel_id`, if present.
    pub fn channel_snapshot(&self, channel_id: u64) -> Option<IoReportChannelSnapshot> {
        if channel_id == 0 {
            return None;
        }
        self.table
            .read()
            .channels
            .get(&channel_id)
            .map(|ch| IoReportChannelSnapshot {
                channel_id: ch.channel_id,
                registry_entry_id: ch.registry_entry_id,
                format: ch.format,
                current_state_index: ch.current_state_index,
                category: ch.category,
                sample_count: ch.sample_count,
                simple_val: ch.simple_val,
                state_residency: ch.state_residency,
                accum_latency: ch.accum_latency,
                hist: ch.hist,
            })
    }

    /// Returns a read-only snapshot of an active `IOService` interest subscription by `sub_id`, if present.
    pub fn subscription_snapshot(&self, sub_id: u32) -> Option<IoServiceInterestSubSnapshot> {
        if sub_id == 0 {
            return None;
        }
        self.table
            .read()
            .subscriptions
            .iter()
            .find(|s| s.sub_id == sub_id)
            .map(|s| IoServiceInterestSubSnapshot {
                sub_id: s.sub_id,
                owner_pid: s.owner_pid,
                registry_entry_id: s.registry_entry_id,
                interest_type: s.interest_type,
                pending_events: s.queue.len(),
            })
    }

    #[inline]
    pub fn active_channels_count(&self) -> usize {
        self.table.read().channels.len()
    }

    #[inline]
    pub fn active_interest_subs_count(&self) -> usize {
        self.table.read().subscriptions.len()
    }

    #[inline]
    pub fn sample_updates_count(&self) -> u64 {
        self.sample_updates.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn interest_events_count(&self) -> u64 {
        self.interest_events.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
    }
}
