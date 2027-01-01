#![forbid(unsafe_code)]

//! Stage M141 (`v27.1.0`, Phase XXIX) — Darwin Mach `clock` Service (`MIG 203`
//! `host_get_clock_service`, `MIG 1000..1003` `clock_get_time` / `clock_get_attributes` /
//! `clock_alarm`, `MIG 1200` `clock_set_time`, `MIG 3125107` `clock_alarm_reply`) &
//! Extended Port Guard/Status RPCs + `sysctl kern.mach_clock_rpc_summary` (`[1, 222]`) Subsystem.

pub use crate::mach_clock_rpc_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Pending asynchronous Darwin Mach `clock_alarm` (`MIG 1002`) kernel record awaiting
/// `clock_alarm_reply` (`MIG 3125107`) delivery.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct ClockAlarmRecord {
    owner_pid: u32,
    clock_id: i32,
    alarm_type: i32,
    reply_port: u32,
    deadline_ns: u64,
}

/// Protected mutable alarm queue and reply delivery state for `MachClockRpcSubsystem`.
struct MachClockRpcInner {
    alarms: BTreeMap<u64, ClockAlarmRecord>,
    next_alarm_id: u64,
    last_reply_msgid: u32,
    last_reply_port: u32,
}

impl MachClockRpcInner {
    const fn new() -> Self {
        Self {
            alarms: BTreeMap::new(),
            next_alarm_id: MACH_CLOCK_INITIAL_ALARM_ID,
            last_reply_msgid: 0,
            last_reply_port: 0,
        }
    }
}

/// Kernel-wide Stage M141 (`v27.1.0`) Darwin Mach `clock` Service (`MIG 203`,
/// `MIG 1000..1003`, `MIG 1200`, `MIG 3125107`) Subsystem
/// (`sysctl [1, 222]` `kern.mach_clock_rpc_summary`).
struct MachClockRpcLock {
    lock: IrqRwLock<MachClockRpcInner>,
    active_pid_items: AtomicUsize,
}

impl MachClockRpcLock {
    const fn new(inner: MachClockRpcInner) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, MachClockRpcInner> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> MachClockRpcWriteGuard<'_> {
        MachClockRpcWriteGuard {
            guard: Some(self.lock.write()),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct MachClockRpcWriteGuard<'a> {
    guard: Option<rxnu_hal::sync::IrqRwWriteGuard<'a, MachClockRpcInner>>,
    active_pid_items: &'a AtomicUsize,
}

impl core::ops::Deref for MachClockRpcWriteGuard<'_> {
    type Target = MachClockRpcInner;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard active")
    }
}

impl core::ops::DerefMut for MachClockRpcWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard active")
    }
}

impl Drop for MachClockRpcWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let inner: &MachClockRpcInner = &guard;
            self.active_pid_items
                .store(inner.alarms.len(), Ordering::Release);
            drop(guard);
        }
    }
}

pub struct MachClockRpcSubsystem {
    inner: MachClockRpcLock,
    calendar_offset_sec: AtomicU32,
    clock_service_lookups: AtomicU64,
    time_queries: AtomicU64,
    alarms_scheduled: AtomicU64,
    alarms_fired: AtomicU64,
}

impl Default for MachClockRpcSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachClockRpcSubsystem {
    /// Creates an empty, const-initialized `MachClockRpcSubsystem`.
    pub const fn new() -> Self {
        Self {
            inner: MachClockRpcLock::new(MachClockRpcInner::new()),
            calendar_offset_sec: AtomicU32::new(0),
            clock_service_lookups: AtomicU64::new(0),
            time_queries: AtomicU64::new(0),
            alarms_scheduled: AtomicU64::new(0),
            alarms_fired: AtomicU64::new(0),
        }
    }

    /// Resolves a deterministic Mach clock service port (`0xC100 + clock_id as u32`) for
    /// `MIG 203 host_get_clock_service` (`Einval` unless `clock_id` is in `0..=2`).
    pub fn get_clock_service_port_raw(&self, pid: u32, clock_id: i32) -> BsdResult<u32> {
        let _ = pid;
        if !matches!(clock_id, SYSTEM_CLOCK..=REALTIME_CLOCK) {
            return Err(Errno::Einval);
        }
        self.clock_service_lookups.fetch_add(1, Ordering::Relaxed);
        Ok(MACH_CLOCK_PORT_BASE + clock_id as u32)
    }

    /// Queries current time (`MIG 1000 clock_get_time`) on `clock_id` (`0..=2`), adding the
    /// configured UTC calendar offset in seconds when `clock_id == CALENDAR_CLOCK`.
    pub fn clock_get_time_raw(&self, clock_id: i32, now_ns: u64) -> BsdResult<MachTimespecTuple> {
        if !matches!(clock_id, SYSTEM_CLOCK..=REALTIME_CLOCK) {
            return Err(Errno::Einval);
        }
        let base_sec = (now_ns / NSEC_PER_SEC) as u32;
        let tv_nsec = (now_ns % NSEC_PER_SEC) as i32;
        let tv_sec = if clock_id == CALENDAR_CLOCK {
            base_sec.saturating_add(self.calendar_offset_sec.load(Ordering::Relaxed))
        } else {
            base_sec
        };
        self.time_queries.fetch_add(1, Ordering::Relaxed);
        Ok(MachTimespecTuple { tv_sec, tv_nsec })
    }

    /// Queries Mach clock resolution attributes (`MIG 1001 clock_get_attributes`) for `clock_id`.
    pub fn clock_get_attributes_raw(&self, clock_id: i32, flavor: i32) -> BsdResult<i32> {
        if !matches!(clock_id, SYSTEM_CLOCK..=REALTIME_CLOCK) {
            return Err(Errno::Einval);
        }
        if !matches!(
            flavor,
            CLOCK_GET_TIME_RES | CLOCK_ALARM_CURRES | CLOCK_ALARM_MINRES | CLOCK_ALARM_MAXRES
        ) {
            return Err(Errno::Einval);
        }
        Ok(DEFAULT_CLOCK_RESOLUTION_NS)
    }

    /// Updates the `CALENDAR_CLOCK` epoch offset in seconds (`MIG 1200 clock_set_time`,
    /// returning `Eperm` when `caller_euid != 0`).
    pub fn clock_set_calendar_offset_raw(
        &self,
        caller_euid: u32,
        epoch_offset_sec: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        self.calendar_offset_sec
            .store(epoch_offset_sec, Ordering::Relaxed);
        Ok(())
    }

    /// Returns the currently configured `CALENDAR_CLOCK` epoch offset in seconds.
    #[inline]
    pub fn calendar_offset_sec(&self) -> u32 {
        self.calendar_offset_sec.load(Ordering::Relaxed)
    }

    /// Schedules an asynchronous Mach `clock_alarm` (`MIG 1002`), validating `clock_id` (`0..=2`),
    /// `alarm_type` (`TIME_ABSOLUTE = 0` or `TIME_RELATIVE = 1`), `alarm_spec.tv_nsec` in
    /// `0..1_000_000_000`, and `reply_port != 0`.
    pub fn schedule_clock_alarm_raw(
        &self,
        pid: u32,
        clock_id: i32,
        alarm_type: i32,
        alarm_spec: MachTimespecTuple,
        reply_port: u32,
        now_ns: u64,
    ) -> BsdResult<u64> {
        if !matches!(clock_id, SYSTEM_CLOCK..=REALTIME_CLOCK)
            || !matches!(alarm_type, TIME_ABSOLUTE | TIME_RELATIVE)
            || reply_port == 0
        {
            return Err(Errno::Einval);
        }
        let Some(spec_ns) = alarm_spec.to_nanos() else {
            return Err(Errno::Einval);
        };
        let deadline_ns = if alarm_type == TIME_RELATIVE {
            now_ns.saturating_add(spec_ns)
        } else {
            spec_ns
        };

        let mut guard = self.inner.write();
        let alarm_id = guard.next_alarm_id;
        guard.next_alarm_id = alarm_id.saturating_add(1);
        guard.alarms.insert(
            alarm_id,
            ClockAlarmRecord {
                owner_pid: pid,
                clock_id,
                alarm_type,
                reply_port,
                deadline_ns,
            },
        );
        drop(guard);

        self.alarms_scheduled.fetch_add(1, Ordering::Relaxed);
        Ok(alarm_id)
    }

    /// Polls all pending alarms and delivers `MIG_CLOCK_ALARM_REPLY` (`3125107`) for every alarm
    /// whose `deadline_ns <= now_ns`, incrementing `alarms_fired` and returning the fired count.
    pub fn poll_and_fire_due_alarms_raw(&self, now_ns: u64) -> usize {
        let mut guard = self.inner.write();
        let before = guard.alarms.len();
        let mut last_port = 0u32;
        guard.alarms.retain(|_, rec| {
            if rec.deadline_ns <= now_ns {
                last_port = rec.reply_port;
                false
            } else {
                true
            }
        });
        let fired = before - guard.alarms.len();
        if fired > 0 {
            guard.last_reply_msgid = MIG_CLOCK_ALARM_REPLY;
            guard.last_reply_port = last_port;
        }
        drop(guard);

        if fired > 0 {
            self.alarms_fired
                .fetch_add(fired as u64, Ordering::Relaxed);
        }
        fired
    }

    /// Inspects `(owner_pid, clock_id, alarm_type, reply_port, deadline_ns)` for a pending `alarm_id`.
    #[inline]
    pub fn inspect_alarm(&self, alarm_id: u64) -> Option<(u32, i32, i32, u32, u64)> {
        self.inner.read().alarms.get(&alarm_id).map(|rec| {
            (
                rec.owner_pid,
                rec.clock_id,
                rec.alarm_type,
                rec.reply_port,
                rec.deadline_ns,
            )
        })
    }

    /// Returns `(last_reply_msgid, last_reply_port)` from the most recent `clock_alarm_reply` delivery.
    #[inline]
    pub fn last_alarm_reply_delivery(&self) -> (u32, u32) {
        let guard = self.inner.read();
        (guard.last_reply_msgid, guard.last_reply_port)
    }

    /// Decodes a 24-byte `MachClockCtlWire` submitted via `sysctl [1, 222]` `newp`/`newlen`
    /// and dispatches `MCLK_OP_*` on behalf of `pid`.
    pub fn apply_sysctl_ctl_wire(&self, pid: u32, raw: &[u8]) -> BsdResult<()> {
        let wire = MachClockCtlWire::decode(raw).ok_or(Errno::Einval)?;
        match wire.op {
            MCLK_OP_GET_CLOCK_SERVICE => self
                .get_clock_service_port_raw(pid, wire.clock_id)
                .map(|_| ()),
            MCLK_OP_SAMPLE_TIME_AND_ATTR => {
                let _ = self.clock_get_time_raw(wire.clock_id, wire.time_ns)?;
                let _ = self.clock_get_attributes_raw(wire.clock_id, CLOCK_GET_TIME_RES)?;
                Ok(())
            }
            MCLK_OP_SCHEDULE_ALARM => {
                let spec = MachTimespecTuple::from_nanos(wire.time_ns);
                self.schedule_clock_alarm_raw(
                    pid,
                    wire.clock_id,
                    wire.alarm_type,
                    spec,
                    wire.reply_port,
                    0,
                )
                .map(|_| ())
            }
            MCLK_OP_FIRE_DUE_ALARMS => {
                let _ = self.poll_and_fire_due_alarms_raw(wire.time_ns);
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Reclaims all pending Mach `clock_alarm` entries owned by `pid` on process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if self.inner.active_pid_items() == 0 {
            return;
        }
        if !self
            .inner
            .read()
            .alarms
            .values()
            .any(|rec| rec.owner_pid == pid)
        {
            return;
        }
        let mut guard = self.inner.write();
        guard.alarms.retain(|_, rec| rec.owner_pid != pid);
    }

    /// Returns the number of currently pending (unfired) Mach clock alarms.
    #[inline]
    pub fn pending_alarms_count(&self) -> usize {
        self.inner.read().alarms.len()
    }

    /// Returns cumulative `MIG 203 host_get_clock_service` port lookups since boot.
    #[inline]
    pub fn clock_service_lookups_count(&self) -> u64 {
        self.clock_service_lookups.load(Ordering::Relaxed)
    }

    /// Returns cumulative `MIG 1000 clock_get_time` queries since boot.
    #[inline]
    pub fn time_queries_count(&self) -> u64 {
        self.time_queries.load(Ordering::Relaxed)
    }

    /// Returns cumulative `MIG 1002 clock_alarm` registrations since boot.
    #[inline]
    pub fn alarms_scheduled_count(&self) -> u64 {
        self.alarms_scheduled.load(Ordering::Relaxed)
    }

    /// Returns cumulative `MIG 3125107 clock_alarm_reply` alarm deliveries since boot.
    #[inline]
    pub fn alarms_fired_count(&self) -> u64 {
        self.alarms_fired.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.mach_clock_rpc_summary` (`[1, 222]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "pending_alarms={} service_lookups={} time_queries={} alarms_scheduled={} alarms_fired={}",
            self.pending_alarms_count(),
            self.clock_service_lookups_count(),
            self.time_queries_count(),
            self.alarms_scheduled_count(),
            self.alarms_fired_count(),
        )
    }

    /// Alias for `format_summary` returning `sysctl kern.mach_clock_rpc_summary` (`[1, 222]`).
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
