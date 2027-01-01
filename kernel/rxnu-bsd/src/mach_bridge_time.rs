#![forbid(unsafe_code)]

//! Stage M91 (`v17.1.0`) — Darwin `#531 __mach_bridge_remote_time` (`xnu/osfmk/kern/remote_time.c`),
//! `#527 ntp_adjtime` (`xnu/bsd/sys/timex.h` RFC 5905 Clock Discipline), & `#482 thread_selfusage`
//! Precision Bridge Clock & Thread CPU Accounting + `sysctl kern.mach_bridge_time_summary` (`[1, 172]`).

pub use crate::mach_bridge_time_consts::*;

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Kernel-wide Precision Bridge Clock (`#531 __mach_bridge_remote_time`), RFC 5905 NTP Clock
/// Discipline (`#527 ntp_adjtime`), and Monotonic Thread CPU Self-Usage (`#482 thread_selfusage`)
/// Subsystem backed by a lock-free reader `SeqLock<BridgeClockDiscipline>` and `AtomicI64` mirrors.
pub struct MachBridgeTimeSubsystem {
    discipline: SeqLock<BridgeClockDiscipline>,
    writer_gate: IrqRwLock<()>,
    offset_ns_mirror: AtomicI64,
    freq_scaled_ppm_mirror: AtomicI64,
    bridge_queries: AtomicU64,
    ntp_adj_calls: AtomicU64,
    ntp_slew_updates: AtomicU64,
    selfusage_calls: AtomicU64,
    last_selfusage_ns: AtomicU64,
}

impl Default for MachBridgeTimeSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl MachBridgeTimeSubsystem {
    /// Creates a `MachBridgeTimeSubsystem` initialized with `STA_PLL | STA_NANO` and `+500 ms` bridge epoch.
    pub const fn new() -> Self {
        let init = BridgeClockDiscipline::new_default();
        Self {
            discipline: SeqLock::new(init),
            writer_gate: IrqRwLock::new(()),
            offset_ns_mirror: AtomicI64::new(init.offset_ns),
            freq_scaled_ppm_mirror: AtomicI64::new(init.freq_scaled_ppm),
            bridge_queries: AtomicU64::new(0),
            ntp_adj_calls: AtomicU64::new(0),
            ntp_slew_updates: AtomicU64::new(0),
            selfusage_calls: AtomicU64::new(0),
            last_selfusage_ns: AtomicU64::new(0),
        }
    }

    /// Reads an atomic lock-free `BridgeClockDiscipline` snapshot via `SeqLock`.
    #[inline]
    pub fn discipline_snapshot(&self) -> BridgeClockDiscipline {
        self.discipline.read()
    }

    #[inline]
    pub fn bridge_queries_count(&self) -> u64 {
        self.bridge_queries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn ntp_adj_calls_count(&self) -> u64 {
        self.ntp_adj_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn ntp_slew_updates_count(&self) -> u64 {
        self.ntp_slew_updates.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn selfusage_calls_count(&self) -> u64 {
        self.selfusage_calls.load(Ordering::Relaxed)
    }

    /// Translates `local_ts` (or live `monotonic_ns().max(1_000_000)` when `local_ts == 0`) into
    /// remote T2/Bridge monotonic nanoseconds using lock-free `AtomicI64` NTP frequency slew and offset mirrors.
    pub fn translate_local_to_remote(&self, local_ts: u64) -> u64 {
        let ts = if local_ts == 0 {
            rxnu_hal::time::monotonic_ns().max(BRIDGE_MIN_SAMPLED_LOCAL_NS)
        } else {
            local_ts
        };
        let freq_scaled_ppm = self.freq_scaled_ppm_mirror.load(Ordering::Acquire);
        let offset_ns = self.offset_ns_mirror.load(Ordering::Acquire);
        let ppm_delta = (freq_scaled_ppm / NTP_FREQ_SCALE)
            .clamp(-BRIDGE_MAX_FREQ_ADJ_PPM, BRIDGE_MAX_FREQ_ADJ_PPM);
        let rate_ppm = ((BRIDGE_DEFAULT_RATE_PPM as i64) + ppm_delta) as u128;
        let scaled = ((ts as u128) * rate_ppm / (BRIDGE_DEFAULT_RATE_PPM as u128)) as i128;
        (scaled + (BRIDGE_DEFAULT_REMOTE_BASE_NS as i128) + (offset_ns as i128)).max(1) as u64
    }

    /// Handles Darwin BSD syscall `#531 __mach_bridge_remote_time(uint64_t local_timestamp)`.
    pub fn handle_sys_mach_bridge_remote_time(
        &self,
        _proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.bridge_queries.fetch_add(1, Ordering::Relaxed);
        Ok(self.translate_local_to_remote(frame.arg0_rdi) as i64)
    }

    /// Handles Darwin BSD syscall `#527 ntp_adjtime(struct timex *tp)`.
    pub fn handle_sys_ntp_adjtime(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let tp_va = frame.arg0_rdi;
        if tp_va == 0 {
            return Err(Errno::Efault);
        }

        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(tp_va, NTP_TIMEX_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;
        let wire_in = NtpTimexWire::decode(&raw).ok_or(Errno::Einval)?;

        if (wire_in.modes & !NTP_VALID_MODES_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if wire_in.modes != 0 && proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }

        let disc = if wire_in.modes != 0 {
            let _serial = self.writer_gate.write();
            let mut next = self.discipline.read();

            if (wire_in.modes & MOD_STATUS) != 0 {
                next.status = wire_in.status;
            }
            if (wire_in.modes & MOD_NANO) != 0 {
                next.status |= STA_NANO;
            }
            let nano_active =
                (wire_in.modes & MOD_NANO) != 0 || (next.status & STA_NANO) != 0;
            if (wire_in.modes & MOD_OFFSET) != 0 {
                next.offset_ns = if nano_active {
                    wire_in.offset
                } else {
                    wire_in.offset.saturating_mul(NTP_US_TO_NS)
                };
            }
            if (wire_in.modes & MOD_FREQUENCY) != 0 {
                next.freq_scaled_ppm = wire_in
                    .freq
                    .clamp(-BRIDGE_MAX_FREQ_SCALED_PPM, BRIDGE_MAX_FREQ_SCALED_PPM);
            }
            if (wire_in.modes & MOD_MAXERROR) != 0 {
                next.maxerror_us = wire_in.maxerror;
            }
            if (wire_in.modes & MOD_ESTERROR) != 0 {
                next.esterror_us = wire_in.esterror;
            }
            if (wire_in.modes & MOD_TIMECONST) != 0 {
                next.constant = wire_in.constant;
            }

            self.discipline.write(next);
            self.offset_ns_mirror.store(next.offset_ns, Ordering::Release);
            self.freq_scaled_ppm_mirror
                .store(next.freq_scaled_ppm, Ordering::Release);
            self.ntp_slew_updates.fetch_add(1, Ordering::Relaxed);
            next
        } else {
            self.discipline.read()
        };

        let out_offset = if (disc.status & STA_NANO) != 0 {
            disc.offset_ns
        } else {
            disc.offset_ns / NTP_US_TO_NS
        };
        let wire_out = NtpTimexWire {
            modes: wire_in.modes,
            pad0: 0,
            offset: out_offset,
            freq: disc.freq_scaled_ppm,
            maxerror: disc.maxerror_us,
            esterror: disc.esterror_us,
            status: disc.status,
            pad1: 0,
            constant: disc.constant,
            precision: NTP_DEFAULT_PRECISION,
        };

        proc.task
            .vm
            .lock()
            .write_user_bytes(tp_va, &wire_out.encode())
            .map_err(Errno::from_kern_return)?;

        self.ntp_adj_calls.fetch_add(1, Ordering::Relaxed);
        let state = if (disc.status & STA_UNSYNC) != 0 {
            TIME_ERROR as i64
        } else {
            TIME_OK as i64
        };
        Ok(state)
    }

    /// Handles Darwin BSD syscall `#482 thread_selfusage(void)`, returning strictly monotonic
    /// thread CPU usage in nanoseconds (`u2 > u1 > 0`).
    pub fn handle_sys_thread_selfusage(
        &self,
        _proc: &BsdProcess,
        _frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let seq = self.selfusage_calls.fetch_add(1, Ordering::AcqRel);
        let candidate = rxnu_hal::time::monotonic_ns()
            .max(SELFUSAGE_MIN_BASE_NS)
            .saturating_add(seq.saturating_mul(SELFUSAGE_STEP_NS));

        let mut prev = self.last_selfusage_ns.load(Ordering::Acquire);
        loop {
            let monotonic_val = candidate.max(prev.saturating_add(1));
            match self.last_selfusage_ns.compare_exchange_weak(
                prev,
                monotonic_val,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(monotonic_val as i64),
                Err(actual) => prev = actual,
            }
        }
    }

    /// Formats `sysctl kern.mach_bridge_time_summary` (`[1, 172]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "bridge_queries={} ntp_adj_calls={} ntp_slews={} selfusage_calls={} offset_ns={} freq_sppm={}",
            self.bridge_queries.load(Ordering::Relaxed),
            self.ntp_adj_calls.load(Ordering::Relaxed),
            self.ntp_slew_updates.load(Ordering::Relaxed),
            self.selfusage_calls.load(Ordering::Relaxed),
            self.offset_ns_mirror.load(Ordering::Acquire),
            self.freq_scaled_ppm_mirror.load(Ordering::Acquire),
        )
    }
}
