#![forbid(unsafe_code)]

//! Stage M162 (`v31.2.0`, Phase XXXIII) — Darwin `L4S` Dual-Queue Coupled AQM (RFC 9330 /
//! RFC 9331 `DualQ Coupled AQM` `ECT(1)` `1 ms` Shallow Sojourn Threshold & `AccECN` Counter),
//! `PF_SYSTEM` `SYSPROTO_EVENT` (`KEV_NETWORK_CLASS` Kernel Network Event Bus `/dev/l4skev`),
//! & `sysctl kern.l4s_kev_net_summary` (`[1, 243]`).

pub use crate::l4s_kev_net_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/l4skev` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_L4S_KEV_NET: L4sKevNetSubsystem = L4sKevNetSubsystem::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KevNetEventEntry {
    kev_class: u32,
    kev_subclass: u32,
    event_code: u32,
    if_unit: u32,
}

impl KevNetEventEntry {
    const fn zeroed() -> Self {
        Self {
            kev_class: 0,
            kev_subclass: 0,
            event_code: 0,
            if_unit: 0,
        }
    }
}

struct L4sKevNetState {
    ring: [KevNetEventEntry; KEV_NETWORK_RING_CAPACITY],
    ring_head: usize,
    ring_len: usize,
    last_flow_hash: u32,
    last_pkt_bytes: u32,
}

impl L4sKevNetState {
    const fn new() -> Self {
        Self {
            ring: [KevNetEventEntry::zeroed(); KEV_NETWORK_RING_CAPACITY],
            ring_head: 0,
            ring_len: 0,
            last_flow_hash: 0,
            last_pkt_bytes: 0,
        }
    }

    #[inline]
    fn push_fifo(&mut self, entry: KevNetEventEntry) -> usize {
        if self.ring_len < KEV_NETWORK_RING_CAPACITY {
            let tail = (self.ring_head + self.ring_len) % KEV_NETWORK_RING_CAPACITY;
            self.ring[tail] = entry;
            self.ring_len += 1;
        } else {
            // Bounded 64-event ring full: drop-oldest slot at `ring_head` and advance head.
            self.ring[self.ring_head] = entry;
            self.ring_head = (self.ring_head + 1) % KEV_NETWORK_RING_CAPACITY;
        }
        self.ring_len
    }

    #[inline]
    fn pop_fifo(&mut self) -> Option<KevNetEventEntry> {
        if self.ring_len == 0 {
            return None;
        }
        let ev = self.ring[self.ring_head];
        self.ring_head = (self.ring_head + 1) % KEV_NETWORK_RING_CAPACITY;
        self.ring_len -= 1;
        if self.ring_len == 0 {
            self.ring_head = 0;
        }
        Some(ev)
    }
}

/// Kernel-wide Stage M162 (`v31.2.0`) Darwin `L4S` Dual-Queue Coupled AQM (RFC 9330 / RFC 9331)
/// & `PF_SYSTEM` `SYSPROTO_EVENT` (`KEV_NETWORK_CLASS`) Event Bus Subsystem (`/dev/l4skev`).
pub struct L4sKevNetSubsystem {
    state: IrqRwLock<L4sKevNetState>,
    l4s_packets: AtomicU64,
    l4s_ce_marks: AtomicU64,
    accecn_cep_counter: AtomicU64,
    classic_packets: AtomicU64,
    classic_ce_marks: AtomicU64,
    classic_drops: AtomicU64,
    kev_events_posted: AtomicU64,
    kev_events_delivered: AtomicU64,
}

impl Default for L4sKevNetSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl L4sKevNetSubsystem {
    /// Const-constructible Darwin `L4S` DualQ Coupled AQM & `KEV_NETWORK_CLASS` event bus.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(L4sKevNetState::new()),
            l4s_packets: AtomicU64::new(0),
            l4s_ce_marks: AtomicU64::new(0),
            accecn_cep_counter: AtomicU64::new(0),
            classic_packets: AtomicU64::new(0),
            classic_ce_marks: AtomicU64::new(0),
            classic_drops: AtomicU64::new(0),
            kev_events_posted: AtomicU64::new(0),
            kev_events_delivered: AtomicU64::new(0),
        }
    }

    /// Evaluates an IP packet through RFC 9330 / RFC 9331 `DualQ Coupled AQM`:
    /// - Returns `Err(Errno::Einval)` if `pkt_bytes == 0 || ecn_in > 0b11`.
    /// - Classifies `L4S_ECN_ECT1` (`0b01`) or `L4S_ECN_CE` (`0b11`) into `DUALQ_QUEUE_L4S` (`2`),
    ///   where `sojourn_ns > L4S_SHALLOW_THRESHOLD_NS` (`1 ms`) marks `L4S_ECN_CE` (`0b11`)
    ///   in-place and increments `l4s_ce_marks` and `accecn_cep_counter`.
    /// - Classifies `L4S_ECN_NOT_ECT` (`0b00`) or `L4S_ECN_ECT0` (`0b10`) into
    ///   `DUALQ_QUEUE_CLASSIC` (`1`), where `sojourn_ns > CLASSIC_TARGET_THRESHOLD_NS` (`15 ms`)
    ///   marks `ECT0 -> CE` incrementing `classic_ce_marks` or drops `NOT_ECT` incrementing
    ///   `classic_drops`.
    /// - Returns `Ok((queue_sel, out_ecn, dropped, accecn_cep))`.
    pub fn evaluate_dualq_packet_raw(
        &self,
        flow_hash: u32,
        pkt_bytes: u32,
        ecn_in: u8,
        sojourn_ns: u64,
    ) -> BsdResult<(u8, u8, bool, u32)> {
        if pkt_bytes == 0 || ecn_in > L4S_ECN_MASK {
            return Err(Errno::Einval);
        }

        {
            let mut st = self.state.write();
            st.last_flow_hash = flow_hash;
            st.last_pkt_bytes = pkt_bytes;
        }

        match ecn_in {
            L4S_ECN_ECT1 | L4S_ECN_CE => {
                self.l4s_packets.fetch_add(1, Ordering::Relaxed);
                if sojourn_ns > L4S_SHALLOW_THRESHOLD_NS {
                    self.l4s_ce_marks.fetch_add(1, Ordering::Relaxed);
                    let cep = self
                        .accecn_cep_counter
                        .fetch_add(1, Ordering::Relaxed)
                        .wrapping_add(1) as u32;
                    Ok((DUALQ_QUEUE_L4S, L4S_ECN_CE, false, cep))
                } else {
                    let cep = self.accecn_cep_counter.load(Ordering::Relaxed) as u32;
                    Ok((DUALQ_QUEUE_L4S, ecn_in, false, cep))
                }
            }
            L4S_ECN_NOT_ECT | L4S_ECN_ECT0 => {
                self.classic_packets.fetch_add(1, Ordering::Relaxed);
                let cep = self.accecn_cep_counter.load(Ordering::Relaxed) as u32;
                if sojourn_ns > CLASSIC_TARGET_THRESHOLD_NS {
                    if ecn_in == L4S_ECN_ECT0 {
                        self.classic_ce_marks.fetch_add(1, Ordering::Relaxed);
                        Ok((DUALQ_QUEUE_CLASSIC, L4S_ECN_CE, false, cep))
                    } else {
                        self.classic_drops.fetch_add(1, Ordering::Relaxed);
                        Ok((DUALQ_QUEUE_CLASSIC, L4S_ECN_NOT_ECT, true, cep))
                    }
                } else {
                    Ok((DUALQ_QUEUE_CLASSIC, ecn_in, false, cep))
                }
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Posts a Darwin `PF_SYSTEM` `SYSPROTO_EVENT` `KEV_NETWORK_CLASS` (`1`) event into the
    /// bounded 64-event FIFO ring:
    /// - Returns `Err(Errno::Eperm)` if `caller_euid != 0`.
    /// - Returns `Err(Errno::Einval)` if `kev_class != KEV_NETWORK_CLASS || event_code == 0`.
    /// - Enqueues into the bounded 64-event ring, increments `kev_events_posted`, and returns the
    ///   current queued event depth.
    pub fn post_kev_network_event_raw(
        &self,
        caller_euid: u32,
        kev_class: u32,
        kev_subclass: u32,
        event_code: u32,
        if_unit: u32,
    ) -> BsdResult<usize> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if kev_class != KEV_NETWORK_CLASS || event_code == 0 {
            return Err(Errno::Einval);
        }

        let depth = {
            let mut st = self.state.write();
            st.push_fifo(KevNetEventEntry {
                kev_class,
                kev_subclass,
                event_code,
                if_unit,
            })
        };

        self.kev_events_posted.fetch_add(1, Ordering::Relaxed);
        Ok(depth)
    }

    /// Pops the oldest `(kev_class, kev_subclass, event_code, if_unit)` tuple in FIFO order from
    /// the `KEV_NETWORK_CLASS` ring and increments `kev_events_delivered`.
    pub fn dequeue_kev_network_event_raw(&self) -> Option<(u32, u32, u32, u32)> {
        let ev = self.state.write().pop_fifo()?;
        self.kev_events_delivered.fetch_add(1, Ordering::Relaxed);
        Some((ev.kev_class, ev.kev_subclass, ev.event_code, ev.if_unit))
    }

    /// Returns the most recently evaluated `(flow_hash, pkt_bytes)` DualQ packet metadata tuple.
    #[inline]
    pub fn last_evaluated_flow(&self) -> (u32, u32) {
        let st = self.state.read();
        (st.last_flow_hash, st.last_pkt_bytes)
    }

    /// Serves a newline-terminated human-readable `/dev/l4skev` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/l4skev`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services `/dev/l4skev` character device `L4S_IOC_*` `ioctl` commands:
    /// - `L4S_IOC_EVAL_DUALQ` (`0xC020_4E01`)
    /// - `L4S_IOC_KEV_EVENT` (`0xC018_4E02`)
    pub fn ioctl_dev_l4skev(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            L4S_IOC_EVAL_DUALQ => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, L4S_DUALQ_PACKET_WIRE_LEN)?;
                let mut wire = L4sDualQPacketWire::decode(&raw).ok_or(Errno::Einval)?;
                let (queue_sel, out_ecn, dropped, accecn_cep) = self.evaluate_dualq_packet_raw(
                    wire.flow_hash,
                    wire.pkt_bytes,
                    wire.ecn_in,
                    wire.sojourn_ns,
                )?;
                wire.out_queue_sel = queue_sel;
                wire.out_ecn = out_ecn;
                wire.out_dropped = u8::from(dropped);
                wire.out_accecn_cep = accecn_cep;
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            L4S_IOC_KEV_EVENT => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, KEV_NET_EVENT_WIRE_LEN)?;
                let mut wire = KevNetEventWire::decode(&raw).ok_or(Errno::Einval)?;
                match wire.op {
                    KEV_NET_OP_POST_EVENT => {
                        let caller_euid = proc.euid.load(Ordering::Relaxed);
                        let depth = self.post_kev_network_event_raw(
                            caller_euid,
                            wire.kev_class,
                            wire.kev_subclass,
                            wire.event_code,
                            wire.if_unit,
                        )?;
                        wire.out_queued = depth as u32;
                    }
                    KEV_NET_OP_DEQUEUE_EVENT => {
                        let (cls, subcls, code, unit) =
                            self.dequeue_kev_network_event_raw().ok_or(Errno::Eagain)?;
                        wire.kev_class = cls;
                        wire.kev_subclass = subcls;
                        wire.event_code = code;
                        wire.if_unit = unit;
                        wire.out_queued = self.queued_kev_events_count() as u32;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process exit hook invoked by Phase XXXIII subsystem lifecycle management.
    #[inline]
    pub fn on_process_exit(&self, _pid: u32) {}

    /// Number of unread `KEV_NETWORK_CLASS` events currently queued in the 64-event ring.
    #[inline]
    pub fn queued_kev_events_count(&self) -> usize {
        self.state.read().ring_len
    }

    /// Cumulative packets classified into the RFC 9330 `DUALQ_QUEUE_L4S` (`L-queue`).
    #[inline]
    pub fn l4s_packets_count(&self) -> u64 {
        self.l4s_packets.load(Ordering::Relaxed)
    }

    /// Cumulative packets marked `CE` (`0b11`) in-place by the `1 ms` `L4S` shallow AQM threshold.
    #[inline]
    pub fn l4s_ce_marks_count(&self) -> u64 {
        self.l4s_ce_marks.load(Ordering::Relaxed)
    }

    /// Cumulative RFC 9768 `AccECN` Congestion Experienced Packet (`CEP`) counter.
    #[inline]
    pub fn accecn_cep_count(&self) -> u64 {
        self.accecn_cep_counter.load(Ordering::Relaxed)
    }

    /// Cumulative packets classified into the RFC 9330 `DUALQ_QUEUE_CLASSIC` (`C-queue`).
    #[inline]
    pub fn classic_packets_count(&self) -> u64 {
        self.classic_packets.load(Ordering::Relaxed)
    }

    /// Cumulative `ECT(0)` packets marked `CE` (`0b11`) by the `15 ms` Classic C-queue threshold.
    #[inline]
    pub fn classic_ce_marks_count(&self) -> u64 {
        self.classic_ce_marks.load(Ordering::Relaxed)
    }

    /// Cumulative `Not-ECT` packets dropped by the `15 ms` Classic C-queue AQM threshold.
    #[inline]
    pub fn classic_drops_count(&self) -> u64 {
        self.classic_drops.load(Ordering::Relaxed)
    }

    /// Cumulative `KEV_NETWORK_CLASS` kernel events posted to `/dev/l4skev`.
    #[inline]
    pub fn kev_events_posted_count(&self) -> u64 {
        self.kev_events_posted.load(Ordering::Relaxed)
    }

    /// Cumulative `KEV_NETWORK_CLASS` kernel events dequeued/delivered from `/dev/l4skev`.
    #[inline]
    pub fn kev_events_delivered_count(&self) -> u64 {
        self.kev_events_delivered.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.l4s_kev_net_summary` (`[1, 243]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "kev_queued={} l4s_pkts={} l4s_ce={} classic_drops={} kev_posted={} kev_delivered={}",
            self.queued_kev_events_count(),
            self.l4s_packets_count(),
            self.l4s_ce_marks_count(),
            self.classic_drops_count(),
            self.kev_events_posted_count(),
            self.kev_events_delivered_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase33Hub` telemetry conventions.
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
