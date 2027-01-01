#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `l4s_kev_net.rs`.

use super::*;
use alloc::string::String;
use alloc::vec::Vec;
use crate::proc::BsdProcess;

impl L4sKevNetSubsystem {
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
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
    }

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
