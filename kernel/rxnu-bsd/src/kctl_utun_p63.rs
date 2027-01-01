#![forbid(unsafe_code)]

//! `com.apple.net.utun_control` Dual-Stack L3 Packet Injection/Dequeue, Process-Exit Teardown,
//! `KEV_DL_IF_*` Ring Inspection, & `sysctl kern.kctl_utun_summary` (`[1, 204]`) Telemetry
//! (extracted from `kctl_utun.rs`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{KctlUtunSubsystem, BUILTIN_KCTL_TABLE};
use crate::errno::{BsdResult, Errno};
use crate::kctl_utun_consts::*;

impl KctlUtunSubsystem {
    /// Injects a dual-stack L3 tunnel frame (`4B` big-endian `AF_INET = 2` or `AF_INET6 = 30` header + L3 payload)
    /// into the `utun` session bound to `(pid, sock_key)`.
    pub fn inject_utun_packet_raw(
        &self,
        pid: u32,
        sock_key: u64,
        frame_bytes: &[u8],
    ) -> BsdResult<usize> {
        if frame_bytes.len() < UTUN_AF_HDR_LEN || frame_bytes.len() > UTUN_MAX_FRAME_LEN {
            return Err(Errno::Einval);
        }
        let af_hdr = u32::from_be_bytes([
            frame_bytes[0],
            frame_bytes[1],
            frame_bytes[2],
            frame_bytes[3],
        ]);
        if af_hdr != UTUN_AF_INET_HDR && af_hdr != UTUN_AF_INET6_HDR {
            return Err(Errno::Eafnosupport);
        }

        if self.active_sessions.load(Ordering::Acquire) == 0 {
            return Err(Errno::Enotconn);
        }

        let mut st = self.state.write();
        let Some(sess) = st.sessions.get_mut(&(pid, sock_key)) else {
            return Err(Errno::Enotconn);
        };
        let _ = (sess.pid, sess.sock_key);

        let len = frame_bytes.len();
        sess.tx_pkts = sess.tx_pkts.saturating_add(1);
        sess.tx_bytes = sess.tx_bytes.saturating_add(len as u64);

        if (sess.flags & UTUN_FLAGS_NO_INPUT) == 0 {
            if sess.rx_queue.len() >= UTUN_MAX_RX_QUEUE_DEPTH {
                let _ = sess.rx_queue.pop_front();
            }
            sess.rx_queue.push_back(frame_bytes.to_vec());
        }

        self.utun_tx_pkts.fetch_add(1, Ordering::Relaxed);
        self.utun_bytes.fetch_add(len as u64, Ordering::Relaxed);
        Ok(len)
    }

    /// Dequeues the next L3 frame from the `utun` session bound to `(pid, sock_key)` (`Eagain` if empty).
    pub fn dequeue_utun_packet_raw(
        &self,
        pid: u32,
        sock_key: u64,
        dst: &mut [u8],
    ) -> BsdResult<usize> {
        if self.active_sessions.load(Ordering::Acquire) == 0 {
            return Err(Errno::Enotconn);
        }
        let mut st = self.state.write();
        let Some(sess) = st.sessions.get_mut(&(pid, sock_key)) else {
            return Err(Errno::Enotconn);
        };
        let Some(frame) = sess.rx_queue.pop_front() else {
            return Err(Errno::Eagain);
        };
        let copied_len = frame.len().min(dst.len());
        dst[..copied_len].copy_from_slice(&frame[..copied_len]);
        sess.rx_pkts = sess.rx_pkts.saturating_add(1);
        sess.rx_bytes = sess.rx_bytes.saturating_add(copied_len as u64);
        self.utun_rx_pkts.fetch_add(1, Ordering::Relaxed);
        Ok(copied_len)
    }

    /// Tears down all `utun` sessions owned by `pid` upon process exit, emitting `KEV_DL_IF_DETACHED`.
    pub fn on_process_exit(&self, pid: u32) {
        if self.active_sessions.load(Ordering::Acquire) == 0 {
            return;
        }
        if !self
            .state
            .read()
            .sessions
            .keys()
            .any(|&(owner_pid, _)| owner_pid == pid)
        {
            return;
        }
        let mut st = self.state.write();
        let keys: Vec<(u32, u64)> = st
            .sessions
            .keys()
            .copied()
            .filter(|&(owner_pid, _)| owner_pid == pid)
            .collect();
        let mut removed_any = false;
        for key in keys {
            if let Some(removed) = st.sessions.remove(&key) {
                removed_any = true;
                let ev_id = self.kev_events.fetch_add(1, Ordering::Relaxed) + 1;
                st.push_kev_event(
                    ev_id,
                    KEV_DL_IF_DETACHED,
                    removed.sc_unit,
                    removed.if_unit,
                );
                self.utun_disconnects.fetch_add(1, Ordering::Relaxed);
            }
        }
        if removed_any {
            self.active_sessions
                .store(st.sessions.len(), Ordering::Release);
        }
    }

    /// Returns a snapshot of the bounded 32-slot `KEV_DL_IF_ATTACHED` / `KEV_DL_IF_DETACHED` event ring.
    pub fn recent_kev_events(&self) -> Vec<KevDlEventRecord> {
        self.state.read().kev_ring.iter().copied().collect()
    }

    #[inline]
    pub fn latest_kev_events_count(&self) -> u64 {
        self.kev_events.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn registered_controls_count(&self) -> usize {
        BUILTIN_KCTL_TABLE.len() + self.state.read().custom_controls.len()
    }

    #[inline]
    pub fn active_utuns_count(&self) -> usize {
        self.active_sessions.load(Ordering::Acquire)
    }

    #[inline]
    pub fn ctliocginfo_calls_count(&self) -> u64 {
        self.ctliocginfo_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn utun_connects_count(&self) -> u64 {
        self.utun_connects.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn utun_disconnects_count(&self) -> u64 {
        self.utun_disconnects.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn utun_tx_pkts_count(&self) -> u64 {
        self.utun_tx_pkts.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn utun_rx_pkts_count(&self) -> u64 {
        self.utun_rx_pkts.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn utun_bytes_count(&self) -> u64 {
        self.utun_bytes.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.kctl_utun_summary` (`[1, 204]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "controls={} active_utuns={} ctliocginfo_calls={} utun_connects={} tx_pkts={} rx_pkts={} bytes={} kev_events={}",
            self.registered_controls_count(),
            self.active_utuns_count(),
            self.ctliocginfo_calls_count(),
            self.utun_connects_count(),
            self.utun_tx_pkts_count(),
            self.utun_rx_pkts_count(),
            self.utun_bytes_count(),
            self.latest_kev_events_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase25Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
