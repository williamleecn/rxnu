#![forbid(unsafe_code)]

//! Stage M123 (`v23.3.0`, Phase XXV) — Darwin `PF_SYSTEM` (`AF_SYSTEM = 32`,
//! `SYSPROTO_CONTROL = 2` / `SYSPROTO_EVENT = 1`) Stateful `kern_control` Registry (`CTLIOCGINFO`)
//! & `com.apple.net.utun_control` (`utun0..utun7`) Dual-Stack L3 Virtual Tunnel Engine +
//! `sysctl kern.kctl_utun_summary` (`[1, 204]`).

pub use crate::kctl_utun_consts::*;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Static built-in Darwin `kern_control` entries (`ctl_id = 1..=4`, `xnu/bsd/kern/kern_control.c`).
const BUILTIN_KCTL_TABLE: [(u32, &str, bool); 4] = [
    (KCTL_ID_NET_STATISTICS, KCTL_NAME_NET_STATISTICS, false),
    (KCTL_ID_NECP_CONTROL, KCTL_NAME_NECP_CONTROL, false),
    (KCTL_ID_UTUN_CONTROL, KCTL_NAME_UTUN_CONTROL, true),
    (KCTL_ID_NETAGENT, KCTL_NAME_NETAGENT, true),
];

/// Dynamically registered custom `kern_control` descriptor (`ctl_id >= 5`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct CustomKctlRecord {
    ctl_id: u32,
    name: String,
    privileged: bool,
}

/// Active `com.apple.net.utun_control` (`utun0..utun7`) L3 tunnel session bound to `(pid, sock_key)`.
#[derive(Debug, Clone)]
struct UtunSessionRecord {
    pid: u32,
    sock_key: u64,
    sc_unit: u32,
    if_unit: u32,
    ifname: String,
    flags: u32,
    ext_ifdata_stats: bool,
    rx_queue: VecDeque<Vec<u8>>,
    tx_pkts: u64,
    rx_pkts: u64,
    tx_bytes: u64,
    rx_bytes: u64,
}

/// Mutable registry, active `utun` sessions, and bounded 32-slot `KEV_DL_IF_*` ring protected by `IrqRwLock`.
struct KctlUtunState {
    next_custom_ctl_id: u32,
    custom_controls: Vec<CustomKctlRecord>,
    sessions: BTreeMap<(u32, u64), UtunSessionRecord>,
    kev_ring: VecDeque<KevDlEventRecord>,
}

impl KctlUtunState {
    const fn new() -> Self {
        Self {
            next_custom_ctl_id: KCTL_CUSTOM_ID_BASE,
            custom_controls: Vec::new(),
            sessions: BTreeMap::new(),
            kev_ring: VecDeque::new(),
        }
    }

    #[inline]
    fn push_kev_event(&mut self, event_id: u64, event_code: u32, sc_unit: u32, if_unit: u32) {
        if self.kev_ring.len() >= KEV_EVENT_RING_CAPACITY {
            let _ = self.kev_ring.pop_front();
        }
        self.kev_ring.push_back(KevDlEventRecord {
            event_id,
            vendor_code: KEV_VENDOR_APPLE_DARWIN,
            kev_class: KEV_NETWORK_CLASS,
            kev_subclass: KEV_DL_SUBCLASS,
            event_code,
            sc_unit,
            if_unit,
        });
    }
}

/// Kernel-wide Stage M123 (`v23.3.0`) Darwin `PF_SYSTEM` Stateful `kern_control` Registry
/// (`CTLIOCGINFO`) & `com.apple.net.utun_control` (`utun0..utun7`) Dual-Stack L3 Virtual Tunnel Engine.
pub struct KctlUtunSubsystem {
    state: IrqRwLock<KctlUtunState>,
    ctliocginfo_calls: AtomicU64,
    utun_connects: AtomicU64,
    utun_disconnects: AtomicU64,
    utun_tx_pkts: AtomicU64,
    utun_rx_pkts: AtomicU64,
    utun_bytes: AtomicU64,
    kev_events: AtomicU64,
}

impl Default for KctlUtunSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl KctlUtunSubsystem {
    /// Constructs a `KctlUtunSubsystem` pre-populated with the 4 standard Darwin built-in kernel
    /// controls (`1..=4`: `network.statistics`, `necp_control`, `utun_control`, `netagent`).
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(KctlUtunState::new()),
            ctliocginfo_calls: AtomicU64::new(0),
            utun_connects: AtomicU64::new(0),
            utun_disconnects: AtomicU64::new(0),
            utun_tx_pkts: AtomicU64::new(0),
            utun_rx_pkts: AtomicU64::new(0),
            utun_bytes: AtomicU64::new(0),
            kev_events: AtomicU64::new(0),
        }
    }

    /// Registers a custom kernel control (`ctl_register`), requiring root (`caller_euid == 0` -> `Eperm`),
    /// validating non-empty NUL-safe bundle name `< MAX_KCTL_NAME` (`96` -> `Einval`), rejecting
    /// duplicate control names (`Eexist`), and returning the assigned `ctl_id` (`>= 5`).
    pub fn register_custom_control_raw(
        &self,
        caller_euid: u32,
        name: &str,
        privileged: bool,
    ) -> BsdResult<u32> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if name.is_empty()
            || name.len() >= MAX_KCTL_NAME
            || name.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(Errno::Einval);
        }
        if BUILTIN_KCTL_TABLE
            .iter()
            .any(|&(_, builtin_name, _)| builtin_name == name)
        {
            return Err(Errno::Eexist);
        }

        let mut st = self.state.write();
        if st.custom_controls.iter().any(|c| c.name == name) {
            return Err(Errno::Eexist);
        }
        if BUILTIN_KCTL_TABLE.len() + st.custom_controls.len() >= MAX_REGISTERED_KCTLS {
            return Err(Errno::Enospc);
        }

        let ctl_id = st.next_custom_ctl_id;
        st.next_custom_ctl_id = st.next_custom_ctl_id.saturating_add(1);
        st.custom_controls.push(CustomKctlRecord {
            ctl_id,
            name: String::from(name),
            privileged,
        });
        Ok(ctl_id)
    }

    /// Resolves `CTLIOCGINFO` (`0xC064_4E03`) for `req`:
    /// - Validates `req.name_str()` (`Einval` if missing NUL, invalid UTF-8, empty, or control chars).
    /// - Looks up built-in (`1..=4`) and dynamically registered controls (`Enoent` if unregistered).
    /// - Increments `ctliocginfo_calls` and returns `CtlInfoWire` with populated `ctl_id`.
    pub fn resolve_ctl_info_raw(&self, req: CtlInfoWire) -> BsdResult<CtlInfoWire> {
        let Some(name) = req.name_str() else {
            return Err(Errno::Einval);
        };
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_control()) {
            return Err(Errno::Einval);
        }

        let resolved_id = if let Some(&(id, _, _)) = BUILTIN_KCTL_TABLE
            .iter()
            .find(|&&(_, builtin_name, _)| builtin_name == name)
        {
            Some(id)
        } else {
            let st = self.state.read();
            st.custom_controls
                .iter()
                .find(|c| c.name == name)
                .map(|c| c.ctl_id)
        };

        let Some(ctl_id) = resolved_id else {
            return Err(Errno::Enoent);
        };

        self.ctliocginfo_calls.fetch_add(1, Ordering::Relaxed);
        let mut resp = CtlInfoWire::from_name(name);
        resp.ctl_id = ctl_id;
        Ok(resp)
    }

    /// Queries `(name, privileged)` metadata for a registered `ctl_id`, if present.
    pub fn lookup_control_by_id(&self, ctl_id: u32) -> Option<(String, bool)> {
        if let Some(&(_, name, priv_flag)) = BUILTIN_KCTL_TABLE
            .iter()
            .find(|&&(id, _, _)| id == ctl_id)
        {
            return Some((String::from(name), priv_flag));
        }
        let st = self.state.read();
        st.custom_controls
            .iter()
            .find(|c| c.ctl_id == ctl_id)
            .map(|c| (c.name.clone(), c.privileged))
    }

    /// Connects a `com.apple.net.utun_control` (`KCTL_ID_UTUN_CONTROL = 3`) session bound to `(pid, sock_key)`:
    /// - Enforces `caller_euid == 0` (`Eperm` — `CTL_FLAG_PRIVILEGED`).
    /// - Allocates lowest free `sc_unit` in `1..=8` when `requested_unit == 0`, or validates `1..=8`
    ///   (`Einval` if `> 8`, `Ebusy` if already active, `Eisconn` if `(pid, sock_key)` is already bound).
    /// - Creates `utun{unit - 1}`, emits `KEV_DL_IF_ATTACHED` into the 32-slot KEV ring, increments
    ///   `utun_connects`, and returns `Ok((unit, format!("utun{}", unit - 1)))`.
    pub fn connect_utun_session_raw(
        &self,
        caller_euid: u32,
        pid: u32,
        sock_key: u64,
        requested_unit: u32,
    ) -> BsdResult<(u32, String)> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if requested_unit > (MAX_UTUN_UNITS as u32) {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if st.sessions.contains_key(&(pid, sock_key)) {
            return Err(Errno::Eisconn);
        }

        let sc_unit = if requested_unit == 0 {
            let mut chosen = None;
            let mut cand = 1u32;
            while cand <= (MAX_UTUN_UNITS as u32) {
                if !st.sessions.values().any(|s| s.sc_unit == cand) {
                    chosen = Some(cand);
                    break;
                }
                cand += 1;
            }
            chosen.ok_or(Errno::Ebusy)?
        } else {
            if st.sessions.values().any(|s| s.sc_unit == requested_unit) {
                return Err(Errno::Ebusy);
            }
            requested_unit
        };

        let if_unit = sc_unit - 1;
        let ifname = format!("utun{}", if_unit);
        st.sessions.insert(
            (pid, sock_key),
            UtunSessionRecord {
                pid,
                sock_key,
                sc_unit,
                if_unit,
                ifname: ifname.clone(),
                flags: 0,
                ext_ifdata_stats: false,
                rx_queue: VecDeque::new(),
                tx_pkts: 0,
                rx_pkts: 0,
                tx_bytes: 0,
                rx_bytes: 0,
            },
        );

        let ev_id = self.kev_events.fetch_add(1, Ordering::Relaxed) + 1;
        st.push_kev_event(ev_id, KEV_DL_IF_ATTACHED, sc_unit, if_unit);
        self.utun_connects.fetch_add(1, Ordering::Relaxed);
        Ok((sc_unit, ifname))
    }

    /// Detaches an active `utun` session bound to `(pid, sock_key)`, emitting `KEV_DL_IF_DETACHED`
    /// and incrementing `utun_disconnects`. Returns `true` if a bound session was detached.
    pub fn disconnect_session_by_key(&self, pid: u32, sock_key: u64) -> bool {
        let mut st = self.state.write();
        let Some(removed) = st.sessions.remove(&(pid, sock_key)) else {
            return false;
        };
        let ev_id = self.kev_events.fetch_add(1, Ordering::Relaxed) + 1;
        st.push_kev_event(
            ev_id,
            KEV_DL_IF_DETACHED,
            removed.sc_unit,
            removed.if_unit,
        );
        self.utun_disconnects.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Returns `true` when `(pid, sock_key)` is bound to an active `utun` virtual tunnel session.
    #[inline]
    pub fn has_utun_session(&self, pid: u32, sock_key: u64) -> bool {
        self.state.read().sessions.contains_key(&(pid, sock_key))
    }

    /// Updates `UTUN_OPT_FLAGS` (`UTUN_FLAGS_NO_OUTPUT = 0x1`, `UTUN_FLAGS_NO_INPUT = 0x2`) on `(pid, sock_key)`.
    pub fn set_utun_flags_raw(&self, pid: u32, sock_key: u64, flags: u32) -> BsdResult<()> {
        if (flags & !UTUN_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        let Some(sess) = st.sessions.get_mut(&(pid, sock_key)) else {
            return Err(Errno::Einval);
        };
        sess.flags = flags;
        Ok(())
    }

    /// Queries the current `UTUN_OPT_FLAGS` bitmask for `(pid, sock_key)`.
    pub fn get_utun_flags_raw(&self, pid: u32, sock_key: u64) -> BsdResult<u32> {
        let st = self.state.read();
        let Some(sess) = st.sessions.get(&(pid, sock_key)) else {
            return Err(Errno::Einval);
        };
        Ok(sess.flags)
    }

    /// Queries the interface name (`"utun0"`..`"utun7"`) bound to `(pid, sock_key)` (`Einval` if not connected).
    pub fn get_utun_ifname_raw(&self, pid: u32, sock_key: u64) -> BsdResult<String> {
        let st = self.state.read();
        let Some(sess) = st.sessions.get(&(pid, sock_key)) else {
            return Err(Errno::Einval);
        };
        Ok(sess.ifname.clone())
    }

    /// Updates `UTUN_OPT_EXT_IFDATA_STATS` (`16`) toggle for `(pid, sock_key)`.
    pub fn set_utun_ext_ifdata_stats_raw(
        &self,
        pid: u32,
        sock_key: u64,
        enabled: bool,
    ) -> BsdResult<()> {
        let mut st = self.state.write();
        let Some(sess) = st.sessions.get_mut(&(pid, sock_key)) else {
            return Err(Errno::Einval);
        };
        sess.ext_ifdata_stats = enabled;
        Ok(())
    }

    /// Queries `UTUN_OPT_EXT_IFDATA_STATS` (`16`) toggle and `(tx_pkts, rx_pkts, tx_bytes, rx_bytes)` for `(pid, sock_key)`.
    pub fn get_utun_ext_ifdata_stats_raw(
        &self,
        pid: u32,
        sock_key: u64,
    ) -> BsdResult<(bool, u64, u64, u64, u64)> {
        let st = self.state.read();
        let Some(sess) = st.sessions.get(&(pid, sock_key)) else {
            return Err(Errno::Einval);
        };
        Ok((
            sess.ext_ifdata_stats,
            sess.tx_pkts,
            sess.rx_pkts,
            sess.tx_bytes,
            sess.rx_bytes,
        ))
    }

    /// Injects a dual-stack L3 tunnel frame (`4B` big-endian `AF_INET = 2` or `AF_INET6 = 30` header + L3 payload)
    /// into the `utun` session bound to `(pid, sock_key)`:
    /// - Rejects frames shorter than `4` bytes (`Einval`) or with unsupported AF prefixes (`Eafnosupport`).
    /// - Loops the packet into the session's bounded RX queue unless `UTUN_FLAGS_NO_INPUT` is set.
    /// - Increments `utun_tx_pkts` & `utun_bytes`, returning `Ok(frame_bytes.len())`.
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

    /// Dequeues the next L3 frame from the `utun` session bound to `(pid, sock_key)` (`Eagain` if empty),
    /// increments `utun_rx_pkts`, and returns `Ok(copied_len)`.
    pub fn dequeue_utun_packet_raw(
        &self,
        pid: u32,
        sock_key: u64,
        dst: &mut [u8],
    ) -> BsdResult<usize> {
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
        let mut st = self.state.write();
        let keys: Vec<(u32, u64)> = st
            .sessions
            .keys()
            .copied()
            .filter(|&(owner_pid, _)| owner_pid == pid)
            .collect();
        for key in keys {
            if let Some(removed) = st.sessions.remove(&key) {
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
    }

    /// Returns a snapshot of the bounded 32-slot `KEV_DL_IF_ATTACHED` / `KEV_DL_IF_DETACHED` event ring.
    pub fn recent_kev_events(&self) -> Vec<KevDlEventRecord> {
        self.state.read().kev_ring.iter().copied().collect()
    }

    /// Returns the total count of emitted `KEV_DL_IF_ATTACHED` / `KEV_DL_IF_DETACHED` events.
    #[inline]
    pub fn latest_kev_events_count(&self) -> u64 {
        self.kev_events.load(Ordering::Relaxed)
    }

    /// Returns the total number of registered kernel controls (`4` built-ins + custom controls).
    #[inline]
    pub fn registered_controls_count(&self) -> usize {
        BUILTIN_KCTL_TABLE.len() + self.state.read().custom_controls.len()
    }

    /// Returns the number of currently active `utun` virtual interfaces (`0..=8`).
    #[inline]
    pub fn active_utuns_count(&self) -> usize {
        self.state.read().sessions.len()
    }

    /// Returns cumulative `CTLIOCGINFO` resolution calls.
    #[inline]
    pub fn ctliocginfo_calls_count(&self) -> u64 {
        self.ctliocginfo_calls.load(Ordering::Relaxed)
    }

    /// Returns cumulative `utun` session connects.
    #[inline]
    pub fn utun_connects_count(&self) -> u64 {
        self.utun_connects.load(Ordering::Relaxed)
    }

    /// Returns cumulative `utun` session disconnects.
    #[inline]
    pub fn utun_disconnects_count(&self) -> u64 {
        self.utun_disconnects.load(Ordering::Relaxed)
    }

    /// Returns cumulative L3 packets injected into `utun` tunnels.
    #[inline]
    pub fn utun_tx_pkts_count(&self) -> u64 {
        self.utun_tx_pkts.load(Ordering::Relaxed)
    }

    /// Returns cumulative L3 packets dequeued from `utun` tunnels.
    #[inline]
    pub fn utun_rx_pkts_count(&self) -> u64 {
        self.utun_rx_pkts.load(Ordering::Relaxed)
    }

    /// Returns cumulative L3 tunnel bytes injected across all `utun` interfaces.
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
