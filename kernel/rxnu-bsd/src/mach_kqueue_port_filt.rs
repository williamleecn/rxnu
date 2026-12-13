#![forbid(unsafe_code)]

//! Stage M191 (`v37.1.0`, Phase XXXIX) — Darwin 24.2 Mach `EVFILT_MACHPORT` / `filt_machport`
//! Zero-Copy Direct Knote Linker & Single-Consumer Turnstile QoS Wake Chain
//! (`/dev/machknote`, `sysctl [1, 272]` `kern.mach_kqueue_port_filt_summary`):
//! - Bounded `MKNOTE_MAX_KNOTES` (`64`) direct Mach-port knote linker (`MKNOTE_IOC_ATTACH_DETACH`,
//!   `0xC030_4B01`, `48B`) with per-port Turnstile max waiter QoS computation and owner/root
//!   detach authorization (`Eperm` + `perm_denials`)
//! - Single-consumer highest-`waiter_qos` wake selection (`MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER`)
//!   with privileged (`euid == 0`) `MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE` override
//! - Zero-copy direct inline message receive (`MKNOTE_FFLAG_MACH_RCV_MSG_INLINE`, `64..=65_536`
//!   byte receive buffers) and sender-to-waiter Turnstile QoS boost propagation
//!   (`MKNOTE_IOC_POST_WAKE`, `0xC028_4B02`, `40B`).

pub use crate::mach_kqueue_port_filt_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/machknote` Darwin 24.2 Mach `EVFILT_MACHPORT` / `filt_machport`
/// Zero-Copy Direct Knote Linker & Single-Consumer Turnstile QoS Wake Chain instance.
pub static GLOBAL_MACH_KQUEUE_PORT_FILT: MachKqueuePortFiltSubsystem =
    MachKqueuePortFiltSubsystem::new();

/// Read-only diagnostic snapshot of an active `EVFILT_MACHPORT` knote record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachPortKnoteSnapshot {
    pub knote_id: u32,
    pub owner_pid: u32,
    pub kq_id: u32,
    pub port_name: u32,
    pub fflags: u32,
    pub waiter_qos: u32,
    pub rcv_buf_size: u64,
    pub wake_count: u64,
    pub last_msg_tag: u64,
    pub last_wake_qos: u32,
}

#[derive(Clone, Copy)]
struct MachPortKnote {
    knote_id: u32,
    owner_pid: u32,
    kq_id: u32,
    port_name: u32,
    fflags: u32,
    waiter_qos: u32,
    rcv_buf_size: u64,
    wake_count: u64,
    last_msg_tag: u64,
    last_wake_qos: u32,
}

impl MachPortKnote {
    #[inline]
    const fn to_snapshot(self) -> MachPortKnoteSnapshot {
        MachPortKnoteSnapshot {
            knote_id: self.knote_id,
            owner_pid: self.owner_pid,
            kq_id: self.kq_id,
            port_name: self.port_name,
            fflags: self.fflags,
            waiter_qos: self.waiter_qos,
            rcv_buf_size: self.rcv_buf_size,
            wake_count: self.wake_count,
            last_msg_tag: self.last_msg_tag,
            last_wake_qos: self.last_wake_qos,
        }
    }
}

struct MachKqueuePortFiltState {
    next_knote_id: u32,
    knotes: BTreeMap<u32, MachPortKnote>,
    direct_inline_rcvs: u64,
    single_consumer_wakes: u64,
    qos_boost_propagations: u64,
    perm_denials: u64,
}

impl MachKqueuePortFiltState {
    const fn new() -> Self {
        Self {
            next_knote_id: 0,
            knotes: BTreeMap::new(),
            direct_inline_rcvs: 0,
            single_consumer_wakes: 0,
            qos_boost_propagations: 0,
            perm_denials: 0,
        }
    }

    fn alloc_knote_id(&mut self) -> u32 {
        loop {
            self.next_knote_id = self.next_knote_id.wrapping_add(1);
            if self.next_knote_id == 0 {
                self.next_knote_id = 1;
            }
            if !self.knotes.contains_key(&self.next_knote_id) {
                return self.next_knote_id;
            }
        }
    }

    fn max_waiter_qos_on_port(&self, port_name: u32) -> u32 {
        self.knotes
            .values()
            .filter(|kn| kn.port_name == port_name)
            .map(|kn| kn.waiter_qos)
            .max()
            .unwrap_or(0)
    }
}

/// Kernel-wide Stage M191 (`v37.1.0`) Darwin 24.2 Mach `EVFILT_MACHPORT` / `filt_machport`
/// Zero-Copy Direct Knote Linker & Single-Consumer Turnstile QoS Wake Chain (`/dev/machknote`).
pub struct MachKqueuePortFiltSubsystem {
    state: IrqRwLock<MachKqueuePortFiltState>,
}

impl Default for MachKqueuePortFiltSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachKqueuePortFiltSubsystem {
    /// Const-constructible `MachKqueuePortFiltSubsystem` initialized with an empty knote table
    /// and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(MachKqueuePortFiltState::new()),
        }
    }

    /// Executes `/dev/machknote` buffer-slice `ioctl` commands:
    /// - `MKNOTE_IOC_ATTACH_DETACH` (`0xC030_4B01`, `48` bytes): `MKNOTE_OP_ATTACH` (`1`) and
    ///   `MKNOTE_OP_DETACH` (`2`).
    /// - `MKNOTE_IOC_POST_WAKE` (`0xC028_4B02`, `40` bytes): single-consumer or broadcast
    ///   Mach-port wake with Turnstile QoS propagation and zero-copy inline receive.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MKNOTE_IOC_ATTACH_DETACH => {
                self.handle_ioc_attach_detach(caller_pid, caller_euid, arg_buf)
            }
            MKNOTE_IOC_POST_WAKE => self.handle_ioc_post_wake(caller_euid, arg_buf),
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_ioc_attach_detach(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachKnoteAttachWire::decode(arg_buf).ok_or(Errno::Einval)?;
        match req.op {
            MKNOTE_OP_ATTACH => {
                if caller_pid == 0
                    || req.kq_id == 0
                    || req.port_name == 0
                    || !is_valid_mknote_qos(req.waiter_qos)
                    || !is_valid_mknote_fflags(req.fflags)
                    || !is_valid_mknote_rcv_buf(req.fflags, req.rcv_buf_size)
                {
                    return Err(Errno::Einval);
                }

                let mut st = self.state.write();
                if st.knotes.len() >= MKNOTE_MAX_KNOTES {
                    return Err(Errno::Enomem);
                }

                let knote_id = st.alloc_knote_id();
                st.knotes.insert(
                    knote_id,
                    MachPortKnote {
                        knote_id,
                        owner_pid: caller_pid,
                        kq_id: req.kq_id,
                        port_name: req.port_name,
                        fflags: req.fflags,
                        waiter_qos: req.waiter_qos,
                        rcv_buf_size: req.rcv_buf_size,
                        wake_count: 0,
                        last_msg_tag: 0,
                        last_wake_qos: 0,
                    },
                );

                req.out_knote_id = knote_id;
                req.out_active_knotes = st.knotes.len() as u32;
                req.out_propagated_qos = st.max_waiter_qos_on_port(req.port_name);
                req.out_reserved = 0;
                drop(st);

                req.encode_into(arg_buf);
                Ok(MACH_KNOTE_ATTACH_WIRE_LEN)
            }
            MKNOTE_OP_DETACH => {
                let mut st = self.state.write();
                let kn = *st.knotes.get(&req.knote_id_in).ok_or(Errno::Enoent)?;
                if kn.owner_pid != caller_pid && caller_euid != 0 {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }
                st.knotes.remove(&req.knote_id_in);

                req.out_knote_id = kn.knote_id;
                req.out_active_knotes = st.knotes.len() as u32;
                req.out_propagated_qos = st.max_waiter_qos_on_port(kn.port_name);
                req.out_reserved = 0;
                drop(st);

                req.encode_into(arg_buf);
                Ok(MACH_KNOTE_ATTACH_WIRE_LEN)
            }
            _ => Err(Errno::Einval),
        }
    }

    fn handle_ioc_post_wake(&self, caller_euid: u32, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = MachKnoteDirectWakeWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if req.port_name == 0
            || !is_valid_mknote_qos(req.sender_qos)
            || !is_valid_mknote_msg_bytes(req.msg_bytes)
            || !is_valid_mknote_wake_flags(req.flags)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        let broadcast_override = (req.flags & MKNOTE_WAKE_FLAG_BROADCAST_OVERRIDE) != 0;
        if broadcast_override && caller_euid != 0 {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        let port_knotes: Vec<MachPortKnote> = st
            .knotes
            .values()
            .copied()
            .filter(|kn| kn.port_name == req.port_name)
            .collect();
        if port_knotes.is_empty() {
            return Err(Errno::Enoent);
        }

        let any_single_consumer = port_knotes
            .iter()
            .any(|kn| (kn.fflags & MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER) != 0);

        let selected: Vec<MachPortKnote> = if !broadcast_override && any_single_consumer {
            let mut best = port_knotes[0];
            for &cand in &port_knotes[1..] {
                let cand_sc = (cand.fflags & MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER) != 0;
                let best_sc = (best.fflags & MKNOTE_FFLAG_DISPATCH_SINGLE_CONSUMER) != 0;
                if cand.waiter_qos > best.waiter_qos
                    || (cand.waiter_qos == best.waiter_qos && cand_sc && !best_sc)
                {
                    best = cand;
                }
            }
            st.single_consumer_wakes = st.single_consumer_wakes.saturating_add(1);
            alloc::vec![best]
        } else {
            port_knotes
        };

        let max_selected_waiter_qos = selected
            .iter()
            .map(|kn| kn.waiter_qos)
            .max()
            .unwrap_or(0);
        let eff_qos = max_selected_waiter_qos.max(req.sender_qos);
        if req.sender_qos > max_selected_waiter_qos {
            st.qos_boost_propagations = st.qos_boost_propagations.saturating_add(1);
        }

        let inline_copied = selected.iter().any(|kn| {
            (kn.fflags & MKNOTE_FFLAG_MACH_RCV_MSG_INLINE) != 0
                && (req.msg_bytes as u64) <= kn.rcv_buf_size
        });
        if inline_copied {
            req.out_inline_copied = 1;
            st.direct_inline_rcvs = st.direct_inline_rcvs.saturating_add(1);
        } else {
            req.out_inline_copied = 0;
        }

        for sel in &selected {
            if let Some(entry) = st.knotes.get_mut(&sel.knote_id) {
                entry.wake_count = entry.wake_count.saturating_add(1);
                entry.last_msg_tag = req.msg_tag;
                entry.last_wake_qos = eff_qos;
            }
        }

        req.out_woken_knotes = selected.len() as u32;
        req.out_effective_wake_qos = eff_qos;
        req.out_direct_rcvs_total = st.direct_inline_rcvs as u32;
        drop(st);

        req.encode_into(arg_buf);
        Ok(MACH_KNOTE_WAKE_WIRE_LEN)
    }

    /// Services Darwin `/dev/machknote` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machknote(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MKNOTE_IOC_ATTACH_DETACH => MACH_KNOTE_ATTACH_WIRE_LEN,
            MKNOTE_IOC_POST_WAKE => MACH_KNOTE_WAKE_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut buf = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        let written = self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
        Self::write_user(proc, ptr, &buf[..written])?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/machknote` status snapshot for VFS `read`/`pread`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machknote`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the human-readable `/dev/machknote` character device status snapshot.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} sysctl_oid={} {}\n",
            DEV_MACHKNOTE_PATH,
            KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_OID,
            self.format_sysctl_summary(),
        )
    }

    /// Formats `sysctl kern.mach_kqueue_port_filt_summary` (`[1, 272]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_knotes={} direct_inline_rcvs={} single_consumer_wakes={} qos_boost_propagations={} perm_denials={}",
            st.knotes.len(),
            st.direct_inline_rcvs,
            st.single_consumer_wakes,
            st.qos_boost_propagations,
            st.perm_denials,
        )
    }

    /// Alias for `format_sysctl_summary()` matching RXNU `sysctl` & phase hub conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching RXNU phase hub telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active `EVFILT_MACHPORT` knotes owned by exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        self.state
            .write()
            .knotes
            .retain(|_, kn| kn.owner_pid != pid);
    }

    /// Atomically clears all active knotes, ID allocator state, and telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachKqueuePortFiltState::new();
    }

    /// Returns the number of currently active `EVFILT_MACHPORT` knotes.
    #[inline]
    pub fn active_knotes_count(&self) -> usize {
        self.state.read().knotes.len()
    }

    /// Returns the cumulative count of zero-copy inline Mach message receives (`MACH_RCV_MSG`).
    #[inline]
    pub fn direct_inline_rcvs_count(&self) -> u64 {
        self.state.read().direct_inline_rcvs
    }

    /// Returns the cumulative count of `DISPATCH_SINGLE_CONSUMER` single-waiter wakes.
    #[inline]
    pub fn single_consumer_wakes_count(&self) -> u64 {
        self.state.read().single_consumer_wakes
    }

    /// Returns the cumulative count of sender-over-waiter Turnstile QoS boost propagations.
    #[inline]
    pub fn qos_boost_propagations_count(&self) -> u64 {
        self.state.read().qos_boost_propagations
    }

    /// Returns the cumulative count of `Eperm` detach and broadcast-override denials.
    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }

    /// Returns a diagnostic snapshot of `knote_id`, if currently active.
    #[inline]
    pub fn knote_snapshot(&self, knote_id: u32) -> Option<MachPortKnoteSnapshot> {
        self.state
            .read()
            .knotes
            .get(&knote_id)
            .copied()
            .map(MachPortKnote::to_snapshot)
    }

    /// Returns the current maximum propagated waiter QoS across active knotes on `port_name`.
    #[inline]
    pub fn port_propagated_qos(&self, port_name: u32) -> u32 {
        self.state.read().max_waiter_qos_on_port(port_name)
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
