//! Starvation-free round-robin `MPSET_IOC_MUX_SYNC_RCV` dequeue, `MACH_RCV_SYNC_WAIT`
//! Turnstile QoS handoff, `/dev/machportset` VFS character device operations, `sysctl [1, 252]`
//! summary formatters, process-exit cleanup, and telemetry getters for `MachPortSetSubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    MachPortSetMuxRcvWire, MachPortSetState, MachPortSetSubsystem, SyncWaitHandoff,
    DEV_MACHPORTSET_PATH, IKOT_PORT_SET, MACH_PSET_MEMBER_WIRE_LEN, MACH_PSET_MUX_WIRE_LEN,
    MIG_PORT_INSERT_MEMBER_ID, MIG_PORT_MOVE_MEMBER_ID, MPSET_IOC_MEMBER_OP,
    MPSET_IOC_MUX_SYNC_RCV, MPSET_MUX_OP_ARM_SYNC_WAIT, MPSET_MUX_OP_COMPLETE_SYNC_WAIT,
    MPSET_MUX_OP_DEQUEUE_RR, MPSET_QOS_MAX, MPSET_QOS_MIN,
};

impl MachPortSetSubsystem {
    pub(super) fn handle_ioc_mux_sync_rcv(
        &self,
        caller_pid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachPortSetMuxRcvWire::decode(arg_buf).ok_or(Errno::Einval)?;
        match req.op {
            MPSET_MUX_OP_DEQUEUE_RR => {
                let pset_name = req.pset_or_port;
                let mut st = self.state.write();
                let (pset_owner, member_len, start_cursor) = {
                    let pset = st.psets.get(&pset_name).ok_or(Errno::Enoent)?;
                    (pset.owner_pid, pset.members.len(), pset.rr_cursor)
                };
                if pset_owner != caller_pid {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }
                if member_len == 0 {
                    return Err(Errno::Eagain);
                }

                let start = start_cursor % member_len;
                let mut chosen: Option<(usize, u32)> = None;
                for offset in 0..member_len {
                    let idx = (start + offset) % member_len;
                    let cand_port = st.psets[&pset_name].members[idx];
                    if let Some(port) = st.ports.get(&cand_port) {
                        if !port.queue.is_empty() {
                            chosen = Some((idx, cand_port));
                            break;
                        }
                    }
                }

                let Some((picked_idx, picked_port)) = chosen else {
                    return Err(Errno::Eagain);
                };

                let msg_tag = st
                    .ports
                    .get_mut(&picked_port)
                    .and_then(|p| p.queue.pop_front())
                    .ok_or(Errno::Eagain)?;
                if let Some(pset) = st.psets.get_mut(&pset_name) {
                    pset.rr_cursor = (picked_idx + 1) % member_len;
                }
                st.rr_dequeues = st.rr_dequeues.saturating_add(1);
                drop(st);

                req.out_selected_port = picked_port;
                req.out_msg_tag = msg_tag;
                req.out_boosted_qos = 0;
                req.out_restored_qos = 0;
                arg_buf[..MACH_PSET_MUX_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PSET_MUX_WIRE_LEN)
            }
            MPSET_MUX_OP_ARM_SYNC_WAIT => {
                let port_name = req.pset_or_port;
                let mut st = self.state.write();
                let port_owner = st
                    .ports
                    .get(&port_name)
                    .ok_or(Errno::Enoent)?
                    .owner_pid;
                if port_owner != caller_pid {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }
                if !(MPSET_QOS_MIN..=MPSET_QOS_MAX).contains(&req.receiver_qos)
                    || !(MPSET_QOS_MIN..=MPSET_QOS_MAX).contains(&req.sender_qos)
                {
                    return Err(Errno::Einval);
                }

                let boosted = req.receiver_qos.max(req.sender_qos);
                if let Some(port) = st.ports.get_mut(&port_name) {
                    port.sync_wait = Some(SyncWaitHandoff {
                        sender_qos: req.sender_qos,
                        boosted_qos: boosted,
                    });
                }
                st.sync_wait_boosts = st.sync_wait_boosts.saturating_add(1);
                drop(st);

                req.out_selected_port = port_name;
                req.out_msg_tag = 0;
                req.out_boosted_qos = boosted;
                req.out_restored_qos = req.sender_qos;
                arg_buf[..MACH_PSET_MUX_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PSET_MUX_WIRE_LEN)
            }
            MPSET_MUX_OP_COMPLETE_SYNC_WAIT => {
                let port_name = req.pset_or_port;
                let mut st = self.state.write();
                let handoff = {
                    let port = st.ports.get_mut(&port_name).ok_or(Errno::Enoent)?;
                    port.sync_wait.take().ok_or(Errno::Enoent)?
                };
                drop(st);

                req.out_selected_port = port_name;
                req.out_msg_tag = 0;
                req.out_boosted_qos = handoff.boosted_qos;
                req.out_restored_qos = handoff.sender_qos;
                arg_buf[..MACH_PSET_MUX_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PSET_MUX_WIRE_LEN)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Services Darwin `/dev/machportset` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machportset(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MPSET_IOC_MEMBER_OP => MACH_PSET_MEMBER_WIRE_LEN,
            MPSET_IOC_MUX_SYNC_RCV => MACH_PSET_MUX_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut buf = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut buf) {
            Ok(written) => {
                Self::write_user(proc, ptr, &buf[..written])?;
                Ok(0)
            }
            Err(Errno::Eagain) if cmd == MPSET_IOC_MEMBER_OP => {
                Self::write_user(proc, ptr, &buf[..wire_len])?;
                Err(Errno::Eagain)
            }
            Err(e) => Err(e),
        }
    }

    /// Serves a human-readable `/dev/machportset` status snapshot for VFS `read`/`pread`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machportset`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the human-readable `/dev/machportset` character device status snapshot.
    pub fn format_status(&self) -> String {
        let st = self.state.read();
        format!(
            "dev={} ikot={} mig_ids={}..{} active_psets={} member_moves={} rr_dequeues={} sync_wait_boosts={} perm_denials={} active_ports={}\n",
            DEV_MACHPORTSET_PATH,
            IKOT_PORT_SET,
            MIG_PORT_INSERT_MEMBER_ID,
            MIG_PORT_MOVE_MEMBER_ID,
            st.psets.len(),
            st.member_moves,
            st.rr_dequeues,
            st.sync_wait_boosts,
            st.perm_denials,
            st.ports.len(),
        )
    }

    /// Formats `sysctl kern.mach_port_set_summary` (`[1, 252]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_psets={} member_moves={} rr_dequeues={} sync_wait_boosts={} perm_denials={}",
            st.psets.len(),
            st.member_moves,
            st.rr_dequeues,
            st.sync_wait_boosts,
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

    /// Reaps all `IKOT_PORT_SET` objects and member-capable Mach receive ports owned by `pid`,
    /// scrubbing any residual cross-references across surviving port sets and ports.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.state.active_pid_items() == 0 {
            return;
        }
        {
            let st = self.state.read();
            let has_match = st.ports.values().any(|port| port.owner_pid == pid)
                || st.psets.values().any(|pset| pset.owner_pid == pid);
            if !has_match {
                return;
            }
        }
        let mut st = self.state.write();
        st.ports.retain(|_, port| port.owner_pid != pid);
        st.psets.retain(|_, pset| pset.owner_pid != pid);

        let valid_ports: Vec<u32> = st.ports.keys().copied().collect();
        for pset in st.psets.values_mut() {
            pset.members.retain(|m| valid_ports.binary_search(m).is_ok());
            if pset.members.is_empty() || pset.rr_cursor >= pset.members.len() {
                pset.rr_cursor = 0;
            }
        }

        let valid_psets: Vec<u32> = st.psets.keys().copied().collect();
        for port in st.ports.values_mut() {
            if let Some(ps_id) = port.member_of {
                if valid_psets.binary_search(&ps_id).is_err() {
                    port.member_of = None;
                }
            }
        }
    }

    /// Atomically clears all managed port sets and receive ports, resets allocation cursors to
    /// `MPSET_NAME_BASE` (`0xB101`) & `MPSET_PORT_BASE` (`0xC101`), and zeroes all counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachPortSetState::new();
    }

    /// Returns the number of currently active `IKOT_PORT_SET` objects.
    #[inline]
    pub fn active_psets_count(&self) -> usize {
        self.state.read().psets.len()
    }

    /// Returns the number of currently active member-capable Mach receive ports.
    #[inline]
    pub fn active_ports_count(&self) -> usize {
        self.state.read().ports.len()
    }

    /// Returns the cumulative count of `MIG 3203` `MPSET_OP_MOVE_MEMBER` operations.
    #[inline]
    pub fn member_moves_count(&self) -> u64 {
        self.state.read().member_moves
    }

    /// Returns the cumulative count of round-robin `MPSET_MUX_OP_DEQUEUE_RR` message dequeues.
    #[inline]
    pub fn rr_dequeues_count(&self) -> u64 {
        self.state.read().rr_dequeues
    }

    /// Returns the cumulative count of `MACH_RCV_SYNC_WAIT` Turnstile QoS boost arms.
    #[inline]
    pub fn sync_wait_boosts_count(&self) -> u64 {
        self.state.read().sync_wait_boosts
    }

    /// Returns the cumulative count of non-owner `Eperm` permission denials.
    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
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
