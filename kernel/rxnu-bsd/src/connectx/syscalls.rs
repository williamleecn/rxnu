#![forbid(unsafe_code)]

//! `#447 connectx`, `#448 disconnectx`, `#449 peeloff` syscall entry points & association telemetry.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;
use rxnu_net::{TcpState, SOCK_DGRAM};

use super::{connectx_shard_index, ConnectxAssocRecord, ConnectxSocketTarget, ConnectxSubsystem};
use crate::connectx_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::pump_hw_network_io;

impl ConnectxSubsystem {
    /// `#447 connectx(int socket, const sa_endpoints_t *endpoints, sae_associd_t associd,
    /// unsigned int flags, const struct iovec *iov, unsigned int iovcnt, size_t *len, sae_connid_t *connid)`
    pub fn handle_sys_connectx(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let endpoints_va = frame.arg1_rsi;
        let associd_in = frame.arg2_rdx as u32;
        let flags = frame.arg3_r10 as u32;
        let iov_va = frame.arg4_r8;
        let iovcnt = frame.arg5_r9 as usize;

        let is_native = proc.task.vm.lock().uses_hardware_pmap();
        let (len_out_va, connid_out_va) = if frame.user_rsp != 0 {
            if frame.user_rsp < CONNECTX_MIN_USER_STACK_VA {
                if is_native { return Err(Errno::Efault); }
                (0, 0)
            } else if let Some(stack_va) = frame.user_rsp.checked_add(CONNECTX_STACK_ARGS_RSP_OFFSET) {
                match proc.task.vm.lock().read_user_bytes(stack_va, CONNECTX_STACK_ARGS_WIRE_BYTES) {
                    Ok(sb) => (
                        u64::from_le_bytes([sb[0], sb[1], sb[2], sb[3], sb[4], sb[5], sb[6], sb[7]]),
                        u64::from_le_bytes([sb[8], sb[9], sb[10], sb[11], sb[12], sb[13], sb[14], sb[15]]),
                    ),
                    Err(_) if is_native => return Err(Errno::Efault),
                    Err(_) => (0, 0),
                }
            } else if is_native {
                return Err(Errno::Efault);
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };

        self.handle_connectx_ex(
            proc,
            fd,
            endpoints_va,
            associd_in,
            flags,
            iov_va,
            iovcnt,
            len_out_va,
            connid_out_va,
        )
    }

    /// Direct 8-argument `connectx` entry point used by both `handle_sys_connectx` and host tests.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_connectx_ex(
        &self,
        proc: &Arc<BsdProcess>,
        fd: i32,
        endpoints_va: u64,
        associd_in: u32,
        flags: u32,
        iov_va: u64,
        iovcnt: usize,
        len_out_va: u64,
        connid_out_va: u64,
    ) -> BsdResult<i64> {
        if (flags & !CONNECTX_VALID_FLAGS_MASK) != 0
            || endpoints_va == 0
            || (iovcnt > 0 && iov_va == 0)
            || iovcnt > MAX_CONNECTX_IOVCNT
            || associd_in == SAE_ASSOCID_ALL
        {
            return Err(Errno::Einval);
        }

        let (target, is_nb) = Self::resolve_socket_target(proc, fd)?;

        let ep_raw = Self::read_user(proc, endpoints_va, SA_ENDPOINTS_WIRE_BYTES)?;
        let ep = SaEndpoints64::decode_le(&ep_raw).ok_or(Errno::Einval)?;
        let dst_len = ep.sae_dstaddrlen as usize;
        if ep.sae_dstaddr == 0
            || !(CONNECTX_MIN_SOCKADDR_LEN..=CONNECTX_MAX_SOCKADDR_LEN).contains(&dst_len)
        {
            return Err(Errno::Einval);
        }
        if ep.sae_srcaddr != 0 {
            let src_len = ep.sae_srcaddrlen as usize;
            if !(CONNECTX_MIN_SOCKADDR_LEN..=CONNECTX_MAX_SOCKADDR_LEN).contains(&src_len) {
                return Err(Errno::Einval);
            }
        }

        let dst_raw = Self::read_user(proc, ep.sae_dstaddr, dst_len)?;
        let payload = Self::gather_tfo_iovecs(proc, iov_va, iovcnt)?;
        let necp_checked = Self::evaluate_necp_for_connectx(proc, target, ep.sae_srcif, &dst_raw)?;

        if ep.sae_srcaddr != 0 && (ep.sae_srcaddrlen as usize) >= CONNECTX_MIN_SOCKADDR_LEN {
            let src_raw = Self::read_user(proc, ep.sae_srcaddr, ep.sae_srcaddrlen as usize)?;
            Self::bind_optional_source(proc, target, &src_raw)?;
        }

        Self::connect_destination(proc, target, is_nb, &dst_raw)?;
        if ep.sae_srcif != 0 {
            self.necp_scoped_conns.fetch_add(1, Ordering::Relaxed);
        }

        let bytes_sent = Self::send_first_flight_payload(proc, target, &payload)?;
        if !payload.is_empty() && bytes_sent > 0 {
            self.tfo_zero_rtt_conns.fetch_add(1, Ordering::Relaxed);
            self.tfo_payload_bytes
                .fetch_add(bytes_sent as u64, Ordering::Relaxed);
        }

        let assoc_id = if associd_in != SAE_ASSOCID_ANY {
            associd_in
        } else {
            Self::alloc_nonzero_u32(&self.next_assoc_id)
        };
        let conn_id = Self::alloc_nonzero_u32(&self.next_conn_id);

        if len_out_va != 0 {
            Self::write_user(proc, len_out_va, &(bytes_sent as u64).to_le_bytes())?;
        }
        if connid_out_va != 0 {
            Self::write_user(proc, connid_out_va, &conn_id.to_le_bytes())?;
        }

        let rec = ConnectxAssocRecord {
            pid: proc.pid,
            fd,
            target,
            assoc_id,
            conn_id,
            src_if: ep.sae_srcif,
            flags,
            tfo_bytes: bytes_sent,
            necp_checked,
            connected: true,
        };
        {
            let shard_idx = connectx_shard_index(target);
            let prev = self.assocs[shard_idx].0.write().insert(target, rec);
            match prev {
                None => {
                    self.total_entries.fetch_add(1, Ordering::Release);
                    self.active_assocs.fetch_add(1, Ordering::Release);
                }
                Some(old) if !old.connected => {
                    self.active_assocs.fetch_add(1, Ordering::Release);
                }
                Some(_) => {}
            }
        }
        self.connectx_calls.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    fn is_transport_actively_connected(proc: &BsdProcess, target: ConnectxSocketTarget) -> bool {
        match target {
            ConnectxSocketTarget::Vsock(vid) => proc.vfs.vsock.getpeername(vid).is_ok(),
            ConnectxSocketTarget::NetSocket(sid) => proc
                .vfs
                .net_stack
                .inspect_socket(sid)
                .map(|snap| {
                    snap.tcp_state == TcpState::Established
                        || (snap.sock_type == SOCK_DGRAM && snap.remote_port != 0)
                })
                .unwrap_or(false),
        }
    }

    /// `#448 disconnectx(int s, sae_associd_t aid, sae_connid_t cid)`
    pub fn handle_sys_disconnectx(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let aid = frame.arg1_rsi as u32;
        let cid = frame.arg2_rdx as u32;

        let (target, _) = Self::resolve_socket_target(proc, fd)?;

        let fast_empty = self.total_entries.load(Ordering::Acquire) == 0;
        if fast_empty {
            if cid != SAE_CONNID_ANY && cid != SAE_CONNID_ALL {
                return Err(Errno::Einval);
            }
            if aid != SAE_ASSOCID_ANY && aid != SAE_ASSOCID_ALL {
                return Err(Errno::Einval);
            }
            if !Self::is_transport_actively_connected(proc, target) {
                return Err(Errno::Enotconn);
            }
        }

        {
            let shard_idx = connectx_shard_index(target);
            let mut guard = self.assocs[shard_idx].0.write();
            if let Some(rec) = guard.get_mut(&target) {
                if !rec.connected {
                    return Err(Errno::Enotconn);
                }
                if cid != SAE_CONNID_ANY && cid != SAE_CONNID_ALL && cid != rec.conn_id {
                    return Err(Errno::Einval);
                }
                if aid != SAE_ASSOCID_ANY && aid != SAE_ASSOCID_ALL && aid != rec.assoc_id {
                    return Err(Errno::Einval);
                }
                rec.connected = false;
                self.active_assocs.fetch_sub(1, Ordering::Release);
            } else {
                if cid != SAE_CONNID_ANY && cid != SAE_CONNID_ALL {
                    return Err(Errno::Einval);
                }
                if aid != SAE_ASSOCID_ANY && aid != SAE_ASSOCID_ALL {
                    return Err(Errno::Einval);
                }
                if !Self::is_transport_actively_connected(proc, target) {
                    return Err(Errno::Enotconn);
                }
                guard.insert(
                    target,
                    ConnectxAssocRecord {
                        pid: proc.pid,
                        fd,
                        target,
                        assoc_id: SAE_ASSOCID_ANY,
                        conn_id: SAE_CONNID_ANY,
                        src_if: 0,
                        flags: 0,
                        tfo_bytes: 0,
                        necp_checked: false,
                        connected: false,
                    },
                );
                self.total_entries.fetch_add(1, Ordering::Release);
            }
        }

        match target {
            ConnectxSocketTarget::NetSocket(sid) => {
                proc.vfs
                    .net_stack
                    .shutdown_or_close(sid, false)
                    .map_err(Errno::from_net_error)?;
                pump_hw_network_io();
            }
            ConnectxSocketTarget::Vsock(vid) => {
                proc.vfs.vsock.shutdown(vid, CONNECTX_SHUT_RDWR)?;
            }
        }

        self.disconnectx_calls.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// `#449 peeloff(int s, sae_associd_t aid)`
    pub fn handle_sys_peeloff(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let aid = frame.arg1_rsi as u32;

        let (target, _) = Self::resolve_socket_target(proc, fd)?;
        if aid == SAE_ASSOCID_ANY || aid == SAE_ASSOCID_ALL {
            return Err(Errno::Einval);
        }
        if self.active_assocs.load(Ordering::Acquire) == 0 {
            return Err(Errno::Enoent);
        }

        {
            let shard_idx = connectx_shard_index(target);
            let shard = &self.assocs[shard_idx].0;
            let guard = if let Some(g) = shard.try_read() {
                g
            } else {
                shard.read()
            };
            let Some(rec) = guard.get(&target).copied() else {
                return Err(Errno::Enoent);
            };
            if !rec.connected || rec.pid != proc.pid || rec.assoc_id != aid {
                return Err(Errno::Enoent);
            }
        }

        let new_fd = proc.fds.lock().dup(fd)?;
        self.peeloff_calls.fetch_add(1, Ordering::Relaxed);
        Ok(new_fd as i64)
    }

    pub fn lookup_socket_assoc(&self, target: ConnectxSocketTarget) -> Option<ConnectxAssocRecord> {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        let shard_idx = connectx_shard_index(target);
        let shard = &self.assocs[shard_idx].0;
        let guard = if let Some(g) = shard.try_read() {
            g
        } else {
            shard.read()
        };
        guard.get(&target).copied()
    }

    pub fn active_assoc_count(&self) -> usize {
        self.active_assocs.load(Ordering::Acquire)
    }

    pub fn cleanup_for_pid(&self, pid: u32) {
        if self.total_entries.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut removed_total = 0usize;
        let mut removed_active = 0usize;
        for shard in &self.assocs {
            let mut guard = shard.0.write();
            if guard.is_empty() {
                continue;
            }
            guard.retain(|_, rec| {
                if rec.pid == pid {
                    removed_total += 1;
                    if rec.connected {
                        removed_active += 1;
                    }
                    false
                } else {
                    true
                }
            });
        }
        if removed_total > 0 {
            self.total_entries.fetch_sub(removed_total, Ordering::Release);
        }
        if removed_active > 0 {
            self.active_assocs
                .fetch_sub(removed_active, Ordering::Release);
        }
    }

    #[inline]
    pub fn connectx_calls(&self) -> u64 {
        self.connectx_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn tfo_zero_rtt_conns(&self) -> u64 {
        self.tfo_zero_rtt_conns.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn tfo_payload_bytes(&self) -> u64 {
        self.tfo_payload_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn disconnectx_calls(&self) -> u64 {
        self.disconnectx_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn peeloff_calls(&self) -> u64 {
        self.peeloff_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn necp_scoped_conns(&self) -> u64 {
        self.necp_scoped_conns.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.connectx_summary` (`[1, 159]`).
    pub fn telemetry_summary(&self) -> String {
        let active_assocs = self.active_assoc_count();
        format!(
            "active_assocs={} connectx_ops={} tfo_conns={} tfo_bytes={} disconnectx_ops={} peeloff_ops={} scoped_if_conns={}",
            active_assocs,
            self.connectx_calls.load(Ordering::Relaxed),
            self.tfo_zero_rtt_conns.load(Ordering::Relaxed),
            self.tfo_payload_bytes.load(Ordering::Relaxed),
            self.disconnectx_calls.load(Ordering::Relaxed),
            self.peeloff_calls.load(Ordering::Relaxed),
            self.necp_scoped_conns.load(Ordering::Relaxed),
        )
    }
}
