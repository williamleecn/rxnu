#![forbid(unsafe_code)]

//! Stage M87 (`v16.2.0`) — Darwin `#480 recvmsg_x`, `#481 sendmsg_x`, `#490 netagent_trigger`
//! Syscall Handlers & `sysctl kern.sock_batch_summary` (`[1, 168]`) Telemetry Formatter.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;
use rxnu_net::SOCK_DGRAM;

use super::{NetAgentRecord, SendEndpoint, SockBatchNetagentSubsystem};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::signal::SIGPIPE;
use crate::sock_batch_consts::*;
use crate::vfs::pump_hw_network_io;

impl SockBatchNetagentSubsystem {
    /// Handles Darwin `#481 sendmsg_x(int s, const struct msghdr_x *msgp, u_int cnt, int flags)`.
    pub fn handle_sys_sendmsg_x(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let msgp_va = frame.arg1_rsi;
        let cnt = frame.arg2_rdx as usize;
        let flags = frame.arg3_r10 as i32;

        if msgp_va == 0 || cnt == 0 || cnt > MAX_MSGHDR_X_BATCH {
            return Err(Errno::Einval);
        }
        if (flags & !MSG_DONTWAIT_DARWIN) != 0 {
            return Err(Errno::Einval);
        }

        let endpoint = Self::resolve_send_endpoint(proc, fd)?;
        let (packets, total_bytes) = Self::gather_batch_messages(proc, msgp_va, cnt)?;

        match endpoint {
            SendEndpoint::PipeWrite(pipe) => {
                if !pipe.has_open_readers() {
                    if crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                        .get_fd_nosigpipe(proc.pid, fd)
                        == 0
                    {
                        let _ = proc.signals.lock().post_signal(SIGPIPE);
                    }
                    return Err(Errno::Epipe);
                }
                let key = Self::pipe_endpoint_key(&pipe);
                let mut g = self.packet_queues.lock();
                let q = g.entry(key).or_default();
                for pkt in packets {
                    q.push_back(pkt);
                }
            }
            SendEndpoint::Socket(sid) => {
                let is_dgram = proc.vfs.net_stack.socket_type(sid) == Ok(SOCK_DGRAM);
                let peer_opt = if is_dgram {
                    proc.vfs.net_stack.connected_peer_socket_id(sid)
                } else {
                    None
                };
                let is_v6 = proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid);
                for pkt in packets {
                    if is_v6 {
                        proc.vfs
                            .net_stack
                            .sendto_v6(sid, &pkt, None)
                            .map_err(Errno::from_net_error)?;
                    } else {
                        proc.vfs
                            .net_stack
                            .sendto(sid, &pkt, None)
                            .map_err(Errno::from_net_error)?;
                    }
                    if let Some(peer_sid) = peer_opt {
                        self.packet_queues
                            .lock()
                            .entry(Self::socket_endpoint_key(peer_sid))
                            .or_default()
                            .push_back(pkt);
                    }
                }
                pump_hw_network_io();
            }
            SendEndpoint::Vsock(vid) => {
                for pkt in packets {
                    proc.vfs.vsock.send_stream(vid, &pkt)?;
                }
            }
        }

        self.send_x_calls.fetch_add(1, Ordering::Relaxed);
        self.tx_msgs.fetch_add(cnt as u64, Ordering::Relaxed);
        self.tx_bytes
            .fetch_add(total_bytes as u64, Ordering::Relaxed);
        Ok(cnt as i64)
    }

    /// Handles Darwin `#480 recvmsg_x(int s, struct msghdr_x *msgp, u_int cnt, int flags)`.
    pub fn handle_sys_recvmsg_x(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let msgp_va = frame.arg1_rsi;
        let cnt = frame.arg2_rdx as usize;
        let flags = frame.arg3_r10 as i32;

        if msgp_va == 0 || cnt == 0 || cnt > MAX_MSGHDR_X_BATCH {
            return Err(Errno::Einval);
        }
        if (flags & !MSG_DONTWAIT_DARWIN) != 0 {
            return Err(Errno::Einval);
        }

        let endpoint = Self::resolve_recv_endpoint(proc, fd)?;
        let mut slots = Self::prepare_recv_slots(proc, msgp_va, cnt)?;

        let mut received_count = 0usize;
        let mut total_rx_bytes = 0usize;

        for slot in &mut slots {
            let Some(pkt) = self.pop_next_endpoint_packet(proc, &endpoint, slot.total_cap)? else {
                break;
            };

            let mut src_off = 0usize;
            for iv in &slot.iovs {
                if src_off >= pkt.len() {
                    break;
                }
                if iv.len == 0 {
                    continue;
                }
                let take = (pkt.len() - src_off).min(iv.len);
                Self::write_user(proc, iv.base, &pkt[src_off..src_off + take])?;
                src_off += take;
            }

            let truncated = pkt.len() > slot.total_cap;
            slot.hdr.msg_datalen = src_off as u64;
            slot.hdr.msg_flags = if truncated {
                self.trunc_msgs.fetch_add(1, Ordering::Relaxed);
                MSG_TRUNC_DARWIN
            } else {
                0
            };

            received_count += 1;
            total_rx_bytes += src_off;

            // XNU `socket_private.h`: `recvmsg_x()` returns as soon as a datagram is truncated.
            if truncated {
                break;
            }
        }

        if received_count == 0 {
            return Err(Errno::Eagain);
        }

        let mut out_hdrs = Vec::with_capacity(received_count * MSGHDR_X_WIRE_LEN);
        for slot in slots.iter().take(received_count) {
            out_hdrs.extend_from_slice(&slot.hdr.encode());
        }
        Self::write_user(proc, msgp_va, &out_hdrs)?;

        self.recv_x_calls.fetch_add(1, Ordering::Relaxed);
        self.rx_msgs
            .fetch_add(received_count as u64, Ordering::Relaxed);
        self.rx_bytes
            .fetch_add(total_rx_bytes as u64, Ordering::Relaxed);
        Ok(received_count as i64)
    }

    /// Handles Darwin `#490 netagent_trigger(uuid_t agent_uuid, size_t agent_uuidlen)`.
    pub fn handle_sys_netagent_trigger(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let uuid_va = frame.arg0_rdi;
        let uuid_len = frame.arg1_rsi as usize;

        if uuid_va == 0 || uuid_len != NETAGENT_UUID_LEN {
            return Err(Errno::Einval);
        }

        let raw = Self::read_user(proc, uuid_va, NETAGENT_UUID_LEN)?;
        let mut uuid = [0u8; NETAGENT_UUID_LEN];
        uuid.copy_from_slice(&raw);
        if uuid == [0u8; NETAGENT_UUID_LEN] {
            return Err(Errno::Einval);
        }

        {
            let mut g = self.agents.write();
            if let Some(rec) = g.get_mut(&uuid) {
                rec.triggers = rec.triggers.saturating_add(1);
            } else {
                if g.len() >= MAX_NETAGENTS {
                    return Err(Errno::Enomem);
                }
                g.insert(
                    uuid,
                    NetAgentRecord {
                        uuid,
                        domain: String::from(DEFAULT_NETAGENT_DOMAIN),
                        triggers: 1,
                    },
                );
            }
        }

        self.netagent_triggers.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Formats `sysctl kern.sock_batch_summary` (`[1, 168]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "send_x_calls={} recv_x_calls={} tx_msgs={} rx_msgs={} tx_bytes={} rx_bytes={} trunc_msgs={} netagent_triggers={}",
            self.send_x_calls.load(Ordering::Relaxed),
            self.recv_x_calls.load(Ordering::Relaxed),
            self.tx_msgs.load(Ordering::Relaxed),
            self.rx_msgs.load(Ordering::Relaxed),
            self.tx_bytes.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
            self.trunc_msgs.load(Ordering::Relaxed),
            self.netagent_triggers.load(Ordering::Relaxed),
        )
    }
}
