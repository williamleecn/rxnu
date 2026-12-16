//! Stage M87 (`v16.2.0`) — Darwin `#480 recvmsg_x` / `#481 sendmsg_x` (`56`-byte LP64 `user64_msghdr_x`
//! Batched Vectorized Socket/Pipe I/O from `xnu/bsd/sys/socket_private.h`) & `#490 netagent_trigger`
//! (NECP Network Agent UUID Wake Registry) + `sysctl kern.sock_batch_summary` (`[1, 168]`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_net::{NetError, SOCK_DGRAM};

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::PipeBuffer;
use crate::proc::BsdProcess;
use crate::signal::SIGPIPE;
pub use crate::sock_batch_consts::*;
use crate::vfs::{pump_hw_network_io, VfsEntry, O_RDONLY, O_WRONLY};

type PacketQueueMap = BTreeMap<u64, VecDeque<Vec<u8>>>;

/// Registered NECP Network Agent UUID wake record tracked under `IrqRwLock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetAgentRecord {
    pub uuid: [u8; NETAGENT_UUID_LEN],
    pub domain: String,
    pub triggers: u64,
}

enum SendEndpoint {
    PipeWrite(Arc<PipeBuffer>),
    Socket(u32),
    Vsock(u32),
}

enum RecvEndpoint {
    PipeRead(Arc<PipeBuffer>),
    Socket(u32),
    Vsock(u32),
}

#[derive(Clone, Copy)]
struct UserIoSlice {
    base: u64,
    len: usize,
}

struct PreparedRecvSlot {
    hdr: User64MsghdrX,
    iovs: Vec<UserIoSlice>,
    total_cap: usize,
}

/// Kernel-wide Darwin `#480 recvmsg_x` / `#481 sendmsg_x` Batched Vectorized Socket/Pipe I/O
/// & `#490 netagent_trigger` NECP Network Agent UUID Wake Subsystem (`xnu/bsd/kern/uipc_syscalls.c`).
pub struct SockBatchNetagentSubsystem {
    packet_queues: IrqSpinLock<PacketQueueMap>,
    agents: IrqRwLock<BTreeMap<[u8; NETAGENT_UUID_LEN], NetAgentRecord>>,
    send_x_calls: AtomicU64,
    recv_x_calls: AtomicU64,
    tx_msgs: AtomicU64,
    rx_msgs: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    trunc_msgs: AtomicU64,
    netagent_triggers: AtomicU64,
}

impl Default for SockBatchNetagentSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl SockBatchNetagentSubsystem {
    pub const fn new() -> Self {
        Self {
            packet_queues: IrqSpinLock::new(BTreeMap::new()),
            agents: IrqRwLock::new(BTreeMap::new()),
            send_x_calls: AtomicU64::new(0),
            recv_x_calls: AtomicU64::new(0),
            tx_msgs: AtomicU64::new(0),
            rx_msgs: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            trunc_msgs: AtomicU64::new(0),
            netagent_triggers: AtomicU64::new(0),
        }
    }

    #[inline]
    fn pipe_endpoint_key(pipe: &Arc<PipeBuffer>) -> u64 {
        Arc::as_ptr(pipe) as usize as u64
    }

    #[inline]
    const fn socket_endpoint_key(sid: u32) -> u64 {
        ENDPOINT_TAG_SOCKET | (sid as u64)
    }

    #[inline]
    const fn vsock_endpoint_key(vid: u32) -> u64 {
        ENDPOINT_TAG_VSOCK | (vid as u64)
    }

    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }

    fn sanitize_domain(domain: &str) -> String {
        if domain.is_empty() {
            return String::from(DEFAULT_NETAGENT_DOMAIN);
        }
        let mut end = domain.len().min(MAX_NETAGENT_DOMAIN_LEN);
        while end > 0 && !domain.is_char_boundary(end) {
            end -= 1;
        }
        String::from(&domain[..end])
    }

    /// Pre-registers or updates a 16-byte NECP Network Agent UUID and domain label.
    pub fn register_netagent_uuid(&self, uuid: [u8; NETAGENT_UUID_LEN], domain: &str) {
        if uuid == [0u8; NETAGENT_UUID_LEN] {
            return;
        }
        let dom = Self::sanitize_domain(domain);
        let mut g = self.agents.write();
        if let Some(existing) = g.get_mut(&uuid) {
            existing.domain = dom;
        } else if g.len() < MAX_NETAGENTS {
            g.insert(
                uuid,
                NetAgentRecord {
                    uuid,
                    domain: dom,
                    triggers: 0,
                },
            );
        }
    }

    /// Returns the cumulative wake/trigger count recorded for `uuid`.
    pub fn agent_trigger_count(&self, uuid: &[u8; NETAGENT_UUID_LEN]) -> u64 {
        self.agents.read().get(uuid).map_or(0, |r| r.triggers)
    }

    /// Clones a snapshot of the `NetAgentRecord` for `uuid`, if registered.
    pub fn inspect_agent(&self, uuid: &[u8; NETAGENT_UUID_LEN]) -> Option<NetAgentRecord> {
        self.agents.read().get(uuid).cloned()
    }

    /// Returns the number of registered NECP Network Agent UUID records.
    pub fn registered_agent_count(&self) -> usize {
        self.agents.read().len()
    }

    fn resolve_send_endpoint(proc: &BsdProcess, fd: i32) -> BsdResult<SendEndpoint> {
        let fg = proc.fds.lock();
        fg.check_write_syscall_guard(fd, None)?;
        let ent = fg.clone_fd_entry(fd)?;
        if (ent.file.flags() & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &ent.file.entry {
            VfsEntry::PipeWrite(p) => Ok(SendEndpoint::PipeWrite(Arc::clone(p))),
            VfsEntry::Socket(sid) => Ok(SendEndpoint::Socket(*sid)),
            VfsEntry::Vsock(vid) => Ok(SendEndpoint::Vsock(*vid)),
            VfsEntry::PipeRead(_) => Err(Errno::Ebadf),
            _ => Err(Errno::Enotsock),
        }
    }

    fn resolve_recv_endpoint(proc: &BsdProcess, fd: i32) -> BsdResult<RecvEndpoint> {
        let fg = proc.fds.lock();
        let ent = fg.clone_fd_entry(fd)?;
        if (ent.file.flags() & 0x3) == O_WRONLY {
            return Err(Errno::Ebadf);
        }
        match &ent.file.entry {
            VfsEntry::PipeRead(p) => Ok(RecvEndpoint::PipeRead(Arc::clone(p))),
            VfsEntry::Socket(sid) => Ok(RecvEndpoint::Socket(*sid)),
            VfsEntry::Vsock(vid) => Ok(RecvEndpoint::Vsock(*vid)),
            VfsEntry::PipeWrite(_) => Err(Errno::Ebadf),
            _ => Err(Errno::Enotsock),
        }
    }

    fn gather_batch_messages(
        proc: &BsdProcess,
        msgp_va: u64,
        cnt: usize,
    ) -> BsdResult<(Vec<Vec<u8>>, usize)> {
        let raw_hdrs = Self::read_user(proc, msgp_va, cnt * MSGHDR_X_WIRE_LEN)?;
        let mut packets = Vec::with_capacity(cnt);
        let mut total_bytes = 0usize;

        for chunk in raw_hdrs.chunks_exact(MSGHDR_X_WIRE_LEN) {
            let hdr = User64MsghdrX::decode(chunk).ok_or(Errno::Einval)?;
            if !hdr.has_valid_sendmsg_x_zero_fields() {
                return Err(Errno::Einval);
            }
            if hdr.msg_iov == 0
                || hdr.msg_iovlen <= 0
                || (hdr.msg_iovlen as usize) > MAX_IOVEC_PER_MSG
            {
                return Err(Errno::Einval);
            }
            let iov_cnt = hdr.msg_iovlen as usize;
            let raw_iov = Self::read_user(proc, hdr.msg_iov, iov_cnt * IOVEC_LP64_WIRE_LEN)?;
            let mut slices = Vec::with_capacity(iov_cnt);
            let mut msg_len = 0usize;

            for iov_ch in raw_iov.chunks_exact(IOVEC_LP64_WIRE_LEN) {
                let iov = IoVecLp64Wire::decode(iov_ch).ok_or(Errno::Einval)?;
                let seg_len = usize::try_from(iov.iov_len).map_err(|_| Errno::Emsgsize)?;
                total_bytes = total_bytes
                    .checked_add(seg_len)
                    .ok_or(Errno::Emsgsize)?;
                if total_bytes > MAX_SENDMSG_X_HWM_BYTES {
                    return Err(Errno::Emsgsize);
                }
                if seg_len > 0 && iov.iov_base == 0 {
                    return Err(Errno::Efault);
                }
                msg_len += seg_len;
                slices.push(UserIoSlice {
                    base: iov.iov_base,
                    len: seg_len,
                });
            }

            let mut pkt = Vec::with_capacity(msg_len);
            for sl in slices {
                if sl.len > 0 {
                    let seg = Self::read_user(proc, sl.base, sl.len)?;
                    pkt.extend_from_slice(&seg);
                }
            }
            packets.push(pkt);
        }

        Ok((packets, total_bytes))
    }

    fn prepare_recv_slots(
        proc: &BsdProcess,
        msgp_va: u64,
        cnt: usize,
    ) -> BsdResult<Vec<PreparedRecvSlot>> {
        let raw_hdrs = Self::read_user(proc, msgp_va, cnt * MSGHDR_X_WIRE_LEN)?;
        let mut slots = Vec::with_capacity(cnt);

        for chunk in raw_hdrs.chunks_exact(MSGHDR_X_WIRE_LEN) {
            let hdr = User64MsghdrX::decode(chunk).ok_or(Errno::Einval)?;
            if hdr.msg_iov == 0
                || hdr.msg_iovlen <= 0
                || (hdr.msg_iovlen as usize) > MAX_IOVEC_PER_MSG
            {
                return Err(Errno::Einval);
            }
            let iov_cnt = hdr.msg_iovlen as usize;
            let raw_iov = Self::read_user(proc, hdr.msg_iov, iov_cnt * IOVEC_LP64_WIRE_LEN)?;
            let mut iovs = Vec::with_capacity(iov_cnt);
            let mut total_cap = 0usize;

            for iov_ch in raw_iov.chunks_exact(IOVEC_LP64_WIRE_LEN) {
                let iov = IoVecLp64Wire::decode(iov_ch).ok_or(Errno::Einval)?;
                let seg_len = usize::try_from(iov.iov_len).unwrap_or(MAX_SENDMSG_X_HWM_BYTES);
                if seg_len > 0 && iov.iov_base == 0 {
                    return Err(Errno::Efault);
                }
                total_cap = total_cap.saturating_add(seg_len);
                iovs.push(UserIoSlice {
                    base: iov.iov_base,
                    len: seg_len,
                });
            }

            slots.push(PreparedRecvSlot {
                hdr,
                iovs,
                total_cap,
            });
        }

        Ok(slots)
    }

    fn pop_queued_packet(&self, key: u64) -> Option<Vec<u8>> {
        let mut g = self.packet_queues.lock();
        let pkt = g.get_mut(&key).and_then(VecDeque::pop_front);
        if g.get(&key).is_some_and(VecDeque::is_empty) {
            g.remove(&key);
        }
        pkt
    }

    fn pop_next_endpoint_packet(
        &self,
        proc: &BsdProcess,
        endpoint: &RecvEndpoint,
        cap_hint: usize,
    ) -> BsdResult<Option<Vec<u8>>> {
        match endpoint {
            RecvEndpoint::PipeRead(pipe) => {
                let key = Self::pipe_endpoint_key(pipe);
                if let Some(pkt) = self.pop_queued_packet(key) {
                    return Ok(Some(pkt));
                }
                if pipe.readable_bytes() > 0 {
                    let want = cap_hint.clamp(1, MAX_SENDMSG_X_HWM_BYTES);
                    let mut buf = vec![0u8; want];
                    match pipe.read(&mut buf) {
                        Ok(0) | Err(Errno::Eagain) => return Ok(None),
                        Ok(n) => {
                            buf.truncate(n);
                            return Ok(Some(buf));
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(None)
            }
            RecvEndpoint::Socket(sid) => {
                pump_hw_network_io();
                let key = Self::socket_endpoint_key(*sid);
                let is_v6 = proc.vfs.net_stack.is_ipv6_or_icmp6_socket(*sid);
                if let Some(pkt) = self.pop_queued_packet(key) {
                    let mut drain = vec![0u8; pkt.len().max(1)];
                    if is_v6 {
                        let _ = proc.vfs.net_stack.recvfrom_v6(*sid, &mut drain);
                    } else {
                        let _ = proc.vfs.net_stack.recvfrom(*sid, &mut drain);
                    }
                    return Ok(Some(pkt));
                }
                let is_dgram = proc.vfs.net_stack.socket_type(*sid) == Ok(SOCK_DGRAM);
                let scratch_len = if is_dgram {
                    MAX_SOCKET_DGRAM_SCRATCH_BYTES
                } else {
                    cap_hint.clamp(1, MAX_SOCKET_DGRAM_SCRATCH_BYTES)
                };
                let mut scratch = vec![0u8; scratch_len];
                let res = if is_v6 {
                    proc.vfs
                        .net_stack
                        .recvfrom_v6(*sid, &mut scratch)
                        .map(|(n, _)| n)
                } else {
                    proc.vfs
                        .net_stack
                        .recvfrom(*sid, &mut scratch)
                        .map(|(n, _)| n)
                };
                match res {
                    Ok(0) | Err(NetError::WouldBlock) => Ok(None),
                    Ok(n) => {
                        scratch.truncate(n);
                        Ok(Some(scratch))
                    }
                    Err(e) => Err(Errno::from_net_error(e)),
                }
            }
            RecvEndpoint::Vsock(vid) => {
                let key = Self::vsock_endpoint_key(*vid);
                if let Some(pkt) = self.pop_queued_packet(key) {
                    let mut drain = vec![0u8; pkt.len().max(1)];
                    let _ = proc.vfs.vsock.recv_stream(*vid, &mut drain);
                    return Ok(Some(pkt));
                }
                let mut scratch = vec![0u8; cap_hint.clamp(1, MAX_SOCKET_DGRAM_SCRATCH_BYTES)];
                match proc.vfs.vsock.recv_stream(*vid, &mut scratch) {
                    Ok(0) | Err(Errno::Eagain) => Ok(None),
                    Ok(n) => {
                        scratch.truncate(n);
                        Ok(Some(scratch))
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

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
