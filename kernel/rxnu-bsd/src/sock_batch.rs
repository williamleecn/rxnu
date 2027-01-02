#![forbid(unsafe_code)]

//! Stage M87 (`v16.2.0`) — Darwin `#480 recvmsg_x` / `#481 sendmsg_x` (`56`-byte LP64 `user64_msghdr_x`
//! Batched Vectorized Socket/Pipe I/O from `xnu/bsd/sys/socket_private.h`) & `#490 netagent_trigger`
//! (NECP Network Agent UUID Wake Registry) + `sysctl kern.sock_batch_summary` (`[1, 168]`).

#[path = "sock_batch_ext.rs"]
mod sock_batch_ext;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard};
use rxnu_net::{NetError, SOCK_DGRAM};

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::PipeBuffer;
use crate::proc::BsdProcess;
pub use crate::sock_batch_consts::*;
use crate::vfs::{pump_hw_network_io, VfsEntry, O_RDONLY, O_WRONLY};

type PacketQueueMap = BTreeMap<u64, VecDeque<Vec<u8>>>;
type AgentMap = BTreeMap<[u8; NETAGENT_UUID_LEN], NetAgentRecord>;

pub(super) struct SyncedMapWriteGuard<'a, M> {
    guard: IrqRwWriteGuard<'a, M>,
    counter: &'a AtomicUsize,
    len_fn: fn(&M) -> usize,
}

impl<M> Deref for SyncedMapWriteGuard<'_, M> {
    type Target = M;
    #[inline]
    fn deref(&self) -> &M {
        &self.guard
    }
}

impl<M> DerefMut for SyncedMapWriteGuard<'_, M> {
    #[inline]
    fn deref_mut(&mut self) -> &mut M {
        &mut self.guard
    }
}

impl<M> Drop for SyncedMapWriteGuard<'_, M> {
    #[inline]
    fn drop(&mut self) {
        self.counter
            .store((self.len_fn)(&self.guard), Ordering::Release);
    }
}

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

pub(crate) enum RecvEndpoint {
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
    packet_queues: IrqRwLock<PacketQueueMap>,
    active_queues: AtomicUsize,
    agents: IrqRwLock<AgentMap>,
    active_agents: AtomicUsize,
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
            packet_queues: IrqRwLock::new(BTreeMap::new()),
            active_queues: AtomicUsize::new(0),
            agents: IrqRwLock::new(BTreeMap::new()),
            active_agents: AtomicUsize::new(0),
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
    pub(super) fn write_packet_queues(&self) -> SyncedMapWriteGuard<'_, PacketQueueMap> {
        SyncedMapWriteGuard {
            guard: self.packet_queues.write(),
            counter: &self.active_queues,
            len_fn: BTreeMap::len,
        }
    }

    #[inline]
    pub(super) fn write_agents(&self) -> SyncedMapWriteGuard<'_, AgentMap> {
        SyncedMapWriteGuard {
            guard: self.agents.write(),
            counter: &self.active_agents,
            len_fn: BTreeMap::len,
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
        let mut g = self.write_agents();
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

    /// Returns the cumulative wake/trigger count recorded for `uuid` (0-lock when unpopulated).
    pub fn agent_trigger_count(&self, uuid: &[u8; NETAGENT_UUID_LEN]) -> u64 {
        if self.active_agents.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.agents.read().get(uuid).map_or(0, |r| r.triggers)
    }

    /// Clones a snapshot of the `NetAgentRecord` for `uuid`, if registered (0-lock when unpopulated).
    pub fn inspect_agent(&self, uuid: &[u8; NETAGENT_UUID_LEN]) -> Option<NetAgentRecord> {
        if self.active_agents.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.agents.read().get(uuid).cloned()
    }

    /// Returns the number of registered NECP Network Agent UUID records (0-lock).
    pub fn registered_agent_count(&self) -> usize {
        self.active_agents.load(Ordering::Acquire)
    }

    /// Returns the number of active packet queues currently buffered (0-lock).
    pub fn active_packet_queue_count(&self) -> usize {
        self.active_queues.load(Ordering::Acquire)
    }

    /// Removes any queued batch packets for socket `sid` (0-lock when no queues are active).
    pub fn cleanup_socket_queue(&self, sid: u32) {
        if self.active_queues.load(Ordering::Acquire) == 0 {
            return;
        }
        let key = Self::socket_endpoint_key(sid);
        if !self.packet_queues.read().contains_key(&key) {
            return;
        }
        self.write_packet_queues().remove(&key);
    }

    fn resolve_send_endpoint(proc: &BsdProcess, fd: i32) -> BsdResult<SendEndpoint> {
        let fg = proc.fds.read();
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
        let fg = proc.fds.read();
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
}

#[path = "sock_batch_ops_p65.rs"]
mod sock_batch_ops_p65;
