//! Stage M78 (`v14.3.0`) — Darwin `#447 connectx` / `#448 disconnectx` / `#449 peeloff`
//! (`xnu/bsd/sys/socket.h` `sa_endpoints_t`, Multi-Endpoint & Zero-RTT TCP Fast Open First-Flight
//! Payload Engine) + NECP Interface-Scoped Route Integration & `IrqRwLock` Association Table.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_net::{SockAddrIn, SockAddrIn6, TcpState, SOCK_DGRAM};

pub use crate::connectx_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::necp_consts::{
    NECP_IFINDEX_EN0, NECP_IFINDEX_EN1, NECP_IFINDEX_LO0, NECP_IPPROTO_TCP, NECP_IPPROTO_UDP,
    NECP_KERNEL_POLICY_RESULT_DROP,
};
use crate::proc::BsdProcess;
use crate::vfs::{pump_hw_network_io, resolve_cwd_path};

/// Underlying kernel socket backing a `connectx` / `disconnectx` / `peeloff` descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectxSocketTarget {
    NetSocket(u32),
    Vsock(u32),
}

/// Per-socket association record tracked by `ConnectxSubsystem` under `IrqRwLock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectxAssocRecord {
    pub pid: u32,
    pub fd: i32,
    pub target: ConnectxSocketTarget,
    pub assoc_id: SaeAssocId,
    pub conn_id: SaeConnId,
    pub src_if: u32,
    pub flags: u32,
    pub tfo_bytes: usize,
    pub necp_checked: bool,
    pub connected: bool,
}

/// Darwin Multi-Endpoint & Zero-RTT TCP Fast Open (`#447 connectx`, `#448 disconnectx`, `#449 peeloff`)
/// engine (`xnu/bsd/kern/uipc_syscalls.c`).
pub struct ConnectxSubsystem {
    assocs: IrqRwLock<BTreeMap<ConnectxSocketTarget, ConnectxAssocRecord>>,
    next_conn_id: AtomicU32,
    next_assoc_id: AtomicU32,
    connectx_calls: AtomicU64,
    tfo_zero_rtt_conns: AtomicU64,
    tfo_payload_bytes: AtomicU64,
    disconnectx_calls: AtomicU64,
    peeloff_calls: AtomicU64,
    necp_scoped_conns: AtomicU64,
}

impl Default for ConnectxSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectxSubsystem {
    pub const fn new() -> Self {
        Self {
            assocs: IrqRwLock::new(BTreeMap::new()),
            next_conn_id: AtomicU32::new(1),
            next_assoc_id: AtomicU32::new(1),
            connectx_calls: AtomicU64::new(0),
            tfo_zero_rtt_conns: AtomicU64::new(0),
            tfo_payload_bytes: AtomicU64::new(0),
            disconnectx_calls: AtomicU64::new(0),
            peeloff_calls: AtomicU64::new(0),
            necp_scoped_conns: AtomicU64::new(0),
        }
    }

    #[inline]
    fn alloc_nonzero_u32(counter: &AtomicU32) -> u32 {
        loop {
            let id = counter.fetch_add(1, Ordering::Relaxed);
            if id != 0 && id != u32::MAX {
                return id;
            }
        }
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

    pub(crate) fn read_getsockopt_cap(
        proc: &BsdProcess,
        optlen_va: u64,
        default_cap: usize,
    ) -> BsdResult<usize> {
        if optlen_va == 0 {
            return Ok(default_cap);
        }
        let lb = proc
            .task
            .vm
            .lock()
            .read_user_bytes(optlen_va, 4)
            .map_err(Errno::from_kern_return)?;
        let raw_len = i32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]);
        if raw_len < 0 {
            return Err(Errno::Einval);
        }
        Ok(raw_len as usize)
    }

    pub(crate) fn write_clamped_sockopt(
        proc: &BsdProcess,
        optval_va: u64,
        optlen_va: u64,
        payload: &[u8],
    ) -> BsdResult<()> {
        if optval_va == 0 {
            return Ok(());
        }
        if optlen_va == 0 {
            return Err(Errno::Efault);
        }
        let cap = Self::read_getsockopt_cap(proc, optlen_va, payload.len())?;
        let write_len = cap.min(payload.len());
        let mut vm = proc.task.vm.lock();
        if optval_va != 0 && write_len > 0 {
            vm.write_user_bytes(optval_va, &payload[..write_len])
                .map_err(Errno::from_kern_return)?;
        }
        if optlen_va != 0 {
            vm.write_user_bytes(optlen_va, &(write_len as u32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        Ok(())
    }

    /// Writes `wire` into `(addr_va, len_va)`, strictly clamping the copied bytes to caller `*len_va`
    /// while updating `*len_va` to the full `wire.len()` per BSD/Darwin `getsockname`/`accept` semantics.
    pub(crate) fn write_clamped_sockaddr(
        proc: &BsdProcess,
        addr_va: u64,
        len_va: u64,
        wire: &[u8],
    ) -> BsdResult<()> {
        let mut vm = proc.task.vm.lock();
        let cap = if len_va != 0 {
            let lb = vm
                .read_user_bytes(len_va, 4)
                .map_err(Errno::from_kern_return)?;
            let raw_len = i32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]);
            if raw_len < 0 {
                return Err(Errno::Einval);
            }
            raw_len as usize
        } else {
            wire.len()
        };
        if addr_va != 0 && cap > 0 && !wire.is_empty() {
            let copy_n = cap.min(wire.len());
            vm.write_user_bytes(addr_va, &wire[..copy_n])
                .map_err(Errno::from_kern_return)?;
        }
        if len_va != 0 {
            vm.write_user_bytes(len_va, &(wire.len() as u32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        Ok(())
    }

    #[inline]
    fn extract_bsd_family(raw: &[u8]) -> u8 {
        if raw.len() >= 2 && raw[1] != 0 {
            raw[1]
        } else if !raw.is_empty() {
            raw[0]
        } else {
            0
        }
    }

    #[inline]
    fn ifname_for_index(ifindex: u32) -> Option<&'static str> {
        match ifindex {
            NECP_IFINDEX_LO0 => Some("lo0"),
            NECP_IFINDEX_EN0 => Some("en0"),
            NECP_IFINDEX_EN1 => Some("en1"),
            _ => None,
        }
    }

    fn resolve_socket_target(proc: &BsdProcess, fd: i32) -> BsdResult<(ConnectxSocketTarget, bool)> {
        let fg = proc.fds.lock();
        if let Some(vid) = fg.get_vsock_id(fd) {
            return Ok((ConnectxSocketTarget::Vsock(vid), fg.is_fd_nonblocking(fd)));
        }
        let sid = fg.get_socket_id(fd)?;
        Ok((ConnectxSocketTarget::NetSocket(sid), fg.is_fd_nonblocking(fd)))
    }

    fn gather_tfo_iovecs(proc: &BsdProcess, iov_va: u64, iovcnt: usize) -> BsdResult<Vec<u8>> {
        if iovcnt == 0 {
            return Ok(Vec::new());
        }
        let raw_iov = Self::read_user(proc, iov_va, iovcnt * IOVEC64_WIRE_BYTES)?;
        let mut payload = Vec::new();
        for ch in raw_iov.chunks_exact(IOVEC64_WIRE_BYTES) {
            let base_va = u64::from_le_bytes([
                ch[IOV64_OFF_BASE],
                ch[IOV64_OFF_BASE + 1],
                ch[IOV64_OFF_BASE + 2],
                ch[IOV64_OFF_BASE + 3],
                ch[IOV64_OFF_BASE + 4],
                ch[IOV64_OFF_BASE + 5],
                ch[IOV64_OFF_BASE + 6],
                ch[IOV64_OFF_BASE + 7],
            ]);
            let seg_len = u64::from_le_bytes([
                ch[IOV64_OFF_LEN],
                ch[IOV64_OFF_LEN + 1],
                ch[IOV64_OFF_LEN + 2],
                ch[IOV64_OFF_LEN + 3],
                ch[IOV64_OFF_LEN + 4],
                ch[IOV64_OFF_LEN + 5],
                ch[IOV64_OFF_LEN + 6],
                ch[IOV64_OFF_LEN + 7],
            ]);
            if seg_len == 0 {
                continue;
            }
            if base_va == 0 {
                return Err(Errno::Efault);
            }
            let rem = MAX_CONNECTX_TFO_BYTES.saturating_sub(payload.len());
            if rem == 0 {
                break;
            }
            let take = (seg_len as usize).min(rem);
            let seg = Self::read_user(proc, base_va, take)?;
            payload.extend_from_slice(&seg);
        }
        Ok(payload)
    }

    fn bind_optional_source(
        proc: &BsdProcess,
        target: ConnectxSocketTarget,
        src_raw: &[u8],
    ) -> BsdResult<()> {
        match target {
            ConnectxSocketTarget::Vsock(vid) => proc.vfs.vsock.bind(vid, src_raw),
            ConnectxSocketTarget::NetSocket(sid) => {
                let fam = Self::extract_bsd_family(src_raw);
                if fam == CONNECTX_AF_UNIX {
                    let path_slice = &src_raw[2..];
                    let end = path_slice
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(path_slice.len());
                    if let Ok(sun_p) = core::str::from_utf8(&path_slice[..end]) {
                        if !sun_p.is_empty() {
                            let cwd = proc.cwd.lock().clone();
                            if let Ok(abs_p) = resolve_cwd_path(&cwd, sun_p) {
                                let _ = proc.vfs.insert_file_with_mode(
                                    &abs_p,
                                    CONNECTX_UNIX_SOCKET_MODE,
                                    vec![],
                                );
                                proc.vfs.net_stack.set_unix_socket_path(sid, &abs_p);
                            }
                        }
                    }
                    let sa = SockAddrIn {
                        ip: [127, 0, 0, 1],
                        port: 0,
                    };
                    proc.vfs
                        .net_stack
                        .bind(sid, sa)
                        .map_err(Errno::from_net_error)
                } else if fam == CONNECTX_AF_INET6 {
                    if src_raw.len() < SockAddrIn6::SIZE {
                        return Err(Errno::Einval);
                    }
                    let sa6 = SockAddrIn6::decode_darwin(&src_raw[..SockAddrIn6::SIZE])
                        .map_err(Errno::from_net_error)?;
                    proc.vfs
                        .net_stack
                        .bind_v6(sid, sa6)
                        .map_err(Errno::from_net_error)
                } else if fam == CONNECTX_AF_INET {
                    if src_raw.len() < SockAddrIn::SIZE {
                        return Err(Errno::Einval);
                    }
                    let sa = SockAddrIn::decode_darwin(&src_raw[..SockAddrIn::SIZE])
                        .map_err(Errno::from_net_error)?;
                    proc.vfs
                        .net_stack
                        .bind(sid, sa)
                        .map_err(Errno::from_net_error)
                } else {
                    Err(Errno::Eafnosupport)
                }
            }
        }
    }

    /// Resolves a `sockaddr_un` (`AF_UNIX = 1`) destination buffer to `(peer_sid, loopback_addr, abs_path)`.
    pub(crate) fn resolve_unix_target(
        proc: &BsdProcess,
        dst_raw: &[u8],
    ) -> BsdResult<(u32, SockAddrIn, String)> {
        if dst_raw.len() < 3 {
            return Err(Errno::Einval);
        }
        let path_slice = &dst_raw[2..];
        let end = path_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_slice.len());
        let sun_p = core::str::from_utf8(&path_slice[..end]).map_err(|_| Errno::Einval)?;
        if sun_p.is_empty() {
            return Err(Errno::Einval);
        }
        let cwd = proc.cwd.lock().clone();
        let abs_p = resolve_cwd_path(&cwd, sun_p)?;
        let Some((peer_sid, port)) = proc.vfs.net_stack.resolve_unix_socket_by_path(&abs_p) else {
            return if proc.vfs.lookup_ex(&abs_p, true).is_ok() {
                Err(Errno::Econnrefused)
            } else {
                Err(Errno::Enoent)
            };
        };
        Ok((
            peer_sid,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port,
            },
            abs_p,
        ))
    }

    /// Connects `sid` to an `AF_UNIX` (`sun_family = 1`) filesystem socket endpoint.
    pub(crate) fn connect_unix_destination(
        proc: &BsdProcess,
        sid: u32,
        dst_raw: &[u8],
    ) -> BsdResult<()> {
        let (_, dst_sa, abs_p) = Self::resolve_unix_target(proc, dst_raw)?;
        proc.vfs.net_stack.set_unix_socket_path(sid, &abs_p);
        proc.vfs
            .net_stack
            .connect(sid, dst_sa)
            .map_err(Errno::from_net_error)
    }

    fn evaluate_necp_for_connectx(
        proc: &BsdProcess,
        target: ConnectxSocketTarget,
        src_if: u32,
        dst_raw: &[u8],
    ) -> BsdResult<bool> {
        let proto = match target {
            ConnectxSocketTarget::NetSocket(sid) => {
                if proc.vfs.net_stack.socket_type(sid) == Ok(SOCK_DGRAM) {
                    NECP_IPPROTO_UDP
                } else {
                    NECP_IPPROTO_TCP
                }
            }
            ConnectxSocketTarget::Vsock(_) => 0,
        };
        let dst_ipv4 = if Self::extract_bsd_family(dst_raw) == CONNECTX_AF_INET
            && dst_raw.len() >= SockAddrIn::SIZE
        {
            SockAddrIn::decode_darwin(&dst_raw[..SockAddrIn::SIZE])
                .ok()
                .map(|sa| sa.ip)
        } else {
            None
        };
        let (policy_res, _, _) = proc.vfs.necp.evaluate_socket_route(
            proc.pid,
            proc.euid.load(Ordering::Relaxed),
            proto,
            None,
            Self::ifname_for_index(src_if),
            dst_ipv4,
        );
        if policy_res == NECP_KERNEL_POLICY_RESULT_DROP {
            return Err(Errno::Eperm);
        }
        Ok(true)
    }

    fn connect_destination(
        proc: &BsdProcess,
        target: ConnectxSocketTarget,
        is_nb: bool,
        dst_raw: &[u8],
    ) -> BsdResult<()> {
        match target {
            ConnectxSocketTarget::Vsock(vid) => proc.vfs.vsock.connect(vid, dst_raw),
            ConnectxSocketTarget::NetSocket(sid) => {
                let fam = Self::extract_bsd_family(dst_raw);
                if fam == CONNECTX_AF_SYSTEM
                    || proc.vfs.net_stack.socket_domain(sid) == Ok(CONNECTX_AF_SYSTEM)
                {
                    return proc
                        .vfs
                        .net_stack
                        .connect_pf_system(sid, dst_raw)
                        .map_err(Errno::from_net_error);
                }
                if fam == CONNECTX_AF_UNIX {
                    return Self::connect_unix_destination(proc, sid, dst_raw);
                }
                if fam == CONNECTX_AF_INET6 {
                    if dst_raw.len() < SockAddrIn6::SIZE {
                        return Err(Errno::Einval);
                    }
                    let sa6 = SockAddrIn6::decode_darwin(&dst_raw[..SockAddrIn6::SIZE])
                        .map_err(Errno::from_net_error)?;
                    return proc
                        .vfs
                        .net_stack
                        .connect_v6(sid, sa6)
                        .map_err(Errno::from_net_error);
                }
                if fam == CONNECTX_AF_INET {
                    if dst_raw.len() < SockAddrIn::SIZE {
                        return Err(Errno::Einval);
                    }
                    let sa = SockAddrIn::decode_darwin(&dst_raw[..SockAddrIn::SIZE])
                        .map_err(Errno::from_net_error)?;
                    proc.vfs
                        .net_stack
                        .connect(sid, sa)
                        .map_err(Errno::from_net_error)?;
                    pump_hw_network_io();
                    let (_, wr_ready) = proc.vfs.net_stack.poll_readiness(sid);
                    if sa.ip[0] != 127 && !wr_ready {
                        if is_nb {
                            return Err(Errno::Einprogress);
                        }
                        let deadline =
                            monotonic_ns().saturating_add(CONNECTX_NONLOOPBACK_TIMEOUT_NS);
                        while monotonic_ns() < deadline {
                            pump_hw_network_io();
                            let (_, w) = proc.vfs.net_stack.poll_readiness(sid);
                            if w {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    }
                    return Ok(());
                }
                Err(Errno::Eafnosupport)
            }
        }
    }

    fn send_first_flight_payload(
        proc: &BsdProcess,
        target: ConnectxSocketTarget,
        payload: &[u8],
    ) -> BsdResult<usize> {
        if payload.is_empty() {
            return Ok(0);
        }
        match target {
            ConnectxSocketTarget::Vsock(vid) => {
                let mut total_sent = 0usize;
                while total_sent < payload.len() {
                    match proc.vfs.vsock.send_stream(vid, &payload[total_sent..]) {
                        Ok(0) => break,
                        Ok(n) => total_sent += n,
                        Err(Errno::Eagain) if total_sent > 0 => break,
                        Err(e) => return Err(e),
                    }
                }
                Ok(total_sent)
            }
            ConnectxSocketTarget::NetSocket(sid) => {
                let is_v6 = proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid);
                let mut total_sent = 0usize;
                while total_sent < payload.len() {
                    let res = if is_v6 {
                        proc.vfs
                            .net_stack
                            .sendto_v6(sid, &payload[total_sent..], None)
                    } else {
                        let r = proc
                            .vfs
                            .net_stack
                            .sendto(sid, &payload[total_sent..], None);
                        pump_hw_network_io();
                        r
                    };
                    match res {
                        Ok(0) => break,
                        Ok(n) => total_sent += n,
                        Err(rxnu_net::NetError::WouldBlock) if total_sent > 0 => break,
                        Err(e) => return Err(Errno::from_net_error(e)),
                    }
                }
                Ok(total_sent)
            }
        }
    }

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

        let (len_out_va, connid_out_va) = if frame.user_rsp >= CONNECTX_MIN_USER_STACK_VA {
            if let Some(stack_va) = frame.user_rsp.checked_add(CONNECTX_STACK_ARGS_RSP_OFFSET) {
                match proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(stack_va, CONNECTX_STACK_ARGS_WIRE_BYTES)
                {
                    Ok(sb) => (
                        u64::from_le_bytes([
                            sb[0], sb[1], sb[2], sb[3], sb[4], sb[5], sb[6], sb[7],
                        ]),
                        u64::from_le_bytes([
                            sb[8], sb[9], sb[10], sb[11], sb[12], sb[13], sb[14], sb[15],
                        ]),
                    ),
                    Err(_) => (0, 0),
                }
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
        self.assocs.write().insert(target, rec);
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

        {
            let mut guard = self.assocs.write();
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

        {
            let guard = if let Some(g) = self.assocs.try_read() {
                g
            } else {
                self.assocs.read()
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
        let guard = if let Some(g) = self.assocs.try_read() {
            g
        } else {
            self.assocs.read()
        };
        guard.get(&target).copied()
    }

    pub fn active_assoc_count(&self) -> usize {
        let guard = if let Some(g) = self.assocs.try_read() {
            g
        } else {
            self.assocs.read()
        };
        guard.values().filter(|r| r.connected).count()
    }

    pub fn cleanup_for_pid(&self, pid: u32) {
        self.assocs.write().retain(|_, rec| rec.pid != pid);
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
